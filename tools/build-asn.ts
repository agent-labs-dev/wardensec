import { createHash } from "node:crypto";
import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import {
  ASN_SOURCE_IDS,
  ASN_TABLE_FILE,
  type AsnRange,
  type AsnSourceId,
  AsnTableError,
  encodeAsnTable,
  PUBLIC_DOMAIN_LICENCES,
  type PublicDomainLicence,
  parseAsnTable,
} from "../src/intel/asn.js";
import { parseIp } from "../src/normalise/ipclass.js";

// Builds data/asn-prefixes.bin (data/README.md "asn-prefixes.bin"): the prefix-to-ASN table the release ships, from a
// public-domain dataset, refreshed each release.

export { PUBLIC_DOMAIN_LICENCES };

export const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const DEFAULT_OUT = join(ROOT, "data", ASN_TABLE_FILE);

export interface AsnSourceSpec {
  /** The dataset, gzipped or plain TSV: range_start, range_end, AS number, country, AS description. */
  url: string;
  licence: PublicDomainLicence;
  /** The publisher's page that states the licence, fetched and checked on every build. */
  licence_url: string;
  /** What that page must still say. */
  licence_marker: RegExp;
}

export const ASN_SOURCES: Record<AsnSourceId, AsnSourceSpec> = {
  "iptoasn-combined": {
    url: "https://iptoasn.com/data/ip2asn-combined.tsv.gz",
    licence: "PDDL-1.0",
    licence_url: "https://iptoasn.com/",
    licence_marker: /\bPDDL\b|Public Domain Dedication and Licen[cs]e/i,
  },
};

export class AsnBuildError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AsnBuildError";
  }
}

function spec(source: AsnSourceId): AsnSourceSpec {
  if (!(ASN_SOURCE_IDS as readonly string[]).includes(source) || !Object.hasOwn(ASN_SOURCES, source)) {
    throw new AsnBuildError(`${String(source)}: not a declared source`);
  }
  return ASN_SOURCES[source];
}

/** Refuses unless the source is declared public domain and its publisher's statement still says so. */
export function checkLicence(source: AsnSourceId, licenceText: string): void {
  const s = spec(source);
  if (!(PUBLIC_DOMAIN_LICENCES as readonly string[]).includes(s.licence)) {
    throw new AsnBuildError(`${source}: ${s.licence} is not a public-domain licence`);
  }
  if (!s.licence_marker.test(licenceText)) {
    throw new AsnBuildError(`${source}: the licence statement at ${s.licence_url} no longer says ${s.licence}`);
  }
}

export interface AsnBuildReport {
  source_sha256: string;
  rows: number;
  unrouted: number;
  v4: number;
  v6: number;
  bytes: number;
}

const ASN_TEXT = /^(0|[1-9]\d{0,9})$/;

interface Row {
  v: 4 | 6;
  start: bigint;
  end: bigint;
  startText: string;
  endText: string;
  asn: number;
}

/** Parse the dataset strictly: any malformed row, overlap or reversed range refuses the whole build. */
export function parseDataset(text: string): { v4: AsnRange[]; v6: AsnRange[]; rows: number; unrouted: number } {
  const rows: Row[] = [];
  let unrouted = 0;
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = (lines[i] as string).replace(/\r$/, "");
    if (line === "") continue;
    const f = line.split("\t");
    if (f.length !== 5) throw new AsnBuildError(`line ${i + 1}: expected 5 tab-separated fields`);
    const [startText, endText, asnText] = f as [string, string, string];
    const start = parseIp(startText);
    const end = parseIp(endText);
    if (start === null || end === null) throw new AsnBuildError(`line ${i + 1}: not an address`);
    if (start.v !== end.v) throw new AsnBuildError(`line ${i + 1}: range spans two address families`);
    if (end.n < start.n) throw new AsnBuildError(`line ${i + 1}: range ends before it starts`);
    if (!ASN_TEXT.test(asnText) || Number(asnText) > 4_294_967_295) {
      throw new AsnBuildError(`line ${i + 1}: not an AS number`);
    }
    const asn = Number(asnText);
    rows.push({ v: start.v, start: start.n, end: end.n, startText, endText, asn });
  }
  const out: Record<4 | 6, AsnRange[]> = { 4: [], 6: [] };
  const last: Record<4 | 6, Row | null> = { 4: null, 6: null };
  for (const r of rows) {
    const prev = last[r.v];
    if (prev !== null && r.start <= prev.end) {
      throw new AsnBuildError(
        `${r.startText}-${r.endText}: out of order or overlaps ${prev.startText}-${prev.endText}`,
      );
    }
    last[r.v] = r;
    // AS 0 marks space nobody announces: no answer is better than a false one.
    if (r.asn === 0) {
      unrouted++;
      continue;
    }
    const ranges = out[r.v];
    const tail = ranges[ranges.length - 1];
    const tailEnd = tail === undefined ? null : (parseIp(tail.end)?.n ?? null);
    if (tail !== undefined && tail.asn === r.asn && tailEnd !== null && tailEnd + 1n === r.start) {
      tail.end = r.endText;
    } else {
      ranges.push({ start: r.startText, end: r.endText, asn: r.asn });
    }
  }
  return { v4: out[4], v6: out[6], rows: rows.length, unrouted };
}

export interface BuildInput {
  source: AsnSourceId;
  /** The dataset as downloaded: gzip is detected by its magic bytes. */
  input: Buffer;
  licenceText: string;
  /** The build date written into the table (YYYY-MM-DD, UTC). */
  date: string;
}

/** The exact bytes of the table for this dataset and date. Writes nothing. */
export function buildAsnTable(b: BuildInput): { bytes: Buffer; report: AsnBuildReport } {
  checkLicence(b.source, b.licenceText);
  const source_sha256 = createHash("sha256").update(b.input).digest("hex");
  let text: string;
  try {
    text = (b.input[0] === 0x1f && b.input[1] === 0x8b ? gunzipSync(b.input) : b.input).toString("utf8");
  } catch {
    throw new AsnBuildError("the dataset is not readable gzip");
  }
  const parsed = parseDataset(text);
  if (parsed.v4.length + parsed.v6.length === 0) throw new AsnBuildError("the dataset names no routed range");
  let bytes: Buffer;
  try {
    bytes = encodeAsnTable(
      { built: b.date, source: b.source, licence: spec(b.source).licence, source_sha256 },
      parsed.v4,
      parsed.v6,
    );
    parseAsnTable(bytes); // the reader must accept what the builder wrote
  } catch (e) {
    if (e instanceof AsnTableError) throw new AsnBuildError(e.message);
    throw e;
  }
  return {
    bytes,
    report: {
      source_sha256,
      rows: parsed.rows,
      unrouted: parsed.unrouted,
      v4: parsed.v4.length,
      v6: parsed.v6.length,
      bytes: bytes.length,
    },
  };
}

async function download(url: string): Promise<Buffer> {
  const res = await fetch(url, { headers: { "user-agent": "wardensec-build-asn" } });
  if (!res.ok) throw new AsnBuildError(`${url}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

export interface WriteOptions {
  out?: string;
  source?: AsnSourceId;
  /** A downloaded dataset; with no file, the declared URL is fetched. */
  from?: string;
  /** A saved copy of the publisher's licence page; with no file, the declared licence URL is fetched. */
  licence?: string;
  date: string;
  fetchBytes?: (url: string) => Promise<Buffer>;
}

/** Build and write the table; the file is replaced only after the whole build succeeded (write, then rename). */
export async function writeAsnTable(o: WriteOptions): Promise<AsnBuildReport> {
  const source = o.source ?? "iptoasn-combined";
  const s = spec(source);
  const fetchBytes = o.fetchBytes ?? download;
  const input = o.from === undefined ? await fetchBytes(s.url) : readFileSync(resolve(o.from));
  const licenceText = (
    o.licence === undefined ? await fetchBytes(s.licence_url) : readFileSync(resolve(o.licence))
  ).toString("utf8");
  const { bytes, report } = buildAsnTable({ source, input, licenceText, date: o.date });
  const out = resolve(o.out ?? DEFAULT_OUT);
  const tmp = join(dirname(out), `.${ASN_TABLE_FILE}.${process.pid}.tmp`);
  writeFileSync(tmp, bytes);
  renameSync(tmp, out);
  return report;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const opt = (n: string) => (argv.includes(n) ? argv[argv.indexOf(n) + 1] : undefined);
  const from = opt("--from");
  const licence = opt("--licence");
  const out = opt("--out");
  const date = opt("--date") ?? new Date().toISOString().slice(0, 10);
  writeAsnTable({
    date,
    ...(from === undefined ? {} : { from }),
    ...(licence === undefined ? {} : { licence }),
    ...(out === undefined ? {} : { out }),
  }).then(
    (r) => {
      const written = parseAsnTable(readFileSync(resolve(out ?? DEFAULT_OUT)));
      process.stdout.write(
        `| built | ${written.header.built} |\n| source_sha256 | \`${r.source_sha256}\` |\n` +
          `| ranges | ${r.v4} IPv4, ${r.v6} IPv6 (${r.rows} rows, ${r.unrouted} unrouted) |\n| bytes | ${r.bytes} |\n`,
      );
    },
    (e: unknown) => {
      process.stderr.write(`build-asn: ${e instanceof Error ? e.message : String(e)}\n`);
      process.exit(1);
    },
  );
}
