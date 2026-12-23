import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseIp } from "../normalise/ipclass.js";

// The prefix-to-ASN table (A1.8 "Attribution; honestly"). Warden names an attacker's means, never a person or an
// organisation: the table maps an address to an AS number and nothing else. A table that breaks any of this is refused
// whole: a partly-read table never answers.

export const ASN_TABLE_FILE = "asn-prefixes.bin";
export const ASN_TABLE_MAGIC = "wardensec-asn 1";

/** The datasets a table may be built from (tools/build-asn.ts declares where each is published). */
export const ASN_SOURCE_IDS = ["iptoasn-combined"] as const;
export type AsnSourceId = (typeof ASN_SOURCE_IDS)[number];

/** The only licences a table's source may carry: public-domain dedications, so shipping it needs nobody's permission. */
export const PUBLIC_DOMAIN_LICENCES = ["PDDL-1.0", "CC0-1.0"] as const;
export type PublicDomainLicence = (typeof PUBLIC_DOMAIN_LICENCES)[number];

export interface AsnTableHeader {
  built: string;
  source: AsnSourceId;
  licence: PublicDomainLicence;
  source_sha256: string;
}

/** One inclusive address range and the AS that originates it, as the builder hands it to `encodeAsnTable`. */
export interface AsnRange {
  start: string;
  end: string;
  asn: number;
}

/** What a lookup answers: the AS number and the build date of the table that said so. Never a name or a place. */
export interface AsnAttribution {
  asn: number;
  table_date: string;
}

export interface AsnTable {
  header: AsnTableHeader & { v4: number; v6: number };
  lookup(address: string): AsnAttribution | null;
}

/** Why a shipped table could not be used. Closed: a reason is a label, never the error's text. */
export type AsnTableFailure = "missing" | "malformed";

export class AsnTableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AsnTableError";
  }
}

const V4_RECORD = 12;
const V6_RECORD = 36;
const MAX_ASN = 4_294_967_294; // 4294967295 is reserved (RFC 7300); 0 means unrouted and is never stored.
const DATE = /^(\d{4})-(\d{2})-(\d{2})$/;
const HEX64 = /^[0-9a-f]{64}$/;
const COUNT = /^(0|[1-9]\d{0,8})$/;

function isDate(s: string): boolean {
  const m = DATE.exec(s);
  if (m === null) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

function checkHeader(h: AsnTableHeader): void {
  if (!isDate(h.built)) throw new AsnTableError("built is not a YYYY-MM-DD date");
  if (!(ASN_SOURCE_IDS as readonly string[]).includes(h.source)) throw new AsnTableError("unknown source");
  if (!(PUBLIC_DOMAIN_LICENCES as readonly string[]).includes(h.licence)) {
    throw new AsnTableError("licence is not a public-domain dedication");
  }
  if (!HEX64.test(h.source_sha256)) throw new AsnTableError("source_sha256 is not a lowercase SHA-256");
}

function isAsn(n: number): boolean {
  return Number.isInteger(n) && n >= 1 && n <= MAX_ASN;
}

function address(text: string, v: 4 | 6): bigint {
  const ip = parseIp(text);
  if (ip === null || ip.v !== v) throw new AsnTableError(`not an IPv${v} address`);
  return ip.n;
}

function writeU128(buf: Buffer, at: number, n: bigint): void {
  buf.writeBigUInt64BE(n >> 64n, at);
  buf.writeBigUInt64BE(n & 0xffff_ffff_ffff_ffffn, at + 8);
}

/** The exact bytes of a table: deterministic for a header and its ranges. Refuses anything the parser would. */
export function encodeAsnTable(header: AsnTableHeader, v4: readonly AsnRange[], v6: readonly AsnRange[]): Buffer {
  checkHeader(header);
  const head = Buffer.from(
    [
      ASN_TABLE_MAGIC,
      `built ${header.built}`,
      `source ${header.source}`,
      `licence ${header.licence}`,
      `source_sha256 ${header.source_sha256}`,
      `v4 ${v4.length}`,
      `v6 ${v6.length}`,
      "end",
      "",
    ].join("\n"),
    "latin1",
  );
  const body = Buffer.alloc(v4.length * V4_RECORD + v6.length * V6_RECORD);
  let at = 0;
  for (const [family, ranges] of [
    [4, v4],
    [6, v6],
  ] as const) {
    let prev = -1n;
    for (const r of ranges) {
      const start = address(r.start, family);
      const end = address(r.end, family);
      if (end < start) throw new AsnTableError(`range ${r.start}-${r.end} ends before it starts`);
      if (start <= prev) throw new AsnTableError(`range ${r.start}-${r.end} is out of order or overlaps`);
      if (!isAsn(r.asn)) throw new AsnTableError(`range ${r.start}-${r.end} has no valid AS number`);
      if (family === 4) {
        body.writeUInt32BE(Number(start), at);
        body.writeUInt32BE(Number(end), at + 4);
        body.writeUInt32BE(r.asn, at + 8);
        at += V4_RECORD;
      } else {
        writeU128(body, at, start);
        writeU128(body, at + 16, end);
        body.writeUInt32BE(r.asn, at + 32);
        at += V6_RECORD;
      }
      prev = end;
    }
  }
  return Buffer.concat([head, body]);
}

const HEADER_KEYS = ["built", "source", "licence", "source_sha256", "v4", "v6"] as const;

/** Parse and check a whole table. Throws AsnTableError on any defect; never returns a partial table. */
export function parseAsnTable(bytes: Uint8Array): AsnTable {
  const buf = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  // The header is ASCII lines up to and including "end\n"; it is short, so bound the search.
  const window = buf.subarray(0, Math.min(buf.length, 512)).toString("latin1");
  const endAt = window.indexOf("\nend\n");
  if (endAt === -1) throw new AsnTableError("no header");
  const lines = window.slice(0, endAt).split("\n");
  if (lines[0] !== ASN_TABLE_MAGIC || lines.length !== HEADER_KEYS.length + 1) {
    throw new AsnTableError("not a version 1 table");
  }
  const fields: Record<string, string> = {};
  HEADER_KEYS.forEach((key, i) => {
    const line = lines[i + 1] as string;
    if (!line.startsWith(`${key} `)) throw new AsnTableError(`header line ${i + 2} is not ${key}`);
    fields[key] = line.slice(key.length + 1);
  });
  const header: AsnTableHeader = {
    built: fields.built as string,
    source: fields.source as AsnSourceId,
    licence: fields.licence as PublicDomainLicence,
    source_sha256: fields.source_sha256 as string,
  };
  checkHeader(header);
  if (!COUNT.test(fields.v4 as string) || !COUNT.test(fields.v6 as string)) throw new AsnTableError("bad counts");
  const n4 = Number(fields.v4);
  const n6 = Number(fields.v6);
  const bodyAt = endAt + "\nend\n".length;
  if (buf.length - bodyAt !== n4 * V4_RECORD + n6 * V6_RECORD)
    throw new AsnTableError("body size disagrees with counts");

  const s4 = new Uint32Array(n4);
  const e4 = new Uint32Array(n4);
  const a4 = new Uint32Array(n4);
  let at = bodyAt;
  let prev = -1;
  for (let i = 0; i < n4; i++, at += V4_RECORD) {
    const s = buf.readUInt32BE(at);
    const e = buf.readUInt32BE(at + 4);
    const a = buf.readUInt32BE(at + 8);
    if (s <= prev || e < s || !isAsn(a)) throw new AsnTableError(`IPv4 record ${i} is out of order or invalid`);
    s4[i] = s;
    e4[i] = e;
    a4[i] = a;
    prev = e;
  }
  const s6 = new Array<bigint>(n6);
  const e6 = new Array<bigint>(n6);
  const a6 = new Uint32Array(n6);
  let prev6 = -1n;
  const u128 = (p: number) => (buf.readBigUInt64BE(p) << 64n) | buf.readBigUInt64BE(p + 8);
  for (let i = 0; i < n6; i++, at += V6_RECORD) {
    const s = u128(at);
    const e = u128(at + 16);
    const a = buf.readUInt32BE(at + 32);
    if (s <= prev6 || e < s || !isAsn(a)) throw new AsnTableError(`IPv6 record ${i} is out of order or invalid`);
    s6[i] = s;
    e6[i] = e;
    a6[i] = a;
    prev6 = e;
  }

  const date = header.built;
  // The last range whose start is <= n, then whether n is inside it.
  function find<T extends number | bigint>(starts: ArrayLike<T>, ends: ArrayLike<T>, n: T): number {
    let lo = 0;
    let hi = starts.length - 1;
    let hit = -1;
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1;
      if ((starts[mid] as T) <= n) {
        hit = mid;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    return hit !== -1 && n <= (ends[hit] as T) ? hit : -1;
  }

  return {
    header: { ...header, v4: n4, v6: n6 },
    lookup(addressText: string): AsnAttribution | null {
      const ip = parseIp(addressText);
      if (ip === null) return null;
      let v: 4 | 6 = ip.v;
      let n = ip.n;
      // An IPv4-mapped IPv6 address (::ffff:a.b.c.d) is the IPv4 address it carries.
      if (v === 6 && n >> 32n === 0xffffn) {
        v = 4;
        n &= 0xffff_ffffn;
      }
      if (v === 4) {
        const i = find(s4, e4, Number(n));
        return i === -1 ? null : { asn: a4[i] as number, table_date: date };
      }
      const i = find(s6, e6, n);
      return i === -1 ? null : { asn: a6[i] as number, table_date: date };
    },
  };
}

/** Read the shipped table. A missing or damaged table is a closed reason, never a throw: no table means no ASN shown. */
export function loadAsnTable(path: string): { ok: true; table: AsnTable } | { ok: false; reason: AsnTableFailure } {
  let bytes: Buffer;
  try {
    bytes = readFileSync(path);
  } catch {
    return { ok: false, reason: "missing" };
  }
  try {
    return { ok: true, table: parseAsnTable(bytes) };
  } catch {
    return { ok: false, reason: "malformed" };
  }
}

/** The one way an ASN is shown: with the date of the table that said so. */
export function showAsn(a: AsnAttribution): string {
  return `AS${a.asn} (table of ${a.table_date})`;
}

/** Where the shipped table sits: beside the compiled code (dist/data) or at the repository root (data). */
export function asnTableCandidates(moduleUrl: string = import.meta.url): string[] {
  return [
    fileURLToPath(new URL(`../data/${ASN_TABLE_FILE}`, moduleUrl)),
    fileURLToPath(new URL(`../../data/${ASN_TABLE_FILE}`, moduleUrl)),
  ];
}

/** The run's table (W07): the first candidate that exists, read whole or not at all. */
export function loadShippedAsnTable(
  candidates: readonly string[] = asnTableCandidates(),
): { ok: true; table: AsnTable } | { ok: false; reason: AsnTableFailure } {
  const path = candidates.find((p) => existsSync(p));
  return path === undefined ? { ok: false, reason: "missing" } : loadAsnTable(path);
}
