import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  FEEDS,
  parseFeed,
  sha256Of,
  THREAT_FEEDS_DIR,
  THREAT_FEEDS_MANIFEST,
  type ThreatFeedsManifest,
} from "../src/normalise/threatfeeds.js";

// Refreshes data/threat-feeds/ (data/README.md "threat-feeds"): downloads every feed unchanged, writes the manifest the
// loader asserts, and prints the README table rows for the PR. Run by hand or by the weekly workflow, never by the
// scanner: the image ships whatever this last wrote.

export const ROOT = fileURLToPath(new URL("..", import.meta.url));

export interface RefreshOptions {
  out: string;
  from?: string;
  date: string;
  fetchText?: (url: string) => Promise<Buffer>;
}

export interface RefreshRow {
  name: string;
  file: string;
  sha256: string;
  bytes: number;
  entries: number;
  rejected: number;
}

export interface RefreshReport {
  manifest: ThreatFeedsManifest;
  rows: RefreshRow[];
}

async function download(url: string): Promise<Buffer> {
  const res = await fetch(url, { headers: { "user-agent": "wardensec-refresh-threat-feeds" } });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

// Every feed is fetched and parsed before any file is written, so a download or parse that fails leaves the published
// set — files and manifest — exactly as it was: the loader never meets a half-refreshed directory.
export async function refreshThreatFeeds(opts: RefreshOptions): Promise<RefreshReport> {
  const fetchText = opts.fetchText ?? download;
  const staged: { spec: (typeof FEEDS)[number]; bytes: Buffer; entries: number; rejected: number }[] = [];
  for (const spec of FEEDS) {
    const bytes = opts.from === undefined ? await fetchText(spec.source) : readFileSync(resolve(opts.from, spec.file));
    const parsed = parseFeed(bytes.toString("utf8"));
    if (parsed.cidrs.length === 0) throw new Error(`${spec.name} names no address: refusing to write an empty feed`);
    staged.push({ spec, bytes, entries: parsed.cidrs.length, rejected: parsed.rejected.length });
  }
  mkdirSync(opts.out, { recursive: true });
  const feeds: Record<string, { sha256: string; bytes: number; entries: number }> = {};
  const rows: RefreshRow[] = [];
  for (const { spec, bytes, entries, rejected } of staged) {
    writeFileSync(join(opts.out, spec.file), bytes);
    const record = { sha256: sha256Of(bytes), bytes: bytes.length, entries };
    feeds[spec.name] = record;
    rows.push({ name: spec.name, file: spec.file, ...record, rejected });
  }
  const manifest: ThreatFeedsManifest = { written: opts.date, feeds };
  writeFileSync(join(opts.out, THREAT_FEEDS_MANIFEST), `${JSON.stringify(manifest, null, 2)}\n`);
  return { manifest, rows };
}

// The README table: one row per feed, the shape tools/check-threat-feeds.test.ts asserts.
export function readmeRows(report: RefreshReport): string {
  const lines = ["| Feed | File | sha256 | bytes | entries |", "|---|---|---|---|---|"];
  for (const r of report.rows)
    lines.push(`| ${r.name} | \`${r.file}\` | \`${r.sha256}\` | ${r.bytes} | ${r.entries} |`);
  return lines.join("\n");
}

export async function main(argv: readonly string[]): Promise<number> {
  const args: { out: string; from?: string; date: string } = {
    out: resolve(ROOT, "data", THREAT_FEEDS_DIR),
    date: new Date().toISOString().slice(0, 10),
  };
  const usage = (): number => {
    process.stderr.write("usage: refresh-threat-feeds [--from <dir>] [--out <dir>] [--date yyyy-mm-dd]\n");
    return 2;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const value = argv[i + 1];
    if (a !== "--out" && a !== "--from" && a !== "--date") return usage();
    if (value === undefined || value.startsWith("--")) return usage();
    i += 1;
    if (a === "--out") args.out = resolve(value);
    else if (a === "--from") args.from = resolve(value);
    else if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return usage();
    else args.date = value;
  }
  if (args.from !== undefined && !existsSync(args.from)) {
    process.stderr.write(`${args.from} does not exist\n`);
    return 2;
  }
  const report = await refreshThreatFeeds(args);
  process.stdout.write(`written ${report.manifest.written} to ${args.out}\n${readmeRows(report)}\n`);
  for (const r of report.rows)
    if (r.rejected > 0) process.stdout.write(`${r.name}: ${r.rejected} line(s) did not parse\n`);
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (err: unknown) => {
      process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n`);
      process.exitCode = 1;
    },
  );
}
