// Threat feeds, baked (data/threat-feeds/; provenance in data/README.md, asserted by tools/check-threat-feeds.test.ts):
// the published lists of addresses that are somebody's attack infrastructure today — Tor exits, the Spamhaus DROP
// hijacked and criminal netblocks, Feodo Tracker's botnet command-and-control hosts, Emerging Threats' compromised
// hosts and the CINS Army list.

import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseUnknown } from "../json/parse.js";
import { parseCidr } from "./ipclass.js";

export const THREAT_FEEDS_DIR = "threat-feeds";
export const THREAT_FEEDS_DIR_ENV = "WARDEN_THREAT_FEEDS_DIR";
export const THREAT_FEEDS_MANIFEST = "manifest.json";

// The feeds, in the order the README lists them. `class` is what an address inside the feed classifies as.
export const FEED_CLASSES = ["tor_exit", "known_bad"] as const;
export type FeedClass = (typeof FEED_CLASSES)[number];

export interface FeedSpec {
  readonly name: string;
  readonly file: string;
  readonly source: string;
  readonly class: FeedClass;
  readonly terms: string;
}

export const FEEDS: readonly FeedSpec[] = [
  {
    name: "tor_exits",
    file: "tor-exits.txt",
    source: "https://check.torproject.org/torbulkexitlist",
    class: "tor_exit",
    terms: "The Tor Project's public bulk exit list; no licence terms stated, published for exactly this use.",
  },
  {
    name: "spamhaus_drop",
    file: "spamhaus-drop.txt",
    source: "https://www.spamhaus.org/drop/drop.txt",
    class: "known_bad",
    terms: "Spamhaus DROP, (c) The Spamhaus Project SLU; free to use, redistributed unmodified with this attribution.",
  },
  {
    name: "spamhaus_dropv6",
    file: "spamhaus-dropv6.txt",
    source: "https://www.spamhaus.org/drop/dropv6.txt",
    class: "known_bad",
    terms:
      "Spamhaus IPv6 DROP, (c) The Spamhaus Project SLU; free to use, redistributed unmodified with this attribution.",
  },
  {
    name: "feodo_c2",
    file: "feodo-c2.txt",
    source: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    class: "known_bad",
    terms: "abuse.ch Feodo Tracker botnet C2 blocklist, CC0; terms at https://feodotracker.abuse.ch/blocklist/.",
  },
  {
    name: "et_compromised",
    file: "et-compromised.txt",
    source: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    class: "known_bad",
    terms: "Emerging Threats open compromised-hosts list (ET Open, BSD licence).",
  },
  {
    name: "cins_army",
    file: "cins-army.txt",
    source: "https://cinsscore.com/list/ci-badguys.txt",
    class: "known_bad",
    terms: "CINS Army list (Sentinel IPS), free for any use.",
  },
];

export interface FeedRecord {
  readonly sha256: string;
  readonly bytes: number;
  readonly entries: number;
}

// data/threat-feeds/manifest.json: the day the files were written and each file's digest, size and entry count, written
// by the refresh tool and asserted at load.
export interface ThreatFeedsManifest {
  readonly written: string;
  readonly feeds: Readonly<Record<string, FeedRecord>>;
}

export interface ThreatFeeds {
  readonly written: string;
  // Every prefix of every feed of the class, both families, as published (a bare address is a /32 or /128).
  readonly tor_exits: readonly string[];
  readonly known_bad: readonly string[];
  // Published lines that did not parse as an address or prefix: surfaced, never silently dropped.
  readonly rejected: readonly string[];
  readonly manifest: ThreatFeedsManifest;
}

export interface ThreatFeedsLocation {
  env?: NodeJS.ProcessEnv;
  moduleUrl?: string;
}

export class ThreatFeedsError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ThreatFeedsError";
  }
}

export function threatFeedsCandidates(opts: ThreatFeedsLocation = {}): string[] {
  const env = opts.env ?? process.env;
  const named = env[THREAT_FEEDS_DIR_ENV];
  if (named !== undefined && named !== "") return [named];
  const base = opts.moduleUrl ?? import.meta.url;
  return [
    fileURLToPath(new URL(`../data/${THREAT_FEEDS_DIR}/`, base)),
    fileURLToPath(new URL(`../../data/${THREAT_FEEDS_DIR}/`, base)),
  ];
}

// One feed's text to its prefixes: a comment (`#` or `;`) ends a line, the first token of what is left is the entry,
// blank lines are nothing.
export function parseFeed(text: string): { cidrs: string[]; rejected: string[] } {
  const cidrs: string[] = [];
  const rejected: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/[#;].*$/, "").trim();
    if (line === "") continue;
    const token = line.split(/\s+/)[0] ?? "";
    if (parseCidr(token) === null) rejected.push(token);
    else cidrs.push(token);
  }
  return { cidrs, rejected };
}

export function sha256Of(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function parseManifest(text: string): ThreatFeedsManifest {
  let raw: unknown;
  try {
    raw = parseUnknown(text);
  } catch {
    throw new ThreatFeedsError(`${THREAT_FEEDS_MANIFEST} is not JSON`);
  }
  if (typeof raw !== "object" || raw === null) throw new ThreatFeedsError(`${THREAT_FEEDS_MANIFEST} is not an object`);
  const o = raw as Record<string, unknown>;
  const written = typeof o.written === "string" && /^\d{4}-\d{2}-\d{2}$/.test(o.written) ? o.written : null;
  if (written === null) throw new ThreatFeedsError(`${THREAT_FEEDS_MANIFEST} has no written date (yyyy-mm-dd)`);
  const feeds = typeof o.feeds === "object" && o.feeds !== null ? (o.feeds as Record<string, unknown>) : null;
  if (feeds === null) throw new ThreatFeedsError(`${THREAT_FEEDS_MANIFEST} has no feeds`);
  const out: Record<string, FeedRecord> = {};
  for (const spec of FEEDS) {
    const f = feeds[spec.name];
    if (typeof f !== "object" || f === null)
      throw new ThreatFeedsError(`${THREAT_FEEDS_MANIFEST} does not list ${spec.name}`);
    const r = f as Record<string, unknown>;
    if (typeof r.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(r.sha256))
      throw new ThreatFeedsError(`${THREAT_FEEDS_MANIFEST} ${spec.name} has no sha256`);
    if (typeof r.bytes !== "number" || typeof r.entries !== "number")
      throw new ThreatFeedsError(`${THREAT_FEEDS_MANIFEST} ${spec.name} has no bytes or entries`);
    out[spec.name] = { sha256: r.sha256, bytes: r.bytes, entries: r.entries };
  }
  return { written, feeds: out };
}

// Reads a directory holding every feed file and the manifest; every file must be the one the manifest names.
export function readThreatFeeds(dir: string): ThreatFeeds {
  const manifestPath = join(dir, THREAT_FEEDS_MANIFEST);
  if (!existsSync(manifestPath)) throw new ThreatFeedsError(`${manifestPath} is missing`);
  const manifest = parseManifest(readFileSync(manifestPath, "utf8"));
  const tor: string[] = [];
  const bad: string[] = [];
  const rejected: string[] = [];
  for (const spec of FEEDS) {
    const path = join(dir, spec.file);
    if (!existsSync(path)) throw new ThreatFeedsError(`${path} is missing`);
    const bytes = readFileSync(path);
    const listed = manifest.feeds[spec.name] as FeedRecord;
    const digest = sha256Of(bytes);
    if (digest !== listed.sha256 || bytes.length !== listed.bytes)
      throw new ThreatFeedsError(`${spec.file} is not the file the manifest lists (sha256 ${digest.slice(0, 12)}…)`);
    const parsed = parseFeed(bytes.toString("utf8"));
    if (parsed.cidrs.length !== listed.entries)
      throw new ThreatFeedsError(
        `${spec.file} parses to ${parsed.cidrs.length} entries, the manifest lists ${listed.entries}`,
      );
    if (parsed.cidrs.length === 0) throw new ThreatFeedsError(`${spec.file} names no address`);
    (spec.class === "tor_exit" ? tor : bad).push(...parsed.cidrs);
    rejected.push(...parsed.rejected.map((r) => `${spec.name}: ${r}`));
  }
  return { written: manifest.written, tor_exits: tor, known_bad: bad, rejected, manifest };
}

const loaded = new Map<string, ThreatFeeds>();

export function loadThreatFeeds(opts: ThreatFeedsLocation = {}): ThreatFeeds {
  const candidates = threatFeedsCandidates(opts);
  const dir = candidates.find((p) => existsSync(join(p, THREAT_FEEDS_MANIFEST)));
  if (dir === undefined) {
    throw new ThreatFeedsError(`the baked threat feeds are missing: looked for ${candidates.join(" and ")}`);
  }
  const cached = loaded.get(dir);
  if (cached !== undefined) return cached;
  const parsed = readThreatFeeds(dir);
  loaded.set(dir, parsed);
  return parsed;
}
