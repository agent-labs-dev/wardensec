import type { z } from "zod";
import type { DetectorPack } from "../model/config.js";
import type { DetectorId } from "../model/evidence.js";
import type { JsonValue } from "../model/primitives.js";

// Outbound redaction sweep: every byte bound for the sink, Slack or a log passes through here.

export type DetectorPackId = z.infer<typeof DetectorPack>;
export type RedactionCounts = Partial<Record<DetectorId, number>>;

export interface SweepOptions {
  packs?: readonly DetectorPackId[];
  // Detectors whose matches are left in place, counted by nobody.
  keep?: readonly DetectorId[];
}

export interface SweepResult {
  text: string;
  counts: RedactionCounts;
  hits: number;
}

const CRYPTO_PACK_DETECTORS: readonly DetectorId[] = ["hex64", "evm_address", "bip39"];

type Detector = readonly [DetectorId, RegExp, string];

const IPV4 = String.raw`(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}`;
const H = "[0-9a-f]{1,4}";
const IPV6 = [
  `(?:${H}:){7}${H}`,
  `(?:${H}:){1,7}:`,
  `(?:${H}:){1,6}:${H}`,
  `(?:${H}:){1,5}(?::${H}){1,2}`,
  `(?:${H}:){1,4}(?::${H}){1,3}`,
  `(?:${H}:){1,3}(?::${H}){1,4}`,
  `(?:${H}:){1,2}(?::${H}){1,5}`,
  `${H}:(?::${H}){1,6}`,
  `:(?::${H}){1,7}`,
  `::(?:ffff(?::0{1,4})?:)?${IPV4}`,
].join("|");

// Detectors with a fixed shape. `$1` keeps the context that made the match (the word "secret", the URL scheme).
const SHAPED: readonly Detector[] = [
  ["aws_access_key_id", /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[REDACTED:aws_access_key_id]"],
  ["aws_secret_key", /(secret[^\n]{0,24}?)([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi, "$1[REDACTED:aws_secret_key]"],
  ["jwt", /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, "[REDACTED:jwt]"],
  // CERTIFICATE armour included: redaction is about length and leakage, not about classification, and no detector
  // names a certificate separately.
  ["pem", /-----BEGIN [A-Z ]+-----[\s\S]*?(?:-----END [A-Z ]+-----|$)/g, "[REDACTED:pem]"],
  // The Slack shapes stay though the console stages no Slack token: they keep a token or a webhook address that an
  // attacker or a workload put in a field out of logs and evidence, whatever channels exist.
  ["slack_token", /\bxox[abprs]-[A-Za-z0-9-]{8,}/g, "[REDACTED:slack_token]"],
  ["slack_token", /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g, "[REDACTED:slack_token]"],
  [
    "github_token",
    /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b|\bgithub_pat_[A-Za-z0-9_]{16,}\b/g,
    "[REDACTED:github_token]",
  ],
  ["sk_prefix_key", /\bsk-[A-Za-z0-9_-]{12,}/g, "[REDACTED:sk_prefix_key]"],
  ["google_api_key", /\bAIza[0-9A-Za-z_-]{35}/g, "[REDACTED:google_api_key]"],
  [
    "presigned_url",
    /([?&](?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|Signature)=)[^&\s"']+/gi,
    "$1[REDACTED:presigned_url]",
  ],
  ["url_userinfo", /(:\/\/)[^\s/:@]+:[^\s/@]+@/g, "$1[REDACTED:url_userinfo]@"],
  ["email", /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g, "[REDACTED:email]"],
  ["ipv4", new RegExp(String.raw`(?<![\w.])${IPV4}(?![\w.])`, "g"), "[REDACTED:ipv4]"],
  ["ipv6", new RegExp(String.raw`(?<![\w:])(?:${IPV6})(?![\w:])`, "gi"), "[REDACTED:ipv6]"],
  [
    "phone",
    /(?<![\w/.:-])\+?[0-9]{1,3}[ .-]?\(?[0-9]{2,4}\)?[ .-]?[0-9]{3,4}[ .-]?[0-9]{3,4}(?![\w/.:-])/g,
    "[REDACTED:phone]",
  ],
];

const CRYPTO: readonly Detector[] = [
  ["hex64", /\b[0-9a-f]{64}\b/gi, "[REDACTED:hex64]"],
  ["evm_address", /\b0x[0-9a-fA-F]{40}\b/g, "[REDACTED:evm_address]"],
  // 12/15/18/21/24 lowercase words of 3-8 letters: mnemonic-shaped (no word list is shipped; shape only).
  ["bip39", /(?<![\w-])(?:[a-z]{3,8} ){11}(?:[a-z]{3,8} ){0,12}[a-z]{3,8}(?![\w-])/g, "[REDACTED:bip39]"],
];

// Shannon entropy in bits per character.
export function shannonEntropy(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

// Tokens >= 20 chars with entropy > 4.0 bits/char. Requires upper, lower and digit so that ULIDs (upper+digit), hex
// digests, uuids and handles never match; `/` is not token material so URL paths do not merge into one token.
const HIGH_ENTROPY_TOKEN = /[A-Za-z0-9+=_-]{20,}/g;
function isHighEntropy(tok: string): boolean {
  return /[a-z]/.test(tok) && /[A-Z]/.test(tok) && /[0-9]/.test(tok) && shannonEntropy(tok) > 4.0;
}

function detectorsFor(packs: readonly DetectorPackId[]): readonly Detector[] {
  return packs.includes("crypto") ? [...SHAPED, ...CRYPTO] : SHAPED;
}

export function sweep(text: string, options: SweepOptions = {}): SweepResult {
  const packs = options.packs ?? ["core"];
  const keep = options.keep ?? [];
  const counts: RedactionCounts = {};
  let hits = 0;
  const bump = (id: DetectorId) => {
    counts[id] = (counts[id] ?? 0) + 1;
    hits++;
  };
  let out = text;
  for (const [id, re, replacement] of detectorsFor(packs)) {
    if (keep.includes(id)) continue;
    out = out.replace(re, (...args: unknown[]) => {
      bump(id);
      const groups = args.slice(1, -2) as string[];
      return replacement.replace(/\$(\d)/g, (_, n: string) => groups[Number(n) - 1] ?? "");
    });
  }
  if (!keep.includes("high_entropy")) {
    out = out.replace(HIGH_ENTROPY_TOKEN, (tok) => {
      if (!isHighEntropy(tok)) return tok;
      bump("high_entropy");
      return "[REDACTED:high_entropy]";
    });
  }
  return { text: out, counts, hits };
}

// The one link a digest carries that a detector reads as a secret: the console's switch-role page names the hub account
// in its query, and twelve digits after `=` are a phone number to the sweep.
export const SWITCH_ROLE_LINK =
  /<https:\/\/signin\.aws\.amazon\.com\/switchrole\?account=[0-9]{12}(?:&|&amp;)roleName=[A-Za-z0-9+=,.@_-]{1,64}(?:&|&amp;)displayName=[A-Za-z0-9+=,.@_-]{1,64}\|switch role>/g;

// Only the account run a config link carries (`account=` on the switch-role page, `wardensec-state-` on the bucket) is
// held out of the sweep: to the phone detector it is a number.
export function withoutLinks(text: string, links: readonly (string | RegExp)[]): string {
  const strip = (m: string): string => m.replace(/(account=|wardensec-state-)[0-9]{12}/g, "$1");
  let out = text;
  for (const l of links) out = typeof l === "string" ? out.split(l).join(strip(l)) : out.replace(l, strip);
  return out;
}

export interface SweepJsonResult {
  value: JsonValue;
  counts: RedactionCounts;
  hits: number;
}

function mergeCounts(into: RedactionCounts, from: RedactionCounts): void {
  for (const [k, v] of Object.entries(from) as [DetectorId, number][]) into[k] = (into[k] ?? 0) + v;
}

// Sweeps every string in a JSON document (keys included: an attacker-named key is still a string).
export function sweepJson(value: JsonValue, options: Pick<SweepOptions, "packs"> = {}): SweepJsonResult {
  const counts: RedactionCounts = {};
  let hits = 0;
  const walk = (v: JsonValue): JsonValue => {
    if (typeof v === "string") {
      const r = sweep(v, options);
      mergeCounts(counts, r.counts);
      hits += r.hits;
      return r.text;
    }
    if (Array.isArray(v)) return v.map(walk);
    if (v !== null && typeof v === "object") {
      const out: { [key: string]: JsonValue } = {};
      for (const [k, child] of Object.entries(v)) {
        const key = sweep(k, options);
        mergeCounts(counts, key.counts);
        hits += key.hits;
        out[key.text] = walk(child);
      }
      return out;
    }
    return v;
  };
  return { value: walk(value), counts, hits };
}

// Which seeded canary values survive in `text` (the send aborts when any does).
export function survivingCanaries(text: string, canaries: readonly string[]): string[] {
  return canaries.filter((c) => c.length > 0 && text.includes(c));
}

export function isCryptoDetector(id: DetectorId): boolean {
  return CRYPTO_PACK_DETECTORS.includes(id);
}
