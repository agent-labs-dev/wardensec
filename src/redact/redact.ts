import type { z } from "zod";
import type { DetectorPack } from "../model/config.js";
import type { DetectorId } from "../model/evidence.js";
import type { JsonValue } from "../model/primitives.js";

// Outbound redaction sweep: every byte bound for the sink, Slack or a log passes through here.

export type DetectorPackId = z.infer<typeof DetectorPack>;
// An authorization header is swept and counted here, and is not a detector class that evidence records.
type SweepClass = DetectorId | "authorization";
export type RedactionCounts = Partial<Record<SweepClass, number>>;

export interface SweepOptions {
  packs?: readonly DetectorPackId[];
  // Detectors whose matches are left in place, counted by nobody.
  keep?: readonly DetectorId[];
  // The name of the field that holds the text, when the text is one value of a document.
  field?: string | undefined;
}

export interface SweepResult {
  text: string;
  counts: RedactionCounts;
  hits: number;
}

const CRYPTO_PACK_DETECTORS: readonly DetectorId[] = ["hex64", "evm_address", "bip39"];

type Judge = (credential: string) => boolean;
// Both judges read the credential itself (the last capture group). The first says whether it is replaced, the second
// whether it is a plain word: a word is replaced and is no hit, so a sentence does not stop a send.
type Detector = readonly [SweepClass, RegExp, string, Judge?, Judge?];

// Basic credentials are base64 of `user:password`. A word after "Basic" in a sentence does not decode to that.
function isBasicPair(token: string): boolean {
  const bare = token.replace(/=+$/, "");
  return bare.length % 4 !== 1 && /^[\x20-\x7e]*:[\x20-\x7e]*$/.test(Buffer.from(bare, "base64").toString("latin1"));
}

// The runs of one kind that a string is read in: a word, an acronym or a number. Random characters change kind every
// second or third character, and names do not.
const runs = (s: string): number => s.match(/[A-Z]*[a-z]+|[A-Z]+|[0-9]+/g)?.length ?? 0;
// The same with an acronym read apart from the word after it (`EKS`, `Node`), as random capitals must be.
const splitRuns = (s: string): number => s.match(/[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+|\+/g)?.length ?? 0;
const NAME = /^(?:[0-9]{0,8}|[A-Za-z][0-9]{1,2}[A-Za-z]|[A-Za-z]+(?:[0-9]{1,2}(?:[A-Z][A-Za-z]*)?)?)$/;
const isName = (part: string): boolean => NAME.test(part) && (part.length <= 9 || runs(part) <= part.length / 4);
const isPath = (s: string): boolean => s.split("/").every((p) => isName(p) || /^(?:[0-9a-z]+|[0-9A-Z]+)$/.test(p));

// An AWS secret key is 40 base64 characters. One that holds a `/` is in parts too short for the entropy check, which
// leaves `/` out so that a path is not read as one token. A path's parts are names, numbers and ids in one case.
function isSlashedKey(token: string): boolean {
  return (
    token.includes("/") &&
    /[a-z][A-Z]/.test(token) &&
    /[0-9]/.test(token) &&
    shannonEntropy(token) > 4.0 &&
    !isPath(token)
  );
}

// A sentence can go on from "Bearer" with a hyphenated name (`authentication-v2`). A token has a part that is no name.
const isBearerToken = (token: string): boolean => !token.split(/[._~+/=-]+/).every(isName);

// What stands after a header's scheme in a sentence or an example: a lower-case word, or a name such as YOUR_TOKEN.
const PLACEHOLDER =
  /^(?:x{8,}|(?:your|my|insert|access|auth|api|bearer|jwt|id|refresh|session)(?:[_-](?:access|auth|api|bearer|jwt|id|refresh|session|secret|token|key|password|credentials?|here))+)[.]*$/i;
const isPlainWord = (token: string): boolean =>
  (/^[a-z]{1,16}[.]*$/.test(token) || PLACEHOLDER.test(token)) && !isBasicPair(token);

// What AWS and its tools write into a role's name beside words: the eight hex digits CloudFormation ends an id with, the
// CDK's long hash, `EC2`, `S3` and a version (`V2`, `WAFv2`).
const withoutIds = (part: string): string =>
  part.replace(/[0-9A-F]{8}$/, "").replace(/[0-9a-f]{16,}|[0-9A-F]{16,}|EC2|S3|[Vv][0-9]/g, "");

// Random text changes kind about every second character, words about every fifth. `spare` is what a short name full of
// acronyms (`FSxEFS`, `RDSMySQL8`) needs on top. A part in one case is a word, a date or an id, and is not counted.
function isRandom(parts: readonly string[], charactersPerRun: number, spare: number): boolean {
  const mixed = parts.filter((part) => !/^(?:[0-9a-z]*|[0-9A-Z]*)$/.test(part));
  const length = mixed.reduce((sum, part) => sum + part.length, 0);
  return mixed.reduce((sum, part) => sum + splitRuns(part), 0) > length / charactersPerRun + spare;
}

// A role's name, without the twelve or thirteen random characters CloudFormation ends it with. No long part of it is
// random, and its parts together are not, so a secret does not pass by holding a `-`.
function isRoleName(name: string): boolean {
  const parts = name
    .replace(/-[A-Za-z0-9]{12,13}$/, "")
    .split(/[_=-]/)
    .map(withoutIds);
  return !isRandom(parts, 4, 7) && !parts.some((part) => part.length >= 14 && isRandom([part], 5, 3.5));
}

// A secret pasted into a role's path: a 40-character key, whole or in parts, or a random segment that is no name.
function isKeyInRole(token: string): boolean {
  if (token.includes("/")) return isRandom((token.match(/[^/]+/g) ?? []).map(withoutIds), 5, 2.5);
  return (token.length >= 40 || isHighEntropy(token)) && !isRoleName(token);
}

// A role's ARN is an address. The detectors that go by length and mixture alone leave its path and name as they are,
// except a key in them. `,` and `=` end the ARN here: they also join it to a next field. A mask does not end it, so the
// name after a masked key is still read as a name.
const ROLE_ARN = /arn:aws[a-z-]*:iam::[0-9]{12}:role\/[\w+.@/-]*(?:\[REDACTED:\w+\][\w+.@/-]*)*/g;
function inRoleArn(text: string): (end: number) => boolean {
  const arns = [...text.matchAll(ROLE_ARN)].map((m) => [m.index, m.index + m[0].length] as const);
  let next = 0;
  // Asked in the order of the text.
  return (end) => {
    while ((arns[next]?.[1] ?? end) < end) next++;
    return end > (arns[next]?.[0] ?? end);
  };
}

// Every place in a role's path where 40 characters of a key can stand: from the start of a word, or from the label
// "secret", to the end of a segment.
const KEY_PLACE = /(?<=[^A-Za-z0-9+]|secret(?!s?[^A-Za-z0-9+]))(?=([A-Za-z0-9/+]{40})(?:\/|\.(?!\w)|$))/gi;
const COMMON_SEGMENT =
  /^(?:apps?|api|dev|prod|production|roles?|test|stage|staging|teams?|services?|secrets?|platform)$/;
const PLAIN_SEGMENT = /^(?:(?:[a-z]{3,}|(?:[A-Z][a-z]{2,})+|[A-Z]{3,})[0-9]{0,2}|[0-9]{2}|[0-9]{4})$/;
const LOOSE_SEGMENT = /^(?:[a-z]*(?:[A-Z][a-z]+)*|[A-Z]+)[0-9]*$/;

// Two places that overlap hold one key and some of the path beside it. The left one is the path's when what it adds is
// plain and what it lacks is not. Where both could be path, both are masked: a path segment lost costs less than the
// start of a key shown.
function isPathBeforeKey(added: string, lacking: string): boolean {
  const segments = added.split("/");
  if (segments.every((s) => COMMON_SEGMENT.test(s))) return true;
  return segments.every((s) => PLAIN_SEGMENT.test(s)) && !lacking.split("/").every((s) => LOOSE_SEGMENT.test(s));
}

// Read from the last place to the first, so that each is held against the one place to its right.
function maskKeysInRoles(text: string, hit: () => void): string {
  return text.replace(ROLE_ARN, (arn) => {
    const masks: { start: number; end: number }[] = [];
    const path = arn.indexOf("/");
    const taken = new Set<number>();
    let right = arn.length;
    for (const place of [...arn.matchAll(KEY_PLACE)].reverse()) {
      const [start, end] = [place.index, place.index + 40];
      if (start <= path || !isKeyInRole(place[1] ?? "")) continue;
      const mask = masks.at(-1);
      if (mask === undefined || end <= right) masks.push({ start, end });
      else if (taken.has(end + 1)) {
        // Two keys side by side: a place between them held the end of one and the start of the next.
        mask.start = end + 1;
        masks.push({ start, end });
      } else if (isPathBeforeKey(arn.slice(start, right - 1), arn.slice(end + 1, right + 40))) continue;
      else mask.start = start;
      taken.add(start);
      right = start;
    }
    let [out, from] = ["", 0];
    for (const { start, end } of masks.reverse()) {
      hit();
      out += `${arn.slice(from, start)}[REDACTED:aws_secret_key]`;
      from = end;
    }
    return out + arn.slice(from);
  });
}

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

const CREDENTIAL = String.raw`(?:Bearer|Basic)\s{1,8})([A-Za-z0-9._~+/=-]{8,})`;
// In an authorization header whatever follows the scheme is the credential.
const HEADER: Detector = [
  "authorization",
  new RegExp(String.raw`(authorization["'\\]{0,4}\s{0,8}[:=]\s{0,8}\[?\s{0,8}["'\\]{0,4}${CREDENTIAL}`, "gi"),
  "$1[REDACTED:authorization]",
  undefined,
  isPlainWord,
];
// The same header in a JSON document, where the name is the field's and the value stands alone.
const HEADER_FIELD = /authorization["'\\]{0,4}\s{0,8}$/i;
const HEADER_VALUE: Detector = [
  "authorization",
  new RegExp(String.raw`^(\s{0,8}["'\\]{0,4}${CREDENTIAL}`, "gi"),
  "$1[REDACTED:authorization]",
  undefined,
  isPlainWord,
];

// Detectors with a fixed shape. `$1` keeps the context that made the match (the word "secret", the URL scheme).
// `_` joins names, so it does not hide a prefix that follows it (`tok_ghp_...`): only a letter or a digit does.
const SHAPED: readonly Detector[] = [
  ["aws_access_key_id", /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g, "[REDACTED:aws_access_key_id]"],
  [
    "aws_secret_key",
    /((?<!\[REDACTED:aws_)secret[^\n]{0,24}?)([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])/gi,
    "$1[REDACTED:aws_secret_key]",
  ],
  [
    "aws_secret_key",
    /(?<![A-Za-z0-9/+_.:%-])([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=_:%-]|\.[A-Za-z0-9])/g,
    "[REDACTED:aws_secret_key]",
    isSlashedKey,
  ],
  // The key beside its id (`AKIA...:key`). The id is masked by now unless the caller keeps it.
  [
    "aws_secret_key",
    /((?:(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}|\[REDACTED:aws_access_key_id\]):)([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])/g,
    "$1[REDACTED:aws_secret_key]",
  ],
  // `-` and `_` join a token to what stands before it, so a token can start inside a run of its own characters. The
  // pattern starts only where the run does and first proves that two more segments follow, so a long run is read a
  // fixed number of times. `$1` is what stood before the token in the run.
  [
    "jwt",
    /(?<![\w-])(?=[\w-]+\.[\w-]{8,}\.[\w-]{8})([\w-]*?)(?<![A-Za-z0-9])eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}/g,
    "$1[REDACTED:jwt]",
  ],
  // CERTIFICATE armour included: redaction is about length and leakage, not about classification, and no detector
  // names a certificate separately.
  ["pem", /-----BEGIN [A-Z0-9 ]+-----[\s\S]*?(?:-----END [A-Z0-9 ]+-----|$)/g, "[REDACTED:pem]"],
  // The Slack shapes stay though the console stages no Slack token: they keep a token or a webhook address that an
  // attacker or a workload put in a field out of logs and evidence, whatever channels exist.
  ["slack_token", /(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{8,}/g, "[REDACTED:slack_token]"],
  ["slack_token", /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g, "[REDACTED:slack_token]"],
  [
    "github_token",
    /(?<![A-Za-z0-9])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})/g,
    "[REDACTED:github_token]",
  ],
  ["sk_prefix_key", /(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{12,}/g, "[REDACTED:sk_prefix_key]"],
  // The underscore spelling (`sk_live_...`) is also how a sort key or a column is named, so it needs one long part with
  // a digit in it.
  [
    "sk_prefix_key",
    /(?<![A-Za-z0-9])sk_(?:[A-Za-z0-9]{1,24}_){0,3}(?=[A-Za-z]*[0-9])[A-Za-z0-9]{16,}[A-Za-z0-9_-]*/g,
    "[REDACTED:sk_prefix_key]",
  ],
  ["google_api_key", /(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{35}/g, "[REDACTED:google_api_key]"],
  [
    "presigned_url",
    /([?&](?:X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token|AWSAccessKeyId|Signature)=)[^&\s"']+/gi,
    "$1[REDACTED:presigned_url]",
  ],
  ["url_userinfo", /(:\/\/)[^\s/:@]+:[^\s/@]+@/g, "$1[REDACTED:url_userinfo]@"],
  HEADER,
  // Without the header's name, "Bearer" and "Basic" are also plain words: the token must look like one.
  [
    "authorization",
    /\b(Bearer\s{1,8})(?=[A-Za-z._~+/=-]*[0-9])([A-Za-z0-9._~+/=-]{16,})/gi,
    "$1[REDACTED:authorization]",
    isBearerToken,
  ],
  ["authorization", /\b(Basic\s{1,8})([A-Za-z0-9+/_-]{8,}={0,2})/gi, "$1[REDACTED:authorization]", isBasicPair],
  // `-`, `.` and `%` are word boundaries inside an address's own first part. Like the JWT pattern, this one starts only
  // where a whole run of those characters does, so a long run with no address in it is read once.
  ["email", /(?<![\w.%+-])[\w.%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b/g, "[REDACTED:email]"],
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

// The header's value takes the header's place in the order, so a field and a line of text are masked alike.
const FIELD_SHAPED = SHAPED.flatMap((d) => (d === HEADER ? [HEADER_VALUE, d] : [d]));

function detectorsFor(packs: readonly DetectorPackId[], field = ""): readonly Detector[] {
  const shaped = HEADER_FIELD.test(field) ? FIELD_SHAPED : SHAPED;
  return packs.includes("crypto") ? [...shaped, ...CRYPTO] : shaped;
}

export function sweep(text: string, options: SweepOptions = {}): SweepResult {
  const packs = options.packs ?? ["core"];
  const keep = options.keep ?? [];
  const counts: RedactionCounts = {};
  let hits = 0;
  const bump = (id: SweepClass) => {
    counts[id] = (counts[id] ?? 0) + 1;
    hits++;
  };
  // First: the detector that goes by the word "secret" alone would take a key's end and the path after it.
  let out = keep.includes("aws_secret_key") ? text : maskKeysInRoles(text, () => bump("aws_secret_key"));
  for (const [id, re, replacement, accept, word] of detectorsFor(packs, options.field)) {
    if (id !== "authorization" && keep.includes(id)) continue;
    const inArn = id === "aws_secret_key" ? inRoleArn(out) : undefined;
    out = out.replace(re, (...args: unknown[]) => {
      const groups = args.slice(1, -2) as string[];
      const [match, credential, at] = [args[0] as string, groups.at(-1) ?? "", args.at(-2) as number];
      if (accept?.(credential) === false) return match;
      if (inArn?.(at + match.length)) {
        // The 40 characters can be the end of a longer segment. The whole segment is judged, and masked.
        const label = groups.length > 1 ? (groups[0] ?? "") : "";
        const cut = /[A-Za-z0-9+]*$/.exec(label)?.[0] ?? "";
        if (!isKeyInRole(cut + credential)) return match;
        if (!/secret/i.test(cut)) groups[0] = label.slice(0, label.length - cut.length);
      }
      if (word?.(credential) !== true) bump(id);
      return replacement.replace(/\$(\d)/g, (_, n: string) => groups[Number(n) - 1] ?? "");
    });
  }
  if (!keep.includes("high_entropy")) {
    const inArn = inRoleArn(out);
    out = out.replace(HIGH_ENTROPY_TOKEN, (tok, at: number) => {
      if (!isHighEntropy(tok) || (inArn(at + tok.length) && !isKeyInRole(tok))) return tok;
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
  for (const [k, v] of Object.entries(from) as [SweepClass, number][]) into[k] = (into[k] ?? 0) + v;
}

// Sweeps every string in a JSON document (keys included: an attacker-named key is still a string).
export function sweepJson(value: JsonValue, options: Pick<SweepOptions, "packs"> = {}): SweepJsonResult {
  const counts: RedactionCounts = {};
  let hits = 0;
  const walk = (v: JsonValue, field?: string): JsonValue => {
    if (typeof v === "string") {
      const r = sweep(v, { ...options, field });
      mergeCounts(counts, r.counts);
      hits += r.hits;
      return r.text;
    }
    if (Array.isArray(v)) return v.map((x) => walk(x, field));
    if (v !== null && typeof v === "object") {
      const out: { [key: string]: JsonValue } = {};
      for (const [k, child] of Object.entries(v)) {
        const key = sweep(k, options);
        mergeCounts(counts, key.counts);
        hits += key.hits;
        out[key.text] = walk(child, k);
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
