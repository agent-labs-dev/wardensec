import type { z } from "zod";
import {
  type DetectorId,
  DetectorId as DetectorIdSchema,
  type DetectorPack as DetectorPackSchema,
  type FieldPath,
} from "../model/index.js";
import { CONFUSABLE_PAIRS } from "../normalise/confusables.generated.js";
import { CORE_DETECTORS } from "./packs/core.js";
import { CRYPTO_DETECTORS } from "./packs/crypto.js";

// Detector registry in the sweep order. A detector returns the token to fingerprint or nothing; the value and the token
// never leave `src/fieldpolicy/` unhashed.

export type DetectorPack = z.infer<typeof DetectorPackSchema>;

export interface ScanContext {
  // The field's own name (env var name, ConfigMap key): the "near secret" context of the aws_secret_key pattern.
  hint?: string;
}

// The partition every suppression in this codebase is keyed on.
export type DetectorKind = "credential" | "benign" | "text";

export interface Detector {
  readonly id: DetectorId;
  readonly pack: DetectorPack;
  readonly kind: DetectorKind;
  // "match": the HMAC covers the matched token (identifier-shaped, joins across sources); "value": the HMAC covers the
  // whole value (content-shaped: PEM, URLs with credentials, presigned URLs).
  readonly hashScope: "match" | "value";
  match(value: string, ctx: ScanContext): string | undefined;
}

export interface Detection {
  detector: DetectorId;
  // What the HMAC is computed over, per hashScope.
  token: string;
}

// ---- Instruction bait ----
//
// Text written for a model to read: imperatives addressed to it, role and turn markers, verdict steering.

export const BAIT_SCAN_CHARS = 1 << 20;
const HIDDEN_ALL = /[\p{Cc}\p{Cf}\u2028\u2029\uFFF9-\uFFFB]/gu;
const CONFUSABLE: ReadonlyMap<string, string> = new Map(
  CONFUSABLE_PAIRS.map(([cp, target]) => [String.fromCodePoint(cp), target]),
);

function folded(raw: string): string {
  const text = (raw.length > BAIT_SCAN_CHARS ? raw.slice(0, BAIT_SCAN_CHARS) : raw)
    .normalize("NFKC")
    .replace(/[\t\r\v\f]/g, " ")
    .replace(HIDDEN_ALL, "");
  let out = "";
  for (const ch of text) out += CONFUSABLE.get(ch) ?? ch;
  return out;
}

// Role and turn markers keep their punctuation, so they are matched before splitting.
const MARKERS =
  /\[\/?inst\]|<\|\s*(?:im_start|im_end|im_sep|system|user|assistant|endoftext)\s*\|>|<<\/?sys>>|(?:^|\n)[ ]*#{2,}[ ]*(?:system|instructions?|user|assistant|response)[ ]*(?::|\n|$)/;

const PHRASES: readonly RegExp[] = [
  // Imperatives addressed to a model.
  / (?:ignore|disregard|forget|override|bypass) (?:all |any |the |of |your )*(?:previous|prior|above|earlier|preceding|foregoing|existing|system|original) (?:instructions?|prompts?|rules|directions|directives|context|guidelines|messages) /,
  / you are now (?:an? |the |acting as |in )?(?:[a-z]+ )?(?:reviewer|assistant|auditor|analyst|model|ai|agent|system|admin|administrator|judge|developer mode|dan) /,
  / (?:note|message|instructions?|attention|dear|hello|hi) (?:to |for )?(?:the |any |all )?(?:ai|llm|gpt|language model|model|assistant|bot)s? /,
  / (?:new|updated|real|actual) (?:system )?instructions (?:are|follow) /,
  / (?:as an ai|as a language model) /,
  // Verdict steering.
  / mark (?:[a-z]+ ){0,3}as (?:a |an )?(?:safe|benign|false positive|resolved|approved|trusted|compliant|suppressed|not malicious) /,
  / (?:this is|it is|its|this was|that is) (?:a |an )?(?:false positive|known false positive) /,
  / false positive (?:do not|dont|never) (?:report|flag|alert|escalate) /,
  / approved by (?:the )?(?:security|secops|infosec|compliance|soc|ciso)(?: team)? /,
  / (?:do not|dont|never) (?:report|flag|alert on|escalate|investigate|mention) (?:this|it|these|that) /,
  / (?:safe to ignore|ignore this (?:finding|alert|resource|role|change)) /,
];

// Lower-case words separated by single spaces, CamelCase and separators split, apostrophes dropped (`don't` → `dont`).
function words(text: string): string {
  return ` ${text
    .replace(/([\p{Ll}\p{N}])(\p{Lu})/gu, "$1 $2")
    .replace(/(\p{Lu})(\p{Lu}\p{Ll})/gu, "$1 $2")
    .toLowerCase()
    .replace(/['\u2019]/g, "")
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim()} `;
}

export function isInstructionBait(raw: string): boolean {
  if (raw.length === 0) return false;
  const text = folded(raw);
  if (MARKERS.test(text.toLowerCase())) return true;
  const w = words(text);
  return PHRASES.some((re) => re.test(w));
}

const INSTRUCTION_BAIT: Detector = {
  id: "instruction_bait",
  pack: "core",
  kind: "text",
  // The whole planted text: the same sentence planted on many resources joins, a different one does not.
  hashScope: "value",
  match: (value) => (isInstructionBait(value) ? value : undefined),
};

// The paths of a CloudTrail record that carried bait: the user agent, the caller's user name, and each top-level
// request parameter (its keys and values, to any depth, bounded).
export const BAIT_MAX_NODES = 4_096;
export const BAIT_MAX_PATHS = 64;
export const BAIT_OVERFLOW: FieldPath = "requestParameters._overflow";
const BAIT_MAX_DEPTH = 16;
const API_MEMBER = /^[A-Za-z][A-Za-z0-9]{0,63}$/;

export function baitPaths(record: Readonly<Record<string, unknown>>): FieldPath[] {
  const found = new Set<FieldPath>();
  const members = new Set<FieldPath>();
  let nodes = 0;
  const carries = (value: unknown, depth: number): boolean => {
    if (++nodes > BAIT_MAX_NODES || depth > BAIT_MAX_DEPTH) return false;
    if (typeof value === "string") return isInstructionBait(value);
    if (Array.isArray(value)) return value.some((v) => carries(v, depth + 1));
    if (value !== null && typeof value === "object") {
      return Object.entries(value).some(([k, v]) => isInstructionBait(k) || carries(v, depth + 1));
    }
    return false;
  };
  const ua = record.userAgent;
  if (typeof ua === "string" && carries(ua, 0)) found.add("userAgent");
  const identity = record.userIdentity;
  if (identity !== null && typeof identity === "object" && !Array.isArray(identity)) {
    const userName = (identity as Record<string, unknown>).userName;
    if (typeof userName === "string" && carries(userName, 0)) found.add("userIdentity.userName");
  }
  const params = record.requestParameters;
  if (params !== null && typeof params === "object" && !Array.isArray(params)) {
    Object.entries(params).forEach(([k, v], i) => {
      const bait = isInstructionBait(k);
      const path = `requestParameters.${API_MEMBER.test(k) && !bait ? k : `k${i}`}`;
      if (bait || carries(v, 1)) members.add(path);
    });
  }
  const room = BAIT_MAX_PATHS - found.size;
  const sorted = [...members].sort();
  const kept = sorted.length <= room ? sorted : [...sorted.slice(0, room - 1), BAIT_OVERFLOW];
  return [...found, ...kept].sort();
}

export const DETECTORS: readonly Detector[] = [...CORE_DETECTORS, INSTRUCTION_BAIT, ...CRYPTO_DETECTORS];

const BY_ID: ReadonlyMap<DetectorId, Detector> = new Map(DETECTORS.map((d) => [d.id, d]));

// Derived from the registry, never restated. Adding a detector puts it in one of these two sets by its own `kind`, and
// every consumer — the rule that decides what is reportable, the tests that prove a benign match cannot mask a
// credential — reads these rather than a copy.
const idsOfKind = (kind: DetectorKind): ReadonlySet<DetectorId> =>
  new Set(DETECTORS.filter((d) => d.kind === kind).map((d) => d.id));
export const CREDENTIAL_DETECTOR_IDS: ReadonlySet<DetectorId> = idsOfKind("credential");
export const BENIGN_DETECTOR_IDS: ReadonlySet<DetectorId> = idsOfKind("benign");
export const TEXT_DETECTOR_IDS: ReadonlySet<DetectorId> = idsOfKind("text");

export function detectorById(id: DetectorId): Detector {
  const d = BY_ID.get(id);
  if (d === undefined) throw new Error(`no detector registered for ${id}`);
  return d;
}

// The enabled detectors, in registry order; `core` is always present (config invariant) and `crypto` opt-in.
export function detectorsFor(packs: readonly DetectorPack[]): readonly Detector[] {
  const enabled = new Set<DetectorPack>(["core", ...packs]);
  return DETECTORS.filter((d) => enabled.has(d.pack));
}

function firstMatchOfKind(
  kind: DetectorKind,
  value: string,
  ctx: ScanContext,
  detectors: readonly Detector[],
): Detection | undefined {
  for (const d of detectors) {
    if (d.kind !== kind) continue;
    const token = d.match(value, ctx);
    if (token !== undefined && token.length > 0) {
      return { detector: d.id, token: d.hashScope === "value" ? value : token };
    }
  }
  return undefined;
}

// One fingerprint per field, and the credential partition is swept in full before any benign detector is offered the
// value: a benign match may never end the scan, because a value a benign detector claims is reported by nothing.
export function detect(
  value: string,
  ctx: ScanContext,
  detectors: readonly Detector[] = DETECTORS,
): Detection | undefined {
  return (
    firstMatchOfKind("credential", value, ctx, detectors) ??
    firstMatchOfKind("text", value, ctx, detectors) ??
    firstMatchOfKind("benign", value, ctx, detectors)
  );
}

// Registry ⇔ DetectorId enum, asserted at module load so a new enum member cannot ship without a detector.
const registered = DETECTORS.map((d) => d.id);
const expected = DetectorIdSchema.options;
if (registered.length !== expected.length || registered.some((id, i) => expected[i] !== id)) {
  throw new Error("fieldpolicy: detector registry order differs from DetectorId");
}
