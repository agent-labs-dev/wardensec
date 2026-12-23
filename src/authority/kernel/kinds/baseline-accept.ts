// The `baseline.accept` kind: a keeper teaches Warden that one value of one behaviour dimension is normal for one
// principal, for 400 days. It is quiet. It lifts the learning exclusion for exactly that principal, dimension and
// value: an event the run kept from the baseline (cited by a HIGH finding, of an accused credential, touching an Ember)
// then teaches that one counter, and nothing else. Suppression, class acceptance, resolution and window closure release
// nothing.
//
// Body: `{principal_h, dimension, value, cites, reason}`. `principal_h` is the principal's keyed hash as the findings
// show it (never an ARN), `value` the dimension's own closed token, `cites` the finding ids that showed the value.
//
// The input is attacker-controlled. Nothing here throws, and no refusal echoes input text. This file imports only
// sibling kernel files.

import { isText, type JsonObject, MAX_REASON_CHARS, ownFields, REGION } from "./read.js";

/** How long a release teaches: the signer says "for 400 days". */
export const BASELINE_ACCEPT_MS = 400 * 86_400_000;
export const MAX_ACCEPT_CITES = 16;

// The dimensions and their values, as the scanner's learned counters key them (model/aggregates.ts). Repeated here
// because the kernel imports nothing outside itself; a differential test pins the two lists together.
export const ACCEPT_DIMENSIONS = Object.freeze([
  "region",
  "network",
  "api_family",
  "ua_class",
  "hour",
  "tier",
] as const);
export type AcceptDimension = (typeof ACCEPT_DIMENSIONS)[number];
export const ACCEPT_UA_CLASSES = Object.freeze([
  "aws_cli",
  "aws_sdk_js",
  "aws_sdk_python",
  "aws_sdk_rust",
  "aws_sdk_go",
  "console",
  "terraform",
  "gitops",
  "python_requests",
  "other",
] as const);
export const ACCEPT_TIERS = Object.freeze(["admin", "privesc", "data", "funds"] as const);
const VERB_CLASSES = "(read|write|delete|assume|mint|admin)";

const KEYED = /^[0-9a-f]{32}$/;
// A finding id as the board shows it (model/finding.ts): `f/` and ten base58 characters.
const FINDING_ID = /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/;
const VALUE: Readonly<Record<AcceptDimension, RegExp>> = Object.freeze({
  region: REGION,
  network: KEYED,
  api_family: new RegExp(`^[a-z0-9][a-z0-9.-]{0,63}:${VERB_CLASSES}$`),
  ua_class: new RegExp(`^(${ACCEPT_UA_CLASSES.join("|")})$`),
  hour: /^(0[0-9]{2}|1[0-5][0-9]|16[0-7])$/,
  tier: new RegExp(`^(${ACCEPT_TIERS.join("|")})$`),
});

export interface BaselineAccept {
  readonly principal_h: string;
  readonly dimension: AcceptDimension;
  readonly value: string;
  readonly cites: readonly string[];
  readonly reason: string;
  /** The header's `created` plus 400 days. */
  readonly expires_ms: number;
}

function isDimension(v: unknown): v is AcceptDimension {
  return typeof v === "string" && (ACCEPT_DIMENSIONS as readonly string[]).includes(v);
}

/** A `baseline.accept` body's own fields, or null. `createdMs` is the header's `created`. */
export function readBaselineAccept(body: JsonObject, createdMs: number): BaselineAccept | null {
  if (!ownFields(body, ["principal_h", "dimension", "value", "cites", "reason"])) return null;
  const { principal_h, dimension, value, cites, reason } = body;
  if (typeof principal_h !== "string" || !KEYED.test(principal_h)) return null;
  if (!isDimension(dimension) || typeof value !== "string" || !VALUE[dimension].test(value)) return null;
  if (!isText(reason, MAX_REASON_CHARS)) return null;
  if (!Array.isArray(cites) || cites.length < 1 || cites.length > MAX_ACCEPT_CITES) return null;
  const ids: string[] = [];
  for (const c of cites) {
    if (typeof c !== "string" || !FINDING_ID.test(c) || ids.includes(c)) return null;
    ids.push(c);
  }
  return Object.freeze({
    principal_h,
    dimension,
    value,
    cites: Object.freeze(ids),
    reason,
    expires_ms: createdMs + BASELINE_ACCEPT_MS,
  });
}

/** Whether a release teaches at `nowMs`. */
export function acceptInForce(a: BaselineAccept, nowMs: number): boolean {
  return nowMs < a.expires_ms;
}
