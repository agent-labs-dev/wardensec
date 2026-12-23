// The exception kinds: `suppress` one finding, `accept_class` for every finding of one rule with exactly these facts,
// `pass.extend` to let one more finding through a pass, and `revoke` to end any of them early.
//
// - `suppress`: `target {rule_id, fingerprint, ahash, max_severity, finding_id}`, `reason`, `expires`, `effect`.
//   `quiet.narrow` below CRITICAL, `quiet` at CRITICAL; at most 30 days narrow, 90 at CRITICAL.
// - `accept_class`: `class {rule_id, facts (1..24), max_severity}`, `reason`, `expires`, `effect`. Quiet, at most 90
//   days, its ceiling exactly what it quiets at signing.
// - `pass.extend`: `RefFields` (an `accept_class` or a quieting allowlist `policy.change`), `finding {id, fingerprint,
//   ahash, severity}`, `effect`. The class of a suppression of that finding; raises the pass's ceiling by one.
// - `revoke`: `RefFields` naming a quieting decision. Restraint: ending a quieting decision makes Warden louder.
//
// No rule in `data/never-quiet.json` can be suppressed or accepted. The effect's value hashes are fixed here so the
// console and the kernel compute the same ones: before is the hash of `null` (nothing quiets it yet), after is the hash
// of what the record binds (the target, the class or the finding).
//
// The input is attacker-controlled. Nothing here throws, and no refusal echoes input text. This file imports only
// sibling kernel files.

import { exceptionFloor } from "../classes.js";
import { valueSha256 } from "../policykeys.js";
import type { Json } from "../strictjson.js";
import { instantOf, isObject, isText, type JsonObject, MAX_REASON_CHARS, ownFields, SHA256_HEX } from "./read.js";

// `class_refused`: the rule's floor row allows no class acceptance. `check_required`: a rule with a floor row needs the
// check its target names, since the row's caps are by check. `private_package_unbound`: a private_package exception
// needs the component hash it is bound to.
export const EXCEPTION_REFUSALS = Object.freeze([
  "never_quiet",
  "not_a_pass",
  "not_quieting",
  "class_refused",
  "check_required",
  "private_package_unbound",
] as const);
export type ExceptionRefusal = (typeof EXCEPTION_REFUSALS)[number];

const DAY_MS = 86_400_000;
/** The longest a suppression below CRITICAL runs (floors.json `quiet_narrow.max_days`). */
export const SUPPRESS_NARROW_MAX_MS = 30 * DAY_MS;
/** The longest a suppression at CRITICAL, or a class acceptance, runs. */
export const EXCEPTION_MAX_MS = 90 * DAY_MS;
export const MAX_CLASS_FACTS = 24;

/**
 * The reasons a suppression may carry. The signed body's `reason` stays record text; `reason_code` is the closed word
 * the kernel reads. src/model/suppression.ts SuppressionReason holds this same list (its test).
 */
export const EXCEPTION_REASON_CODES = Object.freeze([
  "documented_exception",
  "false_positive",
  "accepted_risk",
  "compensating_control",
  "not_affected",
  "withdrawn_by_source",
  "private_package",
] as const);
export type ExceptionReasonCode = (typeof EXCEPTION_REASON_CODES)[number];
/** The reason bound to the component's hash: it ends when the hash changes. */
export const PRIVATE_PACKAGE: ExceptionReasonCode = "private_package";

const RULE_ID = /^V-[0-9]{3}[a-z]?$/;
// Finding ids as a basis lists them: our own identifiers, the effect's alphabet, never free text.
const FINDING_ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const CHECK_CODE = /^[A-Z][A-Z0-9_]{0,63}$/;
const FACT_KEY = /^[a-z][a-z0-9_]{0,63}$/;
const FACT_TOKEN = /^[A-Za-z0-9_.:/*+=-]{1,128}$/;
const SEVERITIES: ReadonlySet<string> = new Set(["info", "low", "medium", "high", "critical"]);

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type FactValue = string | number | boolean;

export interface SuppressTarget {
  readonly rule_id: string;
  readonly fingerprint: string;
  readonly ahash: string;
  readonly max_severity: Severity;
  readonly finding_id: string;
  /** The check of the rule the finding is (a rule with a floor row caps its exceptions by check). */
  readonly check?: string;
  /** The component's sha256 a `private_package` exception is bound to. */
  readonly component_sha256?: string;
}

export interface ClassSpec {
  readonly rule_id: string;
  readonly facts: Readonly<Record<string, FactValue>>;
  readonly max_severity: Severity;
}

export interface PassFinding {
  readonly id: string;
  readonly fingerprint: string;
  readonly ahash: string;
  readonly severity: Severity;
}

export interface Suppress {
  readonly target: SuppressTarget;
  readonly reason_code?: ExceptionReasonCode;
  readonly expires_ms: number;
}

export interface AcceptClass {
  readonly class: ClassSpec;
  readonly expires_ms: number;
}

function severity(v: Json | undefined): Severity | null {
  return typeof v === "string" && SEVERITIES.has(v) ? (v as Severity) : null;
}

function isHash(v: Json | undefined): v is string {
  return typeof v === "string" && SHA256_HEX.test(v);
}

function expiresOf(body: JsonObject, createdMs: number): number | null {
  const at = instantOf(body.expires);
  return at !== null && at > createdMs ? at : null;
}

function readTarget(v: Json | undefined): SuppressTarget | null {
  if (
    !isObject(v) ||
    !ownFields(v, ["rule_id", "fingerprint", "ahash", "max_severity", "finding_id"], ["check", "component_sha256"])
  ) {
    return null;
  }
  const sev = severity(v.max_severity);
  if (typeof v.rule_id !== "string" || !RULE_ID.test(v.rule_id) || sev === null) return null;
  if (!isHash(v.fingerprint) || !isHash(v.ahash)) return null;
  if (typeof v.finding_id !== "string" || !FINDING_ID.test(v.finding_id)) return null;
  if (Object.hasOwn(v, "check") && !(typeof v.check === "string" && CHECK_CODE.test(v.check))) return null;
  if (Object.hasOwn(v, "component_sha256") && !isHash(v.component_sha256)) return null;
  return Object.freeze({
    rule_id: v.rule_id,
    fingerprint: v.fingerprint,
    ahash: v.ahash,
    max_severity: sev,
    finding_id: v.finding_id,
    ...(typeof v.check === "string" ? { check: v.check } : {}),
    ...(typeof v.component_sha256 === "string" ? { component_sha256: v.component_sha256 } : {}),
  });
}

function readFacts(v: Json | undefined): Readonly<Record<string, FactValue>> | null {
  if (!isObject(v)) return null;
  const entries = Object.entries(v);
  if (entries.length < 1 || entries.length > MAX_CLASS_FACTS) return null;
  const out: Record<string, FactValue> = {};
  for (const [k, x] of entries) {
    if (!FACT_KEY.test(k)) return null;
    if (typeof x === "boolean" || (typeof x === "number" && Number.isSafeInteger(x))) out[k] = x;
    else if (typeof x === "string" && FACT_TOKEN.test(x)) out[k] = x;
    else return null;
  }
  return Object.freeze(out);
}

function readClass(v: Json | undefined): ClassSpec | null {
  if (!isObject(v) || !ownFields(v, ["rule_id", "facts", "max_severity"])) return null;
  const sev = severity(v.max_severity);
  const facts = readFacts(v.facts);
  if (typeof v.rule_id !== "string" || !RULE_ID.test(v.rule_id) || sev === null || facts === null) return null;
  return Object.freeze({ rule_id: v.rule_id, facts, max_severity: sev });
}

function readPassFinding(v: Json | undefined): PassFinding | null {
  if (!isObject(v) || !ownFields(v, ["id", "fingerprint", "ahash", "severity"])) return null;
  const sev = severity(v.severity);
  if (typeof v.id !== "string" || !FINDING_ID.test(v.id) || sev === null) return null;
  if (!isHash(v.fingerprint) || !isHash(v.ahash)) return null;
  return Object.freeze({ id: v.id, fingerprint: v.fingerprint, ahash: v.ahash, severity: sev });
}

/** A `suppress` body's own fields, or null. The span is the fold's to judge, by the class it computes. */
export function readSuppress(body: JsonObject, createdMs: number): Suppress | null {
  if (!ownFields(body, ["target", "reason", "expires", "effect"], ["read_counter_evidence", "reason_code"]))
    return null;
  if (!isText(body.reason, MAX_REASON_CHARS)) return null;
  // The keeper's tick box on a contested proposal. Present only as `true`; a false or other value is no record.
  if (Object.hasOwn(body, "read_counter_evidence") && body.read_counter_evidence !== true) return null;
  let reason_code: ExceptionReasonCode | undefined;
  if (Object.hasOwn(body, "reason_code")) {
    const code = EXCEPTION_REASON_CODES.find((c) => c === body.reason_code);
    if (code === undefined) return null;
    reason_code = code;
  }
  const target = readTarget(body.target);
  const expires_ms = expiresOf(body, createdMs);
  if (target === null || expires_ms === null) return null;
  return Object.freeze({ target, expires_ms, ...(reason_code === undefined ? {} : { reason_code }) });
}

/** An `accept_class` body's own fields, or null. */
export function readAcceptClass(body: JsonObject, createdMs: number): AcceptClass | null {
  if (!ownFields(body, ["class", "reason", "expires", "effect"])) return null;
  if (!isText(body.reason, MAX_REASON_CHARS)) return null;
  const cls = readClass(body.class);
  const expires_ms = expiresOf(body, createdMs);
  if (cls === null || expires_ms === null) return null;
  return Object.freeze({ class: cls, expires_ms });
}

/** A `pass.extend` body's finding, or null. Its `ref` is the fold's to read. */
export function readPassExtend(body: JsonObject): PassFinding | null {
  if (!ownFields(body, ["ref", "ref_body_c14n", "finding", "effect"])) return null;
  return readPassFinding(body.finding);
}

/** The longest a suppression of this class may run: 30 days narrow, 90 at CRITICAL. */
export function suppressMaxMs(cls: "quiet.narrow" | "quiet"): number {
  return cls === "quiet.narrow" ? SUPPRESS_NARROW_MAX_MS : EXCEPTION_MAX_MS;
}

/**
 * What a rule's floor row (floors.json `exceptions`) says about a signed exception, or null when it is within the
 * floor. A `suppress` of a rule with a row needs the check its target names; it runs at most the row's
 * `suppress_max_s`, or the check's shorter cap, except a `private_package` exception of a capped check, which is bound
 * to the component hash and may run the kernel's own span. A class acceptance runs `accept_class_max_s`, and 0 refuses
 * it. `kernel_max_ms` is the kernel's general cap for the exception.
 */
export function floorRefusal(
  rule_id: string,
  s: Suppress | null,
  expires_ms: number,
  createdMs: number,
): ExceptionRefusal | "expires_too_long" | null {
  const floor = exceptionFloor(rule_id);
  const span = expires_ms - createdMs;
  if (s === null) {
    if (floor === null) return null;
    if (floor.accept_class_max_s === 0) return "class_refused";
    return span > floor.accept_class_max_s * 1000 ? "expires_too_long" : null;
  }
  if (s.reason_code === PRIVATE_PACKAGE && s.target.component_sha256 === undefined) return "private_package_unbound";
  if (floor === null) return null;
  const cap = suppressCapMs(s.target, s.reason_code, quietClassOf(s.target.max_severity));
  if (cap === null) return "check_required";
  return span > cap ? "expires_too_long" : null;
}

function quietClassOf(sev: Severity): "quiet.narrow" | "quiet" {
  return sev === "critical" ? "quiet" : "quiet.narrow";
}

/**
 * The longest a suppression of this target may run, in milliseconds, or null when its rule has a floor row and the
 * target names no check. Below the floor row it is the kernel's own 30 or 90 days. With a row, the row's span, or its
 * check's shorter one, except a `private_package` exception of a check with a short cap, which is bound to the
 * component hash and runs the kernel's span. The console reads this to offer only what the kernel will take.
 */
export function suppressCapMs(
  target: Pick<SuppressTarget, "rule_id" | "check">,
  reason_code: ExceptionReasonCode | undefined,
  cls: "quiet.narrow" | "quiet",
): number | null {
  const base = suppressMaxMs(cls);
  const floor = exceptionFloor(target.rule_id);
  if (floor === null) return base;
  if (target.check === undefined) return null;
  const own = Object.hasOwn(floor.check_max_s, target.check) ? floor.check_max_s[target.check] : undefined;
  // The hash-bound reason lifts only the check's short cap, never the row's general one.
  if (own !== undefined && reason_code === PRIVATE_PACKAGE) return base;
  return Math.min(base, (own ?? floor.suppress_max_s) * 1000);
}

/**
 * Whether a `private_package` suppression still holds for the component now present: it ends when the hash changes.
 * Any other suppression is not bound to a component and holds.
 */
export function boundComponentHolds(
  x: { readonly reason_code?: string; readonly target?: SuppressTarget },
  current: string | null,
): boolean {
  if (x.reason_code !== PRIVATE_PACKAGE) return true;
  const bound = x.target?.component_sha256;
  return bound !== undefined && current !== null && bound === current;
}

/** The value hashes an exception's effect signs: nothing quiets it before; what the record binds after. */
export function exceptionHashes(bound: SuppressTarget | ClassSpec | PassFinding): {
  readonly before_sha256: string;
  readonly after_sha256: string;
} {
  return {
    before_sha256: valueSha256(null),
    after_sha256: valueSha256(bound as unknown as Json),
  };
}
