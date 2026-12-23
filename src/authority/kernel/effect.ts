// The effect, signed, and the ceilings.
//
// Every `policy.change`, `suppress`, `accept_class` and `pass.extend` body carries an `effect`: the class the signer
// believed the record takes, the hashes of the value before and after, and, for a quieting record, the run the keeper
// looked at, the findings it quieted there and how many it may quiet in any run. The kernel recomputes the class and
// the hashes and refuses a mismatch (`wrong_class`, `wrong_effect`), so what a keeper signed is what applies.
//
// Ceilings:
// - `suppress`: exactly 1.
// - `accept_class`: exactly `quiets_total`. A class acceptance never quiets a finding the keepers did not see; a new
//   finding that matches stays loud and drafts a `pass.extend` for that one finding.
// - a quieting `policy.change` on an allowlist or asset row: `quiets_total <= ceiling <= 2 * quiets_total + 2`.
// - `pass.extend`: exactly 1; it raises its pass's ceiling by one from its own position (`passCeiling`).
// Any other record carries no ceiling. `applyQuiet` (src/policy/effective.ts) holds each decision to its ceiling per
// run.
//
// Every refusal is a word from EFFECT_REFUSALS; nothing here echoes input text.
//
// This file imports only sibling kernel files.

import { AUTHORITY_CLASSES, type AuthorityClass } from "./body.js";
import { FLOORS } from "./classes.js";

export const EFFECT_KINDS = Object.freeze(["policy.change", "suppress", "accept_class", "pass.extend"] as const);
export type EffectKind = (typeof EFFECT_KINDS)[number];

/** The most finding ids a basis lists. */
export const MAX_QUIETS = 100;

export interface Effect {
  readonly class: AuthorityClass;
  readonly before_sha256: string;
  readonly after_sha256: string;
  readonly basis?: { readonly run_id: string; readonly report_hash: string };
  readonly quiets?: readonly string[];
  readonly quiets_total?: number;
  readonly ceiling?: number;
}

export const EFFECT_REFUSALS = Object.freeze([
  "bad_effect",
  "wrong_class",
  "wrong_effect",
  "basis_required",
  "ceiling_required",
  "ceiling_refused",
  "bad_ceiling",
] as const);
export type EffectRefusal = (typeof EFFECT_REFUSALS)[number];

export type ReadEffectResult =
  | { readonly ok: true; readonly effect: Effect }
  | { readonly ok: false; readonly reason: "bad_effect" };

const SHA256_HEX = /^[0-9a-f]{64}$/;
// Run and finding ids are our own identifiers: a closed alphabet, never free text.
const ID = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const EFFECT_FIELDS: ReadonlySet<string> = new Set([
  "class",
  "before_sha256",
  "after_sha256",
  "basis",
  "quiets",
  "quiets_total",
  "ceiling",
]);

function isPlainObject(v: unknown): v is Readonly<Record<string, unknown>> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function count(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

/** Reads a body's `effect` strictly. Its consistency with the record is `checkEffect`'s. */
export function readEffect(raw: unknown): ReadEffectResult {
  const bad = { ok: false, reason: "bad_effect" } as const;
  if (!isPlainObject(raw) || Object.keys(raw).some((k) => !EFFECT_FIELDS.has(k))) return bad;
  const { class: c, before_sha256: b, after_sha256: a, basis, quiets, quiets_total: total, ceiling } = raw;
  if (typeof c !== "string" || !(AUTHORITY_CLASSES as readonly string[]).includes(c)) return bad;
  if (typeof b !== "string" || !SHA256_HEX.test(b) || typeof a !== "string" || !SHA256_HEX.test(a)) return bad;
  if (basis !== undefined) {
    if (!isPlainObject(basis) || Object.keys(basis).length !== 2) return bad;
    if (typeof basis.run_id !== "string" || !ID.test(basis.run_id)) return bad;
    if (typeof basis.report_hash !== "string" || !SHA256_HEX.test(basis.report_hash)) return bad;
  }
  if (quiets !== undefined) {
    if (!Array.isArray(quiets) || quiets.length > MAX_QUIETS) return bad;
    if (!quiets.every((q) => typeof q === "string" && ID.test(q)) || new Set(quiets).size !== quiets.length) return bad;
    if (basis === undefined || !count(total) || quiets.length > total) return bad;
  }
  if (total !== undefined && (!count(total) || basis === undefined)) return bad;
  if (ceiling !== undefined && (!count(ceiling) || ceiling < 1 || total === undefined)) return bad;
  return { ok: true, effect: Object.freeze({ ...raw }) as unknown as Effect };
}

/** What the kernel computed for the record the effect is signed into. */
export interface ComputedEffect {
  readonly kind: EffectKind;
  readonly class: AuthorityClass;
  readonly before_sha256: string;
  readonly after_sha256: string;
  /** `policy.change`: its row carries a ceiling (an allowlist or asset row). */
  readonly ceilinged?: boolean;
}

function isQuieting(cls: AuthorityClass): boolean {
  return cls === "quiet" || cls === "quiet.narrow";
}

/** The ceiling a record must carry, as an inclusive range, or null when it carries none. */
export function ceilingRange(
  kind: EffectKind,
  cls: AuthorityClass,
  quietsTotal: number,
  ceilinged = false,
): readonly [number, number] | null {
  switch (kind) {
    case "suppress":
      return [FLOORS.quiet_narrow.ceiling, FLOORS.quiet_narrow.ceiling];
    case "pass.extend":
      return [1, 1];
    case "accept_class":
      return [quietsTotal, quietsTotal];
    case "policy.change":
      return ceilinged && isQuieting(cls) ? [quietsTotal, 2 * quietsTotal + 2] : null;
  }
}

/** The first way the signed effect disagrees with what the kernel computed, or null when it agrees. */
export function checkEffect(signed: Effect, computed: ComputedEffect): EffectRefusal | null {
  if (signed.class !== computed.class) return "wrong_class";
  if (signed.before_sha256 !== computed.before_sha256 || signed.after_sha256 !== computed.after_sha256) {
    return "wrong_effect";
  }
  if (isQuieting(computed.class) && signed.basis === undefined) return "basis_required";
  const total = signed.quiets_total;
  const range = ceilingRange(computed.kind, computed.class, total ?? 0, computed.ceilinged === true);
  if (range === null) return signed.ceiling === undefined ? null : "ceiling_refused";
  if (signed.ceiling === undefined || total === undefined) return "ceiling_required";
  // A pass.extend quiets exactly the one finding it names.
  if (computed.kind === "pass.extend" && total !== 1) return "bad_ceiling";
  return signed.ceiling >= range[0] && signed.ceiling <= range[1] ? null : "bad_ceiling";
}

// ---------------------------------------------------------------------------------------------------------------
// pass.extend

/** A `suppress` or `pass.extend` of a finding below CRITICAL is `quiet.narrow`; at CRITICAL it is `quiet`. */
export function quietClassFor(severity: unknown): "quiet.narrow" | "quiet" | null {
  switch (severity) {
    case "info":
    case "low":
    case "medium":
    case "high":
      return "quiet.narrow";
    case "critical":
      return FLOORS.quiet_narrow.below_severity === "CRITICAL" ? "quiet" : null;
    default:
      return null;
  }
}

/** What a `pass.extend` may point at: an `accept_class`, or a quieting `policy.change` on a ceilinged row. */
export function passExtendTargetOk(target: {
  readonly kind: string;
  readonly class: AuthorityClass;
  readonly ceilinged?: boolean;
}): boolean {
  if (target.kind === "accept_class") return true;
  return target.kind === "policy.change" && target.ceilinged === true && isQuieting(target.class);
}

/**
 * A pass's ceiling at a fold position: its signed ceiling, plus one for each active `pass.extend` of it whose
 * position is after the pass's and at or before `position`. Each extension raises it "from this position" on.
 */
export function passCeiling(
  signed: number,
  passPosition: number,
  extensionPositions: readonly number[],
  position: number,
): number {
  let c = signed;
  for (const p of extensionPositions) if (p > passPosition && p <= position) c += 1;
  return c;
}

// ---------------------------------------------------------------------------------------------------------------
// applyQuiet: each quiet decision held to its ceiling per run

/** One active quiet decision: its record's position, its signed ceiling and the finding ids of its basis. */
export interface QuietDecisionRef {
  readonly seq: number;
  /**
   * What tells this decision apart when several share a position (every change a genesis carried is at 0): the key
   * `attribution` is read by. Absent, the position is the identity.
   */
  readonly id?: string;
  readonly ceiling: number;
  /** Basis finding ids, without the `f/` prefix. */
  readonly quiets: readonly string[];
}

export interface QuietJudgement {
  readonly seq: number;
  /** The decision's identity, when it was given one. */
  readonly id?: string;
  readonly ceiling: number;
  /** The findings this decision quiets in this run, sorted: which entry quieted which finding. */
  readonly quieted: readonly string[];
  /** It would quiet more than its ceiling: held for this run, so its findings stay loud (DECISION_BLAST_EXCEEDED). */
  readonly held: boolean;
  /** What it quiets that its basis did not list ("Newly quieted", PASS_GREW). Empty when held. */
  readonly newly: readonly string[];
}

/** A finding id as a basis lists it: the effect's id alphabet has no `/`, so the `f/` prefix is left off. */
export function basisId(findingId: string): string {
  return findingId.startsWith("f/") ? findingId.slice(2) : findingId;
}

/**
 * Judges each quiet decision against what it quiets this run. `attribution` names, per decision, the findings it
 * quiets; `unattributed` are findings some combination of decisions quiets that no one decision accounts for. Proof or
 * silence: an unattributed quiet counts against every decision's ceiling and is listed under each, rather than
 * escaping all of them. A decision over its ceiling is held; the rest list what their basis did not. Two decisions
 * under one identity would be judged against each other's quiets, so that is refused.
 */
export function applyQuiet(
  decisions: readonly QuietDecisionRef[],
  attribution: ReadonlyMap<number | string, readonly string[]>,
  unattributed: readonly string[] = [],
): readonly QuietJudgement[] {
  const identity = (d: QuietDecisionRef): number | string => d.id ?? d.seq;
  if (new Set(decisions.map(identity)).size !== decisions.length)
    throw new RangeError("two decisions share an identity");
  return Object.freeze(
    decisions.map((d) => {
      const quieted = [...new Set([...(attribution.get(identity(d)) ?? []), ...unattributed])].sort();
      const held = quieted.length > d.ceiling;
      const basis = new Set(d.quiets);
      const newly = held ? [] : quieted.filter((id) => !basis.has(basisId(id)));
      return Object.freeze({
        seq: d.seq,
        ...(d.id === undefined ? {} : { id: d.id }),
        ceiling: d.ceiling,
        quieted: Object.freeze(quieted),
        held,
        newly: Object.freeze(newly),
      });
    }),
  );
}
