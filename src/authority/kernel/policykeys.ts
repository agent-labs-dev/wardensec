// The policy key table.
//
// POLICY_KEY_TABLE has one row per policy key, assembled from the area files under policykeys/. policykeys.test.ts
// holds it to cover every key of PolicyFile and Allowlists and nothing else. A row says what the key holds, which
// operations a `policy.change` may apply, and the class of each change, both ways.
//
// What this file answers:
// - `evaluateChange`: given a change and the key's value before it, the value after, the class the kernel computes
//   (the record's signed `effect.class` must equal it, kernel/effect.ts), whether a root change waits the widening
//   row (`root.long`), and the value hashes `before_sha256` and `after_sha256`. A change that does not apply, or changes nothing,
//   is refused with one fixed word.
// - `replayKey`: quiet decays, loud persists. A key's value is every active change for it replayed in fold order over
//   data/defaults.json, leaving out each change whose `expires` has passed. Each change is judged again against the
//   value it replays over, and applies only when it still has the class it was signed with: a loud set made over a
//   live quiet one is moot once that quiet one expires, if against what is left it would quiet.
// - `checkPolicyExpiry`: quiet changes carry `expires`; loud ones may not, because loud persists.
// - `policyLicenseNeed`: a `policy.change` needs a license unless it is restraint, licstate.ts exempts it (a vendor
//   rule pack, turning off or removing a customer rule), or it narrows a row flagged
//   `license_exempt_narrowing`.
// - NEVER_QUIET, from data/never-quiet.json: rules no record may quiet, and every self code.
//
// Every refusal is a word from POLICY_REFUSALS. Nothing here puts a key, a subject or a value into an error or a
// refusal, because they are signed text a reader did not write.
//
// This file imports only sibling kernel files and its own data.

import { canon, tryCanon } from "./canon.js";
import type { AwsInstant } from "./clock.js";
import defaultsFile from "./data/defaults.json" with { type: "json" };
import neverQuietFile from "./data/never-quiet.json" with { type: "json" };
import { sha256, utf8 } from "./intrinsics.js";
import { type LicenseNeed, policyChangeLicenseExempt } from "./licstate.js";
import { POLICY_AREAS, type PolicyArea } from "./policykeys/index.js";
import type { ModelTargetV1 } from "./policykeys/model-target.js";
import {
  type ExpiryRule,
  POLICY_OPS,
  type PolicyClass,
  type PolicyContext,
  type PolicyOp,
  type PolicyRowSpec,
  ROW_REFUSALS,
  SHAPE_OPS,
  type Transition,
} from "./policykeys/row.js";
import type { Json } from "./strictjson.js";

export type { PolicyArea } from "./policykeys/index.js";
export type {
  AssuranceFacts,
  ExpiryRule,
  PolicyClass,
  PolicyContext,
  PolicyOp,
  RowShape,
  ScopeFacts,
  ScopeSizes,
  Transition,
} from "./policykeys/row.js";

export interface PolicyRow extends PolicyRowSpec {
  readonly area: PolicyArea;
}

/** Every refusal a `policy.change` can meet here. */
export const POLICY_REFUSALS = Object.freeze([
  "bad_change",
  "unknown_key",
  "bad_op",
  "bad_subject",
  "bad_value",
  "too_many",
  "no_change",
  ...ROW_REFUSALS,
  "expires_required",
  "expires_refused",
  "expires_too_long",
] as const);
export type PolicyRefusal = (typeof POLICY_REFUSALS)[number];

// ---------------------------------------------------------------------------------------------------------------
// The table

const KEY_RE = /^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$|^[a-z][a-z0-9_]*$/;

function assemble(): ReadonlyMap<string, PolicyRow> {
  const rows = new Map<string, PolicyRow>();
  for (const [area, specs] of Object.entries(POLICY_AREAS) as [PolicyArea, readonly PolicyRowSpec[]][]) {
    for (const spec of specs) {
      const where = `kernel/policykeys/${area}.ts`;
      if (!KEY_RE.test(spec.key)) throw new Error(`${where}: a key is not dotted lower-case words`);
      if (rows.has(spec.key)) throw new Error(`${where}: a key is declared twice`);
      if ((spec.shape === "map") !== (spec.subject !== undefined)) throw new Error(`${where}: only a map has subjects`);
      if ((spec.shape === "value") !== (spec.max_items === undefined))
        throw new Error(`${where}: max_items is for lists and maps`);
      if (spec.unique_by !== undefined && spec.shape !== "list") throw new Error(`${where}: unique_by is for lists`);
      rows.set(spec.key, Object.freeze({ ...spec, area }));
    }
  }
  return rows;
}

const ROWS: ReadonlyMap<string, PolicyRow> = assemble();

/** Every row, keyed by its policy key. */
export const POLICY_KEY_TABLE: Readonly<Record<string, PolicyRow>> = Object.freeze(Object.fromEntries(ROWS));

export const POLICY_KEYS: readonly string[] = Object.freeze([...ROWS.keys()]);

export function policyRow(key: unknown): PolicyRow | null {
  return typeof key === "string" ? (ROWS.get(key) ?? null) : null;
}

// ---------------------------------------------------------------------------------------------------------------
// Values

function same(a: unknown, b: unknown): boolean {
  const x = tryCanon(a);
  const y = tryCanon(b);
  return x.ok && y.ok && x.text === y.text;
}

function isPlainObject(v: unknown): v is Readonly<Record<string, Json>> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function uniqueItems(row: PolicyRow, items: readonly unknown[]): boolean {
  const seen = new Set<string>();
  const ids = new Set<unknown>();
  for (const it of items) {
    const c = tryCanon(it);
    if (!c.ok || seen.has(c.text)) return false;
    seen.add(c.text);
    if (row.unique_by !== undefined) {
      const id = isPlainObject(it) ? it[row.unique_by] : undefined;
      if (ids.has(id)) return false;
      ids.add(id);
    }
  }
  return true;
}

/** Whether `value` is a whole value the row can hold. */
export function rowAdmits(row: PolicyRow, value: unknown): boolean {
  if (!tryCanon(value).ok) return false;
  switch (row.shape) {
    case "value":
      return row.check(value);
    case "list":
      return (
        Array.isArray(value) &&
        value.length <= (row.max_items ?? 0) &&
        value.every((x) => row.check(x)) &&
        uniqueItems(row, value)
      );
    case "map": {
      if (!isPlainObject(value)) return false;
      const entries = Object.entries(value);
      return (
        entries.length <= (row.max_items ?? 0) &&
        entries.every(([k, x]) => (row.subject as (v: unknown) => boolean)(k) && row.check(x))
      );
    }
  }
}

/** SHA-256 of the canonical text of a value, in lower-case hex. Throws for a value outside the canonical subset. */
export function valueSha256(value: Json): string {
  const digest = sha256(utf8(canon(value)));
  let out = "";
  for (const b of digest) out += b.toString(16).padStart(2, "0");
  return out;
}

// A default is shared by every replay, so no caller may change it in place.
function deepFreeze(v: Json): Json {
  if (typeof v === "object" && v !== null) {
    for (const x of Object.values(v)) deepFreeze(x);
    Object.freeze(v);
  }
  return v;
}

function loadDefaults(): Readonly<Record<string, Json>> {
  const raw: unknown = defaultsFile;
  if (!isPlainObject(raw) || raw.version !== 1 || !isPlainObject(raw.keys)) {
    throw new Error("kernel/data/defaults.json is malformed");
  }
  const keys = raw.keys;
  const out: Record<string, Json> = {};
  for (const key of Object.keys(keys)) {
    const row = ROWS.get(key);
    if (row === undefined) throw new Error("kernel/data/defaults.json names a key the table does not have");
    if (!rowAdmits(row, keys[key])) throw new Error("kernel/data/defaults.json holds a value its row refuses");
    out[key] = deepFreeze(keys[key] as Json);
  }
  for (const key of ROWS.keys()) {
    if (!Object.hasOwn(out, key)) throw new Error("kernel/data/defaults.json misses a key of the table");
  }
  return Object.freeze(out);
}

/** The compiled-in default of every key, checked whole when the kernel loads. */
export const POLICY_DEFAULTS: Readonly<Record<string, Json>> = loadDefaults();

// One plain sentence: a capital or digit first, a full stop last, no line break, markup or second sentence.
const WHY_SENTENCE = /^[A-Z0-9][^\r\n<>`]{8,198}\.$/;

function loadWhy(): Readonly<Record<string, string>> {
  const raw: unknown = (defaultsFile as unknown as { why?: unknown }).why;
  if (!isPlainObject(raw)) throw new Error("kernel/data/defaults.json has no why sentences");
  const out: Record<string, string> = {};
  for (const key of ROWS.keys()) {
    const w = raw[key];
    if (typeof w !== "string" || !WHY_SENTENCE.test(w) || /\. [A-Z]/.test(w)) {
      throw new Error("kernel/data/defaults.json misses a one-sentence why for a key");
    }
    out[key] = w;
  }
  if (Object.keys(raw).length !== ROWS.size) throw new Error("kernel/data/defaults.json explains a key it lacks");
  return Object.freeze(out);
}

/** Why each default is what it is, one sentence per key: what a Settings row shows beside "Warden's default". */
export const POLICY_DEFAULT_WHY: Readonly<Record<string, string>> = loadWhy();

// ---------------------------------------------------------------------------------------------------------------
// The never-quiet list

export interface NeverQuiet {
  /** Every rule with `meta` in its mode, and V-002, V-016, V-024, V-025. */
  readonly rules: readonly string[];
  /** Every self code of every area. */
  readonly self_codes: readonly string[];
}

function sortedUnique(list: unknown, re: RegExp): list is readonly string[] {
  if (!Array.isArray(list)) return false;
  for (let i = 0; i < list.length; i += 1) {
    const s: unknown = list[i];
    if (typeof s !== "string" || !re.test(s)) return false;
    if (i > 0 && !((list[i - 1] as string) < s)) return false;
  }
  return true;
}

function loadNeverQuiet(): NeverQuiet {
  const raw: unknown = neverQuietFile;
  if (
    !isPlainObject(raw) ||
    Object.keys(raw).length !== 3 ||
    raw.version !== 1 ||
    !sortedUnique(raw.rules, /^V-[0-9]{3}[a-z]?$/) ||
    !sortedUnique(raw.self_codes, /^[A-Z][A-Z0-9_]*$/)
  ) {
    throw new Error("kernel/data/never-quiet.json is malformed");
  }
  return Object.freeze({ rules: Object.freeze([...raw.rules]), self_codes: Object.freeze([...raw.self_codes]) });
}

/** NEVER_QUIET_RULES and the self codes, generated (policykeys.test.ts fails when a code exists outside it). */
export const NEVER_QUIET: NeverQuiet = loadNeverQuiet();

export function isNeverQuiet(ruleOrCode: unknown): boolean {
  return (
    typeof ruleOrCode === "string" &&
    (NEVER_QUIET.rules.includes(ruleOrCode) || NEVER_QUIET.self_codes.includes(ruleOrCode))
  );
}

// ---------------------------------------------------------------------------------------------------------------
// One change

export interface PolicyChange {
  readonly key: string;
  readonly op: PolicyOp;
  readonly subject?: string;
  readonly value?: Json;
}

export type ReadChangeResult =
  | { readonly ok: true; readonly change: PolicyChange; readonly row: PolicyRow }
  | { readonly ok: false; readonly reason: PolicyRefusal };

const CHANGE_FIELDS: ReadonlySet<string> = new Set(["key", "op", "subject", "value"]);

/** Reads a body's `change {key, op, subject?, value}` strictly against its row's shape. */
export function readChange(raw: unknown): ReadChangeResult {
  if (!isPlainObject(raw) || Object.keys(raw).some((k) => !CHANGE_FIELDS.has(k))) return no("bad_change");
  if (typeof raw.key !== "string" || typeof raw.op !== "string") return no("bad_change");
  const row = ROWS.get(raw.key);
  if (row === undefined) return no("unknown_key");
  const op = raw.op as PolicyOp;
  if (!(POLICY_OPS as readonly string[]).includes(op) || !SHAPE_OPS[row.shape].includes(op)) return no("bad_op");
  const hasSubject = Object.hasOwn(raw, "subject");
  const hasValue = Object.hasOwn(raw, "value");
  if (row.shape === "map") {
    if (!hasSubject || !(row.subject as (v: unknown) => boolean)(raw.subject)) return no("bad_subject");
  } else if (hasSubject) return no("bad_subject");
  if (op === "unset") {
    if (hasValue) return no("bad_value");
  } else if (!hasValue || !tryCanon(raw.value).ok || !row.check(raw.value)) return no("bad_value");
  if (row.key === "agents.model_target" && (op !== "set" || (raw.value as ModelTargetV1).ref.lane !== raw.subject))
    return no("bad_model_target");
  const change: PolicyChange = Object.freeze({
    key: raw.key,
    op,
    ...(hasSubject ? { subject: raw.subject as string } : {}),
    ...(hasValue ? { value: raw.value as Json } : {}),
  });
  return { ok: true, change, row };
}

function no(reason: PolicyRefusal): { readonly ok: false; readonly reason: PolicyRefusal } {
  return Object.freeze({ ok: false, reason });
}

type ApplyResult = { readonly ok: true; readonly after: Json } | { readonly ok: false; readonly reason: PolicyRefusal };

// The value after one change, or the reason it does not apply. `before` is a value the row admits.
function apply(row: PolicyRow, change: PolicyChange, before: Json): ApplyResult {
  switch (row.shape) {
    case "value":
      return same(before, change.value) ? no("no_change") : { ok: true, after: change.value as Json };
    case "list": {
      const items = before as readonly Json[];
      const at = items.findIndex((x) => same(x, change.value));
      if (change.op === "remove") {
        return at < 0 ? no("no_change") : { ok: true, after: Object.freeze(items.filter((_, i) => i !== at)) };
      }
      if (at >= 0) return no("no_change");
      const after = Object.freeze([...items, change.value as Json]);
      if (after.length > (row.max_items ?? 0)) return no("too_many");
      return uniqueItems(row, after) ? { ok: true, after } : no("bad_value");
    }
    case "map": {
      const entries = before as Readonly<Record<string, Json>>;
      const subject = change.subject as string;
      const had = Object.hasOwn(entries, subject);
      if (change.op === "unset") {
        if (!had) return no("no_change");
        const after: Record<string, Json> = {};
        for (const [k, v] of Object.entries(entries)) if (k !== subject) after[k] = v;
        return { ok: true, after: Object.freeze(after) };
      }
      if (had && same(entries[subject], change.value)) return no("no_change");
      if (!had && Object.keys(entries).length + 1 > (row.max_items ?? 0)) return no("too_many");
      const after: Record<string, Json> = { ...entries };
      after[subject] = change.value as Json;
      return { ok: true, after: Object.freeze(after) };
    }
  }
}

function transition(change: PolicyChange, before: Json, after: Json): Transition {
  return {
    op: change.op,
    before,
    after,
    ...(change.subject === undefined ? {} : { subject: change.subject }),
    ...(change.value === undefined ? {} : { item: change.value }),
  };
}

export type ChangeVerdict =
  | {
      readonly ok: true;
      readonly row: PolicyRow;
      readonly change: PolicyChange;
      readonly class: PolicyClass;
      /** A root change that waits the widening row (`root.long`; `LockFacts.long`, kernel/kinds/index.ts). */
      readonly long: boolean;
      /** Ends away mode early: waits the 12-hour `assurance.away_end` row (`LockFacts.away_end`). */
      readonly away_end: boolean;
      readonly after: Json;
      readonly before_sha256: string;
      readonly after_sha256: string;
      /** The row's own bound on `expires` for this change, or null (checkPolicyExpiry). */
      readonly expires: ExpiryRule | null;
      /** Admitted in every license state, whatever its class (licstate.ts `policyChangeLicenseExempt`). */
      readonly license_exempt: boolean;
    }
  | { readonly ok: false; readonly reason: PolicyRefusal };

/**
 * The class, the value after and the value hashes of one `policy.change` applied to the key's value before it. The
 * value before is what `replayKey` returns at the record's position; a value the row refuses is a caller's mistake
 * and throws. `ctx` is what a row's admission check may know beyond the change (the fold passes only what it folded
 * from signed records); a row's admission check runs here only, never on replay.
 */
export function evaluateChange(raw: unknown, before: Json, ctx: PolicyContext = {}): ChangeVerdict {
  const read = readChange(raw);
  if (!read.ok) return read;
  const { change, row } = read;
  if (!rowAdmits(row, before)) throw new RangeError("the value before is not one the row can hold");
  const applied = apply(row, change, before);
  if (!applied.ok) return applied;
  const t = transition(change, before, applied.after);
  const v = row.classify(t, ctx);
  if (!v.ok) return no(v.reason);
  const refused = row.admit?.(t, ctx) ?? null;
  if (refused !== null) return no(refused);
  return Object.freeze({
    ok: true,
    row,
    change,
    class: v.class,
    long: v.class === "root" && v.long === true,
    away_end: v.class === "root" && v.away_end === true,
    after: applied.after,
    before_sha256: valueSha256(before),
    after_sha256: valueSha256(applied.after),
    expires: v.expires ?? null,
    license_exempt: policyChangeLicenseExempt({ ...t, key: change.key }),
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Quiet decays, loud persists

/** One active `policy.change` for a key, in fold order. */
export interface ActiveChange {
  readonly change: PolicyChange;
  /** The class the record was signed with (its `effect.class`, which `evaluateChange` computed at its position). */
  readonly class: PolicyClass;
  /** When the change drops out (its body's `expires`), as epoch milliseconds; absent when it never does. */
  readonly expires_ms?: number;
  /** The fold position of the record that made it; 0 for a change a genesis carried. */
  readonly seq?: number;
  /**
   * For a change a genesis carried: the position it held in the generation just before, and 0 when that generation
   * had itself carried it. Many changes share position 0 here and may share 0 there, so a decision is told apart by
   * its place in its key's list (policy/effective.ts), never by this alone.
   */
  readonly carried_seq?: number;
  /**
   * A quieting change on a ceilinged row (an allowlist or asset row): the run it was signed against, the findings it
   * quieted there and the most it may quiet in any run. `applyQuiet` (effect.ts) holds it to the ceiling.
   */
  readonly quiet?: QuietBasis;
  /**
   * The hash of the value the change was admitted against (its signed `before_sha256`). A row that replays by it
   * (`replay: "signed_before"`) applies the change only over that exact value.
   */
  readonly before_sha256?: string;
}

/** What a quieting decision rests on, as signed in its `effect`. */
export interface QuietBasis {
  readonly ceiling: number;
  readonly run_id: string;
  readonly report_hash: string;
  /** Finding ids it quieted in that run, without the `f/` prefix (the effect's id alphabet has no `/`). */
  readonly quiets: readonly string[];
  readonly quiets_total: number;
}

/**
 * The basis a signed effect carries for the ceiling, or null when it carries none. `checkEffect` has already held
 * the ceiling to its row's range, so a ceiling here comes with a basis and a total.
 */
export function quietBasisOf(effect: {
  readonly basis?: { readonly run_id: string; readonly report_hash: string };
  readonly quiets?: readonly string[];
  readonly quiets_total?: number;
  readonly ceiling?: number;
}): QuietBasis | null {
  if (effect.ceiling === undefined || effect.basis === undefined || effect.quiets_total === undefined) return null;
  return Object.freeze({
    ceiling: effect.ceiling,
    run_id: effect.basis.run_id,
    report_hash: effect.basis.report_hash,
    quiets: Object.freeze([...(effect.quiets ?? [])]),
    quiets_total: effect.quiets_total,
  });
}

export interface Replayed {
  readonly value: Json;
  /** Changes that applied. */
  readonly applied: number;
  /** Changes whose `expires` had passed at `at`. */
  readonly expired: number;
  /**
   * Changes that do not apply once an earlier one drops out: a remove of an item not there, or a change
   * whose class against the value it replays over is not the class it was signed with.
   */
  readonly moot: number;
}

/**
 * A key's value at `at`: every active change for it replayed in fold order over its default, leaving out each one
 * whose `expires` is at or before `at`. A quieter record that expires drops out, so its quieting ends by itself.
 *
 * A change's class depends on the value before it, so each change is classified again against the value being
 * replayed. A change whose class there differs from the class it was signed with is moot: otherwise a loud set made
 * while a quiet change was live (loud against the quiet value, so signed without `expires`) would, once the quiet one
 * expired, quiet the default for good with no quiet authority, ceiling or decay.
 */
export function replayKey(key: string, changes: readonly ActiveChange[], at: AwsInstant): Replayed {
  const row = ROWS.get(key);
  if (row === undefined) throw new RangeError("not a policy key");
  let value = POLICY_DEFAULTS[key] as Json;
  let applied = 0;
  let expired = 0;
  let moot = 0;
  for (const c of changes) {
    if (c.change.key !== key) throw new RangeError("a change for another key");
    if (c.expires_ms !== undefined && c.expires_ms <= at) {
      expired += 1;
      continue;
    }
    const r = apply(row, c.change, value);
    const holds =
      row.replay === "signed_before"
        ? c.before_sha256 === valueSha256(value)
        : r.ok && classAt(row, c.change, value, r.after) === c.class;
    if (!r.ok || !holds) {
      moot += 1;
      continue;
    }
    value = r.after;
    applied += 1;
  }
  return Object.freeze({ value, applied, expired, moot });
}

/** The class of a change that applies, against the value before it; null when the row refuses it there. */
function classAt(row: PolicyRow, change: PolicyChange, before: Json, after: Json): PolicyClass | null {
  const v = row.classify(transition(change, before, after));
  return v.ok ? v.class : null;
}

// ---------------------------------------------------------------------------------------------------------------
// Expiry and license

/** Retiring a decoy set is permanent when the keeper leaves its end blank. */
export function permanentEmberRetirement(change: PolicyChange, cls: PolicyClass): boolean {
  return cls === "quiet" && change.key === "assets.embers" && change.op === "set" && change.value === null;
}

/**
 * Quiet rows require `expires`; a loud change never expires, because loud persists. A row may bound a change further
 * (`rule`, from evaluateChange): `expires` required, and at most `max_s` seconds after the record's `created`
 * (`span_s`). An `expires` past the bound is `expires_too_long`.
 */
export function checkPolicyExpiry(
  cls: PolicyClass,
  hasExpires: boolean,
  rule: ExpiryRule | null = null,
  span_s: number | null = null,
): PolicyRefusal | null {
  if (cls === "loud" && hasExpires) return "expires_refused";
  if ((cls === "quiet" || rule?.required === true) && !hasExpires) return "expires_required";
  if (rule !== null && hasExpires && (span_s === null || span_s > rule.max_s)) return "expires_too_long";
  return null;
}

/** Whether a change of this class narrows what the row lets through or out. */
export function isNarrowing(cls: PolicyClass): boolean {
  return cls === "quiet" || cls === "restraint";
}

/**
 * The license a `policy.change` needs (License column: "yes unless restraint"). Narrowing a row flagged
 * `license_exempt_narrowing` needs none: the license is never a lever over what leaves the estate.
 */
export function policyLicenseNeed(
  row: Pick<PolicyRow, "license_exempt_narrowing">,
  cls: PolicyClass,
  exempt = false,
): LicenseNeed {
  if (cls === "restraint" || exempt) return "none";
  if (row.license_exempt_narrowing === true && isNarrowing(cls)) return "none";
  return "license";
}
