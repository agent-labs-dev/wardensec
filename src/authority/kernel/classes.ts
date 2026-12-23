// Classes, floors, locks and holds.
//
// Every number that decides how many keepers a decision needs, or how long it waits, lives in data/floors.json and
// nowhere else. This file reads that file once, checks it whole, and answers three questions from it:
//
// - what a class is: its floor (`one`, or `pair`, which is `min(2, K)`), whether a veto stops it, whether a
//   countermand reverses it, and whether it floats;
// - how long a decision waits: each lock row has `lock_s` (two or more keepers), `solo_lock_s` (one keeper), and the
//   minimum and ceiling an `assurance.solo_locks` row may set (shorter never below the minimum; longer at most twice
//   the solo length and never above seven days);
// - how long a Defend act is held when one keeper confirms it alone (`hold_s`), never above 45 minutes.
//
// Which row a kind takes is the kind's own rule (kernel/kinds/index.ts). The kernel's other timings (settle window,
// pending lapse, interference, countermand window, freeze lapse) are in the same file so a release that changes any
// of them changes one reviewed data file.
//
// A floors file that does not check whole stops the kernel from loading: a release cannot run on numbers its own
// tests did not see.
//
// This file imports only sibling kernel files and its own data.

import { AUTHORITY_CLASSES, type AuthorityClass, FLOATING_CLASSES } from "./body.js";
import floorsFile from "./data/floors.json" with { type: "json" };
import { AUTHORITY_SETTLE_S, DEFEND_HOLD_CAP_S } from "./release-timings.js";

export type FloorRule = "one" | "pair";

export interface ClassRule {
  readonly floor: FloorRule;
  readonly veto: boolean;
  readonly countermand: boolean;
  readonly floats: boolean;
}

export const LOCK_ROWS = Object.freeze([
  "none",
  "quiet",
  "access",
  "access.viewer",
  "root",
  "root.long",
  "credential.add",
  "keeper.confirm",
  "keeper.confirm.census_raise",
  "census.drop",
  "defend.enable",
  "defend.settings",
  "defend.order",
  "defend.resume",
  "defend.resume.after_verifier_pause",
  "defend.resume.after_recovery",
  "defend.disable",
  // `min(2, K)`; waits its own `install.decommission` floor row.
  "install.decommission",
  "release.adopt.below_floor",
  // Ending away mode early takes 12 hours, so a thief cannot end it and slip a change through the same night.
  "assurance.away_end",
] as const);

export type LockRowId = (typeof LOCK_ROWS)[number];

export interface LockRow {
  readonly lock_s: number;
  readonly solo_lock_s: number;
  readonly min_s: number;
  readonly max_s: number;
}

export const HOLD_ROWS = Object.freeze([
  "defend.act.past_cap",
  "defend.act.solo_keeper",
  "defend.act.critical",
  "defend.act.early_revert",
  "defend.act.critical_renewal",
] as const);

export type HoldRowId = (typeof HOLD_ROWS)[number];

export interface HoldRow {
  readonly hold_s: number;
  readonly min_s: number;
}

export const TIMINGS = Object.freeze([
  "settle_s",
  "pending_lapse_s",
  "interference_extend_s",
  "countermand_window_s",
  "countermand_relock_s",
  "standdown_solo_durable_s",
  "freeze_lapse_s",
  "freeze_repeat_s",
  "census_drop_unavailable_s",
  // A regenesis claim waits its signed `recovery.lock_days`, 7 to 30 days.
  "recovery_lock_min_s",
  "recovery_lock_max_s",
] as const);

export type TimingId = (typeof TIMINGS)[number];

/**
 * The stand-downs that lapse, each with its lapse. Only Defend's two kinds lapse: after 60 minutes unless cosigned,
 * and they stay countermandable. A veto and a freeze follow the authority rule and do not lapse (a freeze has its own
 * `freeze_lapse_s`).
 */
export const STANDDOWN_LAPSE_KINDS = Object.freeze(["defend.pause", "defend.order_end"] as const);
export type LapsingStanddownKind = (typeof STANDDOWN_LAPSE_KINDS)[number];

export interface QuietNarrowLimits {
  readonly ceiling: number;
  readonly max_days: number;
  readonly below_severity: "CRITICAL";
}

/** The kinds of unlocked signature counted per keeper per 24 hours. */
export const UNLOCKED_CAP_KINDS = Object.freeze(["quiet_narrow", "defend_act", "bridge_renewal", "authority"] as const);
export type UnlockedCapKind = (typeof UNLOCKED_CAP_KINDS)[number];

export interface UnlockedCap {
  readonly default: number;
  /** The highest a looser `assurance.unlocked_caps` may set. */
  readonly ceiling: number;
}

/** The bounds of the assurance rows that hold numbers. */
export interface AssuranceBounds {
  /** The lock row a looser assurance row waits: the widening row (`root.long`), fixed; `assurance.solo_locks` never changes it. */
  readonly looser_lock_row: "root.long";
  readonly critical_hold: { readonly min_s: number; readonly default_s: number; readonly max_s: number };
  readonly unlocked_caps: Readonly<Record<UnlockedCapKind, UnlockedCap>>;
}

/**
 * The caps group: the lock a record past its keeper's unlocked cap waits, the signing burst, and the first-week
 * baseline. Lower is stricter for the burst count and the baseline window; longer is stricter for the locks and the
 * burst window.
 */
export interface CapsRules {
  /** The lock each narrow suppression or authority record past the keeper's cap waits. */
  readonly past_cap_lock_s: number;
  /** `count` counted signatures by one keeper inside `window_s` raise `KEEPER_SIGNING_BURST`. */
  readonly burst: { readonly count: number; readonly window_s: number };
  /** For `window_s` after the first complete run, a qualifying solo `quiet` waits `solo_lock_s`. */
  readonly baseline: { readonly window_s: number; readonly solo_lock_s: number };
}

/** The solo guards. */
export interface SoloGuards {
  /** Waiting non-restraint records one keeper may have at once; one more is refused (`pending_cap`). */
  readonly pending_cap: number;
  /** How far ahead `assurance.away_until` may be set. */
  readonly away_max_ahead_s: number;
  /** No solo lock matures before `away_until` plus this. */
  readonly away_hold_after_s: number;
}

/**
 * The install kinds' windows. Shorter is stricter for both: a signed decommission is in force for at most
 * `decommission_effect_max_s` after it takes effect, and a time-boxed install parameter for at most
 * `params_timebox_max_s`, whatever later `expires` the body names.
 */
export interface InstallBounds {
  readonly decommission_effect_max_s: number;
  readonly params_timebox_max_s: number;
}

/**
 * A rule whose exceptions the kernel holds tighter than its general caps. `suppress_max_s` bounds a suppression at any
 * severity, `accept_class_max_s` a class acceptance (0 refuses it), and `check_max_s` a suppression of one check of
 * the rule, shorter still.
 */
export interface ExceptionFloor {
  readonly suppress_max_s: number;
  readonly accept_class_max_s: number;
  readonly check_max_s: Readonly<Record<string, number>>;
}

export interface Floors {
  readonly version: 1;
  readonly classes: Readonly<Record<AuthorityClass, ClassRule>>;
  readonly quiet_narrow: QuietNarrowLimits;
  readonly exceptions: Readonly<Record<string, ExceptionFloor>>;
  readonly locks: Readonly<Record<LockRowId, LockRow>>;
  readonly holds: Readonly<Record<HoldRowId, HoldRow>>;
  readonly assurance: AssuranceBounds;
  readonly caps: CapsRules;
  readonly solo_guards: SoloGuards;
  readonly install: InstallBounds;
  readonly standdown_lapse_s: Readonly<Record<LapsingStanddownKind, number>>;
  readonly max_hold_min: number;
  readonly max_solo_lock_s: number;
  readonly timing: Readonly<Record<TimingId, number>>;
}

export type FloorsResult = { readonly ok: true; readonly floors: Floors } | { readonly ok: false; readonly at: string };

// ---------------------------------------------------------------------------------------------------------------
// Reading the file

type Obj = { readonly [k: string]: unknown };

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function sameKeys(o: Obj, keys: readonly string[]): boolean {
  const own = Object.keys(o);
  return own.length === keys.length && keys.every((k) => Object.hasOwn(o, k));
}

function isSeconds(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

class Bad extends Error {
  constructor(readonly at: string) {
    super(at);
  }
}

function need(cond: boolean, at: string): void {
  if (!cond) throw new Bad(at);
}

function readClasses(v: unknown): Record<AuthorityClass, ClassRule> {
  need(isObj(v) && sameKeys(v, AUTHORITY_CLASSES), "classes");
  const o = v as Obj;
  const out = {} as Record<AuthorityClass, ClassRule>;
  for (const cls of AUTHORITY_CLASSES) {
    const r = o[cls];
    need(isObj(r) && sameKeys(r, ["floor", "veto", "countermand", "floats"]), `classes.${cls}`);
    const c = r as Obj;
    need(c.floor === "one" || c.floor === "pair", `classes.${cls}.floor`);
    need(typeof c.veto === "boolean", `classes.${cls}.veto`);
    need(typeof c.countermand === "boolean", `classes.${cls}.countermand`);
    need(typeof c.floats === "boolean", `classes.${cls}.floats`);
    // The floats column is also the link rule in body.ts; the two must agree.
    need(c.floats === FLOATING_CLASSES.has(cls), `classes.${cls}.floats`);
    out[cls] = Object.freeze({
      floor: c.floor as FloorRule,
      veto: c.veto as boolean,
      countermand: c.countermand as boolean,
      floats: c.floats as boolean,
    });
  }
  return out;
}

function readLocks(v: unknown, maxSolo: number): Record<LockRowId, LockRow> {
  need(isObj(v) && sameKeys(v, LOCK_ROWS), "locks");
  const o = v as Obj;
  const out = {} as Record<LockRowId, LockRow>;
  for (const id of LOCK_ROWS) {
    const r = o[id];
    need(isObj(r) && sameKeys(r, ["lock_s", "solo_lock_s", "min_s", "max_s"]), `locks.${id}`);
    const l = r as Obj;
    for (const f of ["lock_s", "solo_lock_s", "min_s", "max_s"]) need(isSeconds(l[f]), `locks.${id}.${f}`);
    const row = l as unknown as LockRow;
    need(row.min_s <= row.solo_lock_s, `locks.${id}.min_s`);
    // The ceiling a stricter `assurance.solo_locks` may reach: twice the solo length, never above seven days.
    need(row.max_s === Math.min(2 * row.solo_lock_s, maxSolo), `locks.${id}.max_s`);
    // A solo lock is never shorter than the lock two keepers would wait.
    need(row.solo_lock_s >= row.lock_s, `locks.${id}.solo_lock_s`);
    out[id] = Object.freeze({ lock_s: row.lock_s, solo_lock_s: row.solo_lock_s, min_s: row.min_s, max_s: row.max_s });
  }
  return out;
}

function readHolds(v: unknown, maxHold: number): Record<HoldRowId, HoldRow> {
  need(isObj(v) && sameKeys(v, HOLD_ROWS), "holds");
  const o = v as Obj;
  const out = {} as Record<HoldRowId, HoldRow>;
  for (const id of HOLD_ROWS) {
    const r = o[id];
    need(isObj(r) && sameKeys(r, ["hold_s", "min_s"]), `holds.${id}`);
    const h = r as Obj;
    need(isSeconds(h.hold_s) && h.hold_s <= maxHold, `holds.${id}.hold_s`);
    need(isSeconds(h.min_s) && h.min_s <= (h.hold_s as number), `holds.${id}.min_s`);
    out[id] = Object.freeze({ hold_s: h.hold_s as number, min_s: h.min_s as number });
  }
  return out;
}

function readAssurance(v: unknown, maxHold: number): AssuranceBounds {
  need(isObj(v) && sameKeys(v, ["looser_lock_row", "critical_hold", "unlocked_caps"]), "assurance");
  const o = v as Obj;
  need(o.looser_lock_row === "root.long", "assurance.looser_lock_row");
  const h = o.critical_hold;
  need(isObj(h) && sameKeys(h, ["min_s", "default_s"]), "assurance.critical_hold");
  const ch = h as Obj;
  for (const f of ["min_s", "default_s"]) need(isSeconds(ch[f]), `assurance.critical_hold.${f}`);
  // A longer hold reaches the hold ceiling (45 minutes) and no further.
  const [min, def, max] = [ch.min_s as number, ch.default_s as number, maxHold];
  need(min > 0 && min <= def && def <= max, "assurance.critical_hold");
  const c = o.unlocked_caps;
  need(isObj(c) && sameKeys(c, UNLOCKED_CAP_KINDS), "assurance.unlocked_caps");
  const caps = {} as Record<UnlockedCapKind, UnlockedCap>;
  for (const k of UNLOCKED_CAP_KINDS) {
    const r = (c as Obj)[k];
    need(isObj(r) && sameKeys(r, ["default", "ceiling"]), `assurance.unlocked_caps.${k}`);
    const x = r as Obj;
    need(isSeconds(x.default) && (x.default as number) >= 1, `assurance.unlocked_caps.${k}.default`);
    need(
      isSeconds(x.ceiling) && (x.ceiling as number) >= (x.default as number),
      `assurance.unlocked_caps.${k}.ceiling`,
    );
    caps[k] = Object.freeze({ default: x.default as number, ceiling: x.ceiling as number });
  }
  return Object.freeze({
    looser_lock_row: "root.long",
    critical_hold: Object.freeze({ min_s: min, default_s: def, max_s: max }),
    unlocked_caps: Object.freeze(caps),
  });
}

function readCaps(v: unknown, quiet: LockRow, maxSolo: number): CapsRules {
  need(isObj(v) && sameKeys(v, ["past_cap_lock_s", "burst", "baseline"]), "caps");
  const o = v as Obj;
  need(isSeconds(o.past_cap_lock_s) && o.past_cap_lock_s > 0 && o.past_cap_lock_s <= maxSolo, "caps.past_cap_lock_s");
  const b = o.burst;
  need(isObj(b) && sameKeys(b, ["count", "window_s"]), "caps.burst");
  const burst = b as Obj;
  // One signature is never a burst, and a release cannot raise the count until the alarm is out of reach.
  need(isSeconds(burst.count) && burst.count >= 2 && burst.count <= 10, "caps.burst.count");
  need(isSeconds(burst.window_s) && burst.window_s > 0 && burst.window_s <= 86_400, "caps.burst.window_s");
  const w = o.baseline;
  need(isObj(w) && sameKeys(w, ["window_s", "solo_lock_s"]), "caps.baseline");
  const base = w as Obj;
  // The baseline is a loosening: at most a week, and never shorter than two keepers' quiet lock nor longer than one
  // keeper's.
  need(isSeconds(base.window_s) && base.window_s > 0 && base.window_s <= WEEK_S, "caps.baseline.window_s");
  need(
    isSeconds(base.solo_lock_s) && base.solo_lock_s >= quiet.lock_s && base.solo_lock_s <= quiet.solo_lock_s,
    "caps.baseline.solo_lock_s",
  );
  return Object.freeze({
    past_cap_lock_s: o.past_cap_lock_s as number,
    burst: Object.freeze({ count: burst.count as number, window_s: burst.window_s as number }),
    baseline: Object.freeze({ window_s: base.window_s as number, solo_lock_s: base.solo_lock_s as number }),
  });
}

function readSoloGuards(v: unknown): SoloGuards {
  need(isObj(v) && sameKeys(v, ["pending_cap", "away_max_ahead_s", "away_hold_after_s"]), "solo_guards");
  const o = v as Obj;
  need(isSeconds(o.pending_cap) && o.pending_cap >= 1 && o.pending_cap <= 20, "solo_guards.pending_cap");
  // Setting away is restraint: bounded, so one touch cannot hold the estate's changes for longer than 30 days.
  need(
    isSeconds(o.away_max_ahead_s) && o.away_max_ahead_s > 0 && o.away_max_ahead_s <= 30 * 86_400,
    "solo_guards.away_max_ahead_s",
  );
  need(
    isSeconds(o.away_hold_after_s) && o.away_hold_after_s > 0 && o.away_hold_after_s <= WEEK_S,
    "solo_guards.away_hold_after_s",
  );
  return Object.freeze({
    pending_cap: o.pending_cap as number,
    away_max_ahead_s: o.away_max_ahead_s as number,
    away_hold_after_s: o.away_hold_after_s as number,
  });
}

/**
 * The numbers in floors.json that are stricter when lower: the unlocked caps (a lower cap leaves less unlocked
 * power), the burst count (fewer signatures page), the baseline window (a shorter first week), the waiting cap and
 * how far ahead away mode may reach. Every other number
 * is stricter when higher (trust.ts reads this to price a release and to take the meet).
 */
export function lowerIsStricter(path: string): boolean {
  return (
    /^assurance\.unlocked_caps\.[a-z_]+\.(default|ceiling)$/.test(path) ||
    path === "caps.burst.count" ||
    path === "caps.baseline.window_s" ||
    path === "solo_guards.pending_cap" ||
    path === "solo_guards.away_max_ahead_s" ||
    path === "install.decommission_effect_max_s" ||
    path === "install.params_timebox_max_s" ||
    // An exception cap is stricter when shorter.
    /^exceptions\.V-[0-9]{3}[a-z]?\.(suppress_max_s|accept_class_max_s|check_max_s\.[A-Z0-9_]+)$/.test(path)
  );
}

// Each window is positive and never longer than its design maximum (72 hours, 24 hours): a release may shorten them.
function readInstall(v: unknown): InstallBounds {
  need(isObj(v) && sameKeys(v, ["decommission_effect_max_s", "params_timebox_max_s"]), "install");
  const o = v as Obj;
  const d = o.decommission_effect_max_s;
  const p = o.params_timebox_max_s;
  need(isSeconds(d) && d > 0 && d <= 3 * DAY_S, "install.decommission_effect_max_s");
  need(isSeconds(p) && p > 0 && p <= DAY_S, "install.params_timebox_max_s");
  return Object.freeze({ decommission_effect_max_s: d as number, params_timebox_max_s: p as number });
}

const EXCEPTION_RULE = /^V-[0-9]{3}[a-z]?$/;
const EXCEPTION_CHECK = /^[A-Z][A-Z0-9_]{0,63}$/;

function readExceptionFloors(v: unknown): Readonly<Record<string, ExceptionFloor>> {
  need(isObj(v), "exceptions");
  const out: Record<string, ExceptionFloor> = {};
  for (const [rule, row] of Object.entries(v as Obj)) {
    const at = `exceptions.${rule}`;
    need(EXCEPTION_RULE.test(rule) && isObj(row), at);
    const r = row as Obj;
    need(sameKeys(r, ["suppress_max_s", "accept_class_max_s", "check_max_s"]), at);
    const sup = r.suppress_max_s;
    const acc = r.accept_class_max_s;
    need(isSeconds(sup) && sup > 0 && sup <= 90 * DAY_S, `${at}.suppress_max_s`);
    need(isSeconds(acc) && acc <= 90 * DAY_S, `${at}.accept_class_max_s`);
    need(isObj(r.check_max_s), `${at}.check_max_s`);
    const checks: Record<string, number> = {};
    for (const [check, s] of Object.entries(r.check_max_s as Obj)) {
      need(EXCEPTION_CHECK.test(check) && isSeconds(s) && s > 0 && s <= (sup as number), `${at}.check_max_s`);
      checks[check] = s as number;
    }
    out[rule] = Object.freeze({
      suppress_max_s: sup as number,
      accept_class_max_s: acc as number,
      check_max_s: Object.freeze(checks),
    });
  }
  return Object.freeze(out);
}

function readLapses(v: unknown): Record<LapsingStanddownKind, number> {
  need(isObj(v) && sameKeys(v, STANDDOWN_LAPSE_KINDS), "standdown_lapse_s");
  const o = v as Obj;
  const out = {} as Record<LapsingStanddownKind, number>;
  for (const k of STANDDOWN_LAPSE_KINDS) {
    need(isSeconds(o[k]) && (o[k] as number) > 0, `standdown_lapse_s.${k}`);
    out[k] = o[k] as number;
  }
  return out;
}

function readTiming(v: unknown): Record<TimingId, number> {
  need(isObj(v) && sameKeys(v, TIMINGS), "timing");
  const o = v as Obj;
  const out = {} as Record<TimingId, number>;
  for (const id of TIMINGS) {
    need(isSeconds(o[id]) && (o[id] as number) > 0, `timing.${id}`);
    out[id] = o[id] as number;
  }
  return out;
}

// 45 minutes: a hold is bounded by the act body's life (at most 62 minutes).
const HOLD_CEILING_MIN = 45;
const HOLD_CEILING_S = HOLD_CEILING_MIN * 60;
const WEEK_S = 604_800;
const DAY_S = 86_400;

/** Checks a floors file whole. The first field that fails is named by its path in the file, never by its value. */
export function parseFloors(raw: unknown): FloorsResult {
  try {
    need(
      isObj(raw) &&
        sameKeys(raw, [
          "version",
          "classes",
          "quiet_narrow",
          "exceptions",
          "locks",
          "holds",
          "assurance",
          "caps",
          "solo_guards",
          "install",
          "standdown_lapse_s",
          "max_hold_min",
          "max_solo_lock_s",
          "timing",
        ]),
      "root",
    );
    const o = raw as Obj;
    need(o.version === 1, "version");
    need(o.max_hold_min === HOLD_CEILING_MIN, "max_hold_min");
    need(o.max_solo_lock_s === WEEK_S, "max_solo_lock_s");
    const qn = o.quiet_narrow;
    need(isObj(qn) && sameKeys(qn, ["ceiling", "max_days", "below_severity"]), "quiet_narrow");
    const q = qn as Obj;
    need(q.ceiling === 1, "quiet_narrow.ceiling");
    need(q.max_days === 30, "quiet_narrow.max_days");
    need(q.below_severity === "CRITICAL", "quiet_narrow.below_severity");
    const locks = Object.freeze(readLocks(o.locks, WEEK_S));
    const floors: Floors = {
      version: 1,
      classes: Object.freeze(readClasses(o.classes)),
      quiet_narrow: Object.freeze({ ceiling: 1, max_days: 30, below_severity: "CRITICAL" }),
      exceptions: readExceptionFloors(o.exceptions),
      locks,
      holds: Object.freeze(readHolds(o.holds, HOLD_CEILING_S)),
      assurance: readAssurance(o.assurance, HOLD_CEILING_S),
      caps: readCaps(o.caps, locks.quiet, WEEK_S),
      solo_guards: readSoloGuards(o.solo_guards),
      install: readInstall(o.install),
      standdown_lapse_s: Object.freeze(readLapses(o.standdown_lapse_s)),
      max_hold_min: HOLD_CEILING_MIN,
      max_solo_lock_s: WEEK_S,
      timing: Object.freeze(readTiming(o.timing)),
    };
    return { ok: true, floors: Object.freeze(floors) };
  } catch (e) {
    if (e instanceof Bad) return { ok: false, at: e.at };
    throw e;
  }
}

function load(): Floors {
  const r = parseFloors(floorsFile);
  if (!r.ok) throw new Error(`kernel/data/floors.json is malformed at ${r.at}`);
  return r.floors;
}

/** The compiled-in floors, checked whole when the kernel loads. */
export const FLOORS: Floors = load();

// ---------------------------------------------------------------------------------------------------------------
// Questions

function knownClass(cls: AuthorityClass): ClassRule {
  if (typeof cls !== "string" || !Object.hasOwn(FLOORS.classes, cls)) throw new RangeError("not a ledger class");
  return FLOORS.classes[cls];
}

export function classRule(cls: AuthorityClass): ClassRule {
  return knownClass(cls);
}

/** True for a class that wanted two keepers: its floor is `min(2, K)`. */
export function isPairClass(cls: AuthorityClass): boolean {
  return knownClass(cls).floor === "pair";
}

/** A veto stops a pending record of this class (it has a lock to stop it in). */
export function isVetoable(cls: AuthorityClass): boolean {
  return knownClass(cls).veto;
}

/** A countermand reverses a record of this class. */
export function isCountermandable(cls: AuthorityClass): boolean {
  return knownClass(cls).countermand;
}

export function lockRow(id: LockRowId): LockRow {
  if (typeof id !== "string" || !Object.hasOwn(FLOORS.locks, id)) throw new RangeError("not a lock row");
  return FLOORS.locks[id];
}

/**
 * The lock a decision waits, in seconds. `solo` is true when the class wanted two keepers and the census is one
 * (kernel/quorum.ts decides that); then the row's solo length applies, else its own.
 */
export function lockSeconds(id: LockRowId, solo: boolean): number {
  const r = lockRow(id);
  return solo ? r.solo_lock_s : r.lock_s;
}

/**
 * Whether a signed `assurance.solo_locks` value for a row is inside the bounds: never shorter than the row's minimum,
 * never longer than its ceiling.
 */
export function soloLockInBounds(id: LockRowId, seconds: number): boolean {
  const r = lockRow(id);
  return Number.isSafeInteger(seconds) && seconds >= r.min_s && seconds <= r.max_s;
}

/**
 * The lowest a stricter `assurance.unlocked_caps` may set for a kind: a quarter of the default, never below 1, so one
 * touch cannot make the estate unusable.
 */
export function unlockedCapMin(kind: UnlockedCapKind): number {
  return Math.max(1, Math.ceil(FLOORS.assurance.unlocked_caps[kind].default / 4));
}

/** The lock rows a solo lock applies to: those `assurance.solo_locks` may set. */
export function soloLockRows(): readonly LockRowId[] {
  return LOCK_ROWS.filter((id) => FLOORS.locks[id].solo_lock_s > 0);
}

export function holdRow(id: HoldRowId): HoldRow {
  if (typeof id !== "string" || !Object.hasOwn(FLOORS.holds, id)) throw new RangeError("not a hold row");
  return FLOORS.holds[id];
}

/** The floor row for a rule's exceptions, or null for a rule held only to the kernel's general caps. */
export function exceptionFloor(ruleId: string): ExceptionFloor | null {
  return Object.hasOwn(FLOORS.exceptions, ruleId) ? (FLOORS.exceptions[ruleId] as ExceptionFloor) : null;
}

/** The seconds one keeper's confirmed Defend act is held before it runs. */
export function holdSeconds(id: HoldRowId): number {
  return Math.min(holdRow(id).hold_s, DEFEND_HOLD_CAP_S);
}

export function timing(id: TimingId): number {
  if (typeof id !== "string" || !Object.hasOwn(FLOORS.timing, id)) throw new RangeError("not a kernel timing");
  return id === "settle_s" ? AUTHORITY_SETTLE_S : FLOORS.timing[id];
}

/** The seconds after which a stand-down of this kind lapses unless cosigned, or null for a kind that never lapses. */
export function standdownLapseSeconds(kind: string): number | null {
  return (STANDDOWN_LAPSE_KINDS as readonly string[]).includes(kind)
    ? FLOORS.standdown_lapse_s[kind as LapsingStanddownKind]
    : null;
}

// ---------------------------------------------------------------------------------------------------------------
// The confirmation counting rule.

export interface DefendActSignatures {
  /** The keeper whose signature is on the act. */
  readonly act_keeper: string;
  /** The keeper whose accepted confirmation names the act, or null when none was accepted. */
  readonly confirm_keeper: string | null;
}

export interface DefendActCount {
  /** Distinct keepers counted: a confirmation counts as its keeper's signature on the act. */
  readonly signers: number;
  /** `min(2, K)` with K the census. */
  readonly needed: number;
  /** A confirmation is the second rendering. */
  readonly second_rendering: boolean;
  /** Enough keepers and a second rendering. */
  readonly met: boolean;
  /** One keeper signed both: the act waits its hold row before it runs. */
  readonly hold: boolean;
}

/**
 * Counts an act that needs a confirmation (past the cap, solo-keeper hold, critical, early revert). With two or more
 * keepers one signs the act and another confirms: two people, two touches, one second rendering, no hold. With one
 * keeper they sign both and the hold of 4.2 runs. A census below one is the caller's mistake and throws.
 */
export function countDefendAct(sigs: DefendActSignatures, census: number): DefendActCount {
  if (!Number.isSafeInteger(census) || census < 1) throw new RangeError("a census is at least one approver");
  const keepers = new Set<string>([sigs.act_keeper]);
  if (sigs.confirm_keeper !== null) keepers.add(sigs.confirm_keeper);
  const needed = Math.min(2, census);
  const second = sigs.confirm_keeper !== null;
  return Object.freeze({
    signers: keepers.size,
    needed,
    second_rendering: second,
    met: second && keepers.size >= needed,
    hold: needed === 1,
  });
}
