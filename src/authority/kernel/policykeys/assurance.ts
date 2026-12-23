// The assurance area: how strong a key must be, and how long one keeper waits. Kernel-only rows: the kernel reads them
// for itself and no scanner file carries them. Defaults admit every passkey.
//
// Classes both ways. **Stricter is restraint**: one keeper, no lock, licence-exempt. **Looser is root with the
// widening row's lock** (`root.long`), vetoable by any keeper; `assurance.solo_locks` never changes that lock. A value past the
// row's bounds is refused (`row_out_of_bounds`), so one touch cannot make the estate unusable.
//
// Raising a key floor, or the second path to `terminal`, must be meetable (H4): at least `min(2, K_before)` keepers
// must already hold a credential that meets it. The fold passes the keepers it folded (`PolicyContext.assurance`);
// without them the raise is refused (`floor_unmeetable`), never admitted on trust.
//
// `assurance.away_until` (away mode) is judged by kernel/sologuards.ts. Not here yet: `signing.notice_hold` (a genesis
// fact today).
//
// This file imports only sibling kernel files.

import { keyRank, meetable } from "../assurance.js";
import { FLOORS, LOCK_ROWS, type LockRowId, lockRow, UNLOCKED_CAP_KINDS, unlockedCapMin } from "../classes.js";
import { soloLockSeconds } from "../solo.js";
import { AWAY_KEY, awayAdmit, awayClass, awayValueOk } from "../sologuards.js";
import type { Json } from "../strictjson.js";
import { KEY_CLASSES, type KeyClass } from "../webauthn.js";
import {
  awayEnd,
  cls,
  int,
  oneOf,
  type PolicyContext,
  type PolicyRowSpec,
  type RowRefusal,
  type RowVerdict,
  refuse,
  rootLong,
  type Transition,
} from "./row.js";

export const SECOND_PATHS = Object.freeze(["mail"] as const);
export const SECOND_PATH_CLASSES = Object.freeze(["defend_critical", "defend_authority", "root"] as const);

const WEEK_S = 604_800;
const isObj = (v: Json): v is { readonly [k: string]: Json } =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/** Up a scale: restraint; down: root, the widening row; equal never reaches here (no change). */
function upIsStricter(rank: (v: Json) => number): (t: Transition) => RowVerdict {
  return (t) => (rank(t.after) > rank(t.before) ? cls("restraint") : rootLong());
}

/** A map whose entries override a compiled-in default per subject: the value before an absent entry is the default. */
function mapScale(
  dflt: (subject: string, map: Json) => number,
  stricterIsHigher: boolean,
  inBounds: (subject: string, v: number) => boolean,
): (t: Transition) => RowVerdict {
  return (t) => {
    const s = t.subject ?? "";
    const at = (m: Json): number => (isObj(m) && typeof m[s] === "number" ? (m[s] as number) : dflt(s, m));
    const before = at(t.before);
    const after = at(t.after);
    if (!inBounds(s, after)) return refuse("row_out_of_bounds");
    const stricter = stricterIsHigher ? after >= before : after <= before;
    return stricter ? cls("restraint") : rootLong();
  };
}

// The assurance facts the fold passes; absent, nothing can be shown meetable.
function floorAdmit(row: "authority" | "defend" | "defend_critical"): PolicyRowSpec["admit"] {
  return (t: Transition, ctx: PolicyContext): RowRefusal | null => {
    if (keyRank(t.after) <= keyRank(t.before)) return null;
    const a = ctx.assurance;
    if (a === undefined) return "floor_unmeetable";
    // The effective floor is the maximum of the row and `key_floor.authority`.
    const base: KeyClass = row === "authority" ? KEY_CLASSES[0] : a.floor_authority;
    const eff = (v: Json): KeyClass => (keyRank(v) >= keyRank(base) ? (v as KeyClass) : base);
    return meetable(a.keepers, eff(t.before), eff(t.after)) ? null : "floor_unmeetable";
  };
}

const keyClass = oneOf(...KEY_CLASSES);
const classRank = (v: Json): number => keyRank(v);

function floorRow(row: "authority" | "defend" | "defend_critical"): PolicyRowSpec {
  return {
    key: `assurance.key_floor.${row}`,
    shape: "value",
    check: keyClass,
    classify: upIsStricter(classRank),
    admit: floorAdmit(row),
  };
}

const SOLO_ROWS: readonly LockRowId[] = LOCK_ROWS.filter((id) => FLOORS.locks[id].solo_lock_s > 0);
const soloInBounds = (s: string, v: number): boolean => {
  if (!(SOLO_ROWS as readonly string[]).includes(s)) return false;
  const r = lockRow(s as LockRowId);
  return v >= r.min_s && v <= Math.min(r.max_s, WEEK_S);
};
const capDefault = (s: string): number =>
  (FLOORS.assurance.unlocked_caps as Readonly<Record<string, { default: number }>>)[s]?.default ?? 0;
const capInBounds = (s: string, v: number): boolean =>
  (UNLOCKED_CAP_KINDS as readonly string[]).includes(s) &&
  v >= unlockedCapMin(s as (typeof UNLOCKED_CAP_KINDS)[number]) &&
  v <= FLOORS.assurance.unlocked_caps[s as (typeof UNLOCKED_CAP_KINDS)[number]].ceiling;
const HOLD = FLOORS.assurance.critical_hold;

export const ASSURANCE_ROWS: readonly PolicyRowSpec[] = [
  floorRow("authority"),
  floorRow("defend"),
  floorRow("defend_critical"),
  // Enrolment does not lock anyone out of signing: no meetable rule, only the scale.
  { key: "assurance.enrol_min", shape: "value", check: keyClass, classify: upIsStricter(classRank) },
  {
    key: "assurance.second_path",
    shape: "value",
    check: oneOf(...SECOND_PATHS),
    classify: upIsStricter((v) => (SECOND_PATHS as readonly Json[]).indexOf(v)),
  },
  {
    key: "assurance.second_path_classes",
    shape: "list",
    check: oneOf(...SECOND_PATH_CLASSES),
    max_items: SECOND_PATH_CLASSES.length,
    classify: (t) => (t.op === "add" ? cls("restraint") : rootLong()),
  },
  // Seconds per lock row: longer is stricter, never above twice the row's solo lock or 7 days; shorter is looser, never
  // below the row's minimum.
  {
    key: "assurance.solo_locks",
    shape: "map",
    subject: oneOf(...SOLO_ROWS),
    check: int(0, WEEK_S),
    max_items: SOLO_ROWS.length,
    classify: mapScale((s, m) => soloLockSeconds(s as LockRowId, m), true, soloInBounds),
  },
  // Unlocked signatures per keeper per 24 hours: lower is stricter, never below a quarter of the default or 1; higher
  // is looser, never above the ceiling.
  {
    key: "assurance.unlocked_caps",
    shape: "map",
    subject: oneOf(...UNLOCKED_CAP_KINDS),
    check: int(1, 10_000),
    max_items: UNLOCKED_CAP_KINDS.length,
    classify: mapScale(capDefault, false, capInBounds),
  },
  // The hold on a critical Defend act one keeper confirms alone: longer is stricter.
  {
    key: "assurance.critical_hold",
    shape: "value",
    check: int(HOLD.min_s, HOLD.max_s),
    classify: (t) => ((t.after as number) > (t.before as number) ? cls("restraint") : rootLong()),
  },
  // Away mode: a time at most 30 days after the record, or none. Setting or extending it is restraint; ending it early
  // is root on its own 12-hour row. While set, no solo lock matures before it plus 12 hours.
  {
    key: AWAY_KEY,
    shape: "value",
    check: awayValueOk,
    classify: (t) => (awayClass(t.before, t.after) === "restraint" ? cls("restraint") : awayEnd()),
    admit: (t, ctx) => (ctx.at_ms === undefined ? "row_out_of_bounds" : awayAdmit(t.after, ctx.at_ms)),
  },
];
