// Assurance: which key class a signature must have.
//
// Any passkey enrols and signs by default. An estate may opt in to stricter assurance with the `assurance.*` policy
// rows (policykeys/assurance.ts): a key floor per kind of decision, a minimum class to enrol, a second path. This file
// answers, from the effective policy:
//
// - which floor row binds a decision (`floorRowFor`): `authority` for authority records of class loud, quiet.narrow,
//   quiet, access and root and for authority stand-downs; `defend` for the defend class and Defend's stand-downs;
//   `defend_critical` for critical Defend acts (the verifier asks for it by name). **Restraint is never floored**, nor
//   `withdraw`, `countermand`, `license.install` or a regenesis veto (H3): taking power away never needs a better key.
// - the effective floor (`effectiveFloor`): the maximum of the decision's own row and `key_floor.authority`, so the
//   rows can never contradict each other;
// - the census at a floor (`censusAtFloor`): confirmed keepers holding a live **or frozen** credential at or above it.
//   Freezing the other keeper never turns a two-keeper estate into one keeper and a lock;
// - the meetable rule (`meetable`): a stricter floor is admitted only when at least `min(2, K_before)` keepers already
//   hold a live credential that meets it, `K_before` being the census under the old floor. So a raise can neither
//   lock the real keepers out nor turn a two-keeper rule into one keeper and a lock.
//
// Refusals are fixed words: `floor_unmeetable`, `below_enrol_min` (enrol.ts), `below_floor` (quorum.ts).
//
// This file imports only sibling kernel files.

import type { AuthorityKind, KindClass } from "./body.js";
import type { Json } from "./strictjson.js";
import { KEY_CLASSES, type KeyClass } from "./webauthn.js";

export const ASSURANCE_REFUSALS = Object.freeze(["floor_unmeetable", "below_enrol_min", "below_floor"] as const);
export type AssuranceRefusal = (typeof ASSURANCE_REFUSALS)[number];

export const FLOOR_ROWS = Object.freeze(["authority", "defend", "defend_critical"] as const);
export type FloorRow = (typeof FLOOR_ROWS)[number];

/** The policy key of a floor row. */
export function floorKey(row: FloorRow): string {
  return `assurance.key_floor.${row}`;
}

export const ENROL_MIN_KEY = "assurance.enrol_min";

/** A key class's place in the order synced < device_bound < attested_hardware; -1 for anything else. */
export function keyRank(c: unknown): number {
  return (KEY_CLASSES as readonly unknown[]).indexOf(c);
}

/** Whether a credential of class `c` meets `floor`. An unknown class meets only the lowest floor. */
export function meetsFloor(c: KeyClass | undefined, floor: KeyClass): boolean {
  return keyRank(c ?? KEY_CLASSES[0]) >= keyRank(floor);
}

export function maxClass(a: KeyClass, b: KeyClass): KeyClass {
  return keyRank(a) >= keyRank(b) ? a : b;
}

const DEFEND_STANDDOWNS: ReadonlySet<string> = new Set(["defend.pause", "defend.order_end"]);
const NEVER_FLOORED: ReadonlySet<string> = new Set(["withdraw", "countermand", "license.install"]);

/**
 * The floor row that binds a decision of this kind and class, or null when no floor applies. A regenesis veto is
 * restraint, so it is never floored.
 */
export function floorRowFor(kind: AuthorityKind, cls: KindClass): FloorRow | null {
  if (cls === "restraint" || cls === "countermand" || cls === "special") return null;
  if (NEVER_FLOORED.has(kind)) return null;
  if (cls === "defend" || DEFEND_STANDDOWNS.has(kind)) return "defend";
  return "authority";
}

/** A policy value read by key: the fold's effective value at the decision's position. */
export type PolicyReader = (key: string) => Json;

function classValue(v: Json): KeyClass {
  return keyRank(v) >= 0 ? (v as KeyClass) : KEY_CLASSES[0];
}

/** The effective floor of a row: the maximum of its own value and `key_floor.authority`. Null row: no floor. */
export function effectiveFloor(row: FloorRow | null, read: PolicyReader): KeyClass {
  if (row === null) return KEY_CLASSES[0];
  const authority = classValue(read(floorKey("authority")));
  return row === "authority" ? authority : maxClass(classValue(read(floorKey(row))), authority);
}

/** The estate's minimum class to enrol (`assurance.enrol_min`). */
export function enrolMin(read: PolicyReader): KeyClass {
  return classValue(read(ENROL_MIN_KEY));
}

/** One keeper as the assurance rules see them: the classes of their live credentials and of their frozen ones. */
export interface AssuranceKeeper {
  readonly confirmed: boolean;
  readonly live: readonly KeyClass[];
  readonly frozen: readonly KeyClass[];
}

/** Confirmed keepers with a live or frozen credential at or above `floor`. */
export function censusAtFloor(keepers: readonly AssuranceKeeper[], floor: KeyClass): number {
  return keepers.filter((k) => k.confirmed && [...k.live, ...k.frozen].some((c) => meetsFloor(c, floor))).length;
}

/** Confirmed keepers with a live credential at or above `floor`: those who can sign under it today. */
export function liveAtFloor(keepers: readonly AssuranceKeeper[], floor: KeyClass): number {
  return keepers.filter((k) => k.confirmed && k.live.some((c) => meetsFloor(c, floor))).length;
}

/**
 * The meetable rule: raising a floor from `before` to `after` is admitted only when at least `min(2, K_before)`
 * keepers already hold a live credential at `after`. Lowering, or keeping, is always meetable.
 */
export function meetable(keepers: readonly AssuranceKeeper[], before: KeyClass, after: KeyClass): boolean {
  if (keyRank(after) <= keyRank(before)) return true;
  const kBefore = censusAtFloor(keepers, before);
  return liveAtFloor(keepers, after) >= Math.min(2, kBefore);
}
