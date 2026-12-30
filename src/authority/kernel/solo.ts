// The solo rule.
//
// Every class that wanted two keepers needs `min(2, K_c)` (quorum.ts). With `K_c = 1` the record also waits its row's
// solo lock, and this file says how that lock runs:
//
// - **Its length** is the row's `solo_lock_s` from floors.json, or the estate's signed `assurance.solo_locks` entry for
//   that row (bounded by the row: never below its minimum, never above its ceiling). A looser entry is a root record
//   with the fixed `root.long` lock (24 hours with one approver, 1 hour with two), so a thief cannot shorten a lock
//   faster than the lock itself.
// - **Its start** is `max(LastModified, notice_at)`: the later of the record's activation and the `sent_at` the
//   Witness's checkpoint records for it. A solo record is always held for its notice once a Witness is bound
//   (`signing.notice_hold` is true and fixed while `K = 1`), so a record whose notice was never sent never matures,
//   and a notice sent late moves the end of the lock with it.
// - **Withdraw before effective**: any key of the author keeper may withdraw it until it takes effect (locks.ts).
// - **A later keeper may veto it**: a record signed while `K = 1` keeps its solo path if a second keeper is confirmed
//   during its lock, and that keeper may veto it (locks.ts counts the veto; the fold keeps the lock it was given).
// - **From two to one**: once a record that drops the census from two or more to one takes effect, the two-keeper
//   classes stay unavailable for `census_drop_unavailable_s` (7 days) before the solo rule starts
//   (`census_drop_unavailable`). One stolen key cannot remove the other person and inherit the solo path.
// - **Durable solo pause**: a Defend stand-down with one keeper becomes durable after a 60-minute solo lock, and a
//   withdraw by its author inside that hour ends it (standdown.ts).
//
// The fold reports every record waiting a solo lock (`AUTHORITY_SOLO_PENDING`, info), so the waiting is never silent.
//
// This file imports only sibling kernel files.

import type { KindClass } from "./body.js";
import { isPairClass, LOCK_ROWS, type LockRowId, lockRow, timing } from "./classes.js";
import type { AwsInstant } from "./clock.js";
import type { Json } from "./strictjson.js";

const S = 1000;

export const SOLO_REFUSALS = Object.freeze(["census_drop_unavailable"] as const);
export type SoloRefusal = (typeof SOLO_REFUSALS)[number];

const isObj = (v: Json): v is { readonly [k: string]: Json } =>
  typeof v === "object" && v !== null && !Array.isArray(v);

/**
 * The solo lock of a row, in seconds: the estate's signed `assurance.solo_locks` entry when it has one inside the
 * row's bounds, else the row's own. `signed` is the effective value of `assurance.solo_locks`.
 */
export function soloLockSeconds(row: LockRowId, signed: Json): number {
  const r = lockRow(row);
  const v = isObj(signed) && Object.hasOwn(signed, row) ? signed[row] : undefined;
  if (typeof v === "number" && Number.isSafeInteger(v) && v >= r.min_s && v <= r.max_s) return v;
  // A viewer keeps a longer signed access lock until their own row is signed.
  const access = row === "access.viewer" ? soloLockSeconds("access", signed) : 0;
  return access > lockRow("access").solo_lock_s ? access : r.solo_lock_s;
}

/**
 * Whether the estate's signed `assurance.solo_locks` makes any row's solo lock longer than the row's own: the stricter
 * opt-in control, which also ends the first-week baseline window.
 */
export function soloLocksLengthened(signed: Json): boolean {
  return LOCK_ROWS.some((row) => soloLockSeconds(row, signed) > lockRow(row).solo_lock_s);
}

/**
 * When a solo lock starts: the later of the record's activation and the Witness's `sent_at` for it. Null when no
 * notice has been sent: the lock has not started, and the record cannot mature.
 */
export function soloLockStart(activeMs: number, noticeAt: number | null): number | null {
  if (!Number.isSafeInteger(activeMs) || activeMs < 0) throw new RangeError("a LastModified is whole milliseconds");
  if (noticeAt === null) return null;
  if (!Number.isSafeInteger(noticeAt) || noticeAt < 0) throw new RangeError("a time is whole milliseconds");
  return Math.max(activeMs, noticeAt);
}

/**
 * The earliest instant a solo record may take effect, as locks.ts's `not_before_ms`: its lock counted from
 * `soloLockStart`. Null while no notice has been sent.
 */
export function soloNotBefore(activeMs: number, lockS: number, noticeAt: number | null): number | null {
  if (!Number.isSafeInteger(lockS) || lockS < 0) throw new RangeError("a lock is whole seconds from 0");
  const start = soloLockStart(activeMs, noticeAt);
  return start === null ? null : start + lockS * S;
}

/** Until when the two-keeper classes are unavailable after a census drop took effect at `effectiveAt`. */
export function censusDropUnavailableUntil(effectiveAt: number): number {
  return effectiveAt + timing("census_drop_unavailable_s") * S;
}

/**
 * Whether a record of this class, needing one keeper where it wanted two (`solo`), is refused because a census drop
 * took effect less than 7 days before its position. Classes that never wanted two keepers are unaffected, and so is
 * any record once a second keeper is back (`solo` false).
 */
export function soloUnavailable(
  cls: KindClass,
  solo: boolean,
  at: AwsInstant,
  censusDropsEffective: readonly number[],
): SoloRefusal | null {
  if (!solo || cls === "special" || !isPairClass(cls)) return null;
  for (const t of censusDropsEffective) {
    if (at >= t && at < censusDropUnavailableUntil(t)) return "census_drop_unavailable";
  }
  return null;
}
