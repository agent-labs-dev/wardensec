// Solo guards.
//
// With one keeper, time stands in for the second person. These guards keep a thief from using time against them:
//
// - **The waiting cap** (`pendingCapReached`): at most `solo_guards.pending_cap` (5) waiting non-restraint records per
//   keeper. One more is refused (`pending_cap`: "Five changes are already waiting. Let one take effect or cancel
//   it."), so twenty locked records cannot hide one. Restraint, a stand-down, a countermand and a regenesis claim
//   never count and are never refused: taking power away is never capped.
// - **Cancel all waiting**: one `withdraw {all_waiting: true}` by any key of the keeper ends every record of theirs
//   still waiting (the fold applies it; restraint, no floor, no licence).
// - **Away mode**: `assurance.away_until`, a time at most `away_max_ahead_s` (30 days) after the record that sets it.
//   Setting or extending it is restraint. Ending it early (an earlier time, or none) is root on its own 12-hour row
//   (`assurance.away_end`), so a thief cannot end it and slip a change through the same night. While it is set, no
//   solo lock matures before `away_until` plus `away_hold_after_s` (12 hours); the record that ends it is the one
//   solo record it does not hold. `AUTHORITY_AWAY` (info) says so while the keeper is away.
// - **Bounds on stricter rows** are each row's own (policykeys/assurance.ts, `row_out_of_bounds`).
// - **A below-floor key lowers a floor only when no confirmed keeper holds a live or frozen key that meets it**
//   (`mayLowerBelowFloor` over the census), so losing every hardware key never forces a regenesis, and a stolen
//   synced key cannot lower a floor the keeper's hardware key still meets, even after freezing that key (restraint).
//
// The confirm that raises the census from one to two waits its own row (`keeper.confirm.census_raise`,
// keepers.ts `censusFacts`), at once with two approvers and 1 hour with one, built with the census.
//
// This file imports only sibling kernel files.

import type { KindClass } from "./body.js";
import { FLOORS } from "./classes.js";
import { type AwsInstant, earlyOf, type Now, parseUtcSeconds } from "./clock.js";
import type { Json } from "./strictjson.js";

const S = 1000;

export const SOLO_GUARD_REFUSALS = Object.freeze(["pending_cap"] as const);
export type SoloGuardRefusal = (typeof SOLO_GUARD_REFUSALS)[number];

/** The alarm this file decides: the keeper is away, and every solo lock is held until they are back. */
export const GUARD_ALARMS = Object.freeze({ AUTHORITY_AWAY: "info" } as const);

/** The policy key of away mode. */
export const AWAY_KEY = "assurance.away_until";

/** Whether a record of this class counts toward its author's waiting records. */
export function countsAsWaiting(cls: KindClass): boolean {
  return cls !== "restraint" && cls !== "standdown" && cls !== "countermand" && cls !== "special";
}

/** Whether a keeper with `waiting` waiting records may not add another. */
export function pendingCapReached(waiting: number): boolean {
  return waiting >= FLOORS.solo_guards.pending_cap;
}

/** The instant away mode ends, from the row's value, or null when it is not set or not a time. */
export function awayUntilMs(v: Json): number | null {
  return typeof v === "string" ? parseUtcSeconds(v) : null;
}

/** Until when away mode holds every solo lock, or null when it holds none. */
export function awayHoldUntil(v: Json): number | null {
  const until = awayUntilMs(v);
  return until === null ? null : until + FLOORS.solo_guards.away_hold_after_s * S;
}

/** Whether the keeper is away at `now`, read on the early clock (a clock forged forward cannot end it). */
export function awayNow(v: Json, now: Now): boolean {
  const until = awayUntilMs(v);
  return until !== null && earlyOf(now) < until;
}

/** A value the row may hold: none, or a header-form UTC time. */
export function awayValueOk(v: unknown): boolean {
  return v === null || (typeof v === "string" && parseUtcSeconds(v) !== null);
}

/** Setting or extending away is restraint; an earlier time or none ends it early. */
export function awayClass(before: Json, after: Json): "restraint" | "end" {
  const b = awayUntilMs(before);
  if (b === null) return "restraint";
  const a = awayUntilMs(after);
  return a !== null && a >= b ? "restraint" : "end";
}

/**
 * The admission check, once, at the record's position: a time after the record and at most `away_max_ahead_s`
 * ahead. The row refuses the change when the fold passed no record time, never admitting it on trust.
 */
export function awayAdmit(after: Json, at: AwsInstant): "row_out_of_bounds" | null {
  if (after === null) return null;
  const a = awayUntilMs(after);
  if (a === null || !Number.isSafeInteger(at)) return "row_out_of_bounds";
  return a > at && a <= at + FLOORS.solo_guards.away_max_ahead_s * S ? null : "row_out_of_bounds";
}

/**
 * Whether a looser record may be signed by a key below the current floor: only when no confirmed keeper holds a live
 * or frozen credential that meets it (`censusAtFloor`). A frozen key keeps the floor out of reach: any key may freeze
 * its own keeper's key (restraint), so counting only live keys would let a below-floor key unlock the exception.
 */
export function mayLowerBelowFloor(censusAtFloor: number): boolean {
  return censusAtFloor === 0;
}
