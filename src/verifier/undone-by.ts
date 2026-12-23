// Who undid a held effect (`undoneBy`).
//
// Re-assertion (reassert.ts) reads each live forward step in `observe` mode; when one is undone it asks this module who
// made the newest write on the item's target since the act (or its last re-assertion) began. The answer is read from
// CloudTrail under the item's own `confirm` session (hands/transport.ts `trailOf.onTarget`), newest first:
//
// - **Our own writes are not the undo.** A write under a Defend role (transport.ts `DEFEND_ROLES`: the act role's own
//   calls, its re-assertions and reverts) is skipped: the verifier's own revert is recorded write-ahead in the ledger,
//   and reassert.ts never looks at an item whose revert has started.
// - **Named.** The newest other write names its principal by `undoerOf` (AWS-written fields only). The caller decides
//   whether that principal is never fought.
// - **Unnamed.** A write was delivered and `undoerOf` cannot name who made it: `unnamed`, which reassert.ts treats as
//   foreign (every never-fought identity is nameable from AWS-written fields).
// - **Unknown, bounded.** No other write delivered yet, or the trail could not be read: `unknown`, so the undo waits for
//   its event, but only for UNDO_GRACE_MS from the first sweep that saw it waiting. After that the undo is foreign
//   (`unnamed`): DEFEND_HOLD_UNDONE and re-assert. Silence never keeps an undo standing (principle 6). The grace is
//   kept by the warm process per undo (the item and the instant re-assertion counts from); a cold start restarts it,
//   which only delays.
//
// The intake's event index (intake/event-index.ts) is not read here: it keeps each delivered event's id and hash, not who made it or
// what it touched, so it cannot name an undoer; CloudTrail's own record under a confirm session is what names one. The
// event record is attacker-influenced JSON: parsed strictly by `undoerOf`, compared, never logged.

import { foreignWrite, type TrailOwner, type TrailRecord } from "./hands/transport.js";
import type { Undoer } from "./judge/never-fought.js";
import { type ReassertContext, undoerOf } from "./reassert.js";
import { DELIVERY_MS } from "./trail-confirm.js";

/** How long an undo whose event has not been delivered may wait for it: CloudTrail's delivery bound. */
export const UNDO_GRACE_MS = DELIVERY_MS;

export interface UndoneByPorts {
  /** Every write on the item's target since `since`, or null when the trail could not be read. */
  readonly onTarget: (act_hash: string, item: number, since: Date) => Promise<readonly TrailRecord[] | null>;
  readonly owner: (act_hash: string, item: number) => TrailOwner;
  readonly now: () => number;
  /** When each undo (an act item, since its last re-assertion) was first seen waiting for its event; the warm process's. */
  readonly waiting: Map<string, number>;
}

/** The newest write on the target that a Defend role did not make, or null when there is none. */
export function newestForeign(events: readonly TrailRecord[], owner: TrailOwner): TrailRecord | null {
  const writes = events.filter((e) => foreignWrite(e, owner));
  writes.sort((a, b) => b.eventTime.getTime() - a.eventTime.getTime());
  return writes[0] ?? null;
}

/** reassert.ts's `undoneBy` over CloudTrail, with `unknown` bounded by UNDO_GRACE_MS. Never throws. */
export function undoneByOf(p: UndoneByPorts): ReassertContext["undoneBy"] {
  return async (act_hash, item, since): Promise<Undoer | "unknown" | "unnamed"> => {
    const key = `${act_hash}/${item}/${since.getTime()}`;
    const events = await p.onTarget(act_hash, item, since).catch(() => null);
    const e = events === null ? null : newestForeign(events, p.owner(act_hash, item));
    if (e !== null) {
      p.waiting.delete(key);
      return undoerOf(e.cloudTrailEvent) ?? "unnamed";
    }
    const first = p.waiting.get(key) ?? p.now();
    p.waiting.set(key, first);
    return p.now() - first >= UNDO_GRACE_MS ? "unnamed" : "unknown";
  };
}
