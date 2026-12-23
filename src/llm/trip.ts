import type { RunLedgerRecord } from "../model/ledger.js";
import type { RunId, Sha256Hex } from "../model/primitives.js";
import type { LedgerWindow } from "../state/ledger.js";

/** What reads the chained window: the run ledger (src/state/ledger.ts Ledger.chainedSince). */
export interface TripWindowReader {
  chainedSince(head: RunLedgerRecord | null, sinceMs: number, opts?: { ownHead?: boolean }): Promise<LedgerWindow>;
}

// The derived trip (closes I2 for trip, S18). There is no authoritative trip file.

export const TRIP_WINDOW_MS = 7 * 24 * 3600 * 1000;

// A verified `intel.trip_clear` decision's body (authority op, class root; its policy row is).
export interface TripClear {
  run_id: RunId;
  record_sha256: Sha256Hex;
}

export type TripState =
  | { kind: "clear" }
  // run_id and record_sha256 name the chained record that carries the hit (what a clear binds); tripped_by is the run
  // whose agents acted on planted content (the record's agents.of_run), or that record's own run when it has none.
  | { kind: "tripped"; run_id: RunId; record_sha256: Sha256Hex; tripped_by: RunId; until_ms: number }
  // The window could not be read whole: no model call this run (fail closed).
  | { kind: "unknown" };

// Canary hits a record names: its intel block, or `canary.hit` on a record written before it.
export function recordHits(record: RunLedgerRecord): number {
  return record.intel?.canary.hits.length ?? record.canary.hit;
}

// The newest uncleared tripping record within the window, and the time its trip ends.
export function deriveTrip(window: LedgerWindow, clears: readonly TripClear[], awsNowMs: number): TripState {
  if (!window.complete) return { kind: "unknown" };
  const cleared = new Set(clears.map((c) => `${c.run_id}:${c.record_sha256}`));
  for (const c of window.records) {
    if (awsNowMs - c.ingested_at >= TRIP_WINDOW_MS) continue;
    if (recordHits(c.record) === 0) continue;
    if (cleared.has(`${c.record.run_id}:${c.record_sha256}`)) continue;
    return {
      kind: "tripped",
      run_id: c.record.run_id,
      record_sha256: c.record_sha256,
      tripped_by: c.record.agents?.of_run ?? c.record.run_id,
      until_ms: c.ingested_at + TRIP_WINDOW_MS,
    };
  }
  return { kind: "clear" };
}

/** (wiring audit W03): the trip as a model caller reads it, before any model call, by AWS time (the run's clock). */
export async function readTrip(
  ledger: TripWindowReader | null,
  head: RunLedgerRecord | null,
  clears: readonly TripClear[],
  awsNowMs: number,
  opts: { ownHead?: boolean } = {},
): Promise<TripState> {
  if (ledger === null || !Number.isFinite(awsNowMs)) return { kind: "unknown" };
  try {
    return deriveTrip(await ledger.chainedSince(head, awsNowMs - TRIP_WINDOW_MS, opts), clears, awsNowMs);
  } catch {
    return { kind: "unknown" };
  }
}
