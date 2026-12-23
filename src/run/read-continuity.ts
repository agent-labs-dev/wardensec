import {
  DELIVERY_BOUND_DEFAULT_S,
  EVENT_WINDOW_LAG_MINUTES,
  type EventsResult,
} from "../collectors/aws/cloudtrail-events.js";
import type { SnapshotManifest } from "../model/manifest.js";
import type { IsoDateTime } from "../model/primitives.js";
import type { CollectorReceipt } from "../model/receipt.js";
import { ulidTimeMs } from "../state/s3.js";
import { scanRead } from "./scan-read.js";

// One definition of what an events read vouches for, for coverage and for the run's status: an OK read its whole
// window, a PARTIAL one from where it reached (the receipt is complete from `reached_from` on), anything else nothing.
// The hourly check reads each region's 25 h window newest first, so a read the page cap left short lost only the
// oldest part, which the previous hourly check read: it has no gap when it reached back to where that read ended.
// A gap is reported once, by the check that finds it: the next check joins that read and does not carry the gap on.

export type ReadJudgement =
  | { readonly whole: true }
  | { readonly whole: false; readonly from: IsoDateTime; readonly to: IsoDateTime; readonly since_last_read: boolean };

const HOUR_MS = 3_600_000;

/** Where an events read vouches from, ms; null when it vouches for nothing. */
export function readFromOf(r: Pick<CollectorReceipt, "status" | "reached_from">, windowFromMs: number): number | null {
  if (r.status === "OK") return windowFromMs;
  return r.status === "PARTIAL" && r.reached_from !== undefined ? Date.parse(r.reached_from) : null;
}

/**
 * Where the previous run's LookupEvents read of this scope surely reached: its start less the window's lag and the
 * delivery bound, since an event of the last hour may reach LookupEvents only after that read.
 */
export function previousReadEnd(prev: SnapshotManifest | null, account: string, region: string): number | null {
  if (prev === null || prev.profile !== "log") return null;
  const w = prev.event_window;
  const read = prev.coverage.receipts.find(
    (x) => x.collector === "cloudtrail-events" && x.account === account && x.region === region,
  );
  if (read === undefined || readFromOf(read, Date.parse(w.from)) === null) return null;
  return Date.parse(prev.started) - EVENT_WINDOW_LAG_MINUTES * 60_000 - DELIVERY_BOUND_DEFAULT_S * 1000;
}

/** The page cap alone left the read short: no failed control, no error, no undrained org trail, no other stop. */
function onlyCapped(r: Pick<EventsResult, "receipt" | "families" | "org_trail" | "controls">): boolean {
  return (
    r.receipt.reason === "PaginationIncomplete" &&
    r.receipt.errors.length === 0 &&
    r.controls.every((c) => c.status !== "FAIL") &&
    r.org_trail.every((t) => t.exhausted) &&
    r.families.every(
      (f) =>
        (f.stop === undefined || f.stop === "PageBudget") &&
        f.coverage.names.every((n) => n.exhausted || n.stop === "PageBudget"),
    )
  );
}

/** An hourly events read the page cap alone left short; null for any other read, which keeps its own status. */
export function judgeShortRead(
  r: Pick<EventsResult, "receipt" | "families" | "org_trail" | "controls" | "window">,
  prev: SnapshotManifest | null,
  scope: { account: string; region: string },
): ReadJudgement | null {
  const reached = r.receipt.reached_from;
  if (r.receipt.status !== "PARTIAL" || reached === undefined || !onlyCapped(r)) return null;
  const end = previousReadEnd(prev, scope.account, scope.region);
  if (end !== null && Date.parse(reached) <= end) return { whole: true };
  return {
    whole: false,
    from: end === null ? r.window.from : new Date(end).toISOString(),
    to: reached,
    since_last_read: end !== null,
  };
}

/** The reads the walk back needs: listed runs newest first, a run's own start marker, and its manifest. */
export interface LookupWalkStore {
  listRunsSince(
    sinceMs: number,
  ): Promise<{ runs: readonly { run_id: string; manifest: boolean }[]; truncated: boolean }>;
  getRunStart(runId: string): Promise<{ trigger: string } | null>;
  getManifest(runId: string): Promise<SnapshotManifest | null>;
}

// How far before the baseline the hourly check looks for the last run that read LookupEvents, and how many triggered
// runs it steps over: an hour of them at one a tick, and the hourly run before them. Past either it joins nothing.
export const LOOKUP_WALK_HOURS = 2;
export const LOOKUP_WALK_MAX = 12;

/**
 * The newest earlier run that read LookupEvents, walked back from the verified baseline along the manifest chain: each
 * manifest must be the one its successor's prev_chain_hash names, and a run whose own start marker says a tick started
 * it read only the lane, so it is stepped over. Null when the chain breaks, a marker cannot be read, or none is found.
 */
export async function lastLookupRead(
  store: LookupWalkStore,
  baseline: SnapshotManifest | null,
): Promise<SnapshotManifest | null> {
  if (baseline === null || baseline.profile !== "log") return null;
  const pageRead = await scanRead("board_continuity", () =>
    store.listRunsSince(ulidTimeMs(baseline.run_id) - LOOKUP_WALK_HOURS * HOUR_MS),
  );
  if (pageRead.kind !== "ok" || pageRead.value.truncated) return null;
  const listed = pageRead.value.runs;
  const older = listed.filter((r) => r.manifest && r.run_id <= baseline.run_id).map((r) => r.run_id);
  let current = baseline;
  for (let steps = 0; steps <= LOOKUP_WALK_MAX; steps++) {
    const markerRead = await scanRead("board_continuity", () => store.getRunStart(current.run_id));
    const marker = markerRead.kind === "ok" ? markerRead.value : null;
    if (marker === null) return null;
    if (marker.trigger !== "tick") return current;
    const next = older.find((id) => id < current.run_id);
    if (next === undefined) return null;
    const mRead = await scanRead("board_continuity", () => store.getManifest(next));
    const m = mRead.kind === "ok" ? mRead.value : null;
    if (m === null || m.chain_hash !== current.prev_chain_hash || m.profile !== "log") return null;
    current = m;
  }
  return null;
}
