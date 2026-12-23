import { LOG_CADENCE } from "../../run/schedule.js";
import { SWEEP_WALL } from "../../run/tick.js";
import type { LaneCycle } from "./case-freshness.js";
import type { LiveSnapshot } from "./cases.js";

// Pages count from the request; the live record's own time is kept beside it, to say a stale record as such.

/** Stale past the hourly write cadence (no full scan runs more often) plus the sweep's p95 wall: 72 minutes. */
export const RECORD_STALE_MS = LOG_CADENCE.interval_seconds * 1000 + SWEEP_WALL.p95_ms;

const READ_AT = new WeakMap<LiveSnapshot, { at: string; lane?: LaneCycle }>();

/** The snapshot at the request's time, its record's own time kept for `recordReadAt`. */
export function atRequest(s: LiveSnapshot, nowMs: number, lane?: LaneCycle): LiveSnapshot {
  const out = { ...s, at: new Date(nowMs).toISOString() };
  READ_AT.set(out, { at: recordReadAt(s), ...(lane === undefined ? {} : { lane }) });
  return out;
}

export function recordReadAt(s: LiveSnapshot): string {
  return READ_AT.get(s)?.at ?? s.at;
}

/** Whether the record behind `s` is stale at its request's time. */
export function snapshotStale(s: LiveSnapshot): boolean {
  const kept = READ_AT.get(s);
  return kept !== undefined && recordStale(kept.at, Date.parse(s.at));
}

export function recordStale(readAt: string, nowMs: number): boolean {
  const t = Date.parse(readAt);
  return Number.isFinite(t) && nowMs - t > RECORD_STALE_MS;
}

export function laneCycleOf(s: LiveSnapshot): LaneCycle | undefined {
  return READ_AT.get(s)?.lane;
}
