// The lane's metrics, projected from what the lane wrote: its cycle receipts and its call-to-plan records.

import { BUCKETS } from "../obs/catalog.js";
import { type CallToPlanRecord, callToPlanSegments, LANE_SEGMENTS, type LaneSegment } from "./latency.js";
import { type LaneReceipt, parseReceipt } from "./receipt.js";
import { LANE_RULE_IDS, type LaneRuleId } from "./rules/lr-shared.js";

export const LANE_OUTCOMES = [
  "received",
  "persisted",
  "deleted",
  "rejected",
  "fault_receive",
  "fault_persist",
  "fault_delete",
  "fault_fetch",
] as const;
export type LaneOutcome = (typeof LANE_OUTCOMES)[number];

export const LANE_BACKLOG_S = 60;

export const LANE_METRICS = Object.freeze({
  events: "wardensec.lane.events",
  event_age: "wardensec.lane.event_age",
  hits: "wardensec.lane.hits",
  call_to_plan: "wardensec.defend.call_to_plan",
} as const);

export interface LaneCounts {
  readonly events: Readonly<Record<LaneOutcome, number>>;
  readonly hits: Readonly<Record<LaneRuleId, number>>;
}

const zeros = <K extends string>(keys: readonly K[]): Record<K, number> =>
  Object.fromEntries(keys.map((k) => [k, 0])) as Record<K, number>;

export const LANE_HOUR_MS = 3_600_000;

export function laneHourReceipts(receipts: readonly LaneReceipt[], now: number): LaneReceipt[] {
  return receipts.filter((r) => {
    const ended = Date.parse(r.ended);
    return ended >= now - LANE_HOUR_MS && ended <= now;
  });
}

// The most receipt texts one lane read parses; a read that lists more is cut here.
export const LANE_RECORDS_MAX = 2_000;

/**
 * One lane read as Install and Rules both count it: the receipts that parse, newest first, and the counters of the hour
 * to `now`. A second page that counted hits its own way could disagree with this one.
 */
export function laneHourOf(texts: readonly unknown[], now: number) {
  const receipts = texts
    .slice(0, LANE_RECORDS_MAX)
    .map((t) => (typeof t === "string" ? parseReceipt(t) : null))
    .filter((r): r is LaneReceipt => r !== null)
    .sort((a, b) => (a.ended < b.ended ? 1 : a.ended > b.ended ? -1 : 0));
  const hour = laneHourReceipts(receipts, now);
  return {
    at: now,
    receipts,
    refused: Math.min(texts.length, LANE_RECORDS_MAX) - receipts.length,
    hour,
    counts: laneCounts(hour),
  };
}

/** The counters over a set of receipts (each counted once, by cycle id). */
export function laneCounts(receipts: readonly LaneReceipt[]): LaneCounts {
  const events = zeros(LANE_OUTCOMES);
  const hits = zeros(LANE_RULE_IDS);
  const seen = new Set<string>();
  for (const r of receipts) {
    if (seen.has(r.cycle_id)) continue;
    seen.add(r.cycle_id);
    events.received += r.received;
    events.persisted += r.persisted;
    events.deleted += r.deleted;
    events.rejected += r.rejected;
    if (r.faults !== undefined) {
      events.fault_receive += r.faults.receive;
      events.fault_persist += r.faults.persist;
      events.fault_delete += r.faults.delete;
      events.fault_fetch += r.faults.fetch;
    }
    for (const [rule, n] of Object.entries(r.hits_by_rule)) {
      if ((LANE_RULE_IDS as readonly string[]).includes(rule)) hits[rule as LaneRuleId] += n;
    }
  }
  return { events, hits };
}

/** The newest receipt's oldest message age, in seconds; null without a receipt. */
export function laneEventAge(receipts: readonly LaneReceipt[]): number | null {
  const newest = [...receipts].sort((a, b) => (a.ended < b.ended ? 1 : a.ended > b.ended ? -1 : 0))[0];
  return newest === undefined ? null : newest.oldest_age_s;
}

export interface LatencyRead {
  readonly record: CallToPlanRecord;
  /** The request object's LastModified (S3's), epoch ms; null when it could not be read. */
  readonly request_written_ms: number | null;
}

export interface SegmentHistogram {
  readonly buckets: readonly number[];
  readonly counts: readonly number[];
  readonly sum: number;
  readonly count: number;
}

/** The call-to-plan histogram per segment, on the catalogue's `dur_s` buckets; absent marks are not observed. */
export function callToPlanHistograms(reads: readonly LatencyRead[]): Readonly<Record<LaneSegment, SegmentHistogram>> {
  const bounds = BUCKETS.dur_s;
  const out = {} as Record<LaneSegment, SegmentHistogram>;
  for (const seg of LANE_SEGMENTS) {
    const counts = bounds.map(() => 0);
    let sum = 0;
    let count = 0;
    for (const r of reads) {
      const v = callToPlanSegments(r.record, r.request_written_ms)[seg];
      if (v === null) continue;
      sum += v;
      count++;
      bounds.forEach((b, i) => {
        if (v <= b) counts[i] = (counts[i] ?? 0) + 1;
      });
    }
    out[seg] = { buckets: bounds, counts, sum, count };
  }
  return out;
}

export type LanePoint =
  | { readonly otel: typeof LANE_METRICS.events; readonly lane_outcome: LaneOutcome; readonly value: number }
  | { readonly otel: typeof LANE_METRICS.hits; readonly lane_rule: LaneRuleId; readonly value: number }
  | { readonly otel: typeof LANE_METRICS.event_age; readonly value: number }
  | {
      readonly otel: typeof LANE_METRICS.call_to_plan;
      readonly lane_segment: LaneSegment;
      readonly histogram: SegmentHistogram;
    };

/** Every lane point the metrics pod serves, from the receipts and records it read. */
export function lanePoints(receipts: readonly LaneReceipt[], latency: readonly LatencyRead[]): LanePoint[] {
  const { events, hits } = laneCounts(receipts);
  const out: LanePoint[] = [];
  for (const o of LANE_OUTCOMES) out.push({ otel: LANE_METRICS.events, lane_outcome: o, value: events[o] });
  for (const r of LANE_RULE_IDS) out.push({ otel: LANE_METRICS.hits, lane_rule: r, value: hits[r] });
  const age = laneEventAge(receipts);
  if (age !== null) out.push({ otel: LANE_METRICS.event_age, value: age });
  const h = callToPlanHistograms(latency);
  for (const s of LANE_SEGMENTS) out.push({ otel: LANE_METRICS.call_to_plan, lane_segment: s, histogram: h[s] });
  return out;
}
