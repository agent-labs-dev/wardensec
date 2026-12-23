// Bounded builders (.1, closes AB M1 and CT T13). The record carries that count as `<field>_elided`, so a cut is always
// stated, and schema validation never fails on length.

import { Sev } from "../model/primitives.js";
import { ALARM_TOKENS } from "./labels.js";

export interface Bounded<T> {
  readonly items: T[];
  readonly elided: number;
}

// A comparison: negative when `a` comes first. null means arrival order.
export type Order<T> = (a: T, b: T) => number;

// The caps of every bounded array in RunTelemetry. The schema's `.max()` reads these numbers, so the builder and the
// validator can never disagree.
export const CAPS = Object.freeze({
  steps: 24,
  ops: 4,
  buckets: 64,
  slowest: 50,
  families: 64,
  calls: 64,
  claims: 6,
  canary_hits: 16,
  self_codes: 64,
  alarms: 48,
  webhooks: 16,
  exports_prev: 8,
  died: 64,
  spans: 2000,
} as const);

function checkCap(cap: number): void {
  if (!Number.isSafeInteger(cap) || cap < 0) throw new RangeError("a cap is a non-negative safe integer");
}

// Sort a copy by `order` (stable, so equal items keep their arrival order) and keep the first `cap`. An item that
// `keep` protects is never left out, even past the cap: the design never drops a critical or high record (B6).
export function bounded<T>(
  items: readonly T[],
  cap: number,
  order: Order<T> | null,
  keep?: (item: T) => boolean,
): Bounded<T> {
  checkCap(cap);
  const sorted = order === null ? [...items] : [...items].sort(order);
  if (sorted.length <= cap) return { items: sorted, elided: 0 };
  if (keep === undefined) return { items: sorted.slice(0, cap), elided: sorted.length - cap };
  const protectedCount = sorted.filter(keep).length;
  let room = Math.max(0, cap - protectedCount);
  const kept: T[] = [];
  for (const item of sorted) {
    if (keep(item)) {
      kept.push(item);
    } else if (room > 0) {
      kept.push(item);
      room -= 1;
    }
  }
  return { items: kept, elided: sorted.length - kept.length };
}

// The instant of a fixed-grammar timestamp, for ordering.
export function isoMs(t: string): number {
  const ms = Date.parse(t);
  return Number.isFinite(ms) ? ms : Number.POSITIVE_INFINITY;
}

// Code-unit order, so the result never depends on the host's locale.
function cmpText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// A null sorts after every string.
function cmpNullable(a: string | null, b: string | null): number {
  if (a === b) return 0;
  if (a === null) return 1;
  if (b === null) return -1;
  return cmpText(a, b);
}

function cmpTime(a: string, b: string): number {
  const x = isoMs(a);
  const y = isoMs(b);
  return x === y ? 0 : x < y ? -1 : 1;
}

// A null time sorts after every time.
function cmpNullableTime(a: string | null, b: string | null): number {
  if (a === b) return 0;
  if (a === null) return 1;
  if (b === null) return -1;
  return cmpTime(a, b);
}

const SEV_RANK: ReadonlyMap<string, number> = new Map(Sev.options.map((s, i) => [s, i]));
const ALARM_RANK: ReadonlyMap<string, number> = new Map(ALARM_TOKENS.map((a, i) => [a, i]));

// The span kinds that always get a span: the run, every step, every investigation phase, every planner call, and the
// per-collector summaries that carry the cells folded away.
export const SPAN_KEPT_KINDS = Object.freeze(["run", "step", "phase", "planner_call", "collector_summary"] as const);
const SPAN_RANK: ReadonlyMap<string, number> = new Map(SPAN_KEPT_KINDS.map((k, i) => [k, i]));
const SPAN_REST = SPAN_KEPT_KINDS.length;

// The structural shapes the orders read. Each is a subset of the record's own row, so this file needs nothing from
// telemetry.ts.
interface TimedCell {
  duration_ms: number;
  start_ms: number;
  collector: string;
  account: string;
  region: string | null;
  cluster: string | null;
}
interface ScopeKey {
  account: string;
  region: string | null;
  cluster: string | null;
}
interface SelfCodeRow {
  band: string;
  since: string;
  code: string;
}
interface AlarmRow {
  alarm: string;
  since: string | null;
}
interface StartedRow {
  started: string;
  run_id: string;
}
interface SpanRow {
  kind: string;
  start_ms: number;
  dur_ms: number;
  span_id: string;
}

const byScopeKey = (a: ScopeKey, b: ScopeKey): number =>
  cmpText(a.account, b.account) || cmpNullable(a.region, b.region) || cmpNullable(a.cluster, b.cluster);

// The stated orders. Ties are broken by fixed keys, so the same inputs always give the same record.
export const ORDERS = Object.freeze({
  // Duration, longest first.
  slowest: (a: TimedCell, b: TimedCell): number =>
    b.duration_ms - a.duration_ms || a.start_ms - b.start_ms || cmpText(a.collector, b.collector) || byScopeKey(a, b),
  // Account, then region, then cluster: one row per place, so the order only matters past the scope's size.
  by_scope: byScopeKey,
  // Band from critical down, then the longest open first.
  self_codes: (a: SelfCodeRow, b: SelfCodeRow): number =>
    (SEV_RANK.get(b.band) ?? -1) - (SEV_RANK.get(a.band) ?? -1) || cmpTime(a.since, b.since) || cmpText(a.code, b.code),
  // The alarm table's token order.
  alarms: (a: AlarmRow, b: AlarmRow): number =>
    (ALARM_RANK.get(a.alarm) ?? Number.MAX_SAFE_INTEGER) - (ALARM_RANK.get(b.alarm) ?? Number.MAX_SAFE_INTEGER) ||
    cmpNullableTime(a.since, b.since),
  // Started, oldest first.
  died: (a: StartedRow, b: StartedRow): number => cmpTime(a.started, b.started) || cmpText(a.run_id, b.run_id),
  // The kept kinds in start order, then the rest by duration, longest first.
  spans: (a: SpanRow, b: SpanRow): number => {
    const ra = SPAN_RANK.get(a.kind) ?? SPAN_REST;
    const rb = SPAN_RANK.get(b.kind) ?? SPAN_REST;
    if (ra !== rb) return ra - rb;
    const byTime = ra < SPAN_REST ? a.start_ms - b.start_ms : b.dur_ms - a.dur_ms || a.start_ms - b.start_ms;
    return byTime || cmpText(a.span_id, b.span_id);
  },
});

// A self code the cap never drops.
export function keepSelfCode(row: { band: string }): boolean {
  return row.band === "critical" || row.band === "high";
}
