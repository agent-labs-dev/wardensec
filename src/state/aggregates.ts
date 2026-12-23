import {
  AGGREGATE_WINDOW_DAYS,
  accountRegionKey,
  type BehavioralAggregates,
  type DailyAggregate,
  emptyDailyAggregate,
} from "../model/aggregates.js";
import type { AccountId, FingerprintKeyId, IsoDate, Region } from "../model/primitives.js";
import { StateError } from "./errors.js";
import type { ScopeId } from "./manifest.js";

// Rolling 30-day behavioural aggregates (4b): written only from receipts with next_token_exhausted=true, so a capped
// family never teaches a rule a partial day; the rule stays LEARNING instead.

export interface AggregateContribution {
  scope: ScopeId;
  exhausted: boolean;
  daily: DailyAggregate;
}

export interface RollInput {
  previous: BehavioralAggregates | null;
  today: IsoDate;
  contributions: readonly AggregateContribution[];
  fingerprint_key_id: FingerprintKeyId;
  window_days?: number;
}

export interface RollResult {
  aggregates: BehavioralAggregates;
  dropped_dates: IsoDate[];
  skipped_scopes: ScopeId[];
  warm_days: number;
}

export function emptyAggregates(keyId: FingerprintKeyId): BehavioralAggregates {
  return { fingerprint_key_id: keyId, warm_days: 0, daily: {} };
}

// The completeness fields are not counters: merged below by their own rule.
type CounterField = Exclude<keyof DailyAggregate, "first_seen" | "read_to" | "edge" | "drained" | "days_complete">;
const COUNTERS: readonly CounterField[] = [
  "principal_event",
  "key_signer",
  "principal_regions",
  "principal_secret_pairs",
  "role_secret_pairs",
  "ecr_puller",
  "denied",
  "bedrock_principals",
  "instance_types",
  "write_scope",
];

// Sums counters, keeps the earliest first_seen; pure.
export function mergeDaily(a: DailyAggregate, b: DailyAggregate): DailyAggregate {
  const out = emptyDailyAggregate();
  for (const field of COUNTERS) {
    const merged: Record<string, number> = { ...a[field] };
    for (const [k, n] of Object.entries(b[field])) merged[k] = (merged[k] ?? 0) + n;
    out[field] = merged;
  }
  const firstSeen: Record<string, string> = { ...a.first_seen };
  for (const [k, t] of Object.entries(b.first_seen)) {
    const prev = firstSeen[k];
    if (prev === undefined || t < prev) firstSeen[k] = t;
  }
  out.first_seen = firstSeen;
  // Completeness merges as a union: the later read end per scope with its edge, and every family either side drained.
  for (const [k, t] of [...Object.entries(a.read_to), ...Object.entries(b.read_to)]) {
    const prev = out.read_to[k];
    if (prev !== undefined && prev >= t) continue;
    out.read_to[k] = t;
    const edge = t === b.read_to[k] ? b.edge[k] : a.edge[k];
    if (edge === undefined) delete out.edge[k];
    else out.edge[k] = edge;
  }
  out.drained = { ...a.drained, ...b.drained };
  out.days_complete = { ...a.days_complete, ...b.days_complete };
  return out;
}

function addDays(date: IsoDate, days: number): IsoDate {
  const d = new Date(`${date}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

// Today's exhausted contributions replace today's entry (a same-day re-run is a fresh observation of the same
// window, not a second one); dates older than the window are dropped; warm_days counts the dates held.
export function rollAggregates(input: RollInput): RollResult {
  const window = input.window_days ?? AGGREGATE_WINDOW_DAYS;
  if (input.previous !== null && input.previous.fingerprint_key_id !== input.fingerprint_key_id) {
    throw new StateError(
      "AGGREGATES_KEY_MISMATCH",
      `stored aggregates keyed by ${input.previous.fingerprint_key_id}, run uses ${input.fingerprint_key_id}; re-key in memory first`,
    );
  }
  const oldest = addDays(input.today, -(window - 1));
  const daily: Record<IsoDate, DailyAggregate> = {};
  const dropped: IsoDate[] = [];
  for (const [date, agg] of Object.entries(input.previous?.daily ?? {})) {
    if (date < oldest || date > input.today) dropped.push(date);
    else daily[date] = agg;
  }

  const skipped: ScopeId[] = [];
  let today: DailyAggregate | null = null;
  for (const c of input.contributions) {
    if (!c.exhausted) {
      skipped.push(c.scope);
      continue;
    }
    today = today === null ? mergeDaily(emptyDailyAggregate(), c.daily) : mergeDaily(today, c.daily);
  }
  if (today !== null) daily[input.today] = today;

  const dates = Object.keys(daily).sort();
  const ordered: Record<IsoDate, DailyAggregate> = {};
  for (const d of dates) {
    const agg = daily[d];
    if (agg !== undefined) ordered[d] = agg;
  }
  return {
    aggregates: { fingerprint_key_id: input.fingerprint_key_id, warm_days: dates.length, daily: ordered },
    dropped_dates: dropped.sort(),
    skipped_scopes: skipped,
    warm_days: dates.length,
  };
}

// A behavioural rule below `required` warm days renders LEARNING (state table).
export function isWarm(aggregates: BehavioralAggregates | null, required: number): boolean {
  return aggregates !== null && aggregates.warm_days >= required;
}

// C1b's baseline: the median of one scope's daily ReadOnly=false count over every retained day. A day the scope did not
// write reads as 0 — an idle scope must pull its own median down, that is what makes the control say nothing there
// instead of failing — and below `required` warm days there is no baseline (null).
export function writeMedianDaily(
  aggregates: BehavioralAggregates | null,
  account: AccountId,
  region: Region,
  required: number,
): number | null {
  if (!isWarm(aggregates, required) || aggregates === null) return null;
  const key = accountRegionKey(account, region);
  const counts = Object.values(aggregates.daily)
    .map((day) => day.write_scope[key] ?? 0)
    .sort((a, b) => a - b);
  if (counts.length === 0) return null;
  const mid = Math.floor(counts.length / 2);
  const lo = counts[mid - (counts.length % 2 === 0 ? 1 : 0)] ?? 0;
  const hi = counts[mid] ?? 0;
  return (lo + hi) / 2;
}
