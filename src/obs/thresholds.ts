// One threshold table (.6; closes CT T14 and AB M8 step 4). A self code never duplicates an alarm with the same
// trigger, and an alarm fires only on a newly raised condition.

import { RUN_LATE_GRACE_S } from "../plane/constants.js";
import type { SelfCode, SelfCodeChannel } from "../rules/selfcodes/index.js";
import { CLOCK_SKEW_LIMIT_MS } from "../time/trusted.js";
import type { HealthCheckId } from "./contract.js";
import type { ALARM_TOKENS, LABEL_DOMAINS } from "./labels.js";

export const THRESHOLD_UNITS = ["ratio", "s", "pct", "count"] as const;
export type ThresholdUnit = (typeof THRESHOLD_UNITS)[number];
export type AlarmToken = (typeof ALARM_TOKENS)[number];
export type SloId = (typeof LABEL_DOMAINS.slo)[number];

// Observability's own self codes that the table or NOTICE_CODES names before they are registered. The
// slice that registers one (in src/rules/selfcodes/obs.ts) removes it from this list in the same change; the test
// refuses a code that is both registered and listed here.
export const PENDING_OBS_CODES: readonly never[] = Object.freeze([]);
export type PendingObsCode = (typeof PENDING_OBS_CODES)[number];

// A self code the table may name: a registered one, or one of observability's that is still pending.
export type ThresholdCode = SelfCode | PendingObsCode;

export interface ThresholdFeeds {
  checks: readonly HealthCheckId[];
  codes: readonly ThresholdCode[];
  alarms: readonly AlarmToken[];
  // The service level this number sets: its target, or a bound in its definition.
  slo?: SloId;
}

export interface Threshold<Id extends string = ThresholdId> {
  id: Id;
  value: number;
  unit: ThresholdUnit;
  // The one channel that announces it.
  owner: SelfCodeChannel;
  feeds: ThresholdFeeds;
}

type Row = Omit<Threshold<string>, "id">;

const row = (
  value: number,
  unit: ThresholdUnit,
  owner: SelfCodeChannel,
  feeds: {
    checks?: readonly HealthCheckId[];
    codes?: readonly ThresholdCode[];
    alarms?: readonly AlarmToken[];
    slo?: SloId;
  },
): Row => ({
  value,
  unit,
  owner,
  feeds: {
    checks: feeds.checks ?? [],
    codes: feeds.codes ?? [],
    alarms: feeds.alarms ?? [],
    ...(feeds.slo === undefined ? {} : { slo: feeds.slo }),
  },
});

const DAY_S = 86_400;

const TABLE = {
  // ---- cadence ----
  //
  // Past the interval, measured from the due point on AWS time.
  "cadence.full.fail_grace": row(RUN_LATE_GRACE_S, "s", "pager", { checks: ["cadence.full"] }),
  "cadence.full.attention_grace": row(15 * 60, "s", "page", { checks: ["cadence.full"] }),
  // Boot delay over 10 minutes, twice in 7 days, is attention.
  "cadence.full.boot_delay": row(10 * 60, "s", "page", { checks: ["cadence.full"] }),
  "cadence.full.boot_delay_repeats": row(2, "count", "page", { checks: ["cadence.full"] }),
  "cadence.full.boot_delay_window": row(7 * DAY_S, "s", "page", { checks: ["cadence.full"] }),
  // The log profile, once seen.
  "cadence.log.late": row(90 * 60, "s", "pager", { checks: ["cadence.log"] }),
  "cadence.orders.late": row(15 * 60, "s", "page", { checks: ["cadence.orders"] }),

  // ---- runs ----
  //
  // Died runs in a window decide the check only. Each died run is one RUN_STOPPED, which reaches a person through
  // NOTICE_CODES on its own; the count never raises a second code.
  "run.died.fail": row(2, "count", "page", { checks: ["run.died"] }),
  "run.died.attention": row(1, "count", "page", { checks: ["run.died"] }),
  "run.died.window": row(DAY_S, "s", "page", { checks: ["run.died"] }),

  // ---- coverage ----
  //
  // The wanted-read ratio.
  "coverage.reads.fail": row(0.9, "ratio", "notice", { checks: ["coverage.reads"], alarms: ["coverage_low"] }),
  // Also the `coverage` service level's good run.
  "coverage.reads.attention": row(0.98, "ratio", "page", { checks: ["coverage.reads"] }),
  // The concentration rule: one account or one region with more than this share of its wanted cells not OK fails.
  "coverage.reads.concentration": row(0.5, "ratio", "page", { checks: ["coverage.reads"] }),
  // The streak is also FAMILY_UNOBSERVED_STREAK's, which lives in the rules layer so it fires with observability
  // removed; that code holds its own copy and is tested against this row when it lands.
  "coverage.families.streak": row(3, "count", "page", {
    checks: ["coverage.families"],
    codes: ["FAMILY_UNOBSERVED_STREAK"],
  }),

  // ---- freshness ----
  "freshness.trail.fail": row(60 * 60, "s", "page", { checks: ["freshness.trail"] }),
  "freshness.trail.attention": row(20 * 60, "s", "page", { checks: ["freshness.trail"] }),

  // ---- steps and memory ----
  "steps.budget.near": row(0.8, "ratio", "notice", { checks: ["steps.budget"], codes: ["STEP_NEAR_WALL"] }),
  "memory.fail": row(0.95, "ratio", "notice", { checks: ["memory"], codes: ["MEMORY_NEAR_LIMIT"] }),
  "memory.attention": row(0.85, "ratio", "notice", { checks: ["memory"], codes: ["MEMORY_NEAR_LIMIT"] }),
  // "In 2 of the last 3 runs", one rule for both steps and memory.
  "near_limit.repeats": row(2, "count", "notice", {
    checks: ["steps.budget", "memory"],
    codes: ["STEP_NEAR_WALL", "MEMORY_NEAR_LIMIT"],
  }),
  "near_limit.runs": row(3, "count", "notice", {
    checks: ["steps.budget", "memory"],
    codes: ["STEP_NEAR_WALL", "MEMORY_NEAR_LIMIT"],
  }),

  // ---- Defend ----
  //
  // No healthy verifier tick in 10 minutes.
  "defend.sweep.silence": row(10 * 60, "s", "pager", { checks: ["defend.sweep"] }),

  // ---- the Witness ----
  //
  // A statement older than this fails `witness.fresh` and makes the verdict failing (3.6.1 rule 4).
  "witness.fresh.max_age": row(20 * 60, "s", "pager", { checks: ["witness.fresh"], alarms: ["witness_silent"] }),
  "witness.checks.unread_repeats": row(2, "count", "page", { checks: ["witness.checks"] }),

  // ---- the model ----
  "model.spend.day_cap": row(0.8, "ratio", "notice", { checks: ["model.spend"], codes: ["SPEND_DAY_HIGH"] }),
  "model.spend.cost_drift": row(0.2, "ratio", "page", { checks: ["model.spend"] }),

  // ---- exports ----
  //
  // A backlog older than this many signed intervals.
  "export.lag.intervals": row(2, "count", "notice", { checks: ["export.lag"], codes: ["EXPORT_STALLED"] }),
  "export.failing.escalate_runs": row(3, "count", "notice", { codes: ["EXPORT_FAILING"] }),

  // ---- the alarms as the newest run read them ----
  "alarms.pager.insufficient_after": row(DAY_S, "s", "page", { checks: ["alarms.pager"] }),

  // ---- observability itself ----
  "obs.telemetry.ingest_grace": row(10 * 60, "s", "page", { checks: ["obs.telemetry"] }),
  "obs.telemetry.escalate_runs": row(3, "count", "notice", { codes: ["TELEMETRY_MISSING"] }),
  "obs.telemetry.after_lists_missing": row(2, "count", "notice", { codes: ["TELEMETRY_MISSING"] }),
  "obs.scrape.silence": row(2 * 3600, "s", "notice", { checks: ["obs.scrape"], codes: ["METRICS_UNSCRAPED"] }),
  "obs.scrape.escalate": row(6 * 3600, "s", "notice", { codes: ["METRICS_UNSCRAPED"] }),
  "obs.projection.max_age": row(30 * 60, "s", "page", { checks: ["obs.projection"] }),

  // ---- the clock (3.6.1 rule 3) ----
  //
  // src/time/trusted.ts owns the bound in milliseconds and imports nothing, so the table reads it from there.
  "clock.skew": row(CLOCK_SKEW_LIMIT_MS / 1000, "s", "notice", { codes: ["CLOCK_SKEW"] }),

  // ---- service levels ----
  //
  // A signed `observe.slo` may make a target stricter (`loud`) or looser (`quiet`); the table holds the release's.
  "slo.completeness.target": row(0.97, "ratio", "page", { slo: "completeness" }),
  "slo.cadence.target": row(0.99, "ratio", "page", { slo: "cadence" }),
  "slo.freshness.target": row(0.98, "ratio", "page", { slo: "freshness" }),
  "slo.coverage.target": row(0.95, "ratio", "page", { slo: "coverage" }),
  "slo.duration.target": row(0.95, "ratio", "page", { slo: "duration" }),
  "slo.witness.target": row(0.99, "ratio", "page", { slo: "witness" }),
  "slo.delivery.target": row(0.99, "ratio", "page", { slo: "delivery" }),
  // A full run is good for `duration` when it finished in under this share of activeDeadlineSeconds.
  "slo.duration.deadline_share": row(2 / 3, "ratio", "page", { slo: "duration" }),
  // A run with something to deliver is good for `delivery` when it was delivered within this long.
  "slo.delivery.within": row(30 * 60, "s", "page", { slo: "delivery" }),
  // Burn needs at least this many bad events in the 7-day window, and both burn rates above this.
  "slo.burn.min_events": row(2, "count", "notice", { codes: ["SLO_BURN"] }),
  "slo.burn.rate": row(2, "ratio", "notice", { codes: ["SLO_BURN"] }),

  // ---- the hub alarms observability adds ----
  //
  // Each fires on a count of newly raised conditions, never on a level.
  "alarm.self_critical_new": row(1, "count", "pager", { alarms: ["self_critical_new"] }),
  "alarm.obs_block_missing": row(1, "count", "notice", { alarms: ["obs_block_missing"] }),
  "alarm.runs_incomplete": row(2, "count", "notice", { alarms: ["runs_incomplete"] }),
  "alarm.notice_new": row(1, "count", "notice", { alarms: ["notice_new"] }),
  "alarm.undelivered_new": row(1, "count", "pager", { alarms: ["undelivered_new"] }),
} as const satisfies Record<string, Row>;

export type ThresholdId = keyof typeof TABLE;

const freezeRow = (id: ThresholdId, r: Row): Threshold =>
  Object.freeze({
    id,
    value: r.value,
    unit: r.unit,
    owner: r.owner,
    feeds: Object.freeze({
      checks: Object.freeze([...r.feeds.checks]),
      codes: Object.freeze([...r.feeds.codes]),
      alarms: Object.freeze([...r.feeds.alarms]),
      ...(r.feeds.slo === undefined ? {} : { slo: r.feeds.slo }),
    }),
  });

export const THRESHOLD_IDS: readonly ThresholdId[] = Object.freeze(Object.keys(TABLE) as ThresholdId[]);

// Every threshold, in table order.
export const THRESHOLDS: readonly Threshold[] = Object.freeze(THRESHOLD_IDS.map((id) => freezeRow(id, TABLE[id])));

const BY_ID: ReadonlyMap<string, Threshold> = new Map(THRESHOLDS.map((t) => [t.id, t]));

// The row for an id. An unknown id is a programming error, refused loudly rather than read as zero.
export function threshold(id: ThresholdId): Threshold {
  const t = BY_ID.get(id);
  if (t === undefined) throw new Error(`no threshold ${String(id)}`);
  return t;
}

export function thresholdValue(id: ThresholdId): number {
  return threshold(id).value;
}

// A ratio row as a whole percent, for a consumer that compares whole percents (the ledger's `coverage_pct` is floor(100
// x ratio), so "below 90" there is "below 0.90" here). Refused for a row that is not a whole percent.
export function asPct(id: ThresholdId): number {
  const t = threshold(id);
  if (t.unit !== "ratio") throw new Error(`threshold ${id} is not a ratio`);
  const pct = Math.round(t.value * 100);
  if (Math.abs(t.value * 100 - pct) > 1e-9) throw new Error(`threshold ${id} is not a whole percent`);
  return pct;
}

// ---- NOTICE_CODES ----

// The codes the ledger's `obs.notice_new` counts when first raised in a run, which the hub alarm
// `wardensec-notice-new` turns into one notice mail.
export const NOTICE_CODES = Object.freeze([
  "STEP_NEAR_WALL",
  "MEMORY_NEAR_LIMIT",
  "RUN_STOPPED",
  "TELEMETRY_MISSING",
  "COUNTERS_BROKEN",
  "ANALYTICS_GAP",
  "EXPORT_FAILING",
  "EXPORT_STALLED",
  "METRICS_UNSCRAPED",
  "OBS_ENDPOINT_DOWN",
  "NOTICE_UNSUBSCRIBED",
  "SPEND_DAY_HIGH",
  "SLO_BURN",
  "OBS_METRICS_FORWARDED",
  // the cadence's own lateness, from src/run/tick.ts.
  "TICK_SKIPPED",
  "SWEEP_OVERRUN",
] as const satisfies readonly ThresholdCode[]);
export type NoticeCode = (typeof NOTICE_CODES)[number];

const NOTICE_SET: ReadonlySet<string> = new Set(NOTICE_CODES);

// True only for an exact member. A Set lookup, so a key like `__proto__` can never answer yes.
export function isNoticeCode(code: unknown): code is NoticeCode {
  return typeof code === "string" && NOTICE_SET.has(code);
}

// The delivery codes the ledger's `obs.undelivered_new` counts when first raised in a run, which the hub alarm
// `wardensec-undelivered-new` pages on. They announce on the page channel, a delivery channel itself, so with every
// channel silenced this count is what still reaches a person.
export const UNDELIVERED_CODES = Object.freeze(["REPORT_UNDELIVERED", "REPORT_WITHHELD"] as const);
const UNDELIVERED_SET: ReadonlySet<string> = new Set(UNDELIVERED_CODES);

export function isUndeliveredCode(code: unknown): boolean {
  return typeof code === "string" && UNDELIVERED_SET.has(code);
}

// ---- the coverage alarm's shape (.2) ----

export {
  COVERAGE_ALARM_MAX_PERIODS,
  COVERAGE_ALARM_PERIOD_S,
  coverageEvaluationPeriods,
} from "../model/coverage-periods.js";
