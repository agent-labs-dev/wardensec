// The contain timeline: the lane's call-to-plan record, extended to a plan's terminal state.
//
// The verifier assembles it once a plan is at rest, from times AWS recorded and nothing else: CloudTrail's `eventTime`
// of the calls the case cites, the SQS `SentTimestamp` the lane persisted for the call that triggered detection, and
// the `LastModified` of each write-once object a step wrote (the lane's events/ object, the case or request, the
// ResponsePlan, the notice delivery, the signature, each ledger entry, the confirmation). This module never reads a clock:
// a mark is an instant handed in, or it is absent.
//
//   T0   the first call Warden saw that the case cites            T5   notice sent
//   T1   the triggering event delivered to the hub lane (SentTimestamp) T6   signed
//   T2   the lane hit (its events/ object)                              T7   first step in effect
//   T3   the case seeded                                                T8a  the now tranche in effect
//   T4   the plan ready                                                 T8   contained: every step, now and held, and
//                                                                            every follow firing so far, in success
//                                                                       T9   confirmed: CloudTrail shows every write
//
// - Detected by `lane`, `tick`, `sweep` or `agent`. A mark a path does not have (a tick case has no T1 or T2) is absent,
//   never estimated, and every figure that needs it is absent too.
// - Contained. `applied` and `already` count (the hand decides `already` only on its own exact read-back);
//   `target_gone` counts only when no step on the same actor failed. Until T8 the plan reads "partly contained, n of m
//   actors"; a plan with a failed step has no T8 and reads "not contained" with the outcome, never a flattering number.
// - Throttle wait is per step and shown apart: sign-to-now-tranche is figured without it. Unrecorded is absent.
// - Drills are kept apart: a drill's figures are labelled `drill` and never counted with real plans.

import type { DefendEntry } from "../ledger.js";
import type { PlanStepOutcome } from "../parse.js";
import { containedSteps, outcomesOf, type StepEnd, stepEnds, UNCONTAINED } from "./outcomes.js";
import type { ResponsePlan } from "./records.js";

export const DETECTED_BY = ["lane", "tick", "sweep", "agent"] as const;
export type DetectedBy = (typeof DETECTED_BY)[number];

export const MARKS = ["t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8a", "t8", "t9"] as const;
export type Mark = (typeof MARKS)[number];

export const FIGURES = [
  "aws_delivery",
  "detect_to_plan",
  "detection_lag",
  "plan_to_sign",
  "sign_to_now_tranche",
  "first_effect",
  "time_to_contain",
  "confirmation_lag",
] as const;
export type Figure = (typeof FIGURES)[number];

export const CONTAINED_STATES = ["contained", "partly", "not_contained"] as const;

/** The metrics the timeline produces, through the catalogue (src/obs/catalog.ts), with closed labels only. */
export const TIMELINE_METRICS = Object.freeze({
  detect_to_plan: "wardensec.defend.detect_to_plan",
  sign_to_now_tranche: "wardensec.defend.sign_to_now_tranche",
  time_to_contain: "wardensec.defend.time_to_contain",
} as const);

/** What the caller read from AWS for one plan: instants in epoch milliseconds, each null when this path has none. */
export interface TimelineSources {
  readonly detected_by: DetectedBy;
  /** CloudTrail `eventTime` of the calls the case cites that Warden saw (writes, and reads when read calls are on). */
  readonly cited_calls: readonly string[];
  /** The lane's call-to-plan record for the case (lane cases): T1 is its SentTimestamp. */
  readonly call_to_plan: LaneCallRecord | null;
  /** `LastModified` of the write-once objects: the lane's events/ object (T2), the case or request (T3), the plan (T4),
   * notice delivery record (T5), the signature (T6), the confirmation entry (T9).
   */
  readonly written: {
    readonly events: number | null;
    readonly case: number | null;
    readonly plan: number | null;
    readonly notice: number | null;
    readonly signature: number | null;
    readonly confirmation: number | null;
  };
  /** `LastModified` of the ledger entry object with this seq; null when it could not be read. */
  readonly entryWritten: (seq: number) => number | null;
  /** Per step number, the milliseconds it spent waiting out AWS throttling; absent when not recorded. */
  readonly throttle_ms?: Readonly<Record<number, number>>;
  /** Every follow firing the plan's follow clause made so far, with whether it ended in success. */
  readonly follow_firings?: readonly { readonly seq: number; readonly ok: boolean }[];
}

/** The lane's call-to-plan record (src/lane/latency.ts), as the verifier reads it: the fields it needs. The verifier
 * bundle reaches no lane module, so the shape is restated here and held equal to the lane's by its test.
 */
export interface LaneCallRecord {
  readonly v: 1;
  readonly case_id: string;
  readonly cycle_id: string;
  readonly event: { readonly account: string; readonly event_id: string; readonly event_time: string };
  readonly sent_ms: number | null;
  readonly events_key: string | null;
  readonly request_key: string;
}

export type ContainedState = (typeof CONTAINED_STATES)[number];

export interface ContainTimeline {
  readonly v: 1;
  readonly plan_hash: string;
  readonly plan_id: string;
  readonly case_id: string;
  readonly drill: boolean;
  readonly detected_by: DetectedBy;
  /** Each mark in epoch milliseconds as AWS recorded it; null is absent. */
  readonly marks: Readonly<Record<Mark, number | null>>;
  readonly figures_s: Readonly<Record<Figure, number | null>>;
  readonly throttle: readonly { readonly n: number; readonly wait_ms: number | null }[];
  readonly contained: {
    readonly state: ContainedState;
    readonly actors_contained: number;
    readonly actors: number;
    readonly steps_contained: number;
    readonly steps_not_confirmed?: number;
    readonly steps: number;
    /** The first failed step's outcome when the plan is not contained. */
    readonly failed: PlanStepOutcome | null;
  };
  /** Record, extended: the lane's own half, as it wrote it. */
  readonly call: LaneCallRecord | null;
}

/** Where the timeline lives in the state bucket's defend tree. */
export function timelineKey(plan_hash: string): string {
  if (!/^[0-9a-f]{64}$/.test(plan_hash)) throw new Error("not a plan hash");
  return `defend/timeline/${plan_hash.slice(0, 12)}.json`;
}

const EFFECT: ReadonlySet<PlanStepOutcome> = new Set<PlanStepOutcome>(["applied", "already"]);
const latest = (xs: readonly (number | null)[]): number | null =>
  xs.length === 0 || xs.some((x) => x === null) ? null : Math.max(...(xs as number[]));
const span = (from: number | null, to: number | null, less = 0): number | null =>
  from === null || to === null ? null : Math.max(0, (to - from - less) / 1000);

/** The contain timeline of one plan at its terminal state (or as far as it has got). Pure: no clock, no I/O. */
export function containTimeline(
  plan: ResponsePlan,
  plan_hash: string,
  entries: readonly DefendEntry[],
  src: TimelineSources,
): ContainTimeline {
  const ends = stepEnds(entries, plan_hash);
  const at = (end: StepEnd | undefined): number | null => (end === undefined ? null : src.entryWritten(end.seq));

  // A step counts as contained by the hand's own read-back, and target_gone only with no failed step on its actors.
  const contained = containedSteps(plan, outcomesOf(ends));

  const cited = src.cited_calls.map((t) => Date.parse(t)).filter((t) => Number.isFinite(t));
  const t0 = cited.length === 0 ? null : Math.min(...cited);
  const lane = src.detected_by === "lane";
  const t1 = lane ? (src.call_to_plan?.sent_ms ?? null) : null;
  const t2 = lane ? src.written.events : null;
  const t3 = src.written.case;
  const t4 = src.written.plan;
  const t5 = src.written.notice;
  const t6 = src.written.signature;
  const effects = plan.steps
    .map((s) => ({ s, end: ends.get(s.n) }))
    .filter((x) => x.end !== undefined && EFFECT.has(x.end.outcome))
    .map((x) => at(x.end))
    .filter((x): x is number => x !== null);
  const t7 = effects.length === 0 ? null : Math.min(...effects);
  const nowSteps = plan.steps.filter((s) => s.tranche === "now");
  const t8a =
    nowSteps.length > 0 && nowSteps.every((s) => contained.has(s.n))
      ? latest(nowSteps.map((s) => at(ends.get(s.n))))
      : null;
  const firings = src.follow_firings ?? [];
  const allSteps = plan.steps.length > 0 && plan.steps.every((s) => contained.has(s.n));
  const t8 =
    allSteps && firings.every((f) => f.ok)
      ? latest([...plan.steps.map((s) => at(ends.get(s.n))), ...firings.map((f) => src.entryWritten(f.seq))])
      : null;
  const t9 = t8 === null ? null : src.written.confirmation;

  const throttle = plan.steps.map((s) => ({ n: s.n, wait_ms: src.throttle_ms?.[s.n] ?? null }));
  const nowThrottle = nowSteps.reduce((a, s) => a + (src.throttle_ms?.[s.n] ?? 0), 0);

  const actors = new Set(plan.steps.flatMap((s) => s.actor_ids));
  const actorsContained = [...actors].filter((a) =>
    plan.steps.filter((s) => s.actor_ids.includes(a)).every((s) => contained.has(s.n)),
  ).length;
  const firstFailed = plan.steps
    .map((s) => ends.get(s.n)?.outcome)
    .find((o): o is PlanStepOutcome => o !== undefined && UNCONTAINED.includes(o));
  const state = t8 !== null ? "contained" : firstFailed !== undefined ? "not_contained" : "partly";

  return {
    v: 1,
    plan_hash,
    plan_id: plan.plan_id,
    case_id: plan.case_id,
    drill: plan.drill,
    detected_by: src.detected_by,
    marks: { t0, t1, t2, t3, t4, t5, t6, t7, t8a, t8, t9 },
    figures_s: {
      aws_delivery: span(t0, t1),
      detect_to_plan: lane ? span(t1, t4) : null,
      detection_lag: lane ? null : span(t0, t3),
      plan_to_sign: span(t5, t6),
      sign_to_now_tranche: span(t6, t8a, nowThrottle),
      first_effect: span(t0, t7),
      time_to_contain: span(t0, t8),
      confirmation_lag: span(t8, t9),
    },
    throttle,
    contained: {
      state,
      actors_contained: actorsContained,
      actors: actors.size,
      steps_contained: contained.size,
      steps_not_confirmed: [...ends.values()].filter((e) => e.outcome === "not_confirmed").length,
      steps: plan.steps.length,
      failed: state === "not_contained" ? (firstFailed ?? null) : null,
    },
    call: src.call_to_plan,
  };
}

export type ActSource = "manual" | "drill";

export interface TimelineObservation {
  readonly otel: (typeof TIMELINE_METRICS)[keyof typeof TIMELINE_METRICS];
  readonly act_source: ActSource;
  readonly seconds: number;
}

/** What one timeline adds to the three histograms; a drill is labelled `drill` and kept apart from real plans. */
export function timelineObservations(t: ContainTimeline): TimelineObservation[] {
  const act_source: ActSource = t.drill ? "drill" : "manual";
  const out: TimelineObservation[] = [];
  const add = (otel: TimelineObservation["otel"], v: number | null): void => {
    if (v !== null) out.push({ otel, act_source, seconds: v });
  };
  add(TIMELINE_METRICS.detect_to_plan, t.figures_s.detect_to_plan);
  add(TIMELINE_METRICS.sign_to_now_tranche, t.figures_s.sign_to_now_tranche);
  add(TIMELINE_METRICS.time_to_contain, t.figures_s.time_to_contain);
  return out;
}
