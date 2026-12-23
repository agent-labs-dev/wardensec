// The call-to-plan record: from an attacker's call to the plan request the lane wrote. A segment whose mark is absent
// is absent (null), never estimated.

import { z } from "zod";
import { PLAN_STEP_OUTCOMES } from "../verifier/parse.js";
import { CONTAINED_STATES, DETECTED_BY, FIGURES, type Figure, MARKS, type Mark } from "../verifier/plan/timeline.js";
import { cycleHourPath } from "./receipt.js";

export const LANE_SEGMENTS = ["aws_delivery", "queue_to_request", "call_to_request"] as const;
export type LaneSegment = (typeof LANE_SEGMENTS)[number];

const CYCLE_ID = /^\d{8}T\d{6}Z-[0-9a-f]{8}$/;
const EVENT_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

export const CallToPlanRecord = z.strictObject({
  v: z.literal(1),
  case_id: z.string().regex(/^[0-9a-f]{64}$/),
  cycle_id: z.string().regex(CYCLE_ID),
  // The call that triggered the case's earliest hit in this cycle, as CloudTrail wrote it.
  event: z.strictObject({
    account: z.string().regex(/^\d{12}$/),
    event_id: z.string().regex(EVENT_ID),
    event_time: z.string().regex(TIME),
  }),
  // That call's SQS SentTimestamp, in epoch milliseconds; null when the lane does not hold it.
  sent_ms: z.number().int().nonnegative().nullable(),
  // the events/ object the call was persisted in (T2, the lane hit, by its LastModified); null when unknown.
  events_key: z
    .string()
    .regex(
      /^wardensec\/[a-z0-9-]{1,32}\/events\/\d{4}\/\d{2}\/\d{2}\/\d{2}\/\d{8}T\d{6}Z-[0-9a-f]{8}-\d{4}\.ndjson\.gz$/,
    )
    .nullable(),
  // The plan request the lane wrote (a key under proposals/defend/).
  request_key: z
    .string()
    .regex(/^wardensec\/[a-z0-9-]{1,32}\/proposals\/defend\/\d{10}\/[0-9A-HJKMNP-TV-Z]{26}\.json$/),
});
export type CallToPlanRecord = z.infer<typeof CallToPlanRecord>;

/** Where a record lives, relative to the state prefix: beside the cycle's other objects, one per case. */
export function latencyKey(cycleId: string, caseId: string): string {
  if (!/^[0-9a-f]{64}$/.test(caseId)) throw new Error("not a case id");
  return `lane/latency/${cycleHourPath(cycleId)}/${cycleId}-${caseId.slice(0, 16)}.json`;
}

/** The record's bytes: canonical key order, one line. */
export function serialiseCallToPlan(r: CallToPlanRecord): string {
  const p = CallToPlanRecord.parse(r);
  return JSON.stringify({
    v: p.v,
    case_id: p.case_id,
    cycle_id: p.cycle_id,
    event: { account: p.event.account, event_id: p.event.event_id, event_time: p.event.event_time },
    sent_ms: p.sent_ms,
    events_key: p.events_key,
    request_key: p.request_key,
  });
}

/** A record read back, or null when it is not one exactly. */
export function parseCallToPlan(text: string): CallToPlanRecord | null {
  try {
    const r = CallToPlanRecord.safeParse(JSON.parse(text));
    return r.success ? r.data : null;
  } catch {
    return null;
  }
}

/**
 * The segments in seconds, from the record's AWS times and the request object's `LastModified` (epoch ms, S3's), or
 * null for that mark when it is absent. A negative span (clocks of two AWS services) is kept as zero, never dropped.
 */
export function callToPlanSegments(
  r: CallToPlanRecord,
  requestWrittenMs: number | null,
): Readonly<Record<LaneSegment, number | null>> {
  const call = Date.parse(r.event.event_time);
  const span = (from: number | null, to: number | null): number | null =>
    from === null || to === null || !Number.isFinite(from) || !Number.isFinite(to)
      ? null
      : Math.max(0, (to - from) / 1000);
  return {
    aws_delivery: span(call, r.sent_ms),
    queue_to_request: span(r.sent_ms, requestWrittenMs),
    call_to_request: span(call, requestWrittenMs),
  };
}

// ----: the record extended to the plan's terminal state ----
//
// The verifier assembles the contain timeline (src/verifier/plan/timeline.ts) from these same marks and AWS's
// LastModified of every later object; its bundle reaches no third-party code, so the schema of what it writes, under
// `defend/timeline/<plan12>.json`, is held here, beside the record it extends.

const MarkMs = z.number().int().nonnegative().nullable();

export const ContainTimelineRecord = z.strictObject({
  v: z.literal(1),
  plan_hash: z.string().regex(/^[0-9a-f]{64}$/),
  plan_id: z.string().regex(/^[0-9A-HJKMNP-TV-Z]{26}$/),
  case_id: z.string().regex(/^[0-9a-f]{64}$/),
  drill: z.boolean(),
  detected_by: z.enum(DETECTED_BY),
  marks: z.strictObject(Object.fromEntries(MARKS.map((m) => [m, MarkMs])) as Record<Mark, typeof MarkMs>),
  figures_s: z.strictObject(
    Object.fromEntries(FIGURES.map((f) => [f, z.number().nonnegative().nullable()])) as Record<
      Figure,
      z.ZodNullable<z.ZodNumber>
    >,
  ),
  throttle: z.array(z.strictObject({ n: z.number().int().positive(), wait_ms: MarkMs })),
  contained: z.strictObject({
    state: z.enum(CONTAINED_STATES),
    actors_contained: z.number().int().nonnegative(),
    actors: z.number().int().nonnegative(),
    steps_contained: z.number().int().nonnegative(),
    steps_not_confirmed: z.number().int().nonnegative().default(0),
    steps: z.number().int().nonnegative(),
    failed: z.enum(PLAN_STEP_OUTCOMES).nullable(),
  }),
  call: CallToPlanRecord.nullable(),
});
export type ContainTimelineRecord = z.infer<typeof ContainTimelineRecord>;
