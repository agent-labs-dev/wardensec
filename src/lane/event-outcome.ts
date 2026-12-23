import { createHash } from "node:crypto";
import { z } from "zod";
import { StateError } from "../state/errors.js";
import type { LaneObjectStore } from "./drain.js";
import { LANE_REASONS, LANE_RULE_IDS, type LaneHit, STORED_LANE_REASONS } from "./rules/lr-shared.js";

export const EVENT_WORK = "lane/receipts/event-work/";
export const EVENT_RETRY_BOUND_MS = 3_600_000;
export const EVENT_WORK_INDEX = `${EVENT_WORK}index/`;
const EVENT_INDEX_NAME = /^(\d{15})-\d{8}T\d{6}Z-[0-9a-f]{8}-\d{4}\.json$/;
const INDEX_EPOCH_END_MS = 253_402_300_799_999;

export function workIndexFloor(atMs: number): string {
  return `${(INDEX_EPOCH_END_MS - atMs).toString().padStart(15, "0")}-`;
}

export function workIndexKey(atMs: number, cycle: string, seq: number): string {
  return `${EVENT_WORK_INDEX}${workIndexFloor(atMs)}${cycle}-${String(seq).padStart(4, "0")}.json`;
}

export function workIndexTime(name: string): number | null {
  const match = EVENT_INDEX_NAME.exec(name);
  if (match === null) return null;
  const at = INDEX_EPOCH_END_MS - Number(match[1]);
  return at >= 0 ? at : null;
}

export const EVENT_WORK_MAX_BYTES = 2 * 1024 * 1024;
export const EVENT_OUTCOME_MAX_BYTES = 64 * 1024;

const identity = z.string().regex(/^\d{12}\/(?:trail\/[0-9a-f-]{36}|image\/[0-9a-f]{64})$/);
const ruleIds = z.array(z.string().min(1).max(160)).max(512);

export const EventAdmissionRecord = z.strictObject({
  v: z.literal(1),
  identity,
  accepted_ms: z.int().nonnegative(),
  first_delivery: z.boolean(),
  archive_line: z.string().min(1).max(EVENT_WORK_MAX_BYTES),
});

const facts = {
  v: z.literal(1),
  identity,
  hit_rules: ruleIds,
  suppressed_rules: ruleIds,
  failed_rules: ruleIds,
};

export const EventOutcomeRecord = z.discriminatedUnion("status", [
  z.strictObject({ ...facts, status: z.literal("ruled") }),
  z.strictObject({ ...facts, status: z.literal("suppressed") }),
  z.strictObject({ ...facts, status: z.literal("failed"), cause: z.literal("rule_evaluation") }),
  z.strictObject({
    ...facts,
    status: z.literal("expired"),
    cause: z.enum(["rule_handoff", "customer_output", "both_outputs"]),
  }),
]);

const laneHit = z.strictObject({
  rule: z.enum(LANE_RULE_IDS),
  severity: z.enum(["critical", "high", "medium", "low", "info"]),
  eventId: z.string().regex(/^[0-9a-f-]{36}$/),
  reason: z.enum(Object.values(STORED_LANE_REASONS).flat()).optional(),
});

export const EventRuleAnswerRecord = z.strictObject({
  v: z.literal(1),
  hits: z.array(laneHit).max(LANE_RULE_IDS.length),
  failed: ruleIds.nullable(),
});

export type EventAdmission = z.infer<typeof EventAdmissionRecord>;
export type EventOutcome = z.infer<typeof EventOutcomeRecord>;

export function trailIdentity(account: string, eventId: string): string {
  return `${account}/trail/${eventId}`;
}

export function imageEventKey(account: string, body: string, messageId: string) {
  const envelope = z.looseObject({ id: z.uuid().optional() }).safeParse(JSON.parse(body));
  const stableId = envelope.success ? envelope.data.id : undefined;
  const hash = createHash("sha256")
    .update(stableId ?? JSON.stringify([messageId, body]))
    .digest("hex");
  return `${account}/image/${hash}`;
}

export const EventWorkIndex = z.strictObject({
  v: z.literal(1),
  events: z.array(identity).min(1).max(10),
});

export function admissionKey(id: string): string {
  return `${EVENT_WORK}accepted/${id}.json`;
}

export function outcomeKeyOf(id: string): string {
  return `${EVENT_WORK}finished/${id}.json`;
}

function decode(bytes: Uint8Array, max: number): unknown {
  if (bytes.byteLength <= max) {
    try {
      return JSON.parse(Buffer.from(bytes).toString("utf8"));
    } catch {
      // Hand malformed bytes to the stored-shape check below.
    }
  }
  return null;
}

export function readAdmission(bytes: Uint8Array, key: string): EventAdmission {
  const parsed = EventAdmissionRecord.safeParse(decode(bytes, EVENT_WORK_MAX_BYTES));
  if (!parsed.success || key !== admissionKey(parsed.data.identity)) {
    throw new StateError("STATE_OBJECT_INVALID", "Invalid live event acceptance");
  }
  return parsed.data;
}

export function readOutcome(bytes: Uint8Array, id: string): EventOutcome {
  const parsed = EventOutcomeRecord.safeParse(decode(bytes, EVENT_OUTCOME_MAX_BYTES));
  if (!parsed.success || parsed.data.identity !== id) {
    throw new StateError("STATE_OBJECT_INVALID", "Invalid live event outcome");
  }
  return parsed.data;
}

export async function acceptEvent(store: LaneObjectStore, admission: EventAdmission): Promise<EventAdmission> {
  const key = admissionKey(admission.identity);
  const bytes = Buffer.from(JSON.stringify(admission));
  readAdmission(bytes, key);
  const put = await store.putIfAbsent(key, bytes);
  if (put.ok) return admission;
  if (put.reason === "exists") {
    const prior = await store.get(key, EVENT_WORK_MAX_BYTES);
    if (prior !== null) return readAdmission(prior, key);
  }
  throw new Error("Live event acceptance did not persist");
}

export async function finishEvent(store: LaneObjectStore, outcome: EventOutcome): Promise<void> {
  const key = outcomeKeyOf(outcome.identity);
  const bytes = Buffer.from(JSON.stringify(outcome));
  readOutcome(bytes, outcome.identity);
  const put = await store.putIfAbsent(key, bytes);
  if (put.ok) return;
  if (put.reason === "exists") {
    const prior = await store.get(key, EVENT_OUTCOME_MAX_BYTES);
    if (prior !== null) {
      readOutcome(prior, outcome.identity);
      return;
    }
  }
  throw new Error("Live event outcome did not persist");
}

type EventRuleAnswer = {
  readonly hits: readonly LaneHit[];
  readonly failed: readonly string[] | null;
};

export async function freezeRuleAnswer(
  store: LaneObjectStore,
  id: string,
  eventId: string,
  proposed: EventRuleAnswer,
): Promise<EventRuleAnswer> {
  const key = `${EVENT_WORK}evaluated/${id}.json`;
  const stored = proposed.hits.map(({ reason, ...hit }) => {
    if (reason === undefined || STORED_LANE_REASONS[hit.rule].some((r) => r === reason)) return { ...hit, reason };
    if (!LANE_REASONS[hit.rule].some((r) => r === reason))
      throw new StateError("STATE_OBJECT_INVALID", "Invalid live event rule hit");
    return hit;
  });
  const record = EventRuleAnswerRecord.parse({ v: 1, hits: stored, failed: proposed.failed });
  const bytes = Buffer.from(JSON.stringify(record));
  const written = await store.putIfAbsent(key, bytes);
  if (written.ok) return proposed;
  if (written.reason === "exists") {
    const prior = await store.get(key, EVENT_OUTCOME_MAX_BYTES);
    const answer = EventRuleAnswerRecord.safeParse(prior === null ? null : decode(prior, EVENT_OUTCOME_MAX_BYTES));
    if (answer.success) {
      const hits: LaneHit[] = [];
      for (const hit of answer.data.hits) {
        const reason = LANE_REASONS[hit.rule].find((candidate) => candidate === hit.reason);
        if (hit.eventId !== eventId || (hit.reason !== undefined && reason === undefined)) {
          throw new StateError("STATE_OBJECT_INVALID", "Invalid live event rule hit");
        }
        const { rule, severity } = hit;
        const current = proposed.hits.find((h) => h.rule === rule && h.eventId === eventId);
        const outcome = current?.reason;
        const derived =
          outcome !== undefined && !STORED_LANE_REASONS[rule].some((r) => r === outcome) ? outcome : reason;
        hits.push({ rule, severity, eventId, ...(derived === undefined ? {} : { reason: derived }) });
      }
      return { hits, failed: answer.data.failed };
    }
  }
  throw new Error("Live event rule answer did not persist");
}
