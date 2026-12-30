// The verifier's second function, `verifier-intake`.
//
// Lambda wardensec-defend-intake runs this code from the verifier's own signed zip, reserved concurrency 1, woken
// once a minute by its schedule (the wake carries nothing: what to read is the queue). Each run:
//
// 1. Reads Defend scope from the kernel's defendConfig. No scope, no reading: an event is never judged against
//    a scope the verifier did not read.
// 2. Receives from wardensec-defend-intake, the queue only the Defend stack's rule writes and only the verifier role
//    reads, within a message cap and a time budget, and holds each body to DEF 3.14 step 3 (authentic.ts).
// 3. Writes the authentic ones as this minute's index object (event-index.ts), once; only then deletes every message
//    it received, the refused ones included (they can never become authentic). A failed write deletes nothing, so the
//    queue delivers the same messages again. Beside it, the bodies LR-04's order clause replays, written once
//    too; a failed bodies write also deletes nothing.
// 4. Compares, for every minute now past the lane's delivery horizon and not yet checked, the index with what the
//    lane drain persisted. An event the lane never kept is LANE_SUPPRESSED (critical): a record under the verifier's
//    prefix, then a page. The cursor moves only after both; a lane it cannot read, or a page it cannot send, leaves
//    the minutes to the next run. A lane whose newest receipts hold failed receives is failing to read its queues, not
//    being silenced: its events stay on the queue, so the minutes are held and LANE_RECEIVE_FAULT pages once for the
//    episode, naming the error class. Only a lane that reads and still lacks an event is LANE_SUPPRESSED.
//
// The intake never acts and never decides an act: it writes only under defend/intake/ and pages. A stalled intake is
// loud without its code: the queue's oldest message ages, and wardensec-defend-intake-backlog pages.

import type { ObsLine } from "../../obs/line.js";
import { HISTORY_PREFIX } from "../../rules/clauses/creation-history.js";
import { own } from "../../rules/clauses/event-fields.js";
import { fanoutReads } from "../../rules/clauses/LR-04.js";
import type { PagerTopic } from "../echo.js";
import { triggerName } from "../follow/match.js";
import { readEnv, type VerifierEnv } from "../inputs.js";
import type { VerifierAws } from "../ports.js";
import { keepsPolicyWrite } from "../standing/known-policies.js";
import { authenticEvent, type IntakeReject, type IntakeScope, mutationEvent, successfulMutation } from "./authentic.js";
import * as events from "./event-index.js";

const MINUTE_MS = 60_000;

/** One received message: what the intake reads of it. */
export interface IntakeMessage {
  readonly receiptHandle: string;
  readonly body: string;
}

export interface IntakeQueue {
  /** Up to `max` messages without waiting; an empty answer means the queue is drained for now. */
  receive(max: number): Promise<readonly IntakeMessage[]>;
  /** Deletes by receipt handle, asking `canStartBatch` before each batch; answers how many it did not delete. */
  delete(handles: readonly string[], canStartBatch?: () => boolean): Promise<number>;
}

export interface IntakePorts {
  readonly queue: IntakeQueue;
  readonly store: events.IntakeStore;
  readonly lane: events.LaneReader;
  readonly pager: PagerTopic;
  /** Defend scope from the kernel's fold; null when the authority cannot be read or Defend is off. */
  scope(): Promise<IntakeScope | null>;
}

/** What the warm process keeps between runs. */
export interface IntakeMemo {
  readonly lane: events.LaneIds;
}

export interface IntakeOptions {
  /** Messages in one run; at most INDEX_MAX_ENTRIES. */
  readonly maxMessages?: number;
  /** Milliseconds of receiving in one run. */
  readonly receiveBudgetMs?: number;
  /** Minutes the lane comparison checks in one run. */
  readonly maxCheckMinutes?: number;
}

export const INTAKE_MAX_MESSAGES = 10_000;
export const INTAKE_RECEIVE_BUDGET_MS = 25_000;
// The deployed intake has a 60 s timeout. Its last 10 s are for in-flight work and the caller.
const INTAKE_START_WINDOW_MS = 50_000;
export const INTAKE_MAX_CHECK_MINUTES = 30;
/** How far back the lane is read for an event CloudTrail delivered late. */
const LANE_LOOKBACK_MAX_MS = 6 * 3_600_000;
/** Events named on one page; the record holds them all. */
const PAGE_EVENTS_MAX = 10;

export type IntakeOutcome = "ok" | "no_scope" | "receive_failed" | "index_failed" | "delete_failed" | "page_failed";
export type CheckOutcome =
  | "ok"
  | "waiting"
  | "skipped"
  | "cursor_unread"
  | "cursor_failed"
  | "index_unread"
  | "lane_unread"
  // the lane's own receipts say it is failing to read its queues: the minutes are held, never called a suppression.
  | "lane_faulting"
  | "record_failed"
  | "page_failed";

export interface IntakeResult {
  readonly outcome: IntakeOutcome;
  readonly drained: boolean;
  readonly received: number;
  readonly indexed: number;
  readonly unindexed: number;
  readonly rejected: Readonly<Partial<Record<IntakeReject, number>>>;
  readonly deleted: number;
  readonly delete_failed: number;
  readonly check: CheckOutcome;
  /** The last minute the lane comparison has checked, after this run; null when unknown. */
  readonly checked_through: string | null;
  readonly suppressed: number;
  /** Assume and mint bodies this run's bodies object dropped at its byte cap (DEFEND_WITNESS_CAPPED). */
  readonly bodies_capped: number;
}

function succeeded(detail: unknown): boolean {
  return (own(detail, "errorCode") ?? null) === null;
}

/** The page for a capped bodies object: closed fields only. */
export function cappedPage(indexKey: string, capped: number): string {
  return [
    "ALERT",
    `DEFEND_WITNESS_CAPPED (critical): the verifier's intake dropped ${capped} assume and mint record${capped === 1 ? "" : "s"} at its size cap. Night watch's fan-out trigger cannot be proved for this minute and will hold.`,
    `Record: ${indexKey}`,
    "Runbook: R-defend-audit",
  ].join("\n");
}

/** One run. Never throws: every failure is a closed outcome the caller logs. */
export async function runIntake(
  ports: IntakePorts,
  memo: IntakeMemo,
  now: () => number,
  opts: IntakeOptions = {},
): Promise<IntakeResult> {
  const maxMessages = Math.min(opts.maxMessages ?? INTAKE_MAX_MESSAGES, events.INDEX_MAX_ENTRIES);
  const budget = Math.min(opts.receiveBudgetMs ?? INTAKE_RECEIVE_BUDGET_MS, INTAKE_RECEIVE_BUDGET_MS);
  const lastStart = now() + INTAKE_START_WINDOW_MS;
  const canStartBatch = () => now() <= lastStart;
  const rejected: Partial<Record<IntakeReject, number>> = {};
  const base = {
    drained: false,
    received: 0,
    indexed: 0,
    unindexed: 0,
    rejected,
    deleted: 0,
    delete_failed: 0,
    check: "skipped" as CheckOutcome,
    checked_through: null,
    suppressed: 0,
    bodies_capped: 0,
  };

  const scope = await ports.scope().catch(() => null);
  if (scope === null) return { ...base, outcome: "no_scope" };

  // 1-2. Receive and hold each body to step 3.
  const start = now();
  const handles: string[] = [];
  const entries: events.IndexEntry[] = [];
  const bodies: string[] = [];
  // Preserve the existing order and follow witnesses first. Optional mutations use only spare space.
  const mutations: string[] = [];
  let extraBytes = 0;
  let outcome: IntakeOutcome = "ok";
  while (handles.length < maxMessages && canStartBatch() && now() - start < budget) {
    const batch = await ports.queue.receive(Math.min(10, maxMessages - handles.length)).catch(() => null);
    if (batch === null) {
      outcome = "receive_failed";
      break;
    }
    if (batch.length === 0) {
      base.drained = true;
      break;
    }
    for (const m of batch) {
      handles.push(m.receiptHandle);
      const a = authenticEvent(m.body, scope);
      if (a.ok) {
        entries.push(events.entryOf(a.event));
        // Successful policy writes, mint evidence and follow triggers take priority over optional mutation bodies.
        const kept =
          keepsPolicyWrite(a.event.event_source, a.event.event_name) ||
          fanoutReads(a.event.event_source, a.event.event_name) ||
          triggerName(a.event.event_name) !== null;
        const mutation = mutationEvent(a.event.event_name);
        if (mutation && !successfulMutation(a.event)) continue;
        if (kept && succeeded(a.event.detail)) bodies.push(m.body);
        else if (mutation) {
          const bytes = Buffer.byteLength(m.body, "utf8");
          if (bytes <= 64 * 1024 && extraBytes + bytes <= 1024 * 1024) {
            mutations.push(m.body);
            extraBytes += bytes;
          }
        }
      } else rejected[a.reason] = (rejected[a.reason] ?? 0) + 1;
    }
  }
  base.received = handles.length;

  // 3. Persist before delete.
  let deletable = handles;
  if (entries.length > 0) {
    const key = await events.writeIndex(ports.store, events.floorMinute(now()), entries);
    // The bodies LR-04's clause replays, beside the index object; unwritten, nothing is deleted either.
    // An omitted mutation has no matching indexed body, so it can never justify a lower approval.
    let room = events.BODIES_MAX_BYTES - bodies.reduce((n, b) => n + Buffer.byteLength(b, "utf8"), 0);
    for (const body of mutations) {
      const bytes = Buffer.byteLength(body, "utf8");
      if (bytes > room) continue;
      bodies.push(body);
      room -= bytes;
    }
    const capped = key === null ? null : await events.writeBodies(ports.store, key, bodies);
    if (key === null || capped === null) {
      base.unindexed = entries.length;
      deletable = [];
      outcome = "index_failed";
    } else {
      base.indexed = entries.length;
      if (capped > 0) {
        // The witness over this minute will say nothing: never quiet about it (principle 6).
        base.bodies_capped = capped;
        try {
          await ports.pager.publish("Warden ALERT DEFEND_WITNESS_CAPPED", cappedPage(key, capped));
        } catch {
          outcome = "page_failed";
        }
      }
    }
  }
  if (deletable.length > 0) {
    const failed = await ports.queue.delete(deletable, canStartBatch).catch(() => deletable.length);
    base.deleted = deletable.length - failed;
    base.delete_failed = failed;
    if (failed > 0 && outcome === "ok") outcome = "delete_failed";
  }

  // 4. The lane comparison.
  if (!canStartBatch()) return { ...base, outcome };
  const check = await compareWithLane(ports, memo, now(), opts.maxCheckMinutes ?? INTAKE_MAX_CHECK_MINUTES);
  return { ...base, outcome, ...check };
}

async function compareWithLane(
  ports: IntakePorts,
  memo: IntakeMemo,
  nowMs: number,
  maxMinutes: number,
): Promise<{ check: CheckOutcome; checked_through: string | null; suppressed: number }> {
  const done = (check: CheckOutcome, through: number | null, suppressed = 0) => ({
    check,
    checked_through: through === null ? null : events.minuteName(through),
    suppressed,
  });
  // The last minute whose events the lane has had time to keep.
  const ripe = events.floorMinute(nowMs - events.LANE_HORIZON_MS);
  const cursor: events.Cursor | null | "unread" = await events.readCursor(ports.store);
  if (cursor === "unread") return done("cursor_unread", null);
  if (cursor === null) {
    // First run: nothing was indexed before now, so nothing before the horizon is owed a check.
    return (await events.writeCursor(ports.store, null, ripe)) ? done("waiting", ripe) : done("cursor_failed", null);
  }
  const from = cursor.checked_through_ms + MINUTE_MS;
  if (from > ripe) return done("waiting", cursor.checked_through_ms);
  const through = Math.min(ripe, from + (maxMinutes - 1) * MINUTE_MS);

  const index = await events.readIndex(ports.store, from, through);
  if (!index.complete) return done("index_unread", cursor.checked_through_ms);
  let earliest = from;
  for (const e of index.entries.values()) earliest = Math.min(earliest, Date.parse(e.event_time));
  const laneFrom = Math.max(earliest, from - LANE_LOOKBACK_MAX_MS) - events.LANE_SKEW_MS;
  if (index.entries.size > 0 && !(await memo.lane.refresh(ports.lane, laneFrom, nowMs))) {
    return done("lane_unread", cursor.checked_through_ms);
  }
  const missing = index.entries.size === 0 ? [] : memo.lane.missing(index.entries.values());
  if ((await laneFaultHold(ports, from, through, missing.length, nowMs)) === "hold") {
    return done("lane_faulting", cursor.checked_through_ms);
  }

  if (missing.length > 0) {
    const key = events.suppressedKey(through);
    try {
      const put = await ports.store.putIfAbsent(key, events.serialiseSuppressed(from, through, missing));
      if (put === "conflict") return done("record_failed", cursor.checked_through_ms, missing.length);
    } catch {
      return done("record_failed", cursor.checked_through_ms, missing.length);
    }
    try {
      await ports.pager.publish("Warden ALERT LANE_SUPPRESSED", suppressedPage(from, through, missing, key));
    } catch {
      return done("page_failed", cursor.checked_through_ms, missing.length);
    }
  }
  if (!(await events.writeCursor(ports.store, cursor, through))) {
    return done("cursor_failed", cursor.checked_through_ms, missing.length);
  }
  return done("ok", through, missing.length);
}

// Whether the lane is failing to read its queues (F175), and the one notice per episode: paged when the episode starts,
// then held quiet in defend/intake/lane-fault.json until a run finds the lane reading again. A notice state that
// cannot be read or written is paged again rather than left quiet. Unreadable receipts change nothing: the comparison
// goes on as before.
async function laneFaultHold(
  ports: IntakePorts,
  fromMs: number,
  throughMs: number,
  missing: number,
  nowMs: number,
): Promise<"hold" | "go"> {
  const fault = missing === 0 ? null : await events.laneReceiveFaults(ports.lane, nowMs);
  const state = await events.readLaneFault(ports.store);
  if (fault === null || fault === "unread") {
    if (fault === null && state !== null && state !== "unread" && state.faulting) {
      await events.writeLaneFault(ports.store, state, false, nowMs);
    }
    return "go";
  }
  if (state === "unread" || !state?.faulting) {
    try {
      await ports.pager.publish("Warden ALERT LANE_RECEIVE_FAULT", laneFaultPage(fromMs, throughMs, missing, fault));
    } catch {
      return "hold";
    }
    await events.writeLaneFault(ports.store, state === "unread" ? null : state, true, nowMs);
  }
  return "hold";
}

/** The lane-fault page: counts and a closed class only. */
export function laneFaultPage(fromMs: number, throughMs: number, missing: number, f: events.LaneReceiveFault): string {
  return [
    "ALERT",
    `LANE_RECEIVE_FAULT (high): the live-event reader is failing to read its queues. ${f.cycles} of its cycles in the last 5 minutes failed a receive (${f.class}; failed receives: priority queue ${f.priority}, lane queue ${f.lane}).`,
    `AWS delivered ${missing} event${missing === 1 ? "" : "s"} it has not kept yet. They stay on the queue, and the intake holds these minutes until the reader reads again. This is the reader's own fault, not someone silencing it: if its receives succeed and events are still missing, LANE_SUPPRESSED follows.`,
    `Minutes: ${events.minuteName(fromMs)} to ${events.minuteName(throughMs)}`,
    "Runbook: R-14",
  ].join("\n");
}

/** The page: closed fields only, each already held to its shape by step 3 and the index parser. */
export function suppressedPage(
  fromMs: number,
  throughMs: number,
  missing: readonly events.IndexEntry[],
  key: string,
): string {
  const lines = [
    "ALERT",
    `LANE_SUPPRESSED (critical): AWS delivered ${missing.length} event${missing.length === 1 ? "" : "s"} to the hub that the live-event reader never kept. Someone may be silencing the live-event reader selectively.`,
    `Minutes: ${events.minuteName(fromMs)} to ${events.minuteName(throughMs)}`,
  ];
  for (const e of missing.slice(0, PAGE_EVENTS_MAX)) {
    lines.push(`Event: ${e.event_name} ${e.event_id} account ${e.account} ${e.region} at ${e.event_time}`);
  }
  if (missing.length > PAGE_EVENTS_MAX) lines.push(`And ${missing.length - PAGE_EVENTS_MAX} more.`);
  lines.push(`Record: ${key}`, "Runbook: R-14");
  return lines.join("\n");
}

/** The one line a run writes: counts and closed outcomes only. */
export function logIntake(log: ObsLine, r: IntakeResult): void {
  const { outcome, received, indexed, unindexed, rejected, deleted, delete_failed, check, suppressed, bodies_capped } =
    r;
  if (suppressed > 0) {
    log.error("defend.intake.suppressed", {
      outcome,
      received,
      indexed,
      unindexed,
      rejected,
      deleted,
      delete_failed,
      check,
      suppressed,
      bodies_capped,
    });
  } else if (outcome === "ok" && bodies_capped === 0 && (check === "ok" || check === "waiting")) {
    log.info("defend.intake.finished", {
      outcome,
      received,
      indexed,
      unindexed,
      rejected,
      deleted,
      delete_failed,
      check,
      suppressed,
      bodies_capped,
    });
  } else {
    log.warn("defend.intake.finished", {
      outcome,
      received,
      indexed,
      unindexed,
      rejected,
      deleted,
      delete_failed,
      check,
      suppressed,
      bodies_capped,
    });
  }
}

export interface IntakeHandlerDeps {
  readonly env: () => Readonly<Record<string, string | undefined>>;
  /** The run's ports over the template's environment; null until the verifier's AWS clients exist. */
  readonly ports: (env: VerifierEnv) => IntakePorts | null;
  readonly memo: IntakeMemo;
  readonly log: ObsLine;
  readonly now: () => number;
}

/**
 * The Lambda entry's body. The wake's payload is never read. An environment the verifier would refuse is refused here
 * too; with no ports the run reads nothing, and the queue's age pages.
 */
export async function intakeWake(d: IntakeHandlerDeps): Promise<IntakeResult | null> {
  const env = readEnv(d.env());
  if (!env.ok) {
    d.log.error("defend.env.refused", { reason: env.reason });
    return null;
  }
  const ports = d.ports(env.env);
  if (ports === null) {
    d.log.warn("defend.intake.finished", { outcome: "unwired" });
    return null;
  }
  const r = await runIntake(ports, d.memo, d.now);
  logIntake(d.log, r);
  return r;
}

// ---- the AWS adapters (src/awslite; builds the clients in the enclave) ----------------------------------------
// The verifier is layer 0: the calls it makes are restated here, and src/awslite's clients satisfy them.

/** Keep the intake and plan readers on the verifier's client contracts, narrowed to the operations they use. */
export type IntakeSqs = VerifierAws["sqs"];
export type IntakeS3 = Pick<VerifierAws["s3"], "putObjectIfAbsent" | "putObjectIfMatch" | "getObject" | "listObjects">;
export type IntakeSns = VerifierAws["sns"];

const QUEUE_ARN = /^arn:(aws(?:-[a-z]+)*):sqs:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):([A-Za-z0-9_-]{1,80})$/;

/** The queue's URL from the template's ARN. */
export function queueUrlOf(arn: string): string {
  const m = QUEUE_ARN.exec(arn);
  if (m === null) throw new RangeError("not a queue ARN");
  const domain = m[1] === "aws-cn" ? "amazonaws.com.cn" : "amazonaws.com";
  return `https://sqs.${m[2]}.${domain}/${m[3]}/${m[4]}`;
}

export function sqsIntakeQueue(sqs: IntakeSqs, url: string): IntakeQueue {
  return {
    async receive(max) {
      const got = await sqs.receiveMessage(url, {
        maxNumberOfMessages: Math.max(1, Math.min(10, max)),
        waitTimeSeconds: 0,
      });
      return got.map((m) => ({ receiptHandle: m.receiptHandle, body: m.body }));
    },
    async delete(handles, canStartBatch) {
      let next = 0;
      let deleted = 0;
      const worker = async () => {
        while (next < handles.length && (canStartBatch?.() ?? true)) {
          const batch = handles.slice(next, next + 10).map((receiptHandle, n) => ({ id: `m${n}`, receiptHandle }));
          next += batch.length;
          // SQS redelivers every message whose deletion the answer does not confirm.
          const answer = await sqs.deleteMessageBatch(url, batch).catch(() => null);
          deleted += batch.filter(({ id }) => answer?.deleted.includes(id)).length;
        }
      };
      // Four batches at once under a deadline. A caller without one keeps the serial order.
      await Promise.all(Array.from({ length: canStartBatch === undefined ? 1 : 4 }, worker));
      return handles.length - deleted;
    },
  };
}

function notFound(e: unknown): boolean {
  const err = e as { status?: unknown; code?: unknown };
  return err?.status === 404 && err.code === "NoSuchKey";
}

async function relKeys(s3: Pick<IntakeS3, "listObjects">, bucket: string, root: string, prefix: string) {
  const keys: string[] = [];
  let token: string | undefined;
  for (let page = 0; page < 1_000; page++) {
    const p = await s3.listObjects(bucket, { prefix: root + prefix, continuationToken: token });
    for (const { key } of p.entries) if (key.startsWith(root)) keys.push(key.slice(root.length));
    if (!p.truncated) return keys;
    if (p.nextContinuationToken === null) break;
    token = p.nextContinuationToken;
  }
  throw new RangeError("listing did not end");
}

export function s3IntakeStore(s3: IntakeS3, bucket: string, root: string, maxBytes?: number): events.IntakeStore {
  const json = { contentType: "application/json" } as const;
  return {
    async putIfAbsent(key, body) {
      const r = await s3.putObjectIfAbsent(bucket, `${root}${key}`, Buffer.from(body, "utf8"), json);
      return r.ok ? "ok" : r.reason;
    },
    async putIfMatch(key, body, etag) {
      const r = await s3.putObjectIfMatch(bucket, `${root}${key}`, Buffer.from(body, "utf8"), etag, json);
      return r.ok ? "ok" : r.reason;
    },
    async get(key) {
      try {
        const o = await s3.getObject(bucket, `${root}${key}`, {
          maxBytes: key.startsWith(HISTORY_PREFIX)
            ? maxBytes
            : key.endsWith(".cases.json")
              ? 4 * 1024 * 1024
              : undefined,
        });
        if (o.etag === null) throw new RangeError("no etag");
        return { text: o.body.toString("utf8"), etag: o.etag };
      } catch (e) {
        if (notFound(e)) return null;
        throw e;
      }
    },
    list: (prefix) => relKeys(s3, bucket, root, prefix),
  };
}

export function s3LaneReader(
  s3: Pick<IntakeS3, "getObject" | "listObjects">,
  bucket: string,
  root: string,
): events.LaneReader {
  return {
    list: (prefix) => relKeys(s3, bucket, root, prefix),
    async get(key) {
      return (await s3.getObject(bucket, `${root}${key}`, { maxBytes: 64 * 1024 * 1024 })).body;
    },
  };
}

export function snsPager(sns: IntakeSns, topicArn: string): PagerTopic {
  return {
    async publish(subject, message) {
      await sns.publish(topicArn, message, { subject });
    },
  };
}
