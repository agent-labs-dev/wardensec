import { optionalWrite, type WriteOutcome } from "../state/optional-details.js";
// The lane drain: one cycle of `warden lane`. It never writes anything else (Principle 3).

import { createHmac } from "node:crypto";
import { gzipSync } from "node:zlib";
import { parseStrict } from "../authority/kernel/strictjson.js";
import { AwsError, ProxyRefusedError, safeErrorCode, TransportError } from "../awslite/http.js";
import { JsonError } from "../awslite/json.js";
import { ProtocolInputError } from "../awslite/protocol.js";
import type { S3Client } from "../awslite/s3.js";
import { ShapeError } from "../awslite/shape.js";
import { SigningError } from "../awslite/sigv4.js";
import type { CloudTrailClient } from "../awslite/svc/cloudtrail.js";
import type { ServiceOptions } from "../awslite/svc/service.js";
import {
  type DeleteBatchResult,
  type DeleteEntry,
  type QueueMessage,
  type ReceiveOptions,
  type SqsClient,
  sqsClient,
} from "../awslite/svc/sqs.js";
import { XmlError } from "../awslite/xml.js";
import {
  ECR_DETAIL_TYPE,
  type EcrEventReject,
  type EcrImageEvent,
  parseEcrImageAction,
} from "../collectors/aws/ecr-events.js";
import { mentionsUncarriedCategory, uncarriedCategory } from "../model/lane-forward.js";
import {
  countedHitsKey,
  type LaneCountedHit,
  MAX_COUNTED_HITS_PER_CYCLE,
  serialiseCountedHits,
} from "./counted-hits.js";
import {
  HIGH_SIGNAL_NAMES,
  type LaneQueueName,
  type LaneScope,
  type OmittableField,
  objectLine,
  parseLaneMessage,
  type RejectHint,
  type RejectReason,
  sentTimestamp,
  type TrailEvent,
} from "./event.js";
import {
  acceptEvent,
  EVENT_RETRY_BOUND_MS,
  type EventAdmission,
  type EventOutcome,
  EventWorkIndex,
  finishEvent,
  freezeRuleAnswer,
  imageEventKey,
  trailIdentity,
  workIndexKey,
} from "./event-outcome.js";
import {
  type CustomReceiptFacts,
  cycleHourPath,
  type HandOffCounts,
  isoSeconds,
  type LaneReceipt,
  RECEIVE_FAULT_CLASSES,
  ReceiptTally,
  receiptKey,
  serialiseReceipt,
} from "./receipt.js";

// A rule's answer on one event, and the rule set, are (src/lane/rules/).
import { type LaneHit, LaneRulesFault, type Severity } from "./rules/lr-shared.js";
import { HANDED_OFF } from "./seeds.js";

export type { LaneHit, Severity };

/** Where an admitted event came from: its message's SQS SentTimestamp and the events/ object its batch is written to. */
export interface EventArrival {
  readonly sentMs: number | null;
  readonly receiveCount?: string;
  readonly acceptedOnFirstDelivery?: true;
  readonly objectKey: string;
}
export type LaneRules = (
  event: TrailEvent,
  arrival?: EventArrival,
  unobserved?: (rule: string) => void,
) => readonly LaneHit[] | Promise<readonly LaneHit[]>;
// Stored rule answers belong to one event. Bind its account here, including when replaying an older answer.
export type ScopedLaneHit = LaneHit & { readonly account: string };
export type LaneHandOff = (hits: readonly ScopedLaneHit[]) => Promise<
  HandOffCounts & {
    readonly unwritten?: ReadonlySet<string>;
    readonly suppressed?: ReadonlyMap<string, readonly string[]>;
  }
>;

export interface FetchRequest {
  readonly account: string;
  readonly region: string;
  readonly eventId: string | null;
  readonly eventName: string;
  readonly eventTime: string | null;
}
export type FetchOutcome = "found" | "not_found" | "throttled" | "refused" | "failed" | "unreachable";
export type LaneFetch = (r: FetchRequest) => Promise<FetchOutcome>;

export type LaneFindingCode = "LANE_REJECT_HIGH_SIGNAL" | "LANE_PARTIAL_HIGH_SIGNAL" | "LANE_RULE_FAULT";

export interface LaneFinding {
  readonly code: LaneFindingCode;
  readonly severity: "high";
  readonly account: string | null;
  readonly region: string | null;
  readonly eventName: string | null;
  readonly eventId: string | null;
  readonly reject: RejectReason | null;
  readonly omitted: readonly OmittableField[];
  // The LookupEvents fetch: null when none was due (a rule fault).
  readonly fetch: FetchOutcome | null;
}

export interface LaneQueueClient {
  receiveMessage(queueUrl: string, opts?: ReceiveOptions): Promise<readonly QueueMessage[]>;
  deleteMessageBatch(queueUrl: string, entries: readonly DeleteEntry[]): Promise<DeleteBatchResult>;
}

export type StorePut = { readonly ok: true } | { readonly ok: false; readonly reason: "exists" | "conflict" };

export interface LaneObjectStore {
  get(key: string, maxBytes?: number): Promise<Uint8Array | null>;
  putIfAbsent(key: string, body: Uint8Array): Promise<StorePut>;
}

/** One queue's receives in a cycle: the calls made and how many of them failed. */
export interface QueueReceives {
  calls: number;
  failed: number;
}

export interface LaneFaults {
  receive: number;
  /** The receives by queue, so a fault on one queue is told apart from a fault on both. */
  receives: Record<LaneQueueName, QueueReceives>;
  /** The first receive fault of the cycle: the error's class from a closed list, and its code (receiveFault). */
  receiveClass?: string;
  receiveCode?: string;
  /** Receives the proxy refused in a start-up cycle: not receive faults. */
  startup: number;
  persist: number;
  delete: number;
  fetch: number;
  receipt: number;
}

export { RECEIVE_FAULT_CLASSES };

// A public label, not a secret: it keeps this digest apart from every other hash of the same text.
const RECEIVE_DIGEST_KEY = "wardensec.lane.receive_fault.v1";

/**
 * What a failed receive was, for one log field pair: the class from a closed list and a code. The code is AWS's error
 * code for an AwsError, the failure word for a transport error, and for a class whose text the product fixes (signing,
 * protocol input) a keyed digest of the message (32 hex), so a local reproduction can be matched without the text on a
 * line. Any other error has code "none".
 */
export function receiveFault(e: unknown): { class: (typeof RECEIVE_FAULT_CLASSES)[number]; code: string } {
  const digest = (m: string): string =>
    createHmac("sha256", RECEIVE_DIGEST_KEY).update(m, "utf8").digest("hex").slice(0, 32);
  if (e instanceof AwsError) return { class: "AwsError", code: safeErrorCode(e.code) };
  if (e instanceof TransportError) {
    return { class: e instanceof ProxyRefusedError ? "ProxyRefusedError" : "TransportError", code: e.failure };
  }
  if (e instanceof SigningError) return { class: "SigningError", code: digest(e.message) };
  if (e instanceof ProtocolInputError) return { class: "ProtocolInputError", code: digest(e.message) };
  if (e instanceof JsonError) return { class: "JsonError", code: "none" };
  if (e instanceof ShapeError) return { class: "ShapeError", code: "none" };
  if (e instanceof XmlError) return { class: "XmlError", code: "none" };
  if (e instanceof TypeError) return { class: "TypeError", code: "none" };
  if (e instanceof RangeError) return { class: "RangeError", code: "none" };
  if (e instanceof Error) return { class: "Error", code: "none" };
  return { class: "non_error", code: "none" };
}

// The stages that make a whole cycle fail, and so pace the lane. A fetch fault (one message's CloudTrail read) and a
// delete fault are counted in the receipt and left to the warn line: one bad item must not slow a healthy lane.
const CYCLE_FAILURE_STAGES: readonly LaneFaultStage[] = ["receive", "persist", "receipt"];

/** The stage a cycle's first fault was in, in the order the cycle reaches them. */
export type LaneFaultStage = "receive" | "persist" | "delete" | "fetch" | "receipt";

/** Why a cycle was not clean: the stage of its first fault and the error that fault threw, if it threw one. */
export interface CycleFailure {
  readonly stage: LaneFaultStage;
  readonly error: unknown;
}

export interface CycleInput {
  readonly countedHitOutcome?: (rule: string, outcome: WriteOutcome) => void;
  readonly cycleId: string;
  readonly clock: () => number;
  // The cycle's wall budget; 55 s by default.
  readonly budgetMs?: number;
  readonly scope: LaneScope;
  readonly queues: { readonly priority: string; readonly lane: string };
  readonly sqs: LaneQueueClient;
  readonly store: LaneObjectStore;
  readonly seen: SeenIds;
  readonly rules: LaneRules;
  readonly fetch: LaneFetch;
  readonly handOff?: LaneHandOff;
  readonly writeCustom?: (
    events: readonly TrailEvent[],
    recordHits: (e: TrailEvent, rules: readonly string[]) => void,
  ) => Promise<ReadonlySet<string>>;
  // Concurrent long polls on the lane queue, 1 to 4 (default 4).
  readonly concurrency?: number;
  // Asked before every receive, again when a receive returns, before each batch, each fetch and each hand-off: true
  // ends the cycle there (the lane's lease is lost, or the pod is stopping).
  readonly stop?: () => boolean;
  // When the lease stops being one this pod can count on (ms, lease.ts holdUntil): a long poll is started only to end
  // before it, so no round can return past the point where another pod could have taken over.
  readonly holdUntil?: () => number;
  readonly embeddedEks?: boolean;
  // the customer event rules' cycle, read once when the receipt is figured (after the last event).
  readonly customReceipt?: () => CustomReceiptFacts;
  // runLane's start-up window: the pod's egress may not admit it yet.
  readonly startup?: boolean;
  // When the unbroken run of cycles egress refused began, if one runs into this cycle.
  readonly refusedSince?: number;
}

/** One CloudTrail event the priority queue delivered: whether this copy was the one kept, or one already kept. */
export interface PriorityArrival {
  readonly eventId: string;
  readonly account: string;
  readonly region: string;
  readonly kept: "new" | "duplicate" | "unpersisted";
}

export interface CycleResult {
  readonly receipt: LaneReceipt;
  readonly priority: readonly PriorityArrival[];
  readonly hits: readonly ScopedLaneHit[];
  readonly findings: readonly LaneFinding[];
  readonly faults: Readonly<LaneFaults>;
  // The first whole-cycle fault's stage and error (receive, persist, receipt; null otherwise): the pacing and the one warn line read it.
  readonly failure: CycleFailure | null;
  // ECR Image Action events: the one detail type the forwarders send that is not CloudTrail's.
  readonly ecr: readonly EcrImageEvent[];
  // Data events deleted unread: counted here for the log, stored nowhere.
  readonly dataEvents: number;
}

const field = (v: unknown, key: string): unknown =>
  typeof v === "object" && v !== null && !Array.isArray(v) && Object.hasOwn(v, key)
    ? (v as Record<string, unknown>)[key]
    : undefined;

/**
 * Whether a message is a CloudTrail data event. The hub's rules leave these out; one still arrives from a queue filled
 * before the rules were updated, or from a hub stack that is behind this release.
 */
function isDataEvent(body: string): boolean {
  if (!mentionsUncarriedCategory(body)) return false;
  const parsed = parseStrict(body);
  return parsed.ok && uncarriedCategory(field(field(parsed.value, "detail"), "eventCategory"));
}

// An ECR push or delete as the member forwarder sends it, or null when the message is not one (a CloudTrail event that
// merely mentions the name goes on to the CloudTrail parse).
const ECR_REJECT: Readonly<Record<EcrEventReject, RejectReason | null>> = {
  too_large: "oversize",
  malformed: null,
  source: null,
  detail_type: null,
  account: "account_scope",
  region: "region_scope",
  result: "core",
  action: "core",
  repository: "core",
  digest: "core",
};

export function laneEcrEvent(
  body: string,
  scope: LaneScope,
): { ok: true; event: EcrImageEvent } | { ok: false; reason: RejectReason } | null {
  if (typeof body !== "string" || !body.includes(`"${ECR_DETAIL_TYPE}"`)) return null;
  const r = parseEcrImageAction(body, scope);
  if (r.ok) return r;
  const reason = ECR_REJECT[r.reason];
  return reason === null ? null : { ok: false, reason };
}

// About a minute: each batch is persisted as it is received, and the cycle's hand-off (hits, seeds, cases) and its
// receipt come at its end, so a change the lane sees is handed on within a minute or so.
export const CYCLE_BUDGET_MS = 55_000;
// At the default queue visibility the thirteenth delivery starts after one hour. Shorter EKS receives check elapsed time.
const OUTPUT_REJECT_DELIVERY = 13;
const MAX_WAIT_S = 20;
// The longest poll plus ten seconds: awslite's 10-second default would refuse a 20-second lane poll.
export const LANE_SQS_DEADLINE_MS = (MAX_WAIT_S + 10) * 1000;

/** The SQS client the lane drains with: one whose deadline outlasts the cycle's longest poll. */
export function laneSqsClient(opts: ServiceOptions): SqsClient {
  return sqsClient({ ...opts, deadlineMs: Math.max(opts.deadlineMs ?? 0, LANE_SQS_DEADLINE_MS) });
}
// A long poll is started only when it can end this long before the cycle's end.
const WAIT_MARGIN_MS = 1_000;

// The 24-hour id set: account and event id → when their outputs were persisted.
const SEEN_KEY = /^\d{12}:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export class SeenIds {
  static readonly TTL_MS = 24 * 3600_000;
  private readonly ids = new Map<string, number>();
  private readonly max: number;
  private evicted = 0;

  constructor(opts: { readonly maxEntries?: number } = {}) {
    this.max = opts.maxEntries ?? 500_000;
  }

  static restore(entries: readonly (readonly [string, number])[], now: number): SeenIds {
    const s = new SeenIds();
    for (const [k, at] of entries) {
      if (SEEN_KEY.test(k) && Number.isFinite(at) && now - at < SeenIds.TTL_MS) s.put(k, at);
    }
    return s;
  }

  get size(): number {
    return this.ids.size;
  }

  has(account: string, eventId: string): boolean {
    return this.ids.has(`${account}:${eventId}`);
  }

  add(account: string, eventId: string, at: number): void {
    this.put(`${account}:${eventId}`, at);
  }

  private put(key: string, at: number): void {
    this.ids.delete(key);
    this.ids.set(key, at);
    while (this.ids.size > this.max) {
      const oldest = this.ids.keys().next().value;
      if (oldest === undefined) break;
      this.ids.delete(oldest);
      this.evicted++;
    }
  }

  /** How many ids the ceiling dropped (never by age) since the last call; resets the count. */
  takeEvicted(): number {
    const n = this.evicted;
    this.evicted = 0;
    return n;
  }

  prune(now: number): void {
    for (const [k, at] of this.ids) {
      if (now - at < SeenIds.TTL_MS) break;
      this.ids.delete(k);
    }
  }

  entries(): (readonly [string, number])[] {
    return [...this.ids];
  }
}

interface Kept {
  readonly msg: QueueMessage;
  readonly line: string;
}

interface AcceptedEvent extends Kept {
  readonly identity: string;
}

export async function runCycle(input: CycleInput): Promise<CycleResult> {
  const { clock, sqs, store, scope, seen } = input;
  const started = clock();
  const deadline = started + (input.budgetMs ?? CYCLE_BUDGET_MS);
  const concurrency = Math.min(4, Math.max(1, Math.floor(input.concurrency ?? 4)));
  const hour = cycleHourPath(input.cycleId);
  const tally = new ReceiptTally(input.cycleId, started);
  const hits: ScopedLaneHit[] = [];
  const countedHits = new Map<string, LaneCountedHit[]>();
  let countedTotal = 0;
  const findings: LaneFinding[] = [];
  const ecr: EcrImageEvent[] = [];
  const priority: PriorityArrival[] = [];
  let dataEvents = 0;
  const faults: LaneFaults = {
    receive: 0,
    receives: { priority: { calls: 0, failed: 0 }, lane: { calls: 0, failed: 0 } },
    startup: 0,
    persist: 0,
    delete: 0,
    fetch: 0,
    receipt: 0,
  };
  const thrown: { [K in LaneFaultStage]?: unknown } = {};
  let seq = 0;
  seen.prune(started);

  async function fetchFor(r: FetchRequest | null): Promise<FetchOutcome> {
    if (r === null) return "unreachable";
    try {
      return await input.fetch(r);
    } catch (e) {
      faults.fetch++;
      thrown.fetch ??= e;
      return "failed";
    }
  }

  async function put(key: string, lines: readonly string[]): Promise<boolean> {
    try {
      const res = await store.putIfAbsent(key, gzipSync(Buffer.from(`${lines.join("\n")}\n`, "utf8")));
      if (res.ok) return true;
    } catch (e) {
      // Counted below; the messages stay on the queue.
      thrown.persist ??= e;
    }
    faults.persist++;
    return false;
  }

  const stopped = (): boolean => input.stop?.() === true;

  async function processBatch(queue: LaneQueueName, url: string, msgs: readonly QueueMessage[]): Promise<void> {
    if (msgs.length === 0 || stopped()) return;
    seq++;
    const name = `${hour}/${input.cycleId}-${String(seq).padStart(4, "0")}.ndjson.gz`;
    const now = clock();
    let oldestAge = 0;
    for (const m of msgs) {
      const sent = sentTimestamp(m.attributes.SentTimestamp);
      if (sent !== null) oldestAge = Math.max(oldestAge, now - sent);
    }
    tally.received(msgs.length, oldestAge);

    const kept: AcceptedEvent[] = [];
    const duplicates: { msg: QueueMessage; event: TrailEvent }[] = [];
    const rejects: Kept[] = [];
    const ending: { outcome: EventOutcome; messages: readonly QueueMessage[]; afterReject?: true }[] = [];
    const outputRejects = new Set<QueueMessage>();
    const exhausted = new Map<string, QueueMessage>();
    const batchHits: ScopedLaneHit[] = [];
    const accepted: TrailEvent[] = [];
    const inBatch = new Set<string>();
    const ecrKept: AcceptedEvent[] = [];
    const ecrAccepted: EcrImageEvent[] = [];
    const seenAgain: TrailEvent[] = [];
    const pending: { finding: Omit<LaneFinding, "fetch">; fetch: FetchRequest | null }[] = [];
    const deletable: QueueMessage[] = [];

    function reject(m: QueueMessage, reason: RejectReason, h: RejectHint | null): void {
      rejects.push({
        msg: m,
        line: JSON.stringify({
          v: 1,
          queue,
          message_id: m.messageId,
          reason,
          bytes: Buffer.byteLength(m.body, "utf8"),
          body_b64: Buffer.from(m.body, "utf8").toString("base64"),
        }),
      });

      if (h !== null && h.eventName !== null && HIGH_SIGNAL_NAMES.has(h.eventName)) {
        const reachable =
          h.account !== null && h.region !== null && scope.accounts.has(h.account) && scope.regions.has(h.region);
        pending.push({
          finding: {
            code: "LANE_REJECT_HIGH_SIGNAL",
            severity: "high",
            account: h.account,
            region: h.region,
            eventName: h.eventName,
            eventId: h.eventId,
            reject: reason,
            omitted: [],
          },
          fetch:
            reachable && h.account !== null && h.region !== null
              ? {
                  account: h.account,
                  region: h.region,
                  eventId: h.eventId,
                  eventName: h.eventName,
                  eventTime: h.eventTime,
                }
              : null,
        });
      }
    }

    for (const m of msgs) {
      // Before anything that could store it, a reject included: any write here to the state bucket is itself a data
      // event on a trail that records them, and would come back as the next message.
      if (isDataEvent(m.body)) {
        dataEvents++;
        deletable.push(m);
        continue;
      }
      const image = laneEcrEvent(m.body, scope);
      if (image !== null) {
        if (image.ok) {
          ecrKept.push({
            msg: m,
            line: JSON.stringify({ v: 1, queue, message_id: m.messageId, ...image.event }),
            identity: imageEventKey(image.event.account, m.body, m.messageId),
          });
          ecrAccepted.push(image.event);
        } else {
          reject(m, image.reason, null);
        }
        continue;
      }
      const p = parseLaneMessage(m.body, scope);
      if (!p.ok) {
        reject(m, p.reason, p.hint);
        continue;
      }
      const e = p.event;
      const key = `${e.account}:${e.eventId}`;
      const count = m.attributes.ApproximateReceiveCount ?? "";
      const firstReceive = sentTimestamp(m.attributes.ApproximateFirstReceiveTimestamp);
      const retryHourElapsed =
        input.embeddedEks !== true || (firstReceive !== null && now - firstReceive >= EVENT_RETRY_BOUND_MS);
      if (retryHourElapsed && /^[1-9]\d{0,8}$/.test(count) && Number(count) >= OUTPUT_REJECT_DELIVERY)
        exhausted.set(key, m);
      if (seen.has(e.account, e.eventId) || inBatch.has(key)) {
        duplicates.push({ msg: m, event: e });
        seenAgain.push(e);
        continue;
      }
      inBatch.add(key);
      accepted.push(e);
      const sentMs = sentTimestamp(m.attributes.SentTimestamp);
      kept.push({
        msg: m,
        identity: trailIdentity(e.account, e.eventId),
        line: objectLine(e, { queue, messageId: m.messageId, sentMs, body: m.body }),
      });
      if (e.highSignal && e.omitted.length > 0) {
        pending.push({
          finding: {
            code: "LANE_PARTIAL_HIGH_SIGNAL",
            severity: "high",
            account: e.account,
            region: e.region,
            eventName: e.eventName,
            eventId: e.eventId,
            reject: null,
            omitted: e.omitted,
          },
          fetch: {
            account: e.account,
            region: e.region,
            eventId: e.eventId,
            eventName: e.eventName,
            eventTime: e.eventTime,
          },
        });
      }
    }

    const admitBatch = async (items: readonly AcceptedEvent[]): Promise<readonly EventAdmission[] | null> => {
      try {
        return await Promise.all(
          items.map((item) =>
            acceptEvent(store, {
              v: 1,
              identity: item.identity,
              accepted_ms: now,
              first_delivery: item.msg.attributes.ApproximateReceiveCount === "1",
              archive_line: item.line,
            }),
          ),
        );
      } catch (error) {
        faults.persist++;
        thrown.persist ??= error;
        return null;
      }
    };

    // Admission and its obligation share one write. Keep the archive paths the scanners already read.
    const indexed = [...kept, ...ecrKept];
    if (indexed.length > 0) {
      try {
        const index = EventWorkIndex.parse({ v: 1, events: [...new Set(indexed.map((item) => item.identity))] });
        const key = workIndexKey(now, input.cycleId, seq);
        const written = await store.putIfAbsent(key, Buffer.from(JSON.stringify(index)));
        if (!written.ok) throw new Error("Live event index did not persist");
      } catch (error) {
        faults.persist++;
        thrown.persist ??= error;
        return;
      }
    }
    const admissions = await admitBatch(kept);
    const eventsOk =
      admissions !== null &&
      (kept.length === 0 ||
        (await put(
          `events/${name}`,
          admissions.map((item) => item.archive_line),
        )));
    const imageAdmissions = await admitBatch(ecrKept);
    const ecrOk =
      imageAdmissions !== null &&
      (ecrKept.length === 0 ||
        (await put(
          `lane/ecr/${name}`,
          imageAdmissions.map((item) => item.archive_line),
        )));
    if (ecrOk) {
      for (const item of ecrKept) {
        ending.push({
          outcome: {
            v: 1,
            identity: item.identity,
            status: "ruled",
            hit_rules: [],
            suppressed_rules: [],
            failed_rules: [],
          },
          messages: [item.msg],
        });
      }
      ecr.push(...ecrAccepted);
    }
    if (eventsOk && kept.length > 0) {
      tally.persisted(kept.length);
      const hitRules = new Map<string, readonly string[]>();
      const ruleFaults = new Map<string, readonly string[]>();
      const proposed = new Map<string, readonly LaneHit[]>();
      for (const [i, e] of accepted.entries()) {
        tally.accepted(e.account, e.region, e.eventTime, e.readOnly === true ? undefined : e.eventSource);
        if (stopped()) break;
        const k = kept[i] as AcceptedEvent;
        const sentMs = sentTimestamp(k.msg.attributes.SentTimestamp);
        const receiveCount = k.msg.attributes.ApproximateReceiveCount;
        const id = `${e.account}:${e.eventId}`;
        const unobserved: string[] = [];
        let evaluated: readonly LaneHit[];
        try {
          evaluated = await input.rules(
            e,
            {
              sentMs,
              ...(receiveCount === undefined ? {} : { receiveCount }),
              ...(receiveCount !== "1" && admissions[i]?.first_delivery ? { acceptedOnFirstDelivery: true } : {}),
              objectKey: `events/${name}`,
            },
            (rule) => {
              unobserved.push(rule);
            },
          );
          if (unobserved.length > 0) ruleFaults.set(id, unobserved);
        } catch (err) {
          evaluated = err instanceof LaneRulesFault ? err.hits : [];
          ruleFaults.set(id, err instanceof LaneRulesFault ? [...err.rules, ...unobserved] : unobserved);
          pending.push({
            finding: {
              code: "LANE_RULE_FAULT",
              severity: "high",
              account: e.account,
              region: e.region,
              eventName: e.eventName,
              eventId: e.eventId,
              reject: null,
              omitted: [],
            },
            fetch: null,
          });
        }
        proposed.set(id, evaluated);
      }

      const resolved = await Promise.all(
        accepted.map(async (event) => {
          const id = `${event.account}:${event.eventId}`;
          const evaluated = proposed.get(id);
          if (evaluated === undefined || stopped()) return null;
          try {
            const answer = await freezeRuleAnswer(store, trailIdentity(event.account, event.eventId), event.eventId, {
              // Legacy readers know only the original reason vocabulary. The verification label is recoverable
              // from the admitted event, so leave its optional reason out of the frozen answer.
              hits: evaluated.map((hit) =>
                hit.reason === "policy_or_block_change_requiring_verification"
                  ? { rule: hit.rule, severity: hit.severity, eventId: hit.eventId }
                  : hit,
              ),
              failed: ruleFaults.get(id) ?? null,
            });
            const verify = evaluated.some((hit) => hit.reason === "policy_or_block_change_requiring_verification");
            return { event, id, answer, verify };
          } catch (error) {
            faults.persist++;
            thrown.persist ??= error;
            return null;
          }
        }),
      );
      const ready: TrailEvent[] = [];
      for (const resolvedEvent of resolved) {
        if (resolvedEvent === null) continue;
        const { event, id, answer, verify } = resolvedEvent;
        ready.push(event);
        for (const hit of answer.hits) {
          const h: ScopedLaneHit = {
            ...hit,
            account: event.account,
            ...(verify && hit.rule === "LR-06" ? { reason: "policy_or_block_change_requiring_verification" } : {}),
          };
          batchHits.push(h);
          tally.hit(h.rule);
          if (HANDED_OFF.has(h.severity) || countedTotal >= MAX_COUNTED_HITS_PER_CYCLE) continue;
          const matches = countedHits.get(h.rule) ?? [];
          matches.push({
            rule: h.rule,
            grade: h.severity,
            event_id: event.eventId,
            account: event.account,
            region: event.region,
            at: event.eventTime ?? isoSeconds(clock()),
            ...(h.reason === undefined ? {} : { reason: h.reason }),
          });
          countedHits.set(h.rule, matches);
          countedTotal++;
        }
        hitRules.set(
          id,
          answer.hits.map((h) => h.rule),
        );
        if (answer.failed === null) ruleFaults.delete(id);
        else ruleFaults.set(id, answer.failed);
      }
      hits.push(...batchHits);
      if (!stopped()) {
        const due = batchHits.filter((h) => HANDED_OFF.has(h.severity));
        const output = due.length === 0 ? undefined : await input.handOff?.(due);
        const customUnwritten = stopped()
          ? undefined
          : await input.writeCustom?.(ready, (e, rules) => {
              const id = `${e.account}:${e.eventId}`;
              hitRules.set(id, [...(hitRules.get(id) ?? []), ...rules]);
            });
        if (output !== undefined) tally.handedOff(output);
        for (const [i, e] of accepted.entries()) {
          if (stopped()) break;
          const key = `${e.account}:${e.eventId}`;
          if (!hitRules.has(key)) continue;
          const item = kept[i] as AcceptedEvent;
          const suppressed = output?.suppressed?.get(key) ?? [];
          const failedRules = ruleFaults.get(key);
          const rules = hitRules.get(key) ?? [];
          const base = {
            v: 1 as const,
            identity: item.identity,
            hit_rules: [...new Set(rules)].sort(),
            suppressed_rules: [...new Set(suppressed)].sort(),
            failed_rules: [...new Set(failedRules ?? [])].sort(),
          };
          const handoffFailed = output?.unwritten?.has(key) === true;
          const customerFailed = customUnwritten?.has(key) === true;
          const copies = duplicates.filter((d) => d.event.account === e.account && d.event.eventId === e.eventId);
          const messages = [item.msg, ...copies.map((d) => d.msg)];
          if (handoffFailed || customerFailed) {
            const terminal = exhausted.get(key);
            if (terminal !== undefined) {
              reject(terminal, "output_write_exhausted", e);
              outputRejects.add(terminal);
              ending.push({
                outcome: {
                  ...base,
                  status: "expired",
                  cause: handoffFailed ? (customerFailed ? "both_outputs" : "rule_handoff") : "customer_output",
                },
                messages,
                afterReject: true,
              });
            }
            continue;
          }
          ending.push({
            outcome:
              failedRules !== undefined
                ? { ...base, status: "failed", cause: "rule_evaluation" }
                : {
                    ...base,
                    status:
                      suppressed.length > 0 && rules.every((rule) => suppressed.includes(rule))
                        ? "suppressed"
                        : "ruled",
                  },
            messages,
          });
        }
      }
    }
    tally.rejected(rejects.length);
    const rejectsOk =
      rejects.length === 0 ||
      (await put(
        `lane/rejects/${name}`,
        rejects.map((k) => k.line),
      ));
    if (rejectsOk) deletable.push(...rejects.filter((k) => !outputRejects.has(k.msg)).map((k) => k.msg));

    await Promise.all(
      ending.map(async ({ outcome, messages, afterReject }) => {
        if (stopped() || (afterReject === true && !rejectsOk)) return;
        try {
          await finishEvent(store, outcome);
          deletable.push(...messages);
          const trail = /^(\d{12})\/trail\/([0-9a-f-]{36})$/.exec(outcome.identity);
          if (trail?.[1] !== undefined && trail[2] !== undefined) seen.add(trail[1], trail[2], clock());
        } catch (error) {
          faults.persist++;
          thrown.persist ??= error;
        }
      }),
    );
    for (const d of duplicates) {
      if (seen.has(d.event.account, d.event.eventId) && !deletable.includes(d.msg)) deletable.push(d.msg);
    }
    if (queue === "priority") {
      const arrival = (e: TrailEvent, kept: PriorityArrival["kept"]): PriorityArrival => ({
        eventId: e.eventId,
        account: e.account,
        region: e.region,
        kept,
      });
      priority.push(
        ...accepted.map((e) => arrival(e, eventsOk ? "new" : "unpersisted")),
        ...seenAgain.map((e) => arrival(e, "duplicate")),
      );
    }

    for (const f of pending) {
      const outcome = f.finding.code === "LANE_RULE_FAULT" || stopped() ? null : await fetchFor(f.fetch);
      findings.push({ ...f.finding, fetch: outcome });
    }

    if (deletable.length > 0 && !stopped()) {
      for (let i = 0; i < deletable.length; i += 10) {
        const chunk = deletable.slice(i, i + 10);
        try {
          const r = await sqs.deleteMessageBatch(
            url,
            chunk.map((m, n) => ({ id: String(n), receiptHandle: m.receiptHandle })),
          );
          tally.deleted(r.deleted.length);
          if (r.failed.length > 0) faults.delete++;
        } catch (e) {
          faults.delete++;
          thrown.delete ??= e;
        }
      }
    }
  }

  // Start-up ends at the first receive egress let through.
  let through = false;
  let refused = 0;
  async function receive(queue: LaneQueueName, url: string, waitS: number): Promise<readonly QueueMessage[] | null> {
    faults.receives[queue].calls++;
    try {
      const got = await sqs.receiveMessage(url, {
        maxNumberOfMessages: 10,
        waitTimeSeconds: waitS,
        ...(input.embeddedEks === true ? { visibilityTimeout: 60 } : {}),
        systemAttributes:
          input.embeddedEks === true
            ? ["SentTimestamp", "ApproximateReceiveCount", "ApproximateFirstReceiveTimestamp"]
            : ["SentTimestamp", "ApproximateReceiveCount"],
      });
      through = true;
      return got;
    } catch (e) {
      if (e instanceof ProxyRefusedError) refused++;
      if (input.startup === true && !through && e instanceof ProxyRefusedError) {
        faults.startup++;
        return null;
      }
      faults.receive++;
      faults.receives[queue].failed++;
      if (faults.receiveClass === undefined) {
        const f = receiveFault(e);
        faults.receiveClass = f.class;
        faults.receiveCode = f.code;
      }
      thrown.receive ??= e;
      return null;
    }
  }

  cycle: while (clock() < deadline && !stopped()) {
    // The priority queue until it is empty; a failed receive there ends its round, never the lane queue's (F175).
    let priorityFailed = false;
    for (;;) {
      if (clock() >= deadline || stopped()) break cycle;
      const msgs = await receive("priority", input.queues.priority, 0);
      if (msgs === null) {
        priorityFailed = true;
        break;
      }
      if (msgs.length === 0) break;
      if (stopped()) break cycle;
      await processBatch("priority", input.queues.priority, msgs);
    }
    // One round of the lane queue: up to `concurrency` long polls at once, none past the cycle's end.
    const until = Math.min(deadline, input.holdUntil?.() ?? deadline);
    const waitS = Math.min(MAX_WAIT_S, Math.floor((until - clock() - WAIT_MARGIN_MS) / 1000));
    if (waitS < 1 || stopped()) break;
    const batches = await Promise.all(
      Array.from({ length: concurrency }, () => receive("lane", input.queues.lane, waitS)),
    );
    for (const b of batches) {
      if (stopped()) break cycle;
      if (b !== null) await processBatch("lane", input.queues.lane, b);
    }
    if (priorityFailed || batches.some((b) => b === null)) break;
  }

  const refusedSince = !through && refused > 0 ? (input.refusedSince ?? started) : undefined;
  const finishedMs = Math.max(clock(), started);
  const receipt = tally.finish(finishedMs, { ...faults, refusedSince }, input.customReceipt?.());
  try {
    const r = await store.putIfAbsent(receiptKey(input.cycleId), Buffer.from(serialiseReceipt(receipt), "utf8"));
    if (!r.ok) faults.receipt++;
  } catch (e) {
    faults.receipt++;
    thrown.receipt ??= e;
  }
  for (const [rule, matches] of countedHits) {
    optionalWrite(
      async () => {
        const body = serialiseCountedHits({
          v: 1,
          cycle_id: input.cycleId,
          at: isoSeconds(finishedMs),
          hits: matches,
        });
        const result = await store.putIfAbsent(countedHitsKey(rule, input.cycleId), Buffer.from(body, "utf8"));
        return result.ok ? "saved" : "refused";
      },
      (outcome) => input.countedHitOutcome?.(rule, outcome),
    );
  }
  const stage = CYCLE_FAILURE_STAGES.find((k) => faults[k] > 0);
  const failure: CycleFailure | null = stage === undefined ? null : { stage, error: thrown[stage] ?? null };
  return { receipt, priority, hits, findings, faults, failure, ecr, dataEvents };
}

// The state bucket as the lane's store: write-once puts and nothing else.
export function s3LaneStore(
  s3: Pick<S3Client, "putObjectIfAbsent">,
  bucket: string,
): Pick<LaneObjectStore, "putIfAbsent"> {
  return {
    async putIfAbsent(key, body) {
      const r = await s3.putObjectIfAbsent(bucket, key, body);
      return r.ok ? { ok: true } : { ok: false, reason: r.reason };
    },
  };
}

// How far before the event's own time a fetch by name looks.
const NAME_LOOKBACK_MS = 15 * 60_000;

// The LookupEvents fetch, in the event's own account and region.
export function cloudTrailFetch(
  clientFor: (account: string, region: string) => Pick<CloudTrailClient, "lookupAll"> | null,
  clock: () => number,
): LaneFetch {
  return async (r) => {
    const client = clientFor(r.account, r.region);
    if (client === null) return "unreachable";
    const now = clock();
    const byId = r.eventId !== null;
    const from = r.eventTime !== null ? Date.parse(r.eventTime) - NAME_LOOKBACK_MS : now - 4 * NAME_LOOKBACK_MS;
    const read = await client.lookupAll(
      byId
        ? { attribute: { key: "EventId", value: r.eventId ?? "" } }
        : {
            attribute: { key: "EventName", value: r.eventName },
            startTime: new Date(Math.min(from, now)),
            endTime: new Date(now),
            maxResults: 50,
          },
      { maxPages: 4, maxItems: 200 },
    );
    if (read.outcome === "throttled") return "throttled";
    if (read.outcome === "refused") return "refused";
    const found = read.events.some((e) => (byId ? e.eventId === r.eventId : e.eventName === r.eventName));
    return found ? "found" : "not_found";
  };
}
