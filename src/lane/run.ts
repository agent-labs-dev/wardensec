import type { LaneTrailProof } from "./rules/lr-01.js";
// The lane worker, `warden lane`. Every line this writes is a closed event with counts and closed members
// (Principle 10); the lane's text never reaches one.

import { ProxyRefusedError } from "../awslite/http.js";
import type { QueueMessage } from "../awslite/svc/sqs.js";
import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import { customHitEventKey, laneCustomHits, serialiseLaneCustomHits } from "../model/lane-custom-hits.js";
import type { ReadCalls } from "../model/read-calls.js";
import type { ObsLog } from "../obs/catalog.js";
import { closedMember, logId } from "../obs/fields.js";
import type { CustomEntry } from "../rules/custom/engine.js";
import type { Aliases } from "../rules/custom/read.js";
import type { CaseRecord } from "../run/steps/cases.js";
import { startHealthBeat } from "../runtime/health-beat.js";
import { type CustomHit, CustomLane, codeOfSkip, type FirstTimeBaselines, trailNormaliser } from "./custom.js";
import { customObligation } from "./custom-obligation.js";
import { CustomWindow } from "./custom-window.js";
import {
  CYCLE_BUDGET_MS,
  type CycleResult,
  type EventArrival,
  type LaneFetch,
  type LaneObjectStore,
  type LaneQueueClient,
  RECEIVE_FAULT_CLASSES,
  runCycle,
} from "./drain.js";
import type { LaneScope, TrailEvent } from "./event.js";
import type { LaneLease } from "./lease.js";
import {
  backoffMs,
  failureFields,
  LANE_REFUSAL_CARRY_MS,
  LANE_STARTUP_MS,
  type LaneFailure,
  outcomeKey,
  STARTUP_KEY,
} from "./pace.js";
import {
  type CustomReceiptFacts,
  isoSeconds,
  type LaneReceipt,
  cycleId as makeCycleId,
  parseReceipt,
  receiptKey,
  serialiseReceipt,
} from "./receipt.js";
import { laneRules } from "./rules/index.js";
import { knownUnnamed } from "./rules/lr-12.js";
import { LANE_RULE_IDS, type LaneHit, type LaneRuleContext } from "./rules/lr-shared.js";
import { CycleEvents, handOffLaneHits, type LaneHandOffDeps, PlanRequestLedger } from "./seeds.js";
import { LaneWindow, windowKey } from "./window.js";

// The lane logs through the product's closed logger (obsLog), which the entry point hands in.
export type LaneLog = Pick<ObsLog, "info" | "warn" | "error">;

/** The lane's store under the install's state prefix: write-once puts and reads by exact key. */
export type LaneStore = LaneObjectStore;

export interface LaneTimers {
  /** Call `f` every `ms` until the returned function is called. */
  every(ms: number, f: () => void): () => void;
  sleep(ms: number): Promise<void>;
}

export interface LaneWorkerDeps {
  readonly lease: LaneLease;
  readonly embeddedEks?: boolean;
  readonly store: LaneStore;
  readonly sqs: LaneQueueClient;
  readonly queues: { readonly priority: string; readonly lane: string };
  readonly scope: LaneScope;
  readonly fetch: LaneFetch;
  readonly ruleContext: () => LaneRuleContext;
  readonly readTrail?: (event: TrailEvent) => Promise<LaneTrailProof | undefined>;
  /** Whether the last scan listed this VPC endpoint among the estate's own. */
  readonly ownEndpoint?: (vpcEndpointId: string) => Promise<boolean>;
  readonly handOff: Omit<LaneHandOffDeps, "cycleId" | "clock" | "requested" | "stopped">;
  readonly clock: () => number;
  /** Eight hex digits from node:crypto, one per cycle. */
  readonly suffix: () => string;
  /** The process's resident set, in bytes. */
  readonly memory: () => number;
  readonly memoryCeilingBytes: number;
  /** A's INVESTIGATE in attack mode, inside A's ceilings. Absent: no agent is configured, and nothing waits on one. */
  readonly investigate?: (cases: readonly CaseRecord[]) => Promise<void>;
  /** Before each cycle: the session's credentials are refreshed here. A failure ends nothing; the cycle says so. */
  readonly beforeCycle?: () => Promise<void>;
  /** The wait after a cycle that was not clean: initial, doubling, to the maximum (pace.ts defaults: 5 s to 60 s). */
  readonly backoff?: { readonly initialMs?: number; readonly maxMs?: number };
  readonly timers: LaneTimers;
  /** Starts the sign of life the container health check reads, and returns its stop. Default: health-beat.ts. */
  readonly healthBeat?: () => () => void;
  /** True once the pod has been told to stop (SIGTERM). */
  readonly stopping: () => boolean;
  readonly log: LaneLog;
  readonly budgetMs?: number;
  /** Tests only: end after this many cycles. */
  readonly maxCycles?: number;
  /**
   * the effective customer event rules, read each cycle (a signed change takes effect at the next cycle). Absent: no
   * customer event rule runs.
   */
  readonly custom?: () => CustomRulesSource | undefined;
}

export interface CustomRulesSource {
  readonly aliases?: Aliases;
  /** Identifies the effective set (the hash of the records that enabled it): a new value rebuilds the rules. */
  readonly version: string;
  readonly entries: readonly CustomEntry[];
  /** The full sweep's baselines for `first_time`; absent, a rule that needs them is UNOBSERVED. */
  readonly baselines?: FirstTimeBaselines;
  readonly principalOf?: (r: EventRecord) => EvidenceRecord | undefined;
  readonly read_calls_on?: ReadCalls;
  /** Tests: the customer rules' CPU clock, in milliseconds. */
  readonly cpu_ms?: () => number;
}

/** The customer rules' state across the cycles of one lease: their window and the rules built for the current set. */
export class CustomState {
  readonly window = new CustomWindow();
  private lane: CustomLane | null = null;
  private version: string | null = null;

  /** The rules for this cycle, rebuilt when the effective set changed; null when there are none. */
  forCycle(d: LaneWorkerDeps): CustomLane | null {
    let src: CustomRulesSource | undefined;
    try {
      src = d.custom?.();
    } catch {
      src = undefined;
      d.log.warn("lane.custom.unreadable", {});
    }
    if (src === undefined) {
      for (const id of this.lane?.versions().keys() ?? []) this.window.drop(id);
      this.lane = null;
      this.version = null;
      return null;
    }
    const ectx = d.handOff.events();
    const cycle = {
      keyed: ectx.keyed,
      normalise: trailNormaliser(ectx),
      ...(src.baselines === undefined ? {} : { baselines: src.baselines }),
      ...(src.principalOf === undefined ? {} : { principalOf: src.principalOf }),
    };
    const version = `${src.version}/${JSON.stringify(src.read_calls_on ?? false)}`;
    if (this.lane === null || this.version !== version) {
      const previous = this.lane?.versions();
      this.lane = new CustomLane({
        aliases: src.aliases,
        entries: src.entries,
        ...cycle,
        window: this.window,
        ...(src.read_calls_on === undefined ? {} : { read_calls_on: src.read_calls_on }),
        ...(src.cpu_ms === undefined ? {} : { cpu_ms: src.cpu_ms }),
      });
      const active = this.lane.versions();
      for (const [id, prior] of previous ?? []) if (active.get(id) !== prior) this.window.drop(id);
      this.version = version;
      for (const r of this.lane.refused)
        d.log.error("lane.custom.refused", { code: r.code, rule: logId("custom_rule_id", r.rule_id) });
    }
    this.lane.startCycle(cycle);
    return this.lane;
  }
}

export type LaneExit = "stopped" | "memory_ceiling" | "lease_lost";

export type WindowRestore = "fresh" | "restored" | "lost";

export interface LaneCycleOutcome {
  readonly cycleId: string;
  readonly result: CycleResult;
  readonly window: WindowRestore;
  readonly windowWritten: boolean;
  readonly evicted: number;
  /** The customer event rules' hits this cycle; they never enter the vendor hit path. */
  readonly customHits: readonly CustomHit[];
  /**
   * Whether the hits reached the board's input: the cycle's `lane/custom/` object (custom-hits.ts) was written, which
   * the next sweep turns into CR- findings.
   */
  readonly customHitsWritten: boolean | "none";
}

// The attack-mode hook: one INVESTIGATE at a time, beside the drain; cases arriving meanwhile wait, newest kept.
class Investigations {
  private running: Promise<void> | null = null;
  private pending: readonly CaseRecord[] | null = null;

  constructor(
    private readonly run: ((cases: readonly CaseRecord[]) => Promise<void>) | undefined,
    private readonly log: LaneLog,
  ) {}

  offer(cases: readonly CaseRecord[]): void {
    if (this.run === undefined || cases.length === 0) return;
    if (this.running !== null) {
      this.pending = cases;
      return;
    }
    this.start(cases);
  }

  private start(cases: readonly CaseRecord[]): void {
    const run = this.run;
    if (run === undefined) return;
    this.running = (async () => {
      try {
        await run(cases);
      } catch {
        this.log.warn("lane.investigate.failed", { cases: cases.length });
      }
    })().finally(() => {
      this.running = null;
      const next = this.pending;
      this.pending = null;
      if (next !== null) this.start(next);
    });
  }

  /** Tests: the investigation running now, if any. */
  get current(): Promise<void> | null {
    return this.running;
  }
}

// The hub's state bucket expires a window object after 30 days (lane-window-expire).
const WINDOW_KEPT_MS = 30 * 86_400_000;

// When a cycle started, from its id; NaN when it is not one.
function cycleStart(id: string): number {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z-/.exec(id);
  return m === null ? Number.NaN : Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`);
}

async function restoreWindow(
  d: LaneWorkerDeps,
  prev: string | null,
  now: number,
): Promise<[LaneWindow, WindowRestore]> {
  if (prev === null) return [new LaneWindow(), "fresh"];
  let bytes: Uint8Array | null = null;
  try {
    bytes = await d.store.get(windowKey(prev));
  } catch {
    bytes = null;
  }
  // After a pause this long the bucket has expired the object, and nothing in it would still count.
  if (bytes === null && now - cycleStart(prev) >= WINDOW_KEPT_MS) return [new LaneWindow(), "fresh"];
  const w = bytes === null ? null : LaneWindow.parse(Buffer.from(bytes).toString("utf8"), prev, now);
  return w === null ? [new LaneWindow(), "lost"] : [w, "restored"];
}

interface CarriedWindow {
  readonly id: string;
  readonly window: LaneWindow;
}

const SOFT_PRESSURE_RATIO = 0.85;

// How often waiting long polls look for a stop.
const STOP_LOOK_MS = 250;

/**
 * A cycle's long polls, which a stop does not wait for: once the look sees `stopped`, every waiting poll answers null
 * and its late answer or failure is dropped. Messages delivered to one come back after the visibility timeout.
 */
class StoppablePolls {
  /** True once a stop ended a waiting poll: the cycle is then over, whatever `stopped` says next. */
  abandoned = false;
  private readonly waiting = new Set<() => void>();
  private endLook: (() => void) | null = null;

  constructor(
    private readonly timers: Pick<LaneTimers, "every">,
    private readonly stopped: () => boolean,
  ) {}

  async wait(answer: Promise<readonly QueueMessage[]>): Promise<readonly QueueMessage[] | null> {
    let end = (): void => undefined;
    const ended = new Promise<null>((resolve) => {
      end = () => resolve(null);
    });
    this.waiting.add(end);
    this.endLook ??= this.timers.every(STOP_LOOK_MS, () => this.look());
    try {
      return await Promise.race([answer, ended]);
    } finally {
      this.waiting.delete(end);
      if (this.waiting.size === 0) {
        this.endLook?.();
        this.endLook = null;
      }
    }
  }

  private look(): void {
    if (this.waiting.size === 0 || !this.stopped()) return;
    this.abandoned = true;
    for (const end of this.waiting) end();
  }
}

/** One cycle: restore the window by the previous cycle's id, drain, hand off, write this cycle's window. */
export async function laneCycle(
  d: LaneWorkerDeps,
  prev: string | null,
  investigations?: { offer(cases: readonly CaseRecord[]): void },
  // The lease's plan-request ledger (seeds.ts): runLane keeps one per lease, so repeats are suppressed across cycles.
  requested: PlanRequestLedger = new PlanRequestLedger(),
  customState: CustomState = new CustomState(),
  start: { readonly startup: boolean; readonly refusedSince: number | null } = { startup: false, refusedSince: null },
): Promise<LaneCycleOutcome> {
  const {
    liveWindow: _window,
    gotThrough: _through,
    ...outcome
  } = await runCycleInternal(d, prev, investigations, requested, customState, start);
  return outcome;
}

async function runCycleInternal(
  d: LaneWorkerDeps,
  prev: string | null,
  investigations: { offer(cases: readonly CaseRecord[]): void } | undefined,
  requested: PlanRequestLedger,
  customState: CustomState,
  start: { readonly startup: boolean; readonly refusedSince: number | null },
  carried?: CarriedWindow | null,
): Promise<LaneCycleOutcome & { readonly liveWindow: LaneWindow; readonly gotThrough: boolean }> {
  const started = d.clock();
  const cycleId = makeCycleId(started, d.suffix());
  let window: LaneWindow;
  let restore: WindowRestore;
  if (carried !== undefined && carried !== null && prev !== null && carried.id === prev) {
    window = carried.window;
    window.prune(started);
    restore = "restored";
  } else {
    [window, restore] = await restoreWindow(d, prev, started);
  }
  if (restore === "lost") d.log.warn("lane.window.lost", { code: "LANE_WINDOW_LOST", severity: "medium" });
  const held = new CycleEvents();
  const ruleContext = d.ruleContext();
  const evaluate = laneRules(window, ruleContext);
  const custom = customState.forCycle(d);
  const customHits: CustomHit[] = [];
  const batchCustom = new Map<string, { hits: readonly CustomHit[] }>();
  const perRule = new Map<string, number>();
  const arrivals = new Map<string, EventArrival | undefined>();
  let customHitsWritten: boolean | "none" = "none";
  let customFacts: CustomReceiptFacts | undefined;
  let processedAny = false;
  const rules = async (
    e: TrailEvent,
    arrival?: EventArrival,
    unobserved?: (rule: string) => void,
  ): Promise<readonly LaneHit[]> => {
    processedAny = true;
    held.add(e, arrival);
    arrivals.set(`${e.account}:${e.eventId}`, arrival);
    try {
      const trailProof =
        d.readTrail && e.eventName === "UpdateTrail" && e.eventSource === "cloudtrail.amazonaws.com"
          ? await d.readTrail(e).catch(() => undefined)
          : undefined;
      const ownEndpoint =
        d.ownEndpoint && e.vpcEndpointId !== null && knownUnnamed(e, ruleContext)
          ? await d.ownEndpoint(e.vpcEndpointId).catch(() => false)
          : false;
      if (!trailProof && !ownEndpoint) return evaluate(e);
      return laneRules(window, { ...ruleContext, ...(trailProof && { trailProof }), ownEndpoint })(e);
    } finally {
      // After the vendor rules have answered, even when one of them faulted; a customer rule cannot fault the lane.
      if (custom !== null) {
        try {
          const hits = custom.evaluate(e, unobserved);
          if (hits.length > 0) {
            customHits.push(...hits);
            batchCustom.set(`${e.account}:${e.eventId}`, { hits });
          }
        } catch {
          d.log.warn("lane.custom.failed", {});
        }
      }
    }
  };
  const stopped = () => d.stopping() || !d.lease.held;
  const softCeilingBytes = Math.floor(d.memoryCeilingBytes * SOFT_PRESSURE_RATIO);
  // Soft memory-pressure shedding: once at least one batch has been processed in this cycle, a subsequent receive
  // above 85% of the RSS ceiling ends the cycle cleanly between rounds (never mid-batch before deleteBatch)
  // so cycle buffers flush and V8 can reclaim before the hard ceiling is hit.
  let shedCycle = false;
  const polls = new StoppablePolls(d.timers, () => stopped() || shedCycle);
  // What the queues answered themselves. The drain takes an abandoned poll's empty answer for a receive that got through.
  let gotThrough = false;
  let refused = false;
  const sqs: LaneQueueClient = {
    async receiveMessage(queueUrl, opts) {
      if (processedAny && d.memory() >= softCeilingBytes) {
        shedCycle = true;
        return [];
      }
      try {
        const answer = d.sqs.receiveMessage(queueUrl, opts);
        const got = await ((opts?.waitTimeSeconds ?? 0) > 0 ? polls.wait(answer) : answer);
        if (got === null) return [];
        gotThrough = true;
        return got;
      } catch (e) {
        if (e instanceof ProxyRefusedError) refused = true;
        throw e;
      }
    },
    deleteMessageBatch: (queueUrl, entries) => d.sqs.deleteMessageBatch(queueUrl, entries),
  };
  // A stop ends no run of refusals: the next pod counts its start-up allowance from the time this receipt carries.
  const keepRefusal = (r: LaneReceipt): LaneReceipt => {
    if (r.refused_since !== undefined || gotThrough || !(stopped() || polls.abandoned)) return r;
    if (start.refusedSince !== null) return { ...r, refused_since: isoSeconds(start.refusedSince) };
    return refused ? { ...r, refused_since: r.started } : r;
  };
  let keptReceipt: LaneReceipt | undefined;
  const store: LaneObjectStore = {
    get: (key, maxBytes) => d.store.get(key, maxBytes),
    putIfAbsent(key, body) {
      const drained = key === receiptKey(cycleId) ? parseReceipt(Buffer.from(body).toString("utf8")) : null;
      if (drained === null) return d.store.putIfAbsent(key, body);
      keptReceipt = keepRefusal(drained);
      return d.store.putIfAbsent(key, Buffer.from(serialiseReceipt(keptReceipt), "utf8"));
    },
  };
  let result: CycleResult;
  try {
    result = await runCycle({
      cycleId,
      countedHitOutcome: (rule, outcome) =>
        d.log.info("lane.counted.result", {
          rule: closedMember(LANE_RULE_IDS, rule),
          receipt: logId("evidence_ref", receiptKey(cycleId)),
          status: outcome.state,
          ...(outcome.state === "failed" && { reason: outcome.reason }),
        }),
      clock: d.clock,
      budgetMs: d.budgetMs ?? CYCLE_BUDGET_MS,
      scope: d.scope,
      queues: d.queues,
      sqs,
      store,
      seen: window.seen,
      rules,
      fetch: d.fetch,
      stop: () => stopped() || shedCycle || polls.abandoned,
      holdUntil: () => d.lease.holdUntil,
      embeddedEks: d.embeddedEks === true,
      startup: start.startup,
      ...(start.refusedSince === null ? {} : { refusedSince: start.refusedSince }),
      writeCustom: async (events, recordHits) => {
        const failed = new Set<string>();
        await Promise.all(
          events.map(async (e) => {
            const id = `${e.account}:${e.eventId}`;
            const entry = batchCustom.get(id);
            batchCustom.delete(id);
            const arrival = arrivals.get(id);
            arrivals.delete(id);
            const eventMs = e.eventTime === null ? NaN : Date.parse(e.eventTime);
            const at = Number.isFinite(eventMs) ? eventMs : (arrival?.sentMs ?? 0);
            const record = laneCustomHits(cycleId, entry?.hits ?? [], perRule);
            const key = customHitEventKey(makeCycleId(at, "00000000"), e.account, e.eventId, record);
            try {
              const original = await customObligation(
                d.store,
                e,
                arrival?.receiveCount,
                { key, record },
                arrival?.acceptedOnFirstDelivery,
              );
              recordHits(
                e,
                original.record.hits.map((hit) => hit.rule_id),
              );
              if (original.record.hits.length === 0 && Object.keys(original.record.noisy).length === 0) return;
              if (await writeCustomHits(d, original.key, original.record)) {
                if (customHitsWritten === "none") customHitsWritten = true;
              } else {
                customHitsWritten = false;
                failed.add(id);
              }
            } catch {
              customHitsWritten = false;
              failed.add(id);
            }
          }),
        );
        return failed;
      },
      ...(custom === null
        ? {}
        : {
            customReceipt: () => {
              customFacts = custom.endCycle(d.clock());
              return customFacts;
            },
          }),
      handOff: async (hits) => {
        const r = await handOffLaneHits(hits, held, { ...d.handOff, cycleId, clock: d.clock, requested, stopped });
        d.log.info("lane.handoff.finished", {
          hits: hits.length,
          cases_seeded: r.counts.casesSeeded,
          plans_requested: r.counts.plansRequested,
          plans_suppressed: r.counts.plansSuppressed ?? 0,
          budget_stops: r.counts.budgetStops,
          unreadable: r.unreadable,
          write_failed: r.writeFailed,
        });
        // A1.7's bar: every lane case at high or above goes to INVESTIGATE, in attack mode.
        investigations?.offer(r.cases.filter((c) => c.case.status !== "closed"));
        return { ...r.counts, unwritten: r.unwritten, suppressed: r.suppressed };
      },
    });
    if (keptReceipt !== undefined) result = { ...result, receipt: keptReceipt };
  } finally {
    // Release per-cycle working-set buffers immediately so RSS stays flat across sustained cycles.
    held.clear();
    arrivals.clear();
    batchCustom.clear();
    perRule.clear();
  }
  for (const f of result.findings) {
    d.log.warn("lane.finding", {
      code: f.code,
      severity: f.severity,
      fetch: f.fetch ?? "none",
      reject: f.reject ?? "none",
      omitted: f.omitted.length,
    });
  }
  for (const [rule, reason] of Object.entries(customFacts?.unobserved ?? {})) {
    const code = codeOfSkip(reason);
    d.log.warn("lane.custom.skipped", {
      code: code ?? "none",
      severity: "medium",
      rule: logId("custom_rule_id", rule),
      reason,
    });
  }
  const evicted = window.takeEvicted();
  if (evicted > 0)
    d.log.error("lane.window.evicted", { code: "LANE_WINDOW_EVICTED", severity: "high", count: evicted });
  let windowWritten = false;
  try {
    const put = await d.store.putIfAbsent(
      windowKey(cycleId),
      Buffer.from(window.serialise(cycleId, d.clock()), "utf8"),
    );
    windowWritten = put.ok;
  } catch {
    windowWritten = false;
  }
  const r = result.receipt;
  d.log.info("lane.cycle.finished", {
    received: r.received,
    persisted: r.persisted,
    deleted: r.deleted,
    rejected: r.rejected,
    oldest_age_s: r.oldest_age_s,
    cases_seeded: r.cases_seeded,
    plans_requested: r.plans_requested,
    budget_stops: r.budget_stops,
    window: restore,
    window_written: windowWritten,
    priority_events: result.priority.length,
    data_events: result.dataEvents,
    priority: result.priority.map((p) => ({
      event_id: logId("aws_request_id", p.eventId),
      account: logId("account_id", p.account),
      region: logId("region", p.region),
      kept: p.kept,
    })),
    // receive_class and receive_code name the cycle's first failed receive (drain.ts receiveFault): a class from a closed
    // list and an AWS code, a transport failure word or a keyed digest, never the message.
    // Per queue, so a fault on one reads apart from the other.
    receives: {
      priority: { calls: result.faults.receives.priority.calls, failed: result.faults.receives.priority.failed },
      lane: { calls: result.faults.receives.lane.calls, failed: result.faults.receives.lane.failed },
    },
    faults: {
      receive: result.faults.receive,
      startup: result.faults.startup,
      persist: result.faults.persist,
      delete: result.faults.delete,
      fetch: result.faults.fetch,
      receipt: result.faults.receipt,
      ...(result.faults.receiveClass === undefined
        ? {}
        : {
            receive_class: closedMember(RECEIVE_FAULT_CLASSES, result.faults.receiveClass),
            receive_code:
              logId("aws_error_code", result.faults.receiveCode ?? "none") ??
              logId("keyed_hash", result.faults.receiveCode ?? ""),
          }),
    },
  });
  return {
    cycleId,
    result,
    window: restore,
    windowWritten,
    evicted,
    customHits,
    customHitsWritten,
    liveWindow: window,
    gotThrough,
  };
}

// Each event's customer-rule hits are one write-once object read by the next sweep.
async function writeCustomHits(
  d: LaneWorkerDeps,
  key: string,
  rec: ReturnType<typeof laneCustomHits>,
): Promise<boolean> {
  for (const [rule, count] of Object.entries(rec.noisy)) {
    d.log.warn("lane.custom.noisy", {
      code: "CUSTOM_RULE_NOISY",
      severity: "medium",
      rule: logId("custom_rule_id", rule),
      count,
    });
  }
  let ok = false;
  try {
    const put = await d.store.putIfAbsent(key, Buffer.from(serialiseLaneCustomHits(rec), "utf8"));
    ok = put.ok || put.reason === "exists";
  } catch {
    ok = false;
  }
  if (ok) d.log.info("lane.custom.hits", { hits: rec.hits.length });
  else d.log.error("lane.custom.hits_unwritten", { severity: "high", hits: rec.hits.length });
  return ok;
}

// The run of refused cycles the previous pod's last receipt carries, unless it ended too long ago to be one run.
async function carriedRefusal(d: LaneWorkerDeps, prev: string | null): Promise<number | null> {
  let r: LaneReceipt | null = null;
  try {
    const bytes = prev === null ? null : await d.store.get(receiptKey(prev));
    r = bytes === null ? null : parseReceipt(Buffer.from(bytes).toString("utf8"));
  } catch {
    r = null;
  }
  if (r?.refused_since === undefined || d.clock() - Date.parse(r.ended) > LANE_REFUSAL_CARRY_MS) return null;
  return Date.parse(r.refused_since);
}

// The wait after a failed cycle, in slices so a stop (SIGTERM) is seen within a second.
async function pause(d: LaneWorkerDeps, ms: number): Promise<void> {
  for (let left = ms; left > 0 && !d.stopping(); left -= PAUSE_SLICE_MS)
    await d.timers.sleep(Math.min(left, PAUSE_SLICE_MS));
}
const PAUSE_SLICE_MS = 1_000;

/** The worker: wait for the lease, then cycle until told to stop, the lease is lost or memory is over the ceiling. */
export async function runLane(d: LaneWorkerDeps): Promise<{ exit: LaneExit; cycles: number }> {
  // Before the lease: a lane waiting its turn is healthy, and must not be replaced for waiting.
  const stopBeat = d.healthBeat?.() ?? startHealthBeat({ log: d.log });
  try {
    return await holdLane(d);
  } finally {
    stopBeat();
  }
}

async function holdLane(d: LaneWorkerDeps): Promise<{ exit: LaneExit; cycles: number }> {
  d.log.info("lane.started", { ceiling_mib: Math.round(d.memoryCeilingBytes / 1_048_576) });
  let waited = false;
  for (;;) {
    if (d.stopping()) {
      d.log.info("lane.stopped", { exit: "stopped", cycles: 0 });
      return { exit: "stopped", cycles: 0 };
    }
    if (await d.lease.tryAcquire()) break;
    if (!waited) d.log.info("lane.lease.waiting", {});
    waited = true;
    await d.timers.sleep(d.lease.retryMs);
  }
  let prev = d.lease.previousCycle;
  d.log.info("lane.lease.held", { restored: prev !== null });
  let renewing = false;
  const cancel = d.timers.every(d.lease.retryMs, () => {
    if (renewing) return;
    renewing = true;
    void d.lease.renew().finally(() => {
      renewing = false;
    });
  });
  const investigations = new Investigations(d.investigate, d.log);
  const requested = new PlanRequestLedger();
  const customState = new CustomState();
  let cycles = 0;
  let exit: LaneExit = "stopped";
  // The pacing: consecutive cycles that were not clean, and the outcome last said (once per change, not per cycle).
  let failedInARow = 0;
  let said = "ok";
  // Start-up lasts until a receive gets through, at most LANE_STARTUP_MS from the start of the run of refused cycles,
  // carried across restarts so a pod that keeps restarting never refuses unalarmed.
  const began = d.clock();
  let through = false;
  let since = await carriedRefusal(d, prev);
  let liveWindow: CarriedWindow | null = null;
  try {
    for (;;) {
      if (d.stopping()) break;
      if (!d.lease.held) {
        exit = "lease_lost";
        break;
      }
      let prepareError: unknown;
      let prepareFailed = false;
      try {
        await d.beforeCycle?.();
      } catch (e) {
        prepareFailed = true;
        prepareError = e;
      }
      const startup = !through && d.clock() - (since ?? began) < LANE_STARTUP_MS;
      const out = await runCycleInternal(
        d,
        prev,
        investigations,
        requested,
        customState,
        { startup, refusedSince: since },
        liveWindow,
      );
      since = out.result.receipt.refused_since === undefined ? null : Date.parse(out.result.receipt.refused_since);
      cycles++;
      const f = out.result.faults;
      if (out.gotThrough) through = true;
      const failure: LaneFailure | null = prepareFailed
        ? { stage: "prepare", error: prepareError }
        : out.result.failure;
      const starting = failure === null && f.startup > 0;
      failedInARow = failure === null ? 0 : failedInARow + 1;
      const waitMs = starting
        ? backoffMs(1, d.backoff?.initialMs, d.backoff?.maxMs)
        : backoffMs(failedInARow, d.backoff?.initialMs, d.backoff?.maxMs);
      const key = starting ? STARTUP_KEY : outcomeKey(failure);
      if (key !== said) {
        if (starting) d.log.info("lane.cycle.startup", { refused: f.startup, wait_ms: waitMs });
        else if (failure === null) d.log.info("lane.cycle.recovered", {});
        else if (failure.stage === "prepare")
          d.log.warn("lane.cycle.prepare_failed", { ...failureFields(failure, waitMs) });
        else d.log.warn("lane.cycle.failing", { ...failureFields(failure, waitMs) });
        said = key;
      }
      if (out.windowWritten) {
        prev = out.cycleId;
        liveWindow = { id: out.cycleId, window: out.liveWindow };
        await d.lease.renew(out.cycleId);
      } else {
        liveWindow = null;
      }
      if (!d.lease.held && !d.stopping()) {
        exit = "lease_lost";
        break;
      }
      const rss = d.memory();
      if (rss >= d.memoryCeilingBytes) {
        d.log.warn("lane.memory.ceiling", { rss_mib: Math.round(rss / 1_048_576) });
        exit = "memory_ceiling";
        break;
      }
      if (d.maxCycles !== undefined && cycles >= d.maxCycles) break;
      await pause(d, waitMs);
    }
  } finally {
    cancel();
  }
  if (exit === "lease_lost") d.log.error("lane.lease.lost", { why: d.lease.lost ?? "refused" });
  else await d.lease.release(prev ?? undefined);
  d.log.info("lane.stopped", { exit, cycles });
  return { exit, cycles };
}
