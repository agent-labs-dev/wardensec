// The lane's hand-off inside its cycle (step 4; 3; A1.7): a lane hit at high or above becomes a case seed of trigger
// `lane`, and the lane runs A's code case step and A's `CasePlanRequest` builder in process, both model-free, so a plan
// request is under proposals/defend/ before any model is asked anything.

import type { Json } from "../authority/kernel/strictjson.js";
import { eventKeys, isMint, type LineageKey, lineageKeyId } from "../correlate/lineage.js";
import type { ExactTarget } from "../defend/case-input.js";
import { actorIdOf } from "../intel/actor.js";
import type { CaseSeed } from "../intel/cases.js";
import { type CaseInvestigation, investigateCase, PHASE_A_LIMITS, type PhaseASpent } from "../intel/playbook.js";
import { buildEvidenceStore, type EvidenceStore } from "../intel/store.js";
import type { EventRecord } from "../model/event.js";
import { QUARTER_HOUR_MS } from "../model/grid.js";
import type { IsoDateTime, Sha256Hex, Tid } from "../model/primitives.js";
import { sha256Hex } from "../model/primitives.js";
import { ulid } from "../model/ulid.js";
import { type EventContext, normaliseCloudTrailRecord } from "../normalise/events.js";
import { type DeployIdentity, deploymentCalls } from "../rules/shared/deployment.js";
import { type CaseRecord, decideCases } from "../run/steps/cases.js";
import type { DefendTarget } from "../verifier/parse.js";
import { readTarget } from "../verifier/parse.js";
import type { EventArrival, ScopedLaneHit } from "./drain.js";
import type { TrailEvent } from "./event.js";
import type { CallToPlanRecord } from "./latency.js";
import { type LaneProposalStore, publishLaneGroup } from "./proposal-output.js";
import type { HandOffCounts } from "./receipt.js";
import type { LaneHit, LaneRuleId, Severity } from "./rules/lr-shared.js";

/** The most admitted events a cycle holds for its hand-off. */
export const CYCLE_EVENTS_MAX = 20_000;
/** The most held events one hit's store takes beside its own. */
export const RELATED_EVENTS_MAX = 2_000;
/** The most seeds one hand-off decides; the rest are budget stops. */
export const LANE_SEEDS_MAX = 50;
/** One case writes an unchanged plan request at most once a quarter hour, whatever the tick; new steps write at once. */
export const PLAN_REPEAT_FLOOR_MS = QUARTER_HOUR_MS;
/** The most cases the ledger remembers; past it the oldest entry goes (at worst one repeat request for it). */
export const PLAN_LEDGER_MAX = 10_000;

/** What a lease has already asked for, per case: the steps of the last plan request written and when. */
export class PlanRequestLedger {
  private readonly byCase = new Map<string, { readonly steps: string; readonly at: number }>();

  /** Whether a request for `caseId` asking for `steps` should be written at `now`. */
  admits(caseId: string, steps: string, now: number): boolean {
    const p = this.byCase.get(caseId);
    return p === undefined || p.steps !== steps || now - p.at >= PLAN_REPEAT_FLOOR_MS;
  }

  record(caseId: string, steps: string, now: number): void {
    this.byCase.delete(caseId);
    this.byCase.set(caseId, { steps, at: now });
    for (const k of this.byCase.keys()) {
      if (this.byCase.size <= PLAN_LEDGER_MAX) break;
      this.byCase.delete(k);
    }
  }

  get size(): number {
    return this.byCase.size;
  }
}

/** A request's steps, for the ledger: what it asks for and how urgently, never when it was built. */
function stepsOf(r: { readonly urgency: unknown; readonly requests: readonly unknown[] }): string {
  return sha256Hex(JSON.stringify({ urgency: r.urgency, requests: r.requests }));
}

// Rules whose case the model planner never looks at (3.12: never an ember, tamper, alert-cut or self case).
const NOT_PLANNER: ReadonlySet<LaneRuleId> = new Set<LaneRuleId>(["LR-01", "LR-02", "LR-11"]);
/** Whether a case holding a match of this live-event rule is kept from the model planner. */
export const plannerSkips = (rule: string): boolean => (NOT_PLANNER as ReadonlySet<string>).has(rule);
/** The grades of a lane hit the drain hands to Cases; drain.test.ts fails if the drain's own set differs. */
export const HANDED_OFF: ReadonlySet<Severity> = new Set<Severity>(["critical", "high"]);
const SEV_RANK: Readonly<Record<Severity, number>> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

const ACCESS_KEY = /^(AKIA|ASIA)[A-Z0-9]{12,124}$/;
const ARN = /^arn:aws(-[a-z]+)*:(iam|sts)::\d{12}:[\x21-\x7e]{1,2000}$/;

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// A map read the caller has already established is present (a key it just inserted or iterated): no assertion, so a
// value that carries a quarantine brand is never re-typed on the way out.
function present<T>(v: T | undefined): T {
  if (v === undefined) throw new Error("live-event reader seeds: an index and its records disagree");
  return v;
}

// The AWS ids an event's identity names, for the related-events index. Raw, in memory only.
function idsOf(e: TrailEvent): string[] {
  const u = e.userIdentity;
  const out: string[] = [];
  if (u.accessKeyId !== null && ACCESS_KEY.test(u.accessKeyId)) out.push(`k:${u.accessKeyId}`);
  if (u.arn !== null && ARN.test(u.arn)) out.push(`a:${u.arn}`);
  const minted = e.responseElements?.shaped(ACCESS_KEY, "accessKey", "accessKeyId") ?? null;
  if (minted !== null) out.push(`k:${minted}`);
  return out;
}

/** The cycle's admitted events, held for the hand-off. Bounded; the oldest go first. */
export class CycleEvents {
  private readonly byId = new Map<string, TrailEvent>();
  private readonly arrivals = new Map<string, EventArrival>();
  private readonly byKey = new Map<string, Set<string>>();
  private readonly max: number;

  constructor(max = CYCLE_EVENTS_MAX) {
    this.max = max;
  }

  get size(): number {
    return this.byId.size;
  }

  /** Releases all retained events and indexes after a cycle completes. */
  clear(): void {
    this.byId.clear();
    this.arrivals.clear();
    this.byKey.clear();
  }

  add(e: TrailEvent, arrival?: EventArrival): void {
    const id = `${e.account}:${e.eventId}`;
    // A redelivery after a failed write is admitted again: its newest arrival (the object that did land) wins.
    if (arrival !== undefined) this.arrivals.set(id, arrival);
    if (this.byId.has(id)) return;
    this.byId.set(id, e);
    for (const k of idsOf(e)) {
      const s = this.byKey.get(k) ?? new Set<string>();
      this.byKey.set(k, s);
      s.add(id);
    }
    while (this.byId.size > this.max) {
      const first = this.byId.entries().next();
      if (first.done === true) break;
      const [oldest, ev] = first.value;
      this.byId.delete(oldest);
      this.arrivals.delete(oldest);
      for (const k of idsOf(ev)) {
        const s = this.byKey.get(k);
        s?.delete(oldest);
        if (s !== undefined && s.size === 0) this.byKey.delete(k);
      }
    }
  }

  /** The SQS SentTimestamp of an admitted event's message, when the drain handed it over; null otherwise. */
  sentOf(e: TrailEvent): number | null {
    return this.arrivals.get(`${e.account}:${e.eventId}`)?.sentMs ?? null;
  }

  /** The events/ object (relative to the state prefix) an admitted event was written to; null when not handed over. */
  objectOf(e: TrailEvent): string | null {
    return this.arrivals.get(`${e.account}:${e.eventId}`)?.objectKey ?? null;
  }

  event(account: string, eventId: string): TrailEvent | undefined {
    return this.byId.get(`${account}:${eventId}`);
  }

  /** The held events sharing an AWS id with `e`, itself first, at most `max` beside it. */
  related(e: TrailEvent, max = RELATED_EVENTS_MAX): TrailEvent[] {
    const own = `${e.account}:${e.eventId}`;
    const ids = new Set<string>();
    for (const k of idsOf(e)) for (const id of this.byKey.get(k) ?? []) if (id !== own) ids.add(id);
    const out = [e];
    for (const id of [...ids].sort(cmp).slice(0, max)) {
      const r = this.byId.get(id);
      if (r !== undefined) out.push(r);
    }
    return out;
  }
}

export interface LaneHandOffDeps {
  /** The install's normalisation context: its keyed hasher, handle table and address classes (the tick's own). */
  readonly events: () => EventContext;
  /** The install's deploy role and window openers, keyed: what proves a held call the install's own deployment. */
  readonly deploy?: DeployIdentity | null;
  /** The state store's write-once put and prefix, for proposals/defend/. */
  readonly writer: LaneProposalStore;
  readonly prefix: string;
  readonly instance_id: string;
  /** Warden's own principals: never a target. */
  readonly protectedArns: readonly string[];
  readonly clock: () => number;
  readonly stopped: () => boolean;
  /** The cycle id: the store's run id is derived from it. */
  readonly cycleId: string;
  /** The lease's record of plan requests already written, per case. */
  readonly requested: PlanRequestLedger;
  readonly seedsMax?: number;
}

export interface LaneHandOffResult {
  readonly counts: HandOffCounts;
  readonly seeds: readonly CaseSeed[];
  readonly cases: readonly CaseRecord[];
  /** Events of a hit that could not be normalised (counted, never thrown). */
  readonly unreadable: number;
  /** Plan requests whose write failed (counted, never thrown). */
  readonly writeFailed: number;
  readonly unwritten: ReadonlySet<string>;
  readonly suppressed: ReadonlyMap<string, readonly string[]>;
}

/** The store's run id: the cycle's start and its random suffix, as a ULID. */
export function laneRunId(cycleId: string): string {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z-([0-9a-f]{8})$/.exec(cycleId);
  if (m === null) throw new Error("not a cycle id");
  const start = Date.parse(`${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`);
  const rnd = new Uint8Array(10);
  rnd.set(Buffer.from(m[7] as string, "hex"));
  return ulid(start, rnd);
}

interface Normalised {
  readonly trail: TrailEvent;
  readonly record: EventRecord;
}

function normalise(trail: readonly TrailEvent[], ectx: EventContext): { out: Normalised[]; failed: number } {
  const out: Normalised[] = [];
  let failed = 0;
  for (const t of trail) {
    const detail = t.record.structure("detail") as Json | undefined;
    const r = detail === undefined ? null : normaliseCloudTrailRecord(detail, ectx);
    if (r === null || !r.ok) failed++;
    else out.push({ trail: t, record: r.record });
  }
  return { out, failed };
}

const lineageOf = (r: EventRecord): LineageKey[] =>
  eventKeys(r).filter((k) => k.kind === "credential_lineage" || k.kind === "session_lineage");

// ---- Exact targets from AWS-written identity fields ----

function target(v: Record<string, unknown>): DefendTarget | null {
  try {
    return readTarget(v as Json);
  } catch {
    return null;
  }
}

function principalTarget(type: "iam.user" | "iam.role", arn: string | null, id: string | null): DefendTarget | null {
  if (arn === null || id === null) return null;
  const account = arn.split(":")[4] ?? "";
  return target({ cloud: "aws", account, region: "global", type, arn, unique_id: id.split(":")[0] });
}

/** The exact targets of the actors a record's identity names, from what AWS wrote. */
export function exactTargetsOf(n: Normalised): [string, ExactTarget][] {
  const u = n.trail.userIdentity;
  const p = n.record.principal;
  const out: [string, ExactTarget][] = [];
  if (u.type === "IAMUser") {
    const user = principalTarget("iam.user", u.arn, u.principalId);
    if (user !== null) out.push([actorIdOf("principal", p.arn_h), { kind: "iam.user", target: user }]);
    if (user !== null && p.access_key_h !== undefined && u.accessKeyId?.startsWith("AKIA") === true) {
      const key = target({ ...user, type: "iam.access_key", key_id: u.accessKeyId });
      if (key !== null) out.push([actorIdOf("access_key", p.access_key_h), { kind: "iam.access_key", target: key }]);
    }
  } else if (u.type === "AssumedRole" && u.sessionIssuer?.type === "Role") {
    const role = principalTarget("iam.role", u.sessionIssuer.arn, u.sessionIssuer.principalId);
    if (role !== null) {
      out.push([actorIdOf("principal", p.arn_h), { kind: "iam.role", target: role }]);
      if (p.access_key_h !== undefined) {
        out.push([actorIdOf("session", p.access_key_h), { kind: "sts.session", issuer: role }]);
      }
    }
  }
  return out;
}

// ---- Seeds ----

interface Group {
  readonly hits: LaneHit[];
  readonly records: Map<Tid, Normalised>;
  readonly keys: Set<string>;
  readonly seedTids: Set<Tid>;
}

function seedOf(g: Group): CaseSeed {
  const seedEvents = [...g.seedTids].map((t) => present(g.records.get(t)).record);
  const keys = [...g.keys].sort(cmp);
  // The case id hangs on the earliest seed's own credential (its session, else its key, else the principal), never on a
  // key it minted, so the same caller seeds the same case id in every cycle.
  const first = [...seedEvents].sort((a, b) => cmp(a.time, b.time) || cmp(a.tid, b.tid))[0];
  const own = first === undefined ? [] : lineageOf(first).filter((k) => k.h !== first.response_ref?.access_key_h);
  const session = own.find((k) => k.kind === "session_lineage");
  const anchor =
    session !== undefined
      ? lineageKeyId(session)
      : own[0] !== undefined
        ? lineageKeyId(own[0])
        : `principal:${first?.principal.arn_h ?? "-"}`;
  const rules = new Set(g.hits.map((h) => h.rule));
  const max = g.hits.reduce<Severity>((m, h) => (SEV_RANK[h.severity] > SEV_RANK[m] ? h.severity : m), "info");
  const mints = [...g.records.values()].filter((n) => n.record.error_code === undefined && isMint(n.record));
  const last = seedEvents.reduce((m, e) => (e.time > m ? e.time : m), seedEvents[0]?.time ?? "");
  const self = rules.has("LR-11");
  return {
    case_id: sha256Hex(`lane\u0000${anchor}`) as Sha256Hex,
    seed_findings: [],
    seeds_elided: 0,
    seed_refs: [...g.seedTids].sort(cmp),
    seed_handles: [...new Set(seedEvents.map((e) => e.principal.handle))].sort(cmp),
    lineage_keys: keys,
    trigger: "lane",
    self,
    planner_eligible: !self && ![...rules].some((r) => NOT_PLANNER.has(r)),
    shape: {
      ember: rules.has("LR-02"),
      lineage_depth: 0,
      mint_events: mints.length,
      jewel_reach: 0,
      max_severity: max,
      has_new: true,
      lineage_keys: keys.length,
    },
    last_seed_at: last as IsoDateTime,
  };
}

// The lane holds only a hit's own lineage, never the opener's window calls, so no window can be proven here. It keeps
// CloudFormation's attestation for its own cut count; the next full scan judges the same calls against the window.
function laneDeployment(records: readonly EventRecord[], id: DeployIdentity | null, newest: IsoDateTime): Tid[] {
  if (id === null) return [];
  const attested = records.filter(
    (e) =>
      e.principal.wd_own === true &&
      e.account === id.hub_account &&
      e.principal.account === id.hub_account &&
      e.principal.type === "AssumedRole" &&
      e.principal.session_issuer_type === "Role" &&
      e.principal.session_issuer_h === id.deploy_h &&
      e.invoked_by === "cloudformation.amazonaws.com",
  );
  return [...new Set([...deploymentCalls(records, id, newest), ...attested.map((e) => e.tid)])];
}

/**
 * The hand-off for one batch's hits at high or above: seeds of trigger `lane`, code cases and their plan requests,
 * written before the drain reads its next batch. Never throws: what fails is counted.
 */
export function handOffLaneHits(
  hits: readonly ScopedLaneHit[],
  held: CycleEvents,
  deps: LaneHandOffDeps,
): Promise<LaneHandOffResult> {
  return handOffBatch(hits, held, deps, { spent: { rows: 0, checks: 0 } });
}

async function handOffBatch(
  hits: readonly ScopedLaneHit[],
  held: CycleEvents,
  deps: LaneHandOffDeps,
  budget: { spent: PhaseASpent },
  separateAccounts = false,
): Promise<LaneHandOffResult> {
  const none = (unreadable = 0): LaneHandOffResult => ({
    counts: { casesSeeded: 0, plansRequested: 0, plansSuppressed: 0, budgetStops: 0 },
    seeds: [],
    cases: [],
    unreadable,
    writeFailed: 0,
    unwritten: new Set(),
    suppressed: new Map(),
  });
  const ectx = deps.events();
  // The hits' own events and their relatives, normalised once each.
  const byTid = new Map<Tid, Normalised>();
  const hitTid = new Map<LaneHit, Tid>();
  const relatedOf = new Map<Tid, Tid[]>();
  let unreadable = 0;
  for (const h of hits) {
    const e = held.event(h.account, h.eventId);
    if (e === undefined) {
      unreadable++;
      continue;
    }
    const related = held.related(e);
    const { out, failed } = normalise(
      separateAccounts ? related.filter((r) => r.account === e.account) : related,
      ectx,
    );
    const own = out[0];
    if (own === undefined || own.trail !== e) {
      unreadable += 1;
      continue;
    }
    unreadable += failed;
    for (const n of out) {
      const prior = byTid.get(n.record.tid);
      if (prior !== undefined && prior.trail.account !== n.trail.account) {
        // Evidence stores address a call by its original UUID. On a collision, give each account its own store
        // before investigating or publishing anything. Ordinary cross-account lineages stay together.
        const parts: LaneHandOffResult[] = [];
        let remaining = deps.seedsMax ?? LANE_SEEDS_MAX;
        for (const account of new Set(hits.map((hit) => hit.account))) {
          const ownHits = hits.filter((hit) => hit.account === account);
          const part = await handOffBatch(ownHits, held, { ...deps, seedsMax: remaining }, budget, true);
          remaining -= part.counts.casesSeeded;
          parts.push(part);
        }
        return {
          counts: {
            casesSeeded: parts.reduce((n, p) => n + p.counts.casesSeeded, 0),
            plansRequested: parts.reduce((n, p) => n + p.counts.plansRequested, 0),
            plansSuppressed: parts.reduce((n, p) => n + (p.counts.plansSuppressed ?? 0), 0),
            budgetStops: parts.reduce((n, p) => n + p.counts.budgetStops, 0),
          },
          seeds: parts.flatMap((p) => p.seeds),
          cases: parts.flatMap((p) => p.cases),
          unreadable: parts.reduce((n, p) => n + p.unreadable, 0),
          writeFailed: parts.reduce((n, p) => n + p.writeFailed, 0),
          unwritten: new Set(parts.flatMap((p) => [...p.unwritten])),
          suppressed: new Map(parts.flatMap((p) => [...p.suppressed])),
        };
      }
      byTid.set(n.record.tid, n);
    }
    hitTid.set(h, own.record.tid);
    relatedOf.set(
      own.record.tid,
      out.map((n) => n.record.tid),
    );
  }
  if (hitTid.size === 0) return none(unreadable);

  // Hits sharing a lineage key are one case (union by key).
  const parent = new Map<Tid, Tid>();
  const find = (t: Tid): Tid => {
    let r = t;
    for (let p = parent.get(r); p !== undefined && p !== r; p = parent.get(r)) r = p;
    return r;
  };
  const byKey = new Map<string, Tid>();
  for (const t of new Set(hitTid.values())) {
    parent.set(t, t);
    for (const k of lineageOf(present(byTid.get(t)).record)) {
      const id = lineageKeyId(k);
      const prev = byKey.get(id);
      if (prev === undefined) byKey.set(id, t);
      else {
        const [a, b] = [find(prev), find(t)].sort(cmp) as [Tid, Tid];
        if (a !== b) parent.set(b, a);
      }
    }
  }
  const groups = new Map<Tid, Group>();
  for (const [h, t] of hitTid) {
    const root = find(t);
    let g = groups.get(root);
    if (g === undefined) {
      g = { hits: [], records: new Map(), keys: new Set(), seedTids: new Set() };
      groups.set(root, g);
    }
    g.hits.push(h);
    g.seedTids.add(t);
    for (const r of relatedOf.get(t) ?? []) g.records.set(r, present(byTid.get(r)));
    for (const k of lineageOf(present(byTid.get(t)).record)) g.keys.add(lineageKeyId(k));
  }

  const records = [...byTid.values()].map((n) => n.record);
  const newest = records.reduce((m, r) => (r.time > m ? r.time : m), records[0]?.time ?? "");
  const oldest = records.reduce((m, r) => (r.time < m ? r.time : m), newest);
  const run_id = laneRunId(deps.cycleId);
  let store: EvidenceStore;
  try {
    store = buildEvidenceStore({
      run_id,
      profile: "full",
      // The store's clock is the newest time AWS wrote on its events: never this pod's.
      aws_now: newest,
      horizon: oldest,
      evidence: [],
      events: records,
      findings: [],
      history: { baseline: [], resolved: [] },
      aggregates: null,
      coverage: { receipts: [], controls: [], regions_by_account: {}, clusters: [] },
      deployment: laneDeployment(records, deps.deploy ?? null, newest),
    });
  } catch {
    return none(unreadable + hitTid.size);
  }

  const max = deps.seedsMax ?? LANE_SEEDS_MAX;
  const seeds = [...groups.values()].map(seedOf).sort((a, b) => cmp(a.case_id, b.case_id));
  const taken = seeds.slice(0, max);
  let budgetStops = seeds.length - taken.length;
  const investigations: CaseInvestigation[] = [];

  for (const s of taken) {
    const o = investigateCase(s, store, budget.spent, PHASE_A_LIMITS);
    investigations.push(o.investigation);
    budget.spent = o.spent;
    if (o.stopped !== null) {
      budgetStops += taken.length - investigations.length;
      break;
    }
  }
  const exact: Record<string, ExactTarget> = {};
  for (const n of byTid.values()) for (const [id, x] of exactTargetsOf(n)) exact[id] ??= x;
  const decided = decideCases({
    store,
    seeds: taken,
    investigations,
    prior: [],
    decisions: [],
    sources: [],
    tick_ms: QUARTER_HOUR_MS,
    exact,
    protected_arns: deps.protectedArns,
  });
  // Each request that asks for something is written once, then its call-to-plan record beside it.
  let written = 0;
  let failed = 0;
  let suppressed = 0;
  const suppressedByEvent = new Map<string, string[]>();
  const unwritten = new Set<string>();
  const at = { prefix: deps.prefix, instance_id: deps.instance_id, run_id, created_ms: deps.clock() };
  const seedOfCase = new Map(taken.map((s) => [s.case_id, s]));
  for (const c of decided.cases) {
    const r = c.plan_request;
    if (r === null || r.requests.length === 0) continue;
    const seed = present(seedOfCase.get(c.case.case_id));
    const steps = stepsOf(r);
    if (!deps.requested.admits(c.case.case_id, steps, at.created_ms)) {
      suppressed++;
      const refs = new Set(seed.seed_refs);
      for (const [hit, tid] of hitTid) {
        if (!refs.has(tid)) continue;
        const e = present(byTid.get(tid)).trail;
        const key = `${e.account}:${e.eventId}`;
        const rules = suppressedByEvent.get(key) ?? [];
        rules.push(hit.rule);
        suppressedByEvent.set(key, rules);
      }
      continue;
    }
    const events = seed.seed_refs.map((tid) => present(byTid.get(tid as Tid)).trail);
    const call = callOf(seed, byTid);
    // Publication cohorts depend only on each seed's own account, caller and event-time quarter.
    // Investigation and plan construction still see all the related records.
    const cohorts = new Map<string, TrailEvent[]>();
    for (const tid of seed.seed_refs) {
      const n = present(byTid.get(tid as Tid));
      const ms = Date.parse(n.record.time);
      const quarter = Math.floor(ms / QUARTER_HOUR_MS) * QUARTER_HOUR_MS;
      const identity = JSON.stringify([
        n.trail.account,
        n.record.principal.arn_h,
        n.record.principal.access_key_h ?? null,
        quarter,
      ]);
      const members = cohorts.get(identity) ?? [];
      members.push(n.trail);
      cohorts.set(identity, members);
    }
    const trace: Omit<CallToPlanRecord, "request_key"> | null =
      call === null
        ? null
        : {
            v: 1,
            case_id: c.case.case_id,
            cycle_id: deps.cycleId,
            event: { account: call.trail.account, event_id: call.trail.eventId, event_time: call.time },
            sent_ms: held.sentOf(call.trail),
            events_key: eventsKey(deps.prefix, held.objectOf(call.trail)),
          };
    const canPublish = () =>
      !deps.stopped() && Math.floor(deps.clock() / 3_600_000) === Math.floor(at.created_ms / 3_600_000);
    try {
      for (const [identity, cohort] of cohorts) {
        const members = cohort.map((e) => `${e.account}:${e.eventId}`).sort();
        const since = Math.min(
          ...cohort.map((e) => Math.min(held.sentOf(e) ?? at.created_ms, Date.parse(e.eventTime ?? "") || 0)),
        );
        await publishLaneGroup(deps.writer, at, r, {
          identity,
          members,
          since,
          call: trace,
          canPublish,
          onWritten: () => {
            written++;
          },
        });
      }
      deps.requested.record(c.case.case_id, steps, at.created_ms);
    } catch {
      failed++;
      for (const e of events) unwritten.add(`${e.account}:${e.eventId}`);
    }
  }
  return {
    counts: { casesSeeded: taken.length, plansRequested: written, plansSuppressed: suppressed, budgetStops },
    seeds: taken,
    cases: decided.cases,
    unreadable,
    writeFailed: failed,
    unwritten,
    suppressed: suppressedByEvent,
  };
}

const EVENTS_OBJECT = /^events\/\d{4}\/\d{2}\/\d{2}\/\d{2}\/\d{8}T\d{6}Z-[0-9a-f]{8}-\d{4}\.ndjson\.gz$/;
const eventsKey = (prefix: string, key: string | null): string | null =>
  key !== null && EVENTS_OBJECT.test(key) ? `${prefix}/${key}` : null;

const EVENT_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

// The call a case's request answers: its earliest seed event in this cycle with a time CloudTrail wrote.
function callOf(
  seed: CaseSeed | undefined,
  byTid: ReadonlyMap<Tid, Normalised>,
): { trail: TrailEvent; time: string } | null {
  if (seed === undefined) return null;
  const calls = seed.seed_refs
    .flatMap((t) => {
      const e = byTid.get(t as Tid)?.trail;
      return e !== undefined && e.eventTime !== null && EVENT_TIME.test(e.eventTime) ? [e] : [];
    })
    .sort((a, b) => cmp(a.eventTime as string, b.eventTime as string) || cmp(a.eventId, b.eventId));
  const first = calls[0];
  return first === undefined ? null : { trail: first, time: first.eventTime as string };
}
