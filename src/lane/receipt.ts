// LaneReceipt (step 5): what one lane cycle did, written once per cycle under
// lane/receipts/<yyyy>/<mm>/<dd>/<hh>/<cycle>.json and chained into the run ledger by the next tick.

import { canon, parseCanonical } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";

export interface ScopeCount {
  readonly account: string;
  readonly region: string;
  readonly count: number;
  readonly newest: string | null;
  readonly audit_sources?: Readonly<Record<string, string>>;
}

export interface LaneReceipt {
  readonly cycle_id: string;
  readonly started: string;
  readonly ended: string;
  readonly received: number;
  readonly persisted: number;
  readonly deleted: number;
  readonly rejected: number;
  readonly oldest_age_s: number;
  readonly newest_event_time: string | null;
  readonly per_scope: readonly ScopeCount[];
  readonly hits_by_rule: Readonly<Record<string, number>>;
  readonly cases_seeded: number;
  readonly plans_requested: number;
  readonly budget_stops: number;
  // plan requests not written because the case asked for the same steps within the floor.
  readonly plans_suppressed?: number;
  // (WIRING-AUDIT W16): what failed in the cycle, by kind, for `wardensec.lane.events{lane_outcome=fault_*}`. A
  // receipt that could not be written cannot say so itself: its absence is the lane's stall (LANE_STALLED). Absent in
  // receipts written before.
  readonly faults?: LaneReceiptFaults;
  // A cycle with a failed receive: the first fault's class and the failed receives by queue.
  readonly receive_fault?: ReceiveFaultRecord;
  // Receives the egress proxy refused while the lane was starting: counted apart, never a receive fault.
  readonly startup_refused?: number;
  // A cycle egress refused with nothing let through: when that unbroken run of cycles began, across restarts.
  readonly refused_since?: string;
  // the customer event rules' cycle. Hits by rule (CR- ids) and every rule that was UNOBSERVED with the closed reason.
  readonly custom_hits_by_rule?: Readonly<Record<string, number>>;
  readonly custom_unobserved?: Readonly<Record<string, CustomSkipReason>>;
}

export const CUSTOM_SKIP_REASONS = [
  "cpu_share",
  "window_full",
  "baseline",
  "principal",
  "normalise",
  "count_rules",
  "rule_count",
] as const;
export type CustomSkipReason = (typeof CUSTOM_SKIP_REASONS)[number];

/** What the customer rules did in a cycle (custom.ts CustomCycleReport), as the receipt takes it. */
export interface CustomReceiptFacts {
  readonly hits_by_rule: Readonly<Record<string, number>>;
  readonly unobserved: Readonly<Record<string, CustomSkipReason>>;
}

export interface LaneReceiptFaults {
  readonly receive: number;
  readonly persist: number;
  readonly delete: number;
  readonly fetch: number;
}

export const RECEIPT_FAULT_KINDS = ["receive", "persist", "delete", "fetch"] as const;

/** The class names a receive fault may carry: chosen by instanceof, never from text (drain.ts receiveFault). */
export const RECEIVE_FAULT_CLASSES = [
  "AwsError",
  "ProxyRefusedError",
  "TransportError",
  "SigningError",
  "ProtocolInputError",
  "JsonError",
  "ShapeError",
  "XmlError",
  "TypeError",
  "RangeError",
  "Error",
  "non_error",
] as const;
export type ReceiveFaultClass = (typeof RECEIVE_FAULT_CLASSES)[number];

export interface ReceiveFaultRecord {
  readonly class: ReceiveFaultClass;
  readonly priority: number;
  readonly lane: number;
}

/** What the cycle's receives did, as the receipt takes it: the first fault's class and the failures by queue. */
export interface ReceiveFacts {
  readonly receiveClass?: string;
  readonly receives?: { readonly priority: { readonly failed: number }; readonly lane: { readonly failed: number } };
  readonly startup?: number;
  readonly refusedSince?: number;
}

function receiveFaultOf(f: LaneReceiptFaults & ReceiveFacts): ReceiveFaultRecord | null {
  if (f.receive === 0 || f.receives === undefined) return null;
  const known = (RECEIVE_FAULT_CLASSES as readonly string[]).includes(f.receiveClass ?? "");
  return {
    class: known ? (f.receiveClass as ReceiveFaultClass) : "Error",
    priority: f.receives.priority.failed,
    lane: f.receives.lane.failed,
  };
}

export interface HandOffCounts {
  readonly casesSeeded: number;
  readonly plansRequested: number;
  /** Requests not written: the case asked for the same steps within the floor (seeds.ts PlanRequestLedger). */
  readonly plansSuppressed?: number;
  readonly budgetStops: number;
}

const CYCLE_ID = /^(\d{4})(\d{2})(\d{2})T(\d{2})\d{4}Z-[0-9a-f]{8}$/;
const SUFFIX = /^[0-9a-f]{8}$/;
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const RULE_ID = /^LR-\d{2}[a-z]?$/;
const CUSTOM_ID = /^CR-\d{3}$/;
const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const AUDIT_SOURCE = /^[a-z0-9-]{1,64}\.amazonaws\.com$/;

export function isoSeconds(ms: number): string {
  return `${new Date(ms).toISOString().slice(0, 19)}Z`;
}

// The cycle's id: its start in UTC seconds and eight random hex digits from the caller.
export function cycleId(startMs: number, suffix: string): string {
  if (!SUFFIX.test(suffix)) throw new Error("cycle id suffix is not eight hex digits");
  return `${isoSeconds(startMs).replace(/[-:]/g, "")}-${suffix}`;
}

// The hour path of a cycle: yyyy/mm/dd/hh of its start.
export function cycleHourPath(id: string): string {
  const m = CYCLE_ID.exec(id);
  if (m === null) throw new Error("not a cycle id");
  return `${m[1]}/${m[2]}/${m[3]}/${m[4]}`;
}

export function receiptKey(id: string): string {
  return `lane/receipts/${cycleHourPath(id)}/${id}.json`;
}

function newer(a: string | null, b: string | null): string | null {
  if (a === null) return b;
  if (b === null) return a;
  return b > a ? b : a;
}

export class ReceiptTally {
  private nReceived = 0;
  private nPersisted = 0;
  private nDeleted = 0;
  private nRejected = 0;
  private oldestAgeMs = 0;
  private newest: string | null = null;
  private readonly scopes = new Map<
    string,
    { account: string; region: string; count: number; newest: string | null; sources: Map<string, string> }
  >();
  private readonly hits = new Map<string, number>();
  private seeded = 0;
  private planned = 0;
  private suppressed = 0;
  private stops = 0;

  constructor(
    readonly id: string,
    private readonly startedMs: number,
  ) {
    cycleHourPath(id);
  }

  received(count: number, oldestAgeMs: number): void {
    this.nReceived += count;
    if (Number.isFinite(oldestAgeMs)) this.oldestAgeMs = Math.max(this.oldestAgeMs, oldestAgeMs);
  }

  accepted(account: string, region: string, eventTime: string | null, auditSource?: string): void {
    if (!ACCOUNT.test(account) || !REGION.test(region)) throw new Error("scope off its shape");
    const time = eventTime !== null && TIME.test(eventTime) ? eventTime : null;
    const key = `${account}/${region}`;
    const s = this.scopes.get(key) ?? { account, region, count: 0, newest: null, sources: new Map() };
    if (time !== null && auditSource !== undefined && AUDIT_SOURCE.test(auditSource)) {
      const previous = s.sources.get(auditSource);
      if (previous === undefined || time > previous) s.sources.set(auditSource, time);
    }
    s.count++;
    s.newest = newer(s.newest, time);
    this.scopes.set(key, s);
    this.newest = newer(this.newest, time);
  }

  persisted(n: number): void {
    this.nPersisted += n;
  }

  rejected(n: number): void {
    this.nRejected += n;
  }

  deleted(n: number): void {
    this.nDeleted += n;
  }

  hit(rule: string): void {
    if (!RULE_ID.test(rule)) throw new Error("rule id off its shape");
    this.hits.set(rule, (this.hits.get(rule) ?? 0) + 1);
  }

  handedOff(c: HandOffCounts): void {
    this.seeded += c.casesSeeded;
    this.planned += c.plansRequested;
    this.suppressed += c.plansSuppressed ?? 0;
    this.stops += c.budgetStops;
  }

  finish(endedMs: number, faults?: LaneReceiptFaults & ReceiveFacts, custom?: CustomReceiptFacts): LaneReceipt {
    const rf = faults === undefined ? null : receiveFaultOf(faults);
    const per_scope = [...this.scopes.values()]
      .sort((a, b) => (a.account === b.account ? (a.region < b.region ? -1 : 1) : a.account < b.account ? -1 : 1))
      .map(({ account, region, count, newest, sources }) => ({
        account,
        region,
        count,
        newest,
        ...(sources.size === 0 ? {} : { audit_sources: Object.fromEntries(sources) }),
      }));
    const hits_by_rule: Record<string, number> = {};
    for (const k of [...this.hits.keys()].sort()) hits_by_rule[k] = this.hits.get(k) ?? 0;
    return {
      cycle_id: this.id,
      started: isoSeconds(this.startedMs),
      ended: isoSeconds(endedMs),
      received: this.nReceived,
      persisted: this.nPersisted,
      deleted: this.nDeleted,
      rejected: this.nRejected,
      oldest_age_s: Math.floor(this.oldestAgeMs / 1000),
      newest_event_time: this.newest,
      per_scope,
      hits_by_rule,
      cases_seeded: this.seeded,
      plans_requested: this.planned,
      budget_stops: this.stops,
      ...(this.suppressed === 0 ? {} : { plans_suppressed: this.suppressed }),
      ...(custom === undefined || Object.keys(custom.hits_by_rule).length === 0
        ? {}
        : { custom_hits_by_rule: sortedOf(custom.hits_by_rule) }),
      ...(custom === undefined || Object.keys(custom.unobserved).length === 0
        ? {}
        : { custom_unobserved: sortedOf(custom.unobserved) }),
      ...(faults === undefined
        ? {}
        : {
            faults: { receive: faults.receive, persist: faults.persist, delete: faults.delete, fetch: faults.fetch },
          }),
      ...(rf === null ? {} : { receive_fault: rf }),
      ...((faults?.startup ?? 0) === 0 ? {} : { startup_refused: faults?.startup }),
      ...(faults?.refusedSince === undefined ? {} : { refused_since: isoSeconds(faults.refusedSince) }),
    };
  }
}

function sortedOf<V>(m: Readonly<Record<string, V>>): Record<string, V> {
  const out: Record<string, V> = {};
  for (const k of Object.keys(m).sort()) out[k] = m[k] as V;
  return out;
}

export function serialiseReceipt(r: LaneReceipt): string {
  const text = canon(r);
  if (parseReceipt(text) === null) throw new Error("Invalid lane receipt");
  return text;
}

const COUNTS = [
  "received",
  "persisted",
  "deleted",
  "rejected",
  "oldest_age_s",
  "cases_seeded",
  "plans_requested",
  "budget_stops",
] as const;
const KEYS = new Set<string>([
  ...COUNTS,
  "cycle_id",
  "started",
  "ended",
  "newest_event_time",
  "per_scope",
  "hits_by_rule",
]);

type Obj = { readonly [k: string]: Json };

function isObj(v: Json | undefined): v is Obj {
  return v !== undefined && v !== null && typeof v === "object" && !Array.isArray(v);
}

function isCount(v: Json | undefined): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function timeOrNull(v: Json | undefined): v is string | null {
  return v === null || (typeof v === "string" && TIME.test(v));
}

// The strict reader: the canonical form only, every key known, every value of its shape. Null for anything else.
export function parseReceipt(text: string): LaneReceipt | null {
  const p = parseCanonical(text);
  if (!p.ok || !isObj(p.value)) return null;
  const o = p.value;
  const keys = Object.keys(o).filter(
    (k) =>
      k !== "faults" &&
      k !== "receive_fault" &&
      k !== "plans_suppressed" &&
      k !== "startup_refused" &&
      k !== "refused_since" &&
      k !== "custom_hits_by_rule" &&
      k !== "custom_unobserved",
  );
  if (Object.hasOwn(o, "receive_fault")) {
    const r = o.receive_fault;
    if (!isObj(r) || Object.keys(r).length !== 3 || !isCount(r.priority) || !isCount(r.lane)) return null;
    if (typeof r.class !== "string" || !(RECEIVE_FAULT_CLASSES as readonly string[]).includes(r.class)) return null;
    if (r.priority + r.lane === 0) return null;
  }
  if (Object.hasOwn(o, "custom_hits_by_rule")) {
    const h = o.custom_hits_by_rule;
    if (!isObj(h) || Object.keys(h).length === 0) return null;
    for (const [k, v] of Object.entries(h)) if (!CUSTOM_ID.test(k) || !isCount(v) || v === 0) return null;
  }
  if (Object.hasOwn(o, "custom_unobserved")) {
    const u = o.custom_unobserved;
    if (!isObj(u) || Object.keys(u).length === 0) return null;
    for (const [k, v] of Object.entries(u)) {
      if (!CUSTOM_ID.test(k) || typeof v !== "string" || !(CUSTOM_SKIP_REASONS as readonly string[]).includes(v)) {
        return null;
      }
    }
  }
  if (Object.hasOwn(o, "plans_suppressed") && !(isCount(o.plans_suppressed) && o.plans_suppressed > 0)) return null;
  if (Object.hasOwn(o, "startup_refused") && !(isCount(o.startup_refused) && o.startup_refused > 0)) return null;
  if (Object.hasOwn(o, "refused_since") && !(typeof o.refused_since === "string" && TIME.test(o.refused_since)))
    return null;
  if (keys.length !== KEYS.size || keys.some((k) => !KEYS.has(k))) return null;
  if (Object.hasOwn(o, "faults")) {
    const f = o.faults;
    if (!isObj(f) || Object.keys(f).length !== RECEIPT_FAULT_KINDS.length) return null;
    for (const k of RECEIPT_FAULT_KINDS) if (!isCount(f[k])) return null;
  }
  for (const k of COUNTS) if (!isCount(o[k])) return null;
  const id = o.cycle_id;
  if (typeof id !== "string" || !CYCLE_ID.test(id)) return null;
  const { started, ended } = o;
  if (typeof started !== "string" || !TIME.test(started) || typeof ended !== "string" || !TIME.test(ended)) return null;
  if (!timeOrNull(o.newest_event_time)) return null;
  const scopes = o.per_scope;
  if (!Array.isArray(scopes)) return null;
  for (const s of scopes as readonly Json[]) {
    if (!isObj(s)) return null;
    const { account, region, count, newest, audit_sources } = s;
    if (Object.keys(s).length !== (audit_sources === undefined ? 4 : 5)) return null;
    if (audit_sources !== undefined) {
      if (!isObj(audit_sources) || Object.keys(audit_sources).length === 0) return null;
      for (const [source, time] of Object.entries(audit_sources)) {
        if (!AUDIT_SOURCE.test(source) || typeof time !== "string" || !TIME.test(time)) return null;
      }
    }
    if (typeof account !== "string" || !ACCOUNT.test(account)) return null;
    if (typeof region !== "string" || !REGION.test(region)) return null;
    if (!isCount(count) || !timeOrNull(newest)) return null;
  }
  const hits = o.hits_by_rule;
  if (!isObj(hits)) return null;
  for (const [k, v] of Object.entries(hits)) if (!RULE_ID.test(k) || !isCount(v)) return null;
  // Every key and value checked above: the parser's frozen tree is the record.
  return o as unknown as LaneReceipt;
}
