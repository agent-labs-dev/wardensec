// The trigger engine of a managed template (templates.ts): whether one AWS-delivered record fires the template's
// trigger, and, for a burst, the witness re-proved over the verifier's own intake index (as LR-04's fan-out is in
// rewitness.ts). Deterministic and total: no model, no narrative, no scanner string, no request field outside the
// clause registry (clauses.ts) ever selects or widens anything here.
//
// A record matches in this order, and the first miss says why:
//   1. it reads as a trail record and is one of `trigger.events`, a successful call;
//   2. its caller is not on the order's `exclude` list (by the caller's ARN or its session's role ARN): those calls
//      never fire;
//   3. `trigger.where`, when the template has one (WDP1, predicate.ts). A record that misses it only because
//      CloudFormation made the call for its caller never fires: a person reads it (`clause_unknown`), unless the caller
//      has history, so a team's usual stacks stay quiet. A call CloudFormation makes as itself is a plain miss;
//   4. with neither clause nor burst, that is the trigger; otherwise the clause holds on the record, or the burst holds
//      in the index (either is enough; both are reported). A clause that cannot say (clauses.ts `CLAUSE_UNKNOWN`)
//      with no proved burst is held for a person (`clause_unknown`), never silent and never acting;
//   5. `creator: unusual`: the caller must look unusual, otherwise the match is held for a person (`creator_usual`, or
//      `creator_unknown` when history cannot answer). An offspring template uses the IAM event history generation.
//      A caller template needs a new call kind plus the additional signals its signed rule names, and never fires on a
//      call CloudFormation made for its caller: a person reads that one too (`clause_unknown`).
//
// A burst counts the template's own events (1 and 3, never the clause) from the trigger's origin, the principal the
// creator rule reads (`creatorOf`: the role behind a session, else the caller), within `window_s` up to and including
// the trigger, over bodies the index vouches for; the trigger must be one of them with the same decision digest. Any
// object it cannot read, or more bodies than the cap, proves nothing (proof or silence).

import type { HistoryEvidence } from "../../defend/creation-history-contract.js";
import { parseUnknown } from "../../json/parse.js";
import { type CreatorSignal, type CreatorVerdict, creatorOf } from "../../rules/clauses/creator.js";
import { own } from "../../rules/clauses/event-fields.js";
import { type Inventory, trailViewOfRaw } from "../../rules/clauses/trail-view.js";
import { authenticEvent, type IntakeScope } from "../intake/authentic.js";
import {
  entryRequiresProof,
  type IndexEntry,
  type IntakeStore,
  readBodies,
  readIndex,
  refOf,
} from "../intake/event-index.js";
import { decisionDigest } from "./accept.js";
import { STACK } from "./caller-clauses.js";
import { type CallerBaselines, type CallerVerdict, judgeCaller } from "./caller-history.js";
import { CLAUSE_UNKNOWN, type ClauseContext, type ClauseVerdict, runClause } from "./clauses.js";
import type { Delivered } from "./firing.js";
import { evaluate } from "./predicate.js";
import { refOfRaw, WITNESS_LATE_MS } from "./rewitness.js";
import { type Creation, creationOf, FRESH_MAX_S } from "./template-binders.js";
import type { Template } from "./templates.js";

const IDENTITY = { id: (v: string) => v, name: (v: string) => v };
/** Records one burst judgement replays at most; past it the burst says nothing. */
export const BURST_MAX_RECORDS = 20_000;

const failed = (raw: unknown): boolean => {
  const e = own(raw, "errorCode");
  return e !== undefined && e !== null;
};

/** Whether the record is one of the template's events, a successful call. */
export function listed(t: Template, raw: unknown): boolean {
  const source = own(raw, "eventSource");
  const name = own(raw, "eventName");
  return !failed(raw) && t.trigger.events.some((e) => e.source === source && e.name === name);
}

/** Steps 1 and 3: one of the template's events, successful, and its `where` holds (what a burst counts). */
export function matchesEvent(t: Template, raw: unknown, inventory: Inventory): boolean {
  if (!listed(t, raw)) return false;
  if (t.trigger.where === null) return true;
  const view = trailViewOfRaw(raw, IDENTITY);
  if (view === null) return false;
  let ip: ReturnType<Inventory["ipClass"]>;
  try {
    ip = inventory.ipClass(view);
  } catch {
    ip = "unavailable";
  }
  return evaluate(t.trigger.where, raw, { ip_class: ip });
}

// ---- the burst witness ------------------------------------------------------------------------------------------

export type BurstWhy =
  | "unreadable"
  | "no_origin"
  | "trigger_absent"
  | "trigger_differs"
  | "below_count"
  | "too_many"
  | "index_unread"
  | "bodies_unread"
  | "bodies_capped";

export interface BurstWitness {
  readonly holds: boolean;
  readonly why: BurstWhy | null;
  /** The matching events from the trigger's origin in the window (0 when it never counted). */
  readonly count: number;
  /** Which trigger it proves: its account, event id and decision digest. */
  readonly trigger: { readonly account: string; readonly event_id: string; readonly sha256: string } | null;
  /** The counted events, oldest first, each the indexed record (the trigger's included). */
  readonly events: readonly Delivered[];
}

const noBurst = (why: BurstWhy, count = 0): BurstWitness => ({ holds: false, why, count, trigger: null, events: [] });

/**
 * The bodies the index vouches for, by `account:id`, as rewitness.ts proves them: authentic again (step 3), indexed
 * with these exact bytes' digest, and the first body for that event. Every other body is dropped unread.
 */
export function provedBodies(
  bodies: readonly string[],
  index: ReadonlyMap<string, IndexEntry>,
  scope: IntakeScope,
): Map<string, { readonly account: string; readonly detail: unknown }> {
  const proved = new Map<string, { readonly account: string; readonly detail: unknown }>();
  for (const b of bodies) {
    const a = authenticEvent(b, scope);
    if (!a.ok) continue;
    const key = refOf(a.event);
    const entry = index.get(key);
    if (proved.has(key) || entry === undefined || entry.sha256 !== a.event.sha256) continue;
    proved.set(key, { account: a.event.account, detail: a.event.detail });
  }
  return proved;
}

/** The pure burst witness: the template's events from one origin, over the bodies the index vouches for. */
export function witnessBurst(
  t: Template,
  trigger: Delivered,
  bodies: readonly string[],
  index: ReadonlyMap<string, IndexEntry>,
  scope: IntakeScope,
  inventory: Inventory,
): BurstWitness {
  const burst = t.trigger.burst;
  const ref = refOfRaw(trigger.raw);
  if (burst === null || ref === null) return noBurst("unreadable");
  if (bodies.length > BURST_MAX_RECORDS) return noBurst("too_many");
  const proved = provedBodies(bodies, index, scope);
  const mine = proved.get(refOf(ref));
  if (mine === undefined) return noBurst("trigger_absent");
  if (decisionDigest(mine.detail) !== trigger.sha256) return noBurst("trigger_differs");
  if (!matchesEvent(t, mine.detail, inventory)) return noBurst("unreadable");
  const origin = creatorOf(mine.detail).principal;
  if (origin === null) return noBurst("no_origin");
  const at = Date.parse(String(own(mine.detail, "eventTime") ?? ""));
  if (Number.isNaN(at)) return noBurst("unreadable");
  const from = at - burst.window_s * 1000;
  const counted: { at: number; id: string; detail: unknown }[] = [];
  for (const r of proved.values()) {
    if (r.account !== ref.account) continue;
    const time = Date.parse(String(own(r.detail, "eventTime") ?? ""));
    if (Number.isNaN(time) || time < from || time > at) continue;
    if (creatorOf(r.detail).principal !== origin || !matchesEvent(t, r.detail, inventory)) continue;
    counted.push({ at: time, id: String(own(r.detail, "eventID")), detail: r.detail });
  }
  counted.sort((a, b) => a.at - b.at || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  if (counted.length < burst.count) return noBurst("below_count", counted.length);
  return {
    holds: true,
    why: null,
    count: counted.length,
    trigger: { account: ref.account, event_id: ref.event_id, sha256: trigger.sha256 },
    events: counted.map((c) => ({ raw: c.detail, sha256: decisionDigest(c.detail), delivery: "eventbridge" })),
  };
}

/**
 * The burst witness for one trigger, read from the intake's own objects: every index minute from the window before
 * the event to `nowMs` (at most the late margin after it), keeping only the successful template events in the window.
 */
export async function readBurstWitness(
  store: IntakeStore,
  t: Template,
  trigger: Delivered,
  scope: IntakeScope,
  inventory: Inventory,
  nowMs: number,
): Promise<BurstWitness> {
  const burst = t.trigger.burst;
  const at = Date.parse(String(own(trigger.raw, "eventTime") ?? ""));
  if (burst === null || Number.isNaN(at) || !Number.isSafeInteger(nowMs) || nowMs < at) return noBurst("unreadable");
  const from = at - burst.window_s * 1000;
  const to = Math.min(nowMs, at + WITNESS_LATE_MS);
  const index = await readIndex(store, from, to);
  if (!index.complete) return noBurst("index_unread");
  const keep = (body: string): boolean => {
    let detail: unknown;
    try {
      detail = own(parseUnknown(body), "detail");
    } catch {
      return false;
    }
    const time = Date.parse(String(own(detail, "eventTime") ?? ""));
    return Number.isFinite(time) && time >= from && time <= at && listed(t, detail);
  };
  const bodies = await readBodies(store, from, to, keep);
  if (!bodies.complete) return noBurst(bodies.why === "partial" ? "bodies_capped" : "bodies_unread");
  return witnessBurst(t, trigger, bodies.bodies, index.entries, scope, inventory);
}

// ---- the creations a name may select (template-binders.ts selectFresh) ----------------------------------------------

export type CreationsRead =
  | { readonly complete: true; readonly creations: readonly Creation[] }
  | { readonly complete: false; readonly why: "unreadable" | "index_unread" | "bodies_unread" | "bodies_capped" };

/** The CreateUser and CreateRole records the index vouches for, in `trigger`'s account, as `selectFresh` reads them. */
export function freshCreations(
  trigger: Delivered,
  bodies: readonly string[],
  index: ReadonlyMap<string, IndexEntry>,
  scope: IntakeScope,
): CreationsRead {
  const ref = refOfRaw(trigger.raw);
  if (ref === null || bodies.length > BURST_MAX_RECORDS) return { complete: false, why: "unreadable" };
  const creations: Creation[] = [];
  const proved = provedBodies(bodies, index, scope);
  for (const e of index.values()) {
    if (e.account !== ref.account || (e.event_name !== "CreateUser" && e.event_name !== "CreateRole")) continue;
    // Only a successful IAM creation can make an offspring: a failed call, or another service's CreateUser,
    // is no creation at all, and never holds this read up for a body the intake rightly never kept.
    if (!entryRequiresProof(e, "iam.amazonaws.com")) continue;
    const c = creationOf(proved.get(refOf(e))?.detail);
    if (c === null || c.origin === null) return { complete: false, why: "bodies_unread" };
    creations.push(c);
  }
  return { complete: true, creations };
}

/**
 * The creations a name in `trigger` may select, read from the intake's own objects: every index minute from
 * `fresh_s` before the event to `nowMs` (at most the late margin after it). Anything unread proves nothing, so every
 * name is held.
 */
export async function readFreshCreations(
  store: IntakeStore,
  trigger: Delivered,
  fresh_s: number,
  scope: IntakeScope,
  nowMs: number,
): Promise<CreationsRead> {
  const at = Date.parse(String(own(trigger.raw, "eventTime") ?? ""));
  if (Number.isNaN(at) || !Number.isSafeInteger(nowMs) || nowMs < at) return { complete: false, why: "unreadable" };
  if (!Number.isSafeInteger(fresh_s) || fresh_s < 1 || fresh_s > FRESH_MAX_S) {
    return { complete: false, why: "unreadable" };
  }
  const from = at - fresh_s * 1000;
  const to = Math.min(nowMs, at + WITNESS_LATE_MS);
  const index = await readIndex(store, from, to);
  if (!index.complete) return { complete: false, why: "index_unread" };
  const keep = (body: string): boolean => {
    let detail: unknown;
    try {
      detail = own(parseUnknown(body), "detail");
    } catch {
      return false;
    }
    const name = own(detail, "eventName");
    return own(detail, "eventSource") === "iam.amazonaws.com" && (name === "CreateUser" || name === "CreateRole");
  };
  const bodies = await readBodies(store, from, to, keep);
  if (!bodies.complete) return { complete: false, why: bodies.why === "partial" ? "bodies_capped" : "bodies_unread" };
  return freshCreations(trigger, bodies.bodies, index.entries, scope);
}

// ---- the judgement ----------------------------------------------------------------------------------------------

export type TriggerMiss =
  | "unreadable"
  | "not_listed"
  | "excluded"
  | "where_false"
  | "clause_false"
  | "burst_unproved"
  | "neither";

export interface TriggerContext extends ClauseContext {
  readonly caller?: CallerBaselines | null;
  /** The order's `exclude` principals by ARN: their calls never fire. */
  readonly exclude: readonly string[];
  /** The generation judgement for this trigger. Null when no judgement was available. */
  readonly history: HistoryEvidence | null;
  /** The burst witness for this trigger (`readBurstWitness`), or null when none was read. */
  readonly burst: BurstWitness | null;
}

export type TriggerVerdict =
  | { readonly outcome: "no_match"; readonly why: TriggerMiss; readonly clause: ClauseVerdict | null }
  | {
      /** `match`: the trigger fires. `hold`: it matched, and the creator rule holds it for a person. */
      readonly outcome: "match" | "hold";
      /** What fired it: the event alone, the clause, the burst, or both of the last two. */
      readonly by: readonly ("event" | "clause" | "burst")[];
      readonly hold: "clause_unknown" | "creator_usual" | "creator_unknown" | null;
      readonly creator: CreatorVerdict | CallerVerdict | null;
      /** The proved burst's count, 0 without one. */
      readonly burst_count: number;
    };

/** Whether this witness is for this trigger: the same account, event and decision digest. */
function witnessFor(w: BurstWitness | null, trigger: Delivered): boolean {
  if (w === null || !w.holds || w.trigger === null) return false;
  const ref = refOfRaw(trigger.raw);
  return (
    ref !== null &&
    w.trigger.account === ref.account &&
    w.trigger.event_id === ref.event_id &&
    w.trigger.sha256 === trigger.sha256
  );
}

const IAM_ARN = /^arn:(aws(?:-[a-z]+)*):iam::([0-9]{12}):(role|user)\/(?:[\x21-\x7e]*\/)?([\w+=,.@-]{1,64})$/;

/**
 * Whether an excluded ARN names this identity: exactly, or (a user or role) by partition, account, kind and name
 * whatever IAM path either ARN carries, since IAM names a user or role once per account across every path.
 */
export function sameIdentity(excluded: string, arn: unknown): boolean {
  if (typeof arn !== "string") return false;
  if (excluded === arn) return true;
  const a = IAM_ARN.exec(excluded);
  const b = IAM_ARN.exec(arn);
  return a !== null && b !== null && a.slice(1).join(":") === b.slice(1).join(":");
}

/**
 * Whether a record that misses the template's `where` would match had its caller made the call without a stack. An
 * `AWSService` identity names no caller: that call is the service's own.
 */
function viaStack(t: Template, raw: unknown, inventory: Inventory): boolean {
  const identity = own(raw, "userIdentity");
  if (own(identity, "type") === "AWSService" || own(identity, "invokedBy") !== STACK) return false;
  const { invokedBy: _, ...caller } = identity as Record<string, unknown>;
  return matchesEvent(t, { ...(raw as Record<string, unknown>), userIdentity: caller }, inventory);
}

/** Judge one AWS-delivered record against a template's trigger. Pure and total. */
export function judgeTrigger(t: Template, trigger: Delivered, ctx: TriggerContext): TriggerVerdict {
  const miss = (why: TriggerMiss, clause: ClauseVerdict | null = null): TriggerVerdict => ({
    outcome: "no_match",
    why,
    clause,
  });
  const raw = trigger.raw;
  const view = trailViewOfRaw(raw, IDENTITY);
  if (view === null) return miss("unreadable");
  if (!listed(t, raw)) return miss("not_listed");
  const identity = own(raw, "userIdentity");
  const callerArn = own(identity, "arn");
  const issuerArn = own(own(own(identity, "sessionContext"), "sessionIssuer"), "arn");
  if (ctx.exclude.some((a) => sameIdentity(a, callerArn) || sameIdentity(a, issuerArn))) return miss("excluded");
  const direct = matchesEvent(t, raw, ctx.inventory);
  if (!direct && !viaStack(t, raw, ctx.inventory)) return miss("where_false");

  const by: ("event" | "clause" | "burst")[] = [];
  let clause: ClauseVerdict | null = null;
  if (t.trigger.clause !== null) {
    clause = runClause(t.trigger.clause, raw, ctx);
    if (clause.holds) by.push("clause");
  }
  const burst = t.trigger.burst !== null && witnessFor(ctx.burst, trigger);
  if (burst) by.push("burst");
  if (t.trigger.clause === null && t.trigger.burst === null) by.push("event");
  const unknown = clause !== null && !clause.holds && CLAUSE_UNKNOWN.has(clause.why);
  if (by.length === 0 && !unknown) {
    if (t.trigger.clause !== null && t.trigger.burst !== null) return miss("neither", clause);
    return miss(t.trigger.clause !== null ? "clause_false" : "burst_unproved", clause);
  }
  const burst_count = burst ? (ctx.burst?.count ?? 0) : 0;
  let creator: CreatorVerdict | CallerVerdict | null = null;
  if (t.trigger.creator === "unusual" && t.reach === "caller") {
    creator = judgeCaller(t, raw, ctx.caller ?? null, Date.parse(view.time));
  } else if (t.trigger.creator === "unusual") {
    const reason = t.reach === "offspring" && ctx.history?.account === view.account ? ctx.history.reason : undefined;
    if (reason === null) {
      const origin = creatorOf(raw);
      const signals: CreatorSignal[] = ["no_creation_before_24h"];
      if (origin.human && origin.mfa !== true) signals.push("human_without_mfa");
      creator = { unusual: true, signals };
    } else
      creator = {
        unusual: false,
        why: reason === "seen" ? "has_history" : "history_unknown",
      };
  }
  if (!direct && creator?.unusual === false && creator.why === "has_history") return miss("where_false", clause);
  const held = (hold: "clause_unknown" | "creator_unknown" | "creator_usual"): TriggerVerdict => ({
    outcome: "hold",
    by,
    hold,
    creator,
    burst_count,
  });
  // The clause could not say, or a stack made the call: a person reads it, and nothing acts.
  if (by.length === 0 || !direct) return held("clause_unknown");
  if (creator === null || creator.unusual) {
    if (t.reach === "caller" && own(identity, "invokedBy") === STACK) return held("clause_unknown");
    return { outcome: "match", by, hold: null, creator, burst_count };
  }
  return held(creator.why === "history_unknown" ? "creator_unknown" : "creator_usual");
}
