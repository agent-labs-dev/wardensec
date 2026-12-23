// The follow clause's intake: admitting firings, and confirming them.
//
// Admitting. Each authentic event (src/verifier/intake/authentic.ts) is tested against a live clause (match.ts), in
// event-time order. A firing is admitted once per event (account and id), numbered n from 1, while the follow items it
// and the earlier firings hold (each at least one; assigns `plan12.f<k>`) stay under the clause's `max_targets`; the
// first event past the count is `follow_cap` and pages (the case flips back to active_attack), the rest are counted
// under it without paging again. While the clause is paused by a contradiction, a matching event is `follow_held`:
// recorded so it is held once, never acted on.
//
// Confirming. An admitted firing acts at once (the fast path) but is **provisional** until the verifier's own event
// index holds its event with the same hash, or CloudTrail's LookupEvents returns the same record (same name, time
// and identity AWS wrote). A contradiction (the index holds another body under that id, LookupEvents names another
// call, or CloudTrail has no such event once its delivery bound has passed) is `follow_contradicted`: the firing's
// follow items are reverted and the clause pauses. An answer that cannot be read is never a contradiction: the firing
// stays provisional and is asked again.
//
// Pure over its two ports; the state is the caller's to keep in the ledger.

import type { AuthenticEvent } from "../intake/authentic.js";
import { refOf } from "../intake/event-index.js";
import type { Follow, FollowAct } from "../plan/records.js";
import {
  closeSources,
  type FollowKind,
  type FollowScope,
  type FollowSources,
  type FollowTrigger,
  matchFollow,
  type SourceAdditions,
  type SourceField,
  USER_ARN,
  type WrittenIdentity,
  writtenIdentity,
} from "./match.js";

export const FOLLOW_OUTCOMES = Object.freeze(["followed", "follow_held", "follow_cap", "follow_contradicted"] as const);
export type FollowOutcome = (typeof FOLLOW_OUTCOMES)[number];

/** The index is written once a minute: before this, an absent entry is only not written yet. */
export const CONFIRM_LOOKUP_AFTER_MS = 2 * 60_000;
/** CloudTrail's delivery bound to Event history (the lane's, trail-stream LANE_DELIVERY_BOUND_MINUTES). */
export const CONFIRM_NOT_FOUND_AFTER_MS = 20 * 60_000;

export type FiringStatus = "provisional" | "confirmed" | "contradicted";

export interface FollowFiring {
  /** The firing's number in the clause, from 1. */
  readonly n: number;
  /** The follow items the plan assigned it (`plan12.f<k>`); empty until then. */
  readonly items: readonly string[];
  readonly ref: string;
  readonly account: string;
  readonly region: string;
  readonly event_id: string;
  readonly event_name: string;
  readonly event_time: string;
  readonly sha256: string;
  readonly trigger: FollowTrigger;
  readonly kind: FollowKind;
  readonly source: SourceField;
  /** The identity fields the match read, for LookupEvents to be held to. */
  readonly identity: WrittenIdentity;
  readonly status: FiringStatus;
}

export interface FollowState {
  readonly plan_hash: string;
  readonly max_targets: number;
  /** The acts the keeper signed into the clause; takes no other. */
  readonly signed_acts: readonly FollowAct[];
  readonly scope: FollowScope;
  readonly firings: readonly FollowFiring[];
  /** Refs held while paused, or counted past the cap: each is decided once. */
  readonly passed: ReadonlySet<string>;
  readonly paused: boolean;
  readonly capped: boolean;
}

export type FollowDecision =
  | { readonly outcome: "followed"; readonly ref: string; readonly n: number }
  | { readonly outcome: "follow_held"; readonly ref: string }
  | { readonly outcome: "follow_cap"; readonly ref: string; readonly page: boolean }
  | {
      readonly outcome: "follow_contradicted";
      readonly ref: string;
      readonly n: number;
      /** The follow items to revert. */
      readonly items: readonly string[];
      readonly why: "index_differs" | "lookup_differs" | "not_recorded";
    };

export interface FollowView {
  readonly plan_hash: string;
  /** The case's first `seen`, epoch milliseconds. */
  readonly from_ms: number;
  readonly estate_accounts: ReadonlySet<string>;
  /** Principals the plan's steps fence (role and user ARNs). */
  readonly fenced: readonly string[];
}

/** A clause's state before any firing. */
export function newFollowState(clause: Follow, view: FollowView): FollowState {
  const sources: FollowSources = closeSources(
    { access_key_ids: new Set(), principal_arns: new Set(), issuer_role_arns: new Set() },
    clause.sources,
  );
  return {
    plan_hash: view.plan_hash,
    max_targets: clause.max_targets,
    signed_acts: clause.acts,
    scope: {
      sources,
      fenced: new Set(view.fenced),
      created_users: new Set(),
      estate_accounts: view.estate_accounts,
      from_ms: view.from_ms,
      until_ms: Date.parse(clause.until),
    },
    firings: [],
    passed: new Set(),
    paused: false,
    capped: false,
  };
}

/** The state with a firing's targets joined to the sources; a created user is also an MFA trigger's subject. */
export function withTargets(
  s: FollowState,
  add: SourceAdditions & { readonly fenced?: readonly string[] },
): FollowState {
  const created = new Set(s.scope.created_users);
  for (const a of add.principal_arns ?? []) if (USER_ARN.test(a)) created.add(a);
  const fenced = new Set(s.scope.fenced);
  for (const a of add.fenced ?? []) fenced.add(a);
  return {
    ...s,
    scope: { ...s.scope, sources: closeSources(s.scope.sources, add), created_users: created, fenced },
  };
}

/** Follow items held against `max_targets`: each firing's items, and at least one for a firing not yet derived. */
export function followItemsUsed(s: Pick<FollowState, "firings">): number {
  let used = 0;
  for (const f of s.firings) if (f.status !== "contradicted" || f.items.length > 0) used += Math.max(1, f.items.length);
  return used;
}

function byTime(a: AuthenticEvent, b: AuthenticEvent): number {
  const t = Date.parse(a.event_time) - Date.parse(b.event_time);
  return t !== 0 ? t : refOf(a) < refOf(b) ? -1 : refOf(a) > refOf(b) ? 1 : 0;
}

/** Tests each event against the clause and admits the firings, in event-time order. */
export function admitEvents(
  s0: FollowState,
  events: readonly AuthenticEvent[],
): { readonly state: FollowState; readonly decisions: readonly FollowDecision[] } {
  let s = s0;
  const decisions: FollowDecision[] = [];
  for (const e of [...events].sort(byTime)) {
    const ref = refOf(e);
    if (s.passed.has(ref) || s.firings.some((f) => f.ref === ref)) continue;
    const m = matchFollow(e, s.scope);
    if (!m.fires) continue;
    if (s.paused) {
      s = { ...s, passed: new Set([...s.passed, ref]) };
      decisions.push({ outcome: "follow_held", ref });
      continue;
    }
    if (followItemsUsed(s) >= s.max_targets) {
      decisions.push({ outcome: "follow_cap", ref, page: !s.capped });
      s = { ...s, passed: new Set([...s.passed, ref]), capped: true };
      continue;
    }
    const n = s.firings.length + 1;
    const firing: FollowFiring = {
      n,
      items: [],
      ref,
      account: e.account,
      region: e.region,
      event_id: e.event_id,
      event_name: e.event_name,
      event_time: e.event_time,
      sha256: e.sha256,
      trigger: m.trigger,
      kind: m.kind,
      source: m.source,
      identity: writtenIdentity(e.detail),
      status: "provisional",
    };
    s = { ...s, firings: [...s.firings, firing] };
    decisions.push({ outcome: "followed", ref, n });
  }
  return { state: s, decisions };
}

/** What LookupEvents found for a firing's event id in its account and region. */
export type LookupAnswer =
  | {
      readonly event_name: string;
      readonly event_time: string;
      readonly identity: WrittenIdentity;
    }
  | "not_found"
  | "unread";

export interface FollowConfirmPorts {
  /** The verifier's event index (src/verifier/intake/event-index.ts indexHolds) for the firing's event and hash. */
  index(f: FollowFiring): Promise<"held" | "absent" | "different" | "unread">;
  /** CloudTrail LookupEvents by event id, in the event's account and region, its record read for the closed fields. */
  lookup(f: FollowFiring): Promise<LookupAnswer>;
}

function sameRecord(f: FollowFiring, l: Exclude<LookupAnswer, string>): boolean {
  return (
    l.event_name === f.event_name &&
    Date.parse(l.event_time) === Date.parse(f.event_time) &&
    l.identity.access_key_id === f.identity.access_key_id &&
    l.identity.arn === f.identity.arn &&
    l.identity.issuer_arn === f.identity.issuer_arn
  );
}

async function settle<T>(p: () => Promise<T>): Promise<T | "unread"> {
  try {
    return await p();
  } catch {
    return "unread";
  }
}

/** Asks each provisional firing's confirmation, and decides the contradicted ones. */
export async function confirmFirings(
  s0: FollowState,
  ports: FollowConfirmPorts,
  nowMs: number,
): Promise<{ readonly state: FollowState; readonly decisions: readonly FollowDecision[] }> {
  if (!s0.firings.some((f) => f.status === "provisional")) return { state: s0, decisions: [] };
  const decisions: FollowDecision[] = [];
  const firings: FollowFiring[] = [];
  let paused = s0.paused;
  for (const f of s0.firings) {
    if (f.status !== "provisional") {
      firings.push(f);
      continue;
    }
    const age = nowMs - Date.parse(f.event_time);
    let status: FiringStatus = "provisional";
    let why: "index_differs" | "lookup_differs" | "not_recorded" | null = null;
    const index = await settle(() => ports.index(f));
    if (index === "held") status = "confirmed";
    else if (index === "different") why = "index_differs";
    else if (age >= CONFIRM_LOOKUP_AFTER_MS) {
      const l = await settle(() => ports.lookup(f));
      if (l === "not_found") {
        if (age >= CONFIRM_NOT_FOUND_AFTER_MS) why = "not_recorded";
      } else if (l !== "unread") {
        if (sameRecord(f, l)) status = "confirmed";
        else why = "lookup_differs";
      }
    }
    if (why !== null) {
      status = "contradicted";
      paused = true;
      decisions.push({ outcome: "follow_contradicted", ref: f.ref, n: f.n, items: f.items, why });
    }
    firings.push(status === f.status ? f : { ...f, status });
  }
  return { state: { ...s0, firings, paused }, decisions };
}
