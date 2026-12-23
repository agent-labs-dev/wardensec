// What may propose a Defend act ("Degraded folds hold the last known good").

import type { FoldState } from "../authority/kernel/fold.js";
import type { Finding } from "../model/index.js";
import { ulid } from "../model/ulid.js";
import { foldValues, type PolicyValues, type UnverifiedMark } from "../policy/effective.js";
import { V003_CHAIN_TITLE, V003_RULE_ID } from "../rules/clauses/V-003.js";
import { type RuleKey, ruleKey } from "../verifier/standing/derive.js";

/**
 * Defend proposals' policy values (authority/project.ts `lkgPolicyView`, which this layer cannot import): the last
 * known good's while the fold is degraded and one is held, the fold's own otherwise.
 */
export function proposalValues(state: FoldState, held: FoldState): PolicyValues {
  if (state.degraded === null || held === state) return foldValues(state);
  return foldValues(held);
}

/**
 * The findings that may propose: never a suppressed one, and never one the last known good quieted while the fold is
 * degraded (`unverified`, policy/effective.ts `unverifiedQuiet`).
 */
export function proposable(findings: readonly Finding[], unverified: readonly UnverifiedMark[]): Finding[] {
  const held = new Set(unverified.map((m) => m.finding_id));
  return findings.filter((f) => f.state !== "SUPPRESSED" && !held.has(f.finding_id));
}

// ---- the slow path: what the scanner proposes ----

/** A finding in one of these states proposes; a PERSISTING one only while its last proposal is unresolved. */
export const PROPOSING_STATES: ReadonlySet<string> = new Set(["NEW", "REOPENED", "CHANGED"]);

/** A standing order in force, as the fold gives it: its record hash, its rule and its event-age bound. */
export interface LiveOrder {
  readonly hash: string;
  readonly rule: RuleKey;
  readonly max_event_age_s: number;
}

export interface EventRef {
  readonly account: string;
  readonly region: string;
  readonly event_id: string;
}

/** A CloudTrail event the run holds, by its `t/<eventID>` citation: where AWS recorded it and when (epoch ms). */
export interface CitedEvent extends EventRef {
  readonly event_time: number;
}

/** 3.5.6 `DefendProposal`: the scanner's claim that an event matches an order. No authority. */
export interface DefendProposal {
  readonly v: 1;
  readonly kind: "defend.proposal";
  readonly instance_id: string;
  readonly created: string;
  readonly order: string;
  readonly run_id: string;
  readonly finding_id: string;
  readonly events: readonly EventRef[];
}

export interface DraftInput {
  readonly instance_id: string;
  readonly run_id: string;
  /** Epoch ms. */
  readonly now: number;
  readonly orders: readonly LiveOrder[];
  /** The findings `proposable` kept. */
  readonly findings: readonly Finding[];
  /** The run's event behind a `t/<eventID>` citation, or null when the run does not hold it. */
  readonly event: (tid: string) => CitedEvent | null;
  /** The events of the last proposal for this order and finding, or null when there was none. */
  readonly lastProposal: (order: string, finding_id: string) => readonly EventRef[] | null;
  /** `settledEvents` over the Defend ledger. */
  readonly settled: ReadonlySet<string>;
  /** Ten random bytes per proposal id (tests inject them). */
  readonly random?: () => Uint8Array;
}

export interface DraftedProposal {
  /** `proposals/defend/<YYYYMMDDHH>/<ULID>.json`, written `If-None-Match: *`. */
  readonly key: string;
  readonly body: DefendProposal;
}

export interface Drafted {
  readonly proposals: readonly DraftedProposal[];
  /** Counted, never named: past the order's event-age bound, or no event the run can cite. */
  readonly skipped: { readonly stale: number; readonly uncited: number };
}

/** The ledger kinds that settle a proposed event under an order. `trail_throttled` settles nothing. */
const SETTLING = new Set(["standing_fired", "held_firing", "rehearsal_match"]);

export const settledKey = (order: string, eventId: string): string => `${order}|${eventId}`;

/** The (order, event) pairs the Defend ledger has decided: a proposal naming one is resolved. */
export function settledEvents(
  entries: readonly {
    readonly kind: string;
    readonly order?: string;
    readonly event?: { readonly event_id: string };
  }[],
): ReadonlySet<string> {
  const out = new Set<string>();
  for (const e of entries) {
    if (SETTLING.has(e.kind) && e.order !== undefined && e.event !== undefined) {
      out.add(settledKey(e.order, e.event.event_id));
    }
  }
  return out;
}

function utcSeconds(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function proposalKey(createdMs: number, id: string): string {
  const hour = new Date(createdMs).toISOString().slice(0, 13).replace(/[-T]/g, "");
  return `proposals/defend/${hour}/${id}.json`;
}

const V003_CHAIN = ruleKey(V003_RULE_ID, V003_CHAIN_TITLE);

/**
 * The events a finding cites for its order, the anchor first: one for a single-event clause; for V-003's chain the
 * creation (the anchor) and its newest step, which the verifier fetches as `prior` and the firing record. Null when the
 * run cannot cite what the clause needs.
 */
function citedEvents(f: Finding, rule: RuleKey, event: DraftInput["event"]): CitedEvent[] | null {
  const cited: CitedEvent[] = [];
  for (const c of f.evidence) {
    if (!c.ref.startsWith("t/")) continue;
    const e = event(c.ref);
    if (e !== null && !cited.some((x) => x.event_id === e.event_id)) cited.push(e);
  }
  const [anchor, ...rest] = cited;
  if (anchor === undefined || f.evidence[0]?.ref !== `t/${anchor.event_id}`) return null;
  if (rule !== V003_CHAIN) return [anchor];
  const step = rest.reduce<CitedEvent | null>((a, b) => (a === null || b.event_time > a.event_time ? b : a), null);
  return step === null ? null : [anchor, step];
}

/**
 * The scanner's proposals for one run (after `runDetection`, before the model stage): one per finding of each live
 * order's rule in state NEW, REOPENED or CHANGED, and per PERSISTING finding whose last proposal the ledger has not
 * settled; never for an event past the order's age bound, which the verifier would only ignore.
 */
export function draftProposals(input: DraftInput): Drafted {
  const proposals: DraftedProposal[] = [];
  let stale = 0;
  let uncited = 0;
  for (const f of input.findings) {
    const rule = ruleKey(f.rule_id, f.title);
    for (const order of input.orders) {
      if (order.rule !== rule) continue;
      if (!PROPOSING_STATES.has(f.state)) {
        if (f.state !== "PERSISTING") continue;
        const last = input.lastProposal(order.hash, f.finding_id);
        if (last === null || last.some((e) => input.settled.has(settledKey(order.hash, e.event_id)))) continue;
      }
      const cited = citedEvents(f, rule, input.event);
      if (cited === null) {
        uncited++;
        continue;
      }
      const firing = cited[cited.length - 1] as CitedEvent;
      if (input.now - firing.event_time > order.max_event_age_s * 1000) {
        stale++;
        continue;
      }
      const id = input.random === undefined ? ulid(input.now) : ulid(input.now, input.random());
      proposals.push({
        key: proposalKey(input.now, id),
        body: {
          v: 1,
          kind: "defend.proposal",
          instance_id: input.instance_id,
          created: utcSeconds(input.now),
          order: order.hash,
          run_id: input.run_id,
          finding_id: f.finding_id,
          events: cited.map((e) => ({ account: e.account, region: e.region, event_id: e.event_id })),
        },
      });
    }
  }
  return { proposals, skipped: { stale, uncited } };
}

// ---- throttling is its own outcome (H10) ----

/** One `LookupEvents` fetch of a cited event by id. `refused` is an access or API error: not a successful lookup. */
export interface LookupAttempt {
  readonly at: number;
  readonly result: "found" | "absent" | "throttled" | "refused";
}

/** An event absent across this much time of successful lookups was never there. */
export const PROPOSAL_ABSENT_MS = 30 * 60_000;
const ABSENT_RETRY_MS = 5 * 60_000;
const BACKOFF_BASE_MS = 60_000;
const BACKOFF_CAP_MS = 15 * 60_000;

export type ProposalOutcome =
  /** The record is in hand: the verifier judges it against the order (night-watch.ts). */
  | { readonly kind: "found" }
  /** DEFEND_PROPOSAL_FALSE (critical): absent after 30 minutes of successful lookups. */
  | { readonly kind: "false"; readonly why: "absent" }
  /** Past the event's age bound with nothing proved either way: the proposal ends, and is not false. */
  | { readonly kind: "expired"; readonly throttled: boolean }
  /** Retry at `next_at`. */
  | {
      readonly kind: "pending";
      readonly next_at: number;
      readonly throttled: boolean;
      readonly record: "trail_throttled" | null;
    };

/** The latest instant the proposed event can still be fresh: it happened no later than the proposal was made. */
export function proposalDeadline(created: string, maxEventAgeS: number): number {
  return Date.parse(created) + maxEventAgeS * 1000;
}

/**
 * What the verifier's fetches of a proposed event come to. Throttling never makes a proposal false: only a run of
 * successful lookups that found nothing for 30 minutes does.
 */
export function lookupOutcome(
  attempts: readonly LookupAttempt[],
  at: { readonly now: number; readonly deadline: number },
): ProposalOutcome {
  if (attempts.some((a) => a.result === "found")) return { kind: "found" };
  let first = Number.POSITIVE_INFINITY;
  let last = Number.NEGATIVE_INFINITY;
  let throttles = 0;
  for (const a of attempts) {
    if (a.result === "absent") {
      first = Math.min(first, a.at);
      last = Math.max(last, a.at);
    }
    if (a.result === "throttled") throttles++;
  }
  if (last - first >= PROPOSAL_ABSENT_MS) return { kind: "false", why: "absent" };
  if (at.now >= at.deadline) return { kind: "expired", throttled: throttles > 0 };
  const tail = attempts.at(-1);
  if (tail === undefined) return { kind: "pending", next_at: at.now, throttled: false, record: null };
  let wait = ABSENT_RETRY_MS;
  if (tail.result === "refused") wait = BACKOFF_CAP_MS;
  if (tail.result === "throttled") {
    let run = 0;
    for (let i = attempts.length - 1; i >= 0 && attempts[i]?.result === "throttled"; i--) run++;
    wait = Math.min(BACKOFF_BASE_MS * 2 ** Math.min(run - 1, 10), BACKOFF_CAP_MS);
  }
  const throttled = tail.result === "throttled";
  return {
    kind: "pending",
    next_at: Math.min(Math.max(tail.at + wait, at.now), at.deadline),
    throttled,
    record: throttled && throttles === 1 ? "trail_throttled" : null,
  };
}
