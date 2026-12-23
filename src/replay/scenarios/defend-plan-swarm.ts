// A replicating swarm, contained by one signature (7 Part B).

import { claimSlot } from "../../authority/kernel/caps.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { CaseForDefend, DefendActor } from "../../defend/case-input.js";
import { actOnFiring, type FollowActPorts, type FollowActResult } from "../../verifier/follow/act.js";
import {
  admitEvents,
  confirmFirings,
  type FollowDecision,
  type FollowState,
  newFollowState,
} from "../../verifier/follow/intake.js";
import { type AuthenticEvent, authenticEvent } from "../../verifier/intake/authentic.js";
import { indexHolds } from "../../verifier/intake/event-index.js";
import { envelope, MemoryStore } from "../../verifier/intake/testing.js";
import { DEFAULT_LIMITS, type Limits } from "../../verifier/judge/limits.js";
import { identityOf } from "../../verifier/judge/plan.js";
import { planParts } from "../../verifier/judge/plan-parts.js";
import type { DefendTarget } from "../../verifier/parse.js";
import type { ResponsePlan } from "../../verifier/plan/records.js";
import {
  actor,
  caseOf,
  eventId,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  PLAIN_USER,
  roleTarget,
  T0,
  userTarget,
} from "../../verifier/testing/case-input.js";
import { planInput } from "../../verifier/testing/response-plan.js";
import {
  ACCOUNT,
  ActWorld,
  accepted,
  citedEvents,
  type DefendPlanScenario,
  decidePlan,
  indexed,
  JUDGED_MS,
  judgeContext,
  signedPlan,
} from "../defend-plan.js";

const MIN = 60_000;
/** One IAM call by the act function, its role assumed for it, the intent and the applied entries written. */
export const CALL_MS = 7_000;
/** From the event on the hub bus to the intake function running: the Defend rule's queue and its wake. */
export const WAKE_MS = 5_000;

// ---- the case ----

let nextEvent = 100;
function cites(): Pick<DefendActor, "because"> {
  nextEvent += 1;
  return {
    because: {
      statement_ids: [`s/${nextEvent}` as DefendActor["because"]["statement_ids"][number]],
      events: [{ account: ACCOUNT, region: "us-east-1", event_id: eventId(nextEvent) }],
    },
  };
}
const CREATED_AT = "2026-10-20T10:05:00Z";
/** Two digits: the test targets' unique ids are built from the name, so u1 and u10 must not share a prefix. */
const two = (i: number): string => String(i).padStart(2, "0");

/** The origin key and `users` users and `roles` roles it created: a lineage the builder contains in one plan. */
export function swarmCase(users: number, roles: number): { c: CaseForDefend; inv: ReturnType<typeof inventory> } {
  const us: Record<string, unknown> = { [String(userTarget("mallory").unique_id)]: PLAIN_USER };
  const rs: Record<string, unknown> = {};
  const actors: DefendActor[] = [
    actor(
      "k0",
      "access_key",
      { kind: "iam.access_key", target: keyTarget("mallory", "k0") },
      { role_in_case: "origin", ...cites() },
    ),
  ];
  const child = { facts: { created_by: "a/k0" as DefendActor["actor_id"], created_at: CREATED_AT } };
  for (let i = 1; i <= users; i++) {
    actors.push(
      actor(
        `u${two(i)}`,
        "principal",
        { kind: "iam.user", target: userTarget(`u${two(i)}`) },
        { ...child, ...cites() },
      ),
    );
    us[String(userTarget(`u${two(i)}`).unique_id)] = PLAIN_USER;
  }
  for (let i = 1; i <= roles; i++) {
    actors.push(
      actor(
        `r${two(i)}`,
        "principal",
        { kind: "iam.role", target: roleTarget(`r${two(i)}`) },
        { ...child, ...cites() },
      ),
    );
    rs[String(roleTarget(`r${two(i)}`).unique_id)] = NO_CONSUMERS;
  }
  return { c: caseOf(actors), inv: inventory({ users: us, roles: rs }) };
}

/** The delivered body of every event the case cites: what the hub bus carried. */
function citedBodies(c: CaseForDefend): string[] {
  return citedEvents(c).map((e) => JSON.stringify(envelope({}, { eventID: e.event_id, eventName: "CreateUser" })));
}

/**
 * The plan the product builds for the case: the verifier's own part builder (judge/plan-parts.ts `planParts`), which
 * attaches the follow clause to part 1, a single plan's included, exactly when the product would. The replay never
 * gives a plan a safeguard of its own choosing. Part 1 is the plan the keeper signs first; `parts` says how many.
 */
export function productPlan(c: CaseForDefend, input: ReturnType<typeof planInput>) {
  const { plan_id, nonce, only: _only, exclude: _exclude, follow: _follow, ...rest } = input;
  const out = planParts({
    ...rest,
    ids: (k) =>
      k === 1 ? { plan_id, nonce } : { plan_id: `${plan_id.slice(0, -2)}${String(k).padStart(2, "0")}`, nonce },
  });
  const first = out.ok ? out.parts[0] : undefined;
  if (first === undefined) throw new Error(`no plan for ${c.case_id}: ${out.ok ? "no part" : out.why}`);
  return { plan: first.plan, parts: out.ok ? out.parts.length : 0 };
}

/** Builds, indexes, signs and judges the case's first plan, as the product builds it. */
export async function signAndJudge(
  c: CaseForDefend,
  inv: ReturnType<typeof inventory>,
  limits: Limits = DEFAULT_LIMITS,
  /** Cited event ids the hub bus never delivered (a forged citation). */
  undelivered: ReadonlySet<string> = new Set(),
) {
  const delivered = citedBodies(c).filter((_b, i) => !undelivered.has(citedEvents(c)[i]?.event_id ?? ""));
  const index = await indexed(delivered, JUDGED_MS - 5 * MIN);
  const events = await index.standing(citedEvents(c));
  // The test builder fills every observation; the follow clause is whatever the product's part builder attaches.
  const { plan: body, parts } = productPlan(c, planInput(c, { inventory: inv, events, limits }));
  const { plan, hash, stored } = signedPlan(body);
  const decision = accepted(decidePlan(judgeContext(stored, c, events, limits)));
  return { plan, hash, decision, index, events, parts };
}

// ---- the follow clause on the intake function ----

let offspring = 0;
export function offspringEvent(
  at: number,
  eventName: string,
  identity: Record<string, unknown>,
  responseElements: unknown,
): { body: string; event: AuthenticEvent } {
  offspring += 1;
  const body = JSON.stringify(
    envelope(
      {},
      {
        eventID: eventId(5000 + offspring),
        eventName,
        eventTime: formatUtcSeconds(Math.floor(at / 1000) * 1000),
        userIdentity: identity,
        responseElements,
      },
    ),
  );
  const r = authenticEvent(body, { accounts: new Set([ACCOUNT]) });
  if (!r.ok) throw new Error(r.reason);
  return { body, event: r.event };
}

export const asUser = (
  name: string,
  key = `AKIA${name
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "X")
    .padEnd(16, "0")
    .slice(0, 16)}`,
) => ({
  type: "IAMUser",
  arn: `arn:aws:iam::${ACCOUNT}:user/${name}`,
  accountId: ACCOUNT,
  accessKeyId: key,
});
export const asRole = (name: string) => ({
  type: "AssumedRole",
  arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${name}/s1`,
  accountId: ACCOUNT,
  accessKeyId: "ASIAAAAAAAAAAAAAAAA1",
  sessionContext: { sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/${name}`, accountId: ACCOUNT } },
});
export const createdUser = (name: string, n: number) => ({
  user: { arn: `arn:aws:iam::${ACCOUNT}:user/${name}`, userId: `AIDA${String(n).padStart(17, "0")}`, userName: name },
});

/** The plan's fenced principals and its targets' identities: what the follow clause starts from. */
export function followStart(plan: ResponsePlan, hash: string): FollowState {
  const fenced = plan.steps
    .filter((s) => s.act === "aws.iam.role.fence" || s.act === "aws.iam.user.fence")
    .map((s) => String(s.target.arn));
  if (plan.follow === null) throw new Error("no follow clause");
  return newFollowState(plan.follow, {
    plan_hash: hash,
    from_ms: Date.parse(T0),
    estate_accounts: new Set([ACCOUNT]),
    fenced,
  });
}

/** The follow ports over the fake estate: IAM answers by name, the facts from the inventory, slots write-once. */
export function followPorts(plan: ResponsePlan, live: () => number, limits: Limits = DEFAULT_LIMITS): FollowActPorts {
  const slots = new MemoryStore();
  const contained = new Set(plan.steps.map((s) => identityOf(s.target)));
  const principal = (arn: string): DefendTarget => {
    const role = arn.includes(":role/");
    const name = arn
      .slice(arn.lastIndexOf("/") + 1)
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, "X");
    return {
      cloud: "aws",
      account: ACCOUNT,
      region: "global",
      type: role ? "iam.role" : "iam.user",
      arn,
      unique_id: `${role ? "AROA" : "AIDA"}${name.padEnd(16, "0").slice(0, 16)}`,
    } as DefendTarget;
  };
  return {
    claimEvent: async (key) => {
      const r = await claimSlot({ putIfAbsent: async (k) => (await slots.putIfAbsent(k, "{}")) === "ok" }, [key]);
      return r.ok ? "claimed" : r.reason === "cap_hit" ? "taken" : "failed";
    },
    resolveKeyOwner: (account, userName) =>
      Promise.resolve({
        arn: `arn:aws:iam::${account}:user/${userName}`,
        unique_id: String(principal(`arn:aws:iam::${account}:user/${userName}`).unique_id),
      }),
    resolvePrincipal: (arn) => Promise.resolve(principal(arn)),
    liveFacts: () => Promise.resolve({ consumers: 0, asg_member: false, crown_jewel: false }),
    live: () => Array.from({ length: live() }, (_, i) => ({ account: ACCOUNT, targets: [`live-${i}`] })),
    contained: (identity) => contained.has(identity),
    // Every step of the fake estate's plan is applied (contained above): none is held for a keeper.
    heldByPlan: () => false,
    limits,
  };
}

export interface FollowRun {
  readonly decisions: readonly FollowDecision[];
  readonly acted: readonly FollowActResult[];
  readonly state: FollowState;
}

/** Takes the events one by one as the intake would: admit, then act, so each firing's targets join the sources. */
export async function followEvents(
  start: FollowState,
  events: readonly AuthenticEvent[],
  ports: FollowActPorts,
  now: (e: AuthenticEvent) => number,
): Promise<FollowRun> {
  let state = start;
  const decisions: FollowDecision[] = [];
  const acted: FollowActResult[] = [];
  for (const e of events) {
    const a = admitEvents(state, [e]);
    state = a.state;
    decisions.push(...a.decisions);
    if (a.decisions.some((d) => d.outcome === "followed")) {
      const r = await actOnFiring(state, e, ports, now(e));
      state = r.state;
      acted.push(r.result);
    }
  }
  return { decisions, acted, state };
}

// ---- swarm ----

export interface SwarmResult {
  readonly principals: number;
  readonly signatures: number;
  readonly steps: number;
  readonly now_steps: readonly number[];
  readonly held_steps: readonly number[];
  readonly tranche: string;
  readonly contained_steps: number;
  readonly follow_window_until: string | null;
  readonly follow_outcomes: readonly string[];
  readonly follow_items: readonly { item: string; act: string; target: string; reason: string }[];
  readonly follow_status: readonly string[];
  readonly untouched: readonly string[];
}

export const DEFEND_PLAN_SWARM: DefendPlanScenario<SwarmResult> = {
  id: "defend-plan-swarm",
  name: "A replicating swarm contained in one signature, its offspring caught by the follow clause",
  what: "One key mints eleven principals; one plan contains all twelve, and what they make next is followed",
  async run() {
    const { c, inv } = swarmCase(5, 6);
    const { plan, hash, decision } = await signAndJudge(c, inv);
    const world = new ActWorld(CALL_MS);
    const { report } = await world.execute(plan, hash, decision.now_steps, decision.apply_ms);

    // What the swarm does next, inside the clause's window: each delivered event goes through the intake's index.
    const t = JUDGED_MS + 5 * MIN;
    const offspringEvents = [
      offspringEvent(t, "CreateUser", asUser("u01"), createdUser("x1", 1)),
      offspringEvent(t + 10_000, "CreateUser", asUser("x1"), createdUser("x2", 2)),
      offspringEvent(t + 20_000, "RunInstances", asRole("r01"), {
        instancesSet: { items: [{ instanceId: "i-0a1b2c3d4e5f60718" }] },
      }),
      offspringEvent(t + 30_000, "GetSessionToken", asUser("mallory"), { credentials: {} }),
      offspringEvent(t + 40_000, "CreateUser", asUser("alice"), createdUser("y1", 3)),
    ];
    const index = await indexed(
      offspringEvents.map((o) => o.body),
      t + MIN,
    );
    const ports = followPorts(plan, () => plan.steps.length);
    const run = await followEvents(
      followStart(plan, hash),
      offspringEvents.map((o) => o.event),
      ports,
      (e) => Date.parse(e.event_time) + WAKE_MS,
    );
    const confirmed = await confirmFirings(
      run.state,
      {
        index: (f) => indexHolds(index.store, f, t, t + 2 * MIN),
        lookup: () => Promise.resolve("unread"),
      },
      t + 2 * MIN,
    );
    return {
      principals: c.actors.length,
      signatures: decision.signers.length,
      steps: plan.steps.length,
      now_steps: decision.now_steps,
      held_steps: decision.held_steps,
      tranche: report.state,
      contained_steps: decision.now_steps.filter((n) => world.stepOn(n)).length,
      follow_window_until: plan.follow?.until ?? null,
      follow_outcomes: run.decisions.map((d) => d.outcome),
      follow_items: run.acted.flatMap((r) =>
        r.items.map((i) => ({ item: i.item, act: i.act, target: String(i.target.arn), reason: i.reason })),
      ),
      follow_status: confirmed.state.firings.map((f) => f.status),
      untouched: offspringEvents
        .filter((o) => !run.state.firings.some((f) => f.event_id === o.event.event_id))
        .map((o) => o.event.event_name),
    };
  },
};

// ---- origin first ----

export interface OriginResult {
  readonly origin_steps: readonly number[];
  readonly now_steps: readonly number[];
  readonly held_steps: readonly number[];
  readonly first_step_actor: string;
}

export const DEFEND_PLAN_ORIGIN: DefendPlanScenario<OriginResult> = {
  id: "defend-plan-origin",
  name: "The origin first, under ten busy keys",
  what: "Ten busy keys and the origin key: the origin is contained in the now waiting step, before the others",
  async run() {
    const us: Record<string, unknown> = { [String(userTarget("mallory").unique_id)]: PLAIN_USER };
    const busy: DefendActor[] = [];
    for (let i = 1; i <= 10; i++) {
      busy.push(
        actor(
          `busy${i}`,
          "access_key",
          { kind: "iam.access_key", target: keyTarget(`svc${i}`, `b${i}`) },
          { last_seen: "2026-10-20T10:20:00Z", ...cites() },
        ),
      );
      us[String(userTarget(`svc${i}`).unique_id)] = PLAIN_USER;
    }
    // The origin is listed last and was seen first: only the order puts it first.
    const origin = actor(
      "k0",
      "access_key",
      { kind: "iam.access_key", target: keyTarget("mallory", "k0") },
      {
        role_in_case: "origin",
        last_seen: "2026-10-20T10:01:00Z",
        ...cites(),
      },
    );
    const c = caseOf([...busy, origin]);
    const { plan, decision } = await signAndJudge(c, inventory({ users: us }));
    const originSteps = plan.steps.filter((s) => s.actor_ids.includes("a/k0")).map((s) => s.n);
    return {
      origin_steps: originSteps,
      now_steps: decision.now_steps,
      held_steps: decision.held_steps,
      first_step_actor: plan.steps[0]?.actor_ids[0] ?? "",
    };
  },
};

// ---- latency ----

export interface LatencyResult {
  readonly tranche_steps: number;
  readonly tranche_state: string;
  readonly tranche_ms: number;
  readonly follow_events: number;
  readonly decided: number;
  readonly first_follow_effect_ms: number;
  /** Where the first follow effect would land had the act function taken follow after its tranche. */
  readonly behind_tranche_ms: number;
  readonly caps_paged: number;
}

export const DEFEND_PLAN_LATENCY: DefendPlanScenario<LatencyResult> = {
  id: "defend-plan-latency",
  name: "Sixty follow events during a twenty-five-step waiting step",
  what: "The intake function takes the swarm's events on its own clock while the act function runs the waiting step",
  async run() {
    // The keepers signed room for a swarm: the live-item caps at their ceilings (signed defend.settings).
    const limits: Limits = { ...DEFAULT_LIMITS, live_items: 100, live_items_per_account: 40, plan_follow_targets: 60 };
    const { c, inv } = swarmCase(23, 0);
    const { plan, hash, decision } = await signAndJudge(c, inv, limits);
    const world = new ActWorld(CALL_MS);
    const start = world.t;
    const { report } = await world.execute(plan, hash, decision.now_steps, decision.apply_ms, limits);
    const trancheMs = world.t - start;

    // Sixty creations by contained users, evenly through the tranche, delivered to the hub bus.
    const events = Array.from({ length: 60 }, (_, i) =>
      offspringEvent(
        start + Math.floor((i * trancheMs) / 60 / 1000) * 1000,
        "CreateUser",
        asUser(`u${two((i % 23) + 1)}`),
        createdUser(`z${i}`, 100 + i),
      ),
    );
    // The intake function: woken by the Defend rule, one at a time (reserved concurrency 1), each act's calls timed.
    let busyUntil = 0;
    let firstEffect = Number.POSITIVE_INFINITY;
    let liveItems = decision.now_steps.length;
    const ports = followPorts(plan, () => liveItems, limits);
    let state = followStart(plan, hash);
    let decided = 0;
    let paged = 0;
    for (const o of events) {
      const at = Date.parse(o.event.event_time);
      const begin = Math.max(at + WAKE_MS, busyUntil);
      const a = admitEvents(state, [o.event]);
      state = a.state;
      decided += a.decisions.length;
      paged += a.decisions.filter((d) => d.outcome === "follow_cap" && d.page).length;
      let calls = 0;
      if (a.decisions.some((d) => d.outcome === "followed")) {
        const r = await actOnFiring(state, o.event, ports, begin);
        state = r.state;
        if (r.result.page) paged += 1;
        liveItems += r.result.items.length;
        const stepCalls = r.result.items.length * 2;
        if (r.result.items.length > 0) firstEffect = Math.min(firstEffect, begin + CALL_MS - at);
        calls = stepCalls;
      }
      busyUntil = begin + calls * CALL_MS;
    }
    return {
      tranche_steps: decision.now_steps.length,
      tranche_state: report.state,
      tranche_ms: trancheMs,
      follow_events: events.length,
      decided,
      first_follow_effect_ms: firstEffect,
      behind_tranche_ms: start + trancheMs + CALL_MS - Date.parse(events[0]?.event.event_time ?? "0"),
      caps_paged: paged,
    };
  },
};
