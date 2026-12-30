// The follow clause on a real install.
//
// A signed plan the ledger took carries its keeper-signed follow clause. While the clause is armed (the plan taken, the
// sweep before its `until`), every sweep's act_requests step reads the authentic events the verifier's own intake kept
// (intake/event-index.ts bodies, each read again through DEF 3.14 step 3) and, one event at a time, in event-time order:
//
// - **Admits** it against the clause (intake.ts `admitEvents`) and **acts** on the firing (act.ts `actOnFiring`): the
//   event's write-once slot, its targets from what AWS wrote, their class from live facts, the clause's count and the
//   live caps. Each target taken becomes one follow item: the plan builder's own bound item (judge/plan.ts `planItem`),
//   standard, boxed by its action's default box.
// - **Records** it in one `follow_fired` entry: the event and its AWS-written identity, the firing's number, the
//   derived items numbered from `first_k`, the sources they add, and the counts and keeper tasks held. The entry is the
//   clause's state: every later judgement rebuilds the state from the ledger, never from memory (`followState`).
// - **Runs** each item as the plan's item FOLLOW_ITEM_BASE + k, write-ahead through a `plan_cursor` (tranche `follow`),
//   exactly as a step: reconciliation, re-assertion, the box's end and "Undo this plan" treat it as one of the plan's
//   items. Its sessions bind to the derived body the ledger holds (hands/transport.ts `planBody`).
//
// The confirmations step asks each provisional firing's confirmation (intake.ts `confirmFirings`): the verifier's own
// event index first, then LookupEvents. A contradiction reverts that firing's items, pauses the clause and is recorded;
// a confirmation is recorded. Nothing here reads a word a model or an actor wrote: identifiers in closed shapes only.

import { createHash } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { parseCaseForDefend } from "../../defend/case-input.js";
import type { ObsLine } from "../../obs/line.js";
import { DEFEND_ACTIONS, type DefendAction } from "../actions/table.js";
import { type AuthenticEvent, authenticEvent } from "../intake/authentic.js";
import { type IntakeStore, indexHolds, readBodies, readIndex, refOf } from "../intake/event-index.js";
import type { FrozenClass } from "../judge/class.js";
import type { Limits } from "../judge/limits.js";
import { identityOf, type Observed, planItem } from "../judge/plan.js";
import type { LiveItemView } from "../judge/plan-caps.js";
import { type DefendEntry, followDecisionSha256, orderActs, planUndoAccepted } from "../ledger.js";
import {
  type DefendTarget,
  FOLLOW_ITEM_BASE,
  MAX_ACTIVE,
  MAX_FOLLOW_ITEMS,
  MAX_PEOPLE_ACTIVE,
  readTarget,
} from "../parse.js";
import { followRef } from "../plan/challenge.js";
import type { ResponsePlan } from "../plan/records.js";
import { itemViews, runItem } from "../reconcile.js";
import { type RevertContext, revertNow } from "../revert.js";
import type { DefendStore } from "../store.js";
import { EFFECT_CUTOFF_MS, type SweepContext } from "../sweep.js";
import { actOnFiring, eventSlotKey, type FollowActPorts, type FollowActResult, type LiveFacts } from "./act.js";
import {
  admitEvents,
  confirmFirings,
  type FollowFiring,
  type FollowState,
  type LookupAnswer,
  newFollowState,
  withTargets,
} from "./intake.js";
import { type FollowKind, type FollowTrigger, type SourceField, triggerName } from "./match.js";

type Obj = { readonly [key: string]: Json };

/** Events judged against all clauses in one sweep, at most: a flood of matching calls cannot stall the sweep. */
export const FOLLOW_EVENTS_PER_SWEEP = 50;
/** Slot reads a sweep spends on events that another firing claimed, or that an ended clause left. */
const SLOT_PASSES_PER_SWEEP = 200;
/** How long after a clause ends its sweeps still look for an event it claimed and never recorded. */
const CLOSING_MS = 15 * 60_000;
/** The intake keeps six hours of index; a clause's window is at most that. */
const WINDOW_MS = 6 * 3_600_000;
/** The event's slot names the plan that claimed it, so a claim whose record was then lost is finished, never dropped. */
const slotText = (plan_hash: string): string => canon({ v: 1, kind: "slot", plan: plan_hash });

const sha256 = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");
const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const wholeSecond = (ms: number): number => Math.floor(ms / 1000) * 1000;

/** The live reads a firing's class needs, each under the act role's observe session in the target's account. */
export interface FollowReads {
  instance?: (planId: string, target: DefendTarget, timeLeft: () => boolean) => Promise<Observed | null>;
  /** A minted key's user, as IAM names it now by the user name AWS returned. */
  keyOwner(account: string, user_name: string): Promise<{ arn: string; unique_id: string } | "gone" | "unread">;
  /** A role or user, pinned by the ARN and unique id IAM answers now. */
  principal(arn: string): Promise<DefendTarget | "gone" | "unread">;
  /** Consumers of a role the estate names now (instance profiles; a trust a workload or service assumes through). */
  roleConsumers(target: DefendTarget): Promise<{ count: number; profiles: readonly string[]; trust: string } | null>;
}

export interface FollowStepPorts {
  readonly store: DefendStore;
  /** The state bucket as the intake reads it (absolute keys): its index, its kept bodies and the scanner's cases. */
  readonly intake: IntakeStore;
  readonly reads: FollowReads;
  /** CloudTrail LookupEvents by the firing's event id in its account and region; "unread" when it cannot be asked. */
  readonly lookup: (f: FollowFiring) => Promise<LookupAnswer>;
  readonly now: () => number;
  readonly log: ObsLine;
  /**
   * The events each ended or shut clause's closing check has read, by plan hash: a warm process goes on from there, so
   * a claim behind more events than one sweep reads is still reached. A full pass starts the next one over.
   */
  readonly closing: Map<string, Set<string>>;
}

/** What the fold of step 2 says this sweep: Defend's accounts, the signed crown-jewel accounts, the live caps. */
export interface FollowFacts {
  readonly estate_accounts: ReadonlySet<string>;
  readonly isolation_enabled: boolean;
  readonly crown_jewels: ReadonlySet<string>;
  readonly limits: Limits;
}

/** The act steps' sweep as the follow clause uses it (steps-acts.ts `ActSweep`). */
export interface FollowSweep {
  readonly ledger: RevertContext["ledger"];
  readonly hands: RevertContext["hands"];
  readonly plans: ReadonlyMap<string, ResponsePlan>;
  entries(): DefendEntry[];
  revertCtx(ctx: SweepContext): RevertContext;
}

export interface FollowReport {
  readonly armed: number;
  readonly events: number;
  readonly followed: number;
  readonly items: number;
  readonly held: number;
  readonly unread: number;
  /** Firings whose derived record the ledger refused: each recorded held, with a page, in its place. */
  readonly unrecorded: number;
}

/** The clause's state as the ledger records it: the clause signed, then each `follow_fired` entry of this plan. */
export function followState(
  plan: ResponsePlan,
  plan_hash: string,
  entries: readonly DefendEntry[],
  view: { readonly from_ms: number; readonly estate_accounts: ReadonlySet<string> },
): FollowState | null {
  if (plan.follow === null) return null;
  const fenced = plan.steps.filter((s) => s.act.endsWith(".fence")).map((s) => String(s.target.arn));
  let s = newFollowState(plan.follow, {
    plan_hash,
    from_ms: view.from_ms,
    estate_accounts: view.estate_accounts,
    fenced,
  });
  for (const e of entries) {
    const f = e.kind === "follow_fired" && e.act_hash === plan_hash && isObj(e.follow) ? e.follow : null;
    if (f === null) continue;
    const ev = f.event as Obj;
    const ref = `${String(ev.account)}:${String(ev.event_id)}`;
    const n = typeof f.n === "number" ? f.n : null;
    if (f.outcome === "follow_confirmed" || f.outcome === "follow_contradicted") {
      const status = f.outcome === "follow_confirmed" ? "confirmed" : "contradicted";
      s = { ...s, firings: s.firings.map((x) => (x.n === n ? { ...x, status } : x)) };
      if (status === "contradicted") s = { ...s, paused: true };
      continue;
    }
    if (n === null) {
      // Held while paused, or counted past the cap: decided once, never acted on.
      s = { ...s, passed: new Set([...s.passed, ref]), capped: s.capped || f.outcome === "follow_cap" };
      continue;
    }
    const items = Array.isArray(f.items) ? f.items.length : 0;
    const first = typeof f.first_k === "number" ? f.first_k : 1;
    const id = ev.identity as Obj;
    const firing: FollowFiring = {
      n,
      items: Array.from({ length: items }, (_, i) => followRef(plan_hash, first + i)),
      ref,
      account: String(ev.account),
      region: String(ev.region),
      event_id: String(ev.event_id),
      event_name: String(ev.event_name),
      event_time: String(ev.event_time),
      sha256: String(ev.sha256),
      // What the match said is the act's to read in the sweep it admits; a recorded firing is never acted on again.
      trigger: String(ev.event_name) as FollowTrigger,
      kind: "creation" as FollowKind,
      source: "access_key_id" as SourceField,
      identity: {
        access_key_id: typeof id.access_key_id === "string" ? id.access_key_id : null,
        arn: typeof id.arn === "string" ? id.arn : null,
        issuer_arn: typeof id.issuer_arn === "string" ? id.issuer_arn : null,
      },
      status: "provisional",
    };
    s = { ...s, firings: [...s.firings, firing], capped: s.capped || f.outcome === "follow_cap" };
    const src = isObj(f.sources) ? f.sources : {};
    const list = (k: string): string[] => (Array.isArray(src[k]) ? (src[k] as Json[]).map(String) : []);
    s = withTargets(s, {
      access_key_ids: list("access_key_ids"),
      principal_arns: list("principal_arns"),
      issuer_role_arns: list("issuer_role_arns"),
    });
  }
  return s;
}

/** The follow items a `follow_fired` entry derived, each with its ledger item number. */
export function firedItems(e: DefendEntry): { readonly n: number; readonly item: Obj }[] {
  const f = isObj(e.follow) ? e.follow : null;
  if (f === null || !Array.isArray(f.items) || typeof f.first_k !== "number") return [];
  const first = f.first_k;
  return f.items.flatMap((item, i) => (isObj(item) ? [{ n: FOLLOW_ITEM_BASE + first + i, item }] : []));
}

/** Each derived item's latest evidence of the whole effect. A missing reading is still pending. */
export function followEvidence(entries: readonly DefendEntry[], firing: DefendEntry) {
  const latest = [...entries].reverse();
  return firedItems(firing).map(({ n }) =>
    latest.find(
      (e) =>
        e.act_hash === firing.act_hash &&
        (e.call as Obj | undefined)?.item === n &&
        ["read_back_ok", "read_back_failed", "step_failed", "compensated", "reverted", "held_contested"].includes(
          e.kind,
        ),
    ),
  );
}

export function followFirings(entries: readonly DefendEntry[], plan_hash: string) {
  const out = [];
  for (const e of entries) {
    if (e.kind !== "follow_fired" || e.act_hash !== plan_hash) continue;
    const evidence = followEvidence(entries, e);
    if (!evidence.length) continue;
    const seq = Math.max(e.seq, ...evidence.map((r) => r?.seq ?? 0));
    out.push({ seq, ok: evidence.every((r) => r?.kind === "read_back_ok") });
  }
  return out;
}

/** The class the derived body states: standard, by construction (act.ts takes only standard targets). */
function followClass(plan_hash: string, k: number): FrozenClass {
  return {
    cls: "standard",
    raises: [],
    raised_by_settings: false,
    class_inputs_sha256: sha256(canon({ plan: plan_hash, follow_k: k, class: "standard" })),
  } as unknown as FrozenClass;
}

/** A follow item as the plan builder binds it; null when the builder refuses it (it is then held, never taken). */
export function followItem(
  plan_hash: string,
  k: number,
  act: string,
  target: DefendTarget,
  install = "",
  live?: Observed,
): Obj | null {
  const action = DEFEND_ACTIONS.find((a) => a.id === act) as DefendAction | undefined;
  if (action === undefined) return null;
  // A target outside Defend's target grammar (an IAM name with a comma, an ARN past 256 characters) is never an item
  // the ledger would hold or a session tag could name: it is held for a keeper.
  try {
    readTarget(target as unknown as Json);
  } catch {
    return null;
  }
  const observed = live ?? { identity: identityOf(target), prior: {}, blast: {}, caveats: [], partial: false };
  const item = planItem(
    {
      action,
      target,
      time_box_s: action.boxes.default_s,
      observed,
      cls: followClass(plan_hash, k),
    },
    install,
  );
  return typeof item === "string" ? null : item;
}

/** The `follow` record of one decision, with its own hash (ledger.ts `followDecisionSha256`). */
function record(rest: Obj): Obj {
  return { ...rest, decision_sha256: followDecisionSha256(rest) };
}

function eventOf(e: AuthenticEvent, identity: FollowFiring["identity"]): Obj {
  return {
    account: e.account,
    region: e.region,
    event_id: e.event_id,
    event_name: e.event_name,
    event_time: e.event_time.replace(/\.\d{1,3}Z$/, "Z"),
    sha256: e.sha256,
    identity: { ...identity },
  };
}

/** The follow clause's two parts over one sweep's ledger: act_requests' and the confirmations step's. */
export function followSteps(p: FollowStepPorts) {
  /** The case's first `seen`, from the case object step 11 planned from; null while it cannot be read. */
  async function fromMs(plan: ResponsePlan): Promise<number | null> {
    const got = await p.intake.get(`proposals/cases/${plan.case_sha256}.json`).catch(() => null);
    const c = got === null ? null : parseCaseForDefend(got.text);
    if (c === null || !c.ok || c.value.case_id !== plan.case_id || c.value.actors.length === 0) return null;
    return Math.min(...c.value.actors.map((a) => Date.parse(a.first_seen)));
  }

  /** The authentic events the intake kept for [from, now]; null when the bodies could not all be read. */
  async function eventsSince(from: number, accounts: ReadonlySet<string>): Promise<AuthenticEvent[] | null> {
    const now = p.now();
    const lo = Math.max(from, now - WINDOW_MS);
    const index = await readIndex(p.intake, lo, now).catch(() => null);
    if (!index?.complete) return null;
    const triggers = new Set(
      [...index.entries.values()].filter((e) => triggerName(e.event_name) !== null).map((e) => e.sha256),
    );
    if (!triggers.size) return [];
    const r = await readBodies(p.intake, lo, now, (b) => triggers.has(sha256(b))).catch(() => null);
    if (!r?.complete) return null;
    const out: AuthenticEvent[] = [];
    for (const b of r.bodies) {
      const a = authenticEvent(b, { accounts });
      // A body proves nothing by being kept: it counts only when it is authentic again and the verifier's own index
      // holds its account and id with its SHA-256, as night watch's re-witness counts one.
      if (a.ok && index.entries.get(refOf(a.event))?.sha256 === a.event.sha256) out.push(a.event);
    }
    return out;
  }

  /** The live items' views, with each one's account and target identity, from the plans and acts the sweep holds. */
  function liveOf(s: FollowSweep): { views: LiveItemView[]; identities: Set<string> } {
    const views: LiveItemView[] = [];
    const identities = new Set<string>();
    const entries = s.entries();
    const orders = orderActs(entries);
    for (const a of s.ledger.state.active.values()) {
      let target: Obj | null = null;
      for (const [h, plan] of s.plans) {
        if (!h.startsWith(a.act12)) continue;
        const step = plan.steps.find((x) => x.n === a.item);
        if (step !== undefined) target = step.target as unknown as Obj;
        for (const e of entries) {
          if (e.act_hash !== h || e.kind !== "follow_fired") continue;
          const it = firedItems(e).find((x) => x.n === a.item);
          if (it !== undefined && isObj(it.item.target)) target = it.item.target;
        }
      }
      if (target === null) {
        const acc = entries.find((e) => String(e.act_hash).startsWith(a.act12) && isObj(e.request));
        const body = isObj(acc?.request) ? (acc.request as Obj).body : undefined;
        const items = isObj(body) && isObj(body.plan) && Array.isArray(body.plan.items) ? body.plan.items : [];
        const item = items[a.item];
        if (isObj(item) && isObj(item.target)) target = item.target;
      }
      // A standing order's act is in the orders' own pool: it holds its target, never a person's live room.
      if (!orders.has(a.act12)) views.push({ account: String(target?.account ?? ""), targets: [a.target_sha256] });
      if (target !== null) identities.add(identityOf(target as unknown as DefendTarget));
    }
    return { views, identities };
  }

  function actPorts(
    s: FollowSweep,
    h: string,
    plan: ResponsePlan,
    facts: FollowFacts,
    ctx: SweepContext,
  ): FollowActPorts {
    const live = liveOf(s);
    return {
      async claimEvent(key) {
        if ((await p.store.putOnce(key, slotText(h))) === "written") return "claimed";
        // Only an unrecorded event is claimed (`admitEvents`), so this plan's own slot has no record yet. Two sweeps that
        // both read it still write one: the ledger takes a sequence number once.
        const slot = await p.store.read(key);
        if (slot.state !== "present") throw new RangeError("the event's slot is not readable");
        return slot.text === slotText(h) ? "claimed" : "taken";
      },
      resolveKeyOwner: (account, user) => p.reads.keyOwner(account, user),
      resolvePrincipal: (arn) => p.reads.principal(arn),
      async liveFacts(t: DefendTarget): Promise<LiveFacts | null> {
        const crown_jewel = facts.crown_jewels.has(String(t.account));
        if (t.type === "ec2.instance") {
          if (!facts.isolation_enabled || !facts.estate_accounts.has(String(t.account)) || !ctx.mayStartEffect())
            return null;
          const observed = await p.reads.instance?.(plan.plan_id, t, ctx.mayStartEffect);
          if (
            !observed ||
            observed.identity !== t.instance_id ||
            !observed.vpc_id ||
            !observed.eni_ids?.length ||
            observed.asg_arn === undefined
          )
            return null;
          const managed = observed.caveats.some(
            (c) => c === "node_may_be_reclaimed" || c === "pods_will_be_rescheduled",
          );
          return { observed, consumers: Number(managed), asg_member: observed.asg_arn !== null, crown_jewel };
        }
        if (t.type === "iam.user" || t.type === "iam.access_key")
          return { consumers: 0, asg_member: false, crown_jewel };
        if (t.type !== "iam.role") return null;
        const consumers = await p.reads.roleConsumers(t).catch(() => null);
        return consumers === null ? null : { consumers: consumers.count, asg_member: false, crown_jewel };
      },
      live: () => live.views,
      contained: (identity) => live.identities.has(identity),
      heldByPlan: (identity) =>
        plan.steps.some(
          (x) => identityOf(x.target) === identity && !s.ledger.state.active.has(`${h.slice(0, 12)}.${x.n}`),
        ),
      limits: facts.limits,
    };
  }

  /** Starts each derived item not yet started, write-ahead, behind the sweep's effect gate. */
  async function startItems(
    s: FollowSweep,
    ctx: SweepContext,
    h: string,
    plan: ResponsePlan,
    facts: FollowFacts,
  ): Promise<number> {
    let started = 0;
    const entries = s.entries();
    const cursors = new Set(
      entries
        .filter((e) => e.kind === "plan_cursor" && e.act_hash === h && (e.cursor as Obj).tranche === "follow")
        .map((e) => (e.cursor as Obj).n as number),
    );
    for (const e of entries) {
      if (e.kind === "follow_fired" && e.act_hash === h && isObj(e.follow) && typeof e.follow.held_k === "number")
        cursors.add(FOLLOW_ITEM_BASE + e.follow.held_k);
    }
    const { liveFacts } = actPorts(s, h, plan, facts, ctx);
    for (const e of entries) {
      if (e.kind !== "follow_fired" || e.act_hash !== h) continue;
      for (const { n, item } of firedItems(e)) {
        if (cursors.has(n)) continue;
        if (!ctx.mayStartEffect() || s.ledger.stopped || s.ledger.state.paused !== null) return started;
        const full = s.ledger.state.active.size >= MAX_ACTIVE || liveOf(s).views.length >= MAX_PEOPLE_ACTIVE;
        if (full) return started;
        if (item.action === "aws.ec2.instance.isolate") {
          // Rebuild the exact derived body, including the ENIs' groups and metadata mode. The original
          // observation cannot authorize a deferred start after membership, scope or protection changed.
          const target = readTarget(item.target);
          const k = n - FOLLOW_ITEM_BASE;
          const live = await liveFacts(target).catch(() => null);
          if (!ctx.mayStartEffect() || s.ledger.stopped || s.ledger.state.paused !== null) return started;
          const pinned =
            live?.observed &&
            !live.crown_jewel &&
            !live.asg_member &&
            !live.consumers &&
            plan.follow &&
            p.now() <= Date.parse(plan.follow.until) &&
            followItem(h, k, item.action, target, plan.instance_id, live.observed);
          if (!pinned || canon(pinned) !== canon(item)) {
            const follow = record({
              outcome: "follow_held",
              event: (e.follow as Obj).event as Json,
              held: 1,
              held_k: k,
              page: true,
            });
            if (!(await s.ledger.append({ kind: "follow_fired", act_hash: h, follow })).ok) return started;
            cursors.add(n);
            continue;
          }
        }
        const binding = item.binding as Obj;
        const at = p.now();
        const r = await s.ledger.append({
          kind: "plan_cursor",
          act_hash: h,
          expires_at: formatUtcSeconds(wholeSecond(at + Number(item.time_box_s) * 1000)),
          cursor: {
            tranche: "follow",
            n,
            act: item.action as string,
            target_sha256: sha256(canon(item.target ?? null)),
            class: "standard",
            forward: binding.forward as Json[],
          },
        });
        if (!r.ok) return started;
        cursors.add(n);
        started++;
        const view = itemViews([r.entry], new Set([`${h.slice(0, 12)}.${n}`]))[0];
        if (view === undefined) continue;
        await runItem({ ledger: s.ledger, hands: s.hands, now: p.now, mayStartEffect: ctx.mayStartEffect }, view).catch(
          () => "stop" as const,
        );
      }
    }
    return started;
  }

  /** The `follow_fired` record of one acted firing: its derived items, numbered from the clause's count so far. */
  function actedRecord(
    h: string,
    state: FollowState,
    e: AuthenticEvent,
    n: number,
    r: FollowActResult,
    acted: FollowState,
    install: string,
  ): { readonly record: Obj; readonly held: number } {
    const firing = state.firings.find((f) => f.n === n);
    const first = state.firings.filter((f) => f.n !== n).reduce((m, f) => m + f.items.length, 0) + 1;
    const items: Obj[] = [];
    let held = r.held.length;
    for (const it of r.items) {
      const bound = followItem(h, first + items.length, it.act, it.target, install, it.observed);
      if (bound === null) held++;
      else items.push(bound);
    }
    // What the firing adds to the clause's sources (act.ts joins what AWS wrote of its targets), as recorded.
    const before = state.scope.sources;
    const after = acted.scope.sources;
    const added = (k: keyof typeof before): string[] => [...after[k]].filter((x) => !before[k].has(x)).sort();
    const sources = {
      access_key_ids: added("access_key_ids"),
      principal_arns: added("principal_arns"),
      issuer_role_arns: added("issuer_role_arns"),
    };
    const tasks = r.tasks.slice(0, 16).map((t) => ({
      code: t.code,
      kind: t.resource.kind,
      account: t.resource.account,
      region: t.resource.region,
      id: t.resource.id,
    }));
    const outcome = r.outcome === "follow_cap" ? "follow_cap" : "followed";
    return {
      record: record({
        outcome,
        event: eventOf(e, firing?.identity ?? { access_key_id: null, arn: null, issuer_arn: null }),
        n,
        first_k: first,
        items,
        sources,
        held,
        tasks,
        ...(outcome === "follow_cap" ? { page: r.page } : {}),
      }),
      held,
    };
  }

  /** A claimed event with no record of what it derived: held for a keeper, closed fields only, with a page. */
  const unrecorded = (e: AuthenticEvent, n: number) =>
    record({
      outcome: "follow_held",
      event: eventOf(e, { access_key_id: null, arn: null, issuer_arn: null }),
      held: Math.min(MAX_FOLLOW_ITEMS, Math.max(1, n)),
      page: true,
    });

  /** act_requests' part: every armed clause's new firings, recorded and run. Under a pause nothing starts. */
  async function follow(
    s: FollowSweep,
    ctx: SweepContext,
    facts: FollowFacts | null,
    paused = false,
  ): Promise<FollowReport> {
    const t = { armed: 0, events: 0, followed: 0, items: 0, held: 0, unread: 0, unrecorded: 0 };
    const report = (): FollowReport => Object.freeze({ ...t });
    let budget = FOLLOW_EVENTS_PER_SWEEP;
    let passes = SLOT_PASSES_PER_SWEEP;
    for (const [h, plan] of s.plans) {
      if (plan.drill || plan.follow === null || s.ledger.stopped) continue;
      if (!s.entries().some((e) => e.kind === "plan_accepted" && e.act_hash === h)) continue;
      if (facts === null) continue;
      const shut = paused || planUndoAccepted(s.entries(), h);
      // Items a firing derived that have not started (the gate was shut, or a crash came between) start first.
      if (!shut) t.items += await startItems(s, ctx, h, plan, facts);
      const over = shut || p.now() > Date.parse(plan.follow.until);
      const closed = p.now() > Date.parse(plan.follow.until) + CLOSING_MS;
      if (!over || closed) p.closing.delete(h);
      if (closed) continue;
      if (!over) t.armed++;
      const from = await fromMs(plan);
      const events = from === null ? null : await eventsSince(from, facts.estate_accounts);
      if (from === null || events === null) {
        t.unread++;
        continue;
      }
      const view = { from_ms: from, estate_accounts: facts.estate_accounts };
      const ordered = [...events].sort(
        (a, b) => Date.parse(a.event_time) - Date.parse(b.event_time) || (a.event_id < b.event_id ? -1 : 1),
      );
      const read = p.closing.get(h) ?? new Set<string>();
      if (over) p.closing.set(h, read);
      let whole = true;
      for (const e of ordered) {
        if (over && read.has(e.event_id)) continue;
        const state = followState(plan, h, s.entries(), view);
        if (state === null || budget <= 0 || s.ledger.stopped || (over && ctx.elapsed() >= EFFECT_CUTOFF_MS)) {
          whole = false;
          break;
        }
        const a = admitEvents(state, [e]);
        const d = a.decisions[0];
        if (d === undefined) continue;
        if (over) {
          // The clause has ended, or is shut by an undo or a pause: nothing more is contained, and an event claimed in
          // it with no record is paged.
          const slot = passes-- > 0 ? await p.store.read(eventSlotKey(e.event_id)).catch(() => null) : null;
          if (slot === null) {
            whole = false;
            continue;
          }
          read.add(e.event_id);
          if (slot.state !== "present" || slot.text !== slotText(h)) continue;
          if (!(await s.ledger.append({ kind: "follow_fired", act_hash: h, follow: unrecorded(e, 1) })).ok)
            return report();
          t.unrecorded++;
          continue;
        }
        budget--;
        t.events++;
        if (d.outcome === "follow_held" || d.outcome === "follow_cap") {
          const rec = record({
            outcome: d.outcome,
            event: eventOf(e, { access_key_id: null, arn: null, issuer_arn: null }),
            ...(d.outcome === "follow_cap" ? { page: d.page } : {}),
          });
          if (!(await s.ledger.append({ kind: "follow_fired", act_hash: h, follow: rec })).ok) return report();
          continue;
        }
        if (d.outcome !== "followed") continue;
        const acted = await actOnFiring(a.state, e, actPorts(s, h, plan, facts, ctx), p.now());
        // A slot taken or unclaimable: nothing is recorded, so the event is judged again; it never counts as acted.
        if (acted.result.outcome === "skipped") {
          // An event another firing claimed costs this clause none of the sweep's events, so newer ones are reached.
          if (acted.result.why === "slot_taken" && passes-- > 0) budget++;
          continue;
        }
        const { record: rec, held } = actedRecord(h, a.state, e, d.n, acted.result, acted.state, plan.instance_id);
        const r = await s.ledger.append({ kind: "follow_fired", act_hash: h, follow: rec });
        if (!r.ok) {
          // The event's slot is claimed: a record the ledger refuses must never strand it in silence. The firing is
          // recorded held (closed fields only, no identity) with a page, and nothing it derived starts.
          if (r.reason !== "invalid") return report();
          const fallback = unrecorded(e, acted.result.items.length + acted.result.held.length);
          if (!(await s.ledger.append({ kind: "follow_fired", act_hash: h, follow: fallback })).ok) return report();
          t.unrecorded++;
          continue;
        }
        t.followed++;
        t.held += held;
        t.items += await startItems(s, ctx, h, plan, facts);
      }
      if (whole) read.clear();
    }
    if (t.events > 0 || t.unread > 0 || t.unrecorded > 0)
      p.log[t.unrecorded > 0 ? "warn" : "info"]("defend.follow.swept", { ...t });
    return report();
  }

  /** The confirmations step's part: each provisional firing confirmed or contradicted, a contradiction undone. */
  async function confirm(s: FollowSweep, ctx: SweepContext, facts: FollowFacts | null): Promise<void> {
    if (facts === null) return;
    for (const [h, plan] of s.plans) {
      if (plan.drill || plan.follow === null || s.ledger.stopped) continue;
      const from = await fromMs(plan);
      if (from === null) continue;
      const state = followState(plan, h, s.entries(), { from_ms: from, estate_accounts: facts.estate_accounts });
      if (state === null || !state.firings.some((f) => f.status === "provisional")) continue;
      const now = p.now();
      const ports = {
        index: (f: FollowFiring) =>
          indexHolds(
            p.intake,
            f,
            Date.parse(f.event_time) - 60_000,
            Math.min(now, Date.parse(f.event_time) + WINDOW_MS),
          ),
        lookup: p.lookup,
      };
      const r = await confirmFirings(state, ports, now);
      const fired = s.entries().filter((e) => e.kind === "follow_fired" && e.act_hash === h);
      for (const f of r.state.firings) {
        const was = state.firings.find((x) => x.n === f.n);
        if (was === undefined || was.status === f.status || f.status === "provisional") continue;
        const src = fired.find((e) => (e.follow as Obj).n === f.n && Array.isArray((e.follow as Obj).items));
        const ev = (src?.follow as Obj | undefined)?.event;
        if (!isObj(ev)) continue;
        const why = r.decisions.find((d) => d.outcome === "follow_contradicted" && d.n === f.n);
        const rec = record({
          outcome: f.status === "confirmed" ? "follow_confirmed" : "follow_contradicted",
          event: ev,
          n: f.n,
          ...(why?.outcome === "follow_contradicted" ? { why: why.why } : {}),
        });
        if (!(await s.ledger.append({ kind: "follow_fired", act_hash: h, follow: rec })).ok) return;
        if (f.status === "contradicted" && src !== undefined) {
          // The firing's items are undone at once; the clause stays paused (its state says so from now on).
          const items = new Set(firedItems(src).map((x) => x.n));
          await revertNow(s.revertCtx(ctx), s.entries(), h, { items });
          p.log.warn("defend.follow.contradicted", { code: "DEFEND_FIRING_CONTRADICTED", count: items.size });
        }
      }
    }
  }

  return { follow, confirm };
}
