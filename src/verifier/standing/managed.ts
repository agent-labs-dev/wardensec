// A managed standing order: a `defend.order` of subtype `managed` carries out the bundled template it was signed
// against (templates.ts), inside the bounds the person signed. Night watch's evaluator, generalised: the same once per
// event slots, the same holds, the same act body and the same undo; the trigger, the targets and the caps are the
// template's and the order's. One judgement, then the slot claims, in a fixed order:
//
//   1. the order is in force (not_before ≤ now < expires, at most 30 days after it took effect) and the trigger is
//      fresh: effective ≤ eventTime ≤ now and now − eventTime ≤ 15 minutes; Defend's own call is never reacted to;
//   2. scope: the order's accounts and regions, within the Defend scope in effect;
//   3. the template: the bundled one with the exact id, version and digest signed. A bundled template of the same id
//      that is not that one still judges the call, and every match is held (`template_changed`) until a person signs
//      the new one; with no template of that id the call is not judged (`template_unknown`);
//   4. the trigger engine (trigger.ts judgeTrigger) on the record, with the order's `exclude` principals; a burst only
//      as the verifier's own intake index proves it;
//   5. the targets, from the template's binders only. Offspring binders name what AWS's response says each record of
//      the lineage (the trigger, and the proved burst) made. A binder that reads a name acts only through selectFresh
//      (template-binders.ts) over creations the intake index proves; with those unread, the whole firing holds
//      (`evidence_unread`). Caller binders name the trigger's own caller, the origin, and only when no fresh binder
//      already bound a target on the trigger (the templates' "otherwise stop the caller"); the first that binds wins;
//   6. holds. The whole firing: the template not the one signed, the order's bounds past the template's (re-checked
//      here before every act: reach, caps, box, class, origin, rehearsal), the management or a crown-jewel account,
//      the order's class below the judge's, the trigger engine's own hold (a clause that cannot judge, a usual or
//      unread caller). Per target: an excluded IAM path, a protected id (Defend's and the order's), the origin unless
//      the order lists it, an offspring used since it was made or whose use cannot be read;
//   7. origin first: the origin's act takes the first place, then offspring by the time AWS made them, up to the
//      order's per-activation cap (`targets_cap`) and its live caps (the order's own and the account's standing-order
//      row of judge/limits.ts: `budget`);
//   8. rehearsal claims nothing (night-watch.ts `rehearsing`);
//   9. once per event (shared with every standing order), then the order's own hour (sized by the order and never
//      past the template's or the limits' row) and the all-orders backstop, each a write-once slot.
//
// Nothing here reads a narrative, a scanner string or a request field beyond the clause registry and the binders.

import { claimSlot, type SlotStore } from "../../authority/kernel/caps.js";
import type { AwsInstant } from "../../authority/kernel/clock.js";
import { type ManagedOrder, NIGHT_WATCH_BOUNDS, type StandingOrder } from "../../authority/kernel/kinds/order.js";
import type { CreatorVerdict } from "../../rules/clauses/creator.js";
import { trailViewOfRaw } from "../../rules/clauses/trail-view.js";
import { DEFEND_ACTIONS } from "../actions/table.js";
import type { Limits } from "../judge/limits.js";
import { MAX_ORDER_ACTIVE, NEVER_ACTED_ON } from "../parse.js";
import { claimCaps } from "../store/slots.js";
import { templateFiringSlots } from "../store/template-slots.js";
import type { CallerVerdict } from "./caller-history.js";
import { type Binder, derive, loginProfileOf, type RuleKey, ruleKey, type Target } from "./derive.js";
import {
  type Delivered,
  eventSlotKey,
  type HoldReason,
  type JudgeFacts,
  type LedgerEvent,
  ledgerTime,
  type OrderAlarm,
} from "./firing.js";
import {
  accountHold,
  idsOf,
  listedOrigin,
  type NightHeld,
  type NightTarget,
  ownCall,
  rehearsing,
} from "./night-watch.js";
import { BINDER_REACH, type Creation, type FreshBinder, selectFresh, type TemplateAction } from "./template-binders.js";
import { type RegistryEntry, resolveTemplate, TEMPLATE_REGISTRY, type Template } from "./templates.js";
import { judgeTrigger, type TriggerContext, type TriggerMiss } from "./trigger.js";

const MS = 1000;
const BOUND_MS = NIGHT_WATCH_BOUNDS.creation_bound_s * MS;
const LIFE_MS = NIGHT_WATCH_BOUNDS.max_life_s * MS;
const RANK = { standard: 0, critical: 1 } as const;
const IDENTITY = { id: (v: string) => v, name: (v: string) => v };

/** What a managed order needs beside the event, from the verifier's own reading of the fold, index and ledger. */
export interface ManagedContext {
  readonly order: ManagedOrder;
  readonly order_hash: string;
  readonly effective_at: number;
  /** When a keeper's `defend.order_review` of this order took effect; null while none has. */
  readonly reviewed_at: number | null;
  readonly now_ms: number;
  /** The AWS-set instant the hourly slots count in. */
  readonly at: AwsInstant;
  readonly judge: JudgeFacts;
  readonly defend_accounts: readonly string[];
  readonly protected_ids: readonly string[];
  readonly defend_role_arns: readonly string[];
  /** The signed limits in effect: the template rows and the all-orders backstop. */
  readonly limits: Limits;
  /** The trigger engine's facts (trigger.ts), the order's `exclude` aside: inventory, baselines, burst. */
  readonly facts: Omit<TriggerContext, "exclude">;
  /** Creations the intake index proves (trigger.ts readFreshCreations); null when they could not be read. */
  readonly creations: readonly Creation[] | null;
  /** Whether anything but its creator used an offspring since `since_ms`; null when it cannot say (held). */
  readonly used: (target: Target, since_ms: number) => boolean | null;
  /** Standing-order acts live now, by order hash and account (the Defend ledger's fold). */
  readonly live: readonly { readonly order: string; readonly account: string }[];
  /** The bundled templates; the release's own unless a test gives others. */
  readonly registry?: readonly RegistryEntry[];
}

export type ManagedIgnored =
  | "unreadable"
  | "not_in_force"
  | "before_effective"
  | "future"
  | "stale"
  | "own_event"
  | "out_of_scope"
  | "template_unknown"
  | TriggerMiss
  | "no_target"
  | "already_claimed";

export type ManagedDecision =
  | { readonly outcome: "ignore"; readonly why: ManagedIgnored; readonly alarms: readonly OrderAlarm[] }
  | {
      readonly outcome: "fire" | "hold" | "rehearse";
      /** The template, as `<id>::v<version>`. */
      readonly trigger: RuleKey;
      readonly creator: CreatorVerdict | CallerVerdict | null;
      readonly fire: readonly NightTarget[];
      readonly held: readonly NightHeld[];
      readonly too_old: number;
      readonly slots: readonly string[];
      readonly alarms: readonly OrderAlarm[];
    };

/** The template an order is judged by: the one signed, or (`changed`) a bundled one of the same id; null for none. */
export function orderTemplate(
  order: ManagedOrder,
  registry: readonly RegistryEntry[] = TEMPLATE_REGISTRY,
): { readonly template: Template; readonly changed: boolean } | null {
  const r = resolveTemplate(order.template, registry);
  if (r.ok) return { template: r.template, changed: false };
  const same = registry.find((e) => e.ok && e.template.id === order.template.id);
  return same?.ok === true ? { template: same.template, changed: true } : null;
}

/** Whether the signed order stays inside its template: reach, caps, box (and each action's own), class, origin, rehearsal. */
export function withinTemplate(o: ManagedOrder, t: Template): boolean {
  const c = t.ceilings;
  const box = Math.min(
    c.box_s,
    ...t.bind.targets.map((x) => DEFEND_ACTIONS.find((a) => a.id === x.action)?.boxes.max_s ?? 0),
  );
  return (
    o.reach === t.reach &&
    o.caps.per_hour <= c.per_hour &&
    o.caps.per_activation <= c.per_activation &&
    o.caps.live <= c.live &&
    o.box_s >= 60 &&
    o.box_s <= box &&
    RANK[o.class] >= RANK[c.class_min] &&
    (o.origin.mode === "never" || t.bind.origin_max === "listed") &&
    o.rehearse_until_ms - o.not_before_ms >= c.rehearsal_min_s * MS
  );
}

const PATH_OF = /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:(?:user|role)(\/(?:[\x21-\x7e]*\/)?)[\w+=,.@-]+$/;

/** Whether an identity's IAM path falls under an excluded prefix; an ARN whose path cannot be read counts as under one. */
export function pathExcluded(arn: string, prefixes: readonly string[]): boolean {
  if (prefixes.length === 0) return false;
  const path = PATH_OF.exec(arn)?.[1];
  return path === undefined || prefixes.some((p) => path.startsWith(p));
}

function arnOf(t: Target): string | null {
  if (t.kind === "user" || t.kind === "role") return t.arn;
  return t.kind === "access_key" ? (t.owner?.arn ?? null) : null;
}

/**
 * Every offspring a template could name for a lineage, for the live use read (night-use.ts asks IAM about each key and
 * role ahead): what its offspring binders derive, and the creations its names may select.
 */
export function candidateTargets(
  t: Template,
  lineage: readonly Delivered[],
  creations: readonly Creation[] | null,
): Target[] {
  const out: Target[] = [];
  for (const d of lineage) {
    for (const { binder } of t.bind.targets) {
      const r = BINDER_REACH[binder] === "offspring" ? derive(binder as Binder, d.raw) : null;
      if (r?.ok === true) out.push(r.target);
    }
  }
  for (const c of creations ?? []) out.push({ kind: c.kind, account: c.account, arn: c.arn, unique_id: c.unique_id });
  return out;
}

interface Bound {
  readonly t: NightTarget;
  readonly at: number;
  readonly hold?: HoldReason;
}

/** Room for new standing items at the head where they would be admitted. */
export function liveRoom(
  hash: string,
  order: StandingOrder,
  account: string,
  live: ManagedContext["live"],
  limits: Limits,
  template = order.subtype === "managed" ? orderTemplate(order)?.template : undefined,
): number {
  const ceiling =
    order.subtype === "managed" ? Math.min(order.caps.live, template?.ceilings.live ?? 0) : MAX_ORDER_ACTIVE;
  return Math.min(
    ceiling - live.filter((l) => l.order === hash).length,
    limits.order_live_items_per_account - live.filter((l) => l.account === account).length,
    MAX_ORDER_ACTIVE - live.length,
  );
}

/**
 * Judge one AWS-delivered trigger against one managed order. The only side effects are the slot claims of step 9.
 */
export async function evaluateManaged(
  trigger: Delivered,
  ctx: ManagedContext,
  store: SlotStore,
): Promise<ManagedDecision> {
  const { order } = ctx;
  const alarms: OrderAlarm[] = [];
  const ignore = (why: ManagedIgnored): ManagedDecision => ({ outcome: "ignore", why, alarms });
  const view = trailViewOfRaw(trigger.raw, IDENTITY);
  if (view === null) return ignore("unreadable");

  // 1. In force, a fresh trigger, not Defend's own.
  const now = ctx.now_ms;
  const effective = ctx.effective_at;
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(effective)) return ignore("not_in_force");
  const expires = Math.min(order.expires_ms, effective + LIFE_MS);
  if (now < order.not_before_ms || now < effective || now >= expires) return ignore("not_in_force");
  const eventTime = Date.parse(view.time);
  if (Number.isNaN(eventTime)) return ignore("unreadable");
  if (eventTime < Math.max(effective, order.not_before_ms)) return ignore("before_effective");
  if (eventTime > now) return ignore("future");
  if (now - eventTime > BOUND_MS) return ignore("stale");
  const self = ownCall(trigger.raw, ctx.defend_role_arns);
  if (self === "own") return ignore("own_event");
  if (self === "spoofed") alarms.push("DEFEND_IDENTITY_SPOOFED");

  // 2. Scope, within Defend's.
  const inScope = (account: string, region: string) =>
    order.scope.accounts.includes(account) &&
    ctx.defend_accounts.includes(account) &&
    order.scope.regions.includes(region);
  if (!inScope(view.account, view.region)) return ignore("out_of_scope");

  // 3-4. The template, and its trigger on the record.
  const tpl = orderTemplate(order, ctx.registry);
  if (tpl === null) return ignore("template_unknown");
  const t = tpl.template;
  const verdict = judgeTrigger(t, trigger, { ...ctx.facts, exclude: order.exclude.principals });
  if (verdict.outcome === "no_match") return ignore(verdict.why);

  // 5. Targets: offspring of every record of the lineage, then the origin.
  const lineage = verdict.by.includes("burst") ? [trigger, ...(ctx.facts.burst?.events ?? [])] : [trigger];
  const box = order.box_s;
  const target =
    (d: Delivered, v: { account: string; region: string; event_id: string }, at: number) =>
    (x: Target, action: TemplateAction, role: NightTarget["role"]): NightTarget => {
      const event: LedgerEvent = {
        account: v.account,
        region: v.region,
        event_id: v.event_id.slice(2),
        event_time: ledgerTime(at),
        sha256: d.sha256,
      };
      return { order: ctx.order_hash, delivery: d.delivery, event, target: x, action, time_box_s: box, role };
    };
  const bound: Bound[] = [];
  const seenEvents = new Set<string>();
  const seenTargets = new Set<string>();
  const add = (b: Bound) => {
    const key = `${b.t.target.kind}:${idsOf(b.t.target)[0]}`;
    if (seenTargets.has(key)) return;
    seenTargets.add(key);
    bound.push(b);
  };
  let tooOld = 0;
  let freshOnTrigger = false;
  let freshUnread = false;
  for (const d of lineage) {
    const v = trailViewOfRaw(d.raw, IDENTITY);
    if (v === null || seenEvents.has(v.event_id)) continue;
    seenEvents.add(v.event_id);
    const at = Date.parse(v.time);
    if (v.account !== view.account || !inScope(v.account, v.region)) continue;
    if (Number.isNaN(at) || at > now || at < Math.max(effective, order.not_before_ms)) continue;
    if (now - at > BOUND_MS) {
      tooOld += 1;
      continue;
    }
    const make = target(d, v, at);
    for (const { binder, action } of t.bind.targets) {
      const reach = BINDER_REACH[binder];
      if (reach === "caller") continue;
      if (reach === "offspring") {
        const r = derive(binder as Binder, d.raw);
        if (!r.ok) continue;
        add({ t: make(r.target, action, "offspring"), at });
        break;
      }
      // A name: only the fresh offspring the index proves, never the name alone.
      const profile = binder === "event.created_login_profile" ? loginProfileOf(d.raw) : null;
      // A profile call creates no user. An offspring order can quarantine the user on its own creation.
      if (profile?.ok && t.reach === "offspring") {
        add({ t: make(profile.target, action, "offspring"), at, hold: "not_offspring" });
        break;
      }
      if (ctx.creations === null || t.bind.fresh_s === null) {
        const f = selectFresh(binder as FreshBinder, d.raw, [], 1);
        if (!f.ok && f.why !== "not_offspring") continue;
        freshUnread = true;
        if (profile?.ok === true) add({ t: make(profile.target, action, "offspring"), at, hold: "evidence_unread" });
        break;
      }
      const f = selectFresh(binder as FreshBinder, d.raw, ctx.creations, t.bind.fresh_s);
      if (f.ok) {
        if (d === trigger) freshOnTrigger = true;
        const created = ctx.creations.find((c) => c.unique_id === f.target.unique_id && c.account === f.target.account);
        if (!created || created.at_ms < Math.max(effective, order.not_before_ms) || now - created.at_ms > BOUND_MS)
          freshUnread = true;
        add({ t: make(f.target, action, "offspring"), at: created?.at_ms ?? at });
        break;
      }
      if (f.why !== "not_offspring") continue;
      // An older user, or someone else's: a login profile is held; a name falls through to the caller.
      if (profile?.ok === true) {
        add({ t: make(profile.target, action, "offspring"), at, hold: "not_offspring" });
        break;
      }
    }
  }
  if (!freshOnTrigger) {
    for (const { binder, action } of t.bind.targets) {
      if (BINDER_REACH[binder] !== "caller") continue;
      const r = derive(binder as Binder, trigger.raw);
      if (!r.ok) continue;
      add({ t: target(trigger, view, eventTime)(r.target, action, "origin"), at: eventTime });
      break;
    }
  }
  if (bound.length === 0) return ignore("no_target");

  // 6. Holds: the whole firing first, then each target.
  const firingHold: HoldReason | null = tpl.changed
    ? "template_changed"
    : !withinTemplate(order, t)
      ? "order_bounds"
      : (accountHold(ctx.judge, view.account, order.class) ??
        (verdict.outcome === "hold" ? verdict.hold : null) ??
        (freshUnread ? "evidence_unread" : null));
  const protectedIds = new Set([...ctx.protected_ids, ...order.protect]);
  const origin = order.origin;
  const fire: NightTarget[] = [];
  const held: NightHeld[] = [];
  const hold = (x: NightTarget, why: HoldReason) => held.push({ ...x, hold: why });
  // 7. Origin first, then offspring in the order AWS made them.
  const ordered = [...bound].sort((a, b) => (a.t.role === b.t.role ? a.at - b.at : a.t.role === "origin" ? -1 : 1));
  const cap = Math.min(order.caps.per_activation, t.ceilings.per_activation);
  const room = liveRoom(ctx.order_hash, order, view.account, ctx.live, ctx.limits, t);
  for (const b of ordered) {
    const x = b.t;
    const arn = arnOf(x.target);
    const why: HoldReason | null =
      firingHold ??
      b.hold ??
      (arn !== null && pathExcluded(arn, order.exclude.paths)
        ? "excluded"
        : idsOf(x.target).some((id) => protectedIds.has(id)) || (arn !== null && NEVER_ACTED_ON.test(arn))
          ? "protected"
          : x.role === "origin"
            ? origin.mode === "listed" && listedOrigin(origin, x.target)
              ? null
              : "origin"
            : null);
    if (why !== null) {
      hold(x, why);
      continue;
    }
    if (x.role === "origin") {
      let consumer: boolean | null;
      try {
        consumer = ctx.judge.workload_consumer(x.target);
      } catch {
        consumer = null;
      }
      if (consumer !== false) {
        hold(x, consumer === true ? "target_used" : "inventory_unavailable");
        continue;
      }
    }
    if (x.role === "offspring") {
      const used = ctx.used(x.target, b.at);
      if (used !== false) {
        hold(x, used === null ? "use_unknown" : "target_used");
        continue;
      }
    }
    if (fire.length >= cap) hold(x, "targets_cap");
    else if (fire.length >= room) hold(x, "budget");
    else fire.push(x);
  }

  // 8. Rehearsal claims nothing.
  const rule = ruleKey(t.id, `v${t.version}`);
  const creator = verdict.creator;
  const decided = (outcome: "fire" | "hold" | "rehearse", f: NightTarget[], h: NightHeld[], slots: string[]) =>
    ({
      outcome,
      trigger: rule,
      creator,
      fire: f,
      held: h,
      too_old: tooOld,
      slots,
      alarms: outcome === "rehearse" || h.length === 0 ? alarms : [...alarms, "DEFEND_ORDER_HELD"],
    }) as ManagedDecision;
  if (rehearsing(order, effective, ctx.reviewed_at, now)) return decided("rehearse", fire, held, []);

  // 9. Once per event, then the order's hour and the backstop. A firing that holds every target claims nothing, so it
  // never stops another order from acting on the same event.
  if (fire.length === 0) return decided("hold", fire, held, []);
  const heldAll = (why: HoldReason, slots: string[]) =>
    decided("hold", [], [...held, ...fire.map((x) => ({ ...x, hold: why }))], slots);
  const once = await claimSlot(store, [eventSlotKey(view.event_id.slice(2))]);
  if (!once.ok) return once.reason === "cap_hit" ? ignore("already_claimed") : heldAll("store_failed", []);
  const spent = [once.key];
  for (let i = fire.length - 1; i >= 0; i -= 1) {
    const x = fire[i] as NightTarget;
    if (x.event.event_id === view.event_id.slice(2)) continue;
    const r = await claimSlot(store, [eventSlotKey(x.event.event_id)]);
    if (r.ok) spent.push(r.key);
    else if (r.reason === "cap_hit") fire.splice(i, 1);
    else return heldAll("store_failed", spent);
  }
  if (fire.length === 0) return decided("hold", fire, held, spent);
  const perHour = Math.min(order.caps.per_hour, t.ceilings.per_hour);
  const claim = await claimCaps(store, templateFiringSlots(ctx.order_hash, t.reach, perHour, ctx.at, ctx.limits));
  if (!claim.ok) return heldAll(claim.reason === "cap_hit" ? "budget" : "store_failed", [...spent, ...claim.spent]);
  return decided("fire", fire, held, [...spent, ...claim.keys]);
}
