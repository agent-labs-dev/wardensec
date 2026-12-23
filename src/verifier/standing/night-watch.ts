// Night watch: a `defend.order` of subtype `night_watch` freezes only what a principal created in the last 15 minutes
// and nothing has used yet, inside the night window, and holds everything else for a keeper. One pure judgement, then
// the slot claims, in a fixed order:
//
//   1. the order is in force (not_before ≤ now < expires, capped at 30 days after it took effect) and the trigger
//      event is fresh: effective ≤ eventTime ≤ now and now − eventTime ≤ 15 minutes;
//   2. self-recognition by issuer: Defend's own call is never reacted to, a spoofed one raises
//      DEFEND_IDENTITY_SPOOFED and is judged normally;
//   3. scope: the order's accounts and regions, within the Defend scope in effect (`defendConfig`);
//   4. the window: `always`, or the nightly hours in the keeper's time zone; a zone this host cannot resolve never
//      fires (proof or silence);
//   5. a trigger re-proved from the record: V-004 "access key minted on another user" (its clause, never the
//      scanner's word), or LR-04's mint fan-out, re-proved over the verifier's own event index (rewitness.ts);
//      without a witness LR-04 never fires;
//   6. the targets are offspring only, named by the binders from AWS's response fields (`event.created_key`,
//      `event.created_user`, `event.created_role`, `event.created_login_profile`). One created more than 15 minutes
//      before the firing is dropped: never acted on, never offered. A login profile names its user by name only: it is
//      contained by quarantining that user only when selectFresh (template-binders.ts) proves, from the lineage's
//      index-proved records, that the same origin made a user of that name within the bound before it, and that user
//      is offspring of this firing; otherwise it is held (`not_offspring`), and an older user is never acted on;
//   7. holds, per target: a protected identity, a target used since it was made or whose use cannot be read (the live
//      use check, `used`, night-use.ts); for the whole firing: a crown-jewel or management account, the order's class
//      below the judge's, the creator on the order's signed automation list, a creator that does not look unusual
//      (src/rules/clauses/creator.ts: `creator_usual`, or `creator_unknown` when its history cannot be read); and beyond
//      `max_targets`, the rest;
//   8. the caller existed before the creation and is held for a keeper;
//   9. rehearsal until `rehearse_until`, and never less than 7 days after the order took effect, and then until a
//      keeper has opened the rehearsal report (a `defend.order_review` signed after the rehearsal ended):
//      claims nothing;
//  10. once per event (the trigger's and every offspring's, shared with every standing order), then the night's own
//      budget (`max_per_night`) and the all-orders backstop. A spent budget holds the whole firing.
//
// The time box of every act a firing names runs to 2 hours after the window's end, at most 12 hours.
// No model output reaches any of this. The caller writes one ledger entry per target the decision names.

import { claimSlot, type SlotStore } from "../../authority/kernel/caps.js";
import type { AwsInstant } from "../../authority/kernel/clock.js";
import {
  NIGHT_WATCH_BOUNDS,
  type NightWatchOrder,
  type NightWindow,
  type StandingOrder,
} from "../../authority/kernel/kinds/order.js";
import { type CreatorBaselines, type CreatorVerdict, judgeCreator } from "../../rules/clauses/creator.js";
import { own } from "../../rules/clauses/event-fields.js";
import { LR04_FANOUT_TITLE, LR04_RULE_ID } from "../../rules/clauses/LR-04.js";
import { type Inventory, trailViewOfRaw } from "../../rules/clauses/trail-view.js";
import { mintedOnAnother, V004_CROSS_USER_TITLE, V004_RULE_ID } from "../../rules/clauses/V-004.js";
import { capSlotKeys, SLOTS_PREFIX } from "../store/slots.js";
import {
  type Binder,
  derive,
  loginProfileOf,
  type OrderAction,
  type RuleKey,
  ruleKey,
  type Target,
  USER_QUARANTINE,
} from "./derive.js";
import {
  type Delivered,
  eventSlotKey,
  type FiringBase,
  type HoldReason,
  type JudgeFacts,
  type LedgerEvent,
  ledgerTime,
  type OrderAlarm,
} from "./firing.js";
import { type Creation, creationOf, selectFresh } from "./template-binders.js";

/** The lane rule whose mint fan-out is night watch's second trigger; its REWITNESS clause is rules/clauses/LR-04.ts. */
export { LR04_FANOUT_TITLE, LR04_RULE_ID };

/** The two fixed triggers. A night watch order names neither: both are always on. */
export const NIGHT_TRIGGERS: readonly RuleKey[] = Object.freeze([
  ruleKey(V004_RULE_ID, V004_CROSS_USER_TITLE),
  ruleKey(LR04_RULE_ID, LR04_FANOUT_TITLE),
]);

/** The offspring binders, by the IAM call whose response names the offspring. */
export const OFFSPRING_BINDERS: Readonly<Record<string, Binder>> = Object.freeze({
  CreateAccessKey: "event.created_key",
  CreateUser: "event.created_user",
  CreateRole: "event.created_role",
  CreateLoginProfile: "event.created_login_profile",
});

const MS = 1000;
const MIN_MS = 60 * MS;
const DAY_MIN = 24 * 60;
const BOUND_MS = NIGHT_WATCH_BOUNDS.creation_bound_s * MS;
const REHEARSAL_MS = NIGHT_WATCH_BOUNDS.min_rehearsal_s * MS;
const LIFE_MS = NIGHT_WATCH_BOUNDS.max_life_s * MS;
const AFTER_MS = NIGHT_WATCH_BOUNDS.after_window_s * MS;
const MAX_BOX_MS = NIGHT_WATCH_BOUNDS.max_box_s * MS;

// ---- the window --------------------------------------------------------------------------------------------------

interface Local {
  readonly date: string;
  /** Minutes since local midnight. */
  readonly minute: number;
}

function formatter(timeZone: string): Intl.DateTimeFormat | null {
  try {
    return new Intl.DateTimeFormat("en-US", {
      timeZone,
      hourCycle: "h23",
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return null;
  }
}

function localAt(f: Intl.DateTimeFormat, ms: number): Local {
  const parts: Record<string, string> = {};
  for (const p of f.formatToParts(ms)) parts[p.type] = p.value;
  return { date: `${parts.year}-${parts.month}-${parts.day}`, minute: Number(parts.hour) * 60 + Number(parts.minute) };
}

const minuteOf = (hhmm: string): number => Number(hhmm.slice(0, 2)) * 60 + Number(hhmm.slice(3, 5));

/** Whether this host can resolve the order's time zone (the console checks it before a keeper signs). */
export function windowReadable(w: NightWindow): boolean {
  return w.mode === "always" || formatter(w.time_zone) !== null;
}

export type WindowAt =
  | { readonly inside: false; readonly readable: boolean }
  | {
      readonly inside: true;
      /** The night this instant belongs to: the local date the window opened on (UTC date when `always`). */
      readonly night: string;
      /** When the window ends, epoch ms; null when `always`. */
      readonly ends_ms: number | null;
    };

/** Where `nowMs` falls in the window. Daylight-saving changes move the end by the hour they move the clock. */
export function windowAt(w: NightWindow, nowMs: number): WindowAt {
  if (w.mode === "always") return { inside: true, night: new Date(nowMs).toISOString().slice(0, 10), ends_ms: null };
  const f = formatter(w.time_zone);
  if (f === null) return { inside: false, readable: false };
  const start = minuteOf(w.start);
  const end = minuteOf(w.end);
  const here = localAt(f, nowMs);
  const inside = start < end ? here.minute >= start && here.minute < end : here.minute >= start || here.minute < end;
  if (!inside) return { inside: false, readable: true };
  const sinceStart = (here.minute - start + DAY_MIN) % DAY_MIN;
  const night = localAt(f, nowMs - sinceStart * MIN_MS).date;
  // The first whole minute at or after now whose local time is the end: found from the naive guess, then corrected by
  // up to two hours either way for a clock change inside the window.
  const base = nowMs - (nowMs % MIN_MS);
  const guess = base + ((end - here.minute + DAY_MIN) % DAY_MIN) * MIN_MS;
  let ends_ms = guess;
  for (let d = -120; d <= 120; d += 1) {
    const t = guess + d * MIN_MS;
    if (t > nowMs && localAt(f, t).minute === end) {
      ends_ms = t;
      break;
    }
  }
  return { inside: true, night, ends_ms };
}

/** The time box of every act a firing names: until 2 hours after the window's end, at most 12 hours. */
export function nightBoxSeconds(at: Extract<WindowAt, { inside: true }>, nowMs: number): number {
  const box = at.ends_ms === null ? MAX_BOX_MS : Math.min(at.ends_ms + AFTER_MS - nowMs, MAX_BOX_MS);
  return Math.max(60, Math.floor(box / MS));
}

/**
 * When the order's own rehearsal ends: `rehearse_until`, for night watch never less than 7 days after it took effect.
 * A managed order's rehearsal runs from signing, and the kernel held its least length by its template's reach.
 */
export function rehearsalEnd(order: StandingOrder, effectiveAt: number): number {
  if (order.subtype === "managed") return order.rehearse_until_ms;
  return Math.max(order.rehearse_until_ms, effectiveAt + REHEARSAL_MS);
}

/**
 * Whether the order only rehearses at `nowMs`: before its rehearsal end, or after it with no report opened since. A
 * managed order signed to act at once (rehearse_until equal to not_before, which the kernel allows only for a template
 * that acts on fresh offspring) never rehearses; any other order that rehearsed needs its signed review.
 */
export function rehearsing(
  order: StandingOrder,
  effectiveAt: number,
  reviewedAt: number | null,
  nowMs: number,
): boolean {
  if (order.subtype === "managed" && order.rehearse_until_ms === order.not_before_ms) return false;
  const end = rehearsalEnd(order, effectiveAt);
  return nowMs < end || reviewedAt === null || reviewedAt < end || reviewedAt > nowMs;
}

// ---- evaluation --------------------------------------------------------------------------------------------------

/** What a night watch order needs beside the event, from the verifier's own reading of the fold and estate. */
export interface NightWatchContext {
  readonly order: NightWatchOrder;
  /** The order's authority record hash (64 hex). */
  readonly order_hash: string;
  /** When the order took effect (after its lock), epoch ms. */
  readonly effective_at: number;
  readonly now_ms: number;
  /** The AWS-set instant the all-orders backstop counts in. */
  readonly at: AwsInstant;
  readonly inventory: Inventory;
  readonly judge: JudgeFacts;
  /** The accounts in Defend's effective scope (`defendConfig(state).scope.accounts`). */
  readonly defend_accounts: readonly string[];
  /** The protected ids in effect (`defendConfig(state).protected`): unique ids or ARNs. */
  readonly protected_ids: readonly string[];
  readonly defend_role_arns: readonly string[];
  readonly all_firings_per_hour: number;
  /**
   * The live use check: whether anything but its creator used the target since `since_ms`, read from the lane's events
   * at the firing. Null when it cannot say, which holds the target.
   */
  readonly used: (target: Target, since_ms: number) => boolean | null;
  /**
   * LR-04's REWITNESS clause over the verifier's event index: `readFanoutWitness(...).fanout` (rewitness.ts), whose
   * `offspring` the caller passes beside it. Null when there is no witness, and LR-04 never fires.
   */
  readonly fanout: ((trigger: Delivered) => boolean) | null;
  /**
   * The alarms the witness raised (`witnessAlarms`, rewitness.ts): DEFEND_WITNESS_CAPPED when the kept bodies passed
   * their cap and LR-04 could not be proved. Raised on every decision, whatever the outcome (principle 6).
   */
  readonly witness_alarms?: readonly OrderAlarm[];
  /**
   * The sweep's baselines for the creator rule (src/rules/clauses/creator.ts); null when they cannot be read, which holds every
   * firing unless the record itself shows the creator unusual.
   */
  readonly creator: CreatorBaselines | null;
  /**
   * When a keeper's `defend.order_review` of this order took effect: the keeper opened its rehearsal report
   * (`ordersInForce(...).reviewed_at`). Null while none has; the order then keeps rehearsing past its rehearsal end.
   */
  readonly reviewed_at: number | null;
}

export type NightIgnored =
  | "unreadable"
  | "not_in_force"
  | "before_effective"
  | "future"
  | "stale"
  | "own_event"
  | "out_of_scope"
  | "outside_window"
  | "window_unreadable"
  | "clause_false"
  | "no_target"
  | "already_claimed";

export interface NightTarget extends FiringBase {
  /** Whether this target is the origin (the creating principal) or an offspring. */
  readonly role: "offspring" | "origin";
}

export interface NightHeld extends NightTarget {
  readonly hold: HoldReason;
}

export type NightDecision =
  | { readonly outcome: "ignore"; readonly why: NightIgnored; readonly alarms: readonly OrderAlarm[] }
  | {
      /** `fire`: at least one target is acted on. `hold`: every target is held. `rehearse`: nothing is claimed. */
      readonly outcome: "fire" | "hold" | "rehearse";
      readonly trigger: RuleKey;
      /** The creator rule's verdict: unusual with its signals, or why it was held. */
      readonly creator: CreatorVerdict;
      readonly fire: readonly NightTarget[];
      readonly held: readonly NightHeld[];
      /** Offspring dropped for being older than the creation bound: never acted on, never offered. */
      readonly too_old: number;
      readonly slots: readonly string[];
      readonly alarms: readonly OrderAlarm[];
    };

const DEFEND_SOURCE_IDENTITY = /^wd-defend-/;
const RANK = { standard: 0, critical: 1 } as const;
const IDENTITY = { id: (v: string) => v, name: (v: string) => v };

function sstr(v: unknown): string | null {
  return typeof v === "string" && v.length > 0 ? v : null;
}

/** The slots that count a night's firings: `max_per_night` fixed keys under the night the window opened. */
export function nightSlotKeys(orderHash: string, night: string, max: number): readonly string[] {
  return Array.from(
    { length: max },
    (_, i) => `${SLOTS_PREFIX}night_watch/${orderHash}/${night}/${String(i).padStart(2, "0")}.json`,
  );
}

/** The ids a protected list may name a target by. */
export function idsOf(t: Target): readonly string[] {
  switch (t.kind) {
    case "access_key":
      return t.owner === undefined ? [t.key_id] : [t.key_id, t.owner.arn, t.owner.unique_id];
    case "login_profile":
      return [t.user_name];
    default:
      return [t.arn, t.unique_id];
  }
}

/** The origin: the principal whose call made the offspring, from the fields AWS wrote about the caller. */
function originOf(raw: unknown): ReturnType<typeof derive> {
  const type = own(own(raw, "userIdentity"), "type");
  if (type === "AssumedRole") return derive("caller.role", raw);
  const key = derive("caller.access_key", raw);
  return key.ok ? key : derive("caller.user", raw);
}

/** Whether a keeper listed the origin (`may_contain`, or a managed order's `origin`), by unique id. */
export function listedOrigin(
  list: {
    readonly roles: readonly { arn: string; unique_id: string }[];
    readonly users: readonly { arn: string; unique_id: string }[];
  },
  t: Target,
): boolean {
  if (t.kind === "role") return list.roles.some((r) => r.unique_id === t.unique_id && r.arn === t.arn);
  const user = t.kind === "user" ? t : t.kind === "access_key" ? t.owner : undefined;
  return user !== undefined && list.users.some((u) => u.unique_id === user.unique_id && u.arn === user.arn);
}

/**
 * Self-recognition by issuer: `own` for Defend's own call (never reacted to), `spoofed` for a call that claims to be
 * Defend's from any other issuer (DEFEND_IDENTITY_SPOOFED, then judged as anyone's), null otherwise.
 */
export function ownCall(raw: unknown, defendRoleArns: readonly string[]): "own" | "spoofed" | null {
  const session = own(own(raw, "userIdentity"), "sessionContext");
  const issuerArn = sstr(own(own(session, "sessionIssuer"), "arn"));
  const sourceIdentity = sstr(own(session, "sourceIdentity"));
  if (sourceIdentity === null || !DEFEND_SOURCE_IDENTITY.test(sourceIdentity)) return null;
  return issuerArn !== null && defendRoleArns.includes(issuerArn) ? "own" : "spoofed";
}

/** A whole firing's account and class holds: management, crown-jewel, unread inventory, incomplete coverage, class. */
export function accountHold(judge: JudgeFacts, account: string, cls: "standard" | "critical"): HoldReason | null {
  if (judge.management_account !== null && account === judge.management_account) return "management_account";
  if (judge.crown_jewel_accounts.includes(account) || judge.crown_jewel_resource_accounts.includes(account)) {
    return "crown_jewel_account";
  }
  if (judge.inventory_unavailable) return "inventory_unavailable";
  if (judge.incomplete_coverage_accounts?.includes(account)) return "coverage_incomplete";
  return RANK[cls] < RANK[judge.judge_class] ? "class_below_judge" : null;
}

interface Offspring {
  readonly raw: unknown;
  readonly event: LedgerEvent;
  readonly delivery: Delivered["delivery"];
  readonly target: Target;
  readonly action: FiringBase["action"];
}

/**
 * Judge one AWS-delivered trigger, with the creation events of its lineage (`offspring`; the trigger alone for V-004),
 * against one night watch order. The only side effects are the slot claims of step 10.
 */
export async function evaluateNightWatch(
  trigger: Delivered,
  offspring: readonly Delivered[],
  ctx: NightWatchContext,
  store: SlotStore,
): Promise<NightDecision> {
  const { order } = ctx;
  const alarms: OrderAlarm[] = [...(ctx.witness_alarms ?? [])];
  const ignore = (why: NightIgnored): NightDecision => ({ outcome: "ignore", why, alarms });
  const view = trailViewOfRaw(trigger.raw, IDENTITY);
  if (view === null) return ignore("unreadable");

  // 1. In force, and a fresh trigger.
  const now = ctx.now_ms;
  const effective = ctx.effective_at;
  const expires = Math.min(order.expires_ms, effective + LIFE_MS);
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(effective)) return ignore("not_in_force");
  if (now < order.not_before_ms || now < effective || now >= expires) return ignore("not_in_force");
  const eventTime = Date.parse(view.time);
  if (Number.isNaN(eventTime)) return ignore("unreadable");
  if (eventTime < Math.max(effective, order.not_before_ms)) return ignore("before_effective");
  if (eventTime > now) return ignore("future");
  if (now - eventTime > BOUND_MS) return ignore("stale");

  // 2. Self-recognition by issuer.
  const identity = own(trigger.raw, "userIdentity");
  const issuerArn = sstr(own(own(own(identity, "sessionContext"), "sessionIssuer"), "arn"));
  const self = ownCall(trigger.raw, ctx.defend_role_arns);
  if (self === "own") return ignore("own_event");
  if (self === "spoofed") alarms.push("DEFEND_IDENTITY_SPOOFED");

  // 3. Scope, within Defend's.
  const inScope = (account: string, region: string) =>
    order.scope.accounts.includes(account) &&
    ctx.defend_accounts.includes(account) &&
    order.scope.regions.includes(region);
  if (!inScope(view.account, view.region)) return ignore("out_of_scope");

  // 4. The window.
  const win = windowAt(order.window, now);
  if (!win.inside) return ignore(win.readable ? "outside_window" : "window_unreadable");

  // 5. A trigger, re-proved.
  let rule: RuleKey | null = null;
  if (mintedOnAnother(view, ctx.inventory).holds) rule = NIGHT_TRIGGERS[0] as RuleKey;
  else if (ctx.fanout?.(trigger) === true) rule = NIGHT_TRIGGERS[1] as RuleKey;
  if (rule === null) return ignore("clause_false");

  // 6. Offspring, from AWS's response fields; older than the bound dropped.
  const seen = new Set<string>();
  const fresh: Offspring[] = [];
  let tooOld = 0;
  for (const d of [trigger, ...offspring]) {
    const v = trailViewOfRaw(d.raw, IDENTITY);
    if (v === null || seen.has(v.event_id)) continue;
    seen.add(v.event_id);
    if (v.account !== view.account || !inScope(v.account, v.region)) continue;
    const binder = Object.hasOwn(OFFSPRING_BINDERS, v.event_name) ? OFFSPRING_BINDERS[v.event_name] : undefined;
    if (binder === undefined) continue;
    const t = Date.parse(v.time);
    if (Number.isNaN(t) || t > now || t < Math.max(effective, order.not_before_ms)) continue;
    const bound =
      binder === "event.created_login_profile"
        ? { ...loginProfileOf(d.raw), action: USER_QUARANTINE as OrderAction }
        : derive(binder, d.raw);
    if (!bound.ok) continue;
    if (now - t > BOUND_MS) {
      tooOld += 1;
      continue;
    }
    const event: LedgerEvent = {
      account: v.account,
      region: v.region,
      event_id: v.event_id.slice(2),
      event_time: ledgerTime(t),
      sha256: d.sha256,
    };
    fresh.push({ raw: d.raw, event, delivery: d.delivery, target: bound.target, action: bound.action });
  }

  const box = nightBoxSeconds(win, now);
  const base = (o: Offspring, role: NightTarget["role"]): NightTarget => ({
    order: ctx.order_hash,
    delivery: o.delivery,
    event: o.event,
    target: o.target,
    action: o.action,
    time_box_s: box,
    role,
  });
  const fire: NightTarget[] = [];
  const held: NightHeld[] = [];
  const hold = (t: NightTarget, why: HoldReason) => held.push({ ...t, hold: why });

  // 7. Holds. A whole-firing hold first; then per target, in the order AWS made them.
  const account = view.account;
  // The creator must look unusual: otherwise the plan is built, paged and held.
  const creator = judgeCreator(trigger.raw, order, ctx.creator, eventTime);
  const firingHold: HoldReason | null =
    accountHold(ctx.judge, account, order.class) ??
    (order.automation.some((a) => a === sstr(own(identity, "arn")) || a === issuerArn)
      ? "automation"
      : !creator.unusual
        ? creator.why === "history_unknown"
          ? "creator_unknown"
          : "creator_usual"
        : null);
  // The users a login profile may be contained through: proved creations of the lineage, by unique id.
  const creations = [trigger, ...offspring].flatMap((d) => {
    const c = creationOf(d.raw);
    return c === null ? [] : [c];
  }) as Creation[];
  const freshUsers = new Set(fresh.flatMap((o) => (o.target.kind === "user" ? [o.target.unique_id] : [])));
  const ordered = [...fresh].sort((a, b) =>
    a.event.event_time < b.event.event_time ? -1 : a.event.event_time > b.event.event_time ? 1 : 0,
  );
  for (const o of ordered) {
    const t = base(o, "offspring");
    const created = windowAt(order.window, Date.parse(o.event.event_time));
    if (!created.inside || created.ends_ms !== win.ends_ms) {
      hold(t, "not_offspring");
      continue;
    }
    if (o.target.kind === "login_profile") {
      // Contained by its user's quarantine when the same origin made that user within the bound and it is this
      // firing's offspring; otherwise the user is older, or someone else's, and is held.
      const f = selectFresh("event.created_login_profile", o.raw, creations, NIGHT_WATCH_BOUNDS.creation_bound_s);
      if (!f.ok || f.target.kind !== "user" || !freshUsers.has(f.target.unique_id)) hold(t, "not_offspring");
      continue;
    }
    if (firingHold !== null) {
      hold(t, firingHold);
      continue;
    }
    if (idsOf(o.target).some((id) => ctx.protected_ids.includes(id))) {
      hold(t, "protected");
      continue;
    }
    const used = ctx.used(o.target, Date.parse(o.event.event_time));
    if (used !== false) {
      hold(t, used === null ? "use_unknown" : "target_used");
      continue;
    }
    if (fire.length >= order.max_targets) {
      hold(t, "targets_cap");
      continue;
    }
    fire.push(t);
  }

  // 8. The caller already existed when the window’s creations began.
  const origin = originOf(trigger.raw);
  if (origin.ok) {
    const o: Offspring = {
      event: {
        account: view.account,
        region: view.region,
        event_id: view.event_id.slice(2),
        event_time: ledgerTime(eventTime),
        sha256: trigger.sha256,
      },
      raw: trigger.raw,
      delivery: trigger.delivery,
      target: origin.target,
      action: origin.action,
    };
    hold(base(o, "origin"), "origin");
  }
  if (fire.length === 0 && held.length === 0) return ignore("no_target");

  // 9. Rehearsal claims nothing. It lasts until its end and, after that, until a keeper has opened the rehearsal report
  // a review signed before the rehearsal ended saw a partial report and does not count.
  if (rehearsing(order, effective, ctx.reviewed_at, now)) {
    return { outcome: "rehearse", trigger: rule, creator, fire, held, too_old: tooOld, slots: [], alarms };
  }

  // 10. Once per event, then the night's budget and the backstop.
  const held_ = (why: HoldReason, slots: readonly string[]): NightDecision => ({
    outcome: "hold",
    trigger: rule,
    creator,
    fire: [],
    held: [...held, ...fire.map((t) => ({ ...t, hold: why }))],
    too_old: tooOld,
    slots,
    alarms: [...alarms, "DEFEND_ORDER_HELD"],
  });
  // A firing that holds every target claims nothing, so it never stops another order acting on the same event (no
  // target is left to take the reason).
  if (fire.length === 0) return held_("store_failed", []);
  const once = await claimSlot(store, [eventSlotKey(view.event_id.slice(2))]);
  if (!once.ok) return once.reason === "cap_hit" ? ignore("already_claimed") : held_("store_failed", []);
  const spent = [once.key];
  // Each other offspring event once, too: one already claimed by another order or firing is not acted on again.
  for (let i = fire.length - 1; i >= 0; i -= 1) {
    const t = fire[i] as NightTarget;
    if (t.event.event_id === view.event_id.slice(2)) continue;
    const r = await claimSlot(store, [eventSlotKey(t.event.event_id)]);
    if (r.ok) spent.push(r.key);
    else if (r.reason === "cap_hit") fire.splice(i, 1);
    else return held_("store_failed", spent);
  }
  if (fire.length === 0) {
    return {
      outcome: "hold",
      trigger: rule,
      creator,
      fire,
      held,
      too_old: tooOld,
      slots: spent,
      alarms: [...alarms, "DEFEND_ORDER_HELD"],
    };
  }
  for (const keys of [
    nightSlotKeys(ctx.order_hash, win.night, order.max_per_night),
    capSlotKeys("all_firings_per_hour", ctx.at, ctx.all_firings_per_hour),
  ]) {
    const r = await claimSlot(store, keys);
    if (!r.ok) return held_(r.reason === "cap_hit" ? "budget" : "store_failed", spent);
    spent.push(r.key);
  }
  return {
    outcome: "fire",
    trigger: rule,
    creator,
    fire,
    held,
    too_old: tooOld,
    slots: spent,
    alarms: held.length > 0 ? [...alarms, "DEFEND_ORDER_HELD"] : alarms,
  };
}
