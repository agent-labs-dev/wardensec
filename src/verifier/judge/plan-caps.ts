// Response plans' caps: one plan's ceilings, the keeper's daily plan budget, and the live-item caps that replace live
// acts for plans. Pure functions plus one slot claim; no AWS call, no model.
//
// - **One plan** (`planCapHit`). The counts are recomputed from the steps and the follow clause (records.ts
//   `planCaps`), never read from the plan's own `caps` field, and judged against the effective limits (the defaults,
//   or a signed `defend.settings` value inside its ceiling). The follow window is `until − created`; a time that does
//   not parse is a hit (fail closed). A case larger than one plan is split by the builder, not admitted here.
// - **Plans per keeper per UTC day** (`claimKeeperPlan`). Fixed-index slots, `defend/slots/keeper/<keeper>/
//   plans_per_keeper_per_day/<day>/00.json` upward, each a put-if-absent, so two sweeps never both take the last one.
//   Three rules keep decoys from spending a keeper's budget:
//   1. A plan whose every now step targets something an actor created (`facts.created`, bound by the signature) does
//      not count. A plan with no now step counts: nothing vouches that it touches only decoys.
//   2. Parts of one case count once: after a part takes a slot it writes the case marker
//      `.../plan_cases/<day>/<case_id>.json`; a later part whose sweep saw that marker claims one of the case's fixed
//      part slots `.../plan_cases/<day>/<case_id>/01.json` up to CASE_PARTS − 1 instead of a daily slot. Nothing binds
//      a plan to being a part of a case (the case id is only a hash), so the free parts are bounded: a plan reusing a
//      case id past CASE_PARTS counts like any other. The slot is taken before the marker, never after, so a marker
//      always stands beside a spent slot: a crash between the two wastes budget, never grants a free plan. Two parts
//      racing in one instant may both count (conservative).
//   3. Past the cap the keeper's mailed confirmation (`WDDC` naming the `plan_hash`, verified by the judge
//      before it sets `confirmed`) admits one more plan an hour: one slot, `.../plans_past_cap/<hour>/00.json`.
//   Windows are the UTC day and hour of an instant AWS set, never a node clock's. Slots are written once and never
//   freed. Only the keeper id (kernel alphabet) and the case id (64 hex, a hash Warden computed) enter a key.
// - **Live items** (`liveItemsHit`). Each live plan item counts one, and each single act counts one, estate-wide and
//   per account; a target is never held by two live items. These count what is live, not what happened in a window,
//   so like store/slots.ts `liveCapHit` they are judged against the ledger fold the sweep read, and the head swap
//   (store.ts `swapHead`) is the compare-and-swap: a sweep that loses the swap re-reads and judges again. A plan's now
//   tranche is judged as one batch; a follow firing as a batch of one.

import { capWindow, claimSlot, type SlotStore } from "../../authority/kernel/caps.js";
import { type AwsInstant, formatUtcSeconds } from "../../authority/kernel/clock.js";
import { type PlanCaps, planCaps, type ResponsePlan } from "../plan/records.js";
import { type CapId, DEFEND_HARD_LIMITS, type Limits } from "./limits.js";

/** The hard-limit row each count a plan record carries is judged against. */
export const PLAN_CAP_OF = Object.freeze({
  steps: "plan_steps",
  principals_contained: "plan_principals_contained",
  isolations: "plan_isolations",
  addresses_blocked: "plan_addresses_blocked",
  critical_steps: "plan_critical_steps",
  accounts_touched: "plan_accounts_touched",
  unheld_steps: "plan_unheld_items",
  follow_targets: "plan_follow_targets",
} as const satisfies Record<keyof PlanCaps, CapId>);

export type PlanCapId = (typeof PLAN_CAP_OF)[keyof PlanCaps] | "plan_follow_window_s";

/** The first row this plan passes, in the record's count order then the follow window, or null. */
export function planCapHit(plan: Pick<ResponsePlan, "steps" | "follow" | "created">, limits: Limits): PlanCapId | null {
  const counts = planCaps(plan.steps, plan.follow);
  for (const k of Object.keys(PLAN_CAP_OF) as (keyof PlanCaps)[]) {
    const id = PLAN_CAP_OF[k];
    if (counts[k] > limits[id]) return id;
  }
  if (plan.follow !== null) {
    const span = Date.parse(plan.follow.until) - Date.parse(plan.created);
    if (!Number.isFinite(span) || span > limits.plan_follow_window_s * 1000) return "plan_follow_window_s";
  }
  return null;
}

/** Whether a plan counts toward plans per keeper per day: not when every now step targets something an actor made. */
export function countsTowardKeeperDay(plan: Pick<ResponsePlan, "steps">): boolean {
  const now = plan.steps.filter((s) => s.tranche === "now");
  return now.length === 0 || now.some((s) => s.facts.created === undefined);
}

const KEEPER_ID = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;
const CASE_ID = /^[0-9a-f]{64}$/;
const HOUR_MS = 3_600_000;

/** The most parts of one case that count once: enough plans of the default size to hold the estate's whole live-item
 * ceiling. A case split finer than that by a lowered `plan_steps` counts its extra parts.
 */
export const CASE_PARTS = Math.ceil(
  DEFEND_HARD_LIMITS.caps.live_items.ceiling / DEFEND_HARD_LIMITS.caps.plan_steps.default,
);

function keeperDir(keeper: string): string {
  if (typeof keeper !== "string" || !KEEPER_ID.test(keeper)) throw new RangeError("not an approver id");
  return `defend/slots/keeper/${keeper}/`;
}

function hourWindow(at: AwsInstant): string {
  if (!Number.isSafeInteger(at) || at < 0) throw new RangeError("a slot time is whole milliseconds");
  return formatUtcSeconds(Math.floor(at / HOUR_MS) * HOUR_MS).slice(0, 13);
}

/** The keeper's `n` fixed daily plan slots for the UTC day `at` falls in, index 00 upward. */
export function keeperPlanSlotKeys(keeper: string, at: AwsInstant, n: number): readonly string[] {
  const dir = `${keeperDir(keeper)}plans_per_keeper_per_day/${capWindow(at)}/`;
  const ceiling = DEFEND_HARD_LIMITS.caps.plans_per_keeper_per_day.ceiling;
  if (!Number.isSafeInteger(n) || n < 1 || n > ceiling) throw new RangeError("an approver's plan cap is 1 to 12 slots");
  return Object.freeze(Array.from({ length: n }, (_, i) => `${dir}${String(i).padStart(2, "0")}.json`));
}

/** The one slot past the daily cap for the UTC hour `at` falls in. */
export function keeperPastCapSlotKey(keeper: string, at: AwsInstant): string {
  return `${keeperDir(keeper)}plans_past_cap/${hourWindow(at)}/00.json`;
}

/** The marker that says this case has already counted toward the keeper's day. */
export function keeperCaseKey(keeper: string, at: AwsInstant, case_id: string): string {
  if (typeof case_id !== "string" || !CASE_ID.test(case_id)) throw new RangeError("a case is named by its hash");
  return `${keeperDir(keeper)}plan_cases/${capWindow(at)}/${case_id}.json`;
}

/** The case's fixed part slots after its first part, 01 to CASE_PARTS − 1. */
export function keeperCasePartKeys(keeper: string, at: AwsInstant, case_id: string): readonly string[] {
  const dir = keeperCaseKey(keeper, at, case_id).replace(/\.json$/, "/");
  return Object.freeze(
    Array.from({ length: CASE_PARTS - 1 }, (_, i) => `${dir}${String(i + 1).padStart(2, "0")}.json`),
  );
}

export interface KeeperPlanRequest {
  readonly keeper: string;
  /** The signed request's LastModified. */
  readonly at: AwsInstant;
  readonly plan: Pick<ResponsePlan, "case_id" | "steps">;
  /** The judge verified the keeper's mailed confirmation naming this plan's hash. */
  readonly confirmed: boolean;
}

export type KeeperPlanClaim =
  | {
      readonly ok: true;
      /** `exempt`: decoys only; `case_counted`: an earlier part counted and this part took a case part slot; `slot` or
       *  `past_cap`: this plan counted. */
      readonly counted: "exempt" | "case_counted" | "slot" | "past_cap";
      /** The keys this claim wrote (slot then case marker, or the case part slot); empty when exempt. */
      readonly keys: readonly string[];
    }
  | {
      readonly ok: false;
      /** `needs_confirmation`: the day is spent and no mailed confirmation; `past_cap_hour`: this hour's one plan past
       *  the cap is taken; `store_failed`: a put failed, nothing skipped or counted. */
      readonly reason: "needs_confirmation" | "past_cap_hour" | "store_failed";
      /** Keys written before it stopped: spent, never freed. */
      readonly spent: readonly string[];
    };

/**
 * Claims a signed plan's place in its keeper's daily budget. `seen` holds every key the sweep's listing showed; a seen
 * slot is taken (skipped without a put) and a seen case marker means the case already counted.
 */
export async function claimKeeperPlan(
  store: SlotStore,
  req: KeeperPlanRequest,
  limits: Limits,
  seen: ReadonlySet<string> = new Set(),
): Promise<KeeperPlanClaim> {
  const marker = keeperCaseKey(req.keeper, req.at, req.plan.case_id);
  const daily = keeperPlanSlotKeys(req.keeper, req.at, limits.plans_per_keeper_per_day);
  const past = keeperPastCapSlotKey(req.keeper, req.at);
  if (!countsTowardKeeperDay(req.plan)) return { ok: true, counted: "exempt", keys: Object.freeze([]) };
  if (seen.has(marker)) {
    const part = await claimSlot(
      store,
      keeperCasePartKeys(req.keeper, req.at, req.plan.case_id).filter((k) => !seen.has(k)),
    );
    if (part.ok) return { ok: true, counted: "case_counted", keys: Object.freeze([part.key]) };
    if (part.reason === "store_failed") return { ok: false, reason: "store_failed", spent: Object.freeze([]) };
    // The case's free parts are spent: this plan counts like any other.
  }

  let counted: "slot" | "past_cap" = "slot";
  let r = await claimSlot(
    store,
    daily.filter((k) => !seen.has(k)),
  );
  if (!r.ok && r.reason === "store_failed") return { ok: false, reason: "store_failed", spent: Object.freeze([]) };
  if (!r.ok) {
    if (!req.confirmed) return { ok: false, reason: "needs_confirmation", spent: Object.freeze([]) };
    counted = "past_cap";
    r = await claimSlot(store, seen.has(past) ? [] : [past]);
    if (!r.ok) {
      return { ok: false, reason: r.reason === "cap_hit" ? "past_cap_hour" : "store_failed", spent: Object.freeze([]) };
    }
  }
  try {
    // A lost marker put means a racing part of this case wrote it: this plan's slot stays spent (conservative).
    await store.putIfAbsent(marker);
  } catch {
    return { ok: false, reason: "store_failed", spent: Object.freeze([r.key]) };
  }
  return { ok: true, counted, keys: Object.freeze([r.key, marker]) };
}

/** What Now shows during an attack: the keeper's plans counted today, the cap, and whether this hour's past-cap plan
 *  is taken. Counted from the listing, so the Witness and the console read the same number. */
export function keeperPlansUsed(
  seen: ReadonlySet<string>,
  keeper: string,
  at: AwsInstant,
  limits: Limits,
): { readonly used: number; readonly cap: number; readonly past_cap_this_hour: boolean } {
  const all = keeperPlanSlotKeys(keeper, at, DEFEND_HARD_LIMITS.caps.plans_per_keeper_per_day.ceiling);
  const cap = limits.plans_per_keeper_per_day;
  return {
    used: Math.min(cap, all.filter((k) => seen.has(k)).length),
    cap,
    past_cap_this_hour: seen.has(keeperPastCapSlotKey(keeper, at)),
  };
}

/** One live Defend item as the ledger fold holds it: a plan item, or a single act (one item). */
export interface LiveItemView {
  readonly account: string;
  /** The item's target identities (plan.ts `identityOf`). */
  readonly targets: readonly string[];
}

export type LiveItemCap = Extract<CapId, "live_items" | "live_items_per_account" | "live_acts_per_target">;

/**
 * The first live-item cap the batch `next` would pass on top of `live`, or null. Judged against the fold the sweep
 * read; the head swap makes it atomic. An empty batch passes nothing; a revert removes an item and is never asked.
 */
export function liveItemsHit(
  live: readonly LiveItemView[],
  next: readonly LiveItemView[],
  limits: Limits,
): LiveItemCap | null {
  if (next.length === 0) return null;
  if (live.length + next.length > limits.live_items) return "live_items";
  const perAccount = new Map<string, number>();
  for (const i of [...live, ...next]) perAccount.set(i.account, (perAccount.get(i.account) ?? 0) + 1);
  for (const i of next) {
    if ((perAccount.get(i.account) ?? 0) > limits.live_items_per_account) return "live_items_per_account";
  }
  const held = new Map<string, number>();
  for (const t of [...live, ...next].flatMap((i) => i.targets)) held.set(t, (held.get(t) ?? 0) + 1);
  for (const t of new Set(next.flatMap((i) => i.targets))) {
    if ((held.get(t) ?? 0) > limits.live_acts_per_target) return "live_acts_per_target";
  }
  return null;
}
