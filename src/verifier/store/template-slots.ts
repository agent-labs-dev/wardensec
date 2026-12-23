// A managed-template order's counted caps (standing/templates.ts), on the fixed-index slots of slots.ts: its own hour,
// sized by the order's signed `caps.per_hour` and never past the row for its reach in judge/limits.ts, then the
// all-orders backstop, each claimed with `claimCaps` in that order. So the sweep and the orders wake racing never pass a
// signed cap, and an order that has spent its own hour never touches the shared one. Part of the backstop is held for
// the caller templates (`backstopSlots`). Standing orders' live acts count
// per account apart from people's plans and acts, so a swarm never starves a person's plan.

import type { AwsInstant } from "../../authority/kernel/clock.js";
import type { Limits } from "../judge/limits.js";
import { capSlotKeys, type WindowedCap } from "./slots.js";

export type TemplateReach = "offspring" | "caller";

/** The slot sets one activation claims, in claiming order, each with its effective size. */
export function templateFiringSlots(
  order: string,
  reach: TemplateReach,
  perHour: number,
  at: AwsInstant,
  limits: Limits,
): readonly { cap: WindowedCap; keys: readonly string[] }[] {
  const cap = reach === "caller" ? "template_caller_firings_per_hour" : "template_offspring_firings_per_hour";
  if (!Number.isSafeInteger(perHour) || perHour < 1) throw new RangeError("an order's hour is 1 or more");
  return [{ cap, keys: capSlotKeys(cap, at, Math.min(perHour, limits[cap]), order) }, backstopSlots(reach, at, limits)];
}

/**
 * The all-orders backstop's slots an activation may claim. A caller template's hour row is held back from every other
 * firing (offspring templates and night watch), so junk spent on fresh keys and users never leaves a trail stop or an
 * admin grant without room; the caller templates claim from the whole backstop. Null: no slot is left to this reach.
 */
export function backstopSlots(
  reach: TemplateReach,
  at: AwsInstant,
  limits: Limits,
): { cap: WindowedCap; keys: readonly string[] } {
  const all = limits.all_firings_per_hour;
  const n = reach === "caller" ? all : offspringBackstop(all, limits);
  return { cap: "all_firings_per_hour", keys: n < 1 ? [] : capSlotKeys("all_firings_per_hour", at, n) };
}

/** The backstop's slots every firing but a caller template's may claim (night watch's too): at least half of it. */
export function offspringBackstop(all: number, limits: Limits): number {
  return all - Math.min(limits.template_caller_firings_per_hour, Math.floor(all / 2));
}

/** Whether one more standing-order act in `account` would pass `order_live_items_per_account`. */
export function orderLiveItemsHit(
  liveOrderActs: readonly { readonly account: string }[],
  account: string,
  limits: Limits,
): boolean {
  return liveOrderActs.filter((a) => a.account === account).length + 1 > limits.order_live_items_per_account;
}
