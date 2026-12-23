// Fixed-index slots: Defend's counted caps as compare-and-swap, never count-then-create.
//
// A windowed cap of N is N fixed keys, `defend/slots/<cap>/<window>/00.json` to `<N−1>.json` (an order's own budget
// adds the order's hash: `defend/slots/<cap>/<order>/<window>/…`). Claiming one is a put-if-absent (`If-None-Match: *`)
// on the lowest index this sweep did not already see taken; a lost put tries the next; when no index below N is free
// the cap is hit. Two sweeps can never both take the last slot, whatever the function's concurrency, and the Witness
// audits counts by listing. Windows are UTC hours and days of an instant AWS set (the request's or event's
// LastModified), never a node clock's.
//
// A claim takes slots in a fixed order and stops at the first cap hit; slots taken before the hit stay spent (a key
// is written once and never freed), so a hit can waste budget but never exceed it. A firing claims its own order's
// hour and day before the all-orders backstop, so an order that has spent its own budget never touches the shared one:
// one order's firings never consume another's budget. Manual acts have their own budget, so firings can never crowd
// out a keeper. A managed-template order's activation claims its own hour (`template_*_firings_per_hour`, sized by the
// order's signed hourly cap and never past the row for its reach) before the same backstop (template-slots.ts).
//
// Live caps (live acts, live critical acts, per account, per target) count what is live, not what happened in a
// window: `liveCapHit` judges them against the ledger fold the sweep read, and the head swap (store.ts `swapHead`)
// makes that read-judge-append atomic: a sweep that loses the swap re-reads and judges again. Reverts are never
// limited: nothing here is claimed for one, and `liveCapHit` is never asked about one.

import { claimSlot, type SlotStore } from "../../authority/kernel/caps.js";
import { type AwsInstant, formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { CapId, Limits } from "../judge/limits.js";
import type { DefendClass } from "../parse.js";

export const SLOTS_PREFIX = "defend/slots/";

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;

/** The caps counted by slots, and the window each counts in. */
export const WINDOWED_CAPS = Object.freeze({
  manual_acts_per_hour: "hour",
  manual_acts_per_day: "day",
  order_firings_per_hour: "hour",
  order_firings_per_day: "day",
  template_offspring_firings_per_hour: "hour",
  template_caller_firings_per_hour: "hour",
  all_firings_per_hour: "hour",
  plans_per_hour: "hour",
  plans_per_day: "day",
} as const satisfies Partial<Record<CapId, "hour" | "day">>);
export type WindowedCap = keyof typeof WINDOWED_CAPS;

/** The caps an order's own budget counts, named by its hash: its firings, and a managed template's activations. */
const isOrderCap = (cap: WindowedCap): boolean => cap.startsWith("order_firings_") || cap.startsWith("template_");
const ORDER = /^[0-9a-f]{64}$/;
/** The largest ceiling among the windowed caps (plans per day). */
const MAX_SLOTS = 400;

/** The UTC window an instant counts in: `YYYY-MM-DDTHH` for an hour, `YYYY-MM-DD` for a day. */
export function slotWindow(cap: WindowedCap, at: AwsInstant): string {
  if (!Number.isSafeInteger(at) || at < 0) throw new RangeError("a slot time is whole milliseconds");
  if (WINDOWED_CAPS[cap] === "day") return formatUtcSeconds(Math.floor(at / DAY_MS) * DAY_MS).slice(0, 10);
  return formatUtcSeconds(Math.floor(at / HOUR_MS) * HOUR_MS).slice(0, 13);
}

/**
 * The cap's `n` fixed keys for the window `at` falls in, index 00 upward. An order's caps need the order's hash (its
 * authority record's sha256, 64 lowercase hex); no other cap takes one. Nothing attacker-written enters a key.
 */
export function capSlotKeys(
  cap: WindowedCap,
  at: AwsInstant,
  n: number,
  order: string | null = null,
): readonly string[] {
  if (!Object.hasOwn(WINDOWED_CAPS, cap)) throw new RangeError("not a windowed cap");
  if (isOrderCap(cap) !== (order !== null)) throw new RangeError("an order's caps, and only they, name the order");
  if (order !== null && !ORDER.test(order)) throw new RangeError("an order is named by its hash");
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_SLOTS) throw new RangeError("a cap is 1 to 400 slots");
  const dir = `${SLOTS_PREFIX}${cap}/${order === null ? "" : `${order}/`}${slotWindow(cap, at)}/`;
  return Object.freeze(Array.from({ length: n }, (_, i) => `${dir}${String(i).padStart(2, "0")}.json`));
}

/** What a decision spends. A renewal and a revert spend no windowed slot (a renewal is bounded by its lifetime). */
export type Spend =
  | { readonly kind: "manual_act" }
  | { readonly kind: "firing"; readonly order: string }
  | { readonly kind: "plan" }
  | { readonly kind: "renew" }
  | { readonly kind: "revert" };

/** The slot sets a decision claims, in claiming order, each with its cap's effective size. */
export function slotsFor(
  spend: Spend,
  at: AwsInstant,
  limits: Limits,
): readonly { cap: WindowedCap; keys: readonly string[] }[] {
  const set = (cap: WindowedCap, order: string | null = null) => ({
    cap,
    keys: capSlotKeys(cap, at, limits[cap], order),
  });
  switch (spend.kind) {
    case "manual_act":
      return [set("manual_acts_per_hour"), set("manual_acts_per_day")];
    case "firing":
      return [
        set("order_firings_per_hour", spend.order),
        set("order_firings_per_day", spend.order),
        set("all_firings_per_hour"),
      ];
    case "plan":
      return [set("plans_per_hour"), set("plans_per_day")];
    case "renew":
    case "revert":
      return [];
  }
}

export type CapClaim =
  | { readonly ok: true; readonly keys: readonly string[] }
  | {
      readonly ok: false;
      readonly reason: "cap_hit" | "store_failed";
      /** The cap that stopped the claim. */
      readonly cap: WindowedCap;
      /** Slots taken before it stopped: spent, never freed. */
      readonly spent: readonly string[];
    };

/**
 * Claims one slot of each set in order. `seen` holds every slot key the sweep's listing showed, tampered ones
 * included: those are taken, so they are skipped without a put; when every index was seen the cap is hit with no
 * write. A store failure stops the claim, never skips or counts a slot.
 */
export async function claimCaps(
  store: SlotStore,
  sets: readonly { readonly cap: WindowedCap; readonly keys: readonly string[] }[],
  seen: ReadonlySet<string> = new Set(),
): Promise<CapClaim> {
  const spent: string[] = [];
  for (const { cap, keys } of sets) {
    const r = await claimSlot(
      store,
      keys.filter((k) => !seen.has(k)),
    );
    if (!r.ok) return { ok: false, reason: r.reason, cap, spent: Object.freeze([...spent]) };
    spent.push(r.key);
  }
  return { ok: true, keys: Object.freeze(spent) };
}

/** One live act as the ledger fold holds it. */
export interface LiveActView {
  readonly cls: DefendClass;
  readonly account: string;
  /** Each item's target identity (plan.ts `identityOf`). */
  readonly targets: readonly string[];
}

export type LiveCap = Extract<
  CapId,
  "live_acts" | "live_critical_acts" | "live_acts_per_account" | "live_acts_per_target"
>;

/**
 * The first live cap a new act (or firing) would pass, or null. Judged against the fold the sweep read; the head
 * swap makes it atomic. A renewal is not a new live act and a revert removes one, so neither is asked.
 */
export function liveCapHit(live: readonly LiveActView[], next: LiveActView, limits: Limits): LiveCap | null {
  if (live.length + 1 > limits.live_acts) return "live_acts";
  if (next.cls === "critical" && live.filter((a) => a.cls === "critical").length + 1 > limits.live_critical_acts) {
    return "live_critical_acts";
  }
  if (live.filter((a) => a.account === next.account).length + 1 > limits.live_acts_per_account) {
    return "live_acts_per_account";
  }
  const held = new Map<string, number>();
  for (const t of [...live.flatMap((a) => a.targets), ...next.targets]) held.set(t, (held.get(t) ?? 0) + 1);
  for (const t of new Set(next.targets)) {
    if ((held.get(t) ?? 0) > limits.live_acts_per_target) return "live_acts_per_target";
  }
  return null;
}

/** Whether a renewal ending at `end_ms` stays inside the act's lifetime from its start. */
export function renewalWithin(started_ms: number, end_ms: number, limits: Limits): boolean {
  return end_ms - started_ms <= limits.renewal_lifetime_s * 1000;
}
