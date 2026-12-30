// What a standing order's firing names (night-watch.ts, managed.ts): the record a decision is made on, the facts the judge supplies,
// the ledger's view of an event, the reasons a firing holds and the closed alarms.

import { canon, parseCanonical } from "../../authority/kernel/canon.js";
import { claimSlot, type SlotStore } from "../../authority/kernel/caps.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import { own } from "../../rules/clauses/event-fields.js";
import type { HOLD_REASONS } from "../parse.js";
import { SLOTS_PREFIX } from "../store/slots.js";
import type { Target } from "./derive.js";
import type { TemplateAction } from "./template-binders.js";

/**
 * Why a matching event is held for a keeper (`held_firing`, DEFEND_ORDER_HELD); the ledger carries it (parse.ts
 * HOLD_REASONS). `store_failed`: a slot write failed, so once-only cannot be proved and a keeper decides.
 */
export type HoldReason = (typeof HOLD_REASONS)[number];

/** What the judge and the plan builder know about this firing (the verifier's own facts, never the scanner's). */
export interface JudgeFacts {
  readonly inventory_unavailable?: boolean;
  /** The signed `defend.settings.crown_jewel_accounts`. */
  readonly crown_jewel_accounts: readonly string[];
  /** Every account holding an `assets.crown_jewels` resource (more holds, never fewer). */
  readonly crown_jewel_resource_accounts: readonly string[];
  /** Accounts the latest full scan did not read in full (held separately from crown jewels). */
  readonly incomplete_coverage_accounts?: readonly string[];
  readonly management_account: string | null;
  /** Whether the target has a workload consumer in the cited inventory; null when it cannot say. */
  readonly workload_consumer: (target: Target) => boolean | null;
  /** The class the judge computes for this firing. */
  readonly judge_class: "standard" | "critical";
  /** The plan's marks. */
  readonly plan_marks: readonly ("node_may_be_reclaimed" | "partial")[];
}

export interface Delivered {
  /** The AWS-delivered CloudTrail record (fast path) or the record fetched by id (slow path). */
  readonly raw: unknown;
  /**
   * SHA-256 of the record's decision digest (delivery.ts `decisionDigest`): the canonical projection of every field a
   * clause, binder or predicate reads. EventBridge and LookupEvents serialise one event differently, so confirmation
   * compares what was decided on, not bytes.
   */
  readonly sha256: string;
  readonly delivery: "eventbridge" | "lookup" | "proposal";
  /** V-003 only: the creation event the chain starts at, fetched by id. */
  readonly prior?: unknown;
}

export interface LedgerEvent {
  readonly account: string;
  readonly region: string;
  readonly event_id: string;
  readonly event_time: string;
  readonly sha256: string;
}

/** What every matching decision names. */
export interface FiringBase {
  readonly order: string;
  readonly delivery: Delivered["delivery"];
  readonly event: LedgerEvent;
  readonly target: Target;
  /** Night watch's three, or a managed template's (an existing caller is only ever fenced or its key deactivated). */
  readonly action: TemplateAction;
  readonly time_box_s: number;
}

/** `DEFEND_PAUSED` counts the triggers a pause discarded. */
export type OrderAlarm = "DEFEND_ORDER_HELD" | "DEFEND_IDENTITY_SPOOFED" | "DEFEND_WITNESS_CAPPED" | "DEFEND_PAUSED";

/** An event's time as the Defend ledger keeps it: whole seconds (parse.ts `time`), whatever precision AWS wrote. */
export const ledgerTime = (ms: number): string => formatUtcSeconds(Math.floor(ms / 1000) * 1000);

const EVENT_SLOTS = `${SLOTS_PREFIX}event/`;

/** The write-once slot that makes one event fire at most once, across all orders, ever. */
export function eventSlotKey(eventId: string): string {
  return `${EVENT_SLOTS}${eventId}.json`;
}

/** The claimant of an event a pause discarded: no order acts on it, then or later. */
export const DISCARDED = "discarded";

/** The slot store with a slot's claimant: `claimantOf`'s text, empty when the slot names none, null while it is free. */
export interface FiringSlots extends SlotStore {
  putIfAbsent(key: string, by?: string): Promise<boolean>;
  readonly claimant?: (key: string) => Promise<string | null>;
  /** Records that a pause discarded the event a slot is for: true when this call wrote the record. */
  readonly discard?: (key: string) => Promise<boolean>;
  /** Fills a discarded event's own slot while a place is left for it: false when a read or a write failed. */
  readonly fill?: (key: string) => Promise<boolean>;
}

export const discardKey = (key: string): string => `defend/notices/discards/${key.slice(SLOTS_PREFIX.length)}`;

/** A discard's record. `from`: where the search for its place begins, on every delivery of the event. */
export const discardRecord = (batch?: string, from?: number): string =>
  canon({ v: 1, kind: "slot", by: DISCARDED, ...(batch ? { batch } : {}), ...(from === undefined ? {} : { from }) });

/** One field of a slot's or a discard's record; undefined when the record does not read or has none. */
export function recordField(text: string | undefined, name: string): unknown {
  const r = text === undefined ? null : parseCanonical(text);
  return r?.ok ? own(r.value, name) : undefined;
}

/**
 * Discards fill no slot past this many in all: a listing past its bound (store.ts SCAN_BOUNDS, 100,000 entries) is
 * refused whole, and with it every undo.
 */
export const DISCARD_SLOTS = 10_000;
/** The places below that cap, each taken once ever, outside every prefix a sweep lists. */
const placeKey = (n: number): string => `defend/notices/discards/places/${n}.json`;
/** How many places are read at once when a later delivery looks for the one its event took. */
const PLACE_READS = 50;

/**
 * The slots over the verifier's write-once store. A discard is kept apart from the slots: every sweep lists all of
 * those, and a flood of events under a pause must not outgrow that listing. A discard given a place fills the event's
 * slot too, for v0.1.0, which reads no discards. A new place is numbered from the `held` slots this wake's sweep listed,
 * so concurrent wakes never fill more than the cap between them. The discard is recorded before its place is taken, and
 * names where that search began, so a later delivery finds a place taken before a failure, however many slots are held
 * by then. A discard and a claim of one event each write their own record, then read the other's, so whichever way they
 * race at least one of them sees both.
 */
export function storeSlots(
  store: {
    putOnce(rel: string, text: string): Promise<"written" | "exists">;
    read(rel: string): Promise<{ readonly state: string; readonly text?: string }>;
  },
  batch?: string,
  held = DISCARD_SLOTS,
): FiringSlots {
  let next = held;
  const put = async (key: string, by?: string) =>
    (await store.putOnce(key, canon({ v: 1, kind: "slot", ...(by === undefined ? {} : { by }) }))) === "written";
  const free = async (key: string) => (await store.read(discardKey(key))).state === "absent";
  /** Whether the event has a place: one an earlier delivery took, else the first no other event holds. */
  const placed = async (key: string): Promise<boolean> => {
    const mine = canon({ v: 1, kind: "slot", key });
    const from = recordField((await store.read(discardKey(key))).text, "from");
    // Below `next` a place is only ever found again: a new one there could fill a slot past the cap.
    const end = Math.min(next, DISCARD_SLOTS);
    for (let n = typeof from === "number" ? from : end; n < end; n += PLACE_READS) {
      const some = Array.from({ length: Math.min(PLACE_READS, end - n) }, (_, i) => store.read(placeKey(n + i)));
      if ((await Promise.all(some)).some((r) => r.text === mine)) return true;
    }
    for (; next < DISCARD_SLOTS; next++) {
      const at = placeKey(next);
      if ((await store.putOnce(at, mine)) === "written" || (await store.read(at)).text === mine) {
        next++;
        return true;
      }
    }
    return false;
  };
  return {
    putIfAbsent: async (key, by) => (await put(key, by)) && (!key.startsWith(EVENT_SLOTS) || free(key)),
    claimant: async (key) => {
      const slot = await store.read(key);
      if (slot.state === "absent") return (await free(key)) ? null : DISCARDED;
      const by = recordField(slot.text, "by");
      return typeof by === "string" ? by : "";
    },
    discard: async (key) => {
      // Index first. If this fails, the queue keeps the event. If the drain dies after the discard,
      // its batch can be counted from the index and the winning discard records.
      if (batch) await store.putOnce(batch + key.slice(EVENT_SLOTS.length), "{}");
      return (await store.putOnce(discardKey(key), discardRecord(batch, next))) === "written";
    },
    fill: async (key) => {
      try {
        // After a rollback, v0.1.0 finds this slot taken and never acts on the event.
        if (await placed(key)) await put(key, DISCARDED);
        return true;
      } catch {
        return false;
      }
    },
  };
}

/** Which firing a slot belongs to: the order and the event it was judged on. */
export const claimantOf = (order_hash: string, trigger_id: string): string => `${order_hash}.${trigger_id}`;

/**
 * Claims one firing: a slot of each `budget` set, then the trigger's event and each other target's, once ever. The
 * budget comes first, so an order with none left leaves the event to the orders after it, and a retry finds the budget
 * it already spent on this event. When another firing takes the event between the two claims, the budget slot stays
 * spent and nothing is contained: giving it back could let one order fire past its cap, so the loss is toward fewer
 * actions. A target whose own event another firing claimed is dropped from `fire`; with none
 * left nothing is claimed. `slots` names the event slots first, then the budget's.
 */
export async function claimFiring(
  store: FiringSlots,
  order_hash: string,
  trigger_id: string,
  fire: { readonly event: LedgerEvent }[],
  budget: readonly (readonly string[])[],
): Promise<{ readonly outcome: "claimed" | "taken" | "budget" | "store_failed"; readonly slots: readonly string[] }> {
  const events: string[] = [];
  const spent: string[] = [];
  const done = (outcome: "claimed" | "taken" | "budget" | "store_failed") => ({
    outcome,
    slots: [...events, ...spent],
  });
  const trigger = eventSlotKey(trigger_id);
  const by = claimantOf(order_hash, trigger_id);
  const put = (key: string) => store.putIfAbsent(key, by);
  const claimed = async (key: string) => ((await store.claimant?.(key)) ?? null) !== null;
  const keyAt = (i: number) => eventSlotKey(String(fire[i]?.event.event_id));
  try {
    if (await claimed(trigger)) return done("taken");
    for (let i = fire.length - 1; i >= 0; i--) if (keyAt(i) !== trigger && (await claimed(keyAt(i)))) fire.splice(i, 1);
  } catch {
    return done("store_failed");
  }
  if (fire.length === 0) return done("claimed");
  const spend = { putIfAbsent: async (k: string) => (await put(k)) || (await store.claimant?.(k)) === by };
  for (const keys of budget) {
    const r = await claimSlot(spend, keys);
    if (!r.ok) return done(r.reason === "cap_hit" ? "budget" : "store_failed");
    spent.push(r.key);
  }
  const once = await claimSlot({ putIfAbsent: put }, [trigger]);
  if (!once.ok) return done(once.reason === "cap_hit" ? "taken" : "store_failed");
  events.push(once.key);
  for (let i = fire.length - 1; i >= 0; i--) {
    if (keyAt(i) === trigger) continue;
    const r = await claimSlot({ putIfAbsent: put }, [keyAt(i)]);
    if (r.ok) events.push(r.key);
    else if (r.reason === "cap_hit") fire.splice(i, 1);
    else return done("store_failed");
  }
  return done("claimed");
}
