// What a standing order's firing names (night-watch.ts, managed.ts): the record a decision is made on, the facts the judge supplies,
// the ledger's view of an event, the reasons a firing holds and the closed alarms.

import { formatUtcSeconds } from "../../authority/kernel/clock.js";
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

export type OrderAlarm = "DEFEND_ORDER_HELD" | "DEFEND_IDENTITY_SPOOFED" | "DEFEND_WITNESS_CAPPED";

/** An event's time as the Defend ledger keeps it: whole seconds (parse.ts `time`), whatever precision AWS wrote. */
export const ledgerTime = (ms: number): string => formatUtcSeconds(Math.floor(ms / 1000) * 1000);

/** The write-once slot that makes one event fire at most once, across all orders, ever. */
export function eventSlotKey(eventId: string): string {
  return `${SLOTS_PREFIX}event/${eventId}.json`;
}
