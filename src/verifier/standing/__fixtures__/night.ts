// Night watch harness: an order, a context and the stores, as night-watch.test.ts builds them, plus the EventBridge
// envelope the intake indexes for a record and the index it would write.

import { fromLastModified } from "../../../authority/kernel/clock.js";
import { type NightWatchOrder, readNightWatchOrder } from "../../../authority/kernel/kinds/order.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { ACCT, at, type Raw } from "../../../rules/clauses/__fixtures__/trail.js";
import type { Inventory } from "../../../rules/clauses/trail-view.js";
import { authenticEvent, type IntakeScope } from "../../intake/authentic.js";
import { entryOf, type IndexEntry, refOf } from "../../intake/event-index.js";
import { decisionDigest } from "../accept.js";
import { type Delivered, DISCARDED, type FiringSlots, type JudgeFacts } from "../firing.js";
import type { NightWatchContext } from "../night-watch.js";

export const ORDER_HASH = "a".repeat(64);
export const T0 = Date.parse(at(0)); // 2026-10-20T02:00:00Z
export const NOW = T0 + 60_000;
export const SCOPE: IntakeScope = { accounts: new Set([ACCT]) };

export function orderBody(over: Record<string, Json> = {}): Record<string, Json> {
  return {
    subtype: "night_watch",
    name: "night-watch",
    window: { mode: "nightly", start: "22:00", end: "07:00", time_zone: "UTC" },
    scope: { accounts: [ACCT], regions: ["us-east-1"] },
    may_contain: { roles: [], users: [] },
    automation: [],
    max_per_night: 3,
    max_targets: 10,
    class: "standard",
    not_before: "2026-10-10T00:00:00Z",
    rehearse_until: "2026-10-17T00:00:00Z",
    expires: "2026-11-08T00:00:00Z",
    ...over,
  };
}

export function order(over: Record<string, Json> = {}): NightWatchOrder {
  const o = readNightWatchOrder(orderBody(over));
  if (o === null) throw new Error("bad order");
  return o;
}

export class MemorySlots implements FiringSlots {
  readonly keys = new Set<string>();
  readonly by = new Map<string, string>();
  readonly discards = new Set<string>();
  claimant(key: string): Promise<string | null> {
    if (this.keys.has(key)) return Promise.resolve(this.by.get(key) ?? "");
    return Promise.resolve(this.discards.has(key) ? DISCARDED : null);
  }
  discard(key: string): Promise<boolean> {
    const wrote = !this.discards.has(key);
    this.discards.add(key);
    return Promise.resolve(wrote);
  }
  putIfAbsent(key: string, by = ""): Promise<boolean> {
    if (this.keys.has(key)) return Promise.resolve(false);
    this.by.set(key, by);
    this.keys.add(key);
    return Promise.resolve(!this.discards.has(key));
  }
}

const INVENTORY: Inventory = {
  ipClass: () => "unknown",
  keyOwner: () => ({ arn: "user-name:bob" }),
  tor_list_fresh: true,
};

const JUDGE: JudgeFacts = {
  crown_jewel_accounts: [],
  crown_jewel_resource_accounts: [],
  management_account: "999999999999",
  workload_consumer: () => false,
  judge_class: "standard",
  plan_marks: [],
};

export function nightCtx(o: NightWatchOrder, over: Partial<NightWatchContext> = {}): NightWatchContext {
  const now = over.now_ms ?? NOW;
  return {
    order: o,
    order_hash: ORDER_HASH,
    effective_at: Date.parse("2026-10-10T00:00:00Z"),
    now_ms: now,
    at: fromLastModified(now),
    inventory: INVENTORY,
    judge: JUDGE,
    defend_accounts: [ACCT],
    protected_ids: [],
    defend_role_arns: [`arn:aws:iam::${ACCT}:role/Wardensec-Defend-Act`],
    all_firings_per_hour: 6,
    used: () => false,
    fanout: null,
    creator: null,
    reviewed_at: Date.parse("2026-10-18T00:00:00Z"),
    ...over,
  };
}

export const delivered = (raw: Raw): Delivered => ({ raw, sha256: decisionDigest(raw), delivery: "eventbridge" });

/** The EventBridge body the hub bus delivers for `detail`, as the intake receives it. */
export function envelope(detail: Raw): string {
  return JSON.stringify({
    version: "0",
    id: "a1b2c3d4-0000-4000-8000-000000000001",
    "detail-type": "AWS API Call via CloudTrail",
    source: `aws.${String(detail.eventSource ?? "iam.amazonaws.com").split(".")[0]}`,
    account: String(detail.recipientAccountId ?? ACCT),
    time: String(detail.eventTime),
    region: String(detail.awsRegion ?? "us-east-1"),
    resources: [],
    detail,
  });
}

/** The index the intake would write for these bodies. */
export function indexOf(bodies: readonly string[]): Map<string, IndexEntry> {
  const m = new Map<string, IndexEntry>();
  for (const b of bodies) {
    const a = authenticEvent(b, SCOPE);
    if (a.ok) m.set(refOf(a.event), entryOf(a.event));
  }
  return m;
}
