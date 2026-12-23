// Night watch, replayed: three nights, each through the verifier's own judgement (src/verifier/standing/night-watch.ts
// evaluateNightWatch), the page it owes (src/notify/night-watch.ts) and, in the morning, the report with its Undo all.

import type { SlotStore } from "../../authority/kernel/caps.js";
import { fromLastModified } from "../../authority/kernel/clock.js";
import { type NightWatchOrder, readNightWatchOrder } from "../../authority/kernel/kinds/order.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import {
  type MorningReport,
  morningReport,
  type NightActFact,
  type NightWatchPage,
  nightWatchPages,
} from "../../notify/night-watch.js";
import { ACCT, at, createAccessKey, event, type Raw, user, uuid } from "../../rules/clauses/__fixtures__/trail.js";
import type { Inventory } from "../../rules/clauses/trail-view.js";
import type { Delivered, JudgeFacts } from "../../verifier/standing/firing.js";
import { evaluateNightWatch, type NightDecision, type NightWatchContext } from "../../verifier/standing/night-watch.js";

export const NIGHT_ORDER_HASH = "a1b2c3d4".repeat(8);
const T0 = Date.parse(at(0)); // 02:00Z
const NOW = T0 + 3 * 60_000;
const MORNING = Date.parse("2026-10-20T07:00:00Z");
/** The night those events fall in: the local date the 22:00 window opened on. */
const REPLAY_NIGHT = "2026-10-19";

class MemoryStore implements SlotStore {
  readonly keys = new Set<string>();
  putIfAbsent(key: string): Promise<boolean> {
    if (this.keys.has(key)) return Promise.resolve(false);
    this.keys.add(key);
    return Promise.resolve(true);
  }
}

function order(over: Record<string, Json> = {}): NightWatchOrder {
  const o = readNightWatchOrder({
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
  });
  if (o === null) throw new Error("night watch order fixture does not read");
  return o;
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

function context(o: NightWatchOrder, over: Partial<NightWatchContext> = {}): NightWatchContext {
  return {
    order: o,
    order_hash: NIGHT_ORDER_HASH,
    effective_at: Date.parse("2026-10-10T00:00:00Z"),
    now_ms: NOW,
    at: fromLastModified(NOW),
    inventory: INVENTORY,
    judge: JUDGE,
    defend_accounts: [ACCT],
    protected_ids: [],
    defend_role_arns: [`arn:aws:iam::${ACCT}:role/Wardensec-Defend-Act`],
    all_firings_per_hour: 6,
    used: () => false,
    fanout: null,
    // The creator has never made identities in 30 days: unusual.
    creator: { creations: () => "new", network: () => "seen", nightActivity: () => "seen" },
    reviewed_at: Date.parse("2026-10-18T00:00:00Z"),
    ...over,
  };
}

const delivered = (raw: Raw, n: number): Delivered => ({
  raw,
  sha256: n.toString(16).padStart(2, "0").repeat(32),
  delivery: "eventbridge",
});

function createUser(caller: Raw, name: string, s: number): Raw {
  return event({
    userIdentity: caller,
    eventName: "CreateUser",
    readOnly: false,
    eventTime: at(s),
    eventID: uuid(),
    requestParameters: { userName: name },
    responseElements: {
      user: {
        arn: `arn:aws:iam::${ACCT}:user/${name}`,
        userId: `AIDAEXAMPLE${name.toUpperCase().padEnd(10, "0").slice(0, 10)}`,
        userName: name,
        path: "/",
        createDate: "Oct 20, 2026 2:00:00 AM",
      },
    },
  });
}

/** Every name, id and number of the estate a scenario put into AWS's records, for the page's no-estate-text check. */
export interface NightResult {
  readonly decisions: readonly NightDecision[];
  readonly pages: readonly NightWatchPage[];
  readonly estate_text: readonly string[];
  readonly morning?: { readonly before: MorningReport; readonly after: MorningReport };
}

const pageInputs = (ds: readonly NightDecision[]) =>
  ds.map((decision) => ({ decision, order_hash: NIGHT_ORDER_HASH, time_zone: "UTC" }));

/** The facts the undo ledger folds for a firing's acts, live until undone. */
function actsOf(d: NightDecision, end: NightActFact["end"]): NightActFact[] {
  if (d.outcome === "ignore") return [];
  return d.fire.map((t, n) => ({
    act12: `${(n + 1).toString(16).padStart(2, "0")}${"0".repeat(10)}`,
    action: t.action,
    source: "standing" as const,
    order12: NIGHT_ORDER_HASH.slice(0, 12),
    night: REPLAY_NIGHT,
    t: { accepted: t.event.event_time },
    history: [
      "standing_fired",
      "intent",
      "applied",
      "read_back_ok",
      ...(end === "reverted_early" ? ["revert_accepted", "reverted"] : []),
    ].map((kind, seq) => ({ kind, seq })),
    end,
  }));
}

export async function swarmAt3am(): Promise<NightResult> {
  const alice = user("alice");
  const raws = [
    createUser(alice, "svcalpha", 0),
    createUser(alice, "svcbravo", 60),
    createUser(alice, "svccharlie", 120),
  ];
  const [trigger, ...offspring] = raws.map(delivered);
  const store = new MemoryStore();
  const ctx = context(order(), { fanout: () => true });
  const d = await evaluateNightWatch(trigger as Delivered, offspring, ctx, store);
  // The same event delivered again (EventBridge and LookupEvents both carry it): once per event, no second page.
  const again = await evaluateNightWatch(trigger as Delivered, offspring, ctx, store);
  const decisions = [d, again];
  return {
    decisions,
    pages: nightWatchPages(pageInputs(decisions)),
    estate_text: ["alice", "svcalpha", "svcbravo", "svccharlie", ACCT, "AKIAEXAMPLE000000001", "AIDAEXAMPLE"],
  };
}

export async function firstNightDeploy(): Promise<NightResult> {
  const deployer = user("deploy-bot", "AKIAEXAMPLE000000002");
  const mint = createAccessKey(deployer, "release-user", { eventTime: at(0), eventID: uuid() });
  const o = order({ automation: [`arn:aws:iam::${ACCT}:user/deploy-bot`] });
  const d = await evaluateNightWatch(delivered(mint, 7), [], context(o), new MemoryStore());
  return {
    decisions: [d],
    pages: nightWatchPages(pageInputs([d])),
    estate_text: ["deploy-bot", "release-user", ACCT, "AKIAEXAMPLE000000002", "AKIAEXAMPLE000000077"],
  };
}

export async function falsePositiveUndone(): Promise<NightResult> {
  const carol = user("carol", "AKIAEXAMPLE000000003");
  const mint = createAccessKey(carol, "bob", { eventTime: at(0), eventID: uuid() });
  const d = await evaluateNightWatch(delivered(mint, 9), [], context(order()), new MemoryStore());
  const report = (end: NightActFact["end"]) =>
    morningReport({ order_hash: NIGHT_ORDER_HASH, acts: actsOf(d, end), time_zone: "UTC", night: REPLAY_NIGHT });
  const before = report("live");
  // The keeper signs Undo all at 07:05; with one keeper it waits its 30 minutes and then reverts the key.
  const after = report("reverted_early");
  return {
    decisions: [d],
    pages: nightWatchPages(pageInputs([d])),
    estate_text: ["carol", "bob", ACCT, "AKIAEXAMPLE000000003", "AKIAEXAMPLE000000077"],
    morning: { before, after },
  };
}

export const NIGHT_WATCH_MORNING_MS = MORNING;
