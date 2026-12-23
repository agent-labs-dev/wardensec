import { describe, expect, it } from "vitest";
import { readManagedOrder } from "../../authority/kernel/kinds/order.js";
import { ACCT, createAccessKey, event, type Raw, user, uuid } from "../../rules/clauses/__fixtures__/trail.js";
import { indexKey, serialiseBodies, serialiseIndex } from "../intake/event-index.js";
import { MemoryLane, MemoryStore } from "../intake/testing.js";
import { DEFAULT_LIMITS } from "../judge/limits.js";
import type { AppendResult, DefendEntry } from "../ledger.js";
import { envelope, indexOf, MemorySlots, T0 } from "./__fixtures__/night.js";
import { drainNight, type LiveNightOrder, type NightStepPorts } from "./step.js";
import { TEMPLATE_REGISTRY } from "./templates.js";

// Step 9 reads the index for a managed template only when the call is one of that template's own events. A burst
// template's witness cannot find a call it does not count (`trigger_absent`), and step 9 takes that answer as "the
// index is not ready": before, every other template's call then waited out the orders function's 30 seconds of
// re-tries and was kept for up to 15 minutes whenever a fresh-key order was in force (found by tools/bench/swarm.ts).

const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const eve = { ...user("eve"), accessKeyId: "ASIAEXAMPLE000000009" };
const START = "2026-10-10T00:00:00Z";

function managed(id: string, n: number): LiveNightOrder {
  const e = TEMPLATE_REGISTRY.find((x) => x.ok && x.template.id === id);
  if (e === undefined || !e.ok) throw new Error(`no template ${id}`);
  const o = readManagedOrder(
    {
      subtype: "managed",
      template: { id, version: 1, sha256: e.sha256, release: "0.3.0-alpha.3" },
      scope: { accounts: [ACCT], regions: ["us-east-1"] },
      exclude: { principals: [], paths: [] },
      protect: [],
      origin: { mode: "never" },
      caps: { per_hour: 30, per_activation: 10, live: 30 },
      class: "standard",
      box_s: 3600,
      undo: "box_end",
      not_before: START,
      rehearse_until: START,
      expires: "2026-10-30T00:00:00Z",
    },
    Date.parse(START),
  );
  if (o === null) throw new Error("the order does not read");
  return { order: o, order_hash: String(n).repeat(64), effective_at: Date.parse(START) + 3_600_000, reviewed_at: null };
}

function createUser(name: string, at: number): Raw {
  return event({
    userIdentity: eve,
    eventName: "CreateUser",
    readOnly: false,
    eventTime: iso(at),
    eventID: uuid(),
    requestParameters: { userName: name },
    responseElements: {
      user: { arn: `arn:aws:iam::${ACCT}:user/${name}`, userId: `AIDA${name.toUpperCase()}0000000`, userName: name },
    },
  });
}

/** Step 9's ports over an index that holds `indexed`, the fresh-key and fresh-identity orders in force. */
function ports(indexed: readonly string[], trigger: string, deleted: string[]): NightStepPorts {
  const intake = new MemoryStore();
  const lane = new MemoryLane();
  const key = indexKey(T0 + 120_000, 0);
  void intake.putIfAbsent(key, serialiseIndex(T0 + 120_000, [...indexOf(indexed).values()]));
  void intake.putIfAbsent(key.replace("/index/", "/bodies/"), serialiseBodies(T0 + 120_000, [...indexed]));
  lane.putEvents(T0 + 120_000, [...indexed]);
  const queue = [{ receiptHandle: "r1", body: trigger }];
  const entries: DefendEntry[] = [];
  return {
    queues: [
      {
        receive: () => Promise.resolve(queue.splice(0, 10)),
        delete: (h) => {
          deleted.push(...h);
          return Promise.resolve(0);
        },
      },
    ],
    scope: () => ({
      fire_hold: null,
      defend_accounts: [ACCT],
      protected_ids: [],
      orders: [managed("T1-fresh-key", 1), managed("T2-fresh-identity", 2)],
      judge: {
        crown_jewel_accounts: [],
        crown_jewel_resource_accounts: [],
        management_account: null,
        workload_consumer: () => null,
        judge_class: "standard",
        plan_marks: [],
      },
    }),
    intake,
    lane,
    iam: { accessKey: () => Promise.resolve("never"), role: () => Promise.resolve("never") },
    slots: new MemorySlots(),
    append: (draft): Promise<AppendResult> => {
      const entry = { ...draft, seq: entries.length } as unknown as DefendEntry;
      entries.push(entry);
      return Promise.resolve({ ok: true, entry, echo: "ok", head: "written" });
    },
    drafts: {
      put: () => Promise.resolve("written"),
      get: () => Promise.resolve(null),
    },
    entriesFor: () => Promise.resolve([]),
    act: null,
    fired: null,
    recover: null,
    alarm: () => undefined,
    defend_role_arns: [],
    all_firings_per_hour: 20,
    limits: DEFAULT_LIMITS,
    now: () => T0 + 180_000,
    discard: () => false,
  };
}

describe("step 9 reads a managed template's index only for its own events", () => {
  it("judges a new user at once under a fresh-key order, though the key template's witness cannot count it", async () => {
    const trigger = createUser("svcalpha", T0 + 60_000);
    const deleted: string[] = [];
    const r = await drainNight(ports([envelope(trigger)], envelope(trigger), deleted), () => true);
    expect(r.waiting).toBe(0);
    expect(r.received).toBe(1);
    expect(deleted).toEqual(["r1"]);
  });

  it("still keeps a key on its own user the index does not hold yet: only its burst could match, so it waits", async () => {
    const trigger = createAccessKey(eve, null, { eventTime: iso(T0 + 60_000), eventID: uuid() });
    const deleted: string[] = [];
    const r = await drainNight(ports([], envelope(trigger), deleted), () => true);
    expect(r.waiting).toBe(1);
    expect(deleted).toEqual([]);
  });

  it("judges a key minted on another user at once though the index lags: its clause holds on the record", async () => {
    const trigger = createAccessKey(eve, "svcbravo", { eventTime: iso(T0 + 60_000), eventID: uuid() });
    const deleted: string[] = [];
    const r = await drainNight(ports([], envelope(trigger), deleted), () => true);
    expect(r.waiting).toBe(0);
    expect(deleted).toEqual(["r1"]);
  });
});
