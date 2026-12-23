import { describe, expect, it } from "vitest";
import { cycleId, type LaneReceipt, parseReceipt, ReceiptTally, receiptKey, serialiseReceipt } from "./receipt.js";

// LaneReceipt (step 5): one per cycle, written once, chained into the run ledger by the next tick.

const START = Date.UTC(2026, 9, 20, 8, 5, 0);

describe("cycle ids and the receipt's key", () => {
  it("a cycle id is its start in UTC seconds and a random suffix; the key sits under the start hour", () => {
    const id = cycleId(START, "0a1b2c3d");
    expect(id).toBe("20261020T080500Z-0a1b2c3d");
    expect(receiptKey(id)).toBe("lane/receipts/2026/10/20/08/20261020T080500Z-0a1b2c3d.json");
    expect(() => cycleId(START, "XYZ")).toThrow();
    expect(() => receiptKey("../../etc")).toThrow();
  });
});

describe("the tally counts what the cycle did and nothing else", () => {
  it("adds per-scope counts, the newest event time, the oldest message age and the hits by rule", () => {
    const t = new ReceiptTally("20261020T080500Z-0a1b2c3d", START);
    t.received(3, 40_000);
    t.accepted("111122223333", "us-east-1", "2026-10-20T08:04:00Z");
    t.accepted("111122223333", "us-east-1", "2026-10-20T08:04:30Z");
    t.accepted("444455556666", "eu-west-1", null);
    t.persisted(3);
    t.rejected(1);
    t.deleted(4);
    t.hit("LR-03");
    t.hit("LR-03");
    t.hit("LR-01");
    t.handedOff({ casesSeeded: 2, plansRequested: 1, budgetStops: 0 });
    const r = t.finish(START + 270_000);
    expect(r).toEqual<LaneReceipt>({
      cycle_id: "20261020T080500Z-0a1b2c3d",
      started: "2026-10-20T08:05:00Z",
      ended: "2026-10-20T08:09:30Z",
      received: 3,
      persisted: 3,
      deleted: 4,
      rejected: 1,
      oldest_age_s: 40,
      newest_event_time: "2026-10-20T08:04:30Z",
      per_scope: [
        { account: "111122223333", region: "us-east-1", count: 2, newest: "2026-10-20T08:04:30Z" },
        { account: "444455556666", region: "eu-west-1", count: 1, newest: null },
      ],
      hits_by_rule: { "LR-01": 1, "LR-03": 2 },
      cases_seeded: 2,
      plans_requested: 1,
      budget_stops: 0,
    });
  });

  it("an empty cycle is a receipt of zeros with no newest time, never no receipt", () => {
    const r = new ReceiptTally("20261020T080500Z-0a1b2c3d", START).finish(START + 1_000);
    expect(r).toMatchObject({ received: 0, oldest_age_s: 0, newest_event_time: null, per_scope: [], hits_by_rule: {} });
  });

  it("refuses a rule id off its shape: a label is never estate text", () => {
    expect(() => new ReceiptTally("20261020T080500Z-0a1b2c3d", START).hit("LR-01\nFAKE 1")).toThrow();
  });
});

describe("serialize and parse", () => {
  it("round-trips byte for byte through the strict reader; a changed or extra field is refused", () => {
    const t = new ReceiptTally("20261020T080500Z-0a1b2c3d", START);
    t.received(1, 1_000);
    t.accepted("111122223333", "us-east-1", "2026-10-20T08:04:00Z");
    t.hit("LR-08");
    const r = t.finish(START + 2_000);
    const text = serialiseReceipt(r);
    expect(parseReceipt(text)).toEqual(r);
    expect(serialiseReceipt(parseReceipt(text) as LaneReceipt)).toBe(text);
    expect(parseReceipt(text.replace('"received":1', '"received":-1'))).toBeNull();
    expect(parseReceipt(text.replace('{"budget_stops"', '{"extra":1,"budget_stops"'))).toBeNull();
    expect(parseReceipt(`${text} `)).toBeNull();
    expect(parseReceipt("{")).toBeNull();
  });
});

describe("a start-up cycle's receipt", () => {
  const faults = (startup: number) => ({ receive: 0, persist: 0, delete: 0, fetch: 0, startup });
  it("says how many receives the proxy refused at start-up, apart from receive faults, and reads back", () => {
    const r = new ReceiptTally("20261020T080500Z-0a1b2c3d", START).finish(START + 1_000, faults(5));
    expect(r.startup_refused).toBe(5);
    expect(r.receive_fault).toBeUndefined();
    expect(parseReceipt(serialiseReceipt(r))).toEqual(r);
    const none = new ReceiptTally("20261020T080500Z-0a1b2c3d", START).finish(START + 1_000, faults(0));
    expect(serialiseReceipt(none)).not.toContain("startup_refused");
    const text = serialiseReceipt(r);
    expect(parseReceipt(text.replace('"startup_refused":5', '"startup_refused":0'))).toBeNull();
    const since = new ReceiptTally("20261020T080500Z-0a1b2c3d", START).finish(START + 1_000, {
      ...faults(5),
      refusedSince: START - 60_000,
    });
    expect(since.refused_since).toBe("2026-10-20T08:04:00Z");
    expect(parseReceipt(serialiseReceipt(since))).toEqual(since);
    expect(parseReceipt(serialiseReceipt(since).replace("2026-10-20T08:04:00Z", "yesterday"))).toBeNull();
  });
});
