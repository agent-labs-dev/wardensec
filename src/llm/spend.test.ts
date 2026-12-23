import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseUnknown } from "../json/parse.js";
import type { LlmCall } from "../model/ledger.js";
import { RELEASE_FILES_V2 } from "../release/files.js";
import { INSTANCE } from "../state/__fixtures__/fakes.js";
import { DAY, HOUR, ledgerRig, NOW, spent } from "./__fixtures__/ledger-window.js";
import {
  callCostUsd,
  dayStartMs,
  deriveDaySpend,
  intelBlockOf,
  listCostUsd,
  loadModelPrices,
  MODEL_PRICES_FILE,
  parseModelPrices,
  SpendBreaker,
  utcDayKey,
} from "./spend.js";

describe("spend breaker", () => {
  it("trips at 80 % (T4 skipped) and 100 % (all skipped) of the run cap", () => {
    const b = new SpendBreaker({ run_cap_usd: 1, day_cap_usd: 2 }, () => new Date("2026-09-08T06:00:00Z"));
    expect(b.state("r1")).toBe("closed");
    expect(b.allows("r1", "T4")).toBe(true);
    b.record("r1", 0.8);
    expect(b.state("r1")).toBe("warn");
    expect(b.allows("r1", "T4")).toBe(false);
    expect(b.allows("r1", "T2")).toBe(true);
    b.record("r1", 0.2);
    expect(b.state("r1")).toBe("open");
    expect(b.allows("r1", "T2")).toBe(false);
    expect(b.runTotal("r1")).toBeCloseTo(1);
  });

  it("applies the day cap across runs and forgets yesterday", () => {
    let now = new Date("2026-09-08T06:00:00Z");
    const b = new SpendBreaker({ run_cap_usd: 1, day_cap_usd: 1.5 }, () => now);
    b.record("r1", 0.9);
    b.record("r2", 0.7);
    expect(b.dayTotal()).toBeCloseTo(1.6);
    expect(b.allows("r3", "T2")).toBe(false);
    now = new Date("2026-09-09T06:00:00Z");
    b.record("r4", 0.1);
    expect(b.dayTotal()).toBeCloseTo(0.1);
    expect(b.allows("r4", "T2")).toBe(true);
    expect(utcDayKey(now)).toBe("2026-09-09");
  });

  it("refuses a call the run cannot afford, not merely one it has already overspent on", () => {
    const b = new SpendBreaker({ run_cap_usd: 1, day_cap_usd: 2 }, () => new Date("2026-09-08T06:00:00Z"));
    b.record("r1", 0.61);
    // 61 % spent: `allows` says yes, and a $0.76 rung would end the run at 137 % of its cap — which is what
    // one did. `affords` reads the rung's own price against what is left.
    expect(b.allows("r1", "T2")).toBe(true);
    expect(b.affords("r1", "T2", 0.76)).toBe(false);
    expect(b.affords("r1", "T2", 0.3)).toBe(true);
    expect(b.headroom("r1")).toBeCloseTo(0.39);
    // The day cap binds the same way, across runs.
    b.record("r2", 1.2);
    expect(b.headroom("r1")).toBeCloseTo(0.19);
    expect(b.affords("r1", "T2", 0.3)).toBe(false);
    expect(() => b.affords("r1", "T2", -1)).toThrow(RangeError);
  });

  it("rejects bad caps and negative spend", () => {
    expect(() => new SpendBreaker({ run_cap_usd: 0, day_cap_usd: 1 })).toThrow(RangeError);
    expect(() => new SpendBreaker({ run_cap_usd: 2, day_cap_usd: 1 })).toThrow(RangeError);
    const b = new SpendBreaker({ run_cap_usd: 1, day_cap_usd: 2 });
    expect(() => b.record("r", -1)).toThrow(RangeError);
    expect(() => b.record("r", Number.NaN)).toThrow(RangeError);
  });
});

// List prices and the derived day spend.
describe("list prices and the derived day spend", () => {
  const prices = loadModelPrices();
  const call = (patch: Partial<LlmCall> = {}): LlmCall => ({
    tier: "T2",
    model: "anthropic.claude-sonnet-4-5-20250929-v1:0",
    provider_name: "bedrock",
    upstream_id: "u1",
    input_sha256: "a".repeat(64),
    output_sha256: "b".repeat(64),
    tokens_in: 100_000,
    tokens_out: 10_000,
    usd: 0,
    cached: false,
    accepted: true,
    ...patch,
  });

  it("ships a dated list price for every model id models.lock pins", () => {
    // the lock is version 3, one Bedrock allowlist per role; every allowed id is a pinned id.
    const lock = parseUnknown(readFileSync(new URL("../../models.lock", import.meta.url), "utf8")) as {
      roles: Record<string, { allow: string[] }>;
    };
    const pinned = Object.values(lock.roles).flatMap((r) => r.allow);
    expect(pinned.length).toBeGreaterThan(0);
    for (const id of pinned) expect(prices.models[id], id).toBeDefined();
    expect(RELEASE_FILES_V2).toContain(MODEL_PRICES_FILE);
  });

  it("recomputes list cost from tokens, and counts the larger of list and stated cost", () => {
    const row = prices.models["anthropic.claude-sonnet-4-5-20250929-v1:0"];
    if (row === undefined) throw new Error("no row");
    const list = (100_000 * row.input + 10_000 * row.output) / 1_000_000;
    expect(listCostUsd(prices, call())).toBeCloseTo(list);
    // A provider that states less than list price cannot move the caps.
    expect(callCostUsd(prices, call({ usd: 0.0001 }))).toBeCloseTo(list);
    expect(callCostUsd(prices, call({ usd: list * 2 }))).toBeCloseTo(list * 2);
    expect(callCostUsd(prices, call({ cached: true, usd: 0 }))).toBe(0);
    expect(listCostUsd(prices, call({ model: "vendor/unpriced" }))).toBeNull();
    expect(intelBlockOf(prices, { calls: [call(), call({ cached: true })], canary: { hit: 0 } })).toEqual({
      usd: expect.closeTo(list, 9),
      canary: { hits: [] },
    });
    expect(intelBlockOf(prices, { calls: [], canary: { hit: 1 } }).canary.hits).toEqual([
      { subject: "model", kind: "unclassified" },
    ]);
  });

  it("refuses a malformed price list", () => {
    expect(() => parseModelPrices('{"v":1,"currency":"EUR","per_tokens":1000000,"models":{}}')).toThrow();
    expect(() =>
      parseModelPrices(
        '{"v":1,"currency":"USD","per_tokens":1000000,"models":{"a/b":{"as_of":"x","input":1,"output":1}}}',
      ),
    ).toThrow();
  });

  it("sums today's chained records by AWS ingestion time; an inflated spend file is ignored", async () => {
    const r = ledgerRig();
    r.append(NOW - DAY, spent(5));
    r.append(Date.parse("2026-10-19T00:30:00Z"), spent(0.25));
    r.append(NOW - HOUR, spent(0.5));
    r.bucket.putJson(`wardensec/${INSTANCE}/spend/2026-10-19.json`, { usd: 9999 });
    const w = await r.ledger.chainedSince(r.head(), dayStartMs(NOW));
    expect(w.complete).toBe(true);
    const day = deriveDaySpend(w, NOW);
    expect(day).toEqual({ ok: true, day: "2026-10-19", usd: 0.75, gb: 0, chats: new Map() });
    expect(r.trace.some((t) => t.startsWith("s3:") && t.includes("/spend/"))).toBe(false);
    // The breaker counts it toward today's cap, and only today's.
    if (!day.ok) throw new Error("no day");
    const b = new SpendBreaker(
      { run_cap_usd: 1, day_cap_usd: 1, prior_day: { day: day.day, usd: day.usd } },
      () => new Date(NOW),
    );
    expect(b.dayTotal()).toBeCloseTo(0.75);
    expect(b.affords("r1", "T2", 0.3)).toBe(false);
    expect(b.affords("r1", "T2", 0.2)).toBe(true);
  });

  it("an unreadable or broken ledger means no call: no spend answer", async () => {
    const r = ledgerRig();
    r.append(NOW - DAY, spent(0));
    const lost = r.append(NOW - 2 * HOUR, spent(0.1));
    r.append(NOW - HOUR, spent(0.1));
    r.group.streams.delete(`${INSTANCE}/${lost.run_id}`);
    expect(deriveDaySpend(await r.ledger.chainedSince(r.head(), dayStartMs(NOW)), NOW)).toEqual({ ok: false });
    r.group.failDescribe = new Error("throttled");
    await expect(r.ledger.chainedSince(r.head(), dayStartMs(NOW))).rejects.toThrow();
  });
});

// Every per-day ceiling holds across the day's runs, so the day block carries the agents' follow-up
// GB and each keeper's chat use beside the dollars, summed over today's chained records only.
describe("the day block beyond dollars", () => {
  it("sums today's follow-up GB and each keeper's chat dollars and turns", async () => {
    const r = ledgerRig();
    r.append(NOW - DAY, { ...spent(1), gb: 40, chats: [{ keeper: "k1", usd: 3, turns: 30 }] });
    r.append(NOW - 2 * HOUR, { ...spent(0.5), gb: 2.5, chats: [{ keeper: "k1", usd: 0.5, turns: 4 }] });
    r.append(NOW - HOUR, {
      ...spent(0.25),
      gb: 1,
      chats: [
        { keeper: "k1", usd: 0.25, turns: 1 },
        { keeper: "k2", usd: 1, turns: 2 },
      ],
    });
    r.append(NOW - HOUR / 2, spent(0.1));
    const day = deriveDaySpend(await r.ledger.chainedSince(r.head(), dayStartMs(NOW)), NOW);
    if (!day.ok) throw new Error("no day");
    expect(day.gb).toBe(3.5);
    expect(day.chats).toEqual(
      new Map([
        ["k1", { usd: 0.75, turns: 5 }],
        ["k2", { usd: 1, turns: 2 }],
      ]),
    );
  });
});
