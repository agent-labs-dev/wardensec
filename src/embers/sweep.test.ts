import { CloudTrailClient, LookupEventsCommand, type LookupEventsCommandInput } from "@aws-sdk/client-cloudtrail";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { lookupRow } from "../collectors/aws/__fixtures__/assume-role-event.js";
import { FakeClock } from "../collectors/aws/__fixtures__/clock.js";
import { makeCtx, offlineClients, throttled } from "../collectors/aws/__fixtures__/context.js";
import { collectCloudTrailEvents } from "../collectors/aws/cloudtrail-events.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import { buildMatchSet, emberKeyCoverage, unsweptKeyCoverage } from "./match.js";
import { emberHash, type SecretEmber } from "./registry.js";
import { KEY_SWEEP_MAX, KEY_SWEEP_PAGES, type ListedKey, planKeySweep } from "./sweep.js";

// uniform key sweep: every Active key alike, in a per-run shuffled order, capped, with the keys over the cap a declared
// gap.

const SALT = "5e".repeat(32);
const keyId = (i: number): string => `AKIA${String(i).padStart(16, "0")}`;
const listing = (n: number, status = "Active"): ListedKey[] =>
  Array.from({ length: n }, (_, i) => ({ AccessKeyId: keyId(i), Status: status }));

describe("planKeySweep", () => {
  it("sweeps every Active long-term key once; inactive, session and malformed keys are not keys to sweep", () => {
    const keys: ListedKey[] = [
      ...listing(3),
      { AccessKeyId: keyId(1), Status: "Active" },
      { AccessKeyId: keyId(9), Status: "Inactive" },
      { AccessKeyId: "ASIA0000000000000001", Status: "Active" },
      { AccessKeyId: "AKIA-not-a-key", Status: "Active" },
      { Status: "Active" },
    ];
    const plan = planKeySweep(keys, "run-1");
    expect([...plan.order].sort()).toEqual([keyId(0), keyId(1), keyId(2)]);
    expect(plan).toMatchObject({ active: 3, over_cap: 0 });
  });

  it("uniform order: fixed for a seed whatever the listing order, and different from run to run", () => {
    const keys = listing(40);
    const a = planKeySweep(keys, "run-1").order;
    expect(planKeySweep([...keys].reverse(), "run-1").order).toEqual(a);
    expect(planKeySweep(keys, "run-2").order).not.toEqual(a);
    // Not the listing order, nor its reverse: a shuffle.
    expect(a).not.toEqual(keys.map((k) => k.AccessKeyId));
    expect(a).not.toEqual(keys.map((k) => k.AccessKeyId).reverse());
  });

  it("cap: at most KEY_SWEEP_MAX (200) keys a run; the rest are the declared gap", () => {
    expect(KEY_SWEEP_MAX).toBe(200);
    const plan = planKeySweep(listing(250), "run-1");
    expect(plan.order).toHaveLength(200);
    expect(plan).toMatchObject({ active: 250, over_cap: 50 });
    expect(new Set(plan.order).size).toBe(200);
    expect(() => planKeySweep(listing(2), "run-1", 201)).toThrow(RangeError);
    expect(() => planKeySweep(listing(2), "run-1", 0)).toThrow(RangeError);
    expect(() => planKeySweep(listing(2), "")).toThrow(RangeError);
  });

  it("gap moves: over many runs every key is swept, and no key is always left out", () => {
    const keys = listing(250);
    const swept = new Map<string, number>();
    const runs = 60;
    for (let r = 0; r < runs; r += 1) {
      for (const id of planKeySweep(keys, `run-${r}`).order) swept.set(id, (swept.get(id) ?? 0) + 1);
    }
    expect(swept.size).toBe(250);
    // Each key's share of runs sits near 200/250 = 0.8: no key is favoured or starved by the order.
    for (const n of swept.values()) {
      expect(n / runs).toBeGreaterThan(0.5);
      expect(n / runs).toBeLessThanOrEqual(1);
    }
  });
});

describe("emberKeyCoverage", () => {
  const ember: SecretEmber = { kind: "access_key", id: keyId(7) };
  const h = emberHash(SALT, "access_key", ember.id);
  const set = buildMatchSet(SALT, [{ kind: "access_key", h }], [ember]);

  it("observed when the ember key was swept and answered, by hash only", () => {
    const plan = planKeySweep(listing(10), "run-1");
    const swept = plan.order.map((id) => ({ id, rows: id === ember.id ? 2 : 0, observed: true }));
    const cov = emberKeyCoverage(set, plan, swept);
    expect(cov).toEqual([{ h, state: "observed", rows: 2 }]);
    expect(JSON.stringify(cov)).not.toContain(ember.id);
  });

  it("over_cap, unread and not_listed are UNOBSERVED with their reason", () => {
    const keys = listing(250);
    // A seed that leaves the ember over the cap.
    let seed = 0;
    while (planKeySweep(keys, `s${seed}`).order.includes(ember.id)) seed += 1;
    const over = planKeySweep(keys, `s${seed}`);
    expect(emberKeyCoverage(set, over, [])).toEqual([{ h, state: "unobserved", reason: "over_cap" }]);

    const plan = planKeySweep(listing(10), "run-1");
    const unread = plan.order.map((id) => ({ id, rows: 0, observed: false, stop: "SecondsBudget" }));
    expect(emberKeyCoverage(set, plan, unread)).toEqual([
      { h, state: "unobserved", reason: "unread", stop: "SecondsBudget" },
    ]);

    const inactive = planKeySweep([...listing(5), { AccessKeyId: ember.id, Status: "Inactive" }], "run-1");
    expect(emberKeyCoverage(set, inactive, [])).toEqual([{ h, state: "unobserved", reason: "not_listed" }]);
  });

  it("no access-key ember, no coverage rows", () => {
    expect(emberKeyCoverage(buildMatchSet(SALT, [], null), planKeySweep(listing(3), "r"), [])).toEqual([]);
  });
});

describe("cloudtrail-events key sweep", () => {
  const ct = mockClient(CloudTrailClient);
  const NOW = "2026-09-08T06:00:00.000Z";
  beforeEach(() => ct.reset());
  afterEach(() => ct.reset());

  function sweepCalls(): LookupEventsCommandInput[] {
    return ct
      .commandCalls(LookupEventsCommand)
      .map((c) => c.args[0].input)
      .filter((i) => i.LookupAttributes?.[0]?.AttributeKey === "AccessKeyId");
  }

  it("looks up every planned key once, in the plan's order, each request alike but for the key", async () => {
    const used = keyId(3);
    ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
      const a = input.LookupAttributes?.[0];
      if (a?.AttributeKey === "AccessKeyId" && a.AttributeValue === used) {
        return {
          Events: [lookupRow("eeeeeeee-0000-4000-8000-000000000001", "GetCallerIdentity", "2026-09-08T05:00:00Z")],
        };
      }
      return { Events: [] };
    });
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const plan = planKeySweep(listing(12), "run-1");
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 900,
      now: NOW,
      key_sweep: plan,
    });
    const calls = sweepCalls();
    expect(calls.map((c) => c.LookupAttributes?.[0]?.AttributeValue)).toEqual([...plan.order]);
    const shapes = new Set(
      calls.map((c) =>
        JSON.stringify({ ...c, LookupAttributes: [{ ...c.LookupAttributes?.[0], AttributeValue: "_" }] }),
      ),
    );
    expect(shapes.size).toBe(1);
    expect(r.key_sweep).toMatchObject({ planned: 12, active: 12, over_cap: 0 });
    expect(r.key_sweep?.keys.every((k) => k.observed)).toBe(true);
    expect(r.key_sweep?.keys.find((k) => k.id === used)?.rows).toBe(1);
    expect(r.key_sweep?.keys.filter((k) => k.rows > 0)).toHaveLength(1);
    expect(r.receipt.status).toBe("OK");
    expect(KEY_SWEEP_PAGES).toBe(1);
  });

  it("no plan, no AccessKeyId lookup", async () => {
    ct.on(LookupEventsCommand).resolves({ Events: [] });
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 900,
      now: NOW,
    });
    expect(sweepCalls()).toEqual([]);
    expect(r.key_sweep).toBeUndefined();
  });

  it("a slice deadline leaves the rest of the plan unread with its stop, and the receipt PARTIAL", async () => {
    const clock = new FakeClock();
    ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
      if (input.LookupAttributes?.[0]?.AttributeKey === "AccessKeyId") clock.advance(5_000);
      return { Events: [] };
    });
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION, clock });
    const plan = planKeySweep(listing(30), "run-1");
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
      key_sweep: plan,
    });
    const keys = r.key_sweep?.keys ?? [];
    expect(keys).toHaveLength(30);
    const unread = keys.filter((k) => !k.observed);
    expect(unread.length).toBeGreaterThan(0);
    expect(unread.every((k) => k.stop === "SecondsBudget")).toBe(true);
    // Unread keys are the tail of the plan: the order decides who is cut, not the key.
    expect(keys.findIndex((k) => !k.observed)).toBe(keys.length - unread.length);
    expect(r.receipt.status).toBe("PARTIAL");
    // The slices after ember_probe still ran.
    expect(r.families.find((f) => f.family === "exposure")).toMatchObject({ started: true, exhausted: true });
  });

  it("throttled sweep lookups count toward the slice's starve signal", async () => {
    ct.on(LookupEventsCommand).callsFake((input: LookupEventsCommandInput) => {
      if (input.LookupAttributes?.[0]?.AttributeKey === "AccessKeyId") throw throttled();
      return { Events: [] };
    });
    const { ctx, sink } = makeCtx({ region: GLOBAL_REGION });
    const r = await collectCloudTrailEvents(ctx, { clients: offlineClients() }, sink, {
      lookup_seconds_per_scope: 120,
      now: NOW,
      key_sweep: planKeySweep(listing(2), "run-1"),
    });
    expect(r.key_sweep?.keys.some((k) => !k.observed)).toBe(true);
    expect(r.pressure.starved?.throttles ?? 0).toBeGreaterThan(0);
  });
});

// a run that read no key listing for an account sweeps nothing there, and says so for every ember key.
describe("unsweptKeyCoverage", () => {
  it("marks every watched access-key ember unread with the stop that says why, and no other kind", () => {
    const salt = "c3".repeat(32);
    const key = "AKIAEMBERKEY00000001";
    const role = "arn:aws:iam::123456789012:role/ops/backup-restore";
    const watch = [
      { kind: "access_key" as const, h: emberHash(salt, "access_key", key) },
      { kind: "role" as const, h: emberHash(salt, "role", role) },
    ];
    const set = buildMatchSet(salt, watch, null);
    expect(unsweptKeyCoverage(set, "ByProfile")).toEqual([
      { h: emberHash(salt, "access_key", key), state: "unobserved", reason: "unread", stop: "ByProfile" },
    ]);
    expect(JSON.stringify(unsweptKeyCoverage(set, "ReadFailed"))).not.toContain(key);
  });
});
