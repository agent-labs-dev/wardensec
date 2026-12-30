import { describe, expect, it } from "vitest";
import { CLOUDTRAIL_EVENTS_RPS } from "../aws/ratelimit.js";
import golden from "../obs/__fixtures__/telemetry.golden.json" with { type: "json" };
import recorded from "./__fixtures__/recorded-calls.json" with { type: "json" };
import {
  type BudgetApi,
  CALLS_PER_DESCRIBE,
  PLANNING_RPS,
  type RecordedCalls,
  SCOPE_BUDGET_S,
  simulatedSeconds,
  throttleBudget,
  worstTickScopeSeconds,
} from "./budget.js";
import { REFRESH_MAX_PER_SCOPE, REFRESH_TABLE } from "./refresh.js";
import { TICK_WALL } from "./tick.js";

const rows = recorded.rows as RecordedCalls[];

// The sweep's per-scope LookupEvents as the telemetry golden counts them: the mean over the events cells, or the
// slowest cell's wall at the reader's rate, whichever is more. A change that adds a lookup family moves the golden; the
// recorded rows must follow it, so the budget breach shows here and not as a customer's throttling.
const events = golden.collect.by_collector["cloudtrail-events"];
const goldenLookupsPerScope = Math.max(
  Math.ceil(events.api_calls / events.cells),
  Math.ceil((events.duration_ms_max / 1000) * CLOUDTRAIL_EVENTS_RPS),
);

describe("the throttle budget, from recorded call counts", () => {
  it("every recorded scope fits its profile's budget", () => {
    const r = throttleBudget(rows);
    expect(r.over).toEqual([]);
    expect(r.rows).toHaveLength(rows.length);
  });

  it("the recorded sweep rows follow the telemetry golden's lookup count per scope", () => {
    expect(events.cells).toBeGreaterThan(0);
    const full = rows.filter((r) => r.profile === "full");
    expect(full.length).toBeGreaterThan(0);
    for (const r of full) expect(r.calls["cloudtrail:LookupEvents"]).toBe(goldenLookupsPerScope);
  });

  it("the sweep uses 96.5 of 120 simulated seconds per scope at two lookups per second", () => {
    expect(PLANNING_RPS["cloudtrail:LookupEvents"]).toBe(CLOUDTRAIL_EVENTS_RPS);
    const full = throttleBudget(rows).rows.filter((r) => r.profile === "full");
    expect(full.map((r) => r.seconds)).toEqual([96.5, 96.5]);
    expect(full.every((r) => r.budget === SCOPE_BUDGET_S.full)).toBe(true);
  });

  it("the tick adds no lookup: its source is the lane, so it never spends a scope's LookupEvents budget", () => {
    for (const row of rows.filter((r) => r.profile === "tick"))
      expect(row.calls["cloudtrail:LookupEvents"]).toBeUndefined();
    for (const rule of REFRESH_TABLE.values()) expect(rule.api).not.toBe("cloudtrail:LookupEvents");
  });

  it("a tick at its refresh cap still fits its scope budget, which fits inside the tick's p95 wall", () => {
    expect(worstTickScopeSeconds()).toBeLessThanOrEqual(SCOPE_BUDGET_S.tick);
    expect(SCOPE_BUDGET_S.tick * 1000).toBeLessThan(TICK_WALL.p95_ms);
    // The costliest describe is a user: six IAM calls at 10 rps, so a scope at its cap of 40 spends 24 seconds.
    expect(worstTickScopeSeconds()).toBe(
      REFRESH_MAX_PER_SCOPE *
        Math.max(...[...REFRESH_TABLE.values()].map((r) => (CALLS_PER_DESCRIBE[r.api] ?? 1) / PLANNING_RPS[r.api])),
    );
    expect(worstTickScopeSeconds()).toBe(24);
  });

  it("has a planning rate for every API the refresh can call", () => {
    for (const rule of REFRESH_TABLE.values()) expect(PLANNING_RPS[rule.api]).toBeGreaterThan(0);
  });

  it("flags a scope over its budget, and refuses an API it has no rate for", () => {
    const over = throttleBudget([{ profile: "full", scope: "s", calls: { "cloudtrail:LookupEvents": 241 } }]);
    expect(over.over.map((r) => [r.scope, r.seconds])).toEqual([["s", 120.5]]);
    expect(() => simulatedSeconds({ "sts:AssumeRole": 1 } as Partial<Record<BudgetApi, number>>)).toThrow(/rate/);
  });
});
