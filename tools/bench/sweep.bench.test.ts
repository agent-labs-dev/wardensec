import { describe, expect, it } from "vitest";
import { SCOPE_BUDGET_S } from "../../src/run/budget.js";
import { SWEEP_WALL, TICK_PERIOD_MS } from "../../src/run/tick.js";
import { benchCadence, PREDECESSOR, SWEEP_MODEL, sweepWallSeconds } from "./sweep.bench.js";

describe("the sweep bench (offline; the cloud wall time is owed)", () => {
  it("models the predecessor's estate at about its measured 7 minutes, at its own lookup window", () => {
    const wall = sweepWallSeconds(PREDECESSOR, { ...SWEEP_MODEL, per_scope_s: PREDECESSOR.lookup_window_s });
    expect(Math.abs(wall - PREDECESSOR.measured_wall_s)).toBeLessThanOrEqual(90);
  });

  it("holds a sweep of the predecessor's size, at this build's recorded lookups, inside the sweep's p95", () => {
    expect(sweepWallSeconds(PREDECESSOR, SWEEP_MODEL) * 1000).toBeLessThan(SWEEP_WALL.p95_ms);
  });

  it("charges each account-region the events reader's recorded lookup time, which fits its window", () => {
    expect(SWEEP_MODEL.per_scope_s).toBeGreaterThan(0);
    expect(SWEEP_MODEL.per_scope_s).toBeLessThanOrEqual(SCOPE_BUDGET_S.full);
  });

  it("grows with regions per account, not with accounts (accounts run side by side)", () => {
    const one = sweepWallSeconds({ accounts: 1, account_regions: 17, clusters: 0 }, SWEEP_MODEL);
    const four = sweepWallSeconds({ accounts: 4, account_regions: 68, clusters: 0 }, SWEEP_MODEL);
    expect(four).toBe(one);
  });

  it("an hourly sweep of the predecessor's size keeps every tick on its mark", async () => {
    const r = await benchCadence(sweepWallSeconds(PREDECESSOR, SWEEP_MODEL) * 1000);
    expect(r.signals).toEqual([]);
    expect(r.ticks.every((t) => t.late_ms === 0)).toBe(true);
  });

  it("a sweep at its 45-minute hard wall still keeps every tick, and does not overrun the hour", async () => {
    const r = await benchCadence(SWEEP_WALL.hard_ms);
    // Every tick mark inside the wall, from the first: 45 minutes of 5-minute ticks is marks 0 to 9.
    const marks = Array.from({ length: Math.floor(SWEEP_WALL.hard_ms / TICK_PERIOD_MS) + 1 }, (_, i) => i);
    expect(r.ticks.map((t) => (t.mark - (r.ticks[0]?.mark ?? 0)) / TICK_PERIOD_MS)).toEqual(marks);
    expect(r.signals).toEqual([]);
  });
});
