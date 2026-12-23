// The sweep bench.
import { pathToFileURL } from "node:url";
import recorded from "../../src/run/__fixtures__/recorded-calls.json" with { type: "json" };
import { VirtualClock } from "../../src/run/__fixtures__/virtual-clock.js";
import { type RecordedCalls, throttleBudget } from "../../src/run/budget.js";
import { type CadenceResult, memoryCadenceStore, runCadence, TICK_PERIOD_MS } from "../../src/run/tick.js";

export interface EstateShape {
  accounts: number;
  account_regions: number;
  clusters: number;
}

// the predecessor's full run took about 7 minutes on 4 accounts, 68 account-regions and 5 clusters.
export const PREDECESSOR = Object.freeze({
  accounts: 4,
  account_regions: 68,
  clusters: 5,
  measured_wall_s: 420,
  lookup_window_s: 60,
});

export interface SweepModel {
  // Seconds one account-region holds a region slot: the lookup window, which the other collectors finish inside.
  per_scope_s: number;
  // The run's per-account region concurrency (config.yaml budget.region_concurrency, default 4).
  region_concurrency: number;
  // Each account's global reads (IAM, Organizations), once.
  per_account_global_s: number;
  // Each cluster's reads; clusters are read one after another.
  per_cluster_s: number;
  // Boot, preflight, self-checks, rules, render and persist.
  fixed_s: number;
}

// The seconds the events reader spends in one scope as the recording has it: the slowest full-profile row.
const RECORDED_LOOKUP_S = Math.max(
  ...throttleBudget(recorded.rows as RecordedCalls[])
    .rows.filter((r) => r.profile === "full")
    .map((r) => r.seconds),
);

export const SWEEP_MODEL: SweepModel = Object.freeze({
  per_scope_s: RECORDED_LOOKUP_S,
  region_concurrency: 4,
  per_account_global_s: 30,
  per_cluster_s: 15,
  fixed_s: 30,
});

// Accounts run side by side (each has its own call budget and region slots); an account's regions run in waves of
// region_concurrency; clusters follow.
export function sweepWallSeconds(shape: EstateShape, m: SweepModel): number {
  if (shape.accounts < 1) return m.fixed_s + shape.clusters * m.per_cluster_s;
  const perAccount = Math.ceil(shape.account_regions / shape.accounts);
  const waves = Math.ceil(perAccount / m.region_concurrency);
  return waves * m.per_scope_s + m.per_account_global_s + shape.clusters * m.per_cluster_s + m.fixed_s;
}

// One pod on the hour: a one-minute tick, then a sweep of the given length, with the cadence keeping the marks.
export function benchCadence(sweepMs: number, tickMs = 60_000): Promise<CadenceResult> {
  const start = Date.parse("2026-10-20T10:00:00Z");
  const clock = new VirtualClock(start);
  return clock.drive(
    runCadence({
      clock,
      items: ["tick", "full"],
      store: memoryCadenceStore({ v: 1, last_tick_mark: start - TICK_PERIOD_MS, overrun_streak: 0 }),
      tick: async () => {
        await clock.sleep(tickMs);
        return "ok";
      },
      run: async () => {
        const due = clock.now();
        await clock.sleep(sweepMs);
        return { outcome: "ran", due_ms: due };
      },
    }),
  );
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const wall = sweepWallSeconds(PREDECESSOR, SWEEP_MODEL);
  const cadence = await benchCadence(wall * 1000);
  process.stdout.write(
    `${JSON.stringify({ estate: PREDECESSOR, model: SWEEP_MODEL, wall_s: wall, ticks: cadence.ticks.length, signals: cadence.signals.length })}\n`,
  );
}
