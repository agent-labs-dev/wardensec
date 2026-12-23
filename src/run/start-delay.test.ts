import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { limitsOf } from "../collectors/budget.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { kernelDefaultPolicy } from "../config/ledger-policy.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { SnapshotManifest, stateKeys } from "../model/manifest.js";
import { RUN_LATE_GRACE_S } from "../plane/constants.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  installAwsMocks,
  makeOfflineEstate,
  RunClock,
} from "./__fixtures__/estate.js";
import { STEP_WALL_MS, stepBudgets } from "./budgets.js";
import { RUN_ACTIVE_DEADLINE_MS } from "./gate.js";
import type { GateContext, RunGate } from "./lifecycle.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";
import {
  drawStartDelaySeconds,
  START_DELAY_DRAW_MAX_S,
  START_DELAY_MAX_S,
  startDelayApplies,
  withStartDelay,
} from "./start-delay.js";

// a scheduled full run starts after a random delay of 0 to 30 minutes drawn from the crypto RNG and recorded in the
// manifest, so a reader of the CronJob schedule cannot time a window between two snapshots. A person's run (manual,
// break-glass) and the hourly log profile start at once.

function gateCtx(profile: "full" | "log", clock = new RunClock()): GateContext {
  return {
    run: { config: { config: { scan: { profile } } }, clock },
    log: createObsLogger({ level: "silent" }),
  } as unknown as GateContext;
}

const due =
  (trigger: "scheduled" | "manual" | "break_glass"): RunGate =>
  () =>
    Promise.resolve({ run: true, trigger, sentence: "due" });

describe("start delay bounds", () => {
  it("is at most 25 minutes, inside the late grace and inside the Job's deadline with every full scan's wall", () => {
    expect(START_DELAY_MAX_S).toBe(30 * 60);
    expect(START_DELAY_DRAW_MAX_S).toBe(25 * 60);
    expect(START_DELAY_DRAW_MAX_S).toBeLessThan(RUN_LATE_GRACE_S);
    // Only a scheduled full scan waits, so its own walls are the ones that must fit beside the delay.
    const walls = stepBudgets(limitsOf(kernelDefaultPolicy().policy), "full").reduce((a, b) => a + (b.wall_ms ?? 0), 0);
    expect(START_DELAY_DRAW_MAX_S * 1000 + walls).toBeLessThan(RUN_ACTIVE_DEADLINE_MS);
    expect(walls).toBe(Object.values(STEP_WALL_MS).reduce<number>((a, b) => a + (b ?? 0), 0) + 5 * 60_000);
  });

  it("draws whole seconds from 0 to 30 minutes inclusive through the crypto RNG", () => {
    const asked: [number, number][] = [];
    expect(
      drawStartDelaySeconds((min, max) => {
        asked.push([min, max]);
        return 1234;
      }),
    ).toBe(1234);
    expect(asked).toEqual([[0, START_DELAY_DRAW_MAX_S + 1]]);
    const draws = Array.from({ length: 200 }, () => drawStartDelaySeconds());
    for (const d of draws) {
      expect(Number.isInteger(d)).toBe(true);
      expect(d).toBeGreaterThanOrEqual(0);
      expect(d).toBeLessThanOrEqual(START_DELAY_DRAW_MAX_S);
    }
    expect(new Set(draws).size).toBeGreaterThan(1);
    const source = readFileSync(new URL("./start-delay.ts", import.meta.url), "utf8");
    expect(source).toMatch(/from "node:crypto"/);
    expect(source).not.toMatch(/Math\.random/);
  });

  it("applies to a scheduled full run only", () => {
    expect(startDelayApplies({ run: true, trigger: "scheduled", sentence: "" }, "full")).toBe(true);
    expect(startDelayApplies({ run: true, trigger: "manual", sentence: "" }, "full")).toBe(false);
    expect(startDelayApplies({ run: true, trigger: "break_glass", sentence: "" }, "full")).toBe(false);
    expect(startDelayApplies({ run: true, trigger: "scheduled", sentence: "" }, "log")).toBe(false);
    expect(startDelayApplies({ run: false, reason: "not_due", sentence: "" }, "full")).toBe(false);
  });
});

describe("the gate's start delay", () => {
  it("waits the drawn delay on the run clock after the gate commits, and puts it on the run", async () => {
    const clock = new RunClock();
    const t0 = clock.now();
    const ctx = gateCtx("full", clock);
    const order: string[] = [];
    const inner: RunGate = (c) => {
      order.push(`gate@${clock.now() - t0}`);
      return due("scheduled")(c);
    };
    const verdict = await withStartDelay(inner, () => 420)(ctx);
    expect(verdict).toEqual({ run: true, trigger: "scheduled", sentence: "due" });
    expect(order).toEqual(["gate@0"]);
    expect(clock.now() - t0).toBe(420_000);
    expect(ctx.run.start_delay_s).toBe(420);
  });

  it("records a drawn zero, and never waits for a person's run, a log run or a skipped tick", async () => {
    const zero = gateCtx("full");
    await withStartDelay(due("scheduled"), () => 0)(zero);
    expect(zero.run.start_delay_s).toBe(0);

    const cases: [GateContext, RunGate][] = [
      [gateCtx("full"), due("manual")],
      [gateCtx("full"), due("break_glass")],
      [gateCtx("log"), due("scheduled")],
      [gateCtx("full"), () => Promise.resolve({ run: false, reason: "not_due", sentence: "not due" })],
    ];
    for (const [ctx, gate] of cases) {
      const t0 = ctx.run.clock.now();
      let drawn = false;
      await withStartDelay(gate, () => {
        drawn = true;
        return 900;
      })(ctx);
      expect(drawn).toBe(false);
      expect(ctx.run.clock.now()).toBe(t0);
      expect(ctx.run.start_delay_s).toBeUndefined();
    }
  });

  it("refuses a draw outside 0 to 25 minutes rather than sleeping it", async () => {
    for (const bad of [-1, START_DELAY_DRAW_MAX_S + 1, 1.5, Number.NaN]) {
      const ctx = gateCtx("full");
      await expect(withStartDelay(due("scheduled"), () => bad)(ctx)).rejects.toThrow(/start delay/);
      expect(ctx.run.start_delay_s).toBeUndefined();
    }
  });
});

describe("the manifest records the start delay", () => {
  it("accepts 0 to 30 minutes in whole seconds and nothing else", () => {
    const shape = SnapshotManifest.shape.start_delay_s;
    for (const ok of [0, 1, START_DELAY_MAX_S, undefined]) expect(shape.safeParse(ok).success).toBe(true);
    for (const bad of [-1, START_DELAY_MAX_S + 1, 2.5, "60"]) expect(shape.safeParse(bad).success).toBe(false);
  });

  it("a scheduled full run through the composed pipeline writes its drawn delay and starts that much later", async () => {
    const estate = makeOfflineEstate();
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    installAwsMocks(estate.clock, estate.scenario);
    const t0 = estate.clock.now();
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("start-delay"),
      ...buildStages({ ...estate.deps(1), startDelaySeconds: () => 777 }),
    });
    expect(result.state).toBe("COMPLETE");
    const manifest = SnapshotManifest.parse(
      estate.bucket.getJson(stateKeys.manifest(config.config.instance_id, result.run_id)),
    );
    expect(manifest.start_delay_s).toBe(777);
    expect(Date.parse(manifest.finished) - t0).toBeGreaterThanOrEqual(777_000);
  });
});
