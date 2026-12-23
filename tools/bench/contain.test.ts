import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ASSUMED_LATENCIES, type LatencyModel } from "../../src/replay/clock.js";
import { DEFAULT_LIMITS } from "../../src/verifier/judge/limits.js";
import { beforeAllMeasured } from "../__fixtures__/before-all-measured.js";
import {
  BENCH_SEED,
  type ContainBench,
  containBenchBytes,
  PROMISES,
  prepareScenarios,
  runContainBench,
} from "./contain.js";

// acceptance: the contain benchmark replays the Defend and agent scenarios on the fake estate with a virtual clock,
// modelled AWS latencies, throttling and failures injected from a seed, and states p50 and p95 per figure of the
// contain timeline. It is deterministic for a seed, labelled assumed until a cloud run measures it, counts held steps,
// keeps throttle wait apart and counts the AWS calls in sequence on the critical path.

const SOURCE = { release: "v1.2.3", sourceDateEpoch: 1_760_000_000 };
const byId = (b: ContainBench, id: string) => b.scenarios.find((s) => s.id === id) as ContainBench["scenarios"][number];

describe("the contain benchmark", () => {
  let scenarios: Awaited<ReturnType<typeof prepareScenarios>>;
  let bench: ContainBench;
  let repeated: ContainBench;
  let otherSeed: ContainBench;
  beforeAllMeasured(async () => {
    scenarios = await prepareScenarios();
    bench = await runContainBench({ source: SOURCE, scenarios });
    // Independent replays share the same scenario fixtures.
    repeated = await runContainBench({ source: SOURCE, scenarios });
    otherSeed = await runContainBench({ source: SOURCE, scenarios, seed: BENCH_SEED + 1 });
  }, 60_000);

  it("pins the standalone contain simulation even with measured input latencies", async () => {
    const model: LatencyModel = { ...ASSUMED_LATENCIES, basis: "measured" };
    const report = await runContainBench({ scenarios: scenarios.slice(0, 1), reps: 1, model });
    const sha = createHash("sha256")
      .update(readFileSync(new URL("./contain.ts", import.meta.url)))
      .digest("hex");
    expect(report).toMatchObject({
      release: `standalone-${sha}`,
      date: "2026-10-20",
      date_basis: "simulation",
      generator: "tools/bench/contain.ts",
      generator_file: "tools/bench/contain.ts",
      generator_sha256: sha,
      basis: "assumed",
      latency_ms: { basis: "measured" },
      words: expect.stringMatching(/simulat/i),
    });
  });

  it("reproduces the same bytes from the same seed", () => {
    expect(containBenchBytes(repeated).equals(containBenchBytes(bench))).toBe(true);
  });

  it("produces different bytes from a different seed", () => {
    expect(containBenchBytes(otherSeed).equals(containBenchBytes(bench))).toBe(false);
  });

  it("is labeled assumed, and carries the model it used", () => {
    expect(bench.basis).toBe("assumed");
    expect(bench.latency_ms).toEqual(ASSUMED_LATENCIES);
    expect(bench.seed).toBe(BENCH_SEED);
  });

  it("replays the Defend scenarios and every agent scenario, each on the path it is detected by", () => {
    expect(bench.scenarios.map((s) => s.id)).toEqual([
      "defend-swarm-12",
      "defend-swarm-25",
      "defend-node-held",
      "defend-partial",
      "agent-tree-binary-40m",
      "agent-runinstances-admin",
      "agent-enumeration-ai-paced",
      "agent-swarm-random-user-agents",
      "agent-tamper-first-stoplogging",
      "agent-slow-one-write-an-hour",
      "agent-four-decoys-then-real",
      "agent-ci-role-copied",
      "agent-injection-laden-estate",
      "defend-swarm-25-default",
    ]);
    // A lane case has T1 and T2 and no detection lag; a tick case the other way (5.1: absent, never estimated).
    for (const s of bench.scenarios) {
      const lane = s.detected_by === "lane";
      expect(s.figures_s.detect_to_plan !== null, s.id).toBe(lane);
      expect(s.figures_s.aws_delivery !== null, s.id).toBe(lane);
      expect(s.figures_s.detection_lag !== null, s.id).toBe(!lane);
    }
  });

  it("states a p50 and p95 for every figure it can, in order", () => {
    for (const [name, s] of Object.entries(bench.figures_s)) {
      if (s === null) continue;
      expect(s.p95, name).toBeGreaterThanOrEqual(s.p50);
      expect(s.n, name).toBeGreaterThan(0);
    }
    expect(bench.figures_s.time_to_contain).not.toBeNull();
    expect(bench.figures_s.first_effect).not.toBeNull();
    // Time to contain is the headline: at least the sign-to-tranche and the detection before it.
    expect(bench.figures_s.time_to_contain?.p50 ?? 0).toBeGreaterThan(
      bench.figures_s.sign_to_now_tranche?.p50 ?? Infinity,
    );
  });

  it("counts held steps: a plan with one is not contained until it runs, and a failed step is not contained either", () => {
    const held = byId(bench, "defend-node-held");
    expect(held.held_steps).toBe(1);
    expect(held.contained).toBe(0);
    expect(held.figures_s.time_to_contain).toBeNull();
    const partial = byId(bench, "defend-partial");
    expect(partial.contained).toBe(0);
    expect(partial.figures_s.time_to_contain).toBeNull();
    // The now tranche of a partial plan never reaches T8a, so it has no sign-to-tranche either.
    expect(partial.figures_s.sign_to_now_tranche).toBeNull();
    expect(byId(bench, "defend-swarm-12").contained).toBe(byId(bench, "defend-swarm-12").runs);
    expect(bench.contained_share).toBeGreaterThan(0);
    expect(bench.contained_share).toBeLessThan(1);
  });

  it("reports the account cap for the same 25-step case under both limit settings", () => {
    const normal = byId(bench, "defend-swarm-25-default");
    const expanded = byId(bench, "defend-swarm-25");
    expect(normal.steps).toBe(25);
    expect(normal.limits.live_items_per_account).toBe(25);
    expect(normal.capacity_held_step_runs).toBe(0);
    expect(normal.runs).toBe(12);
    expect(normal.contained).toBe(normal.runs);
    expect(normal.figures_s.sign_to_now_tranche?.n).toBe(normal.runs);
    expect(normal.figures_s.time_to_contain?.n).toBe(normal.runs);
    expect(expanded.steps).toBe(normal.steps);
    expect(expanded.limits.live_items_per_account).toBe(40);
    expect(expanded.capacity_held_step_runs).toBe(0);
    expect(expanded.contained).toBe(expanded.runs);
  });

  it("counts the AWS calls in sequence on the critical path, and they grow with the steps", () => {
    const small = byId(bench, "defend-swarm-12").sequential_aws_calls;
    const large = byId(bench, "defend-swarm-25").sequential_aws_calls;
    expect(small?.p50 ?? 0).toBeGreaterThan(0);
    expect(large?.p50 ?? 0).toBeGreaterThan(small?.p50 ?? Infinity);
    expect(bench.sequential_aws_calls?.p95).toBe(
      Math.max(...bench.scenarios.map((s) => s.sequential_aws_calls?.p95 ?? 0)),
    );
  });

  it("keeps throttle wait apart: more throttling raises it and not sign-to-now-tranche", async () => {
    const calm: LatencyModel = { ...ASSUMED_LATENCIES, throttle: { p: 0, wait: { base: 5_000, jitter: 0 } } };
    const stormy: LatencyModel = { ...ASSUMED_LATENCIES, throttle: { p: 1, wait: { base: 5_000, jitter: 0 } } };
    const pick = scenarios.slice(0, 1);
    const a = await runContainBench({ source: SOURCE, scenarios: pick, model: calm });
    const b = await runContainBench({ source: SOURCE, scenarios: pick, model: stormy });
    expect(a.throttle_wait_s?.p95).toBe(0);
    expect(b.throttle_wait_s?.p95 ?? 0).toBeGreaterThan(50);
    // The same calls on the same clock: the wait is taken out of the figure, so it moves by whole seconds at most.
    const sa = a.figures_s.sign_to_now_tranche?.p50 ?? 0;
    const sb = b.figures_s.sign_to_now_tranche?.p50 ?? 0;
    expect(Math.abs(sb - sa)).toBeLessThan(10);
  });

  it("keeps every promise within its timing and containment requirements at default limits", () => {
    expect(bench.promises.map((p) => p.id)).toEqual(PROMISES.map((p) => p.id));
    for (const p of bench.promises) {
      const [min, max] = p.scope.now_steps;
      const applicable = bench.scenarios.filter(
        (s) =>
          s.limits.live_items === DEFAULT_LIMITS.live_items &&
          s.limits.live_items_per_account === DEFAULT_LIMITS.live_items_per_account &&
          s.limits.plan_follow_targets === DEFAULT_LIMITS.plan_follow_targets &&
          (p.figure !== "detect_to_plan" || s.detected_by === "lane") &&
          s.now_steps >= min &&
          s.now_steps <= max,
      );
      expect(p.scenarios, p.id).toEqual(applicable.map((s) => s.id));
      expect(p.n, p.id).toBe(applicable.reduce((total, s) => total + s.runs, 0));
      expect(p.timed_n, p.id).toBe(applicable.reduce((total, s) => total + (s.figures_s[p.figure]?.n ?? 0), 0));
      for (const scenario of applicable) {
        const timing = scenario.figures_s[p.figure];
        if (scenario.expected_incomplete === undefined) {
          expect(scenario.contained, scenario.id).toBe(scenario.runs);
          expect(timing?.n, scenario.id).toBe(scenario.runs);
        }
        if (timing !== null) expect(timing.p95, scenario.id).toBeLessThanOrEqual(p.limit_s);
      }
      expect(p.held, p.id).toBe(true);
    }
  });

  it("holds timing promises when incomplete fixtures meet the timings they can report", async () => {
    const b = await runContainBench({
      source: SOURCE,
      scenarios: scenarios.filter(({ id }) => id === "defend-node-held" || id === "defend-partial"),
    });
    const [approval, refusal] = b.scenarios;
    expect(approval).toMatchObject({ contained: 0, expected_incomplete: "approval" });
    expect(refusal).toMatchObject({ contained: 0, expected_incomplete: "refusal" });
    expect(b.promises).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          id: "detect_to_plan_p95",
          scenarios: ["defend-node-held", "defend-partial"],
          n: b.reps * 2,
          timed_n: b.reps * 2,
          held: true,
        }),
        expect.objectContaining({
          id: "sign_to_now_tranche_p95",
          scenarios: ["defend-node-held", "defend-partial"],
          n: b.reps * 2,
          timed_n: b.reps,
          p95_s: approval?.figures_s.sign_to_now_tranche?.p95,
          held: true,
        }),
      ]),
    );
  });

  it("holds a measured promise in its scope when all runs contain and leaves empty scopes unheld", async () => {
    const b = await runContainBench({ source: SOURCE, scenarios: scenarios.slice(0, 1) });
    expect(b.promises.find((p) => p.id === "sign_to_now_tranche_p95_25")).toMatchObject({ held: true, n: b.reps });
    expect(b.promises.find((p) => p.id === "sign_to_now_tranche_p95")).toMatchObject({ held: false, n: 0 });
  });

  it("breaks a promise when the calls get slow, and says so in the file", async () => {
    const slow: LatencyModel = { ...ASSUMED_LATENCIES, step: { base: 20_000, jitter: 0 } };
    const b = await runContainBench({ source: SOURCE, scenarios: scenarios.slice(0, 2), model: slow });
    expect(b.promises.find((p) => p.id === "sign_to_now_tranche_p95_25")).toMatchObject({ held: false });
  });
});
