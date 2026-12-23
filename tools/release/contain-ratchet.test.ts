import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { containBenchBytes, prepareScenarios, runContainBench } from "../bench/contain.js";
import { assembleLegacy } from "./__fixtures__/legacy-assembly.js";
import { FIXTURE_SDE, passingBench, writeTree } from "./__fixtures__/tree.js";
import { digestSet, type ReleaseFacts } from "./assemble.js";
import { buildContainBench } from "./build.js";
import {
  BASELINE_FILE,
  type Bench,
  baselineOf,
  containGate,
  parseBaseline,
  parseBench,
  RATCHETED,
  REGRESSION_LIMIT,
  ratchet,
} from "./contain-ratchet.js";

// acceptance: CI fails a release whose Warden p95 regresses by more than 20 percent or breaks a promise. The
// baseline is a reviewed file; the ratchet is pure over the bench file and that baseline; and release assembly refuses
// a tree whose contain-bench.json fails it.

const out = makeTempDir("contain-ratchet-");
const { name } = await buildContainBench(out);
const bytes = readFileSync(join(out, name));
const scenarios = await prepareScenarios();
const passing = parseBench(passingBench("")) as Bench;
const baseline = parseBaseline(readFileSync(BASELINE_FILE)) as NonNullable<ReturnType<typeof parseBaseline>>;

// A bench with one p95 scaled, as a fixture regression.
function scaled(figure: (typeof RATCHETED)[number], by: number): Bench {
  const b = structuredClone(passing);
  if (figure === "sequential_aws_calls") {
    if (b.sequential_aws_calls !== null) b.sequential_aws_calls.p95 *= by;
  } else {
    const f = b.figures_s[figure];
    if (f !== null) f.p95 *= by;
  }
  return b;
}

describe("the pinned baseline", () => {
  it("matches the reference workload from when it was pinned", async () => {
    const reference = scenarios.map((scenario) =>
      scenario.id === "defend-swarm-25-default"
        ? { ...scenario, limits: { ...scenario.limits, live_items_per_account: 20 } }
        : scenario,
    );
    const bench = parseBench(containBenchBytes(await runContainBench({ scenarios: reference })));
    if (bench === null) throw new Error("the reference benchmark is unreadable");
    expect(baseline).toEqual(baselineOf(bench));
    expect(baseline.basis).toBe("assumed");
  });

  it("pins the figures that are Warden's, and none that are people's or AWS's", () => {
    expect([...RATCHETED]).toEqual(["detection_lag", "detect_to_plan", "sign_to_now_tranche", "sequential_aws_calls"]);
    expect(Object.keys(baseline.p95).sort()).toEqual([...RATCHETED].sort());
  });
});

describe("the ratchet", () => {
  it("passes the default benchmark against the pinned baseline", () => {
    expect(containGate(bytes)).toEqual([]);
    expect(ratchet(passing, baseline)).toEqual([]);
  });

  it.each(RATCHETED)("fails a %s p95 more than 20 percent over, and passes one just under", (figure) => {
    expect(REGRESSION_LIMIT).toBe(0.2);
    const over = ratchet(scaled(figure, 1.21), baseline);
    expect(over.length).toBe(1);
    expect(over[0]).toMatch(new RegExp(`^${figure} p95 .* percent over the baseline`));
    expect(ratchet(scaled(figure, 1.19), baseline)).toEqual([]);
    // Getting faster is never a finding.
    expect(ratchet(scaled(figure, 0.5), baseline)).toEqual([]);
  });

  it("fails a broken promise even when no figure has regressed", () => {
    const b = { ...passing, promises: [{ id: "detect_to_plan_p95", held: false, p95_s: 91, limit_s: 90 }] };
    const out = ratchet(b, baseline);
    expect(out).toEqual([expect.stringMatching(/^promise detect_to_plan_p95 broken: p95 91 s over 90 s$/)]);
  });

  it("fails a figure the baseline has and the bench has lost", () => {
    const b = structuredClone(passing);
    b.figures_s.detect_to_plan = null;
    expect(ratchet(b, baseline)).toEqual(["detect_to_plan is absent from the bench; the baseline has it"]);
  });

  it("will not compare an assumed bench with a measured one: the baseline is re-pinned in a reviewed change", () => {
    const measured = { ...passing, basis: "measured" as const };
    expect(ratchet(measured, baseline)[0]).toMatch(/pin the baseline from this bench in a reviewed change$/);
  });

  it("refuses a file that is not a benchmark, and a baseline that is not one", () => {
    expect(containGate(Buffer.from("{}"))).toEqual(["contain-bench.json is not a contain benchmark"]);
    expect(containGate(Buffer.from("nothing\n"))).toEqual(["contain-bench.json is not a contain benchmark"]);
    expect(containGate(bytes, Buffer.from('{"v":2}'))).toEqual(["the pinned baseline is not readable"]);
  });
});

describe("release assembly", () => {
  const ROOT = fileURLToPath(new URL("../..", import.meta.url));
  const facts: ReleaseFacts = {
    release: "v0.1.0",
    seq: 3,
    channel: "stable",
    commit: "0123456789abcdef0123456789abcdef01234567",
    sourceDateEpoch: FIXTURE_SDE,
    root: 1,
    from: 2,
    rollbackFloor: 2,
    schema: {
      authority: { writes: 1, reads_min: 1 },
      config: { writes: 1, reads_min: 1 },
      ledger: { writes: 1, reads_min: 1 },
      state: { writes: 1, reads_min: 1 },
    },
    minLauncher: 1,
  };
  let dir: string;
  beforeEach(() => {
    dir = writeTree(makeTempDir("wd-assemble-contain-"));
  });
  afterEach(() => rmSync(dir, { recursive: true, force: true }));

  const run = () => {
    const d = digestSet(dir);
    return assembleLegacy(dir, facts, { ci: d, "ceremony-a": d }, ROOT);
  };

  it("assembles a tree whose benchmark holds", () => {
    expect(() => run()).not.toThrow();
  });

  it("is refused when the benchmark regressed by more than 20 percent", () => {
    writeFileSync(
      join(dir, "contain-bench.json"),
      containBenchBytes(JSON.parse(JSON.stringify(scaled("detect_to_plan", 1.5)))),
    );
    expect(() => run()).toThrow(/contain bench: detect_to_plan p95 .* percent over the baseline/);
  });

  it("refuses the offline report when a promise lacks full containment", async () => {
    const withRefusal = scenarios.map((scenario) => {
      if (scenario.id !== "defend-swarm-25-default") return scenario;
      const step = scenario.plan.steps.find(({ n }) => scenario.now_steps.includes(n));
      const call = step?.binding.forward[0] as { op: string } | undefined;
      if (step === undefined || call === undefined) throw new Error("the 25-target scenario has no now-tranche call");
      return { ...scenario, refuse: new Map([[step.n, call.op]]) };
    });
    const report = await runContainBench({ scenarios: withRefusal });
    expect(report.scenarios.find(({ id }) => id === "defend-swarm-25-default")?.contained).toBe(0);
    writeFileSync(join(dir, "contain-bench.json"), containBenchBytes(report));
    expect(() => run()).toThrow(/a scoped scenario missed the containment or timing requirement/);
  });

  it("is refused when the benchmark file is not one", () => {
    writeFileSync(join(dir, "contain-bench.json"), "not a benchmark\n");
    expect(() => run()).toThrow("contain bench: contain-bench.json is not a contain benchmark");
  });
});
