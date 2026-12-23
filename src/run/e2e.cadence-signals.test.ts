import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";
import type { CadenceSignal } from "./tick.js";

// (open item): the cadence's signals reach the sweep's self signals, so a tick that missed its mark and a sweep that
// ran past its next start are findings in the digest and the ledger, not log lines alone.

const SKIPPED: CadenceSignal = {
  code: "TICK_SKIPPED",
  severity: "medium",
  mark: "2026-10-20T09:45:00.000Z",
  late_seconds: 480,
  reason: "late_start",
};
const OVERRUN: CadenceSignal = {
  code: "SWEEP_OVERRUN",
  severity: "high",
  due_at: "2026-10-20T09:00:00.000Z",
  over_seconds: 300,
  streak: 3,
};

async function runWith(cadence_signals: CadenceSignal[]) {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  installAwsMocks(estate.clock, estate.scenario);
  return await runLifecycle({
    config,
    log: createObsLogger({ level: "silent" }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("cadence"),
    cadence_signals,
    ...buildStages(estate.deps(1)),
  });
}

describe("the cadence's signals in the sweep", () => {
  it("files a missed tick and a repeated overrun with the run's own self findings", async () => {
    const result = await runWith([SKIPPED, OVERRUN]);
    const found = result.artifacts.findings
      .filter((f) => f.facts.code === "TICK_SKIPPED" || f.facts.code === "SWEEP_OVERRUN")
      .map((f) => [f.facts.code, f.severity.assigned, f.facts.subject]);
    expect(found).toEqual(
      expect.arrayContaining([
        ["TICK_SKIPPED", "medium", "late_start"],
        ["SWEEP_OVERRUN", "high", "overrun"],
      ]),
    );
  }, 60_000);

  it("a sweep that began with nothing raised carries none", async () => {
    const result = await runWith([]);
    expect(
      result.artifacts.findings.filter((f) => f.facts.code === "TICK_SKIPPED" || f.facts.code === "SWEEP_OVERRUN"),
    ).toEqual([]);
  }, 60_000);
});
