import { beforeAll, describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/index.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { retainedHeapBytes } from "./__fixtures__/heap.js";
import { type Grown, growingBeforeDiff, type LargeEstateSize } from "./__fixtures__/large-estate.js";
import type { StepRecord } from "./exit.js";
import { toMb } from "./heap.js";
import { type RunResult, type RunStages, runLifecycle, type Stage } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// The rules step on a large estate. The step reads the whole estate — today's evidence and events, yesterday's
// baseline for the lifecycle, every receipt — and on a big install it was the step that brought the process close to
// its heap ceiling: it validated its input by rebuilding a full copy of every record, and the schema library kept
// that copy (and the baseline snapshot's raw document) reachable after the step returned, so the model, render and
// persist steps ran with two estates in memory. This test grows the offline estate to a fixed synthetic size and
// bounds what the step holds, using the run's own per-step memory record measured after full collections.

// About 15,000 evidence records today and as many in the baseline, 10,000 events and 12,500 receipts.
const SIZE: LargeEstateSize = { accounts: 100, eventCopies: 50 };
// Under load this took 205.8 s. The heap comparison runs both days on the full synthetic estate.
const TIMEOUT_MS = 620_000;

let estate: Estate;
let config: LoadedConfig;
let paths: ReturnType<typeof makeEstate>;
const random = deterministicRandom();
const log = createObsLogger({ level: "silent" });

// The steps after the model are not this test's subject, and the synthetic accounts carry no labels, which the
// renderer rightly refuses; on the grown day they are stood down so the run ends cleanly after the model.
const idle: Stage = () => Promise.resolve({});

// A live run reaches the event loop between steps through its own network reads; the offline estate's mocks answer
// in promise jobs alone, and V8 keeps what a job carried until the job queue drains. So here every step starts and
// ends on a fresh task, and each sample counts what the run holds rather than what the queue still carries.
const freshTask = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));
function onFreshTasks(stages: RunStages): RunStages {
  const out: Partial<Record<keyof RunStages, Stage>> = {};
  for (const [name, stage] of Object.entries(stages) as [keyof RunStages, Stage][]) {
    out[name] = async (ctx, a) => {
      await freshTask();
      const outcome = await stage(ctx, a);
      await freshTask();
      return outcome;
    };
  }
  return out as RunStages;
}

async function day(grow: boolean, onGrown: (g: Grown) => void = (_g) => undefined) {
  installAwsMocks(estate.clock, estate.scenario);
  const built = buildStages(estate.deps(1));
  const stages = grow
    ? {
        ...built.stages,
        diff: growingBeforeDiff(built.stages.diff, SIZE, onGrown),
        render: idle,
        persist_post: idle,
      }
    : built.stages;
  const memory = new Map<StepRecord["name"], { last: number; peak: number }>();
  let last = 0;
  let peak = 0;
  const result = await runLifecycle({
    config,
    log,
    env: ENV,
    paths,
    clock: estate.clock,
    random,
    ...built,
    stages: grow ? onFreshTasks(stages) : stages,
    // Each step's memory read after a full collection: what the step still holds, deterministic for this input.
    heapSampler() {
      last = retainedHeapBytes();
      peak = Math.max(peak, last);
      return last;
    },
    onStep(record) {
      if (record.heap_mb !== undefined) memory.set(record.name, { last, peak });
      peak = 0;
    },
  });
  estate.clock.advance(DAY_MS);
  function bytes(name: StepRecord["name"]) {
    const sample = memory.get(name);
    if (!sample) throw new Error(`no heap samples for ${name}`);
    return sample;
  }
  return { result, bytes };
}

function step(result: RunResult, name: StepRecord["name"]): StepRecord {
  const s = result.steps.find((x) => x.name === name);
  if (s === undefined) throw new Error(`no ${name} step`);
  return s;
}

beforeAll(() => {
  estate = makeOfflineEstate();
  paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
});

describe("the rules step on a large estate", () => {
  it(
    "holds no copy of the estate it reads, and the run records every step's peak heap",
    async () => {
      const { result: first } = await day(false);
      expect(first.state).toBe("COMPLETE");

      let grown: Grown | undefined;
      const { result, bytes } = await day(true, (g) => {
        grown = g;
      });
      expect(grown?.evidence).toBeGreaterThan(15_000);
      expect(grown?.baseline).toBe(grown?.evidence);
      expect(grown?.events).toBeGreaterThan(10_000);
      // This test's subject is heap. Finishing past the 15 s wall (`breached`, recorded and degraded, never failed) is
      // a matter of the machine's load here: CI runs the whole suite in parallel on four cores. Any other outcome fails.
      expect(["ok", "breached"]).toContain(step(result, "rules").outcome);
      expect(["ok", "breached"]).toContain(step(result, "late_meta").outcome);

      // Every step that ran says how high its heap went and where, beside what it held when it returned.
      for (const s of result.steps) {
        // Boot is the process start, read once when it ends; scope runs before the first stage and is sampled too.
        if (s.name === "boot" || s.name === "exit" || s.outcome === "skipped") continue;
        expect(s.heap_mb, s.name).toBe(toMb(bytes(s.name).last));
        expect(s.peak_heap_mb, s.name).toBe(toMb(bytes(s.name).peak));
        expect(s.peak_heap_mb, s.name).toBeGreaterThanOrEqual(s.heap_mb ?? Number.POSITIVE_INFINITY);
        expect(s.peak_at, s.name).toMatch(/^[a-z][a-z0-9_:.-]*$/);
        expect(s.max_rss_mb, s.name).toBeGreaterThan(0);
      }

      const normalise = bytes("normalise");
      const diff = bytes("diff");
      const rules = bytes("rules");
      // the model step is gone; late meta is the next step that holds what the rules step returned.
      const next = bytes("late_meta");
      // What the grown estate occupies once the diff has read it: today's records, the baseline the lifecycle
      // still needs, the events and the receipts.
      // Compare the original samples. Subtracting two rounded readings can add almost a MiB to a small delta.
      const estateBytes = diff.last - normalise.last;
      expect(estateBytes).toBeGreaterThan(40 * 1024 * 1024);

      // The step's high-water mark above what it was handed: indexes, findings and one record at a time — never a
      // second estate. A full copy of its input put this at about half the estate.
      const peakGrowth = rules.peak - diff.last;
      expect(peakGrowth).toBeLessThan(estateBytes * 0.1);
      // The rules step also reads the step names its peak: one of its own checkpoints, never a guess.
      expect(step(result, "rules").peak_at).toMatch(/^(entry|exit|rules:|detect:|rule:)/);

      // When it returns it holds less than it was handed: the lifecycle was the baseline's last reader, so the
      // baseline records go with the step instead of riding through the late meta, render and persist steps.
      expect(rules.last).toBeLessThan(diff.last - estateBytes * 0.15);
      expect(next.last).toBeLessThan(diff.last - estateBytes * 0.15);
    },
    TIMEOUT_MS,
  );
});
