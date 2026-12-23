import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { ExcludedIndex, ExcludedSet } from "../model/aggregates.js";
import { RunObjectsList, SnapshotManifest, stateKeys } from "../model/index.js";
import { messageText } from "../render/blocks.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
  renderedDigest,
} from "./__fixtures__/estate.js";
import { ALWAYS_DUE, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// end to end: the learn step runs after late meta, writes the run's exclusions once under runs/, lists them in the
// run's objects list, and binds the day's union as `excluded_index`. A same-day re-run reads the union it was bound to;
// a union rewritten between runs is announced and today then teaches nothing.

const INSTANCE = "wardensec";
const log = createObsLogger({ level: "silent" });

// `again`: a second run on the same day, past the tick gate (as a keeper's signed run request would be).
async function run(estate: Estate, index: number, again = false) {
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  return await runLifecycle({
    config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
    log,
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("learn"),
    ...buildStages(estate.deps(index)),
    ...(again ? { gate: ALWAYS_DUE } : {}),
  });
}

describe("the learn step", () => {
  it("writes and binds the exclusions, and a rewritten union stops today's learning", async () => {
    const estate = makeOfflineEstate();
    const first = await run(estate, 1);
    expect(first.state).toBe("COMPLETE");
    const steps = first.steps.map((s) => s.name);
    expect(steps.indexOf("learn")).toBe(steps.indexOf("late_meta") + 1);
    expect(first.steps.find((s) => s.name === "learn")?.outcome).toBe("ok");

    const m1 = SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(INSTANCE, first.run_id)));
    expect(m1.trusted_state?.excluded_index?.key).toBe(stateKeys.excludedIndex(INSTANCE));
    const own = ExcludedSet.parse(estate.bucket.getJson(stateKeys.excluded(INSTANCE, first.run_id)));
    const index = ExcludedIndex.parse(estate.bucket.getJson(stateKeys.excludedIndex(INSTANCE)));
    expect(index.runs).toEqual([first.run_id]);
    expect(index.tids_h).toEqual(own.tids_h);
    const objects = RunObjectsList.parse(estate.bucket.getJson(stateKeys.objects(INSTANCE, first.run_id)));
    expect(objects.map((o) => o.key)).toContain(stateKeys.excluded(INSTANCE, first.run_id));

    // A same-day re-run unites with the bound union.
    estate.clock.advance(60 * 60 * 1000);
    const second = await run(estate, 2, true);
    const index2 = ExcludedIndex.parse(estate.bucket.getJson(stateKeys.excludedIndex(INSTANCE)));
    expect(index2.runs).toEqual([first.run_id, second.run_id].sort());
    expect(index2.tids_h).toEqual(expect.arrayContaining(index.tids_h));

    // An insider empties the day's union between runs: the next run says so and teaches nothing today.
    estate.bucket.putJson(stateKeys.excludedIndex(INSTANCE), { ...index2, tids_h: [], lineage_h: [] });
    estate.clock.advance(60 * 60 * 1000);
    const third = await run(estate, 3, true);
    expect(third.steps.map((s) => s.outcome)).not.toContain("failed");
    // The run read a union other than the one it was bound to: the day is saturated, so it teaches nothing (what
    // saturation does to the roll is learn.test.ts's), and the rewrite is raised like any trusted object's.
    const thread = renderedDigest(third);
    const said = [...thread.parent, ...thread.replies].map(messageText).join("\n");
    expect(said).toContain("a stored baseline changed between runs");
    const index3 = ExcludedIndex.parse(estate.bucket.getJson(stateKeys.excludedIndex(INSTANCE)));
    expect(index3.saturated).toBe(true);
  }, 180_000);
});
