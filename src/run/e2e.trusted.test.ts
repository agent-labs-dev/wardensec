import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { BehavioralAggregates } from "../model/aggregates.js";
import { SnapshotManifest, stateKeys } from "../model/index.js";
import { messageText } from "../render/blocks.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
  renderedDigest,
} from "./__fixtures__/estate.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// end to end (H13): the behaviour baseline is rewritten in the bucket between two runs. The next run reads the version
// the previous run recorded, so the edit teaches it nothing, and it says so in the channel.

const INSTANCE = "wardensec";
const log = createObsLogger({ level: "silent" });
const FORGED = "f".repeat(32);
const TITLE = "a stored baseline changed between runs";

async function run(estate: Estate, index: number) {
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const result = await runLifecycle({
    config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
    log,
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("trusted"),
    ...buildStages(estate.deps(index)),
  });
  const own = renderedDigest(result);
  const text = [...own.parent, ...own.replies].map(messageText).join("\n");
  return { result, text };
}

function aggregatesNow(estate: Estate) {
  return BehavioralAggregates.parse(estate.bucket.getJson(stateKeys.aggregates(INSTANCE)));
}

function firstSeen(a: BehavioralAggregates): string[] {
  return Object.values(a.daily).flatMap((d) => Object.keys(d.first_seen));
}

describe("a rewritten baseline is ignored and announced", () => {
  it("binds the baseline by version, ignores a forged one, raises STATE_OBJECT_REWRITTEN once", async () => {
    const estate = makeOfflineEstate();
    const first = await run(estate, 1);
    expect(first.result.state).toBe("COMPLETE");
    const m1 = SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(INSTANCE, first.result.run_id)));
    expect(m1.trusted_state?.aggregates?.key).toBe(stateKeys.aggregates(INSTANCE));
    expect(m1.trusted_state?.resolved_index?.key).toBe(stateKeys.resolvedIndex(INSTANCE));

    estate.clock.advance(DAY_MS);
    const second = await run(estate, 2);
    expect(second.text).not.toContain(TITLE);

    // An insider with the hub role's write rewrites the baseline between runs.
    const forged = aggregatesNow(estate);
    const day = Object.keys(forged.daily).sort().at(-1);
    const daily = day === undefined ? undefined : forged.daily[day];
    if (daily === undefined) throw new Error("the run wrote no day");
    daily.first_seen[FORGED] = "2026-01-01T00:00:00Z";
    estate.bucket.putJson(stateKeys.aggregates(INSTANCE), forged);

    estate.clock.advance(DAY_MS);
    const third = await run(estate, 3);
    expect(third.text).toContain(TITLE);
    expect(third.result.steps.map((s) => s.outcome)).not.toContain("failed");
    // The run learned from the recorded version: the forged principal is in nothing it wrote.
    expect(firstSeen(aggregatesNow(estate))).not.toContain(FORGED);

    // The third run bound its own write, so the next run finds the key as recorded: the finding resolves.
    estate.clock.advance(DAY_MS);
    const fourth = await run(estate, 4);
    const lines = fourth.text.split("\n").filter((l) => l.includes(TITLE));
    expect(lines.length).toBeGreaterThan(0);
    for (const line of lines) expect(line).toContain(`no longer true: ${TITLE}`);
  }, 120_000);
});
