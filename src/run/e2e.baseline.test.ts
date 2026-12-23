import { gunzipSync, gzipSync } from "node:zlib";
import { beforeAll, describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { type LoadedConfig, stateKeys } from "../model/index.js";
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
import { type RunResult, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// A run that cannot read yesterday must still scan today. The baseline's manifest walk already skips a run whose
// manifest will not parse; its snapshot and board are read one object later, and an unparseable one must not throw
// out of the stage and fail the whole run. The realistic producer is not corruption: it is a detector id or a
// field this build does not know, written by the build either side of a rollback or a retirement.

const INSTANCE = "wardensec";
const log = createObsLogger({ level: "silent" });
const random = deterministicRandom("baseline-degrade");

let estate: Estate;
let config: LoadedConfig;
let paths: ReturnType<typeof makeEstate>;

async function run(index: number): Promise<{ result: RunResult; text: string }> {
  installAwsMocks(estate.clock, estate.scenario);
  const result = await runLifecycle({
    config,
    log,
    env: ENV,
    paths,
    clock: estate.clock,
    random,
    ...buildStages(estate.deps(index)),
  });
  const text = renderedDigest(result).parent.map(messageText).join("\n");
  return { result, text };
}

beforeAll(() => {
  estate = makeOfflineEstate();
  paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
});

describe("a baseline whose artifacts this build cannot parse", () => {
  it("degrades the successor to BOOTSTRAP with a coverage gap instead of failing the run", async () => {
    const first = await run(1);
    expect(first.result.state).toBe("COMPLETE");
    expect(first.result.steps.find((s) => s.name === "scope")?.note).toBe("BOOTSTRAP");

    // Yesterday's snapshot, carrying a detector id this build does not have: what the image on the other side
    // of a rollback writes, and what retiring an id leaves behind.
    const key = stateKeys.snapshot(INSTANCE, first.result.run_id);
    const stored = estate.bucket.objects.get(key);
    expect(stored, key).toBeDefined();
    const snapshot = JSON.parse(gunzipSync(Buffer.from(stored as Uint8Array)).toString("utf8")) as {
      evidence: { fingerprints: Record<string, { detector: string; hmac: string }> }[];
    };
    const record = snapshot.evidence[0];
    expect(record).toBeDefined();
    if (record === undefined) throw new Error("the first run wrote no evidence");
    record.fingerprints = {
      "material.value": { detector: "a_detector_from_another_build", hmac: "b".repeat(64) },
    };
    estate.bucket.objects.set(key, gzipSync(Buffer.from(JSON.stringify(snapshot))));

    estate.clock.advance(DAY_MS);
    const second = await run(2);

    // The run stands: it scanned, it rendered, it posted, and it exited 0.
    expect(second.result.state).toBe("COMPLETE");
    expect(second.result.summary.exit_code).toBe(0);
    expect(second.result.steps.map((s) => s.outcome)).not.toContain("failed");
    // And it says what it lost: no diff against yesterday, so today is a baseline again.
    expect(second.result.steps.find((s) => s.name === "scope")?.note).toBe("BOOTSTRAP");
    expect(second.text).toContain("First run");
  }, 60_000);
});
