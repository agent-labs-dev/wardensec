import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { finding as sampleFinding } from "../model/__fixtures__/samples.js";
import { RunCheckpoint, RunObjectsList, SnapshotManifest, stateKeys } from "../model/index.js";
import { sha256Hex } from "../model/primitives.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { compositionOf } from "./composition.js";
import { type RunStages, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// the freeze seal and the rules-only checkpoint, end to end. The checkpoint is written once at the seal, before the
// late-meta step, and the run's objects list names it; a run whose findings move after the seal is persisted FAILED
// with MODEL_FENCE_BREACH.

const INSTANCE = "wardensec";
const log = createObsLogger({ level: "silent" });

async function run(estate: Estate, edit?: (stages: RunStages) => RunStages) {
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const built = buildStages(estate.deps(1));
  return await runLifecycle({
    config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
    log,
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("checkpoint"),
    ...built,
    stages: edit === undefined ? built.stages : edit(built.stages),
  });
}

function json(estate: Estate, key: string): unknown {
  const bytes = estate.bucket.objects.get(key);
  expect(bytes, key).toBeDefined();
  return JSON.parse(Buffer.from(bytes as Uint8Array).toString("utf8"));
}

describe("the rules-only checkpoint (C24)", () => {
  it("is written before the late-meta step, matches the manifest and is in the objects list", async () => {
    const estate = makeOfflineEstate();
    const seen: { atLateMeta: boolean | null } = { atLateMeta: null };
    const key = (id: string) => stateKeys.checkpoint(INSTANCE, id);
    const result = await run(estate, (stages) => ({
      ...stages,
      late_meta: async (ctx, a) => {
        seen.atLateMeta = estate.bucket.objects.has(key(ctx.run.run_id));
        return await stages.late_meta(ctx, a);
      },
    }));
    expect(result.state).toBe("COMPLETE");
    expect(seen.atLateMeta).toBe(true);
    const cp = RunCheckpoint.parse(json(estate, key(result.run_id)));
    const manifest = SnapshotManifest.parse(json(estate, stateKeys.manifest(INSTANCE, result.run_id)));
    expect(cp.run_id).toBe(result.run_id);
    expect(cp.prev_chain_hash).toBe(manifest.prev_chain_hash);
    // Late meta added nothing on this run, so the link over the sealed findings is the manifest's.
    expect(cp.report_hash).toBe(manifest.report_hash);
    expect(cp.chain_hash).toBe(manifest.chain_hash);
    expect(Object.keys(cp.inventory).sort()).toEqual(Object.keys(manifest.evidence_index).sort());
    const list = RunObjectsList.parse(json(estate, stateKeys.objects(INSTANCE, result.run_id)));
    const entry = list.find((o) => o.key === key(result.run_id));
    const bytes = estate.bucket.objects.get(key(result.run_id)) as Uint8Array;
    expect(entry).toMatchObject({ sha256: sha256Hex(bytes), bytes: bytes.byteLength });
  }, 90_000);

  it("fails the run with MODEL_FENCE_BREACH when a finding appears after the seal, and still persists it", async () => {
    const estate = makeOfflineEstate();
    const result = await run(estate, (stages) => ({
      ...stages,
      late_meta: async (ctx, a) => {
        const out = await stages.late_meta(ctx, a);
        a.findings = [...a.findings, sampleFinding()];
        return out;
      },
    }));
    expect(result.state).toBe("FAILED");
    const manifest = SnapshotManifest.parse(json(estate, stateKeys.manifest(INSTANCE, result.run_id)));
    expect(manifest.state).toBe("FAILED");
    const cp = RunCheckpoint.parse(json(estate, stateKeys.checkpoint(INSTANCE, result.run_id)));
    // The checkpoint holds what the rules step decided; the manifest what the run ended with.
    expect(cp.report_hash).not.toBe(manifest.report_hash);
    const c = compositionOf(result.artifacts);
    expect(c.notes).toContain("MODEL_FENCE_BREACH");
    expect(c.failure).toEqual({ step: "render", code: "MODEL_FENCE_BREACH" });
    // Render and persist both ran: the breach is persisted, never a reason to stop.
    const persist = result.steps.find((s) => s.name === "persist_post");
    expect(persist).toBeDefined();
    expect(persist?.outcome).not.toBe("failed");
  }, 90_000);
});
