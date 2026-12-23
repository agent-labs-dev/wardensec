import { beforeAll, describe, expect, it } from "vitest";
import { PLANTED } from "../collectors/k8s/__fixtures__/cluster.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { emberHash } from "../embers/registry.js";
import { createObsLogger } from "../log.js";
import { EMBER_TYPE_LABELS, type EmberRegistry } from "../model/config.js";
import { emberViewOf } from "../normalise/ember-observation.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { compositionOf } from "./composition.js";
import { type RunResult, runLifecycle, type Stage } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// (wiring audit 2, A13), end to end over the replay estate: the collect step's ember view joins the watched access-key
// decoy against the run's iam.access_key evidence by its keyed id (embers/match.ts emberStates), so V-045's state
// checks are read rather than unwired. The decoy is a listed key of svc-api; the estate's GetAccessKeyLastUsed answers
// an hour before each run, so its last-used date moves between two runs a day apart: the second run raises
// EMBER_LAST_USED_CHANGED (critical), citing the key's own record, with no identifier anywhere.

const SALT = "6f".repeat(32);
const DECOY = PLANTED.AWS_ACCESS_KEY_ID;
const H = emberHash(SALT, "access_key", DECOY);
// A second decoy, a role in the hub account that does not exist. It must read as missing, and it must not blind the key
// decoy's own state checks.
const GONE = `arn:aws:iam::${HUB}:role/decoy-restore-gone`;
const HG = emberHash(SALT, "role", GONE);
const REGISTRY: EmberRegistry = {
  salt: SALT,
  count: 2,
  embers: [
    { kind: "access_key", h: H, type_label: EMBER_TYPE_LABELS.access_key },
    { kind: "role", h: HG, type_label: EMBER_TYPE_LABELS.role },
  ],
};

function withRegistry(stage: Stage): Stage {
  return (ctx, a) => {
    const cfg = ctx.run.config;
    ctx.run.config = { ...cfg, policy: { ...cfg.policy, assets: { ...cfg.policy.assets, embers: REGISTRY } } };
    return stage(ctx, a);
  };
}

function runOn(estate: Estate, index: number): Promise<RunResult> {
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({
    modelsLock: null,
    config: ESTATE_CONFIG_YAML,
    embers: JSON.stringify({
      v: 1,
      embers: [
        { kind: "access_key", id: DECOY },
        { kind: "role", id: GONE },
      ],
    }),
  });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const built = buildStages(estate.deps(index));
  return runLifecycle({
    config,
    log: createObsLogger({ level: "silent" }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom(`embers-state-${index}`),
    ...built,
    stages: { ...built.stages, collect_aws: withRegistry(built.stages.collect_aws) },
  });
}

const stateChecks = (r: RunResult, check: string) =>
  r.artifacts.findings.filter((f) => f.rule_id === "V-045" && f.facts.check === check);

describe("the decoys' wholesale state", () => {
  let first: RunResult;
  let second: RunResult;
  beforeAll(async () => {
    const estate = makeOfflineEstate();
    first = await runOn(estate, 0);
    estate.clock.advance(DAY_MS);
    second = await runOn(estate, 1);
  }, 240_000);

  it("reads the decoy's state from the run's own evidence: found, active, last use unknown on the first run", () => {
    const view = emberViewOf(compositionOf(first.artifacts), first.artifacts.evidence);
    // After the run the diff does not hold yesterday's records; the state the rules read is on the run's findings.
    expect(view?.state.find((s) => s.h === H)).toMatchObject({ kind: "access_key", found: true, inactive: false });
    expect(stateChecks(first, "EMBER_LAST_USED_CHANGED").filter((f) => f.state !== "UNOBSERVED")).toEqual([]);
  });

  it("fires EMBER_LAST_USED_CHANGED when the decoy's last-used date moved since the previous run", () => {
    expect(second.state).not.toBe("FAILED");
    const moved = stateChecks(second, "EMBER_LAST_USED_CHANGED").filter((f) => f.state !== "UNOBSERVED");
    expect(moved).toHaveLength(1);
    expect(moved[0]?.severity.assigned).toBe("critical");
    expect(moved[0]?.facts.ember_h).toBe(H);
    const cited = moved[0]?.evidence[0]?.ref;
    expect(second.artifacts.evidence.find((e) => e.eid === cited)?.kind).toBe("iam.access_key");
    expect(JSON.stringify([second.artifacts.findings, second.artifacts.manifest])).not.toContain(DECOY);
  });

  it("says a deleted decoy role is missing, citing the hub's credential report, without blinding the other decoy", () => {
    for (const r of [first, second]) {
      const missing = stateChecks(r, "EMBER_STATE").filter((f) => f.facts.ember_h === HG && f.state !== "UNOBSERVED");
      expect(missing).toHaveLength(1);
      expect(missing[0]?.facts.missing).toBe(true);
      const cited = missing[0]?.evidence[0]?.ref;
      expect(r.artifacts.evidence.find((e) => e.eid === cited)?.kind).toBe("iam.credential_report");
    }
    expect(JSON.stringify([second.artifacts.findings, second.artifacts.manifest])).not.toContain("decoy-restore-gone");
  });
});
