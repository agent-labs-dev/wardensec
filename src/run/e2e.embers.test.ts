import { beforeAll, describe, expect, it } from "vitest";
import { PLANTED } from "../collectors/k8s/__fixtures__/cluster.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { emberHash } from "../embers/registry.js";
import { createObsLogger } from "../log.js";
import { EMBER_TYPE_LABELS, type EmberKind, type EmberRegistry } from "../model/config.js";
import { emberViewOf } from "../normalise/ember-observation.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { compositionOf } from "./composition.js";
import { type RunResult, runLifecycle, type Stage } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// (W08), end to end over the replay estate: the run reconciles Secret wardensec-embers with the signed
// `assets.embers`, builds the match set into the normaliser so V-045 sees a touch, sweeps the account's keys by
// AccessKeyId with the raw ids in memory only, and hands the sweep's coverage to V-045. Two access-key decoys are
// registered: the one alice's planted calls are signed with (a touch), and a listed key of svc-api (swept, untouched).

const SALT = "5e".repeat(32);
const ALICE_KEY = "AKIAEXAMPLEALICE0001";
const LISTED_KEY = PLANTED.AWS_ACCESS_KEY_ID;
const EMBERS: readonly { kind: EmberKind; id: string }[] = [
  { kind: "access_key", id: ALICE_KEY },
  { kind: "access_key", id: LISTED_KEY },
];
const IDS = EMBERS.map((e) => e.id);
const h = (id: string): string => emberHash(SALT, "access_key", id);

// The signed registry, as a keeper's signed `assets.embers` policy change puts it in force: the ledger's projection
// (config/policy.ts withLedgerPolicy) is the kernel's and tested there; here the collect step simply finds it in force.
const REGISTRY: EmberRegistry = {
  salt: SALT,
  count: EMBERS.length,
  embers: EMBERS.map((e) => ({
    kind: e.kind,
    h: emberHash(SALT, e.kind, e.id),
    type_label: EMBER_TYPE_LABELS[e.kind],
  })),
};

// The collect step with the signed registry in force.
function withRegistry(stage: Stage): Stage {
  return (ctx, a) => {
    const cfg = ctx.run.config;
    ctx.run.config = { ...cfg, policy: { ...cfg.policy, assets: { ...cfg.policy.assets, embers: REGISTRY } } };
    return stage(ctx, a);
  };
}

const secret = (set: readonly { kind: EmberKind; id: string }[]): string => JSON.stringify({ v: 1, embers: set });

function plantDay(secretText: string | undefined): Promise<RunResult> {
  const estate = makeOfflineEstate();
  estate.clock.advance(DAY_MS);
  estate.scenario.plants = true;
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({
    modelsLock: null,
    config: ESTATE_CONFIG_YAML,
    ...(secretText === undefined ? {} : { embers: secretText }),
  });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const built = buildStages(estate.deps(0));
  return runLifecycle({
    config,
    log: createObsLogger({ level: "silent" }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("embers"),
    ...built,
    stages: { ...built.stages, collect_aws: withRegistry(built.stages.collect_aws) },
  });
}

// Everything the run keeps or says, as text: no ember identifier may appear in any of it.
function persisted(r: RunResult): string {
  const a = r.artifacts;
  return JSON.stringify([a.receipts, a.findings, a.events, a.evidence, a.manifest, a.ledger, compositionOf(a).signals]);
}

describe("the run's decoys", () => {
  let touched: RunResult;
  let mismatched: RunResult;
  beforeAll(async () => {
    touched = await plantDay(secret(EMBERS));
    mismatched = await plantDay(secret(EMBERS.slice(1)));
  }, 120_000);

  it("a touch of a decoy key raises V-045 EMBER_KEY_USED, with no identifier in any receipt", () => {
    const used = touched.artifacts.findings.filter((f) => f.rule_id === "V-045" && f.facts.check === "EMBER_KEY_USED");
    expect(used.length).toBeGreaterThan(0);
    expect(used.every((f) => f.facts.ember_h === h(ALICE_KEY))).toBe(true);
    const text = persisted(touched);
    for (const id of IDS) expect(text).not.toContain(id);
  });

  it("sweeps the account's listed keys and hands V-045 the coverage by hash only", () => {
    const view = emberViewOf(compositionOf(touched.artifacts));
    // The state is judged per ember. Read with no evidence and no IAM receipt here, no
    // decoy can be judged, so each is a gap of its own rather than the whole state unread.
    expect(view?.state_read).toBe(true);
    expect(view?.state).toEqual([]);
    expect(view?.state_gaps?.length).toBeGreaterThan(0);
    const keys = view?.key_coverage.flatMap((cell) => cell.keys) ?? [];
    // The listed decoy was swept where the events were read; the other is not in any listing, so it is a gap.
    expect(keys.some((k) => k.h === h(LISTED_KEY) && k.state === "observed")).toBe(true);
    expect(
      keys.filter((k) => k.h === h(ALICE_KEY)).every((k) => k.state === "unobserved" && k.reason === "not_listed"),
    ).toBe(true);
    expect(JSON.stringify(view)).not.toContain(LISTED_KEY);
    // A matching Secret raises no mismatch.
    expect(touched.artifacts.findings.some((f) => f.facts.code === "EMBER_SET_MISMATCH")).toBe(false);
  });

  it("a Secret missing one ember raises EMBER_SET_MISMATCH by counts, and the missing one is still watched", () => {
    const mismatch = mismatched.artifacts.findings.find((f) => f.facts.code === "EMBER_SET_MISMATCH");
    expect(mismatch).toBeDefined();
    expect(mismatch?.rule_id).toBe("V-025");
    expect(mismatch?.facts).toMatchObject({ extra: 0, missing: 1 });
    // alice's key is gone from the Secret, still in the signed set: her touch is still seen.
    expect(mismatched.artifacts.findings.some((f) => f.rule_id === "V-045" && f.facts.ember_h === h(ALICE_KEY))).toBe(
      true,
    );
    const text = persisted(mismatched);
    for (const id of IDS) expect(text).not.toContain(id);
  });
});
