import { gunzipSync } from "node:zlib";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { entryOf } from "../console/pages/rule-wizard.js";
import { createObsLogger } from "../log.js";
import { Finding, type LoadedConfig } from "../model/index.js";
import { rule } from "../rules/custom/__fixtures__/estate.js";
import type { Wdc1Rule } from "../rules/custom/types.js";
import { HOUR, type Key, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { signPolicy } from "../testing/policy-change.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { type RunResult, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// (wiring audit 2, A3): whole scanner runs over the offline estate with the ledger as their authority source. A
// customer WDC1 rule a keeper signed into `rules.custom` runs in the sweep, after the vendor rules, and its CR- finding
// is stored on the board; a rule nobody signed never runs; and the first run under the release's field table upgrades
// the written rules once (CUSTOM_RULE_CHANGED for a rule whose captured fixtures now answer otherwise), never again.

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const TIMEOUT = 180_000;
const log = createObsLogger({ level: "silent" });
const day = 86_400_000;

interface World {
  estate: Estate;
  config: LoadedConfig;
  paths: ReturnType<typeof makeEstate>;
  L: Ledger;
  a: Key;
}

function world(): World {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const L = new Ledger(HUB, config.config.instance_id);
  L.t = estate.clock.now() - HOUR;
  const a = newKey(keeperId(1));
  L.genesis([a], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - day, expires: L.t + 300 * day, features: ["watch", "defend"] }),
  });
  return { estate, config, paths, L, a };
}

function runOnce(w: World, index: number): Promise<RunResult> {
  installAwsMocks(w.estate.clock, w.estate.scenario);
  return runLifecycle({
    config: w.config,
    log,
    env: ENV,
    paths: w.paths,
    clock: w.estate.clock,
    random: deterministicRandom(`custom-rules-${index}`),
    ...buildStages({
      ...w.estate.deps(index),
      authority: () => ledgerSources(w.L, () => ({})),
      authorityClock: () => new FoldClock({ wall: () => w.estate.clock.now(), mono: () => 0 }),
      gateAuthority: () => ledgerSources(w.L, () => ({})),
      gateClock: () => new FoldClock({ wall: () => w.estate.clock.now(), mono: () => 0 }),
    }),
  });
}

// The offline estate's instance requires a session token for its metadata service (estate-collectors.ts). The
// captured "matched" fixture row says optional, which this table answers as unmatched: its fixtures differ.
const IMDS1: Wdc1Rule = rule(
  { over: "asset", kind: "ec2.instance", where: { eq: ["MetadataOptions.HttpTokens", "required"] } },
  {
    id: "CR-001",
    title: "Instances that require IMDSv2",
    severity: "high",
    tests: { matched: [{ fields: { "MetadataOptions.HttpTokens": ["optional"] } }], unmatched: [] },
  },
);

function sign(w: World, body: Wdc1Rule, status: "shadow" | "live"): void {
  w.L.t = w.estate.clock.now();
  signPolicy(w.L, w.a, {
    key: "rules.custom",
    op: "set",
    subject: body.id,
    value: entryOf(body, status, "c".repeat(64)).entry,
  });
}

/** Every finding the run stored on its board (findings/<run_id>.json.gz). */
function storedBoard(w: World, r: RunResult): Finding[] {
  for (const [key, bytes] of w.estate.bucket.objects) {
    if (!key.includes("/findings/") || !key.includes(r.run_id)) continue;
    const board = JSON.parse(gunzipSync(bytes).toString("utf8")) as { findings: unknown[] };
    return board.findings.map((f) => Finding.parse(f));
  }
  return [];
}

const upgrades = (w: World) => [...w.estate.bucket.objects.keys()].filter((k) => k.includes("/rules/upgrades/"));
const changed = (r: RunResult) =>
  r.artifacts.findings.filter((f) => f.rule_id === "V-025" && f.facts.code === "CUSTOM_RULE_CHANGED");

describe("customer rules in the sweep", () => {
  const w = world();
  let unsigned: RunResult;
  let first: RunResult;
  let second: RunResult;
  beforeAll(async () => {
    // Run 1: the rule exists only as a draft (never signed): nothing runs it.
    unsigned = await runOnce(w, 1);
    sign(w, IMDS1, "live");
    w.estate.clock.advance(2 * day);
    first = await runOnce(w, 2);
    w.estate.clock.advance(2 * day);
    second = await runOnce(w, 3);
  }, TIMEOUT * 3);

  it("never runs a rule nobody signed", () => {
    expect(unsigned.state).not.toBe("FAILED");
    expect(unsigned.artifacts.findings.some((f) => f.rule_id.startsWith("CR-"))).toBe(false);
    expect(upgrades(w).length).toBeLessThanOrEqual(1);
  });

  it("runs the signed rule after the vendor rules, and stores its CR- finding on the board", () => {
    expect(first.steps.filter((s) => s.outcome !== "ok").map((s) => `${s.name} ${s.error_code ?? ""}`)).toEqual([]);
    expect(first.state).not.toBe("FAILED");
    const hits = first.artifacts.findings.filter((f) => f.rule_id === "CR-001");
    expect(hits.length).toBeGreaterThan(0);
    const f = hits[0] as Finding;
    expect(f).toMatchObject({ rule_version: "1.0", mode: "state", remediation_template: "R-14" });
    expect(f.severity.floor).toBe("high");
    const board = storedBoard(w, first);
    expect(board.some((b) => b.rule_id === "CR-001" && b.fingerprint === f.fingerprint)).toBe(true);
    // The vendor rules still ran, untouched.
    expect(first.artifacts.findings.some((x) => x.rule_id.startsWith("V-"))).toBe(true);
  });

  it("upgrades the written rules on the release's first run with them, once", () => {
    expect(changed(first).map((f) => f.facts.subject)).toEqual(["CR-001"]);
    expect(upgrades(w)).toHaveLength(1);
    expect(changed(second).map((f) => f.state)).toEqual(["RESOLVED"]);
    expect(second.artifacts.findings.some((f) => f.rule_id === "CR-001")).toBe(true);
  });
});
