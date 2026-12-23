import { gunzipSync } from "node:zlib";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { entryOf } from "../console/pages/rule-wizard.js";
import { cycleId } from "../lane/receipt.js";
import { createObsLogger } from "../log.js";
import { Finding } from "../model/index.js";
import { customHitEventKey, laneCustomHits, serialiseLaneCustomHits } from "../model/lane-custom-hits.js";
import { statePrefix } from "../model/manifest.js";
import { rule } from "../rules/custom/__fixtures__/estate.js";
import { effectiveCustomRules } from "../rules/custom/effective.js";
import type { Wdc1Rule } from "../rules/custom/types.js";
import { HOUR, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { signPolicy } from "../testing/policy-change.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { readAndFold } from "./authority.js";
import { type RunResult, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// A customer event rule's hit in the lane reaches the board. The lane keeps a cycle's hits in a write-once
// `lane/custom/` object (src/lane/run.ts); a whole scanner run over the offline estate reads the objects of its window
// and stores the rule's CR- finding on the board, citing the event from the run's own window. A hit whose event the run
// does not hold leaves the rule UNOBSERVED; a hit whose enabling record is not the effective one posts nothing.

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
// The offline estate's PutBucketTagging by alice, two hours before the run (estate.ts writeEvents, uuid(11)).
const TAGGED = "00000011-0000-4000-8000-000000000011";
const ABSENT = "00000999-0000-4000-8000-000000000999";

const TAGGING: Wdc1Rule = rule(
  { over: "event", calls: ["s3.amazonaws.com|PutBucketTagging"], where: { eq: ["failed", false] } } as never,
  {
    id: "CR-010",
    title: "Bucket tags changed",
    severity: "medium",
  },
);

describe("a lane hit of a customer event rule on the board", () => {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const L = new Ledger(HUB, config.config.instance_id);
  let run: RunResult;
  let enabledBy = "";

  beforeAll(async () => {
    L.t = estate.clock.now() - 3 * day;
    const a = newKey(keeperId(1));
    L.genesis([a], undefined, {
      license: testLicense({ hub: HUB, issued: L.t - day, expires: L.t + 300 * day, features: ["watch"] }),
    });
    L.t = estate.clock.now() - 2 * day;
    signPolicy(L, a, {
      key: "rules.custom",
      op: "set",
      subject: TAGGING.id,
      value: entryOf(TAGGING, "live", "c".repeat(64)).entry,
    });
    const fold = await readAndFold({
      account: HUB,
      instance_id: config.config.instance_id,
      generation: 1,
      sources: ledgerSources(L),
      clock: new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
    });
    const entry = effectiveCustomRules(fold.state as never).entries[0];
    expect(entry).toBeDefined();
    enabledBy = entry?.enabled_by ?? "";
    // One lane cycle an hour ago: the tagging event, an event the run does not hold, and a hit under a forged record.
    const cycle = cycleId(estate.clock.now() - HOUR, "0000abcd");
    const hit = { rule_id: TAGGING.id, rule_version: TAGGING.version, severity: "medium" as const, account: HUB };
    const inputs = [
      { ...hit, enabled_by: enabledBy, eventId: TAGGED, region: "us-east-1" },
      { ...hit, enabled_by: enabledBy, eventId: ABSENT, region: "us-east-1" },
      { ...hit, rule_version: 2, enabled_by: enabledBy, eventId: TAGGED, region: "us-east-1" },
      { ...hit, enabled_by: "d".repeat(64), eventId: TAGGED, region: "us-east-1" },
    ];
    for (const eventId of [TAGGED, ABSENT]) {
      const rec = laneCustomHits(
        cycle,
        inputs.filter((input) => input.eventId === eventId),
      );
      const key = `${statePrefix(config.config.instance_id)}/${customHitEventKey(cycle, HUB, eventId, rec)}`;
      estate.bucket.objects.set(key, Buffer.from(serialiseLaneCustomHits(rec), "utf8"));
    }
    installAwsMocks(estate.clock, estate.scenario);
    run = await runLifecycle({
      config,
      log,
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("custom-lane-1"),
      ...buildStages({
        ...estate.deps(1),
        authority: () => ledgerSources(L, () => ({})),
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
        gateAuthority: () => ledgerSources(L, () => ({})),
        gateClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      }),
    });
  }, TIMEOUT);

  it("stores the lane hit as the rule's CR- finding, citing the event from the run's own window", () => {
    expect(run.state).not.toBe("FAILED");
    const hits = run.artifacts.findings.filter((f) => f.rule_id === "CR-010");
    expect(hits).toHaveLength(1);
    const f = hits[0] as Finding;
    expect(f).toMatchObject({ mode: "log", account: HUB });
    expect(f.severity.assigned).toBe("medium");
    expect(f.evidence.map((e) => e.ref)).toEqual([`t/${TAGGED}`]);
    expect(f.facts.custom_enabled_by).toBe(enabledBy);
    let board: Finding[] = [];
    for (const [key, bytes] of estate.bucket.objects) {
      if (!key.includes("/findings/") || !key.includes(run.run_id)) continue;
      board = (JSON.parse(gunzipSync(bytes).toString("utf8")) as { findings: unknown[] }).findings.map((x) =>
        Finding.parse(x),
      );
    }
    expect(board.some((b) => b.rule_id === "CR-010" && b.fingerprint === f.fingerprint)).toBe(true);
  });
});
