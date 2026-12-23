import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { RETIRED_SLACK_BLOCK_YAML } from "../model/__fixtures__/samples.js";
import { RETIRED_SLACK_SENTENCE } from "../model/config.js";
import { ConfigInvalidError } from "../model/errors.js";
import { NOT_PUSHED, type RunLedgerRecord } from "../model/ledger.js";
import { stateKeys } from "../model/manifest.js";
import type { PostRecord } from "../state/s3.js";
import {
  CONSOLE_ONLY_ESTATE_CONFIG_YAML,
  deterministicRandom,
  ENV,
  installAwsMocks,
  makeOfflineEstate,
  NO_SLACK_PIN,
} from "./__fixtures__/estate.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// Console-only, end to end: the configuration this build calls the default. No `slack` block, no bot token mounted, no
// push destination at all — and the run starts, scans, writes the bundle, the board and the ledger record, and finishes
// COMPLETE with exit 0. That is the whole claim; a run that lands in nobody's inbox is still a run, and nothing in it
// is degraded, warned about or waiting on a transport.
//
// The contrast case in the same file is the identical estate with the retired slack block: it is refused at load with
// exit 65 and the sentence that says where Slack went, before the run begins.

const ESTATE_WITH_SLACK_DESTINATION = `${CONSOLE_ONLY_ESTATE_CONFIG_YAML}notify:\n  destinations: [slack]\n`;

async function runEstate(configYaml: string, sinkSecrets: Record<string, string> | null | undefined) {
  const estate = makeOfflineEstate();
  // A console-only sink holds no bot token, so its preflight pins nothing. Anything else and the run would report
  // SINK_PIN_MISMATCH — correctly: a sink pinning a workspace the config never named IS drift.
  if (sinkSecrets === null) estate.sink.slackPinned = { ...NO_SLACK_PIN };
  const paths = makeEstate({ modelsLock: null, config: configYaml, sinkSecrets });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  installAwsMocks(estate.clock, estate.scenario);
  const result = await runLifecycle({
    config,
    log: createObsLogger({ level: "silent" }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("console-only"),
    ...buildStages(estate.deps(1)),
  });
  const instance = config.config.instance_id;
  return {
    estate,
    result,
    post: estate.bucket.getJson(stateKeys.post(instance, result.run_id)) as PostRecord | null,
    ledger: estate.bucket.getJson(stateKeys.ledgerHead(instance)) as RunLedgerRecord | null,
  };
}

describe("a run with no push destination", () => {
  it("starts, scans, writes the bundle, the board and the ledger, and completes", async () => {
    // The estate mounts no sink secret at all: console-only needs no Slack credential, and the loader must not
    // exit 64 here before the run began.
    const { estate, result, post, ledger } = await runEstate(CONSOLE_ONLY_ESTATE_CONFIG_YAML, null);

    expect(result.state).toBe("COMPLETE");
    expect(result.summary.exit_code).toBe(0);

    // The record is where the console reads it: the bundle, the board's three objects, and the ledger.
    const instance = "wardensec";
    expect(estate.bucket.objects.has(stateKeys.findings(instance, result.run_id))).toBe(true);
    expect(estate.bucket.getJson(stateKeys.manifest(instance, result.run_id))).not.toBeNull();
    expect(estate.bucket.objects.has(stateKeys.dashboardIndex(instance))).toBe(true);
    expect(ledger?.run_id).toBe(result.run_id);

    // NOT_PUSHED, and the push record says why: nowhere to push, nothing refused, nothing failed. The console, which
    // sends nothing, is the round's one destination and a skip.
    expect(post?.push_status).toBe(NOT_PUSHED);
    expect(ledger?.push_status).toBe(NOT_PUSHED);
    expect(ledger?.push).toEqual({ configured: [], delivered: 0, refused: 0, failed: 0, skipped: 1 });
    expect(post?.push).toEqual(ledger?.push);
    // No bot, so nothing to pin, and the record must not name one.
    expect(ledger === null ? false : Object.hasOwn(ledger, "slack_pinned")).toBe(false);

    // Nothing but the sink's preflight was dialled: the sink has no digest route to call.
    expect(estate.sink.completes).toBe(0);
  }, 60_000);

  it("refuses the estate with the retired block at load, with exit 65 and the sentence, before the run", () => {
    for (const yaml of [
      `${CONSOLE_ONLY_ESTATE_CONFIG_YAML}${RETIRED_SLACK_BLOCK_YAML}`,
      ESTATE_WITH_SLACK_DESTINATION,
    ]) {
      const paths = makeEstate({ modelsLock: null, config: yaml, sinkSecrets: null });
      let refused: unknown = null;
      try {
        loadConfig({ paths, env: {}, needs: NEEDS_RUN });
      } catch (e) {
        refused = e;
      }
      expect(refused).toBeInstanceOf(ConfigInvalidError);
      expect((refused as ConfigInvalidError).exitCode).toBe(65);
      expect((refused as ConfigInvalidError).issues.map((i) => i.message)).toEqual([RETIRED_SLACK_SENTENCE]);
    }
  });
});
