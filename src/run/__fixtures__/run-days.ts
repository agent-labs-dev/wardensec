import { expect } from "vitest";
import { feedTrust, memoryObjects } from "../../advisories/__fixtures__/feed.js";
import { FoldClock } from "../../authority/time.js";
import { makeEstate } from "../../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../../config/load.js";
import { createObsLogger } from "../../log.js";
import type { RunLedgerRecord } from "../../model/ledger.js";
import { manifestWithReadObservations, SnapshotManifest, stateKeys } from "../../model/manifest.js";
import { ReceiptObservations } from "../../model/receipt.js";
import { RuleSummary } from "../../model/rule-summary.js";
import type { Ledger } from "../../testing/authority-ledger.js";
import { ledgerSources } from "../../testing/authority-run.js";
import { runLifecycle } from "../lifecycle.js";
import { buildStages, type StageDeps } from "../stages.js";
import type { AdvisorySources } from "../vuln-chain.js";
import {
  CONSOLE_ONLY_ESTATE_CONFIG_YAML,
  deterministicRandom,
  ENV,
  installAwsMocks,
  makeOfflineEstate,
  NO_SLACK_PIN,
  type Scenario,
} from "./estate.js";

// The production run over the offline estate, a day at a time, with the advisory feed the caller hands it. The runs the
// vulnerability and graph wiring tests read their results from.

const trust = feedTrust();
const sources = (files: Map<string, Buffer>): AdvisorySources => ({
  objects: memoryObjects(files),
  root: trust.state,
  baseline: null,
});
export async function runDays(
  files: () => Map<string, Buffer>,
  between?: (
    day: number,
    b: ReturnType<typeof makeOfflineEstate>["bucket"],
    instance: string,
    config: ReturnType<typeof loadConfig>,
  ) => void | Promise<void>,
  days = 1,
  opts: {
    /** The scenario to play, or one per day. */
    scenario?: Partial<Scenario> | ((day: number) => Partial<Scenario>);
    env?: Record<string, string>;
    /** The production advisory sources instead of the fixture feed. */
    advisories?: StageDeps["advisories"];
    /** The authority ledger the runs fold; absent, no ledger is read. */
    ledger?: Ledger;
  } = {},
) {
  const estate = makeOfflineEstate();
  estate.sink.slackPinned = { ...NO_SLACK_PIN };
  const paths = makeEstate({ modelsLock: null, config: CONSOLE_ONLY_ESTATE_CONFIG_YAML, sinkSecrets: null });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const instance = config.config.instance_id;
  const out: { run_id: string; manifest: SnapshotManifest; ledger: RunLedgerRecord; rules: RuleSummary }[] = [];
  for (let n = 0; n < days; n++) {
    await between?.(n, estate.bucket, instance, config);
    const scenario = opts.scenario ?? {};
    Object.assign(estate.scenario, typeof scenario === "function" ? scenario(n) : scenario);
    installAwsMocks(estate.clock, estate.scenario);
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: { ...ENV, ...(opts.env ?? {}) },
      paths,
      clock: estate.clock,
      random: deterministicRandom(`wr-48-${n}`),
      localClocks: { wall: () => estate.clock.now(), mono: () => estate.clock.now() },
      awsTime: (sink) => {
        sink.observe("sts", new Date(estate.clock.now()).toUTCString(), sink.sent());
        return Promise.resolve();
      },
      ...buildStages({
        ...estate.deps(n + 1),
        ...(opts.ledger === undefined
          ? {}
          : {
              authority: () => ledgerSources(opts.ledger as Ledger),
              authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
            }),
        advisories: opts.advisories ?? (() => sources(files())),
      }),
    });
    expect(result.state).not.toBe("FAILED");
    out.push({
      run_id: result.run_id,
      manifest: manifestWithReadObservations(
        SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(instance, result.run_id))),
        estate.bucket.objects.has(stateKeys.readObservations(instance, result.run_id))
          ? ReceiptObservations.parse(estate.bucket.getJson(stateKeys.readObservations(instance, result.run_id)))
          : null,
      ),
      ledger: estate.bucket.getJson(stateKeys.ledgerHead(instance)) as RunLedgerRecord,
      rules: RuleSummary.parse(estate.bucket.getJson(stateKeys.ruleSummary(instance, result.run_id))),
    });
    estate.clock.advance(86_400_000);
  }
  return { out, bucket: estate.bucket, instance, estate, config };
}
