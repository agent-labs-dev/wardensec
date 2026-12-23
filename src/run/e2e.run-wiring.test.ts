import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import type { Finding } from "../model/finding.js";
import type { RunLedgerRecord } from "../model/ledger.js";
import { stateKeys } from "../model/manifest.js";
import { decodeTelemetry } from "../obs/telemetry.js";
import {
  CONSOLE_ONLY_ESTATE_CONFIG_YAML,
  DAY_MS,
  deterministicRandom,
  ENV,
  installAwsMocks,
  makeOfflineEstate,
  NO_SLACK_PIN,
} from "./__fixtures__/estate.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

// through the production run: the composed stages, the fixture bucket and log group. The node's wall clock is 400 days
// ahead of AWS; the boot read of AWS time answers with the estate's own time.

async function runEstate(opts: { skewMs: number | null; lookalike?: boolean }) {
  const estate = makeOfflineEstate();
  // The plant day with a second vendor role: the role created this run, `vendor-access`, is two edits from an
  // existing one, `vendor-access-2`.
  if (opts.lookalike === true) {
    estate.scenario.plants = true;
    estate.scenario.secondVendorRole = true;
  }
  estate.sink.slackPinned = { ...NO_SLACK_PIN };
  const paths = makeEstate({ modelsLock: null, config: CONSOLE_ONLY_ESTATE_CONFIG_YAML, sinkSecrets: null });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  installAwsMocks(estate.clock, estate.scenario);
  const skew = opts.skewMs ?? 0;
  const result = await runLifecycle({
    config,
    log: createObsLogger({ level: "silent" }),
    env: ENV,
    paths,
    clock: estate.clock,
    random: deterministicRandom("run-wiring"),
    // The node: its wall clock is off by `skew`, its monotonic clock runs with the estate's.
    localClocks: { wall: () => estate.clock.now() + skew, mono: () => estate.clock.now() },
    // AWS answers once, with its own time (the estate's), or not at all.
    awsTime:
      opts.skewMs === null
        ? null
        : (sink) => {
            sink.observe("sts", new Date(estate.clock.now()).toUTCString(), sink.sent());
            return Promise.resolve();
          },
    ...buildStages(estate.deps(1)),
  });
  const instance = config.config.instance_id;
  const ledger = estate.bucket.getJson(stateKeys.ledgerHead(instance)) as RunLedgerRecord;
  const board = estate.bucket.objects.get(stateKeys.findings(instance, result.run_id));
  if (board === undefined) throw new Error("the run wrote its board");
  const findings = (JSON.parse(gunzipSync(board).toString("utf8")) as { findings: Finding[] }).findings;
  const telemetryBytes = estate.bucket.objects.get(
    stateKeys.telemetry({ instance_id: instance, profile: "full" }, result.run_id),
  );
  return { estate, result, ledger, findings, telemetryBytes };
}

const clockSkew = (findings: readonly Finding[]) =>
  findings.filter((f) => f.rule_id === "V-025" && f.facts.code === "CLOCK_SKEW");

describe("the run's AWS time and telemetry record", () => {
  it("keeps AWS time on a node 400 days ahead, raises CLOCK_SKEW once, and writes the skew into the telemetry", async () => {
    const start = Date.parse("2026-09-08T06:00:00Z");
    const { result, ledger, findings, telemetryBytes } = await runEstate({ skewMs: 400 * DAY_MS });
    expect(result.summary.started).toBe(new Date(start).toISOString());
    expect(ledger.started).toBe(result.summary.started);
    expect(Date.parse(ledger.finished) - start).toBeLessThan(DAY_MS);
    const raised = clockSkew(findings);
    expect(raised).toHaveLength(1);
    expect(raised[0]?.facts.subject).toBe("run-clock");
    if (telemetryBytes === undefined) throw new Error("the run wrote its telemetry record");
    const decoded = decodeTelemetry(telemetryBytes);
    if (!decoded.ok) throw new Error(`telemetry did not decode: ${JSON.stringify(decoded)}`);
    expect(decoded.record.aws_now_skew_ms).toBe(400 * DAY_MS);
    expect(decoded.record.run_id).toBe(result.run_id);
  }, 60_000);

  it("seals the telemetry record and the ledger's obs block carries its hash", async () => {
    const { ledger, telemetryBytes, result } = await runEstate({ skewMs: 1_000 });
    if (telemetryBytes === undefined) throw new Error("the run wrote its telemetry record");
    expect(ledger.obs?.telemetry_sha256).toBe(createHash("sha256").update(telemetryBytes).digest("hex"));
    expect(ledger.obs?.gap).toBe(false);
    expect(ledger.obs?.receipts_wanted).toBeGreaterThan(0);
    // A right clock raises nothing.
    const decoded = decodeTelemetry(telemetryBytes);
    if (!decoded.ok) throw new Error("the record decodes");
    expect(decoded.record.steps.map((s) => s.step)).toContain("normalise");
    // phase A is a child span of the investigate step's row.
    const investigate = decoded.record.steps.find((s) => s.step === "investigate");
    expect(decoded.record.spans.map((s) => [s.name, s.parent])).toEqual([
      ["investigate.phase_a", investigate?.span_id],
    ]);
    // Values the run does not read are unknown, never a zero that looks measured.
    expect(decoded.record.health_integrity.verdict).toBe("unknown");
    expect(decoded.record.license.state).toBeNull();
    expect(JSON.parse(gunzipSync(telemetryBytes).toString("utf8")).run_id).toBe(result.run_id);
  }, 60_000);

  it("with no AWS time keeps the node's clock and writes the skew as unknown", async () => {
    const { telemetryBytes, findings } = await runEstate({ skewMs: null });
    if (telemetryBytes === undefined) throw new Error("the run wrote its telemetry record");
    const decoded = decodeTelemetry(telemetryBytes);
    expect(decoded.ok && decoded.record.aws_now_skew_ms).toBeNull();
    expect(clockSkew(findings)).toEqual([]);
  }, 60_000);

  it("marks a new role named like an existing one mimics_existing, and the normalise step reports its budget row", async () => {
    const { result } = await runEstate({ skewMs: 0, lookalike: true });
    const created = result.artifacts.events.filter((e) => e.event_name === "CreateRole");
    expect(created.length).toBeGreaterThan(0);
    expect(created.map((e) => e.request["roleName.form"])).toContain("mimics_existing");
    const normalise = result.steps.find((s) => s.name === "normalise");
    expect(normalise?.ops).toEqual([{ budget: "nameform_ops", used: expect.any(Number), limit: 2_000_000 }]);
    expect(normalise?.ops?.[0]?.used).toBeGreaterThan(0);
    // The name never reaches the record: the event carries the form token and the principal's handle only.
    expect(JSON.stringify(created)).not.toContain("vendor-access");
  }, 60_000);

  it("records the run's events in account, region, time and id order, not in arrival order", async () => {
    const { result } = await runEstate({ skewMs: 0 });
    const events = result.artifacts.events;
    const keys = events.map((e) => [e.account, e.region, e.time, e.tid].join("\n"));
    expect(keys).toEqual([...keys].sort());
    // The collect stage's receipts follow the plan's cells, not the order the cells finished in.
    const cells = (result.artifacts.plan?.cells ?? []).map((c) =>
      [c.collector, c.account, c.region ?? c.cluster].join("|"),
    );
    const planned = result.artifacts.receipts
      .map((r) => cells.indexOf([r.collector, r.account, r.region ?? r.cluster].join("|")))
      .filter((i) => i >= 0);
    expect(planned.length).toBeGreaterThan(17);
    expect(planned).toEqual([...planned].sort((a, b) => a - b));
  }, 60_000);
});
