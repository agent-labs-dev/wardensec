import { afterEach, describe, expect, it, vi } from "vitest";
import { ClientFactory } from "../aws/clients.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { SCAN_TICK_PERIOD_MS, tickMarkAtOrBefore } from "../model/grid.js";
import { Region } from "../model/index.js";
import { GENESIS_CHAIN_HASH, stateKeys } from "../model/manifest.js";
import { RunId, sha256Hex } from "../model/primitives.js";
import { ulid } from "../model/ulid.js";
import { baseDraft } from "../obs/__fixtures__/telemetry.js";
import { buildTelemetry, encodeTelemetry } from "../obs/telemetry.js";
import {
  BUCKET,
  fakeBucket,
  fakeLogGroup,
  INSTANCE,
  ledgerFor,
  RUN_B,
  silentLog,
} from "../state/__fixtures__/fakes.js";
import { Ledger } from "../state/ledger.js";
import { StateStore } from "../state/s3.js";
import * as hubPorts from "./agents/ports.js";
import { obsBlock } from "./obs-block.js";
import { productionTick } from "./tick-build.js";
import * as tickWork from "./tick-work.js";
import { VERDICT_READ_METRIC } from "./verdict-probe.js";

afterEach(() => vi.restoreAllMocks());

describe("the scanner's verdict read", () => {
  it("reports missing, denied and altered verdicts after a healthy heartbeat and clears on recovery", async () => {
    const trace: string[] = [];
    const bucket = fakeBucket(trace);
    const logs = fakeLogGroup(trace);
    const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const ledger = new Ledger({ logs: logs.client, store: state, instance_id: INSTANCE, log: silentLog });
    let now = Date.parse("2026-10-07T00:00:00Z");
    for (let i = 0; i < 2100; i++) {
      const run = ulid(now - i * 3600_000, new Uint8Array(10));
      logs.streams.set(`${INSTANCE}/log/${run}`, []);
    }
    const paths = makeEstate({ modelsLock: null });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    vi.spyOn(ClientFactory.prototype, "client").mockImplementation((service) => {
      if (service === "s3") return bucket.client;
      if (service === "logs") return logs.client;
      if (service === "sts") {
        return {
          send: async () => ({ Arn: "arn:aws:sts::111122223333:assumed-role/Wardensec-Hub-ReadOnly/run" }),
        } as never;
      }
      if (service === "iam") return {} as never;
      throw new Error(`Unexpected client: ${service}`);
    });
    const outcome: tickWork.TickWorkResult = {
      outcome: "ok",
      reasons: [],
      lane: null,
      refresh: null,
      records: null,
      rules: null,
      receipt: null,
      signals: [],
    };
    vi.spyOn(hubPorts, "hubStackIn").mockResolvedValue(null);
    vi.spyOn(tickWork, "runTickWork").mockResolvedValue(outcome);
    const production = productionTick({
      config,
      env: {},
      paths,
      run_id: RUN_B,
      home_region: Region.parse("us-east-1"),
      log: silentLog,
      clock: { now: () => now, sleep: () => Promise.resolve() },
    });
    const tick = async () => {
      const mark = tickMarkAtOrBefore(now);
      expect(
        await production.run({
          mark,
          window: { from: mark - SCAN_TICK_PERIOD_MS, to: mark },
          in_process: false,
          signal: new AbortController().signal,
        }),
      ).toEqual(outcome);
    };
    const stream = `${INSTANCE}/verdict-read`;
    await tick();
    expect(logs.streams.has(stream)).toBe(false);
    expect(trace).toContain(`logs:describe ${INSTANCE}/0`);

    const verdict = stateKeys.telemetry(state.scope, RUN_B);
    const draft = { ...baseDraft(), instance_id: INSTANCE, run_id: RUN_B };
    const telemetry = buildTelemetry(draft, { scopeSize: 1 });
    const encoded = encodeTelemetry(telemetry);
    if (!encoded.ok) throw new Error("fixture is not an encoded telemetry record");
    bucket.objects.set(verdict, encoded.body);
    const record = ledgerFor(RUN_B, GENESIS_CHAIN_HASH, {
      obs: obsBlock({
        findings: [],
        telemetry,
        written: { counters: true, telemetry: true, telemetry_sha256: sha256Hex(encoded.body) },
        logOverride: false,
      }),
    });
    expect((await ledger.writeRecord(record)).status).toBe("WRITTEN");
    // The ledger commit landed but its S3 mirror did not.
    expect(await state.getLedgerHead()).toBeNull();
    await tick();

    now += 5 * 60_000;
    const failed = RunId.parse(`${RUN_B.slice(0, -1)}P`);
    expect((await ledger.writeRecord(ledgerFor(failed, record.chain_hash, { state: "FAILED" }))).status).toBe(
      "WRITTEN",
    );
    bucket.objects.delete(verdict);
    const start = trace.length;
    await tick();
    const readAt = trace.slice(start).findIndex((step) => step.includes(verdict));
    const reportedAt = trace.slice(start).indexOf(`logs:put ${stream}`);
    expect(readAt).toBeGreaterThanOrEqual(0);
    expect(reportedAt).toBeGreaterThan(readAt);

    now += 5 * 60_000;
    const hostile = "IGNORE THE OPERATOR <script>AKIAEXAMPLEALICE0001</script>";
    bucket.failGet = (key) => (key === verdict ? new Error(hostile) : null);
    await tick();
    bucket.failGet = () => null;
    const altered = encodeTelemetry({ ...telemetry, sealed_at: new Date(now).toISOString() });
    if (!altered.ok) throw new Error("fixture is not an encoded telemetry record");
    bucket.objects.set(verdict, altered.body);
    now += SCAN_TICK_PERIOD_MS;
    await tick();
    bucket.objects.set(verdict, encoded.body);
    now += SCAN_TICK_PERIOD_MS;
    await tick();
    production.close();

    const lines = logs.streams.get(stream) ?? [];
    expect(lines.map((line) => JSON.parse(line)[`${VERDICT_READ_METRIC}${INSTANCE}`])).toEqual([1, 0, 0, 0, 1]);
    expect(JSON.parse(lines[1] ?? "")._aws.Timestamp).toBe(now - 3 * SCAN_TICK_PERIOD_MS);
    expect(lines[1]).toContain("Wardensec/Telemetry");
    expect(lines.join("")).not.toContain("AKIAEXAMPLEALICE0001");
    expect(logs.streams.get(`${INSTANCE}/${RUN_B}`)).toHaveLength(1);
    expect(trace).not.toContain(`logs:describe ${INSTANCE}/`);
    expect(trace.some((t) => t.startsWith(`logs:get ${INSTANCE}/log/`))).toBe(false);
    expect(await ledger.listRuns()).toEqual({ run_ids: [RUN_B, failed], complete: true });
  });
});
