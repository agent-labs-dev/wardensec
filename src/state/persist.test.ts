import { createHash } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { GetObjectCommand, PutObjectCommand } from "@aws-sdk/client-s3";
import type { DestinationStream } from "pino";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { renderRuns } from "../console/pages/runs.js";
import { createObsLogger } from "../log.js";
import { aggregates, EID, EID2, evidence, SHA_A, SHA_B } from "../model/__fixtures__/samples.js";
import { AgentMemory } from "../model/agent-memory.js";
import { NOT_PUSHED, RunLedgerRecord, RunObjectsList } from "../model/ledger.js";
import {
  GENESIS_CHAIN_HASH,
  OVERWRITABLE_KEYS,
  STATE_KEY_CLASS,
  type StateScope,
  stateKeyClass,
  stateKeys,
  WRITE_ONCE_PREFIXES,
} from "../model/manifest.js";
import { DeliveryRound, freshBook } from "../notify/delivery.js";
import { baseDraft, diedRun } from "../obs/__fixtures__/telemetry.js";
import { CountersV1 } from "../obs/counters.js";
import { buildTelemetry, decodeTelemetry, RunTelemetry } from "../obs/telemetry.js";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { DashboardHistory, STOPPED_RUN_STATE } from "../render/dashboard-types.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
} from "../run/__fixtures__/estate.js";
import { runLifecycle } from "../run/lifecycle.js";
import { courierRound, noticeTopicArn, WEBHOOK_BUDGET_MS } from "../run/push.js";
import { buildStages } from "../run/stages.js";
import { stagedCourierSigner } from "../witness/courier/webhook.js";
import { CONTRACT } from "../witness/obs.contract.js";
import {
  BUCKET,
  boardFor,
  fakeBucket,
  fakeLogGroup,
  INSTANCE,
  ledgerFor,
  manifestFor,
  RUN_A,
  RUN_B,
  RUN_C,
  silentLog,
  snapshotFor,
} from "./__fixtures__/fakes.js";
import { canonicalJson } from "./chain.js";
import { isStateError } from "./errors.js";
import { Ledger } from "./ledger.js";
import { selectBaseline } from "./manifest.js";
import {
  appendHistory,
  checkRunObjects,
  DASHBOARD_HISTORY_MAX,
  type DashboardRunSummary,
  type DashboardWrite,
  NON_DEGRADING_CODES,
  PERSIST_ORDER,
  type PersistPlan,
  type PostResult,
  persistRun,
  stoppedSummary,
} from "./persist.js";
import { sealRun } from "./rc.js";
import { HTML_CONTENT_TYPE, objectBytes, StateStore } from "./s3.js";

function summaryFor(runId: string, started = "2026-09-08T06:00:00Z"): DashboardRunSummary {
  return {
    run_id: runId,
    started,
    state: "COMPLETE",
    layout: "daily",
    counts: {
      new: 1,
      changed: 0,
      reopened: 0,
      resolved: 0,
      open_critical: 1,
      open_high: 0,
      unobserved: 0,
      suppressed: 0,
    },
    model: { asked: 0, verified: 0, disputed: 0, unsettled: 0, calls: 0, usd: 0 },
    coverage_line: "coverage: accounts 1/1 · regions 1/1",
  };
}

function dashboardFor(runId: string): DashboardWrite {
  return {
    index: objectBytes(`<!doctype html><title>Warden AI board — ${INSTANCE}</title><p>index ${runId}</p>`),
    run: objectBytes(`<!doctype html><title>Warden AI board — ${INSTANCE}</title><p>run ${runId}</p>`),
    run_key: stateKeys.dashboardRun(INSTANCE, runId),
    summary: summaryFor(runId),
  };
}

const HISTORY_KEY = stateKeys.dashboardHistory(INSTANCE);
const INDEX_KEY = stateKeys.dashboardIndex(INSTANCE);

// RUN_B's telemetry record (.1): the fixture's smallest valid record, under this run's id.
function telemetryFor(runId: string, profile: "full" | "log" = "full"): RunTelemetry {
  const d = baseDraft();
  d.run_id = runId;
  d.profile = profile;
  d.collect.by_collector.iam.api_calls = 5;
  return RunTelemetry.parse(buildTelemetry(d, { scopeSize: 0 }));
}

function emptyMemory(runId: string): AgentMemory {
  return AgentMemory.parse({
    v: 1,
    run_id: runId,
    day: "2026-09-08",
    verdicts: [],
    cases: [],
    refuted: [],
    dispositions: [],
    accused: [],
  });
}

function rig(scope: StateScope = INSTANCE) {
  const trace: string[] = [];
  const bucket = fakeBucket(trace);
  const group = fakeLogGroup(trace);
  const store = new StateStore({
    s3: bucket.client,
    bucket: BUCKET,
    instance_id: INSTANCE,
    ...(typeof scope === "string" ? {} : { profile: scope.profile }),
    log: silentLog,
  });
  const clock = () => new Date("2026-09-08T06:20:00Z");
  const ledger = new Ledger({ logs: group.client, store, instance_id: INSTANCE, clock, log: silentLog });
  const plan = (patch: Partial<PersistPlan> = {}): PersistPlan => ({
    snapshot: snapshotFor(RUN_B),
    board: boardFor(RUN_B),
    aggregates: aggregates(),
    resolved_index: { v: 1, run_id: RUN_B, entries: {} },
    evidence: [evidence()],
    manifest: manifestFor(RUN_B, {
      prev_chain_hash: GENESIS_CHAIN_HASH,
      baseline_run_id: null,
      baseline_status: "NONE",
    }),
    digest_sha256: SHA_A,
    dashboard: dashboardFor(RUN_B),
    post: () => {
      trace.push("post");
      return Promise.resolve<PostResult>({ push_status: 200, attempts: 1, payloads: 1 });
    },
    ledgerRecord: (post): RunLedgerRecord => ledgerFor(RUN_B, GENESIS_CHAIN_HASH, { push_status: post.push_status }),
    obs: { telemetry: telemetryFor(RUN_B, typeof scope === "string" ? "full" : scope.profile), died_won: [] },
    // the agents' memory, under the run the plan persists.
    agent_memory: emptyMemory(patch.manifest?.run_id ?? RUN_B),
    ...patch,
  });
  return { trace, bucket, group, store, ledger, clock, plan };
}

// Maps the trace to step names so the order can be compared literally.
function stepsOf(trace: readonly string[]): string[] {
  const out: string[] = [];
  for (const t of trace) {
    // a trusted write reads its key's current checksum first; the step is the put.
    if (t.startsWith("s3:head")) continue;
    if (t === "post") out.push("post");
    else if (t.includes("/snapshots/")) out.push("snapshot");
    else if (t.includes("/findings/")) out.push("findings");
    else if (t.includes("/aggregates/")) out.push("aggregates");
    else if (t.includes("/resolved/")) out.push("resolved_index");
    else if (t.startsWith("s3:put") && t.includes("/agent/memory/")) out.push("agent_memory");
    else if (t.includes("/evidence/")) out.push("evidence");
    else if (t.startsWith("s3:put") && t.includes("/obs/counters/")) out.push("counters");
    else if (t.startsWith("s3:put") && t.endsWith(".telemetry.json.gz")) out.push("telemetry");
    else if (t.endsWith(".manifest.json")) out.push("manifest");
    // The index is the last of the board's three writes; one entry stands for the step.
    else if (t.startsWith("s3:put") && t.endsWith("/dashboard/index.html")) out.push("dashboard");
    else if (t.endsWith(".post.json")) out.push("post_record");
    else if (t.startsWith("s3:put") && t.endsWith(".objects.json")) out.push("objects");
    else if (t.startsWith("logs:put")) out.push("ledger");
    else if (t.endsWith("/ledger/head.json") && t.startsWith("s3:put")) out.push("head");
  }
  return out;
}

describe("persistRun", () => {
  it("writes snapshot, findings, aggregates and evidence, then the manifest, then posts, then confirms and ledgers", async () => {
    const r = rig();
    const out = await persistRun({ store: r.store, ledger: r.ledger, clock: r.clock, log: silentLog }, r.plan());
    expect(stepsOf(r.trace)).toEqual([...PERSIST_ORDER]);
    expect(out.order).toEqual([...PERSIST_ORDER]);
    expect(out.codes).toEqual([]);
    expect(out.degraded).toBe(false);
    expect(out.post_failed).toBe(false);
    expect(Object.values(out.steps).every((s) => s === "DONE")).toBe(true);
    expect(r.bucket.getJson(stateKeys.post(INSTANCE, RUN_B))).toMatchObject({
      run_id: RUN_B,
      push_status: 200,
      digest_sha256: SHA_A,
      posted_at: "2026-09-08T06:20:00.000Z",
    });
    const record = out.ledger_record;
    expect(record).not.toBeNull();
    expect(r.group.streams.get(`${INSTANCE}/${RUN_B}`)).toEqual([canonicalJson(record)]);
    expect(r.bucket.getJson(stateKeys.ledgerHead(INSTANCE))).toEqual(record);
    expect(out.ledger).toEqual({ status: "WRITTEN", stream: `${INSTANCE}/${RUN_B}` });
  });

  describe("the board", () => {
    it.each(["write failure", "read failure", "empty", "populated"] as const)(
      "publishes and reads both boards when dashboard extras are %s",
      async (mode) => {
        const r = rig();
        const extras = (key: string) => key.includes("/dashboard/extras-v1/") && !key.endsWith(".outcome.json");
        if (mode === "write failure") r.bucket.failPut = (key) => (extras(key) ? new Error("unavailable") : null);
        const pack_inputs = mode === "empty" ? [] : [{ pack: "crypto-signing", kind: "kms.key", observed: 1 }];
        await r.store.putDashboardInput(RUN_B, { ...dashboardInput(), pack_inputs, known_good_candidates: [] });
        if (mode === "read failure") r.bucket.failGet = (key) => (extras(key) ? new Error("unavailable") : null);
        expect([...r.bucket.objects.keys()].filter(extras)).toHaveLength(
          mode === "empty" || mode === "write failure" ? 0 : 1,
        );
        for (const board of [(await r.store.getDashboardCurrent())?.input, await r.store.getDashboardRunInput(RUN_B)]) {
          expect(board?.run).toEqual(dashboardInput().run);
          expect(board?.extras_unread ?? false).toBe(mode.endsWith("failure"));
          expect(board?.pack_inputs).toEqual(mode === "populated" ? pack_inputs : undefined);
        }
      },
    );
    it.each([
      "expired outcome",
      "recorded read failure",
      "missing extras",
      "invalid JSON",
      "invalid fields",
      "checksum mismatch",
      "wrong run",
      "oversized base",
    ] as const)("repairs both copies after %s while marking old extras unavailable", async (defect) => {
      const bucket = fakeBucket();
      const store = new StateStore({
        s3: bucket.client,
        bucket: BUCKET,
        instance_id: INSTANCE,
        log: silentLog,
        max_object_bytes: 256 * 1024,
      });
      const input = dashboardInput();
      input.run = { ...input.run, run_id: RUN_B };
      const key = stateKeys.dashboardRunInput(store.scope, RUN_B);
      await store.putDashboardInput(RUN_B, input);
      let reference = "b".repeat(64);
      const putExtra = (bytes: Buffer, matching: boolean) => {
        if (matching) reference = sha256Hex(bytes);
        bucket.objects.set(stateKeys.dashboardExtras(store.scope, reference), bytes);
      };
      if (defect === "expired outcome") reference = "outcome:1700000000000:00112233-4455-4677-8899-aabbccddeeff";
      if (defect === "recorded read failure") reference = "not saved: read failed";
      if (defect === "invalid JSON") putExtra(Buffer.from("{"), true);
      if (defect === "invalid fields") putExtra(Buffer.from('{"pack_inputs":1}'), true);
      if (defect === "checksum mismatch") putExtra(Buffer.from("{}"), false);
      if (defect === "wrong run") {
        bucket.putJson(key, { ...input, run: { ...input.run, run_id: RUN_A } });
        bucket.failGet = (key) => (key.includes("/dashboard/extras-v1/") ? new Error("unavailable") : null);
      }
      if (defect === "oversized base") bucket.objects.set(key, Buffer.alloc(256 * 1024 + 1));
      bucket.metadata.set(key, { extras: reference });
      await store.putDashboardInput(RUN_B, input);
      bucket.failGet = () => null;
      const reason = {
        "expired outcome": "outcome not recorded",
        "recorded read failure": "read failed",
        "missing extras": "object missing",
        "invalid JSON": "invalid JSON",
        "invalid fields": "invalid fields",
        "checksum mismatch": "checksum mismatch",
        "wrong run": "invalid fields",
        "oversized base": "invalid fields",
      }[defect];
      for (const board of [(await store.getDashboardCurrent())?.input, await store.getDashboardRunInput(RUN_B)]) {
        expect(board?.run.run_id).toBe(RUN_B);
        expect(board).toMatchObject({ extras_unread: true, extras_reason: reason });
      }
      const pack_inputs = [{ pack: "crypto-signing", kind: "kms.key", observed: 1 }];
      await store.putDashboardInput(RUN_B, { ...input, pack_inputs });
      await new Promise((resolve) => setImmediate(resolve));
      expect((await store.getDashboardCurrent())?.input.pack_inputs).toEqual(pack_inputs);
      expect((await store.getDashboardRunInput(RUN_B))?.pack_inputs).toEqual(pack_inputs);
    });

    it("keeps a valid pack projection beside malformed candidates in both dashboard copies", async () => {
      const { store, bucket } = rig();
      const board = dashboardInput();
      await store.putDashboardInput(RUN_B, board);
      const pack_inputs = [{ pack: "crypto-signing", kind: "kms.key", observed: 1 }];
      const bytes = Buffer.from(JSON.stringify({ pack_inputs, known_good_candidates: "invalid" }));
      const digest = sha256Hex(bytes);
      bucket.objects.set(stateKeys.dashboardExtras(store.scope, digest), bytes);
      const key = stateKeys.dashboardRunInput(store.scope, RUN_B);
      bucket.metadata.set(key, { extras: digest });
      await store.putDashboardInput(RUN_B, board);
      for (const read of [(await store.getDashboardCurrent())?.input, await store.getDashboardRunInput(RUN_B)]) {
        expect(read).toMatchObject({ pack_inputs, extras_reason: "invalid fields" });
        expect(read?.known_good_candidates).toBeUndefined();
      }
    });

    it("distinguishes a delivery receipt filed under the wrong run from an absent receipt", async () => {
      const { store, bucket } = rig();
      await expect(store.getRunDelivery(RUN_B)).resolves.toBeNull();
      bucket.putJson(stateKeys.runDelivery(store.scope, RUN_B), {
        v: 1,
        run_id: RUN_A,
        instance_id: INSTANCE,
        at: "2026-09-08T06:20:00.000Z",
        channels: [],
      });
      await expect(store.getRunDelivery(RUN_B)).rejects.toMatchObject({ reason: "invalid fields" });
    });

    it("writes history.json, the run page and the index under dashboard/ with their content types, before the post", async () => {
      const r = rig();
      await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, r.plan());
      const runKey = stateKeys.dashboardRun(INSTANCE, RUN_B);
      expect([HISTORY_KEY, runKey, INDEX_KEY].map((k) => r.bucket.objects.has(k))).toEqual([true, true, true]);
      expect(r.bucket.contentTypes.get(HISTORY_KEY)).toBe("application/json");
      expect(r.bucket.contentTypes.get(runKey)).toBe(HTML_CONTENT_TYPE);
      expect(r.bucket.contentTypes.get(INDEX_KEY)).toBe(HTML_CONTENT_TYPE);
      expect(Buffer.from(r.bucket.objects.get(INDEX_KEY) ?? []).toString("utf8")).toContain(`index ${RUN_B}`);
      expect(Buffer.from(r.bucket.objects.get(runKey) ?? []).toString("utf8")).toContain(`run ${RUN_B}`);
      // First run: no history to read, one entry written.
      expect(r.bucket.getJson(HISTORY_KEY)).toEqual({ schema_version: 1, runs: [summaryFor(RUN_B)] });
      const puts = r.trace.filter((t) => t.startsWith("s3:put") || t === "post");
      expect(puts.indexOf(`s3:put ${INDEX_KEY}`)).toBeLessThan(puts.indexOf("post"));
      // The run page first, so no history entry or index link ever names a page that was never written.
      expect(puts.indexOf(`s3:put ${runKey}`)).toBeLessThan(puts.indexOf(`s3:put ${HISTORY_KEY}`));
      expect(puts.indexOf(`s3:put ${HISTORY_KEY}`)).toBeLessThan(puts.indexOf(`s3:put ${INDEX_KEY}`));
    });

    it("appends today's summary to an existing history, newest last, and caps the trend at 400 entries", async () => {
      const r = rig();
      const old = Array.from({ length: DASHBOARD_HISTORY_MAX }, (_, i) =>
        summaryFor(`01J9Q0${String(i).padStart(20, "0")}`, `2026-01-01T06:00:${String(i % 60).padStart(2, "0")}Z`),
      );
      r.bucket.putJson(HISTORY_KEY, { schema_version: 1, runs: old });
      await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, r.plan());
      const history = r.bucket.getJson(HISTORY_KEY) as { runs: DashboardRunSummary[] };
      expect(history.runs).toHaveLength(DASHBOARD_HISTORY_MAX);
      expect(history.runs.at(-1)).toEqual(summaryFor(RUN_B));
      expect(history.runs[0]).toEqual(old[1]);
    });

    it("keeps the readable history when a corrupt row shares the same object", async () => {
      const r = rig();
      const old = summaryFor(RUN_A);
      r.bucket.putJson(HISTORY_KEY, { schema_version: 1, runs: [old, { run_id: RUN_C }] });
      const etag = await r.store.headEtag(HISTORY_KEY);
      expect(etag).toEqual(expect.any(String));
      await persistRun({ store: r.store, ledger: r.ledger, clock: r.clock, log: silentLog }, r.plan());
      const history = DashboardHistory.parse(r.bucket.getJson(HISTORY_KEY));
      expect(history.runs).toEqual([old, summaryFor(RUN_B)]);
      expect(r.bucket.puts.get(HISTORY_KEY)?.ifMatch).toBe(etag);
    });

    it("a re-run of the same run_id replaces its own entry rather than doubling it", () => {
      const twice = appendHistory(appendHistory(null, summaryFor(RUN_B)), { ...summaryFor(RUN_B), state: "DEGRADED" });
      expect(twice.runs).toHaveLength(1);
      expect(twice.runs[0]?.state).toBe("DEGRADED");
    });

    // A run the next one set aside wrote its summary from its manifest, which said COMPLETE over a run that never
    // finished. The run that set it aside is the one that knows, so its history write says so — and enters the run
    // when it stopped before writing a summary at all, so the trend never shows a stopped run as a finished one.
    it("marks a run set aside as stopped, and enters one that stopped before its own summary, in run order", () => {
      const prior = appendHistory(null, summaryFor(RUN_A));
      const marked = appendHistory(prior, summaryFor(RUN_C), [RUN_A]);
      expect(marked.runs.map((r) => [r.run_id, r.state])).toEqual([
        [RUN_A, STOPPED_RUN_STATE],
        [RUN_C, "COMPLETE"],
      ]);
      expect(marked.runs[0]?.counts).toEqual(summaryFor(RUN_A).counts);

      const entered = appendHistory(prior, summaryFor(RUN_C), [RUN_B]);
      expect(entered.runs.map((r) => [r.run_id, r.state])).toEqual([
        [RUN_A, "COMPLETE"],
        [RUN_B, STOPPED_RUN_STATE],
        [RUN_C, "COMPLETE"],
      ]);
      expect(entered.runs[1]).toEqual(stoppedSummary(RUN_B, RUN_C));
      expect(entered.runs[1]?.coverage_line).toContain(`set aside by run ${RUN_C}`);
      expect(entered.runs[1]?.counts.open_critical).toBe(0);
      expect(DashboardHistory.safeParse(entered).success).toBe(true);
    });

    it("a history that will not parse restarts the trend instead of failing the step", async () => {
      const r = rig();
      r.bucket.objects.set(HISTORY_KEY, objectBytes('{"schema_version":2,"runs":"no"}'));
      const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, r.plan());
      expect(out.steps.dashboard).toBe("DONE");
      expect(r.bucket.getJson(HISTORY_KEY)).toEqual({ schema_version: 1, runs: [summaryFor(RUN_B)] });
    });

    it("a failing board write is the step FAILED under its own code: the post, the post record and the ledger are untouched and the run is not degraded", async () => {
      const r = rig();
      r.bucket.failPut = (key) => (key.includes("/dashboard/") ? new Error("SlowDown") : null);
      const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, r.plan());
      expect(out.steps.dashboard).toBe("FAILED");
      expect(out.codes).toEqual(["DASHBOARD_WRITE_FAILED"]);
      expect(out.degraded).toBe(false);
      expect(out.post_failed).toBe(false);
      expect(out.steps.post).toBe("DONE");
      expect(out.steps.post_record).toBe("DONE");
      expect(out.steps.ledger).toBe("DONE");
      expect(out.steps.head).toBe("DONE");
      expect(r.trace).toContain("post");
      expect(r.bucket.getJson(stateKeys.post(INSTANCE, RUN_B))).toMatchObject({ push_status: 200 });
      expect(r.bucket.objects.has(INDEX_KEY)).toBe(false);
    });

    it("a plan without a board skips the step and writes nothing under dashboard/", async () => {
      const r = rig();
      const { dashboard: _dashboard, ...rest } = r.plan();
      const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, rest);
      expect(out.steps.dashboard).toBe("SKIPPED");
      expect(out.order).toEqual(PERSIST_ORDER.filter((s) => s !== "dashboard"));
      expect([...r.bucket.objects.keys()].some((k) => k.includes("/dashboard/"))).toBe(false);
      expect(out.codes).toEqual([]);
    });
  });

  it("still posts and ledgers when a state write fails, and degrades with STATE_WRITE_FAILED", async () => {
    const r = rig();
    r.bucket.failPut = (key) =>
      key.includes("/snapshots/") || key.endsWith(".manifest.json") ? new Error("SlowDown") : null;
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, r.plan());
    expect(out.steps.snapshot).toBe("FAILED");
    expect(out.steps.manifest).toBe("FAILED");
    expect(out.steps.findings).toBe("DONE");
    expect(out.steps.post).toBe("DONE");
    expect(out.steps.ledger).toBe("DONE");
    expect(out.steps.head).toBe("DONE");
    expect(out.codes).toEqual(["STATE_WRITE_FAILED"]);
    expect(out.degraded).toBe(true);
    expect(out.post_failed).toBe(false);
    expect(r.trace).toContain("post");
  });

  it("fails the step on an index too large to read back, and leaves the version the next run reads in place", async () => {
    const r = rig();
    const store = new StateStore({
      s3: r.bucket.client,
      bucket: BUCKET,
      instance_id: INSTANCE,
      log: silentLog,
      max_object_bytes: 256 * 1024,
    });
    const prior = { v: 1 as const, run_id: RUN_A, entries: {} };
    const put = await store.putResolvedIndex(prior);
    if (put.version_id === null) throw new Error("the fixture bucket names a version");
    const bound = { key: put.key, version_id: put.version_id, sha256: put.sha256 };
    const entries = Object.fromEntries(
      Array.from({ length: 4_000 }, (_, i) => [sha256Hex(String(i)), "2026-09-08T06:00:00Z"]),
    );
    const out = await persistRun(
      { store, ledger: r.ledger, log: silentLog },
      r.plan({ resolved_index: { v: 1, run_id: RUN_B, entries }, trusted_prior: { resolved_index: bound } }),
    );
    expect(out.steps.resolved_index).toBe("FAILED");
    expect(out.codes).toEqual(["STATE_WRITE_FAILED"]);
    expect(out.degraded).toBe(true);
    await expect(store.getResolvedIndex()).resolves.toEqual(prior);
    expect((await store.getManifest(RUN_B))?.trusted_state?.resolved_index).toEqual(bound);
  });

  it("records a failed post as FAILED_POST: post.json and the ledger carry the non-200 status for the dead-man", async () => {
    const r = rig();
    const out = await persistRun(
      { store: r.store, ledger: r.ledger, log: silentLog },
      r.plan({ post: () => Promise.resolve({ push_status: 502, attempts: 3, payloads: 1 }) }),
    );
    expect(out.codes).toEqual(["FAILED_POST"]);
    expect(out.post_failed).toBe(true);
    expect(out.steps.post).toBe("FAILED");
    expect(out.steps.post_record).toBe("DONE");
    expect(r.bucket.getJson(stateKeys.post(INSTANCE, RUN_B))).toMatchObject({ push_status: 502, attempts: 3 });
    expect(out.ledger_record?.push_status).toBe(502);
    expect(out.steps.head).toBe("DONE");
  });

  // Console-only: there was nobody to tell, which is a configuration and not a failure. The findings are in the state
  // bucket, the board is written and the run is in the ledger — and the heartbeat counts that record rather than a
  // post, so a run nobody read is still a run that happened.
  it("records NOT_PUSHED as a run that happened, never as a failed post", async () => {
    const r = rig();
    const out = await persistRun(
      { store: r.store, ledger: r.ledger, log: silentLog },
      r.plan({ post: () => Promise.resolve({ push_status: NOT_PUSHED, attempts: 0, payloads: 0 }) }),
    );
    expect(out.post_failed).toBe(false);
    expect(out.codes).not.toContain("FAILED_POST");
    expect(out.steps.ledger).toBe("DONE");
    expect(out.ledger_record?.push_status).toBe(NOT_PUSHED);
    // And it is not a post either: wardensec-posted counts 200 and nothing else.
    expect(out.ledger_record?.push_status).not.toBe(200);
  });

  it("turns a throwing post into POST_EXCEPTION rather than aborting the ledger", async () => {
    const r = rig();
    const out = await persistRun(
      { store: r.store, ledger: r.ledger, log: silentLog },
      r.plan({ post: () => Promise.reject(new Error("boom")) }),
    );
    expect(out.post).toEqual({ push_status: "POST_EXCEPTION", attempts: 1, payloads: 0 });
    expect(out.codes).toEqual(["FAILED_POST"]);
    expect(r.bucket.getJson(stateKeys.post(INSTANCE, RUN_B))).toMatchObject({ push_status: "POST_EXCEPTION" });
    expect(out.steps.ledger).toBe("DONE");
  });

  // Four endpoints that never answer, on a clock that moves only by timers: the round ends inside its one deadline, the
  // healthy target beside them is delivered, and the run's post and ledger records are written after it.
  it("ends a round of dead webhooks inside the shared deadline, and the ledger record still commits", async () => {
    const at = Date.parse("2026-09-08T06:20:00Z");
    const signer = stagedCourierSigner("test-only-courier-value".repeat(2));
    if (signer === null) throw new Error("missing fixture signer");
    const { counts } = ledgerFor(RUN_B, GENESIS_CHAIN_HASH);
    vi.useFakeTimers({ now: at });
    try {
      const targets = ["1", "2", "3", "4", "5"].map((n) => ({
        target_id: `C-0000000${n}`,
        url: `https://hook${n}.example.com/in`,
        format: "json" as const,
      }));
      const asked: string[] = [];
      const never = new Promise<never>(() => undefined);
      let open = 0;
      let widest = 0;
      const send = () =>
        courierRound({
          round: new DeliveryRound(freshBook(at, null), at),
          tally: { profile: "log", state: "COMPLETE", counts, landed: [] },
          mail: {
            profile: "log",
            state: "COMPLETE",
            finished: new Date(at).toISOString(),
            counts,
            findings: [],
            license: [],
            notices: [],
            defendEnables: [],
            frame: { install_seal: null },
            gate: { packs: ["core"], canaries: [] },
            topic: { topicArn: noticeTopicArn("aws", "us-west-2", "111122223333"), publish: () => Promise.resolve() },
            log: silentLog,
          },
          slack: null,
          webhook: {
            targets,
            unstaged: [],
            body: () => ({}),
            deps: () => ({
              signer,
              release: "1.0.0",
              now: () => Date.now(),
              sleep: (ms) => new Promise((done) => setTimeout(done, ms)),
              // One name never resolves; the other dead endpoints accept and never answer, past their own timeout too.
              resolve: (host) =>
                host.startsWith("hook1") ? never : Promise.resolve([{ address: "34.0.0.10", family: 4 }]),
              transport: (p) => {
                asked.push(p.hostname);
                widest = Math.max(widest, ++open);
                if (p.hostname.startsWith("hook5")) return Promise.resolve({ status: 200 });
                return never;
              },
              gate: () => ({ ok: true, body: { text: "run" } }),
              withheld: () => "withheld",
            }),
          },
          log: silentLog,
        });
      const r = rig();
      let result: Awaited<ReturnType<typeof courierRound>> | undefined;
      const run = persistRun(
        { store: r.store, ledger: r.ledger, log: silentLog },
        r.plan({
          post: async () => {
            result = await send();
            return { push_status: 200, attempts: 1, payloads: 1 };
          },
        }),
      );
      await vi.advanceTimersByTimeAsync(WEBHOOK_BUDGET_MS);
      const out = await run;
      expect(Date.now() - at).toBeLessThanOrEqual(WEBHOOK_BUDGET_MS);
      expect(result?.webhooks.map((s) => [s.target_id, s.outcome, s.reason])).toEqual([
        ["C-00000001", "failed", "resolve"],
        ["C-00000002", "failed", "network"],
        ["C-00000003", "failed", "network"],
        ["C-00000004", "failed", "network"],
        ["C-00000005", "delivered", undefined],
      ]);
      expect(widest).toBe(4);
      expect(out.steps.post_record).toBe("DONE");
      expect(out.steps.ledger).toBe("DONE");
      const sent = asked.length;
      await vi.advanceTimersByTimeAsync(60_000);
      // Nothing is sent once a target has been stated failed.
      expect(asked).toHaveLength(sent);
    } finally {
      vi.useRealTimers();
    }
  });

  it("never writes the S3 head when the CWL record is refused (LEDGER_MISMATCH) or fails (LEDGER_WRITE_FAILED)", async () => {
    const mismatch = rig();
    mismatch.group.streams.set(`${INSTANCE}/${RUN_B}`, [
      canonicalJson(ledgerFor(RUN_B, GENESIS_CHAIN_HASH, {}, SHA_A)),
    ]);
    let out = await persistRun({ store: mismatch.store, ledger: mismatch.ledger, log: silentLog }, mismatch.plan());
    expect(out.codes).toEqual(["LEDGER_MISMATCH"]);
    expect(out.steps.ledger).toBe("FAILED");
    expect(out.steps.head).toBe("SKIPPED");
    expect(mismatch.bucket.objects.has(stateKeys.ledgerHead(INSTANCE))).toBe(false);
    expect(mismatch.group.streams.get(`${INSTANCE}/${RUN_B}`)).toHaveLength(1);

    const failing = rig();
    failing.group.failPut = new Error("ServiceUnavailable");
    out = await persistRun({ store: failing.store, ledger: failing.ledger, log: silentLog }, failing.plan());
    expect(out.codes).toEqual(["LEDGER_WRITE_FAILED"]);
    expect(out.steps.head).toBe("SKIPPED");
    expect(failing.bucket.objects.has(stateKeys.ledgerHead(INSTANCE))).toBe(false);
  });

  it("marks the head stale when the CWL record landed but the mirror write failed", async () => {
    const r = rig();
    r.bucket.failPut = (key) => (key.endsWith("/ledger/head.json") ? new Error("SlowDown") : null);
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, r.plan());
    expect(out.steps.ledger).toBe("DONE");
    expect(out.steps.head).toBe("FAILED");
    expect(out.codes.sort()).toEqual(["LEDGER_HEAD_STALE", "STATE_WRITE_FAILED"]);
    // The next run's readHeads sees PARTIAL_WRITE and repairs it once the bucket writes again.
    r.bucket.failPut = () => null;
    expect(await r.ledger.readHeads()).toMatchObject({ status: "PARTIAL_WRITE", repaired: true });
  });

  it("is idempotent for a re-run of the same run_id", async () => {
    const r = rig();
    await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, r.plan());
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, r.plan());
    expect(out.steps.ledger).toBe("IDEMPOTENT");
    expect(out.steps.head).toBe("DONE");
    expect(r.group.streams.get(`${INSTANCE}/${RUN_B}`)).toHaveLength(1);
  });
});

// ==================================================================================================================
// run objects are written once, with checksums, and listed (3.6, 12.2 row).
// ==================================================================================================================

const sha256Hex = (bytes: Uint8Array | string): string => createHash("sha256").update(bytes).digest("hex");
const sha256B64 = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("base64");
const LOG_SCOPE: StateScope = { instance_id: INSTANCE, profile: "log" };
const LIST_KEY = stateKeys.objects(INSTANCE, RUN_B);

// One sample key per layout entry, so every entry can be classed by what it really renders.
function sampleKey(name: keyof typeof stateKeys, scope: StateScope): string {
  const fn = stateKeys[name] as (scope: StateScope, a?: string, b?: string) => string;
  switch (name) {
    case "evidence":
      return fn(scope, RUN_B, EID);
    case "llmCache":
      return fn(scope, SHA_A);
    case "agentInvocation":
      return stateKeys.agentInvocation(scope, RUN_B, SHA_A, "attempted");
    case "agentLaneProbe":
      return stateKeys.agentLaneProbe(scope, "triage", SHA_A);
    case "agentLaneAllowance":
      return stateKeys.agentLaneAllowance(scope, "triage", "2026-01-01");
    default:
      return fn(scope, RUN_B);
  }
}

// A plan whose record is sealed over the objects list, as the run's builder seals it (src/run/steps/persist_post.ts).
function sealedPlan(r: ReturnType<typeof rig>, patch: Partial<PersistPlan> = {}): PersistPlan {
  return r.plan({
    ledgerRecord: (post, _at, objects) =>
      RunLedgerRecord.parse(
        sealRun(ledgerFor(RUN_B, GENESIS_CHAIN_HASH, { push_status: post.push_status }), objects, null),
      ),
    ...patch,
  });
}

function storedList(r: ReturnType<typeof rig>): RunObjectsList {
  return RunObjectsList.parse(r.bucket.getJson(LIST_KEY));
}

describe("write-once run objects", () => {
  // adds `obs/` (OBSERVABILITY-FIT section 1, row): the counters files are written once.
  it("has exactly the design's write-once prefixes and overwritable keys, disjoint", () => {
    expect([...WRITE_ONCE_PREFIXES]).toEqual([
      "runs/",
      "snapshots/",
      "findings/",
      "evidence/",
      "witness/",
      "inbox/",
      "obs/",
      // adds `agent/`: the agents' memory is written once per run.
      "agent/",
      "notify/case-intents/",
    ]);
    expect([...OVERWRITABLE_KEYS]).toEqual([
      "model-runtime/lanes/*",
      "aggregates/current.json",
      // the day's exclusion union, bound in trusted_state as excluded_index.
      "aggregates/excluded.json",
      "resolved/index.json",
      "dashboard/*",
      "ledger/head.json",
      // the scanner's own last known good authority fold.
      "authority-lkg/current.json",
      // the vulns step's knowledge chain, floor and guard (src/run/vuln-chain.ts).
      "vulns/knowledge.json",
      // the matches still open after the last full run.
      "vulns/open.json",
      // a full run's first match, made by a 5-minute check when the run itself could match nothing.
      "vulns/first/*",
      // the case notices already delivered, so a state is mailed once whichever run first builds its case.
      "notify/case-notices.json",
      "notify/case-outbox.json",
      // the push step's delivery book, one per instance.
      "notify/delivery.json",
      // the newest case index pointer and the console's live snapshot.
      "cases/current.json",
      "live/snapshot.json",
      // the blast-radius sweep's cache.
      "blast/sweep.json",
      // the assurance panel's facts, one per instance.
      "posture/assurance.json",
      // the newest full run's live rows for that panel, one per instance.
      "posture/live.json",
      // the courier key's public half.
      "notify/courier-key.json",
      // the genesis readback's sent marker.
      "notify/readback/*",
    ]);
    for (const k of OVERWRITABLE_KEYS) {
      expect(
        WRITE_ONCE_PREFIXES.some((p) => k.startsWith(p)),
        k,
      ).toBe(false);
      expect(stateKeyClass(`wardensec/${INSTANCE}/${k.replace("*", "x.json")}`), k).toBe("overwritable");
    }
    for (const p of WRITE_ONCE_PREFIXES)
      expect(stateKeyClass(`wardensec/${INSTANCE}/${p}x.json`), p).toBe("write_once");
    // A key outside any instance prefix is no run object of ours.
    expect(stateKeyClass("elsewhere/runs/x.json")).toBe("other");
  });

  it("classes every key the layout names, for the full run and for a profile, as its table says", () => {
    const names = Object.keys(stateKeys) as (keyof typeof stateKeys)[];
    expect(names.sort()).toEqual(Object.keys(STATE_KEY_CLASS).sort());
    for (const scope of [INSTANCE, LOG_SCOPE]) {
      for (const name of names) expect(stateKeyClass(sampleKey(name, scope)), name).toBe(STATE_KEY_CLASS[name]);
    }
    // The overwritable list is exactly the layout's overwritable keys, and nothing the run writes is "other".
    const overwritable = names.filter((n) => STATE_KEY_CLASS[n] === "overwritable");
    expect(overwritable.sort()).toEqual([
      "agentLaneAllowance",
      "agentLaneProbe",
      "aggregates",
      "authorityLkg",
      // the blast-radius sweep's cache.
      "blastSweep",
      "caseNoticeOutbox",
      "caseNotices",
      // the case index pointer.
      "casesCurrent",
      // the courier key's public half.
      "courierKey",
      "dashboardAccountReads",
      "dashboardCurrent",
      "dashboardExtras",
      "dashboardHistory",
      "dashboardIndex",
      "dashboardProposals",
      "dashboardReadManagement",
      "dashboardRun",
      "dashboardRunInput",
      // the push step's delivery book.
      "delivery",
      "excludedIndex",
      // a full run's first match and the knowledge it stands on.
      "firstMatchKnowledge",
      "firstMatchView",
      // the vulns step's knowledge state.
      "knowledgeState",
      "ledgerHead",
      // the console's live snapshot.
      "liveSnapshot",
      "posture",
      // the panel's live rows.
      "postureLive",
      // the genesis readback's sent marker.
      "readbackSent",
      "resolvedIndex",
      // the open matches.
      "vulnsOpen",
    ]);
  });

  it("uses a body SHA-256 for every write and conditions both new history and write-once records", async () => {
    const r = rig();
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, sealedPlan(r));
    expect(out.codes).toEqual([]);
    const written = [...r.bucket.puts.keys()];
    expect(written.length).toBeGreaterThan(0);
    // Complete: every key the run wrote is in one list or the other, never neither.
    expect(written.filter((k) => stateKeyClass(k) === "other")).toEqual([]);
    for (const key of written) {
      const put = r.bucket.puts.get(key);
      const stored = r.bucket.objects.get(key);
      expect(stored, key).toBeDefined();
      // Every put carries the body's SHA-256, so S3 can state it later without anyone reading the object.
      expect(put?.checksumSha256, key).toBe(sha256B64(stored ?? new Uint8Array()));
      if (stateKeyClass(key) === "write_once" || key === HISTORY_KEY) expect(put?.ifNoneMatch, key).toBe("*");
      else expect(put?.ifNoneMatch, key).toBeUndefined();
    }
    const once = written.filter((k) => stateKeyClass(k) === "write_once").sort();
    expect(once).toEqual(
      [
        stateKeys.snapshot(INSTANCE, RUN_B),
        stateKeys.findings(INSTANCE, RUN_B),
        // a run whose agents ran writes its memory once.
        stateKeys.agentMemory(INSTANCE, RUN_B),
        stateKeys.evidence(INSTANCE, RUN_B, EID),
        stateKeys.counters(INSTANCE, RUN_B),
        stateKeys.telemetry(INSTANCE, RUN_B),
        stateKeys.manifest(INSTANCE, RUN_B),
        stateKeys.post(INSTANCE, RUN_B),
        LIST_KEY,
      ].sort(),
    );
  });

  it("refuses a plain put to a write-once key before anything is sent", async () => {
    const r = rig();
    for (const key of [stateKeys.snapshot(INSTANCE, RUN_B), stateKeys.objects(LOG_SCOPE, RUN_B)]) {
      await expect(r.store.putBytes(key, objectBytes("{}"), "application/json")).rejects.toMatchObject({
        code: "STATE_WRITE_FAILED",
      });
    }
    expect(r.bucket.puts.size).toBe(0);
  });

  it("lists every write-once object after the post record and before the ledger, and the record seals the list", async () => {
    const r = rig();
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, sealedPlan(r));
    expect(out.order).toEqual([...PERSIST_ORDER]);
    expect(PERSIST_ORDER.indexOf("objects")).toBe(PERSIST_ORDER.indexOf("post_record") + 1);
    expect(PERSIST_ORDER.indexOf("ledger")).toBe(PERSIST_ORDER.indexOf("objects") + 1);
    const puts = r.trace.filter((t) => t.startsWith("s3:put") || t.startsWith("logs:put"));
    expect(puts.indexOf(`s3:put ${LIST_KEY}`)).toBe(puts.indexOf(`s3:put ${stateKeys.post(INSTANCE, RUN_B)}`) + 1);
    expect(puts.indexOf(`logs:put ${INSTANCE}/${RUN_B}`)).toBeGreaterThan(puts.indexOf(`s3:put ${LIST_KEY}`));

    const bytes = r.bucket.objects.get(LIST_KEY) ?? new Uint8Array();
    expect(bytes).toEqual(out.objects_list);
    expect(out.ledger_record?.rc?.objects_sha256).toBe(sha256Hex(bytes));
    const list = storedList(r);
    // Every write-once object but the list itself, sorted by key, each with the SHA-256 and size of its stored bytes.
    expect(list.map((e) => e.key)).toEqual(
      [...r.bucket.puts.keys()].filter((k) => stateKeyClass(k) === "write_once" && k !== LIST_KEY).sort(),
    );
    for (const e of list) {
      const stored = r.bucket.objects.get(e.key) ?? new Uint8Array();
      expect(e, e.key).toEqual({ key: e.key, sha256: sha256Hex(stored), bytes: stored.byteLength, bucket: "state" });
    }
    expect(out.objects.map((e) => e.key)).toEqual(list.map((e) => e.key));
  });

  it("lists the run's board input only when asked to seal it, and only once it is stored", async () => {
    const input = dashboardInput();
    input.run = { ...input.run, run_id: RUN_B, instance_id: INSTANCE };
    const key = stateKeys.dashboardRunInput(INSTANCE, RUN_B);
    const persisted = async (seal_input?: boolean, fail = false) => {
      const r = rig();
      if (fail) r.bucket.failPut = (k) => (k === key ? new Error("SlowDown") : null);
      const dashboard = { ...dashboardFor(RUN_B), input, ...(seal_input === undefined ? {} : { seal_input }) };
      const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, sealedPlan(r, { dashboard }));
      return { r, out, entry: storedList(r).find((e) => e.key === key) };
    };
    const { r, out, entry } = await persisted(true);
    const bytes = r.bucket.objects.get(key) ?? new Uint8Array();
    expect(entry).toEqual({ key, sha256: sha256Hex(bytes), bytes: bytes.byteLength, bucket: "state" });
    const record = out.ledger_record as RunLedgerRecord;
    expect(record.rc?.objects_sha256).toBe(sha256Hex(out.objects_list));
    expect((await checkRunObjects(r.store, record))?.problems).toEqual({});
    // Written over later, it is named like any other sealed object.
    r.bucket.objects.set(key, objectBytes("{}"));
    expect((await checkRunObjects(r.store, record))?.problems).toEqual({ checksum: 1 });

    expect((await persisted()).entry).toBeUndefined();
    expect((await persisted(false)).entry).toBeUndefined();
    const failed = await persisted(true, true);
    expect(failed.out.steps.dashboard).toBe("FAILED");
    expect(failed.entry).toBeUndefined();
  });

  describe("the board of a run whose report was refused", () => {
    type Rig = ReturnType<typeof rig>;
    const BOARD_KEY = stateKeys.dashboardRunInput(INSTANCE, RUN_B);
    const failing = (part: string) => (r: Rig) => {
      r.bucket.failPut = (key) => (key.includes(part) ? new Error("SlowDown") : null);
    };
    const conflict = () => Object.assign(new Error("lost"), { name: "PreconditionFailed" });
    const planted = (key: string) => (r: Rig) => void r.bucket.objects.set(key, objectBytes("planted"));
    const posting = (push_status: PostResult["push_status"]): Partial<PersistPlan> => ({
      post: () => Promise.resolve({ push_status, attempts: 1, payloads: 0 }),
    });

    /** RUN_A is good. RUN_B lost its report, and persist asks to seal its board. */
    async function refusedRun(fault?: (r: Rig) => void | Promise<void>, patch: Partial<PersistPlan> = {}) {
      const r = rig();
      r.bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A));
      const { known_good_candidates: _k, pack_inputs: _p, ...input } = dashboardInput();
      const own = {
        run_id: RUN_B,
        instance_id: INSTANCE,
        state: "DEGRADED",
        layout: "failed",
        degraded_by: [] as string[],
      } as const;
      const manifest = manifestFor(RUN_B, { state: "DEGRADED", prev_chain_hash: GENESIS_CHAIN_HASH });
      const plan = r.plan({
        manifest,
        dashboard: { ...dashboardFor(RUN_B), input: { ...input, run: { ...input.run, ...own } }, seal_input: true },
        ledgerRecord: (post, _at, objects) => {
          const said = { state: "DEGRADED", push_status: post.push_status } as const;
          return RunLedgerRecord.parse(
            sealRun(ledgerFor(RUN_B, GENESIS_CHAIN_HASH, said, manifest.report_hash), objects, null),
          );
        },
        ...patch,
      });
      await fault?.(r);
      const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, plan);
      r.bucket.failPut = () => null;
      const baseline = await selectBaseline(r.store, { recordFor: (id) => r.ledger.recordFor(id) });
      return { r, out, baseline, listed: out.objects.some((o) => o.key === BOARD_KEY) };
    }

    it.each<[string, ((r: Rig) => void) | undefined, Partial<PersistPlan>, string[]]>([
      ["nothing else failed", undefined, {}, []],
      ["it had nothing to send", undefined, posting("NO_DIGEST"), ["FAILED_POST"]],
      ["its counters were not written", failing("/obs/counters/"), {}, ["COUNTERS_WRITE_FAILED"]],
      ["its telemetry was not written", failing(".telemetry.json.gz"), {}, ["TELEMETRY_WRITE_FAILED"]],
      ["its agents' memory was not written", failing("/agent/memory/"), {}, ["AGENT_MEMORY_WRITE_FAILED"]],
      ["its index page was not written", failing("/dashboard/index.html"), {}, ["DASHBOARD_WRITE_FAILED"]],
    ])("is sealed, and the next run compares with it, when %s", async (_why, fault, patch, codes) => {
      const { out, baseline, listed } = await refusedRun(fault, patch);
      expect(out.codes).toEqual(codes);
      expect(listed).toBe(true);
      expect(baseline).toMatchObject({ run_id: RUN_B, partial: true, skipped: [] });
    });

    const refusedEarly = { key: stateKeys.checkpoint(INSTANCE, RUN_B), sha256: SHA_A, bytes: 1, refused: true };
    it.each<[string, ((r: Rig) => void) | undefined, Partial<PersistPlan>, string[]]>([
      ["evidence", failing("/evidence/"), {}, ["STATE_WRITE_FAILED"]],
      ["aggregates", failing("/aggregates/"), {}, ["STATE_WRITE_FAILED"]],
      ["snapshot", failing("/snapshots/"), {}, ["STATE_WRITE_FAILED"]],
      ["findings", failing("/findings/"), {}, ["STATE_WRITE_FAILED"]],
      ["resolved index", failing("/resolved/"), {}, ["STATE_WRITE_FAILED"]],
      ["post record", failing(".post.json"), {}, ["STATE_WRITE_FAILED"]],
      [
        "evidence, with nothing to send",
        failing("/evidence/"),
        posting("NO_DIGEST"),
        ["STATE_WRITE_FAILED", "FAILED_POST"],
      ],
      ["telemetry over other bytes", planted(stateKeys.telemetry(INSTANCE, RUN_B)), {}, ["STATE_OVERWRITE_REFUSED"]],
      ["memory over other bytes", planted(stateKeys.agentMemory(INSTANCE, RUN_B)), {}, ["STATE_OVERWRITE_REFUSED"]],
      ["an earlier step's object over other bytes", undefined, { early_objects: [refusedEarly] }, []],
      ["post", undefined, posting("PUSH_FAILED"), ["FAILED_POST"]],
    ])("is not sealed, and the next run compares with the run before, after a failed write: %s", async (...row) => {
      const [, fault, patch, codes] = row;
      const { r, out, baseline, listed } = await refusedRun(fault, patch);
      expect(out.codes).toEqual(codes);
      expect(out.steps).toMatchObject({ manifest: "DONE", dashboard: "DONE", objects: "DONE", ledger: "DONE" });
      expect(r.bucket.objects.has(BOARD_KEY)).toBe(true);
      expect(listed).toBe(false);
      expect(storedList(r).map((o) => o.key)).not.toContain(BOARD_KEY);
      expect(baseline.run_id).toBe(RUN_A);
      expect(baseline.skipped).toEqual([{ run_id: RUN_B, reason: "state", state: "DEGRADED" }]);
    });

    it.each<["full" | "log", boolean]>([
      ["full", true],
      ["full", false],
      ["log", true],
    ])(
      "is not sealed after a refusal its writer caught (%s store, held bytes readable: %s)",
      async (profile, readable) => {
        const { out, baseline, listed } = await refusedRun(async (r) => {
          const store = profile === "full" ? r.store : r.store.withProfile(profile);
          const key = stateKeys.ruleSummary(store.scope, RUN_B);
          planted(key)(r);
          if (!readable) r.bucket.failGet = (k) => (k === key ? new Error("SlowDown") : null);
          await store.putBytesOnce(key, objectBytes("{}"), "application/json").catch(() => undefined);
          expect(r.store.runWrites.unproven()).toEqual([key]);
        });
        expect(out.codes).toEqual([]);
        expect(listed).toBe(false);
        expect(baseline.run_id).toBe(RUN_A);
      },
    );

    it("is sealed when an earlier write met its own bytes, or failed and then landed", async () => {
      const { listed } = await refusedRun(async (r) => {
        const key = stateKeys.ruleSummary(INSTANCE, RUN_B);
        const put = () => r.store.putBytesOnce(key, objectBytes("{}"), "application/json");
        r.bucket.failPut = () => new Error("SlowDown");
        await expect(put()).rejects.toThrow();
        expect(r.store.runWrites.unproven()).toEqual([key]);
        r.bucket.failPut = () => null;
        expect(await put()).toBe("written");
        expect(await put()).toBe("idempotent");
        expect(r.store.runWrites.unproven()).toEqual([]);
      });
      expect(listed).toBe(true);
    });

    it.each<[string, () => Error]>([
      ["failed", () => new Error("SlowDown")],
      ["met a key that then read back as empty", () => conflict()],
    ])("is not sealed after an earlier run object %s and its writer went on", async (_why, fault) => {
      const { out, baseline, listed } = await refusedRun(async (r) => {
        const key = stateKeys.ruleSummary(INSTANCE, RUN_B);
        r.bucket.failPut = fault;
        await r.store.putBytesOnce(key, objectBytes("{}"), "application/json").catch(() => undefined);
        r.bucket.failPut = () => null;
        expect(r.store.runWrites.unproven()).toEqual([key]);
      });
      expect(out.codes).toEqual([]);
      expect(listed).toBe(false);
      expect(baseline.run_id).toBe(RUN_A);
    });

    it.each<[string, (r: Rig) => Promise<unknown>]>([
      ["advisory knowledge", (r) => r.store.putJsonVersioned(z.unknown(), stateKeys.knowledgeState(INSTANCE), {})],
      ["open matches", (r) => r.store.putVersionedJsonForMerge(z.unknown(), stateKeys.vulnsOpen(INSTANCE), {}, null)],
    ])("is not sealed when the %s the next run reads could not be written", async (_what, write) => {
      for (const error of [new Error("SlowDown"), conflict()]) {
        const { out, listed } = await refusedRun(async (r) => {
          r.bucket.failPut = () => error;
          await write(r).catch(() => undefined);
          r.bucket.failPut = () => null;
        });
        expect(out.codes).toEqual([]);
        expect(listed).toBe(false);
      }
    });

    // The board's own details are written beside it, so their answer can come after everything persist awaits.
    it.each<[string, string, boolean]>([
      ["other bytes", "planted", false],
      ["its own bytes", "", true],
    ])("waits for a slow readback of the board's details, which finds %s", async (_what, held, sealed) => {
      const isDetail = (key: string) => key.includes("/dashboard/extras-v1/") && !key.endsWith(".outcome.json");
      let slow = 0;
      const { known_good_candidates: _k, ...input } = dashboardInput();
      const { r, out, baseline, listed } = await refusedRun(
        (rigged) => {
          const { client } = rigged.bucket;
          const send = client.send.bind(client) as (command: unknown, ...rest: unknown[]) => Promise<unknown>;
          client.send = (async (command: { input: { Key?: string; Body?: Uint8Array } }, ...rest: unknown[]) => {
            const key = command.input.Key ?? "";
            if (command instanceof PutObjectCommand && isDetail(key) && !rigged.bucket.objects.has(key))
              rigged.bucket.objects.set(key, held === "" ? (command.input.Body as Uint8Array) : objectBytes(held));
            if (command instanceof GetObjectCommand && isDetail(key)) {
              slow += 1;
              await new Promise((resolve) => setTimeout(resolve, 100));
            }
            return await send(command, ...rest);
          }) as typeof client.send;
        },
        {
          dashboard: {
            ...dashboardFor(RUN_B),
            input: {
              ...input,
              pack_inputs: [{ pack: "crypto-signing", kind: "kms.key", observed: 1 }],
              run: {
                ...input.run,
                run_id: RUN_B,
                instance_id: INSTANCE,
                state: "DEGRADED",
                layout: "failed",
                degraded_by: [],
              },
            },
            seal_input: true,
          },
        },
      );
      expect(slow).toBe(1);
      expect(out.codes).toEqual([]);
      expect(out.steps.dashboard).toBe("DONE");
      expect(r.bucket.objects.has(BOARD_KEY)).toBe(true);
      expect(listed).toBe(sealed);
      expect(baseline.run_id).toBe(sealed ? RUN_B : RUN_A);
    });

    it("is not believed when the manifest, the list or the record that would seal it did not land", async () => {
      const ledgerDown = (r: Rig) => {
        r.group.failPut = new Error("SlowDown");
      };
      for (const [step, fault] of [
        ["manifest", failing(".manifest.json")],
        ["objects", failing(".objects.json")],
        ["ledger", ledgerDown],
      ] as const) {
        const { out, baseline } = await refusedRun(fault);
        expect(out.steps[step], step).toBe("FAILED");
        expect(baseline.run_id, step).toBe(RUN_A);
      }
    });
  });

  it("lists every piece of evidence, each under its own key", async () => {
    const r = rig();
    const second = { ...evidence(), eid: EID2 };
    await persistRun(
      { store: r.store, ledger: r.ledger, log: silentLog },
      sealedPlan(r, { evidence: [evidence(), second] }),
    );
    const keys = storedList(r).map((e) => e.key);
    expect(keys).toContain(stateKeys.evidence(INSTANCE, RUN_B, EID));
    expect(keys).toContain(stateKeys.evidence(INSTANCE, RUN_B, EID2));
  });

  it("lists spool objects with their bucket beside the state ones; state entries keep the plain form", async () => {
    const r = rig();
    const spool = { key: `spool/${INSTANCE}/tail/${RUN_B}.jsonl.gz`, sha256: SHA_A, bytes: 42 };
    const out = await persistRun(
      { store: r.store, ledger: r.ledger, log: silentLog },
      sealedPlan(r, { spool_objects: [spool] }),
    );
    const list = storedList(r);
    expect(list.filter((e) => e.bucket === "spool")).toEqual([{ ...spool, bucket: "spool" }]);
    expect(list.filter((e) => e.bucket === "state").length).toBe(list.length - 1);
    // Both buckets are listed and checksummed, and the seal covers them both.
    expect(list.every((e) => /^[0-9a-f]{64}$/.test(e.sha256))).toBe(true);
    expect(out.ledger_record?.rc?.objects_sha256).toBe(sha256Hex(out.objects_list));
    const raw = JSON.parse(Buffer.from(out.objects_list).toString("utf8")) as Record<string, unknown>[];
    expect(raw.filter((e) => "bucket" in e)).toEqual([{ ...spool, bucket: "spool" }]);
  });

  it("treats a 412 over the same bytes as the put that already landed: idempotent, nothing degraded", async () => {
    const r = rig();
    const deps = { store: r.store, ledger: r.ledger, clock: r.clock, log: silentLog };
    const first = await persistRun(deps, sealedPlan(r));
    const before = new Map(r.bucket.objects);
    const again = await persistRun(deps, sealedPlan(r));
    expect(again.codes).toEqual([]);
    expect(again.degraded).toBe(false);
    for (const step of [
      "snapshot",
      "findings",
      "evidence",
      "counters",
      "telemetry",
      "manifest",
      "post_record",
      "objects",
    ] as const) {
      expect(again.steps[step], step).toBe("IDEMPOTENT");
    }
    expect(again.objects_list).toEqual(first.objects_list);
    for (const [key, bytes] of before) {
      if (stateKeyClass(key) === "write_once") expect(r.bucket.objects.get(key), key).toEqual(bytes);
    }
  });

  it("refuses to overwrite a write-once key that holds other bytes: STATE_OVERWRITE_REFUSED, and the run goes on", async () => {
    const clean = rig();
    await persistRun({ store: clean.store, ledger: clean.ledger, log: silentLog }, sealedPlan(clean));
    const meant = storedList(clean).find((e) => e.key === stateKeys.manifest(INSTANCE, RUN_B));

    const r = rig();
    const manifestKey = stateKeys.manifest(INSTANCE, RUN_B);
    const planted = objectBytes('{"planted":true}');
    r.bucket.objects.set(manifestKey, planted);
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, sealedPlan(r));
    expect(out.steps.manifest).toBe("FAILED");
    expect(out.codes).toEqual(["STATE_OVERWRITE_REFUSED"]);
    expect(out.degraded).toBe(true);
    // Left exactly as it was found.
    expect(r.bucket.objects.get(manifestKey)).toEqual(planted);
    expect(r.bucket.puts.get(manifestKey)?.ifNoneMatch).toBe("*");
    // Everything after it still happens.
    expect(out.steps.post).toBe("DONE");
    expect(out.steps.post_record).toBe("DONE");
    expect(out.steps.objects).toBe("DONE");
    expect(out.steps.ledger).toBe("DONE");
    expect(out.steps.head).toBe("DONE");
    // The list names what the run meant to write, never what it found under its key.
    const entry = storedList(r).find((e) => e.key === manifestKey);
    expect(entry).toEqual(meant);
    expect(entry?.sha256).not.toBe(sha256Hex(planted));
  });

  it("reports a refused piece of evidence only after every other piece has settled", async () => {
    const r = rig();
    const second = { ...evidence(), eid: EID2 };
    r.bucket.objects.set(stateKeys.evidence(INSTANCE, RUN_B, EID), objectBytes('{"planted":true}'));
    r.bucket.failPut = (key) => (key.endsWith(`${EID2}.json`) ? new Error("SlowDown") : null);
    const out = await persistRun(
      { store: r.store, ledger: r.ledger, log: silentLog },
      sealedPlan(r, { evidence: [evidence(), second] }),
    );
    expect(out.steps.evidence).toBe("FAILED");
    expect(out.codes).toEqual(["STATE_OVERWRITE_REFUSED"]);
    const keys = storedList(r).map((e) => e.key);
    // The refused one is listed with the run's bytes; the one that failed to write was never written, so it is not.
    expect(keys).toContain(stateKeys.evidence(INSTANCE, RUN_B, EID));
    expect(keys).not.toContain(stateKeys.evidence(INSTANCE, RUN_B, EID2));
  });

  it("throws STATE_OVERWRITE_REFUSED from the store, and never for the same bytes", async () => {
    const r = rig();
    const key = stateKeys.findings(INSTANCE, RUN_A);
    await expect(r.store.putBytesOnce(key, objectBytes("one"), "application/json")).resolves.toBe("written");
    await expect(r.store.putBytesOnce(key, objectBytes("one"), "application/json")).resolves.toBe("idempotent");
    const err = await r.store.putBytesOnce(key, objectBytes("two"), "application/json").catch((e: unknown) => e);
    expect(isStateError(err, "STATE_OVERWRITE_REFUSED")).toBe(true);
    expect(Buffer.from(r.bucket.objects.get(key) ?? []).toString("utf8")).toBe("one");
  });
});

describe("the next run checks the run before it (RUN_OBJECT_REWRITTEN)", () => {
  async function sealedRun(patch: Partial<PersistPlan> = {}) {
    const r = rig();
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, sealedPlan(r, patch));
    const record = out.ledger_record;
    if (record === null) throw new Error("no record");
    return { r, out, record };
  }

  it("finds nothing wrong with a run that wrote and left its objects", async () => {
    const { r, out, record } = await sealedRun();
    // The check's own reads, after persist's (a trusted write HEADs its key first).
    const mark = r.trace.length;
    const check = await checkRunObjects(r.store, record);
    expect(check).toEqual({
      run_id: RUN_B,
      listed: out.objects.length,
      checked: out.objects.length,
      unread: 0,
      spool: 0,
      problems: {},
    });
    // Without reading a single object: one HEAD each.
    expect(r.trace.slice(mark).filter((t) => t.startsWith("s3:head"))).toHaveLength(out.objects.length);
  });

  it("finds a rewritten object, a missing one and a refused overwrite", async () => {
    const { r, record } = await sealedRun();
    r.bucket.objects.set(stateKeys.snapshot(INSTANCE, RUN_B), objectBytes("rewritten"));
    r.bucket.objects.delete(stateKeys.findings(INSTANCE, RUN_B));
    expect((await checkRunObjects(r.store, record))?.problems).toEqual({ checksum: 1, object_missing: 1 });

    // A run whose manifest key was planted: its list names the run's bytes, so the next check sees the difference.
    const planted = rig();
    planted.bucket.objects.set(stateKeys.manifest(INSTANCE, RUN_B), objectBytes('{"planted":true}'));
    const out = await persistRun({ store: planted.store, ledger: planted.ledger, log: silentLog }, sealedPlan(planted));
    expect(out.codes).toEqual(["STATE_OVERWRITE_REFUSED"]);
    const next = await checkRunObjects(planted.store, out.ledger_record as RunLedgerRecord);
    expect(next?.problems).toEqual({ checksum: 1 });
  });

  it("finds a missing list, a list that does not hash to the seal, and says nothing for an empty seal", async () => {
    const missing = await sealedRun();
    missing.r.bucket.objects.delete(LIST_KEY);
    expect((await checkRunObjects(missing.r.store, missing.record))?.problems).toEqual({ list_missing: 1 });

    const differs = await sealedRun();
    differs.r.bucket.objects.set(LIST_KEY, objectBytes("[]"));
    expect((await checkRunObjects(differs.r.store, differs.record))?.problems).toEqual({ list_differs: 1 });

    // A record sealed over the empty list, as every record was before any run object was listed, names nothing.
    const empty = await sealedRun();
    empty.r.bucket.objects.delete(LIST_KEY);
    const sealedEmpty = RunLedgerRecord.parse(sealRun(ledgerFor(RUN_B, GENESIS_CHAIN_HASH), objectBytes("[]"), null));
    expect((await checkRunObjects(empty.r.store, sealedEmpty))?.problems).toEqual({});
  });

  it("finds a listed object whose stored size is not the listed one, though its SHA-256 is", async () => {
    const { r, record } = await sealedRun();
    const key = stateKeys.snapshot(INSTANCE, RUN_B);
    const stored = r.bucket.objects.get(key);
    if (stored === undefined) throw new Error("no snapshot");
    r.bucket.headLength.set(key, stored.byteLength + 1);
    expect((await checkRunObjects(r.store, record))?.problems).toEqual({ size: 1 });
  });

  it("finds a list that hashes to the seal and still is not a list of run objects", async () => {
    const r = rig();
    const bytes = objectBytes('[{"key":"not-a-run-object"}]');
    r.bucket.objects.set(LIST_KEY, bytes);
    const record = RunLedgerRecord.parse(sealRun(ledgerFor(RUN_B, GENESIS_CHAIN_HASH), bytes, null));
    const check = await checkRunObjects(r.store, record);
    expect(check?.problems).toEqual({ list_invalid: 1 });
    // Nothing named by a list that does not parse is ever checked.
    expect(check).toMatchObject({ listed: 0, checked: 0 });
    expect(r.trace.some((t) => t.startsWith("s3:head"))).toBe(false);
  });

  // OBSERVABILITY-FIT section 1: a sealed record is declared in its subsystem's contract. The line is held to the key
  // the store writes and the schema it parses with, so a change to either moves the catalogue in the same change.
  it("is declared in the resilience contract under the key and schema the run writes it with", () => {
    const objects = CONTRACT.records.find((r) => r.schema === RunObjectsList);
    expect(objects?.sealed_by).toBe("ledger");
    expect(stateKeys.objects(INSTANCE, RUN_B).endsWith(`/${objects?.key_pattern.replace("<run_id>", RUN_B)}`)).toBe(
      true,
    );
    expect(CONTRACT.records.find((r) => r.schema === RunLedgerRecord)?.sealed_by).toBe("ledger");
  });

  it("checks nothing for a record without a seal", async () => {
    const r = rig();
    expect(await checkRunObjects(r.store, ledgerFor(RUN_B, GENESIS_CHAIN_HASH))).toBeNull();
  });

  it("reads at most its cap of objects and counts the rest, and counts an unanswered HEAD as unread", async () => {
    const { r, out, record } = await sealedRun();
    const capped = await checkRunObjects(r.store, record, { max: 2 });
    expect(capped).toMatchObject({ checked: 2, unread: out.objects.length - 2, problems: {} });

    r.bucket.failHead = (key) => (key.includes("/snapshots/") ? new Error("SlowDown") : null);
    const throttled = await checkRunObjects(r.store, record);
    expect(throttled).toMatchObject({ checked: out.objects.length - 1, unread: 1, problems: {} });
  });

  it("leaves spool objects to their own bucket", async () => {
    const spool = { key: `spool/${INSTANCE}/tail/${RUN_B}.jsonl.gz`, sha256: SHA_B, bytes: 7 };
    const { r, out, record } = await sealedRun({ spool_objects: [spool] });
    const check = await checkRunObjects(r.store, record);
    expect(check).toMatchObject({ listed: out.objects.length, spool: 1, problems: {} });
    expect(r.trace.some((t) => t.includes("spool/"))).toBe(false);
  });
});

// ==================================================================================================================
// persist steps `counters` and `telemetry`, before the manifest (.1, 3.4.2, 7.2).
// ==================================================================================================================

const TELEMETRY_KEY = stateKeys.telemetry(INSTANCE, RUN_B);
const COUNTERS_KEY = stateKeys.counters(INSTANCE, RUN_B);

function capturedLog(): { log: ReturnType<typeof createObsLogger>; lines: () => Record<string, unknown>[] } {
  const raw: string[] = [];
  const destination: DestinationStream = { write: (m: string) => void raw.push(m) };
  return {
    log: createObsLogger({ level: "debug", destination }),
    lines: () => raw.map((l) => JSON.parse(l) as Record<string, unknown>),
  };
}

describe("telemetry and counters before the manifest", () => {
  it("writes counters, then telemetry, after the evidence and right before the manifest", async () => {
    expect(PERSIST_ORDER.slice(PERSIST_ORDER.indexOf("evidence"), PERSIST_ORDER.indexOf("manifest") + 1)).toEqual([
      "evidence",
      "counters",
      "telemetry",
      "manifest",
    ]);
    const r = rig();
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, sealedPlan(r));
    expect(out.order).toEqual([...PERSIST_ORDER]);
    expect(out.steps.counters).toBe("DONE");
    expect(out.steps.telemetry).toBe("DONE");
    const puts = r.trace.filter((t) => t.startsWith("s3:put"));
    const at = (key: string) => puts.indexOf(`s3:put ${key}`);
    expect(at(COUNTERS_KEY)).toBeGreaterThan(at(stateKeys.evidence(INSTANCE, RUN_B, EID)));
    expect(at(TELEMETRY_KEY)).toBe(at(COUNTERS_KEY) + 1);
    expect(at(stateKeys.manifest(INSTANCE, RUN_B))).toBe(at(TELEMETRY_KEY) + 1);
    // The counters step reads its profile's directory and nothing outside it.
    expect(r.trace.filter((t) => t.startsWith("s3:list"))).toEqual(
      expect.arrayContaining([`s3:list ${stateKeys.countersDir(INSTANCE)}`]),
    );
  });

  it("stores the telemetry record gzipped under the run, with the footprint persist counted before it", async () => {
    const r = rig();
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, sealedPlan(r));
    expect(r.bucket.contentTypes.get(TELEMETRY_KEY)).toBe("application/gzip");
    const decoded = decodeTelemetry(r.bucket.objects.get(TELEMETRY_KEY) ?? new Uint8Array());
    if (!decoded.ok) throw new Error(`telemetry did not decode: ${decoded.reason}`);
    const before = [
      stateKeys.snapshot(INSTANCE, RUN_B),
      stateKeys.findings(INSTANCE, RUN_B),
      stateKeys.agentMemory(INSTANCE, RUN_B),
      stateKeys.evidence(INSTANCE, RUN_B, EID),
      COUNTERS_KEY,
    ];
    expect(decoded.record.footprint).toEqual({
      ...telemetryFor(RUN_B).footprint,
      objects_written: before.length,
      bytes_written: before.reduce((n, k) => n + (r.bucket.objects.get(k)?.byteLength ?? 0), 0),
    });
    expect({ ...decoded.record, footprint: null }).toEqual({ ...telemetryFor(RUN_B), footprint: null });
    // and the sha256 of exactly those bytes, for the ledger's obs block.
    const stored = r.bucket.objects.get(TELEMETRY_KEY) ?? new Uint8Array();
    expect(out.telemetry).toEqual({
      bytes: stored.byteLength,
      sha256: createHash("sha256").update(stored).digest("hex"),
    });
  });

  it("writes this run's counters file, carried from the profile's previous one", async () => {
    const r = rig();
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, sealedPlan(r));
    const file = CountersV1.parse(r.bucket.getJson(COUNTERS_KEY));
    expect(file).toMatchObject({ run_id: RUN_B, profile: "full", prev_run_id: null });
    expect(file.runs.COMPLETE.scheduled).toBe(1);
    expect(file.collector.iam.api_calls).toBe(5);
    expect(out.counters).toEqual({ prev_run_id: null, skipped: 0, broken: null });

    // The next run of the profile carries it.
    const next = r.plan({
      snapshot: snapshotFor(RUN_C),
      board: boardFor(RUN_C),
      evidence: [],
      manifest: manifestFor(RUN_C, {
        prev_chain_hash: GENESIS_CHAIN_HASH,
        baseline_run_id: null,
        baseline_status: "NONE",
      }),
      dashboard: dashboardFor(RUN_C),
      ledgerRecord: (post) => ledgerFor(RUN_C, GENESIS_CHAIN_HASH, { push_status: post.push_status }),
      obs: { telemetry: telemetryFor(RUN_C), died_won: [{ ...diedRun(0), found_by: RUN_C }] },
    });
    const second = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, next);
    expect(second.counters).toEqual({ prev_run_id: RUN_B, skipped: 0, broken: null });
    const carried = CountersV1.parse(r.bucket.getJson(stateKeys.counters(INSTANCE, RUN_C)));
    expect(carried.collector.iam.api_calls).toBe(10);
    expect(carried.runs.COMPLETE.scheduled).toBe(2);
    expect(carried.died.oom_killed).toBe(1);
  });

  it("writes both once, with If-None-Match, and a re-run of the same run is idempotent", async () => {
    const r = rig();
    const deps = { store: r.store, ledger: r.ledger, clock: r.clock, log: silentLog };
    await persistRun(deps, sealedPlan(r));
    for (const key of [TELEMETRY_KEY, COUNTERS_KEY]) expect(r.bucket.puts.get(key)?.ifNoneMatch, key).toBe("*");
    const telemetry = r.bucket.objects.get(TELEMETRY_KEY);
    const counters = r.bucket.objects.get(COUNTERS_KEY);
    const again = await persistRun(deps, sealedPlan(r));
    expect(again.steps.counters).toBe("IDEMPOTENT");
    expect(again.steps.telemetry).toBe("IDEMPOTENT");
    expect(again.codes).toEqual([]);
    expect(r.bucket.objects.get(TELEMETRY_KEY)).toEqual(telemetry);
    expect(r.bucket.objects.get(COUNTERS_KEY)).toEqual(counters);
  });

  it("refuses to overwrite a planted telemetry object: STATE_OVERWRITE_REFUSED, and the run goes on", async () => {
    const r = rig();
    const planted = objectBytes("planted");
    r.bucket.objects.set(TELEMETRY_KEY, planted);
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, sealedPlan(r));
    expect(out.steps.telemetry).toBe("FAILED");
    expect(out.codes).toEqual(["STATE_OVERWRITE_REFUSED"]);
    expect(r.bucket.objects.get(TELEMETRY_KEY)).toEqual(planted);
    expect(out.steps.manifest).toBe("DONE");
    expect(out.steps.ledger).toBe("DONE");
    // Listed with the bytes the run meant, so the next run's check sees the planted ones.
    const entry = storedList(r).find((e) => e.key === TELEMETRY_KEY);
    expect(entry?.sha256).not.toBe(sha256Hex(planted));
    const next = await checkRunObjects(r.store, out.ledger_record as RunLedgerRecord);
    expect(next?.problems).toEqual({ checksum: 1 });
  });

  it("lists telemetry and counters with their bucket beside the spool objects, under the record's seal", async () => {
    const r = rig();
    const spool = { key: `spool/${INSTANCE}/tail/${RUN_B}.jsonl.gz`, sha256: SHA_A, bytes: 42 };
    const out = await persistRun(
      { store: r.store, ledger: r.ledger, log: silentLog },
      sealedPlan(r, { spool_objects: [spool] }),
    );
    const list = storedList(r);
    for (const key of [TELEMETRY_KEY, COUNTERS_KEY]) {
      const stored = r.bucket.objects.get(key) ?? new Uint8Array();
      expect(list.find((e) => e.key === key)).toEqual({
        key,
        sha256: sha256Hex(stored),
        bytes: stored.byteLength,
        bucket: "state",
      });
    }
    expect(list.find((e) => e.key === spool.key)?.bucket).toBe("spool");
    expect(out.ledger_record?.rc?.objects_sha256).toBe(sha256Hex(out.objects_list));
    expect((await checkRunObjects(r.store, out.ledger_record as RunLedgerRecord))?.problems).toEqual({});
  });

  it("never degrades the run when telemetry or counters cannot be written: their own codes, and the record is sealed", async () => {
    expect([...NON_DEGRADING_CODES].sort()).toEqual(
      [
        "AGENT_MEMORY_WRITE_FAILED",
        "COUNTERS_BROKEN",
        "COUNTERS_WRITE_FAILED",
        "DASHBOARD_WRITE_FAILED",
        "TELEMETRY_WRITE_FAILED",
      ].sort(),
    );
    const r = rig();
    r.bucket.failPut = (key) => (key === TELEMETRY_KEY || key === COUNTERS_KEY ? new Error("SlowDown") : null);
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, sealedPlan(r));
    expect(out.steps.counters).toBe("FAILED");
    expect(out.steps.telemetry).toBe("FAILED");
    expect(out.codes.sort()).toEqual(["COUNTERS_WRITE_FAILED", "TELEMETRY_WRITE_FAILED"]);
    expect(out.degraded).toBe(false);
    expect(out.steps.manifest).toBe("DONE");
    expect(out.steps.ledger).toBe("DONE");
    // Neither failed object is listed: the run never wrote them.
    expect(storedList(r).map((e) => e.key)).not.toEqual(expect.arrayContaining([TELEMETRY_KEY]));
    expect(storedList(r).map((e) => e.key)).not.toContain(COUNTERS_KEY);
    expect(out.telemetry).toBeNull();
  });

  it("refuses a telemetry record that does not validate or names another run, and writes nothing for it", async () => {
    const cap = capturedLog();
    const invalid = rig();
    const bad = { ...telemetryFor(RUN_B), trace_id: "not hex" } as RunTelemetry;
    let out = await persistRun(
      { store: invalid.store, ledger: invalid.ledger, log: cap.log },
      sealedPlan(invalid, { obs: { telemetry: bad, died_won: [] } }),
    );
    expect(out.steps.telemetry).toBe("FAILED");
    expect(out.codes).toContain("TELEMETRY_WRITE_FAILED");
    expect(invalid.bucket.objects.has(TELEMETRY_KEY)).toBe(false);
    const unwritten = cap.lines().find((l) => l.msg === "telemetry.unwritten");
    expect(unwritten).toMatchObject({ reason: "invalid", issues: 1, first_issues: ["trace_id:invalid_format"] });
    // The refusal says how many issues and where, never what the refused value was.
    expect(JSON.stringify(cap.lines())).not.toContain("not hex");

    const other = rig();
    out = await persistRun(
      { store: other.store, ledger: other.ledger, log: silentLog },
      sealedPlan(other, { obs: { telemetry: telemetryFor(RUN_C), died_won: [] } }),
    );
    expect(out.steps.counters).toBe("FAILED");
    expect(out.steps.telemetry).toBe("FAILED");
    expect([...other.bucket.objects.keys()].some((k) => k.includes(RUN_C))).toBe(false);
    expect(out.degraded).toBe(false);
  });

  it("names COUNTERS_BROKEN without degrading the run, and says which file it carried from", async () => {
    const r = rig();
    const deps = { store: r.store, ledger: r.ledger, log: silentLog };
    await persistRun(deps, sealedPlan(r));
    // A newer file of the profile that does not parse.
    const between = "01J9Q7AAAAAAAAAAAAAAAAAAAA";
    r.bucket.objects.set(stateKeys.counters(INSTANCE, between), objectBytes("{}"));
    const next = r.plan({
      snapshot: snapshotFor(RUN_C),
      board: boardFor(RUN_C),
      evidence: [],
      manifest: manifestFor(RUN_C, {
        prev_chain_hash: GENESIS_CHAIN_HASH,
        baseline_run_id: null,
        baseline_status: "NONE",
      }),
      dashboard: dashboardFor(RUN_C),
      ledgerRecord: (post) => ledgerFor(RUN_C, GENESIS_CHAIN_HASH, { push_status: post.push_status }),
      obs: { telemetry: telemetryFor(RUN_C), died_won: [] },
    });
    const out = await persistRun(deps, next);
    expect(out.codes).toEqual(["COUNTERS_BROKEN"]);
    expect(out.degraded).toBe(false);
    expect(out.steps.counters).toBe("DONE");
    expect(out.counters).toEqual({ prev_run_id: RUN_B, skipped: 1, broken: "unreadable" });
  });

  it("a plan without telemetry skips both steps and writes nothing under obs/", async () => {
    const r = rig();
    const { obs: _obs, ...rest } = sealedPlan(r);
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, rest);
    expect(out.steps.counters).toBe("SKIPPED");
    expect(out.steps.telemetry).toBe("SKIPPED");
    expect(out.order).toEqual(PERSIST_ORDER.filter((s) => s !== "counters" && s !== "telemetry"));
    expect([...r.bucket.objects.keys()].some((k) => k.includes("/obs/") || k.endsWith(".telemetry.json.gz"))).toBe(
      false,
    );
    expect(out.codes).toEqual([]);
    expect(out.counters).toBeNull();
  });

  it("a log run writes telemetry under its profile, counters under obs/counters/log/, and its check reads both", async () => {
    const r = rig(LOG_SCOPE);
    // The board's fixture keys are the full run's; this test is about the run objects.
    const { dashboard: _board, ...plan } = sealedPlan(r);
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, plan);
    expect(out.codes).toEqual([]);
    const telemetryKey = stateKeys.telemetry(LOG_SCOPE, RUN_B);
    const countersKey = stateKeys.counters(LOG_SCOPE, RUN_B);
    expect(telemetryKey).toBe(`wardensec/${INSTANCE}/profiles/log/runs/${RUN_B}.telemetry.json.gz`);
    expect(countersKey).toBe(`wardensec/${INSTANCE}/obs/counters/log/${RUN_B}.json`);
    expect(r.bucket.objects.has(telemetryKey)).toBe(true);
    expect(r.bucket.objects.has(countersKey)).toBe(true);
    const keys = out.objects.map((e) => e.key);
    expect(keys).toContain(telemetryKey);
    expect(keys).toContain(countersKey);
    const check = await checkRunObjects(r.store, out.ledger_record as RunLedgerRecord);
    expect(check).toMatchObject({ listed: out.objects.length, checked: out.objects.length, unread: 0, problems: {} });
  });

  it("lists the telemetry record under runs/ without a warning and without a phantom run", async () => {
    const cap = capturedLog();
    const r = rig();
    await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, sealedPlan(r));
    const store = new StateStore({ s3: r.bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: cap.log });
    expect(await store.listRuns()).toEqual([{ run_id: RUN_B, manifest: true, post: true, started: false }]);
    expect((await store.listRunsSince(0)).runs).toEqual([
      { run_id: RUN_B, manifest: true, post: true, started: false },
    ]);
    expect(cap.lines().filter((l) => l.msg === "state.key.unexpected")).toEqual([]);
    // A telemetry key without its gzip suffix is not one this layout writes.
    r.bucket.objects.set(`wardensec/${INSTANCE}/runs/${RUN_C}.telemetry.json`, objectBytes("{}"));
    await store.listRuns();
    expect(cap.lines().filter((l) => l.msg === "state.key.unexpected")).toHaveLength(1);
  });
});

describe("end to end: the run writes once and the next run raises RUN_OBJECT_REWRITTEN", () => {
  const log = createObsLogger({ level: "silent" });

  async function run(estate: Estate, index: number): Promise<{ run_id: string; record: RunLedgerRecord }> {
    installAwsMocks(estate.clock, estate.scenario);
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const result = await runLifecycle({
      config: loadConfig({ paths, env: {}, needs: NEEDS_RUN }),
      log,
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom("rs03"),
      ...buildStages(estate.deps(index)),
    });
    const stream = estate.group.streams.get(`${INSTANCE}/${result.run_id}`) ?? [];
    return { run_id: result.run_id, record: RunLedgerRecord.parse(JSON.parse(stream[0] ?? "null")) };
  }

  function boardCodes(estate: Estate, runId: string): string[] {
    const board = estate.bucket.objects.get(stateKeys.findings(INSTANCE, runId));
    if (board === undefined) return [];
    const doc = JSON.parse(gunzip(board)) as { findings: { facts?: { code?: unknown } }[] };
    return doc.findings.flatMap((f) => (typeof f.facts?.code === "string" ? [f.facts.code] : []));
  }

  it("seals each run over its own objects list, and a rewritten object of the last run is critical on the next", async () => {
    const estate = makeOfflineEstate();
    const first = await run(estate, 1);
    const list = estate.bucket.objects.get(stateKeys.objects(INSTANCE, first.run_id));
    expect(list).toBeDefined();
    expect(first.record.rc?.objects_sha256).toBe(sha256Hex(list ?? new Uint8Array()));
    const entries = RunObjectsList.parse(JSON.parse(Buffer.from(list ?? []).toString("utf8")));
    expect(entries.map((e) => e.key)).toContain(stateKeys.manifest(INSTANCE, first.run_id));
    expect(entries.map((e) => e.key)).toContain(stateKeys.snapshot(INSTANCE, first.run_id));

    estate.clock.advance(DAY_MS);
    const second = await run(estate, 2);
    expect(boardCodes(estate, second.run_id)).not.toContain("RUN_OBJECT_REWRITTEN");

    // Someone rewrites the second run's snapshot after it finished.
    estate.bucket.objects.set(stateKeys.snapshot(INSTANCE, second.run_id), objectBytes("rewritten"));
    estate.clock.advance(DAY_MS);
    const third = await run(estate, 3);
    expect(boardCodes(estate, third.run_id)).toContain("RUN_OBJECT_REWRITTEN");
  }, 120_000);
});

function gunzip(bytes: Uint8Array): string {
  return gunzipSync(bytes).toString("utf8");
}

// the hub refused CreateLogStream, so every run's record was lost and the run vanished from the console, which then
// read "1 scan ran; none read every account" with no word of why. The run now leaves a marker the Runs page reads.
describe("a run whose record could not be written stays visible", () => {
  it("writes the unrecorded marker after a refused ledger write, and Runs lists the run with its state and failed step", async () => {
    const r = rig();
    r.group.failCreate = Object.assign(new Error("not authorized to perform: logs:CreateLogStream"), {
      name: "AccessDeniedException",
      $metadata: { httpStatusCode: 400 },
    });
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, r.plan());
    expect(out.steps.ledger).toBe("FAILED");
    expect(out.codes).toEqual(["LEDGER_WRITE_FAILED"]);
    const marker = await r.store.getUnrecorded(RUN_B);
    expect(marker).toMatchObject({
      v: 1,
      run_id: RUN_B,
      instance_id: INSTANCE,
      profile: "full",
      state: "DEGRADED",
      failed: ["ledger"],
      codes: ["LEDGER_WRITE_FAILED"],
    });
    // Written once, and never into the run's sealed objects list.
    expect(r.bucket.puts.get(stateKeys.unrecorded(INSTANCE, RUN_B))?.ifNoneMatch).toBe("*");
    expect(out.objects.map((o) => o.key)).not.toContain(stateKeys.unrecorded(INSTANCE, RUN_B));

    const listing = await r.store.listRuns();
    expect(listing.find((x) => x.run_id === RUN_B)).toMatchObject({ manifest: true, post: true, unrecorded: true });
    const history = await r.store.getDashboardHistory();
    const page = renderRuns({
      history,
      historyReadable: true,
      listing,
      posts: new Map(),
      page: 1,
      unrecorded: new Map([[RUN_B, marker]]),
    });
    expect(page.body).toContain(RUN_B);
    expect(page.body).toContain("its run record could not be written (failed: ledger)");
    // Without the history the listing alone still names it, with the marker's state.
    const bare = renderRuns({
      history: null,
      historyReadable: true,
      listing,
      posts: new Map(),
      page: 1,
      unrecorded: new Map([[RUN_B, marker]]),
    });
    expect(bare.body).toContain("st-DEGRADED");
    expect(bare.body).toContain("its run record could not be written (failed: ledger)");
  });

  it("writes no marker when the record lands", async () => {
    const r = rig();
    const out = await persistRun({ store: r.store, ledger: r.ledger, log: silentLog }, r.plan());
    expect(out.steps.ledger).toBe("DONE");
    expect(r.bucket.objects.has(stateKeys.unrecorded(INSTANCE, RUN_B))).toBe(false);
  });
});
