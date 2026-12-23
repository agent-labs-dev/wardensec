import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { FoldClock } from "../authority/time.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { stateKeys } from "../model/manifest.js";
import { isOwnFinding } from "../model/own-finding.js";
import { baseDraft } from "../obs/__fixtures__/telemetry.js";
import { RunCapture } from "../obs/capture.js";
import { decodeTelemetry, encodeTelemetry, type RunTelemetry } from "../obs/telemetry.js";
import { HOUR, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources } from "../testing/authority-run.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  HUB,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import type { Composition } from "./composition.js";
import { runLifecycle, type StepContext } from "./lifecycle.js";
import { buildStages } from "./stages.js";
import { deliveryPrevOf, lostSightOf, runTelemetry } from "./telemetry-record.js";

// (wiring audit 2, A17): the telemetry record carries what the run knows. Driven through the production run (the
// composed stages, the fixture bucket and log group): two daily runs, the second with a previous board, a previous
// ledger record and its delivery block to read.

// Each run's board rows, as the console's pages read them: its rule, state and severity.
type BoardRow = { readonly rule_id: string; readonly state: string; readonly severity: string; readonly title: string };
const BOARDS = new Map<string, BoardRow[]>();

async function twoRuns(): Promise<RunTelemetry[]> {
  const estate = makeOfflineEstate();
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  // A signed ledger the run folds, so its authority block (and the telemetry's copy of it) is read.
  const L = new Ledger(HUB, config.config.instance_id);
  L.t = estate.clock.now() - HOUR;
  L.genesis([newKey(keeperId(1))]);
  const out: RunTelemetry[] = [];
  for (const index of [1, 2]) {
    installAwsMocks(estate.clock, estate.scenario);
    const result = await runLifecycle({
      config,
      log: createObsLogger({ level: "silent" }),
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom(`telemetry-${index}`),
      ...buildStages({
        ...estate.deps(index),
        authority: () => ledgerSources(L, () => ({})),
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      }),
    });
    const bytes = estate.bucket.objects.get(
      stateKeys.telemetry({ instance_id: config.config.instance_id, profile: "full" }, result.run_id),
    );
    if (bytes === undefined) throw new Error("the run wrote its telemetry record");
    const decoded = decodeTelemetry(bytes);
    if (!decoded.ok) throw new Error(`telemetry did not decode: ${JSON.stringify(decoded)}`);
    expect(JSON.parse(gunzipSync(bytes).toString("utf8")).run_id).toBe(result.run_id);
    out.push(decoded.record);
    const board = estate.bucket.objects.get(
      stateKeys.dashboardRunInput({ instance_id: config.config.instance_id, profile: "full" }, result.run_id),
    );
    if (board !== undefined) BOARDS.set(result.run_id, JSON.parse(Buffer.from(board).toString("utf8")).findings);
    estate.clock.advance(DAY_MS);
  }
  return out;
}

it.each([
  [14.321, 14],
  [0.6, 1],
  [0, 0],
  [null, null],
  [Number.NaN, null],
  [Number.POSITIVE_INFINITY, null],
] as const)("encodes stream lag %s in whole seconds without changing the measurement", (p99_s, seconds) => {
  const draft = baseDraft();
  const ctx = {
    run: {
      run_id: draft.run_id,
      started: draft.started,
      env: {},
      config: {
        config: { instance_id: draft.instance_id, scan: { profile: draft.profile }, authority: { generation: 1 } },
      },
    },
    log: createObsLogger({ level: "silent" }),
    capture: new RunCapture(),
  } as unknown as StepContext;
  const lag = { p99_s };
  const c = {
    stream: { result: { lag } },
    eventScopes: [{ source: "cwlogs" }],
    deadman: null,
    model: null,
    graph: null,
    baselineBoard: null,
    chainWalk: null,
    authority: null,
    defend: null,
    defendSkipped: null,
  } as unknown as Composition;
  const record = runTelemetry(ctx, c, {
    manifest: draft,
    findings: [],
    families: [],
    unwatched: null,
    newUnwatched: null,
    sealedAt: draft.sealed_at,
    prevRc: null,
  });
  if (record === null) throw new Error("Missing run telemetry");
  expect(record.collect.trail.stream_lag_s).toBe(seconds);
  expect(lag.p99_s).toBe(p99_s);
  const encoded = encodeTelemetry(record);
  expect(encoded.ok).toBe(true);
  if (encoded.ok)
    expect(decodeTelemetry(encoded.body)).toMatchObject({
      ok: true,
      record: { collect: { event_source: "trail_stream", trail: { stream_lag_s: seconds } } },
    });
});

describe("a fixture run's telemetry has no null field it could read", () => {
  it("fills the alarms, the previous delivery, authority, the trail shortfall, exposure and the estate counts", async () => {
    const [first, second] = await twoRuns();
    if (first === undefined || second === undefined) throw new Error("two runs");
    for (const t of [first, second]) {
      // A scheduled run names the grid point it answers for.
      expect(t.trigger).toBe("scheduled");
      expect(t.scheduled_for).not.toBeNull();
      // The dead-man alarm, as CloudWatch answered it, with when it was read, and every other alarm of the plane the
      // same call found (the estate has the hourly check's own).
      expect(t.alarms).toEqual([
        { alarm: "deadman_full", state: "OK", since: "2026-09-01T00:00:00.000Z" },
        { alarm: "deadman_log", state: "OK", since: "2026-09-01T00:00:00.000Z" },
      ]);
      expect(t.alarms_read_at).not.toBeNull();
      // The run reads its events with LookupEvents, and says how much of the window it did not reach.
      expect(t.collect.event_source).toBe("lookup_events");
      expect(t.collect.trail.window_shortfall_s).not.toBeNull();
      // The authority fold's integrity numbers, copied from the record's authority block.
      expect(t.integrity.authority).not.toBeNull();
      // Open findings by exposure: the two classes a finding states are counted; "anyone" has no source.
      expect(t.estate.exposure_open.internet).toBeGreaterThanOrEqual(0);
      expect(t.estate.exposure_open.external_principal).toBeGreaterThanOrEqual(0);
      expect(t.estate.exposure_open.anyone).toBe(-1);
      // Block 4's run counts.
      expect(t.estate.reopened).toBeDefined();
      expect(t.estate.first_privileged_uses).toBeGreaterThanOrEqual(0);
      expect(t.estate.lost_sight).not.toBeNull();
    }
    // The first run has no previous record; the second reads the first one's delivery block.
    expect(first.delivery_prev).toBeNull();
    expect(second.delivery_prev?.run_id).toBe(first.run_id);
    expect(second.delivery_prev?.email).toMatch(/^(delivered|failed|refused|skipped)$/);
  }, 120_000);
});

describe("the estate's counts in a run's telemetry", () => {
  it("counts the same open estate rows as Findings", async () => {
    const runs = await twoRuns();
    for (const t of runs) {
      const rows = BOARDS.get(t.run_id);
      if (rows === undefined) throw new Error("the run wrote its board");
      // The fixture day raises self codes of its own, so the case is real.
      expect(rows.some((f) => f.rule_id === "V-025")).toBe(true);
      const estate = rows.filter((f) => !isOwnFinding(f));
      for (const sev of ["critical", "high", "medium", "low", "info"] as const) {
        const opened = estate.filter((f) => f.severity === sev && ["NEW", "BASELINE"].includes(f.state)).length;
        expect(t.estate.opened[sev], `${t.run_id} opened ${sev}`).toBe(opened);
        const open = estate.filter(
          (f) =>
            f.severity === sev && ["NEW", "BASELINE", "CHANGED", "REOPENED", "PERSISTING", "OPEN"].includes(f.state),
        ).length;
        expect(t.estate.open[sev], `${t.run_id} open ${sev}`).toBe(open);
      }
    }
  }, 120_000);
});

describe("lost sight, counted against the previous board", () => {
  const f = (fingerprint: string, state: string, sev = "high", facts: Record<string, unknown> = {}) =>
    ({ fingerprint, state, severity: { assigned: sev }, facts }) as never;

  it("counts a finding observed before and unobserved now, and nothing the engine declared unobserved", () => {
    const now = [
      f("a", "UNOBSERVED"),
      f("b", "UNOBSERVED"),
      f("c", "UNOBSERVED", "low", { declared_unobserved: true }),
    ];
    const prev = { findings: [f("a", "PERSISTING"), f("b", "UNOBSERVED"), f("c", "OPEN")] };
    expect(lostSightOf(now, prev, false)).toMatchObject({ high: 1, low: 0 });
  });

  it("is zero on a bootstrap run and not read when a previous board exists but was not read", () => {
    expect(lostSightOf([f("a", "UNOBSERVED")], null, true)).toMatchObject({ high: 0 });
    expect(lostSightOf([f("a", "UNOBSERVED")], null, false)).toBeNull();
  });
});

describe("the previous run's deliveries", () => {
  const prev = {
    run_id: "01JZZZZZZZZZZZZZZZZZZZZZZZ",
    started: "2026-09-08T06:00:00.000Z",
    finished: "2026-09-08T06:20:00.000Z",
  };
  const entry = (at: string, outcome: "delivered" | "failed") => ({ at, message: "run" as const, outcome });

  it("takes each target's last outcome inside that run", () => {
    const delivery = {
      v: 1 as const,
      letter: null,
      pending: 0,
      given_up: 0,
      withheld: 0,
      targets: [
        {
          target_id: "notice",
          kind: "email" as const,
          last_delivered: null,
          failing_since: null,
          history: [entry("2026-09-07T06:10:00.000Z", "delivered"), entry("2026-09-08T06:10:00.000Z", "failed")],
        },
        {
          target_id: "hook1",
          kind: "webhook" as const,
          last_delivered: null,
          failing_since: null,
          history: [entry("2026-09-08T06:11:00.000Z", "delivered")],
        },
        {
          target_id: "hook2",
          kind: "webhook" as const,
          last_delivered: null,
          failing_since: null,
          history: [entry("2026-09-07T06:11:00.000Z", "delivered")],
        },
      ],
    };
    expect(deliveryPrevOf({ ...prev, delivery })).toEqual({
      run_id: prev.run_id,
      email: "failed",
      webhooks: ["delivered"],
    });
  });

  it("is null without a previous record or a delivery block, and `skipped` for a notice not sent that run", () => {
    expect(deliveryPrevOf(null)).toBeNull();
    expect(deliveryPrevOf(prev)).toBeNull();
    const empty = { v: 1 as const, letter: null, pending: 0, given_up: 0, withheld: 0, targets: [] };
    expect(deliveryPrevOf({ ...prev, delivery: empty })).toEqual({
      run_id: prev.run_id,
      email: "skipped",
      webhooks: [],
    });
  });
});
