import { describe, expect, it, vi } from "vitest";
import type { FoldState } from "../authority/kernel/fold.js";
import { timelineDir } from "../defend/contain-read.js";
import { serialiseCallToPlan } from "../lane/latency.js";
import { ReceiptTally, serialiseReceipt } from "../lane/receipt.js";
import { GENESIS_CHAIN_HASH, stateKeys } from "../model/manifest.js";
import { type RunId, sha256Hex } from "../model/primitives.js";
import { baseDraft, iso, ulid } from "../obs/__fixtures__/telemetry.js";
import { errorInfo } from "../obs/errors.js";
import { buildTelemetry, encodeTelemetry, errorInfoWire, type RunTelemetry } from "../obs/telemetry.js";
import { baselineFacts } from "../posture/__fixtures__/posture.js";
import { assuranceOf } from "../posture/assurance.js";
import { encodePosture, POSTURE_MAX_AGE_MS } from "../posture/store.js";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import { ulid as runUlid } from "../run/lifecycle.js";
import { obsBlock } from "../run/obs-block.js";
import {
  BUCKET,
  boardFor,
  fakeBucket,
  INSTANCE,
  ledgerFor,
  manifestFor,
  silentLog,
} from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import type { TrustedTime } from "../time/trusted.js";
import { timeline } from "./__fixtures__/contain.js";
import { CRITICAL, consoleHarness, HIGH, VIEWER } from "./__fixtures__/signing.js";
import {
  healthChrome,
  needsPerson,
  notRunLine,
  selfCodeWords,
  tileRow,
  validDetail,
  validHealth,
} from "./pages/health.js";
import {
  applicableUnread,
  CHECK_HOLD_MS,
  checkedCache,
  consoleReaders,
  defendOnOf,
  type OwnFold,
  POSTURE_UNREADABLE,
  signedChangesSince,
  TELEMETRY_SCAN,
} from "./readers.js";
import { readContain } from "./words/contain.js";

// the deployed console's Health pages and Contain panel read the state bucket as the run left it: the newest full runs'
// sealed telemetry, the board and the manifest. A missing object is "not read", never a zero.

const DAY = 86_400_000;
const NOW = Date.UTC(2026, 9, 20, 12, 0, 0);
const enc = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));

function tele(
  i: number,
  o: {
    profile?: "full" | "log";
    opened?: number;
    sealedAgoMs?: number;
    change?: Partial<Pick<RunTelemetry["estate"], "reopened" | "lost_sight" | "first_privileged_uses">>;
    selfCodes?: RunTelemetry["self_codes"];
    trigger?: RunTelemetry["trigger"];
  } = {},
): RunTelemetry {
  const d = baseDraft();
  d.run_id = ulid(900 - i);
  d.profile = o.profile ?? "full";
  d.started = iso(NOW - i * DAY - 3_600_000);
  d.scheduled_for = iso(NOW - i * DAY - 3_660_000);
  d.sealed_at = iso(NOW - (o.sealedAgoMs ?? i * DAY + 3_000_000));
  d.estate.opened.high = o.opened ?? 2;
  d.estate.resolved.critical = 1;
  Object.assign(d.estate, o.change ?? {});
  if (o.selfCodes !== undefined) d.self_codes = [...o.selfCodes];
  if (o.trigger !== undefined) d.trigger = o.trigger;
  return buildTelemetry(d, { scopeSize: 50 });
}

const ZERO_COUNTS = {
  new: 0,
  changed: 0,
  reopened: 0,
  resolved: 0,
  open_critical: 0,
  open_high: 0,
  unobserved: 0,
  suppressed: 0,
};
const HOURLY_SUMMARY = {
  state: "COMPLETE",
  layout: "log",
  counts: ZERO_COUNTS,
  model: { asked: 0, verified: 0, disputed: 0, unsettled: 0, calls: 0, usd: 0 },
  coverage_line: "",
};

function awsAt(ms: number): TrustedTime {
  return { local_ms: ms, aws_ms: ms, skew_ms: 0, now: { early: ms, late: ms }, skewed: false, slow_readings: 0 };
}

function world(ports: Partial<Parameters<typeof consoleReaders>[0]> = {}) {
  const bucket = fakeBucket();
  const state = new StateStore({
    s3: bucket.client,
    bucket: BUCKET,
    instance_id: INSTANCE,
    log: silentLog,
  });
  const listed = (id: string) =>
    bucket.objects.set(stateKeys.manifest(state.scope, id as RunId), enc(manifestFor(id as RunId)));
  const putTele = (t: RunTelemetry) => {
    const e = encodeTelemetry(t);
    if (!e.ok) throw new Error("telemetry fixture did not encode");
    listed(t.run_id);
    bucket.objects.set(stateKeys.telemetry(state.scope, t.run_id as RunId), new Uint8Array(e.body));
  };
  // An hourly run as production keeps it: under the log profile's own prefix, named by the log board's history.
  const log = state.withProfile("log");
  const hourly: { run_id: string; state: "COMPLETE" | "PARTIAL" | "DEGRADED" | "FAILED" }[] = [];
  const putStart = (runId: string, trigger: "scheduled" | "tick") =>
    log.putRunStart({
      v: 1,
      run_id: runId as RunId,
      instance_id: INSTANCE,
      started: new Date(NOW - 8 * 60_000).toISOString(),
      trigger,
      profile: "log",
    });
  const putLogTele = (
    t: RunTelemetry,
    o: {
      telemetry?: boolean;
      state?: "COMPLETE" | "PARTIAL" | "DEGRADED" | "FAILED";
      marks?: readonly string[];
    } = {},
  ) => {
    const e = encodeTelemetry(t);
    if (!e.ok) throw new Error("telemetry fixture did not encode");
    const id = t.run_id as RunId;
    const state = o.state ?? "COMPLETE";
    bucket.objects.set(stateKeys.manifest(log.scope, id), enc(manifestFor(id, { finished: t.sealed_at, state })));
    if (o.telemetry !== false) bucket.objects.set(stateKeys.telemetry(log.scope, id), new Uint8Array(e.body));
    // The run's own board, which holds what marked it down.
    if (o.marks !== undefined) {
      const board = dashboardInput();
      const run = { ...board.run, run_id: t.run_id, state, started: t.started, degraded_by: [...o.marks] };
      bucket.objects.set(stateKeys.dashboardRunInput(log.scope, id), enc({ ...board, run }));
    }
    hourly.push({ run_id: t.run_id, state });
    const runs = hourly.map((h) => ({ ...HOURLY_SUMMARY, ...h, started: t.started }));
    bucket.objects.set(stateKeys.dashboardHistory(log.scope), enc({ schema_version: 1, runs }));
  };
  let dash: { run: { run_id: string; degraded_by?: readonly string[] } } | null = null;
  let defend = false;
  const readers = consoleReaders({
    state,
    defendOn: () => Promise.resolve(defend),
    dashboard: () => Promise.resolve(dash),
    nowMs: () => NOW,
    ...ports,
  });
  return {
    bucket,
    state,
    readers,
    putTele,
    putLogTele,
    putStart,
    listed,
    setDash: (id: string, degraded_by?: readonly string[]) => {
      dash = { run: { run_id: id, ...(degraded_by === undefined ? {} : { degraded_by }) } };
    },
    setDefend: (on: boolean) => {
      defend = on;
    },
  };
}

// A full scan marked down only because its vulnerability match returned past its budget read and wrote everything:
// the reader hands its board's marks to the verdict, so how the run ended is complete and steps.budget names the step.
describe("a full scan that read everything and ran a step late", () => {
  const late = (): RunTelemetry => {
    const t = tele(0);
    return {
      ...t,
      collect: { ...t.collect, status: { ...t.collect.status, OK: 398 } },
      steps: [
        {
          step: "vulns",
          span_id: "00000000000000aa",
          start_ms: 0,
          duration_ms: 165_600,
          wall_ms: 150_000,
          outcome: "breached",
          heap_peak_mb: 300,
          rss_peak_mb: 500,
        },
      ],
    };
  };
  const runState = async (marks: readonly string[] | undefined) => {
    const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)) });
    const t = late();
    w.putTele(t);
    w.bucket.objects.set(
      stateKeys.manifest(w.state.scope, t.run_id as RunId),
      enc(manifestFor(t.run_id as RunId, { finished: t.sealed_at, state: "DEGRADED" })),
    );
    w.setDash(t.run_id, marks);
    const read = await w.readers.health();
    return read?.full.checks.find((c) => c.id === "run.state")?.status;
  };

  it("ends complete when its board's only marks are late steps, and keeps attention otherwise", async () => {
    expect(await runState(["STEP_VULNS_OVERRAN"])).toBe("pass");
    expect(await runState(["STEP_VULNS_OVERRAN", "COLLECT_PARTIAL"])).toBe("attention");
    expect(await runState(undefined)).toBe("attention");
  });
});

// A run that made its reads, evaluated its rules and wrote its board is a read of changes, whatever fault came after;
// one whose reads or rules did not stand is not. Health's change-check row and Now judge the same newest read.
describe("which runs read changes", () => {
  const ports = { awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) };
  const rulesRow = (o: { error?: boolean; outcome?: "breached" | "failed" } = {}) => ({
    step: "rules" as const,
    span_id: "00000000000000ab",
    start_ms: 0,
    duration_ms: 15_848,
    wall_ms: 15_000,
    outcome: o.outcome ?? "breached",
    ...(o.error === true ? { error: errorInfoWire(errorInfo(new Error("DeadlineExceeded"))) } : {}),
    heap_peak_mb: 300,
    rss_peak_mb: 500,
  });
  const RULES = [{ step: "rules", duration_ms: 15_848, wall_ms: 15_000 }];
  // A full scan three hours ago, an hourly that read 91 minutes ago, and the newest hourly, 32 minutes ago, as its
  // record says it ended. `fullAgoMs` moves the full scan.
  const day = (
    newest: { state: "DEGRADED" | "COMPLETE" | "FAILED"; marks?: readonly string[]; error?: boolean; failed?: boolean },
    fullAgoMs = 3 * 3_600_000,
  ) => {
    const w = world(ports);
    w.putTele(tele(0, { sealedAgoMs: fullAgoMs }));
    const read = { ...tele(3, { profile: "log", sealedAgoMs: 91 * 60_000 }), started: iso(NOW - 101 * 60_000) };
    w.putLogTele(read);
    const t = { ...tele(2, { profile: "log", sealedAgoMs: 32 * 60_000 }), started: iso(NOW - 42 * 60_000) };
    const step = rulesRow({
      ...(newest.error === true ? { error: true } : {}),
      ...(newest.failed === true ? { outcome: "failed" as const } : {}),
    });
    w.putLogTele(
      { ...t, steps: [step] },
      { state: newest.state, ...(newest.marks === undefined ? {} : { marks: newest.marks }) },
    );
    return { w, started: t.started, readStarted: read.started };
  };
  const cadence = (read: Awaited<ReturnType<ReturnType<typeof world>["readers"]["health"]>>) =>
    read?.full.checks.find((c) => c.id === "cadence.log")?.status;

  it("counts an hourly marked down only by a step that returned late, and names the step", async () => {
    const { w, started } = day({ state: "DEGRADED", marks: ["STEP_RULES_OVERRAN"] });
    const read = await w.readers.health();
    expect(read?.change_read).toEqual({
      at: iso(NOW - 32 * 60_000),
      by: "change",
      started,
      overran: { started, limited: true, steps: RULES },
    });
    expect(cadence(read)).toBe("pass");
  });

  it("names a step that returned late on an hourly that ended complete", async () => {
    const { w, started } = day({ state: "COMPLETE", marks: ["STEP_RULES_OVERRAN"] });
    expect((await w.readers.health())?.change_read?.overran).toEqual({ started, limited: false, steps: RULES });
  });

  it("counts an hourly whose faults came after its reads and rules, a refused digest's board included", async () => {
    for (const marks of [["LEARN_FAILED"], ["CHECKPOINT_WRITE_FAILED", "STEP_RULES_OVERRAN"], ["SINK_PIN_MISMATCH"]]) {
      const { w } = day({ state: "DEGRADED", marks });
      expect((await w.readers.health())?.change_read?.at).toBe(iso(NOW - 32 * 60_000));
    }
    // A refused digest leaves a DEGRADED board on the failure layout with no mark of its own.
    const refused = day({ state: "DEGRADED", marks: [] }).w;
    const board = dashboardInput();
    const id = (await refused.state.withProfile("log").getDashboardHistory())?.runs.at(-1)?.run_id as RunId;
    const run = { ...board.run, run_id: id, state: "DEGRADED", layout: "failed", degraded_by: [] };
    refused.bucket.objects.set(
      stateKeys.dashboardRunInput(refused.state.withProfile("log").scope, id),
      enc({ ...board, run }),
    );
    expect((await refused.readers.health())?.change_read?.at).toBe(iso(NOW - 32 * 60_000));
  });

  it("does not count an hourly whose rules step the run stopped, and names it; Health's row agrees", async () => {
    const { w, started, readStarted } = day({ state: "DEGRADED", marks: ["STEP_RULES_BREACHED"], error: true });
    const read = await w.readers.health();
    expect(read?.change_read).toEqual({
      at: iso(NOW - 91 * 60_000),
      by: "change",
      started: readStarted,
      missed: { started, state: "DEGRADED", cut: RULES, marks: ["STEP_RULES_BREACHED"] },
    });
    expect(cadence(read)).toBe("fail");
  });

  it("does not count an hourly with a mark before its reads stood, an unknown or no mark, or a step cut or failed", async () => {
    for (const newest of [
      { state: "DEGRADED", marks: ["STEP_RULES_OVERRAN", "STATE_WRITE_FAILED"] },
      { state: "DEGRADED", marks: ["SOMETHING_NEW"] },
      { state: "DEGRADED", marks: [] },
      { state: "DEGRADED", marks: ["STEP_RULES_OVERRAN"], error: true },
      { state: "DEGRADED", marks: ["STEP_RULES_OVERRAN"], failed: true },
    ] as const) {
      const { w } = day(newest);
      const read = await w.readers.health();
      expect(read?.change_read?.at).toBe(iso(NOW - 91 * 60_000));
      expect(cadence(read)).toBe("fail");
    }
  });

  it("fails Health's change-check row when the newest hourly failed and no read is inside the late mark", async () => {
    const { w, started, readStarted } = day({ state: "FAILED" });
    const read = await w.readers.health();
    expect(read?.change_read).toEqual({
      at: iso(NOW - 91 * 60_000),
      by: "change",
      started: readStarted,
      missed: { started, state: "FAILED", cut: [], marks: [] },
    });
    expect(cadence(read)).toBe("fail");
  });

  // A full scan reads every region's events as the hourly check does: its read keeps the watch, and a newer hourly
  // check that did not read is a look, never a stop.
  it("counts the full scan's read, and makes a newer hourly check that did not read a look", async () => {
    const { w, started } = day({ state: "FAILED" }, 20 * 60_000);
    const read = await w.readers.health();
    expect(read?.change_read).toMatchObject({ at: iso(NOW - 20 * 60_000), by: "full", missed: { started } });
    expect(cadence(read)).toBe("attention");
    // Inverted: the newer hourly read, so nothing to look at.
    const fine = day({ state: "COMPLETE" }, 20 * 60_000).w;
    expect(cadence(await fine.readers.health())).toBe("pass");
    // A full scan that started after the check that did not read has read since: nothing to look at either.
    const since = world(ports);
    since.putTele({ ...tele(0, { sealedAgoMs: 20 * 60_000 }), started: iso(NOW - 30 * 60_000) });
    since.putLogTele(
      { ...tele(2, { profile: "log", sealedAgoMs: 32 * 60_000 }), started: iso(NOW - 42 * 60_000) },
      {
        state: "FAILED",
      },
    );
    const after = await since.readers.health();
    expect(after?.change_read?.missed).toBeUndefined();
    expect(cadence(after)).toBe("pass");
  });
});

describe("Defend's set-up as the console's fold and the newest full run read it", () => {
  // The full run read the ledger before Defend came on; Defend's dead-man alarm, made with its stack, is in alarm.
  const withAlarm = (): RunTelemetry => {
    const t = tele(0, { sealedAgoMs: 1_800_000 });
    const since = iso(NOW - 2_400_000);
    return { ...t, alarms_read_at: iso(NOW - 2_000_000), alarms: [{ alarm: "defend_deadman", state: "ALARM", since }] };
  };
  const pager = (read: Awaited<ReturnType<ReturnType<typeof world>["readers"]["health"]>>) =>
    read?.full.checks.find((c) => c.id === "alarms.pager")?.status;

  it("is chosen and not run when the fold has Defend waiting for its set-up step", async () => {
    const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), defendChosen: () => Promise.resolve(true) });
    w.putTele(withAlarm());
    const read = await w.readers.health();
    expect(read?.defend_setup).toBe("owed");
    expect(read?.paging?.[0]?.defend_setup?.kind).toBe("owed");
    expect(pager(read)).toBe("unknown");
  });

  it("is being deployed when the fold has Defend on and its first self-check is not due yet", async () => {
    const w = world({
      awsTime: () => Promise.resolve(awsAt(NOW)),
      defendChosen: () => Promise.resolve(false),
      defendFirstDue: () => Promise.resolve(NOW + 3_600_000),
    });
    w.putTele(withAlarm());
    w.setDefend(true);
    const read = await w.readers.health();
    expect(read?.defend_setup).toBe("deploying");
    expect(pager(read)).toBe("unknown");
  });

  it("is nothing once Defend's first self-check is due or could not be told: the alarm fails", async () => {
    for (const due of [() => Promise.resolve(null), () => Promise.reject(new Error("unread"))]) {
      const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), defendFirstDue: due });
      w.putTele(withAlarm());
      w.setDefend(true);
      const read = await w.readers.health();
      expect(read?.defend_setup).toBeUndefined();
      expect(pager(read)).toBe("fail");
    }
  });

  it("is nothing when Defend is neither on nor chosen, or the choice could not be read: the alarm fails", async () => {
    for (const chosen of [() => Promise.resolve(false), () => Promise.reject(new Error("unread"))]) {
      const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), defendChosen: chosen });
      w.putTele(withAlarm());
      const read = await w.readers.health();
      expect(read?.defend_setup).toBeUndefined();
      expect(pager(read)).toBe("fail");
    }
  });
});

describe("the newest change check as Health reads it", () => {
  it("says when it finished when it ended partly read, and nothing more when it read everything", async () => {
    for (const state of ["PARTIAL", "COMPLETE"] as const) {
      const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)) });
      w.putTele(tele(0));
      const log = tele(1, { profile: "log", sealedAgoMs: 1_200_000 });
      w.putLogTele(log, { state });
      const read = await w.readers.health();
      expect(read?.change_read?.at).toBe(log.sealed_at);
      expect(read?.change_read?.partial).toBe(state === "PARTIAL" ? log.sealed_at : undefined);
    }
  });
});

describe("the console's state-bucket readers", () => {
  it.each(["full", "log"] as const)(
    "dates a recorded lane stall to the %s scan that last reported it",
    async (profile) => {
      const w = world();
      const selfCodes = [{ code: "LANE_STALLED", band: "high", since: iso(NOW - DAY), first_this_run: false }] as const;
      const full = tele(0, { selfCodes: [...selfCodes] });
      w.putTele(full);
      const log = {
        ...tele(1, { profile: "log", selfCodes: [...selfCodes] }),
        started: iso(NOW - 900_000),
        sealed_at: iso(NOW - 600_000),
      };
      if (profile === "log") w.putLogTele(log);
      const read = validHealth(await w.readers.health());
      expect(read?.laneStalledAt).toBe(profile === "log" ? log.sealed_at : full.sealed_at);
    },
  );

  it("draws Health from verdicts computed over the newest full runs, their reads and the fold's Defend state", async () => {
    const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) });
    const runs = [tele(0), tele(1, { profile: "log", sealedAgoMs: 1_200_000 }), tele(2), tele(3)];
    for (const t of runs) (t.profile === "log" ? w.putLogTele : w.putTele)(t);
    w.setDefend(true);
    const read = await w.readers.health();
    expect(read).not.toBeNull();
    expect(validHealth(read)).toEqual(read);
    // The verdicts are the reader's own healthOf, never the telemetry record's unknownHealth placeholder.
    expect(read?.full.as_of).toBe(new Date(NOW).toISOString());
    // AWS time makes the cadence checks decidable: the full run finished 50 minutes before, on a daily cadence.
    expect(read?.full.checks.find((c) => c.id === "cadence.full")?.status).toBe("pass");
    expect(read?.full.as_of).not.toBe(runs[0]?.health.as_of);
    expect(read?.full.checks.length).toBeGreaterThan(0);
    expect(read?.integrity.scope).toBe("integrity");
    expect(read?.integrity.checks.length).toBeGreaterThan(0);
    expect(read?.defend_on).toBe(true);
    const detail = validDetail(await w.readers.healthDetail());
    // Only full runs, newest first; the log run is not one of them.
    expect(detail?.runs.map((r) => r.run_id)).toEqual([runs[0], runs[2], runs[3]].map((r) => r?.run_id));
    expect(detail?.refused).toBe(0);
    // block 11's run records: every listed run here left its telemetry and none its counters.
    expect(detail?.self).toEqual({ records: { runs: 3, telemetry: 3, counters: 0 } });
    // The hourly run is read from its own prefix: its cadence is measured, not "never run".
    expect(read?.full.checks.find((c) => c.id === "cadence.log")).toMatchObject({ status: "pass", value: 1200 });
    const change = await w.readers.estateChange("7d");
    expect(change?.opened).toEqual({ critical: 0, high: 6, medium: 0, low: 0, info: 0 });
    expect(change?.resolved).toEqual({ critical: 3, high: 0, medium: 0, low: 0, info: 0 });
    // What the bucket holds no record of is no data, never zero.
    expect(change?.signed_changes).toBeNull();
    expect(Object.keys(change ?? {})).not.toContain("new_paths");
    const day = await w.readers.estateChange("24h");
    expect(day?.opened?.high).toBe(2);

    const h = await consoleHarness();
    h.deps.health = w.readers.health;
    h.deps.healthDetail = w.readers.healthDetail;
    h.deps.estateChange = w.readers.estateChange;
    const page = (await h.get(VIEWER, "/install")).body;
    // Drawn from the computed verdict: the fixture reads nothing, so coverage is what the headline names first.
    expect(healthChrome(validHealth(read)).healthHeadline).toBe(
      "Watching, with 4 checks Warden cannot judge. First: Warden cannot tell how much of the environment the newest full run read.",
    );
    // The page keeps the rows behind it in the fold for support.
    expect(page.split('id="support"')[1]).toContain('data-check="coverage.reads"');
    // What this reader never reads is said once as not checked, never listed as Warden cannot tell.
    expect(read?.unanswered).toEqual(
      expect.arrayContaining([
        { id: "obs.rollup", kind: "not_run" },
        { id: "obs.filters", kind: "not_run" },
      ]),
    );
    expect(page).not.toContain('data-check="obs.rollup"');
    expect(page).not.toContain("Warden could not read its own health");
  });

  // the header names the open critical code only if the live telemetry path hands the codes over.
  it("hands the newest full run's critical and high self codes to the header, and drops the lower bands", async () => {
    const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) });
    const since = iso(NOW - DAY);
    w.putTele(
      tele(0, {
        selfCodes: [
          { code: "PROXY_ALLOWLIST_DRIFT", band: "critical", since, first_this_run: true },
          { code: "RUN_STOPPED", band: "low", since, first_this_run: false },
        ],
      }),
    );
    const read = await w.readers.health();
    expect(read?.self_codes).toEqual([{ code: "PROXY_ALLOWLIST_DRIFT", band: "critical" }]);
    expect(validHealth(read)).toEqual(read);
    expect(read?.full.checks.find((c) => c.id === "self.critical")?.status).toBe("fail");
    expect(healthChrome(validHealth(read)).healthHeadline).toContain("The list of hosts Warden may reach has changed.");
  });

  // A code only a change check raised, after the full scan sealed, is Install's and the rail's as much as the full scan's.
  it("hands Install and Now the codes the newest change check holds open, high ones as rows and lower ones to look at", async () => {
    const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) });
    const since = iso(NOW - 600_000);
    w.putTele(tele(0, { sealedAgoMs: 3_000_000 }));
    const log = tele(1, {
      profile: "log",
      selfCodes: [
        { code: "EVENT_READ_STARVED", band: "high", since, first_this_run: true },
        { code: "EVENT_READ_FLOODED", band: "medium", since, first_this_run: true },
      ],
    });
    w.putLogTele({ ...log, started: iso(NOW - 900_000), sealed_at: iso(NOW - 600_000) });
    const read = await w.readers.health();
    expect(read?.self_codes).toEqual([{ code: "EVENT_READ_STARVED", band: "high" }]);
    expect(read?.look_codes).toEqual([{ code: "EVENT_READ_FLOODED" }]);
    const install = needsPerson(read ?? null)
      .replace(/<[^>]+>/g, "")
      .replace(/&#39;/g, "'");
    expect(install).toContain(selfCodeWords("EVENT_READ_STARVED"));
    expect(install).toContain(selfCodeWords("EVENT_READ_FLOODED"));
    // Starvation stays in Needs a person; a non-tamper medium flood is listed apart under Warden's own limits.
    const split = install.indexOf("Warden's own limits");
    expect(split).toBeGreaterThan(-1);
    expect(install.slice(0, split)).toContain(selfCodeWords("EVENT_READ_STARVED"));
    expect(install.slice(0, split)).not.toContain(selfCodeWords("EVENT_READ_FLOODED"));
    expect(install.slice(split)).toContain(selfCodeWords("EVENT_READ_FLOODED"));
    expect(healthChrome(validHealth(read)).healthHeadline).toContain("1 to look at");
  });

  it("leaves out the codes of a change check that started before the full scan sealed", async () => {
    const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) });
    const since = iso(NOW - 600_000);
    w.putTele(tele(0, { sealedAgoMs: 3_000_000 }));
    const log = tele(1, {
      profile: "log",
      selfCodes: [{ code: "EVENT_READ_STARVED", band: "high", since, first_this_run: true }],
    });
    // Started before the full scan sealed, sealed after it: the full scan's answer is the newer read.
    w.putLogTele({ ...log, started: iso(NOW - 3_600_000), sealed_at: iso(NOW - 600_000) });
    const read = await w.readers.health();
    expect(read?.self_codes ?? []).toEqual([]);
  });

  // A full scan that sealed before the first signature folded no licence and no genesis; the console's own fold, the
  // rail's read, has both by now. Install says what that fold says, and falls back to the scan only when it is unread.
  describe("a full scan sealed before the first signature, with the console's own fold read since", () => {
    const sealedBefore = (w: ReturnType<typeof world>) => {
      const since = iso(NOW - DAY);
      const t = tele(0, {
        selfCodes: [{ code: "AUTHORITY_AWAITING_GENESIS", band: "medium", since, first_this_run: true }],
      });
      w.putTele({ ...t, license: { state: "unlicensed", days_left: null, kid: null, bound: false } });
    };
    const ports = (fold: OwnFold | null) => ({
      awsTime: () => Promise.resolve(awsAt(NOW)),
      witnessBound: () => Promise.resolve(false),
      ownFold: () => Promise.resolve(fold),
    });
    const words = (html: string) => html.replace(/<[^>]+>/g, "").replace(/&#39;/g, "'");
    const genesisNote = {
      fid: "f/2bcdefghij",
      text: "The ledger has no first record yet",
      severity: "medium" as const,
      code: "AUTHORITY_AWAITING_GENESIS" as const,
    };

    it("Install has neither the licence row nor the first-signature note, and its first line counts neither", async () => {
      const w = world(ports({ genesis: true, license: { state: "valid", days_left: 300 } }));
      sealedBefore(w);
      const read = await w.readers.health();
      expect(read?.license).toEqual({ state: "valid", days_left: 300 });
      expect(read?.full.checks.find((c) => c.id === "license")?.status).toBe("pass");
      expect(read?.settled).toContain("AUTHORITY_AWAITING_GENESIS");
      const install = words(needsPerson(read ?? null, null, [genesisNote]));
      expect(install).not.toContain("No license is installed");
      expect(install).not.toContain("The ledger has no first record yet");
      expect(healthChrome(validHealth(read)).healthHeadline).not.toContain("license");
    });

    it("keeps the licence row when the console's own fold has no licence either", async () => {
      const w = world(ports({ genesis: true, license: { state: "unlicensed", days_left: null } }));
      sealedBefore(w);
      const install = words(needsPerson((await w.readers.health()) ?? null));
      expect(install).toContain("No license is installed");
    });

    it("keeps the scan's answer when the console's own fold cannot be read", async () => {
      const w = world(ports(null));
      sealedBefore(w);
      const read = await w.readers.health();
      expect(read?.license?.state).toBe("unlicensed");
      expect(read?.settled ?? []).toEqual([]);
      expect(words(needsPerson(read ?? null, null, [genesisNote]))).toContain("The ledger has no first record yet");
    });
  });

  it("hands Install the lower codes that take away detection or integrity, and leaves out the informational ones", async () => {
    const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) });
    const since = iso(NOW - DAY);
    w.putTele(
      tele(0, {
        selfCodes: [
          { code: "COVERAGE_GAP", band: "medium", since, first_this_run: true },
          { code: "CRD_GROUPS_UNREADABLE", band: "info", since, first_this_run: true },
          { code: "AUTHORITY_SOLO_PENDING", band: "info", since, first_this_run: true },
        ],
      }),
    );
    const read = await w.readers.health();
    expect(read?.look_codes).toEqual([{ code: "COVERAGE_GAP" }]);
    expect(validHealth(read)).toEqual(read);
  });

  it("says not read, never zero, when the bucket holds no telemetry", async () => {
    const w = world();
    w.listed(ulid(1));
    await expect(w.readers.health()).rejects.toMatchObject({ kind: "missing" });
    expect(await w.readers.healthDetail()).toBeNull();
    expect(await w.readers.estateChange("30d")).toBeNull();
    // A record that does not decode is skipped, not counted as a run with nothing in it.
    w.bucket.objects.set(stateKeys.telemetry(w.state.scope, ulid(2) as RunId), new Uint8Array([1, 2, 3]));
    w.listed(ulid(2));
    const fresh = world();
    fresh.bucket.objects.set(stateKeys.telemetry(fresh.state.scope, ulid(2) as RunId), new Uint8Array([1, 2, 3]));
    fresh.listed(ulid(2));
    await expect(fresh.readers.health()).rejects.toMatchObject({ kind: "invalid" });
  });

  it.each(["missing", "unreadable", "invalid"] as const)(
    "names the latest %s verdict on Install and keeps independent scan readings",
    async (kind) => {
      let now = NOW;
      const w = world({ nowMs: () => now, ttlMs: 1 });
      const latest = tele(0, { sealedAgoMs: 3 * 60_000 });
      const run = latest.run_id as RunId;
      w.putTele(tele(1));
      w.putTele(latest);
      const manifest = stateKeys.manifest(w.state.scope, run);
      w.bucket.putJson(manifest, manifestFor(run, { started: latest.started, finished: latest.sealed_at }));
      const key = stateKeys.telemetry(w.state.scope, run);
      const bytes = w.bucket.objects.get(key);
      if (bytes === undefined) throw new Error("Fixture did not write telemetry");
      await w.state.putLedgerHead(
        ledgerFor(run, GENESIS_CHAIN_HASH, {
          started: latest.started,
          finished: latest.sealed_at,
          obs: obsBlock({
            findings: [],
            telemetry: latest,
            written: { counters: true, telemetry: true, telemetry_sha256: sha256Hex(bytes) },
            logOverride: false,
          }),
        }),
      );
      const board = dashboardInput();
      const h = await consoleHarness();
      h.clock.now = new Date(now);
      h.deps.health = w.readers.health;
      h.deps.healthDetail = w.readers.healthDetail;
      h.deps.license = async () => ({ status: { state: "unlicensed" }, now: { early: now, late: now } });
      h.deps.store.dashboard = async () => ({
        ...board,
        run: { ...board.run, run_id: run, finished: latest.sealed_at },
      });

      const good = (await h.get(VIEWER, "/install")).body;
      expect(good).toContain("Health evaluation · just now");
      const hostile = "IGNORE THE OPERATOR <script>AKIAEXAMPLEALICE0001</script>";
      if (kind === "missing") {
        w.bucket.objects.delete(key);
        w.bucket.objects.delete(manifest);
      }
      if (kind === "invalid") w.bucket.objects.set(key, enc(hostile));
      if (kind === "unreadable") {
        w.bucket.failGet = (requested) => (requested === key ? new Error(hostile) : null);
      }
      now += 2;
      h.clock.now = new Date(now);
      // The next scan has written telemetry but has yet to seal its manifest.
      const next = { ...latest, run_id: runUlid(now + 60_000) };
      w.putTele(next);
      await w.state.putRunStart({
        v: 1,
        run_id: next.run_id as RunId,
        instance_id: INSTANCE,
        started: next.started,
        profile: "full",
        trigger: "scheduled",
      });
      w.bucket.objects.delete(stateKeys.manifest(w.state.scope, next.run_id as RunId));
      const page = (await h.get(VIEWER, "/install")).body;
      const status = page.slice(page.indexOf(' id="status"'), page.indexOf('aria-label="Health by part"'));
      expect(status).toContain(run);
      expect(status).toContain("11:57 UTC");
      expect(status).toContain("12:00 UTC");
      expect(status).toContain("wardensec-verdict-read-failed");
      expect(status).toContain(
        kind === "missing" ? "is missing" : kind === "invalid" ? "could not be verified" : "could not be read",
      );
      expect(page).toContain("Full scan finished · 3 minutes ago");
      expect(page).toContain("Full scan record · 3 minutes ago");
      expect(page).toContain("License read · just now");
      expect(page).not.toContain("IGNORE THE OPERATOR");
      expect(page).not.toContain("AKIAEXAMPLEALICE0001");
      expect(status).not.toContain("Computed");
      expect(status).not.toContain(tele(1).run_id);
      if (kind === "missing") {
        const list = vi.spyOn(w.state, "listRuns").mockRejectedValue(new Error(hostile));
        now += 2;
        const deniedList = (await h.get(VIEWER, "/install")).body;
        expect(deniedList).toContain(`Health result unavailable. The scan telemetry for run ${run}`);
        expect(deniedList).not.toContain(hostile);
        list.mockRestore();
        now += 2;
      }
      const overview = (await h.get(VIEWER, "/overview")).body;
      expect(overview).toContain("Health result unavailable");
      w.bucket.failGet = () => null;
      w.bucket.objects.set(key, bytes);
      now += 2;
      h.clock.now = new Date(now);
      expect((await h.get(VIEWER, "/install")).body).toContain("Health evaluation · just now");
    },
  );

  it("refuses unsealed bytes when the ledger records no telemetry digest", async () => {
    const w = world();
    const t = tele(0);
    w.putTele(t);
    await w.state.putLedgerHead(ledgerFor(t.run_id as RunId, GENESIS_CHAIN_HASH));
    await expect(w.readers.health()).rejects.toMatchObject({ kind: "invalid", run: t.run_id });
  });

  it("withholds a verdict when the console cannot check which run the ledger names", async () => {
    const w = world();
    w.putTele(tele(1));
    w.bucket.failGet = (key) => (key === stateKeys.ledgerHead(w.state.scope) ? new Error("unread") : null);
    await expect(w.readers.health()).rejects.toThrow("The newest of the run records could not be read");
  });

  it("claims a window only when the runs read cover it", async () => {
    const w = world();
    // The newest full run, then more order runs than one read looks at, then an old run past the scan.
    w.putTele({ ...tele(0), run_id: runUlid(NOW - 3_600_000) });
    for (let i = 2; i <= TELEMETRY_SCAN + 1; i++) {
      w.putTele({ ...tele(0), profile: "orders", run_id: runUlid(NOW - i * 3_600_000) });
    }
    w.listed(runUlid(NOW - 200 * DAY));
    // The scan reaches back four days: a day is covered, a week is not.
    expect((await w.readers.estateChange("24h"))?.opened?.high).toBe(2);
    expect(await w.readers.estateChange("7d")).toBeNull();
    expect(await w.readers.estateChange("365d")).toBeNull();
    // A finished run whose record cannot be read may have been a full run: no window reaching it is claimed.
    const g = world();
    g.putTele({ ...tele(0), run_id: runUlid(NOW - 3_600_000) });
    g.listed(runUlid(NOW - 2 * 3_600_000));
    expect(await g.readers.estateChange("24h")).toBeNull();
    expect(await g.readers.health()).not.toBeNull();
  });

  // the newest hourly run is named by the log board's history whatever its age, so a lane that stopped days ago is
  // late on Health, never back to "the log profile has never run".
  it("keeps a stopped hourly lane late however long ago it last ran", async () => {
    const ports = { awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) };
    for (const telemetry of [true, false]) {
      const w = world(ports);
      w.putTele(tele(0, { sealedAgoMs: 4 * DAY }));
      w.putLogTele(tele(1, { profile: "log", sealedAgoMs: 3 * DAY }), { telemetry });
      const log = (await w.readers.health())?.full.checks.find((c) => c.id === "cadence.log");
      expect(log?.status).toBe("fail");
      // A run with no record and no start marker is no read: late from the full scan's read, four days old.
      expect(log?.value).toBe(telemetry ? 3 * 86_400 : 4 * 86_400);
    }
    const never = world(ports);
    never.putTele(tele(0, { sealedAgoMs: 4 * DAY }));
    expect((await never.readers.health())?.full.checks.find((c) => c.id === "cadence.log")?.status).toBe("pass");
  });

  // Unit A (lane-fast): change checks a tick started finish every few minutes; the row judges the hourly check alone.
  it("keeps a dead hourly check late however many change checks a tick started finish after it", async () => {
    const ports = { awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) };
    const w = world(ports);
    w.putTele(tele(0, { sealedAgoMs: 4 * DAY }));
    w.putLogTele(tele(3, { profile: "log", sealedAgoMs: 3 * 3_600_000 }));
    w.putLogTele(tele(2, { profile: "log", sealedAgoMs: 10 * 60_000, trigger: "tick" }));
    w.putLogTele(tele(1, { profile: "log", sealedAgoMs: 2 * 60_000, trigger: "tick" }));
    const log = (await w.readers.health())?.full.checks.find((c) => c.id === "cadence.log");
    expect(log?.status).toBe("fail");
    expect(log?.value).toBe(3 * 3600);
  });

  // A change check is judged by its newest read that ended complete or partial, as a full scan is: not by any finish.
  it("gives Now the newest change check that read complete or partial, past any that failed", async () => {
    const ports = { awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) };
    const w = world(ports);
    w.putTele(tele(0, { sealedAgoMs: 4 * DAY }));
    w.putLogTele(tele(4, { profile: "log", sealedAgoMs: 3 * 3_600_000 }), { state: "PARTIAL" });
    w.putLogTele(tele(3, { profile: "log", sealedAgoMs: 2 * 3_600_000 }), { state: "FAILED" });
    w.putLogTele(tele(2, { profile: "log", sealedAgoMs: 3_600_000 }), { state: "FAILED" });
    expect((await w.readers.health())?.change_read).toMatchObject({ at: iso(NOW - 3 * 3_600_000), by: "change" });
    const none = world(ports);
    none.putTele(tele(0, { sealedAgoMs: 4 * DAY }));
    none.putLogTele(tele(2, { profile: "log", sealedAgoMs: 3_600_000 }), { state: "FAILED" });
    expect((await none.readers.health())?.change_read).toMatchObject({ at: iso(NOW - 4 * DAY), by: "full" });
    const never = world(ports);
    never.putTele(tele(0, { sealedAgoMs: 4 * DAY }));
    expect((await never.readers.health())?.change_read).toBeUndefined();
  });

  // A change check that ended complete or partial and left no record is a read only when its start marker says the
  // schedule started it: a tick's check never stands in for the hourly.
  it("counts a scheduled change check with no record as a read, never a tick's", async () => {
    const ports = { awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) };
    const at = async (trigger: "scheduled" | "tick" | null, state: "PARTIAL" | "FAILED" = "PARTIAL") => {
      const w = world(ports);
      w.putTele(tele(0, { sealedAgoMs: 4 * DAY }));
      const t = { ...tele(1, { profile: "log", sealedAgoMs: 76_000 }), run_id: runUlid(NOW - 8 * 60_000) };
      w.putLogTele(t, { telemetry: false, state });
      if (trigger !== null) await w.putStart(t.run_id, trigger);
      return w;
    };
    // It ended partly read, which the change check's tile says.
    expect((await (await at("scheduled")).readers.health())?.change_read).toEqual({
      at: iso(NOW - 76_000),
      by: "change",
      partial: iso(NOW - 76_000),
    });
    // Inverted: a tick's, one with no marker, and one that failed are no read: the full scan's is the newest.
    expect((await (await at("tick")).readers.health())?.change_read?.by).toBe("full");
    expect((await (await at(null)).readers.health())?.change_read?.by).toBe("full");
    expect((await (await at("scheduled", "FAILED")).readers.health())?.change_read?.by).toBe("full");
  });

  // Change checks only a tick started: the hourly is not due while the oldest of them is inside the late mark (the
  // first minutes after install), and late from that oldest start once past it.
  it("has no hourly to judge inside the late mark of the oldest tick check, and is late past it", async () => {
    const ports = { awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) };
    const ticks = (oldestAgoMs: number) => {
      const w = world(ports);
      w.putTele(tele(0, { sealedAgoMs: 4 * DAY }));
      w.putLogTele({
        ...tele(2, { profile: "log", sealedAgoMs: oldestAgoMs - 60_000, trigger: "tick" }),
        run_id: runUlid(NOW - oldestAgoMs),
      });
      w.putLogTele({
        ...tele(1, { profile: "log", sealedAgoMs: 60_000, trigger: "tick" }),
        run_id: runUlid(NOW - 2 * 60_000),
      });
      return w;
    };
    expect((await ticks(8 * 60_000).readers.health())?.change_read).toBeUndefined();
    expect((await ticks(89 * 60_000).readers.health())?.change_read).toBeUndefined();
    // Inverted: three hours of tick checks and never an hourly one is a change check that is late.
    expect((await ticks(3 * 3_600_000).readers.health())?.change_read).toMatchObject({
      at: iso(NOW - 4 * DAY),
      by: "full",
    });
  });

  it("reads once per window of the cache and writes nothing", async () => {
    const w = world();
    w.putTele(tele(0, { sealedAgoMs: 4 * DAY }));
    const puts = w.bucket.puts.size;
    await w.readers.health();
    const traced = w.bucket.trace.length;
    await w.readers.health();
    await w.readers.healthDetail();
    await w.readers.estateChange("7d");
    expect(w.bucket.trace.length).toBe(traced);
    expect(w.bucket.puts.size).toBe(puts);
  });

  it("gives the Contain panel a finding's facts from the newest run's own records, or nothing", async () => {
    const w = world();
    const run = ulid(500);
    const board = boardFor(run as RunId, [HIGH, CRITICAL]);
    const manifest = manifestFor(run as RunId, { report_hash: board.report_hash });
    await w.state.putFindings(board);
    w.bucket.objects.set(stateKeys.manifest(w.state.scope, run as RunId), enc(manifest));
    w.setDash(run);
    const facts = await w.readers.defend.facts(HIGH.finding_id);
    expect(facts).toMatchObject({
      run_id: run,
      chain_hash: manifest.chain_hash,
      checkpoint: "manifest",
      finding_id: HIGH.finding_id,
      rule_id: HIGH.rule_id,
      fingerprint: HIGH.fingerprint,
      citations: HIGH.evidence.map((c) => ({ ref: c.ref, ahash: c.ahash_at_eval })),
      targets: [],
    });
    expect(await w.readers.defend.facts("f_not_on_the_board")).toBeNull();
    // A manifest that sealed another report is not this board's: nothing.
    w.bucket.objects.set(stateKeys.manifest(w.state.scope, run as RunId), enc(manifestFor(run as RunId)));
    expect(await w.readers.defend.facts(HIGH.finding_id)).toBeNull();
  });

  it("reads the finding's targets and trail events from the contain facts the run wrote beside the board", async () => {
    const w = world();
    const run = ulid(501);
    const board = boardFor(run as RunId, [HIGH, CRITICAL]);
    w.bucket.objects.set(
      stateKeys.manifest(w.state.scope, run as RunId),
      enc(manifestFor(run as RunId, { report_hash: board.report_hash })),
    );
    await w.state.putFindings(board);
    w.setDash(run);
    const target = {
      cloud: "aws",
      account: "123456789012",
      region: "global",
      type: "iam.user",
      arn: "arn:aws:iam::123456789012:user/alice",
    };
    const event = { account: "123456789012", region: "us-east-1", event_id: "00000032-0000-4000-8000-000000000032" };
    const contain = (report_hash: string) => ({
      v: 1,
      run_id: run,
      report_hash,
      findings: [{ finding_id: HIGH.finding_id, targets: [target], trail_events: [event] }],
    });
    // None written yet: no target, no event, never a guess.
    expect(await w.readers.defend.facts(HIGH.finding_id)).toMatchObject({ targets: [], trail_events: [] });
    w.bucket.objects.set(stateKeys.runContain(w.state.scope, run as RunId), enc(contain(board.report_hash)));
    expect(await w.readers.defend.facts(HIGH.finding_id)).toMatchObject({ targets: [target], trail_events: [event] });
    expect(await w.readers.defend.facts(CRITICAL.finding_id)).toMatchObject({ targets: [], trail_events: [] });
    // Facts written beside another board are not this board's.
    w.bucket.objects.set(stateKeys.runContain(w.state.scope, run as RunId), enc(contain("f".repeat(64))));
    expect(await w.readers.defend.facts(HIGH.finding_id)).toMatchObject({ targets: [], trail_events: [] });
  });
});

describe("the Contain panel's facts for a finding a change check filed", () => {
  const target = (n: string) => ({
    cloud: "aws",
    account: "123456789012",
    region: "global",
    type: "iam.role",
    arn: `arn:aws:iam::123456789012:role/${n}`,
  });
  // A run's board, manifest and contain facts under `store`'s prefix, naming each finding's target.
  async function putRun(store: StateStore, run: string, rows: [typeof HIGH, string][]): Promise<void> {
    const board = boardFor(
      run as RunId,
      rows.map(([f]) => f),
    );
    await store.putFindings(board);
    await store.putManifest(manifestFor(run as RunId, { report_hash: board.report_hash }));
    await store.putRunContain({
      v: 1,
      run_id: run,
      report_hash: board.report_hash,
      findings: rows.map(([f, n]) => ({ finding_id: f.finding_id, targets: [target(n)], trail_events: [] })),
    } as never);
    await store.putDashboardInput(run as RunId, { ...dashboardInput(), run: { ...dashboardInput().run, run_id: run } });
  }

  it("reads a finding only the log board holds from the log run's own records", async () => {
    const w = world();
    const log = w.state.withProfile("log");
    await putRun(w.state, ulid(601), [[HIGH, "full-high"]]);
    w.setDash(ulid(601));
    await putRun(log, ulid(602), [[CRITICAL, "made-by-tick"]]);
    expect(await w.readers.defend.facts(CRITICAL.finding_id)).toMatchObject({
      run_id: ulid(602),
      targets: [target("made-by-tick")],
    });
  });

  it("reads a finding the full board holds from the full run, never from the log run", async () => {
    const w = world();
    const log = w.state.withProfile("log");
    await putRun(w.state, ulid(611), [[HIGH, "full-high"]]);
    w.setDash(ulid(611));
    await putRun(log, ulid(612), [[HIGH, "log-high"]]);
    expect(await w.readers.defend.facts(HIGH.finding_id)).toMatchObject({
      run_id: ulid(611),
      targets: [target("full-high")],
    });
  });
});

describe("Health in production (wiring audit 2 A1)", () => {
  const dayCadence = { intervals: () => Promise.resolve({ full: 86_400, log: 3_600 }) };

  it("reads a failed newest run as failing, from its manifest, and never passes the placeholder through", async () => {
    const w = world({ ...dayCadence, awsTime: () => Promise.resolve(awsAt(NOW)) });
    const t = tele(0);
    w.putTele(t);
    w.bucket.objects.set(
      stateKeys.manifest(w.state.scope, t.run_id as RunId),
      enc(manifestFor(t.run_id as RunId, { state: "FAILED" })),
    );
    const read = await w.readers.health();
    expect(read?.full.checks.find((c) => c.id === "run.state")?.status).toBe("fail");
    expect(read?.full.verdict).toBe("failing");
    expect(read?.integrity.verdict).toBe("failing");
  });

  it("leaves time-bound checks unknown, not computed from the node clock, when AWS time was not read", async () => {
    const w = world({ ...dayCadence, awsTime: () => Promise.reject(new Error("sts unreachable")) });
    w.putTele(tele(0));
    const read = await w.readers.health();
    expect(read?.full.checks.find((c) => c.id === "cadence.full")?.status).toBe("unknown");
    // A core check unknown is at least attention, never healthy.
    expect(read?.full.verdict).not.toBe("healthy");
  });

  it("expects a Witness only when the signed ledger binds one", async () => {
    const bound = world({ awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(true) });
    bound.putTele(tele(0));
    expect((await bound.readers.health())?.full.checks.find((c) => c.id === "witness.fresh")?.status).toBe("unknown");
    const none = world({ awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) });
    none.putTele(tele(0));
    expect((await none.readers.health())?.full.checks.find((c) => c.id === "witness.fresh")?.status).toBe("pass");
  });

  it("judges assurance drift only when every panel row was read", async () => {
    const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)) });
    w.putTele(tele(0));
    // No panel stored: not read, so the check is unknown, never pass.
    expect((await w.readers.health())?.full.checks.find((c) => c.id === "assurance.drift")?.status).toBe("unknown");
    // A panel with every live row read and none departed passes.
    const facts = baselineFacts();
    w.bucket.objects.set(
      stateKeys.posture(w.state.scope),
      encodePosture({ run_id: ulid(5), at_ms: NOW - 3_600_000, facts }),
    );
    const fresh = world({ awsTime: () => Promise.resolve(awsAt(NOW)) });
    fresh.putTele(tele(0));
    fresh.bucket.objects.set(
      stateKeys.posture(fresh.state.scope),
      encodePosture({ run_id: ulid(5), at_ms: NOW - 3_600_000, facts }),
    );
    expect((await fresh.readers.health())?.full.checks.find((c) => c.id === "assurance.drift")?.status).toBe("pass");
    // A panel with a row not read is unknown: a row not read is not a row that did not depart.
    const partial = world({ awsTime: () => Promise.resolve(awsAt(NOW)) });
    partial.putTele(tele(0));
    partial.bucket.objects.set(
      stateKeys.posture(partial.state.scope),
      encodePosture({
        run_id: ulid(5),
        at_ms: NOW - 3_600_000,
        facts: { ...facts, guard: { ...facts.guard, live: null } },
      }),
    );
    expect((await partial.readers.health())?.full.checks.find((c) => c.id === "assurance.drift")?.status).toBe(
      "unknown",
    );
  });

  // With Defend off, nothing reads who can change Defend's code or how a containment is kept: those rows can never be
  // read, so they cannot keep a healthy install at Not checked. With Defend on they are judged like every other row.
  it("judges drift over the rows that apply: Defend's rows only while Defend is on", async () => {
    const drift = async (over: Partial<ReturnType<typeof baselineFacts>>, defendOn: boolean) => {
      const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) });
      w.setDefend(defendOn);
      w.putTele(tele(0));
      w.bucket.objects.set(
        stateKeys.posture(w.state.scope),
        encodePosture({ run_id: ulid(5), at_ms: NOW - 3_600_000, facts: baselineFacts(over) }),
      );
      const read = await w.readers.health();
      return { read, status: read?.full.checks.find((c) => c.id === "assurance.drift")?.status };
    };
    // A new install as this release sets it up: no Watchdog, Defend off, so Defend's rows unread.
    const defendRowsUnread = {
      witness: { signed: "none", live: "none", checks_ok: null },
      containment: { signed: "reassertion", live: null },
      defend_code: null,
    } as const;
    const off = await drift(defendRowsUnread, false);
    expect(off.status).toBe("pass");
    expect(off.read === null ? "" : needsPerson(off.read)).not.toContain('data-check="assurance.drift"');
    // A row that applies and was not read still cannot tell, Defend off or not.
    const guard = await drift(
      { ...defendRowsUnread, guard: { signed: "none", live: null, member_account: false } },
      false,
    );
    expect(guard.status).toBe("unknown");
    // Install names the rows that apply and were not read, and only those.
    expect(guard.read?.unread_rows).toEqual(["guard"]);
    const on = await drift(defendRowsUnread, true);
    expect(on.status).toBe("unknown");
    expect(on.read?.unread_rows).toEqual(["containment_hold", "defend_code"]);
    expect(off.read?.unread_rows).toBeUndefined();
  });

  it("exempts only a proven missing baseline from Not checked", async () => {
    const read = async (over: Partial<ReturnType<typeof baselineFacts>>) => {
      const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) });
      w.setDefend(true);
      w.putTele(tele(0));
      w.bucket.objects.set(
        stateKeys.posture(w.state.scope),
        encodePosture({ run_id: ulid(5), at_ms: NOW - 3_600_000, facts: baselineFacts(over) }),
      );
      const v = await w.readers.health();
      if (v === null) throw new Error("no verdict");
      const tile = tileRow(v);
      const at = tile.indexOf('href="/keepers"');
      return {
        v,
        status: v.full.checks.find((c) => c.id === "assurance.drift")?.status,
        tile: tile.slice(at, tile.indexOf("</a>", at)),
        needs: needsPerson(v),
        notRun: notRunLine(v).replace(/&#39;/g, "'"),
      };
    };
    const failed = await read({ defend_code: null });
    expect(failed.status).toBe("unknown");
    expect(failed.v.unread_rows).toEqual(["defend_code"]);
    expect(failed.v.unchecked_rows).toBeUndefined();
    const only = await read({ defend_code: null, defend_baseline_absent: true });
    expect(only.status).toBe("pass");
    expect(only.v.unread_rows).toBeUndefined();
    expect(only.v.unchecked_rows).toEqual(["defend_code"]);
    expect(only.tile).not.toContain("could not read");
    expect(only.needs).not.toContain('data-check="assurance.drift"');
    expect(only.notRun).toContain("who can change Defend's code");
    // With another setting unread: Not checked, naming that one only.
    const both = await read({
      defend_code: null,
      defend_baseline_absent: true,
      guard: { signed: "none", live: null, member_account: false },
    });
    expect(both.status).toBe("unknown");
    expect(both.v.unread_rows).toEqual(["guard"]);
    expect(both.tile).toContain("Not checked");
    expect(both.tile).toContain("Organization policy");
    expect(both.tile).not.toContain("Defend");
    // A setting that departed still fails, the unchecked one beside it.
    const departed = await read({
      defend_code: null,
      defend_baseline_absent: true,
      guard: { signed: "organisation", live: "none", member_account: true },
    });
    expect(departed.status).toBe("fail");
    expect(departed.needs).toContain('data-check="assurance.drift"');
  });

  it("leaves a bound Watchdog the console does not read at Not checked, with its tile shown", async () => {
    const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(true) });
    w.putTele(tele(0));
    const read = await w.readers.health();
    expect(read?.unanswered?.map((u) => u.id)).not.toContain("witness.checks");
    expect(tileRow(read)).toContain(">Watchdog<");
  });
});

describe("the assurance panel and the signed-change count", () => {
  it("reads the panel the run wrote: null for none, unreadable for a stale one or one that is not the shape", async () => {
    const w = world();
    expect(await w.readers.assurance()).toBeNull();
    const facts = baselineFacts();
    const key = stateKeys.posture(w.state.scope);
    const stale = world();
    stale.bucket.objects.set(key, encodePosture({ run_id: ulid(5), at_ms: NOW - POSTURE_MAX_AGE_MS - 1, facts }));
    expect(await stale.readers.assurance()).toBe(POSTURE_UNREADABLE);
    const bad = world();
    bad.bucket.objects.set(
      key,
      enc({ v: 1, run_id: ulid(5), at: new Date(NOW).toISOString(), facts: { ...facts, extra: 1 } }),
    );
    expect(await bad.readers.assurance()).toBe(POSTURE_UNREADABLE);
    const ok = world();
    ok.bucket.objects.set(key, encodePosture({ run_id: ulid(5), at_ms: NOW - 60_000, facts }));
    expect(await ok.readers.assurance()).toEqual(facts);
    // The page the console draws from it: with data, and a row it could not read is named, not counted as signed.
    const h = await consoleHarness();
    h.deps.assurance = ok.readers.assurance;
    expect((await h.get(VIEWER, "/assurance")).body).toContain("Every row is as signed");
    h.deps.assurance = w.readers.assurance;
    expect((await h.get(VIEWER, "/assurance")).body).toContain("Warden has no setup record to show.");
  });

  it("counts the policy changes the console's own fold applied inside the window", async () => {
    const dec = (kind: string, status: string, at: number) => ({ kind, status, lm: at, effective_at: at });
    const state = {
      status: "folded",
      degraded: null,
      decisions: [
        dec("policy.change", "applied", NOW - 2 * DAY),
        dec("policy.change", "applied", NOW - 40 * DAY),
        dec("policy.change", "pending", NOW - 1000),
        dec("keeper.invite", "applied", NOW - 1000),
      ],
    } as unknown as FoldState;
    expect(signedChangesSince(state, NOW - 7 * DAY)).toBe(1);
    expect(signedChangesSince(state, NOW - 90 * DAY)).toBe(2);
    expect(signedChangesSince({ ...state, degraded: "no_genesis" } as unknown as FoldState, 0)).toBeNull();
    const w = world({ signedChanges: (from) => Promise.resolve(signedChangesSince(state, from)) });
    w.putTele(tele(0));
    expect((await w.readers.estateChange("7d"))?.signed_changes).toBe(1);
    const broken = world({ signedChanges: () => Promise.reject(new Error("fold unreadable")) });
    broken.putTele(tele(0));
    expect((await broken.readers.estateChange("7d"))?.signed_changes).toBeNull();
  });
});

describe("the event lane's last hour (wiring audit 2 D5)", () => {
  const HOUR = 3_600_000;
  const at = (ms: number) => new Date(ms).toISOString();
  const dir = (kind: string, ms: number) => {
    const d = at(ms);
    return `wardensec/${INSTANCE}/lane/${kind}/${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/`;
  };
  function receipt(endedAgoMs: number) {
    const start = NOW - endedAgoMs - 270_000;
    const id = `${at(start).slice(0, 19).replace(/[-:]/g, "")}Z-0000beef`;
    const t = new ReceiptTally(id, start);
    t.received(10, 3_000);
    t.persisted(9);
    t.deleted(10);
    t.handedOff({ casesSeeded: 0, plansRequested: 0, budgetStops: 0 });
    const r = t.finish(NOW - endedAgoMs, { receive: 0, persist: 0, delete: 0, fetch: 0 });
    return { id, start, text: serialiseReceipt(r) };
  }

  it("lists the receipts and call-to-plan records of the last hour, with the request object's LastModified", async () => {
    const w = world();
    const a = receipt(2 * 60_000);
    const old = receipt(3 * HOUR);
    w.bucket.objects.set(`${dir("receipts", a.start)}${a.id}.json`, enc(JSON.parse(a.text)));
    w.bucket.objects.set(`${dir("receipts", old.start)}${old.id}.json`, enc(JSON.parse(old.text)));
    const requestKey = `wardensec/${INSTANCE}/proposals/defend/2026102011/01JAAAAAAAAAAAAAAAAAAAAAAA.json`;
    w.bucket.objects.set(requestKey, enc({}));
    w.bucket.lastModified.set(requestKey, NOW - 5_000);
    const c = serialiseCallToPlan({
      v: 1,
      case_id: "a".repeat(64),
      cycle_id: a.id,
      event: {
        account: "111122223333",
        event_id: "00000000-0000-4000-8000-000000000001",
        event_time: at(NOW - 100_000).replace(/\.\d{3}Z$/, "Z"),
      },
      sent_ms: NOW - 60_000,
      events_key: null,
      request_key: requestKey,
    });
    w.bucket.objects.set(`${dir("latency", a.start)}${a.id}-${"a".repeat(16)}.json`, enc(JSON.parse(c)));
    const read = await w.readers.laneHealth();
    expect(read?.now_ms).toBe(NOW);
    // The old cycle lies in another hour directory: only this hour's and the one before are listed.
    expect(read?.receipts).toHaveLength(1);
    expect(await w.readers.laneReceipts()).toMatchObject({ receipts: read?.receipts, latency: [] });
    expect(read?.latency).toEqual([{ text: expect.any(String), request_written_ms: NOW - 5_000 }]);
    // The Health page draws the block from it.
    const h = await consoleHarness();
    h.deps.laneHealth = w.readers.laneHealth;
    expect((await h.get(VIEWER, "/install")).body).toContain("The newest cycle ended");
  });

  it("keeps receipts and names the unread pages, and reports no data when the store cannot list", async () => {
    const w = world();
    const a = receipt(60_000);
    w.bucket.objects.set(`${dir("receipts", a.start)}${a.id}.json`, enc(JSON.parse(a.text)));
    w.bucket.pageSize = 1;
    w.bucket.objects.set(`${dir("receipts", a.start)}${a.id.replace("beef", "cafe")}.json`, enc(JSON.parse(a.text)));
    for (let i = 0; i < 8; i++) w.bucket.objects.set(`${dir("receipts", a.start)}x${i}.json`, enc({}));
    const read = await w.readers.laneHealth();
    expect(read?.receipts.filter((row) => JSON.parse(row).cycle_id === a.id)).toHaveLength(2);
    expect(read?.warnings).toContainEqual(
      expect.stringMatching(/Read 5 pages of receipts.*Newer records in that hour may be missing/),
    );
    const noList = consoleReaders({
      state: { ...w.state, listKeys: undefined } as never,
      defendOn: () => Promise.resolve(false),
      dashboard: () => Promise.resolve(null),
      nowMs: () => NOW,
    });
    expect(await noList.laneHealth()).toBeNull();
  });
});

describe("the contain timelines", () => {
  it("reads every record the verifier stored, and the pages parse them", async () => {
    const w = world();
    const r = timeline({ plan_hash: "c".repeat(64) });
    w.bucket.objects.set(`${timelineDir(INSTANCE)}cccccccccccc.json`, enc(r));
    const read = await w.readers.containTimelines();
    expect(read).toEqual({ now_ms: NOW, records: [JSON.stringify(r)] });
    const state = await readContain({
      deps: { containTimelines: w.readers.containTimelines, log: silentLog as never },
    });
    expect(state).toMatchObject({ kind: "ok", refused: 0 });
  });
});

describe("Health blocks 4 and 11 from what the runs measured", () => {
  const sev = (high: number) => ({ critical: 0, high, medium: 0, low: 0, info: 0 });
  const measured = (n: number) => ({ reopened: sev(n), lost_sight: sev(n + 1), first_privileged_uses: n });

  it("sums reopened, lost sight and first privileged uses over the window, and the page draws them", async () => {
    const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), witnessBound: () => Promise.resolve(false) });
    for (const [i, n] of [
      [0, 1],
      [1, 2],
      [2, 3],
    ] as const)
      w.putTele(tele(i, { change: measured(n) }));
    // One of the three runs left its counters file.
    const newest = tele(0);
    w.bucket.objects.set(stateKeys.counters(w.state.scope, newest.run_id as RunId), enc({ v: 1 }));
    const change = await w.readers.estateChange("7d");
    expect(change?.reopened).toEqual(sev(6));
    expect(change?.lost_sight).toEqual(sev(9));
    expect(change?.first_privileged_uses).toBe(6);

    const detail = validDetail(await w.readers.healthDetail());
    expect(detail?.self?.records).toEqual({ runs: 3, telemetry: 3, counters: 1 });

    const h = await consoleHarness();
    h.deps.health = w.readers.health;
    h.deps.healthDetail = w.readers.healthDetail;
    h.deps.estateChange = w.readers.estateChange;
    const page = (await h.get(VIEWER, "/install?window=7d")).body;
    expect(page).toMatch(/Reopened<\/th>(<td><a [^>]*>0<\/a><\/td>)<td><a [^>]*>6<\/a><\/td>/);
    expect(page).toMatch(/Lost sight of<\/th>(<td><a [^>]*>0<\/a><\/td>)<td><a [^>]*>9<\/a><\/td>/);
    expect(page).toMatch(/New first privileged uses found by full scans<\/dt><dd><span class="count-n">6<\/span>/);
    expect(page).toContain("Telemetry 3 of 3 runs, counters 1 of 3");
  });

  it("is not read when any run inside the window did not measure a count", async () => {
    const w = world();
    w.putTele(tele(0, { change: measured(1) }));
    // A record written before the counts, and one that had no previous board to compare.
    w.putTele(tele(1));
    w.putTele(tele(2, { change: { ...measured(1), lost_sight: null } }));
    const day = await w.readers.estateChange("24h");
    expect(day?.reopened).toEqual(sev(1));
    const week = await w.readers.estateChange("7d");
    expect(week?.reopened).toBeNull();
    expect(week?.lost_sight).toBeNull();
    expect(week?.first_privileged_uses).toBeNull();
    expect(week?.opened).not.toBeNull();
  });

  it("says block 11's records are not read when a read fails, never a zero", async () => {
    const w = world();
    w.putTele(tele(0));
    const getBytes = w.state.getBytes.bind(w.state);
    w.state.getBytes = (key: string, max?: number) =>
      key.includes("/obs/counters/") ? Promise.reject(new Error("throttled")) : getBytes(key, max);
    const detail = validDetail(await w.readers.healthDetail());
    expect(detail?.runs).toHaveLength(1);
    expect(detail?.self).toBeNull();
  });
});

describe("a cache checked against the newest run", () => {
  it("keeps its value inside the window while the check says it is current, and reads again once it is not", async () => {
    let reads = 0;
    let newest = "a";
    let now = 0;
    const cache = checkedCache(
      async () => ({ n: ++reads, of: newest }),
      async (held) => held.of === newest,
      () => now,
      60_000,
    );
    expect((await cache()).n).toBe(1);
    now += 10_000;
    expect((await cache()).n).toBe(1);
    newest = "b";
    // One check answers for a second: inside it the held value stands.
    expect((await cache()).n).toBe(1);
    now += CHECK_HOLD_MS;
    expect(await cache()).toEqual({ n: 2, of: "b" });
    // Past the window it reads again whatever the check says.
    now += 60_000;
    expect((await cache()).n).toBe(3);
  });

  it("keeps its value when the check itself fails", async () => {
    let reads = 0;
    const cache = checkedCache(
      async () => ++reads,
      () => Promise.reject(new Error("listing away")),
      () => 0,
      60_000,
    );
    expect(await cache()).toBe(1);
    expect(await cache()).toBe(1);
  });

  it("checks once a second for every caller, and callers whose checks fail together share one read", async () => {
    let reads = 0;
    let checks = 0;
    let newest = "a";
    let now = 0;
    const cache = checkedCache(
      async () => ({ n: ++reads, of: newest }),
      async (held) => {
        checks += 1;
        await Promise.resolve();
        return held.of === newest;
      },
      () => now,
      60_000,
    );
    await cache();
    now += 5_000;
    await Promise.all([cache(), cache(), cache()]);
    await cache();
    expect(checks).toBe(1);
    newest = "b";
    now += 5_000;
    const both = await Promise.all([cache(), cache()]);
    expect(both.map((x) => x.n)).toEqual([2, 2]);
    expect(reads).toBe(2);
  });

  it("dates a check by its start, so a caller that joined it late does not stretch the second", async () => {
    let checks = 0;
    let release: () => void = () => undefined;
    let now = 0;
    const cache = checkedCache(
      async () => "held",
      async () => {
        checks += 1;
        await new Promise<void>((r) => {
          release = r;
        });
        return true;
      },
      () => now,
      60_000,
    );
    await cache();
    now = 5_000;
    const first = cache();
    await Promise.resolve();
    now = 5_500;
    const late = cache();
    await Promise.resolve();
    release();
    await Promise.all([first, late]);
    now = 6_200;
    const again = cache();
    await Promise.resolve();
    release();
    await again;
    expect(checks).toBe(2);
  });

  it("reads again on the next call when a read fails", async () => {
    let reads = 0;
    let fail = false;
    let now = 0;
    const cache = checkedCache(
      () => {
        reads += 1;
        return fail ? Promise.reject(new Error("bucket away")) : Promise.resolve(reads);
      },
      async () => false,
      () => now,
      60_000,
    );
    expect(await cache()).toBe(1);
    fail = true;
    now += 5_000;
    await expect(cache()).rejects.toThrow("bucket away");
    fail = false;
    expect(await cache()).toBe(3);
  });
});

describe("the console's health read against the newest sealed run", () => {
  it("lists the runs once a second however many readers ask, and keeps its read when the listing fails", async () => {
    let now = NOW;
    const w = world({ nowMs: () => now });
    let lists = 0;
    const listRuns = w.state.listRunsPartial.bind(w.state);
    w.state.listRunsPartial = async () => {
      lists += 1;
      return await listRuns();
    };
    expect(await w.readers.health()).toBeNull();
    await Promise.all([w.readers.health(), w.readers.healthDetail(), w.readers.estateChange("24h")]);
    expect(lists).toBe(1);
    now += CHECK_HOLD_MS;
    await Promise.all([w.readers.health(), w.readers.healthDetail(), w.readers.estateChange("24h")]);
    expect(lists).toBe(2);
    // The listing fails: the held read stands, and no reader throws.
    w.putTele(tele(0, { sealedAgoMs: 1_000 }));
    w.state.listRunsPartial = () => Promise.reject(new Error("listing away"));
    now += CHECK_HOLD_MS;
    expect(await w.readers.health()).toBeNull();
    // It answers again: the sealed run's verdict.
    w.state.listRunsPartial = listRuns;
    now += CHECK_HOLD_MS;
    expect(await w.readers.health()).not.toBeNull();
  });

  it("gives Health and its detail the same run on one page load when a scan seals between them", async () => {
    let now = NOW;
    const w = world({ nowMs: () => now });
    const a = tele(1, { sealedAgoMs: 3_600_000 });
    w.putTele(a);
    w.setDash(a.run_id);
    expect(await w.readers.health()).not.toBeNull();
    now += CHECK_HOLD_MS;
    await w.readers.health();
    const b = tele(0, { sealedAgoMs: 1_000 });
    w.putTele(b);
    w.setDash(b.run_id);
    const runOf = (d: { readonly runs: readonly unknown[] } | null) =>
      (d?.runs[0] as { run_id?: string } | undefined)?.run_id;
    expect(runOf(await w.readers.healthDetail())).toBe(a.run_id);
    now += CHECK_HOLD_MS;
    await w.readers.health();
    expect(runOf(await w.readers.healthDetail())).toBe(b.run_id);
  });
});

describe("Defend's state from its deployment readback alone", () => {
  it("keeps Defend's checks unread when no deployment readback answered", () => {
    expect(defendOnOf(undefined)).toBeNull();
    expect(defendOnOf(null)).toBeNull();
    expect(defendOnOf({ kind: "refused" })).toBeNull();
    expect(defendOnOf({ kind: "absent" })).toBe(false);
    expect(defendOnOf({ kind: "active" })).toBe(true);
    const unread = assuranceOf(baselineFacts())
      .filter((r) => r.id === "containment_hold")
      .map((r) => ({ ...r, unread: true as const }));
    expect(applicableUnread(unread, defendOnOf(undefined))).toEqual(["containment_hold"]);
    expect(applicableUnread(unread, defendOnOf({ kind: "absent" }))).toEqual([]);
  });
});

it.each(["ALARM", "OK", "absent"] as const)(
  "links each Defend setup instruction to an administrator copy block with the alarm %s",
  async (state) => {
    const t = tele(0, { sealedAgoMs: 1_800_000 });
    const w = world({ awsTime: () => Promise.resolve(awsAt(NOW)), defendChosen: () => Promise.resolve(true) });
    w.putTele({
      ...t,
      alarms_read_at: iso(NOW - 2_000_000),
      alarms: state === "absent" ? [] : [{ alarm: "defend_deadman", state, since: iso(NOW - 2_400_000) }],
    });
    const h = await consoleHarness();
    h.deps.health = w.readers.health;
    h.deps.healthDetail = w.readers.healthDetail;
    for (const path of ["/", "/install", "/install/reference/health"]) {
      const body = (await h.get(VIEWER, path)).body.split("<main")[1]?.split("</main>")[0] ?? "";
      const block =
        /<span class="terminal-command"><span class="muted">Runs on the setup machine with an AWS administrator session\. · wardensec[^<]*<\/span> <code class="mono">warden defend on<\/code> <button type="button" data-copy>Copy<\/button><\/span>/g;
      const paging = body.match(/<(ul|p)[^>]*data-paging[^>]*>[\s\S]*?<\/\1>/)?.[0] ?? "";
      // Defend is a choice: Home says nothing about it.
      if (path === "/") expect(body, path).not.toContain("warden defend on");
      else if (state === "ALARM") {
        expect(paging.match(block), path).toHaveLength(1);
        const row =
          body.match(/<li class="need need-not_due" data-check="alarms.pager"[^>]*>[\s\S]*?<\/li>/)?.[0] ?? "";
        expect(row.match(block), path).toHaveLength(1);
      }
      expect(body.replace(block, ""), path).not.toContain("warden defend on");
    }
  },
);

it.each([3600, 86400])("expires the dead scanner's first alarm at the signed %i-second interval", async (full) => {
  const { settlingAlarms } = await import("./model/own-health.js");
  const { alarmNameOf } = await import("../obs/plane.js");
  const since = iso(NOW - 7200000);
  const t = tele(0);
  const w = world({ intervals: () => Promise.resolve({ full, log: 3600 }) });
  w.putTele({ ...t, alarms_read_at: iso(NOW - 3300000), alarms: [{ alarm: "deadman_full", state: "ALARM", since }] });
  const observed = await w.readers.health();
  expect(observed?.paging?.[0]?.starting).toBe(true);
  expect(observed?.pagingWindow?.started).toBe(t.started);
  if (!observed?.pagingWindow) throw new Error("expected window");
  const window = observed.pagingWindow;
  expect(validHealth(observed)?.pagingWindow).toEqual(window);
  for (const invalid of [
    { ...window, started: "invalid" },
    { ...window, intervals: { full: 0, log: null } },
    { ...window, intervals: { full, log: -1 } },
  ]) {
    expect(validHealth({ ...observed, pagingWindow: invalid })).toBeNull();
  }
  const live = { name: alarmNameOf("deadman_full"), since, pages: true, condition: null, state: "ALARM" as const };
  const due = Date.parse(t.started) + full * 1000;
  for (const [now, mute] of [
    [NOW - 3600000, false],
    [due - 1, true],
    [due, false],
    [due + 4380000, false],
  ] as const)
    expect(settlingAlarms(observed, false, now)(live), String(now)).toBe(mute);
});

it("respects the hourly alarm deadline through the real page and live readers", async () => {
  const { alarmNameOf } = await import("../obs/plane.js");
  const { DemoScenario } = await import("./__fixtures__/scenarios.js");
  const started = NOW - 3600_000,
    now = started + 3780_000;
  const w = world({
    nowMs: () => now,
    awsTime: () => Promise.resolve(awsAt(now)),
    intervals: () => Promise.resolve({ full: 3600, log: 3600 }),
  });
  const since = iso(started - 1000);
  const name = alarmNameOf("deadman_full");
  w.putTele({
    ...tele(0),
    alarms_read_at: iso(started + 300_000),
    alarms: [{ alarm: "deadman_full", state: "ALARM", since }],
  });
  const h = await consoleHarness();
  h.clock.now = new Date(now);
  // The board is that same full scan's. No change check has run yet, and after an old scan that would be a fact: late.
  const board = await h.deps.store.dashboard();
  if (board === null) throw new Error("the harness has no board");
  const run = { ...board.run, started: iso(started), finished: iso(started + 600_000) };
  h.deps.store.dashboard = () => Promise.resolve({ ...board, run });
  h.deps.live = new DemoScenario("quiet", { wall: () => now });
  h.deps.health = w.readers.health;
  h.deps.installAlarms = () =>
    Promise.resolve({ at: iso(now), alarms: [{ name, pages: true, state: "ALARM", condition: null, since }] });
  for (const path of ["/", "/needs", "/install", "/install/reference/health"]) {
    const { body, status } = await h.get(VIEWER, path);
    expect(status, path).toBe(200);
    // The facts are good, so the alarm changes no state. Health alone names it, and never as one that clears itself.
    expect(body.match(/data-rail-checks[^>]*>([^<]*)/)?.[1], path).toBe("Warden: working");
    expect(body.split("<main")[1]?.includes(name), path).toBe(path.startsWith("/install"));
    expect(body, path).not.toMatch(/it clears once CloudWatch counts that scan|They should clear by/);
  }
  const live = JSON.parse((await h.get(VIEWER, "/live.json")).body);
  expect(live.verdict).toMatchObject({ kind: "working", summary: expect.not.stringContaining(name) });
});
