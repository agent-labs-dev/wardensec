import { describe, expect, it, vi } from "vitest";
import { POLICY_KEY_TABLE } from "../authority/kernel/policykeys.js";
import type { LoadedConfig } from "../model/config.js";
import { ScanConfig, WardenConfig } from "../model/config.js";
import { gridPointAtOrBefore, intervalWords, nextGridPoint } from "../model/grid.js";
import { stateKeys } from "../model/manifest.js";
import { ulid } from "../model/ulid.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { evaluateGate, type GateDeps, MANUAL_POD_PREFIX, startMarker, writeStartMarker } from "./gate.js";
import {
  defaultSchedule,
  intervalCeilingSeconds,
  SCAN_INTERVAL_CEILING_S,
  type ScanSchedule,
  triggerGapOpen,
} from "./schedule.js";
import { CUSTOM_WAKE_PERIOD_MS, TICK_PERIOD_MS, TICK_WALL } from "./tick.js";

// The tick gate (src/run/gate.ts). The CronJob fires every couple of minutes and this module is what makes almost
// every one of those fires cost nothing: it answers "is a run due?" inside the pod that would have run it.

const ANCHOR_MIN = 6 * 60;
const DAY_S = 86400;
const HOUR_MS = 3600_000;

function loaded(over: Partial<ScanConfig> = {}): LoadedConfig {
  const config = WardenConfig.parse({
    instance_id: INSTANCE,
    state: { bucket: BUCKET },
    admission: { managers: ["system:serviceaccount:argocd:argocd-application-controller"] },
    scan: { ...ScanConfig.parse({}), ...over },
  });
  return { config, secrets: undefined, operators: undefined } as unknown as LoadedConfig;
}

// The schedule the fold sets: the release's defaults unless a test signs otherwise.
function sched(over: Partial<ScanSchedule> = {}): ScanSchedule {
  return { ...defaultSchedule("ledger"), ...over };
}

function deps(bucket: ReturnType<typeof fakeBucket>, at: string, over: Partial<GateDeps> = {}): GateDeps {
  const now = new Date(at);
  return {
    config: loaded(),
    schedule: sched(),
    store: new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog }),
    run_id: ulid(now.getTime(), new Uint8Array(10).fill(7)),
    now,
    log: silentLog,
    hostname: "wardensec-29200680-abcde",
    ...over,
  };
}

// A run that reached the gate at `at`, as the bucket records it: the start marker the gate writes, and optionally the
// manifest the run writes at step 10.
function ranAt(bucket: ReturnType<typeof fakeBucket>, at: string, opts: { manifest?: boolean } = {}): string {
  const runId = ulid(Date.parse(at), new Uint8Array(10).fill(3));
  bucket.putJson(stateKeys.runStart(INSTANCE, runId), { v: 1, run_id: runId });
  if (opts.manifest === true) bucket.putJson(stateKeys.manifest(INSTANCE, runId), { run_id: runId });
  return runId;
}

// A run as its gate records it: the start marker names the trigger.
function markedRanAt(bucket: ReturnType<typeof fakeBucket>, at: string, trigger: "tick" | "scheduled"): string {
  const runId = ulid(Date.parse(at), new Uint8Array(10).fill(trigger === "tick" ? 5 : 6));
  bucket.putJson(stateKeys.runStart(INSTANCE, runId), {
    v: 1,
    run_id: runId,
    instance_id: INSTANCE,
    started: new Date(at).toISOString(),
    trigger,
    profile: "log",
  });
  return runId;
}

describe("the grid a scheduled run fires on", () => {
  it("is anchored, so the time of day does not drift by each run's duration", () => {
    // Bit-identical to `0 6 * * *`, which is what it replaces.
    const noon = Date.parse("2026-09-12T12:00:00Z");
    expect(new Date(gridPointAtOrBefore(noon, ANCHOR_MIN, DAY_S)).toISOString()).toBe("2026-09-12T06:00:00.000Z");
    expect(new Date(nextGridPoint(noon, ANCHOR_MIN, DAY_S)).toISOString()).toBe("2026-09-13T06:00:00.000Z");
    // A run that takes 40 minutes does not push tomorrow's run to 06:40, which is what "last finish + interval" does.
    const afterASlowRun = Date.parse("2026-09-12T06:40:00Z");
    expect(new Date(nextGridPoint(afterASlowRun, ANCHOR_MIN, DAY_S)).toISOString()).toBe("2026-09-13T06:00:00.000Z");
    // A shorter interval divides the same grid rather than starting a new one from now.
    expect(new Date(gridPointAtOrBefore(noon, ANCHOR_MIN, 6 * 3600)).toISOString()).toBe("2026-09-12T12:00:00.000Z");
    expect(new Date(nextGridPoint(noon, ANCHOR_MIN, 6 * 3600)).toISOString()).toBe("2026-09-12T18:00:00.000Z");
  });

  // the interval is the signed scan.interval_seconds row, not config.yaml's interval clamped by its own floor and
  // ceiling. The row holds the same bounds: nothing below an hour, nothing past a day, and the dead-man's window is
  // sized to that ceiling.
  it("holds the signed interval to an hour at least and a day at most, the ceiling the dead-man is sized to", () => {
    const row = POLICY_KEY_TABLE["scan.interval_seconds"];
    expect(row?.check(DAY_S)).toBe(true);
    expect(row?.check(6 * 3600)).toBe(true);
    expect(row?.check(3600)).toBe(true);
    expect(row?.check(60)).toBe(false);
    expect(row?.check(DAY_S + 1)).toBe(false);
    expect(row?.check(6 * DAY_S)).toBe(false);
    expect(intervalCeilingSeconds("full")).toBe(SCAN_INTERVAL_CEILING_S);
    expect(SCAN_INTERVAL_CEILING_S).toBe(DAY_S);
    expect(intervalCeilingSeconds("log")).toBe(3600);
  });

  it("says the cadence in words, because the CronJob's expression no longer describes it", () => {
    expect(intervalWords(DAY_S)).toBe("every day");
    expect(intervalWords(2 * DAY_S)).toBe("every 2 days");
    expect(intervalWords(3600)).toBe("every hour");
    expect(intervalWords(6 * 3600)).toBe("every 6 hours");
    expect(intervalWords(90 * 60)).toBe("every 90 minutes");
  });
});

describe("a tick that is not due", () => {
  // THE invariant. The dead-man alarm is a metric filter over the ledger log group, so a skipped tick that wrote any
  // ledger record would hold the heartbeat green while nothing had looked at the estate. It is one line of code and
  // this is the test that holds it.
  it("writes NOTHING: not one object, not one ledger record", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T06:00:30Z", { manifest: true });
    const before = new Map(bucket.objects);
    const verdict = await evaluateGate(deps(bucket, "2026-09-12T12:00:00Z"));
    expect(verdict).toMatchObject({ run: false, reason: "not_due" });
    expect([...bucket.objects.keys()]).toEqual([...before.keys()]);
    expect(bucket.trace.some((t) => t.startsWith("s3:put"))).toBe(false);
  });

  it("stays not due for every tick of the interval, and is due again at the next grid point", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T06:00:30Z", { manifest: true });
    for (const at of ["2026-09-12T06:02:00Z", "2026-09-12T18:00:00Z", "2026-09-13T05:58:00Z"]) {
      expect((await evaluateGate(deps(bucket, at))).run, at).toBe(false);
    }
    expect(await evaluateGate(deps(bucket, "2026-09-13T06:00:00Z"))).toMatchObject({
      run: true,
      trigger: "scheduled",
      due_at: "2026-09-13T06:00:00.000Z",
    });
  });

  // Due-ness is measured from a run STARTING, not from the last board. A run that fails before writing one would
  // otherwise be due again on the very next tick, which under a two-minute tick is 720 full estate scans a day.
  it("counts a run that started and never finished as having answered the grid point", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T06:00:30Z");
    expect((await evaluateGate(deps(bucket, "2026-09-12T06:04:00Z"))).run).toBe(false);
    expect((await evaluateGate(deps(bucket, "2026-09-12T23:00:00Z"))).run).toBe(false);
  });

  it("is due when the bucket holds no run at all, so an install scans within one tick of syncing", async () => {
    const bucket = fakeBucket();
    expect(await evaluateGate(deps(bucket, "2026-09-12T12:00:00Z"))).toMatchObject({ run: true, trigger: "scheduled" });
  });

  it("makes one start decision when the prefix listing recovers", async () => {
    const bucket = fakeBucket();
    const d = deps(bucket, "2026-09-12T12:00:00Z");
    const list = vi
      .spyOn(d.store, "listRunsSince")
      .mockRejectedValueOnce(Object.assign(new Error("retry"), { name: "ServiceUnavailable" }));
    const answer = await evaluateGate(d);
    expect(answer).toMatchObject({ run: true, trigger: "scheduled" });
    expect(list).toHaveBeenCalledTimes(2);
    expect(bucket.objects.size).toBe(0);
    if (!answer.run) throw new Error("scheduled run was skipped");
    await writeStartMarker(d, answer);
    expect(bucket.objects.size).toBe(1);
    const next = deps(bucket, "2026-09-12T12:05:00Z");
    expect(await evaluateGate(next)).toMatchObject({ run: false, reason: "not_due" });
  });

  it("skips an exhausted listing and answers the next tick independently", async () => {
    const bucket = fakeBucket();
    const d = deps(bucket, "2026-09-12T12:00:00Z");
    const list = vi
      .spyOn(d.store, "listRunsSince")
      .mockRejectedValue(Object.assign(new Error("retry"), { name: "ServiceUnavailable" }));
    expect(await evaluateGate(d)).toMatchObject({ run: false, reason: "unreadable", cause: "ServiceUnavailable" });
    expect(list).toHaveBeenCalledTimes(3);
    expect(bucket.objects.size).toBe(0);
    const next = deps(bucket, "2026-09-12T12:05:00Z");
    expect(await evaluateGate(next)).toMatchObject({ run: true, trigger: "scheduled" });
  });

  it("skips a prefix read when the tick's existing budget is spent", async () => {
    const bucket = fakeBucket();
    const d = deps(bucket, "2026-09-12T12:00:00Z");
    const list = vi.spyOn(d.store, "listRunsSince");
    d.clock = { now: () => d.now.getTime(), sleep: () => Promise.resolve() };
    d.started_at_ms = d.now.getTime() - TICK_WALL.hard_ms;
    expect(await evaluateGate(d)).toMatchObject({ run: false, reason: "unreadable", cause: "TimeoutError" });
    expect(list).not.toHaveBeenCalled();
  });

  it("skips, and still writes nothing, when the runs prefix cannot be read", async () => {
    const bucket = fakeBucket();
    bucket.failList = Object.assign(new Error("denied"), { name: "AccessDenied" });
    const verdict = await evaluateGate(deps(bucket, "2026-09-12T12:00:00Z"));
    expect(verdict).toMatchObject({ run: false, reason: "unreadable" });
    expect(bucket.objects.size).toBe(0);
  });
});

describe("read recovery matrix: manual overlap", () => {
  it.each(["throw", "reject", "denial", "throttle", "timeout", "deadline"] as const)(
    "refuses an indeterminate overlap check (%s), then accepts the next healthy check",
    async (kind) => {
      const bucket = fakeBucket();
      const signal = new AbortController();
      const d = deps(bucket, "2026-09-12T12:00:00Z", {
        hostname: `${MANUAL_POD_PREFIX}fixture`,
        signal: signal.signal,
        clock: { now: () => Date.parse("2026-09-12T12:00:00Z"), sleep: () => Promise.resolve() },
      });
      const name = {
        throw: "TypeError",
        reject: "Error",
        denial: "AccessDenied",
        throttle: "ThrottlingException",
        timeout: "TimeoutError",
        deadline: "TimeoutError",
      }[kind];
      const error = Object.assign(new Error(kind), { name });
      const list = vi.spyOn(d.store, "listRunsSince").mockImplementation(() => {
        if (kind === "throw") throw error;
        if (kind === "deadline") signal.abort(error);
        return Promise.reject(error);
      });
      const skipped = await evaluateGate(d);
      expect(skipped).toMatchObject({
        run: false,
        reason: "unreadable",
        cause: name === "Error" ? "UnknownError" : name,
      });
      expect(skipped.sentence).toContain("kubectl");
      expect(list).toHaveBeenCalledTimes(kind === "throttle" || kind === "timeout" ? 3 : 1);
      list.mockRestore();
      expect(await evaluateGate({ ...d, signal: new AbortController().signal })).toMatchObject({ run: true });
    },
  );

  it("checks the active run even when the retry budget is spent", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T11:50:00Z");
    const now = Date.parse("2026-09-12T12:00:00Z");
    const d = deps(bucket, "2026-09-12T12:00:00Z", {
      hostname: `${MANUAL_POD_PREFIX}fixture`,
      started_at_ms: now - TICK_WALL.hard_ms,
      clock: { now: () => now, sleep: () => Promise.resolve() },
    });
    const list = vi.spyOn(d.store, "listRunsSince");
    expect(await evaluateGate(d)).toMatchObject({ run: false, reason: "in_flight" });
    expect(list).toHaveBeenCalledTimes(1);
  });
});

describe("break-glass", () => {
  // `kubectl create job --from=cronjob/wardensec` sets the same CronJob ownerReference as the controller, so ownership
  // tells a hand-started Job from a scheduled one not at all. The pod name is the discriminator, and it needs no API
  // call: it still works when the cluster is too sick to answer one.
  it("runs a hand-started Job even when nothing is due", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T06:00:30Z", { manifest: true });
    const verdict = await evaluateGate(
      deps(bucket, "2026-09-12T12:00:00Z", { hostname: `${MANUAL_POD_PREFIX}1757678400-xyz` }),
    );
    expect(verdict).toMatchObject({ run: true, trigger: "break_glass" });
  });

  it("refuses a hand-started Job while a run is genuinely in flight, and lets one through once it is stale", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T11:50:00Z");
    const hostname = `${MANUAL_POD_PREFIX}1757678400-xyz`;
    expect(await evaluateGate(deps(bucket, "2026-09-12T12:00:00Z", { hostname }))).toMatchObject({
      run: false,
      reason: "in_flight",
    });
    // Past the Job's own activeDeadlineSeconds the marker proves nothing: the pod it named has been killed.
    expect((await evaluateGate(deps(bucket, "2026-09-12T13:30:00Z", { hostname }))).run).toBe(true);
  });

  it("refuses a hand-started Job when the overlap check cannot read the bucket", async () => {
    const bucket = fakeBucket();
    bucket.failList = Object.assign(new Error("denied"), { name: "AccessDenied" });
    const verdict = await evaluateGate(
      deps(bucket, "2026-09-12T12:00:00Z", { hostname: `${MANUAL_POD_PREFIX}1757678400-xyz` }),
    );
    expect(verdict).toMatchObject({ run: false, reason: "unreadable", cause: "AccessDenied" });
  });
});

describe("the start marker", () => {
  it("is written when the gate commits, and carries what the console cannot otherwise know", async () => {
    const bucket = fakeBucket();
    const d = deps(bucket, "2026-09-12T06:00:10Z");
    const verdict = await evaluateGate(d);
    expect(verdict.run).toBe(true);
    if (!verdict.run) return;
    expect(await writeStartMarker(d, verdict)).toBe(true);
    expect(bucket.getJson(stateKeys.runStart(INSTANCE, d.run_id))).toMatchObject({
      v: 1,
      run_id: d.run_id,
      instance_id: INSTANCE,
      trigger: "scheduled",
      pod_name: "wardensec-29200680-abcde",
      due_at: "2026-09-12T06:00:00.000Z",
    });
  });

  // A marker is evidence, not a precondition: refusing to run because one object would not write would turn a single
  // unwritable key into a sentinel that never looks again.
  it("does not stop the run when it cannot be written", async () => {
    const bucket = fakeBucket();
    bucket.failPut = () => Object.assign(new Error("denied"), { name: "AccessDenied" });
    const d = deps(bucket, "2026-09-12T06:00:10Z");
    const verdict = await evaluateGate(d);
    expect(verdict.run).toBe(true);
    if (!verdict.run) return;
    expect(await writeStartMarker(d, verdict)).toBe(false);
  });

  it("is listed as a run object rather than warned about as a stray", async () => {
    const bucket = fakeBucket();
    const runId = ranAt(bucket, "2026-09-12T06:00:30Z");
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    await expect(store.listRuns()).resolves.toEqual([{ run_id: runId, manifest: false, post: false, started: true }]);
  });
});

describe("the tick gate under a shortened interval", () => {
  it("fires on every grid point of the shorter interval and on none between them", async () => {
    const bucket = fakeBucket();
    const schedule = sched({ interval_seconds: 6 * 3600 });
    ranAt(bucket, "2026-09-12T06:00:30Z", { manifest: true });
    const at = (t: string) => evaluateGate(deps(bucket, t, { schedule }));
    expect((await at("2026-09-12T11:58:00Z")).run).toBe(false);
    const due = await at("2026-09-12T12:00:00Z");
    expect(due).toMatchObject({ run: true, due_at: "2026-09-12T12:00:00.000Z" });
    // Six hours of ticks between grid points, every one of them silent: 180 pods that write nothing.
    for (let ms = HOUR_MS; ms < 6 * HOUR_MS; ms += HOUR_MS) {
      expect((await at(new Date(Date.parse("2026-09-12T06:00:30Z") + ms).toISOString())).run).toBe(false);
    }
  });
});

describe("the start marker carries the run profile", () => {
  it("writes scan.profile beside the trigger", async () => {
    const bucket = fakeBucket();
    const d = deps(bucket, "2026-09-12T12:00:00Z");
    const verdict = await evaluateGate(d);
    if (!verdict.run) throw new Error("expected a due run");
    expect(startMarker(d, verdict).profile).toBe("full");
  });
});

// Unit A (lane-fast): a log item a tick's trigger reached. The schedule and a signed request go first; the trigger runs
// only when neither does, and only one tick period after the last triggered run began.
// The 06:40 tick's mark: a trigger carries it to the gate.
const MARK = Date.parse("2026-09-12T06:40:00Z");

describe("a tick's trigger at the gate", () => {
  const logSched = (): ScanSchedule => ({ ...defaultSchedule("ledger", "log") });

  it("answers tick when the schedule is not due, no request waits, and the gap is open", async () => {
    const bucket = fakeBucket();
    // The hourly check ran at 06:30; at 06:42 nothing is due.
    ranAt(bucket, "2026-09-12T06:30:05Z", { manifest: true });
    const at = "2026-09-12T06:42:00Z";
    const v = await evaluateGate(
      deps(bucket, at, { schedule: logSched(), trigger: { mark: MARK, last_triggered_mark: null } }),
    );
    expect(v).toMatchObject({ run: true, trigger: "tick" });
    const gapOpen = await evaluateGate(
      deps(bucket, at, { schedule: logSched(), trigger: { mark: MARK, last_triggered_mark: MARK - TICK_PERIOD_MS } }),
    );
    expect(gapOpen).toMatchObject({ run: true, trigger: "tick" });
  });

  it("limits bursts of customer-only wakes using the durable change-check mark", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T06:30:05Z", { manifest: true });
    const at = "2026-09-12T06:42:00Z";
    const ask = (last: number) =>
      evaluateGate(
        deps(bucket, at, {
          schedule: logSched(),
          trigger: { mark: MARK, last_triggered_mark: last, customOnly: true },
        }),
      );
    expect(await ask(MARK - TICK_PERIOD_MS)).toMatchObject({ run: false, reason: "not_due" });
    expect(await ask(MARK - 2 * TICK_PERIOD_MS)).toMatchObject({ run: false, reason: "not_due" });
    expect(await ask(MARK - CUSTOM_WAKE_PERIOD_MS)).toMatchObject({ run: true, trigger: "tick" });
  });

  it("holds a trigger whose mark was already answered, and never answers tick without one", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T06:30:05Z", { manifest: true });
    const at = "2026-09-12T06:42:00Z";
    const held = await evaluateGate(
      deps(bucket, at, { schedule: logSched(), trigger: { mark: MARK, last_triggered_mark: MARK } }),
    );
    expect(held).toMatchObject({ run: false, reason: "not_due" });
    const none = await evaluateGate(deps(bucket, at, { schedule: logSched() }));
    expect(none).toMatchObject({ run: false, reason: "not_due" });
  });

  it("answers the schedule when the hourly check is due: the LookupEvents check is never displaced", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T05:30:05Z", { manifest: true });
    const v = await evaluateGate(
      deps(bucket, "2026-09-12T06:31:00Z", {
        schedule: logSched(),
        trigger: { mark: MARK, last_triggered_mark: null },
      }),
    );
    expect(v).toMatchObject({ run: true, trigger: "scheduled" });
  });

  it("answers a trigger asked ahead of the hourly item first when the hourly check is due", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T05:30:05Z", { manifest: true });
    const at = "2026-09-12T06:31:00Z";
    const ahead = await evaluateGate(
      deps(bucket, at, { schedule: logSched(), trigger: { mark: MARK, last_triggered_mark: null, ahead: true } }),
    );
    expect(ahead).toMatchObject({ run: true, trigger: "tick" });
    // Its mark already answered, the due hourly check takes the item instead: nothing waits.
    const closed = await evaluateGate(
      deps(bucket, at, { schedule: logSched(), trigger: { mark: MARK, last_triggered_mark: MARK, ahead: true } }),
    );
    expect(closed).toMatchObject({ run: true, trigger: "scheduled" });
  });

  it("a tick's run since the grid point never answers the schedule, whatever pod started it", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T05:30:05Z", { manifest: true });
    markedRanAt(bucket, "2026-09-12T06:31:00Z", "tick");
    const at = "2026-09-12T06:33:00Z";
    expect(await evaluateGate(deps(bucket, at, { schedule: logSched() }))).toMatchObject({
      run: true,
      trigger: "scheduled",
    });
    // The hour's own scheduled run, or a run whose marker cannot be read, answers it as before.
    const scheduled = markedRanAt(bucket, "2026-09-12T06:32:00Z", "scheduled");
    expect(await evaluateGate(deps(bucket, at, { schedule: logSched() }))).toMatchObject({
      run: false,
      reason: "not_due",
    });
    bucket.putJson(stateKeys.runStart(INSTANCE, scheduled), { v: 1, run_id: scheduled });
    expect(await evaluateGate(deps(bucket, at, { schedule: logSched() }))).toMatchObject({
      run: false,
      reason: "not_due",
    });
  });

  it("an ahead trigger with the hourly check not due is answered as any trigger is", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T06:30:05Z", { manifest: true });
    const at = "2026-09-12T06:42:00Z";
    const trigger = { mark: MARK, last_triggered_mark: null, ahead: true };
    expect(await evaluateGate(deps(bucket, at, { schedule: logSched(), trigger }))).toMatchObject({
      run: true,
      trigger: "tick",
    });
    const paused = { ...logSched(), paused: { until_ms: Date.parse(at) + HOUR_MS, by: "Ana" } };
    expect(await evaluateGate(deps(bucket, at, { schedule: paused, trigger }))).toMatchObject({
      run: false,
      reason: "paused",
    });
  });

  it("a signed pause holds a trigger as it holds the schedule", async () => {
    const bucket = fakeBucket();
    ranAt(bucket, "2026-09-12T06:30:05Z", { manifest: true });
    const at = "2026-09-12T06:42:00Z";
    const paused = { ...logSched(), paused: { until_ms: Date.parse(at) + HOUR_MS, by: "Ana" } };
    const v = await evaluateGate(
      deps(bucket, at, { schedule: paused, trigger: { mark: MARK, last_triggered_mark: null } }),
    );
    expect(v).toMatchObject({ run: false, reason: "paused" });
  });
});

describe("triggerGapOpen", () => {
  it("opens with no record, for the neighbouring mark, and on a record from the future; holds the same mark", () => {
    expect(triggerGapOpen(null, MARK, TICK_PERIOD_MS)).toBe(true);
    expect(triggerGapOpen(MARK - TICK_PERIOD_MS, MARK, TICK_PERIOD_MS)).toBe(true);
    expect(triggerGapOpen(MARK, MARK, TICK_PERIOD_MS)).toBe(false);
    expect(triggerGapOpen(MARK + TICK_PERIOD_MS, MARK, TICK_PERIOD_MS)).toBe(true);
  });
});

it("holds the schedule decision when the runs listing is incomplete", async () => {
  const d = deps(fakeBucket(), "2026-10-20T06:15:00Z");
  d.store.listRunsSince = async () => ({ runs: [], truncated: true });
  expect(await evaluateGate(d)).toMatchObject({ run: false, reason: "unreadable" });
});
