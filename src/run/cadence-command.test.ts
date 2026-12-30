import { GetObjectCommand, PutObjectCommand, type S3Client } from "@aws-sdk/client-s3";
import { describe, expect, it, vi } from "vitest";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/config.js";
import { ConfigInvalidError } from "../model/errors.js";
import { StateStore } from "../state/s3.js";
import { idleBaseline, testStages } from "./__fixtures__/stages.js";
import { VirtualClock } from "./__fixtures__/virtual-clock.js";
import {
  makeRunCommand,
  RUN_SHUTDOWN_GRACE_MS,
  type RunCommandDeps,
  type RunOptions,
  type RunResult,
} from "./lifecycle.js";
import { cadenceStoreOf } from "./tick-build.js";

// `warden run` is the one CronJob's entry: it runs the due list through the cadence. These tests hold the
// composition: which configs the runs get, what the exit reflects, and that errors are never swallowed.
const T0 = Date.parse("2026-10-20T10:00:00Z");
const main = { config: { scan: { profile: "full" } } };
const logCfg = { config: { scan: { profile: "log" } } };
const FULL_AND_LOG = { WARDEN_LOG_SUSPENDED: "false", WARDEN_LOG_CONFIG: "/etc/wardensec-log/config.yaml" };

function result(over: Partial<RunResult> = {}): RunResult {
  return {
    run_id: "01JABCDEFGHJKMNPQRSTVWXYZ0" as RunResult["run_id"],
    state: "COMPLETE",
    summary: {} as RunResult["summary"],
    artifacts: { self_drift: false, posted: true } as unknown as RunResult["artifacts"],
    steps: [],
    ...over,
  };
}

function captureSignals() {
  const beforeTerm = [...process.listeners("SIGTERM")];
  const beforeInt = [...process.listeners("SIGINT")];
  const addedFor = (sig: "SIGTERM" | "SIGINT") => {
    const base = sig === "SIGTERM" ? beforeTerm : beforeInt;
    return process.listeners(sig).filter((fn) => !base.includes(fn));
  };
  return {
    baselineTerm: beforeTerm.length,
    baselineInt: beforeInt.length,
    addedFor,
    fire(sig: "SIGTERM" | "SIGINT") {
      const added = addedFor(sig);
      expect(added).toHaveLength(1);
      (added[0] as () => void)();
    },
  };
}

function run(
  env: Record<string, string>,
  lifecycle: (o: RunOptions) => Promise<RunResult>,
  loadLog?: () => LoadedConfig,
  extra: Partial<RunCommandDeps> = {},
) {
  const clock = new VirtualClock(T0);
  const seen: unknown[] = [];
  const command = makeRunCommand({
    clock,
    stages: () => ({ stages: testStages(), baseline: idleBaseline }),
    lifecycle: (o) => {
      seen.push(o.config);
      return lifecycle(o);
    },
    loadLog: loadLog ?? (() => logCfg as unknown as LoadedConfig),
    ...extra,
  });
  const out = clock.drive(
    command({
      command: { name: "run" },
      config: main as unknown as LoadedConfig,
      log: createObsLogger({ level: "silent" }),
      env,
    }),
  );
  return { out, seen, clock };
}

describe("warden run: the due list of the one CronJob", () => {
  it("runs the sweep under its gate with the daily config, and leaves the log profile off when it is suspended", async () => {
    const { out, seen } = await run({ WARDEN_LOG_SUSPENDED: "true" }, async () => result());
    expect(await out).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "COMPLETE" }) });
    expect(seen).toEqual([main]);
  });

  it("an unset switch is off: the log profile runs only when the install says so", async () => {
    const { out, seen } = await run({}, async () => result());
    await out;
    expect(seen).toEqual([main]);
  });

  it("runs the log profile after the sweep, with the log profile's own config, when it is on", async () => {
    const { out, seen } = await run(
      { WARDEN_LOG_SUSPENDED: "false", WARDEN_LOG_CONFIG: "/etc/wardensec-log/config.yaml" },
      async () => result(),
    );
    await out;
    expect(seen).toEqual([main, logCfg]);
  });

  it("a sweep the gate did not take is not due, and the command answers as the skipped run did", async () => {
    const skipped = result({ skipped: { run: false, reason: "not_due", sentence: "" } });
    const { out } = await run({ WARDEN_LOG_SUSPENDED: "true" }, async () => skipped);
    expect(await out).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "COMPLETE" }) });
  });

  it("an error from the sweep is thrown after the due list ends, so its exit code survives the cadence", async () => {
    const { out, seen } = await run({ WARDEN_LOG_SUSPENDED: "false", WARDEN_LOG_CONFIG: "/x" }, (o) => {
      if (o.config === (main as unknown))
        return Promise.reject(new ConfigInvalidError("PARTITION_UNSUPPORTED", "x", []));
      return Promise.resolve(result());
    });
    await expect(out).rejects.toBeInstanceOf(ConfigInvalidError);
    // The log profile still ran: one broken run does not take the other's watch.
    expect(seen).toEqual([main, logCfg]);
  });

  it("a log config that does not load fails the pod after the sweep ran", async () => {
    const { out, seen } = await run(
      { WARDEN_LOG_SUSPENDED: "false", WARDEN_LOG_CONFIG: "/x" },
      async () => result(),
      () => {
        throw new ConfigInvalidError("CONFIG_INVALID", "x", []);
      },
    );
    await expect(out).rejects.toBeInstanceOf(ConfigInvalidError);
    expect(seen).toEqual([main]);
  });

  it("a failed log run decides the exit when the sweep was clean", async () => {
    const { out } = await run({ WARDEN_LOG_SUSPENDED: "false", WARDEN_LOG_CONFIG: "/x" }, async (o) =>
      o.config === (main as unknown) ? result() : result({ state: "FAILED" }),
    );
    expect(await out).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "FAILED" }) });
  });

  it.each(["SIGTERM", "SIGINT"] as const)(
    "propagates %s cancellation during a full run, skips subsequent items, preserves interruption visibility, and restores listeners",
    async (sig) => {
      const signals = captureSignals();
      const clock = new VirtualClock(T0);
      const seen: unknown[] = [];
      let observedAbort = false;
      let listenerCountsDuringRun = { term: 0, int: 0 };

      const command = makeRunCommand({
        clock,
        stages: () => ({ stages: testStages(), baseline: idleBaseline }),
        loadLog: () => logCfg as unknown as LoadedConfig,
        lifecycle: async (o) => {
          seen.push(o.config);
          listenerCountsDuringRun = {
            term: process.listenerCount("SIGTERM"),
            int: process.listenerCount("SIGINT"),
          };
          expect(o.signal).toBeInstanceOf(AbortSignal);
          expect(o.signal?.aborted).toBe(false);
          o.signal?.addEventListener("abort", () => {
            observedAbort = true;
          });
          const terminate = clock.sleep(1_000).then(() => signals.fire(sig));
          try {
            await clock.sleep(60_000, o.signal);
          } catch {
            // Expected cancellation while waiting in the active stage.
          }
          await terminate;
          return result({ state: o.signal?.aborted ? "PARTIAL" : "COMPLETE" });
        },
      });

      const outcome = await clock.drive(
        command({
          command: { name: "run" },
          config: main as unknown as LoadedConfig,
          log: createObsLogger({ level: "silent" }),
          env: FULL_AND_LOG,
        }),
      );

      expect(listenerCountsDuringRun).toEqual({ term: signals.baselineTerm + 1, int: signals.baselineInt + 1 });
      expect(observedAbort).toBe(true);
      expect(seen).toEqual([main]);
      expect(outcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "PARTIAL" }) });
      expect(process.listenerCount("SIGTERM")).toBe(signals.baselineTerm);
      expect(process.listenerCount("SIGINT")).toBe(signals.baselineInt);
      expect(clock.pending).toBe(0);
    },
  );

  it("propagates termination during a log run, prevents any follow-up triggered item, preserves interruption visibility, and restores listeners", async () => {
    const signals = captureSignals();
    const clock = new VirtualClock(T0);
    const seen: unknown[] = [];
    let fullSignalAborted = false;
    let logObservedAbort = false;

    const command = makeRunCommand({
      clock,
      stages: () => ({ stages: testStages(), baseline: idleBaseline }),
      loadLog: () => logCfg as unknown as LoadedConfig,
      tick: (call) =>
        Promise.resolve({
          outcome: "ok" as const,
          reasons: [],
          lane: null,
          refresh: null,
          records: null,
          rules: null,
          receipt: null,
          signals: [],
          // Raise a trigger on the in-process tick during the log run so a follow-up item would start without cancellation.
          ...(call.in_process ? { trigger: { fresh: 1, open_read: true } } : {}),
        }),
      lifecycle: async (o) => {
        seen.push(o.config);
        expect(o.signal).toBeInstanceOf(AbortSignal);
        if (o.config === (main as unknown)) {
          fullSignalAborted = o.signal?.aborted === true;
          return result();
        }
        expect(o.signal?.aborted).toBe(false);
        o.signal?.addEventListener("abort", () => {
          logObservedAbort = true;
        });
        const terminate = clock.sleep(10 * 60_000).then(() => signals.fire("SIGTERM"));
        try {
          await clock.sleep(20 * 60_000, o.signal);
        } catch {
          // Expected cancellation during the log run.
        }
        await terminate;
        // Even if the interrupted item returns COMPLETE, the command must keep the interruption visible.
        return result({ state: "COMPLETE" });
      },
    });

    const outcome = await clock.drive(
      command({
        command: { name: "run" },
        config: main as unknown as LoadedConfig,
        log: createObsLogger({ level: "silent" }),
        env: FULL_AND_LOG,
      }),
    );

    expect(fullSignalAborted).toBe(false);
    expect(logObservedAbort).toBe(true);
    expect(seen).toEqual([main, logCfg]);
    expect(outcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "FAILED" }) });
    expect(process.listenerCount("SIGTERM")).toBe(signals.baselineTerm);
    expect(process.listenerCount("SIGINT")).toBe(signals.baselineInt);
    expect(clock.pending).toBe(0);
  });

  it("bounds cleanup inside the configured shutdown grace when an active run ignores cancellation", async () => {
    const signals = captureSignals();
    const clock = new VirtualClock(T0);
    const seen: unknown[] = [];
    const undrained = vi.fn();

    const command = makeRunCommand({
      clock,
      shutdownGraceMs: 500,
      stages: () => ({ stages: testStages(), baseline: idleBaseline }),
      loadLog: () => logCfg as unknown as LoadedConfig,
      lifecycle: async (o) => {
        seen.push(o.config);
        void clock.sleep(1_000).then(() => signals.fire("SIGTERM"));
        // Deliberately ignores o.signal to verify the bounded shutdown cutoff.
        return await new Promise<RunResult>(() => undefined);
      },
    });

    const outcome = await clock.drive(
      command({
        command: { name: "run" },
        config: main as unknown as LoadedConfig,
        log: createObsLogger({ level: "silent" }),
        env: FULL_AND_LOG,
        undrained,
      }),
    );

    expect(seen).toEqual([main]);
    expect(undrained).toHaveBeenCalledTimes(1);
    expect(clock.now() - T0).toBe(1_500);
    expect(outcome).toEqual({ kind: "run", outcome: { state: "FAILED", self_drift: false } });
    expect(process.listenerCount("SIGTERM")).toBe(signals.baselineTerm);
    expect(process.listenerCount("SIGINT")).toBe(signals.baselineInt);
  });

  it("stops on the signal its caller gives it, as on SIGTERM", async () => {
    const clock = new VirtualClock(T0);
    const stop = new AbortController();
    let aborted = false;
    const undrained = vi.fn();
    const command = makeRunCommand({
      clock,
      stages: () => ({ stages: testStages(), baseline: idleBaseline }),
      loadLog: () => logCfg as unknown as LoadedConfig,
      lifecycle: async (o) => {
        void clock.sleep(1_000).then(() => stop.abort());
        await clock.sleep(20 * 60_000, o.signal).catch(() => undefined);
        aborted = o.signal?.aborted === true;
        return result({ state: "COMPLETE" });
      },
    });
    const outcome = await clock.drive(
      command({
        command: { name: "run" },
        config: main as unknown as LoadedConfig,
        log: createObsLogger({ level: "silent" }),
        env: FULL_AND_LOG,
        signal: stop.signal,
        undrained,
      }),
    );
    expect(aborted).toBe(true);
    expect(undrained).not.toHaveBeenCalled();
    expect(clock.now() - T0).toBeLessThan(60_000);
    expect(outcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "FAILED" }) });
  });

  /** A run on ECS (it can say `undrained`), stopped at one second. */
  async function stopped(deps: Partial<RunCommandDeps>, clock: VirtualClock) {
    const stop = new AbortController();
    const undrained = vi.fn();
    void clock.sleep(1_000).then(() => stop.abort());
    const command = makeRunCommand({
      clock,
      stages: () => ({ stages: testStages(), baseline: idleBaseline }),
      cadenceStore: null,
      lifecycle: () => Promise.resolve(result()),
      ...deps,
    });
    const outcome = await clock.drive(
      command({
        command: { name: "run" },
        config: main as unknown as LoadedConfig,
        log: createObsLogger({ level: "silent" }),
        env: {},
        signal: stop.signal,
        undrained,
      }),
    );
    return { outcome, undrained, took: clock.now() - T0 };
  }
  const never = () => new Promise<never>(() => undefined);

  it.each([
    ["ends", 8_000, 0],
    ["never ends", 1_000 + RUN_SHUTDOWN_GRACE_MS, 1],
  ])("on ECS waits for the work of a step it cut off, which %s", async (how, took, calls) => {
    const clock = new VirtualClock(T0);
    const r = await stopped(
      {
        lifecycle: async (o) => {
          o.onWork?.(how === "ends" ? clock.sleep(8_000) : never());
          await clock.sleep(60_000, o.signal).catch(() => undefined);
          return result();
        },
      },
      clock,
    );
    expect(r.took).toBe(took);
    expect(r.undrained).toHaveBeenCalledTimes(calls);
  });

  it.each([
    ["ends", 8_000, 0],
    ["never ends", 1_000 + RUN_SHUTDOWN_GRACE_MS, 1],
  ])("on ECS waits for the work of a tick it cut off, which %s", async (how, took, calls) => {
    const clock = new VirtualClock(T0);
    const work = {
      outcome: "ok" as const,
      reasons: [],
      lane: null,
      refresh: null,
      records: null,
      rules: null,
      receipt: null,
      signals: [],
    };
    const r = await stopped({ tick: () => (how === "ends" ? clock.sleep(8_000).then(() => work) : never()) }, clock);
    expect(r.took).toBe(took);
    expect(r.undrained).toHaveBeenCalledTimes(calls);
  });

  it("on ECS keeps the answer of a run that finished with a step still under way, and says so", async () => {
    const clock = new VirtualClock(T0);
    const r = await stopped(
      {
        lifecycle: (o) => {
          o.onWork?.(never());
          return Promise.resolve(result());
        },
      },
      clock,
    );
    expect(r.took).toBe(0);
    expect(r.undrained).toHaveBeenCalledTimes(1);
    expect(r.outcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "COMPLETE" }) });
  });

  it("cancels a 46 s stalled initial cadence store read on SIGTERM at 1 s within the command grace and starts no items", async () => {
    const signals = captureSignals();
    const clock = new VirtualClock(T0);
    const seen: unknown[] = [];
    let readSignal: AbortSignal | undefined;
    const s3 = {
      send: async (cmd: unknown, opts?: { abortSignal?: AbortSignal }) => {
        if (cmd instanceof GetObjectCommand) {
          readSignal = opts?.abortSignal;
          await clock.sleep(46_000, opts?.abortSignal);
          throw Object.assign(new Error("missing"), { name: "NoSuchKey" });
        }
        return { ETag: '"e1"' };
      },
    } as unknown as S3Client;
    const stateStore = new StateStore({
      s3,
      bucket: "state-bucket",
      instance_id: "wardensec",
      log: createObsLogger({ level: "silent" }),
    });
    const cadenceStore = cadenceStoreOf((signal) => {
      void clock.sleep(1_000).then(() => signals.fire("SIGTERM"));
      expect(signal).toBeInstanceOf(AbortSignal);
      return Promise.resolve(stateStore);
    });

    const command = makeRunCommand({
      clock,
      cadenceStore,
      stages: () => ({ stages: testStages(), baseline: idleBaseline }),
      loadLog: () => logCfg as unknown as LoadedConfig,
      lifecycle: (o) => {
        seen.push(o.config);
        return Promise.resolve(result());
      },
    });

    const outcome = await clock.drive(
      command({
        command: { name: "run" },
        config: main as unknown as LoadedConfig,
        log: createObsLogger({ level: "silent" }),
        env: FULL_AND_LOG,
      }),
    );

    expect(readSignal?.aborted).toBe(true);
    expect(clock.now() - T0).toBeLessThanOrEqual(1_000 + RUN_SHUTDOWN_GRACE_MS);
    expect(seen).toEqual([]);
    expect(outcome).toEqual({ kind: "run", outcome: { state: "FAILED", self_drift: false } });
    expect(process.listenerCount("SIGTERM")).toBe(signals.baselineTerm);
    expect(process.listenerCount("SIGINT")).toBe(signals.baselineInt);
    expect(clock.pending).toBe(0);
  });

  it("skips a 45 s stalled post-abort final cadence write and bounds an already-in-flight 45 s cadence write to 20 s", async () => {
    // Case A: full item stops on SIGTERM at 1 s; a 45 s second store write must not delay exit past the 20 s deadline.
    const signalsA = captureSignals();
    const clockA = new VirtualClock(T0);
    const seenA: unknown[] = [];
    let putsA = 0;
    const s3A = {
      send: async (cmd: unknown, opts?: { abortSignal?: AbortSignal }) => {
        if (cmd instanceof GetObjectCommand) {
          throw Object.assign(new Error("missing"), { name: "NoSuchKey" });
        }
        if (cmd instanceof PutObjectCommand) {
          putsA += 1;
          if (putsA >= 2) await clockA.sleep(45_000, opts?.abortSignal);
          return { ETag: `"e${putsA}"` };
        }
        return {};
      },
    } as unknown as S3Client;
    const storeA = cadenceStoreOf(() =>
      Promise.resolve(
        new StateStore({
          s3: s3A,
          bucket: "state-bucket",
          instance_id: "wardensec",
          log: createObsLogger({ level: "silent" }),
        }),
      ),
    );
    const cmdA = makeRunCommand({
      clock: clockA,
      cadenceStore: storeA,
      stages: () => ({ stages: testStages(), baseline: idleBaseline }),
      loadLog: () => logCfg as unknown as LoadedConfig,
      lifecycle: async (o) => {
        seenA.push(o.config);
        const term = clockA.sleep(1_000).then(() => signalsA.fire("SIGTERM"));
        try {
          await clockA.sleep(60_000, o.signal);
        } catch {
          // Cancelled on SIGTERM.
        }
        await term;
        return result({ state: "FAILED" });
      },
    });
    const outA = await clockA.drive(
      cmdA({
        command: { name: "run" },
        config: main as unknown as LoadedConfig,
        log: createObsLogger({ level: "silent" }),
        env: FULL_AND_LOG,
      }),
    );
    expect(putsA).toBe(1);
    expect(clockA.now() - T0).toBeLessThanOrEqual(1_000 + RUN_SHUTDOWN_GRACE_MS);
    expect(seenA).toEqual([main]);
    expect(outA).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "FAILED" }) });
    expect(process.listenerCount("SIGTERM")).toBe(signalsA.baselineTerm);
    expect(process.listenerCount("SIGINT")).toBe(signalsA.baselineInt);
    expect(clockA.pending).toBe(0);

    // Case B: an already-in-flight 45 s cadence write when SIGTERM arrives at 1 s is cut off at exactly 20 s.
    const signalsB = captureSignals();
    const clockB = new VirtualClock(T0);
    const seenB: unknown[] = [];
    let writeSignalB: AbortSignal | undefined;
    const s3B = {
      send: async (cmd: unknown, opts?: { abortSignal?: AbortSignal }) => {
        if (cmd instanceof GetObjectCommand) {
          throw Object.assign(new Error("missing"), { name: "NoSuchKey" });
        }
        if (cmd instanceof PutObjectCommand) {
          writeSignalB = opts?.abortSignal;
          void clockB.sleep(1_000).then(() => signalsB.fire("SIGTERM"));
          await clockB.sleep(45_000, opts?.abortSignal);
          return { ETag: '"e1"' };
        }
        return {};
      },
    } as unknown as S3Client;
    const storeB = cadenceStoreOf(() =>
      Promise.resolve(
        new StateStore({
          s3: s3B,
          bucket: "state-bucket",
          instance_id: "wardensec",
          log: createObsLogger({ level: "silent" }),
        }),
      ),
    );
    const cmdB = makeRunCommand({
      clock: clockB,
      cadenceStore: storeB,
      stages: () => ({ stages: testStages(), baseline: idleBaseline }),
      loadLog: () => logCfg as unknown as LoadedConfig,
      lifecycle: (o) => {
        seenB.push(o.config);
        return Promise.resolve(result());
      },
    });
    const outB = await clockB.drive(
      cmdB({
        command: { name: "run" },
        config: main as unknown as LoadedConfig,
        log: createObsLogger({ level: "silent" }),
        env: FULL_AND_LOG,
      }),
    );
    expect(writeSignalB).toBeInstanceOf(AbortSignal);
    expect(writeSignalB?.aborted).toBe(true);
    expect(clockB.now() - T0).toBe(1_000 + RUN_SHUTDOWN_GRACE_MS);
    expect(seenB).toEqual([]);
    expect(outB).toEqual({ kind: "run", outcome: { state: "FAILED", self_drift: false } });
    expect(process.listenerCount("SIGTERM")).toBe(signalsB.baselineTerm);
    expect(process.listenerCount("SIGINT")).toBe(signalsB.baselineInt);
    expect(clockB.pending).toBe(0);
  });
});
