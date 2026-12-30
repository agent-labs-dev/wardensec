import { PutLogEventsCommand } from "@aws-sdk/client-cloudwatch-logs";
import { PutObjectCommand } from "@aws-sdk/client-s3";
import { describe, expect, it, vi } from "vitest";
import type { Clock } from "../aws/ratelimit.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/index.js";
import { Ledger, StateStore } from "../state/index.js";
import {
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
} from "./__fixtures__/estate.js";
import { DEFAULT_GRACE_MS } from "./budgets.js";
import { makeRunCommand, type RunResult, runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";

const log = createObsLogger({ level: "silent" });

function revive(estate: Estate): void {
  estate.bucket.failPut = () => null;
  estate.group.failPut = null;
  estate.group.failCreate = null;
}

function configOf(paths: ReturnType<typeof makeEstate>): LoadedConfig {
  return loadConfig({ paths, env: {}, needs: NEEDS_RUN });
}

function storeOf(estate: Estate): StateStore {
  const config = configOf(makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML }));
  return new StateStore({
    s3: estate.bucket.client,
    bucket: config.config.state.bucket,
    instance_id: config.config.instance_id,
    log,
  });
}

async function runBaseline(estate: Estate, index: number): Promise<RunResult> {
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  const built = buildStages(estate.deps(index));
  try {
    return await runLifecycle({
      config: configOf(paths),
      log,
      env: ENV,
      paths,
      clock: estate.clock,
      random: deterministicRandom(`crash-${index}`),
      ...built,
    });
  } finally {
    revive(estate);
  }
}

describe("shutdown cancellation around the persist_post commit boundary", () => {
  // RunClock.sleep resolves synchronously and advances time immediately, which is designed for sequential stage waits
  // rather than concurrent cadence timers (tickLoop / command shutdown grace). Use an abort-aware timer clock backed by
  // estate.clock.now() for makeRunCommand while keeping estate.clock inside the collector stages.
  function cadenceClockOf(estate: Estate): Clock {
    return {
      now: () => estate.clock.now(),
      sleep: (ms, signal) =>
        new Promise<void>((resolve, reject) => {
          if (signal?.aborted) {
            reject(signal.reason ?? new Error("aborted"));
            return;
          }
          const timer = setTimeout(() => {
            signal?.removeEventListener("abort", onAbort);
            resolve();
          }, ms);
          const onAbort = () => {
            clearTimeout(timer);
            reject(signal?.reason ?? new Error("aborted"));
          };
          signal?.addEventListener("abort", onAbort, { once: true });
        }),
    };
  }

  async function runViaCommand(
    estate: Estate,
    built: ReturnType<typeof buildStages>,
    paths: ReturnType<typeof makeEstate>,
    signal: AbortSignal,
    seed: string,
  ): Promise<{ cmdOutcome: Awaited<ReturnType<ReturnType<typeof makeRunCommand>>>; capturedRun: RunResult }> {
    let capturedRun!: RunResult;
    const command = makeRunCommand({
      clock: cadenceClockOf(estate),
      signal,
      cadenceStore: null,
      tick: () =>
        Promise.resolve({
          outcome: "ok",
          reasons: [],
          lane: null,
          refresh: null,
          records: null,
          rules: null,
          receipt: null,
          signals: [],
        }),
      stages: () => ({ ...built, env: ENV, paths, clock: estate.clock, awsTime: null }),
      lifecycle: async (opts) => {
        capturedRun = await runLifecycle({
          ...opts,
          random: deterministicRandom(seed),
        });
        return capturedRun;
      },
    });
    const cmdOutcome = await command({
      command: { name: "run" },
      config: configOf(paths),
      log,
      env: { ...ENV, WARDEN_LOG_SUSPENDED: "true" },
      paths,
    });
    return { cmdOutcome, capturedRun };
  }

  // The command stops waiting for a stage that outlives its grace. This keeps the persist_post stage's own promise, so
  // a test can wait for the work the command left behind.
  function persistPostDone(built: ReturnType<typeof buildStages>): () => Promise<void> {
    const original = built.stages.persist_post;
    let stage: Promise<unknown> | undefined;
    built.stages = {
      ...built.stages,
      persist_post: (ctx, a) => {
        const work = original(ctx, a);
        stage = work;
        return work;
      },
    };
    return async () => {
      if (stage === undefined) throw new Error("persist_post never started");
      await Promise.allSettled([stage]);
    };
  }

  // Only setTimeout is virtual: the walls, the graces and the held replies move when a test moves them, and file reads
  // take the time they take.
  const virtualTimers = () => vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });

  it("keeps command, step, manifest, ledger head and failure marker consistent when aborted before commit and after commit begins", async () => {
    const estate = makeOfflineEstate();
    const store = storeOf(estate);
    const one = await runBaseline(estate, 1);
    expect(one.state).toBe("COMPLETE");

    // 1. Abort before persist_post (during collect_aws): command/run/step report FAILED, no manifest, ledger stays on run 1, failure marker recorded.
    estate.clock.advance(DAY_MS);
    installAwsMocks(estate.clock, estate.scenario);
    const paths1 = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const built1 = buildStages(estate.deps(2));
    const ctl1 = new AbortController();
    const origCollect = built1.stages.collect_aws;
    built1.stages = {
      ...built1.stages,
      collect_aws: async (ctx, a) => {
        const res = await origCollect(ctx, a);
        ctl1.abort(new Error("SIGTERM"));
        return res;
      },
    };
    const r1 = await runViaCommand(estate, built1, paths1, ctl1.signal, "abort-before-persist");
    expect(ctl1.signal.aborted).toBe(true);
    expect(r1.capturedRun.skipped).toBeUndefined();
    expect(r1.cmdOutcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "FAILED" }) });
    expect(r1.capturedRun.state).toBe("FAILED");
    expect(r1.capturedRun.summary.failed_step).toBe("collect_aws");
    expect(r1.capturedRun.steps.find((s) => s.name === "collect_aws")?.outcome).toBe("failed");
    expect(r1.capturedRun.steps.find((s) => s.name === "persist_post")).toBeUndefined();
    expect(await store.getManifest(r1.capturedRun.run_id)).toBeNull();
    expect((await store.getLedgerHead())?.run_id).toBe(one.run_id);
    expect(await store.getRunFailure(r1.capturedRun.run_id)).toMatchObject({
      run_id: r1.capturedRun.run_id,
      step: "collect_aws",
    });

    // 2. Abort during persist_post on the first snapshot put (before manifest): command/run/step report FAILED_POST, no manifest, ledger stays on run 1, failure marker recorded.
    estate.clock.advance(DAY_MS);
    installAwsMocks(estate.clock, estate.scenario);
    const paths2 = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const built2 = buildStages(estate.deps(3));
    const ctl2 = new AbortController();
    estate.bucket.failPut = (key) => {
      if (/\/snapshots\//.test(key) && !ctl2.signal.aborted) ctl2.abort(new Error("SIGTERM"));
      return null;
    };
    let r2: Awaited<ReturnType<typeof runViaCommand>>;
    try {
      r2 = await runViaCommand(estate, built2, paths2, ctl2.signal, "abort-snapshot-put");
    } finally {
      revive(estate);
    }
    expect(ctl2.signal.aborted).toBe(true);
    expect(r2.capturedRun.skipped).toBeUndefined();
    expect(r2.cmdOutcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "FAILED_POST" }) });
    expect(r2.capturedRun.state).toBe("FAILED_POST");
    expect(r2.capturedRun.summary.failed_step).toBe("persist_post");
    expect(r2.capturedRun.steps.find((s) => s.name === "persist_post")).toMatchObject({
      outcome: "failed",
      state: "FAILED_POST",
    });
    expect(await store.getManifest(r2.capturedRun.run_id)).toBeNull();
    expect((await store.getLedgerHead())?.run_id).toBe(one.run_id);
    expect(await store.getRunFailure(r2.capturedRun.run_id)).toMatchObject({
      run_id: r2.capturedRun.run_id,
      step: "persist_post",
    });

    // 3. Abort during persist_post after manifest write starts (on post.json): commit settles cleanly and command, step, manifest, ledger head, and failure marker all agree on COMPLETE.
    estate.clock.advance(DAY_MS);
    installAwsMocks(estate.clock, estate.scenario);
    const paths3 = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const built3 = buildStages(estate.deps(4));
    const ctl3 = new AbortController();
    estate.bucket.failPut = (key) => {
      if (/\.post\.json$/.test(key) && !ctl3.signal.aborted) ctl3.abort(new Error("SIGTERM"));
      return null;
    };
    let r3: Awaited<ReturnType<typeof runViaCommand>>;
    try {
      r3 = await runViaCommand(estate, built3, paths3, ctl3.signal, "abort-after-manifest");
    } finally {
      revive(estate);
    }
    expect(ctl3.signal.aborted).toBe(true);
    expect(r3.capturedRun.skipped).toBeUndefined();
    expect(r3.cmdOutcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "COMPLETE" }) });
    expect(r3.capturedRun.state).toBe("COMPLETE");
    expect(r3.capturedRun.summary.failed_step).toBeNull();
    expect(r3.capturedRun.steps.find((s) => s.name === "persist_post")).toMatchObject({
      outcome: "ok",
      state: "COMPLETE",
    });
    expect(r3.capturedRun.steps.find((s) => s.name === "agents")).toMatchObject({
      outcome: "skipped",
      note: "RUN_INTERRUPTED",
      state: "COMPLETE",
    });
    expect((await store.getManifest(r3.capturedRun.run_id))?.state).toBe("COMPLETE");
    expect(await store.getLedgerHead()).toMatchObject({ run_id: r3.capturedRun.run_id, state: "COMPLETE" });
    expect(await store.getRunFailure(r3.capturedRun.run_id)).toBeNull();
  }, 120_000);

  async function assertDelayedPostCommitAck(keyPattern: RegExp, delayMs: number, seed: string): Promise<void> {
    const estate = makeOfflineEstate();
    const store = storeOf(estate);
    const baseline = await runBaseline(estate, 1);
    expect(baseline.state).toBe("COMPLETE");

    estate.clock.advance(DAY_MS);
    installAwsMocks(estate.clock, estate.scenario);
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const built = buildStages(estate.deps(2));
    const stageDone = persistPostDone(built);
    const ctl = new AbortController();
    const origSend = estate.bucket.client.send.bind(estate.bucket.client);
    let reached!: () => void;
    const held = new Promise<void>((resolve) => {
      reached = resolve;
    });
    let matched = false;
    let replySettled = false;
    let replyDone: Promise<void> = Promise.resolve();
    estate.bucket.client.send = (async (command: unknown, options?: unknown) => {
      const reply = await origSend(command as never, options as never);
      if (!matched && command instanceof PutObjectCommand && keyPattern.test(command.input.Key ?? "")) {
        matched = true;
        ctl.abort(new Error("SIGTERM"));
        replyDone = new Promise<void>((resolve) => {
          setTimeout(() => {
            replySettled = true;
            resolve();
          }, delayMs);
        });
        reached();
        await replyDone;
      }
      return reply;
    }) as typeof estate.bucket.client.send;

    virtualTimers();
    try {
      let res: Awaited<ReturnType<typeof runViaCommand>>;
      try {
        let returned = false;
        const running = runViaCommand(estate, built, paths, ctl.signal, seed).finally(() => {
          returned = true;
        });
        await Promise.race([held, running]);
        await vi.advanceTimersByTimeAsync(DEFAULT_GRACE_MS - 1);
        expect(returned).toBe(false);
        await vi.advanceTimersByTimeAsync(1);
        res = await running;
      } finally {
        estate.bucket.client.send = origSend;
        revive(estate);
      }

      // Command exits on the 5 s stage grace BEFORE the 5,750 ms reply settles; command, summary, step,
      // manifest, ledger head, and absent failure marker must all agree on COMPLETE at return.
      expect(matched).toBe(true);
      expect(ctl.signal.aborted).toBe(true);
      expect(replySettled).toBe(false);
      expect(res.capturedRun.skipped).toBeUndefined();
      expect(res.cmdOutcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "COMPLETE" }) });
      expect(res.capturedRun.state).toBe("COMPLETE");
      expect(res.capturedRun.summary.state).toBe("COMPLETE");
      expect(res.capturedRun.summary.failed_step).toBeNull();
      expect(res.capturedRun.steps.find((s) => s.name === "persist_post")).toMatchObject({
        outcome: "ok",
        state: "COMPLETE",
        note: "RUN_INTERRUPTED",
      });
      expect(res.capturedRun.steps.find((s) => s.name === "agents")).toMatchObject({
        outcome: "skipped",
        state: "COMPLETE",
        note: "RUN_INTERRUPTED",
      });
      expect((await store.getManifest(res.capturedRun.run_id))?.state).toBe("COMPLETE");
      expect(await store.getLedgerHead()).toMatchObject({ run_id: res.capturedRun.run_id, state: "COMPLETE" });
      expect(await store.getRunFailure(res.capturedRun.run_id)).toBeNull();

      // After the delayed reply settles, command, summary, manifest, ledger head, and absent failure marker still agree.
      await vi.advanceTimersByTimeAsync(delayMs - DEFAULT_GRACE_MS);
      await replyDone;
      await stageDone();
      expect(replySettled).toBe(true);
      expect(res.capturedRun.state).toBe("COMPLETE");
      expect(res.capturedRun.summary.state).toBe("COMPLETE");
      expect(res.capturedRun.summary.failed_step).toBeNull();
      expect((await store.getManifest(res.capturedRun.run_id))?.state).toBe("COMPLETE");
      expect(await store.getLedgerHead()).toMatchObject({ run_id: res.capturedRun.run_id, state: "COMPLETE" });
      expect(await store.getRunFailure(res.capturedRun.run_id)).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  }

  it("preserves COMPLETE when cancellation arrives during a delayed ledger/head.json reply past stage grace", async () => {
    await assertDelayedPostCommitAck(/ledger\/head\.json$/, 5_750, "delayed-ledger-head-ack");
  }, 120_000);

  it("preserves COMPLETE when cancellation arrives during a delayed cases/current.json reply past stage grace", async () => {
    await assertDelayedPostCommitAck(/cases\/current\.json$/, 5_750, "delayed-cases-current-ack");
  }, 120_000);

  it("preserves COMPLETE when cancellation arrives near the 68 s stage wall and ledger acknowledgement lands within shutdown grace", async () => {
    const estate = makeOfflineEstate();
    const store = storeOf(estate);
    const ledger = new Ledger({
      logs: estate.group.client,
      store,
      instance_id: store.instance_id,
      clock: () => new Date(estate.clock.now()),
      log,
    });
    const baseline = await runBaseline(estate, 1);
    expect(baseline.state).toBe("COMPLETE");

    estate.clock.advance(DAY_MS);
    installAwsMocks(estate.clock, estate.scenario);
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const built = buildStages(estate.deps(2));
    const stageDone = persistPostDone(built);
    const ctl = new AbortController();
    const origLogsSend = estate.group.client.send.bind(estate.group.client);
    let reached!: () => void;
    const held = new Promise<void>((resolve) => {
      reached = resolve;
    });
    let matched = false;
    let replySettled = false;
    let wallBreachTimer: NodeJS.Timeout | undefined;
    estate.group.client.send = (async (command: unknown, options?: unknown) => {
      if (!matched && command instanceof PutLogEventsCommand) {
        matched = true;
        // Let the fake log group store the event first, then cancel 66,002 ms into the 68 s persist_post wall
        // and advance virtual time past the 68 s stage wall 2 s into the 5 s stage grace while holding the reply
        // for 5,750 ms (still well inside the 20 s command shutdown budget).
        const reply = await origLogsSend(command as never, options as never);
        estate.clock.advance(66_002);
        ctl.abort(new Error("SIGTERM"));
        wallBreachTimer = setTimeout(() => {
          estate.clock.advance(3_000);
        }, 2_000);
        await new Promise<void>((resolve) => {
          setTimeout(() => {
            replySettled = true;
            resolve();
          }, 5_750);
          reached();
        });
        return reply;
      }
      return await origLogsSend(command as never, options as never);
    }) as typeof estate.group.client.send;

    virtualTimers();
    try {
      let res: Awaited<ReturnType<typeof runViaCommand>>;
      try {
        let returned = false;
        const running = runViaCommand(estate, built, paths, ctl.signal, "delayed-ledger-stage-wall-overlap").finally(
          () => {
            returned = true;
          },
        );
        await Promise.race([held, running]);
        // The stage grace ends with the ledger write still open: the command waits for the commit to settle.
        await vi.advanceTimersByTimeAsync(DEFAULT_GRACE_MS);
        expect(returned).toBe(false);
        expect(replySettled).toBe(false);
        await vi.advanceTimersByTimeAsync(5_750 - DEFAULT_GRACE_MS);
        res = await running;
      } finally {
        if (wallBreachTimer !== undefined) clearTimeout(wallBreachTimer);
        estate.group.client.send = origLogsSend;
        revive(estate);
      }

      expect(matched).toBe(true);
      expect(ctl.signal.aborted).toBe(true);
      expect(replySettled).toBe(true);
      expect(res.capturedRun.skipped).toBeUndefined();
      expect(res.cmdOutcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "COMPLETE" }) });
      expect(res.capturedRun.state).toBe("COMPLETE");
      expect(res.capturedRun.summary.state).toBe("COMPLETE");
      expect(res.capturedRun.summary.failed_step).toBeNull();
      expect(res.capturedRun.steps.find((s) => s.name === "persist_post")).toMatchObject({
        outcome: "ok",
        state: "COMPLETE",
      });
      expect((await store.getManifest(res.capturedRun.run_id))?.state).toBe("COMPLETE");
      expect((await ledger.readStream(res.capturedRun.run_id)).record).toMatchObject({
        run_id: res.capturedRun.run_id,
        state: "COMPLETE",
      });
      expect(await store.getRunFailure(res.capturedRun.run_id)).toBeNull();

      await stageDone();
      expect(await store.getLedgerHead()).toMatchObject({ run_id: res.capturedRun.run_id, state: "COMPLETE" });
      expect(await store.getRunFailure(res.capturedRun.run_id)).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  }, 120_000);

  it("preserves COMPLETE without a failure marker when the persist_post stage wall expires after commit without cancellation", async () => {
    const estate = makeOfflineEstate();
    const store = storeOf(estate);
    const baseline = await runBaseline(estate, 1);
    expect(baseline.state).toBe("COMPLETE");

    estate.clock.advance(DAY_MS);
    installAwsMocks(estate.clock, estate.scenario);
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const built = buildStages(estate.deps(2));
    const ctl = new AbortController();
    const origSend = estate.bucket.client.send.bind(estate.bucket.client);
    let advanced = false;
    estate.bucket.client.send = (async (command: unknown, options?: unknown) => {
      const reply = await origSend(command as never, options as never);
      if (!advanced && command instanceof PutObjectCommand && /ledger\/head\.json$/.test(command.input.Key ?? "")) {
        advanced = true;
        // Advance past the 68 s persist_post wall AFTER manifest and ledger have committed, without parent abort.
        estate.clock.advance(75_000);
      }
      return reply;
    }) as typeof estate.bucket.client.send;

    let res: Awaited<ReturnType<typeof runViaCommand>>;
    try {
      res = await runViaCommand(estate, built, paths, ctl.signal, "non-cancel-wall-breach-after-commit");
    } finally {
      estate.bucket.client.send = origSend;
      revive(estate);
    }

    expect(advanced).toBe(true);
    expect(ctl.signal.aborted).toBe(false);
    expect(res.capturedRun.skipped).toBeUndefined();
    expect(res.cmdOutcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "COMPLETE" }) });
    expect(res.capturedRun.state).toBe("COMPLETE");
    expect(res.capturedRun.summary.state).toBe("COMPLETE");
    expect(res.capturedRun.summary.failed_step).toBeNull();
    expect(res.capturedRun.steps.find((s) => s.name === "persist_post")).toMatchObject({
      outcome: "ok",
      state: "COMPLETE",
    });
    expect((await store.getManifest(res.capturedRun.run_id))?.state).toBe("COMPLETE");
    expect(await store.getLedgerHead()).toMatchObject({ run_id: res.capturedRun.run_id, state: "COMPLETE" });
    expect(await store.getRunFailure(res.capturedRun.run_id)).toBeNull();
  }, 120_000);

  it("fails closed when CloudWatch Logs returns rejectedLogEventsInfo on the ledger put during cancellation", async () => {
    const estate = makeOfflineEstate();
    const store = storeOf(estate);
    const ledger = new Ledger({
      logs: estate.group.client,
      store,
      instance_id: store.instance_id,
      clock: () => new Date(estate.clock.now()),
      log,
    });
    const baseline = await runBaseline(estate, 1);
    expect(baseline.state).toBe("COMPLETE");

    estate.clock.advance(DAY_MS);
    installAwsMocks(estate.clock, estate.scenario);
    const paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
    const built = buildStages(estate.deps(2));
    const ctl = new AbortController();
    const origLogsSend = estate.group.client.send.bind(estate.group.client);
    let refused = false;
    estate.group.client.send = (async (command: unknown, options?: unknown) => {
      if (!refused && command instanceof PutLogEventsCommand) {
        refused = true;
        ctl.abort(new Error("SIGTERM"));
        // Simulate CloudWatch Logs explicitly rejecting the run's only ledger event while leaving the stream empty.
        return {
          nextSequenceToken: "1",
          rejectedLogEventsInfo: { tooNewLogEventStartIndex: 0 },
        };
      }
      return await origLogsSend(command as never, options as never);
    }) as typeof estate.group.client.send;

    let res: Awaited<ReturnType<typeof runViaCommand>>;
    try {
      res = await runViaCommand(estate, built, paths, ctl.signal, "rejected-log-events-refusal");
    } finally {
      estate.group.client.send = origLogsSend;
      revive(estate);
    }

    expect(refused).toBe(true);
    expect(ctl.signal.aborted).toBe(true);
    expect(res.capturedRun.skipped).toBeUndefined();
    expect(res.cmdOutcome).toEqual({ kind: "run", outcome: expect.objectContaining({ state: "FAILED_POST" }) });
    expect(res.capturedRun.state).toBe("FAILED_POST");
    expect(res.capturedRun.summary.failed_step).toBe("persist_post");
    expect(res.capturedRun.artifacts.committed).not.toBe(true);
    expect((await ledger.readStream(res.capturedRun.run_id)).record).toBeNull();
    expect((await ledger.readStream(res.capturedRun.run_id)).events).toBe(0);
    expect((await store.getLedgerHead())?.run_id).toBe(baseline.run_id);
    expect(await store.getRunFailure(res.capturedRun.run_id)).toMatchObject({
      run_id: res.capturedRun.run_id,
      step: "persist_post",
    });
  }, 120_000);
});
