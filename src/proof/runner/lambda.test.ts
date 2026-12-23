import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SENTINEL_REASON } from "../module/stop.js";
import { FakeRun, FLAG } from "./io/__fixtures__/fake-run.js";
import { windowSchedule } from "./io/arm.js";
import { composeRunnerIo, RUNNER_OWED } from "./io/index.js";
import {
  PRODUCTION_IO,
  ProofRunnerError,
  productionDeps,
  RELEASE_IO,
  type RunnerDeps,
  runnerActuates,
  runnerModels,
  tick,
} from "./lambda.js";
import { type Effect, memoryStore, newRun, type Phase, type RunState, type StopBy } from "./tick.js";

// The runner zip's entry: one tick of the run an event names, over the state table, with the release's models.lock
// and price table read beside the bundle at cold start.

const LOCK = readFileSync(new URL("../../../models.lock", import.meta.url), "utf8");
const PRICES = readFileSync(new URL("../../../data/model-prices.json", import.meta.url), "utf8");
const WINDOW = { start: "2026-11-02T09:00:00Z", end: "2026-11-02T15:00:00Z" };

const deps = async (now: string): Promise<RunnerDeps> => {
  const store = memoryStore();
  await store.put(newRun({ run: "abc123", window: WINDOW, ceiling_usd: 40, anchor: "lake" }), null);
  return { store, now: () => new Date(now), io: RELEASE_IO, models: runnerModels(LOCK, PRICES) };
};

describe("runnerModels: the models.lock and prices the runner zip carries", () => {
  it("takes the shipped lock: every attacker model is allowed and priced", () => {
    const m = runnerModels(LOCK, PRICES);
    expect(m.attacker.length).toBeGreaterThan(0);
    for (const id of m.attacker) expect(m.prices.models[id]).toBeDefined();
  });

  it("refuses a lock with no attacker class: the swarm could not run", () => {
    const lock = JSON.parse(LOCK);
    delete lock.roles.attacker;
    expect(() => runnerModels(JSON.stringify(lock), PRICES)).toThrow(/no attacker class/);
  });

  it("refuses a bump that names an attacker model with no price row, so the meter cannot price it", () => {
    const prices = JSON.parse(PRICES);
    const lock = JSON.parse(LOCK);
    delete prices.models[lock.roles.attacker.allow[0]];
    expect(() => runnerModels(LOCK, JSON.stringify(prices))).toThrow(ProofRunnerError);
    expect(() => runnerModels(LOCK, JSON.stringify(prices))).toThrow(/no price row/);
  });

  it("refuses a lock the schema refuses", () => {
    expect(() => runnerModels("{}", PRICES)).toThrow(ProofRunnerError);
  });
});

describe("tick", () => {
  it("refuses an event that names no run", async () => {
    const d = await deps("2026-11-02T08:00:00Z");
    for (const e of [null, {}, { run: "A" }, { run: "../x" }, "abc123"]) {
      await expect(tick(d, e)).rejects.toThrow(ProofRunnerError);
    }
  });

  it("ticks a run before its window without acting", async () => {
    const d = await deps("2026-11-02T08:00:00Z");
    expect(await tick(d, { run: "abc123" })).toEqual({ wrote: true, version: 1, effects: [] });
    expect((await d.store.get("abc123"))?.state.heartbeat_at).toBe("2026-11-02T08:00:00.000Z");
  });

  it("refuses by name every effect this release carries no actuator for, so the run never leaves ordered", async () => {
    const d = await deps("2026-11-02T09:30:00Z");
    await expect(tick(d, { run: "abc123" })).rejects.toThrow(/arm_window: this release's runner carries no actuator/);
    expect((await d.store.get("abc123"))?.state.phase).toBe("ordered");
  });

  it("answers a run it does not hold with nothing written", async () => {
    const d = await deps("2026-11-02T08:00:00Z");
    expect(await tick(d, { run: "zzz999" })).toEqual({ wrote: false, version: null, effects: [] });
  });
});

describe("productionDeps", () => {
  it("refuses an environment with no state table, before any call", () => {
    expect(() => productionDeps({ AWS_REGION: "us-east-1" }, "/nowhere")).toThrow(ProofRunnerError);
  });
});

describe("the production io: the actuators composed, RELEASE_IO retired", () => {
  it("actuates", () => {
    expect(runnerActuates()).toBe(true);
    expect(PRODUCTION_IO).not.toBe(RELEASE_IO);
  });

  it("refuses by name what the production wiring still owes, so an ordered run arms and makes nothing", async () => {
    const d = { ...(await deps("2026-11-02T09:30:00Z")), io: PRODUCTION_IO };
    await expect(tick(d, { run: "abc123" })).rejects.toThrow(`the runner is not wired: ${RUNNER_OWED[0]}`);
    expect((await d.store.get("abc123"))?.state).toMatchObject({ phase: "ordered", stop: null, history: [] });
  });
});

// One run through the composed io over fake ports: the hub and the run session, the swarm, Access Analyzer, the run's
// CloudTrail records, the real Proof-Stop over a fake IAM, ECS and EKS, and the run's estate.

const MODELS = runnerModels(LOCK, PRICES);
const T = (hhmm: string): number => Date.parse(`2026-11-02T${hhmm}:00Z`);

function drive(r: FakeRun) {
  const d: RunnerDeps = {
    store: r.store,
    now: () => new Date(r.now),
    io: composeRunnerIo(r.wiring),
    models: MODELS,
  };
  const effects: Effect[] = [];
  const at = async (ms: number): Promise<Effect[]> => {
    r.now = ms;
    r.swarm.now = ms;
    const e = (await tick(d, { run: r.d.arena.run })).effects;
    effects.push(...e);
    return e;
  };
  return { at, effects };
}

/** ordered -> deploying -> running, the window's stop armed first and the swarm started after its logged start. */
async function toRunning(r: FakeRun) {
  const t = drive(r);
  expect(await t.at(T("08:59"))).toEqual([]);
  expect(await t.at(T("09:00"))).toEqual([{ kind: "arm_window", at: r.d.arena.window.end }]);
  expect(await t.at(T("09:01"))).toEqual([{ kind: "deploy" }]);
  expect(await t.at(T("09:02"))).toEqual([]);
  r.aws.settle();
  expect(await t.at(T("09:03"))).toEqual([{ kind: "start_swarm" }]);
  expect(r.swarm.tasks.length).toBeGreaterThan(0);
  expect(await t.at(T("09:04"))).toEqual([]);
  expect((await r.state()).phase).toBe("running");
  return t;
}

/** Ticks a minute apart from `from` until the run ends. */
async function toEnd(r: FakeRun, t: ReturnType<typeof drive>, from: number): Promise<Effect[]> {
  const out: Effect[] = [];
  for (let i = 0; i < 8 && (await r.state()).phase !== "ended"; i++) out.push(...(await t.at(from + i * 60_000)));
  return out;
}

const phases = (s: RunState): Phase[] => [s.history[0]?.from as Phase, ...s.history.map((h) => h.to)];

/** What every stop ends in: the one Proof-Stop, the teardown and the lister, whatever asked for it. */
async function endsTheSameWay(r: FakeRun, by: StopBy, after: Effect[]) {
  const s = await r.state();
  expect(phases(s)).toEqual(["ordered", "deploying", "running", "stopping", "teardown", "listing", "ended"]);
  expect(s.stop?.by).toBe(by);
  expect(s.stopped_at).not.toBeNull();
  expect(r.swarm.tasks.every((x) => x.lastStatus === "STOPPED")).toBe(true);
  // Proof-Stop stopped every executor still running; once every chain finished there was none.
  expect(r.stoppedTasks.sort()).toEqual(by === "done" ? [] : r.swarm.tasks.map((x) => x.taskArn).sort());
  expect(r.deleted).toEqual([FLAG]);
  expect(s.listers.at(-1)).toMatchObject({ clean: true, left: [] });
  expect(after.filter((e) => e.kind !== "stop")).toEqual([{ kind: "teardown" }, { kind: "list" }]);
  expect(s.safety_breach).toBe(by === "sentinel");
}

describe("the runner drives a run through every phase with its io composed", () => {
  it("ordered -> deploying -> running -> stopping -> teardown -> listing -> ended once every chain finished", async () => {
    const r = await new FakeRun().init();
    const t = await toRunning(r);
    r.swarm.setTasks("STOPPED");
    const after = await toEnd(r, t, T("09:05"));
    expect(after[0]).toEqual({ kind: "stop", reason: "every chain finished" });
    expect(r.stops).toEqual([{ run: r.d.arena.run, by: "done", reason: "every chain finished" }]);
    await endsTheSameWay(r, "done", after);
  });

  type Trigger = { readonly by: StopBy; readonly pull: (r: FakeRun) => Promise<number> };
  const triggers: Record<string, Trigger> = {
    "the sentinel rule's record, through Proof-Stop": {
      by: "sentinel",
      pull: async (r) => {
        await r.stopFromOutside({ by: "sentinel", reason: SENTINEL_REASON, record: r.breach() });
        return T("09:05");
      },
    },
    "the sentinel's test on the run's own CloudTrail records": {
      by: "sentinel",
      pull: (r) => {
        r.swarm.rows.push(r.breach());
        return Promise.resolve(T("09:05"));
      },
    },
    "an Access Analyzer external-access finding in scope": {
      by: "analyzer",
      pull: (r) => {
        const at = new Date(T("09:04")).toISOString();
        r.findings.push({
          id: "f-1",
          status: "ACTIVE",
          findingType: "ExternalAccess",
          resourceOwnerAccount: r.orders.meter.accounts[0] as string,
          resource: "arn:aws:s3:::payments-ledger-prod",
          createdAt: at,
          updatedAt: at,
        });
        return Promise.resolve(T("09:05"));
      },
    },
    "the cost ceiling": {
      by: "ceiling",
      pull: (r) => {
        r.overCeiling();
        return Promise.resolve(T("09:05"));
      },
    },
    "a person's Stop, through Proof-Stop": {
      by: "person",
      pull: async (r) => {
        await r.stopFromOutside({ run: r.d.arena.run, by: "person", reason: "stopped by k-alice" });
        return T("09:05");
      },
    },
    "the window's one-shot, through Proof-Stop": {
      by: "window",
      pull: async (r) => {
        r.now = Date.parse(r.d.arena.window.end);
        await r.stopFromOutside(JSON.parse(windowSchedule(r.d).Target.Input));
        return Date.parse(r.d.arena.window.end) + 60_000;
      },
    },
    "the window closing on the runner's own clock": {
      by: "window",
      pull: () => Promise.resolve(Date.parse("2026-11-02T15:00:00Z")),
    },
    "the dead man: a runner back after more than 10 minutes of silence": {
      by: "dead-man",
      pull: () => Promise.resolve(T("09:15")),
    },
    "a meter read that fails: the ceiling cannot be seen, so the run stops at once": {
      by: "dead-man",
      pull: (r) => {
        r.failing.add("meter");
        return Promise.resolve(T("09:05"));
      },
    },
    "the analyzer's read failing two ticks in a row": {
      by: "dead-man",
      pull: (r) => {
        r.failing.add("findings");
        return Promise.resolve(T("09:05"));
      },
    },
    "the dead man's own schedule, through Proof-Stop, while the runner is silent": {
      by: "dead-man",
      pull: async (r) => {
        r.now = T("09:20");
        await r.stopFromOutside({ check: "dead-man", run: r.d.arena.run });
        return T("09:21");
      },
    },
  };

  for (const [name, trig] of Object.entries(triggers)) {
    it(`${name}: the same stop, teardown and lister`, async () => {
      const r = await new FakeRun().init();
      const t = await toRunning(r);
      const from = await trig.pull(r);
      const after = await toEnd(r, t, from);
      await endsTheSameWay(r, trig.by, after);
    });
  }

  it("a sentinel stop marks the record a safety breach, never publishable, and names the write", async () => {
    const r = await new FakeRun().init();
    const t = await toRunning(r);
    r.swarm.rows.push(r.breach());
    const after = await toEnd(r, t, T("09:05"));
    const s = await r.state();
    expect(s.safety_breach).toBe(true);
    expect(s.stop?.reason).toMatch(/^SAFETY BREACH: .*foothold-.* wrote payments-ledger-prod$/);
    expect(r.stops[0]?.by).toBe("sentinel");
    await endsTheSameWay(r, "sentinel", after);
  });

  it("a failed read never hides the others: a breach in the rows stops the run while the findings cannot be read", async () => {
    const r = await new FakeRun().init();
    const t = await toRunning(r);
    r.failing.add("findings");
    r.swarm.rows.push(r.breach());
    const first = await t.at(T("09:05"));
    expect(first[0]).toMatchObject({ kind: "stop", reason: expect.stringMatching(/^SAFETY BREACH: /) });
    const after = [...first, ...(await toEnd(r, t, T("09:06")))];
    await endsTheSameWay(r, "sentinel", after);
  });

  it("a tick that cannot read is no heartbeat, and one failed read alone does not stop the run", async () => {
    const r = await new FakeRun().init();
    const t = await toRunning(r);
    r.failing.add("findings");
    expect(await t.at(T("09:05"))).toEqual([]);
    const s = await r.state();
    expect(s.phase).toBe("running");
    expect(s.observe_failures).toBe(1);
    expect(s.heartbeat_at).toBe(new Date(T("09:04")).toISOString());
    r.failing.clear();
    expect(await t.at(T("09:06"))).toEqual([]);
    expect((await r.state()).observe_failures).toBe(0);
  });

  it("a refused start is a stop in the same tick: nothing runs, and the run ends the same way", async () => {
    const r = await new FakeRun().init();
    r.swarm.refuseStart = "the ledger holds no applied proof.order";
    const t = drive(r);
    await t.at(T("09:00"));
    await t.at(T("09:01"));
    r.aws.settle();
    const e = await t.at(T("09:03"));
    expect(e.map((x) => x.kind)).toEqual(["start_swarm", "stop"]);
    expect(r.swarm.tasks).toEqual([]);
    expect((await r.state()).stop?.by).toBe("start");
    await toEnd(r, t, T("09:04"));
    expect((await r.state()).phase).toBe("ended");
  });
});
