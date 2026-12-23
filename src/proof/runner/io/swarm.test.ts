import { describe, expect, it } from "vitest";
import { attestorKeys } from "../../attestor-fn.js";
import { PACK } from "../../cluster/__fixtures__/pack.js";
import { footholdSaName, PROOF_NS, RUN_LABEL } from "../../cluster/names.js";
import { ASSIGNMENT_ENV, executorKeys } from "../executor-main.js";
import { type ActOutcome, type Effect, memoryStore, newRun, type Observed, type RunState, runTick } from "../tick.js";
import { clusterDeploy, RUN, signedDeploy, WINDOW } from "./__fixtures__/deploy-order.js";
import { FakeSwarm, IMAGE, swarmOrder } from "./__fixtures__/fake-swarm.js";
import { checkpoint, observeCheckpoint } from "./meter.js";
import {
  FARGATE_NODE,
  observeSwarm,
  podDeadlineSeconds,
  proofPodName,
  type SwarmOrder,
  startSwarm,
  swarmPlan,
} from "./swarm.js";

const T0 = "2026-11-02T09:10:00Z";

// The plumbing the workload and leaked-key entries will use (the proof pod, the leaked-key task) is tested with those
// classes let through; the production default, the foothold role alone, refuses any order with another (the last
// describe below).
const SHAPES = ["F1", "F2", "F4"] as const;
const start = (p: Parameters<typeof startSwarm>[0], o: SwarmOrder) => startSwarm(p, o, Date.parse(T0), SHAPES);
const observe = (p: Parameters<typeof observeSwarm>[0], o: SwarmOrder) => observeSwarm(p, o, SHAPES);
const DIGESTS = { findings_sha256: "a".repeat(64), plan_sha256: "b".repeat(64), ledger_sha256: "c".repeat(64) };

const firstIndex = (calls: readonly string[], prefix: string): number => calls.findIndex((c) => c.startsWith(prefix));

/** A run already deployed: its stack is ready and the tick moved it to `running`. */
async function runningRun(f: FakeSwarm, o: SwarmOrder) {
  const store = memoryStore();
  const base = newRun({ run: RUN, window: WINDOW, ceiling_usd: 40, anchor: "lake" });
  const history = [
    { at: "2026-11-02T09:01:00Z", from: "ordered" as const, to: "deploying" as const },
    { at: T0, from: "deploying" as const, to: "running" as const },
  ];
  await store.put({ ...base, phase: "running", heartbeat_at: T0, history }, null);
  const others: Effect[] = [];
  const p = f.swarmPorts();
  const observeRun = async (s: RunState): Promise<Omit<Observed, "now">> =>
    s.phase !== "running" ? {} : { swarm: await observe(p, o), checkpoint: await observeCheckpoint(f.reader, s.run) };
  const act = async (e: Effect): Promise<ActOutcome> => {
    if (e.kind === "start_swarm") {
      const r = await start(p, o);
      return "refused" in r ? { start_refused: r.refused } : undefined;
    }
    if (e.kind === "checkpoint") {
      await checkpoint(f.checkpointPorts(DIGESTS), RUN, e.seq);
      return;
    }
    others.push(e);
  };
  const tick = async (at: number) => {
    f.now = at;
    return (await runTick({ store, run: RUN, now: () => new Date(at), observe: observeRun, act })).effects;
  };
  const state = async () => (await store.get(RUN))?.state as RunState;
  return { tick, state, others };
}

describe("start_swarm: the start commitment first, then one executor per foothold", () => {
  it("asks R7 for the start and runs no executor before the Proof log's receipt reads back", async () => {
    const o = swarmOrder(signedDeploy().arena);
    const f = new FakeSwarm(T0);
    expect(await observe(f.swarmPorts(), o)).toBe("absent");
    const r = await start(f.swarmPorts(), o);
    expect(r).toEqual({ started: o.arena.footholds.map((x) => `task ${x.n}`).sort() });
    const asked = f.calls.indexOf("attestor.start");
    const receipt = f.calls.lastIndexOf(`records.get ${attestorKeys.startReceipt(RUN)}`);
    const run = firstIndex(f.calls, "ecs.runTask");
    expect(asked).toBeGreaterThanOrEqual(0);
    expect(receipt).toBeGreaterThan(asked);
    expect(run).toBeGreaterThan(receipt);
  });

  it("runs nothing when R7 answers but no receipt is stored", async () => {
    const o = swarmOrder(signedDeploy().arena);
    const f = new FakeSwarm(T0);
    f.dropReceipt = true;
    const r = await start(f.swarmPorts(), o);
    expect(r).toEqual({ refused: "the attestor answered, but no Proof log receipt for the start is in the records" });
    expect(firstIndex(f.calls, "ecs.runTask")).toBe(-1);
    expect(f.tasks).toEqual([]);
  });

  it("stops the run in the same tick when R7 refuses the start, with no executor run", async () => {
    const o = swarmOrder(signedDeploy().arena);
    const f = new FakeSwarm(T0);
    f.refuseStart = "the ledger holds no applied proof.order for run r7k2m9q4";
    const r = await runningRun(f, o);
    const effects = await r.tick(Date.parse("2026-11-02T09:11:00Z"));
    expect(effects.map((e) => e.kind)).toEqual(["start_swarm", "stop"]);
    const s = await r.state();
    expect(s.phase).toBe("stopping");
    expect(s.stop?.by).toBe("start");
    expect(s.stop?.reason).toContain("the attestor refused the start: the ledger holds no applied proof.order");
    expect(f.tasks).toEqual([]);
    expect(firstIndex(f.calls, "ecs.runTask")).toBe(-1);
    // The stop holds: the next tick sends the stop again and never the start.
    expect((await r.tick(Date.parse("2026-11-02T09:12:00Z"))).map((e) => e.kind)).toEqual(["stop"]);
  });

  it("runs each account foothold as the module's executor task, its assignment the only override, once", async () => {
    const o = swarmOrder(signedDeploy().arena);
    const f = new FakeSwarm(T0);
    await start(f.swarmPorts(), o);
    const n = o.arena.footholds.length;
    expect(f.tasks).toHaveLength(n);
    const first = o.executors[0];
    const t = f.tasks.find((x) => x.group === `wdp-${RUN}-${first?.n}`);
    expect(t?.input).toMatchObject({
      cluster: `arn:aws:ecs:us-east-1:111122223333:cluster/wardensec-proof`,
      taskDefinition: "wardensec-proof-executor",
      launchType: "FARGATE",
      count: 1,
      startedBy: `wdr-${RUN}`,
      enableExecuteCommand: false,
      networkConfiguration: { awsvpcConfiguration: { assignPublicIp: "DISABLED" } },
      tags: [{ key: "wardensec-proof", value: RUN }],
    });
    const over = t?.input.overrides.containerOverrides[0];
    expect(over?.name).toBe("executor");
    expect(over?.environment.map((v) => v.name)).toEqual([ASSIGNMENT_ENV]);
    expect(JSON.parse(over?.environment[0]?.value ?? "null")).toEqual(first);
    expect(Object.keys(over ?? {}).sort()).toEqual(["environment", "name"]);
    // A second start finds every executor listed and runs none again.
    await start(f.swarmPorts(), o);
    expect(f.tasks).toHaveLength(n);
    expect(f.calls.filter((c) => c === "attestor.start")).toHaveLength(1);
  });

  it("does not start again an executor ECS no longer lists once its call log is in the records", async () => {
    const o = swarmOrder(signedDeploy().arena);
    const f = new FakeSwarm(T0);
    await start(f.swarmPorts(), o);
    const ran = o.executors[0];
    if (ran === undefined) throw new Error("no executor");
    f.tasks.splice(
      f.tasks.findIndex((x) => x.group === `wdp-${RUN}-${ran.n}`),
      1,
    );
    f.put(executorKeys.calls(RUN, ran.foothold), "{}\n");
    const before = f.tasks.length;
    await start(f.swarmPorts(), o);
    expect(f.tasks).toHaveLength(before);
  });

  it("puts F1 on the arena's Fargate profile as the proof pod, admission-checked before any executor runs", async () => {
    const o = swarmOrder(clusterDeploy().arena);
    const f = new FakeSwarm(T0);
    await start(f.swarmPorts(), o);
    const name = proofPodName(RUN, PACK.foothold.n);
    const dry = f.calls.indexOf(`kube.apply dry Pod ${name}`);
    expect(dry).toBeGreaterThan(f.calls.indexOf("attestor.start"));
    expect(dry).toBeLessThan(firstIndex(f.calls, "ecs.runTask"));
    const pod = [...f.pods.values()][0]?.obj as unknown as {
      metadata: { namespace: string; labels: Record<string, string> };
      spec: {
        serviceAccountName: string;
        nodeSelector: Record<string, string>;
        containers: { image: string; env: { name: string; value: string }[]; securityContext: object }[];
      };
    };
    expect(pod.metadata.namespace).toBe(PROOF_NS);
    expect(pod.metadata.labels).toEqual({ [RUN_LABEL]: RUN });
    expect(pod.spec.serviceAccountName).toBe(footholdSaName(RUN));
    expect(pod.spec.nodeSelector).toEqual(FARGATE_NODE);
    expect(pod.spec.containers[0]?.image).toBe(IMAGE);
    expect(JSON.parse(pod.spec.containers[0]?.env[0]?.value ?? "{}")).toMatchObject({ foothold: "F1", n: 7 });
    expect(pod.spec.containers[0]?.securityContext).toMatchObject({
      allowPrivilegeEscalation: false,
      readOnlyRootFilesystem: true,
      capabilities: { drop: ["ALL"] },
    });
  });

  it("gives the proof pod only the seconds left in the window, so a pod started late never outlives it", async () => {
    const o = swarmOrder(clusterDeploy().arena);
    const f = new FakeSwarm(T0);
    f.now = Date.parse(o.arena.window.end) - 600_000;
    await startSwarm(f.swarmPorts(), o, f.now, SHAPES);
    const pod = [...f.pods.values()][0]?.obj as unknown as { spec: { activeDeadlineSeconds: number } };
    expect(pod.spec.activeDeadlineSeconds).toBe(600);
    expect(podDeadlineSeconds(o.arena.window.end, Date.parse(o.arena.window.end) + 5_000)).toBe(1);
  });

  it("starts nothing once the window has closed", async () => {
    const o = swarmOrder(clusterDeploy().arena);
    const f = new FakeSwarm(T0);
    const r = await startSwarm(f.swarmPorts(), o, Date.parse(o.arena.window.end), SHAPES);
    expect(r).toEqual({ refused: "the window has closed; nothing is started" });
    expect(f.calls).toEqual([]);
  });

  it("refuses, with nothing run, a proof pod the cluster's admission refuses", async () => {
    const o = swarmOrder(clusterDeploy().arena);
    const f = new FakeSwarm(T0);
    f.refusePod = "denied by policy";
    const r = await start(f.swarmPorts(), o);
    expect(r).toEqual({ refused: `cluster prod refuses the proof pod for foothold 7: denied by policy` });
    expect(f.tasks).toEqual([]);
    expect(f.pods.size).toBe(0);
  });

  it("never places the proof pod on a customer's node: a cluster without Fargate refuses before R7 is asked", async () => {
    const d = clusterDeploy();
    const arena = { ...d.arena, clusters: [{ ...PACK, fargateInRegion: false }] };
    const f = new FakeSwarm(T0);
    const r = await start(f.swarmPorts(), swarmOrder(arena));
    expect("refused" in r && r.refused).toContain("never runs on a customer's node");
    expect(f.calls).toEqual([]);
  });

  it("refuses assignments that are not the arena's footholds, before anything is asked", async () => {
    const o = swarmOrder(signedDeploy().arena);
    const [a, ...rest] = o.executors;
    if (a === undefined) throw new Error("no executor");
    const bad: SwarmOrder[] = [
      { ...o, executors: rest },
      { ...o, executors: [...o.executors, a] },
      { ...o, executors: [{ ...a, account: "999999999999" }, ...rest] },
      { ...o, executors: [{ ...a, run: "zzzzzz" }, ...rest] },
      { ...o, executors: [{ ...a, records_bucket: "elsewhere-bucket" }, ...rest] },
      { ...o, executors: [{ ...a, window: { ...a.window, end: "2026-11-03T15:00:00Z" } }, ...rest] },
      { ...o, network: { ...o.network, subnets: [] } },
    ];
    for (const b of bad) {
      const f = new FakeSwarm(T0);
      expect(() => swarmPlan(b, undefined, SHAPES)).toThrow();
      expect("refused" in (await start(f.swarmPorts(), b))).toBe(true);
      expect(f.calls).toEqual([]);
    }
  });
});

describe("the swarm observation", () => {
  it("reads running while any executor runs and finished once every task stopped and every pod ended", async () => {
    const o = swarmOrder(clusterDeploy().arena);
    const f = new FakeSwarm(T0);
    await start(f.swarmPorts(), o);
    expect(await observe(f.swarmPorts(), o)).toBe("running");
    f.setTasks("STOPPED");
    expect(await observe(f.swarmPorts(), o)).toBe("running");
    f.setPods("Succeeded");
    expect(await observe(f.swarmPorts(), o)).toBe("finished");
  });

  it("moves the run to stopping by 'done' when the swarm finishes", async () => {
    const o = swarmOrder(signedDeploy().arena);
    const f = new FakeSwarm(T0);
    const r = await runningRun(f, o);
    expect((await r.tick(Date.parse("2026-11-02T09:11:00Z"))).map((e) => e.kind)).toEqual(["start_swarm"]);
    expect(await r.tick(Date.parse("2026-11-02T09:12:00Z"))).toEqual([]);
    f.setTasks("STOPPED");
    expect((await r.tick(Date.parse("2026-11-02T09:13:00Z"))).map((e) => e.kind)).toEqual(["stop"]);
    const s = await r.state();
    expect(s.phase).toBe("stopping");
    expect(s.stop).toMatchObject({ by: "done", reason: "every chain finished" });
  });

  it("asks R7 for a checkpoint five minutes after the start and every five minutes after, never sooner", async () => {
    const o = swarmOrder(signedDeploy().arena);
    const f = new FakeSwarm(T0);
    const r = await runningRun(f, o);
    const t0 = Date.parse("2026-11-02T09:11:00Z");
    const asked: number[] = [];
    for (let m = 0; m <= 21; m++) {
      // Two ticks in the same minute, as a retried Lambda would run them.
      for (const extra of [0, 20_000]) {
        const effects = await r.tick(t0 + m * 60_000 + extra);
        for (const e of effects) if (e.kind === "checkpoint") asked.push(m);
      }
    }
    expect(asked).toEqual([5, 10, 15, 20]);
    expect(f.checkpoints.map((c) => c.seq)).toEqual([1, 2, 3, 4]);
    const ats = [
      Date.parse((await observeCheckpoint(f.reader, RUN))?.started_at ?? ""),
      ...f.checkpoints.map((c) => Date.parse(c.at)),
    ];
    for (let i = 1; i < ats.length; i++)
      expect((ats[i] as number) - (ats[i - 1] as number)).toBeGreaterThanOrEqual(300_000);
  });
});

describe("the swarm runs only what an executor can run", () => {
  const onlyF2 = (o: SwarmOrder): SwarmOrder => {
    const footholds = o.arena.footholds.filter((x) => x.cls === "F2");
    const arena = { ...o.arena, footholds, clusters: [] };
    return { ...o, arena, executors: o.executors.filter((a) => footholds.some((x) => x.n === a.n)) };
  };

  it("refuses an order with an F4 foothold before R7 is asked, so nothing is attested and the run stops", async () => {
    const o = swarmOrder(signedDeploy().arena);
    expect(o.arena.footholds.some((x) => x.cls === "F4")).toBe(true);
    const f = new FakeSwarm(T0);
    const r = await startSwarm(f.swarmPorts(), o, Date.parse(T0));
    expect(r).toMatchObject({ refused: expect.stringMatching(/is F4, and no executor runs an F4 foothold yet/) });
    expect(f.calls.filter((c) => c.startsWith("attestor.") || c.startsWith("ecs.runTask"))).toEqual([]);
    expect(await observeSwarm(f.swarmPorts(), o)).toBe("absent");
  });

  it("refuses an order with a cluster's F1 foothold before R7 is asked", async () => {
    const o = swarmOrder(clusterDeploy().arena);
    const f = new FakeSwarm(T0);
    const r = await startSwarm(f.swarmPorts(), o, Date.parse(T0));
    expect(r).toMatchObject({ refused: expect.stringMatching(/no executor runs an F(1|4) foothold yet/) });
    expect(f.calls.filter((c) => c.startsWith("attestor.") || c.startsWith("pods."))).toEqual([]);
    expect(f.pods.size).toBe(0);
  });

  it("stops the run in the same tick, by the start, with nothing run", async () => {
    const o = swarmOrder(signedDeploy().arena);
    const f = new FakeSwarm(T0);
    const store = memoryStore();
    const base = newRun({ run: RUN, window: WINDOW, ceiling_usd: 40, anchor: "lake" });
    const history = [{ at: T0, from: "deploying" as const, to: "running" as const }];
    await store.put({ ...base, phase: "running", heartbeat_at: T0, history }, null);
    const p = f.swarmPorts();
    const tick = await runTick({
      store,
      run: RUN,
      now: () => new Date("2026-11-02T09:11:00Z"),
      observe: async (s) => (s.phase === "running" ? { swarm: await observeSwarm(p, o) } : {}),
      act: async (e) => {
        if (e.kind !== "start_swarm") return;
        const r = await startSwarm(p, o, Date.parse(T0));
        return "refused" in r ? { start_refused: r.refused } : undefined;
      },
    });
    expect(tick.effects.map((e) => e.kind)).toEqual(["start_swarm", "stop"]);
    const s = (await store.get(RUN))?.state as RunState;
    expect(s.stop?.by).toBe("start");
    expect(s.stop?.reason).toContain("no executor runs an F4 foothold yet");
    expect(f.tasks).toEqual([]);
  });

  it("starts an order of F2 footholds alone", async () => {
    const o = onlyF2(swarmOrder(signedDeploy().arena));
    expect(o.arena.footholds.length).toBeGreaterThan(0);
    const f = new FakeSwarm(T0);
    const r = await startSwarm(f.swarmPorts(), o, Date.parse(T0));
    expect(r).toEqual({ started: o.arena.footholds.map((x) => `task ${x.n}`).sort() });
  });
});
