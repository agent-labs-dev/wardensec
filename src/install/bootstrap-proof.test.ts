import { describe, expect, it } from "vitest";
import { buildCatalogue } from "../../tools/acts.js";
import { Answers } from "../setup/answers.js";
import { bindCatalogue, CatalogueFile } from "../setup/catalogue.js";
import {
  detectServiceRestarts,
  RESTART_LOOP_THRESHOLD,
  serviceLogGroup,
  verifyServiceStability,
} from "../setup/ecs-readiness.js";
import { buildWholePlan, type GoPort, runGo } from "../setup/go.js";
import { catalogueFor } from "../setup/hosting-view.js";
import { formatStopCardHealth } from "../setup/lane-capacity.js";
import { bootstrapCloseProof, type EcsBootstrapProof } from "./bootstrap-proof.js";
import {
  ECS_CLUSTER,
  ECS_SERVICES,
  EcsReadFailure,
  type EcsReadiness,
  type EcsServiceFacts,
  type EcsTaskFacts,
  type EcsTaskFilter,
} from "./ecs-ready.js";

const NOW = new Date("2026-12-06T12:00:00Z");
const INDEX = `sha256:${"a".repeat(64)}`;
const PLATFORM = `sha256:${"b".repeat(64)}`;
const REGION = "us-east-1";
const STOP_CARD_CATALOGUE = CatalogueFile.parse(JSON.parse(JSON.stringify(buildCatalogue({ release: "v0.0.0-test" }))));

const td = (family: string, rev = 1): string => `arn:aws:ecs:${REGION}:123456789012:task-definition/${family}:${rev}`;

const minutesAgo = (min: number, base = NOW): Date => new Date(base.getTime() - min * 60_000);

function makeService(name: (typeof ECS_SERVICES)[number], over: Partial<EcsServiceFacts> = {}): EcsServiceFacts {
  const desired = name === "wardensec-lane" || name === "wardensec-preview" ? 1 : 2;
  return {
    name,
    status: "ACTIVE",
    taskDefinition: td(name),
    desired,
    running: desired,
    pending: 0,
    deployments: [
      {
        status: "PRIMARY",
        rolloutState: "COMPLETED",
        rolloutReason: null,
        taskDefinition: td(name),
        failed: 0,
      },
    ],
    events: [],
    ...over,
  };
}

function makeRunningTask(
  family: (typeof ECS_SERVICES)[number],
  id: string,
  over: Partial<EcsTaskFacts> = {},
): EcsTaskFacts {
  return {
    arn: `arn:aws:ecs:${REGION}:123456789012:task/${ECS_CLUSTER}/${id}`,
    taskDefinition: td(family),
    lastStatus: "RUNNING",
    createdAt: minutesAgo(10),
    startedAt: minutesAgo(9),
    stoppedAt: null,
    stoppedReason: null,
    stopCode: null,
    containers: [{ exitCode: null, reason: null, imageDigest: PLATFORM }],
    ...over,
  };
}

function makeStoppedTask(
  family: (typeof ECS_SERVICES)[number],
  id: string,
  agoMin: number,
  over: Partial<EcsTaskFacts> = {},
): EcsTaskFacts {
  return {
    arn: `arn:aws:ecs:${REGION}:123456789012:task/${ECS_CLUSTER}/${id}`,
    taskDefinition: td(family),
    lastStatus: "STOPPED",
    createdAt: minutesAgo(agoMin + 1),
    startedAt: minutesAgo(agoMin + 1),
    stoppedAt: minutesAgo(agoMin),
    stoppedReason: "Essential container in task exited",
    stopCode: "EssentialContainerExited",
    containers: [{ exitCode: 1, reason: "memory_ceiling", imageDigest: PLATFORM }],
    ...over,
  };
}

function healthySnapshot(): {
  services: EcsServiceFacts[];
  running: EcsTaskFacts[];
  stopped: EcsTaskFacts[];
} {
  return {
    services: [
      makeService("wardensec-console"),
      makeService("wardensec-egress"),
      makeService("wardensec-lane"),
      makeService("wardensec-preview"),
    ],
    running: [
      makeRunningTask("wardensec-console", "con-1"),
      makeRunningTask("wardensec-console", "con-2"),
      makeRunningTask("wardensec-egress", "egr-1"),
      makeRunningTask("wardensec-egress", "egr-2"),
      makeRunningTask("wardensec-lane", "lane-1"),
      makeRunningTask("wardensec-preview", "preview-1"),
    ],
    stopped: [],
  };
}

function scriptedReads(
  samples: readonly {
    readonly services: readonly EcsServiceFacts[];
    readonly running: readonly EcsTaskFacts[];
    readonly stopped: readonly EcsTaskFacts[];
  }[],
  opts: {
    readonly failStep?:
      | "describeServices"
      | "listRunning"
      | "listStopped"
      | "describeRunning"
      | "describeStopped"
      | "stackTaskDefinitions";
  } = {},
): { reads: Omit<EcsReadiness, "describeCluster">; calls: { services: number; running: number; stopped: number } } {
  const idx = { services: 0, running: 0, stopped: 0 };
  const pick = (n: number) => samples[Math.min(n, samples.length - 1)] as (typeof samples)[number];
  const allTasksFor = (snap: (typeof samples)[number], arns: readonly string[]) => {
    const byArn = new Map([...snap.running, ...snap.stopped].map((t) => [t.arn, t]));
    return arns.flatMap((a) => {
      const t = byArn.get(a);
      return t === undefined ? [] : [t];
    });
  };
  const reads: Omit<EcsReadiness, "describeCluster"> = {
    describeServices(_cluster, names) {
      if (opts.failStep === "describeServices")
        return Promise.reject(new EcsReadFailure("AccessDeniedException on DescribeServices"));
      const snap = pick(idx.services++);
      return Promise.resolve(snap.services.filter((s) => names.includes(s.name)));
    },
    listTasks(_cluster, _token, filter: EcsTaskFilter) {
      if (filter.desired === "RUNNING") {
        if (opts.failStep === "listRunning")
          return Promise.reject(new EcsReadFailure("ThrottlingException on ListTasks RUNNING"));
        const snap = pick(idx.running++);
        const matched = snap.running.filter(
          (t) => filter.serviceName === undefined || t.taskDefinition.includes(`/${filter.serviceName}:`),
        );
        return Promise.resolve({ items: matched.map((t) => t.arn), next: null });
      }
      if (opts.failStep === "listStopped")
        return Promise.reject(new EcsReadFailure("AccessDeniedException on ListTasks STOPPED"));
      const snap = pick(idx.stopped++);
      const matched = snap.stopped.filter(
        (t) => filter.serviceName === undefined || t.taskDefinition.includes(`/${filter.serviceName}:`),
      );
      return Promise.resolve({ items: matched.map((t) => t.arn), next: null });
    },
    describeTasks(_cluster, arns) {
      const latest = pick(Math.max(idx.running, idx.stopped) - 1);
      const isStoppedBatch = arns.some((a) => latest.stopped.some((t) => t.arn === a));
      if (!isStoppedBatch && opts.failStep === "describeRunning")
        return Promise.reject(new EcsReadFailure("ECS DescribeTasks failed on running tasks"));
      if (isStoppedBatch && opts.failStep === "describeStopped")
        return Promise.reject(new EcsReadFailure("ECS DescribeTasks failed on stopped tasks"));
      return Promise.resolve(allTasksFor(latest, arns));
    },
    stackTaskDefinitions() {
      if (opts.failStep === "stackTaskDefinitions")
        return Promise.reject(new EcsReadFailure("CloudFormation did not list the stack's task definitions"));
      return Promise.resolve(new Map(ECS_SERVICES.map((name) => [name, td(name)])));
    },
  };
  return { reads, calls: idx };
}

function makeProof(
  reads: Omit<EcsReadiness, "describeCluster">,
  over: Partial<EcsBootstrapProof> = {},
): { hosting: "ecs" } & EcsBootstrapProof {
  return {
    hosting: "ecs",
    stack: async () => ({
      status: "UPDATE_COMPLETE",
      parameters: { Workload: "on", FootprintSize: "standard", ImageDigest: INDEX },
      outputs: { ClusterName: ECS_CLUSTER },
    }),
    reads,
    region: REGION,
    now: NOW,
    release: {
      release: "1.0.0",
      image: {
        index: INDEX,
        platforms: {
          "linux/amd64": { manifest: PLATFORM, config: `sha256:${"c".repeat(64)}` },
          "linux/arm64": { manifest: PLATFORM, config: `sha256:${"d".repeat(64)}` },
        },
      },
    },
    ...over,
  };
}

describe("verifyServiceStability and bootstrapCloseProof", () => {
  it("detects a restart-looping lane even when ECS reports runningCount === desiredCount ('steady state')", async () => {
    const snap = healthySnapshot();
    snap.stopped = [
      makeStoppedTask("wardensec-lane", "dead-1", 1, {
        containers: [{ exitCode: 0, reason: "memory_ceiling", imageDigest: PLATFORM }],
      }),
      makeStoppedTask("wardensec-lane", "dead-2", 4, {
        containers: [{ exitCode: 1, reason: "memory_ceiling", imageDigest: PLATFORM }],
      }),
      makeStoppedTask("wardensec-lane", "dead-3", 8, {
        containers: [{ exitCode: 1, reason: "memory_ceiling", imageDigest: PLATFORM }],
      }),
      makeStoppedTask("wardensec-lane", "dead-4", 12, {
        containers: [{ exitCode: 1, reason: "memory_ceiling", imageDigest: PLATFORM }],
      }),
    ];
    const { reads } = scriptedReads([snap]);
    const res = await verifyServiceStability(
      reads,
      { cluster: ECS_CLUSTER, service: "wardensec-lane", desired: 1 },
      { now: () => NOW, sleep: async () => undefined },
    );

    expect(res.status).toBe("restarting");
    if (res.status === "restarting") {
      expect(res.restarts.restartCount).toBe(4);
      expect(res.restarts.restarting).toBe(true);
      expect(res.restarts.lastExitReason).toContain("memory_ceiling");
      expect(res.restarts.logGroup).toBe(serviceLogGroup("wardensec-lane"));
      expect(res.summary).toContain("wardensec-lane");
      expect(res.summary).toContain("4");
      expect(res.summary).toContain("memory_ceiling");
      expect(res.summary).toContain("/wardensec/ecs/lane");
    }

    // bootstrapCloseProof also refuses to close the bootstrap window when the lane is restarting
    const { reads: proofReads } = scriptedReads([snap]);
    const why = await bootstrapCloseProof(makeProof(proofReads, { sleep: async () => undefined, pollMs: 1 }));
    expect(why).not.toBeNull();
    expect(why).toContain("wardensec-lane");
    expect(why).toContain("restarting");
    expect(why).toContain("memory_ceiling");
    expect(why).toContain("/wardensec/ecs/lane");
  });

  it("distinguishes the >=2 non-deployment restart threshold from deployment stops and old stops", () => {
    const deploymentStops = [
      makeStoppedTask("wardensec-lane", "dep-1", 2, {
        stopCode: "ServiceSchedulerInitiated",
        stoppedReason: "Scaling activity initiated by deployment ecs-svc/1",
        containers: [{ exitCode: null, reason: null, imageDigest: PLATFORM }],
      }),
      makeStoppedTask("wardensec-lane", "dep-2", 5, {
        stopCode: "ServiceSchedulerInitiated",
        stoppedReason: "Scaling activity initiated by deployment ecs-svc/2",
        containers: [{ exitCode: null, reason: null, imageDigest: PLATFORM }],
      }),
    ];
    expect(detectServiceRestarts("wardensec-lane", deploymentStops, NOW).restarting).toBe(false);
    expect(detectServiceRestarts("wardensec-lane", deploymentStops, NOW).restartCount).toBe(0);

    // One isolated self-stop is below threshold (2), and stops older than 15 minutes are outside the window
    const belowThreshold = [
      makeStoppedTask("wardensec-lane", "recent-1", 3),
      makeStoppedTask("wardensec-lane", "old-1", 25),
    ];
    const below = detectServiceRestarts("wardensec-lane", belowThreshold, NOW);
    expect(below.restartCount).toBe(1);
    expect(below.restarting).toBe(false);

    // Two non-deployment stops in 15 minutes hits the threshold
    const atThreshold = [
      makeStoppedTask("wardensec-lane", "recent-1", 3),
      makeStoppedTask("wardensec-lane", "recent-2", 10),
    ];
    const hit = detectServiceRestarts("wardensec-lane", atThreshold, NOW);
    expect(hit.restartCount).toBe(RESTART_LOOP_THRESHOLD);
    expect(hit.restarting).toBe(true);
  });

  it("waits boundedly through a transient 0-of-1 startup/rollout gap and succeeds once stable across consecutive samples", async () => {
    const gap = healthySnapshot();
    gap.services = gap.services.map((s) => (s.name === "wardensec-lane" ? { ...s, running: 0, pending: 1 } : s));
    gap.running = gap.running.filter((t) => !t.taskDefinition.includes("wardensec-lane"));

    const newlyUp = healthySnapshot();
    // Newly started task (started 5s ago, below 60s maturity -> requires consecutive stable samples)
    newlyUp.running = newlyUp.running.map((t) =>
      t.taskDefinition.includes("wardensec-lane") ? { ...t, startedAt: new Date(NOW.getTime() - 5_000) } : t,
    );

    const slept: number[] = [];
    let clockMs = NOW.getTime();
    const { reads } = scriptedReads([gap, newlyUp, newlyUp]);

    const res = await verifyServiceStability(
      reads,
      { cluster: ECS_CLUSTER, service: "wardensec-lane", desired: 1 },
      {
        windowMs: 60_000,
        pollMs: 10_000,
        requiredSamples: 2,
        now: () => new Date(clockMs),
        sleep: (ms) => {
          slept.push(ms);
          clockMs += ms;
          return Promise.resolve();
        },
      },
    );

    expect(res.status).toBe("healthy");
    if (res.status === "healthy") {
      expect(res.samples).toBe(3);
      expect(res.taskArns).toEqual([`arn:aws:ecs:${REGION}:123456789012:task/${ECS_CLUSTER}/lane-1`]);
    }
    expect(slept).toEqual([10_000, 10_000]);

    // And bootstrapCloseProof passes across the transient gap instead of aborting on sample 1
    const proofSlept: number[] = [];
    const perServiceSamples = [
      // console healthy on sample 1, egress healthy on sample 1, lane hits 0-of-1 then stabilizes across 2 samples
      healthySnapshot(),
      healthySnapshot(),
      gap,
      newlyUp,
      newlyUp,
    ];
    const { reads: proofReads } = scriptedReads(perServiceSamples);
    const why = await bootstrapCloseProof(
      makeProof(proofReads, {
        windowMs: 60_000,
        sleep: (ms) => {
          proofSlept.push(ms);
          return Promise.resolve();
        },
      }),
    );
    expect(why).toBeNull();
    expect(proofSlept.length).toBeGreaterThanOrEqual(2);
    expect(proofSlept).toEqual([5_000, 15_000]);
  });

  it("lets tasks mature during bootstrap polls and evaluates the final deployment at the new time", async () => {
    const snap = healthySnapshot();
    snap.running = snap.running.map((t) => ({ ...t, startedAt: new Date(NOW.getTime() - 56_000) }));
    const { reads } = scriptedReads([snap]);
    let ms = NOW.getTime();
    const samples: number[] = [];
    const why = await bootstrapCloseProof(
      makeProof(reads, {
        now: () => {
          samples.push(ms);
          return new Date(ms);
        },
        sleep: (delay) => {
          ms += delay;
          return Promise.resolve();
        },
      }),
    );
    expect(why).toBeNull();
    // All four services are mature by the second sample of the first service.
    expect(ms).toBe(NOW.getTime() + 15_000);
    expect(samples.at(-1)).toBe(ms);
  });

  it("fails with exact service, exit reason, and log group when 0-of-1 persists past the bounded stability window", async () => {
    const stuckGap = healthySnapshot();
    stuckGap.services = stuckGap.services.map((s) => (s.name === "wardensec-lane" ? { ...s, running: 0 } : s));
    stuckGap.running = stuckGap.running.filter((t) => !t.taskDefinition.includes("wardensec-lane"));
    stuckGap.stopped = [makeStoppedTask("wardensec-lane", "dead-1", 1)];

    let clockMs = NOW.getTime();
    const slept: number[] = [];
    const { reads } = scriptedReads([stuckGap]);
    const res = await verifyServiceStability(
      reads,
      { cluster: ECS_CLUSTER, service: "wardensec-lane", desired: 1 },
      {
        windowMs: 30_000,
        pollMs: 10_000,
        now: () => new Date(clockMs),
        sleep: (ms) => {
          slept.push(ms);
          clockMs += ms;
          return Promise.resolve();
        },
      },
    );

    expect(res.status).toBe("unhealthy");
    if (res.status === "unhealthy") {
      expect(res.summary).toContain("wardensec-lane");
      expect(res.summary).toContain("0 of 1");
      expect(res.summary).toContain("memory_ceiling");
      expect(res.summary).toContain("/wardensec/ecs/lane");
    }
    expect(slept).toEqual([10_000, 10_000, 10_000]);
  });

  it("detects task ARN churn across consecutive samples as restarting even without STOPPED history", async () => {
    const mk = (id: string) => {
      const s = healthySnapshot();
      s.running = s.running.map((t) =>
        t.taskDefinition.includes("wardensec-lane")
          ? makeRunningTask("wardensec-lane", id, { startedAt: new Date(NOW.getTime() - 5_000) })
          : t,
      );
      return s;
    };
    const { reads } = scriptedReads([mk("lane-a"), mk("lane-b"), mk("lane-c")]);
    const res = await verifyServiceStability(
      reads,
      { cluster: ECS_CLUSTER, service: "wardensec-lane", desired: 1 },
      { windowMs: 60_000, pollMs: 10_000, requiredSamples: 2, now: () => NOW, sleep: async () => undefined },
    );
    expect(res.status).toBe("restarting");
  });

  it.each([
    ["describeServices", "describeServices"],
    ["listRunning", "listRunningTasks"],
    ["listStopped", "listStoppedTasks"],
    ["describeRunning", "listRunningTasks"],
    ["describeStopped", "listStoppedTasks"],
  ] as const)("fails closed as unread (never healthy) when %s fails", async (failStep, expectedStep) => {
    const snap = healthySnapshot();
    snap.stopped = [makeStoppedTask("wardensec-lane", "old-1", 30)];
    const { reads } = scriptedReads([snap], { failStep });
    const res = await verifyServiceStability(
      reads,
      { cluster: ECS_CLUSTER, service: "wardensec-lane", desired: 1 },
      { now: () => NOW, sleep: async () => undefined },
    );
    expect(res.status).toBe("unread");
    if (res.status === "unread") {
      expect(res.step).toBe(expectedStep);
      expect(res.summary).toContain("could not read");
    }

    const { reads: proofReads } = scriptedReads([snap], { failStep });
    const why = await bootstrapCloseProof(makeProof(proofReads, { sleep: async () => undefined }));
    expect(why).not.toBeNull();
    expect(why).toContain("could not read");
  });

  it("refuses bootstrap close when stackTaskDefinitions, stack read, or active CloudWatch alarm fails", async () => {
    const snap = healthySnapshot();
    const { reads: defFail } = scriptedReads([snap], { failStep: "stackTaskDefinitions" });
    expect(await bootstrapCloseProof(makeProof(defFail))).toContain("could not read");

    const { reads: okReads } = scriptedReads([snap]);
    expect(
      await bootstrapCloseProof(
        makeProof(okReads, {
          stack: () => Promise.reject(new Error("cfn denied")),
        }),
      ),
    ).toContain("could not read");

    const { reads: alarmFailReads } = scriptedReads([snap]);
    expect(
      await bootstrapCloseProof(
        makeProof(alarmFailReads, {
          alarms: async () => [{ name: "wardensec-lane-stalled", state: "ALARM", reason: "Threshold Crossed" }],
        }),
      ),
    ).toContain("wardensec-lane-stalled");
  });

  it("surfaces restarting services and active alarms on CLI stop cards without reporting A11e done", async () => {
    const bound = bindCatalogue(STOP_CARD_CATALOGUE, { account: "123456789012", region: REGION });
    if (!bound.ok) throw new Error(bound.lines.join("\n"));
    const catalogue = catalogueFor(bound.catalogue, "ecs", "route53-here", false, REGION);
    const answers = Answers.parse({
      v: 2,
      region: REGION,
      zone: "example.com",
      cluster: "wardensec",
      whereDnsLives: "route53-here",
      firstOperatorEmail: "owner@example.com",
      stateRetentionDays: "30",
      watchScope: "this-account",
    });
    const plan = buildWholePlan({
      hosting: "ecs",
      catalogue,
      answers,
      organizationId: "",
      capabilitiesSha256: "a".repeat(64),
      account: "123456789012",
      region: REGION,
      releaseSha256: "b".repeat(64),
      commitment: null,
      typed: {},
      performed: {},
      performedDerived: {},
    });

    const restarts = detectServiceRestarts(
      "wardensec-lane",
      [
        makeStoppedTask("wardensec-lane", "dead-1", 1),
        makeStoppedTask("wardensec-lane", "dead-2", 4),
        makeStoppedTask("wardensec-lane", "dead-3", 7),
      ],
      NOW,
    );
    const healthLines = formatStopCardHealth(
      [restarts],
      [{ name: "wardensec-lane-stalled", state: "ALARM", reason: "No cycle finished in 15 min" }],
    );

    const said: string[] = [];
    const failed: string[] = [];
    const doneIds = new Set(
      ["A00", "A01", ...plan.acts.map((a) => a.id)].filter((id) => id !== "A11e" && id !== "A11e close"),
    );

    const port: GoPort = {
      catalogue,
      states: async () => new Map([...doneIds].map((id) => [id, "done" as const])),
      reason: (id) =>
        id === "A11e"
          ? "wardensec-lane is restarting (3 non-deployment stops in the last 15 minutes; last exit: memory_ceiling (exit 1); logs: /wardensec/ecs/lane)."
          : undefined,
      apply: async () => ({ code: 0 }),
      delegate: async () => true,
      freshLine: async () => "warden setup go --plan-sha x",
      remainingMs: () => 30 * 60_000,
      stopHealth: async () => healthLines,
      sleep: async () => undefined,
      say: (lines) => said.push(...lines),
      fail: (lines) => failed.push(...lines),
    };

    const end = await runGo(port, plan, () => 5 * 60_000);
    expect(end).toEqual({ state: "stopped", code: 1 });
    expect(said.join("\n")).not.toContain("A11e  Start Warden on Fargate: already done");
    const stopText = failed.join("\n");
    expect(stopText).toContain("wardensec-lane");
    expect(stopText).toContain("3 non-deployment stops");
    expect(stopText).toContain("memory_ceiling");
    expect(stopText).toContain("/wardensec/ecs/lane");
    expect(stopText).toContain("wardensec-lane-stalled");
    expect(stopText).toContain("Next step:");
  });
});
