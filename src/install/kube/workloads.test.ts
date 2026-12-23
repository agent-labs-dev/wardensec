import { describe, expect, it } from "vitest";
import { consoleSealOf, fatalLineOf, judgeWorkloads, runFailureOf, type WorkloadsSource } from "./workloads.js";

type O = Record<string, unknown>;

const FATAL = JSON.stringify({ level: "fatal", msg: "process.failed", code: "NAMESPACE_MISMATCH", exit_code: 65 });

const IMG = `repo@sha256:${"a".repeat(64)}`;
function pod(app: string, name: string, at: string, c: O = {}): O {
  return {
    metadata: { name, labels: { app }, creationTimestamp: at },
    status: { containerStatuses: [{ name: "container", ...c }] },
  };
}
const exited = (code: number, extra: O = {}): O => ({
  ready: false,
  state: { terminated: { exitCode: code, reason: "Error" } },
  ...extra,
});
const crashLoop: O = {
  ready: false,
  restartCount: 6,
  state: { waiting: { reason: "CrashLoopBackOff" } },
  lastState: { terminated: { exitCode: 65, reason: "Error" } },
};
const deployment = (ready: number): O => ({
  metadata: { name: "wardensec-lane" },
  status: { readyReplicas: ready, availableReplicas: ready },
});
const job = (name: string, at: string, status: O): O => ({
  metadata: { name, creationTimestamp: at, ownerReferences: [{ kind: "CronJob", name: "wardensec" }] },
  status,
});

function source(o: { deployments?: O[]; jobs?: O[]; pods?: O[]; logs?: Record<string, string | null> }) {
  const asked: string[] = [];
  const s: WorkloadsSource = {
    objects: () => Promise.resolve({ deployments: o.deployments ?? [], jobs: o.jobs ?? [], pods: o.pods ?? [] }),
    logTail: (_ns, p, _c, previous) => {
      asked.push(`${p}${previous ? ":previous" : ""}`);
      return Promise.resolve(o.logs?.[p] ?? null);
    },
  };
  return { s, asked };
}

describe("fatalLineOf", () => {
  it("takes the last fatal record and nothing printable-unsafe", () => {
    expect(fatalLineOf(`{"level":"info","msg":"a"}\n${FATAL}\nnoise\n`)).toEqual({
      msg: "process.failed",
      code: "NAMESPACE_MISMATCH",
      exit_code: 65,
    });
    expect(fatalLineOf('{"level":"fatal","msg":"bad\\u0001"}')?.msg).toBe("(unprintable)");
    expect(fatalLineOf('{"level":"info"}')).toBeNull();
    expect(fatalLineOf(null)).toBeNull();
  });
});

describe("judgeWorkloads: a scanner that cannot start", () => {
  it("leaves terminating and ended pods out of the release's images", async () => {
    const live = (name: string, extra: O) => ({
      ...pod("wardensec-egress", name, "2026-11-04T10:00:00Z", { imageID: name }),
      ...extra,
    });
    const { s } = source({
      deployments: [deployment(1)],
      pods: [
        live("new", {}),
        {
          ...live("terminating", {}),
          metadata: { name: "t", labels: { app: "wardensec-egress" }, deletionTimestamp: "x" },
        },
        { ...live("evicted", {}), status: { phase: "Failed", containerStatuses: [{ name: "c", imageID: "evicted" }] } },
      ],
    });
    const got = await judgeWorkloads(s);
    expect(got.read && got.images).toEqual([{ app: "wardensec-egress", imageId: "new", imageRef: "", ready: false }]);
  });

  it("names the lane crash loop, the scanner and the preview exits, each with the pod's fatal line", async () => {
    const { s, asked } = source({
      deployments: [deployment(0)],
      jobs: [job("wardensec-1", "2026-11-04T10:00:00Z", { failed: 1 })],
      pods: [
        pod("wardensec-lane", "lane-1", "2026-11-04T10:00:00Z", crashLoop),
        pod("wardensec", "scan-1", "2026-11-04T10:00:00Z", exited(65)),
        pod("wardensec-preview", "prev-1", "2026-11-04T10:00:00Z", exited(65)),
        pod("wardensec-console", "console-1", "2026-11-04T10:00:00Z", exited(1)),
      ],
      logs: { "lane-1": FATAL, "scan-1": FATAL, "prev-1": FATAL },
    });
    const got = await judgeWorkloads(s);
    expect(got).toMatchObject({ read: true, lane: "not_ready", scan: "failed" });
    if (!got.read) throw new Error("unreachable");
    expect(got.faults.map((f) => [f.workload, f.pod, f.exitCode])).toEqual([
      ["lane", "lane-1", 65],
      ["scanner", "scan-1", 65],
      ["preview", "prev-1", 65],
    ]);
    expect(got.faults.every((f) => f.fatal?.code === "NAMESPACE_MISMATCH" && f.fatal.exit_code === 65)).toBe(true);
    // a restarted, waiting container's log is the previous container's.
    expect(asked).toContain("lane-1:previous");
    expect(asked).toContain("scan-1");
  });

  it("reads a lane that is Ready and a scanner Job that completed as healthy, and asks for no log", async () => {
    const { s, asked } = source({
      deployments: [deployment(1)],
      jobs: [job("wardensec-1", "2026-11-04T10:00:00Z", { succeeded: 1 })],
      pods: [
        pod("wardensec-lane", "lane-1", "2026-11-04T09:00:00Z", { ready: true, state: { running: {} }, imageID: IMG }),
        pod("wardensec", "scan-1", "2026-11-04T10:00:00Z", {
          ready: false,
          state: { terminated: { exitCode: 0, reason: "Completed" } },
        }),
      ],
    });
    // the long-running workloads' images; a CronJob's pod is not one.
    expect(await judgeWorkloads(s)).toEqual({
      read: true,
      lane: "ready",
      scan: "completed",
      laneStalled: null,
      faults: [],
      images: [{ app: "wardensec-lane", imageId: IMG, imageRef: "", ready: false }],
    });
    expect(asked).toEqual([]);
  });

  it("does not count a run that a later run replaced, nor a lane that crashed once and came up", async () => {
    const { s } = source({
      deployments: [deployment(1)],
      jobs: [
        job("wardensec-1", "2026-11-04T09:00:00Z", { failed: 1 }),
        job("wardensec-2", "2026-11-04T10:00:00Z", { active: 1 }),
      ],
      pods: [
        pod("wardensec", "scan-1", "2026-11-04T09:00:00Z", exited(65)),
        pod("wardensec", "scan-2", "2026-11-04T10:00:00Z", { ready: true, state: { running: {} } }),
        pod("wardensec-lane", "lane-1", "2026-11-04T08:00:00Z", {
          ready: true,
          state: { running: {} },
          lastState: { terminated: { exitCode: 1, reason: "Error" } },
        }),
      ],
    });
    expect(await judgeWorkloads(s)).toEqual({
      read: true,
      lane: "ready",
      scan: "running",
      laneStalled: null,
      faults: [],
      images: [{ app: "wardensec-lane", imageId: "", imageRef: "", ready: false }],
      lastFailure: expect.any(Function),
    });
  });

  it("reads an empty namespace as no lane and no job", async () => {
    expect(await judgeWorkloads(source({}).s)).toEqual({
      read: true,
      lane: "absent",
      scan: "none",
      laneStalled: null,
      faults: [],
      images: [],
    });
  });

  it("keeps a fault whose log cannot be read, without a fatal line", async () => {
    const { s } = source({ pods: [pod("wardensec", "scan-1", "2026-11-04T10:00:00Z", exited(65))] });
    const got = await judgeWorkloads(s);
    expect(got.read && got.faults[0]).toMatchObject({ exitCode: 65, fatal: null });
  });
});

describe("judgeWorkloads: pods that never get a container", () => {
  const NOW = new Date("2026-11-04T12:00:00Z");
  const unscheduled = (at: string): O => ({
    metadata: { name: "lane-1", labels: { app: "wardensec-lane" }, creationTimestamp: at },
    status: {
      phase: "Pending",
      conditions: [
        {
          type: "PodScheduled",
          status: "False",
          reason: "Unschedulable",
          message: "0/3 nodes are available",
          lastTransitionTime: at,
        },
      ],
    },
  });

  it("names a lane stalled past its progress deadline", async () => {
    const lane = {
      ...deployment(0),
      status: {
        conditions: [
          {
            type: "Progressing",
            status: "False",
            reason: "ProgressDeadlineExceeded",
            message: "has timed out progressing",
          },
        ],
      },
    };
    const got = await judgeWorkloads(source({ deployments: [lane] }).s, undefined, NOW);
    expect(got).toMatchObject({
      read: true,
      lane: "not_ready",
      laneStalled: "ProgressDeadlineExceeded: has timed out progressing",
    });
  });

  it("treats a pod unscheduled for ten minutes as a fault with the scheduler's words, and a young one as waiting", async () => {
    const old = await judgeWorkloads(source({ pods: [unscheduled("2026-11-04T11:40:00Z")] }).s, undefined, NOW);
    expect(old.read && old.faults[0]).toMatchObject({
      workload: "lane",
      exitCode: null,
      reason: "Unschedulable",
      message: "0/3 nodes are available",
    });
    const young = await judgeWorkloads(source({ pods: [unscheduled("2026-11-04T11:55:00Z")] }).s, undefined, NOW);
    expect(young.read && young.faults).toEqual([]);
  });

  it("treats CreateContainerConfigError as stuck, with the kubelet's message", async () => {
    const p = pod("wardensec-lane", "lane-1", "2026-11-04T11:00:00Z", {
      ready: false,
      state: { waiting: { reason: "CreateContainerConfigError", message: 'secret "x" not found' } },
    });
    const got = await judgeWorkloads(source({ pods: [p] }).s, undefined, NOW);
    expect(got.read && got.faults[0]).toMatchObject({
      reason: "CreateContainerConfigError",
      message: 'secret "x" not found',
    });
  });
});

describe("judgeWorkloads: failures that were hidden", () => {
  it("reads a Job marked Failed by condition while status.failed is 0", async () => {
    const { s } = source({
      jobs: [
        job("wardensec-1", "2026-11-04T10:00:00Z", {
          conditions: [{ type: "Failed", status: "True", reason: "DeadlineExceeded" }],
        }),
      ],
    });
    expect(await judgeWorkloads(s)).toMatchObject({ scan: "failed" });
  });

  it("keeps the fault when the log read throws, and marks the log unread", async () => {
    const s: WorkloadsSource = {
      objects: () =>
        Promise.resolve({
          deployments: [],
          jobs: [],
          pods: [pod("wardensec", "scan-1", "2026-11-04T10:00:00Z", exited(65))],
        }),
      logTail: () => Promise.reject(new Error("429")),
    };
    const got = await judgeWorkloads(s);
    expect(got.read && got.faults[0]).toMatchObject({ exitCode: 65, logRead: false, fatal: null });
  });

  it("marks restarts so the command can use --previous only then", async () => {
    const { s } = source({
      pods: [pod("wardensec-lane", "lane-1", "2026-11-04T10:00:00Z", crashLoop)],
      logs: { "lane-1": FATAL },
    });
    const got = await judgeWorkloads(s);
    expect(got.read && got.faults[0]).toMatchObject({ restarted: true, logRead: true });
  });
});

// an hourly run that fails at a step while the 15-minute ticks complete; the row names the step and its code.
describe("judgeWorkloads: the last failed run's step", () => {
  const failedLog = [
    JSON.stringify({ level: "error", msg: "run.step.failed", step: "scope", code: "STATE_LOCK_UNVERIFIED" }),
    JSON.stringify({ level: "info", msg: "run.summary", summary: { state: "FAILED", failed_step: "scope" } }),
  ].join("\n");

  it("reads failed_step and its code from the newest failed scanner pod, behind a later completed tick", async () => {
    const { s, asked } = source({
      deployments: [deployment(1)],
      jobs: [job("wardensec-2", "2026-11-05T04:45:00Z", { succeeded: 1 })],
      pods: [
        pod("wardensec", "scan-1", "2026-11-05T04:30:00Z", exited(1)),
        pod("wardensec", "scan-2", "2026-11-05T04:45:00Z", { state: { terminated: { exitCode: 0 } } }),
      ],
      logs: { "scan-1": failedLog },
    });
    const read = await judgeWorkloads(s);
    expect(read.read && read.faults).toEqual([]);
    expect(asked).toEqual([]);
    if (!read.read || read.lastFailure === undefined) throw new Error("expected a failure reader");
    expect(await read.lastFailure(new Date("2026-11-05T04:00:00Z"))).toEqual({
      pod: "scan-1",
      step: "scope",
      code: "STATE_LOCK_UNVERIFIED",
    });
    expect(asked).toEqual(["scan-1"]);
  });

  it("ignores a failed pod from before the window and reads no log for it", async () => {
    const { s, asked } = source({
      pods: [pod("wardensec", "scan-1", "2026-11-05T04:30:00Z", exited(1))],
      logs: { "scan-1": failedLog },
    });
    const read = await judgeWorkloads(s);
    asked.length = 0;
    if (!read.read || read.lastFailure === undefined) throw new Error("expected a failure reader");
    expect(await read.lastFailure(new Date("2026-11-05T05:00:00Z"))).toBeNull();
    expect(asked).toEqual([]);
  });

  it("names no failure when the tail lost the run summary", async () => {
    const cut = failedLog.split("\n")[0] ?? "";
    const { s } = source({
      pods: [pod("wardensec", "scan-1", "2026-11-05T04:30:00Z", exited(1))],
      logs: { "scan-1": cut },
    });
    const read = await judgeWorkloads(s);
    if (!read.read || read.lastFailure === undefined) throw new Error("expected a failure reader");
    expect(await read.lastFailure(new Date("2026-11-05T04:00:00Z"))).toBeNull();
  });

  it("names no failure when the log has no run summary", () => {
    expect(runFailureOf(FATAL)).toBeNull();
    expect(runFailureOf(null)).toBeNull();
  });
});

// the hub GenesisCommitment the console's rendered snapshot would seal, read from its Deployment's env.
describe("the console's sealed commitment", () => {
  const H = "a".repeat(64);
  const withEnv = (value: string) => ({
    spec: {
      template: { spec: { containers: [{ name: "container", env: [{ name: "WARDEN_INSTALL_PARAMS", value }] }] } },
    },
  });
  it("reads the hub's GenesisCommitment hash, and null for anything else", () => {
    const params = [
      { stack: "gate", name: "GenesisCommitment", value_sha256: "b".repeat(64), shown: "" },
      { stack: "hub", name: "GenesisCommitment", value_sha256: H, shown: "" },
    ];
    expect(consoleSealOf(withEnv(JSON.stringify(params)))).toBe(H);
    expect(consoleSealOf(withEnv("[]"))).toBeNull();
    expect(consoleSealOf(withEnv("not json"))).toBeNull();
    expect(consoleSealOf({})).toBeNull();
  });
});
