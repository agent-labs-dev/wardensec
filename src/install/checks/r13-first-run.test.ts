import { describe, expect, it } from "vitest";
import { START_DELAY_DRAW_MAX_S } from "../../run/start-delay.js";
import { daysBefore, type EstateOptions, estate, NOW, RAN, shapeIssues } from "../__fixtures__/estate.js";
import { STACK_NAMES } from "../contract.js";
import { judgeWorkloads, type PodFault, type WorkloadsRead } from "../kube/workloads.js";
import { r10Slack } from "./r10-slack.js";
import { type FirstRunEvidence, firstRunGaps, r13FirstRun, START_DELAY_DRAW_MAX_MIN } from "./r13-first-run.js";
import { RECHECK_LATER_SEC, RECHECK_SOON_SEC } from "./types.js";

async function r13(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r13FirstRun(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  return { e, result };
}

describe("R13 First scan and digest", () => {
  // This test's subject changed: R13 settled on WardensecPosted, which counted the sink's answer, and the sink answers
  // every digest NOT_PUSHED. It reads WardensecRan now, the run the dead-man counts, written in every estate.
  it("is done when a run finished and Warden's sessions have failed no call since", async () => {
    const { e, result } = await r13({ metrics: { errors: [{ at: new Date(RAN.getTime() - 3600_000), value: 4 }] } });
    expect(result.status).toBe("done");
    expect(result.summary).toBe("The run at 12 Sep 06:03 UTC finished.");
    expect(result.evidence).toEqual([{ label: "Last run", value: "12 Sep 06:03 UTC" }]);
    const queries = (e.aws.calls.find((c) => c.action === "GetMetricData")?.input.MetricDataQueries ?? []) as {
      MetricStat: { Metric: { MetricName: string } };
    }[];
    const names = queries.map((q) => q.MetricStat.Metric.MetricName);
    expect(names).toEqual(["WardensecRan", "WardensecErrors"]);
  });

  it("waits for the schedule, with the time since the console was connected and a command for an engineer", async () => {
    const { e, result } = await r13({
      now: new Date("2026-09-12T22:48:00Z"),
      edge: { createdAt: new Date("2026-09-12T10:40:00Z") },
      metrics: { ran: [] },
    });
    expect(result.status).toBe("waiting");
    expect(result.summary).toBe(
      "No full scan has finished since 12 Sep 10:40 UTC. The scan job checks every five minutes, and the first check that finds no full scan started since 12 Sep 06:00 UTC starts one: the next check is at 22:50 UTC (in 2 min). The first scan of a fresh install can read as soon as the scanner and its read roles are ready. Later scheduled scans may wait up to 25 minutes before reading. The default schedule is once a day at 06:00 UTC.",
    );
    expect(result.fix?.copy).toBe(
      "kubectl -n wardensec create job --from=cronjob/wardensec wardensec-manual-first-run",
    );
    expect(e.aws.calls.find((c) => c.action === "GetMetricData")?.input.StartTime).toEqual(
      new Date("2026-09-12T10:40:00Z"),
    );
  });

  // the plan after the first live install's A11 (13:06:52Z, no first signature yet) said "The next run starts at
  // 06:00 UTC (in 16 h 53 min)" while the scan CronJob ticks every five minutes and the first tick that finds no full
  // scan since the schedule's newest mark starts one (src/run/gate.ts), before the first signature as after it.
  it("says when the cluster will really start the first full scan, not the next daily mark", async () => {
    const { result } = await r13({
      now: new Date("2026-11-19T13:06:52Z"),
      edge: { createdAt: new Date("2026-11-19T12:58:00Z") },
      metrics: { ran: [] },
    });
    expect(result.status).toBe("waiting");
    expect(result.summary).not.toContain("16 h 53 min");
    expect(result.summary).toContain(
      "the first check that finds no full scan started since 19 Nov 06:00 UTC starts one: the next check is at 13:10 UTC (in 3 min).",
    );
    expect(result.summary).toContain("Later scheduled scans may wait up to 25 minutes before reading");
    // The wait the sentence names is the start delay the scanner draws.
    expect(START_DELAY_DRAW_MAX_MIN * 60).toBe(START_DELAY_DRAW_MAX_S);
  });

  it("looks back no further than two days", async () => {
    const { e } = await r13({ edge: { createdAt: daysBefore(10) } });
    expect(e.aws.calls.find((c) => c.action === "GetMetricData")?.input.StartTime).toEqual(daysBefore(2, NOW));
  });

  // nextScanRun answers "tomorrow" the instant 06:00 UTC passes, so `until` jumps from ten minutes to twenty-four
  // hours at exactly the moment the run starts. Measured on `until` alone, both waiting rows then chose the
  // five-minute interval for the whole window the post actually lands in — the CronJob may start up to 900 s late and
  // run for up to 3,600 s (charts/wardensec/templates/cronjobs.yaml), and WardensecRan is written at the end.
  it("keeps the short interval through the grace after a start, not only the minutes before one", async () => {
    const at = async (iso: string): Promise<number | undefined> =>
      (await r13({ now: new Date(iso), metrics: { ran: [] } })).result.retryAfterSec;

    // Before: far away is five minutes, the last ten minutes are fifteen seconds.
    expect(await at("2026-09-12T22:48:00Z")).toBe(RECHECK_LATER_SEC);
    expect(await at("2026-09-13T05:51:00Z")).toBe(RECHECK_SOON_SEC);
    // After 06:00 the run is in progress and its record is the closest it will ever be.
    for (const iso of ["2026-09-13T06:00:01Z", "2026-09-13T06:30:00Z", "2026-09-13T07:14:00Z"]) {
      expect(await at(iso), iso).toBe(RECHECK_SOON_SEC);
    }
    // The window is bounded: past the CronJob's own deadlines the row goes back to waiting on the clock.
    expect(await at("2026-09-13T07:16:00Z")).toBe(RECHECK_LATER_SEC);
    expect(await at("2026-09-13T12:00:00Z")).toBe(RECHECK_LATER_SEC);
  });

  // This test's subject changed: R10 waits on no metric or clock. It measures nothing about
  // Slack, so at every one of those moments it settles at once and never asks the page back, while R13 still waits.
  it("leaves R10 settled at every one of those moments, while R13 waits", async () => {
    for (const iso of [
      "2026-09-12T22:48:00Z",
      "2026-09-13T05:51:00Z",
      "2026-09-13T06:00:01Z",
      "2026-09-13T07:14:00Z",
      "2026-09-13T07:16:00Z",
    ]) {
      const now = new Date(iso);
      const opts = { now, metrics: { ran: [] } } as const;
      const e = estate(opts);
      const slack = await r10Slack(e.deps).run(e.ctx);
      const first = (await r13(opts)).result;
      expect(slack.status, iso).toBe("not_needed");
      expect(slack.retryAfterSec, iso).toBeUndefined();
      expect(first.status, iso).toBe("waiting");
    }
  });

  // This test's subject changed: a console-only install must not settle as not_needed for want of WardensecPosted,
  // which is never written there. WardensecRan is written whether or not anything is pushed, so the row settles on
  // the run in every estate and never reads the hub stack to decide.
  it("settles on the run with or without a push destination, and reads no hub stack to decide", async () => {
    for (const hub of [null, {}] as EstateOptions["hub"][]) {
      const { e, result } = await r13({ hub });
      expect(result.status).toBe("done");
      const read = e.aws.calls.filter((c) => c.action === "DescribeStacks").map((c) => c.input.StackName);
      expect(read).not.toContain(STACK_NAMES.hub);
    }
  });

  it("refuses a run followed by failed calls from Warden's sessions", async () => {
    const { result } = await r13({ metrics: { errors: [{ at: new Date(RAN.getTime() + 60_000), value: 3 }] } });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "The run at 06:03 UTC finished, but Warden's AWS sessions recorded 3 failed calls since then.",
    );
  });
});

// (OBSERVABILITY-FIT 1.3): a finished run is not a first run until the run's own records are there. Where a reader of the state
// bucket is wired, R13 needs the run's telemetry object, its counters file and an integrity verdict other than unknown
// before it says done.
describe("R13 needs the first run's records where they can be read", () => {
  const withRecords = async (evidence: FirstRunEvidence | null) => {
    const e = estate();
    const result = await r13FirstRun({ ...e.deps, firstRun: () => Promise.resolve(evidence) }).run(e.ctx);
    expect(shapeIssues(result)).toEqual([]);
    return result;
  };

  it("is done with a telemetry object, a counters file and an integrity verdict", async () => {
    const result = await withRecords({ telemetry: true, counters: true, integrity: "healthy" });
    expect(result.status).toBe("done");
  });

  it("waits, naming each missing record, rather than settle on the run metric alone", async () => {
    const result = await withRecords({ telemetry: false, counters: false, integrity: "unknown" });
    expect(result.status).toBe("waiting");
    expect(result.summary).toContain("telemetry object");
    expect(result.summary).toContain("counters file");
    expect(result.summary).toContain("integrity verdict");
    expect(firstRunGaps({ telemetry: true, counters: true, integrity: null })).toHaveLength(1);
    expect(firstRunGaps({ telemetry: true, counters: true, integrity: "failing" })).toEqual([]);
  });

  it("waits when the records could not be read, and never claims them", async () => {
    const result = await withRecords(null);
    expect(result.status).toBe("waiting");
    expect(result.summary).toContain("not read");
  });
});

// Every scanner, preview and lane pod exited 65 at boot for two days and the row said "waiting for the first scan".
// A pod that cannot start leaves no run, so the row reads the pods, and refuses with the pod's own fatal line.
describe("R13 refuses a scanner that cannot start", () => {
  const fault = (over: Partial<PodFault> = {}): PodFault => ({
    workload: "scanner",
    pod: "wardensec-29500000-abcde",
    exitCode: 65,
    reason: "Error",
    message: null,
    restarted: false,
    logRead: true,
    fatal: { msg: "process.failed", code: "NAMESPACE_MISMATCH", exit_code: 65 },
    ...over,
  });
  const read = (over: Partial<Extract<WorkloadsRead, { read: true }>> = {}): WorkloadsRead => ({
    read: true,
    lane: "ready",
    scan: "none",
    laneStalled: null,
    faults: [],
    ...over,
  });
  const withPods = async (answer: WorkloadsRead | Error, opts: EstateOptions = {}) => {
    const asked: unknown[] = [];
    const { result } = await r13({
      ...opts,
      workloads: (cluster) => {
        asked.push(cluster);
        return answer instanceof Error ? Promise.reject(answer) : Promise.resolve(answer);
      },
    });
    return { result, asked };
  };

  it("is a problem naming the pod, its exit code and its fatal log line, even before any run", async () => {
    const { result, asked } = await withPods(read({ faults: [fault()], scan: "failed", lane: "not_ready" }), {
      metrics: { ran: [] },
    });
    expect(asked).toHaveLength(1);
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "The scanner pod wardensec-29500000-abcde exited 65 (Error): NAMESPACE_MISMATCH process.failed (exit 65). No scan will finish until it starts.",
    );
    expect(result.fix?.copy).toBe("kubectl -n wardensec logs wardensec-29500000-abcde");
  });

  it("is a problem for a lane in a crash loop even after a run finished", async () => {
    const { result } = await withPods(
      read({
        lane: "not_ready",
        faults: [
          fault({
            workload: "lane",
            pod: "wardensec-lane-x",
            exitCode: null,
            reason: "CreateContainerConfigError",
            message: 'secret "x" not found',
            fatal: null,
          }),
        ],
      }),
    );
    expect(result.status).toBe("problem");
    expect(result.summary).toContain(
      'The always-on pod wardensec-lane-x cannot start (CreateContainerConfigError: secret "x" not found).',
    );
  });

  it("uses --previous only for a pod that restarted, and describe for one that never started", async () => {
    const restarted = await withPods(read({ faults: [fault({ restarted: true })] }));
    expect(restarted.result.fix?.copy).toBe("kubectl -n wardensec logs wardensec-29500000-abcde --previous");
    const never = await withPods(read({ faults: [fault({ exitCode: null, reason: "Unschedulable" })] }));
    expect(never.result.fix?.copy).toBe("kubectl -n wardensec describe pod wardensec-29500000-abcde");
  });

  it("says when the pod's log could not be read, and keeps the fault", async () => {
    const { result } = await withPods(read({ faults: [fault({ logRead: false, fatal: null })] }));
    expect(result.status).toBe("problem");
    expect(result.summary).toContain("its log could not be read");
  });

  it("ends the lane wait with a problem once the Deployment missed its progress deadline", async () => {
    const { result } = await withPods(
      read({ lane: "not_ready", laneStalled: "ProgressDeadlineExceeded: has timed out progressing" }),
    );
    expect(result.status).toBe("problem");
    expect(result.summary).toContain("progress deadline");
    expect(result.summary).toContain("ProgressDeadlineExceeded");
  });

  it("keeps the unread-pods evidence on the waiting-for-a-run result", async () => {
    const { result } = await withPods({ read: false, why: "KUBE_FORBIDDEN" }, { metrics: { ran: [] } });
    expect(result.status).toBe("waiting");
    expect(result.evidence.find((x) => x.label === "Always-on and scanner pods")?.value).toMatch(
      /^not read: KUBE_FORBIDDEN\. .*list on pods, jobs and deployments, and get on pods\/log, in wardensec/,
    );
  });

  it("gives the jobs command, not the lane's, for a failed scanner job", async () => {
    const { result } = await withPods(read({ scan: "failed" }));
    expect(result.fix?.copy).toBe("kubectl -n wardensec get jobs -l app=wardensec");
  });

  it("refuses a failed newest scanner job that left no pod", async () => {
    const { result } = await withPods(read({ scan: "failed" }));
    expect(result.status).toBe("problem");
    expect(result.summary).toContain("newest scanner job failed");
  });

  it("waits while the lane is not Ready, and says so when it is absent", async () => {
    const wait = await withPods(read({ lane: "not_ready" }));
    expect(wait.result.status).toBe("waiting");
    expect(wait.result.summary).toContain("not Ready yet");
    const absent = await withPods(read({ lane: "absent" }));
    expect(absent.result.summary).toContain("not in the namespace");
  });

  it("is done with the pods' health in its evidence when the lane is Ready and nothing exited", async () => {
    const { result } = await withPods(read({ scan: "completed" }));
    expect(result.status).toBe("done");
    expect(result.evidence).toContainEqual({
      label: "Always-on and scanner pods",
      value: "The always-on Deployment is Ready and no scanner, preview or always-on pod has exited non-zero.",
    });
  });

  it("claims nothing about pods it could not read, and does not hold the row back", async () => {
    for (const answer of [{ read: false, why: "no access" } as WorkloadsRead, new Error("boom")]) {
      const { result } = await withPods(answer);
      expect(result.status).toBe("done");
      expect(result.evidence.find((x) => x.label === "Always-on and scanner pods")?.value).toMatch(/^not read: /);
    }
  });

  // the hourly run failed at scope while the 15-minute ticks completed; the row says why, not only "since".
  it("names the last failed run's step and code when no run has finished", async () => {
    const failure = { pod: "wardensec-29897550-7dzzt", step: "scope", code: "STATE_LOCK_UNVERIFIED" };
    const { result } = await withPods(read({ scan: "completed", lastFailure: () => Promise.resolve(failure) }), {
      now: new Date("2026-09-12T22:48:00Z"),
      edge: { createdAt: new Date("2026-09-12T10:40:00Z") },
      metrics: { ran: [] },
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "No run has finished since 12 Sep 10:40 UTC. The last failed run (pod wardensec-29897550-7dzzt) stopped at step scope with STATE_LOCK_UNVERIFIED.",
    );
    expect(result.fix?.copy).toBe("kubectl -n wardensec logs wardensec-29897550-7dzzt");
    expect(result.fix?.text).toContain("`kubectl -n wardensec logs wardensec-29897550-7dzzt`");
  });

  it("reads the failure from the pods themselves, and waits when the failed pod predates the window", async () => {
    const log = [
      JSON.stringify({ level: "error", msg: "run.step.failed", step: "scope", code: "STATE_LOCK_UNVERIFIED" }),
      JSON.stringify({ level: "info", msg: "run.summary", summary: { state: "FAILED", failed_step: "scope" } }),
    ].join("\n");
    const scanPod = (name: string, at: string, exitCode: number) => ({
      metadata: { name, labels: { app: "wardensec" }, creationTimestamp: at },
      status: { containerStatuses: [{ name: "wardensec", state: { terminated: { exitCode, reason: "Error" } } }] },
    });
    // A later 15-minute tick completed, so only the failure lookup can name the failed run.
    const judged = (at: string) =>
      judgeWorkloads({
        objects: () =>
          Promise.resolve({
            deployments: [{ metadata: { name: "wardensec-lane" }, status: { readyReplicas: 1, availableReplicas: 1 } }],
            jobs: [],
            pods: [
              scanPod("wardensec-29897550-7dzzt", at, 1),
              scanPod("wardensec-29897565-k2m4p", "2026-09-12T22:45:00Z", 0),
            ],
          }),
        logTail: () => Promise.resolve(log),
      });
    const opts = {
      now: new Date("2026-09-12T22:48:00Z"),
      edge: { createdAt: new Date("2026-09-12T10:40:00Z") },
      metrics: { ran: [] },
    };
    const inside = await withPods(await judged("2026-09-12T22:00:00Z"), opts);
    expect(inside.result.summary).toContain("stopped at step scope with STATE_LOCK_UNVERIFIED");
    const before = await withPods(await judged("2026-09-12T09:00:00Z"), opts);
    expect(before.result.status).not.toBe("problem");
  });
});
