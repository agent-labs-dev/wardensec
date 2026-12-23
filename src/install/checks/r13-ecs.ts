import { z } from "zod";
import { ecsFirstCycle } from "../../runtime/ecs-workload-render.js";
import { callAllPages } from "../aws-call.js";
import { type Evidence, fixOf, type RowDeps, readExecutedStack, rowResult } from "../context.js";
import { STACK_NAMES } from "../contract.js";
import { ECS_R13 } from "../ecs-copy.js";
import {
  detectServiceRestarts,
  ECS_CLUSTER,
  ECS_SERVICES,
  type EcsTaskFacts,
  familyOf,
  guarded,
  LANE_FAMILY,
  pendingPart,
  readTasks,
  SCANNER_FAMILY,
  SCHEDULE_SILENCE_MS,
  type StopFault,
  shortId,
  stackPhase,
  stopFault,
} from "../ecs-ready.js";
import type { RunFailure } from "../kube/workloads.js";
import { type CheckResult, type InstallContext, RECHECK_SOON_SEC } from "./types.js";

// R13 on Fargate, before the run metric: what the tasks ECS has stopped say, and whether the scan schedule is
// starting tasks at all. A schedule whose role ECS refuses leaves no task and no error, so silence is the finding.

export interface EcsFinding {
  problem: CheckResult | null;
  evidence: Evidence[];
  /** The lane queue wait's first-hour judgement, for the first-run row to keep unread apart from done. */
  firstCycle?: "within" | "late" | "unread";
  // Never set here: a scan that failed is a finding of its own, from the task ECS stopped.
  lastFailure?: ((since: Date) => Promise<RunFailure | null>) | undefined;
}

const FAMILIES: readonly string[] = [...ECS_SERVICES, SCANNER_FAMILY];

/** Inside this long after the runtime stack settled, the lane's queue age is still its first cycle. */
export const FIRST_CYCLE_WINDOW_MS = 3_600_000;

const MetricDataOut = z.object({
  MetricDataResults: z
    .array(
      z.object({
        Id: z.string().optional(),
        StatusCode: z.string().optional(),
        Timestamps: z.array(z.coerce.date()).optional(),
        Values: z.array(z.number()).optional(),
      }),
    )
    .optional(),
});

export interface LaneQueueWait {
  /** The waiting age at the newest sample, by its timestamp. */
  readonly newest: number;
  /** The largest waiting age among all samples read, on every page. */
  readonly peak: number;
}

/**
 * The lane queue's waiting ages from its CloudWatch metric (the one queue age this checklist's read scope
 * already carries). Samples are paired with their timestamps across all pages — the service answers newest
 * first, so array order alone never decides — and an unpaired or unusable sample makes the read unread, as
 * does no sample at all. This is waiting age, not a first-cycle receipt.
 */
async function laneQueueWait(ctx: InstallContext, enabledAt: number): Promise<LaneQueueWait | null> {
  const end = ctx.now;
  const start = new Date(Math.max(enabledAt, end.getTime() - 10 * 60_000));
  if (!(start < end)) return null;
  const pages = await callAllPages(
    ctx.aws,
    "cloudwatch",
    "GetMetricData",
    {
      StartTime: start,
      EndTime: end,
      MetricDataQueries: [
        {
          Id: "laneage",
          MetricStat: {
            Metric: {
              Namespace: "AWS/SQS",
              MetricName: "ApproximateAgeOfOldestMessage",
              Dimensions: [{ Name: "QueueName", Value: "wardensec-lane" }],
            },
            Period: 60,
            Stat: "Maximum",
          },
        },
      ],
    },
    MetricDataOut,
  );
  const samples: { at: number; age: number }[] = [];
  let sawLane = false;
  let incomplete = false;
  for (const page of pages) {
    for (const result of page.MetricDataResults ?? []) {
      if (result.Id !== undefined && result.Id !== "laneage") continue;
      sawLane = true;
      const status = result.StatusCode;
      if (status !== undefined && status !== "Complete" && status !== "PartialData") return null;
      if (status === "PartialData") incomplete = true;
      else if (status === "Complete" && result.Id === "laneage") incomplete = false;
      const stamps = result.Timestamps ?? [];
      const values = result.Values ?? [];
      if (stamps.length !== values.length) return null;
      for (let i = 0; i < values.length; i += 1) {
        const value = values[i] as number;
        const at = (stamps[i] as Date).getTime();
        if (!Number.isFinite(value) || value < 0 || !Number.isFinite(at)) return null;
        // CloudWatch rounds the start down. Ignore earlier buckets, then charge only
        // the part of each wait during which the lane could have served the queue.
        if (at < start.getTime() || at >= end.getTime()) continue;
        samples.push({ at, age: Math.floor(Math.min(value, (at - enabledAt) / 1000)) });
      }
    }
  }
  if (!sawLane || incomplete || samples.length === 0) return null;
  samples.sort((a, b) => a.at - b.at);
  return {
    newest: (samples.at(-1) as { age: number }).age,
    peak: Math.max(...samples.map((s) => s.age)),
  };
}

/** Per family, the newest fault of a stopped task, unless a task of that family has run since. */
function liveFaults(stopped: readonly EcsTaskFacts[], running: readonly EcsTaskFacts[]): StopFault[] {
  const faults: StopFault[] = [];
  for (const family of FAMILIES) {
    const mine = stopped.filter((t) => familyOf(t.taskDefinition) === family);
    // Newest first. A scan task ends by itself, so the newest ended one decides; a service's fault is over once a
    // task of the family has started after it.
    const newest = mine[0];
    const fault = newest === undefined ? null : stopFault(newest);
    if (fault === null) continue;
    if (family === SCANNER_FAMILY) {
      faults.push(fault);
      continue;
    }
    const stoppedAt = newest?.stoppedAt?.getTime() ?? 0;
    const since = running.some(
      (t) => familyOf(t.taskDefinition) === family && (t.startedAt?.getTime() ?? 0) > stoppedAt,
    );
    if (!since) faults.push(fault);
  }
  return faults.sort((a, b) => (b.task.stoppedAt?.getTime() ?? 0) - (a.task.stoppedAt?.getTime() ?? 0));
}

export async function ecsWorkloadsFinding(deps: RowDeps, ctx: InstallContext): Promise<EcsFinding> {
  const unread = (why: string): EcsFinding => ({
    problem: null,
    evidence: [{ label: ECS_R13.tasksLabel, value: ECS_R13.unread(why) }],
  });
  const reads = deps.ecs;
  if (reads === undefined) return unread("not read from here");
  const stack = await readExecutedStack(ctx.aws, STACK_NAMES.runtime);
  if (stack === null || stack.parameters.Workload !== "on") return unread("the tasks are not started");
  if (stackPhase(stack.status) !== "ready") return unread(`the stack is ${stack.status}`);
  const settled = (stack.lastUpdatedAt ?? stack.createdAt).getTime();
  const stackAge = ctx.now.getTime() - settled;
  const cluster = stack.outputs.ClusterName ?? ECS_CLUSTER;
  const region = deps.settings.region;
  const [running, stopped] = await Promise.all([
    guarded(() => readTasks(reads, cluster, { desired: "RUNNING" })),
    guarded(() => readTasks(reads, cluster, { desired: "STOPPED" })),
  ]);
  const settleFirstCycle = async (baseEvidence: Evidence[]): Promise<EcsFinding> => {
    const evidence = [...baseEvidence];
    if (stackAge > FIRST_CYCLE_WINDOW_MS) return { problem: null, evidence };
    // The hub can enqueue events long before Workload=on. Use the first lane task,
    // including stopped tasks so a replacement cannot reset a stalled first cycle.
    // When ECS cannot date the lane, use the runtime stack's workload-on update.
    const starts = [...(running.read ? running.value : []), ...(stopped.read ? stopped.value : [])]
      .filter((task) => familyOf(task.taskDefinition) === LANE_FAMILY)
      .map((task) => (task.createdAt ?? task.startedAt)?.getTime())
      .filter((at): at is number => at !== undefined && at > 0 && at <= ctx.now.getTime());
    const wait = await guarded(() => laneQueueWait(ctx, starts.length ? Math.min(...starts) : settled));
    const cycle = wait.read && wait.value !== null ? ecsFirstCycle({ oldest_age_s: wait.value.peak }) : "unread";
    if (cycle === "unread" || !wait.read || wait.value === null) {
      // Not a problem of its own here: the first-run row turns this into a wait on its done path, so an
      // install still waiting for its first run keeps that reason instead of this one.
      evidence.push({ label: ECS_R13.firstCycleLabel, value: ECS_R13.firstCycleUnread });
      return { problem: null, evidence, firstCycle: "unread" };
    }
    if (cycle === "late") {
      return {
        problem: rowResult(
          ctx,
          "R13",
          "problem",
          ECS_R13.firstCycleLate(wait.value.peak),
          evidence,
          fixOf(ECS_R13.firstCycleFix),
        ),
        evidence,
        firstCycle: "late",
      };
    }
    evidence.push({ label: ECS_R13.firstCycleLabel, value: ECS_R13.firstCycleWithin(wait.value.newest) });
    return { problem: null, evidence, firstCycle: "within" };
  };
  if (!running.read) return settleFirstCycle([{ label: ECS_R13.tasksLabel, value: ECS_R13.unread(running.why) }]);
  if (!stopped.read) return settleFirstCycle([{ label: ECS_R13.tasksLabel, value: ECS_R13.unread(stopped.why) }]);
  const fail = (summary: string, fix: string, copy?: string): EcsFinding => ({
    problem: rowResult(ctx, "R13", "problem", summary, [], fixOf(fix, undefined, copy)),
    evidence: [],
  });

  // Restart-loop check runs before liveFaults so a replacement task never masks a service that is cycling.
  for (const service of ECS_SERVICES) {
    const restarts = detectServiceRestarts(service, stopped.value, ctx.now);
    if (restarts.restarting) {
      const newest = stopped.value.find((t) => familyOf(t.taskDefinition) === service);
      const id = newest === undefined ? service : shortId(newest.arn);
      return fail(
        ECS_R13.restarting(
          service,
          restarts.restartCount,
          Math.max(1, Math.round(restarts.windowMs / 60_000)),
          restarts.lastExitReason ?? "unknown",
          restarts.logGroup,
        ),
        ECS_R13.restartingFix(restarts.logGroup),
        ECS_R13.faultCommand(region, id),
      );
    }
  }

  const [fault] = liveFaults(stopped.value, running.value);
  if (fault !== undefined) {
    const id = shortId(fault.task.arn);
    return fail(
      ECS_R13.fault(familyOf(fault.task.taskDefinition), id, fault.detail),
      ECS_R13.faultFix,
      ECS_R13.faultCommand(region, id),
    );
  }
  const stuck = pendingPart(running.value, [SCANNER_FAMILY], ctx.now, region).finding;
  if (stuck !== null) return fail(stuck.summary, stuck.fix.text, stuck.fix.copy);

  // The newest scan task of either kind, started by whoever.
  const scans = [...running.value, ...stopped.value].filter((t) => familyOf(t.taskDefinition) === SCANNER_FAMILY);
  const newest = Math.max(0, ...scans.map((t) => t.createdAt?.getTime() ?? 0));
  const silent = scans.length === 0 ? stackAge : ctx.now.getTime() - newest;
  if (stackAge > SCHEDULE_SILENCE_MS && silent > SCHEDULE_SILENCE_MS) {
    return fail(ECS_R13.silent(silent, stackAge), ECS_R13.silentFix, ECS_R13.silentCommand(region));
  }
  if (!running.value.some((t) => familyOf(t.taskDefinition) === LANE_FAMILY && t.lastStatus === "RUNNING")) {
    return {
      problem: rowResult(ctx, "R13", "waiting", ECS_R13.laneNotRunning, [], fixOf(ECS_R13.laneFix), RECHECK_SOON_SEC),
      evidence: [],
    };
  }
  // The lane queue's wait, judged against the first-cycle bound only in the first hour after the stack
  // settled: later, queue age is the lane's own stall signal. The bound is held to the peak wait read, and
  // an unread wait waits this row — it is never evidence beside a healthy claim.
  return settleFirstCycle([{ label: ECS_R13.tasksLabel, value: ECS_R13.healthy }]);
}
