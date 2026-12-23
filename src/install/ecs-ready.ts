import type { Evidence } from "./context.js";
import { STACK_NAMES } from "./contract.js";
import { ECS_R11, ECS_R13 } from "./ecs-copy.js";
import type { FootprintSize } from "./footprint-size.js";
import { CONSOLE_REPLICAS } from "./footprint-size.js";
import { fixOf, type Part } from "./row-parts.js";

// What the three ECS rows need to know about Warden's Fargate tasks, held apart from where it is read: setup reads ECS
// with its own session and hands the rows a reader (RowDeps.ecs); the hosted page has none and says so. Nothing here
// names an AWS call, so this file may sit in the page's closure.

export const ECS_CLUSTER = "wardensec";
export const ECS_SERVICES = ["wardensec-console", "wardensec-egress", "wardensec-lane", "wardensec-preview"] as const;
export const ECS_TASK_DEFINITIONS = [
  "ConsoleTaskDefinition",
  "EgressTaskDefinition",
  "LaneTaskDefinition",
  "PreviewTaskDefinition",
  "ScannerTaskDefinition",
] as const;
export const LANE_FAMILY = "wardensec-lane";
export const SCANNER_FAMILY = "wardensec-scanner";

// A task that has not started this long after RunTask is stuck. Measured on a warm start: 17 to 20 s; the first pull
// after a stack is built took 104 s. A task whose role ECS will not hand out stays PENDING with no error for ever (27
// minutes seen), so the limit is three times the slowest start.
export const PENDING_LIMIT_MS = 5 * 60_000;
export const SCAN_EVERY_MS = 5 * 60_000;
// Three periods of the scan schedule: a schedule that has started nothing for this long is not slow, it is silent.
export const SCHEDULE_SILENCE_MS = 3 * SCAN_EVERY_MS;
export const TASK_PAGES = 3;

// Multi-sample stability proof & restart-loop detection shared across bootstrap proof, R11/R13, and health views.
export const RESTART_WINDOW_MS = 15 * 60_000;
export const RESTART_LOOP_THRESHOLD = 2;
export const STABILITY_DEFAULT_WINDOW_MS = 120_000;
export const STABILITY_DEFAULT_POLL_MS = 15_000;
export const STABILITY_REQUIRED_SAMPLES = 2;
export const STABILITY_MIN_UPTIME_MS = 60_000;

export const SERVICE_LOG_GROUPS: Readonly<Record<(typeof ECS_SERVICES)[number], string>> = Object.freeze({
  "wardensec-console": "/wardensec/ecs/console",
  "wardensec-egress": "/wardensec/ecs/egress",
  "wardensec-lane": "/wardensec/ecs/lane",
  "wardensec-preview": "/wardensec/ecs/preview",
});

/** CloudWatch log group for an ECS service family. */
export function serviceLogGroup(service: string): string {
  if (Object.hasOwn(SERVICE_LOG_GROUPS, service)) {
    return SERVICE_LOG_GROUPS[service as (typeof ECS_SERVICES)[number]];
  }
  return `/wardensec/ecs/${service.replace(/^wardensec-/, "")}`;
}

const STUCK_STATES: ReadonlySet<string> = new Set(["PROVISIONING", "PENDING", "ACTIVATING"]);

export interface EcsClusterFacts {
  readonly name: string;
  readonly status: string | null;
}

export interface EcsDeploymentFacts {
  readonly status: string | null;
  readonly rolloutState: string | null;
  readonly rolloutReason: string | null;
  readonly taskDefinition: string;
  readonly failed: number;
}

export interface EcsServiceFacts {
  readonly name: string;
  readonly status: string | null;
  readonly taskDefinition: string;
  readonly desired: number;
  readonly running: number;
  readonly pending: number;
  readonly deployments: readonly EcsDeploymentFacts[];
  readonly events: readonly { readonly message: string }[];
}

export interface EcsTaskFacts {
  readonly healthStatus?: string | null;
  readonly arn: string;
  readonly taskDefinition: string;
  readonly lastStatus: string | null;
  readonly createdAt: Date | null;
  readonly startedAt: Date | null;
  readonly stoppedAt: Date | null;
  readonly stoppedReason: string | null;
  readonly stopCode: string | null;
  readonly containers: readonly {
    readonly exitCode: number | null;
    readonly reason: string | null;
    readonly image?: string;
    readonly imageDigest: string | null;
  }[];
}

export interface EcsTaskFilter {
  readonly desired: "RUNNING" | "STOPPED";
  readonly serviceName?: string;
  readonly family?: string;
  readonly startedBy?: string;
}

/** Setup's read of ECS: the cluster, its services and its tasks, and the task definitions the stack made. */
export interface EcsReadiness {
  describeCluster(cluster: string): Promise<EcsClusterFacts | null>;
  describeServices(cluster: string, names: readonly string[]): Promise<readonly EcsServiceFacts[]>;
  listTasks(
    cluster: string,
    token: string | null,
    filter: EcsTaskFilter,
  ): Promise<{ readonly items: readonly string[]; readonly next: string | null }>;
  describeTasks(cluster: string, arns: readonly string[]): Promise<readonly EcsTaskFacts[]>;
  /** The task definition each family has in the runtime stack, by family, as the ARN CloudFormation made. */
  stackTaskDefinitions(): Promise<ReadonlyMap<string, string>>;
}

/** A read that failed, in a closed reason: never ECS's own words. */
export class EcsReadFailure extends Error {
  constructor(readonly why: string) {
    super(why);
    this.name = "EcsReadFailure";
  }
}

export type Guarded<T> = { readonly read: true; readonly value: T } | { readonly read: false; readonly why: string };

/** Runs one read; a failure is a reason to say "not read", never an exception that ends the row. */
export async function guarded<T>(read: () => Promise<T>): Promise<Guarded<T>> {
  try {
    return { read: true, value: await read() };
  } catch (e) {
    return { read: false, why: e instanceof EcsReadFailure ? e.why : "the read failed" };
  }
}

/** The tasks ECS holds for the filter, newest first. More than TASK_PAGES pages is a read that cannot be trusted. */
export async function readTasks(
  reads: Pick<EcsReadiness, "listTasks" | "describeTasks">,
  cluster: string,
  filter: EcsTaskFilter,
): Promise<readonly EcsTaskFacts[]> {
  const arns: string[] = [];
  let token: string | null = null;
  for (let page = 0; ; page++) {
    if (page === TASK_PAGES) throw new EcsReadFailure("ECS holds more tasks than this check reads");
    const listed = await reads.listTasks(cluster, token, filter);
    arns.push(...listed.items);
    if (listed.next === null) break;
    token = listed.next;
  }
  if (new Set(arns).size !== arns.length) throw new EcsReadFailure("ECS listed a task more than once");
  const tasks: EcsTaskFacts[] = [];
  for (let i = 0; i < arns.length; i += 100) {
    const batch = arns.slice(i, i + 100);
    const described = await reads.describeTasks(cluster, batch);
    const seen = new Set(described.map((task) => task.arn));
    if (described.length !== batch.length || !batch.every((arn) => seen.has(arn)))
      throw new EcsReadFailure("ECS did not return every listed task");
    tasks.push(...described);
  }
  return tasks.sort((a, b) => (b.createdAt?.getTime() ?? 0) - (a.createdAt?.getTime() ?? 0));
}

/** "wardensec-console" from a task definition ARN or its "family:revision" name. */
export function familyOf(taskDefinition: string): string {
  return (taskDefinition.split("/").pop() ?? taskDefinition).split(":")[0] ?? "";
}

/** "revision 7" from a task definition ARN. */
export function revisionOf(taskDefinition: string): string {
  const n = (taskDefinition.split("/").pop() ?? "").split(":")[1];
  return n === undefined ? "an unknown revision" : `revision ${n}`;
}

export const shortId = (arn: string): string => (arn.split("/").pop() ?? arn).slice(0, 32);

const short8 = (digest: string): string => digest.replace(/^.*sha256:/, "").slice(0, 8);

export function expectedCount(service: (typeof ECS_SERVICES)[number], size: FootprintSize): number {
  return service === "wardensec-lane" || service === "wardensec-preview" ? 1 : CONSOLE_REPLICAS[size];
}

/** Tasks meant to run that have waited past the limit for a start, oldest first. */
export function stuckTasks(tasks: readonly EcsTaskFacts[], now: Date): EcsTaskFacts[] {
  return tasks
    .filter(
      (t) =>
        t.lastStatus !== null &&
        STUCK_STATES.has(t.lastStatus) &&
        t.createdAt !== null &&
        now.getTime() - t.createdAt.getTime() > PENDING_LIMIT_MS,
    )
    .sort((a, b) => (a.createdAt?.getTime() ?? 0) - (b.createdAt?.getTime() ?? 0));
}

/** A task stuck in PENDING, as a finding: ECS says nothing, so the sentence says what to look at. */
export function pendingPart(
  tasks: readonly EcsTaskFacts[],
  families: readonly string[],
  now: Date,
  region: string,
): Part {
  const [oldest] = stuckTasks(
    tasks.filter((t) => families.includes(familyOf(t.taskDefinition))),
    now,
  );
  if (oldest === undefined) return { finding: null, evidence: [] };
  const waited = now.getTime() - (oldest.createdAt?.getTime() ?? now.getTime());
  const id = shortId(oldest.arn);
  return {
    finding: {
      status: "problem",
      summary: ECS_R11.stuck(familyOf(oldest.taskDefinition), id, waited),
      fix: fixOf(ECS_R11.stuckFix, undefined, ECS_R11.stuckCommand(region, id)),
    },
    evidence: [],
  };
}

export interface StopFault {
  readonly task: EcsTaskFacts;
  readonly detail: string;
}

export function imagePullReason(task: EcsTaskFacts): "CannotPullContainerError" | null {
  const explicit = (reason: string | null) => /^CannotPullContainer(?:Error)?(?:[: ]|$)/.test(reason ?? "");
  return explicit(task.stoppedReason) || task.containers.some((c) => explicit(c.reason))
    ? "CannotPullContainerError"
    : null;
}

const PULL_TROUBLE = /CannotPull|ResourceInitializationError/i;
const START_TROUBLE = /CannotPull|ResourceInitializationError|failed ELB health|failed container health|OutOfMemory/i;

/**
 * Whether a stopped task died of a fault. A service's task is meant to run for ever, so any exit of its container is
 * one; a scan task exits when its run ends, so only an error exit is. A stop ECS or a person asked for is no fault.
 */
export function stopFault(task: EcsTaskFacts): StopFault | null {
  const scan = familyOf(task.taskDefinition) === SCANNER_FAMILY;
  const pull = imagePullReason(task);
  if (pull !== null) return { task, detail: ECS_R13.failedToStart(pull) + ECS_R13.pullHint };
  const reason = task.stoppedReason ?? "";
  const hint = PULL_TROUBLE.test(reason) ? ECS_R13.pullHint : "";
  const failed = task.containers.find((c) => c.exitCode !== null && c.exitCode !== 0);
  if (failed !== undefined) return { task, detail: ECS_R13.exited(failed.exitCode ?? 1, failed.reason ?? "") };
  if (task.stopCode === "TaskFailedToStart") return { task, detail: ECS_R13.failedToStart(reason) + hint };
  if (START_TROUBLE.test(reason)) return { task, detail: ECS_R13.stopped(reason) + hint };
  if (!scan && task.stopCode === "EssentialContainerExited") {
    const code = task.containers.find((c) => c.exitCode !== null)?.exitCode ?? 0;
    return { task, detail: ECS_R13.exited(code, "") };
  }
  return null;
}

export interface ReleaseDigests {
  readonly name: string;
  readonly index: string;
  readonly platforms: readonly string[];
}

/** Every running task uses a task definition from the stack and an image digest from the signed release. */
export function imagesPart(
  running: readonly EcsTaskFacts[],
  stack: ReadonlyMap<string, string>,
  release: ReleaseDigests,
): Part {
  const ours = new Set([release.index, ...release.platforms]);
  for (const t of running) {
    const family = familyOf(t.taskDefinition);
    if (t.lastStatus !== "RUNNING") continue;
    const expected = stack.get(family);
    if (t.taskDefinition !== expected) {
      return {
        finding: {
          status: "waiting",
          summary: ECS_R11.taskRevision(family),
          fix: fixOf(ECS_R11.revisionFix),
        },
        evidence: [],
      };
    }
    const digests = t.containers.map((c) => c.imageDigest);
    if (digests.length === 0 || digests.some((d) => d === null)) {
      return {
        finding: {
          status: "waiting",
          summary: ECS_R11.imageUnreported(family),
          fix: fixOf(ECS_R11.imageUnreportedFix),
        },
        evidence: [],
      };
    }
    const other = digests.find((d): d is string => d !== null && !ours.has(d));
    if (other !== undefined) {
      return {
        finding: {
          status: "problem",
          summary: ECS_R11.imageForeign(family, short8(other), release.name, short8(release.index)),
          fix: fixOf(ECS_R11.imageForeignFix),
        },
        evidence: [],
      };
    }
  }
  return { finding: null, evidence: [] };
}

/** The service and image evidence R11 reads from ECS, also used just before the bootstrap window closes. */
export function ecsDeploymentParts(facts: {
  stackName: string;
  cluster: string;
  size: FootprintSize;
  region: string;
  now: Date;
  definitions: ReadonlyMap<string, string>;
  services: readonly EcsServiceFacts[];
  running: readonly EcsTaskFacts[];
  stopped?: readonly EcsTaskFacts[];
  stackImage: string;
  release: ReleaseDigests | null;
}): Part[] {
  const { stackName, cluster, size, region, now, definitions, services, running, stopped, stackImage, release } = facts;
  const problem = (summary: string, fix: string): Part => ({
    finding: { status: "problem", summary, fix: fixOf(fix) },
    evidence: [],
  });
  const parts: Part[] = ECS_SERVICES.map((name): Part => {
    const service = services.find((s) => s.name === name);
    const arn = definitions.get(name);
    if (service === undefined) return problem(ECS_R11.serviceMissing(name, cluster), ECS_R11.serviceMissingFix);
    if (arn === undefined) return problem(ECS_R11.noTaskDefinitions(stackName), ECS_R11.brokenFix(stackName));
    if (stopped !== undefined) {
      const restarts = detectServiceRestarts(name, stopped, now);
      if (restarts.restarting) {
        return {
          finding: {
            status: "problem",
            summary: ECS_R11.restarting(
              name,
              restarts.restartCount,
              Math.max(1, Math.round(restarts.windowMs / 60_000)),
              restarts.lastExitReason ?? "unknown",
              restarts.logGroup,
            ),
            fix: fixOf(ECS_R11.restartingFix(name, restarts.logGroup), undefined, ECS_R11.stoppedCommand(region)),
          },
          evidence: [
            {
              label: `${name} restarts`,
              value: `${restarts.restartCount} in ${Math.max(1, Math.round(restarts.windowMs / 60_000))} min (${restarts.lastExitReason ?? "unknown"})`,
            } satisfies Evidence,
          ],
        };
      }
    }
    return servicePart(service, arn, expectedCount(name, size), region);
  });
  parts.push(pendingPart(running, ECS_SERVICES, now, region));
  if (release === null) return parts;
  if (stackImage !== release.index) {
    parts.push(
      problem(
        ECS_R11.stackImageForeign(stackName, short8(stackImage), release.name, short8(release.index)),
        ECS_R11.stackImageForeignFix,
      ),
    );
    return parts;
  }
  parts.push(imagesPart(running, definitions, release));
  // Service counts and task digests are separate reads. Require task evidence for the reported running replicas.
  for (const name of ECS_SERVICES) {
    const arn = definitions.get(name);
    const count = running.filter((task) => task.lastStatus === "RUNNING" && task.taskDefinition === arn).length;
    if (arn !== undefined && count < expectedCount(name, size)) {
      parts.push({
        finding: { status: "waiting", summary: ECS_R11.imageUnreported(name), fix: fixOf(ECS_R11.imageUnreportedFix) },
        evidence: [],
      });
    }
  }
  return parts;
}

/** One service held to the stack's version and this install's size. */
export function servicePart(svc: EcsServiceFacts, stackArn: string, wanted: number, region: string): Part {
  const found = (status: "problem" | "waiting", summary: string, fix: string, copy?: string): Part => ({
    finding: { status, summary, fix: fixOf(fix, undefined, copy) },
    evidence: [],
  });
  if (svc.status !== "ACTIVE") {
    return found("problem", ECS_R11.serviceNotActive(svc.name, svc.status ?? "unknown"), ECS_R11.serviceNotActiveFix);
  }
  if (svc.taskDefinition !== stackArn) {
    const summary = ECS_R11.revision(svc.name, revisionOf(svc.taskDefinition), revisionOf(stackArn));
    return found("problem", summary, ECS_R11.revisionFix);
  }
  if (svc.desired !== wanted) return found("problem", ECS_R11.count(svc.name, svc.desired, wanted), ECS_R11.countFix);
  const primary = svc.deployments.find((d) => d.status === "PRIMARY");
  const newest = svc.events[0]?.message ?? "";
  if (primary?.rolloutState === "FAILED") {
    return found(
      "problem",
      ECS_R11.rolloutFailed(svc.name, primary.rolloutReason ?? ""),
      ECS_R11.rolloutFailedFix(svc.name, newest),
      ECS_R11.stoppedCommand(region),
    );
  }
  if (primary !== undefined && primary.failed > 0 && svc.running < svc.desired) {
    return found(
      "problem",
      ECS_R11.tasksKeepFailing(svc.name, primary.failed),
      ECS_R11.rolloutFailedFix(svc.name, newest),
      ECS_R11.stoppedCommand(region),
    );
  }
  if (svc.deployments.length > 1 || primary?.rolloutState === "IN_PROGRESS") {
    return found("waiting", ECS_R11.rolling(svc.name), ECS_R11.rollingFix);
  }
  if (svc.running !== svc.desired || svc.pending > 0) {
    return found("waiting", ECS_R11.starting(svc.name, svc.running, svc.desired), ECS_R11.startingFix);
  }
  const value = `${svc.running} of ${svc.desired} running, ${revisionOf(svc.taskDefinition)}`;
  return { finding: null, evidence: [{ label: svc.name, value } satisfies Evidence] };
}

/** R11 and adoption use the same service and running image checks. */
export function ecsWorkloadParts(
  services: readonly EcsServiceFacts[],
  running: readonly EcsTaskFacts[],
  definitions: ReadonlyMap<string, string>,
  size: FootprintSize,
  cluster: string,
  region: string,
  release: ReleaseDigests | null,
): Part[] {
  const problem = (summary: string, fix: string): Part => ({
    finding: { status: "problem", summary, fix: fixOf(fix) },
    evidence: [],
  });
  const parts: Part[] = [];
  for (const name of ECS_SERVICES) {
    const svc = services.find((s) => s.name === name);
    const arn = definitions.get(name);
    if (svc === undefined) {
      parts.push(problem(ECS_R11.serviceMissing(name, cluster), ECS_R11.serviceMissingFix));
    } else if (arn === undefined) {
      parts.push(problem(ECS_R11.noTaskDefinitions(STACK_NAMES.runtime), ECS_R11.brokenFix(STACK_NAMES.runtime)));
    } else {
      parts.push(servicePart(svc, arn, expectedCount(name, size), region));
      if (
        release !== null &&
        running.filter(
          (task) =>
            task.lastStatus === "RUNNING" && familyOf(task.taskDefinition) === name && task.taskDefinition === arn,
        ).length !== expectedCount(name, size)
      ) {
        parts.push({
          finding: {
            status: "waiting",
            summary: ECS_R11.imageUnreported(name),
            fix: fixOf(ECS_R11.imageUnreportedFix),
          },
          evidence: [],
        });
      }
    }
  }
  if (release !== null) parts.push(imagesPart(running, definitions, release));
  return parts;
}

/** Whether a stack is settled, still changing, or stopped part way (a rollback or a failure). */
export function stackPhase(status: string): "ready" | "building" | "broken" {
  if (status === "CREATE_COMPLETE" || status === "UPDATE_COMPLETE") return "ready";
  return status.endsWith("_IN_PROGRESS") && !status.includes("ROLLBACK") ? "building" : "broken";
}

// ---- Multi-sample stability proof and restart-loop detection ----

export interface ServiceRestartSummary {
  readonly service: string;
  readonly restartCount: number;
  readonly windowMs: number;
  readonly restarting: boolean;
  readonly lastExitCode: number | null;
  readonly lastExitReason: string | null;
  readonly lastStoppedAt: Date | null;
  readonly logGroup: string;
}

export interface StabilityTarget {
  readonly cluster: string;
  readonly service: string;
  readonly desired: number;
}

export interface StabilityWindow {
  /** Maximum time to wait for a transient startup/rollout gap to settle (default 120 s). */
  readonly windowMs?: number;
  /** Interval between consecutive ECS samples (default 15 s). */
  readonly pollMs?: number;
  /** Consecutive matching samples required before declaring stability (default 2). */
  readonly requiredSamples?: number;
  /** Minimum continuous running task uptime to accept an already-mature service on first sample (default 60 s). */
  readonly minUptimeMs?: number;
  /** Lookback window for non-deployment task stops (default 15 min). */
  readonly restartWindowMs?: number;
  /** Non-deployment stops within `restartWindowMs` that flag a restart loop (default 2). */
  readonly restartThreshold?: number;
  readonly now?: () => Date;
  readonly sleep?: (ms: number) => Promise<void>;
}

export type ServiceStabilityResult =
  | {
      readonly status: "healthy";
      readonly service: string;
      readonly desired: number;
      readonly running: number;
      readonly samples: number;
      readonly taskArns: readonly string[];
      readonly restarts: ServiceRestartSummary;
      readonly serviceFacts: EcsServiceFacts;
      readonly runningTasks: readonly EcsTaskFacts[];
      readonly stoppedTasks: readonly EcsTaskFacts[];
    }
  | {
      readonly status: "restarting";
      readonly service: string;
      readonly summary: string;
      readonly restarts: ServiceRestartSummary;
      readonly serviceFacts: EcsServiceFacts;
      readonly runningTasks: readonly EcsTaskFacts[];
      readonly stoppedTasks: readonly EcsTaskFacts[];
    }
  | {
      readonly status: "unhealthy";
      readonly service: string;
      readonly summary: string;
      readonly restarts: ServiceRestartSummary;
      readonly serviceFacts: EcsServiceFacts | null;
      readonly runningTasks: readonly EcsTaskFacts[];
      readonly stoppedTasks: readonly EcsTaskFacts[];
    }
  | {
      readonly status: "unread";
      readonly service: string;
      readonly step: "describeServices" | "listRunningTasks" | "listStoppedTasks";
      readonly why: string;
      readonly summary: string;
    };

const DEPLOYMENT_STOP_CODES: ReadonlySet<string> = new Set([
  "ServiceSchedulerInitiated",
  "UserInitiated",
  "TerminationNotice",
]);

function isNonDeploymentStop(task: EcsTaskFacts): boolean {
  if (task.lastStatus !== null && task.lastStatus !== "STOPPED") return false;
  if (stopFault(task) !== null) return true;
  if (task.stopCode !== null && DEPLOYMENT_STOP_CODES.has(task.stopCode)) return false;
  if (task.stopCode === "EssentialContainerExited" || task.stopCode === "TaskFailedToStart") return true;
  return task.containers.some((c) => c.exitCode !== null);
}

function exitReasonOf(task: EcsTaskFacts): { readonly code: number | null; readonly reason: string } {
  const container = task.containers.find((c) => (c.reason ?? "") !== "" || c.exitCode !== null) ?? task.containers[0];
  const code = container?.exitCode ?? null;
  const cReason = (container?.reason ?? "").trim();
  const sReason = (task.stoppedReason ?? "").trim();
  if (cReason !== "") return { code, reason: code === null ? cReason : `${cReason} (exit ${code})` };
  if (sReason !== "") return { code, reason: code === null ? sReason : `${sReason} (exit ${code})` };
  if (code !== null) return { code, reason: `exit code ${code}` };
  return { code: null, reason: task.stopCode ?? "unknown stop reason" };
}

/** Count non-deployment stops for `service` inside the observation window and flag restart loops. */
export function detectServiceRestarts(
  service: string,
  stopped: readonly EcsTaskFacts[],
  now: Date,
  opts: { readonly windowMs?: number; readonly threshold?: number } = {},
): ServiceRestartSummary {
  const windowMs = opts.windowMs ?? RESTART_WINDOW_MS;
  const threshold = opts.threshold ?? RESTART_LOOP_THRESHOLD;
  const cutoff = now.getTime() - windowMs;
  const recent = stopped
    .filter((t) => {
      if (familyOf(t.taskDefinition) !== service) return false;
      if (!isNonDeploymentStop(t)) return false;
      const at = (t.stoppedAt ?? t.createdAt)?.getTime();
      if (at === undefined) return stopFault(t) !== null;
      return at >= cutoff;
    })
    .sort((a, b) => ((b.stoppedAt ?? b.createdAt)?.getTime() ?? 0) - ((a.stoppedAt ?? a.createdAt)?.getTime() ?? 0));
  const newest = recent[0];
  const exit = newest === undefined ? null : exitReasonOf(newest);
  return {
    service,
    restartCount: recent.length,
    windowMs,
    restarting: recent.length >= threshold,
    lastExitCode: exit?.code ?? null,
    lastExitReason: exit?.reason ?? null,
    lastStoppedAt: newest?.stoppedAt ?? newest?.createdAt ?? null,
    logGroup: serviceLogGroup(service),
  };
}

/**
 * Multi-sample bounded stability proof for an ECS service:
 * - Never trusts a single runningCount sample when a service is newly started or restarting.
 * - Fails closed ("unread") if DescribeServices, ListTasks(RUNNING), ListTasks(STOPPED), or DescribeTasks fails.
 * - Flags restart loops (>= 2 non-deployment stops in 15 min) as "restarting" even while running === desired.
 * - Waits boundedly through transient startup/rollout 0-of-1 gaps before reporting "unhealthy" with exact cause.
 */
export async function verifyServiceStability(
  reads: Pick<EcsReadiness, "describeServices" | "listTasks" | "describeTasks">,
  target: StabilityTarget,
  window: StabilityWindow = {},
): Promise<ServiceStabilityResult> {
  const windowMs = Math.max(0, window.windowMs ?? STABILITY_DEFAULT_WINDOW_MS);
  const pollMs = Math.max(1, window.pollMs ?? STABILITY_DEFAULT_POLL_MS);
  const requiredSamples = Math.max(1, window.requiredSamples ?? STABILITY_REQUIRED_SAMPLES);
  const minUptimeMs = Math.max(0, window.minUptimeMs ?? STABILITY_MIN_UPTIME_MS);
  const restartWindowMs = window.restartWindowMs ?? RESTART_WINDOW_MS;
  const restartThreshold = window.restartThreshold ?? RESTART_LOOP_THRESHOLD;
  const now = window.now ?? (() => new Date());
  const sleep =
    window.sleep ??
    ((ms: number) =>
      new Promise<void>((r) => {
        setTimeout(r, ms);
      }));

  const startedAtMs = now().getTime();
  let elapsedMs = 0;
  let samples = 0;
  let consecutiveStable = 0;
  let taskChurns = 0;
  let prevArns: readonly string[] | null = null;
  const windowMinutes = Math.max(1, Math.round(restartWindowMs / 60_000));

  for (;;) {
    const sampleNow = now();
    const [svcRead, runRead, stopRead] = await Promise.all([
      guarded(() => reads.describeServices(target.cluster, [target.service])),
      guarded(() => readTasks(reads, target.cluster, { desired: "RUNNING", serviceName: target.service })),
      guarded(() => readTasks(reads, target.cluster, { desired: "STOPPED", serviceName: target.service })),
    ]);
    if (!svcRead.read) {
      return {
        status: "unread",
        service: target.service,
        step: "describeServices",
        why: svcRead.why,
        summary: ECS_R11.unread(svcRead.why),
      };
    }
    if (!runRead.read) {
      return {
        status: "unread",
        service: target.service,
        step: "listRunningTasks",
        why: runRead.why,
        summary: ECS_R11.unread(runRead.why),
      };
    }
    if (!stopRead.read) {
      return {
        status: "unread",
        service: target.service,
        step: "listStoppedTasks",
        why: stopRead.why,
        summary: ECS_R11.unread(stopRead.why),
      };
    }

    samples++;
    const svc = svcRead.value.find((s) => s.name === target.service) ?? null;
    const runningTasks = runRead.value.filter((t) => familyOf(t.taskDefinition) === target.service);
    const stoppedTasks = stopRead.value.filter((t) => familyOf(t.taskDefinition) === target.service);
    const restarts = detectServiceRestarts(target.service, stoppedTasks, sampleNow, {
      windowMs: restartWindowMs,
      threshold: restartThreshold,
    });

    if (svc === null) {
      return {
        status: "unhealthy",
        service: target.service,
        summary: ECS_R11.serviceMissing(target.service, target.cluster),
        restarts,
        serviceFacts: null,
        runningTasks,
        stoppedTasks,
      };
    }

    if (restarts.restarting) {
      return {
        status: "restarting",
        service: target.service,
        summary: ECS_R11.restarting(
          target.service,
          restarts.restartCount,
          windowMinutes,
          restarts.lastExitReason ?? "unknown",
          restarts.logGroup,
        ),
        restarts,
        serviceFacts: svc,
        runningTasks,
        stoppedTasks,
      };
    }

    if (svc.status !== "ACTIVE") {
      return {
        status: "unhealthy",
        service: target.service,
        summary: ECS_R11.serviceNotActive(target.service, svc.status ?? "unknown"),
        restarts,
        serviceFacts: svc,
        runningTasks,
        stoppedTasks,
      };
    }

    const primary = svc.deployments.find((d) => d.status === "PRIMARY");
    if (primary?.rolloutState === "FAILED") {
      return {
        status: "unhealthy",
        service: target.service,
        summary: ECS_R11.rolloutFailed(target.service, primary.rolloutReason ?? ""),
        restarts,
        serviceFacts: svc,
        runningTasks,
        stoppedTasks,
      };
    }

    if (svc.desired !== target.desired) {
      return {
        status: "unhealthy",
        service: target.service,
        summary: ECS_R11.count(target.service, svc.desired, target.desired),
        restarts,
        serviceFacts: svc,
        runningTasks,
        stoppedTasks,
      };
    }

    const activeRunning = runningTasks.filter((t) => t.lastStatus === "RUNNING");
    const isRolling = svc.deployments.length > 1 || primary?.rolloutState === "IN_PROGRESS";
    const atDesired =
      svc.desired === target.desired &&
      svc.running === target.desired &&
      svc.pending === 0 &&
      !isRolling &&
      activeRunning.length >= target.desired;

    if (atDesired) {
      const currentArns = activeRunning.map((t) => t.arn).sort();
      if (prevArns !== null) {
        const sameIdentity =
          currentArns.length === prevArns.length && currentArns.every((arn, i) => arn === prevArns?.[i]);
        if (!sameIdentity) {
          taskChurns++;
          consecutiveStable = 1;
          prevArns = currentArns;
          if (taskChurns >= restartThreshold) {
            return {
              status: "restarting",
              service: target.service,
              summary: ECS_R11.restarting(
                target.service,
                Math.max(taskChurns, restarts.restartCount),
                windowMinutes,
                restarts.lastExitReason ?? "task replaced during stability observation",
                restarts.logGroup,
              ),
              restarts: {
                ...restarts,
                restartCount: Math.max(taskChurns, restarts.restartCount),
                restarting: true,
              },
              serviceFacts: svc,
              runningTasks,
              stoppedTasks,
            };
          }
        } else {
          consecutiveStable++;
        }
      } else {
        consecutiveStable = 1;
        prevArns = currentArns;
      }

      const allMature =
        activeRunning.length >= target.desired &&
        activeRunning.every((t) => t.startedAt !== null && sampleNow.getTime() - t.startedAt.getTime() >= minUptimeMs);
      const matureFastPath = window.requiredSamples === undefined && allMature && restarts.restartCount === 0;
      if (consecutiveStable >= requiredSamples || matureFastPath) {
        return {
          status: "healthy",
          service: target.service,
          desired: target.desired,
          running: svc.running,
          samples,
          taskArns: currentArns,
          restarts,
          serviceFacts: svc,
          runningTasks,
          stoppedTasks,
        };
      }
    } else {
      consecutiveStable = 0;
    }

    const wallElapsed = Math.max(elapsedMs, now().getTime() - startedAtMs);
    const remaining = windowMs - wallElapsed;
    if (remaining <= 0) {
      const reason =
        restarts.lastExitReason ?? (stoppedTasks[0] === undefined ? null : exitReasonOf(stoppedTasks[0]).reason);
      return {
        status: "unhealthy",
        service: target.service,
        summary:
          windowMs === 0 && reason === null
            ? ECS_R11.starting(target.service, svc.running, target.desired)
            : ECS_R11.unhealthyAfterWait(target.service, svc.running, target.desired, reason, restarts.logGroup),
        restarts,
        serviceFacts: svc,
        runningTasks,
        stoppedTasks,
      };
    }
    // Check startup promptly. Once running, keep the full interval between stability samples.
    const wait = Math.min(atDesired || window.pollMs !== undefined ? pollMs : 5_000, remaining);
    await sleep(wait);
    elapsedMs += wait;
  }
}
