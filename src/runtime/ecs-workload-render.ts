import { EGRESS_LISTEN_PORT } from "../egress/config.js";
import {
  ECS_BOOT_ENV,
  ECS_BOOT_ROOT,
  ECS_EMBERS_SECRET_ENV,
  ECS_HEALTH_FILE,
  ECS_HEALTH_STALE_MS,
  ECS_INSTALL_ID_ENV,
  ECS_PUSH_STAGED_ENV,
  ECS_RUN_DEADLINE_MS,
  ECS_SCANNER_SECRET_ENV,
  ECS_WEBHOOK_PREFIX,
  type EcsBootObject,
} from "./ecs-paths.js";

// The ECS half of wardensec-ecs.yaml, rendered from the signed workload manifest (ecs-workloads-v1.json in the chart).
// Pure: the same manifest text always gives the same resources, so the gate can render the release's own manifest and
// compare it with the template it is asked to apply. The image digest is a stack parameter, so manifests that differ
// only in their image descriptors render the same resources.

export type CfnValue = string | number | boolean | null | CfnValue[] | { [k: string]: CfnValue };
export type CfnResource = { [k: string]: CfnValue };

const ref = (name: string): CfnValue => ({ Ref: name });
const sub = (text: string): CfnValue => ({ "Fn::Sub": text });
const att = (id: string, name: string): CfnValue => ({ "Fn::GetAtt": [id, name] });
const when = (condition: string, yes: CfnValue, no: CfnValue): CfnValue => ({ "Fn::If": [condition, yes, no] });
const role = (name: string): string => `arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/${name}`;
const tags = (): CfnValue => [{ Key: "wardensec:install", Value: ref("InstallId") }];

// ---- ECS cluster and schedule constants ------------------------------------------------------------------

export const ECS_CLUSTER_NAME = "wardensec";
/**
 * The schedule group the scan schedule lives in; the schedule role trusts this group and nothing wider. Its name starts
 * wardensec- so the group and its schedule fall inside the deploy policy's own scheduler scope (schedule-group/wardensec-*
 * and schedule/wardensec-*) without widening it.
 */
export const ECS_SCHEDULE_GROUP = "wardensec-ecs";

const TASKS_PRINCIPAL = { Service: "ecs-tasks.amazonaws.com" } as const;
const IN_THIS_ACCOUNT = { "aws:SourceAccount": `\${AWS::AccountId}` } as const;

/**
 * The trust of every role a Warden task runs as (its task role): two statements, as S0 proved them (role N).
 *
 * RunTask first assumes the task role itself as a check, before the task exists, with session name
 * ECSIAMRoleChecker-<uuid> and a source ARN task/<one segment> that names no cluster; a single task/<cluster>/* rule
 * makes RunTask refuse the role. So the first statement admits only that check, whose credentials go to ECS and never to
 * a container, for any task of this account and region. The second is the only way a container gets credentials: the
 * task's own assume (session name = task id) carries task/wardensec/<task id>, so only a task in the cluster wardensec
 * passes. A task in any other cluster passes the check and then hangs in PENDING with no credentials. If AWS renames the
 * check session, RunTask refuses the role: it fails closed.
 */
export const ECS_TASK_TRUST_STATEMENTS = [
  {
    Sid: "RunTaskRoleCheck",
    Effect: "Allow",
    Principal: TASKS_PRINCIPAL,
    Action: "sts:AssumeRole",
    Condition: {
      StringEquals: IN_THIS_ACCOUNT,
      ArnLike: { "aws:SourceArn": `arn:\${AWS::Partition}:ecs:\${AWS::Region}:\${AWS::AccountId}:task/*` },
      StringLike: { "sts:RoleSessionName": "ECSIAMRoleChecker-*" },
    },
  },
  {
    Sid: "TaskInWardensecCluster",
    Effect: "Allow",
    Principal: TASKS_PRINCIPAL,
    Action: "sts:AssumeRole",
    Condition: {
      StringEquals: IN_THIS_ACCOUNT,
      ArnLike: {
        "aws:SourceArn": `arn:\${AWS::Partition}:ecs:\${AWS::Region}:\${AWS::AccountId}:task/${ECS_CLUSTER_NAME}/*`,
      },
    },
  },
] as const;

/**
 * The trust of the execution roles: this account, and ECS in this Region alone (AWS's documented form for an
 * execution role; S0 ran them with aws:SourceAccount only, so the U12 sandbox proof must see a task start with this
 * before the release). It admits a task of any cluster in this Region, which is weaker than the task roles' trust and is
 * stated so: what guards the execution roles is who may pass them (iam:PassRole), and the hub's watcher, which runs in
 * this Region, pages on any use outside Warden's own task definitions. A task in any other Region cannot be given
 * them. An execution role's credentials stay with ECS, but the scanner's lets ECS inject the scanner, decoy and staged push secrets into the
 * task that names it.
 */
export const ECS_EXECUTION_TRUST_STATEMENTS = [
  {
    Effect: "Allow",
    Principal: TASKS_PRINCIPAL,
    Action: "sts:AssumeRole",
    Condition: {
      StringEquals: IN_THIS_ACCOUNT,
      ArnLike: { "aws:SourceArn": `arn:\${AWS::Partition}:ecs:\${AWS::Region}:\${AWS::AccountId}:*` },
    },
  },
] as const;

/**
 * The trust of the schedule role: the scheduler, from this account, for schedules in Warden's own schedule group. S0
 * proved the group ARN; naming the schedule's own ARN makes the schedule's create fail.
 */
export const ECS_SCHEDULE_TRUST_STATEMENTS = [
  {
    Effect: "Allow",
    Principal: { Service: "scheduler.amazonaws.com" },
    Action: "sts:AssumeRole",
    Condition: {
      StringEquals: IN_THIS_ACCOUNT,
      ArnEquals: {
        "aws:SourceArn": `arn:\${AWS::Partition}:scheduler:\${AWS::Region}:\${AWS::AccountId}:schedule-group/${ECS_SCHEDULE_GROUP}`,
      },
    },
  },
] as const;

/**
 * The interface endpoints a task with no default route needs for Fargate's own traffic, each in one zone with private
 * DNS, beside the S3 gateway endpoint (image layers). S0 proved the set: without S3 the pull times out, without
 * secretsmanager the task fails at once, without logs it never starts; ecr.api serves the pull token and ecr.dkr the
 * image manifest. Fargate needs no STS endpoint.
 */
export const ECS_INTERFACE_ENDPOINTS = ["ecr.api", "ecr.dkr", "logs", "secretsmanager"] as const;

/**
 * Where the console's and the workers' tasks may send traffic, by security group rule. S0 proved that a task needs
 * only 443 to the endpoints' group and to the S3 prefix list: no rule for DNS or for 169.254.170.2 (task credentials
 * and metadata). Beside those, Warden's tasks reach the egress proxy on its port and nothing else. The groups are
 * written by hand in wardensec-ecs.yaml; tools/ecs-template.test.ts holds them to this list.
 */
export const ECS_TASK_EGRESS = [
  { to: "S3PrefixListId", port: 443 },
  { to: "EndpointsGroup", port: 443 },
  { to: "ProxyGroup", port: EGRESS_LISTEN_PORT },
] as const;

// ---- fixed names ------------------------------------------------------------------------------------------------------

export const ECS_NAMESPACE = "wardensec.internal";
export const ECS_PROXY_HOST = `wardensec-egress.${ECS_NAMESPACE}`;
export const ECS_PROXY_URL = `http://${ECS_PROXY_HOST}:${EGRESS_LISTEN_PORT}`;
/**
 * What a task reaches without the egress proxy, each host by its first label and the rest of its name after the
 * region: task credentials and metadata (169.254.170.2); the services this stack's interface endpoints answer with
 * private DNS, which the proxy would refuse as private addresses (api.ecr is ecr.api's host; the tasks never call
 * ecr.dkr's per-account registry host); and S3, through the gateway endpoint on AppRoutes and ProxyRoutes, in both of
 * the forms install/values.ts noProxyOf gives it on EKS. None of them is on the egress allowlist on ECS
 * (install/gate-docs.ts egressHosts `direct`).
 */
export const ECS_DIRECT_SERVICES = ["api.ecr", "logs", "secretsmanager", "s3"] as const;
const ECS_TASK_ADDRESS = "169.254.170.2";
/** The hosts ECS_DIRECT_SERVICES names in one region, as the gate leaves them off the allowlist. */
export function ecsDirectHosts(region: string): string[] {
  const suffix = region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
  return ECS_DIRECT_SERVICES.map((s) => `${s}.${region}.${suffix}`);
}
/** The tasks' NO_PROXY, as the stack writes it: the task address, every direct host, S3 buckets and the private model endpoint. */
export const ECS_NO_PROXY_SUB = [
  ECS_TASK_ADDRESS,
  ...ECS_DIRECT_SERVICES.map((s) => `${s}.\${AWS::Region}.\${AWS::URLSuffix}`),
  `.s3.\${AWS::Region}.\${AWS::URLSuffix}`,
  `.bedrock-runtime.\${AWS::Region}.vpce.\${AWS::URLSuffix}`,
].join(",");
export const ECS_LOG_PREFIX = "/wardensec/ecs/";
export const ECS_EXEC_ROLE = "Wardensec-Ecs-Exec";
export const ECS_EXEC_SCANNER_ROLE = "Wardensec-Ecs-Exec-Scanner";
export const ECS_EXEC_WORKER_ROLE = "Wardensec-Ecs-Exec-Worker";
export const ECS_PREVIEW_ROLE = "Wardensec-Ecs-Preview";
export const ECS_EGRESS_ROLE = "Wardensec-Ecs-Egress";
export const ECS_SCHEDULE_ROLE = "Wardensec-Ecs-Schedule";
export const ECS_BOUNDARY = "Wardensec-Boundary-Ecs";
export const ECS_SCHEDULE_NAME = "wardensec-scanner";
/** The prefix of the release bucket the gate writes each task's config documents under, by their sha256. */
export const ECS_CONFIG_PREFIX = "gate/runtime/";
/** The environment variable the scanner secret's JSON is injected as; the start turns it into files and drops it. */
export const ECS_SECRET_ENV = ECS_SCANNER_SECRET_ENV;

/** Each workload the manifest names, as ECS runs it. */
export const ECS_WORKLOADS = {
  wardensec: { id: "Scanner", short: "scanner", group: "WorkersGroup", subnets: "app" },
  "wardensec-lane": { id: "Lane", short: "lane", group: "WorkersGroup", subnets: "app" },
  "wardensec-preview": { id: "Preview", short: "preview", group: "WorkersGroup", subnets: "app" },
  "wardensec-console": { id: "Console", short: "console", group: "ConsoleGroup", subnets: "app" },
  "wardensec-egress": { id: "Egress", short: "egress", group: "ProxyGroup", subnets: "proxy" },
} as const;
type WorkloadName = keyof typeof ECS_WORKLOADS;

/** The oldest a first-cycle lane message may be, in seconds: the first cycle must read strictly below it. */
export const ECS_FIRST_CYCLE_AGE_BUDGET_S = 600;

/**
 * Whether a first lane cycle kept the budget. An unread, negative or non-integer age never passes: a missing
 * read is not a short wait.
 */
export function firstCycleWithinBudget(oldestAgeS: number | null | undefined): boolean {
  return (
    typeof oldestAgeS === "number" &&
    Number.isInteger(oldestAgeS) &&
    oldestAgeS >= 0 &&
    oldestAgeS < ECS_FIRST_CYCLE_AGE_BUDGET_S
  );
}

/** Every numeric branch of a count value: a plain count, or both sides of the footprint choice. Else unread. */
function countBranches(value: CfnValue | undefined): number[] | null {
  if (typeof value === "number") return [value];
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const branch = (value as Record<string, CfnValue>)["Fn::If"];
    if (Array.isArray(branch) && branch.length === 3 && branch.every((b, i) => i === 0 || typeof b === "number"))
      return [branch[1] as number, branch[2] as number];
  }
  return null;
}

const propsOf = (resource: CfnResource): Record<string, CfnValue> | null => {
  const props = resource.Properties;
  return props !== null && typeof props === "object" && !Array.isArray(props)
    ? (props as Record<string, CfnValue>)
    : null;
};

/**
 * Whether the rendered resources start the event lane in the same stack state as the scanner schedule, rather
 * than a later one: the lane's task definition and service and the scanner's schedule must all be present and
 * share one condition, the lane must want at least one task on every footprint, and the schedule must be
 * enabled. Anything unread, stopped, disabled or split across conditions does not pass.
 */
export function ecsLaneStartsWithWorkload(resources: Readonly<Record<string, CfnResource>>): boolean {
  const laneTask = resources.LaneTaskDefinition;
  const laneService = resources.LaneService;
  const schedule = resources.ScannerSchedule;
  if (laneTask === undefined || laneService === undefined || schedule === undefined) return false;
  const conditions = [laneTask.Condition, laneService.Condition, schedule.Condition];
  if (conditions.some((c) => typeof c !== "string" || c === "")) return false;
  if (new Set(conditions).size !== 1) return false;
  if (laneService.Type !== "AWS::ECS::Service" || laneTask.Type !== "AWS::ECS::TaskDefinition") return false;
  if (schedule.Type !== "AWS::Scheduler::Schedule") return false;
  const laneProps = propsOf(laneService);
  const scheduleProps = propsOf(schedule);
  if (laneProps === null || scheduleProps === null) return false;
  if (scheduleProps.State !== "ENABLED") return false;
  const counts = countBranches(laneProps.DesiredCount);
  return counts !== null && counts.every((n) => Number.isInteger(n) && n >= 1);
}

/** What the first lane cycle's receipt may be called, from the one age it carries. */
export type EcsFirstCycle = "within" | "late" | "unread";

/**
 * The first cycle read from its receipt alone: within the budget only on a read age strictly below it, late on
 * a read age at or past it, and unread when there is no receipt or no usable age. Unread is never within.
 */
export function ecsFirstCycle(receipt: { readonly oldest_age_s: unknown } | null | undefined): EcsFirstCycle {
  if (receipt === null || receipt === undefined) return "unread";
  const age = receipt.oldest_age_s;
  if (typeof age !== "number" || !Number.isInteger(age) || age < 0) return "unread";
  return firstCycleWithinBudget(age) ? "within" : "late";
}

// ---- the closed list of ECS rewrites --------------------------------------------------------------------------------

/** The chart's in-cluster proxy address, the one HTTPS_PROXY value the rewrite accepts. */
const CLUSTER_PROXY_URL = `http://wardensec-egress.wardensec.svc.cluster.local:${EGRESS_LISTEN_PORT}`;
/** Paths a Kubernetes volume put on a read-only root; on ECS the boot writes them under /tmp. */
const PATH_REWRITES: readonly (readonly [string, string])[] = [
  ["/etc/wardensec", "/tmp/wardensec"],
  ["/var/run/secrets", "/tmp/secrets"],
];
/** Environment values that are install values, not release values: each comes from a stack parameter. */
export const ECS_ENV_PARAMETERS: Readonly<Record<string, string>> = {
  AWS_REGION: "AWS::Region",
  WARDEN_FOUNDER_EMAIL: "FounderEmail",
  WARDEN_RELEASE_VERSION: "ReleaseVersion",
  WARDEN_RELEASE_SHA256: "ReleaseSha256",
  WARDEN_RELEASE_SEQ: "ReleaseSeq",
  WARDEN_KERNEL_SHA256: "KernelSha256",
  WARDEN_INSTALL_PARAMS: "InstallParams",
  WARDEN_LOG_SUSPENDED: "LogSuspended",
  WARDEN_EGRESS_CONFIG_SHA16: "EgressConfigSha16",
};
/**
 * Environment that passes into the task as the manifest signs it (after the path rewrite), with why. With
 * ECS_ENV_PARAMETERS, ECS_ENV_DROPPED, HTTPS_PROXY and NO_PROXY this is a closed list: the render refuses any other
 * name, so a variable the chart adds fails the build until someone says whether it is kept, a parameter or dropped.
 */
export const ECS_ENV_KEPT: Readonly<Record<string, string>> = {
  WARDEN_CONFIG: "the config document's path, a release value the path rewrite moves under /tmp",
  WARDEN_LOG_CONFIG: "the log-reading config document's path, a release value the path rewrite moves under /tmp",
  WARDEN_CONSOLE_LISTEN: "the console's listen address, the port its target group checks",
  WARDEN_LANE_MEMORY_LIMIT_MIB: "the event lane's container memory limit in MiB, paired with the task's memory size",
};
/** Environment the chart sets that has no ECS source, with why. */
export const ECS_ENV_DROPPED: Readonly<Record<string, string>> = {
  WARDEN_CASE_NOTICE_WRITER: "ECS checks the live scanner revision and the task role session",
  WARDEN_CASE_NOTICE_POD_UID: "ECS binds the task ARN to the scanner lease",
};
/**
 * The config documents a pod mounts from ConfigMaps, by name prefix: the name the ECS start reads each under in
 * WARDEN_ECS_BOOT (ecs-boot.ts), and the parameters that pin it.
 */
export const ECS_CONFIG_DOCS: Readonly<
  Record<
    "wardensec-config-" | "wardensec-log-config-" | "wardensec-egress-config-",
    { readonly boot: EcsBootObject; readonly sha256: string; readonly version: string }
  >
> = {
  "wardensec-config-": { boot: "config", sha256: "ConfigSha256", version: "ConfigVersion" },
  "wardensec-log-config-": { boot: "log_config", sha256: "LogConfigSha256", version: "LogConfigVersion" },
  "wardensec-egress-config-": { boot: "egress", sha256: "EgressConfigSha256", version: "EgressConfigVersion" },
};
/** The execution role injects the fingerprint keys for observation workloads. */
const SCANNER_SECRET = "wardensec-secrets";

/** Every rewrite the render applies, by name; tools/ecs-template.test.ts pins this list. */
export const ECS_REWRITES = [
  "image: the release image by digest from the install repository",
  "HTTPS_PROXY: the proxy's name in the private namespace",
  "NO_PROXY: the task credential and metadata address, the endpoint-served hosts and S3 through its gateway",
  "paths: /etc/wardensec* and /var/run/secrets move under /tmp",
  "egress: read and write access to the start's own directory under /tmp, in place of its config mount's read",
  "preview: a 768 MiB heap in a 0.5 vCPU, 2,048 MiB task",
  "install values: AWS_REGION, genesis, log switch and egress digest from stack parameters",
  "dropped: the case-notice writer pins, which need Kubernetes",
  "added: WARDEN_RUNTIME=ecs and WARDEN_INSTALL_ID, which names the release bucket the start reads",
  "config maps: become versioned objects in the release bucket, pinned by key, version and sha256 in WARDEN_ECS_BOOT",
  "scanner secret: injected by the execution role as WARDEN_SCANNER_SECRET, which the start turns into files",
  "decoy registry: injected into the scanner only, with hashed aliases published for the lane",
  "staged push values: injected only into the scanner and written separately from the fingerprint keys",
  "service account token: none, ECS has no Kubernetes API",
  "/tmp: every task gets a task-local bind mount on its read-only root, in place of any emptyDir",
  "health checks: the egress proxy accepts a connection, the lane and preview touched their health file; the console's target group checks it, and the scanner has none",
  "rollout: the console and egress start the new tasks before they stop the old ones; the lane and preview never overlap",
  "console: 110 seconds to finish open answers after a stop",
  "Job deadline: the start's own one-hour exit, which must equal the Job's",
  "CronJob schedule: one schedule with no retries",
] as const;

// ---- Fargate sizes ----------------------------------------------------------------------------------------------------

/** Fargate's CPU units and the memory (MiB) each admits. */
const FARGATE: readonly (readonly [number, readonly number[]])[] = [
  [256, [512, 1024, 2048]],
  [512, [1024, 2048, 3072, 4096]],
  [1024, [2048, 3072, 4096, 5120, 6144, 7168, 8192]],
  [2048, Array.from({ length: 13 }, (_, i) => 4096 + 1024 * i)],
  [4096, Array.from({ length: 23 }, (_, i) => 8192 + 1024 * i)],
];

function millicores(q: string): number {
  const m = /^([0-9]+)(m?)$/.exec(q);
  if (!m) throw new Error(`ECS template: cpu quantity ${q} is not one the render reads`);
  return m[2] === "m" ? Number(m[1]) : Number(m[1]) * 1000;
}
function mebibytes(q: string): number {
  const m = /^([0-9]+)(Mi|Gi)$/.exec(q);
  if (!m) throw new Error(`ECS template: memory quantity ${q} is not one the render reads`);
  return Number(m[1]) * (m[2] === "Gi" ? 1024 : 1);
}

/**
 * A task's size: CPU at least the request and half the limit (Fargate does not burst past what a task is given),
 * then the least memory Fargate admits at that CPU that holds the limit.
 */
export function fargateSize(
  resources: { requests: Record<string, string>; limits: Record<string, string> },
  fullCpu = false,
): {
  cpu: number;
  memory: number;
} {
  const need = Math.max(
    millicores(resources.requests.cpu ?? "0"),
    Math.ceil(millicores(resources.limits.cpu ?? "0") / (fullCpu ? 1 : 2)),
  );
  const limit = mebibytes(resources.limits.memory ?? "0Mi");
  for (const [cpu, memories] of FARGATE) {
    if ((cpu * 1000) / 1024 < need) continue;
    const memory = memories.find((m) => m >= limit);
    if (memory !== undefined) return { cpu, memory };
  }
  throw new Error("ECS template: no Fargate size holds this workload");
}

// ---- the manifest -----------------------------------------------------------------------------------------------------

type Obj = Record<string, unknown>;
const obj = (v: unknown, what: string): Obj => {
  if (v === null || typeof v !== "object" || Array.isArray(v))
    throw new Error(`ECS template: ${what} is not an object`);
  return v as Obj;
};
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown, what: string): string => {
  if (typeof v !== "string") throw new Error(`ECS template: ${what} is not a string`);
  return v;
};

interface ManifestWorkload {
  name: string;
  lifecycle: "service" | "scheduled-task";
  sourceRole: string | null;
  scheduling: Obj;
  sourcePod: Obj;
}

function variantsOf(manifestText: string): { standard: ManifestWorkload[]; small: ManifestWorkload[]; image: string } {
  const doc = obj(JSON.parse(manifestText), "the manifest");
  if (doc.v !== 1 || doc.runtime !== "ecs") throw new Error("ECS template: not a v1 ECS workload manifest");
  const index = str(obj(doc.artifacts, "artifacts").image_index, "image_index");
  if (!/^sha256:[0-9a-f]{64}$/.test(index)) throw new Error("ECS template: image index is not a digest");
  const variants = arr(doc.variants).map((v) => obj(v, "variant"));
  const pick = (size: string) => {
    const found = variants.filter((v) => v.size === size);
    if (found.length !== 1) throw new Error(`ECS template: expected one ${size} variant`);
    return arr(found[0]?.workloads).map((w) => obj(w, "workload") as unknown as ManifestWorkload);
  };
  if (variants.length !== 2) throw new Error("ECS template: expected the standard and small variants only");
  return { standard: pick("standard"), small: pick("small"), image: `registry.invalid/wardensec@${index}` };
}

// ---- one container --------------------------------------------------------------------------------------------------

function rewritePath(text: string): string {
  for (const [from, to] of PATH_REWRITES) {
    const at = text.indexOf(from);
    if (at === 0 || (at > 0 && text[at - 1] === "=")) return text.slice(0, at) + to + text.slice(at + from.length);
  }
  return text;
}

/** The egress proxy's grants for the start's root (see container()). */
export const ECS_BOOT_GRANTS: readonly string[] = [
  `--allow-fs-read=${ECS_BOOT_ROOT}`,
  `--allow-fs-read=${ECS_BOOT_ROOT}/*`,
  `--allow-fs-write=${ECS_BOOT_ROOT}`,
  `--allow-fs-write=${ECS_BOOT_ROOT}/*`,
];

const SHAPE: Readonly<Record<string, unknown>> = {
  allowPrivilegeEscalation: false,
  readOnlyRootFilesystem: true,
  privileged: false,
  runAsNonRoot: true,
};

/**
 * How ECS looks into the tasks no load balancer checks. The image has no shell, so each check is one line of the node
 * the release runs, in a 32 MiB heap beside the workload's own.
 */
const healthCheck = (script: string): CfnValue => ({
  Command: ["CMD", "/nodejs/bin/node", "--max-old-space-size=32", "-e", script],
  Interval: 30,
  Timeout: 10,
  Retries: 3,
  StartPeriod: 60,
});
const BEAT_CHECK = healthCheck(
  `process.exit(Date.now()-require("node:fs").statSync("${ECS_HEALTH_FILE}").mtimeMs<${ECS_HEALTH_STALE_MS}?0:1)`,
);
const ECS_HEALTH_CHECKS: Readonly<Record<string, CfnValue>> = {
  egress: healthCheck(
    `const s=require("node:net").connect(${EGRESS_LISTEN_PORT},"127.0.0.1",()=>process.exit(0));s.on("error",()=>process.exit(1));setTimeout(()=>process.exit(1),3000)`,
  ),
  lane: BEAT_CHECK,
  preview: BEAT_CHECK,
};

/** The preview's task on ECS: it parses up to 64 MiB of stored JSON at once, which the pod's 512 MiB does not hold. */
const ECS_PREVIEW_SIZE = { cpu: 512, memory: 2048 } as const;
const ECS_PREVIEW_HEAP = "--max-old-space-size=768";
/** The console's grace on ECS: over the target group's drain (wardensec-edge.yaml), within Fargate's 120 s. */
const ECS_CONSOLE_STOP_S = 110;

function container(w: ManifestWorkload, image: string, short: string, logGroup: string): CfnResource {
  const pod = w.sourcePod;
  const [c, ...rest] = arr(pod.containers).map((x) => obj(x, "container"));
  if (!c || rest.length > 0 || arr(pod.initContainers).length > 0)
    throw new Error(`ECS template: ${w.name} is not one container`);
  if (c.image !== image) throw new Error(`ECS template: ${w.name} does not run the release image`);
  const podSecurity = obj(pod.securityContext, "pod securityContext");
  const security = obj(c.securityContext, "securityContext");
  if (
    podSecurity.runAsUser !== 65532 ||
    podSecurity.runAsGroup !== 65532 ||
    Object.entries(SHAPE).some(([k, v]) => security[k] !== v) ||
    JSON.stringify(obj(security.capabilities, "capabilities").drop) !== '["ALL"]'
  )
    throw new Error(`ECS template: ${w.name} is not a nonroot, read-only, unprivileged container with no capabilities`);

  // Volumes: what each becomes on ECS.
  const volumes = new Map<string, { kind: "drop" | "tmp" | "secret" | "push" | keyof typeof ECS_CONFIG_DOCS }>();
  let embers = false;
  for (const raw of arr(pod.volumes)) {
    const v = obj(raw, "volume");
    const name = str(v.name, "volume name");
    const projected = v.projected === undefined ? undefined : obj(v.projected, "projected");
    if (projected && arr(projected.sources).some((s) => obj(s, "source").serviceAccountToken !== undefined)) {
      volumes.set(name, { kind: "drop" });
    } else if (v.configMap !== undefined) {
      const map = str(obj(v.configMap, "configMap").name, "configMap name");
      const doc = (Object.keys(ECS_CONFIG_DOCS) as (keyof typeof ECS_CONFIG_DOCS)[]).find((p) => map.startsWith(p));
      if (doc === undefined) throw new Error(`ECS template: ${w.name} mounts config map ${map}, which ECS has not`);
      volumes.set(name, { kind: doc });
    } else if (v.secret !== undefined) {
      const secret = obj(v.secret, "secret");
      const secretName = str(secret.secretName, "secretName");
      if (secretName === SCANNER_SECRET && secret.optional === undefined && w.sourceRole === "Wardensec-Hub-ReadOnly")
        volumes.set(name, { kind: "secret" });
      else if (secretName === "wardensec-push-staged" && secret.optional === true && w.name === "wardensec")
        volumes.set(name, { kind: "push" });
      else if (secretName === "wardensec-embers" && secret.optional === true) {
        embers = short === "scanner";
        volumes.set(name, { kind: "drop" });
      } else throw new Error(`ECS template: ${w.name} mounts secret ${secretName}, which ECS does not deliver`);
    } else if (v.emptyDir !== undefined) {
      volumes.set(name, { kind: "tmp" });
    } else throw new Error(`ECS template: ${w.name} has volume ${name} of a kind ECS has not`);
  }

  const added: CfnValue[] = [
    { Name: "WARDEN_RUNTIME", Value: "ecs" },
    { Name: ECS_INSTALL_ID_ENV, Value: ref("InstallId") },
    ...(w.name === "wardensec" ? [{ Name: "WARDEN_IMAGE_DIGEST", Value: ref("ImageDigest") }] : []),
  ];
  const docs: (keyof typeof ECS_CONFIG_DOCS)[] = [];
  let secret = false;
  let push = false;
  for (const raw of arr(c.volumeMounts)) {
    const m = obj(raw, "volumeMount");
    const path = str(m.mountPath, "mountPath");
    const v = volumes.get(str(m.name, "mount name"));
    if (v === undefined) throw new Error(`ECS template: ${w.name} mounts a volume it does not declare`);
    if (v.kind === "tmp") {
      if (path !== "/tmp") throw new Error(`ECS template: ${w.name} mounts its scratch volume at ${path}`);
    } else if (v.kind === "secret") {
      // The start writes the secret's files itself and names their directory (ecs-boot.ts).
      secret = true;
    } else if (v.kind === "push") {
      if (push || path !== "/var/run/secrets/wardensec-push" || m.readOnly !== true)
        throw new Error("ECS template: expected one read-only staged push mount");
      push = true;
    } else if (v.kind !== "drop") {
      if (!rewritePath(path).startsWith("/tmp/")) throw new Error(`ECS template: ${w.name} mounts config at ${path}`);
      if (docs.includes(v.kind)) throw new Error(`ECS template: ${w.name} mounts one config document twice`);
      docs.push(v.kind);
    }
  }
  if (push !== (w.name === "wardensec") || secret !== ["scanner", "lane", "preview"].includes(short))
    throw new Error("ECS template: the workload does not mount its required secrets");
  // One JSON object, the ECS start's whole read list: each document's key, S3 version and sha256, from the parameters
  // the install service sets on A11e's plan. The start refuses any other name, a missing one, or any other shape.
  if (docs.length > 0) {
    const pins = docs.map((kind) => {
      const d = ECS_CONFIG_DOCS[kind];
      return `"${d.boot}":{"key":"${ECS_CONFIG_PREFIX}\${${d.sha256}}","version":"\${${d.version}}","sha256":"\${${d.sha256}}"}`;
    });
    added.push({ Name: ECS_BOOT_ENV, Value: sub(`{${pins.join(",")}}`) });
  }
  // The start exits the scanner at its own fixed deadline (ecs-paths.ts ECS_RUN_DEADLINE_MS): the Job's must be that.
  const deadline = obj(w.scheduling.job ?? {}, "job").activeDeadlineSeconds;
  if (w.lifecycle === "scheduled-task" && deadline !== ECS_RUN_DEADLINE_MS / 1000)
    throw new Error(`ECS template: ${w.name}'s deadline is not the ECS start's ${ECS_RUN_DEADLINE_MS / 1000} seconds`);

  const environment: CfnValue[] = [];
  for (const raw of arr(c.env)) {
    const e = obj(raw, "env");
    const name = str(e.name, "env name");
    if (ECS_ENV_DROPPED[name] !== undefined) continue;
    if (e.valueFrom !== undefined) throw new Error(`ECS template: ${w.name} reads ${name} from Kubernetes`);
    const value = str(e.value, `${name}'s value`);
    if (name === "HTTPS_PROXY") {
      if (value !== CLUSTER_PROXY_URL) throw new Error(`ECS template: ${w.name} names an unknown proxy`);
      environment.push({ Name: name, Value: ECS_PROXY_URL });
    } else if (name === "NO_PROXY") environment.push({ Name: name, Value: sub(ECS_NO_PROXY_SUB) });
    else if (ECS_ENV_PARAMETERS[name] !== undefined)
      environment.push({ Name: name, Value: ref(ECS_ENV_PARAMETERS[name]) });
    else if (ECS_ENV_KEPT[name] !== undefined) environment.push({ Name: name, Value: rewritePath(value) });
    else
      throw new Error(
        `ECS template: ${w.name} sets ${name}, which the render does not know; say whether it is kept, a parameter or dropped`,
      );
  }

  if (c.command !== undefined) throw new Error(`ECS template: ${w.name} overrides the image's entry point`);
  const args = arr(c.args).map((a) => rewritePath(str(a, "arg")));
  // A task that may not write all of /tmp (the egress proxy) reads its config mount's path on EKS. On ECS the start
  // writes the document under its own root, which does not exist when Node starts: a grant of a path that is not a
  // directory then covers that path alone, so the root and everything under it are granted, read and write, in place
  // of the mount's read, and nothing else of /tmp.
  const command: string[] = [];
  const writes = args.includes("--allow-fs-write=/tmp");
  let bootGranted = false;
  for (const a of args) {
    // Only the chart's preview runs within 512 MiB. The console has 1 GiB on both platforms.
    if (short === "preview" && a === "--max-old-space-size=320") {
      command.push(ECS_PREVIEW_HEAP);
      continue;
    }
    if (writes || !a.startsWith("--allow-fs-read=/tmp/wardensec")) {
      command.push(a);
      continue;
    }
    if (!bootGranted) command.push(...ECS_BOOT_GRANTS);
    bootGranted = true;
  }

  const ports = arr(c.ports).map((p) => {
    const port = obj(p, "port");
    if (port.protocol !== "TCP") throw new Error(`ECS template: ${w.name} opens a port that is not TCP`);
    return { ContainerPort: port.containerPort as number, Protocol: "tcp" } as CfnValue;
  });
  const grace = pod.terminationGracePeriodSeconds;
  if (short === "console" && typeof grace === "number" && grace > ECS_CONSOLE_STOP_S)
    throw new Error(`ECS template: ${w.name} asks for ${grace} seconds to stop, over ECS's ${ECS_CONSOLE_STOP_S}`);
  const stopTimeout = short === "console" ? ECS_CONSOLE_STOP_S : grace;
  const check = ECS_HEALTH_CHECKS[short];

  return {
    Name: str(c.name, "container name"),
    Image: sub(
      `\${AWS::AccountId}.dkr.ecr.\${AWS::Region}.\${AWS::URLSuffix}/wardensec/\${InstallId}/wardensec@\${ImageDigest}`,
    ),
    Essential: true,
    Command: command,
    Environment: [...environment, ...added],
    ...(secret
      ? {
          Secrets: [
            {
              Name: ECS_SECRET_ENV,
              ValueFrom: sub(
                `arn:\${AWS::Partition}:secretsmanager:\${AWS::Region}:\${AWS::AccountId}:secret:wardensec/\${InstallId}/scanner`,
              ),
            },
            ...(embers ? [{ Name: ECS_EMBERS_SECRET_ENV, ValueFrom: sub(`${EXEC_SECRET_ARN}embers`) }] : []),
            ...(push
              ? [
                  {
                    Name: ECS_PUSH_STAGED_ENV,
                    // Secrets Manager treats the last six characters of push-staged as a possible ARN suffix.
                    ValueFrom: ref("PushStagedSecretArn"),
                  },
                ]
              : []),
          ],
        }
      : {}),
    User: "65532:65532",
    ReadonlyRootFilesystem: true,
    LinuxParameters: { Capabilities: { Drop: ["ALL"] }, InitProcessEnabled: false },
    MountPoints: [{ SourceVolume: "tmp", ContainerPath: "/tmp", ReadOnly: false }],
    ...(ports.length > 0 ? { PortMappings: ports } : {}),
    ...(check === undefined ? {} : { HealthCheck: check }),
    ...(typeof stopTimeout === "number" ? { StopTimeout: Math.min(stopTimeout, 120) } : {}),
    LogConfiguration: {
      LogDriver: "awslogs",
      Options: { "awslogs-group": ref(logGroup), "awslogs-region": ref("AWS::Region"), "awslogs-stream-prefix": short },
    },
  };
}

// ---- the resources ----------------------------------------------------------------------------------------------------

/** The task role each manifest identity runs as on ECS. */
function taskRole(w: ManifestWorkload): CfnValue {
  if (w.sourceRole === "Wardensec-Hub-ReadOnly") {
    if (w.name === "wardensec-preview") return att("PreviewTaskRole", "Arn");
    if (w.name === "wardensec" || w.name === "wardensec-lane") return sub(role(w.sourceRole));
  }
  if (w.name === "wardensec-console" && w.sourceRole === "Wardensec-Console") return sub(role(w.sourceRole));
  if (w.sourceRole === null && w.name === "wardensec-egress") return att("EgressTaskRole", "Arn");
  throw new Error(`ECS template: ${w.name} runs as ${String(w.sourceRole)}, which ECS has no role for`);
}

const subnetsOf = (kind: "app" | "proxy"): CfnValue =>
  kind === "app" ? [ref("AppSubnetA"), ref("AppSubnetB")] : [ref("ProxySubnet")];

/** One value per footprint, or the !If between them. */
const byFootprint = <T extends string | number>(standard: T, small: T): CfnValue =>
  standard === small ? standard : when("SmallFootprint", small, standard);

const OLD_SPACE_ARG = /^--max-old-space-size=[1-9][0-9]*$/;
const LANE_MEM_ENV = "WARDEN_LANE_MEMORY_LIMIT_MIB";

/** Normalises the event lane's footprint-sized fields so any other standard/small drift is still refused. */
function withoutFootprintSizing(w: ManifestWorkload): unknown {
  if (w.name !== "wardensec-lane") return w;
  const pod = w.sourcePod;
  const containers = arr(pod.containers).map((raw) => {
    const c = obj(raw, "container");
    return {
      ...c,
      resources: "<sized>",
      args: arr(c.args).map((a) =>
        typeof a === "string" && OLD_SPACE_ARG.test(a) ? "--max-old-space-size=<sized>" : a,
      ),
      env: arr(c.env).map((rawEnv) => {
        const e = obj(rawEnv, "env");
        return e.name === LANE_MEM_ENV ? { ...e, value: "<sized>" } : e;
      }),
    };
  });
  return { ...w, sourcePod: { ...pod, containers } };
}

/** Merges the standard and small container renders when the lane's heap arg or memory env scales by footprint. */
function sizedContainer(standard: CfnResource, small: CfnResource): CfnResource {
  const stdCmd = standard.Command as string[];
  const smlCmd = small.Command as string[];
  const command: CfnValue[] = stdCmd.map((a, i) => {
    const b = smlCmd[i];
    return b === undefined || a === b ? a : when("SmallFootprint", b, a);
  });
  const stdEnv = standard.Environment as { Name: string; Value: CfnValue }[];
  const smlEnv = small.Environment as { Name: string; Value: CfnValue }[];
  const environment: CfnValue[] = stdEnv.map((e, i) => {
    const b = smlEnv[i];
    if (b === undefined || b.Name !== e.Name || JSON.stringify(e.Value) === JSON.stringify(b.Value)) return e;
    return { Name: e.Name, Value: when("SmallFootprint", b.Value, e.Value) };
  });
  return { ...standard, Command: command, Environment: environment };
}

function deployment(w: ManifestWorkload, replicas: number): { min: number; max: number } {
  const strategy = obj(w.scheduling.strategy, "strategy");
  if (strategy.type === "Recreate") return { min: 0, max: 100 };
  const rolling = obj(strategy.rollingUpdate, "rollingUpdate");
  const surge = rolling.maxSurge;
  const unavailable = rolling.maxUnavailable;
  if (strategy.type !== "RollingUpdate" || typeof surge !== "number" || typeof unavailable !== "number")
    throw new Error(`ECS template: ${w.name} rolls out in a way the render does not read`);
  return {
    min: Math.max(0, Math.floor((100 * (replicas - unavailable)) / replicas)),
    max: Math.floor((100 * (replicas + surge)) / replicas),
  };
}

/**
 * The rollout ECS uses. The chart's console and egress give up a pod before they add one, for the quota and node room
 * a cluster has; Fargate has room for both, so here the new tasks answer before an old one stops, in both footprints.
 * The lane and preview keep the chart's: two of either would work one queue at once.
 */
function ecsDeployment(w: ManifestWorkload, short: string, replicas: number): { min: number; max: number } {
  const signed = deployment(w, replicas);
  return short === "console" || short === "egress" ? { min: 100, max: 200 } : signed;
}

/** The task's size: the manifest's resources, except the preview's. */
function ecsSize(w: ManifestWorkload, short: string): { cpu: number; memory: number } {
  const c = obj(arr(w.sourcePod.containers)[0], "container");
  const size = fargateSize(obj(c.resources, "resources") as never, short === "scanner");
  return short === "preview" ? { ...ECS_PREVIEW_SIZE } : size;
}

function cronRate(expression: string): string {
  const m = /^\*\/([1-9][0-9]?) \* \* \* \*$/.exec(expression);
  if (!m) throw new Error(`ECS template: schedule ${expression} is not every n minutes`);
  return `rate(${m[1]} minutes)`;
}

/** The sizes the render gives each workload, by its short name, for the cost card. */
export function ecsTaskSizes(manifestText: string): Record<string, { cpu: number; memory: number; tasks: number }> {
  const { standard } = variantsOf(manifestText);
  const out: Record<string, { cpu: number; memory: number; tasks: number }> = {};
  for (const w of standard) {
    const spec = ECS_WORKLOADS[w.name as WorkloadName];
    if (spec === undefined) continue;
    out[spec.short] = {
      ...ecsSize(w, spec.short),
      tasks: w.lifecycle === "service" ? Number(w.scheduling.replicas) : 1,
    };
  }
  return out;
}

/** The task definitions, services, log groups and schedule the manifest's workloads become, by logical id. */
export function ecsWorkloadResources(manifestText: string): Record<string, CfnResource> {
  const { standard, small, image } = variantsOf(manifestText);
  const names = standard.map((w) => w.name).sort();
  const expected = Object.keys(ECS_WORKLOADS).sort();
  if (JSON.stringify(names) !== JSON.stringify(expected))
    throw new Error(
      `ECS template: the manifest names ${names.join(", ")}, and ECS runs exactly ${expected.join(", ")}`,
    );
  const out: Record<string, CfnResource> = {};
  for (const w of standard) {
    const spec = ECS_WORKLOADS[w.name as WorkloadName];
    if (spec === undefined) continue;
    const other = small.find((s) => s.name === w.name);
    const { replicas: smallReplicas, ...smallRest } = (other?.scheduling ?? {}) as Obj;
    const { replicas, ...rest } = w.scheduling;
    if (
      other === undefined ||
      JSON.stringify(withoutFootprintSizing({ ...other, scheduling: smallRest })) !==
        JSON.stringify(withoutFootprintSizing({ ...w, scheduling: rest }))
    )
      throw new Error(`ECS template: the small footprint changes ${w.name} beyond its replica count`);

    if (
      spec.short === "preview" &&
      (w.lifecycle !== "service" ||
        replicas !== 1 ||
        smallReplicas !== 1 ||
        obj(w.scheduling.strategy, "strategy").type !== "Recreate")
    )
      throw new Error("ECS template: expected one preview worker with no overlap");
    const logGroup = `${spec.id}LogGroup`;
    out[logGroup] = {
      Type: "AWS::Logs::LogGroup",
      Properties: { LogGroupName: `${ECS_LOG_PREFIX}${spec.short}`, RetentionInDays: 30, Tags: tags() },
    };
    const c = obj(arr(w.sourcePod.containers)[0], "container");
    const size = ecsSize(w, spec.short);
    const smallSize = ecsSize(other, spec.short);
    const secret = arr(w.sourcePod.volumes).some(
      (v) => (obj(v, "volume").secret as Obj | undefined)?.secretName === SCANNER_SECRET,
    );
    const task = `${spec.id}TaskDefinition`;
    const renderedContainer =
      w.name === "wardensec-lane"
        ? sizedContainer(container(w, image, spec.short, logGroup), container(other, image, spec.short, logGroup))
        : container(w, image, spec.short, logGroup);
    out[task] = {
      Type: "AWS::ECS::TaskDefinition",
      DeletionPolicy: "Retain",
      UpdateReplacePolicy: "Retain",
      Condition: "WorkloadOn",
      Properties: {
        Family: `wardensec-${spec.short}`,
        RequiresCompatibilities: ["FARGATE"],
        NetworkMode: "awsvpc",
        Cpu: byFootprint(String(size.cpu), String(smallSize.cpu)),
        Memory: byFootprint(String(size.memory), String(smallSize.memory)),
        RuntimePlatform: { OperatingSystemFamily: "LINUX", CpuArchitecture: "X86_64" },
        ExecutionRoleArn: att(
          spec.short === "scanner" ? "ExecScannerRole" : secret ? "ExecWorkerRole" : "ExecRole",
          "Arn",
        ),
        TaskRoleArn: taskRole(w),
        Volumes: [{ Name: "tmp" }],
        ContainerDefinitions: [renderedContainer],
        Tags: tags(),
      },
    };
    const network = {
      AwsvpcConfiguration: {
        AssignPublicIp: "DISABLED",
        SecurityGroups: [ref(spec.group)],
        Subnets: subnetsOf(spec.subnets),
      },
    };
    if (w.lifecycle === "scheduled-task") {
      const startingDeadline = Number(w.scheduling.startingDeadlineSeconds ?? 60);
      const job = obj(w.scheduling.job, "job");
      if (job.backoffLimit !== 0 || w.scheduling.suspend !== false)
        throw new Error(`ECS template: ${w.name} retries or is suspended`);
      out.ScheduleGroup = {
        Type: "AWS::Scheduler::ScheduleGroup",
        Condition: "WorkloadOn",
        Properties: { Name: ECS_SCHEDULE_GROUP, Tags: tags() },
      };
      out[`${spec.id}Schedule`] = {
        Type: "AWS::Scheduler::Schedule",
        Condition: "WorkloadOn",
        Properties: {
          Name: ECS_SCHEDULE_NAME,
          GroupName: ref("ScheduleGroup"),
          Description: "Starts one Warden scan task; a run already in progress makes it exit at once.",
          ScheduleExpression: cronRate(str(w.scheduling.schedule, "schedule")),
          FlexibleTimeWindow: { Mode: "OFF" },
          State: "ENABLED",
          Target: {
            Arn: att("Cluster", "Arn"),
            RoleArn: att("ScheduleRole", "Arn"),
            RetryPolicy: {
              MaximumRetryAttempts: 0,
              MaximumEventAgeInSeconds: Math.min(86400, Math.max(60, startingDeadline)),
            },
            EcsParameters: {
              TaskDefinitionArn: ref(task),
              LaunchType: "FARGATE",
              PlatformVersion: "LATEST",
              TaskCount: 1,
              EnableExecuteCommand: false,
              PropagateTags: "TASK_DEFINITION",
              NetworkConfiguration: network,
            },
          },
        },
      };
      continue;
    }
    const count = Number(replicas);
    const smallCount = Number(smallReplicas);
    const big = ecsDeployment(w, spec.short, count);
    const little = ecsDeployment(w, spec.short, smallCount);
    const isConsole = w.name === "wardensec-console";
    const isEgress = w.name === "wardensec-egress";
    out[`${spec.id}Service`] = {
      Type: "AWS::ECS::Service",
      Condition: "WorkloadOn",
      Properties: {
        ServiceName: `wardensec-${spec.short}`,
        Cluster: ref("Cluster"),
        LaunchType: "FARGATE",
        PlatformVersion: "LATEST",
        TaskDefinition: ref(task),
        DesiredCount: byFootprint(count, smallCount),
        EnableExecuteCommand: false,
        DeploymentConfiguration: {
          MinimumHealthyPercent: byFootprint(big.min, little.min),
          MaximumPercent: byFootprint(big.max, little.max),
          DeploymentCircuitBreaker: { Enable: true, Rollback: true },
        },
        NetworkConfiguration: network,
        ...(isConsole
          ? {
              HealthCheckGracePeriodSeconds: 60,
              LoadBalancers: [
                {
                  TargetGroupArn: ref("ConsoleTargetGroupArn"),
                  ContainerName: str(c.name, "container name"),
                  ContainerPort: 8080,
                },
              ],
            }
          : {}),
        ...(isEgress ? { ServiceRegistries: [{ RegistryArn: att("ProxyDiscovery", "Arn") }] } : {}),
        Tags: tags(),
      },
    };
  }
  return out;
}

// ---- roles and endpoints ----------------------------------------------------------------------------------------------

const trust = (statements: readonly unknown[]): CfnValue => ({
  Version: "2012-10-17",
  Statement: statements.map((st) => {
    const { Condition, ...rest } = st as { Condition: CfnValue };
    return { ...(rest as { [k: string]: CfnValue }), Condition: subAll(Condition) };
  }),
});
/** Every string under a value, as a !Sub when it names a pseudo parameter or a parameter. */
function subAll(v: CfnValue): CfnValue {
  if (typeof v === "string") return v.includes("${") ? sub(v) : v;
  if (Array.isArray(v)) return v.map(subAll);
  if (v !== null && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, subAll(x)]));
  return v;
}

const REPOSITORY = `arn:\${AWS::Partition}:ecr:\${AWS::Region}:\${AWS::AccountId}:repository/wardensec/\${InstallId}/wardensec`;
const LOGS = `arn:\${AWS::Partition}:logs:\${AWS::Region}:\${AWS::AccountId}:log-group:${ECS_LOG_PREFIX}*`;
const EXEC_SECRET_ARN = `arn:\${AWS::Partition}:secretsmanager:\${AWS::Region}:\${AWS::AccountId}:secret:wardensec/\${InstallId}/`;
const SECRET = `${EXEC_SECRET_ARN}scanner-??????`;
const EMBERS_SECRET = `${EXEC_SECRET_ARN}embers-??????`;
const PUSH_SECRET = `${EXEC_SECRET_ARN}push-staged-??????`;
const RELEASE_BUCKET = `arn:\${AWS::Partition}:s3:::wardensec-release-\${AWS::AccountId}-\${InstallId}`;
const STATE_BUCKET = `arn:\${AWS::Partition}:s3:::wardensec-state-\${AWS::AccountId}-\${InstallId}`;
const STATE_PREFIX = `wardensec/\${InstallId}/`;
const CONFIG = `${RELEASE_BUCKET}/${ECS_CONFIG_PREFIX}*`;
const SCANNER_FAMILY = `arn:\${AWS::Partition}:ecs:\${AWS::Region}:\${AWS::AccountId}:task-definition/wardensec-scanner:*`;
const CLUSTER_TASKS = `arn:\${AWS::Partition}:ecs:\${AWS::Region}:\${AWS::AccountId}:task/${ECS_CLUSTER_NAME}/*`;

const PULL: CfnValue[] = [
  { Sid: "PullToken", Effect: "Allow", Action: "ecr:GetAuthorizationToken", Resource: "*" },
  {
    Sid: "PullReleaseImage",
    Effect: "Allow",
    Action: ["ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
    Resource: sub(REPOSITORY),
  },
  {
    Sid: "WriteTaskLogs",
    Effect: "Allow",
    Action: ["logs:CreateLogStream", "logs:PutLogEvents"],
    Resource: [sub(LOGS), sub(`${LOGS}:log-stream:*`)],
  },
];
const readSecrets = (...arns: string[]): CfnValue[] => [
  { Sid: "ReadScannerSecret", Effect: "Allow", Action: "secretsmanager:GetSecretValue", Resource: arns.map(sub) },
  {
    Sid: "DecryptScannerSecret",
    Effect: "Allow",
    Action: "kms:Decrypt",
    Resource: sub(`arn:\${AWS::Partition}:kms:\${AWS::Region}:\${AWS::AccountId}:key/*`),
    Condition: {
      StringEquals: { "kms:ViaService": sub(`secretsmanager.\${AWS::Region}.amazonaws.com`) },
      ArnLike: { "kms:EncryptionContext:SecretARN": arns.map(sub) },
    },
  },
];
const READ_CONFIG: CfnValue[] = [
  { Sid: "ReadRuntimeConfig", Effect: "Allow", Action: ["s3:GetObject", "s3:GetObjectVersion"], Resource: sub(CONFIG) },
];
const PREVIEW: CfnValue[] = [
  { Sid: "ReadPinnedConfig", Effect: "Allow", Action: "s3:GetObjectVersion", Resource: sub(CONFIG) },
  {
    Sid: "PreviewStateList",
    Effect: "Allow",
    Action: "s3:ListBucket",
    Resource: sub(STATE_BUCKET),
    Condition: {
      StringLike: {
        "s3:prefix": ["runs/", "console/runs/preview-", "events/*", "lane/receipts/*"].map((path) =>
          sub(STATE_PREFIX + path),
        ),
      },
    },
  },
  {
    Sid: "PreviewStateRead",
    Effect: "Allow",
    Action: "s3:GetObject",
    Resource: [
      "runs/*.manifest.json",
      "snapshots/*",
      "events/*",
      "lane/receipts/*",
      "ledger/head.json",
      "console/runs/preview-*.json",
      "previews/*.json",
    ].map((path) => sub(`${STATE_BUCKET}/${STATE_PREFIX}${path}`)),
  },
  {
    Sid: "PreviewResultWrite",
    Effect: "Allow",
    Action: "s3:PutObject",
    Resource: sub(`${STATE_BUCKET}/${STATE_PREFIX}previews/*.json`),
    Condition: { StringEquals: { "s3:if-none-match": "*" } },
  },
  {
    Sid: "PreviewDeployGeneration",
    Effect: "Allow",
    Action: "cloudformation:DescribeStacks",
    Resource: sub(`arn:\${AWS::Partition}:cloudformation:\${AWS::Region}:\${AWS::AccountId}:stack/wardensec-hub/*`),
  },
];
const RUN_SCANNER: CfnValue[] = [
  {
    Sid: "RunScannerTask",
    Effect: "Allow",
    Action: "ecs:RunTask",
    Resource: sub(SCANNER_FAMILY),
    Condition: { ArnEquals: { "ecs:cluster": att("Cluster", "Arn") } },
  },
  {
    // The schedule's tasks carry the task definition's tags, which ECS writes as part of RunTask.
    Sid: "TagScannerTask",
    Effect: "Allow",
    Action: "ecs:TagResource",
    Resource: sub(CLUSTER_TASKS),
    Condition: { StringEquals: { "ecs:CreateAction": "RunTask" } },
  },
  {
    Sid: "PassScannerRoles",
    Effect: "Allow",
    Action: "iam:PassRole",
    Resource: [sub(role(ECS_EXEC_SCANNER_ROLE)), sub(role("Wardensec-Hub-ReadOnly"))],
    Condition: { StringEquals: { "iam:PassedToService": "ecs-tasks.amazonaws.com" } },
  },
];

function iamRole(
  name: string,
  description: string,
  assume: CfnValue,
  statements: CfnValue[],
  boundary = ECS_BOUNDARY,
): CfnResource {
  return {
    Type: "AWS::IAM::Role",
    Properties: {
      RoleName: name,
      Description: description,
      MaxSessionDuration: 3600,
      PermissionsBoundary: sub(`arn:\${AWS::Partition}:iam::\${AWS::AccountId}:policy/${boundary}`),
      AssumeRolePolicyDocument: assume,
      Policies: [{ PolicyName: "Task", PolicyDocument: { Version: "2012-10-17", Statement: statements } }],
      Tags: tags(),
    },
  };
}

/** The endpoint policy the hub gives its own interface endpoints: callers this install's estate signs for. */
const ESTATE_PIN: CfnValue = {
  Version: "2012-10-17",
  Statement: [
    {
      Effect: "Allow",
      Principal: "*",
      Action: "*",
      Resource: "*",
      Condition: when(
        "HasOrg",
        { StringEquals: { "aws:PrincipalOrgID": ref("OrgId") } },
        {
          StringEquals: {
            "aws:PrincipalAccount": [
              ref("AWS::AccountId"),
              when("HasWitness", ref("WitnessAccountId"), ref("AWS::NoValue")),
            ],
          },
        },
      ),
    },
  ],
};

const endpointId = (service: string): string =>
  `${service
    .split(".")
    .map((p) => p[0]?.toUpperCase() + p.slice(1))
    .join("")}Endpoint`;

/** The roles, their boundary and the interface endpoints: fixed by what S0 proved, not by the manifest. */
export function ecsFoundationResources(): Record<string, CfnResource> {
  const tasks = trust(ECS_TASK_TRUST_STATEMENTS);
  const execution = trust(ECS_EXECUTION_TRUST_STATEMENTS);
  const out: Record<string, CfnResource> = {
    ExecRole: iamRole(
      ECS_EXEC_ROLE,
      "Pulls the release image and writes task logs for Warden's ECS tasks.",
      execution,
      PULL,
    ),
    ExecScannerRole: iamRole(
      ECS_EXEC_SCANNER_ROLE,
      "Pulls the release image, writes task logs and injects fingerprint keys, decoy identifiers and staged push values into scans.",
      execution,
      [...PULL, ...readSecrets(SECRET, EMBERS_SECRET, PUSH_SECRET)],
    ),
    ExecWorkerRole: iamRole(
      ECS_EXEC_WORKER_ROLE,
      "Pulls the release image, writes task logs and injects fingerprint keys into lane and preview tasks.",
      execution,
      [...PULL, ...readSecrets(SECRET)],
    ),
    PreviewTaskRole: iamRole(
      ECS_PREVIEW_ROLE,
      "Reads preview requests and stored history and writes only new preview results.",
      tasks,
      PREVIEW,
      "Wardensec-Boundary-EcsPreview",
    ),
    EgressTaskRole: iamRole(
      ECS_EGRESS_ROLE,
      "Warden's egress proxy: reads its allowlist from the release bucket and nothing else.",
      tasks,
      [
        ...READ_CONFIG,
        {
          Sid: "ListWebhookHosts",
          Effect: "Allow",
          Action: "s3:ListBucket",
          Resource: sub(RELEASE_BUCKET),
          Condition: { StringEquals: { "s3:prefix": ECS_WEBHOOK_PREFIX } },
        },
      ],
    ),
    ScheduleRole: iamRole(
      ECS_SCHEDULE_ROLE,
      "Starts Warden's scan task on its schedule, and nothing else.",
      trust(ECS_SCHEDULE_TRUST_STATEMENTS),
      RUN_SCANNER,
    ),
  };
  for (const service of ECS_INTERFACE_ENDPOINTS) {
    out[endpointId(service)] = {
      Type: "AWS::EC2::VPCEndpoint",
      Properties: {
        VpcId: ref("Vpc"),
        VpcEndpointType: "Interface",
        ServiceName: sub(`com.amazonaws.\${AWS::Region}.${service}`),
        PrivateDnsEnabled: true,
        SubnetIds: [ref("AppSubnetA")],
        SecurityGroupIds: [ref("EndpointsGroup")],
        PolicyDocument: ESTATE_PIN,
        Tags: tags(),
      },
    };
  }
  return out;
}

/** The interface endpoints' logical ids, in the order ECS_INTERFACE_ENDPOINTS lists them. */
export const ECS_ENDPOINT_IDS: readonly string[] = ECS_INTERFACE_ENDPOINTS.map(endpointId);

/** Everything the generated block of wardensec-ecs.yaml holds. */
export function ecsGeneratedResources(manifestText: string): Record<string, CfnResource> {
  return { ...ecsFoundationResources(), ...ecsWorkloadResources(manifestText) };
}
