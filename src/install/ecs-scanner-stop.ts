import { randomUUID } from "node:crypto";
import { AwsError, type Transport } from "../awslite/http.js";
import { restJsonClient, restPath } from "../awslite/restjson.js";
import { type DocumentValue, doc, int, list, opt, req, str, struct } from "../awslite/shape.js";
import type { Credentials } from "../awslite/sigv4.js";
import { clientOptions } from "../awslite/svc/service.js";
import {
  foreignTask,
  scheduleNotDeclared,
  scheduleStillOn,
  serviceTaskUnverified,
  tasksDidNotStop,
  tasksStopping,
} from "../footprint/uninstall-words.js";
import type { FreezeReport } from "../gate/retire/freeze-attempt.js";
import { redactString } from "../redact/log-text.js";
import {
  ECS_CLUSTER_NAME,
  ECS_SCHEDULE_GROUP,
  ECS_SCHEDULE_NAME,
  ECS_SCHEDULE_ROLE,
} from "../runtime/ecs-workload-render.js";
import type { AwsCaller } from "./aws-call.js";
import { ECS_TASK_FAMILIES, type TeardownRun, taskFamilyOf } from "./ecs-teardown.js";
import { pollRemoval, removalRead, transientRemovalRead } from "./removal-reconcile.js";
import type { RemovalScope } from "./removal-target.js";
import { codeOf, failed, signedClientOf } from "./retained.js";
import { removalResources } from "./stack-removal.js";

import type { BatchRecorder } from "./version-delete.js";

// The install's own scanner, ended by the signed decommission (the plan's SCANNER_STOP_STEP): its schedule turned off
// before any stack is deleted, so nothing starts a task into a cluster whose hub, secrets and endpoints are going; and
// before wardensec-ecs is deleted, every task of this install's own task definitions still in its cluster stopped,
// because CloudFormation cannot delete a cluster that holds one (ClusterContainsTasks). Both are read through the
// stack's own resources, never by a name alone, and both run under the administrator's uninstall session.

/** How long the uninstall waits for the tasks it stopped to reach STOPPED. */
export const ECS_TASK_STOP_MS = 10 * 60_000;
const TASK_POLL_MS = 5_000;
const DRAIN_NOTICE_MS = 15_000;
const SAY_EVERY_MS = 60_000;
const ECS_TARGET = "AmazonEC2ContainerServiceV20141113";
const TAGGING_TARGET = "ResourceGroupsTaggingAPI_20170126";
const MAX_PAGES = 20;
const DESCRIBE_BATCH = 100;
const NAMED = 5;

export interface ScannerStop {
  /** The administrator's SDK caller: the stack's resources. */
  readonly admin: AwsCaller;
  /** The same session for the awslite calls: Scheduler, ECS and the tag index. */
  readonly credentials: () => Promise<Credentials>;
  readonly transport?: Transport;
  /** Checks the signed window before each write. */
  readonly confirmedWriters?: (report: FreezeReport) => Promise<void>;
  readonly markRemovalStarted?: () => void;
  readonly announceEnding?: (check: () => void) => Promise<void>;
  readonly beforeWrite?: (() => void) | undefined;
  readonly writerFence?: (identity: string, revision: string, observed: number, reset: boolean) => number;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  readonly report?: ((line: string) => void) | undefined;
  readonly recordBatch?: BatchRecorder | undefined;
}

type Runtime = {
  readonly region: string;
  /** Null once the stack holds no cluster any more. */
  readonly cluster: string | null;
  /** Null when the stack declares no schedule (Workload off) or its schedule is deleted. */
  readonly schedule: { readonly name: string; readonly group: string } | null;
  /** Whether the stack's ECS services still stand: their tasks are the services' own, ended by the stack's delete. */
  readonly services: ReadonlySet<string>;
  readonly definitions: ReadonlyMap<string, string>;
};

class ScheduleStillEnabled extends Error {}

class Undeclared extends Error {
  override readonly name = "EcsResourceNotDeclared";
}

/** What the runtime stack holds now, by its exact id. */
async function runtimeOf(x: ScannerStop, scope: RemovalScope, stackId: string): Promise<Runtime> {
  const region = stackId.split(":")[3] ?? scope.region;
  const page = await removalResources(x.admin, scope, stackId);
  const live = (page.StackResourceSummaries ?? []).filter((r) => r.ResourceStatus !== "DELETE_COMPLETE");
  const one = (logicalId: string, type: string) => {
    const rows = live.filter((r) => r.LogicalResourceId === logicalId);
    if (rows.length > 1 || rows.some((r) => r.ResourceType !== type)) throw new Undeclared();
    return rows[0] ?? null;
  };
  const clusterArn = `arn:${scope.partition}:ecs:${region}:${scope.account}:cluster/${ECS_CLUSTER_NAME}`;
  const cluster = one("Cluster", "AWS::ECS::Cluster");
  if (cluster !== null && cluster.PhysicalResourceId !== ECS_CLUSTER_NAME && cluster.PhysicalResourceId !== clusterArn)
    throw new Undeclared();
  const schedule = one("ScannerSchedule", "AWS::Scheduler::Schedule");
  const group = one("ScheduleGroup", "AWS::Scheduler::ScheduleGroup");
  const schedulerArn = `arn:${scope.partition}:scheduler:${region}:${scope.account}:`;
  if (
    schedule !== null &&
    (![ECS_SCHEDULE_NAME, `${schedulerArn}schedule/${ECS_SCHEDULE_GROUP}/${ECS_SCHEDULE_NAME}`].includes(
      schedule.PhysicalResourceId ?? "",
    ) ||
      ![ECS_SCHEDULE_GROUP, `${schedulerArn}schedule-group/${ECS_SCHEDULE_GROUP}`].includes(
        group?.PhysicalResourceId ?? "",
      ))
  )
    throw new Undeclared();
  const definitions = new Map<string, string>();
  const services = new Set<string>();
  for (const [logical, family] of Object.entries(ECS_TASK_FAMILIES)) {
    const rows = (page.StackResourceSummaries ?? []).filter((r) => r.LogicalResourceId === logical);
    const definition = rows[0]?.PhysicalResourceId;
    if (
      rows.length === 1 &&
      rows[0]?.ResourceType === "AWS::ECS::TaskDefinition" &&
      definition?.startsWith(clusterArn.split(":cluster/")[0] + ":task-definition/") &&
      taskFamilyOf(definition, scope.account, region) === family
    )
      definitions.set(family, definition);
    const service = one(logical.replace("TaskDefinition", "Service"), "AWS::ECS::Service");
    if (service) {
      if (
        family === "wardensec-scanner" ||
        service.PhysicalResourceId !== clusterArn.replace(":cluster/", ":service/") + "/" + family
      )
        throw new Undeclared();
      services.add(family);
    }
  }
  if (
    live.filter((r) => r.ResourceType === "AWS::ECS::Service").length !== services.size ||
    live.filter((r) => r.ResourceType === "AWS::Scheduler::Schedule").length !== (schedule ? 1 : 0)
  )
    throw new Undeclared();
  if (cluster === null && (services.size || schedule)) throw new Undeclared();
  if (schedule && one("ScheduleRole", "AWS::IAM::Role")?.PhysicalResourceId !== ECS_SCHEDULE_ROLE)
    throw new Undeclared();
  return {
    region,
    cluster: cluster === null ? null : clusterArn,
    schedule: schedule === null ? null : { name: ECS_SCHEDULE_NAME, group: ECS_SCHEDULE_GROUP },
    services,
    definitions,
  };
}

const Schedule = struct({
  Arn: req(str({ maxLength: 1600 })),
  Name: req(str({ maxLength: 64 })),
  GroupName: req(str({ maxLength: 64 })),
  State: req(str({ pattern: /^(ENABLED|DISABLED)$/ })),
  ScheduleExpression: req(str({ maxLength: 256 })),
  ScheduleExpressionTimezone: opt(str({ maxLength: 50 })),
  StartDate: opt(doc()),
  EndDate: opt(doc()),
  Description: opt(str({ maxLength: 512 })),
  KmsKeyArn: opt(str({ maxLength: 2048 })),
  FlexibleTimeWindow: req(doc()),
  // The whole target, as Scheduler holds it: UpdateSchedule replaces every field, so the update sends it back as read.
  Target: req(doc()),
  ActionAfterCompletion: opt(str({ maxLength: 32 })),
});
type ScheduleRead = ReturnType<typeof readSchedule> extends Promise<infer T> ? T : never;

function schedulerOf(x: ScannerStop, region: string, creds: Credentials) {
  return restJsonClient(clientOptions("scheduler", { region, credentials: () => creds, transport: x.transport }));
}
async function readSchedule(client: ReturnType<typeof schedulerOf>, name: string, group: string) {
  const path = restPath("/schedules/{Name}", { Name: name });
  return (await client.call("GetSchedule", { method: "GET", path, query: [["groupName", group]] }, Schedule)).value;
}

const field = (v: DocumentValue | undefined, key: string): DocumentValue | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, DocumentValue>)[key] : undefined;

/** The schedule wardensec-ecs declares: its own name and group, its target the stack's cluster, role and scanner. */
function declared(s: ScheduleRead, scope: RemovalScope, rt: Runtime, name: string, group: string): boolean {
  const target = s.Target;
  const definition = field(field(target, "EcsParameters"), "TaskDefinitionArn");
  return (
    s.Arn === `arn:${scope.partition}:scheduler:${rt.region}:${scope.account}:schedule/${group}/${name}` &&
    s.Name === name &&
    s.GroupName === group &&
    field(target, "Arn") === rt.cluster &&
    field(target, "RoleArn") === `arn:${scope.partition}:iam::${scope.account}:role/${ECS_SCHEDULE_ROLE}` &&
    typeof definition === "string" &&
    definition === rt.definitions.get("wardensec-scanner")
  );
}

/**
 * Turns off the scan schedule the runtime stack declares and reads it back: `removed` when it now reads DISABLED,
 * `absent` when the stack holds no schedule (Workload off, or a rerun after the stack's delete took it).
 */
export async function stopScannerSchedule(x: ScannerStop, scope: RemovalScope, stackId: string): Promise<TeardownRun> {
  let rt: Runtime;
  try {
    rt = await runtimeOf(x, scope, stackId);
  } catch (e) {
    return failed(e instanceof Undeclared ? e.name : "StackResourceNotRead");
  }
  if (rt.schedule === null || rt.cluster === null)
    return rt.schedule === null ? "absent" : failed("EcsResourceNotDeclared");
  const { name, group } = rt.schedule;
  const client = schedulerOf(x, rt.region, await x.credentials());
  try {
    await disableRetirementSchedule(x, scope, client, name, group, (schedule) =>
      declared(schedule, scope, rt, name, group),
    );
    return "removed";
  } catch (e) {
    if (e instanceof Undeclared) {
      x.report?.(scheduleNotDeclared(name, "wardensec-ecs"));
      return failed("ScheduleNotDeclared");
    }
    if (e instanceof ScheduleStillEnabled) {
      x.report?.(scheduleStillOn(name));
      return failed("ScheduleStillEnabled");
    }
    if (e instanceof AwsError && e.operation === "GetSchedule" && e.code === "ResourceNotFoundException")
      return "absent";
    return failed(codeOf(e));
  }
}

async function disableRetirementSchedule(
  x: ScannerStop,
  scope: RemovalScope,
  client: ReturnType<typeof schedulerOf>,
  name: string,
  group: string,
  owns: (schedule: ScheduleRead) => boolean,
): Promise<void> {
  const read = () => removalRead(x.sleep, () => readSchedule(client, name, group));
  const got = await read();
  if (!owns(got)) throw new Undeclared();
  if (got.State === "DISABLED") return;
  if (!x.beforeWrite) throw new Error("the removal window could not be read");
  const { Arn: _arn, Name: _name, State: _state, ...rest } = got;
  const body = Object.fromEntries(Object.entries(rest).filter(([, value]) => value !== null)) as Record<
    string,
    DocumentValue
  >;
  const token = randomUUID();
  const finish = x.recordBatch?.(scope.install, "UpdateSchedule", [got.Arn, token]);
  x.beforeWrite();
  try {
    const { value } = await client.call(
      "UpdateSchedule",
      {
        method: "PUT",
        path: restPath("/schedules/{Name}", { Name: name }),
        body: { ...body, State: "DISABLED", ClientToken: token },
      },
      struct({ ScheduleArn: req(str({ maxLength: 1600 })) }),
    );
    if (value.ScheduleArn !== got.Arn) throw new Undeclared();
  } catch (error) {
    if (!transientRemovalRead(error)) throw error;
  }
  const disabled = await pollRemoval({
    now: x.now,
    sleep: x.sleep,
    waitMs: 30_000,
    intervalMs: 5000,
    observe: async () => {
      const after = await read();
      if (after.Arn !== got.Arn || !owns(after)) throw new Undeclared();
      return after.State === "DISABLED" ? true : undefined;
    },
  });
  if (!disabled) throw new ScheduleStillEnabled();
  finish?.(["removal accepted", token]);
}

export async function freezeGateSchedule(
  x: ScannerStop,
  scope: RemovalScope,
  name: string,
  group: string,
): Promise<void> {
  const client = schedulerOf(x, scope.region, await x.credentials());
  const prefix = `arn:${scope.partition}`;
  await disableRetirementSchedule(
    x,
    scope,
    client,
    name,
    group,
    (s) =>
      s.Arn === `${prefix}:scheduler:${scope.region}:${scope.account}:schedule/${group}/${name}` &&
      s.Name === name &&
      s.GroupName === group &&
      field(s.Target, "Arn") === `${prefix}:lambda:${scope.region}:${scope.account}:function:wardensec-gate:live` &&
      field(s.Target, "RoleArn") === `${prefix}:iam::${scope.account}:role/Wardensec-Gate-Scheduler`,
  );
}

const Services = struct({
  services: req(
    list(
      struct({
        serviceArn: req(str()),
        clusterArn: req(str()),
        desiredCount: req(int()),
        runningCount: req(int()),
        pendingCount: req(int()),
      }),
      { maxItems: 3 },
    ),
  ),
});

export async function freezeEcsServices(
  x: ScannerStop,
  scope: RemovalScope,
  stackId: string,
  until?: number,
): Promise<TeardownRun> {
  let writer = "Warden ECS service inventory";
  try {
    const rt = await runtimeOf(x, scope, stackId);
    if (rt.cluster === null) return rt.services.size ? failed("EcsResourceNotDeclared") : "absent";
    const cluster = rt.cluster;
    const ecs = await signedClientOf(x)("ecs", ECS_TARGET, rt.region);
    const services = [...rt.services].map((name) => ({
      name,
      arn: `${cluster.replace(":cluster/", ":service/")}/${name}`,
    }));
    const read = async (service: (typeof services)[number]) => {
      writer = service.name;
      const { value } = await ecs.call("DescribeServices", { cluster, services: [service.arn] }, Services);
      const [row] = value.services;
      if (!row || value.services.length !== 1 || row.serviceArn !== service.arn || row.clusterArn !== cluster)
        throw new Undeclared();
      return row;
    };
    for (const service of services) {
      if ((await read(service)).desiredCount === 0) continue;
      if (!x.beforeWrite) return failed("RemovalWindowUnread");
      x.beforeWrite();
      await ecs.call("UpdateService", { cluster, service: service.arn, desiredCount: 0 }, struct({}));
    }
    const deadline = Math.min(until ?? Infinity, x.now() + ECS_TASK_STOP_MS);
    for (;;) {
      const pending = (
        await Promise.all(
          services.map(async (service) => {
            const { desiredCount, runningCount, pendingCount } = await read(service);
            return desiredCount !== 0 || runningCount !== 0 || pendingCount !== 0 ? service.name : null;
          }),
        )
      ).filter((name) => name !== null);
      if (!pending.length) return services.length ? "removed" : "absent";
      if (x.now() >= deadline) {
        writer = pending.join(", ");
        break;
      }
      x.report?.(`Still waiting for ${pending.join(", ")} to stop.`);
      await x.sleep(Math.min(TASK_POLL_MS, Math.max(0, deadline - x.now())));
    }
  } catch {
    // A lost update is resolved by the next run's exact read.
  }
  x.report?.(
    `Could not verify that ${writer} stopped. Check the service and removal session, then run uninstall again.`,
  );
  return failed("RETIRE_WRITER_UNVERIFIED");
}

const TaskList = struct({
  taskArns: req(list(str({ maxLength: 2048 }), { maxItems: 100 })),
  nextToken: opt(str({ maxLength: 4096 })),
});
const Tasks = struct({
  tasks: req(
    list(
      struct({
        taskArn: req(str({ maxLength: 2048 })),
        clusterArn: req(str({ maxLength: 2048 })),
        taskDefinitionArn: req(str({ maxLength: 2048 })),
        lastStatus: req(str({ maxLength: 32 })),
        desiredStatus: req(str({ maxLength: 32 })),
        startedBy: opt(str({ maxLength: 256 })),
        group: opt(str({ maxLength: 256 })),
      }),
      { maxItems: DESCRIBE_BATCH },
    ),
  ),
  failures: opt(
    list(struct({ arn: opt(str({ maxLength: 2048 })), reason: opt(str({ maxLength: 256 })) }), { maxItems: 100 }),
  ),
});

/** A value from the account, shown only when it is plain identifier text; anything else is withheld. */
const shown = (v: string | null | undefined): string =>
  v && /^[A-Za-z0-9:/._@+=-]{1,256}$/.test(v) && redactString(v) === v ? v : "(withheld)";

/**
 * Stops every task in the runtime stack's cluster that runs one of this install's own task definitions (one of its
 * five families, in a revision verified against this install). It stops stand-alone tasks by ARN and waits for
 * the service controllers to drain their tasks after scaling. A foreign task stops removal.
 * `removed` means it stopped a stand-alone task and `absent` means none required that action.
 */
export async function stopInstallTasks(
  x: ScannerStop,
  scope: RemovalScope,
  stackId: string,
  until?: number,
  preview?: (writers: readonly string[]) => void,
  stoppedRemoval = false,
): Promise<TeardownRun> {
  let rt: Runtime;
  try {
    rt = await runtimeOf(x, scope, stackId);
  } catch (e) {
    return failed(e instanceof Undeclared ? e.name : "StackResourceNotRead");
  }
  const cluster = rt.cluster;
  if (cluster === null) return "absent";
  const prefix = `${cluster.replace(":cluster/", ":task/")}/`;
  const signed = signedClientOf({ credentials: x.credentials, ...(x.transport ? { transport: x.transport } : {}) });
  const ecs = await signed("ecs", ECS_TARGET, rt.region);
  const tagging = await signed("tagging", TAGGING_TARGET, rt.region);
  const owned = new Map<string, boolean>();
  const asked = new Set<string>();
  const began = x.now();
  const deadline = Math.min(until ?? Infinity, began + ECS_TASK_STOP_MS);
  let said = Number.NEGATIVE_INFINITY;
  const listed = async (desiredStatus: "RUNNING" | "STOPPED", serviceName?: string) => {
    const out: string[] = [];
    let token: string | undefined;
    for (let page = 0; page < MAX_PAGES; page++) {
      const r = await ecs.call(
        "ListTasks",
        {
          cluster,
          desiredStatus,
          ...(serviceName ? { serviceName } : {}),
          maxResults: 100,
          ...(token === undefined ? {} : { nextToken: token }),
        },
        TaskList,
      );
      out.push(...r.value.taskArns);
      token = r.value.nextToken ?? undefined;
      if (token === undefined || token === "") return out;
    }
    throw new Error("the task listing is longer than the uninstall reads");
  };
  const ours = async (t: { clusterArn: string; taskDefinitionArn: string }) => {
    const family = taskFamilyOf(t.taskDefinitionArn, scope.account, rt.region);
    if (
      t.clusterArn !== cluster ||
      !t.taskDefinitionArn.startsWith(`arn:${scope.partition}:ecs:${rt.region}:${scope.account}:task-definition/`) ||
      !family
    )
      return false;
    if (rt.definitions.get(family) === t.taskDefinitionArn) return true;
    const known = owned.get(t.taskDefinitionArn);
    if (known !== undefined) return known;
    const tags = await tagging.call(
      "GetResources",
      { ResourceARNList: [t.taskDefinitionArn] },
      struct({
        ResourceTagMappingList: req(
          list(struct({ ResourceARN: req(str()), Tags: req(list(struct({ Key: req(str()), Value: req(str()) }))) })),
        ),
        PaginationToken: opt(str()),
      }),
    );
    const [row] = tags.value.ResourceTagMappingList;
    const mine =
      !tags.value.PaginationToken &&
      tags.value.ResourceTagMappingList.length === 1 &&
      row?.ResourceARN === t.taskDefinitionArn &&
      row.Tags.some((tag) => tag.Key === "aws:cloudformation:stack-id" && tag.Value === stackId) &&
      row.Tags.some(
        (tag) =>
          tag.Key === "aws:cloudformation:logical-id" &&
          Object.hasOwn(ECS_TASK_FAMILIES, tag.Value) &&
          ECS_TASK_FAMILIES[tag.Value] === family,
      ) &&
      row.Tags.some((tag) => tag.Key === "wardensec:install" && tag.Value === scope.install);
    owned.set(t.taskDefinitionArn, mine);
    return mine;
  };
  try {
    for (;;) {
      const arns = [...new Set([...(await listed("RUNNING")), ...(await listed("STOPPED"))])];
      const rows = [];
      for (let i = 0; i < arns.length; i += DESCRIBE_BATCH) {
        const r = await ecs.call("DescribeTasks", { cluster, tasks: arns.slice(i, i + DESCRIBE_BATCH) }, Tasks);
        const requested = arns.slice(i, i + DESCRIBE_BATCH);
        const answers = [...r.value.tasks.map((t) => t.taskArn), ...(r.value.failures ?? []).map((f) => f.arn)];
        if (
          answers.length !== requested.length ||
          new Set(answers).size !== requested.length ||
          !requested.every(
            (a) => answers.includes(a) && a.startsWith(prefix) && /^[a-f0-9]{32}$/.test(a.slice(prefix.length)),
          ) ||
          (r.value.failures ?? []).some((f) => f.reason !== "MISSING")
        )
          return failed("EcsTasksNotRead");
        rows.push(...r.value.tasks);
      }
      const standing = rows.filter((t) => t.lastStatus !== "STOPPED");
      const left = [];
      const foreign = [];
      const drainingServiceTasks: string[] = [];
      const serviceTasks = new Map<string, Set<string>>();
      for (const t of standing) {
        if (!(await ours(t))) {
          foreign.push(t);
          continue;
        }
        if (t.group?.startsWith("service:") || t.startedBy?.startsWith("ecs-svc/")) {
          const name = t.group?.startsWith("service:") ? t.group.slice(8) : "";
          if (rt.services.has(name) && !serviceTasks.has(name)) {
            serviceTasks.set(name, new Set([...(await listed("RUNNING", name)), ...(await listed("STOPPED", name))]));
          }
          if (
            !serviceTasks.get(name)?.has(t.taskArn) ||
            taskFamilyOf(t.taskDefinitionArn, scope.account, rt.region) !== name ||
            !/^ecs-svc\/[0-9]+$/.test(t.startedBy ?? "")
          ) {
            x.report?.(serviceTaskUnverified(shown(t.taskArn), shown(name)));
            return failed("ServiceTaskNotOwned");
          }
          drainingServiceTasks.push(shown(t.taskArn));
        } else left.push(t);
      }
      if (foreign.length > 0) {
        for (const t of foreign.slice(0, NAMED))
          x.report?.(
            foreignTask(
              shown(t.taskArn),
              shown(t.taskDefinitionArn),
              shown(t.startedBy),
              shown(t.lastStatus),
              ECS_CLUSTER_NAME,
            ),
          );
        return failed("ForeignTaskInCluster");
      }
      if (preview) {
        preview([
          `Stand-alone tasks in ${cluster} from these task families: ${Object.values(ECS_TASK_FAMILIES).join(", ")}.`,
          ...left.map((task) => task.taskArn),
        ]);
        return "absent";
      }
      if (left.length === 0 && drainingServiceTasks.length === 0) return asked.size > 0 ? "removed" : "absent";
      for (const t of left) {
        if (t.desiredStatus !== "RUNNING" || asked.has(t.taskArn)) continue;
        if (!x.beforeWrite) return failed("RemovalWindowUnread");
        x.beforeWrite();
        await ecs.call(
          "StopTask",
          {
            cluster,
            task: t.taskArn,
            reason: stoppedRemoval
              ? "Warden stopped-install removal"
              : "Warden uninstall under the signed decommission",
          },
          struct({ task: opt(struct({ taskArn: opt(str({ maxLength: 2048 })) })) }),
        );
        asked.add(t.taskArn);
      }
      if (x.now() >= deadline) {
        x.report?.(
          tasksDidNotStop(
            left.length + drainingServiceTasks.length,
            ECS_CLUSTER_NAME,
            (until === undefined ? ECS_TASK_STOP_MS : Math.max(0, deadline - began)) / 60_000,
            [...left.map((t) => shown(t.taskArn)), ...drainingServiceTasks].slice(0, NAMED),
          ),
        );
        return failed("EcsTasksDidNotStop");
      }
      if (x.now() - said >= (until === undefined ? SAY_EVERY_MS : DRAIN_NOTICE_MS)) {
        x.report?.(tasksStopping(left.length + drainingServiceTasks.length, ECS_CLUSTER_NAME));
        said = x.now();
      }
      await x.sleep(Math.min(TASK_POLL_MS, Math.max(0, deadline - x.now())));
    }
  } catch (e) {
    if (e instanceof Error && e.name === "RemovalWindowEnded") throw e;
    return failed(codeOf(e));
  }
}
