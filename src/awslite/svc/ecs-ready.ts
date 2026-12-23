import { jsonClient } from "../json.js";
import type { Page } from "../protocol.js";
import { int, list, opt, req, str, struct, time } from "../shape.js";
import { ARN, checkPattern, checkToken, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// ECS (JSON 1.1): setup's read of what Warden's tasks are doing, for the install checklist's three ECS rows. Read only:
// DescribeClusters, DescribeServices, ListTasks (running or stopped, by family or by who started them) and
// DescribeTasks. Nothing here registers, starts, stops or changes anything. Every answer is held to the cluster asked
// about; text that ECS or a container wrote is bounded and is only ever shown, never obeyed.

const TARGET = "AmazonEC2ContainerServiceV20141113";
const NAME = /^[A-Za-z0-9_-]{1,255}$/;
const STARTED_BY = /^[A-Za-z0-9_./:-]{1,128}$/;
const TASK_DEFINITION =
  /^(arn:aws(-[a-z]+)*:ecs:[a-z0-9-]{1,32}:\d{12}:task-definition\/)?[A-Za-z0-9_-]{1,255}(:[1-9][0-9]{0,9})?$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const WORD = { maxLength: 64 } as const;
const SENTENCE = { maxLength: 1024 } as const;

export interface EcsClusterRead {
  readonly name: string;
  readonly status: string | null;
  readonly activeServices: number;
  readonly runningTasks: number;
  readonly pendingTasks: number;
}

export interface EcsDeploymentDetail {
  readonly status: string | null;
  /** COMPLETED, IN_PROGRESS or FAILED; null where ECS reports none (no circuit breaker). */
  readonly rolloutState: string | null;
  readonly rolloutReason: string | null;
  readonly taskDefinition: string;
  readonly desired: number;
  readonly running: number;
  readonly pending: number;
  readonly failed: number;
}

export interface EcsServiceDetail {
  readonly name: string;
  readonly status: string | null;
  readonly taskDefinition: string;
  readonly desired: number;
  readonly running: number;
  readonly pending: number;
  readonly deployments: readonly EcsDeploymentDetail[];
  /** The newest service events, newest first. */
  readonly events: readonly { readonly at: Date | null; readonly message: string }[];
}

export interface EcsContainerDetail {
  readonly name: string | null;
  readonly exitCode: number | null;
  readonly reason: string | null;
  readonly image?: string;
  readonly imageDigest: string | null;
}

export interface EcsTaskDetail {
  readonly arn: string;
  readonly taskDefinition: string;
  readonly lastStatus: string | null;
  readonly desiredStatus: string | null;
  readonly healthStatus: string | null;
  readonly createdAt: Date | null;
  readonly startedAt: Date | null;
  readonly stoppedAt: Date | null;
  readonly stoppedReason: string | null;
  readonly stopCode: string | null;
  readonly startedBy: string | null;
  readonly containers: readonly EcsContainerDetail[];
}

export interface EcsTaskFilter {
  readonly desired: "RUNNING" | "STOPPED";
  /** One of family and startedBy: ECS does not combine them. */
  readonly serviceName?: string;
  readonly family?: string;
  readonly startedBy?: string;
}

export interface EcsReadyClient {
  /** Null where ECS does not know the cluster. An INACTIVE cluster is returned as it is. */
  describeCluster(cluster: string): Promise<EcsClusterRead | null>;
  /** At most 10 services of `cluster`, by name. A service ECS does not find is absent from the answer. */
  describeServices(cluster: string, names: readonly string[]): Promise<readonly EcsServiceDetail[]>;
  /** One page of the tasks of `cluster` ECS still holds (stopped ones for about an hour). */
  listTasks(cluster: string, token: string | null, filter: EcsTaskFilter): Promise<Page<string>>;
  /** At most 100 tasks of `cluster`, by ARN. */
  describeTasks(cluster: string, arns: readonly string[]): Promise<readonly EcsTaskDetail[]>;
}

const taskArnOf = (cluster: string) =>
  new RegExp(`^arn:aws(-[a-z]+)*:ecs:[a-z0-9-]{1,32}:\\d{12}:task/${cluster}/[a-f0-9]{32}$`);

export function ecsReadyClient(opts: ServiceOptions): EcsReadyClient {
  const client = jsonClient({ ...clientOptions("ecs", opts), version: "1.1", targetPrefix: TARGET });
  const cluster = (c: string): string => checkPattern(c, NAME, "cluster name");
  return {
    async describeCluster(c) {
      const name = cluster(c);
      const r = await client.call(
        "DescribeClusters",
        { clusters: [name] },
        struct({
          clusters: opt(
            list(
              struct({
                clusterName: req(str({ pattern: NAME })),
                status: opt(str(WORD)),
                activeServicesCount: opt(int()),
                runningTasksCount: opt(int()),
                pendingTasksCount: opt(int()),
              }),
              { maxItems: 10 },
            ),
          ),
        }),
      );
      const found = r.value.clusters ?? [];
      if (found.some((x) => x.clusterName !== name)) throw malformedAnswer("ecs", "DescribeClusters", r);
      const one = found[0];
      return one === undefined
        ? null
        : {
            name,
            status: one.status ?? null,
            activeServices: one.activeServicesCount ?? 0,
            runningTasks: one.runningTasksCount ?? 0,
            pendingTasks: one.pendingTasksCount ?? 0,
          };
    },

    async describeServices(c, names) {
      const name = cluster(c);
      if (names.length === 0) return [];
      if (names.length > 10) throw new Error("DescribeServices reads at most 10 services");
      const asked = names.map((n) => checkPattern(n, NAME, "service name"));
      const r = await client.call(
        "DescribeServices",
        { cluster: name, services: asked },
        struct({
          services: opt(
            list(
              struct({
                serviceName: req(str({ pattern: NAME })),
                clusterArn: opt(str({ pattern: ARN })),
                status: opt(str(WORD)),
                taskDefinition: req(str({ pattern: TASK_DEFINITION })),
                desiredCount: req(int()),
                runningCount: req(int()),
                pendingCount: req(int()),
                deployments: opt(
                  list(
                    struct({
                      status: opt(str(WORD)),
                      rolloutState: opt(str(WORD)),
                      rolloutStateReason: opt(str(SENTENCE)),
                      taskDefinition: req(str({ pattern: TASK_DEFINITION })),
                      desiredCount: opt(int()),
                      runningCount: opt(int()),
                      pendingCount: opt(int()),
                      failedTasks: opt(int()),
                    }),
                    { maxItems: 20 },
                  ),
                ),
                events: opt(list(struct({ createdAt: opt(time()), message: opt(str(SENTENCE)) }), { maxItems: 100 })),
              }),
              { maxItems: 10 },
            ),
          ),
        }),
      );
      const services = r.value.services ?? [];
      if (
        services.some(
          (s) => !asked.includes(s.serviceName) || (s.clusterArn != null && !s.clusterArn.endsWith(`:cluster/${name}`)),
        )
      )
        throw malformedAnswer("ecs", "DescribeServices", r);
      return services.map((s) => ({
        name: s.serviceName,
        status: s.status ?? null,
        taskDefinition: s.taskDefinition,
        desired: s.desiredCount,
        running: s.runningCount,
        pending: s.pendingCount,
        deployments: (s.deployments ?? []).map((d) => ({
          status: d.status ?? null,
          rolloutState: d.rolloutState ?? null,
          rolloutReason: d.rolloutStateReason ?? null,
          taskDefinition: d.taskDefinition,
          desired: d.desiredCount ?? 0,
          running: d.runningCount ?? 0,
          pending: d.pendingCount ?? 0,
          failed: d.failedTasks ?? 0,
        })),
        events: (s.events ?? []).slice(0, 5).map((e) => ({ at: e.createdAt ?? null, message: e.message ?? "" })),
      }));
    },

    async listTasks(c, token, filter) {
      const name = cluster(c);
      if ((filter.family !== undefined || filter.serviceName !== undefined) && filter.startedBy !== undefined)
        throw new Error("ListTasks takes a family or a starter, not both");
      const r = await client.call(
        "ListTasks",
        {
          cluster: name,
          desiredStatus: filter.desired,
          ...(filter.serviceName === undefined
            ? {}
            : { serviceName: checkPattern(filter.serviceName, NAME, "service name") }),
          ...(filter.family === undefined ? {} : { family: checkPattern(filter.family, NAME, "task family") }),
          ...(filter.startedBy === undefined
            ? {}
            : { startedBy: checkPattern(filter.startedBy, STARTED_BY, "starter") }),
          nextToken: checkToken(token),
        },
        struct({
          taskArns: req(list(str({ pattern: ARN }), { maxItems: 100 })),
          nextToken: opt(str({ maxLength: 4096 })),
        }),
      );
      const arns = [...r.value.taskArns];
      // A task of another cluster in the answer is not one this read asked about.
      if (arns.some((a) => !taskArnOf(name).test(a))) throw malformedAnswer("ecs", "ListTasks", r);
      return { items: arns, next: r.value.nextToken ?? null };
    },

    async describeTasks(c, arns) {
      const name = cluster(c);
      if (arns.length === 0) return [];
      if (arns.length > 100 || arns.some((a) => !taskArnOf(name).test(a)))
        throw new Error(`DescribeTasks reads at most 100 tasks of cluster ${name}`);
      const r = await client.call(
        "DescribeTasks",
        { cluster: name, tasks: [...arns] },
        struct({
          tasks: opt(
            list(
              struct({
                taskArn: req(str({ pattern: ARN })),
                taskDefinitionArn: req(str({ pattern: TASK_DEFINITION })),
                lastStatus: opt(str(WORD)),
                desiredStatus: opt(str(WORD)),
                healthStatus: opt(str(WORD)),
                createdAt: opt(time()),
                startedAt: opt(time()),
                stoppedAt: opt(time()),
                stoppedReason: opt(str(SENTENCE)),
                stopCode: opt(str(WORD)),
                startedBy: opt(str({ maxLength: 128 })),
                containers: opt(
                  list(
                    struct({
                      name: opt(str({ maxLength: 255 })),
                      exitCode: opt(int()),
                      reason: opt(str(SENTENCE)),
                      image: opt(str({ maxLength: 512 })),
                      imageDigest: opt(str({ pattern: DIGEST })),
                    }),
                    { maxItems: 10 },
                  ),
                ),
              }),
              { maxItems: 100 },
            ),
          ),
        }),
      );
      const tasks = r.value.tasks ?? [];
      if (tasks.some((t) => !arns.includes(t.taskArn))) throw malformedAnswer("ecs", "DescribeTasks", r);
      return tasks.map((t) => ({
        arn: t.taskArn,
        taskDefinition: t.taskDefinitionArn,
        lastStatus: t.lastStatus ?? null,
        desiredStatus: t.desiredStatus ?? null,
        healthStatus: t.healthStatus ?? null,
        createdAt: t.createdAt ?? null,
        startedAt: t.startedAt ?? null,
        stoppedAt: t.stoppedAt ?? null,
        stoppedReason: t.stoppedReason ?? null,
        stopCode: t.stopCode ?? null,
        startedBy: t.startedBy ?? null,
        containers: (t.containers ?? []).map((x) => ({
          name: x.name ?? null,
          exitCode: x.exitCode ?? null,
          reason: x.reason ?? null,
          ...(x.image == null ? {} : { image: x.image }),
          imageDigest: x.imageDigest ?? null,
        })),
      }));
    },
  };
}
