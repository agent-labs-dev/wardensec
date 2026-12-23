import { jsonClient } from "../json.js";
import type { Page } from "../protocol.js";
import { int, list, opt, req, str, struct } from "../shape.js";
import { ARN, checkPattern, checkToken, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// ECS (JSON 1.1): the install service's read of Warden's own runtime in one cluster, for its readback after an apply
// and in the hourly sweep: ListTasks, DescribeTasks, DescribeServices and DescribeTaskDefinition. Read only: nothing
// here registers, starts, stops or changes anything. Every answer is held to the cluster asked about.

const TARGET = "AmazonEC2ContainerServiceV20141113";
const CLUSTER = /^[A-Za-z0-9_-]{1,255}$/;
const NAME = /^[A-Za-z0-9_-]{1,255}$/;
const TASK_DEFINITION =
  /^(arn:aws(-[a-z]+)*:ecs:[a-z0-9-]{1,32}:\d{12}:task-definition\/)?[A-Za-z0-9_-]{1,255}(:[1-9][0-9]{0,9})?$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const WORD = { maxLength: 64 } as const;

export interface EcsTaskRead {
  readonly arn: string;
  readonly taskDefinitionArn: string;
  readonly lastStatus: string | null;
  /** One entry per container, including those whose runtime digest ECS did not report. */
  readonly digests: readonly (string | null)[];
}

export interface EcsServiceRead {
  readonly name: string;
  readonly status: string | null;
  readonly taskDefinition: string;
  readonly deployments: readonly { readonly status: string | null; readonly taskDefinition: string }[];
}

export interface EcsTaskDefinitionRead {
  readonly arn: string;
  readonly family: string;
  readonly revision: number;
  readonly status: string | null;
  readonly images: readonly string[];
}

export interface EcsReadClient {
  /** The tasks of `cluster` with the given desired status, one page. */
  listTasks(cluster: string, token: string | null, desired?: "RUNNING" | "STOPPED"): Promise<Page<string>>;
  /** At most 100 tasks of `cluster`, by ARN. */
  describeTasks(cluster: string, arns: readonly string[]): Promise<readonly EcsTaskRead[]>;
  /** At most 10 services of `cluster`, by name. A service ECS does not find is absent from the answer. */
  describeServices(cluster: string, names: readonly string[]): Promise<readonly EcsServiceRead[]>;
  /** One task definition: a family (its newest active revision) or an ARN with its revision. */
  describeTaskDefinition(name: string): Promise<EcsTaskDefinitionRead>;
}

const taskArnOf = (cluster: string) =>
  new RegExp(`^arn:aws(-[a-z]+)*:ecs:[a-z0-9-]{1,32}:\\d{12}:task/${cluster}/[a-f0-9]{32}$`);

export function ecsReadClient(opts: ServiceOptions): EcsReadClient {
  const client = jsonClient({ ...clientOptions("ecs", opts), version: "1.1", targetPrefix: TARGET });
  const cluster = (c: string): string => checkPattern(c, CLUSTER, "cluster name");
  return {
    async listTasks(c, token, desired = "RUNNING") {
      const name = cluster(c);
      const r = await client.call(
        "ListTasks",
        { cluster: name, desiredStatus: desired, nextToken: checkToken(token) },
        struct({
          taskArns: req(list(str({ pattern: ARN }), { maxItems: 100 })),
          nextToken: opt(str({ maxLength: 4096 })),
        }),
      );
      const arns = [...r.value.taskArns];
      // A task of another cluster in the answer is not one this read asked about.
      if (arns.some((a) => !taskArnOf(name).test(a))) throw malformedAnswer("ecs", "ListTasks", r);
      return { items: arns, next: r.value.nextToken };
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
                containers: opt(list(struct({ imageDigest: opt(str({ pattern: DIGEST })) }), { maxItems: 10 })),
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
        taskDefinitionArn: t.taskDefinitionArn,
        lastStatus: t.lastStatus ?? null,
        digests: (t.containers ?? []).map((x) => x.imageDigest ?? null),
      }));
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
                deployments: opt(
                  list(struct({ status: opt(str(WORD)), taskDefinition: req(str({ pattern: TASK_DEFINITION })) }), {
                    maxItems: 20,
                  }),
                ),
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
        deployments: (s.deployments ?? []).map((d) => ({ status: d.status ?? null, taskDefinition: d.taskDefinition })),
      }));
    },

    async describeTaskDefinition(n) {
      const asked = checkPattern(n, TASK_DEFINITION, "task definition");
      const r = await client.call(
        "DescribeTaskDefinition",
        { taskDefinition: asked },
        struct({
          taskDefinition: req(
            struct({
              taskDefinitionArn: req(str({ pattern: TASK_DEFINITION })),
              family: req(str({ pattern: NAME })),
              revision: req(int()),
              status: opt(str(WORD)),
              containerDefinitions: opt(list(struct({ image: opt(str({ maxLength: 1024 })) }), { maxItems: 10 })),
            }),
          ),
        }),
      );
      const d = r.value.taskDefinition;
      const family = asked.replace(/^.*task-definition\//, "").split(":")[0];
      if (
        d.family !== family ||
        !d.taskDefinitionArn.endsWith(`:task-definition/${d.family}:${d.revision}`) ||
        (asked.startsWith("arn:") && asked !== d.taskDefinitionArn)
      )
        throw malformedAnswer("ecs", "DescribeTaskDefinition", r);
      return {
        arn: d.taskDefinitionArn,
        family: d.family,
        revision: d.revision,
        status: d.status ?? null,
        images: (d.containerDefinitions ?? []).flatMap((x) => (x.image == null ? [] : [x.image])),
      };
    },
  };
}
