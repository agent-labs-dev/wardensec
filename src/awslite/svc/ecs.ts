import { jsonClient } from "../json.js";
import type { Page } from "../protocol.js";
import { list, opt, req, str, struct } from "../shape.js";
import {
  ARN,
  checkPattern,
  checkText,
  checkToken,
  clientOptions,
  malformedAnswer,
  type ServiceOptions,
} from "./service.js";

// ECS (JSON 1.1): the two calls Proof-Stop makes on the proof cluster: ListTasks, filtered to the tasks one run
// started that are still meant to run, and StopTask on one of them by its ARN. Nothing else.

const TARGET = "AmazonEC2ContainerServiceV20141113";
const CLUSTER = /^[A-Za-z0-9_-]{1,255}$/;
const STARTED_BY = /^[A-Za-z0-9_-]{1,36}$/;
const TASK_ARN = /^arn:aws(-[a-z]+)*:ecs:[a-z0-9-]{1,32}:\d{12}:task\/[A-Za-z0-9_-]{1,255}\/[a-f0-9]{32}$/;

export interface EcsClient {
  /** The RUNNING-desired tasks of `cluster` that `startedBy` started, one page. */
  listTasks(cluster: string, startedBy: string, token: string | null): Promise<Page<string>>;
  /** Stops one task of `cluster` named by its ARN; the reason is shown in the task's stop record. */
  stopTask(cluster: string, taskArn: string, reason: string): Promise<{ readonly lastStatus: string | null }>;
}

export function ecsClient(opts: ServiceOptions): EcsClient {
  const client = jsonClient({ ...clientOptions("ecs", opts), version: "1.1", targetPrefix: TARGET });
  const cluster = (c: string): string => checkPattern(c, CLUSTER, "cluster name");
  return {
    async listTasks(c, startedBy, token) {
      const r = await client.call(
        "ListTasks",
        {
          cluster: cluster(c),
          startedBy: checkPattern(startedBy, STARTED_BY, "startedBy"),
          desiredStatus: "RUNNING",
          nextToken: checkToken(token),
        },
        struct({
          taskArns: opt(list(str({ pattern: ARN }), { maxItems: 100 })),
          nextToken: opt(str({ maxLength: 4096 })),
        }),
      );
      const arns = [...(r.value.taskArns ?? [])];
      // A task of another cluster in the answer is not one this call asked about.
      if (arns.some((a) => !TASK_ARN.test(a) || a.split("/")[1] !== c)) throw malformedAnswer("ecs", "ListTasks", r);
      return { items: arns, next: r.value.nextToken };
    },

    async stopTask(c, taskArn, reason) {
      const name = cluster(c);
      if (!TASK_ARN.test(taskArn) || taskArn.split("/")[1] !== name) {
        throw new Error(`${taskArn} is not a task of cluster ${name}`);
      }
      const r = await client.call(
        "StopTask",
        { cluster: name, task: taskArn, reason: checkText(reason, "stop reason", { min: 1, max: 255 }) },
        struct({ task: opt(struct({ taskArn: req(str({ pattern: ARN })), lastStatus: opt(str({ maxLength: 64 })) })) }),
      );
      if (r.value.task !== null && r.value.task !== undefined && r.value.task.taskArn !== taskArn) {
        throw malformedAnswer("ecs", "StopTask", r);
      }
      return { lastStatus: r.value.task?.lastStatus ?? null };
    },
  };
}
