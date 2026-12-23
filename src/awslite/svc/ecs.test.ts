import { describe, expect, it } from "vitest";
import { Fake, jsonAnswer, rejection, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { ecsClient } from "./ecs.js";
import { taskAttachmentReader } from "./ecs-isolation.js";

// ECS (Proof-Stop on the proof cluster): ListTasks by who started them, and StopTask by ARN. Run against a local fake.

const CLUSTER = "wardensec-proof";
const TASK = `arn:aws:ecs:eu-west-1:111122223333:task/${CLUSTER}/0123456789abcdef0123456789abcdef`;
const ecs = (t: Transport) => ecsClient(serviceOptions(t));

describe("DescribeTasks attachment reads", () => {
  const task = {
    taskArn: TASK,
    clusterArn: `arn:aws:ecs:eu-west-1:111122223333:cluster/${CLUSTER}`,
    taskDefinitionArn: "arn:aws:ecs:eu-west-1:111122223333:task-definition/example:1",
    group: "service:example",
    lastStatus: "RUNNING",
    desiredStatus: "RUNNING",
    attachments: [
      {
        type: "ElasticNetworkInterface",
        status: "ATTACHED",
        details: [{ name: "networkInterfaceId", value: "eni-01234567" }],
      },
    ],
  };
  it("keeps the task attachment when ECS omits tags and preserves reported tags", async () => {
    for (const tags of [undefined, [], [{ key: "scope", value: "example" }]]) {
      const wire = new Fake(() => jsonAnswer({ tasks: [{ ...task, tags }], failures: [] }));
      const reader = taskAttachmentReader(serviceOptions(wire.transport));
      expect(await reader.describeTask(CLUSTER, TASK)).toEqual({ ...task, tags: tags ?? [] });
      expect(wire.json()).toEqual({ cluster: CLUSTER, tasks: [TASK], include: ["TAGS"] });
    }
  });
  it("still rejects malformed tags and missing attachment evidence", async () => {
    for (const change of [{ tags: [{}] }, { attachments: undefined }]) {
      const wire = new Fake(() => jsonAnswer({ tasks: [{ ...task, ...change }], failures: [] }));
      await expect(
        taskAttachmentReader(serviceOptions(wire.transport)).describeTask(CLUSTER, TASK),
      ).rejects.toMatchObject({
        kind: "malformed",
      });
    }
  });
});

describe("ListTasks", () => {
  it("asks for the RUNNING-desired tasks one starter started, and pages", async () => {
    const fake = new Fake(() => jsonAnswer({ taskArns: [TASK], nextToken: "n2" }));
    const page = await ecs(fake.transport).listTasks(CLUSTER, "wdr-abc123", null);
    expect(page).toEqual({ items: [TASK], next: "n2" });
    expect(fake.operations()).toEqual(["ListTasks"]);
    expect(fake.requests[0]?.headers["x-amz-target"]).toBe("AmazonEC2ContainerServiceV20141113.ListTasks");
    expect(fake.json()).toEqual({ cluster: CLUSTER, startedBy: "wdr-abc123", desiredStatus: "RUNNING" });
  });

  it("refuses an answer naming a task of another cluster", async () => {
    const other = TASK.replace(`task/${CLUSTER}/`, "task/payments/");
    const fake = new Fake(() => jsonAnswer({ taskArns: [other] }));
    expect(await rejection(ecs(fake.transport).listTasks(CLUSTER, "wdr-abc123", null))).toMatchObject({
      kind: "malformed",
    });
  });

  it("refuses a malformed cluster or starter before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    await expect(ecs(fake.transport).listTasks("a b", "wdr-abc123", null)).rejects.toThrow(ProtocolInputError);
    await expect(ecs(fake.transport).listTasks(CLUSTER, "wdr abc", null)).rejects.toThrow(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
  });
});

describe("StopTask", () => {
  it("stops one task of the cluster by ARN, with the reason", async () => {
    const fake = new Fake(() => jsonAnswer({ task: { taskArn: TASK, lastStatus: "RUNNING" } }));
    expect(await ecs(fake.transport).stopTask(CLUSTER, TASK, "Proof stopped: the window closed")).toEqual({
      lastStatus: "RUNNING",
    });
    expect(fake.json()).toEqual({ cluster: CLUSTER, task: TASK, reason: "Proof stopped: the window closed" });
  });

  it("never sends a stop for a task outside the cluster", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    const other = TASK.replace(`task/${CLUSTER}/`, "task/payments/");
    await expect(ecs(fake.transport).stopTask(CLUSTER, other, "x")).rejects.toThrow(/not a task of cluster/);
    expect(fake.requests).toHaveLength(0);
  });
});
