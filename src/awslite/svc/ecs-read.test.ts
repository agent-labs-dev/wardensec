import { describe, expect, it } from "vitest";
import { Fake, jsonAnswer, rejection, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { ecsReadClient } from "./ecs-read.js";

// The install service's read of Warden's ECS runtime: four read calls, each answer held to the cluster asked about.

const CLUSTER = "wardensec";
const TASK = `arn:aws:ecs:eu-west-1:111122223333:task/${CLUSTER}/0123456789abcdef0123456789abcdef`;
const TD = "arn:aws:ecs:eu-west-1:111122223333:task-definition/wardensec-console:3";
const DIGEST = `sha256:${"a".repeat(64)}`;
const ecs = (t: Transport) => ecsReadClient(serviceOptions(t));

describe("ListTasks", () => {
  it("asks for every task of the cluster that is meant to run, and pages", async () => {
    const fake = new Fake(() => jsonAnswer({ taskArns: [TASK], nextToken: "n2" }));
    expect(await ecs(fake.transport).listTasks(CLUSTER, null)).toEqual({ items: [TASK], next: "n2" });
    expect(fake.requests[0]?.headers["x-amz-target"]).toBe("AmazonEC2ContainerServiceV20141113.ListTasks");
    expect(fake.json()).toEqual({ cluster: CLUSTER, desiredStatus: "RUNNING" });
  });

  it("refuses an answer naming a task of another cluster", async () => {
    const fake = new Fake(() => jsonAnswer({ taskArns: [TASK.replace("/wardensec/", "/payments/")] }));
    expect(await rejection(ecs(fake.transport).listTasks(CLUSTER, null))).toMatchObject({ kind: "malformed" });
  });

  it("refuses a malformed cluster before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    await expect(ecs(fake.transport).listTasks("a b", null)).rejects.toThrow(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
  });
});

describe("DescribeTasks", () => {
  it("reads each task's definition and the digests its containers were pulled at", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        tasks: [
          {
            taskArn: TASK,
            taskDefinitionArn: TD,
            lastStatus: "RUNNING",
            containers: [
              { imageDigest: DIGEST },
              { name: "fixture-instruction", reason: "Bearer fixture-value-not-a-credential" },
            ],
          },
        ],
      }),
    );
    expect(await ecs(fake.transport).describeTasks(CLUSTER, [TASK])).toEqual([
      { arn: TASK, taskDefinitionArn: TD, lastStatus: "RUNNING", digests: [DIGEST, null] },
    ]);
    expect(fake.json()).toEqual({ cluster: CLUSTER, tasks: [TASK] });
  });

  it("never asks about a task outside the cluster, and refuses an answer about one it did not ask", async () => {
    const fake = new Fake(() =>
      jsonAnswer({ tasks: [{ taskArn: TASK.replace("0123", "9999"), taskDefinitionArn: TD }] }),
    );
    await expect(
      ecs(fake.transport).describeTasks(CLUSTER, [TASK.replace("/wardensec/", "/payments/")]),
    ).rejects.toThrow(/cluster wardensec/);
    expect(fake.requests).toHaveLength(0);
    expect(await rejection(ecs(fake.transport).describeTasks(CLUSTER, [TASK]))).toMatchObject({ kind: "malformed" });
  });
});

describe("DescribeServices", () => {
  it("reads each service's task definition and its deployments", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        services: [
          {
            serviceName: "wardensec-console",
            clusterArn: "arn:aws:ecs:eu-west-1:111122223333:cluster/wardensec",
            status: "ACTIVE",
            taskDefinition: TD,
            deployments: [{ status: "PRIMARY", taskDefinition: TD }],
          },
        ],
        failures: [],
      }),
    );
    expect(await ecs(fake.transport).describeServices(CLUSTER, ["wardensec-console"])).toEqual([
      {
        name: "wardensec-console",
        status: "ACTIVE",
        taskDefinition: TD,
        deployments: [{ status: "PRIMARY", taskDefinition: TD }],
      },
    ]);
    expect(fake.json()).toEqual({ cluster: CLUSTER, services: ["wardensec-console"] });
  });

  it("refuses an answer about a service of another cluster", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        services: [
          {
            serviceName: "wardensec-console",
            clusterArn: "arn:aws:ecs:eu-west-1:111122223333:cluster/payments",
            taskDefinition: TD,
          },
        ],
      }),
    );
    expect(await rejection(ecs(fake.transport).describeServices(CLUSTER, ["wardensec-console"]))).toMatchObject({
      kind: "malformed",
    });
  });
});

describe("DescribeTaskDefinition", () => {
  it("reads a family's newest revision and its images", async () => {
    const image = `111122223333.dkr.ecr.eu-west-1.amazonaws.com/wardensec/abcdefgh/wardensec@${DIGEST}`;
    const fake = new Fake(() =>
      jsonAnswer({
        taskDefinition: {
          taskDefinitionArn: TD,
          family: "wardensec-console",
          revision: 3,
          status: "ACTIVE",
          containerDefinitions: [{ image }],
        },
      }),
    );
    expect(await ecs(fake.transport).describeTaskDefinition("wardensec-console")).toEqual({
      arn: TD,
      family: "wardensec-console",
      revision: 3,
      status: "ACTIVE",
      images: [image],
    });
    expect(fake.json()).toEqual({ taskDefinition: "wardensec-console" });
  });

  it("refuses an answer for another family, or whose ARN is not its revision", async () => {
    const other = new Fake(() =>
      jsonAnswer({ taskDefinition: { taskDefinitionArn: TD, family: "wardensec-console", revision: 4 } }),
    );
    expect(await rejection(ecsReadClient(serviceOptions(other.transport)).describeTaskDefinition(TD))).toMatchObject({
      kind: "malformed",
    });
    const fake = new Fake(() =>
      jsonAnswer({ taskDefinition: { taskDefinitionArn: TD, family: "wardensec-console", revision: 3 } }),
    );
    expect(await rejection(ecs(fake.transport).describeTaskDefinition("wardensec-lane"))).toMatchObject({
      kind: "malformed",
    });
  });
});
