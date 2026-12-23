import { describe, expect, it } from "vitest";
import { Fake, jsonAnswer, rejection, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { ecsReadyClient } from "./ecs-ready.js";

// Setup's read of what Warden's tasks are doing: five read calls, each answer held to the cluster asked about.

const CLUSTER = "wardensec";
const TASK = `arn:aws:ecs:eu-west-1:111122223333:task/${CLUSTER}/0123456789abcdef0123456789abcdef`;
const TD = "arn:aws:ecs:eu-west-1:111122223333:task-definition/wardensec-console:3";
const DIGEST = `sha256:${"a".repeat(64)}`;
const ecs = (t: Transport) => ecsReadyClient(serviceOptions(t));

describe("DescribeClusters", () => {
  it("reads the cluster's status and counts", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        clusters: [
          {
            clusterName: CLUSTER,
            status: "ACTIVE",
            activeServicesCount: 3,
            runningTasksCount: 5,
            pendingTasksCount: 0,
          },
        ],
      }),
    );
    expect(await ecs(fake.transport).describeCluster(CLUSTER)).toEqual({
      name: CLUSTER,
      status: "ACTIVE",
      activeServices: 3,
      runningTasks: 5,
      pendingTasks: 0,
    });
    expect(fake.requests[0]?.headers["x-amz-target"]).toBe("AmazonEC2ContainerServiceV20141113.DescribeClusters");
    expect(fake.json()).toEqual({ clusters: [CLUSTER] });
  });

  it("answers null for a cluster ECS lists as missing, and refuses an answer about another one", async () => {
    const missing = new Fake(() => jsonAnswer({ clusters: [], failures: [{ arn: CLUSTER, reason: "MISSING" }] }));
    expect(await ecs(missing.transport).describeCluster(CLUSTER)).toBeNull();
    const other = new Fake(() => jsonAnswer({ clusters: [{ clusterName: "payments", status: "ACTIVE" }] }));
    expect(await rejection(ecs(other.transport).describeCluster(CLUSTER))).toMatchObject({ kind: "malformed" });
  });
});

describe("DescribeServices", () => {
  it("reads counts, each deployment's roll-out state and the newest events", async () => {
    const events = Array.from({ length: 8 }, (_, i) => ({ createdAt: 1_790_000_000 - i, message: `event ${i}` }));
    const fake = new Fake(() =>
      jsonAnswer({
        services: [
          {
            serviceName: "wardensec-console",
            clusterArn: `arn:aws:ecs:eu-west-1:111122223333:cluster/${CLUSTER}`,
            status: "ACTIVE",
            taskDefinition: TD,
            desiredCount: 2,
            runningCount: 1,
            pendingCount: 1,
            deployments: [
              {
                status: "PRIMARY",
                rolloutState: "FAILED",
                rolloutStateReason: "tasks failed to start",
                taskDefinition: TD,
                desiredCount: 2,
                runningCount: 1,
                pendingCount: 1,
                failedTasks: 3,
              },
            ],
            events,
          },
        ],
      }),
    );
    const [one] = await ecs(fake.transport).describeServices(CLUSTER, ["wardensec-console"]);
    expect(one).toMatchObject({
      name: "wardensec-console",
      status: "ACTIVE",
      taskDefinition: TD,
      desired: 2,
      running: 1,
      pending: 1,
      deployments: [
        {
          status: "PRIMARY",
          rolloutState: "FAILED",
          rolloutReason: "tasks failed to start",
          taskDefinition: TD,
          desired: 2,
          running: 1,
          pending: 1,
          failed: 3,
        },
      ],
    });
    expect(one?.events).toHaveLength(5);
    expect(one?.events[0]?.message).toBe("event 0");
    expect(fake.json()).toEqual({ cluster: CLUSTER, services: ["wardensec-console"] });
  });

  it("refuses an answer about a service it did not ask for or one of another cluster", async () => {
    const asked = new Fake(() => jsonAnswer({ services: [{ serviceName: "other", taskDefinition: TD }] }));
    expect(await rejection(ecs(asked.transport).describeServices(CLUSTER, ["wardensec-console"]))).toMatchObject({
      kind: "malformed",
    });
    const elsewhere = new Fake(() =>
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
    expect(await rejection(ecs(elsewhere.transport).describeServices(CLUSTER, ["wardensec-console"]))).toMatchObject({
      kind: "malformed",
    });
  });
});

describe("ListTasks", () => {
  it("asks for stopped tasks of one family, and pages", async () => {
    const fake = new Fake(() => jsonAnswer({ taskArns: [TASK], nextToken: "n2" }));
    expect(
      await ecs(fake.transport).listTasks(CLUSTER, null, { desired: "STOPPED", family: "wardensec-scanner" }),
    ).toEqual({ items: [TASK], next: "n2" });
    expect(fake.json()).toEqual({ cluster: CLUSTER, desiredStatus: "STOPPED", family: "wardensec-scanner" });
  });

  it("limits stopped-task evidence to the requested ECS service", async () => {
    const fake = new Fake(() => jsonAnswer({ taskArns: [] }));
    await ecs(fake.transport).listTasks(CLUSTER, null, { desired: "STOPPED", serviceName: "wardensec-console" });
    expect(fake.json()).toMatchObject({ serviceName: "wardensec-console", desiredStatus: "STOPPED" });
  });

  it("asks for tasks by who started them", async () => {
    const fake = new Fake(() => jsonAnswer({ taskArns: [] }));
    await ecs(fake.transport).listTasks(CLUSTER, "t1", {
      desired: "RUNNING",
      startedBy: "chronos-schedule/wardensec-scanner",
    });
    expect(fake.json()).toEqual({
      cluster: CLUSTER,
      desiredStatus: "RUNNING",
      startedBy: "chronos-schedule/wardensec-scanner",
      nextToken: "t1",
    });
  });

  it("refuses a family together with a starter, a malformed name, and a task of another cluster", async () => {
    const fake = new Fake(() => jsonAnswer({ taskArns: [TASK.replace("/wardensec/", "/payments/")] }));
    await expect(
      ecs(fake.transport).listTasks(CLUSTER, null, { desired: "RUNNING", family: "a", startedBy: "b" }),
    ).rejects.toThrow(/not both/);
    await expect(ecs(fake.transport).listTasks(CLUSTER, null, { desired: "RUNNING", family: "a b" })).rejects.toThrow(
      ProtocolInputError,
    );
    expect(fake.requests).toHaveLength(0);
    expect(await rejection(ecs(fake.transport).listTasks(CLUSTER, null, { desired: "RUNNING" }))).toMatchObject({
      kind: "malformed",
    });
  });
});

describe("DescribeTasks", () => {
  it("reads why a task stopped, each container's exit code and the digest it ran", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        tasks: [
          {
            taskArn: TASK,
            taskDefinitionArn: TD,
            lastStatus: "STOPPED",
            desiredStatus: "STOPPED",
            createdAt: 1_790_000_000.5,
            startedAt: 1_790_000_020,
            stoppedAt: 1_790_000_100,
            stoppedReason: "Essential container in task exited",
            stopCode: "EssentialContainerExited",
            startedBy: "chronos-schedule/wardensec-scanner",
            containers: [
              {
                name: "container",
                exitCode: 1,
                reason: "oom",
                image: `111122223333.dkr.ecr.eu-central-1.amazonaws.com/wardensec/image@${DIGEST}`,
                imageDigest: DIGEST,
              },
            ],
          },
        ],
      }),
    );
    const [one] = await ecs(fake.transport).describeTasks(CLUSTER, [TASK]);
    expect(one).toEqual({
      arn: TASK,
      taskDefinition: TD,
      lastStatus: "STOPPED",
      desiredStatus: "STOPPED",
      healthStatus: null,
      createdAt: new Date(1_790_000_000_500),
      startedAt: new Date(1_790_000_020_000),
      stoppedAt: new Date(1_790_000_100_000),
      stoppedReason: "Essential container in task exited",
      stopCode: "EssentialContainerExited",
      startedBy: "chronos-schedule/wardensec-scanner",
      containers: [
        {
          name: "container",
          exitCode: 1,
          reason: "oom",
          image: `111122223333.dkr.ecr.eu-central-1.amazonaws.com/wardensec/image@${DIGEST}`,
          imageDigest: DIGEST,
        },
      ],
    });
    expect(fake.json()).toEqual({ cluster: CLUSTER, tasks: [TASK] });
  });

  it("keeps a task that has not started as it is: no times, no containers' digests", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        tasks: [{ taskArn: TASK, taskDefinitionArn: TD, lastStatus: "PENDING", createdAt: 1_790_000_000 }],
      }),
    );
    const [one] = await ecs(fake.transport).describeTasks(CLUSTER, [TASK]);
    expect(one).toMatchObject({ lastStatus: "PENDING", startedAt: null, stoppedAt: null, containers: [] });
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
