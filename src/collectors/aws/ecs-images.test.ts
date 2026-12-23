import { describe, expect, it } from "vitest";
import { collectEcsImages, type EcsReads, projectTasks } from "./ecs-images.js";

// DescribeTasks can contain application config. Only known task identity and container image fields are admitted.

const D1 = `sha256:${"a".repeat(64)}`;
const D2 = `sha256:${"b".repeat(64)}`;
const SECRET = "AKIA-SENTINEL-ENV-VALUE";
const CL = "arn:aws:ecs:eu-west-1:111122223333:cluster/prod";
const T = (n: number) => `arn:aws:ecs:eu-west-1:111122223333:task/prod/${n}`;

const describeAnswer = (arns: string[]) => ({
  tasks: arns.map((arn, i) => ({
    taskArn: arn,
    clusterArn: CL,
    lastStatus: "RUNNING",
    desiredStatus: "RUNNING",
    taskDefinitionArn: SECRET,
    group: `service:${SECRET}`,
    tags: [{ key: "k", value: SECRET }],
    attachments: [{ id: "x", details: [{ name: "privateIPv4Address", value: SECRET }] }],
    overrides: {
      containerOverrides: [
        { name: "app", environment: [{ name: "DB_PASSWORD", value: SECRET }], command: ["sh", "-c", SECRET] },
      ],
      taskRoleArn: SECRET,
    },
    containers: [
      {
        name: "app",
        image: `111122223333.dkr.ecr.eu-west-1.amazonaws.com/app:${i}`,
        imageDigest: i % 2 === 0 ? D1 : D2,
        environment: [{ name: "X", value: SECRET }],
        runtimeId: SECRET,
        networkBindings: [{ bindIP: SECRET }],
      },
      { name: "sidecar", image: "nginx:1.25.3" },
    ],
  })),
  failures: [{ arn: "arn:aws:ecs:eu-west-1:111122223333:task/prod/gone", reason: "MISSING" }],
});

describe("projectTasks", () => {
  it("keeps safe task and image fields and drops unvalidated metadata", () => {
    const p = projectTasks(describeAnswer([T(0), T(1)]));
    expect(p.tasks).toEqual([
      {
        task: T(0),
        cluster: CL,
        containers: [
          { image: "111122223333.dkr.ecr.eu-west-1.amazonaws.com/app:0", digest: D1 },
          { image: "nginx:1.25.3" },
        ],
      },
      {
        task: T(1),
        cluster: CL,
        containers: [
          { image: "111122223333.dkr.ecr.eu-west-1.amazonaws.com/app:1", digest: D2 },
          { image: "nginx:1.25.3" },
        ],
      },
    ]);
    expect(p.failures).toBe(1);
    expect(JSON.stringify(p)).not.toContain(SECRET);
  });
  it("drops a digest that is not sha256:<64 hex>, and tasks that are not running", () => {
    const a = describeAnswer([T(0)]);
    (a.tasks[0]?.containers[0] as { imageDigest: string }).imageDigest = `${SECRET}`;
    expect(projectTasks(a).tasks[0]?.containers[0]).not.toHaveProperty("digest");
    const b = describeAnswer([T(0), T(1)]);
    (b.tasks[1] as { lastStatus: string }).lastStatus = "STOPPED";
    expect(projectTasks(b).tasks.map((t) => t.task)).toEqual([T(0)]);
  });
  it("tolerates a hostile or empty answer", () => {
    expect(projectTasks(null).tasks).toEqual([]);
    expect(projectTasks({ tasks: "x" }).tasks).toEqual([]);
    expect(projectTasks({ tasks: [{}, { taskArn: 1 }, null] }).tasks).toEqual([]);
  });
});

describe("collectEcsImages", () => {
  const reads = (calls: string[]): EcsReads => ({
    async listClusters(token) {
      await Promise.resolve();
      calls.push(`clusters:${token ?? ""}`);
      return token === undefined
        ? { clusterArns: [CL, "arn:aws:ecs:eu-west-1:111122223333:cluster/dev"], nextToken: "p2" }
        : { clusterArns: ["arn:aws:ecs:eu-west-1:111122223333:cluster/x"] };
    },
    async listTasks(cluster, token) {
      await Promise.resolve();
      calls.push(`list:${cluster.slice(-4)}:${token ?? ""}`);
      if (!cluster.endsWith("/prod")) return { taskArns: [] };
      return token === undefined
        ? { taskArns: Array.from({ length: 100 }, (_, i) => T(i)), nextToken: "t2" }
        : { taskArns: [T(100), T(101)] };
    },
    async describeTasks(_cluster, arns) {
      await Promise.resolve();
      calls.push(`describe:${arns.length}`);
      return { tasks: describeAnswer([...arns]).tasks };
    },
  });
  it("lists clusters and tasks across pages and describes at most 100 tasks per call", async () => {
    const calls: string[] = [];
    const r = await collectEcsImages(reads(calls), { maxCalls: 100 });
    expect(r.tasks).toHaveLength(102);
    expect(r.complete).toBe(true);
    expect(calls.filter((c) => c.startsWith("describe"))).toEqual(["describe:100", "describe:2"]);
    expect(JSON.stringify(r)).not.toContain(SECRET);
  });
  it("counts failed and omitted identities once, keeping successful rows and excluding stopped tasks", async () => {
    const r = await collectEcsImages(
      {
        listClusters: async () => ({ clusterArns: [CL] }),
        listTasks: async () => ({ taskArns: [T(0), T(1), T(2), T(3)] }),
        describeTasks: async () => ({
          tasks: [
            ...describeAnswer([T(0), T(0)]).tasks,
            { taskArn: T(1), clusterArn: CL, lastStatus: "STOPPED" },
            { taskArn: T(3), clusterArn: "other", lastStatus: "RUNNING" },
          ],
          failures: [{ arn: T(2), reason: "MISSING" }],
        }),
      },
      { maxCalls: 3 },
    );
    expect(r.tasks.map((t) => t.task)).toEqual([T(0)]);
    expect(r).toMatchObject({ failures: 1, gaps: [{ reason: "error", count: 2 }], complete: false });
  });

  it("says so when the budget cuts the read", async () => {
    const r = await collectEcsImages(reads([]), { maxCalls: 3 });
    expect(r.complete).toBe(false);
    expect(r.gaps).toContainEqual({ reason: "budget", count: expect.any(Number) });
  });
  it("names a denied read without its message, and keeps what was read", async () => {
    const r = await collectEcsImages(
      {
        ...reads([]),
        async describeTasks() {
          await Promise.resolve();
          throw Object.assign(new Error(`denied ${SECRET}`), { name: "AccessDeniedException" });
        },
      },
      { maxCalls: 100 },
    );
    expect(r.complete).toBe(false);
    expect(r.gaps).toContainEqual({ reason: "denied", count: expect.any(Number) });
    expect(JSON.stringify(r)).not.toContain(SECRET);
  });
  it("treats a cluster that vanished as nothing to read, not a failure", async () => {
    const r = await collectEcsImages(
      {
        ...reads([]),
        async listTasks() {
          await Promise.resolve();
          throw Object.assign(new Error("x"), { name: "ClusterNotFoundException" });
        },
      },
      { maxCalls: 100 },
    );
    expect(r.complete).toBe(true);
    expect(r.tasks).toEqual([]);
  });
});
