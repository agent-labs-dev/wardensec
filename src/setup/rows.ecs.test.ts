import { describe, expect, it } from "vitest";
import { ACCOUNT, estate, estateRoutes, NOW, REGION, type Route } from "../install/__fixtures__/estate.js";
import type { EcsReadiness } from "../install/ecs-ready.js";
import { setupRowRunner } from "./rows.js";

// On a Fargate install the setup runner hands the cluster rows to ECS; on a Kubernetes install it never does.

const RUNTIME_ANSWER = {
  Stacks: [
    {
      StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-ecs/3f9a1c2e-1111-4222-8333-444455556666`,
      StackName: "wardensec-ecs",
      StackStatus: "CREATE_COMPLETE",
      CreationTime: new Date(NOW.getTime() - 3_600_000),
      Parameters: [{ ParameterKey: "Workload", ParameterValue: "off" }],
      Outputs: [
        { OutputKey: "ClusterName", OutputValue: "wardensec" },
        { OutputKey: "VpcId", OutputValue: "vpc-0123456789abcdef0" },
      ],
    },
  ],
};

function reads(status: string | null): EcsReadiness & { asked: string[] } {
  const asked: string[] = [];
  const never = (): never => {
    throw new Error("not asked in this test");
  };
  return {
    asked,
    describeCluster: (cluster) => {
      asked.push(cluster);
      return Promise.resolve(status === null ? null : { name: cluster, status });
    },
    describeServices: never,
    listTasks: never,
    describeTasks: never,
    stackTaskDefinitions: never,
  };
}

function runner(hosting: "ecs" | undefined, ecs: EcsReadiness) {
  const base = estateRoutes()["cloudformation:DescribeStacks"] as Route;
  const e = estate({
    routes: {
      "cloudformation:DescribeStacks": ((input, region) =>
        input.StackName === "wardensec-ecs" ? RUNTIME_ANSWER : base(input, region)) as Route,
    },
  });
  const rows = setupRowRunner({
    region: REGION,
    now: () => NOW,
    aws: e.aws,
    ...(hosting === undefined ? {} : { hosting }),
    ecs,
  });
  return { rows, e };
}

describe("setup's checklist on Fargate", () => {
  it("reads R9 from ECS when the install is on Fargate", async () => {
    const ecs = reads("ACTIVE");
    const { rows, e } = runner("ecs", ecs);
    const r9 = await rows.run("R9");
    expect(r9.status).toBe("done");
    expect(r9.summary).toBe("Warden's network and the ECS cluster wardensec are ready.");
    expect(ecs.asked).toEqual(["wardensec"]);
    expect(e.aws.calls.some((c) => c.service === "eks" && c.action === "DescribeCluster")).toBe(false);
  });

  it("says a cluster ECS does not hold is a problem, not done", async () => {
    const r9 = await runner("ecs", reads(null)).rows.run("R9");
    expect(r9.status).toBe("problem");
  });

  it("reads Kubernetes on a Kubernetes install, whatever reader it is given", async () => {
    const ecs = reads("ACTIVE");
    const { rows, e } = runner(undefined, ecs);
    await rows.run("R9");
    expect(e.aws.calls.some((c) => c.service === "eks" && c.action === "DescribeCluster")).toBe(true);
    expect(ecs.asked).toEqual([]);
  });
});

it("reports the unavailable ECS checks without giving a Kubernetes or StackSet result", async () => {
  const { rows } = runner("ecs", reads("ACTIVE"));
  const r6 = await rows.run("R6");
  expect(r6.evidence.some((e) => e.value.includes("Pod Identity check applies only to EKS"))).toBe(true);
  expect(await rows.run("R5")).toMatchObject({
    status: "problem",
    summary: expect.stringContaining("private endpoint IDs"),
  });
  for (const id of ["R7"] as const) {
    expect(await rows.run(id)).toMatchObject({
      status: "unavailable",
      summary: `The ${id} check is not available on ECS.`,
    });
  }
});
