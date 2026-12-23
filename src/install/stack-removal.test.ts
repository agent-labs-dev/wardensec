import { describe, expect, it } from "vitest";
import type { AwsCaller } from "./aws-call.js";
import { removalOwned } from "./removal-target.js";
import {
  ecsBlockersSettled,
  ecsFailedSettlement,
  readRemovalStack,
  readStackEvidence,
  releaseRemovalEvents,
} from "./stack-removal.js";

const scope = { partition: "aws", account: "111111111111", install: "abcd2345", region: "us-east-1" };
const id = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-ecs/00000000-0000-0000-0000-000000000001`;
const token = "original-removal-token";
const root = {
  StackId: id,
  LogicalResourceId: "wardensec-ecs",
  ResourceType: "AWS::CloudFormation::Stack",
  ClientRequestToken: token,
};
const events = [
  { ...root, Timestamp: new Date(3000), ResourceStatus: "DELETE_FAILED" },
  {
    ...root,
    Timestamp: new Date(2000),
    LogicalResourceId: "Cluster",
    ResourceType: "AWS::ECS::Cluster",
    ResourceStatus: "DELETE_FAILED",
    ResourceStatusReason: "ClusterContainsTasksException",
  },
];
const start = { ...root, Timestamp: new Date(1000), ResourceStatus: "DELETE_IN_PROGRESS" };
function reader(operation: string, page: (next: unknown, call: number) => unknown) {
  const requests: Readonly<Record<string, unknown>>[] = [];
  const aws: AwsCaller = {
    call(service, action, input, output, options) {
      expect(service).toBe("cloudformation");
      expect(action).toBe(operation);
      expect(input.StackName).toBe(id);
      expect(options?.region).toBe(scope.region);
      requests.push(input);
      return Promise.resolve().then(() => output.parse(page(input.NextToken, requests.length)));
    },
  };
  return { aws, requests };
}
const failure = () => {
  const x = reader("DescribeStackEvents", (next) =>
    next === undefined ? { StackEvents: events, NextToken: "next" } : { StackEvents: [start] },
  );
  return ecsFailedSettlement(x.aws, scope, id, token);
};

it.each(["wardensec-base", "wardensec-base-deploy"])(
  "administrator removal refuses %s under a standing role",
  async (stack) => {
    const aws: AwsCaller = {
      call(_service, _action, _input, output) {
        return Promise.resolve().then(() =>
          output.parse({
            Stacks: [
              {
                StackName: stack,
                StackId: id.replace("wardensec-ecs", stack),
                StackStatus: "CREATE_COMPLETE",
                RoleARN: `arn:aws:iam::${scope.account}:role/Wardensec-Deploy`,
                Parameters: [{ ParameterKey: "InstallId", ParameterValue: scope.install }],
              },
            ],
          }),
        );
      },
    };
    await expect(readRemovalStack(aws, scope, stack)).rejects.toThrow("ownership");
  },
);

describe("ordinary removal SDK pagination", () => {
  it("reads the complete operation interval across pages on the original ARN", async () => {
    const x = reader("DescribeStackEvents", (next) =>
      next === undefined ? { StackEvents: events, NextToken: "next" } : { StackEvents: [start] },
    );
    expect(await ecsFailedSettlement(x.aws, scope, id, token)).toMatchObject({
      cause: "tasks",
      operation: { start: 1000, end: 3000 },
    });
    expect(x.requests.map((r) => r.NextToken)).toEqual([undefined, "next"]);
  });
  it.each(["unread", "repeat", "exhaust"])("refuses %s event pages instead of using a partial match", async (mode) => {
    const x = reader("DescribeStackEvents", (_next, count) => {
      if (mode === "unread" && count > 1) throw new Error("unread continuation");
      return {
        StackEvents: count === 1 ? [...events, start] : [],
        NextToken: mode === "exhaust" ? String(count) : "repeated",
      };
    });
    expect(await ecsFailedSettlement(x.aws, scope, id, token)).toMatchObject({ cause: "unproven" });
    expect(x.requests.length).toBe(mode === "exhaust" ? 10 : 2);
  });
  it.each(["DELETE_COMPLETE", "DELETE_FAILED"])("uses the final resource page when it is %s", async (status) => {
    const x = reader("ListStackResources", (next) => ({
      StackResourceSummaries: [
        {
          LogicalResourceId: next === undefined ? "Cluster" : "Vpc",
          ResourceType: next === undefined ? "AWS::ECS::Cluster" : "AWS::EC2::VPC",
          PhysicalResourceId: next === undefined ? "wardensec" : "vpc-0123456789abcdef0",
          ResourceStatus: next === undefined ? "DELETE_COMPLETE" : status,
        },
      ],
      ...(next === undefined ? { NextToken: "last" } : {}),
    }));
    expect(await ecsBlockersSettled(x.aws, scope, id, await failure())).toBe(status === "DELETE_COMPLETE");
    expect(x.requests.map((r) => r.NextToken)).toEqual([undefined, "last"]);
    const evidence = await readStackEvidence(x.aws, scope, "wardensec-ecs", id);
    expect(Object.keys(evidence.members).sort()).toEqual(["Cluster", "Vpc"]);
  });
  it("rejects an unread resource continuation before declaring blockers settled", async () => {
    const x = reader("ListStackResources", (next) => {
      if (next !== undefined) throw new Error("unread continuation");
      return { StackResourceSummaries: [], NextToken: "last" };
    });
    expect(await ecsBlockersSettled(x.aws, scope, id, await failure())).toBe(false);
    await expect(readStackEvidence(x.aws, scope, "wardensec-ecs", id)).rejects.toThrow();
  });
});

it("checks the CloudFormation role as well as the install tag before showing a removal target", () => {
  const role = `arn:aws:iam::${scope.account}:role/Wardensec-Deploy`;
  expect(removalOwned(scope, [], [scope.install], role)).toBe(true);
  expect(removalOwned(scope, [], [scope.install], null)).toBe(true);
  expect(removalOwned(scope, [], [scope.install], `${role}-other`)).toBe(false);
  expect(removalOwned(scope, ["different"], [scope.install], role)).toBe(false);
});

describe("the release window's two terminal events", () => {
  const stack = "wardensec-release";
  const stackId = id.replace("wardensec-ecs", stack);
  const retiring = `wd-retiring-${scope.install}`;
  const deleted = { ...root, LogicalResourceId: stack, StackId: stackId, ResourceStatus: "DELETE_COMPLETE" };
  const updated = { ...deleted, ResourceStatus: "UPDATE_COMPLETE", ClientRequestToken: retiring };
  it.each(["both", "other ARN", "other update", "running", "intervening", "missing", "unread"])(
    "verifies the release history across pages (%s)",
    async (mode) => {
      const aws: AwsCaller = {
        call(service, action, input, output) {
          return Promise.resolve().then(() => {
            expect([service, action, input.StackName]).toEqual(["cloudformation", "DescribeStackEvents", stackId]);
            if (!input.NextToken)
              return output.parse({
                StackEvents: [
                  mode === "running" ? { ...deleted, ResourceStatus: "DELETE_IN_PROGRESS" } : deleted,
                  { ...deleted, ResourceStatus: "DELETE_IN_PROGRESS" },
                ],
                NextToken: "second",
              });
            if (mode === "unread") throw new Error("denied");
            return output.parse({
              StackEvents:
                mode === "missing"
                  ? []
                  : [
                      ...(mode === "intervening" ? [{ ...updated, ClientRequestToken: "third" }] : []),
                      {
                        ...updated,
                        StackId: mode === "other ARN" ? id : stackId,
                        ClientRequestToken: mode === "other update" ? "other" : retiring,
                      },
                    ],
            });
          });
        },
      };
      const result = releaseRemovalEvents(aws, scope, stackId, retiring, token);
      if (mode === "unread") await expect(result).rejects.toThrow("denied");
      else expect(await result).toBe(mode === "both" ? retiring : null);
    },
  );
});
