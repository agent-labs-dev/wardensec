import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { shippedTemplate } from "../../tools/release/shipped.js";
import { RUNTIME_GATE_PARAMS } from "../gate/api.js";
import { runtimeAwsCaller } from "../install/aws-call.js";
import { NETWORK_CREATIONS, WORKLOAD_ADDITIONS } from "./__fixtures__/runtime-rows.js";
import { SdkError, type SdkHandler, sdkLoader } from "./__fixtures__/sdk.js";
import { readRuntimeInventory, runtimeAdditions } from "./runtime-inventory.js";
import { templateParameterDefaults } from "./template-intent.js";

const scope = { region: "eu-central-1", account: "111122223333", partition: "aws" };
const before = {
  Workload: "off",
  InstallId: "abcd2345",
  Vpc: "vpc-0123456789abcdef0",
  ZoneA: "euc1-az1",
  ZoneB: "euc1-az2",
  S3PrefixListId: "pl-0123456789abcdef0",
};
const pending = new Set<string>(RUNTIME_GATE_PARAMS);
const derived = Object.fromEntries(RUNTIME_GATE_PARAMS.map((name) => [name, `<${name}>`]));
const bytes = shippedTemplate(readFileSync("infra/cloudformation/wardensec-ecs.yaml"));

it.each(["route53-here", "elsewhere"] as const)("proves an additive workload rollout with DNS %s", (dns) => {
  const group = dns === "route53-here" ? "a" : "b";
  const after = { ...before, ...derived, Workload: "on" };
  const rows = runtimeAdditions(bytes, before, after, scope, pending);
  expect(rows.map(({ logicalId, type }) => ({ logicalId, type }))).toEqual(WORKLOAD_ADDITIONS);
  const actual = runtimeAdditions(bytes, before, { ...after, ConsoleTargetGroupArn: group.repeat(16) }, scope);
  expect(actual.map(({ logicalId, type }) => ({ logicalId, type }))).toEqual(
    rows.map(({ logicalId, type }) => ({ logicalId, type })),
  );
});

it("names a retained resource whose replacement cannot be classified", () => {
  const changed = Buffer.from(bytes.toString().replace("CidrBlock: 10.96.0.0/24", "CidrBlock: !Ref Workload"));
  expect(() => runtimeAdditions(changed, before, { ...before, Workload: "on" }, scope)).toThrow(
    "AppSubnetA: its existing properties change and replacement cannot be ruled out",
  );
});

describe("runtime inventory", () => {
  const stackId = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-ecs/00000000-0000-0000-0000-000000000001`;
  const live = { ...templateParameterDefaults(bytes), ...before };
  const queues = (count: number) =>
    Array.from({ length: count }, (_, i) => ({ logicalId: `Queue${i}`, type: "AWS::SQS::Queue" }));
  function inventory(message: (logicalId: string, stack: string) => string, list?: SdkHandler, extra = 0) {
    const added = queues(extra);
    const yaml = added.map(({ logicalId, type }) => `  ${logicalId}:\n    Type: ${type}\n`).join("");
    const template = Buffer.from(bytes.toString().replace(/^Resources:\n/m, `Resources:\n${yaml}`));
    const held = [...added, ...NETWORK_CREATIONS];
    const sdk = sdkLoader({
      "cloudformation:DescribeStacks": () => ({
        Stacks: [
          {
            StackId: stackId,
            StackStatus: "CREATE_COMPLETE",
            Parameters: Object.entries(live).map(([ParameterKey, ParameterValue]) => ({
              ParameterKey,
              ParameterValue,
            })),
          },
        ],
      }),
      "cloudformation:GetTemplate": () => ({ TemplateBody: template.toString() }),
      ...(list ? { "cloudformation:ListStackResources": list } : {}),
      "cloudformation:DescribeStackResources": ({ StackName, LogicalResourceId }) => {
        const id = String(LogicalResourceId);
        const row = held.find(({ logicalId }) => logicalId === id);
        if (!row)
          throw Object.assign(new SdkError("ValidationError", 400), { message: message(id, String(StackName)) });
        return {
          StackResources: [{ LogicalResourceId: id, ResourceType: row.type, ResourceStatus: "CREATE_COMPLETE" }],
        };
      },
    });
    const reader = runtimeAwsCaller({
      region: scope.region,
      loader: sdk.loader,
      allow: [
        ["cloudformation", "DescribeStacks"],
        ["cloudformation", "DescribeStackResources"],
        ["cloudformation", "GetTemplate"],
        ...(list ? [["cloudformation", "ListStackResources"] as const] : []),
      ],
    });
    return { reader, calls: sdk.calls, template };
  }
  const aws = (message: (logicalId: string, stack: string) => string) => inventory(message).reader;
  const absent = (id: string, stack: string) => `Resource ${id} does not exist for stack ${stack}`;
  const summary = ({ logicalId, type }: { logicalId: string; type: string }) => ({
    LogicalResourceId: logicalId,
    ResourceType: type,
    ResourceStatus: "CREATE_COMPLETE",
  });
  const network = NETWORK_CREATIONS.map(summary);

  it.each([0, 100])("verifies every page with %i extra declared resources and no individual reads", async (extra) => {
    const rows = [...network, ...queues(extra).map(summary)].reverse();
    const { reader, calls, template } = inventory(
      absent,
      ({ NextToken }) =>
        NextToken === undefined
          ? { StackResourceSummaries: rows.slice(0, 100), ...(extra ? { NextToken: "rest" } : {}) }
          : { StackResourceSummaries: rows.slice(100) },
      extra,
    );
    await expect(readRuntimeInventory(reader, template, scope, { gapMs: 0 })).resolves.toMatchObject({
      Workload: "off",
    });
    expect(calls.slice(2).map(({ action, input }) => [action, input])).toEqual([
      ["ListStackResources", { StackName: stackId }],
      ...(extra ? [["ListStackResources", { StackName: stackId, NextToken: "rest" }]] : []),
    ]);
  });

  it("describes every declared id beyond a hundred when the first page is denied", async () => {
    const { reader, calls, template } = inventory(
      absent,
      () => {
        throw new SdkError("AccessDenied", 403);
      },
      100,
    );
    await expect(readRuntimeInventory(reader, template, scope, { gapMs: 0 })).resolves.toMatchObject({
      Workload: "off",
    });
    expect(calls[2]?.action).toBe("ListStackResources");
    const described = calls.slice(3);
    expect(
      described.every(({ action, input }) => action === "DescribeStackResources" && input.StackName === stackId),
    ).toBe(true);
    expect(new Set(described.map(({ input }) => input.LogicalResourceId)).size).toBe(
      100 + NETWORK_CREATIONS.length + WORKLOAD_ADDITIONS.length,
    );
  });

  it.each([
    ["missing", network.slice(1)],
    ["duplicate", [...network, network[0]]],
    ["wrong type", [{ ...network[0], ResourceType: "AWS::SQS::Queue" }, ...network.slice(1)]],
    ["unsettled", [{ ...network[0], ResourceStatus: "UPDATE_IN_PROGRESS" }, ...network.slice(1)]],
    ["conditional", [...network, ...WORKLOAD_ADDITIONS.map(summary)]],
    ["undeclared", [...network, summary({ logicalId: "Unexpected", type: "AWS::SQS::Queue" })]],
  ] as const)("refuses %s resources in a complete listing", async (_, rows) => {
    const { reader, calls } = inventory(absent, () => ({ StackResourceSummaries: rows }));
    await expect(readRuntimeInventory(reader, bytes, scope, { gapMs: 0 })).rejects.toThrow(/resource/);
    expect(calls.some(({ action }) => action === "DescribeStackResources")).toBe(false);
  });

  it("accepts exact provider absence for a workload-only logical ID", async () => {
    const reader = aws((id, stack) => `Resource ${id} does not exist for stack ${stack}`);
    await expect(readRuntimeInventory(reader, bytes, scope, { gapMs: 0 })).resolves.toMatchObject({ Workload: "off" });
  });

  it.each([
    (id: string, stack: string) => `Resource ${id} does not exist for stack ${stack}/another`,
    () => "Invalid CloudFormation logical resource query",
  ])("refuses ValidationError without proof of the exact resource", async (message) => {
    await expect(readRuntimeInventory(aws(message), bytes, scope, { gapMs: 0 })).rejects.toMatchObject({
      code: "ValidationError",
    });
  });

  it("separates an absent stack from an inconclusive stack read", async () => {
    for (const message of ["Stack with id wardensec-ecs does not exist", "Stack with id other does not exist"]) {
      const sdk = sdkLoader({
        "cloudformation:DescribeStacks": () => {
          throw Object.assign(new SdkError("ValidationError", 400), { message });
        },
      });
      const reader = runtimeAwsCaller({
        region: scope.region,
        loader: sdk.loader,
        allow: [["cloudformation", "DescribeStacks"]],
      });
      if (message.includes("wardensec-ecs"))
        await expect(readRuntimeInventory(reader, bytes, scope)).resolves.toBeNull();
      else await expect(readRuntimeInventory(reader, bytes, scope)).rejects.toMatchObject({ code: "ValidationError" });
    }
  });
});

it("names a workload resource that introduces a dynamic reference", () => {
  const changed = Buffer.from(
    bytes.toString().replace("ConsoleService:\n", "ConsoleService:\n    Metadata: '{{resolve:ssm:fixture}}'\n"),
  );
  expect(() => runtimeAdditions(changed, before, { ...before, Workload: "on" }, scope)).toThrow(
    "ConsoleService: it uses a dynamic reference",
  );
});
