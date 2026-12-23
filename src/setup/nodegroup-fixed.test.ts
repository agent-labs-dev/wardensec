import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import { AwsCallError } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { Answers } from "./answers.js";
import { NODE_GROUP_FIXED } from "./nodegroup-fixed.js";
import { resolveSources } from "./resolve.js";
import type { ParameterSource } from "./sources.js";

const ANSWERS = Answers.parse({
  v: 1,
  region: "eu-central-1",
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  alertEmail: "you@example.com",
  releaseBucket: "wardensec-releases-123456789012",
  release: "v0.4.1",
  repositoryUrl: "https://github.com/example/warden",
  firstOperatorEmail: "you@example.com",
  trailLogGroupName: "/aws/cloudtrail/org",
  wardensecSourceAddressPrefix: "10.42.7.",
  stateRetentionDays: "30",
  watchScope: "this-account",
  consoleProvider: "alb-cognito",
  nodeGroupName: "wardensec",
});
const SOURCES = new Set<ParameterSource>([
  "clusterPrivateSubnetIds",
  "clusterPodIdentityAddon",
  "clusterExistingOidcProviderArn",
]);

function liveStack(params: Record<string, string>): ReadOnlyAws {
  return {
    call: (service: string, action: string) => {
      if (`${service}:${action}` !== "cloudformation:DescribeStacks")
        return Promise.reject(new AwsCallError(service, action, "AccessDenied", 403));
      return Promise.resolve({
        Stacks: [
          {
            StackId:
              "arn:aws:cloudformation:eu-central-1:111122223333:stack/wardensec-cluster/0b1c2d3e-1111-4222-8333-444455556666",
            StackName: "wardensec-cluster",
            StackStatus: "CREATE_COMPLETE",
            CreationTime: "2026-09-01T00:00:00Z",
            Parameters: Object.entries({
              NodeSubnetIds: "subnet-0aaaaaaaaaaaaaaa1",
              ExistingPodIdentityAddon: "",
              ExistingOidcProviderArn: "",
              NodeGroupName: "wardensec",
              ...params,
            }).map(([ParameterKey, ParameterValue]) => ({ ParameterKey, ParameterValue })),
            Outputs: [],
          },
        ],
      });
    },
  } as ReadOnlyAws;
}

async function sentences(params: Record<string, string>, typed: Record<string, string> = {}, answers = ANSWERS) {
  const r = await resolveSources(
    { aws: liveStack(params), answers, account: "111122223333", region: "eu-central-1", partition: "aws", typed },
    SOURCES,
  );
  return r.unread.filter((u) => u.why.includes("cannot replace one with a fixed name"));
}

describe("A05 run again over a live node group", () => {
  it("knows the template's own defaults for the properties EKS only changes by replacing the group", () => {
    const t = parseTemplate(readFileSync("infra/cloudformation/wardensec-cluster.yaml", "utf8")) as {
      Parameters: Record<string, { Default?: unknown }>;
    };
    for (const [key, value] of Object.entries(NODE_GROUP_FIXED))
      expect(String(t.Parameters[key]?.Default), key).toBe(value);
  });

  it("refuses before planning when the run would reset a type somebody chose, naming the value to re-state", async () => {
    const u = await sentences({ InstanceTypes: "t3.large", AmiType: "BOTTLEROCKET_x86_64", CapacityType: "ON_DEMAND" });
    expect(u.map((x) => x.source).sort()).toEqual([...SOURCES].sort());
    for (const x of u) {
      expect(x.refuseDefault).toBe(true);
      expect(x.refuseTyped).toBe(true);
      expect(x.why).toContain("runs InstanceTypes t3.large and this run would set m5.large");
      expect(x.why).toContain("--parameter InstanceTypes=t3.large");
    }
    const typedOther = await sentences({ CapacityType: "SPOT" }, { CapacityType: "ON_DEMAND" });
    expect(typedOther[0]?.why).toContain("runs CapacityType SPOT and this run would set ON_DEMAND");
  });

  it("runs when the values match, when they are re-stated, and when the group gets a new name", async () => {
    expect(
      await sentences({ InstanceTypes: "m5.large", AmiType: "BOTTLEROCKET_x86_64", CapacityType: "ON_DEMAND" }),
    ).toEqual([]);
    expect(await sentences({ InstanceTypes: "t3.large, t3a.large" }, { InstanceTypes: "t3.large,t3a.large" })).toEqual(
      [],
    );
    expect(await sentences({ InstanceTypes: "t3.large" }, {}, { ...ANSWERS, nodeGroupName: "wardensec-b" })).toEqual(
      [],
    );
    expect(await sentences({})).toEqual([]);
  });
});
