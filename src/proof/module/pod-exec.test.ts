import { describe, expect, it } from "vitest";
import { fargateProfileName } from "../cluster/stack.js";
import { ADMIN, type Context, evaluate, type PolicyDoc } from "../policy-eval.js";
import { EXECUTOR_REPOSITORY_PARAM } from "./executor.js";
import { moduleNames } from "./names.js";
import { podExecPolicy, podExecTrust, proofProfiles } from "./pod-exec.js";
import { renderModule, resolveModule } from "./template.js";
import { trustAdmits } from "./trust.js";

const HUB = "111111111111";
const REGION = "eu-west-1";
const n = moduleNames(HUB, REGION);
const REPO = "wardensec-cache/wardensec/proof-executor";
const RUN = "abc123";
const trust = podExecTrust(n);
const policy = podExecPolicy(n, REPO);

const profile = (cluster: string, name: string, account = HUB, region = REGION) =>
  `arn:aws:eks:${region}:${account}:fargateprofile/${cluster}/${name}/0ac1b2c3-d4e5-f6a7-b8c9-d0e1f2a3b4c5`;

describe("R9's trust", () => {
  const fargate = { principal: "eks-fargate-pods.amazonaws.com", kind: "Service" as const };
  const pinned = { "aws:SourceAccount": HUB, "aws:SourceArn": profile("prod", fargateProfileName(RUN)) };

  it("admits EKS Fargate for a run's proof profile on any cluster of the hub", () => {
    expect(trustAdmits(trust, fargate, "sts:AssumeRole", pinned)).toBe(true);
    expect(
      trustAdmits(trust, fargate, "sts:AssumeRole", {
        ...pinned,
        "aws:SourceArn": profile("staging", "wdp-zzz999-f1"),
      }),
    ).toBe(true);
    expect(proofProfiles(n)).toBe(`arn:aws:eks:${REGION}:${HUB}:fargateprofile/*/wdp-*-*/*`);
  });

  it("refuses another service, whatever it presents", () => {
    for (const principal of [
      "ecs-tasks.amazonaws.com",
      "eks.amazonaws.com",
      "eks-nodegroup.amazonaws.com",
      "lambda.amazonaws.com",
      "ec2.amazonaws.com",
    ])
      expect(trustAdmits(trust, { principal, kind: "Service" }, "sts:AssumeRole", pinned), principal).toBe(false);
    for (const principal of [`arn:aws:iam::${HUB}:role/OrgAdmin`, n.runSessionRoleArn, n.executorRoleArn])
      expect(trustAdmits(trust, { principal, kind: "AWS" }, "sts:AssumeRole", pinned), principal).toBe(false);
  });

  it("refuses another profile, another account or Region, and a call without either pin", () => {
    for (const ctx of <Context[]>[
      { ...pinned, "aws:SourceArn": profile("prod", "default") },
      { ...pinned, "aws:SourceArn": profile("prod", "fp-default") },
      { ...pinned, "aws:SourceArn": profile("prod", `wdp${RUN}f1`) },
      { ...pinned, "aws:SourceArn": profile("prod", fargateProfileName(RUN), "222222222222") },
      { ...pinned, "aws:SourceArn": profile("prod", fargateProfileName(RUN), HUB, "us-east-1") },
      { ...pinned, "aws:SourceArn": `arn:aws:eks:${REGION}:${HUB}:cluster/prod` },
      { ...pinned, "aws:SourceArn": `arn:aws:eks:${REGION}:${HUB}:nodegroup/prod/wdp-${RUN}-f1/0ac1` },
      { ...pinned, "aws:SourceAccount": "222222222222" },
      { "aws:SourceAccount": HUB },
      { "aws:SourceArn": pinned["aws:SourceArn"] },
    ])
      expect(trustAdmits(trust, fargate, "sts:AssumeRole", ctx), JSON.stringify(ctx)).toBe(false);
  });

  it("admits only sts:AssumeRole", () => {
    for (const action of ["sts:TagSession", "sts:SetSourceIdentity", "sts:AssumeRoleWithWebIdentity"])
      expect(trustAdmits(trust, fargate, action, pinned), action).toBe(false);
  });
});

describe("R9's identity policy", () => {
  const repo = `arn:aws:ecr:${REGION}:${HUB}:repository/${REPO}`;
  const ask = (docs: PolicyDoc[], action: string, resource: string) =>
    evaluate({ identity: docs, boundary: null }, { action, resource, context: {} });

  for (const [label, docs] of [
    ["alone", [policy]],
    ["with an administrator policy attached", [policy, ADMIN]],
  ] as const) {
    it(`pulls the executor image and writes the executor log group, ${label}`, () => {
      for (const action of ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"])
        expect(ask([...docs], action, repo), action).toBe("allow");
      expect(ask([...docs], "ecr:GetAuthorizationToken", "*")).toBe("allow");
      expect(ask([...docs], "logs:CreateLogStream", `${n.executorLogGroupArn}:log-stream:wdp-${RUN}-c01`)).toBe(
        "allow",
      );
      expect(ask([...docs], "logs:PutLogEvents", `${n.executorLogGroupArn}:log-stream:wdp-${RUN}-c01`)).toBe("allow");
    });

    it(`pulls from no other repository, ${label}`, () => {
      for (const resource of [
        `arn:aws:ecr:${REGION}:${HUB}:repository/wardensec-cache/wardensec/wardensec`,
        `arn:aws:ecr:${REGION}:${HUB}:repository/payments-api`,
        `arn:aws:ecr:${REGION}:${HUB}:repository/${REPO}-debug`,
        `arn:aws:ecr:${REGION}:222222222222:repository/${REPO}`,
        `arn:aws:ecr:us-east-1:${HUB}:repository/${REPO}`,
      ])
        expect(ask([...docs], "ecr:BatchGetImage", resource), resource).toBe("explicit_deny");
    });

    it(`writes no other log group and changes nothing in the repository, ${label}`, () => {
      for (const [action, resource] of [
        ["logs:PutLogEvents", `${n.logGroupArn}:log-stream:x`],
        ["logs:PutLogEvents", `arn:aws:logs:${REGION}:${HUB}:log-group:/aws/eks/prod/cluster:log-stream:x`],
        ["logs:PutLogEvents", `arn:aws:logs:${REGION}:${HUB}:log-group:/wardensec/proof/executor-other:log-stream:x`],
        ["logs:CreateLogGroup", n.executorLogGroupArn],
        ["logs:DeleteLogGroup", n.executorLogGroupArn],
        ["logs:PutRetentionPolicy", n.executorLogGroupArn],
        ["logs:GetLogEvents", `${n.executorLogGroupArn}:log-stream:x`],
        ["ecr:PutImage", repo],
        ["ecr:BatchDeleteImage", repo],
        ["ecr:SetRepositoryPolicy", repo],
        ["ecr:CreateRepository", "*"],
        ["sts:AssumeRole", `arn:aws:iam::${HUB}:role/wardensec-proof/foothold-${RUN}-1`],
        ["iam:PassRole", n.executorRoleArn],
        ["s3:GetObject", `arn:aws:s3:::${n.bucket}/orders/x.json`],
        ["kms:Decrypt", "*"],
        ["ec2:DescribeInstances", "*"],
        ["bedrock:InvokeModel", "*"],
      ])
        expect(ask([...docs], action as string, resource as string), `${action} ${resource}`).toBe("explicit_deny");
    });
  }
});

describe("R9 in the module template", () => {
  it("carries R9 with its trust and its policy, rendered for the launch's repository", () => {
    let text = JSON.stringify(resolveModule(renderModule(), HUB, REGION));
    text = text.replaceAll(`\${${EXECUTOR_REPOSITORY_PARAM}}`, REPO);
    const r = (JSON.parse(text) as { Resources: Record<string, { Type: string; Properties: Record<string, unknown> }> })
      .Resources.ProofPodExecRole;
    expect(r?.Type).toBe("AWS::IAM::Role");
    expect(r?.Properties.RoleName).toBe("Proof-PodExec");
    expect(r?.Properties.Path).toBe("/wardensec-proof/");
    expect(r?.Properties.AssumeRolePolicyDocument).toEqual(trust);
    expect(r?.Properties.Policies).toEqual([{ PolicyName: "pull", PolicyDocument: policy }]);
    expect(r?.Properties.ManagedPolicyArns).toBeUndefined();
    expect(n.podExecRoleArn).toBe(`arn:aws:iam::${HUB}:role/wardensec-proof/Proof-PodExec`);
  });

  it("keeps its trust under 2,048 characters in the longest Region", () => {
    expect(JSON.stringify(podExecTrust(moduleNames(HUB, "ap-southeast-5"))).length).toBeLessThanOrEqual(2048);
  });
});
