import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { canon } from "../src/authority/kernel/canon.js";
import { extractPolicyDocuments, findPolicyDoc, normalise, parseTemplate } from "./cfn.js";
import { evaluate, type Policy } from "./policy-eval.js";
import { renderStack } from "./stack-render.js";

// The uninstall's retire function deletes wardensec-ecs where it deletes wardensec-cluster on EKS
// (src/gate/retire/index.ts RETIRE_STACK_ORDER). On ECS hosting its role, and the gate's boundary around it, let it
// delete that one stack; on EKS the role names no ECS stack (tools/gate-hosting.test.ts pins the EKS render whole).

const T = parseTemplate(readFileSync(new URL("../infra/cloudformation/wardensec-gate.yaml", import.meta.url), "utf8"));
const ACCOUNT = "111122223333";
const REGION = "eu-west-1";
const PSEUDO = { "AWS::Partition": "aws", "AWS::Region": REGION, "AWS::AccountId": ACCOUNT };
const COMMON = {
  DefendProduct: "watch",
  SbomKeyArn: `arn:aws:kms:${REGION}:${ACCOUNT}:key/00000000-0000-4000-8000-000000000003`,
  EdgeUserPoolArn: `arn:aws:cognito-idp:${REGION}:${ACCOUNT}:userpool/${REGION}_Example123`,

  InstallId: "abcdefgh",
  S3PrefixListId: "pl-63a5400a",
  GateZipVersion: "v1",
  GateZipSha256: "a".repeat(64),
  ReleaseBucket: `wardensec-release-${ACCOUNT}-abcdefgh`,
  GateBootstrap: "yes",
  GateZipKey: "stock",
};
const ECS = { ...COMMON, Hosting: "ecs", ClusterName: "", ClusterSecurityGroupId: "", VpcId: "", PrivateSubnetIds: [] };
const EKS = {
  ...COMMON,
  Hosting: "eks",
  ClusterName: "prod-1",
  ClusterSecurityGroupId: "sg-0123456789abcdef0",
  VpcId: "vpc-0123456789abcdef0",
  PrivateSubnetIds: ["subnet-0123456789abcdef0"],
};

function policies(values: Readonly<Record<string, string | readonly string[]>>): { role: Policy; boundary: Policy } {
  const { resources } = renderStack(T, values, PSEUDO);
  const administrator = parseTemplate(
    readFileSync(new URL("../infra/cloudformation/wardensec-boundaries.yaml", import.meta.url), "utf8"),
  );
  const boundaryResources = renderStack(
    administrator,
    { ...values, LedgerKeyArn: "", LedgerLogGroup: "", StateBucket: "", AuthorityBucket: "", TrailLogGroupName: "" },
    PSEUDO,
  ).resources;
  const docs = [
    ...extractPolicyDocuments({ Resources: resources }),
    ...extractPolicyDocuments({ Resources: boundaryResources }),
  ];
  const map = {
    pseudo: PSEUDO,
    refs: { AuthorityBucket: "", DeployRoleSuffix: "", ...values },
    getAtts: {},
    conditions: { SerialDeploy: false },
  };
  const policy = (id: string, path?: string) => normalise(findPolicyDoc(docs, id, path), map) as unknown as Policy;
  const role = policy("RetireRole", "Policies[0].PolicyDocument");
  const boundary = policy("RetireBoundary");
  const regional = ["stack/wardensec-member-audit-", "stack/wardensec-defend-cluster-"];
  const isRegional = (arn: string) => regional.some((prefix) => arn.includes(prefix));
  const withoutRegional = (policy: Policy) => ({
    ...policy,
    Statement: policy.Statement.flatMap((statement) => {
      const resource = statement.Resource;
      if (typeof resource === "string") return isRegional(resource) ? [] : [statement];
      if (!Array.isArray(resource)) return [statement];
      const filtered = resource.filter((arn) => !isRegional(arn));
      return filtered.length === 0 ? [] : [{ ...statement, Resource: filtered }];
    }),
  });
  const isAttachment = (statement: Policy["Statement"][number]) =>
    [statement.Action ?? []]
      .flat()
      .some((action) => action === "iam:AttachRolePolicy" || action === "iam:DetachRolePolicy");
  const homeStackRead = (action: string, resource: string) =>
    (action === "cloudformation:DescribeStacks" || action === "cloudformation:DescribeStackEvents") &&
    resource.startsWith(`arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-`) &&
    resource !== `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-*/*`;
  const grants = (policy: Policy) =>
    [
      ...new Set(
        withoutRegional(policy)
          .Statement.filter((s) => !isAttachment(s))
          .flatMap(({ Sid: _id, Action, Resource, ...grant }) => {
            if (Resource === undefined || Action === undefined)
              throw new Error("expected an exact retire grant action and resource");
            return [Action].flat().flatMap((action) =>
              [Resource]
                .flat()
                .filter((resource) => !homeStackRead(action, resource))
                .map((resource) => canon({ ...grant, Action: action, Resource: resource })),
            );
          }),
      ),
    ].sort();
  // Compare each grant with its conditions. The boundary groups equivalent resource entries to fit IAM's limit.
  expect(grants(boundary)).toEqual(grants(role));
  expect(withoutRegional(boundary).Statement.filter(isAttachment)).toHaveLength(1);
  const attachments = withoutRegional(role).Statement.filter(isAttachment);
  expect(attachments).toHaveLength(3);
  const extra = attachments.filter((statement) => typeof statement.Action === "string");
  expect(extra.map(({ Action }) => Action).sort()).toEqual(["iam:AttachRolePolicy", "iam:DetachRolePolicy"]);
  for (const statement of extra) {
    const arn = `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${values.Hosting === "ecs" ? "Ecs-" : ""}Defend-`;
    expect(statement.Resource).toBe(`arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`);
    expect(statement.Condition?.ArnEquals).toEqual({
      "iam:PolicyARN": values.Hosting === "ecs" ? [arn + "1"] : [arn + "1", arn + "2"],
    });
  }
  return { role, boundary };
}

const RETIRE = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate-retire`;
const allows = (p: Policy, action: string, resource: string, tags: Record<string, string> = {}) =>
  evaluate(
    { Version: "2012-10-17", Statement: [] },
    p,
    {
      principal: `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Gate-Retire/wardensec-gate-retire`,
      action,
      resource,
      context: { "lambda:SourceFunctionArn": RETIRE, ...tags },
    },
    ACCOUNT,
  ).verdict === "allow";
const STACK = (name: string) =>
  `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/3f9a1c2e-1111-4222-8333-444455556666`;

describe("the retire role and wardensec-ecs", () => {
  it("deletes regional forwarding and defend-cluster stacks only through the tagged retire grant", () => {
    const { role, boundary } = policies(EKS);
    const tags = { "aws:ResourceTag/wardensec:install": EKS.InstallId as string };
    for (const target of [
      STACK("wardensec-member-audit-us-west-2").replace(REGION, "us-west-2"),
      STACK("wardensec-defend-cluster-prod").replace(REGION, "us-west-2"),
    ]) {
      expect(allows(role, "cloudformation:DeleteStack", target, tags), target).toBe(true);
      expect(allows(boundary, "cloudformation:DeleteStack", target, tags), target).toBe(true);
      expect(allows(role, "cloudformation:DeleteStack", target), target).toBe(false);
    }
    const other = STACK("wardensec-other-us-west-2").replace(REGION, "us-west-2");
    expect(allows(role, "cloudformation:DeleteStack", other, tags)).toBe(false);
    expect(allows(boundary, "cloudformation:DeleteStack", other, tags)).toBe(false);
  });
  it("allows the hub executor's exact stack ARN, not the organizational StackSet", () => {
    const { role, boundary } = policies(EKS);
    const action = "cloudformation:DeleteStack";
    expect(allows(role, action, STACK("wardensec-member-defend"))).toBe(true);
    expect(allows(boundary, action, STACK("wardensec-member-defend"))).toBe(true);
    expect(allows(role, action, STACK("wardensec-member-defend-other"))).toBe(false);
  });
  it("on ECS may delete wardensec-ecs, and turn off its protection, inside the gate's boundary", () => {
    const { role, boundary } = policies(ECS);
    for (const action of ["cloudformation:DeleteStack", "cloudformation:UpdateTerminationProtection"]) {
      expect(allows(role, action, STACK("wardensec-ecs")), action).toBe(true);
      expect(allows(boundary, action, STACK("wardensec-ecs")), action).toBe(true);
    }
    // Still never the stacks the administrator removes last.
    for (const name of ["wardensec-gate", "wardensec-release", "wardensec-base", "wardensec-base-deploy"])
      expect(allows(role, "cloudformation:DeleteStack", STACK(name)), name).toBe(false);
  });

  it.each([
    ["EKS", EKS],
    ["ECS", ECS],
  ] as const)("scopes the %s removal identity reads in both layers", (hosting, values) => {
    const { role, boundary } = policies(values);
    for (const policy of [role, boundary]) {
      const bucket = `arn:aws:s3:::wardensec-authority-${ACCOUNT}-abcdefgh-g01`;
      const key = `${bucket}/uninstall/manifests/${"a".repeat(64)}`;
      for (const action of ["s3:GetObject", "s3:PutObject"]) expect(allows(policy, action, key)).toBe(true);
      for (const action of ["s3:DeleteObject", "s3:DeleteObjectVersion"])
        expect(allows(policy, action, key)).toBe(false);
      for (const other of [key.replace("manifests/", "other/"), key.replace("abcdefgh", "aaaabbbb")])
        expect(allows(policy, "s3:PutObject", other)).toBe(false);
      for (const name of [
        "wardensec-edge",
        "wardensec-address",
        "wardensec-defend",
        "wardensec-member-defend",
        "wardensec-hub",
        "wardensec-cluster",
      ])
        expect(allows(policy, "cloudformation:ListStackResources", STACK(name)), name).toBe(true);
      expect(allows(policy, "cloudformation:ListStackResources", STACK("wardensec-ecs"))).toBe(hosting === "ECS");
      expect(
        allows(policy, "cloudformation:ListStackResources", STACK("wardensec-hub-global").replace(REGION, "us-east-1")),
      ).toBe(true);
      expect(allows(policy, "cloudformation:ListStackResources", STACK("wardensec-hub-global"))).toBe(false);
      expect(allows(policy, "cloudformation:ListStackResources", STACK("wardensec-gate"))).toBe(false);
      expect(
        allows(policy, "cloudformation:ListStackResources", STACK("wardensec-hub").replace(ACCOUNT, "000000000000")),
      ).toBe(false);
      expect(allows(policy, "iam:GetRole", `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`)).toBe(true);
      expect(allows(policy, "iam:GetRole", `arn:aws:iam::${ACCOUNT}:role/Admin`)).toBe(false);
    }
  });

  it("on EKS names no ECS stack: the cluster stack is what it deletes there", () => {
    const { role } = policies(EKS);
    expect(allows(role, "cloudformation:DeleteStack", STACK("wardensec-ecs"))).toBe(false);
    expect(allows(role, "cloudformation:DeleteStack", STACK("wardensec-cluster"))).toBe(true);
    expect(JSON.stringify(role)).not.toContain("wardensec-ecs");
  });
});
