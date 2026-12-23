import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { type CfnObject, type CfnValue, normalise, parseTemplate } from "./cfn.js";
import { GATE_MAP } from "./policy-docs.js";
import { evaluate, type Policy, type Statement } from "./policy-eval.js";
import { renderStack } from "./stack-render.js";

// The gate's ECS readback (src/gate/ecs-runtime.ts) reads Warden's own services, tasks and task definitions and the ECS
// stack's resources. On ECS hosting the head's role and its boundary grant exactly those reads, held to the cluster
// wardensec and the stack wardensec-ecs; never a register, a run, a stop or an update. On EKS no ECS grant renders
// (tools/gate-calls.allow.ts names the four reads; tools/gate-hosting.test.ts pins the EKS render whole).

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

/** Resolve the complete rendered policy, including the retirement ledger's Sub/Select/Split resources. */
function subbed(v: CfnValue, refs: Readonly<Record<string, string | readonly string[]>>): unknown {
  return normalise(v, {
    ...GATE_MAP,
    pseudo: PSEUDO,
    refs: {
      ...GATE_MAP.refs,
      GateRegionalAuditPolicy: "regional-audit-policy",
      GateMeasurementAccess: "measurement-access-policy",
      ...PSEUDO,
      ...refs,
    },
  });
}

function policies(
  values: Readonly<Record<string, string | readonly string[]>>,
  actor: "GateRole" | "RetireRole" = "GateRole",
): { role: Policy; boundary: Policy } {
  const foundation = parseTemplate(
    readFileSync(new URL("../infra/cloudformation/wardensec-boundaries.yaml", import.meta.url), "utf8"),
  );
  const r = {
    ...renderStack(foundation, values, PSEUDO).resources,
    ...renderStack(T, values, PSEUDO).resources,
  } as Record<string, CfnObject>;
  const props = (id: string) => subbed(r[id]?.Properties as CfnValue, values) as Record<string, unknown>;
  const role = (props(actor).Policies as { PolicyDocument: Policy }[])[0]?.PolicyDocument as Policy;
  const boundary = props(actor === "RetireRole" ? "RetireBoundary" : "GateBoundary").PolicyDocument as Policy;
  return { role, boundary };
}

const HEAD = `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate`;
const allows = (p: Policy, action: string, resource: string, context: Record<string, string> = {}) =>
  evaluate(
    { Version: "2012-10-17", Statement: [] },
    p,
    {
      principal: `arn:aws:sts::${ACCOUNT}:assumed-role/Wardensec-Gate/wardensec-gate`,
      action,
      resource,
      context: { "lambda:SourceFunctionArn": HEAD, ...context },
    },
    ACCOUNT,
  ).verdict === "allow";
const ecsActions = (p: Policy): string[] =>
  p.Statement.filter((s: Statement) => s.Effect === "Allow")
    .flatMap((s) => (typeof s.Action === "string" ? [s.Action] : [...(s.Action ?? [])]))
    .filter((a) => a.startsWith("ecs:"))
    .sort();

const SERVICE = (cluster: string) => `arn:aws:ecs:${REGION}:${ACCOUNT}:service/${cluster}/wardensec-console`;
const TASK = (cluster: string) => `arn:aws:ecs:${REGION}:${ACCOUNT}:task/${cluster}/${"0".repeat(32)}`;
const CLUSTER = (name: string) => `arn:aws:ecs:${REGION}:${ACCOUNT}:cluster/${name}`;
const STACK = (name: string) =>
  `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/3f9a1c2e-1111-4222-8333-444455556666`;

describe("the gate's ECS readback grants", () => {
  const { role, boundary } = policies(ECS);

  it("grants the head the four reads on ECS, in its role and its boundary, and no other ECS action", () => {
    expect(ecsActions(role)).toEqual([
      "ecs:DescribeServices",
      "ecs:DescribeTaskDefinition",
      "ecs:DescribeTasks",
      "ecs:ListTasks",
    ]);
    for (const p of [role, boundary]) {
      expect(allows(p, "ecs:DescribeServices", SERVICE("wardensec"))).toBe(true);
      expect(allows(p, "ecs:DescribeTasks", TASK("wardensec"))).toBe(true);
      expect(allows(p, "ecs:ListTasks", "*", { "ecs:cluster": CLUSTER("wardensec") })).toBe(true);
      expect(allows(p, "ecs:DescribeTaskDefinition", "*")).toBe(true);
      expect(allows(p, "cloudformation:DescribeStackResources", STACK("wardensec-ecs"))).toBe(true);
      expect(allows(p, "cloudformation:ListStackResources", STACK("wardensec-ecs"))).toBe(true);
      for (const a of ["ecs:RegisterTaskDefinition", "ecs:RunTask", "ecs:UpdateService", "ecs:StopTask"])
        expect(allows(role, a, "*"), a).toBe(false);
    }
  });

  it("holds the role's reads to the cluster wardensec", () => {
    expect(allows(role, "ecs:DescribeServices", SERVICE("payments"))).toBe(false);
    expect(allows(role, "ecs:DescribeTasks", TASK("payments"))).toBe(false);
    expect(allows(role, "ecs:ListTasks", "*", { "ecs:cluster": CLUSTER("payments") })).toBe(false);
    expect(allows(role, "cloudformation:DescribeStackResources", STACK("payments-ecs"))).toBe(false);
    expect(allows(role, "cloudformation:ListStackResources", STACK("payments-ecs"))).toBe(false);
    expect(allows(boundary, "cloudformation:ListStackResources", STACK("payments-ecs"))).toBe(false);
  });

  it("on EKS only the fixed-name stack description can reach the ECS stack", () => {
    const eks = policies(EKS);
    expect(ecsActions(eks.role)).toEqual([]);
    expect(ecsActions(eks.boundary)).toEqual([]);
    const permits = (action: string) =>
      [eks.role, eks.boundary].every((policy) => allows(policy, `cloudformation:${action}`, STACK("wardensec-ecs")));
    expect(permits("DescribeStacks")).toBe(true);
    for (const action of [
      "DescribeStackResources",
      "ListStackResources",
      "GetStackPolicy",
      "CreateChangeSet",
      "ExecuteChangeSet",
      "DeleteStack",
      "SetStackPolicy",
    ])
      expect(permits(action), action).toBe(false);
  });
});

describe("retirement ECS settlement and reservation reads", () => {
  it("grants the existing original-stack reads and conditional progress storage through both policies", () => {
    const root = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-ecs/original-root`;
    const state = `arn:aws:s3:::wardensec-state-${ACCOUNT}-${COMMON.InstallId}`;
    const key = `wardensec/${COMMON.InstallId}/uninstall/retry-${"a".repeat(64)}/progress.json`;
    const ask = (policy: Policy, action: string, resource: string) =>
      evaluate(
        { Version: "2012-10-17", Statement: [] },
        policy,
        {
          principal: `arn:aws:iam::${ACCOUNT}:role/Wardensec-Gate-Retire`,
          action,
          resource,
          context: { "lambda:SourceFunctionArn": `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate-retire` },
        },
        ACCOUNT,
      ).verdict;
    for (const policy of Object.values(policies(ECS, "RetireRole"))) {
      for (const action of ["cloudformation:ListStackResources", "cloudformation:DescribeStackEvents"])
        expect(ask(policy, action, root), action).toBe("allow");
      for (const action of ["s3:GetObject", "s3:PutObject"])
        expect(ask(policy, action, `${state}/${key}`), action).toBe("allow");
      expect(ask(policy, "s3:PutObject", `${state}/unrelated/progress.json`)).not.toBe("allow");
      expect(ask(policy, "s3:PutObject", `${state.replace(COMMON.InstallId, "foreign1")}/${key}`)).not.toBe("allow");
      expect(ask(policy, "cloudformation:ListStackResources", root.replace("wardensec-ecs", "foreign-stack"))).not.toBe(
        "allow",
      );
      for (const action of ["ecs:DescribeClusters", "ecs:StopTask", "ec2:DescribeNetworkInterfaces"])
        expect(ask(policy, action, "*"), action).not.toBe("allow");
    }
    for (const policy of Object.values(policies(EKS, "RetireRole")))
      expect(ask(policy, "cloudformation:ListStackResources", root)).not.toBe("allow");
  });
});
