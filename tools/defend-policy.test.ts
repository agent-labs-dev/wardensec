import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canon } from "../src/authority/kernel/canon.js";
import type { Json } from "../src/authority/kernel/strictjson.js";
import { VerifierWorld } from "../src/testing/verifier-world.js";
import { perimeterPolicyArn } from "../src/verifier/actions/perimeter.js";
import { DEFEND_ACTION_IDS, DEFEND_ACTIONS, LISTENER_POLICIES, STEP_OPS } from "../src/verifier/actions/table.js";
import { actHash } from "../src/verifier/challenge.js";
import { readEnv } from "../src/verifier/inputs.js";
import { SESSION_MODES, type SessionMode } from "../src/verifier/parse.js";
import { creationHistoryReader } from "../src/verifier/ports.js";
import { DENY_ALL, DENY_ALL_BOUNDARY, sessionPolicyFor } from "../src/verifier/session-policy.js";
import { TAG_KEYS, tagsFor } from "../src/verifier/tags.js";
import { type ContextValue, checkPolicy, evaluate, type Policy, type Statement, statementsOf } from "./defend-iam.js";
import {
  actBoundary,
  actGuard,
  actPolicies,
  actTrust,
  allowedActions,
  k8sPolicy,
  k8sTrust,
  MAX_MANAGED_CHARS,
  MAX_TRUST_CHARS,
  renderSub,
  SUB_VARS,
} from "./defend-policy.js";

// (6). The act role's permission policy, guard, boundary and trust, and the Kubernetes role's, generated from the
// action table. Rendered as CloudFormation would (Fn::Sub, with `${!…}` escapes for the policy variables) and evaluated
// offline with tools/defend-iam.ts, together with the literal session policy and the session tags the verifier gives
// each call (src/verifier/session-policy.ts, tags.ts): every intended call is admitted; an untagged session, a
// protected target, a call from outside the enclave, a wrong mode or another resource is refused.

type Obj = { [k: string]: Json };
const ACCT = "444455556666";
const HUB = "111122223333";
const EIP = "203.0.113.7";
const VPCE = "vpce-0a1b2c3d4e5f60718";
const VARS = {
  "AWS::Partition": "aws",
  "AWS::AccountId": ACCT,
  "AWS::Region": "us-east-1",
  HubAccountId: HUB,
  HubRegion: "us-east-1",
  InstanceName: "prod",
  DefendEip: EIP,
  DefendStsVpce: VPCE,
  DefendS3Vpce: "vpce-00000000000000003",
};
const ACT_ROLE = `arn:aws:iam::${ACCT}:role/Wardensec-Defend-Act`;
const VERIFIER = `arn:aws:iam::${HUB}:role/Wardensec-Defend-Verifier`;
const render = (p: Policy): Policy => renderSub(p, VARS) as Policy;
const POLICIES = actPolicies().map(render);
const GUARD = render(actGuard());
const BOUNDARY = render(actBoundary());

const vector = JSON.parse(
  readFileSync(join(import.meta.dirname, "..", "src", "verifier", "__vectors__", "records", "00.json"), "utf8"),
) as { text: string };
const BODY = (JSON.parse(vector.text) as Obj).body as Obj;

describe("rendering", () => {
  it("escapes every policy variable for Fn::Sub and names only the variables it declares", () => {
    const text = JSON.stringify([actPolicies(), actGuard(), actBoundary(), actTrust(), k8sPolicy(), k8sTrust()]);
    expect(text).toContain("${!aws:PrincipalTag/wd-target}");
    expect(text).not.toMatch(/\$\{aws:/);
    const vars = new Set([...text.matchAll(/\$\{([^!}][^}]*)\}/g)].map((m) => m[1]));
    expect([...vars].sort()).toEqual([...SUB_VARS].sort());
    // Unrendered, the evaluator refuses the escape; rendered, the escape is a policy variable.
    expect(() => checkPolicy(actPolicies()[0] as Policy, "identity")).toThrow(/escape/);
    expect(JSON.stringify(POLICIES)).toContain("${aws:PrincipalTag/wd-target}");
    expect(() => renderSub(actGuard(), { ...VARS, DefendEip: undefined as unknown as string })).toThrow(/DefendEip/);
  });

  it("fits every document under its cap, rendered at representative size", () => {
    const wide = { ...VARS, InstanceName: "x".repeat(16), "AWS::Partition": "aws-iso-b" };
    for (const p of [...actPolicies(), actGuard(), actBoundary(), k8sPolicy()]) {
      expect(JSON.stringify(renderSub(p, wide)).length).toBeLessThanOrEqual(MAX_MANAGED_CHARS);
    }
    for (const p of [actTrust(), k8sTrust()]) {
      expect(JSON.stringify(renderSub(p, wide)).length).toBeLessThanOrEqual(MAX_TRUST_CHARS);
    }
    for (const p of [...POLICIES, GUARD, BOUNDARY]) checkPolicy(p, "identity");
  });

  it("puts wd-action and wd-mode conditions on every Allow", () => {
    for (const p of [...POLICIES, render(k8sPolicy())]) {
      for (const s of statementsOf(p)) {
        expect(s.Effect, s.Sid).toBe("Allow");
        const eq = s.Condition?.StringEquals ?? {};
        expect(eq, s.Sid).toHaveProperty("aws:PrincipalTag/wd-action");
        expect(eq, s.Sid).toHaveProperty("aws:PrincipalTag/wd-mode");
        expect(s).not.toHaveProperty("NotAction");
      }
    }
  });

  it("bounds the role with exactly the sorted union of what its policies allow", () => {
    const union = [...new Set(POLICIES.flatMap((p) => statementsOf(p).flatMap((s) => [s.Action ?? []].flat())))].sort();
    expect(allowedActions()).toEqual(union);
    expect(statementsOf(BOUNDARY)).toEqual([{ Sid: "DefendActions", Effect: "Allow", Action: union, Resource: "*" }]);
    // Every API a step can make is in it; nothing that destroys is.
    for (const op of Object.values(STEP_OPS))
      for (const a of op.api) if (!a.startsWith("k8s:")) expect(union).toContain(a);
    for (const a of union)
      expect(a).not.toMatch(/^(iam:(Create|PassRole)|ec2:(Terminate|Stop|Authorize)|sts:|s3:Delete)/);
  });
});

describe("the trust policies", () => {
  const assume = (trust: Policy, ctx: Record<string, ContextValue>, principal = VERIFIER, action = "sts:AssumeRole") =>
    evaluate(
      {
        identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "sts:*", Resource: "*" }] }],
        resource: trust,
      },
      { principal, action, resource: ACT_ROLE, resourceAccount: ACCT, context: ctx },
    ).verdict;
  const good = {
    "aws:RequestTag/wd-instance": "prod",
    "aws:RequestTag/wd-mode": "act",
    "aws:RequestTag/wd-action": "aws.iam.role.quarantine",
    "aws:RequestTag/wd-act": "a".repeat(32),
    "aws:RequestTag/wd-target": "ci-deployer",
    "aws:RequestTag/wd-region": "us-east-1",
    "aws:TagKeys": ["wd-instance", "wd-mode", "wd-action", "wd-act", "wd-target", "wd-region"],
    "aws:SourceVpce": VPCE,
    "sts:RoleSessionName": `wd-a-${"a".repeat(32)}`,
    "sts:SourceIdentity": `wd-defend-${"a".repeat(32)}`,
  };

  it("admits the verifier through the enclave with the declared tags, modes and actions", () => {
    const trust = render(actTrust());
    const st = statementsOf(trust)[0];
    expect(st?.Condition?.StringEquals?.["aws:RequestTag/wd-mode"]).toEqual([...SESSION_MODES]);
    expect(st?.Condition?.StringEquals?.["aws:RequestTag/wd-action"]).toEqual([
      ...DEFEND_ACTION_IDS,
      "aws.iam.creation_history.read",
    ]);
    expect(st?.Condition?.["ForAllValues:StringEquals"]?.["aws:TagKeys"]).toEqual([...TAG_KEYS]);
    const missing: Record<string, ContextValue> = { ...good };
    delete missing["aws:RequestTag/wd-action"];
    expect(assume(trust, missing)).not.toBe("allow");
    expect(assume(trust, good)).toBe("allow");
    expect(assume(render(k8sTrust()), good)).toBe("allow");
  });

  it("admits exactly the history reader's regional LookupEvents session", async () => {
    const w = new VerifierWorld();
    const parsed = readEnv(w.env);
    if (!parsed.ok) throw new Error("env");
    const read = creationHistoryReader({ ...parsed.env, WD_INSTALL_ID: VARS.InstanceName }, w.aws(), () => w.at);
    const query = { account: ACCT, name: "CreateUser" as const, start: w.at - 3_600_000, end: w.at - 1_800_000 };
    expect((await read(query, null)).ok).toBe(true);
    expect((await read(query, "resume")).ok).toBe(true);
    expect(w.assumes).toHaveLength(1);
    const req = w.assumes[0];
    if (req?.tags === undefined || req.policy === undefined || req.sourceIdentity === undefined)
      throw new Error("no history session");
    expect(req.roleSessionName).toBe("wd-c-creation-history");
    expect(req.sourceIdentity).toBe("wd-defend-creation-history");
    expect(req.tags.map((t) => t.key).sort()).toEqual([
      "wd-act",
      "wd-action",
      "wd-instance",
      "wd-mode",
      "wd-region",
      "wd-target",
    ]);
    const requestTags = Object.fromEntries(req.tags.map(({ key, value }) => [`aws:RequestTag/${key}`, value]));
    const principalTags = Object.fromEntries(req.tags.map(({ key, value }) => [`aws:PrincipalTag/${key}`, value]));
    const tagContext = { ...requestTags, "aws:TagKeys": req.tags.map((t) => t.key), "aws:SourceVpce": VPCE };
    const idContext = { "aws:SourceVpce": VPCE, "sts:SourceIdentity": req.sourceIdentity };
    const ctx = { ...tagContext, ...idContext, "sts:RoleSessionName": req.roleSessionName };
    expect(assume(render(actTrust()), ctx)).toBe("allow");
    expect(assume(render(actTrust()), tagContext, VERIFIER, "sts:TagSession")).toBe("allow");
    expect(assume(render(actTrust()), idContext, VERIFIER, "sts:SetSourceIdentity")).toBe("allow");
    expect(assume(render(k8sTrust()), ctx)).not.toBe("allow");
    const session = JSON.parse(req.policy) as Policy;
    expect(statementsOf(session)).toEqual([
      {
        Effect: "Allow",
        Action: "cloudtrail:LookupEvents",
        Resource: "*",
        Condition: { StringEquals: { "aws:RequestedRegion": "us-east-1" } },
      },
    ]);
    const relevant = POLICIES.flatMap(statementsOf).filter((s) =>
      [s.Condition?.StringEquals?.["aws:PrincipalTag/wd-action"] ?? []]
        .flat()
        .includes("aws.iam.creation_history.read"),
    );
    expect(relevant.flatMap((s) => s.Action)).toEqual(["cloudtrail:LookupEvents"]);
    const can = (action: string, region: string, withSession: boolean) =>
      evaluate(
        { identity: [...POLICIES, GUARD], boundary: BOUNDARY, ...(withSession ? { session: [session] } : {}) },
        {
          principal: ACT_ROLE,
          action,
          resource: "*",
          resourceAccount: ACCT,
          context: { ...principalTags, "aws:RequestedRegion": region, "aws:SourceIp": EIP },
        },
      ).verdict;
    for (const withSession of [false, true]) {
      expect(can("cloudtrail:LookupEvents", "us-east-1", withSession)).toBe("allow");
      expect(can("cloudtrail:LookupEvents", "us-east-2", withSession)).not.toBe("allow");
      for (const action of allowedActions().filter((action) => action !== "cloudtrail:LookupEvents"))
        expect(can(action, "us-east-1", withSession), action).not.toBe("allow");
    }
  });

  it("refuses another principal, another endpoint, an undeclared tag, mode or action, and a missing tag", () => {
    const trust = render(actTrust());
    expect(assume(trust, good, `arn:aws:iam::${HUB}:role/Wardensec-Deploy`)).not.toBe("allow");
    expect(assume(trust, { ...good, "aws:SourceVpce": "vpce-0ffffffffffffffff" })).not.toBe("allow");
    expect(assume(trust, { ...good, "aws:TagKeys": [...(good["aws:TagKeys"] as string[]), "wd-extra"] })).not.toBe(
      "allow",
    );
    expect(assume(trust, { ...good, "aws:RequestTag/wd-mode": "admin" })).not.toBe("allow");
    expect(assume(trust, { ...good, "aws:RequestTag/wd-action": "aws.iam.role.delete" })).not.toBe("allow");
    expect(assume(trust, { ...good, "aws:RequestTag/wd-instance": "other" })).not.toBe("allow");
    expect(assume(trust, { ...good, "sts:RoleSessionName": "admin" })).not.toBe("allow");
    expect(assume(trust, { ...good, "sts:SourceIdentity": "alice" })).not.toBe("allow");
    const { "aws:RequestTag/wd-target": _t, ...noTarget } = good;
    expect(assume(trust, noTarget)).not.toBe("allow");
  });

  // STS authorises the tags and the source identity of an AssumeRole call as requests of their own, without the
  // session name; one assume needs all three, so each must be admitted from the context it carries.
  it("admits the verifier's tags and source identity without a session name, and only from the verifier", () => {
    const { "sts:RoleSessionName": _n, ...tagCtx } = good;
    const idCtx = { "aws:SourceVpce": VPCE, "sts:SourceIdentity": good["sts:SourceIdentity"] };
    for (const trust of [render(actTrust()), render(k8sTrust())]) {
      expect(assume(trust, tagCtx, VERIFIER, "sts:TagSession")).toBe("allow");
      expect(assume(trust, idCtx, VERIFIER, "sts:SetSourceIdentity")).toBe("allow");
      const other = `arn:aws:iam::${HUB}:role/Wardensec-Deploy`;
      expect(assume(trust, tagCtx, other, "sts:TagSession")).not.toBe("allow");
      expect(assume(trust, idCtx, other, "sts:SetSourceIdentity")).not.toBe("allow");
      expect(
        assume(trust, { ...idCtx, "aws:SourceVpce": "vpce-0ffffffffffffffff" }, VERIFIER, "sts:SetSourceIdentity"),
      ).not.toBe("allow");
      expect(assume(trust, { ...idCtx, "sts:SourceIdentity": "alice" }, VERIFIER, "sts:SetSourceIdentity")).not.toBe(
        "allow",
      );
      expect(assume(trust, { ...tagCtx, "aws:RequestTag/wd-instance": "other" }, VERIFIER, "sts:TagSession")).not.toBe(
        "allow",
      );
      // The session name is never a condition of the tag or source-identity grants, and assuming still needs it.
      for (const st of statementsOf(trust).filter((x) => x.Action !== "sts:AssumeRole"))
        expect(JSON.stringify(st.Condition)).not.toContain("sts:RoleSessionName");
      const { "sts:RoleSessionName": _m, ...unnamed } = good;
      expect(assume(trust, unnamed)).not.toBe("allow");
    }
  });
});

// ---- The four fences together, per call.

const role = (n: string): Obj => ({
  cloud: "aws",
  account: ACCT,
  region: "global",
  type: "iam.role",
  arn: `arn:aws:iam::${ACCT}:role/${n}`,
  unique_id: "AROAEXAMPLEEXAMPLE01",
});
const USER = `arn:aws:iam::${ACCT}:user/ops/alice`;
const INST = `arn:aws:ec2:eu-west-1:${ACCT}:instance/i-0123456789abcdef0`;
const ENI = `arn:aws:ec2:eu-west-1:${ACCT}:network-interface/eni-0123456789abcdef0`;
const VPC = `arn:aws:ec2:eu-west-1:${ACCT}:vpc/vpc-0123abcd4567ef890`;
const SG = (id: string) => `arn:aws:ec2:eu-west-1:${ACCT}:security-group/${id}`;
const ASG = `arn:aws:autoscaling:eu-west-1:${ACCT}:autoScalingGroup:6b8a2c1e-1111-2222-3333-444455556666:autoScalingGroupName/web`;
const ENTRY = `arn:aws:eks:eu-west-1:${ACCT}:access-entry/prod/role/${ACCT}/ci/1ac5f2d0-1111-2222-3333-444455556666`;
const VIEW = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy";
const ISO = "sg-0aaaaaaaaaaaaaaaa";
const TLS_BEFORE = "ELBSecurityPolicy-TLS13-1-2-2021-06";
const TLS_AFTER = LISTENER_POLICIES.application[0] as string;
const PRIOR: Obj = {
  SslPolicy: TLS_BEFORE,
  PermissionsBoundary: null,
  Groups: ["sg-0ccccccccccccccc1"],
  Username: "ci",
  KubernetesGroups: ["deployers"],
  PolicyArns: [VIEW],
};
const TASK_ID = "a".repeat(32);
const TASK_NET = {
  InterfaceId: "eni-0123456789abcdef0",
  GroupId: "sg-0123456789abcdef0",
  Address: "10.0.0.4",
  IngressId: "sgr-0123456789abcdef0",
  FromPort: 443,
  ToPort: 443,
  EgressId: "sgr-0123456789abcdef1",
};
const TARGETS: Record<string, (protectedName: boolean) => Obj> = {
  "iam.role": (p) => role(p ? "Wardensec-Defend-Verifier" : "ops/ci-deployer"),
  "iam.user": () => ({
    cloud: "aws",
    account: ACCT,
    region: "global",
    type: "iam.user",
    arn: USER,
    unique_id: "AIDAEXAMPLEEXAMPLE01",
  }),
  "iam.access_key": () => ({
    cloud: "aws",
    account: ACCT,
    region: "global",
    type: "iam.access_key",
    arn: USER,
    unique_id: "AIDAEXAMPLEEXAMPLE01",
    key_id: "AKIA" + "EXAMPLEEXAMPLE01",
  }),
  "ecs.task": () => ({
    cloud: "aws",
    type: "ecs.task",
    account: ACCT,
    region: "eu-west-1",
    arn: `arn:aws:ecs:eu-west-1:${ACCT}:task/app/${TASK_ID}`,
  }),
  "ec2.instance": () => ({
    cloud: "aws",
    account: ACCT,
    region: "eu-west-1",
    type: "ec2.instance",
    arn: INST,
    instance_id: "i-0123456789abcdef0",
  }),
  "elbv2.listener": (p) => ({
    cloud: "aws",
    account: ACCT,
    region: "eu-west-1",
    type: "elbv2.listener",
    arn: `arn:aws:elasticloadbalancing:eu-west-1:${ACCT}:listener/app/${p ? "wardensec-edge" : "web"}/0123456789abcdef/0123456789abcdef`,
    tls_before: TLS_BEFORE,
    tls_policy: TLS_AFTER,
    tls_clients: ["TLSv1.3/TLS_AES_256_GCM_SHA384"],
  }),
  "s3.bucket": () => ({
    cloud: "aws",
    account: ACCT,
    region: "global",
    type: "s3.bucket",
    arn: "arn:aws:s3:::wd-data",
    bucket: "wd-data",
  }),
  "eks.access_entry": () => ({
    cloud: "aws",
    account: ACCT,
    region: "eu-west-1",
    type: "eks.access_entry",
    arn: ENTRY,
    cluster: "prod",
    principal_arn: `arn:aws:iam::${ACCT}:role/ci`,
  }),
  // one address in Warden's v4 block set.
  "wafv2.ipset": () => ({
    cloud: "aws",
    account: ACCT,
    region: "eu-west-1",
    type: "wafv2.ipset",
    arn: `arn:aws:wafv2:eu-west-1:${ACCT}:regional/ipset/wardensec-block-v4/0f0e0d0c-0b0a-4908-8706-050403020100`,
    ipset_id: "0f0e0d0c-0b0a-4908-8706-050403020100",
    address: "203.0.113.7/32",
  }),
  // a snapshot and an image shared outside; their ARNs name no account.
  "ec2.snapshot": () => ({
    cloud: "aws",
    account: ACCT,
    region: "eu-west-1",
    type: "ec2.snapshot",
    arn: "arn:aws:ec2:eu-west-1::snapshot/snap-0123456789abcdef0",
    snapshot_id: "snap-0123456789abcdef0",
  }),
  "ec2.image": () => ({
    cloud: "aws",
    account: ACCT,
    region: "eu-west-1",
    type: "ec2.image",
    arn: "arn:aws:ec2:eu-west-1::image/ami-0123456789abcdef0",
    image_id: "ami-0123456789abcdef0",
  }),
};
function resourceOf(target: Obj, op: string): string {
  if (op === "prepare_isolation_group") return VPC;
  if (/eni/.test(op)) return ENI;
  if (/standby/.test(op)) return ASG;
  return String(target.arn);
}
const regionOf = (target: Obj, op: string): string =>
  op === "prepare_isolation_group" || /eni|standby|metadata|instance/.test(op) ? "eu-west-1" : String(target.region);
const PERIMETER = (account: string): string => perimeterPolicyArn("aws", account);
const paramsOf = (op: string): Obj => {
  switch (op) {
    case "isolate_task_rules":
    case "restore_task_rules":
      return TASK_NET;
    case "set_listener_policy":
      return { Before: TLS_BEFORE, SslPolicy: TLS_AFTER };
    case "restore_listener_policy":
      return { Before: TLS_AFTER, SslPolicy: TLS_BEFORE };
    case "isolate_enis":
      return { Isolation: "wardensec:isolation=vpc-0123abcd4567ef890", MaxEnis: 16 };
    case "disassociate_access_policies":
      return { policyArn: VIEW };
    default:
      return {};
  }
};

interface Call {
  readonly action: string;
  readonly resource: string;
  readonly context: Record<string, ContextValue>;
}

/** The calls one step makes, with the request context AWS would build for each: every request names its Region. */
function callsOf(op: string, mode: SessionMode, s: Obj, act12: string, holdKey: string | null): Call[] {
  const sent = { "aws:RequestedRegion": s.region === "global" ? "us-east-1" : String(s.region) };
  return opCalls(op, mode, s, act12, holdKey).map((c) => ({ ...c, context: { ...sent, ...c.context } }));
}

function opCalls(op: string, mode: SessionMode, s: Obj, act12: string, holdKey: string | null): Call[] {
  const arn = String(s.resource_arn);
  const region = { "aws:RequestedRegion": s.region === "global" ? "us-east-1" : String(s.region) };
  const tagSet = (k: string) => ({ "aws:TagKeys": [k], [`aws:RequestTag/${k}`]: act12 });
  const tagDel = (k: string) => ({ "aws:TagKeys": [k] });
  const key = holdKey ?? "";
  const vpc = "vpc-0123abcd4567ef890";
  const iso = { "aws:ResourceTag/wardensec:isolation": vpc };
  switch (op) {
    case "isolate_task_rules":
    case "restore_task_rules":
      return [
        SG(TASK_NET.GroupId),
        ...[TASK_NET.IngressId, TASK_NET.EgressId].map(
          (id) => `arn:aws:ec2:eu-west-1:${ACCT}:security-group-rule/${id}`,
        ),
      ].map((resource) => ({
        resource,
        action: "ec2:ModifySecurityGroupRules",
        context: { "aws:ResourceTag/wardensec:ecs-task": TASK_ID },
      }));
    case "set_listener_policy":
    case "restore_listener_policy":
      return [
        {
          action: "elasticloadbalancing:ModifyListener",
          resource: arn,
          context: {
            ...region,
            "aws:ResourceTag/wardensec:tls-policy": "unmanaged",
            "elasticloadbalancing:SecurityPolicy": [String((s.params as Obj).SslPolicy)],
          },
        },
      ];
    case "attach_role_policy":
      return [{ action: "iam:AttachRolePolicy", resource: arn, context: { "iam:PolicyARN": DENY_ALL(ACCT) } }];
    case "detach_role_policy":
      return [{ action: "iam:DetachRolePolicy", resource: arn, context: { "iam:PolicyARN": DENY_ALL(ACCT) } }];
    case "attach_user_policy":
      return [{ action: "iam:AttachUserPolicy", resource: arn, context: { "iam:PolicyARN": DENY_ALL(ACCT) } }];
    case "detach_user_policy":
      return [{ action: "iam:DetachUserPolicy", resource: arn, context: { "iam:PolicyARN": DENY_ALL(ACCT) } }];
    case "put_role_permissions_boundary":
      return [
        {
          action: "iam:PutRolePermissionsBoundary",
          resource: arn,
          context: { "iam:PermissionsBoundary": DENY_ALL_BOUNDARY(ACCT) },
        },
      ];
    case "put_user_permissions_boundary":
      return [
        {
          action: "iam:PutUserPermissionsBoundary",
          resource: arn,
          context: { "iam:PermissionsBoundary": DENY_ALL_BOUNDARY(ACCT) },
        },
      ];
    // a revert runs while the target still carries the act's hold tag (it is lifted last).
    case "restore_role_permissions_boundary":
      return [
        { action: "iam:DeleteRolePermissionsBoundary", resource: arn, context: { [`aws:ResourceTag/${key}`]: act12 } },
      ];
    case "restore_user_permissions_boundary":
      return [
        { action: "iam:DeleteUserPermissionsBoundary", resource: arn, context: { [`aws:ResourceTag/${key}`]: act12 } },
      ];
    case "tag_role":
    case "tag_user":
      return [
        { action: op === "tag_role" ? "iam:TagRole" : "iam:TagUser", resource: arn, context: tagSet(key) },
        ...(key === "wardensec-fenced"
          ? [
              {
                action: "lambda:InvokeFunction",
                resource: `arn:aws:lambda:us-east-1:${ACCT}:function:wardensec-fence-writer:ready`,
                context: {},
              },
            ]
          : []),
      ];
    case "untag_role":
    case "untag_user":
      return [
        {
          action: op === "untag_role" ? "iam:UntagRole" : "iam:UntagUser",
          resource: arn,
          context: key === "wardensec-fenced" ? { "aws:TagKeys": [key, "wardensec-fence-removing"] } : tagDel(key),
        },
      ];
    case "deactivate_access_key":
    case "reactivate_access_key":
      return [{ action: "iam:UpdateAccessKey", resource: arn, context: { [`aws:ResourceTag/${key}`]: act12 } }];
    // the one WAF write, on the one set.
    case "block_address":
    case "unblock_address":
      return [{ action: "wafv2:UpdateIPSet", resource: arn, context: region }];
    // the perimeter attaches and detaches only the account's fixed perimeter policy.
    case "attach_perimeter":
      return [{ action: "iam:AttachRolePolicy", resource: arn, context: { "iam:PolicyARN": PERIMETER(ACCT) } }];
    case "detach_perimeter":
      return [{ action: "iam:DetachRolePolicy", resource: arn, context: { "iam:PolicyARN": PERIMETER(ACCT) } }];
    // a fence step is one invoke of the account's fence writer, in its IAM region.
    case "write_role_fence":
    case "remove_role_fence":
    case "write_user_fence":
    case "remove_user_fence":
      return [
        {
          action: "lambda:InvokeFunction",
          resource: `arn:aws:lambda:us-east-1:${ACCT}:function:wardensec-fence-writer:${op.startsWith("remove_") ? "recovery" : "live"}`,
          context: {},
        },
        ...(op.startsWith("remove_")
          ? [
              {
                action: op === "remove_role_fence" ? "iam:TagRole" : "iam:TagUser",
                resource: arn,
                context: tagSet("wardensec-fence-removing"),
              },
            ]
          : []),
      ];
    case "prepare_isolation_group": {
      const sg = SG("sg-0eeeeeeeeeeeeeee1");
      const req = { ...region, "aws:TagKeys": ["wardensec:isolation"], "aws:RequestTag/wardensec:isolation": vpc };
      return [
        { action: "ec2:CreateSecurityGroup", resource: arn, context: region },
        { action: "ec2:CreateSecurityGroup", resource: sg, context: req },
        { action: "ec2:CreateTags", resource: sg, context: { ...req, "ec2:CreateAction": "CreateSecurityGroup" } },
        { action: "ec2:RevokeSecurityGroupEgress", resource: sg, context: { ...region, ...iso } },
      ];
    }
    case "tag_instance":
      return [{ action: "ec2:CreateTags", resource: arn, context: { ...region, ...tagSet(key) } }];
    case "untag_instance":
      return [{ action: "ec2:DeleteTags", resource: arn, context: { ...region, ...tagDel(key) } }];
    case "isolate_enis":
      return [
        { action: "ec2:ModifyNetworkInterfaceAttribute", resource: arn, context: region },
        { action: "ec2:ModifyNetworkInterfaceAttribute", resource: SG(ISO), context: { ...region, ...iso } },
        { action: "ec2:CreateTags", resource: arn, context: { ...region, ...tagSet(key) } },
      ];
    case "restore_eni_groups":
      return [
        { action: "ec2:ModifyNetworkInterfaceAttribute", resource: arn, context: region },
        { action: "ec2:ModifyNetworkInterfaceAttribute", resource: SG("sg-0ccccccccccccccc1"), context: region },
        { action: "ec2:DeleteTags", resource: arn, context: { ...region, ...tagDel(key) } },
      ];
    case "disable_metadata":
    case "restore_metadata":
      return [{ action: "ec2:ModifyInstanceMetadataOptions", resource: arn, context: region }];
    // the hold tag, then the share change while the target carries this act's tag.
    case "tag_snapshot":
    case "tag_image":
      return [{ action: "ec2:CreateTags", resource: arn, context: { ...region, ...tagSet(key) } }];
    case "untag_snapshot":
    case "untag_image":
      return [{ action: "ec2:DeleteTags", resource: arn, context: { ...region, ...tagDel(key) } }];
    case "unshare_snapshot":
    case "reshare_snapshot":
      return [
        {
          action: "ec2:ModifySnapshotAttribute",
          resource: arn,
          context: { ...region, [`aws:ResourceTag/${key}`]: act12 },
        },
      ];
    case "unshare_image":
    case "reshare_image":
      return [
        {
          action: "ec2:ModifyImageAttribute",
          resource: arn,
          context: { ...region, [`aws:ResourceTag/${key}`]: act12 },
        },
      ];
    case "enter_standby":
      return mode === "dryrun" ? [] : [{ action: "autoscaling:EnterStandby", resource: arn, context: region }];
    case "exit_standby":
      return [{ action: "autoscaling:ExitStandby", resource: arn, context: region }];
    case "block_public_access":
    case "restore_public_access":
      return [{ action: "s3:PutBucketPublicAccessBlock", resource: arn, context: { "s3:ResourceAccount": ACCT } }];
    case "tag_access_entry":
      return [{ action: "eks:TagResource", resource: arn, context: tagSet(key) }];
    case "untag_access_entry":
      return [{ action: "eks:UntagResource", resource: arn, context: tagDel(key) }];
    case "suspend_access_entry":
      return [
        {
          action: "eks:UpdateAccessEntry",
          resource: arn,
          context: { "eks:username": `wardensec-suspended:${act12}`, "eks:kubernetesGroups": [] },
        },
      ];
    case "restore_access_entry":
      return [
        {
          action: "eks:UpdateAccessEntry",
          resource: arn,
          context: { "eks:username": "ci", "eks:kubernetesGroups": ["deployers"], [`aws:ResourceTag/${key}`]: act12 },
        },
      ];
    case "disassociate_access_policies":
      return [{ action: "eks:DisassociateAccessPolicy", resource: arn, context: { "eks:policyArn": VIEW } }];
    case "associate_access_policies":
      return [
        {
          action: "eks:AssociateAccessPolicy",
          resource: arn,
          context: { "eks:policyArn": VIEW, [`aws:ResourceTag/${key}`]: act12 },
        },
      ];
    default:
      throw new Error(`no calls for ${op}`);
  }
}

interface Run {
  readonly actionId: string;
  readonly op: string;
  readonly mode: SessionMode;
  readonly calls: readonly Call[];
  readonly tags: Record<string, string>;
  readonly session: Policy;
}

/** Every AWS step of every action, in every mode it runs in, with its session and calls. */
function runs(protectedTarget = false): Run[] {
  const out: Run[] = [];
  for (const action of DEFEND_ACTIONS) {
    const { cloud } = action;
    if (cloud !== "aws") continue;
    const target = (TARGETS[action.target] as (p: boolean) => Obj)(protectedTarget);
    for (const path of [action.apply, action.alternate]) {
      if (path === null) continue;
      const fwd = path.steps.map(
        (op, i) =>
          ({
            i,
            op,
            account: ACCT,
            region: regionOf(target, op),
            resource_arn: resourceOf(target, op),
            params: paramsOf(op),
          }) as Obj,
      );
      const body = structuredClone(BODY);
      const item = ((body.plan as Obj).items as Obj[])[0] as Obj;
      item.action = action.id;
      item.target = target;
      (item.binding as Obj).forward = fwd;
      const h = actHash(canon(body));
      const add = (s: Obj, mode: SessionMode, intent?: Obj) => {
        const input = {
          body,
          item: 0,
          step: s,
          mode,
          ...(s.op === "isolate_enis" ? { isolation_group: ISO } : {}),
          ...(intent ? { intent } : {}),
        };
        const t = tagsFor({ instance: "prod", iam_region: "us-east-1" }, input);
        const p = sessionPolicyFor(input);
        if (!t.ok || !p.ok) throw new Error(`${action.id} ${String(s.op)} ${mode}`);
        out.push({
          actionId: action.id,
          op: String(s.op),
          mode,
          calls: callsOf(String(s.op), mode, s, h.slice(0, 12), action.hold.key),
          tags: Object.fromEntries(t.session.Tags.map((x) => [x.Key, x.Value])),
          session: p.policy as unknown as Policy,
        });
      };
      for (const s of fwd) {
        const op = String(s.op);
        if (op === "prepare_isolation_group") add(s, "prepare");
        else add(s, "act");
        if (
          action.target !== "ecs.task" &&
          op !== "prepare_isolation_group" &&
          STEP_OPS[op as keyof typeof STEP_OPS].api.every((a) => /^(ec2|autoscaling):/.test(a))
        ) {
          add(s, "dryrun");
        }
      }
      for (const op of path.inverse) {
        const f = fwd.find((x) => x.resource_arn === resourceOf(target, op)) as Obj;
        const intent = {
          kind: "intent",
          act_hash: h,
          call: {
            item: 0,
            op: f.op as string,
            resource_arn: f.resource_arn as string,
            recorded_prior: op === "restore_task_rules" ? TASK_NET : PRIOR,
          },
        };
        add(
          {
            i: 0,
            op,
            account: ACCT,
            region: regionOf(target, op),
            resource_arn: resourceOf(target, op),
            params: paramsOf(op),
          },
          "revert",
          intent,
        );
      }
    }
  }
  return out;
}

function requestFor(r: Run, c: Call, over: { tags?: Record<string, string>; source?: Record<string, string> } = {}) {
  const tags = over.tags ?? r.tags;
  const context: Record<string, ContextValue> = {
    ...Object.fromEntries(Object.entries(tags).map(([k, v]) => [`aws:PrincipalTag/${k}`, v])),
    ...(over.source ?? { "aws:SourceIp": EIP }),
    ...c.context,
  };
  return {
    principal: ACT_ROLE,
    sessionArn: `arn:aws:sts::${ACCT}:assumed-role/Wardensec-Defend-Act/wd`,
    action: c.action,
    resource: c.resource,
    resourceAccount: ACCT,
    context,
  };
}

function decide(r: Run, c: Call, over: { tags?: Record<string, string>; source?: Record<string, string> } = {}) {
  return evaluate({ identity: [...POLICIES, GUARD], boundary: BOUNDARY, session: [r.session] }, requestFor(r, c, over));
}

describe("the four fences, every step", () => {
  const all = runs();

  it("suspends an access entry only with no Kubernetes groups", () => {
    const r = all.find((r) => r.op === "suspend_access_entry" && r.mode === "act") as Run;
    const call = r.calls.find((c) => c.action === "eks:UpdateAccessEntry") as Call;
    const { "eks:kubernetesGroups": _groups, ...rest } = call.context;
    const allowed = (context: Record<string, ContextValue>) =>
      evaluate({ identity: [...POLICIES, GUARD], boundary: BOUNDARY }, requestFor(r, { ...call, context })).verdict;
    expect(allowed(rest)).toBe("allow");
    expect(allowed({ ...rest, "eks:kubernetesGroups": [] })).toBe("allow");
    expect(allowed({ ...rest, "eks:kubernetesGroups": ["operators"] })).not.toBe("allow");
    expect(allowed({ ...rest, "eks:username": "operator" })).not.toBe("allow");
  });

  it("admit every call a step makes, in every mode it runs in", () => {
    expect(all.length).toBeGreaterThan(30);
    for (const r of all) {
      for (const c of r.calls) {
        const d = decide(r, c);
        expect(
          d.verdict,
          `${r.actionId} ${r.op} ${r.mode} ${c.action} ${c.resource} ${d.deniedBy.join()} ${d.missingAllow.join()}`,
        ).toBe("allow");
      }
    }
  });

  // the Region is pinned by aws:RequestedRegion, so a call sent to another Region than the session's is refused.
  it("refuse every regional call sent to another Region than the session's wd-region", () => {
    let checked = 0;
    for (const r of all) {
      for (const c of r.calls) {
        if (!/^(ec2|eks|wafv2|autoscaling|elasticloadbalancing):/.test(c.action)) continue;
        const elsewhere = { ...c, context: { ...c.context, "aws:RequestedRegion": "ap-south-1" } };
        expect(decide(r, elsewhere).verdict, `${r.op} ${r.mode} ${c.action}`).not.toBe("allow");
        checked++;
      }
    }
    expect(checked).toBeGreaterThan(20);
  });

  it("does not mint a task rule change in dry run mode", () => {
    const run = all.find((r) => r.op === "isolate_task_rules");
    if (!run) throw new Error("Missing task action");
    for (const c of run.calls)
      expect(decide(run, c, { tags: { ...run.tags, "wd-mode": "dryrun" } }).verdict).not.toBe("allow");
  });
  it("requires the task tag on each rule in the role policy alone", () => {
    const writes = all.filter((r) => r.op.endsWith("task_rules"));
    expect(writes.map((r) => r.mode)).toEqual(["act", "revert"]);
    for (const r of writes) {
      const rules = r.calls.filter((c) => c.resource.includes(":security-group-rule/"));
      expect(rules).toHaveLength(2);
      for (const c of rules) {
        const tag = "aws:ResourceTag/wardensec:ecs-task";
        const request = requestFor(r, c);
        const verdict = () => evaluate({ identity: POLICIES }, request).verdict;
        expect(verdict()).toBe("allow");
        request.context[tag] = "b".repeat(32);
        expect(verdict()).not.toBe("allow");
        delete request.context[tag];
        expect(verdict()).not.toBe("allow");
      }
    }
  });
  it("confines both task writes to the opted-in group and exact rules, denying installation resources", () => {
    const writes = all.filter((r) => r.op.endsWith("task_rules"));
    expect(writes.map((r) => r.mode)).toEqual(["act", "revert"]);
    for (const r of writes)
      for (const c of r.calls) {
        expect(decide(r, c).verdict).toBe("allow");
        const invalid: Record<string, string>[] = [
          { "aws:ResourceTag/wardensec:install": "test" },
          { "aws:ResourceTag/wardensec:ecs-task": "other" },
        ];
        for (const extra of invalid)
          expect(decide(r, { ...c, context: { ...c.context, ...extra } }).verdict).not.toBe("allow");
        expect(decide(r, { ...c, resource: c.resource + "1" }).verdict).not.toBe("allow");
      }
  });
  it("confines TLS policy writes to the exact listener and policy, including on undo", () => {
    const writes = all.filter(({ op }) => op.endsWith("listener_policy"));
    expect(writes.map(({ mode }) => mode)).toEqual(["act", "revert"]);
    for (const run of writes) {
      const call = run.calls[0] as Call;
      const { context } = call;
      expect(decide(run, { ...call, resource: call.resource.replace("/web/", "/other/") }).verdict).not.toBe("allow");
      expect(
        decide(run, {
          ...call,
          context: { ...context, "elasticloadbalancing:SecurityPolicy": ["ELBSecurityPolicy-2016-08"] },
        }).verdict,
      ).not.toBe("allow");
      expect(
        decide(run, { ...call, context: { ...context, "elasticloadbalancing:SecurityPolicy": [] } }).verdict,
      ).not.toBe("allow");
      expect(
        decide(run, { ...call, context: { ...context, "aws:ResourceTag/wardensec:tls-policy": "managed" } }).verdict,
      ).not.toBe("allow");
    }
    const protectedWrites = runs(true).filter(({ op }) => op.endsWith("listener_policy"));
    expect(protectedWrites).toHaveLength(2);
    for (const run of protectedWrites) expect(decide(run, run.calls[0] as Call).verdict).toBe("explicit deny");
  });

  it("revert only what Defend holds: no boundary, key or access entry is loosened without its hold tag", () => {
    const loosening = [
      "restore_role_permissions_boundary",
      "restore_user_permissions_boundary",
      "reactivate_access_key",
      "restore_access_entry",
      "associate_access_policies",
    ];
    let checked = 0;
    for (const r of all.filter((x) => x.mode === "revert" && loosening.includes(x.op))) {
      for (const c of r.calls) {
        const untagged = Object.fromEntries(
          Object.entries(c.context).filter(([k]) => !k.startsWith("aws:ResourceTag/")),
        );
        expect(decide(r, { ...c, context: untagged }).verdict, `${r.op} untagged`).not.toBe("allow");
        checked++;
      }
    }
    expect(checked).toBe(loosening.length);
  });

  it.each(["act", "revert"])("allows only the signed bucket control through the S3 gateway in %s", (mode) => {
    const r = all.find((x) => x.actionId === "aws.s3.bucket.block_public" && x.mode === mode) as Run;
    const c = r.calls[0] as Call;
    const source = { "aws:SourceVpce": VARS.DefendS3Vpce };
    expect(decide(r, c, { source }).verdict).toBe("allow");
    const outside: Record<string, string>[] = [
      {},
      { "aws:SourceVpce": "vpce-00000000000000004" },
      { "aws:SourceIp": "198.51.100.9" },
    ];
    for (const other of outside) {
      expect(decide(r, c, { source: other }).verdict).toBe("explicit deny");
    }
    const identity = { identity: [...POLICIES, GUARD], boundary: BOUNDARY };
    const check = (call: Call) => evaluate(identity, requestFor(r, call, { source })).verdict;
    expect(check({ ...c, resource: c.resource + "-other" })).not.toBe("allow");
    expect(check({ ...c, context: { "s3:ResourceAccount": HUB } })).not.toBe("allow");
    for (const action of [
      "GetObject",
      "PutObject",
      "ListBucket",
      "PutBucketPolicy",
      "DeleteBucket",
      "DeleteObject",
      "DeleteBucketPolicy",
    ]) {
      expect(
        check({ ...c, action: "s3:" + action, resource: c.resource + (action.endsWith("Object") ? "/key" : "") }),
        action,
      ).not.toBe("allow");
    }
  });

  it("generates no revert-mode write that is not bound to a hold tag or to Warden's own object", () => {
    // Bound some other way, each for its reason.
    const otherwise: Record<string, string> = {
      QuarantineDetach: "detaches only Wardensec-Defend-DenyAll (iam:PolicyARN)",
      PerimeterDetach: "detaches only the perimeter (iam:PolicyARN)",
      QuarantineHold: "lifts only its own tag key",
      PerimeterHold: "lifts only its own tag key",
      FenceHold: "lifts only its own tag key",
      DeactivateHold: "lifts only its own tag key",
      UnshareHold: "lifts only its own tag key",
      IsolateHold: "lifts only its own tag key",
      SuspendHold: "lifts only its own tag key",
      FenceWriter: "keeps the live alias for pinned legacy removal after its tag is gone",
      FenceRecovery: "invokes only the removal alias, which checks the signed principal ID and marker",
      FenceRecoveryMarker: "marks only the target named by the session policy",
      FenceRecoveryUntag: "lifts only the fence hold and recovery marker",
      BlockPublic: "restores the named bucket setting in the session account",
      BlockSet: "writes only Warden's own block sets",
      // EC2 isolation restores the recorded groups and metadata on the one instance or interface the session names.
      Isolate: "carried: EC2 isolation's revert has no hold-tag binding yet",
      IsolateRevertGroups: "carried: EC2 isolation's revert has no hold-tag binding yet",
      Standby: "carried: EC2 isolation's revert has no hold-tag binding yet",
    };
    const reads = /^[a-z0-9]+:(Get|List|Describe|Lookup)/;
    for (const p of actPolicies()) {
      for (const s of p.Statement as Statement[]) {
        const modes = [
          (s.Condition?.StringEquals as Record<string, string | string[]> | undefined)?.["aws:PrincipalTag/wd-mode"] ??
            [],
        ].flat();
        if (s.Effect !== "Allow" || !modes.includes("revert")) continue;
        if ([s.Action ?? []].flat().every((a) => reads.test(a))) continue;
        const text = JSON.stringify(s.Condition);
        const tagged = /aws:ResourceTag\/wardensec/.test(text);
        expect(tagged || Object.hasOwn(otherwise, s.Sid ?? ""), s.Sid).toBe(true);
      }
    }
  });

  it("attach DenyAll and the perimeter only in act mode: a revert session may only take them off", () => {
    const attaches = all.flatMap((r) =>
      r.calls.filter((c) => /^iam:Attach(Role|User)Policy$/.test(c.action)).map((c) => ({ r, c })),
    );
    expect(new Set(attaches.map((a) => a.r.actionId))).toEqual(
      new Set(["aws.iam.role.quarantine", "aws.iam.user.quarantine", "aws.iam.role.perimeter"]),
    );
    const wide: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
    for (const { r, c } of attaches) {
      expect(r.mode, `${r.op}`).toBe("act");
      expect(decide(r, c).verdict, `${r.op} act`).toBe("allow");
      // A revert session, even with a session policy that allows everything, is refused the attach by the role.
      const revert = { ...r, tags: { ...r.tags, "wd-mode": "revert" }, session: wide };
      expect(decide(revert, c).verdict, `${r.op} revert`).not.toBe("allow");
    }
    // Every revert-mode statement that names an attach is gone: only detaches remain for revert.
    for (const p of actPolicies())
      for (const s of p.Statement as Statement[]) {
        const modes = [
          (s.Condition?.StringEquals as Record<string, string | string[]> | undefined)?.["aws:PrincipalTag/wd-mode"] ??
            [],
        ].flat();
        if (modes.includes("revert"))
          expect(
            [s.Action ?? []].flat().filter((a) => a.startsWith("iam:Attach")),
            s.Sid,
          ).toEqual([]);
      }
  });

  it("refuse an untagged session, a call from outside the enclave, and a session for another action", () => {
    for (const r of all) {
      for (const c of r.calls) {
        expect(decide(r, c, { tags: {} }).verdict, `${r.op} untagged`).not.toBe("allow");
        expect(decide(r, c, { source: { "aws:SourceIp": "198.51.100.9" } }).verdict, `${r.op} off-enclave`).not.toBe(
          "allow",
        );
        expect(decide(r, c, { source: { "aws:SourceVpce": VPCE } }).verdict, `${r.op} via the STS endpoint`).toBe(
          "allow",
        );
        const other = DEFEND_ACTION_IDS.find(
          (a) =>
            a !== r.actionId &&
            a.startsWith("aws.") &&
            a !== "aws.iam.user.quarantine" &&
            a !== "aws.iam.role.quarantine",
        ) as string;
        const wrong = r.actionId === "aws.iam.access_key.deactivate" ? "aws.s3.bucket.block_public" : other;
        expect(decide(r, c, { tags: { ...r.tags, "wd-action": wrong } }).verdict, `${r.op} as ${wrong}`).not.toBe(
          "allow",
        );
      }
    }
  });

  it("refuse every write in observe and confirm mode, and Auto Scaling's standby writes in dryrun mode", () => {
    for (const r of all) {
      for (const c of r.calls) {
        for (const mode of ["observe", "confirm"] as const) {
          expect(decide(r, c, { tags: { ...r.tags, "wd-mode": mode } }).verdict, `${r.op} in ${mode}`).not.toBe(
            "allow",
          );
        }
        if (/^autoscaling:/.test(c.action)) {
          expect(decide(r, c, { tags: { ...r.tags, "wd-mode": "dryrun" } }).verdict).not.toBe("allow");
        }
      }
    }
  });

  it("refuse a protected Warden role as a target, by name, whatever the session admits", () => {
    const prot = runs(true).filter((r) => r.actionId === "aws.iam.role.quarantine");
    expect(prot.length).toBeGreaterThan(3);
    for (const r of prot) for (const c of r.calls) expect(decide(r, c).verdict, `${r.op}`).toBe("explicit deny");
  });

  it("refuse destruction even when the session and the role policy are widened", () => {
    const wide: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
    const r = all[0] as Run;
    for (const action of [
      "iam:DeleteRole",
      "iam:CreateAccessKey",
      "iam:PutRolePolicy",
      "iam:PassRole",
      "iam:UpdateAssumeRolePolicy",
      "ec2:TerminateInstances",
      "ec2:StopInstances",
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:DeleteSecurityGroup",
      "s3:DeleteBucket",
      "s3:PutBucketPolicy",
      "s3:PutObject",
      "sts:AssumeRole",
      "autoscaling:SetDesiredCapacity",
      "autoscaling:DeleteAutoScalingGroup",
      "eks:DeleteCluster",
      "eks:CreateAccessEntry",
    ]) {
      const context = {
        ...Object.fromEntries(Object.entries(r.tags).map(([k, v]) => [`aws:PrincipalTag/${k}`, v])),
        "aws:SourceIp": EIP,
      };
      const d = evaluate(
        { identity: [wide, GUARD], session: [wide] },
        { principal: ACT_ROLE, action, resource: "*", resourceAccount: ACCT, context },
      );
      expect(d.verdict, action).toBe("explicit deny");
    }
  });
});

describe("the guard alone", () => {
  it("refuses an untagged session and a call from outside the enclave even under a policy that allows everything", () => {
    const wide: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
    const d = (context: Record<string, ContextValue>) =>
      evaluate(
        { identity: [wide, GUARD] },
        {
          principal: ACT_ROLE,
          action: "iam:GetRole",
          resource: `arn:aws:iam::${ACCT}:role/x`,
          resourceAccount: ACCT,
          context,
        },
      );
    const tags = { "aws:PrincipalTag/wd-action": "aws.iam.role.quarantine", "aws:PrincipalTag/wd-mode": "observe" };
    expect(d({ ...tags, "aws:SourceIp": EIP }).verdict).toBe("allow");
    expect(d({ "aws:SourceIp": EIP })).toMatchObject({
      verdict: "explicit deny",
      deniedBy: [expect.stringContaining("NoUntaggedSession")],
    });
    expect(d({ ...tags, "aws:SourceIp": "198.51.100.9" })).toMatchObject({
      verdict: "explicit deny",
      deniedBy: [expect.stringContaining("OnlyFromTheEnclave")],
    });
    expect(d({ ...tags, "aws:SourceVpce": VPCE }).verdict).toBe("allow");
  });
});

describe("the Kubernetes role", () => {
  it("describes only the one cluster its session names, from the enclave", () => {
    const p = render(k8sPolicy());
    const cluster = `arn:aws:eks:eu-west-1:${ACCT}:cluster/prod`;
    const tags = {
      "aws:PrincipalTag/wd-action": "k8s.pod.isolate",
      "aws:PrincipalTag/wd-mode": "act",
      "aws:PrincipalTag/wd-target": "prod",
      "aws:PrincipalTag/wd-region": "eu-west-1",
      "aws:RequestedRegion": "eu-west-1",
      "aws:SourceIp": EIP,
    };
    const d = (resource: string, ctx = tags, action = "eks:DescribeCluster") =>
      evaluate(
        { identity: [p] },
        {
          principal: `arn:aws:iam::${ACCT}:role/Wardensec-Defend-K8s`,
          action,
          resource,
          resourceAccount: ACCT,
          context: ctx,
        },
      ).verdict;
    const eni = (ctx: typeof tags) => d("*", ctx, "ec2:DescribeNetworkInterfaces");
    for (const id of ["k8s.pod.isolate", "k8s.node.cordon", "k8s.cronjob.suspend"]) {
      for (const mode of ["observe", "dryrun", "act", "revert"]) {
        expect(eni({ ...tags, "aws:PrincipalTag/wd-action": id, "aws:PrincipalTag/wd-mode": mode })).toBe("allow");
      }
    }
    for (const [key, wrong] of Object.entries({
      "aws:SourceIp": "198.51.100.9",
      "aws:RequestedRegion": "us-east-1",
      "aws:PrincipalTag/wd-action": "aws.iam.role.quarantine",
      "aws:PrincipalTag/wd-mode": "prepare",
      "aws:PrincipalTag/wd-region": "us-east-1",
    }))
      expect(eni({ ...tags, [key]: wrong }), key).not.toBe("allow");
    expect(d(cluster)).toBe("allow");
    expect(d(cluster.replace("prod", "other"))).not.toBe("allow");
    expect(d(cluster, { ...tags, "aws:SourceIp": "198.51.100.9" })).not.toBe("allow");
    expect(d(cluster, tags, "eks:UpdateAccessEntry")).not.toBe("allow");
    expect(d(cluster, { ...tags, "aws:RequestedRegion": "us-east-1" })).not.toBe("allow");
    expect(d(cluster, { ...tags, "aws:PrincipalTag/wd-action": "aws.iam.role.quarantine" })).not.toBe("allow");
  });
});
