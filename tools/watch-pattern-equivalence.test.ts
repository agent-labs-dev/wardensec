import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { type CfnObject, type CfnValue, type NormaliseMap, normalise, parseTemplate } from "./cfn.js";
import { type EventPattern, matchesEvent } from "./event-match.js";
import { ROOT } from "./policy-docs.js";

// The two watcher patterns cut under EventBridge's 2,048-character limit match exactly the events the patterns they
// replace matched: each pair is evaluated over one event set that crosses every source, call, request parameter and
// caller the patterns tell apart, plus ones neither names.

// The patterns as they stood before the cut, verbatim.
const BEFORE = `
Resources:
  InstallWatcherRule:
    Properties:
      EventPattern:
        {"detail-type":["AWS API Call via CloudTrail"],"$or":[
          {"source":["aws.eks"],"detail":{"eventName":["UpdateClusterConfig"],"requestParameters":{"name":[!Ref ClusterName]},"userIdentity":{"type":[{"anything-but":"AssumedRole"}]}}},
          {"source":["aws.eks"],"detail":{"eventName":["UpdateClusterConfig"],"requestParameters":{"name":[!Ref ClusterName]},"userIdentity":{"sessionContext":{"sessionIssuer":{"arn":[{"anything-but": !Ref DeployRoleArn}]}}}}},
          {"source":["aws.eks"],"detail":{"eventName":["CreateAccessEntry","UpdateAccessEntry","DeleteAccessEntry","AssociateAccessPolicy","DisassociateAccessPolicy"],"requestParameters":{"clusterName":[!Ref ClusterName]},
            "userIdentity":{"type":[{"anything-but":"AssumedRole"}]}}},
          {"source":["aws.eks"],"detail":{"eventName":["CreateAccessEntry","UpdateAccessEntry","DeleteAccessEntry","AssociateAccessPolicy","DisassociateAccessPolicy"],"requestParameters":{"clusterName":[!Ref ClusterName]},
            "userIdentity":{"sessionContext":{"sessionIssuer":{"arn":[{"anything-but": !Ref DeployRoleArn}]}}}}},
          !If [AuditLogs, {"source":["aws.logs"],"detail":{"eventName":["PutMetricFilter","DeleteMetricFilter","PutSubscriptionFilter","DeleteSubscriptionFilter","PutRetentionPolicy","DeleteLogGroup"],
            "requestParameters":{"logGroupName":[!Ref ClusterAuditLogGroup]},"userIdentity":{"type":[{"anything-but":"AssumedRole"}]}}}, !Ref "AWS::NoValue"],
          !If [AuditLogs, {"source":["aws.logs"],"detail":{"eventName":["PutMetricFilter","DeleteMetricFilter","PutSubscriptionFilter","DeleteSubscriptionFilter","PutRetentionPolicy","DeleteLogGroup"],
            "requestParameters":{"logGroupName":[!Ref ClusterAuditLogGroup]},"userIdentity":{"sessionContext":{"sessionIssuer":{"arn":[{"anything-but": !Ref DeployRoleArn}]}}}}}, !Ref "AWS::NoValue"],
          {"source":["aws.lambda"],"detail":{"eventName":[{"prefix":"Create"},{"prefix":"Update"},{"prefix":"Delete"},{"prefix":"Put"},{"prefix":"Add"},{"prefix":"Remove"},{"prefix":"Publish"},{"prefix":"Tag"},{"prefix":"Untag"}],
            "requestParameters":{"functionName":[{"prefix":"wardensec-gate"},{"wildcard":"*:function:wardensec-gate*"}]},"userIdentity":{"type":[{"anything-but":"AssumedRole"}]}}},
          {"source":["aws.lambda"],"detail":{"eventName":[{"prefix":"Create"},{"prefix":"Update"},{"prefix":"Delete"},{"prefix":"Put"},{"prefix":"Add"},{"prefix":"Remove"},{"prefix":"Publish"},{"prefix":"Tag"},{"prefix":"Untag"}],
            "requestParameters":{"functionName":[{"prefix":"wardensec-gate"},{"wildcard":"*:function:wardensec-gate*"}]},"userIdentity":{"sessionContext":{"sessionIssuer":{"arn":[{"anything-but": !Ref DeployRoleArn}]}}}}}]}
  IamRoleWatcherRule:
    Properties:
      EventPattern:
        {"source":["aws.iam"],"detail-type":["AWS API Call via CloudTrail"],"detail":{"$or":[
          {"eventName":["AttachRolePolicy","DetachRolePolicy","PutRolePolicy","DeleteRolePolicy","UpdateAssumeRolePolicy","PutRolePermissionsBoundary","DeleteRolePermissionsBoundary","UpdateRole","DeleteRole","TagRole","UntagRole"],
           "requestParameters":{"roleName":["Wardensec-Hub-ReadOnly", !Ref SpokeRoleName,"Wardensec-Authority-Notary","Wardensec-Console","Wardensec-Installer","AWSCloudFormationStackSetAdministrationRole"]}},
          {"eventName":["PutRolePolicy","DeleteRolePolicy","UpdateAssumeRolePolicy","PutRolePermissionsBoundary","DeleteRolePermissionsBoundary","UpdateRole","DeleteRole"],
           "requestParameters":{"roleName":["Wardensec-Deploy"]}},
          {"eventName":["AttachRolePolicy","DetachRolePolicy","TagRole","UntagRole"],"requestParameters":{"roleName":["Wardensec-Deploy"]},
           "userIdentity":{"type":[{"anything-but":"AssumedRole"},{"exists":false}]}},
          {"eventName":["AttachRolePolicy","DetachRolePolicy","TagRole","UntagRole"],"requestParameters":{"roleName":["Wardensec-Deploy"]},
           "userIdentity":{"sessionContext":{"sessionIssuer":{"arn":[{"anything-but":[!Sub "arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/Wardensec-Gate", !Sub "arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/Wardensec-Gate-Retire"]},{"exists":false}]}}}},
          {"eventName":["AttachRolePolicy","DetachRolePolicy"],"requestParameters":{"roleName":["Wardensec-Deploy"],
           "policyArn":[{"anything-but":[!Sub "arn:\${AWS::Partition}:iam::\${AWS::AccountId}:policy/Wardensec-Deploy-1", !Sub "arn:\${AWS::Partition}:iam::\${AWS::AccountId}:policy/Wardensec-Deploy-2", !Sub "arn:\${AWS::Partition}:iam::\${AWS::AccountId}:policy/Wardensec-Deploy-3", !Sub "arn:\${AWS::Partition}:iam::\${AWS::AccountId}:policy/Wardensec-Deploy-4", !Sub "arn:\${AWS::Partition}:iam::\${AWS::AccountId}:policy/Wardensec-Deploy-5", !Sub "arn:\${AWS::Partition}:iam::\${AWS::AccountId}:policy/Wardensec-Deploy-6"]},{"exists":false}]}},
          {"eventName":["TagRole"],"requestParameters":{"roleName":["Wardensec-Deploy"],"tags":{"key":[{"anything-but":{"prefix":"wardensec:window:"}},{"exists":false}]}}},
          {"eventName":["UntagRole"],"requestParameters":{"roleName":["Wardensec-Deploy"],"tagKeys":[{"anything-but":{"prefix":"wardensec:window:"}},{"exists":false}]}}]}}
`;

type Obj = Record<string, unknown>;
const P = "aws";
const ACCOUNT = "111111111111";
const CLUSTER = "prod-1";
const AUDIT = `/aws/eks/${CLUSTER}/cluster`;
const role = (name: string) => `arn:${P}:iam::${ACCOUNT}:role/${name}`;
const DEPLOY = role("Wardensec-Deploy");
const SPOKE = "Wardensec-Spoke-ReadOnly";

const before = parseTemplate(BEFORE) as CfnObject;
const now = (file: string) => parseTemplate(readFileSync(resolve(ROOT, "infra/cloudformation", file), "utf8"));

function pattern(t: CfnObject, id: string, auditLogs: boolean): EventPattern {
  const map: NormaliseMap = {
    pseudo: { "AWS::Partition": P, "AWS::AccountId": ACCOUNT, "AWS::Region": "eu-central-1" },
    refs: {
      ClusterName: CLUSTER,
      ClusterAuditLogGroup: AUDIT,
      DeployRoleArn: DEPLOY,
      DeployRoleSuffix: "",
      SpokeRoleName: SPOKE,
    },
    getAtts: {},
    conditions: { AuditLogs: auditLogs },
  };
  const r = (t.Resources as Record<string, CfnObject>)[id] as CfnObject;
  return normalise((r.Properties as CfnObject).EventPattern as CfnValue, map) as EventPattern;
}

/** Every combination of the given choices, each an object merged left to right. */
function cross(...axes: readonly (readonly Obj[])[]): Obj[] {
  return axes.reduce<Obj[]>((acc, axis) => acc.flatMap((a) => axis.map((b) => ({ ...a, ...b }))), [{}]);
}

const CALLERS: readonly (Obj | undefined)[] = [
  undefined,
  { type: "IAMUser", arn: `arn:${P}:iam::${ACCOUNT}:user/alex` },
  { type: "Root", arn: `arn:${P}:iam::${ACCOUNT}:root` },
  { type: "AWSService", invokedBy: "cloudformation.amazonaws.com" },
  { type: "AssumedRole" },
  ...[
    "Wardensec-Deploy",
    "Wardensec-Gate",
    "Wardensec-Gate-Retire",
    "Admin",
    "Wardensec-Installer",
    "Wardensec-BootstrapDeployment",
    "Wardensec-Applier",
  ].map((n) => ({
    type: "AssumedRole",
    arn: `arn:${P}:sts::${ACCOUNT}:assumed-role/${n}/s`,
    sessionContext: { sessionIssuer: { type: "Role", arn: role(n) } },
  })),
  // CloudFormation acting as the deploy role for a stack, and the same role's session invoked by anything else.
  ...["cloudformation.amazonaws.com", "lambda.amazonaws.com"].map((invokedBy) => ({
    type: "AssumedRole",
    arn: `arn:${P}:sts::${ACCOUNT}:assumed-role/Wardensec-Deploy/s`,
    sessionContext: { sessionIssuer: { type: "Role", arn: DEPLOY } },
    invokedBy,
  })),
  { type: "FederatedUser", sessionContext: { sessionIssuer: { arn: DEPLOY } } },
];

function events(sources: readonly string[], names: readonly string[], params: readonly Obj[]): Obj[] {
  const out: Obj[] = [];
  for (const dt of ["AWS API Call via CloudTrail", "AWS Service Event via CloudTrail"])
    for (const source of sources)
      for (const eventName of names)
        for (const requestParameters of params)
          for (const who of CALLERS)
            out.push({
              source,
              "detail-type": dt,
              detail: { eventName, requestParameters, ...(who === undefined ? {} : { userIdentity: who }) },
            });
  return out;
}

function compare(a: EventPattern, b: EventPattern, set: readonly Obj[]): { differ: number; matched: number } {
  let differ = 0;
  let matched = 0;
  for (const e of set) {
    const x = matchesEvent(a, e);
    if (x !== matchesEvent(b, e)) differ++;
    if (x) matched++;
  }
  return { differ, matched };
}

describe("the watcher patterns cut under the event pattern limit", () => {
  it("wardensec-watch-install matches exactly what it matched, with and without the audit log group", () => {
    const set = events(
      ["aws.eks", "aws.logs", "aws.lambda", "aws.iam"],
      [
        "UpdateClusterConfig",
        "CreateAccessEntry",
        "UpdateAccessEntry",
        "DeleteAccessEntry",
        "AssociateAccessPolicy",
        "DisassociateAccessPolicy",
        "DescribeCluster",
        "PutMetricFilter",
        "DeleteMetricFilter",
        "PutSubscriptionFilter",
        "DeleteSubscriptionFilter",
        "PutRetentionPolicy",
        "DeleteLogGroup",
        "CreateLogStream",
        "CreateFunction20150331",
        "UpdateFunctionCode20150331v2",
        "DeleteFunction20150331",
        "PutFunctionConcurrency20171031",
        "AddPermission20150331v2",
        "RemovePermission20150331v2",
        "PublishVersion20150331",
        "TagResource20170331",
        "UntagResource20170331",
        "Invoke",
        "GetFunction20150331v2",
      ],
      [
        {},
        { name: CLUSTER },
        { name: "other" },
        { clusterName: CLUSTER },
        { clusterName: "other" },
        { logGroupName: AUDIT },
        { logGroupName: "/aws/eks/other/cluster" },
        { functionName: "wardensec-gate" },
        { functionName: "wardensec-gate-retire" },
        { functionName: `arn:${P}:lambda:eu-central-1:${ACCOUNT}:function:wardensec-gate` },
        { functionName: "payments" },
      ],
    );
    for (const audit of [true, false]) {
      const r = compare(
        pattern(before, "InstallWatcherRule", audit),
        pattern(now("wardensec-hub.yaml"), "InstallWatcherRule", audit),
        set,
      );
      expect(r.differ, `AuditLogs ${audit}`).toBe(0);
      expect(r.matched).toBeGreaterThan(100);
    }
  });

  // CloudFormation's own writes as the deploy role (the deploy role's session invoked by CloudFormation),
  // and the bootstrap deployment's and applier's window calls on the deploy role, are silent. Every other event, the
  // installer's included, matches exactly as the cut pattern did.
  it("wardensec-watch-iam-roles matches exactly what it matched, but for the approved install's own calls", () => {
    const policy = (n: string) => `arn:${P}:iam::${ACCOUNT}:policy/${n}`;
    const set = events(
      ["aws.iam", "aws.sts"],
      [
        "AttachRolePolicy",
        "DetachRolePolicy",
        "PutRolePolicy",
        "DeleteRolePolicy",
        "UpdateAssumeRolePolicy",
        "PutRolePermissionsBoundary",
        "DeleteRolePermissionsBoundary",
        "UpdateRole",
        "DeleteRole",
        "TagRole",
        "UntagRole",
        "CreateRole",
        "GetRole",
      ],
      cross(
        [
          { roleName: "Wardensec-Deploy" },
          { roleName: "Wardensec-Hub-ReadOnly" },
          { roleName: SPOKE },
          { roleName: "AWSCloudFormationStackSetAdministrationRole" },
          { roleName: "Other" },
          {},
        ],
        [{}, { policyArn: policy("Wardensec-Deploy-3") }, { policyArn: policy("Wardensec-Deploy-7") }],
        [
          {},
          { tags: [{ key: "wardensec:window:until", value: "x" }] },
          { tags: [{ key: "owner", value: "x" }] },
          { tagKeys: ["wardensec:window:until"] },
          { tagKeys: ["owner"] },
        ],
      ),
    );
    const r = compare(
      pattern(before, "IamRoleWatcherRule", true),
      {
        $or: [
          pattern(now("wardensec-hub-global.yaml"), "IamRoleWatcherRule", true),
          pattern(now("wardensec-hub-global.yaml"), "DeployAttachmentsWatcherRule", true),
        ],
      },
      set,
    );
    expect(r.matched).toBeGreaterThan(100);
    const oldPattern = pattern(before, "IamRoleWatcherRule", true);
    const newPattern: EventPattern = {
      $or: [
        pattern(now("wardensec-hub-global.yaml"), "IamRoleWatcherRule", true),
        pattern(now("wardensec-hub-global.yaml"), "DeployAttachmentsWatcherRule", true),
      ],
    };
    const issuer = (e: Obj) =>
      (e.detail as Obj).userIdentity as
        | { type?: string; invokedBy?: string; sessionContext?: { sessionIssuer?: { arn?: string } } }
        | undefined;

    const changed = set.filter((e) => matchesEvent(oldPattern, e) !== matchesEvent(newPattern, e));
    expect(changed.length).toBe(r.differ);
    expect(changed.length).toBeGreaterThan(0);
    for (const e of changed) {
      const who = issuer(e);
      const detail = e.detail as { eventName: string; requestParameters: Obj };
      const at = `${detail.eventName} ${JSON.stringify(detail.requestParameters)} ${JSON.stringify(who)}`;
      // only ever a page that stopped, never a new one
      expect(matchesEvent(oldPattern, e), at).toBe(true);
      expect(who?.type, at).toBe("AssumedRole");
      const by = who?.sessionContext?.sessionIssuer?.arn;
      if (detail.requestParameters.roleName === "Wardensec-Deploy") {
        // the setup session's window calls: attaching or detaching a deploy policy, writing or removing a window tag
        expect([role("Wardensec-BootstrapDeployment"), role("Wardensec-Applier")], at).toContain(by);
        expect(["AttachRolePolicy", "DetachRolePolicy", "TagRole", "UntagRole"], at).toContain(detail.eventName);
      } else {
        expect(by, at).toBe(DEPLOY);
        expect(who?.invokedBy, at).toBe("cloudformation.amazonaws.com");
      }
    }
  });
});
