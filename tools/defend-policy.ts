import {
  ECS_GROUP_TAG,
  ECS_NETWORK_READS,
  LISTENER_DESCRIBE,
  LISTENER_POLICIES,
  UNMANAGED_LISTENER_TAG,
} from "../src/verifier/actions/table.js";
// The Defend act and Kubernetes roles' generated IAM documents: the act role's permission policy
// `Wardensec-Defend-Actions` (split into documents under 6,144 characters), its guard `Wardensec-Defend-Guard-Act`,
// its boundary `Wardensec-Defend-Boundary-Act` (exactly the sorted union of what the permission policy allows), the
// trust both roles share, and the Kubernetes role's reads.

import { CREATION_HISTORY_REGION } from "../src/awslite/svc/cloudtrail-lookup.js";
import {
  FENCE_POLICY_PATH,
  FENCE_READY_ALIAS,
  FENCE_RECOVERY_ALIAS,
  FENCE_RECOVERY_TAG,
  FENCE_TAG,
  FENCE_WRITER_ALIAS,
  FENCE_WRITER_FUNCTION,
} from "../src/verifier/actions/fence.js";
import { PERIMETER_POLICY_NAME, PERIMETER_TAG } from "../src/verifier/actions/perimeter.js";
import { DEFEND_ACTIONS } from "../src/verifier/actions/table.js";
import { CREATION_HISTORY_SESSION } from "../src/verifier/modes.js";
import { SESSION_MODES, type SessionMode } from "../src/verifier/parse.js";
import { MAX_EKS_POLICIES, MAX_GROUPS, MODE_LETTER, TAG_KEYS } from "../src/verifier/tags.js";
import type { Policy, Statement } from "./defend-iam.js";

/** The template values the documents name: everything else is an escaped policy variable. */
export const SUB_VARS = Object.freeze([
  "AWS::Partition",
  "AWS::AccountId",
  "HubAccountId",
  "HubRegion",
  "InstanceName",
  "DefendEip",
  "DefendStsVpce",
  "DefendS3Vpce",
]);
/** A managed policy's size limit (characters, whitespace excluded), and a role trust policy's default limit. */
export const MAX_MANAGED_CHARS = 6144;
export const MAX_TRUST_CHARS = 2048;

type Cond = Record<string, Record<string, string | string[]>>;
type Doc = { Version: "2012-10-17"; Statement: Statement[] };

const P = "${AWS::Partition}";
const A = "${AWS::AccountId}";
const tag = (k: string): string => `\${!aws:PrincipalTag/${k}}`;
const iam = (kind: "role" | "user", name: string): string => `arn:${P}:iam::${A}:${kind}/${name}`;
// IAM takes a policy variable only in an ARN's resource part (else "failed legacy parsing"), so every regional ARN
// has * for its Region and the statement pins the session's Region in its condition instead (`region`).
const ec2 = (res: string): string => `arn:${P}:ec2:*:${A}:${res}`;
const eks = (res: string): string => `arn:${P}:eks:*:${A}:${res}`;
const doc = (Statement: Statement[]): Doc => ({ Version: "2012-10-17", Statement });

function idsFor(...targets: string[]): string[] {
  return DEFEND_ACTIONS.filter((a) => targets.includes(a.target)).map((a) => a.id);
}
// The quarantines and the time fences share their targets' types; each gets only its own verbs.
const FENCE = ["aws.iam.role.fence", "aws.iam.user.fence"].filter((id) => DEFEND_ACTIONS.some((a) => a.id === id));
const PERIM = ["aws.iam.role.perimeter"].filter((id) => DEFEND_ACTIONS.some((a) => a.id === id));
const TASK = idsFor("ecs.task");
const LISTENER = idsFor("elbv2.listener");
const WAF = idsFor("wafv2.ipset");
const IAM_Q = idsFor("iam.role", "iam.user").filter((id) => !FENCE.includes(id) && !PERIM.includes(id));
const KEY = idsFor("iam.access_key");
const IAM_ALL = [...IAM_Q, ...KEY, ...FENCE, ...PERIM];
const ISO = idsFor("ec2.instance");
const SHARE = idsFor("ec2.snapshot", "ec2.image");
const S3 = idsFor("s3.bucket");
const EKS = idsFor("eks.access_entry");
const K8S = DEFEND_ACTIONS.filter((a) => a.cloud === "k8s").map((a) => a.id);
const AWS_IDS = DEFEND_ACTIONS.filter((a) => a.cloud === "aws").map((a) => a.id);
const DENY_ALL = `arn:${P}:iam::${A}:policy/wardensec/Wardensec-Defend-DenyAll`;
const DENY_ALL_BOUNDARY = `arn:${P}:iam::${A}:policy/wardensec/Wardensec-Defend-DenyAllBoundary`;
const PERIMETER = `arn:${P}:iam::${A}:policy/wardensec/${PERIMETER_POLICY_NAME}`;
const READ: SessionMode[] = ["observe", "act", "revert"];
const WRITE: SessionMode[] = ["act", "revert"];
// The Region the call is sent to equals the session's wd-region. Written tag = ${aws:RequestedRegion}: IAM takes any
// single-valued key as a variable, and Access Analyzer reads a variable under aws:RequestedRegion as a bad Region.
const region = { "aws:PrincipalTag/wd-region": "${!aws:RequestedRegion}" };

/** One Allow, gated on the session's action and mode, with any further conditions merged in. */
function allow(
  Sid: string,
  Action: string[],
  Resource: string | string[],
  ids: string[],
  modes: SessionMode[],
  extra: Cond = {},
): Statement {
  const { StringEquals = {}, ...rest } = extra;
  return {
    Sid,
    Effect: "Allow",
    Action,
    Resource,
    Condition: {
      StringEquals: { "aws:PrincipalTag/wd-action": ids, "aws:PrincipalTag/wd-mode": modes, ...StringEquals },
      ...rest,
    },
  } as Statement;
}
const onlyTagKey = (k: string): Cond => ({
  "ForAllValues:StringEquals": { "aws:TagKeys": [k] },
  Null: { "aws:TagKeys": "false" },
});

const READ_IAM = [
  "iam:GetRole",
  "iam:GetUser",
  "iam:ListAttachedRolePolicies",
  "iam:ListAttachedUserPolicies",
  "iam:ListAccessKeys",
  "iam:GetAccessKeyLastUsed",
  "iam:ListInstanceProfilesForRole",
  "iam:ListRoleTags",
  "iam:ListUserTags",
  "iam:GetLoginProfile",
];
const READ_EC2 = [
  "ec2:DescribeInstances",
  "ec2:DescribeNetworkInterfaces",
  "ec2:DescribeSecurityGroups",
  "ec2:DescribeSecurityGroupRules",
  "ec2:DescribeAddresses",
  "ec2:DescribeNatGateways",
  "autoscaling:DescribeAutoScalingInstances",
  "autoscaling:DescribeAutoScalingGroups",
];
const READ_EKS = [
  "eks:DescribeCluster",
  "eks:ListAccessEntries",
  "eks:DescribeAccessEntry",
  "eks:ListAssociatedAccessPolicies",
  "eks:DescribeNodegroup",
  "eks:DescribeAddon",
];
const READ_S3 = ["s3:GetBucketPublicAccessBlock", "s3:GetBucketPolicyStatus"];
const READ_POLICY = ["iam:GetPolicy", "iam:GetPolicyVersion"];
const CONFIRM = ["cloudtrail:LookupEvents"];
/** the block set's reads: the set itself, and which web ACLs reference it (observe). */
const READ_WAF_SET = ["wafv2:GetIPSet"];
const READ_WAF_ACLS = ["wafv2:ListWebACLs", "wafv2:GetWebACL"];
/** who a snapshot or an image is shared with. EC2 cannot scope these reads to a resource. */
const READ_SHARE = [
  "ec2:DescribeSnapshotAttribute",
  "ec2:DescribeSnapshots",
  "ec2:DescribeImageAttribute",
  "ec2:DescribeImages",
  "ec2:DescribeTags",
];
/** Read the account-local policy document and its attachments. */
const READ_FENCE = ["iam:ListAttachedRolePolicies", "iam:ListAttachedUserPolicies"];
const FENCE_ARN = `arn:${P}:iam::${A}:policy/${FENCE_POLICY_PATH}-\${InstanceName}`;
const FENCE_READ_DOCUMENT = ["iam:GetPolicy", "iam:GetPolicyVersion"];

/** Every statement of the act role's permission policy, in the order of table. */
function actStatements(): Statement[] {
  const principal = [iam("role", tag("wd-target")), iam("user", tag("wd-target"))];
  const user = iam("user", tag("wd-target"));
  const iso = "wardensec:isolation";
  const sgs = Array.from({ length: MAX_GROUPS }, (_, i) => ec2(`security-group/${tag(`wd-sg-${i + 1}`)}`));
  const eksp = Array.from({ length: MAX_EKS_POLICIES }, (_, i) => tag(`wd-eksp-${i + 1}`));
  const entry = eks(`access-entry/${tag("wd-cluster")}/*`);
  const own = { StringEquals: { "s3:ResourceAccount": A } };
  const shares = ["snapshot", "image"].map((k) => `arn:${P}:ec2:*::${k}/${tag("wd-target")}`);
  const blockSets = ["v4", "v6"].map((v) => `arn:${P}:wafv2:*:${A}:*/ipset/wardensec-block-${v}/${tag("wd-target")}`);
  return [
    allow("ReadTarget", READ_IAM, principal, IAM_ALL, READ),
    allow("ReadPolicyDocs", READ_POLICY, [DENY_ALL, DENY_ALL_BOUNDARY], IAM_Q, READ),
    // the perimeter act reads its one fixed policy's live document before it attaches it.
    allow("ReadPerimeter", READ_POLICY, PERIMETER, PERIM, READ),
    allow("ReadEc2", READ_EC2, "*", ISO, ["observe", "prepare", "dryrun", "act", "revert"], { StringEquals: region }),
    allow("ReadEks", READ_EKS, eks("*"), [...IAM_Q, ...ISO, ...EKS], READ, { StringEquals: region }),
    allow("ReadS3", READ_S3, `arn:${P}:s3:::${tag("wd-target")}`, S3, READ, own),
    allow("Confirm", CONFIRM, "*", AWS_IDS, ["observe", "confirm"]),
    allow("CreationHistory", CONFIRM, "*", [CREATION_HISTORY_SESSION.id], [CREATION_HISTORY_SESSION.mode], {
      StringEquals: { "aws:RequestedRegion": CREATION_HISTORY_REGION },
    }),
    // Only an act attaches DenyAll; a revert may only take it off.
    allow("QuarantineAttach", ["iam:AttachRolePolicy", "iam:AttachUserPolicy"], principal, IAM_Q, ["act"], {
      ArnEquals: { "iam:PolicyARN": DENY_ALL },
    }),
    allow("QuarantineDetach", ["iam:DetachRolePolicy", "iam:DetachUserPolicy"], principal, IAM_Q, WRITE, {
      ArnEquals: { "iam:PolicyARN": DENY_ALL },
    }),
    allow(
      "QuarantineBoundary",
      ["iam:PutRolePermissionsBoundary", "iam:PutUserPermissionsBoundary"],
      principal,
      IAM_Q,
      ["act"],
      { ArnEquals: { "iam:PermissionsBoundary": DENY_ALL_BOUNDARY } },
    ),
    // The revert restores the recorded boundary; the literal session policy names it. Only on a principal Defend
    // holds: the boundary form's hold tag is set before its boundary and lifted after it is restored.
    allow(
      "QuarantineBoundaryRevert",
      [
        "iam:PutRolePermissionsBoundary",
        "iam:PutUserPermissionsBoundary",
        "iam:DeleteRolePermissionsBoundary",
        "iam:DeleteUserPermissionsBoundary",
      ],
      principal,
      IAM_Q,
      ["revert"],
      { Null: { "aws:ResourceTag/wardensec-held": "false" } },
    ),
    allow(
      "QuarantineHold",
      ["iam:TagRole", "iam:UntagRole", "iam:TagUser", "iam:UntagUser"],
      principal,
      IAM_Q,
      WRITE,
      onlyTagKey("wardensec-held"),
    ),
    // TagUser runs first. A user protected after that write can still have its key restored and the tag removed.
    allow("HeldKeyStatus", ["iam:UpdateAccessKey"], user, KEY, WRITE, {
      Null: { "aws:ResourceTag/wardensec-key-held": "false" },
    }),
    // The block sets: read and write only Warden's two sets, by the id the session names; observe also reads which
    // web ACLs reference them. Warden never edits a web ACL.
    allow("BlockSetRead", READ_WAF_SET, blockSets, WAF, READ, { StringEquals: region }),
    allow("BlockSetAcls", READ_WAF_ACLS, "*", WAF, ["observe"], { StringEquals: region }),
    allow("BlockSet", ["wafv2:UpdateIPSet"], blockSets, WAF, WRITE, { StringEquals: region }),
    // The unshares: the hold tag on the one snapshot or image, then its share list changed only while it carries this
    // act's tag.
    allow("ShareRead", READ_SHARE, "*", SHARE, ["observe", "dryrun", "act", "revert"], { StringEquals: region }),
    allow("UnshareHold", ["ec2:CreateTags", "ec2:DeleteTags"], shares, SHARE, ["dryrun", "act", "revert"], {
      StringEquals: region,
      ...onlyTagKey("wardensec-unshared"),
    }),
    allow(
      "Unshare",
      ["ec2:ModifySnapshotAttribute", "ec2:ModifyImageAttribute"],
      shares,
      SHARE,
      ["dryrun", "act", "revert"],
      // The literal session policy pins the tag to this act's value; here, the tag must be there.
      { StringEquals: region, Null: { "aws:ResourceTag/wardensec-unshared": "false" } },
    ),
    // The perimeter: attach (act only) and detach only the fixed perimeter, by its ARN.
    allow("PerimeterAttach", ["iam:AttachRolePolicy"], iam("role", tag("wd-target")), PERIM, ["act"], {
      ArnEquals: { "iam:PolicyARN": PERIMETER },
    }),
    allow("PerimeterDetach", ["iam:DetachRolePolicy"], iam("role", tag("wd-target")), PERIM, WRITE, {
      ArnEquals: { "iam:PolicyARN": PERIMETER },
    }),
    allow(
      "PerimeterHold",
      ["iam:TagRole", "iam:UntagRole"],
      iam("role", tag("wd-target")),
      PERIM,
      WRITE,
      onlyTagKey(PERIMETER_TAG),
    ),
    // The time fence: the act role tags and invokes the account's fence writer, to attach the fixed deny policy.
    allow("FenceRead", READ_FENCE, principal, FENCE, READ),
    allow("FenceReadDocument", FENCE_READ_DOCUMENT, FENCE_ARN, FENCE, READ),
    allow(
      "FenceHold",
      ["iam:TagRole", "iam:UntagRole", "iam:TagUser", "iam:UntagUser"],
      principal,
      FENCE,
      WRITE,
      onlyTagKey(FENCE_TAG),
    ),
    allow(
      "FenceWriter",
      ["lambda:InvokeFunction"],
      // The writer lives in the hub's region, where the release that pins its code is published (member-defend.yaml).
      `arn:${P}:lambda:\${HubRegion}:${A}:function:${FENCE_WRITER_FUNCTION}:${FENCE_WRITER_ALIAS}`,
      FENCE,
      WRITE,
    ),
    allow(
      "FenceRecoveryMarker",
      ["iam:TagRole", "iam:TagUser"],
      principal,
      FENCE,
      ["revert"],
      onlyTagKey(FENCE_RECOVERY_TAG),
    ),
    allow("FenceRecoveryUntag", ["iam:UntagRole", "iam:UntagUser"], principal, FENCE, ["revert"], {
      "ForAllValues:StringEquals": { "aws:TagKeys": [FENCE_TAG, FENCE_RECOVERY_TAG] },
      Null: { "aws:TagKeys": "false" },
    }),
    allow(
      "FenceReady",
      ["lambda:InvokeFunction"],
      `arn:${P}:lambda:\${HubRegion}:${A}:function:${FENCE_WRITER_FUNCTION}:${FENCE_READY_ALIAS}`,
      FENCE,
      ["act"],
    ),
    allow(
      "FenceRecovery",
      ["lambda:InvokeFunction"],
      `arn:${P}:lambda:\${HubRegion}:${A}:function:${FENCE_WRITER_FUNCTION}:${FENCE_RECOVERY_ALIAS}`,
      FENCE,
      ["revert"],
    ),
    allow("DeactivateHold", ["iam:TagUser", "iam:UntagUser"], user, KEY, WRITE, onlyTagKey("wardensec-key-held")),
    allow("IsolationPrepareVpc", ["ec2:CreateSecurityGroup"], ec2(`vpc/${tag("wd-vpc")}`), ISO, ["prepare"], {
      StringEquals: region,
    }),
    allow("IsolationPrepareGroup", ["ec2:CreateSecurityGroup"], ec2("security-group/*"), ISO, ["prepare"], {
      StringEquals: { ...region, [`aws:RequestTag/${iso}`]: tag("wd-vpc") },
      "ForAllValues:StringEquals": { "aws:TagKeys": [iso] },
    }),
    allow("IsolationPrepareTag", ["ec2:CreateTags"], ec2("security-group/*"), ISO, ["prepare"], {
      StringEquals: { ...region, "ec2:CreateAction": "CreateSecurityGroup", [`aws:RequestTag/${iso}`]: tag("wd-vpc") },
    }),
    allow("IsolationPrepareSeal", ["ec2:RevokeSecurityGroupEgress"], ec2("security-group/*"), ISO, ["prepare"], {
      StringEquals: { ...region, [`aws:ResourceTag/${iso}`]: tag("wd-vpc") },
    }),
    allow(
      "IsolateHold",
      ["ec2:CreateTags", "ec2:DeleteTags"],
      [ec2(`instance/${tag("wd-target")}`), ec2(`network-interface/${tag("wd-target")}`)],
      ISO,
      ["dryrun", "act", "revert"],
      { StringEquals: region, ...onlyTagKey("wardensec:isolated") },
    ),
    allow(
      "Isolate",
      ["ec2:ModifyNetworkInterfaceAttribute", "ec2:ModifyInstanceMetadataOptions"],
      [ec2(`instance/${tag("wd-target")}`), ec2(`network-interface/${tag("wd-target")}`)],
      ISO,
      ["dryrun", "act", "revert"],
      { StringEquals: region },
    ),
    allow("IsolateGroup", ["ec2:ModifyNetworkInterfaceAttribute"], ec2("security-group/*"), ISO, ["dryrun", "act"], {
      StringEquals: region,
      Null: { [`aws:ResourceTag/${iso}`]: "false" },
    }),
    allow("IsolateRevertGroups", ["ec2:ModifyNetworkInterfaceAttribute"], sgs, ISO, ["revert"], {
      StringEquals: region,
    }),
    allow(
      "Standby",
      ["autoscaling:EnterStandby", "autoscaling:ExitStandby"],
      `arn:${P}:autoscaling:*:${A}:autoScalingGroup:*:autoScalingGroupName/${tag("wd-asg")}`,
      ISO,
      WRITE,
      { StringEquals: region },
    ),
    allow("BlockPublic", ["s3:PutBucketPublicAccessBlock"], `arn:${P}:s3:::${tag("wd-target")}`, S3, WRITE, own),
    allow("SuspendHold", ["eks:TagResource", "eks:UntagResource"], entry, EKS, WRITE, {
      StringEquals: region,
      ...onlyTagKey("wardensec:suspended"),
    }),
    allow("SuspendEntry", ["eks:UpdateAccessEntry"], entry, EKS, ["act"], {
      StringEquals: region,
      StringLike: { "eks:username": "wardensec-suspended:*" },
      Null: { "eks:kubernetesGroups": "true" },
    }),
    allow("SuspendPolicies", ["eks:DisassociateAccessPolicy"], entry, EKS, ["act"], { StringEquals: region }),
    // The revert restores the recorded username and groups; the literal session policy names them. Only on an entry
    // Defend suspended: its hold tag is set first and lifted last.
    allow("RestoreEntry", ["eks:UpdateAccessEntry"], entry, EKS, ["revert"], {
      StringEquals: region,
      Null: { "aws:ResourceTag/wardensec:suspended": "false" },
    }),
    allow("RestorePolicies", ["eks:AssociateAccessPolicy"], entry, EKS, ["revert"], {
      StringEquals: { ...region, "eks:policyArn": eksp },
      Null: { "aws:ResourceTag/wardensec:suspended": "false" },
    }),
    allow("ReadTask", ["ecs:DescribeTasks"], `arn:${P}:ecs:*:${A}:task/*/${tag("wd-target")}`, TASK, ["observe"], {
      StringEquals: region,
    }),
    allow("ReadTaskNetwork", [...ECS_NETWORK_READS], "*", TASK, ["observe"], { StringEquals: region }),
    allow("TaskGroup", ["ec2:ModifySecurityGroupRules"], ec2(`security-group/${tag("wd-sg-1")}`), TASK, WRITE, {
      StringEquals: { ...region, [`aws:ResourceTag/${ECS_GROUP_TAG}`]: tag("wd-target") },
      Null: { "aws:ResourceTag/wardensec:install": "true", "aws:ResourceTag/wardensec:isolation": "true" },
    }),
    allow(
      "TaskRules",
      ["ec2:ModifySecurityGroupRules"],
      [2, 3].map((i) => ec2(`security-group-rule/${tag(`wd-sg-${i}`)}`)),
      TASK,
      WRITE,
      {
        StringEquals: { ...region, [`aws:ResourceTag/${ECS_GROUP_TAG}`]: tag("wd-target") },
        Null: { "aws:ResourceTag/wardensec:install": "true" },
      },
    ),
    allow("ReadListenerPolicy", [...LISTENER_DESCRIBE], "*", LISTENER, ["observe"], { StringEquals: region }),
    ...WRITE.map((mode) =>
      allow(
        mode === "act" ? "SetListenerPolicy" : "RestoreListenerPolicy",
        ["elasticloadbalancing:ModifyListener"],
        `arn:${P}:elasticloadbalancing:*:${A}:listener/${tag("wd-target")}`,
        LISTENER,
        [mode],
        {
          StringEquals: { ...region, [`aws:ResourceTag/${UNMANAGED_LISTENER_TAG}`]: "unmanaged" },
          [mode === "act" ? "ForAllValues:StringEquals" : "ForAllValues:StringLike"]: {
            "elasticloadbalancing:SecurityPolicy":
              mode === "act"
                ? [...new Set([...LISTENER_POLICIES.application, ...LISTENER_POLICIES.network])]
                : "ELBSecurityPolicy-*",
          },
          Null: { "elasticloadbalancing:SecurityPolicy": "false" },
        },
      ),
    ),
  ];
}

/** The permission policy, split greedily into documents that each fit the managed-policy cap. */
export function actPolicies(): Policy[] {
  const out: Doc[] = [];
  let cur: Statement[] = [];
  for (const s of actStatements()) {
    if (cur.length > 0 && JSON.stringify(doc([...cur, s])).length > MAX_MANAGED_CHARS - 512) {
      out.push(doc(cur));
      cur = [];
    }
    cur.push(s);
  }
  if (cur.length > 0) out.push(doc(cur));
  return out;
}

/** Every action the permission policy allows, sorted: the boundary. */
export function allowedActions(): string[] {
  return [...new Set(actStatements().flatMap((s) => [s.Action ?? []].flat()))].sort();
}

export function actBoundary(): Policy {
  return doc([{ Sid: "DefendActions", Effect: "Allow", Action: allowedActions(), Resource: "*" }]);
}

const READS = [
  ...READ_IAM,
  ...READ_FENCE,
  ...READ_POLICY,
  "ecs:DescribeTasks",
  ...READ_EC2,
  ...READ_EKS,
  ...READ_S3,
  ...READ_WAF_SET,
  ...READ_WAF_ACLS,
  ...READ_SHARE,
  ...LISTENER_DESCRIBE,
  ...CONFIRM,
];

export function actGuard(): Policy {
  return doc([
    {
      Sid: "NoUntaggedSession",
      Effect: "Deny",
      Action: "*",
      Resource: "*",
      Condition: { Null: { "aws:PrincipalTag/wd-action": "true" } },
    },
    {
      Sid: "ObserveAndConfirmOnlyRead",
      Effect: "Deny",
      NotAction: READS,
      Resource: "*",
      Condition: { StringEquals: { "aws:PrincipalTag/wd-mode": ["observe", "confirm"] } },
    },
    {
      // Auto Scaling has no dry run, so its writes are refused outright in dryrun mode.
      Sid: "DryRunOnly",
      Effect: "Deny",
      Action: ["autoscaling:EnterStandby", "autoscaling:ExitStandby"],
      Resource: "*",
      Condition: { StringEquals: { "aws:PrincipalTag/wd-mode": "dryrun" } },
    },
    {
      Sid: "NeverSelf",
      Effect: "Deny",
      NotAction: ["iam:Get*", "iam:List*"],
      Resource: [
        `arn:${P}:iam::*:role/Wardensec-*`,
        `arn:${P}:iam::*:role/wardensec/IAM`,
        `arn:${P}:iam::*:role/wardensec-*`,
        `arn:${P}:iam::*:role/aws-service-role/*`,
        `arn:${P}:iam::*:role/aws-reserved/*`,
        `arn:${P}:iam::*:role/OrganizationAccountAccessRole`,
        `arn:${P}:iam::*:policy/wardensec/*`,
      ],
    },
    {
      Sid: "NeverWardenListener",
      Effect: "Deny",
      Action: "elasticloadbalancing:ModifyListener",
      Resource: `arn:${P}:elasticloadbalancing:*:${A}:listener/*/wardensec-*/*/*`,
    },
    {
      Sid: "NeverDestroy",
      Effect: "Deny",
      Action: [
        "iam:Create*",
        "iam:PassRole",
        "ec2:Terminate*",
        "ec2:Stop*",
        "ec2:Authorize*",
        "s3:Delete*",
        "s3:PutBucketPolicy",
        "s3:PutObject*",
        "sts:*",
        "autoscaling:Delete*",
        "autoscaling:Terminate*",
        "autoscaling:Update*",
        "autoscaling:SetDesiredCapacity",
        "eks:Delete*",
        "eks:Create*",
      ],
      Resource: "*",
    },
    {
      // The excepted families of NeverDestroy (iam:Delete*, iam:Put*, iam:Update*, ec2:Delete*) cannot be written as an
      // Action list with exceptions; denying everything outside the catalogue covers them exactly.
      Sid: "NeverOutsideCatalogue",
      Effect: "Deny",
      NotAction: allowedActions(),
      Resource: "*",
    },
    {
      Sid: "OnlyFromTheEnclave",
      Effect: "Deny",
      Action: "*",
      Resource: "*",
      Condition: {
        NotIpAddressIfExists: { "aws:SourceIp": "${DefendEip}/32" },
        StringNotEqualsIfExists: { "aws:SourceVpce": ["${DefendStsVpce}", "${DefendS3Vpce}"] },
      },
    },
  ]);
}

/**
 * What the act role may never do to a protected principal (a break-glass identity, a role that may use the deploy
 * role): attach, set a boundary or tag. This also prevents starting a key hold on a protected user.
 */
export const ACT_NEVER_ON_PROTECTED = Object.freeze([
  "iam:AttachRolePolicy",
  "iam:AttachUserPolicy",
  "iam:Put*PermissionsBoundary",
  "iam:Tag*",
]);

/** ACT_NEVER_ON_PROTECTED on these exact ARNs. */
export function actProtectedDeny(protectedArns: readonly string[]): Policy {
  return doc([
    { Sid: "NeverProtectedNamed", Effect: "Deny", Action: [...ACT_NEVER_ON_PROTECTED], Resource: [...protectedArns] },
  ]);
}

/**
 * The trust both Defend roles share: the verifier, through the enclave's STS endpoint, with declared tags only. STS
 * authorises sts:TagSession and sts:SetSourceIdentity as requests of their own, which carry no sts:RoleSessionName,
 * so the session name, the tag values and the source identity are all required on sts:AssumeRole, and the other two
 * actions are granted to the same principal through the same endpoint without the session name.
 */
export function actTrust(creationHistory = true): Policy {
  const principal = { AWS: `arn:${P}:iam::\${HubAccountId}:role/Wardensec-Defend-Verifier` };
  const endpoint = { "aws:SourceVpce": "${DefendStsVpce}" };
  return doc([
    {
      Effect: "Allow",
      Principal: principal,
      Action: "sts:AssumeRole",
      Condition: {
        StringEquals: {
          "aws:RequestTag/wd-instance": "${InstanceName}",
          "aws:RequestTag/wd-mode": [...SESSION_MODES],
          "aws:RequestTag/wd-action": [
            ...DEFEND_ACTIONS.filter((a) => creationHistory || a.target !== "ecs.task").map((a) => a.id),
            ...(creationHistory ? [CREATION_HISTORY_SESSION.id] : []),
          ],
          ...endpoint,
        },
        StringLike: {
          "sts:RoleSessionName": SESSION_MODES.map((m) => `wd-${MODE_LETTER[m]}-*`),
          "sts:SourceIdentity": "wd-defend-*",
        },
        "ForAllValues:StringEquals": { "aws:TagKeys": [...TAG_KEYS] },
        Null: {
          // StringEquals above already requires an action in the catalogue.
          ...(creationHistory ? {} : { "aws:RequestTag/wd-action": "false" }),
          "aws:RequestTag/wd-act": "false",
          "aws:RequestTag/wd-target": "false",
          "aws:RequestTag/wd-region": "false",
        },
      },
    },
    {
      Effect: "Allow",
      Principal: principal,
      Action: "sts:TagSession",
      Condition: {
        StringEquals: { "aws:RequestTag/wd-instance": "${InstanceName}", ...endpoint },
        Null: { "aws:RequestTag/wd-action": "false" },
      },
    },
    {
      Effect: "Allow",
      Principal: principal,
      Action: "sts:SetSourceIdentity",
      Condition: { StringEquals: endpoint, StringLike: { "sts:SourceIdentity": "wd-defend-*" } },
    },
  ]);
}

// ---- The fence writer's own role.

/** The principals no fence policy may ever be written to, whatever the writer's code says (its own deny). */
export const FENCE_PROTECTED = Object.freeze([
  "role/Wardensec-*",
  "role/wardensec-*",
  "role/wardensec/*",
  "role/aws-service-role/*",
  "role/aws-reserved/*",
  "role/OrganizationAccountAccessRole",
  "user/Wardensec-*",
  "user/wardensec-*",
  "user/wardensec/*",
]);

/** Only Lambda in this account may become the writer's role. */
export function fenceWriterTrust(): Policy {
  return doc([
    {
      Effect: "Allow",
      Principal: { Service: "lambda.amazonaws.com" },
      Action: "sts:AssumeRole",
      Condition: { StringEquals: { "aws:SourceAccount": A } },
    } as Statement,
  ]);
}

/** The only mutations permitted to the writer, each limited to the same policy ARN. */
export const FENCE_WRITER_CHANGES = Object.freeze([
  "iam:AttachRolePolicy",
  "iam:DetachRolePolicy",
  "iam:AttachUserPolicy",
  "iam:DetachUserPolicy",
]);

export function fenceWriterPolicy(): Policy {
  const changes = [...FENCE_WRITER_CHANGES];
  return doc([
    {
      Sid: "Fence",
      Effect: "Allow",
      Action: changes,
      Resource: [`arn:${P}:iam::${A}:role/*`, `arn:${P}:iam::${A}:user/*`],
      Condition: { ArnEquals: { "iam:PolicyARN": FENCE_ARN } },
    },
    {
      Sid: "FenceReadDocument",
      Effect: "Allow",
      Action: FENCE_READ_DOCUMENT,
      Resource: FENCE_ARN,
    },
    // The writer refuses a principal that does not carry the act's hold tag (src/fence-writer/index.ts), so it reads
    // the tags it is bound by.
    {
      Sid: "HoldRead",
      Effect: "Allow",
      Action: ["iam:GetRole", "iam:GetUser", "iam:ListRoleTags", "iam:ListUserTags", ...READ_FENCE],
      Resource: [`arn:${P}:iam::${A}:role/*`, `arn:${P}:iam::${A}:user/*`],
    },
    {
      Sid: "NeverProtected",
      Effect: "Deny",
      Action: changes,
      Resource: FENCE_PROTECTED.map((r) => `arn:${P}:iam::${A}:${r}`),
    },
    // Only the writer's own function may use this role: a function someone else creates and passes it to is refused
    // every call. Lambda puts the calling function's ARN in its execution-role credentials; a call AWS makes on the
    // role's behalf (the environment's decrypt) carries no such key, so the deny binds only where the key is present.
    {
      Sid: "OnlyOwnFunction",
      Effect: "Deny",
      Action: "*",
      Resource: "*",
      Condition: {
        Null: { "lambda:SourceFunctionArn": "false" },
        ArnNotEquals: {
          "lambda:SourceFunctionArn": `arn:${P}:lambda:\${HubRegion}:${A}:function:${FENCE_WRITER_FUNCTION}`,
        },
      },
    },
    {
      Sid: "IamRequiresFunction",
      Effect: "Deny",
      Action: "iam:*",
      Resource: "*",
      Condition: { Null: { "lambda:SourceFunctionArn": "true" } },
    },
    {
      Sid: "Log",
      Effect: "Allow",
      Action: ["logs:CreateLogStream", "logs:PutLogEvents"],
      Resource: `arn:${P}:logs:\${HubRegion}:${A}:log-group:/aws/lambda/${FENCE_WRITER_FUNCTION}:*`,
    },
    {
      Sid: "DecryptOwnEnvironment",
      Effect: "Allow",
      Action: "kms:Decrypt",
      Resource: "*",
      Condition: { StringEquals: { "kms:ViaService": "lambda.${HubRegion}.amazonaws.com" } },
    },
  ] as Statement[]);
}

export function k8sTrust(): Policy {
  return actTrust(false);
}

/** The enclave reads the named cluster and discovers its private control-plane interfaces. */
export function k8sPolicy(): Policy {
  return doc([
    allow("DescribeInterfaces", ["ec2:DescribeNetworkInterfaces"], "*", K8S, ["observe", "dryrun", "act", "revert"], {
      StringEquals: region,
      IpAddress: { "aws:SourceIp": "${DefendEip}/32" },
    }),
    allow(
      "DescribeCluster",
      ["eks:DescribeCluster"],
      eks(`cluster/${tag("wd-target")}`),
      K8S,
      ["observe", "dryrun", "act", "revert"],
      { StringEquals: region, IpAddress: { "aws:SourceIp": "${DefendEip}/32" } },
    ),
  ]);
}

/** Renders a document as Fn::Sub would: each `${Name}` from `vars`, each `${!x}` as the literal `${x}`. */
export function renderSub(p: Policy, vars: Readonly<Record<string, string>>): Policy {
  const text = JSON.stringify(p).replace(/\$\{([^}]*)\}/g, (_, name: string) => {
    if (name.startsWith("!")) return `\${${name.slice(1)}}`;
    const v = vars[name];
    if (!SUB_VARS.includes(name) || typeof v !== "string") throw new Error(`no template value for ${name}`);
    return JSON.stringify(v).slice(1, -1);
  });
  return JSON.parse(text) as Policy;
}
