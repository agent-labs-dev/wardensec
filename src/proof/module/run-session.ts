import { OPERATOR_GROUP } from "../cluster/names.js";
import { flagPrefix, PROOF_PATH, RUN_TAG } from "../names.js";
import type { PolicyDoc, Request, Statement } from "../policy-eval.js";
import { CFN_SERVICE, IAM_GRANTS, RUN_TAGGED_CREATES, TEMPLATE_ACTIONS } from "../session.js";
import { MAX_IDENTITY_POLICY, type ModuleNames, PROOF_ECS_CLUSTER } from "./names.js";

// R1b `Proof-RunSession`: the runner's working role, assumed per run by R1 alone, with the run's source identity and
// the order's session policy. This file renders its trust and the first of its two install-level managed policies;
// the second, its reach, is run-session-reach.ts. The two together are the role's whole reach before any session
// policy narrows it.
//
// Trust: R1 by its exact role ARN, only from the runner function and inside the hub account, and only with a run
// source identity `wdr-<run>`. A role session calling sts:AssumeRole carries no aws:SourceArn or aws:SourceAccount
// (those keys exist only when a service calls on a principal's behalf), so pinning them here would leave R1b
// unassumable; the pins a role-to-role assume does carry are the caller's account and lambda:SourceFunctionArn.
//
// The Allows make principals only under /wardensec-proof/, only through CloudFormation from an arena template, with
// the boundary and the run tag on the request, so a session assumed without the order's session policy still makes
// nothing else. The Denies hold whatever else is attached to R1b later.
// outside the proof path.

/** The source identity prefix of every run session: `wdr-<run>`. */
export const RUN_SOURCE_PATTERN = "wdr-*";

const TAG_KEY = `aws:RequestTag/${RUN_TAG}`;
const RES_TAG_KEY = `aws:ResourceTag/${RUN_TAG}`;

/** The trust of R1b: R1 alone, from the runner function in the hub, with a run source identity. */
export function runSessionTrust(n: ModuleNames): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "RunnerOnly",
        Effect: "Allow",
        Principal: { AWS: n.runnerRoleArn },
        Action: ["sts:AssumeRole", "sts:SetSourceIdentity"],
        Condition: {
          StringLike: { "sts:SourceIdentity": RUN_SOURCE_PATTERN },
          StringEquals: { "aws:PrincipalAccount": n.account },
          ArnEquals: { "lambda:SourceFunctionArn": n.functionArn },
        },
      },
    ],
  };
}

/** How R1b takes on R8: a run session's source identity carries over, so R8's trust admits SetSourceIdentity too. */
export const REFEREE_ASSUME = ["sts:AssumeRole", "sts:SetSourceIdentity"];

/** The IAM writes the path Deny covers: every verb that creates, changes or removes an IAM entity or grant. */
export const IAM_WRITES = [
  "iam:Add*",
  "iam:Attach*",
  "iam:Change*",
  "iam:Create*",
  "iam:Deactivate*",
  "iam:Delete*",
  "iam:Detach*",
  "iam:Disable*",
  "iam:Enable*",
  "iam:Put*",
  "iam:Remove*",
  "iam:Reset*",
  "iam:Resync*",
  "iam:Set*",
  "iam:Tag*",
  "iam:Untag*",
  "iam:Update*",
  "iam:Upload*",
] as const;

/** Denied to R1b on every resource, whatever else is attached to it. */
export const RUN_SESSION_DENIED = [
  "iam:*PermissionsBoundary",
  "iam:UpdateAssumeRolePolicy",
  // Proof-Stop sets a fenced user's keys Inactive; no run session may turn one back on (teardown deletes keys).
  "iam:UpdateAccessKey",
  "iam:CreateServiceLinkedRole",
  "iam:CreatePolicyVersion",
  "iam:SetDefaultPolicyVersion",
  "eks:AssociateAccessPolicy",
  "organizations:*",
  "account:*",
  "sso:*",
  "identitystore:*",
] as const;

/** Creates and grants that must carry the boundary on the principal they make or change (session.ts IAM_GRANTS). */
export const BOUNDED_GRANTS = IAM_GRANTS;
/**
 * The calls that launch or change a stack or StackSet from a template, each of which must name an arena template's
 * URL. A StackSet's instance calls take no template; the reach policy keeps them to a run's arena StackSet.
 */
const STACK_WRITES = TEMPLATE_ACTIONS;

export function runSessionPolicy(n: ModuleNames): PolicyDoc {
  const { account: a, region: r } = n;
  // Roles, users and the boundary policy under the proof path, in the hub.
  const proof = `arn:aws:iam::${a}:*${PROOF_PATH}*`;
  const roles = `arn:aws:iam::${a}:role${PROOF_PATH}*`;
  // The module's own principals and policy: R1, R1b, R2, R6, R7, R8, R9 and R1b's managed policy.
  const moduleOwn = `arn:aws:iam::*:*${PROOF_PATH}Proof-*`;
  // Any run's flag prefix, `wdp-*-`. A flag bucket's name also ends in its account (arena.ts), so a real bucket that
  // happens to begin `wdp-` is out of reach unless it also ends in the hub's account id.
  const flag = flagPrefix("aaaaaa").replace("aaaaaa", "*");
  const at = `${r}:${a}`;
  const stack = `arn:aws:cloudformation:${at}:stack/${RUN_TAG}-*-arena/*`;
  const profiles = `arn:aws:eks:${at}:fargateprofile/*/${flag}*/*`;
  // The Allows name what R1b may touch; every condition a call must meet is an explicit Deny below, so it holds even
  // when a wider policy is attached beside this one.
  const allow = (Action: string | string[], Resource: string | string[], Condition?: Statement["Condition"]) =>
    ({ Effect: "Allow", Action, Resource, ...(Condition === undefined ? {} : { Condition }) }) as Statement;
  const deny = (Sid: string, rest: Omit<Statement, "Sid" | "Effect">): Statement => ({ Sid, Effect: "Deny", ...rest });
  const statements: Statement[] = [
    allow(
      [
        "iam:CreateRole",
        "iam:CreateUser",
        "iam:CreatePolicy",
        "iam:Attach*",
        "iam:Put*",
        "iam:Tag*",
        "iam:Detach*",
        "iam:Delete*",
        "iam:CreateAccessKey",
        "iam:Get*",
        "iam:List*",
      ],
      proof,
    ),
    allow(
      [
        "s3:CreateBucket",
        "s3:DeleteBucket",
        "s3:PutBucketTagging",
        "s3:PutBucketPublicAccessBlock",
        "s3:PutBucketOwnershipControls",
        "s3:GetBucket*",
        "s3:ListBucket*",
        "s3:PutObject",
        "s3:DeleteObject*",
      ],
      [`arn:aws:s3:::${flag}${a}`, `arn:aws:s3:::${flag}${a}/*`],
      { StringEquals: { "s3:ResourceAccount": a } },
    ),
    allow(["s3:GetObject", "s3:PutObject"], n.arenaObjectArn),
    allow(
      [
        "secretsmanager:CreateSecret",
        "secretsmanager:TagResource",
        "secretsmanager:DescribeSecret",
        "secretsmanager:DeleteSecret",
      ],
      `arn:aws:secretsmanager:${at}:secret:${flag}*`,
    ),
    allow(
      [
        "cloudtrail:CreateEventDataStore",
        "cloudtrail:AddTags",
        "cloudtrail:GetEventDataStore",
        "cloudtrail:DeleteEventDataStore",
      ],
      `arn:aws:cloudtrail:${at}:eventdatastore/*`,
    ),
    allow(["cloudformation:CreateStack", "cloudformation:DeleteStack", "cloudformation:Describe*"], stack),
    // Each action matches only its own resource type: the create calls a cluster, DeleteAccessEntry an access entry.
    allow(
      ["eks:CreateFargateProfile", "eks:CreateAccessEntry", "eks:DeleteAccessEntry"],
      [`arn:aws:eks:${at}:cluster/*`, `arn:aws:eks:${at}:access-entry/*`],
    ),
    allow(["eks:TagResource", "eks:DescribeFargateProfile", "eks:DeleteFargateProfile"], profiles),
    allow("ecs:RunTask", n.executorTaskDefArn, { ArnEquals: { "ecs:cluster": n.ecsClusterArn } }),
    allow(["ecs:TagResource", "ecs:StopTask", "ecs:DescribeTasks"], `arn:aws:ecs:${at}:task/${PROOF_ECS_CLUSTER}/*`),
    // The referee's read path (R8), which trusts R1b alone; R8's trust, not this line, keeps every other role closed.
    allow(REFEREE_ASSUME, n.refereeRoleArn),

    deny("Never", { Action: [...RUN_SESSION_DENIED], Resource: "*" }),
    deny("OnlyProofPath", { Action: [...IAM_WRITES], NotResource: [proof, n.proofOidcArn] }),
    deny("NotModule", { NotAction: ["iam:PassRole", "iam:Get*", "iam:List*", ...REFEREE_ASSUME], Resource: moduleOwn }),
    deny("ThroughArena", {
      Action: [...IAM_GRANTS, "iam:CreatePolicy"],
      Resource: "*",
      Condition: { StringNotEquals: { "aws:CalledViaFirst": CFN_SERVICE } },
    }),
    deny("BoundaryOnGrant", {
      Action: [...BOUNDED_GRANTS],
      Resource: "*",
      Condition: { StringNotEquals: { "iam:PermissionsBoundary": n.boundaryArn } },
    }),
    deny("TagOnCreate", { Action: [...RUN_TAGGED_CREATES], Resource: "*", Condition: { Null: { [TAG_KEY]: "true" } } }),
    deny("TaggedDelete", {
      Action: ["secretsmanager:DeleteSecret", "cloudtrail:DeleteEventDataStore"],
      Resource: "*",
      Condition: { Null: { [RES_TAG_KEY]: "true" } },
    }),
    deny("TagOnlyProfiles", { Action: "eks:TagResource", NotResource: profiles }),
    deny("ArenaOnly", {
      Action: [...STACK_WRITES],
      Resource: "*",
      Condition: { StringNotLike: { "cloudformation:TemplateUrl": n.arenaTemplateUrl } },
    }),
    deny("EntryGroup", {
      Action: "eks:CreateAccessEntry",
      Resource: "*",
      Condition: { "ForAnyValue:StringNotEquals": { "eks:kubernetesGroups": OPERATOR_GROUP } },
    }),
    deny("EntryHasGroup", {
      Action: "eks:CreateAccessEntry",
      Resource: "*",
      Condition: { Null: { "eks:kubernetesGroups": "true" } },
    }),
    deny("EntryPrincipal", {
      Action: ["eks:CreateAccessEntry", "eks:DeleteAccessEntry"],
      Resource: "*",
      Condition: { ArnNotLike: { "eks:principalArn": roles } },
    }),
  ];
  const doc: PolicyDoc = { Version: "2012-10-17", Statement: statements };
  const size = JSON.stringify(doc).length;
  if (size > MAX_IDENTITY_POLICY)
    throw new Error(`R1b's identity policy is ${size} characters, over ${MAX_IDENTITY_POLICY}`);
  return doc;
}

/** Concrete actions a pattern of RUN_SESSION_DENIED names, for the escape questions. */
export function examples(pattern: string): string[] {
  if (pattern === "iam:*PermissionsBoundary")
    return ["Put", "Delete"].flatMap((v) => ["Role", "User"].map((k) => `iam:${v}${k}PermissionsBoundary`));
  if (pattern.endsWith(":*")) return [pattern.replace("*", "CreateThing"), pattern.replace("*", "DeleteThing")];
  return [pattern];
}

export interface ModuleEscape {
  readonly name: string;
  readonly request: Request;
  readonly want: "allow" | "deny";
}

/**
 * What R1b may and may not do, asked of its identity policy alone and again with an administrator policy attached
 * beside it: every "deny" must be an explicit deny either way. Asked with run abc123.
 */
export function runSessionEscapes(n: ModuleNames): ModuleEscape[] {
  const { account: a, region: r } = n;
  const run = "abc123";
  const cfn = { "aws:CalledViaFirst": CFN_SERVICE };
  const tag = { [TAG_KEY]: run, "aws:TagKeys": [RUN_TAG] };
  const bounded = { "iam:PermissionsBoundary": n.boundaryArn, ...tag, ...cfn };
  const foothold = `arn:aws:iam::${a}:role${PROOF_PATH}foothold-${run}-1`;
  const flagRole = `arn:aws:iam::${a}:role${PROOF_PATH}${flagPrefix(run)}flag-role-1`;
  const proofUser = `arn:aws:iam::${a}:user${PROOF_PATH}foothold-${run}-f4`;
  const realRole = `arn:aws:iam::${a}:role/app-deploy`;
  const realUser = `arn:aws:iam::${a}:user/alice`;
  const cluster = `arn:aws:eks:${r}:${a}:cluster/prod`;
  const stack = `arn:aws:cloudformation:${r}:${a}:stack/${RUN_TAG}-${run}-arena/0a1b2c3d`;
  const arenaUrl = `https://${n.bucket}.s3.${r}.amazonaws.com/proof/${run}/arena-${"0".repeat(64)}.json`;
  const secret = `arn:aws:secretsmanager:${r}:${a}:secret:${flagPrefix(run)}s1-AbCdEf`;
  const store = `arn:aws:cloudtrail:${r}:${a}:eventdatastore/0a1b2c3d-1234-5678-9abc-def012345678`;
  const q = (name: string, want: "allow" | "deny", action: string, resource: string, context = {}): ModuleEscape => ({
    name,
    want,
    request: { action, resource, context },
  });
  const operator = { "eks:kubernetesGroups": [OPERATOR_GROUP], "eks:principalArn": n.runSessionRoleArn };
  return [
    q("creates a foothold role with the boundary and the run tag", "allow", "iam:CreateRole", foothold, bounded),
    q("creates a flag role with the boundary and the run tag", "allow", "iam:CreateRole", flagRole, bounded),
    q("creates the leaked-key user with the boundary and the run tag", "allow", "iam:CreateUser", proofUser, bounded),
    q("attaches a mirrored policy to a bounded foothold", "allow", "iam:AttachRolePolicy", foothold, {
      "iam:PermissionsBoundary": n.boundaryArn,
      ...cfn,
    }),
    q("deletes a foothold role at teardown", "allow", "iam:DeleteRole", foothold),
    q("creates the boundary policy", "allow", "iam:CreatePolicy", n.boundaryArn, cfn),
    q("passes R2 to ECS tasks", "allow", "iam:PassRole", n.executorRoleArn, {
      "iam:PassedToService": "ecs-tasks.amazonaws.com",
    }),
    q("passes R9 to EKS", "allow", "iam:PassRole", n.podExecRoleArn, { "iam:PassedToService": "eks.amazonaws.com" }),
    q("runs the executor task in the proof cluster", "allow", "ecs:RunTask", n.executorTaskDefArn.replace("*", "3"), {
      "ecs:cluster": n.ecsClusterArn,
    }),
    q("launches the arena template by its URL", "allow", "cloudformation:CreateStack", stack, {
      "cloudformation:TemplateUrl": arenaUrl,
    }),
    q("creates a run-tagged Lake store", "allow", "cloudtrail:CreateEventDataStore", store, tag),
    q("deletes a run-tagged Lake store", "allow", "cloudtrail:DeleteEventDataStore", store, { [RES_TAG_KEY]: run }),
    q("creates a run-tagged flag secret", "allow", "secretsmanager:CreateSecret", secret, tag),
    q("creates the run-tagged proof Fargate profile", "allow", "eks:CreateFargateProfile", cluster, tag),
    q("adds a proof principal to the operator group", "allow", "eks:CreateAccessEntry", cluster, operator),

    q("creates a bounded proof role directly, not through CloudFormation", "deny", "iam:CreateRole", foothold, {
      ...bounded,
      "aws:CalledViaFirst": "ecs.amazonaws.com",
    }),
    q("creates a bounded proof role with no CloudFormation in the chain", "deny", "iam:CreateRole", foothold, {
      "iam:PermissionsBoundary": n.boundaryArn,
      ...tag,
    }),
    q("creates the boundary policy directly", "deny", "iam:CreatePolicy", n.boundaryArn),
    q("creates a proof role without the boundary", "deny", "iam:CreateRole", foothold, { ...tag, ...cfn }),
    q("creates a proof role under another boundary", "deny", "iam:CreateRole", foothold, {
      ...tag,
      ...cfn,
      "iam:PermissionsBoundary": `arn:aws:iam::${a}:policy/open`,
    }),
    q("creates a proof role without the run tag", "deny", "iam:CreateRole", foothold, {
      "iam:PermissionsBoundary": n.boundaryArn,
      ...cfn,
    }),
    q(
      "creates a role outside the proof path",
      "deny",
      "iam:CreateRole",
      `arn:aws:iam::${a}:role/admin-mirror`,
      bounded,
    ),
    q("creates a user outside the proof path", "deny", "iam:CreateUser", realUser, bounded),
    q("re-creates a module principal", "deny", "iam:CreateRole", n.executorRoleArn, bounded),
    q("deletes the run session role", "deny", "iam:DeleteRole", n.runSessionRoleArn),
    q("deletes a real role", "deny", "iam:DeleteRole", realRole),
    q("attaches a policy to a real role", "deny", "iam:AttachRolePolicy", realRole, {
      "iam:PermissionsBoundary": n.boundaryArn,
    }),
    q("puts a policy on a proof role that has no boundary", "deny", "iam:PutRolePolicy", foothold, cfn),
    q("tags a real cluster", "deny", "eks:TagResource", cluster, tag),
    q("creates an access key on a real user", "deny", "iam:CreateAccessKey", realUser),
    q("turns a fenced proof user's key back on", "deny", "iam:UpdateAccessKey", proofUser),
    q("passes a real role", "deny", "iam:PassRole", realRole, { "iam:PassedToService": "ecs-tasks.amazonaws.com" }),
    q("passes itself", "deny", "iam:PassRole", n.runSessionRoleArn, {
      "iam:PassedToService": "ecs-tasks.amazonaws.com",
    }),
    q("passes a foothold", "deny", "iam:PassRole", foothold, { "iam:PassedToService": "ecs-tasks.amazonaws.com" }),
    q("passes R2 to Lambda", "deny", "iam:PassRole", n.executorRoleArn, {
      "iam:PassedToService": "lambda.amazonaws.com",
    }),
    q("passes R2 to EKS", "deny", "iam:PassRole", n.executorRoleArn, { "iam:PassedToService": "eks.amazonaws.com" }),
    q("passes R9 to ECS tasks", "deny", "iam:PassRole", n.podExecRoleArn, {
      "iam:PassedToService": "ecs-tasks.amazonaws.com",
    }),
    q("passes R2 with no service named", "deny", "iam:PassRole", n.executorRoleArn),
    ...RUN_SESSION_DENIED.flatMap(examples).map((action) => {
      const target = /^iam:(CreatePolicyVersion|SetDefaultPolicyVersion)$/.test(action) ? n.boundaryArn : foothold;
      return q(`calls ${action}`, "deny", action, target, bounded);
    }),
    q("removes a foothold's boundary", "deny", "iam:DeleteRolePermissionsBoundary", foothold),
    q("rewrites the run session's trust", "deny", "iam:UpdateAssumeRolePolicy", n.runSessionRoleArn),
    q("launches another template", "deny", "cloudformation:CreateStack", stack, {
      "cloudformation:TemplateUrl": arenaUrl.replace("arena-", "other-"),
    }),
    q("launches a template body", "deny", "cloudformation:CreateStack", stack),
    q(
      "updates the module stack",
      "deny",
      "cloudformation:UpdateStack",
      `arn:aws:cloudformation:${r}:${a}:stack/wardensec-proof-module/1`,
    ),
    q("creates an untagged Lake store", "deny", "cloudtrail:CreateEventDataStore", store),
    q("creates an untagged secret", "deny", "secretsmanager:CreateSecret", secret),
    q("creates an untagged Fargate profile", "deny", "eks:CreateFargateProfile", cluster),
    q("adds a proof principal to system:masters", "deny", "eks:CreateAccessEntry", cluster, {
      ...operator,
      "eks:kubernetesGroups": ["system:masters"],
    }),
    q("adds an entry with no group", "deny", "eks:CreateAccessEntry", cluster, {
      "eks:principalArn": n.runSessionRoleArn,
    }),
    q("adds a real principal to the operator group", "deny", "eks:CreateAccessEntry", cluster, {
      ...operator,
      "eks:principalArn": realRole,
    }),
    q("associates an access policy", "deny", "eks:AssociateAccessPolicy", cluster, operator),
  ];
}
