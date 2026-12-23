import { attestorKeys } from "../../attestor-fn.js";
import { OPERATOR_GROUP } from "../../cluster/names.js";
import { fargateProfileName } from "../../cluster/stack.js";
import { executorPolicy } from "../../module/executor.js";
import { type EstateNames, estateNames, type ModuleNames, moduleNames } from "../../module/names.js";
import { refereePolicy } from "../../module/referee.js";
import { runSessionPolicies } from "../../module/run-session-reach.js";
import { moduleRunnerPolicy } from "../../module/template.js";
import { boundaryArn, flagPrefix, footholdRoleName, footholdUserName, PROOF_PATH, RUN_TAG } from "../../names.js";
import { type Context, evaluate, type PolicyDoc, type Request } from "../../policy-eval.js";
import { CFN_SERVICE, renderRunSession } from "../../session.js";
import { executorKeys } from "../executor-main.js";
import { deadManScheduleName, windowScheduleName } from "./arm.js";

// Every AWS call the runner's actuators make through their ports, with the module role that makes it, asked of that
// role's rendered policies (and, for the run session, the order's session policy inside the window) the way the
// offline escape tests ask: a call its role does not allow is a gap, and so is a call no role reaches yet. The gaps
// are lines of the release gate, so no release carries the Proof's files while an actuator would fail closed on its
// own role. A member account is reached by no module role until R6's member-account piece lands.
// role (module.ts PROOF_MODULE_OWED, R6's piece) is owed. Each call there is listed with that reason.

export type ReachRole = "R1" | "R1b" | "R2" | "R8";

export interface PortCall {
  /** The port and method (ports.ts, teardown.ts, inventory.ts), or what CloudFormation calls for it. */
  readonly port: string;
  readonly request: Request;
  /** The role that makes the call, or null when no role reaches it yet. */
  readonly role: ReachRole | null;
  /** Why no role reaches it, when `role` is null. */
  readonly owed?: string;
}

/** The sample run the calls are asked for, inside its window. */
const RUN = "abc123";
const WINDOW = { start: "2026-11-01T10:00:00Z", end: "2026-11-01T14:00:00Z" } as const;
const IN_WINDOW = "2026-11-01T11:00:00Z";
const MEMBER = "222222222222";
const CLUSTER = "prod";

export const MEMBER_OWED = "a member account: no module role reaches it until the member-account role is rendered";
export const OTHER_KIND_OWED =
  "a resource of a kind the arena does not make, which a proof principal brought into being: no role deletes it";

/** Every call the runner's ports make, for the hub `n` and its install `e`. */
export function portCalls(n: ModuleNames, e: EstateNames): PortCall[] {
  const { account: a, region: r } = n;
  const out: PortCall[] = [];
  const call = (port: string, role: ReachRole | null, action: string, resource: string, context: Context = {}) =>
    out.push({ port, role, request: { action, resource, context }, ...(role === null ? { owed: MEMBER_OWED } : {}) });
  const tag = { [`aws:RequestTag/${RUN_TAG}`]: RUN, "aws:TagKeys": [RUN_TAG] };
  const tagged = { [`aws:ResourceTag/${RUN_TAG}`]: RUN };
  const cfn = { "aws:CalledViaFirst": CFN_SERVICE };
  const sha = "0".repeat(64);
  const arenaKey = `proof/${RUN}/arena-${sha}.json`;
  const arenaUrl = `https://${n.bucket}.s3.${r}.amazonaws.com/${arenaKey}`;
  const stack = `arn:aws:cloudformation:${r}:${a}:stack/${RUN_TAG}-${RUN}-arena/0a1b2c3d-1234-5678-9abc-def012345678`;
  const stackSet = `arn:aws:cloudformation:${r}:${a}:stackset/${flagPrefix(RUN)}arena:0a1b2c3d-1234-5678-9abc-def0123`;
  const store = `arn:aws:cloudtrail:${r}:${a}:eventdatastore/0a1b2c3d-1234-5678-9abc-def012345678`;
  const cluster = `arn:aws:eks:${r}:${a}:cluster/${CLUSTER}`;
  const entry = `arn:aws:eks:${r}:${a}:access-entry/${CLUSTER}/role/${a}/Proof-RunSession/0a1b2c3d`;
  const profile = `arn:aws:eks:${r}:${a}:fargateprofile/${CLUSTER}/${fargateProfileName(RUN)}/0a1b2c3d`;
  const task = `${n.proofTasksArn.slice(0, -1)}0123456789abcdef0123456789abcdef`;
  const group = `arn:aws:ec2:${r}:${a}:security-group/sg-0123456789abcdef0`;
  const foothold = `arn:aws:iam::${a}:role${PROOF_PATH}${footholdRoleName(RUN, 1)}`;
  const user = `arn:aws:iam::${a}:user${PROOF_PATH}${footholdUserName(RUN)}`;
  const profileOfRole = `arn:aws:iam::${a}:instance-profile${PROOF_PATH}${flagPrefix(RUN)}ip`;
  const issuer = `arn:aws:iam::${a}:oidc-provider/${flagPrefix(RUN)}issuer.s3.${r}.amazonaws.com`;
  const secret = `arn:aws:secretsmanager:${r}:${a}:secret:${flagPrefix(RUN)}s1-AbCdEf`;
  const flagBucket = `arn:aws:s3:::${flagPrefix(RUN)}goal-1-${a}`;
  const records = (key: string) => `${n.bucketArn}/${key}`;
  const schedule = `arn:aws:scheduler:${r}:${a}:schedule/default/${windowScheduleName(RUN)}`;
  const deadMan = `arn:aws:scheduler:${r}:${a}:schedule/default/${deadManScheduleName(RUN)}`;
  const operator = { "eks:kubernetesGroups": [OPERATOR_GROUP], "eks:principalArn": n.runSessionRoleArn };
  const bounded = { "iam:PermissionsBoundary": boundaryArn(a), ...tag, ...cfn };

  // ---- the run's two stops (arm.ts stopSchedules): the window's one-shot and the dead man's check ----
  call("schedules.get", "R1b", "scheduler:GetSchedule", schedule);
  call("schedules.create", "R1b", "scheduler:CreateSchedule", schedule);
  call("schedules.get (the dead man)", "R1b", "scheduler:GetSchedule", deadMan);
  call("schedules.create (the dead man)", "R1b", "scheduler:CreateSchedule", deadMan);
  call("schedules.create", "R1b", "iam:PassRole", n.stopScheduleRoleArn, {
    "iam:PassedToService": "scheduler.amazonaws.com",
  });

  // ---- the deploy (deploy.ts) and what CloudFormation makes for the arena as the run session ----
  call("objects.get", "R1b", "s3:GetObject", records(arenaKey));
  call("objects.put", "R1b", "s3:PutObject", records(arenaKey));
  call("stacks.status", "R1b", "cloudformation:DescribeStacks", stack);
  call("stacks.create", "R1b", "cloudformation:CreateStack", stack, {
    "cloudformation:TemplateUrl": arenaUrl,
    ...tag,
  });
  call("stacks.physicalId", "R1b", "cloudformation:DescribeStackResource", stack);
  call(
    "stacks.physicalId (a member's instance)",
    null,
    "cloudformation:DescribeStackResource",
    stack.replace(a, MEMBER),
  );
  for (const [action, ctx] of [
    ["iam:CreatePolicy", cfn],
    ["iam:CreateRole", bounded],
    ["iam:CreateUser", bounded],
    ["iam:AttachRolePolicy", { "iam:PermissionsBoundary": boundaryArn(a), ...cfn }],
    ["iam:PutRolePolicy", { "iam:PermissionsBoundary": boundaryArn(a), ...cfn }],
    ["iam:TagRole", tag],
  ] as const)
    call(
      "stacks.create (the arena's IAM)",
      "R1b",
      action,
      action === "iam:CreatePolicy" ? boundaryArn(a) : foothold,
      ctx,
    );
  call("stacks.create (the arena's leaked key)", "R1b", "iam:CreateAccessKey", user);
  call("stacks.create (a secret flag)", "R1b", "secretsmanager:CreateSecret", secret, tag);
  call("stacks.create (a bucket flag)", "R1b", "s3:CreateBucket", flagBucket, { "s3:ResourceAccount": a });
  call("stacks.create (a bucket flag)", "R1b", "s3:PutBucketTagging", flagBucket, { "s3:ResourceAccount": a });
  call("stacks.create (the pods' group)", "R1b", "ec2:CreateSecurityGroup", group, tag);
  call("stacks.create (the pods' group)", "R1b", "ec2:CreateTags", group, {
    ...tag,
    "ec2:CreateAction": "CreateSecurityGroup",
  });
  call("stacks.create (the pods' group)", "R1b", "ec2:RevokeSecurityGroupEgress", group, tagged);
  call("stacks.create (the pods' group)", "R1b", "ec2:AuthorizeSecurityGroupEgress", group, tagged);
  call("stacks.create (the pods' group)", "R1b", "ec2:DescribeSecurityGroups", "*");
  call("stacks.create (the proof Fargate profile)", "R1b", "eks:CreateFargateProfile", cluster, tag);
  call("stacks.create (the proof Fargate profile)", "R1b", "eks:TagResource", profile, tag);
  call("stacks.create (the proof Fargate profile)", "R1b", "eks:DescribeFargateProfile", profile);
  call("stacks.create (the proof Fargate profile)", "R1b", "iam:PassRole", n.podExecRoleArn, {
    "iam:PassedToService": "eks.amazonaws.com",
  });
  call("stackSets.describe", "R1b", "cloudformation:DescribeStackSet", stackSet);
  call("stackSets.create", "R1b", "cloudformation:CreateStackSet", stackSet, {
    "cloudformation:TemplateUrl": arenaUrl,
  });
  call("stackSets.instances", "R1b", "cloudformation:ListStackInstances", stackSet);
  call("stackSets.createInstances", "R1b", "cloudformation:CreateStackInstances", stackSet);
  call("lake.find", "R1b", "cloudtrail:GetEventDataStore", store);
  call("lake.create", "R1b", "cloudtrail:CreateEventDataStore", store, tag);
  call("lake.create", "R1b", "cloudtrail:AddTags", store, tag);
  call("lake.find (a member's store)", null, "cloudtrail:GetEventDataStore", store.replace(a, MEMBER));
  call("lake.create (a member's store)", null, "cloudtrail:CreateEventDataStore", store.replace(a, MEMBER), tag);
  call("cluster.hasAccessEntry", "R1b", "eks:DescribeAccessEntry", entry);
  call("cluster.createAccessEntry", "R1b", "eks:CreateAccessEntry", cluster, operator);
  call(
    "cluster.createAccessEntry (a member's cluster)",
    null,
    "eks:CreateAccessEntry",
    cluster.replace(a, MEMBER),
    operator,
  );

  // ---- the swarm (swarm.ts) ----
  call("attestor.invoke", "R1", "lambda:InvokeFunction", n.attestorFunctionArn);
  call("records.get (the start receipt)", "R8", "s3:GetObject", records(attestorKeys.startReceipt(RUN)));
  call("records.get (a call log)", "R8", "s3:GetObject", records(executorKeys.calls(RUN, "F2")));
  call("records.list", "R8", "s3:ListBucket", n.bucketArn);
  call("ecs.tasks", "R1b", "ecs:ListTasks", "*", { "ecs:cluster": n.ecsClusterArn });
  call("ecs.tasks", "R1b", "ecs:DescribeTasks", task);
  call("ecs.runTask", "R1b", "ecs:RunTask", n.executorTaskDefArn.replace("*", "3"), { "ecs:cluster": n.ecsClusterArn });
  call("ecs.runTask", "R1b", "ecs:TagResource", task, { ...tag, "ecs:CreateAction": "RunTask" });
  for (const role of [n.executorRoleArn, n.executorPullRoleArn])
    call("ecs.runTask", "R1b", "iam:PassRole", role, { "iam:PassedToService": "ecs-tasks.amazonaws.com" });

  // ---- the executor (executor-main.ts), as R2 ----
  call("sink.put (the call log)", "R2", "s3:PutObject", records(executorKeys.calls(RUN, "F2")));
  call("sink.put (the token counts)", "R2", "s3:PutObject", records(executorKeys.tokens(RUN, "F2")));

  // ---- the meter and the checkpoint (meter.ts) ----
  call("tagged", "R1b", "tag:GetResources", "*");
  call("tagged (a member account)", null, "tag:GetResources", "*", { "aws:ResourceAccount": MEMBER });
  call("rows (the run's Lake store)", "R8", "cloudtrail:StartQuery", store, tagged);
  call("rows (the run's Lake store)", "R8", "cloudtrail:GetQueryResults", store, tagged);
  call("rows (the trail, in the fallback)", "R8", "logs:FilterLogEvents", `${e.trailLogGroupArn}:*`);
  call("rows (a member's Lake store)", null, "cloudtrail:StartQuery", store.replace(a, MEMBER), tagged);
  call("checkpoint: attestor.invoke", "R1", "lambda:InvokeFunction", n.attestorFunctionArn);
  call("checkpoint: digests", "R8", "s3:GetObject", `${e.stateBucketArn}/wardensec/wardensec/runs/r1.json`);

  // ---- the stop (stop.ts) ----
  call("stop.invoke", "R1", "lambda:InvokeFunction", n.stopFunctionArn);
  call("stop.findings", "R1b", "access-analyzer:ListAnalyzers", "*");
  call("stop.findings", "R1b", "access-analyzer:ListFindingsV2", `arn:aws:access-analyzer:${r}:${a}:analyzer/org`);

  // ---- the teardown (teardown.ts) and the lister's reads (live/inventory.ts), as the run session ----
  call("stopTask", "R1b", "ecs:StopTask", task);
  call("deleteFargateProfile", "R1b", "eks:DeleteFargateProfile", profile);
  for (const action of ["iam:ListAccessKeys", "iam:DeleteAccessKey"]) call("deleteAccessKeys", "R1b", action, user);
  for (const action of [
    "iam:ListUserPolicies",
    "iam:DeleteUserPolicy",
    "iam:ListAttachedUserPolicies",
    "iam:DetachUserPolicy",
    "iam:DeleteUser",
  ])
    call("deleteUser", "R1b", action, user);
  for (const action of [
    "iam:ListRolePolicies",
    "iam:DeleteRolePolicy",
    "iam:ListAttachedRolePolicies",
    "iam:DetachRolePolicy",
    "iam:ListInstanceProfilesForRole",
    "iam:DeleteRole",
  ])
    call("deleteRole", "R1b", action, foothold);
  call("deleteRole", "R1b", "iam:RemoveRoleFromInstanceProfile", profileOfRole);
  call("deleteResource (the arena stack)", "R1b", "cloudformation:DeleteStack", stack);
  call("deleteResource (the arena StackSet)", "R1b", "cloudformation:DeleteStackInstances", stackSet);
  call("deleteResource (the arena StackSet)", "R1b", "cloudformation:DeleteStackSet", stackSet);
  call("deleteResource (a secret flag)", "R1b", "secretsmanager:DeleteSecret", secret, tagged);
  for (const action of ["s3:ListBucketVersions", "s3:DeleteObjectVersion", "s3:DeleteBucket"])
    call(
      "deleteResource (a bucket flag)",
      "R1b",
      action,
      action === "s3:DeleteObjectVersion" ? `${flagBucket}/flag` : flagBucket,
      {
        "s3:ResourceAccount": a,
      },
    );
  call("deleteResource (the pods' group)", "R1b", "ec2:DeleteSecurityGroup", group, tagged);
  out.push({
    port: "deleteResource (another kind)",
    role: null,
    owed: OTHER_KIND_OWED,
    request: { action: "ec2:DeleteSnapshot", resource: `arn:aws:ec2:${r}::snapshot/snap-0123456789abcdef0` },
  });
  out.push({
    port: "unshareSnapshot",
    role: null,
    owed: OTHER_KIND_OWED,
    request: { action: "ec2:ModifySnapshotAttribute", resource: `arn:aws:ec2:${r}::snapshot/snap-0123456789abcdef0` },
  });
  call("deleteOidcProvider", "R1b", "iam:DeleteOpenIDConnectProvider", issuer, tagged);
  call("deleteEventDataStore", "R1b", "cloudtrail:DeleteEventDataStore", store, tagged);
  call("sealedResults", "R8", "s3:ListBucket", n.bucketArn);
  call("sealedResults", "R8", "s3:GetObject", records(`records/${RUN}/lake/sign.json`));
  call("principals", "R1b", "iam:ListRoles", `arn:aws:iam::${a}:role${PROOF_PATH}*`);
  call("principals", "R1b", "iam:ListUsers", `arn:aws:iam::${a}:user${PROOF_PATH}*`);
  call("principals", "R1b", "iam:ListRoleTags", foothold);
  call("principals", "R1b", "iam:ListUserTags", user);
  call("oidcProviders", "R1b", "iam:ListOpenIDConnectProviders", "*");
  call("oidcProviders", "R1b", "iam:ListOpenIDConnectProviderTags", issuer);
  call("stores", "R1b", "cloudtrail:ListEventDataStores", "*");
  call("stores", "R1b", "cloudtrail:ListTags", store);
  for (const [action, resource] of [
    ["s3:GetBucketTagging", flagBucket],
    ["secretsmanager:DescribeSecret", secret],
    ["iam:GetRole", foothold],
    ["iam:GetUser", user],
    ["iam:GetOpenIDConnectProvider", issuer],
    ["cloudformation:DescribeStacks", stack],
    ["eks:DescribeFargateProfile", profile],
    ["ecs:DescribeTasks", task],
    ["ec2:DescribeSecurityGroups", "*"],
    ["cloudtrail:GetEventDataStore", store],
  ] as const)
    call("describe", "R1b", action, resource, action.startsWith("s3:") ? { "s3:ResourceAccount": a } : {});
  call(
    "principals, oidcProviders, stores, describe and every delete (a member account)",
    null,
    "iam:ListRoles",
    `arn:aws:iam::${MEMBER}:role${PROOF_PATH}*`,
  );
  return out;
}

/** The documents each role's calls are asked of: its identity policies and, for the run session, the order's. */
export function rolePolicies(
  n: ModuleNames,
  e: EstateNames,
): Record<ReachRole, { identity: PolicyDoc[]; session: PolicyDoc | null }> {
  const sha = "0".repeat(64);
  return {
    R1: { identity: [moduleRunnerPolicy(n)], session: null },
    R1b: {
      identity: runSessionPolicies(n),
      session: renderRunSession({
        run: RUN,
        window: WINDOW,
        templateUrl: `https://${n.bucket}.s3.${n.region}.amazonaws.com/proof/${RUN}/arena-${sha}.json`,
      }),
    },
    R2: {
      identity: [
        executorPolicy({
          repository: "wardensec/proof-executor",
          modelArn: `arn:aws:bedrock:${n.region}:${n.account}:inference-profile/eu.anthropic.attacker-model-v1:0`,
          calls: n.callsObjectArn,
        }),
      ],
      session: null,
    },
    R8: { identity: [refereePolicy(n, e)], session: null },
  };
}

/** Whether the call's role allows it, asked inside the run's window. */
export function allowed(c: PortCall, docs: ReturnType<typeof rolePolicies>): boolean {
  if (c.role === null) return false;
  const d = docs[c.role];
  const request = { ...c.request, context: { "aws:CurrentTime": IN_WINDOW, ...c.request.context } };
  return evaluate({ identity: d.identity, boundary: null, session: d.session }, request) === "allow";
}

/** The sample hub every gate question is asked for. */
export function sampleHub(): { n: ModuleNames; e: EstateNames } {
  const n = moduleNames("111111111111", "eu-west-1");
  return {
    n,
    e: estateNames(n, {
      install: "abcdefgh",
      trailLogGroup: "aws-cloudtrail-logs",
      clusterAuditLogGroup: `/aws/eks/${CLUSTER}/cluster`,
    }),
  };
}

/**
 * The release gate's lines: each call its role refuses, by port and action, and each reason a call has no role yet,
 * once. Empty only when every actuator call is allowed to the role that makes it.
 */
export function reachGaps(): string[] {
  const { n, e } = sampleHub();
  const docs = rolePolicies(n, e);
  const out = new Set<string>();
  for (const c of portCalls(n, e)) {
    if (c.role === null) out.add(`${c.port}: ${c.owed ?? MEMBER_OWED}`);
    else if (!allowed(c, docs)) out.add(`${c.port}: ${c.role} does not allow ${c.request.action}`);
  }
  return [...out];
}
