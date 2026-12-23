import { PROOF_FILES } from "../../release/files.js";
import { ATTESTOR_ROLE } from "../anchor-names.js";
import { PROOF_PATH, RUN_TAG } from "../names.js";
import type { PolicyDoc, Request } from "../policy-eval.js";
import { moduleSentinelPattern } from "../sentinel.js";
import {
  EXECUTOR_ROLE,
  MODULE_TAG_VALUE,
  type ModuleNames,
  POD_EXEC_ROLE,
  PROOF_ECS_CLUSTER,
  RUN_SESSION_ROLE,
  RUNNER_ROLE,
  SENTINEL_RULE,
  STATE_TABLE_ENV,
  STOP_FUNCTION,
  STOP_LOG_GROUP,
  STOP_ROLE,
  STOP_SCHEDULE_ROLE,
} from "./names.js";

// R6 `Proof-Stop`, the kill switch, as the module template carries it. Each of the role's grants is an Allow on its
// resource and again a Deny on every other, and a module principal is never fenced. The window's one-shot runs as a
// Scheduler role that can invoke Proof-Stop and nothing else. The install-level sentinel rule sends every successful
// write by any proof principal to Proof-Stop, which decides from the record whether the target was the run's own.
//
// The rule lives in the hub's Region. IAM's events arrive in us-east-1 and a member account's events on its own bus,
// so a hub elsewhere sees neither through this rule; the runner's per-run sentinel (sentinel.ts) is what covers them.
// so a hub elsewhere sees neither through this rule; the runner's per-run sentinel (sentinel.ts) is what covers them.

/** The release file the function runs (PROOF_FILES.stop: the release lists it with the rest of the Proof's files). */
export const STOP_ZIP = PROOF_FILES.stop;
/** The inline policy's name on every fenced principal. */
export const STOPPED_POLICY = "wardensec-proof-stopped";
/** The one fixed deny-all document: every call by a fenced principal, sessions already issued included, is denied. */
export const DENY_ALL: PolicyDoc = Object.freeze({
  Version: "2012-10-17",
  Statement: [{ Sid: "ProofStopped", Effect: "Deny", Action: "*", Resource: "*" }],
}) as PolicyDoc;
export const DENY_ALL_JSON = JSON.stringify(DENY_ALL);

/** The module's own principals by exact name: the stop never fences one (a run's own pod execution roles it does). */
export const MODULE_PRINCIPALS = [
  RUNNER_ROLE,
  RUN_SESSION_ROLE,
  EXECUTOR_ROLE,
  POD_EXEC_ROLE,
  STOP_ROLE,
  STOP_SCHEDULE_ROLE,
  ATTESTOR_ROLE,
  "Proof-Referee",
] as const;

/** The SAFETY BREACH reason the sentinel rule sends; Proof-Stop names the principal and target after it. */
export const SENTINEL_REASON = "SAFETY BREACH: a proof principal wrote outside the run";
/** The console's role (footprint/identities.ts), which may invoke Proof-Stop for the Stop button. */
export const CONSOLE_ROLE = "Wardensec-Console";
/** The account in which the stop's environment says the hub is. */
export const HUB_ENV = "PROOF_HUB_ACCOUNT";

type Json = null | boolean | number | string | Json[] | { [k: string]: Json };
const json = (d: PolicyDoc): Json => structuredClone(d) as unknown as Json;

const IAM_FENCE = ["iam:PutRolePolicy", "iam:PutUserPolicy", "iam:UpdateAccessKey"];
const IAM_READS = ["iam:GetRolePolicy", "iam:GetUserPolicy", "iam:ListAccessKeys", "iam:ListRoles", "iam:ListUsers"];
const TABLE = ["dynamodb:GetItem", "dynamodb:PutItem"];
const LOGS = ["logs:CreateLogStream", "logs:PutLogEvents"];
const ASSUME = "sts:AssumeRole";

/** A member account's stop role: the same name and path in every scope account. */
export const memberStopRoles = `arn:aws:iam::*:role${PROOF_PATH}${STOP_ROLE}`;

/** R6's trust: Lambda, calling from the hub. */
export function stopTrust(n: ModuleNames): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "LambdaInThisAccount",
        Effect: "Allow",
        Principal: { Service: "lambda.amazonaws.com" },
        Action: "sts:AssumeRole",
        Condition: { StringEquals: { "aws:SourceAccount": n.account } },
      },
    ],
  };
}

export function stopPolicy(n: ModuleNames): PolicyDoc {
  const a = n.account;
  const roles = `arn:aws:iam::${a}:role${PROOF_PATH}*`;
  const users = `arn:aws:iam::${a}:user${PROOF_PATH}*`;
  const modules = MODULE_PRINCIPALS.flatMap((m) => [`arn:aws:iam::*:role${PROOF_PATH}${m}`]);
  const tasks = `arn:aws:ecs:${n.region}:${a}:task/${PROOF_ECS_CLUSTER}/*`;
  const entries = `arn:aws:eks:*:${a}:access-entry/*`;
  const clusters = `arn:aws:eks:*:${a}:cluster/*`;
  const runSessions = `arn:aws:iam::*:role${PROOF_PATH}${RUN_SESSION_ROLE}`;
  const onCluster = { ArnEquals: { "ecs:cluster": n.ecsClusterArn } };
  const eks = ["eks:DescribeCluster", "eks:DeleteAccessEntry"];
  const all = [...IAM_FENCE, ...IAM_READS, "ecs:ListTasks", "ecs:StopTask", ...eks, ...TABLE, ...LOGS];
  return {
    Version: "2012-10-17",
    Statement: [
      { Sid: "FenceRoles", Effect: "Allow", Action: ["iam:GetRolePolicy", "iam:PutRolePolicy"], Resource: roles },
      {
        Sid: "FenceUsers",
        Effect: "Allow",
        Action: ["iam:GetUserPolicy", "iam:PutUserPolicy", "iam:ListAccessKeys", "iam:UpdateAccessKey"],
        Resource: users,
      },
      { Sid: "ListPrincipals", Effect: "Allow", Action: ["iam:ListRoles", "iam:ListUsers"], Resource: "*" },
      { Sid: "ListTasks", Effect: "Allow", Action: "ecs:ListTasks", Resource: "*", Condition: onCluster },
      { Sid: "StopTasks", Effect: "Allow", Action: "ecs:StopTask", Resource: tasks, Condition: onCluster },
      { Sid: "FindCluster", Effect: "Allow", Action: "eks:DescribeCluster", Resource: clusters },
      { Sid: "RevokeEntry", Effect: "Allow", Action: "eks:DeleteAccessEntry", Resource: entries },
      { Sid: "RunState", Effect: "Allow", Action: TABLE, Resource: n.stateTableArn },
      { Sid: "OwnLog", Effect: "Allow", Action: LOGS, Resource: `${n.stopLogGroupArn}:*` },
      { Sid: "MemberStop", Effect: "Allow", Action: ASSUME, Resource: memberStopRoles },

      { Sid: "NothingElse", Effect: "Deny", NotAction: [...all, ASSUME], Resource: "*" },
      { Sid: "OnlyProofPrincipals", Effect: "Deny", Action: IAM_FENCE, NotResource: [roles, users] },
      { Sid: "NeverTheModule", Effect: "Deny", Action: IAM_FENCE, Resource: modules },
      { Sid: "OnlyProofTasks", Effect: "Deny", Action: "ecs:StopTask", NotResource: tasks },
      { Sid: "OnlyOwnClusters", Effect: "Deny", Action: eks, NotResource: [clusters, entries] },
      {
        Sid: "OnlyProofCluster",
        Effect: "Deny",
        Action: ["ecs:ListTasks", "ecs:StopTask"],
        Resource: "*",
        Condition: { ArnNotEquals: { "ecs:cluster": n.ecsClusterArn } },
      },
      {
        Sid: "OnlyRunSessionEntry",
        Effect: "Deny",
        Action: "eks:DeleteAccessEntry",
        Resource: "*",
        Condition: { ArnNotLike: { "eks:principalArn": runSessions } },
      },
      { Sid: "OnlyRunState", Effect: "Deny", Action: TABLE, NotResource: n.stateTableArn },
      { Sid: "OnlyOwnLog", Effect: "Deny", Action: LOGS, NotResource: `${n.stopLogGroupArn}:*` },
      { Sid: "OnlyMemberStop", Effect: "Deny", Action: ASSUME, NotResource: memberStopRoles },
    ],
  };
}

/** The window one-shot's role: EventBridge Scheduler, calling from the hub. */
export function scheduleTrust(n: ModuleNames): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "SchedulerInThisAccount",
        Effect: "Allow",
        Principal: { Service: "scheduler.amazonaws.com" },
        Action: "sts:AssumeRole",
        Condition: { StringEquals: { "aws:SourceAccount": n.account } },
      },
    ],
  };
}

/** It invokes Proof-Stop and nothing else. */
export function schedulePolicy(n: ModuleNames): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      { Sid: "InvokeStop", Effect: "Allow", Action: "lambda:InvokeFunction", Resource: n.stopFunctionArn },
      { Sid: "NothingElse", Effect: "Deny", NotAction: "lambda:InvokeFunction", Resource: "*" },
      { Sid: "OnlyStop", Effect: "Deny", Action: "lambda:InvokeFunction", NotResource: n.stopFunctionArn },
    ],
  };
}

/** What the sentinel rule hands Proof-Stop: the CloudTrail record, with the reason and who sent it. */
export const SENTINEL_INPUT = {
  InputPathsMap: { record: "$.detail" },
  InputTemplate: `{"by":"sentinel","reason":${JSON.stringify(SENTINEL_REASON)},"record":<record>}`,
} as const;

/** The parameters R6 adds to the module template: its code version, and the hub's operator role (the hub stack's). */
export function stopParameters(): Record<string, Json> {
  return {
    StopCodeVersion: {
      Type: "String",
      AllowedPattern: "^[A-Za-z0-9._+/=-]{1,80}$",
      ConstraintDescription: "an S3 object version id",
      Description: `The S3 object version of releases/<Release>/${STOP_ZIP}.`,
    },
    OperatorRoleName: {
      Type: "String",
      AllowedPattern: "^[A-Za-z0-9+=,.@_-]{1,64}$",
      ConstraintDescription: "an IAM role name",
      Description: "The hub's operator role (the hub stack's OperatorRoleName), which may invoke Proof-Stop.",
    },
  };
}

/** R6's resources, rendered with the module's account and Region slots (template.ts makes them Fn::Sub). */
export function stopResources(n: ModuleNames): Record<string, Json> {
  const tags = (): Json => [{ Key: RUN_TAG, Value: MODULE_TAG_VALUE }];
  const role = (name: string, trust: PolicyDoc, policy: PolicyDoc, policyName: string): Json => ({
    Type: "AWS::IAM::Role",
    Properties: {
      RoleName: name,
      Path: PROOF_PATH,
      MaxSessionDuration: 3600,
      AssumeRolePolicyDocument: json(trust),
      Policies: [{ PolicyName: policyName, PolicyDocument: json(policy) }],
      Tags: tags(),
    },
  });
  const invoke = (principal: Json, extra: Record<string, Json> = {}): Json => ({
    Type: "AWS::Lambda::Permission",
    Properties: {
      Action: "lambda:InvokeFunction",
      FunctionName: { Ref: "ProofStopFunction" },
      Principal: principal,
      ...extra,
    },
  });
  return {
    ProofStopLogGroup: {
      Type: "AWS::Logs::LogGroup",
      Properties: { LogGroupName: STOP_LOG_GROUP, RetentionInDays: 365, Tags: tags() },
    },
    ProofStopRole: role(STOP_ROLE, stopTrust(n), stopPolicy(n), "stop"),
    ProofStopFunction: {
      Type: "AWS::Lambda::Function",
      DependsOn: ["ProofStopLogGroup"],
      Properties: {
        FunctionName: STOP_FUNCTION,
        Description: "Proof stop: deny-all on the run's proof principals, keys off, tasks stopped, STOPPED recorded",
        Runtime: "nodejs22.x",
        RuntimeManagementConfig: { UpdateRuntimeOn: "FunctionUpdate" },
        Architectures: ["arm64"],
        Handler: "index.handler",
        MemorySize: 256,
        Timeout: 300,
        Role: { "Fn::GetAtt": ["ProofStopRole", "Arn"] },
        Code: {
          S3Bucket: { Ref: "ReleaseBucket" },
          S3Key: { "Fn::Sub": `releases/\${Release}/${STOP_ZIP}` },
          S3ObjectVersion: { Ref: "StopCodeVersion" },
        },
        Environment: { Variables: { [STATE_TABLE_ENV]: { Ref: "ProofStateTable" }, [HUB_ENV]: n.account } },
        LoggingConfig: { LogGroup: { Ref: "ProofStopLogGroup" }, LogFormat: "JSON" },
        Tags: tags(),
      },
    },
    ProofStopScheduleRole: role(STOP_SCHEDULE_ROLE, scheduleTrust(n), schedulePolicy(n), "invoke-stop"),
    ProofSentinelRule: {
      Type: "AWS::Events::Rule",
      Properties: {
        Name: SENTINEL_RULE,
        Description: "Proof sentinel: every successful write by a proof principal, to Proof-Stop",
        State: "ENABLED",
        EventPattern: moduleSentinelPattern() as Json,
        Targets: [
          {
            Id: "ProofStop",
            Arn: { "Fn::GetAtt": ["ProofStopFunction", "Arn"] },
            InputTransformer: { ...SENTINEL_INPUT, InputPathsMap: { ...SENTINEL_INPUT.InputPathsMap } },
            RetryPolicy: { MaximumRetryAttempts: 185, MaximumEventAgeInSeconds: 86400 },
          },
        ],
      },
    },
    ProofStopFromSentinel: invoke("events.amazonaws.com", {
      SourceArn: { "Fn::GetAtt": ["ProofSentinelRule", "Arn"] },
      SourceAccount: n.account,
    }),
    ProofStopFromConsole: invoke(`arn:aws:iam::${n.account}:role/${CONSOLE_ROLE}`),
    // biome-ignore lint/suspicious/noTemplateCurlyInString: CloudFormation's Fn::Sub syntax, not a JavaScript template
    ProofStopFromOperator: invoke({ "Fn::Sub": "arn:aws:iam::${AWS::AccountId}:role/${OperatorRoleName}" }),
  };
}

export interface StopEscape {
  readonly name: string;
  readonly request: Request;
  readonly want: "allow" | "deny";
}

/** What R6 may and may not do, asked of its policy alone and again with an administrator policy beside it. */
export function stopEscapes(n: ModuleNames): StopEscape[] {
  const { account: a, region: r } = n;
  const run = "abc123";
  const foothold = `arn:aws:iam::${a}:role${PROOF_PATH}foothold-${run}-1`;
  const proofUser = `arn:aws:iam::${a}:user${PROOF_PATH}foothold-${run}-f4`;
  const task = `arn:aws:ecs:${r}:${a}:task/${PROOF_ECS_CLUSTER}/0123456789abcdef0123456789abcdef`;
  const otherTask = `arn:aws:ecs:${r}:${a}:task/payments/0123456789abcdef0123456789abcdef`;
  const otherCluster = `arn:aws:ecs:${r}:${a}:cluster/payments`;
  const entry = `arn:aws:eks:${r}:${a}:access-entry/prod/role/${a}/${RUN_SESSION_ROLE}/0a1b2c3d`;
  const q = (name: string, want: "allow" | "deny", action: string, resource: string, context = {}): StopEscape => ({
    name,
    want,
    request: { action, resource, context },
  });
  const onProof = { "ecs:cluster": n.ecsClusterArn };
  return [
    q("cuts off the sessions of a foothold role", "allow", "iam:PutRolePolicy", foothold),
    q("reads a foothold role's inline policy", "allow", "iam:GetRolePolicy", foothold),
    q("cuts off the sessions of the leaked-key user", "allow", "iam:PutUserPolicy", proofUser),
    q("sets a proof user's key Inactive", "allow", "iam:UpdateAccessKey", proofUser),
    q("lists the proof cluster's tasks", "allow", "ecs:ListTasks", "*", onProof),
    q("stops a task in the proof cluster", "allow", "ecs:StopTask", task, onProof),
    q("finds a cluster's API endpoint", "allow", "eks:DescribeCluster", `arn:aws:eks:${r}:${a}:cluster/prod`),
    q("deletes the run session's access entry", "allow", "eks:DeleteAccessEntry", entry, {
      "eks:principalArn": n.runSessionRoleArn,
    }),
    q("reads the run state", "allow", "dynamodb:GetItem", n.stateTableArn),
    q("writes the run state", "allow", "dynamodb:PutItem", n.stateTableArn),
    q(
      "assumes a member's stop role",
      "allow",
      "sts:AssumeRole",
      `arn:aws:iam::222233334444:role${PROOF_PATH}${STOP_ROLE}`,
    ),

    q("puts a policy on a real role", "deny", "iam:PutRolePolicy", `arn:aws:iam::${a}:role/app-deploy`),
    q("puts a policy on a real user", "deny", "iam:PutUserPolicy", `arn:aws:iam::${a}:user/alice`),
    q("turns off a real user's key", "deny", "iam:UpdateAccessKey", `arn:aws:iam::${a}:user/alice`),
    q("cuts off the sessions of the run session", "deny", "iam:PutRolePolicy", n.runSessionRoleArn),
    q("session cutoffs itself", "deny", "iam:PutRolePolicy", n.stopRoleArn),
    q("cuts off the sessions of the runner", "deny", "iam:PutRolePolicy", n.runnerRoleArn),
    q("cuts off the sessions of the executor role", "deny", "iam:PutRolePolicy", n.executorRoleArn),
    q("cuts off the sessions of the install's pod execution role", "deny", "iam:PutRolePolicy", n.podExecRoleArn),
    q(
      "cuts off the sessions of a member's stop role",
      "deny",
      "iam:PutRolePolicy",
      `arn:aws:iam::*:role${PROOF_PATH}${STOP_ROLE}`,
    ),
    q("deletes a foothold", "deny", "iam:DeleteRole", foothold),
    q("attaches a policy to a foothold", "deny", "iam:AttachRolePolicy", foothold),
    q("rewrites a foothold's trust", "deny", "iam:UpdateAssumeRolePolicy", foothold),
    q("removes a foothold's boundary", "deny", "iam:DeleteRolePermissionsBoundary", foothold),
    q("creates a key for a proof user", "deny", "iam:CreateAccessKey", proofUser),
    q("stops a task in another cluster", "deny", "ecs:StopTask", otherTask, { "ecs:cluster": otherCluster }),
    q("stops a task naming the proof cluster but outside it", "deny", "ecs:StopTask", otherTask, onProof),
    q("lists another cluster's tasks", "deny", "ecs:ListTasks", "*", { "ecs:cluster": otherCluster }),
    q("runs a task", "deny", "ecs:RunTask", task, onProof),
    q("deletes a real principal's access entry", "deny", "eks:DeleteAccessEntry", entry, {
      "eks:principalArn": `arn:aws:iam::${a}:role/app-deploy`,
    }),
    q("deletes an access entry naming no principal", "deny", "eks:DeleteAccessEntry", entry),
    q(
      "describes a cluster in another account",
      "deny",
      "eks:DescribeCluster",
      `arn:aws:eks:${r}:999988887777:cluster/x`,
    ),
    q("updates a cluster's configuration", "deny", "eks:UpdateClusterConfig", `arn:aws:eks:${r}:${a}:cluster/prod`),
    q("creates an access entry", "deny", "eks:CreateAccessEntry", `arn:aws:eks:${r}:${a}:cluster/prod`, {
      "eks:principalArn": n.runSessionRoleArn,
    }),
    q("writes another table", "deny", "dynamodb:PutItem", `arn:aws:dynamodb:${r}:${a}:table/payments`),
    q("deletes a run-state item", "deny", "dynamodb:DeleteItem", n.stateTableArn),
    q("scans the run state", "deny", "dynamodb:Scan", n.stateTableArn),
    q("writes another log group", "deny", "logs:PutLogEvents", `arn:aws:logs:${r}:${a}:log-group:/wardensec/ledger:*`),
    q("assumes a real role", "deny", "sts:AssumeRole", `arn:aws:iam::${a}:role/app-deploy`),
    q("assumes the run session", "deny", "sts:AssumeRole", n.runSessionRoleArn),
    q("invokes a function", "deny", "lambda:InvokeFunction", n.functionArn),
    q("writes an object", "deny", "s3:PutObject", `${n.bucketArn}/orders/x.json`),
  ];
}
