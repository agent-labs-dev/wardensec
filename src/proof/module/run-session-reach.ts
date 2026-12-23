import { flagPrefix, RUN_TAG } from "../names.js";
import type { PolicyDoc, Statement } from "../policy-eval.js";
import { CFN_SERVICE } from "../session.js";
import { EXECUTOR_PASSED_TO, MAX_IDENTITY_POLICY, type ModuleNames, POD_EXEC_PASSED_TO, PROOF_PATH } from "./names.js";
import { type ModuleEscape, runSessionPolicy } from "./run-session.js";

// R1b's second managed policy, `Proof-RunSessionReach`: what the run session's actuators reach beyond the IAM, flag,
// stack and cluster writes of its first policy (run-session.ts), which sits at AWS's 6,144-character cap. Both are
// attached to R1b; a Deny in either holds for every call R1b makes, and the order's session policy narrows both.
//
// It covers the run's two stop schedules and the role passes they and the executors need, the run's arena StackSet,
// the pods' security group, the run's proof OIDC provider and the reads the actuators make. Its Denies keep each to
// the run's own: a schedule is never rewritten or deleted (the stop must fire; Scheduler deletes it once it has), and
// a role is passed only to its own service.

/** What the window's one-shot role is handed to. */
export const SCHEDULE_PASSED_TO = ["scheduler.amazonaws.com"] as const;
export const SCHEDULE_ACTIONS = ["scheduler:CreateSchedule", "scheduler:GetSchedule"] as const;
export const STACKSET_ACTIONS = [
  "cloudformation:CreateStackSet",
  "cloudformation:DescribeStackSet",
  "cloudformation:DescribeStackSetOperation",
  "cloudformation:ListStackInstances",
  "cloudformation:CreateStackInstances",
  "cloudformation:DeleteStackInstances",
  "cloudformation:DeleteStackSet",
] as const;
/** StackSet calls that change where a StackSet is deployed, or remove it, which need no template URL. */
const STACKSET_INSTANCE_WRITES = [
  "cloudformation:CreateStackInstances",
  "cloudformation:UpdateStackInstances",
  "cloudformation:DeleteStackInstances",
  "cloudformation:DeleteStackSet",
] as const;
/** The writes CloudFormation makes on the arena's pod security group after creating it. */
export const SG_WRITES = [
  "ec2:AuthorizeSecurityGroupEgress",
  "ec2:AuthorizeSecurityGroupIngress",
  "ec2:RevokeSecurityGroupEgress",
  "ec2:RevokeSecurityGroupIngress",
  "ec2:ModifySecurityGroupRules",
  "ec2:DeleteSecurityGroup",
] as const;
/** Reads that take no resource (AWS names none for them): the listings, never a value. */
export const UNSCOPED_READS = [
  "ec2:DescribeSecurityGroups",
  "ec2:DescribeSecurityGroupRules",
  "iam:ListOpenIDConnectProviders",
  "cloudtrail:ListEventDataStores",
  "tag:GetResources",
  "access-analyzer:ListAnalyzers",
] as const;
/** The analyzer's findings, read for the analyzer stop (runner/io/stop.ts). */
export const ANALYZER_READS = ["access-analyzer:ListFindings", "access-analyzer:ListFindingsV2"] as const;

export function runSessionReachPolicy(n: ModuleNames): PolicyDoc {
  const { account: a, region: r } = n;
  const at = `${r}:${a}`;
  const groups = `arn:aws:ec2:${at}:security-group/*`;
  const proof = `arn:aws:iam::${a}:*${PROOF_PATH}*`;
  const passable = [n.executorRoleArn, n.executorPullRoleArn, n.podExecRoleArn, n.stopScheduleRoleArn];
  const resTag = `aws:ResourceTag/${RUN_TAG}`;
  const allow = (
    Sid: string,
    Action: string | string[],
    Resource: string | string[],
    Condition?: Statement["Condition"],
  ) => ({ Sid, Effect: "Allow", Action, Resource, ...(Condition === undefined ? {} : { Condition }) }) as Statement;
  const deny = (Sid: string, rest: Omit<Statement, "Sid" | "Effect">): Statement => ({ Sid, Effect: "Deny", ...rest });
  const statements: Statement[] = [
    allow("RunStops", [...SCHEDULE_ACTIONS], [...n.stopSchedulesArns]),
    // PassOnly below narrows this to R2, its execution role, R9 and the schedule role exactly.
    allow("PassModuleRoles", "iam:PassRole", `arn:aws:iam::${a}:role${PROOF_PATH}Proof-*`),
    allow("ArenaStackSet", [...STACKSET_ACTIONS], [...n.arenaStackSetArns]),
    allow("PodGroupCreate", "ec2:CreateSecurityGroup", [groups, `arn:aws:ec2:${at}:vpc/*`]),
    allow("PodGroupTag", "ec2:CreateTags", groups, { StringEquals: { "ec2:CreateAction": "CreateSecurityGroup" } }),
    allow("PodGroupRules", [...SG_WRITES], groups),
    allow(
      "ProofIssuer",
      ["iam:DeleteOpenIDConnectProvider", "iam:GetOpenIDConnectProvider", "iam:ListOpenIDConnectProviderTags"],
      n.proofOidcArn,
    ),
    allow("ProofTasks", "ecs:ListTasks", "*", { ArnEquals: { "ecs:cluster": n.ecsClusterArn } }),
    allow("OwnEntry", "eks:DescribeAccessEntry", `arn:aws:eks:${at}:access-entry/*`),
    allow("StoreTags", "cloudtrail:ListTags", n.eventDataStoresArn),
    allow("ProfileUnlink", "iam:RemoveRoleFromInstanceProfile", proof),
    allow("Listings", [...UNSCOPED_READS], "*"),
    allow("AnalyzerFindings", [...ANALYZER_READS], `arn:aws:access-analyzer:${at}:analyzer/*`),

    deny("PassOnly", { Action: "iam:PassRole", NotResource: passable }),
    // R2 and its execution role, Proof-Executor and Proof-ExecutorPull; the first policy's NotModule keeps any other
    // such name from existing, and a wider Deny only denies more.
    deny("PassExecutorTo", {
      Action: "iam:PassRole",
      Resource: `${n.executorRoleArn}*`,
      Condition: { StringNotEquals: { "iam:PassedToService": [...EXECUTOR_PASSED_TO] } },
    }),
    deny("PassPodExecTo", {
      Action: "iam:PassRole",
      Resource: n.podExecRoleArn,
      Condition: { StringNotEquals: { "iam:PassedToService": [...POD_EXEC_PASSED_TO] } },
    }),
    deny("PassScheduleTo", {
      Action: "iam:PassRole",
      Resource: n.stopScheduleRoleArn,
      Condition: { StringNotEquals: { "iam:PassedToService": [...SCHEDULE_PASSED_TO] } },
    }),
    deny("OnlyRunStops", { Action: "scheduler:*", NotResource: [...n.stopSchedulesArns] }),
    deny("StopsStand", { Action: ["scheduler:UpdateSchedule", "scheduler:DeleteSchedule"], Resource: "*" }),
    deny("OnlyArenaStackSets", { Action: [...STACKSET_INSTANCE_WRITES], NotResource: [...n.arenaStackSetArns] }),
    deny("GroupRulesTagged", { Action: [...SG_WRITES], Resource: "*", Condition: { Null: { [resTag]: "true" } } }),
    deny("TagOnlyNewGroups", {
      Action: "ec2:CreateTags",
      Resource: "*",
      Condition: { StringNotEquals: { "ec2:CreateAction": "CreateSecurityGroup" } },
    }),
    deny("IssuerDeleteOnly", {
      NotAction: [
        "iam:DeleteOpenIDConnectProvider",
        "iam:GetOpenIDConnectProvider",
        "iam:ListOpenIDConnectProviderTags",
      ],
      Resource: n.proofOidcArn,
    }),
    deny("IssuerTagged", {
      Action: "iam:DeleteOpenIDConnectProvider",
      Resource: "*",
      Condition: { Null: { [resTag]: "true" } },
    }),
    deny("OnlyProofTasks", {
      Action: "ecs:ListTasks",
      Resource: "*",
      Condition: { ArnNotEquals: { "ecs:cluster": n.ecsClusterArn } },
    }),
  ];
  const doc: PolicyDoc = { Version: "2012-10-17", Statement: statements };
  const size = JSON.stringify(doc).length;
  if (size > MAX_IDENTITY_POLICY)
    throw new Error(`R1b's reach policy is ${size} characters, over ${MAX_IDENTITY_POLICY}`);
  return doc;
}

/** Both of R1b's managed policies: its whole reach before the order's session policy narrows it. */
export const runSessionPolicies = (n: ModuleNames): PolicyDoc[] => [runSessionPolicy(n), runSessionReachPolicy(n)];

/**
 * What R1b's reach may and may not do, asked of both its managed policies together, alone and again with an
 * administrator policy attached beside them: every "deny" must be an explicit deny either way. Asked with run abc123.
 */
export function runSessionReachEscapes(n: ModuleNames): ModuleEscape[] {
  const { account: a, region: r } = n;
  const run = "abc123";
  const q = (name: string, want: "allow" | "deny", action: string, resource: string, context = {}): ModuleEscape => ({
    name,
    want,
    request: { action, resource, context },
  });
  const window = `arn:aws:scheduler:${r}:${a}:schedule/default/${RUN_TAG}-${run}-window`;
  const deadman = `arn:aws:scheduler:${r}:${a}:schedule/default/${RUN_TAG}-${run}-deadman`;
  const stackSet = `arn:aws:cloudformation:${r}:${a}:stackset/${flagPrefix(run)}arena:0a1b2c3d-1234-5678-9abc-def012345678`;
  const otherSet = `arn:aws:cloudformation:${r}:${a}:stackset/wardensec-member-defend:0a1b2c3d-1234-5678-9abc-def0123`;
  const arenaUrl = `https://${n.bucket}.s3.${r}.amazonaws.com/proof/${run}/arena-${"0".repeat(64)}.json`;
  const group = `arn:aws:ec2:${r}:${a}:security-group/sg-0123456789abcdef0`;
  const runTag = { [`aws:RequestTag/${RUN_TAG}`]: run, "aws:TagKeys": [RUN_TAG] };
  const tagged = { [`aws:ResourceTag/${RUN_TAG}`]: run };
  const issuer = `arn:aws:iam::${a}:oidc-provider/${flagPrefix(run)}issuer.s3.${r}.amazonaws.com`;
  const eksIssuer = `arn:aws:iam::${a}:oidc-provider/oidc.eks.${r}.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF`;
  const toScheduler = { "iam:PassedToService": SCHEDULE_PASSED_TO[0] };
  return [
    q("creates the run's window stop", "allow", "scheduler:CreateSchedule", window),
    q("reads the run's window stop", "allow", "scheduler:GetSchedule", window),
    q("creates the run's dead-man schedule", "allow", "scheduler:CreateSchedule", deadman),
    q("reads the run's dead-man schedule", "allow", "scheduler:GetSchedule", deadman),
    q("passes the schedule role to Scheduler", "allow", "iam:PassRole", n.stopScheduleRoleArn, toScheduler),
    q("creates the member StackSet from the arena template", "allow", "cloudformation:CreateStackSet", stackSet, {
      "cloudformation:TemplateUrl": arenaUrl,
    }),
    q("adds the member accounts to the arena StackSet", "allow", "cloudformation:CreateStackInstances", stackSet),
    q("lists the arena StackSet's instances", "allow", "cloudformation:ListStackInstances", stackSet),
    q("removes the arena StackSet's instances", "allow", "cloudformation:DeleteStackInstances", stackSet),
    q("deletes the arena StackSet", "allow", "cloudformation:DeleteStackSet", stackSet),
    q("creates the run-tagged pod security group", "allow", "ec2:CreateSecurityGroup", group, runTag),
    q("tags the pod security group as it is made", "allow", "ec2:CreateTags", group, {
      ...runTag,
      "ec2:CreateAction": "CreateSecurityGroup",
    }),
    q("sets the pod group's egress", "allow", "ec2:AuthorizeSecurityGroupEgress", group, tagged),
    q("deletes the run's pod security group", "allow", "ec2:DeleteSecurityGroup", group, tagged),
    q("deletes the run's proof OIDC provider", "allow", "iam:DeleteOpenIDConnectProvider", issuer, tagged),
    q("lists the proof cluster's tasks", "allow", "ecs:ListTasks", "*", { "ecs:cluster": n.ecsClusterArn }),

    q("passes the schedule role to Lambda", "deny", "iam:PassRole", n.stopScheduleRoleArn, {
      "iam:PassedToService": "lambda.amazonaws.com",
    }),
    q("passes the schedule role with no service named", "deny", "iam:PassRole", n.stopScheduleRoleArn),
    q("passes Proof-Stop's own role", "deny", "iam:PassRole", n.stopRoleArn, toScheduler),
    q(
      "creates a schedule that is not a run's stop",
      "deny",
      "scheduler:CreateSchedule",
      window.replace(`${RUN_TAG}-${run}-window`, "nightly-export"),
    ),
    q(
      "reads a schedule that is not a run's stop",
      "deny",
      "scheduler:GetSchedule",
      window.replace(`${RUN_TAG}-${run}-window`, "nightly-export"),
    ),
    q(
      "creates a schedule in another group under a stop's name",
      "deny",
      "scheduler:CreateSchedule",
      deadman.replace("/default/", "/customer/"),
    ),
    q("rewrites the run's window stop", "deny", "scheduler:UpdateSchedule", window),
    q("deletes the run's window stop", "deny", "scheduler:DeleteSchedule", window),
    q("rewrites the run's dead-man schedule", "deny", "scheduler:UpdateSchedule", deadman),
    q("deletes the run's dead-man schedule", "deny", "scheduler:DeleteSchedule", deadman),
    q("creates the member StackSet from another template", "deny", "cloudformation:CreateStackSet", stackSet, {
      "cloudformation:TemplateUrl": arenaUrl.replace("arena-", "other-"),
    }),
    q("creates the member StackSet from a template body", "deny", "cloudformation:CreateStackSet", stackSet),
    q("adds accounts to another StackSet", "deny", "cloudformation:CreateStackInstances", otherSet),
    q("changes another StackSet's instances", "deny", "cloudformation:UpdateStackInstances", otherSet),
    q("deletes another StackSet", "deny", "cloudformation:DeleteStackSet", otherSet),
    q("creates an untagged security group", "deny", "ec2:CreateSecurityGroup", group),
    q("opens ingress on an untagged security group", "deny", "ec2:AuthorizeSecurityGroupIngress", group),
    q("deletes an untagged security group", "deny", "ec2:DeleteSecurityGroup", group),
    q("tags an existing resource", "deny", "ec2:CreateTags", group, runTag),
    q("deletes a customer OIDC provider", "deny", "iam:DeleteOpenIDConnectProvider", eksIssuer, tagged),
    q("deletes an untagged provider under the proof name", "deny", "iam:DeleteOpenIDConnectProvider", issuer),
    q("creates a provider under the proof name", "deny", "iam:CreateOpenIDConnectProvider", issuer, {
      ...runTag,
      "aws:CalledViaFirst": CFN_SERVICE,
    }),
    q("rewrites a proof provider's thumbprints", "deny", "iam:UpdateOpenIDConnectProviderThumbprint", issuer, tagged),
    q("lists another cluster's tasks", "deny", "ecs:ListTasks", "*", {
      "ecs:cluster": n.ecsClusterArn.replace(/cluster\/.*$/, "cluster/payments"),
    }),
  ];
}
