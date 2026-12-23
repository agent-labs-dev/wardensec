import type { PolicyDoc } from "../policy-eval.js";
import type { DrillNames } from "./names.js";

// The least a customer grants the person who runs the drill, as data: the plan prints it, and a test asks the policy
// evaluator every call the drill makes with it (allowed) and the nearest calls it must not make (refused). It names one
// run, so it is granted per run, beside the access the person already uses to read Warden's authority ledger.

/** Defend's ledger under an install's state bucket (verifier/store.ts: `wardensec/<install>/defend/`). */
const LEDGER_PREFIX = "wardensec/wardensec/defend/";

export function launcherPolicy(n: DrillNames, stateBucket: string): PolicyDoc {
  const p = n.partition;
  const stack = `${n.stack_id_prefix}*`;
  const changeSet = `arn:${p}:cloudformation:${n.region}:${n.account}:changeSet/${n.stack}-create/*`;
  const bucket = `arn:${p}:s3:::${stateBucket}`;
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "TheRunsStackOnly",
        Effect: "Allow",
        Action: [
          "cloudformation:CreateChangeSet",
          "cloudformation:DescribeChangeSet",
          "cloudformation:ExecuteChangeSet",
          "cloudformation:DeleteChangeSet",
          "cloudformation:DescribeStacks",
          "cloudformation:ListStackResources",
          "cloudformation:DeleteStack",
        ],
        Resource: [stack, changeSet],
      },
      {
        // CloudFormation makes and deletes the caller role and the boundary with the person's own session.
        Sid: "TheRunsRoleAndBoundaryThroughCloudFormationOnly",
        Effect: "Allow",
        Action: [
          "iam:CreateRole",
          "iam:GetRole",
          "iam:PutRolePolicy",
          "iam:GetRolePolicy",
          "iam:DeleteRolePolicy",
          "iam:ListRolePolicies",
          "iam:ListAttachedRolePolicies",
          "iam:ListInstanceProfilesForRole",
          "iam:DeleteRole",
          "iam:CreatePolicy",
          "iam:GetPolicy",
          "iam:ListPolicyVersions",
          "iam:DeletePolicy",
        ],
        Resource: [n.role_arns, n.policy_arns],
        Condition: { "ForAnyValue:StringEquals": { "aws:CalledVia": "cloudformation.amazonaws.com" } },
      },
      {
        Sid: "AssumeTheRunsCaller",
        Effect: "Allow",
        Action: ["sts:AssumeRole", "sts:SetSourceIdentity"],
        Resource: n.caller_role_arn,
      },
      {
        Sid: "ReadBackAndDeleteTheRunsUsers",
        Effect: "Allow",
        Action: [
          "iam:GetUser",
          "iam:ListAccessKeys",
          "iam:ListAttachedUserPolicies",
          "iam:DeleteAccessKey",
          "iam:DeleteUser",
        ],
        Resource: n.user_arns,
      },
      {
        Sid: "ReadBackAndDeleteTheRunsRoles",
        Effect: "Allow",
        Action: ["iam:GetRole", "iam:ListAttachedRolePolicies", "iam:DeleteRole"],
        Resource: n.role_arns,
      },
      {
        // Leftovers of earlier runs, IAM's quota headroom and other drill stacks: lists IAM does not narrow by name.
        Sid: "LeftoverAndQuotaLists",
        Effect: "Allow",
        Action: [
          "iam:ListUsers",
          "iam:ListRoles",
          "iam:ListPolicies",
          "iam:GetAccountSummary",
          "cloudformation:ListStacks",
        ],
        Resource: "*",
      },
      { Sid: "TrailLookups", Effect: "Allow", Action: "cloudtrail:LookupEvents", Resource: "*" },
      {
        Sid: "ListDefendsLedger",
        Effect: "Allow",
        Action: ["s3:ListBucket", "s3:ListBucketVersions"],
        Resource: bucket,
        Condition: { StringLike: { "s3:prefix": `${LEDGER_PREFIX}*` } },
      },
      {
        Sid: "ReadDefendsLedger",
        Effect: "Allow",
        Action: ["s3:GetObject", "s3:GetObjectVersion"],
        Resource: `${bucket}/${LEDGER_PREFIX}*`,
      },
    ],
  };
}
