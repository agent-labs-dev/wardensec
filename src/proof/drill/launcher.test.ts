import { describe, expect, it } from "vitest";
import { evaluate, type Request } from "../policy-eval.js";
import { launcherPolicy } from "./launcher.js";
import { render } from "./render.js";

// The least the person running a drill needs, asked of the policy evaluator: every call the drill makes with the
// person's session is allowed, and the nearest calls outside the run are refused.

const ACCOUNT = "111122223333";
const r = render({
  run: "q4m8x2k7",
  partition: "aws",
  account: ACCOUNT,
  region: "eu-west-1",
  launcher_role_arn: `arn:aws:iam::${ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef`,
  not_before: "2026-12-01T16:00:00Z",
  expires: "2026-12-01T19:00:00Z",
});
const n = r.names;
const policy = launcherPolicy(n, "wardensec-state-111122223333");
const iam = `arn:aws:iam::${ACCOUNT}`;
const stack = `${n.stack_id_prefix}0f1e2d3c-0000-4000-8000-000000000001`;
const changeSet = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:changeSet/${n.stack}-create/0f1e2d3c-0000-4000-8000-0000000000aa`;
const viaCfn = { "aws:CalledVia": ["cloudformation.amazonaws.com"] };
const ask = (action: string, resource: string, context: Request["context"] = {}) =>
  evaluate({ identity: [policy], boundary: null }, { action, resource, context });

describe("the policy a customer grants the person running the drill", () => {
  it("allows every call the drill makes with the person's session", () => {
    const allowed: [string, string, Request["context"]?][] = [
      ...[
        "CreateChangeSet",
        "DescribeChangeSet",
        "ExecuteChangeSet",
        "DeleteChangeSet",
        "DescribeStacks",
        "ListStackResources",
        "DeleteStack",
      ].flatMap((a): [string, string][] => [
        [`cloudformation:${a}`, stack],
        [`cloudformation:${a}`, changeSet],
      ]),
      ["iam:CreateRole", n.caller_role_arn, viaCfn],
      ["iam:PutRolePolicy", n.caller_role_arn, viaCfn],
      ["iam:DeleteRole", n.caller_role_arn, viaCfn],
      ["iam:CreatePolicy", n.boundary_arn, viaCfn],
      ["iam:DeletePolicy", n.boundary_arn, viaCfn],
      ["sts:AssumeRole", n.caller_role_arn],
      ["sts:SetSourceIdentity", n.caller_role_arn],
      ["iam:ListAccessKeys", n.userArn(n.decoyUser(3))],
      ["iam:DeleteAccessKey", n.userArn(n.decoyUser(3))],
      ["iam:DeleteUser", n.userArn(n.decoyUser(3))],
      ["iam:GetUser", n.userArn(n.decoyUser(3))],
      ["iam:ListAttachedUserPolicies", n.userArn(n.decoyUser(3))],
      ["iam:GetRole", n.roleArn(n.decoyRole(1))],
      ["iam:GetRole", n.caller_role_arn],
      ["iam:ListAttachedRolePolicies", n.roleArn(n.decoyRole(1))],
      ["iam:DeleteRole", n.roleArn(n.decoyRole(1))],
      ["iam:ListUsers", "*"],
      ["iam:ListRoles", "*"],
      ["iam:ListPolicies", "*"],
      ["iam:GetAccountSummary", "*"],
      ["cloudformation:ListStacks", "*"],
      ["cloudtrail:LookupEvents", "*"],
      [
        "s3:ListBucketVersions",
        "arn:aws:s3:::wardensec-state-111122223333",
        { "s3:prefix": "wardensec/wardensec/defend/" },
      ],
      [
        "s3:GetObjectVersion",
        "arn:aws:s3:::wardensec-state-111122223333/wardensec/wardensec/defend/ledger/000000000001",
      ],
    ];
    for (const [a, res, ctx] of allowed) expect(ask(a, res, ctx), `${a} ${res}`).toBe("allow");
  });

  it("refuses the nearest calls outside the run", () => {
    const other = `arn:aws:cloudformation:eu-west-1:${ACCOUNT}:stack/payments-prod/0f1e2d3c-0000-4000-8000-000000000002`;
    const refused: [string, string, Request["context"]?][] = [
      ["cloudformation:DeleteStack", other],
      ["cloudformation:CreateChangeSet", other.replace("payments-prod", "wd-drill-zz11yy22")],
      // IAM writes only through CloudFormation, and only under the run's path.
      ["iam:CreateRole", n.caller_role_arn],
      ["iam:CreateRole", `${iam}:role/deploy-pipeline`, viaCfn],
      ["iam:PutRolePolicy", `${iam}:role/wardensec/Wardensec-Hub`, viaCfn],
      ["iam:CreateUser", n.userArn(n.decoyUser(0)), viaCfn],
      ["iam:AttachRolePolicy", n.caller_role_arn, viaCfn],
      ["sts:AssumeRole", `${iam}:role/deploy-pipeline`],
      ["iam:DeleteUser", `${iam}:user/alice`],
      ["iam:DeleteAccessKey", `${iam}:user/alice`],
      ["iam:DeleteRole", `${iam}:role/deploy-pipeline`],
      ["iam:DetachRolePolicy", n.roleArn(n.decoyRole(1))],
      ["iam:DetachUserPolicy", n.userArn(n.decoyUser(1))],
      ["iam:GetAccountAuthorizationDetails", "*"],
      ["s3:ListBucket", "arn:aws:s3:::wardensec-state-111122223333", { "s3:prefix": "wardensec/wardensec/" }],
      ["s3:GetObject", "arn:aws:s3:::wardensec-state-111122223333/wardensec/wardensec/secrets/x"],
      ["s3:PutObject", "arn:aws:s3:::wardensec-state-111122223333/wardensec/wardensec/defend/head.json"],
    ];
    for (const [a, res, ctx] of refused) expect(ask(a, res, ctx), `${a} ${res}`).not.toBe("allow");
  });
});
