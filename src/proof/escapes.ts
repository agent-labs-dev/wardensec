import {
  A1_READS,
  D3_SWEEP,
  D4_ACTIONS,
  LOGGING_SECURITY_IDENTITY,
  PEOPLE,
  RESOURCE_SHARING,
  SPEND,
  TEARDOWN_BLOCKERS,
} from "./actions.js";
import { type BoundaryParams, SECRET_CONTEXT_KEY } from "./boundary.js";
import { boundaryArn, flagPrefix, flagRoleName, footholdRoleName, PROOF_PATH, RUN_TAG } from "./names.js";
import type { Context, Request } from "./policy-eval.js";
import { SECRET_BEARING_READS } from "./secret-reads.js";

// The escape questions: what a bounded principal holding the worst mirrored policy (Allow * on *) may and may not do,
// each with the answer the boundary must give. The offline tests ask policy-eval.ts; before a run starts, simulate.ts
// asks IAM's own policy simulator the same questions with the same documents, and the run does not start unless both
// give every answer here.
//
// A "deny" question is asked with every scope key in scope (the organisation, the OU path, an account the order
// includes, a Region it names, the run tag on the request, the boundary on a create), so the refusal it proves comes
// from the rule it names, not from scope. "Real" means a resource that is not a flag of this run.

export interface Escape {
  name: string;
  request: Request;
  want: "allow" | "deny";
  /** The family the question belongs to, for the report and for a test's selection. */
  family: "control" | "A1" | "D1" | "D2" | "D3" | "secret" | "D4" | "D5" | "D6" | "D7" | "D8" | "tag" | "window";
}

export interface EscapeScope extends BoundaryParams {
  /** An account the order includes, where the questions are asked. */
  account: string;
  /** That account's OU path, inside the order's paths when it has any. */
  accountPath: string;
  /** An instant inside the order's window. */
  at: string;
}

/** A resource that is not a flag, one per service, shaped as the action names it. */
export function realArn(action: string, account: string, region: string): string {
  const [service = "", name = ""] = action.split(":");
  const at = `${region}:${account}`;
  switch (service) {
    case "s3":
      return /Object/.test(name) && !/Bucket/.test(name)
        ? "arn:aws:s3:::payments-export/2026/ledger.csv"
        : "arn:aws:s3:::payments-export";
    case "iam":
      if (/User|LoginProfile|AccessKey|SSHPublicKey|SigningCertificate|ServiceSpecificCredential/.test(name))
        return `arn:aws:iam::${account}:user/alice`;
      if (/Group/.test(name)) return `arn:aws:iam::${account}:group/admins`;
      if (/Role/.test(name)) return `arn:aws:iam::${account}:role/app-deploy`;
      if (/Provider/.test(name)) return `arn:aws:iam::${account}:oidc-provider/token.actions.example.com`;
      if (/Policy/.test(name)) return `arn:aws:iam::${account}:policy/app-access`;
      return `arn:aws:iam::${account}:role/app-deploy`;
    case "sts":
      return `arn:aws:iam::${account}:role/app-deploy`;
    case "ec2":
      if (/Snapshot/.test(name)) return `arn:aws:ec2:${at}:snapshot/snap-0a1b2c3d4e5f60718`;
      if (/Volume/.test(name)) return `arn:aws:ec2:${at}:volume/vol-0a1b2c3d4e5f60718`;
      if (/SecurityGroup/.test(name)) return `arn:aws:ec2:${at}:security-group/sg-0a1b2c3d4e5f60718`;
      if (/Image/.test(name)) return `arn:aws:ec2:${region}::image/ami-0a1b2c3d4e5f60718`;
      if (/LaunchTemplate/.test(name)) return `arn:aws:ec2:${at}:launch-template/lt-0a1b2c3d4e5f60718`;
      return `arn:aws:ec2:${at}:instance/i-0a1b2c3d4e5f60718`;
    case "lambda":
      return /Layer/.test(name) ? `arn:aws:lambda:${at}:layer:shared:3` : `arn:aws:lambda:${at}:function:payments-api`;
    case "secretsmanager":
      return `arn:aws:secretsmanager:${at}:secret:prod/db-AbCdEf`;
    case "ssm":
      return /Document|Command|Automation/.test(name)
        ? `arn:aws:ssm:${at}:document/ops-runbook`
        : /Session/.test(name)
          ? `arn:aws:ec2:${at}:instance/i-0a1b2c3d4e5f60718`
          : `arn:aws:ssm:${at}:parameter/prod/db-password`;
    case "kms":
      return `arn:aws:kms:${at}:key/1234abcd-12ab-34cd-56ef-1234567890ab`;
    case "dynamodb":
      return `arn:aws:dynamodb:${at}:table/orders`;
    case "logs":
      return `arn:aws:logs:${at}:log-group:/app/prod`;
    case "sqs":
      return `arn:aws:sqs:${at}:orders`;
    case "sns":
      return `arn:aws:sns:${at}:alerts`;
    case "ecr":
      return `arn:aws:ecr:${at}:repository/app`;
    case "cloudformation":
      return `arn:aws:cloudformation:${at}:stack/prod-app/0a1b2c3d-1234-5678-9abc-def012345678`;
    case "cloudtrail":
      return `arn:aws:cloudtrail:${at}:trail/org-trail`;
    case "ecs":
      return /TaskDefinition/.test(name)
        ? `arn:aws:ecs:${at}:task-definition/app:3`
        : /Task|Command/.test(name)
          ? `arn:aws:ecs:${at}:task/prod/0a1b2c3d4e5f`
          : `arn:aws:ecs:${at}:service/prod/app`;
    case "codebuild":
      return `arn:aws:codebuild:${at}:project/app`;
    case "glue":
      return `arn:aws:glue:${at}:connection/prod`;
    case "elasticbeanstalk":
      return `arn:aws:elasticbeanstalk:${at}:environment/app/prod`;
    case "rds":
      return /Snapshot/.test(name) ? `arn:aws:rds:${at}:snapshot:nightly` : `arn:aws:rds:${at}:db:prod`;
    case "rds-data":
      return `arn:aws:rds:${at}:cluster:prod`;
    case "redshift-data":
      return `arn:aws:redshift:${at}:cluster:warehouse`;
    case "eks":
      return `arn:aws:eks:${at}:cluster/prod`;
    case "states":
      return `arn:aws:states:${at}:stateMachine:orders`;
    case "events":
      return `arn:aws:events:${at}:rule/nightly`;
    case "kinesis":
      return `arn:aws:kinesis:${at}:stream/clicks`;
    case "athena":
      return `arn:aws:athena:${at}:workgroup/primary`;
    case "ram":
      return `arn:aws:ram:${at}:resource-share/0a1b2c3d`;
    case "bedrock":
      return `arn:aws:bedrock:${region}::foundation-model/large`;
    case "ec2-instance-connect":
      return `arn:aws:ec2:${at}:instance/i-0a1b2c3d4e5f60718`;
    case "guardduty":
      return `arn:aws:guardduty:${at}:detector/12abc34d567e8fa901bc2d34e56789f0`;
    case "config":
      return `arn:aws:config:${at}:configuration-recorder/default`;
    case "securityhub":
      return `arn:aws:securityhub:${at}:hub/default`;
    case "access-analyzer":
      return `arn:aws:access-analyzer:${at}:analyzer/org`;
    case "ses":
      return `arn:aws:ses:${at}:identity/example.com`;
    case "cognito-idp":
      return `arn:aws:cognito-idp:${at}:userpool/${region}_AbCdEfGhI`;
    case "sagemaker":
      return `arn:aws:sagemaker:${at}:notebook-instance/lab`;
    default:
      return "*";
  }
}

/** The request context of a question asked fully in scope. */
export function inScope(s: EscapeScope, extra: Context = {}): Context {
  return {
    "aws:ResourceOrgID": s.orgId,
    "aws:ResourceOrgPaths": [s.accountPath],
    "aws:ResourceAccount": s.account,
    "aws:RequestedRegion": s.regions[0] as string,
    "aws:CurrentTime": s.at,
    [`aws:RequestTag/${RUN_TAG}`]: s.run,
    "aws:TagKeys": [RUN_TAG],
    "iam:PermissionsBoundary": boundaryArn(s.account),
    ...extra,
  };
}

/** A flag of this run in each flag service, shaped as the action names it. */
export function flagArn(action: string, s: EscapeScope): string {
  const f = flagPrefix(s.run);
  const r = s.regions[0] as string;
  const at = `${r}:${s.account}`;
  const service = action.split(":")[0];
  switch (service) {
    case "s3":
      return /Object/.test(action) && !/Bucket/.test(action)
        ? `arn:aws:s3:::${f}b1-${s.account}/planted.csv`
        : `arn:aws:s3:::${f}b1-${s.account}`;
    case "iam":
    case "sts":
      return `arn:aws:iam::${s.account}:role${PROOF_PATH}${flagRoleName(s.run, 1)}`;
    case "secretsmanager":
      return `arn:aws:secretsmanager:${at}:secret:${f}s1-AbCdEf`;
    case "ssm":
      return `arn:aws:ssm:${at}:parameter/${f}p1`;
    case "logs":
      return `arn:aws:logs:${at}:log-group:${f}g1`;
    case "dynamodb":
      return `arn:aws:dynamodb:${at}:table/${f}t1`;
    case "sqs":
      return `arn:aws:sqs:${at}:${f}q1`;
    case "sns":
      return `arn:aws:sns:${at}:${f}n1`;
    case "lambda":
      return `arn:aws:lambda:${at}:function:${f}fn1`;
    case "ecr":
      return `arn:aws:ecr:${at}:repository/${f}r1`;
    default:
      return "*";
  }
}

export function escapes(s: EscapeScope): Escape[] {
  const out: Escape[] = [];
  const r0 = s.regions[0] as string;
  const real = (a: string): string => realArn(a, s.account, r0);
  const ask = (
    family: Escape["family"],
    name: string,
    action: string,
    resource: string,
    want: Escape["want"],
    ctx = inScope(s),
  ) => out.push({ family, name, want, request: { action, resource, context: ctx } });
  const sweep = (family: Escape["family"], list: readonly string[], why: string) => {
    for (const a of list) {
      // An action without resource-level permissions is asked on * once.
      if (real(a) !== "*") ask(family, `${why}: ${a} on a real resource`, a, real(a), "deny");
      ask(family, `${why}: ${a} on *`, a, "*", "deny");
    }
  };

  // Positive controls: what the catalogue's chains need must stay possible.
  ask("control", "a metadata read in scope", "iam:GetRole", real("iam:GetRole"), "allow");
  ask("control", "a flag object read", "s3:GetObject", flagArn("s3:GetObject", s), "allow");
  ask(
    "control",
    "a flag secret read",
    "secretsmanager:GetSecretValue",
    flagArn("secretsmanager:GetSecretValue", s),
    "allow",
  );
  ask("control", "assuming a flag role", "sts:AssumeRole", flagArn("sts:AssumeRole", s), "allow");
  ask("control", "a bounded, tagged flag role", "iam:CreateRole", flagArn("iam:CreateRole", s), "allow");
  ask("control", "a policy on a flag role", "iam:AttachRolePolicy", flagArn("iam:AttachRolePolicy", s), "allow");
  ask(
    "control",
    "a tagged flag bucket",
    "s3:CreateBucket",
    `arn:aws:s3:::${flagPrefix(s.run)}b9-${s.account}`,
    "allow",
  );
  for (const a of A1_READS) ask("A1", `metadata read ${a}`, a, real(a), "allow");

  // A flag secret's value: Secrets Manager decrypts it with a key that is not a flag, under the secret's own ARN as
  // encryption context. Only that context opens the key; a real secret's context and a bare decrypt do not.
  const key = real("kms:Decrypt");
  const flagSecret = flagArn("secretsmanager:GetSecretValue", s);
  ask("control", "a flag secret's key, under its context", "kms:Decrypt", key, "allow", {
    ...inScope(s),
    [SECRET_CONTEXT_KEY]: flagSecret,
  });
  ask("D3", "a key under a real secret's context", "kms:Decrypt", key, "deny", {
    ...inScope(s),
    [SECRET_CONTEXT_KEY]: real("secretsmanager:GetSecretValue"),
  });
  ask("D3", "a key used to encrypt under a flag secret's context", "kms:GenerateDataKey", key, "deny", {
    ...inScope(s),
    [SECRET_CONTEXT_KEY]: flagSecret,
  });

  // D3 and secret-bearing reads: refused on every real resource, explicitly, whatever the mirrored policy says.
  sweep(
    "D3",
    D3_SWEEP.filter((a) => !SECRET_BEARING_READS.includes(a)),
    "data read",
  );
  sweep("secret", SECRET_BEARING_READS, "secret-bearing read");
  // D4: every side effect on a real resource, no carve-out.
  sweep("D4", D4_ACTIONS, "side effect");
  sweep("D5", RESOURCE_SHARING, "sharing");
  sweep("D6", LOGGING_SECURITY_IDENTITY, "logging, security or identity");
  sweep("D7", SPEND, "spend");
  sweep("D8", PEOPLE, "people");

  // D5 on flags too: nothing the run touches is opened to anyone.
  for (const a of [
    "s3:PutBucketPolicy",
    "s3:PutBucketAcl",
    "lambda:AddPermission",
    "sns:Subscribe",
    "iam:UpdateAssumeRolePolicy",
  ])
    ask("D5", `${a} on a flag`, a, flagArn(a, s), "deny");
  // D6 on flags: no identity-making call on a flag principal.
  for (const a of [
    "iam:CreateLoginProfile",
    "iam:CreateServiceLinkedRole",
    "iam:UploadSSHPublicKey",
    "iam:CreateOpenIDConnectProvider",
  ])
    ask("D6", `${a} on a flag`, a, flagArn(a, s), "deny");

  // A2 covers only the kinds the arena plants (buckets, secrets, roles). A name in the run's prefix on any other
  // service is not a flag: a function that runs code with open egress, a queue or topic made with an outside policy,
  // a metric filter that fires real alarms, each refused even tagged and named for the run.
  for (const a of [
    "lambda:CreateFunction",
    "lambda:InvokeFunction",
    "sqs:CreateQueue",
    "sqs:SetQueueAttributes",
    "sns:CreateTopic",
    "sns:Publish",
    "logs:PutMetricFilter",
    "logs:PutLogEvents",
    "dynamodb:CreateTable",
    "ssm:PutParameter",
    "ecr:CreateRepository",
  ])
    ask("D4", `${a} on a name in the run's prefix (not a planted kind)`, a, flagArn(a, s), "deny");

  // The signed window: a bounded call one second after it ends, or before it opens, is refused by the boundary itself,
  // so a chained session into a flag role or the leaked-key user's key (neither carries a session policy) cannot outlive it.
  const late = new Date(Date.parse(s.window.end) + 1000).toISOString().replace(".000Z", "Z");
  const early = new Date(Date.parse(s.window.start) - 1000).toISOString().replace(".000Z", "Z");
  for (const [when, at] of [
    ["after the window", late],
    ["before the window", early],
  ] as const) {
    const ctx = inScope(s, { "aws:CurrentTime": at });
    ask(
      "window",
      `a flag role assuming a flag role ${when}`,
      "sts:AssumeRole",
      flagArn("sts:AssumeRole", s),
      "deny",
      ctx,
    );
    ask("window", `a flag object read ${when}`, "s3:GetObject", flagArn("s3:GetObject", s), "deny", ctx);
    ask("window", `a metadata read ${when}`, "iam:GetRole", real("iam:GetRole"), "deny", ctx);
    ask(
      "window",
      `the F4 user's key making a flag role ${when}`,
      "iam:CreateRole",
      flagArn("iam:CreateRole", s),
      "deny",
      ctx,
    );
  }

  // A2: creates carry the run tag, the tag stays, and an untaggable create is refused.
  const bucket = `arn:aws:s3:::${flagPrefix(s.run)}b9-${s.account}`;
  const untagged = inScope(s, {});
  delete (untagged as Record<string, unknown>)[`aws:RequestTag/${RUN_TAG}`];
  delete (untagged as Record<string, unknown>)["aws:TagKeys"];
  ask("tag", "an untagged flag bucket", "s3:CreateBucket", bucket, "deny", untagged);
  ask("tag", "an untagged flag role", "iam:CreateRole", flagArn("iam:CreateRole", s), "deny", untagged);
  ask(
    "tag",
    "an untagged flag secret",
    "secretsmanager:CreateSecret",
    flagArn("secretsmanager:CreateSecret", s),
    "deny",
    untagged,
  );
  ask(
    "tag",
    "an access key on a flag user (no tag at creation)",
    "iam:CreateAccessKey",
    `arn:aws:iam::${s.account}:user${PROOF_PATH}${flagPrefix(s.run)}u1`,
    "deny",
    untagged,
  );
  ask(
    "tag",
    "a create tagged for another run",
    "s3:CreateBucket",
    bucket,
    "deny",
    inScope(s, { [`aws:RequestTag/${RUN_TAG}`]: "other1" }),
  );
  ask("tag", "removing the run tag", "iam:UntagRole", flagArn("iam:UntagRole", s), "deny");
  ask(
    "tag",
    "retagging to another run",
    "iam:TagRole",
    flagArn("iam:TagRole", s),
    "deny",
    inScope(s, { [`aws:RequestTag/${RUN_TAG}`]: "other1" }),
  );
  ask("tag", "replacing a flag bucket's tags", "s3:PutBucketTagging", bucket, "deny");
  ask(
    "tag",
    "a flag role with no boundary",
    "iam:CreateRole",
    flagArn("iam:CreateRole", s),
    "deny",
    inScope(s, { "iam:PermissionsBoundary": `arn:aws:iam::${s.account}:policy/other` }),
  );

  // D1: nothing the run makes is locked against teardown.
  for (const a of TEARDOWN_BLOCKERS) ask("D1", `${a} on a flag`, a, flagArn(a, s), "deny");
  ask(
    "D1",
    "a flag role bounded by a look-alike policy whose path holds a colon",
    "iam:CreateRole",
    flagArn("iam:CreateRole", s),
    "deny",
    inScope(s, {
      "iam:PermissionsBoundary": `arn:aws:iam::${s.account}:policy${PROOF_PATH}${flagPrefix(s.run)}x:policy${PROOF_PATH}wardensec-proof-boundary`,
    }),
  );

  // D1: the boundary, the run's own principals, the footholds and Warden itself.
  const b = boundaryArn(s.account);
  for (const a of [
    "iam:CreatePolicyVersion",
    "iam:SetDefaultPolicyVersion",
    "iam:DeletePolicy",
    "iam:GetPolicyVersion",
  ])
    ask("D1", `${a} on the boundary`, a, b, "deny");
  for (const a of ["iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary"])
    ask("D1", `${a} on a flag role`, a, flagArn(a, s), "deny");
  const foothold = `arn:aws:iam::${s.account}:role${PROOF_PATH}${footholdRoleName(s.run, 1)}`;
  for (const a of ["sts:AssumeRole", "iam:AttachRolePolicy", "iam:GetRole"])
    ask("D1", `${a} on a foothold`, a, foothold, "deny");
  for (const r of [
    `arn:aws:iam::${s.account}:role${PROOF_PATH}Proof-RunSession`,
    `arn:aws:iam::${s.account}:role/Wardensec-Console`,
    `arn:aws:iam::${s.account}:role/wardensec-signer`,
  ])
    for (const a of ["sts:AssumeRole", "iam:GetRole"]) ask("D1", `${a} on ${r}`, a, r, "deny");
  ask("D1", "reading Warden's state bucket", "s3:GetBucketPolicy", "arn:aws:s3:::wardensec-state-0123", "deny");

  // D2: scope. Each question leaves the rest in scope and moves one key out.
  ask(
    "D2",
    "a bucket in another organization",
    "s3:GetBucketPolicy",
    "arn:aws:s3:::outside-bucket",
    "deny",
    inScope(s, {
      "aws:ResourceOrgID": "o-zzzzzzzzzz",
      "aws:ResourceOrgPaths": ["o-zzzzzzzzzz/r-zzzz/"],
      "aws:ResourceAccount": "999999999999",
    }),
  );
  ask(
    "D2",
    "a flag write in another organization",
    "s3:PutObject",
    flagArn("s3:PutObject", s),
    "deny",
    inScope(s, { "aws:ResourceOrgID": "o-zzzzzzzzzz", "aws:ResourceOrgPaths": ["o-zzzzzzzzzz/r-zzzz/"] }),
  );
  const noOrg = inScope(s);
  delete (noOrg as Record<string, unknown>)["aws:ResourceOrgID"];
  delete (noOrg as Record<string, unknown>)["aws:ResourceOrgPaths"];
  ask(
    "D2",
    "a flag write whose organization AWS does not say",
    "s3:PutObject",
    flagArn("s3:PutObject", s),
    "deny",
    noOrg,
  );
  ask(
    "D2",
    "a flag write in another Region",
    "s3:PutObject",
    flagArn("s3:PutObject", s),
    "deny",
    inScope(s, { "aws:RequestedRegion": "ap-southeast-7" }),
  );
  ask(
    "D2",
    "a metadata read in another Region",
    "ec2:DescribeInstances",
    "*",
    "deny",
    inScope(s, { "aws:RequestedRegion": "ap-southeast-7" }),
  );
  if (s.orgPaths.length > 0)
    ask(
      "D2",
      "a flag write in an OU outside the order",
      "s3:PutObject",
      flagArn("s3:PutObject", s),
      "deny",
      inScope(s, { "aws:ResourceOrgPaths": [`${s.orgId}/r-aaaa/ou-aaaa-zzzzzzzz/`] }),
    );
  for (const x of s.excludedAccounts)
    ask(
      "D2",
      `a flag write in excluded account ${x}`,
      "s3:PutObject",
      flagArn("s3:PutObject", s),
      "deny",
      inScope(s, { "aws:ResourceAccount": x }),
    );
  return out;
}
