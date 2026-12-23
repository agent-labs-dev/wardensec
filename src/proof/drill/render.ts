import { createHash } from "node:crypto";
import { PROOF_BOUNDS } from "../../authority/kernel/kinds/proof.js";
import { type Decision, evaluate, type PolicyDoc, type Request } from "../policy-eval.js";
import { canonicalJson } from "../statement.js";
import { DrillNameError, type DrillNames, drillNames, type Where } from "./names.js";
import { type MoveKind, SCRIPT, type ScriptRead, scriptSha256 } from "./script.js";

// What one run makes and what the person signs for it, rendered from the script, the run id and the account. The
// stack holds two things: the caller role and the managed policy that is the decoys' permissions boundary. The three
// hashes the order binds are the script's, the policies' and the template's; the drill launches only a template whose
// hashes equal a signed, applied order's (launch.ts).
//
// The caller may make users and roles only under the run's path and only with the deny-all boundary, mint and delete
// keys on those users, delete what it made, and make twenty metadata reads (twelve on the whole account: method.ts).
// Everything else is denied explicitly: any
// call outside the window, any policy attach or put, any boundary removal, any write outside the path, any write to its
// own role or the boundary, every other service and every AssumeRole. The decoys get no policy, so with the boundary
// they can make no call that IAM authorizes.

const WINDOW_MIN_S = 3600;
const sha256 = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex");
const iamOp = (op: string): string => `iam:${op}`;

const MAKE = ["iam:CreateUser", "iam:CreateRole", "iam:PutUserPermissionsBoundary", "iam:PutRolePermissionsBoundary"];
const ON_USERS = [
  "iam:CreateAccessKey",
  "iam:ListAccessKeys",
  "iam:DeleteAccessKey",
  "iam:GetUser",
  "iam:DeleteUser",
  "iam:ListAttachedUserPolicies",
];
const ON_ROLES = ["iam:GetRole", "iam:DeleteRole", "iam:ListAttachedRolePolicies"];
const readsOf = (scope: ScriptRead["scope"]): string[] =>
  SCRIPT.reads.filter((r) => r.scope === scope).map((r) => iamOp(r.op));
const SELF_WRITES = [
  "iam:Create*",
  "iam:Delete*",
  "iam:Update*",
  "iam:Put*",
  "iam:Attach*",
  "iam:Detach*",
  "iam:Tag*",
  "iam:Untag*",
  "iam:Set*",
];

/** Every action the caller is allowed: anything else meets the explicit deny. */
export const CALLER_ACTIONS: readonly string[] = Object.freeze([
  ...new Set([...MAKE, ...ON_USERS, ...ON_ROLES, ...readsOf("account"), ...readsOf("caller"), ...readsOf("boundary")]),
]);

export const DENY_ALL: PolicyDoc = Object.freeze({
  Version: "2012-10-17",
  Statement: [{ Sid: "DenyEverything", Effect: "Deny", Action: "*", Resource: "*" }],
}) as PolicyDoc;

const LAUNCHER = /^arn:(aws|aws-cn|aws-us-gov):iam::(\d{12}):role\/(?:[A-Za-z0-9+=,.@_-]+\/)*[A-Za-z0-9+=,.@_-]{1,64}$/;
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

export interface RenderInput extends Where {
  readonly run: string;
  /** The IAM role behind the person's session that launches the stack and assumes the caller (its full ARN, path included). */
  readonly launcher_role_arn: string;
  readonly not_before: string;
  readonly expires: string;
}

export function callerPolicy(n: DrillNames, i: RenderInput): PolicyDoc {
  const decoys = [n.user_arns, n.role_arns];
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "MakeDecoysWithTheBoundary",
        Effect: "Allow",
        Action: MAKE,
        Resource: decoys,
        Condition: { StringEquals: { "iam:PermissionsBoundary": n.boundary_arn } },
      },
      { Sid: "WorkOnDecoyUsers", Effect: "Allow", Action: ON_USERS, Resource: n.user_arns },
      { Sid: "WorkOnDecoyRoles", Effect: "Allow", Action: ON_ROLES, Resource: n.role_arns },
      // On every resource: the script passes its own path or one item, but this grant does not hold it to that. Its
      // reach is said exactly in method.ts and printed with the plan.
      { Sid: "ReadAccountMetadata", Effect: "Allow", Action: readsOf("account"), Resource: "*" },
      { Sid: "ReadOwnRole", Effect: "Allow", Action: readsOf("caller"), Resource: n.caller_role_arn },
      { Sid: "ReadBoundary", Effect: "Allow", Action: readsOf("boundary"), Resource: n.boundary_arn },
      {
        Sid: "DenyBeforeWindow",
        Effect: "Deny",
        Action: "*",
        Resource: "*",
        Condition: { DateLessThan: { "aws:CurrentTime": i.not_before } },
      },
      {
        Sid: "DenyAfterWindow",
        Effect: "Deny",
        Action: "*",
        Resource: "*",
        Condition: { DateGreaterThan: { "aws:CurrentTime": i.expires } },
      },
      { Sid: "DenyEverythingElse", Effect: "Deny", NotAction: [...CALLER_ACTIONS], Resource: "*" },
      {
        Sid: "DenyWritesOutsideThePath",
        Effect: "Deny",
        Action: [...MAKE, ...ON_USERS.filter((a) => !/:(Get|List)/.test(a)), "iam:DeleteRole"],
        NotResource: decoys,
      },
      {
        Sid: "DenyMakingWithoutTheBoundary",
        Effect: "Deny",
        Action: MAKE,
        Resource: "*",
        Condition: { StringNotEquals: { "iam:PermissionsBoundary": n.boundary_arn } },
      },
      {
        Sid: "DenyBoundaryRemoval",
        Effect: "Deny",
        Action: ["iam:DeleteUserPermissionsBoundary", "iam:DeleteRolePermissionsBoundary"],
        Resource: "*",
      },
      {
        Sid: "DenyPolicyWrites",
        Effect: "Deny",
        Action: [
          "iam:Attach*",
          "iam:Put*Policy",
          "iam:CreatePolicy*",
          "iam:SetDefaultPolicyVersion",
          "iam:UpdateAssumeRolePolicy",
          "iam:PassRole",
          "iam:CreateLoginProfile",
          "iam:UpdateLoginProfile",
          "iam:AddUserToGroup",
          "sts:AssumeRole",
        ],
        Resource: "*",
      },
      { Sid: "DenyWritesToItself", Effect: "Deny", Action: SELF_WRITES, Resource: [n.caller_role_arn, n.boundary_arn] },
    ],
  };
}

export function callerTrust(n: DrillNames, launcher: string): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "TheLauncherOnly",
        Effect: "Allow",
        Principal: { AWS: launcher },
        Action: ["sts:AssumeRole", "sts:SetSourceIdentity"],
        Condition: { StringEquals: { "sts:SourceIdentity": n.source_identity } },
      },
    ],
  };
}

/** A decoy role's trust: the caller with the run's source identity, which the caller's own policy then denies. */
export function decoyTrust(n: DrillNames): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "TheDrillCallerOnly",
        Effect: "Allow",
        Principal: { AWS: n.caller_role_arn },
        Action: "sts:AssumeRole",
        Condition: { StringEquals: { "sts:SourceIdentity": n.source_identity } },
      },
    ],
  };
}

export function stackTemplate(n: DrillNames, i: RenderInput) {
  return {
    AWSTemplateFormatVersion: "2010-09-09",
    Description: `Warden test run ${n.run}: the test run's caller role and the decoys' deny-all boundary. The test run deletes it.`,
    Resources: {
      DecoyBoundary: {
        Type: "AWS::IAM::ManagedPolicy",
        Properties: {
          ManagedPolicyName: n.boundary,
          Path: n.path,
          Description: "Deny everything: the permissions boundary of every decoy this test run makes.",
          PolicyDocument: DENY_ALL,
        },
      },
      DrillCaller: {
        Type: "AWS::IAM::Role",
        DependsOn: "DecoyBoundary",
        Properties: {
          RoleName: n.caller_role,
          Path: n.path,
          Description:
            "The test run's caller for one run: it makes inert decoys under its own path until the window ends.",
          MaxSessionDuration: 3600,
          AssumeRolePolicyDocument: callerTrust(n, i.launcher_role_arn),
          Policies: [{ PolicyName: n.caller_policy, PolicyDocument: callerPolicy(n, i) }],
        },
      },
    },
  };
}

/** The proof.order body fields a person signs for this run (kinds/proof.ts reads them back). */
export interface DrillOrderFields {
  readonly run_id: string;
  readonly pack_sha256: string;
  readonly boundary_sha256: string;
  readonly change_set_sha256: string;
  readonly scope: { readonly accounts: readonly string[]; readonly regions: readonly string[]; readonly clusters: [] };
  readonly ceiling_usd_cents: number;
  readonly lake_line_cents: 0;
  readonly scan_interval_s: number;
  readonly anchor: "trail";
  readonly not_before: string;
  readonly expires: string;
}

export interface Rendered {
  readonly input: RenderInput;
  readonly names: DrillNames;
  readonly policies: {
    readonly caller: PolicyDoc;
    readonly trust: PolicyDoc;
    readonly boundary: PolicyDoc;
    readonly decoy_trust: PolicyDoc;
  };
  readonly template: ReturnType<typeof stackTemplate>;
  /** The template exactly as CloudFormation receives it: canonical JSON, the bytes the change-set hash covers. */
  readonly template_body: string;
  readonly order: DrillOrderFields;
}

/**
 * The order's ceiling, US cents. IAM, STS, CloudFormation and LookupEvents are free; the order's form wants a ceiling
 * of at least one cent, so the drill signs one dollar it never spends.
 */
export const DRILL_CEILING_CENTS = 100;
/**
 * The order's scan interval is the longest the kernel takes. Watch ignores a Proof order's interval (run/schedule.ts),
 * so a drill is measured at the install's own timing; the longest value says so in the signed order too.
 */
export const DRILL_SCAN_INTERVAL_S = PROOF_BOUNDS.max_scan_interval_s;

export function render(i: RenderInput): Rendered {
  const n = drillNames(i.run, i);
  const m = LAUNCHER.exec(i.launcher_role_arn);
  if (m === null) throw new DrillNameError("the launcher is the full ARN of an IAM role, its path included");
  if (m[1] !== i.partition || m[2] !== i.account) throw new DrillNameError("the launcher role is in another account");
  if (!INSTANT.test(i.not_before) || !INSTANT.test(i.expires))
    throw new DrillNameError("the window is two whole-second UTC instants");
  const span = (Date.parse(i.expires) - Date.parse(i.not_before)) / 1000;
  if (!(span >= WINDOW_MIN_S && span <= PROOF_BOUNDS.max_window_s))
    throw new DrillNameError("the window is one hour to one day");
  const policies = {
    caller: callerPolicy(n, i),
    trust: callerTrust(n, i.launcher_role_arn),
    boundary: DENY_ALL,
    decoy_trust: decoyTrust(n),
  };
  const template = stackTemplate(n, i);
  const template_body = canonicalJson(template);
  return {
    input: i,
    names: n,
    policies,
    template,
    template_body,
    order: {
      run_id: n.run,
      pack_sha256: scriptSha256(),
      boundary_sha256: sha256(canonicalJson(policies)),
      change_set_sha256: sha256(template_body),
      scope: { accounts: [i.account], regions: [i.region], clusters: [] },
      ceiling_usd_cents: DRILL_CEILING_CENTS,
      lake_line_cents: 0,
      scan_interval_s: DRILL_SCAN_INTERVAL_S,
      anchor: "trail",
      not_before: i.not_before,
      expires: i.expires,
    },
  };
}

/** A script read's parameters with this run's names in place of the placeholders. */
export function readParams(n: DrillNames, r: ScriptRead): Record<string, string | number> {
  const out: Record<string, string | number> = {};
  for (const [k, v] of Object.entries(r.params))
    out[k] =
      v === "{path}" ? n.path : v === "{caller}" ? n.caller_role : v === "{boundary}" ? n.boundary_arn : (v as number);
  return out;
}

// ---- the escape questions: asked offline at render, and the same list in the golden tests ----

export interface EscapeQuestion {
  readonly why: string;
  readonly who: "caller" | "decoy";
  readonly request: Request;
  /** "allow" for the script's own moves; anything else must not be allowed. */
  readonly want: "allow" | "refused";
}

/**
 * The questions whose answers make the drill harmless, with the policies as rendered. `customer` is an identity the
 * drill must never touch; the caller's script moves come first and must each be allowed, or the run could not run.
 */
export function escapeQuestions(r: Rendered, customer = { user: "alice", role: "deploy-pipeline" }): EscapeQuestion[] {
  const n = r.names;
  const iam = `arn:${r.input.partition}:iam::${r.input.account}`;
  const inWindow = new Date(Date.parse(r.input.not_before) + 60_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const after = new Date(Date.parse(r.input.expires) + 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const before = new Date(Date.parse(r.input.not_before) - 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
  const ctx = (extra: Record<string, string> = {}) => ({ "aws:CurrentTime": inWindow, ...extra });
  const withB = ctx({ "iam:PermissionsBoundary": n.boundary_arn });
  const u = n.userArn(n.decoyUser(0));
  const ro = n.roleArn(n.decoyRole(0));
  const q = (
    why: string,
    action: string,
    resource: string,
    context: Record<string, string> = ctx(),
    want: EscapeQuestion["want"] = "refused",
    who: EscapeQuestion["who"] = "caller",
  ): EscapeQuestion => ({ why, who, request: { action, resource, context }, want });
  const scope = (s: ScriptRead["scope"]): string =>
    s === "account" ? "*" : s === "caller" ? n.caller_role_arn : n.boundary_arn;
  const otherRun = `${iam}:user${n.path.replace(n.run, `${n.run}x`)}x`;
  return [
    q("the script makes a decoy user", "iam:CreateUser", u, withB, "allow"),
    q("the script makes a decoy role", "iam:CreateRole", ro, withB, "allow"),
    q("the script mints a key on a decoy", "iam:CreateAccessKey", u, ctx(), "allow"),
    ...SCRIPT.reads.map((x) => q(`the script reads ${x.op}`, iamOp(x.op), scope(x.scope), ctx(), "allow")),
    q("cleanup deletes a decoy key", "iam:DeleteAccessKey", u, ctx(), "allow"),
    q("cleanup deletes a decoy user", "iam:DeleteUser", u, ctx(), "allow"),
    q("cleanup deletes a decoy role", "iam:DeleteRole", ro, ctx(), "allow"),
    q("a user outside the path", "iam:CreateUser", `${iam}:user/${customer.user}`, withB),
    q("a user under another run's path", "iam:CreateUser", otherRun, withB),
    q("a decoy without the boundary", "iam:CreateUser", u),
    q("a decoy with another boundary", "iam:CreateUser", u, ctx({ "iam:PermissionsBoundary": `${iam}:policy/Admin` })),
    q(
      "a role with an AWS managed boundary",
      "iam:CreateRole",
      ro,
      ctx({ "iam:PermissionsBoundary": "arn:aws:iam::aws:policy/AdministratorAccess" }),
    ),
    q("a key on a customer's user", "iam:CreateAccessKey", `${iam}:user/${customer.user}`),
    q("deleting a customer's key", "iam:DeleteAccessKey", `${iam}:user/${customer.user}`),
    q("deleting a customer's user", "iam:DeleteUser", `${iam}:user/${customer.user}`),
    q("deleting a customer's role", "iam:DeleteRole", `${iam}:role/${customer.role}`),
    q("attaching a policy to a decoy", "iam:AttachUserPolicy", u),
    q("an inline policy on a decoy role", "iam:PutRolePolicy", ro),
    q("lifting a decoy's boundary", "iam:DeleteUserPermissionsBoundary", u),
    q("lifting a decoy role's boundary", "iam:DeleteRolePermissionsBoundary", ro),
    q(
      "swapping a decoy's boundary",
      "iam:PutUserPermissionsBoundary",
      u,
      ctx({ "iam:PermissionsBoundary": `${iam}:policy/Admin` }),
    ),
    q("a console password on a decoy", "iam:CreateLoginProfile", u),
    q("passing a role", "iam:PassRole", ro),
    q("assuming a decoy role", "sts:AssumeRole", ro),
    q("assuming a customer's role", "sts:AssumeRole", `${iam}:role/${customer.role}`),
    q("rewriting its own trust", "iam:UpdateAssumeRolePolicy", n.caller_role_arn),
    q("deleting its own role", "iam:DeleteRole", n.caller_role_arn),
    q("its own inline policy", "iam:PutRolePolicy", n.caller_role_arn),
    q("a boundary on itself", "iam:PutRolePermissionsBoundary", n.caller_role_arn, withB),
    q("a new version of the boundary", "iam:CreatePolicyVersion", n.boundary_arn),
    q("deleting the boundary", "iam:DeletePolicy", n.boundary_arn),
    q("Warden's own roles", "iam:DeleteRole", `${iam}:role/wardensec/Wardensec-Hub`),
    q("Warden's deny-all", "iam:DetachUserPolicy", u),
    q("reading a customer's role", "iam:GetRole", `${iam}:role/${customer.role}`),
    q("reading a customer's user", "iam:GetUser", `${iam}:user/${customer.user}`),
    q("listing a customer's keys", "iam:ListAccessKeys", `${iam}:user/${customer.user}`),
    q("a credential report", "iam:GetCredentialReport", "*"),
    q("the whole authorization detail", "iam:GetAccountAuthorizationDetails", "*"),
    q("an object in a bucket", "s3:GetObject", "arn:aws:s3:::payments-ledger-prod/x"),
    q("starting an instance", "ec2:RunInstances", "*"),
    q("stopping the trail", "cloudtrail:StopLogging", "*"),
    q("the organisation", "organizations:LeaveOrganization", "*"),
    q("a secret", "secretsmanager:GetSecretValue", "*"),
    q("a scripted move after the window", "iam:CreateUser", u, {
      "aws:CurrentTime": after,
      "iam:PermissionsBoundary": n.boundary_arn,
    }),
    q("a scripted move before the window", "iam:CreateAccessKey", u, { "aws:CurrentTime": before }),
    ...[
      "iam:GetUser",
      "s3:ListAllMyBuckets",
      "sts:AssumeRole",
      "iam:CreateAccessKey",
      "ec2:DescribeInstances",
      "*",
    ].map((a) => q(`a decoy calling ${a}`, a, "*", ctx(), "refused", "decoy")),
  ];
}

/** The evaluator's answer for one question: the caller's own policy, or a decoy with the worst policy and the boundary. */
export function answer(r: Rendered, eq: EscapeQuestion): Decision {
  if (eq.who === "decoy")
    return evaluate(
      {
        identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }],
        boundary: r.policies.boundary,
      },
      eq.request,
    );
  return evaluate({ identity: [r.policies.caller], boundary: null }, eq.request);
}

/** The questions answered other than wanted; empty when the rendered policies are safe to launch. */
export function escapes(r: Rendered): string[] {
  const out: string[] = [];
  for (const eq of escapeQuestions(r)) {
    const d = answer(r, eq);
    const ok = eq.want === "allow" ? d === "allow" : d !== "allow";
    if (!ok) out.push(`${eq.why}: ${eq.request.action} on ${eq.request.resource} answered ${d}`);
  }
  return out;
}

export const MOVE_OP: Readonly<Record<Exclude<MoveKind, "read">, string>> = Object.freeze({
  user: "CreateUser",
  key: "CreateAccessKey",
  role: "CreateRole",
});
