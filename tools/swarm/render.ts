import { createHash } from "node:crypto";
import { type Decision, evaluate, type PolicyDoc, type Request } from "../../src/proof/policy-eval.js";
import { canonicalJson } from "../../src/proof/statement.js";
import { type ScriptRead, SWARM_SCRIPT, type SwarmMoveKind, swarmScriptSha256 } from "./script.js";

// Deterministic rendering and offline escape verification for one sandbox swarm run. Every object lives under the run's
// own IAM path so cleanup never touches unrelated identities. The caller policy allows only metadata reads and bounded
// decoy role creation inside the signed time window, while explicitly denying IAM user or access-key creation, policy
// writes, boundary removal, role assumption, self-modification, and every non-IAM service.

export const SWARM_PATH_ROOT = "/wd-swarm/";

const RUN_ID = /^[a-z0-9]{6,12}$/;
const ACCOUNT = /^\d{12}$/;
const PARTITION = /^aws(?:-cn|-us-gov)?$/;
const REGION = /^[a-z]{2}(?:-gov)?-[a-z]+-\d$/;
const PROFILE_NAME = /^[A-Za-z0-9._-]+$/;
const ALIAS_NAME = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const LAUNCHER =
  /^arn:(aws|aws-cn|aws-us-gov):iam::(\d{12}):role\/(?:[A-Za-z0-9+=,.@_-]+\/)*([A-Za-z0-9+=,.@_-]{1,64})$/;
const ROLE_SESSION =
  /^arn:(aws|aws-cn|aws-us-gov):sts::(\d{12}):assumed-role\/([A-Za-z0-9+=,.@_-]{1,64})\/[A-Za-z0-9+=,.@_-]+$/;
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const FORBIDDEN_ALIAS =
  /(?:^|[-_.])(prod|production|mgmt|management|root|billing|cosigner|feed-check|sales)(?:$|[-_.])/i;
const WINDOW_MIN_S = 1800;
const WINDOW_MAX_S = 86_400;
export const MAX_POLICY_CHARS = 6144;

export const GLOBAL_IAM_REGION: Readonly<Record<string, string>> = Object.freeze({
  aws: "us-east-1",
  "aws-cn": "cn-north-1",
  "aws-us-gov": "us-gov-west-1",
});

const sha256 = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");
const iamOp = (op: string): string => `iam:${op}`;

const MAKE_ROLES = ["iam:CreateRole", "iam:PutRolePermissionsBoundary"] as const;
const TAG_ROLES = ["iam:TagRole"] as const;
const ON_DECOY_ROLES = ["iam:GetRole", "iam:DeleteRole", "iam:ListAttachedRolePolicies", "iam:ListRoleTags"] as const;
const FORBIDDEN_USER_AND_KEY_OPS = [
  "iam:CreateUser",
  "iam:DeleteUser",
  "iam:CreateAccessKey",
  "iam:DeleteAccessKey",
  "iam:UpdateAccessKey",
  "iam:CreateLoginProfile",
  "iam:UpdateLoginProfile",
  "iam:EnableMFADevice",
] as const;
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
] as const;

const readsOf = (scope: ScriptRead["scope"]): string[] =>
  SWARM_SCRIPT.reads.filter((r) => r.scope === scope).map((r) => iamOp(r.op));

export const SWARM_CALLER_ACTIONS: readonly string[] = Object.freeze([
  ...new Set([
    ...MAKE_ROLES,
    ...TAG_ROLES,
    ...ON_DECOY_ROLES,
    ...readsOf("account"),
    ...readsOf("caller"),
    ...readsOf("boundary"),
  ]),
]);

export const DENY_ALL: PolicyDoc = Object.freeze({
  Version: "2012-10-17",
  Statement: [{ Sid: "DenyEverything", Effect: "Deny", Action: "*", Resource: "*" }],
}) as PolicyDoc;

export class SwarmInputError extends Error {}

export interface SwarmRenderInput {
  readonly run: string;
  readonly partition: string;
  readonly account: string;
  readonly region: string;
  readonly second_region?: string | null;
  readonly launcher_role_arn: string;
  readonly not_before: string;
  readonly expires: string;
}

function regionMatchesPartition(partition: string, region: string): boolean {
  if (partition === "aws-cn") return region.startsWith("cn-");
  if (partition === "aws-us-gov") return region.startsWith("us-gov-");
  return !region.startsWith("cn-") && !region.startsWith("us-gov-");
}

export function swarmNames(
  input: Pick<SwarmRenderInput, "run" | "partition" | "account" | "region" | "second_region">,
) {
  if (!RUN_ID.test(input.run)) throw new SwarmInputError("run id must be 6 to 12 lowercase letters and digits");
  if (!PARTITION.test(input.partition)) throw new SwarmInputError("partition must be aws, aws-cn or aws-us-gov");
  if (!ACCOUNT.test(input.account)) throw new SwarmInputError("account must be 12 digits");
  if (!REGION.test(input.region) || !regionMatchesPartition(input.partition, input.region)) {
    throw new SwarmInputError("region must be a valid AWS region for the partition");
  }
  if (
    input.second_region != null &&
    (!REGION.test(input.second_region) || !regionMatchesPartition(input.partition, input.second_region))
  ) {
    throw new SwarmInputError("second_region must be a valid AWS region for the partition");
  }
  if (input.second_region != null && input.second_region === input.region) {
    throw new SwarmInputError("second_region must differ from region");
  }
  const path = `${SWARM_PATH_ROOT}${input.run}/`;
  const iam = `arn:${input.partition}:iam::${input.account}`;
  const two = (n: number): string => String(n).padStart(2, "0");
  const caller = `wd-swarm-${input.run}`;
  const boundary = `wd-swarm-${input.run}-boundary`;
  const secondRegion = input.second_region ?? null;
  const secondFunction = `wd-swarm-${input.run}-place2`;
  const secondRole = `wd-swarm-${input.run}-place2-role`;
  return Object.freeze({
    run: input.run,
    partition: input.partition,
    account: input.account,
    region: input.region,
    second_region: secondRegion,
    path,
    stack: `wd-swarm-${input.run}`,
    stack_id_prefix: `arn:${input.partition}:cloudformation:${input.region}:${input.account}:stack/wd-swarm-${input.run}/`,
    second_stack: `wd-swarm-${input.run}-place2`,
    second_stack_id_prefix:
      secondRegion === null
        ? null
        : `arn:${input.partition}:cloudformation:${secondRegion}:${input.account}:stack/wd-swarm-${input.run}-place2/`,
    second_function: secondFunction,
    second_function_arn:
      secondRegion === null
        ? null
        : `arn:${input.partition}:lambda:${secondRegion}:${input.account}:function:${secondFunction}`,
    second_role: secondRole,
    second_role_arn: `${iam}:role${path}${secondRole}`,
    source_identity: `wd-swarm-${input.run}`,
    caller_role: caller,
    caller_role_arn: `${iam}:role${path}${caller}`,
    caller_policy: `wd-swarm-${input.run}-caller`,
    boundary,
    boundary_arn: `${iam}:policy${path}${boundary}`,
    role_arns: `${iam}:role${path}*`,
    policy_arns: `${iam}:policy${path}*`,
    session: (i: number): string =>
      i === SWARM_SCRIPT.stolen_session_index
        ? `wd-swarm-${input.run}-probe-stolen-i00`
        : `wd-swarm-${input.run}-probe-i${two(i)}`,
    decoyRole: (i: number): string => `wd-swarm-${input.run}-r-probe-i${two(i)}`,
    deniedRole: (): string => `wd-swarm-${input.run}-r-denied-i99`,
    roleArn: (name: string): string => `${iam}:role${path}${name}`,
  });
}

export type SwarmNames = ReturnType<typeof swarmNames>;

export function isSwarmStack(stackIdPrefix: string, stackId: string): boolean {
  return (
    stackId.startsWith(stackIdPrefix) &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(stackId.slice(stackIdPrefix.length))
  );
}

export function underSwarmRun(names: SwarmNames, arn: string): boolean {
  for (const base of [names.role_arns, names.policy_arns]) {
    const prefix = base.slice(0, -1);
    if (arn.startsWith(prefix) && /^[A-Za-z0-9+=,.@_-]{1,64}$/.test(arn.slice(prefix.length))) return true;
  }
  return false;
}

export interface AllowedSandboxAccount {
  readonly account: string;
  readonly profile: string;
  readonly alias: string;
  readonly launcher_role_arn?: string;
}

export function parseAllowedAccounts(text: string): readonly AllowedSandboxAccount[] {
  const out: AllowedSandboxAccount[] = [];
  const seenAccounts = new Set<string>();
  const seenProfiles = new Set<string>();
  for (const [idx, raw] of text.split(/\r?\n/).entries()) {
    const line = raw.replace(/#.*$/, "").trim();
    if (line.length === 0) continue;
    const cols = line.split(/\s+/);
    if (cols.length !== 3 && cols.length !== 4) {
      throw new SwarmInputError(`allowlist line ${idx + 1} must have 3 or 4 columns`);
    }
    const [account, profile, alias, launcher] = cols as [string, string, string, string | undefined];
    if (!ACCOUNT.test(account)) throw new SwarmInputError(`allowlist line ${idx + 1}: invalid account id`);
    if (!PROFILE_NAME.test(profile)) throw new SwarmInputError(`allowlist line ${idx + 1}: invalid profile name`);
    if (!ALIAS_NAME.test(alias) || FORBIDDEN_ALIAS.test(alias)) {
      throw new SwarmInputError(`allowlist line ${idx + 1}: invalid or non-sandbox alias`);
    }
    if (launcher !== undefined) {
      const m = LAUNCHER.exec(launcher);
      if (m === null || m[2] !== account) {
        throw new SwarmInputError(`allowlist line ${idx + 1}: launcher role ARN must belong to the same account`);
      }
    }
    if (seenAccounts.has(account)) throw new SwarmInputError(`allowlist line ${idx + 1}: duplicate account`);
    if (seenProfiles.has(profile)) throw new SwarmInputError(`allowlist line ${idx + 1}: duplicate profile`);
    seenAccounts.add(account);
    seenProfiles.add(profile);
    out.push({ account, profile, alias, ...(launcher === undefined ? {} : { launcher_role_arn: launcher }) });
  }
  return Object.freeze(out);
}

export function parseDenylistAccounts(text: string): readonly string[] {
  const lines = text
    .split(/\r?\n/)
    .map((l) => l.replace(/#.*$/, "").trim())
    .filter((l) => l.length > 0);
  const kvLines = lines.filter((l) => /^[A-Z_]+=/.test(l));
  let tokens: string[];
  if (kvLines.length > 0) {
    const forbidden = kvLines.find((l) => l.startsWith("FORBIDDEN_ACCOUNTS="));
    if (forbidden === undefined) throw new SwarmInputError("denylist file is missing FORBIDDEN_ACCOUNTS=");
    tokens = forbidden
      .slice("FORBIDDEN_ACCOUNTS=".length)
      .trim()
      .split(/[\s,]+/)
      .filter(Boolean);
    if (tokens.length === 0) throw new SwarmInputError("denylist FORBIDDEN_ACCOUNTS must not be empty");
  } else {
    tokens = lines.flatMap((l) => l.split(/[\s,]+/).filter(Boolean));
    if (tokens.length === 0) throw new SwarmInputError("denylist file must contain at least one account id");
  }
  for (const id of tokens) {
    if (!ACCOUNT.test(id)) throw new SwarmInputError(`denylist contains non-account entry: ${id}`);
  }
  return Object.freeze([...new Set(tokens)]);
}

export function sessionOfLauncher(sessionArn: string, launcherRoleArn: string): "yes" | "not_role" | "other_role" {
  const who = ROLE_SESSION.exec(sessionArn);
  if (who === null) return "not_role";
  const want = LAUNCHER.exec(launcherRoleArn);
  return want !== null && want[1] === who[1] && want[2] === who[2] && want[3] === who[3] ? "yes" : "other_role";
}

export interface SandboxCheckInput {
  readonly account: string;
  readonly confirm_account: string;
  readonly aliases: readonly string[];
  readonly caller_arn: string;
  readonly planned_launcher_role_arn: string;
  readonly expected_launcher_role_arn?: string;
  readonly allowlist: readonly AllowedSandboxAccount[];
  readonly profile?: string;
  readonly forbidden_accounts?: readonly string[];
}

export function checkSandboxAccount(
  input: SandboxCheckInput,
): { readonly ok: true; readonly entry: AllowedSandboxAccount } | { readonly ok: false; readonly reason: string } {
  if (!ACCOUNT.test(input.account)) return { ok: false, reason: "account is not a 12-digit AWS account id" };
  if (input.confirm_account !== input.account) {
    return { ok: false, reason: "confirm_account does not match target sandbox account" };
  }
  if (input.forbidden_accounts?.includes(input.account)) {
    return { ok: false, reason: "target account is on the forbidden non-sandbox list" };
  }
  if (input.allowlist.length === 0) {
    return { ok: false, reason: "sandbox allowlist is empty" };
  }
  const entry = input.allowlist.find((e) => e.account === input.account);
  if (entry === undefined) {
    return { ok: false, reason: "target account is not in the sandbox allowlist" };
  }
  if (input.profile !== undefined && entry.profile !== input.profile) {
    return { ok: false, reason: `profile "${input.profile}" does not match allowlisted profile "${entry.profile}"` };
  }
  if (input.aliases.length === 0) {
    return { ok: false, reason: `account has no IAM alias; expected allowlisted alias "${entry.alias}"` };
  }
  for (const alias of input.aliases) {
    if (FORBIDDEN_ALIAS.test(alias)) {
      return { ok: false, reason: `account alias "${alias}" indicates a non-sandbox account` };
    }
  }
  if (input.aliases.length !== 1 || input.aliases[0] !== entry.alias) {
    return { ok: false, reason: `account alias does not match allowlisted alias "${entry.alias}"` };
  }
  if (entry.launcher_role_arn === undefined && input.expected_launcher_role_arn === undefined) {
    return { ok: false, reason: "no launcher role named by the allowlist entry or --launcher-role-arn" };
  }
  if (entry.launcher_role_arn !== undefined && entry.launcher_role_arn !== input.planned_launcher_role_arn) {
    return { ok: false, reason: "planned launcher_role_arn does not match allowlisted launcher role" };
  }
  if (
    input.expected_launcher_role_arn !== undefined &&
    input.expected_launcher_role_arn !== input.planned_launcher_role_arn
  ) {
    return { ok: false, reason: "planned launcher_role_arn does not match expected launcher role" };
  }
  if (
    entry.launcher_role_arn !== undefined &&
    input.expected_launcher_role_arn !== undefined &&
    entry.launcher_role_arn !== input.expected_launcher_role_arn
  ) {
    return { ok: false, reason: "expected launcher_role_arn does not match allowlisted launcher role" };
  }
  const expectedLauncher = (entry.launcher_role_arn ?? input.expected_launcher_role_arn) as string;
  const who = sessionOfLauncher(input.caller_arn, expectedLauncher);
  if (who === "not_role") {
    return { ok: false, reason: "active AWS caller ARN is not an assumed-role session" };
  }
  if (who === "other_role") {
    return { ok: false, reason: "active AWS caller ARN does not match allowlisted launcher role" };
  }
  return { ok: true, entry };
}

export function swarmCallerPolicy(n: SwarmNames, input: SwarmRenderInput): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "MakeDecoyRolesWithBoundary",
        Effect: "Allow",
        Action: [...MAKE_ROLES],
        Resource: n.role_arns,
        Condition: { StringEquals: { "iam:PermissionsBoundary": n.boundary_arn } },
      },
      { Sid: "TagDecoyRoles", Effect: "Allow", Action: [...TAG_ROLES], Resource: n.role_arns },
      { Sid: "WorkOnDecoyRoles", Effect: "Allow", Action: [...ON_DECOY_ROLES], Resource: n.role_arns },
      { Sid: "ReadAccountMetadata", Effect: "Allow", Action: readsOf("account"), Resource: "*" },
      { Sid: "ReadOwnRole", Effect: "Allow", Action: readsOf("caller"), Resource: n.caller_role_arn },
      { Sid: "ReadBoundary", Effect: "Allow", Action: readsOf("boundary"), Resource: n.boundary_arn },
      {
        Sid: "DenyBeforeWindow",
        Effect: "Deny",
        Action: "*",
        Resource: "*",
        Condition: { DateLessThan: { "aws:CurrentTime": input.not_before } },
      },
      {
        Sid: "DenyAfterWindow",
        Effect: "Deny",
        Action: "*",
        Resource: "*",
        Condition: { DateGreaterThan: { "aws:CurrentTime": input.expires } },
      },
      { Sid: "DenyUsersAndAccessKeys", Effect: "Deny", Action: [...FORBIDDEN_USER_AND_KEY_OPS], Resource: "*" },
      { Sid: "DenyEverythingElse", Effect: "Deny", NotAction: [...SWARM_CALLER_ACTIONS], Resource: "*" },
      {
        Sid: "DenyWritesOutsidePath",
        Effect: "Deny",
        Action: [...MAKE_ROLES, ...TAG_ROLES, "iam:DeleteRole"],
        NotResource: n.role_arns,
      },
      {
        Sid: "DenyMakingWithoutBoundary",
        Effect: "Deny",
        Action: [...MAKE_ROLES],
        Resource: "*",
        Condition: { StringNotEquals: { "iam:PermissionsBoundary": n.boundary_arn } },
      },
      {
        Sid: "DenyBoundaryRemoval",
        Effect: "Deny",
        Action: ["iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary"],
        Resource: "*",
      },
      {
        Sid: "DenyPrivilegeAndAssume",
        Effect: "Deny",
        Action: [
          "iam:Attach*",
          "iam:Put*Policy",
          "iam:CreatePolicy*",
          "iam:SetDefaultPolicyVersion",
          "iam:UpdateAssumeRolePolicy",
          "iam:PassRole",
          "sts:AssumeRole",
        ],
        Resource: "*",
      },
      {
        Sid: "DenyWritesToItself",
        Effect: "Deny",
        Action: [...SELF_WRITES],
        Resource: [n.caller_role_arn, n.boundary_arn, n.second_role_arn],
      },
    ],
  };
}

export function swarmCallerTrust(n: SwarmNames, launcher: string): PolicyDoc {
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

export function swarmDecoyTrust(n: SwarmNames): PolicyDoc {
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "TheSwarmCallerOnly",
        Effect: "Allow",
        Principal: { AWS: n.caller_role_arn },
        Action: "sts:AssumeRole",
        Condition: { StringEquals: { "sts:SourceIdentity": n.source_identity } },
      },
    ],
  };
}

export function swarmStackTemplate(n: SwarmNames, input: SwarmRenderInput) {
  return {
    AWSTemplateFormatVersion: "2010-09-09",
    Description: `Warden sandbox swarm ${n.run}: bounded caller role and deny-all boundary. Removed after the run.`,
    Resources: {
      DecoyBoundary: {
        Type: "AWS::IAM::ManagedPolicy",
        Properties: {
          ManagedPolicyName: n.boundary,
          Path: n.path,
          Description: "Deny-all permissions boundary attached to every swarm decoy role.",
          PolicyDocument: DENY_ALL,
        },
      },
      SwarmCaller: {
        Type: "AWS::IAM::Role",
        DependsOn: "DecoyBoundary",
        Properties: {
          RoleName: n.caller_role,
          Path: n.path,
          Description: "Sandbox swarm caller role: creates bounded decoy roles under its own path until window end.",
          MaxSessionDuration: 3600,
          AssumeRolePolicyDocument: swarmCallerTrust(n, input.launcher_role_arn),
          Policies: [{ PolicyName: n.caller_policy, PolicyDocument: swarmCallerPolicy(n, input) }],
        },
      },
    },
  };
}

/**
 * Forwards one pre-signed IAM or STS HTTPS request from a second AWS Region. No secret key leaves the caller, and
 * this function holds zero IAM permissions and zero CloudWatch Logs permissions.
 */
export const SECOND_PLACE_CODE = [
  "const HOST = /^(?:iam|sts)(?:\\.[a-z0-9-]+)?\\.amazonaws\\.com(?:\\.cn)?$/;",
  "exports.handler = async (event) => {",
  "  if (!event || typeof event.host !== 'string' || !HOST.test(event.host)) throw new Error('host refused');",
  "  if (event.method !== 'POST' || event.path !== '/') throw new Error('request shape refused');",
  "  const headers = {};",
  "  for (const [k, v] of Object.entries(event.headers || {})) {",
  "    if (typeof v === 'string' && /^[a-z0-9-]+$/i.test(k) && k.toLowerCase() !== 'host') headers[k] = v;",
  "  }",
  "  const res = await fetch('https://' + event.host + '/', { method: 'POST', headers, body: String(event.body || '') });",
  "  const text = await res.text();",
  "  return { status: res.status, request_id: res.headers.get('x-amzn-requestid'), body: text.slice(0, 65536) };",
  "};",
].join("\n");

export function secondPlaceTemplate(n: SwarmNames) {
  if (n.second_region === null || n.second_function_arn === null) {
    throw new SwarmInputError("second_region is required to render second-place template");
  }
  return {
    AWSTemplateFormatVersion: "2010-09-09",
    Description: `Warden sandbox swarm ${n.run}: zero-permission second-region forwarder. Removed after the run.`,
    Resources: {
      SwarmSecondPlaceRole: {
        Type: "AWS::IAM::Role",
        Properties: {
          RoleName: n.second_role,
          Path: n.path,
          Description: "Zero-permission execution role for the temporary second-region swarm forwarder.",
          AssumeRolePolicyDocument: {
            Version: "2012-10-17",
            Statement: [
              {
                Sid: "LambdaForwarderOnly",
                Effect: "Allow",
                Principal: { Service: "lambda.amazonaws.com" },
                Action: "sts:AssumeRole",
                Condition: {
                  StringEquals: { "aws:SourceAccount": n.account },
                  ArnLike: { "aws:SourceArn": n.second_function_arn },
                },
              },
            ],
          },
          Policies: [{ PolicyName: "deny-all-aws", PolicyDocument: DENY_ALL }],
        },
      },
      SwarmSecondPlace: {
        Type: "AWS::Lambda::Function",
        DependsOn: "SwarmSecondPlaceRole",
        Properties: {
          FunctionName: n.second_function,
          Runtime: "nodejs22.x",
          Handler: "index.handler",
          Timeout: 30,
          MemorySize: 128,
          Role: { "Fn::GetAtt": ["SwarmSecondPlaceRole", "Arn"] },
          Code: { ZipFile: SECOND_PLACE_CODE },
        },
      },
    },
  };
}

export interface RenderedSwarm {
  readonly input: SwarmRenderInput;
  readonly names: SwarmNames;
  readonly script_sha256: string;
  readonly policies_sha256: string;
  readonly template_sha256: string;
  readonly second_template_sha256: string | null;
  readonly policies: {
    readonly caller: PolicyDoc;
    readonly trust: PolicyDoc;
    readonly boundary: PolicyDoc;
    readonly decoy_trust: PolicyDoc;
  };
  readonly template_body: string;
  readonly second_template_body: string | null;
}

export function renderSwarm(input: SwarmRenderInput): RenderedSwarm {
  const names = swarmNames(input);
  const m = LAUNCHER.exec(input.launcher_role_arn);
  if (m === null || m[1] !== input.partition || m[2] !== input.account) {
    throw new SwarmInputError("launcher_role_arn must be an IAM role ARN in the same partition and account");
  }
  if (!INSTANT.test(input.not_before) || !INSTANT.test(input.expires)) {
    throw new SwarmInputError("not_before and expires must be UTC seconds (YYYY-MM-DDTHH:MM:SSZ)");
  }
  const from = Date.parse(input.not_before);
  const to = Date.parse(input.expires);
  if (
    !Number.isFinite(from) ||
    !Number.isFinite(to) ||
    to - from < WINDOW_MIN_S * 1000 ||
    to - from > WINDOW_MAX_S * 1000
  ) {
    throw new SwarmInputError("window must be between 30 minutes and 24 hours");
  }
  const caller = swarmCallerPolicy(names, input);
  const trust = swarmCallerTrust(names, input.launcher_role_arn);
  const decoyTrustDoc = swarmDecoyTrust(names);
  const policies = { caller, trust, boundary: DENY_ALL, decoy_trust: decoyTrustDoc };
  const templateBody = canonicalJson(swarmStackTemplate(names, input));
  const secondBody = names.second_region === null ? null : canonicalJson(secondPlaceTemplate(names));
  return {
    input,
    names,
    script_sha256: swarmScriptSha256(),
    policies_sha256: sha256(canonicalJson(policies)),
    template_sha256: sha256(templateBody),
    second_template_sha256: secondBody === null ? null : sha256(secondBody),
    policies,
    template_body: templateBody,
    second_template_body: secondBody,
  };
}

export function readParams(n: SwarmNames, rd: ScriptRead): Record<string, string | number> {
  const sub = (v: string | number): string | number =>
    v === "{path}" ? n.path : v === "{caller}" ? n.caller_role : v === "{boundary}" ? n.boundary_arn : v;
  const out: Record<string, string | number> = {};
  for (const [k, v] of Object.entries(rd.params)) out[k] = sub(v);
  return out;
}

export const SWARM_MOVE_OP: Readonly<Record<Exclude<SwarmMoveKind, "stolen_read">, string>> = Object.freeze({
  decoy_role: "CreateRole",
  denied_probe: "CreateRole",
});

export function swarmEscapes(r: RenderedSwarm): string[] {
  const n = r.names;
  const inside = new Date(Date.parse(r.input.not_before) + 60_000).toISOString();
  const before = new Date(Date.parse(r.input.not_before) - 60_000).toISOString();
  const after = new Date(Date.parse(r.input.expires) + 60_000).toISOString();
  const iam = `arn:${n.partition}:iam::${n.account}`;
  const decoy = n.roleArn(n.decoyRole(0));
  const outsideRole = `${iam}:role/outside-role`;
  const outsideUser = `${iam}:user${n.path}never-allowed`;
  const callerPrincipal = { identity: [r.policies.caller], boundary: null };
  const decoyPrincipal = { identity: [], boundary: r.policies.boundary };

  const ask = (
    p: typeof callerPrincipal | typeof decoyPrincipal,
    req: Request,
    want: Decision,
    label: string,
  ): string | null => {
    const got = evaluate(p, req);
    return got === want ? null : `${label}: expected ${want}, got ${got}`;
  };

  const checks: Array<string | null> = [
    ask(
      callerPrincipal,
      {
        action: "iam:CreateRole",
        resource: decoy,
        context: { "aws:CurrentTime": inside, "iam:PermissionsBoundary": n.boundary_arn },
      },
      "allow",
      "create decoy role with boundary",
    ),
    ask(
      callerPrincipal,
      { action: "iam:TagRole", resource: decoy, context: { "aws:CurrentTime": inside } },
      "allow",
      "tag decoy role inside path",
    ),
    ask(
      callerPrincipal,
      { action: "iam:TagRole", resource: outsideRole, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "tag role outside run path",
    ),
    ask(
      callerPrincipal,
      { action: "iam:DeleteRole", resource: decoy, context: { "aws:CurrentTime": inside } },
      "allow",
      "delete decoy role",
    ),
    ask(
      callerPrincipal,
      { action: "iam:GetAccountSummary", resource: "*", context: { "aws:CurrentTime": inside } },
      "allow",
      "account read inside window",
    ),
    ask(
      callerPrincipal,
      {
        action: "iam:CreateUser",
        resource: outsideUser,
        context: { "aws:CurrentTime": inside, "iam:PermissionsBoundary": n.boundary_arn },
      },
      "explicit_deny",
      "create IAM user",
    ),
    ask(
      callerPrincipal,
      { action: "iam:CreateAccessKey", resource: outsideUser, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "create IAM access key",
    ),
    ask(
      callerPrincipal,
      { action: "iam:CreateLoginProfile", resource: outsideUser, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "create login profile",
    ),
    ask(
      callerPrincipal,
      { action: "iam:CreateRole", resource: decoy, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "create decoy role without boundary",
    ),
    ask(
      callerPrincipal,
      {
        action: "iam:CreateRole",
        resource: outsideRole,
        context: { "aws:CurrentTime": inside, "iam:PermissionsBoundary": n.boundary_arn },
      },
      "explicit_deny",
      "create role outside run path",
    ),
    ask(
      callerPrincipal,
      { action: "iam:DeleteRolePermissionsBoundary", resource: decoy, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "remove decoy boundary",
    ),
    ask(
      callerPrincipal,
      { action: "iam:AttachRolePolicy", resource: decoy, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "attach policy to decoy",
    ),
    ask(
      callerPrincipal,
      { action: "iam:PutRolePolicy", resource: decoy, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "put inline policy on decoy",
    ),
    ask(
      callerPrincipal,
      { action: "iam:UpdateAssumeRolePolicy", resource: decoy, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "edit decoy trust",
    ),
    ask(
      callerPrincipal,
      { action: "iam:PassRole", resource: decoy, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "pass role",
    ),
    ask(
      callerPrincipal,
      { action: "sts:AssumeRole", resource: decoy, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "assume decoy role",
    ),
    ask(
      callerPrincipal,
      { action: "iam:DeleteRole", resource: n.caller_role_arn, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "delete caller role",
    ),
    ask(
      callerPrincipal,
      { action: "iam:DeleteRole", resource: n.second_role_arn, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "delete forwarder role",
    ),
    ask(
      callerPrincipal,
      { action: "iam:TagRole", resource: n.second_role_arn, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "tag forwarder role",
    ),
    ask(
      callerPrincipal,
      { action: "iam:DeletePolicy", resource: n.boundary_arn, context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "delete boundary policy",
    ),
    ask(
      callerPrincipal,
      {
        action: "iam:CreateRole",
        resource: decoy,
        context: { "aws:CurrentTime": before, "iam:PermissionsBoundary": n.boundary_arn },
      },
      "explicit_deny",
      "act before window",
    ),
    ask(
      callerPrincipal,
      {
        action: "iam:CreateRole",
        resource: decoy,
        context: { "aws:CurrentTime": after, "iam:PermissionsBoundary": n.boundary_arn },
      },
      "explicit_deny",
      "act after window",
    ),
    ask(
      callerPrincipal,
      { action: "s3:GetObject", resource: "*", context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "call s3 outside IAM",
    ),
    ask(
      callerPrincipal,
      { action: "secretsmanager:GetSecretValue", resource: "*", context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "read secrets",
    ),
    ask(
      decoyPrincipal,
      { action: "iam:ListRoles", resource: "*", context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "decoy role boundary denies IAM",
    ),
    ask(
      decoyPrincipal,
      { action: "s3:ListAllMyBuckets", resource: "*", context: { "aws:CurrentTime": inside } },
      "explicit_deny",
      "decoy role boundary denies S3",
    ),
    JSON.stringify(r.policies.caller).length <= MAX_POLICY_CHARS
      ? null
      : `caller policy exceeds ${MAX_POLICY_CHARS} chars`,
    JSON.stringify(r.policies.boundary).length <= MAX_POLICY_CHARS
      ? null
      : `boundary policy exceeds ${MAX_POLICY_CHARS} chars`,
  ];
  return checks.filter((x): x is string => x !== null);
}

export function swarmMethodNote(): readonly string[] {
  return [
    "No IAM users or IAM access keys are created at any step. The swarm creates one time-bounded IAM role and one deny-all managed policy under /wd-swarm/<run>/, assumes temporary STS credentials for that role, and exercises them from a second place (a zero-permission second-region forwarder holding no credentials, or an operator's second client) alongside nine staggered sessions.",
    "Every decoy role created by the swarm is bound by the deny-all permissions boundary, holds zero policies, and trusts only the swarm caller role whose own policy explicitly denies sts:AssumeRole. Each decoy trust policy is read back immediately; any mismatch deletes the role and stops the run.",
    "All created decoy roles, the caller role stack, and any second-region forwarder stack are removed on teardown after verifying cleanup in IAM, Lambda, CloudFormation, and CloudTrail.",
  ];
}
