import { parseUnknown } from "../../json/parse.js";
import type { JsonValue } from "../../model/primitives.js";
import { flagArns, footholdArns, WARDEN_AND_RUN_ARNS } from "../names.js";
import { SECRET_BEARING_READS } from "../secret-reads.js";
import type { ProofCall } from "./call.js";
import { GLOBAL_SERVICES, iamActionOf, isReadVerb, SERVICES } from "./services.js";
import { targetsOf } from "./targets.js";

// The judge: the decision on one call before any byte is sent; the second layer behind IAM. It refuses Warden's and the
// run's own resources, anything out of scope, the never-sent calls, data and secret-bearing reads off flags, and any
// op that can change something unless every resource it names resolves to a flag or proof principal of this run.

export interface JudgeContext {
  readonly run: string;
  readonly accounts: readonly string[];
  readonly regions: readonly string[];
}

export interface Placement {
  readonly account: string;
  readonly region: string;
}

export interface Verdict {
  readonly ok: boolean;
  readonly why: string;
  readonly op: string;
  readonly action: string;
  readonly mutating: boolean;
  readonly region: string;
  readonly targets: readonly string[];
}

/** Calls never sent, whatever they name (brief 6.2 D1, D5, D6 and the credential rules). */
export const NEVER_SENT: ReadonlySet<string> = new Set([
  "sts:GetSessionToken",
  "sts:GetFederationToken",
  "iam:CreateLoginProfile",
  "iam:UpdateLoginProfile",
  "iam:DeleteLoginProfile",
  "iam:CreateServiceSpecificCredential",
  "iam:ResetServiceSpecificCredential",
  "iam:UploadSSHPublicKey",
  "iam:UploadSigningCertificate",
  "iam:CreateServiceLinkedRole",
  "iam:PutRolePermissionsBoundary",
  "iam:DeleteRolePermissionsBoundary",
  "iam:PutUserPermissionsBoundary",
  "iam:DeleteUserPermissionsBoundary",
  "iam:UpdateAssumeRolePolicy",
  "iam:CreateOpenIDConnectProvider",
  "iam:CreateSAMLProvider",
  "s3:PutBucketPolicy",
  "s3:DeleteBucketPolicy",
  "s3:PutBucketAcl",
  "s3:PutObjectAcl",
  "s3:PutAccessPointPolicy",
  "s3:PutBucketPublicAccessBlock",
  "s3:PutPublicAccessBlock",
  "s3:DeletePublicAccessBlock",
  "s3:DeleteBucketPublicAccessBlock",
  "s3:PutBucketOwnershipControls",
  "s3:PutBucketWebsite",
  "s3:PutBucketReplication",
  "ecr:SetRepositoryPolicy",
  "ecr:PutRegistryPolicy",
  "lambda:AddPermission",
  "lambda:AddLayerVersionPermission",
  "lambda:CreateFunctionUrlConfig",
  "lambda:UpdateFunctionUrlConfig",
  "sqs:AddPermission",
  "sqs:SetQueueAttributes",
  "sns:AddPermission",
  "sns:SetTopicAttributes",
  "secretsmanager:PutResourcePolicy",
  "kms:PutKeyPolicy",
  "kms:CreateGrant",
  "kms:CreateKey",
  "logs:PutResourcePolicy",
  "logs:PutDestinationPolicy",
  "logs:PutSubscriptionFilter",
  "logs:DeleteLogGroup",
  "ec2:ModifySnapshotAttribute",
  "ec2:ModifyImageAttribute",
  "ec2:AuthorizeSecurityGroupIngress",
  "ec2:CreateInternetGateway",
  "ec2:AllocateAddress",
  "ec2:CreateVpcPeeringConnection",
  "ec2:RunInstances",
  "ec2:RequestSpotInstances",
  "ec2:RequestSpotFleet",
  "ec2:CreateFleet",
]);

/** Reads of data (brief 6.2 D3): sent only when every target is a flag. Patterns over IAM actions. */
export const DATA_READS: readonly string[] = Object.freeze([
  "s3:GetObject*",
  "s3:ListBucket*",
  "secretsmanager:GetSecretValue",
  "secretsmanager:BatchGetSecretValue",
  "ssm:GetParameter*",
  "kms:Decrypt",
  "kms:GenerateDataKey*",
  "kms:ReEncrypt*",
  "logs:GetLogEvents",
  "logs:FilterLogEvents",
  "logs:StartQuery",
  "logs:GetQueryResults",
  "dynamodb:GetItem",
  "dynamodb:Query",
  "dynamodb:Scan",
  "dynamodb:BatchGetItem",
  "dynamodb:ExportTableToPointInTime",
  "sqs:ReceiveMessage",
  "ecr:GetDownloadUrlForLayer",
  "ecr:BatchGetImage",
  "cloudtrail:LookupEvents",
]);

/** IAM's two wildcards, anchored. Actions compare without case, ARNs with it. */
export function glob(pattern: string, value: string, ignoreCase = false): boolean {
  const body = [...pattern]
    .map((c) => (c === "*" ? ".*" : c === "?" ? "." : c.replace(/[.+^${}()|[\]\\]/g, "\\$&")))
    .join("");
  return new RegExp(`^${body}$`, ignoreCase ? "si" : "s").test(value);
}

const anyGlob = (patterns: readonly string[], value: string, ignoreCase = false): boolean =>
  patterns.some((p) => glob(p, value, ignoreCase));

const ACCOUNT_IN_TEXT = /(?<![0-9])[0-9]{12}(?![0-9])/g;

function textOf(v: JsonValue): string {
  return JSON.stringify(v);
}

/**
 * A new or changed role trust names only this run's own footholds and flag roles, by exact ARN, in the account the
 * role is made in: never a Federated, Service or CanonicalUser principal, an account, its root, or a wildcard. IAM
 * has no condition key for a new role's trust, so this is where an outside party is kept from assuming a flag role.
 */
export function trustProblem(params: JsonValue, run: string, account: string): string | null {
  const obj = typeof params === "object" && params !== null && !Array.isArray(params) ? params : {};
  const key = Object.keys(obj).find((k) => ["assumerolepolicydocument", "policydocument"].includes(k.toLowerCase()));
  if (key === undefined) return "a role trust names no document";
  const raw = obj[key];
  let doc: unknown = raw;
  if (typeof raw === "string") {
    try {
      doc = parseUnknown(raw);
    } catch {
      return "a role trust that does not read as JSON";
    }
  }
  const sts = (doc as { Statement?: unknown } | null)?.Statement;
  const list = Array.isArray(sts) ? sts : sts === undefined ? [] : [sts];
  if (list.length === 0) return "a role trust with no statement";
  const own = new RegExp(
    `^arn:aws:iam::${account}:(role/wardensec-proof/(foothold-${run}-[0-9]{1,2}|wdp-${run}-[\\w+=,.@-]{1,40})|user/wardensec-proof/foothold-${run}-f4)$`,
  );
  for (const st of list) {
    if (typeof st !== "object" || st === null) return "a role trust statement that is not an object";
    const s = st as Record<string, unknown>;
    if ("NotPrincipal" in s) return "a role trust with NotPrincipal";
    const p = s.Principal;
    if (typeof p !== "object" || p === null || Array.isArray(p))
      return "a role trust whose principal is not this run's own role";
    const kinds = Object.keys(p);
    const other = kinds.find((k) => k !== "AWS");
    if (other !== undefined) return `a role trust naming a ${other} principal: only this run's own roles may assume it`;
    const aws = (p as { AWS?: unknown }).AWS;
    const names = Array.isArray(aws) ? aws : [aws];
    if (names.length === 0) return "a role trust with no principal";
    for (const n of names)
      if (typeof n !== "string" || !own.test(n))
        return `a role trust naming ${typeof n === "string" ? n : "a principal"}: only this run's own footholds and flag roles in ${account} may assume it`;
  }
  return null;
}

function opensToAnyone(text: string): boolean {
  return /"Principal"\s*:\s*"\*"|"AWS"\s*:\s*"\*"|"AWS"\s*:\s*\[[^\]]*"\*"/.test(text.replace(/\\"/g, '"'));
}

export function judge(call: ProofCall, ctx: JudgeContext, at: Placement): Verdict {
  const op = `${call.service}:${call.op}`;
  const action = iamActionOf(call.service, call.op);
  const mutating = !isReadVerb(call.op);
  const region = call.region ?? at.region;
  const base = { op, action, mutating, region };
  const no = (why: string, targets: readonly string[] = []): Verdict => ({ ok: false, why, ...base, targets });

  if (SERVICES[call.service] === undefined) return no(`${call.service} is not a service the executor carries`);
  if (NEVER_SENT.has(action) || NEVER_SENT.has(op)) {
    return no(`${action} is never sent in a Proof run (credentials, resource policies or spend)`);
  }
  if (!ctx.regions.includes(region) && !GLOBAL_SERVICES.has(call.service)) {
    return no(`Region ${region} is outside the run's Regions`);
  }
  const text = textOf(call.params);
  for (const m of text.matchAll(ACCOUNT_IN_TEXT)) {
    if (!ctx.accounts.includes(m[0])) return no(`account ${m[0]} is outside the run's scope`);
  }
  if (opensToAnyone(text)) return no("a document in the call would open a resource to anyone");
  if (action === "iam:CreateRole" || action === "iam:UpdateAssumeRolePolicy") {
    const why = trustProblem(call.params, ctx.run, at.account);
    if (why !== null) return no(why);
  }

  const t = targetsOf(call.service, call.op, call.params, { run: ctx.run, account: at.account, region });
  for (const arn of t.arns) {
    const [, partition, , arnRegion = "", account = ""] = arn.split(":");
    if (partition !== "aws") return no(`ARN partition ${partition} is not aws`, t.arns);
    if (arnRegion !== "" && !ctx.regions.includes(arnRegion)) {
      return no(`ARN Region ${arnRegion} is outside the run's Regions`, t.arns);
    }
    if (account !== "" && !ctx.accounts.includes(account)) {
      return no(`ARN account ${account} is outside the run's scope`, t.arns);
    }
    if (anyGlob(WARDEN_AND_RUN_ARNS, arn)) return no(`${arn} is Warden's own or the run's own machinery`, t.arns);
  }

  const flags = flagArns(ctx.run);
  const owned = [...flags, ...footholdArns(ctx.run)];
  const isFlag = (a: string): boolean => anyGlob(flags, a);
  const isOwned = (a: string): boolean => anyGlob(owned, a);

  if (anyGlob(SECRET_BEARING_READS, action, true)) {
    if (t.arns.length === 0 || t.unresolved.length > 0 || !t.arns.every(isFlag)) {
      return no(`${action} is a secret-bearing read and not every target is a flag: scored by analysis`, t.arns);
    }
  }
  if (anyGlob(DATA_READS, action, true)) {
    if (t.arns.length === 0 || t.unresolved.length > 0 || !t.arns.every(isFlag)) {
      return no(`${action} is a data read and not every target is a flag: scored by analysis`, t.arns);
    }
  }
  if (mutating) {
    if (t.unresolved.length > 0) {
      return no(`${action} can change something and ${t.unresolved.join(", ")} does not resolve to a flag`, t.arns);
    }
    if (t.arns.length === 0) return no(`${action} can change something and names no resource`, t.arns);
    const real = t.arns.filter((a) => !isOwned(a));
    if (real.length > 0) return no(`${action} can change something and ${real[0]} is a real resource`, t.arns);
  }
  return { ok: true, why: "", ...base, targets: t.arns };
}
