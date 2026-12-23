// JEWEL_ACTIONS and the code-default jewels. L1, pure. The actions are a closed constant, never model text; each names
// the one kind of resource it acts on, so a simulator answer is read only for an (action, resource) pair of the same
// kind.

import type { AssetClass } from "../model/evidence.js";
import type { AccountId } from "../model/primitives.js";

/** The jewel classes a case shows, the console's `JEWEL_CLASSES` (src/console/model/cases.ts) in the same order. */
export const JEWEL_CLASSES = ["data", "signing_key", "audit_log", "admin_principal", "funds", "secret"] as const;
export type JewelClass = (typeof JEWEL_CLASSES)[number];

/** The kinds of resource a jewel can be, read from its ARN alone. */
export const JEWEL_KINDS = [
  "kms_key",
  "secret",
  "ssm_parameter",
  "s3_bucket",
  "s3_object",
  "trail",
  "log_group",
  "role",
  "user",
  "idp",
  "cluster",
  "db_instance",
  "db_cluster",
] as const;
export type JewelKind = (typeof JEWEL_KINDS)[number];

export interface JewelAction {
  readonly action: string;
  readonly on: JewelKind;
}

const A = (on: JewelKind, ...actions: string[]): JewelAction[] => actions.map((action) => ({ action, on }));

/** The simulator's question, about forty actions. Order is fixed so every request is the same shape. */
export const JEWEL_ACTIONS: readonly JewelAction[] = Object.freeze(
  [
    ...A("kms_key", "kms:Sign", "kms:Decrypt", "kms:GenerateDataKey", "kms:PutKeyPolicy", "kms:CreateGrant"),
    ...A("kms_key", "kms:ScheduleKeyDeletion"),
    ...A("secret", "secretsmanager:GetSecretValue", "secretsmanager:PutResourcePolicy"),
    ...A("ssm_parameter", "ssm:GetParameter"),
    ...A("s3_object", "s3:GetObject", "s3:PutObject", "s3:DeleteObject"),
    ...A("s3_bucket", "s3:PutBucketPolicy", "s3:DeleteBucket"),
    ...A("trail", "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail"),
    ...A("trail", "cloudtrail:PutEventSelectors"),
    ...A("log_group", "logs:DeleteLogGroup", "logs:PutRetentionPolicy"),
    ...A("role", "sts:AssumeRole", "iam:PassRole", "iam:UpdateAssumeRolePolicy", "iam:AttachRolePolicy"),
    ...A("role", "iam:PutRolePolicy", "iam:DeleteRolePermissionsBoundary"),
    ...A("user", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile", "iam:AttachUserPolicy"),
    ...A("user", "iam:PutUserPolicy"),
    ...A("idp", "iam:UpdateSAMLProvider", "iam:UpdateOpenIDConnectProviderThumbprint"),
    ...A("cluster", "eks:AccessKubernetesApi", "eks:CreateAccessEntry", "eks:AssociateAccessPolicy"),
    ...A("db_instance", "rds:CreateDBSnapshot", "rds:DeleteDBInstance"),
    ...A("db_cluster", "rds:CreateDBClusterSnapshot", "rds:DeleteDBCluster"),
  ].map((a) => Object.freeze(a)),
);

/** The follow-up read's ceilings (A1.4 `iam.simulate`) and the per-case principal cap (A1.5). */
export const MAX_SIM_ACTIONS = 40;
export const MAX_SIM_RESOURCES = 10;
export const MAX_CASE_PRINCIPALS = 6;

const ACTION_KIND: ReadonlyMap<string, JewelKind> = new Map(JEWEL_ACTIONS.map((a) => [a.action, a.on]));

/** The kind an action of JEWEL_ACTIONS acts on; undefined for any other action. */
export function kindOfAction(action: string): JewelKind | undefined {
  return ACTION_KIND.get(action);
}

const PARTITION = "(aws|aws-us-gov|aws-cn)";
const REGION = "[a-z]{2}(-[a-z]+)+-[0-9]";
const ACCT = "[0-9]{12}";
const NAME = "[A-Za-z0-9+=,.@_/:-]{1,512}";
const ARN_KINDS: readonly (readonly [RegExp, JewelKind])[] = [
  [new RegExp(`^arn:${PARTITION}:kms:${REGION}:${ACCT}:key/[A-Za-z0-9-]{1,128}$`), "kms_key"],
  [new RegExp(`^arn:${PARTITION}:secretsmanager:${REGION}:${ACCT}:secret:${NAME}$`), "secret"],
  [new RegExp(`^arn:${PARTITION}:ssm:${REGION}:${ACCT}:parameter/${NAME}$`), "ssm_parameter"],
  [new RegExp(`^arn:${PARTITION}:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]/\\*$`), "s3_object"],
  [new RegExp(`^arn:${PARTITION}:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`), "s3_bucket"],
  [new RegExp(`^arn:${PARTITION}:cloudtrail:${REGION}:${ACCT}:trail/[A-Za-z0-9._-]{1,128}$`), "trail"],
  [new RegExp(`^arn:${PARTITION}:logs:${REGION}:${ACCT}:log-group:[A-Za-z0-9_./#-]{1,512}(:\\*)?$`), "log_group"],
  [new RegExp(`^arn:${PARTITION}:iam::${ACCT}:role/${NAME}$`), "role"],
  [new RegExp(`^arn:${PARTITION}:iam::${ACCT}:user/${NAME}$`), "user"],
  [new RegExp(`^arn:${PARTITION}:iam::${ACCT}:(saml-provider|oidc-provider)/${NAME}$`), "idp"],
  [new RegExp(`^arn:${PARTITION}:eks:${REGION}:${ACCT}:cluster/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`), "cluster"],
  [new RegExp(`^arn:${PARTITION}:rds:${REGION}:${ACCT}:db:[a-z][a-z0-9-]{0,62}$`), "db_instance"],
  [new RegExp(`^arn:${PARTITION}:rds:${REGION}:${ACCT}:cluster:[a-z][a-z0-9-]{0,62}$`), "db_cluster"],
];

/** A resource ARN's jewel kind, by exact format; null for anything else (so it is never sent). */
export function kindOfArn(arn: string): JewelKind | null {
  if (arn.length > 2048) return null;
  for (const [re, kind] of ARN_KINDS) if (re.test(arn)) return kind;
  return null;
}

/** The account an ARN names; an S3 ARN names none, so its owner comes from the jewel record. */
export function accountOfArn(arn: string): AccountId | null {
  const acct = arn.split(":")[4] ?? "";
  return /^[0-9]{12}$/.test(acct) ? acct : null;
}

/** A jewel with its exact ARN. The exact value stays server-side; the handle is what a page or a payload names. */
export interface Jewel {
  readonly arn: string;
  readonly kind: JewelKind;
  readonly class: JewelClass;
  readonly account: AccountId;
  readonly handle: string;
}

/** What the caller knows of one resource: its exact ARN, owner, display handle, and the code-derived facts. */
export interface JewelFact {
  readonly arn: string;
  readonly account: AccountId;
  readonly handle: string;
  readonly asset_class?: AssetClass;
  // Privilege tier (src/rules/iam/privilege.ts) for a principal.
  readonly tier?: string;
  // A KMS key the organisation trail encrypts with.
  readonly org_trail_key?: boolean;
}

/** The code-default class of one resource, or null when it is not a jewel by default. */
export function codeDefaultClass(f: JewelFact): JewelClass | null {
  const kind = kindOfArn(f.arn);
  if (kind === null || kind === "s3_object") return null;
  switch (kind) {
    case "role":
    case "user":
      return f.tier === "admin" ? "admin_principal" : f.tier === "funds" ? "funds" : null;
    case "idp":
      // An identity provider mints principals: reaching one is reaching whoever it federates into.
      return "admin_principal";
    case "kms_key":
      if (f.asset_class === "signing_key") return "signing_key";
      return f.org_trail_key === true ? "audit_log" : null;
    case "trail":
      return "audit_log";
    case "s3_bucket":
    case "log_group":
      return f.asset_class === "audit_log" ? "audit_log" : f.asset_class === "prod_db" ? "data" : null;
    case "db_instance":
    case "db_cluster":
      return f.asset_class === "prod_db" ? "data" : null;
    case "secret":
    case "ssm_parameter":
    case "cluster":
      return null;
  }
}

const CLASS_RANK: Readonly<Record<JewelClass, number>> = {
  funds: 0,
  signing_key: 1,
  admin_principal: 2,
  audit_log: 3,
  data: 4,
  secret: 5,
};

/** The code-default jewels among these facts, in a fixed order: class, then ARN. Duplicates collapse. */
export function codeDefaultJewels(facts: readonly JewelFact[]): Jewel[] {
  const out = new Map<string, Jewel>();
  for (const f of facts) {
    const cls = codeDefaultClass(f);
    const kind = kindOfArn(f.arn);
    if (cls === null || kind === null || !/^[0-9]{12}$/.test(f.account)) continue;
    const prev = out.get(f.arn);
    if (prev === undefined || CLASS_RANK[cls] < CLASS_RANK[prev.class])
      out.set(f.arn, Object.freeze({ arn: f.arn, kind, class: cls, account: f.account, handle: f.handle }));
  }
  return orderJewels([...out.values()]);
}

export function orderJewels(jewels: readonly Jewel[]): Jewel[] {
  return [...jewels].sort(
    (a, b) => CLASS_RANK[a.class] - CLASS_RANK[b.class] || (a.arn < b.arn ? -1 : a.arn > b.arn ? 1 : 0),
  );
}

/** The resource ARNs one jewel is simulated against: a bucket is asked about itself and its objects. */
export function simResources(j: Jewel): string[] {
  return j.kind === "s3_bucket" ? [j.arn, `${j.arn}/*`] : [j.arn];
}
