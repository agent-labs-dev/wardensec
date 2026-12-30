// V-010 scenario builders: iam.user / iam.role / iam.group / iam.policy / iam.access_key / iam.credential_report / eks.nodegroup /
// eks.pod_identity_assoc records shaped exactly as normalise/kinds.ts + normalisePolicyDocument emit them (literal
// actions and AWS-owned ARNs, keyed hashes for everything else, Condition[] entries, STR# handles in `untrusted`).
// Nothing here names a real estate; tools/gen-rule-fixtures.ts writes V010_FIXTURES to fixtures/rules/V-010/**.
import type { z } from "zod";
import type { EvidenceKind, EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  healthyReceipts,
  NOW,
  nextHandle,
  OTHER_ACCOUNT,
  RUN_ID,
  receipt,
} from "./estate.js";

export type RuleFixtureInput = z.input<typeof RuleFixture>;

export const CREATED = "2025-01-01T00:00:00Z";
// 130 d and 1 d before NOW (2026-09-08T06:00:00Z).
export const STALE_USED = "2026-05-01T00:00:00Z";
export const RECENT_USED = "2026-09-07T00:00:00Z";
export const EKS_REGION = "us-east-1";

export const ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess";
export const IAM_FULL_ARN = "arn:aws:iam::aws:policy/IAMFullAccess";
export const POWER_USER_ARN = "arn:aws:iam::aws:policy/PowerUserAccess";
export const S3_READ_ARN = "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess";
export const READ_ONLY_ARN = "arn:aws:iam::aws:policy/ReadOnlyAccess";

// A stand-in for the run's keyed hash: deterministic, 32 hex, never the value.
export function h(value: string): KeyedHash {
  return sha256Hex(`v010|${value}`).slice(0, 32);
}

export function customerPolicyArn(name: string, account = ACCOUNT): string {
  return `arn:aws:iam::${account}:policy/${name}`;
}
export function roleArn(name: string, account = ACCOUNT): string {
  return `arn:aws:iam::${account}:role/${name}`;
}
export function userArn(name: string, account = ACCOUNT): string {
  return `arn:aws:iam::${account}:user/${name}`;
}
export function groupArn(name: string, account = ACCOUNT): string {
  return `arn:aws:iam::${account}:group/${name}`;
}

// ---- policy trees (normalisePolicyDocument output) ----------------------------------------------------------

export interface ConditionEntry {
  op: string;
  key: string;
  values: JsonValue[];
}
export type Tree = { [key: string]: JsonValue };

export interface StatementOpts {
  effect?: "Allow" | "Deny";
  not?: boolean;
  // Already-normalised resource entries: "*", "wild:<h>" or "<h>"; null omits Resource (trust statements).
  resources?: string[] | null;
  notResources?: string[];
  condition?: ConditionEntry[];
  principal?: Tree;
}

export function statement(actions: string[], opts: StatementOpts = {}): Tree {
  const st: Tree = { Effect: opts.effect ?? "Allow" };
  if (opts.principal !== undefined) st.Principal = opts.principal;
  if (actions.length > 0) st[opts.not === true ? "NotAction" : "Action"] = [...actions].sort();
  if (opts.notResources !== undefined) st.NotResource = [...opts.notResources].sort();
  else if (opts.resources !== null) st.Resource = [...(opts.resources ?? ["*"])].sort();
  if (opts.condition !== undefined) {
    st.Condition = opts.condition.map((c) => ({ op: c.op, key: c.key, values: c.values }));
  }
  return st;
}

export function doc(...statements: Tree[]): Tree {
  return { Version: "2012-10-17", Statement: statements };
}

export const MFA_CONDITION: ConditionEntry[] = [{ op: "Bool", key: "aws:MultiFactorAuthPresent", values: ["true"] }];
export const WILDCARD_ADMIN_DOC = doc(statement(["*"]));
export const IAM_FULL_DOC = doc(statement(["iam:*"]));
// PowerUserAccess: NotAction over iam/organizations/account plus a few reads.
export const POWER_USER_DOC = doc(
  statement(["account:*", "iam:*", "organizations:*"], { not: true }),
  statement(["iam:CreateServiceLinkedRole", "iam:ListRoles", "organizations:DescribeOrganization"]),
);
export const S3_READ_DOC = doc(statement(["s3:Get*", "s3:List*"]));
export const READ_ONLY_DOC = doc(statement(["ec2:Describe*", "iam:Get*", "iam:List*", "s3:Get*", "s3:List*"]));
// A boundary that leaves nothing any clause reports: it lists, and reads no object.
export const LIST_ONLY_DOC = doc(statement(["ec2:Describe*", "iam:Get*", "iam:List*", "s3:List*"]));

export interface TrustOpts {
  service?: string[];
  oidc?: string;
  saml?: string;
  // Account root principals; the own account is the human path, a foreign one is external trust.
  accounts?: string[];
  any?: boolean;
  condition?: ConditionEntry[];
}

export function trust(opts: TrustOpts): Tree {
  const principal: Tree = {};
  if (opts.any === true) principal.Any = true;
  const aws = (opts.accounts ?? []).map((a) => ({ h: h(`arn:aws:iam::${a}:root`), account: a, kind: "root" }));
  if (aws.length > 0) principal.AWS = aws;
  if (opts.service !== undefined && opts.service.length > 0) principal.Service = [...opts.service].sort();
  const federated: Tree[] = [];
  if (opts.oidc !== undefined) federated.push({ h: h(opts.oidc), kind: "oidc" });
  if (opts.saml !== undefined) federated.push({ h: h(opts.saml), kind: "saml" });
  if (federated.length > 0) principal.Federated = federated;
  const action =
    opts.oidc !== undefined
      ? "sts:AssumeRoleWithWebIdentity"
      : opts.saml !== undefined
        ? "sts:AssumeRoleWithSAML"
        : "sts:AssumeRole";
  return doc(
    statement([action], {
      principal,
      resources: null,
      ...(opts.condition !== undefined ? { condition: opts.condition } : {}),
    }),
  );
}

export const HUMAN_TRUST = trust({ accounts: [ACCOUNT] });
const NAMED_OPERATOR_TRUST = doc(
  statement(["sts:AssumeRole"], {
    principal: { AWS: [{ h: h(userArn("operator")), account: ACCOUNT, kind: "user" }] },
    resources: null,
  }),
);
export const EC2_TRUST = trust({ service: ["ec2.amazonaws.com"] });
export const LAMBDA_TRUST = trust({ service: ["lambda.amazonaws.com"] });
export const OIDC_TRUST = trust({ oidc: `arn:aws:iam::${ACCOUNT}:oidc-provider/token.actions.githubusercontent.com` });
export const EXTERNAL_TRUST = trust({ accounts: [OTHER_ACCOUNT] });

// ---- records ------------------------------------------------------------------------------------------------

interface RecordOpts {
  kind: EvidenceKind;
  account?: string;
  region?: string;
  stableId: string;
  stableIdH?: KeyedHash;
  api: string;
  type: string;
  material: Tree;
  volatile?: Tree;
  untrusted?: Record<string, string>;
  asset_class?: EvidenceRecord["asset_class"];
}

let strCounter = 100;
export function nextStr(): `STR#${number}` {
  strCounter += 1;
  return `STR#${strCounter}`;
}

function record(o: RecordOpts): EvidenceRecord {
  const account = o.account ?? ACCOUNT;
  const region = o.region ?? "global";
  return {
    eid: eidFor(o.kind, account, region, o.stableId),
    ahash: ahashOf(o.material, {}),
    vhash: sha256Hex(`v|${o.stableId}|${JSON.stringify(o.volatile ?? {})}`),
    kind: o.kind,
    source: {
      api: o.api,
      account,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${o.kind}|${o.stableId}`),
      request: { MaxItems: 1000 },
    },
    resource: { type: o.type, stable_id_h: o.stableIdH ?? h(o.stableId), handle: nextHandle() },
    observed_at: NOW,
    material: o.material,
    volatile: { ...o.volatile, ...(HOLDS_POLICIES.has(o.kind) ? { PolicyEntriesRead: true } : {}) },
    untrusted: o.untrusted ?? {},
    fingerprints: {},
    asset_class: o.asset_class ?? "identity",
    collector_run_id: RUN_ID,
  };
}

// The kinds whose records say their policies' entries were read before they were hashed.
const HOLDS_POLICIES: ReadonlySet<EvidenceKind> = new Set(["iam.user", "iam.role", "iam.group", "iam.policy"]);

// An attachment entry as the normaliser keeps it: AWS-owned ARNs literal, customer ARNs keyed-hashed.
export function attachment(arn: string): Tree {
  return /^arn:[a-z-]+:iam::aws:policy\//.test(arn) ? { PolicyArn: arn } : { PolicyArn_h: h(arn) };
}

function boundaryEntry(arn: string): Tree {
  return /^arn:[a-z-]+:iam::aws:policy\//.test(arn)
    ? { PermissionsBoundaryArn: arn }
    : { PermissionsBoundaryArn_h: h(arn) };
}

export interface RoleOpts {
  account?: string;
  trust?: Tree;
  inline?: Tree[];
  attached?: string[];
  instanceProfile?: boolean;
  boundary?: string;
  // null = no RoleLastUsed at all (>= 400 d or never).
  lastUsed?: string | null;
  created?: string;
  untrusted?: Record<string, string>;
}

export function roleId(name: string): string {
  return `AROA${sha256Hex(`role|${name}`).slice(0, 16).toUpperCase()}`;
}
export function userId(name: string): string {
  return `AIDA${sha256Hex(`user|${name}`).slice(0, 16).toUpperCase()}`;
}

export function roleRecord(name: string, opts: RoleOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const id = roleId(name);
  const material: Tree = {
    Arn_h: h(roleArn(name, account)),
    CreateDate: opts.created ?? CREATED,
    MaxSessionDuration: 3600,
    AssumeRolePolicyDocument: opts.trust ?? HUMAN_TRUST,
    AttachedManagedPolicies: (opts.attached ?? []).map(attachment),
    RolePolicyList: (opts.inline ?? []).map((d) => ({ PolicyDocument: d })),
    InstanceProfileList:
      opts.instanceProfile === true ? [{ Arn_h: h(`arn:aws:iam::${account}:instance-profile/${name}`) }] : [],
  };
  if (opts.boundary !== undefined) material.PermissionsBoundary = boundaryEntry(opts.boundary);
  const volatile: Tree = {};
  const lastUsed = opts.lastUsed === undefined ? RECENT_USED : opts.lastUsed;
  if (lastUsed !== null) volatile.RoleLastUsed = { LastUsedDate: lastUsed, Region: "us-east-1" };
  const untrusted: Record<string, string> = {
    "material.RoleName": nextStr(),
    "material.Path": nextStr(),
    ...(opts.inline ?? []).reduce<Record<string, string>>((acc, _d, i) => {
      acc[`material.RolePolicyList[${i}].PolicyName`] = nextStr();
      return acc;
    }, {}),
    ...opts.untrusted,
  };
  return record({
    kind: "iam.role",
    account,
    stableId: id,
    api: "iam:GetAccountAuthorizationDetails",
    type: "AWS::IAM::Role",
    material,
    volatile,
    untrusted,
  });
}

export interface UserOpts {
  account?: string;
  inline?: Tree[];
  attached?: string[];
  groups?: string[];
  console?: boolean;
  mfa?: boolean;
  boundary?: string;
  passwordLastUsed?: string;
  created?: string;
  untrusted?: Record<string, string>;
}

export function userRecord(name: string, opts: UserOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const id = userId(name);
  const material: Tree = {
    Arn_h: h(userArn(name, account)),
    CreateDate: opts.created ?? CREATED,
    AttachedManagedPolicies: (opts.attached ?? []).map(attachment),
    UserPolicyList: (opts.inline ?? []).map((d) => ({ PolicyDocument: d })),
    GroupList_h: (opts.groups ?? []).map((g) => h(g)).sort(),
    MFADevices: opts.mfa === true ? [{ SerialNumber_h: h(`mfa/${name}`), EnableDate: CREATED }] : [],
  };
  if (opts.console === true) material.LoginProfile = { CreateDate: CREATED, PasswordResetRequired: false };
  if (opts.boundary !== undefined) material.PermissionsBoundary = boundaryEntry(opts.boundary);
  const volatile: Tree = { AtRootPath: !name.includes("/") };
  if (opts.passwordLastUsed !== undefined) volatile.PasswordLastUsed = opts.passwordLastUsed;
  const untrusted: Record<string, string> = {
    "material.UserName": nextStr(),
    "material.Path": nextStr(),
    ...(opts.groups ?? []).reduce<Record<string, string>>((acc, _g, i) => {
      acc[`material.GroupList[${i}]`] = nextStr();
      return acc;
    }, {}),
    ...opts.untrusted,
  };
  return record({
    kind: "iam.user",
    account,
    stableId: id,
    api: "iam:GetAccountAuthorizationDetails",
    type: "AWS::IAM::User",
    material,
    volatile,
    untrusted,
  });
}

export interface GroupOpts {
  account?: string;
  inline?: Tree[];
  attached?: string[];
  untrusted?: Record<string, string>;
}

export function groupId(name: string): string {
  return `AGPA${sha256Hex(`group|${name}`).slice(0, 16).toUpperCase()}`;
}

// An iam.group record. GroupName_h is keyed from the bare name, exactly as a member's GroupList_h entry is.
export function groupRecord(name: string, opts: GroupOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const material: Tree = {
    Arn_h: h(groupArn(name, account)),
    CreateDate: CREATED,
    GroupName_h: h(name),
    AttachedManagedPolicies: (opts.attached ?? []).map(attachment),
    GroupPolicyList: (opts.inline ?? []).map((d) => ({ PolicyDocument: d })),
  };
  const untrusted: Record<string, string> = {
    "material.GroupName": nextStr(),
    "material.Path": nextStr(),
    ...(opts.inline ?? []).reduce<Record<string, string>>((acc, _d, i) => {
      acc[`material.GroupPolicyList[${i}].PolicyName`] = nextStr();
      return acc;
    }, {}),
    ...opts.untrusted,
  };
  return record({
    kind: "iam.group",
    account,
    stableId: groupId(name),
    api: "iam:GetAccountAuthorizationDetails",
    type: "AWS::IAM::Group",
    material,
    untrusted,
  });
}

export interface ManagedPolicyOpts {
  account?: string;
  // Extra non-default versions ahead of the default one.
  olderVersions?: Tree[];
  attachmentCount?: number;
  untrusted?: Record<string, string>;
}

// An iam.policy record: AWS-owned ARNs stay literal (`Arn`), customer ARNs become `Arn_h`.
export function managedPolicyRecord(arn: string, document: Tree, opts: ManagedPolicyOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const aws = /^arn:[a-z-]+:iam::aws:policy\//.test(arn);
  const older = (opts.olderVersions ?? []).map((d, i) => ({
    VersionId: `v${i + 1}`,
    IsDefaultVersion: false,
    CreateDate: CREATED,
    Document: d,
  }));
  const defaultId = `v${older.length + 1}`;
  const material: Tree = {
    ...(aws ? { Arn: arn } : { Arn_h: h(arn) }),
    DefaultVersionId: defaultId,
    AttachmentCount: opts.attachmentCount ?? 1,
    PermissionsBoundaryUsageCount: 0,
    IsAttachable: true,
    CreateDate: CREATED,
    UpdateDate: CREATED,
    PolicyVersionList: [
      ...older,
      { VersionId: defaultId, IsDefaultVersion: true, CreateDate: CREATED, Document: document },
    ],
  };
  const policyId = `ANPA${sha256Hex(`policy|${arn}`).slice(0, 16).toUpperCase()}`;
  return record({
    kind: "iam.policy",
    account,
    stableId: policyId,
    api: "iam:GetAccountAuthorizationDetails",
    type: "AWS::IAM::Policy",
    material,
    // Every version above carries its document, so the normaliser would mark the record whole.
    volatile: { PolicyDocumentsComplete: true },
    untrusted: { "material.PolicyName": nextStr(), "material.Path": nextStr(), ...opts.untrusted },
    asset_class: "none",
  });
}

export function accessKeyRecordFor(
  keyId: string,
  ownerName: string,
  status: "Active" | "Inactive",
  lastUsed?: string,
  account = ACCOUNT,
): EvidenceRecord {
  const volatile: Tree = {};
  if (lastUsed !== undefined)
    volatile.AccessKeyLastUsed = { LastUsedDate: lastUsed, ServiceName: "sts", Region: "us-east-1" };
  return record({
    kind: "iam.access_key",
    account,
    stableId: keyId,
    api: "iam:ListAccessKeys",
    type: "AWS::IAM::AccessKey",
    material: { AccessKeyId_h: h(keyId), Status: status, CreateDate: CREATED, UserId_h: h(userId(ownerName)) },
    volatile,
    untrusted: { "material.UserName": nextStr() },
  });
}

export interface ReportOpts {
  passwordLastUsed?: string;
  key1LastUsed?: string;
  key2LastUsed?: string;
  account?: string;
}

export function reportRow(userName: string, opts: ReportOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const arn = userArn(userName, account);
  const volatile: Tree = {};
  if (opts.passwordLastUsed !== undefined) volatile.password_last_used = opts.passwordLastUsed;
  if (opts.key1LastUsed !== undefined) volatile.access_key_1_last_used_date = opts.key1LastUsed;
  if (opts.key2LastUsed !== undefined) volatile.access_key_2_last_used_date = opts.key2LastUsed;
  return record({
    kind: "iam.credential_report",
    account,
    stableId: arn,
    api: "iam:GetCredentialReport",
    type: "AWS::IAM::CredentialReportRow",
    material: {
      arn_h: h(arn),
      user_creation_time: CREATED,
      password_enabled: opts.passwordLastUsed !== undefined,
      mfa_active: false,
      access_key_1_active: opts.key1LastUsed !== undefined,
      access_key_2_active: opts.key2LastUsed !== undefined,
      is_root: false,
    },
    volatile,
    untrusted: { "material.user": nextStr() },
  });
}

export function nodegroupRecord(name: string, roleName: string, account = ACCOUNT): EvidenceRecord {
  const arn = `arn:aws:eks:${EKS_REGION}:${account}:nodegroup/reference-cluster/${name}/id`;
  return record({
    kind: "eks.nodegroup",
    account,
    region: EKS_REGION,
    stableId: arn,
    api: "eks:DescribeNodegroup",
    type: "AWS::EKS::Nodegroup",
    material: {
      status: "ACTIVE",
      nodeRole_h: h(roleArn(roleName, account)),
      amiType: "AL2023_x86_64_STANDARD",
      capacityType: "ON_DEMAND",
    },
    untrusted: { "material.nodegroupName": nextStr() },
    asset_class: "none",
  });
}

export function podIdentityRecord(name: string, roleName: string, account = ACCOUNT): EvidenceRecord {
  const arn = `arn:aws:eks:${EKS_REGION}:${account}:podidentityassociation/reference-cluster/${name}`;
  return record({
    kind: "eks.pod_identity_assoc",
    account,
    region: EKS_REGION,
    stableId: arn,
    api: "eks:DescribePodIdentityAssociation",
    type: "AWS::EKS::PodIdentityAssociation",
    material: {
      roleArn_h: h(roleArn(roleName, account)),
      clusterName_h: h("reference-cluster"),
      namespace: "default",
      serviceAccount_h: h(name),
    },
  });
}

// ---- scenarios ----------------------------------------------------------------------------------------------

// Wildcard admin hand-written on a service role, AdministratorAccess on a programmatic user, an active human
// admin that stays quiet whether the grant is its role's or its group's, and a programmatic user whose only grant
// is the hand-written iam:* its group carries.
export function standingAdminEstate(): { evidence: EvidenceRecord[] } {
  return {
    evidence: [
      roleRecord("deploy-runner", { trust: EC2_TRUST, instanceProfile: true, inline: [WILDCARD_ADMIN_DOC] }),
      userRecord("svc-api", { attached: [ADMIN_ARN] }),
      accessKeyRecordFor("AKIAV010SVCAPI000001", "svc-api", "Active", RECENT_USED),
      roleRecord("ops-admin", { trust: NAMED_OPERATOR_TRUST, attached: [ADMIN_ARN], lastUsed: RECENT_USED }),
      userRecord("alice", { console: true, mfa: true, groups: ["admins"], passwordLastUsed: RECENT_USED }),
      groupRecord("admins", { attached: [ADMIN_ARN] }),
      userRecord("svc-deploy", { groups: ["deployers"] }),
      accessKeyRecordFor("AKIAV010SVCDEPLOY001", "svc-deploy", "Active", RECENT_USED),
      groupRecord("deployers", { inline: [IAM_FULL_DOC] }),
      managedPolicyRecord(ADMIN_ARN, WILDCARD_ADMIN_DOC, { attachmentCount: 3 }),
    ],
  };
}

// A throttled iam read that kept the user and lost its group: what the group grants is unread, never clean.
export function groupUnreadEstate(): { evidence: EvidenceRecord[] } {
  return {
    evidence: [userRecord("carol", { console: true, mfa: true, groups: ["auditors"], passwordLastUsed: RECENT_USED })],
  };
}

// Privesc combos, kms:* and broad workload reads across the three workload joins.
export function privescEstate(): { evidence: EvidenceRecord[] } {
  const ciPolicy = customerPolicyArn("ci-builder-deploy");
  return {
    evidence: [
      roleRecord("ci-builder", {
        trust: OIDC_TRUST,
        attached: [ciPolicy],
        inline: [
          doc(
            statement(["kms:*"]),
            statement(["secretsmanager:GetSecretValue"]),
            statement(["s3:GetObject"], { condition: MFA_CONDITION }),
          ),
        ],
      }),
      managedPolicyRecord(
        ciPolicy,
        doc(statement(["iam:PassRole", "lambda:CreateFunction", "iam:CreatePolicyVersion"])),
      ),
      roleRecord("node-role", { trust: EC2_TRUST, attached: [S3_READ_ARN], lastUsed: RECENT_USED }),
      managedPolicyRecord(S3_READ_ARN, S3_READ_DOC),
      nodegroupRecord("workers", "node-role"),
      roleRecord("pod-role", {
        trust: HUMAN_TRUST,
        inline: [doc(statement(["s3:*"], { not: true }))],
        lastUsed: RECENT_USED,
      }),
      podIdentityRecord("app-sa", "pod-role"),
      roleRecord("developer", { trust: HUMAN_TRUST, attached: [POWER_USER_ARN], lastUsed: RECENT_USED }),
      managedPolicyRecord(POWER_USER_ARN, POWER_USER_DOC),
    ],
  };
}

// Vacuous conditions on `*`: aws:SecureTransport, an IfExists operator, a wildcard value. None restricts, so each
// grant is standing admin with the vacuous entry counted (rules/conditions.ts).
export function vacuousEstate(): { evidence: EvidenceRecord[] } {
  return {
    evidence: [
      roleRecord("secure-transport-admin", {
        trust: HUMAN_TRUST,
        inline: [doc(statement(["*"], { condition: [{ op: "Bool", key: "aws:SecureTransport", values: ["true"] }] }))],
        lastUsed: RECENT_USED,
      }),
      roleRecord("ifexists-admin", {
        trust: HUMAN_TRUST,
        inline: [
          doc(
            statement(["*"], {
              condition: [{ op: "StringEqualsIfExists", key: "aws:PrincipalOrgID", values: [h("o-exampleorgid")] }],
            }),
          ),
        ],
        lastUsed: RECENT_USED,
      }),
      roleRecord("wildcard-key-admin", {
        trust: HUMAN_TRUST,
        inline: [
          doc(statement(["*"], { condition: [{ op: "StringLike", key: "aws:userid", values: [`wild:${h("*")}`] }] })),
        ],
        lastUsed: RECENT_USED,
      }),
    ],
  };
}

// Conditioned and capped grants, self-scoped resources, Deny statements, a resolvable ReadOnly boundary, and a
// group whose record was read and grants nothing a clause counts.
export function cleanEstate(): { evidence: EvidenceRecord[] } {
  const rotate = customerPolicyArn("self-rotate");
  return {
    evidence: [
      roleRecord("break-glass", {
        trust: HUMAN_TRUST,
        inline: [doc(statement(["*"], { condition: MFA_CONDITION }))],
        lastUsed: RECENT_USED,
      }),
      roleRecord("ops-admin", { trust: NAMED_OPERATOR_TRUST, attached: [ADMIN_ARN], lastUsed: RECENT_USED }),
      roleRecord("developer", { trust: HUMAN_TRUST, attached: [POWER_USER_ARN], lastUsed: RECENT_USED }),
      roleRecord("scoped-worker", {
        trust: LAMBDA_TRUST,
        inline: [
          doc(
            statement(["secretsmanager:GetSecretValue"], {
              resources: [h(`arn:aws:secretsmanager:us-east-1:${ACCOUNT}:secret:app-1`)],
            }),
            statement(["*"], { effect: "Deny" }),
          ),
        ],
        lastUsed: RECENT_USED,
      }),
      roleRecord("bounded", {
        trust: EC2_TRUST,
        inline: [WILDCARD_ADMIN_DOC],
        boundary: READ_ONLY_ARN,
        lastUsed: RECENT_USED,
      }),
      userRecord("bob", {
        console: true,
        mfa: true,
        attached: [rotate],
        groups: ["readers"],
        passwordLastUsed: RECENT_USED,
      }),
      groupRecord("readers", { attached: [READ_ONLY_ARN], inline: [S3_READ_DOC] }),
      // The self-service rotation shape (a user variable in the resource) hashes to the same wild: entry.
      managedPolicyRecord(
        rotate,
        doc(
          statement(["iam:CreateAccessKey", "iam:DeleteAccessKey"], {
            resources: [`wild:${h("arn:aws:iam::*:user/*")}`],
          }),
        ),
      ),
      managedPolicyRecord(ADMIN_ARN, WILDCARD_ADMIN_DOC),
      managedPolicyRecord(POWER_USER_ARN, POWER_USER_DOC),
      managedPolicyRecord(READ_ONLY_ARN, LIST_ONLY_DOC),
    ],
  };
}

export const V010_FIXTURES: readonly { rel: string; fixture: RuleFixtureInput }[] = [
  {
    rel: "fixtures/rules/V-010/pos/wildcard-admin-and-service-admin.json",
    fixture: {
      name: "hand-written *:* on a service role, AdministratorAccess on a programmatic user, iam:* through a group",
      rule_id: "V-010",
      kind: "positive",
      input: baseInput({ ...standingAdminEstate() }),
      expect: {
        findings: 3,
        codes: ["WILDCARD_ADMIN", "ADMIN_MANAGED", "PRIVESC"],
        severities: { "*": "high" },
        facts: [
          { code: "WILDCARD_ADMIN", principal: "role", shape: "service", instance_profile: true, trust_service: true },
          {
            code: "ADMIN_MANAGED",
            principal: "user",
            shape: "service",
            active_keys: 1,
            console: false,
            group_grants: 0,
          },
          { code: "PRIVESC", principal: "user", iam_all: true, groups: 1, groups_unobserved: 0, group_grants: 1 },
        ],
        titles: ["Standing admin: Allow on any action and any resource without a restricting condition"],
      },
    },
  },
  {
    rel: "fixtures/rules/V-010/pos/vacuous-conditions.json",
    fixture: {
      name: "aws:SecureTransport, an IfExists operator and a wildcard value on Allow *: none restricts the grant",
      rule_id: "V-010",
      kind: "positive",
      input: baseInput({ ...vacuousEstate() }),
      expect: {
        findings: 3,
        codes: ["WILDCARD_ADMIN"],
        severities: { "*": "high" },
        facts: [{ code: "WILDCARD_ADMIN", principal: "role", conditioned_statements: 0, vacuous_conditions: 1 }],
        titles: ["Standing admin: Allow on any action and any resource without a restricting condition"],
      },
    },
  },
  {
    rel: "fixtures/rules/V-010/pos/privesc-kms-and-workload-reads.json",
    fixture: {
      name: "PassRole + CreateFunction + CreatePolicyVersion, kms:* and secret reads on a CI role; node and pod roles",
      rule_id: "V-010",
      kind: "positive",
      input: baseInput({ ...privescEstate() }),
      expect: {
        findings: 5,
        codes: ["PRIVESC", "KMS_STAR", "WORKLOAD_READ", "NOTACTION_ADMIN"],
        severities: { "*": "high" },
        facts: [
          {
            code: "PRIVESC",
            shape: "service",
            trust_oidc: true,
            pass_role: true,
            create_policy_version: true,
            pass_role_create_function: true,
            pass_role_run_instances: false,
            iam_all: false,
          },
          { code: "KMS_STAR", shape: "service" },
          { code: "WORKLOAD_READ", trust_oidc: true, secret_read: true, s3_get_object: false, sts_assume_role: false },
          { code: "WORKLOAD_READ", nodegroup_role: true, s3_get_object: true, aws_managed_grants: 1 },
          { code: "NOTACTION_ADMIN", pod_identity: true, shape: "service" },
        ],
      },
    },
  },
  {
    rel: "fixtures/rules/V-010/pos/group-record-unread.json",
    fixture: {
      name: "a PARTIAL iam read holds a user and not its group: the group's grants are UNOBSERVED, never clean",
      rule_id: "V-010",
      kind: "positive",
      input: baseInput({
        ...groupUnreadEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "iam"),
          receipt("iam", { status: "PARTIAL", reason: "Throttled" }),
        ],
      }),
      expect: {
        findings: 1,
        codes: ["GROUP_GRANTS_UNOBSERVED"],
        unobserved: true,
        facts: [{ code: "GROUP_GRANTS_UNOBSERVED", users_in_groups: 1, cited_users: 1 }],
        titles: ["Group-inherited grants not evaluated: a group record was not read this run"],
      },
    },
  },
  {
    rel: "fixtures/rules/V-010/neg/conditioned-capped-and-scoped.json",
    fixture: {
      name: "MFA-conditioned *:*, active human admins, self-scoped CreateAccessKey, Deny, a boundary, a read-only group",
      rule_id: "V-010",
      kind: "negative",
      input: baseInput({ ...cleanEstate() }),
      expect: { findings: 0 },
    },
  },
  {
    rel: "fixtures/rules/V-010/empty/iam-receipt-failed.json",
    fixture: {
      name: "iam collector FAILED: the rule is UNOBSERVED, never clean",
      rule_id: "V-010",
      kind: "empty",
      input: baseInput({
        ...standingAdminEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "iam"),
          receipt("iam", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
