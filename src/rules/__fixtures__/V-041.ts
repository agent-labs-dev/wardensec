// V-041 scenario builders: iam.role / iam.user / iam.access_key / iam.credential_report / iam.saml_provider /
// iam.oidc_provider / iam.instance_profile / iam.policy records and their consumers (ec2 instances and associations),
// shaped as normalise/kinds.ts and normalisePolicyDocument leave them after stream A: a role always states whether its
// last use was read (`RoleLastUsedRead`) and its class (`RoleClass`), a key its `AccessKeyLastUsedRead`, a report row
// its `*_last_used_state`. Hashes use V-010's stand-in `h`, so a record here joins a key policy or a signing API built
// by the privilege builders. Nothing here names a real estate; tools/gen-rule-fixtures.ts writes v041Fixtures() to
// fixtures/rules/V-041/**. The worst rows a typical IAM cleanup finds are shaped here: a never-used
// role holding IAMFullAccess in the management account, a condition-free role that can invoke a signing API, a
// credential-less user holding kms:Sign, a role trusting a deleted SAML provider, an untrusted provider, and a
// non-default policy version granting * on *.
import type { z } from "zod";
import type {
  CollectorReceipt,
  EvidenceKind,
  EvidenceRecord,
  Finding,
  ReceiptError,
  ReceiptReason,
  ReceiptStatus,
} from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { V041 } from "../core/V-041.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import type { RuleFixture } from "../fixtures.js";
import { signingApiRefs } from "../iam/privilege.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  CLUSTER,
  control,
  healthyReceipts,
  IMAGE_A,
  NOW,
  nextHandle,
  OTHER_ACCOUNT,
  REGION,
  REGION2,
  RUN_ID,
  receipt,
  workloadRecord,
} from "./estate.js";
import { keyArn, signingKeyRecord } from "./privilege.js";
import {
  EXTERNAL_ACCOUNT,
  EXTERNAL_ACCOUNT2,
  externalIdCondition,
  KNOWN_EXPIRES,
  orgAccountRecord,
  orgOrganizationRecord,
  orgRecords,
} from "./V-009.js";
import {
  ADMIN_ARN,
  attachment,
  type ConditionEntry,
  doc,
  h,
  IAM_FULL_ARN,
  roleArn,
  statement,
  type Tree,
  userArn,
  WILDCARD_ADMIN_DOC,
} from "./V-010.js";

export type RuleFixtureInput = z.input<typeof RuleFixture>;

const DAY_MS = 24 * 3600 * 1000;
export const CREATED = "2025-01-01T00:00:00.000Z";

// Relative to NOW (2026-09-08T06:00:00Z), so a scenario reads as its ages.
export function daysAgo(n: number): string {
  return new Date(Date.parse(NOW) - n * DAY_MS).toISOString();
}
export function daysAhead(n: number): string {
  return new Date(Date.parse(NOW) + n * DAY_MS).toISOString();
}
export function hoursAgo(n: number): string {
  return new Date(Date.parse(NOW) - n * 3600 * 1000).toISOString();
}

export const profileArn = (name: string, account = ACCOUNT): string =>
  `arn:aws:iam::${account}:instance-profile/${name}`;
export const samlArn = (name: string, account = ACCOUNT): string => `arn:aws:iam::${account}:saml-provider/${name}`;
export const oidcArn = (issuer: string, account = ACCOUNT): string => `arn:aws:iam::${account}:oidc-provider/${issuer}`;
export const SIGNING_API = `arn:aws:execute-api:us-west-2:${OTHER_ACCOUNT}:examplesig1`;
export const SIGNING_KEY_ID = "0f0e0d0c-0b0a-4908-8706-050403020100";

// ---- records ------------------------------------------------------------------------------------------------

interface RecordOpts {
  kind: EvidenceKind;
  account: string;
  region?: string;
  stableId: string;
  // Defaults to h(account|stableId); a provider's is its ARN hash (normalise/kinds.ts N5).
  stableIdH?: string;
  api: string;
  type: string;
  material: Tree;
  volatile?: Tree;
  untrusted?: Record<string, string>;
  asset_class?: EvidenceRecord["asset_class"];
}

// A digest can hold twelve digits in a row by chance, which the hygiene scan reads as an account id: hash it again.
function withoutAccountShape(digest: string): string {
  return /(?<![0-9])[0-9]{12}(?![0-9])/.test(digest) ? withoutAccountShape(sha256Hex(digest)) : digest;
}

function record(o: RecordOpts): EvidenceRecord {
  const region = o.region ?? "global";
  return {
    eid: eidFor(o.kind, o.account, region, o.stableId),
    ahash: withoutAccountShape(ahashOf(o.material, {})),
    vhash: withoutAccountShape(sha256Hex(`v|${o.stableId}|${JSON.stringify(o.volatile ?? {})}`)),
    kind: o.kind,
    source: {
      api: o.api,
      account: o.account,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${o.kind}|${o.account}|${o.stableId}`),
      request: {},
    },
    resource: { type: o.type, stable_id_h: o.stableIdH ?? h(`${o.account}|${o.stableId}`), handle: nextHandle() },
    observed_at: NOW,
    material: o.material,
    volatile: o.volatile ?? {},
    untrusted: o.untrusted ?? {},
    fingerprints: {},
    asset_class: o.asset_class ?? "identity",
    collector_run_id: RUN_ID,
  };
}

// ---- trust documents ----------------------------------------------------------------------------------------

export const root = (account: string): Tree => ({ h: h(`arn:aws:iam::${account}:root`), account, kind: "root" });
export const saml = (name: string, account = ACCOUNT): Tree => ({ h: h(samlArn(name, account)), kind: "saml" });
// normalise/evidence.ts emits the issuer family beside the hashed host (N6).
export const oidc = (issuer: string, hostKind: "eks" | "other", account = ACCOUNT): Tree => ({
  h: h(oidcArn(issuer, account)),
  kind: "oidc",
  host_h: h(issuer),
  host_kind: hostKind,
});

export interface TrustSpec {
  any?: boolean;
  aws?: Tree[];
  service?: string[];
  federated?: Tree[];
  condition?: ConditionEntry[];
}

export function trust(...statements: TrustSpec[]): Tree {
  return doc(
    ...statements.map((s) => {
      const principal: Tree = {};
      if (s.any === true) principal.Any = true;
      if (s.aws !== undefined) principal.AWS = s.aws;
      if (s.service !== undefined) principal.Service = [...s.service].sort();
      if (s.federated !== undefined) principal.Federated = s.federated;
      const action =
        s.federated === undefined
          ? "sts:AssumeRole"
          : s.federated.some((f) => f.kind === "saml")
            ? "sts:AssumeRoleWithSAML"
            : "sts:AssumeRoleWithWebIdentity";
      return statement([action], {
        principal,
        resources: null,
        ...(s.condition !== undefined ? { condition: s.condition } : {}),
      });
    }),
  );
}

export const QUICKSIGHT_READ = doc(statement(["quicksight:DescribeDashboard", "quicksight:ListDashboards"]));
export const BUCKET_READ = doc(statement(["s3:GetObject"], { resources: [h("arn:aws:s3:::example-assets/*")] }));
// R-16's quarantine, exactly: Deny * on * with no condition.
export const DENY_ALL = doc(statement(["*"], { effect: "Deny" }));

// ---- identities -----------------------------------------------------------------------------------------------

// The normaliser writes no key for an empty list.
const listed = (key: string, items: Tree[]): Tree => (items.length === 0 ? {} : { [key]: items });

export interface RoleSpec {
  account?: string;
  trust: Tree;
  inline?: Tree[];
  attached?: string[];
  profiles?: string[];
  // A date: last used then. null: GAAD answered `RoleLastUsed: {}`. Default: three days ago.
  lastUsed?: string | null;
  // false: a record from the normaliser before RoleLastUsedRead and RoleClass existed.
  read?: boolean;
  roleClass?: "customer" | "service_linked" | "sso_reserved";
  created?: string;
  // R-16's removal date, as the normaliser leaves the `delete-after` tag (normalise/kinds.ts): an ISO instant on
  // the role's material, never a tag handle. Absent unless a scenario sets one.
  deleteAfter?: string;
}

export function role(name: string, spec: RoleSpec): EvidenceRecord {
  const account = spec.account ?? ACCOUNT;
  const read = spec.read ?? true;
  const lastUsed = spec.lastUsed === undefined ? daysAgo(3) : spec.lastUsed;
  const material: Tree = {
    Arn_h: h(roleArn(name, account)),
    CreateDate: spec.created ?? CREATED,
    MaxSessionDuration: 3600,
    AssumeRolePolicyDocument: spec.trust,
    ...listed("AttachedManagedPolicies", (spec.attached ?? []).map(attachment)),
    ...listed(
      "RolePolicyList",
      (spec.inline ?? []).map((d) => ({ PolicyDocument: d })),
    ),
    ...listed(
      "InstanceProfileList",
      (spec.profiles ?? []).map((p) => ({ Arn_h: h(profileArn(p, account)) })),
    ),
  };
  if (read) {
    material.RoleLastUsedRead = true;
    material.RoleClass = spec.roleClass ?? "customer";
  }
  if (spec.deleteAfter !== undefined) material.QuarantineDeleteAfter = spec.deleteAfter;
  return record({
    kind: "iam.role",
    account,
    stableId: `role/${name}`,
    api: "iam:GetAccountAuthorizationDetails",
    type: "AWS::IAM::Role",
    material,
    volatile: {
      PolicyDocumentsComplete: true,
      ...(read && lastUsed !== null ? { RoleLastUsed: { LastUsedDate: lastUsed, Region: REGION } } : {}),
    },
    untrusted: { "material.RoleName": "STR#0701", "material.Path": "STR#0702" },
  });
}

export interface UserSpec {
  account?: string;
  console?: boolean;
  mfa?: boolean;
  groups?: string[];
  attached?: string[];
  inline?: Tree[];
  created?: string;
  passwordLastUsed?: string;
  // R-16's delete-after tag, as normalise/kinds.ts lifts it.
  deleteAfter?: string;
}

export function user(name: string, spec: UserSpec = {}): EvidenceRecord {
  const account = spec.account ?? ACCOUNT;
  const created = spec.created ?? CREATED;
  const material: Tree = {
    Arn_h: h(userArn(name, account)),
    CreateDate: created,
    ...listed("AttachedManagedPolicies", (spec.attached ?? []).map(attachment)),
    ...listed(
      "UserPolicyList",
      (spec.inline ?? []).map((d) => ({ PolicyDocument: d })),
    ),
    GroupList_h: (spec.groups ?? []).map((g) => h(g)).sort(),
    MFADevices: spec.mfa === true ? [{ SerialNumber_h: h(`mfa/${name}`), EnableDate: created }] : [],
  };
  if (spec.console === true) material.LoginProfile = { CreateDate: created, PasswordResetRequired: false };
  if (spec.deleteAfter !== undefined) material.QuarantineDeleteAfter = spec.deleteAfter;
  return record({
    kind: "iam.user",
    account,
    stableId: `user/${name}`,
    api: "iam:GetAccountAuthorizationDetails",
    type: "AWS::IAM::User",
    material,
    volatile: spec.passwordLastUsed !== undefined ? { PasswordLastUsed: spec.passwordLastUsed } : {},
    untrusted: { "material.UserName": "STR#0711", "material.Path": "STR#0712" },
  });
}

// An access key's UserId_h is the owner's resource hash (run/pages.ts join), which record() derives the same way.
const ownerHash = (name: string, account: string): string => h(`${account}|user/${name}`);

export interface KeySpec {
  account?: string;
  status: "Active" | "Inactive";
  created?: string;
  // A date: last used then. null: GetAccessKeyLastUsed answered with no date.
  lastUsed?: string | null;
  // false: GetAccessKeyLastUsed did not answer for this key.
  read?: boolean;
}

export function accessKey(keyId: string, owner: string, spec: KeySpec): EvidenceRecord {
  const account = spec.account ?? ACCOUNT;
  const read = spec.read ?? true;
  const lastUsed = spec.lastUsed ?? null;
  return record({
    kind: "iam.access_key",
    account,
    stableId: `key/${keyId}`,
    api: "iam:ListAccessKeys",
    type: "AWS::IAM::AccessKey",
    material: {
      AccessKeyId_h: h(keyId),
      Status: spec.status,
      CreateDate: spec.created ?? CREATED,
      UserId_h: ownerHash(owner, account),
      AccessKeyLastUsedRead: read,
    },
    volatile: !read
      ? {}
      : lastUsed === null
        ? { AccessKeyLastUsed: { State: "never" } }
        : { AccessKeyLastUsed: { LastUsedDate: lastUsed, ServiceName: "sts", Region: REGION, State: "used" } },
    untrusted: { "material.UserName": "STR#0721" },
  });
}

export interface RowSpec {
  account?: string;
  created?: string;
  // Absent: no console password. `lastUsed` a date, "no_information" (what the report writes for a password never
  // used) or "never" (the normaliser's reading of the report's N/A, which a password column carries only for a user
  // with no password).
  password?: { lastUsed: string; changed?: string };
  mfa?: boolean;
  keys?: { active: boolean; lastUsed?: string }[];
}

function useState(value: string | undefined): { state: string; date?: string } {
  if (value === undefined || value === "never") return { state: "never" };
  if (value === "no_information") return { state: "no_information" };
  return { state: "used", date: value };
}

// One credential-report row as kinds.ts keeps it: the dates volatile, their absences as `*_state` enums (N3).
export function reportRow(name: string, spec: RowSpec = {}): EvidenceRecord {
  const account = spec.account ?? ACCOUNT;
  const keys = spec.keys ?? [];
  const material: Tree = {
    arn_h: h(userArn(name, account)),
    user_creation_time: spec.created ?? CREATED,
    password_enabled: spec.password !== undefined,
    mfa_active: spec.mfa === true,
    access_key_1_active: keys[0]?.active ?? false,
    access_key_2_active: keys[1]?.active ?? false,
    is_root: false,
  };
  if (spec.password?.changed !== undefined) material.password_last_changed = spec.password.changed;
  const volatile: Tree = {};
  const password = useState(spec.password?.lastUsed);
  volatile.password_last_used_state = password.state;
  if (password.date !== undefined) volatile.password_last_used = password.date;
  for (const [i, slot] of ["access_key_1", "access_key_2"].entries()) {
    const use = useState(keys[i]?.lastUsed);
    volatile[`${slot}_last_used_state`] = use.state === "no_information" ? "never" : use.state;
    if (use.date !== undefined) volatile[`${slot}_last_used_date`] = use.date;
  }
  return record({
    kind: "iam.credential_report",
    account,
    stableId: `report/${name}`,
    api: "iam:GetCredentialReport",
    type: "AWS::IAM::CredentialReportRow",
    material,
    volatile,
    untrusted: { "material.user": "STR#0731" },
  });
}

export function samlProvider(name: string, account = ACCOUNT): EvidenceRecord {
  const arn = samlArn(name, account);
  return record({
    kind: "iam.saml_provider",
    account,
    stableId: arn,
    stableIdH: h(arn),
    api: "iam:GetSAMLProvider",
    type: "AWS::IAM::SAMLProvider",
    material: {
      Arn_h: h(arn),
      CreateDate: "2024-03-01T00:00:00.000Z",
      ValidUntil: "2034-03-01T00:00:00.000Z",
      SAMLMetadataDocumentSha256_h: h(`metadata|${arn}`),
      SAMLMetadataDocumentBytes: 4096,
    },
  });
}

export function oidcProvider(issuer: string, urlKind: "eks" | "other", account = ACCOUNT): EvidenceRecord {
  const arn = oidcArn(issuer, account);
  return record({
    kind: "iam.oidc_provider",
    account,
    stableId: arn,
    stableIdH: h(arn),
    api: "iam:GetOpenIDConnectProvider",
    type: "AWS::IAM::OIDCProvider",
    material: {
      Arn_h: h(arn),
      Url_h: h(issuer),
      UrlKind: urlKind,
      ClientIDList_h: [h("sts.amazonaws.com")],
      ThumbprintList_h: [h("thumbprint")],
      CreateDate: "2024-03-01T00:00:00.000Z",
    },
  });
}

export function instanceProfile(name: string, roles: string[], account = ACCOUNT): EvidenceRecord {
  return record({
    kind: "iam.instance_profile",
    account,
    stableId: `profile/${name}`,
    api: "iam:ListInstanceProfiles",
    type: "AWS::IAM::InstanceProfile",
    material: {
      Arn_h: h(profileArn(name, account)),
      CreateDate: CREATED,
      Roles: roles.map((r) => ({ Arn_h: h(roleArn(r, account)), RoleId_h: h(`${account}|role/${r}`) })),
    },
    untrusted: { "material.InstanceProfileName": "STR#0741", "material.Path": "STR#0742" },
  });
}

export function instance(id: string, profile: string, state: string, account = ACCOUNT): EvidenceRecord {
  return record({
    kind: "ec2.instance",
    account,
    region: REGION,
    stableId: id,
    api: "ec2:DescribeInstances",
    type: "AWS::EC2::Instance",
    material: {
      InstanceType: "t3.micro",
      State: { Name: state },
      IamInstanceProfile: { Arn_h: h(profileArn(profile, account)) },
    },
    asset_class: "none",
  });
}

export function profileAssociation(id: string, profile: string, account = ACCOUNT): EvidenceRecord {
  return record({
    kind: "ec2.instance_profile_assoc",
    account,
    region: REGION,
    stableId: id,
    api: "ec2:DescribeIamInstanceProfileAssociations",
    type: "AWS::EC2::IamInstanceProfileAssociation",
    material: {
      InstanceId_h: h(`instance|${id}`),
      IamInstanceProfile: { Arn_h: h(profileArn(profile, account)) },
      State: "associated",
    },
    asset_class: "none",
  });
}

// The Kubernetes and EKS consumers a role can be wired to, joined by the role's ARN hash.
export function nodegroup(name: string, roleName: string, account = ACCOUNT): EvidenceRecord {
  return record({
    kind: "eks.nodegroup",
    account,
    region: REGION,
    stableId: `nodegroup/${name}`,
    api: "eks:DescribeNodegroup",
    type: "AWS::EKS::Nodegroup",
    material: { status: "ACTIVE", nodeRole_h: h(roleArn(roleName, account)), capacityType: "ON_DEMAND" },
    asset_class: "none",
  });
}

export function podIdentity(name: string, roleName: string, account = ACCOUNT): EvidenceRecord {
  return record({
    kind: "eks.pod_identity_assoc",
    account,
    region: REGION,
    stableId: `podidentity/${name}`,
    api: "eks:DescribePodIdentityAssociation",
    type: "AWS::EKS::PodIdentityAssociation",
    material: {
      roleArn_h: h(roleArn(roleName, account)),
      clusterName_h: h("reference-cluster"),
      namespace_h: h("apps"),
      serviceAccount_h: h(name),
    },
  });
}

export function serviceAccount(name: string, roleName: string, account = ACCOUNT): EvidenceRecord {
  const r = record({
    kind: "k8s.serviceaccount",
    account,
    region: REGION2,
    stableId: `${CLUSTER}:serviceaccount/${name}`,
    api: "k8s:core/v1/serviceaccounts",
    type: "K8s::ServiceAccount",
    material: { automountServiceAccountToken: true, irsa_role_arn_h: h(roleArn(roleName, account)) },
    asset_class: "none",
  });
  return { ...r, source: { ...r.source, cluster: CLUSTER } };
}

export function eksCluster(name: string, roleName: string, issuer?: string, account = ACCOUNT): EvidenceRecord {
  const material: Tree = {
    arn_h: h(`arn:aws:eks:${REGION}:${account}:cluster/${name}`),
    status: "ACTIVE",
    version: "1.33",
    roleArn_h: h(roleArn(roleName, account)),
  };
  if (issuer !== undefined) material.identity = { oidc: { issuer_h: h(issuer) } };
  return record({
    kind: "eks.cluster",
    account,
    region: REGION,
    stableId: `cluster/${name}`,
    api: "eks:DescribeCluster",
    type: "AWS::EKS::Cluster",
    material,
    asset_class: "none",
  });
}

// A customer-managed policy with its versions in order; exactly one is the default.
export function customerPolicy(
  name: string,
  versions: { document: Tree; isDefault: boolean }[],
  opts: { account?: string; attachments?: number } = {},
): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const list = versions.map((v, i) => ({
    VersionId: `v${i + 1}`,
    IsDefaultVersion: v.isDefault,
    CreateDate: CREATED,
    Document: v.document,
  }));
  return record({
    kind: "iam.policy",
    account,
    stableId: `policy/${name}`,
    api: "iam:GetAccountAuthorizationDetails",
    type: "AWS::IAM::Policy",
    material: {
      Arn_h: h(`arn:aws:iam::${account}:policy/${name}`),
      DefaultVersionId: list.find((v) => v.IsDefaultVersion)?.VersionId ?? "v1",
      AttachmentCount: opts.attachments ?? 1,
      PermissionsBoundaryUsageCount: 0,
      IsAttachable: true,
      CreateDate: CREATED,
      UpdateDate: CREATED,
      PolicyVersionList: list,
    },
    volatile: { PolicyDocumentsComplete: true },
    untrusted: { "material.PolicyName": "STR#0751", "material.Path": "STR#0752" },
    asset_class: "none",
  });
}

// An AWS-managed policy keeps AWS's own history: its older versions are not the customer's to remove.
export function awsManagedPolicy(arn: string, versions: { document: Tree; isDefault: boolean }[]): EvidenceRecord {
  const list = versions.map((v, i) => ({
    VersionId: `v${i + 1}`,
    IsDefaultVersion: v.isDefault,
    CreateDate: CREATED,
    Document: v.document,
  }));
  return record({
    kind: "iam.policy",
    account: ACCOUNT,
    stableId: arn,
    api: "iam:GetAccountAuthorizationDetails",
    type: "AWS::IAM::Policy",
    material: {
      Arn: arn,
      DefaultVersionId: list.find((v) => v.IsDefaultVersion)?.VersionId ?? "v1",
      AttachmentCount: 3,
      IsAttachable: true,
      CreateDate: CREATED,
      UpdateDate: CREATED,
      PolicyVersionList: list,
    },
    volatile: { PolicyDocumentsComplete: true },
    asset_class: "none",
  });
}

// ---- receipts and inputs --------------------------------------------------------------------------------------

export interface IamReceiptOpts {
  status?: ReceiptStatus;
  reason?: ReceiptReason;
  errors?: ReceiptError[];
  c3?: "PASS" | "FAIL";
}

// The hub's healthy receipts with an iam receipt that carries in both accounts, and the ec2/eks reads of the second
// account; `iam` rewrites every iam receipt, so a FAILED read is FAILED everywhere.
export function v041Receipts(iam: IamReceiptOpts = {}, member = OTHER_ACCOUNT): CollectorReceipt[] {
  const iamReceipt = (account: string): CollectorReceipt => ({
    ...receipt("iam", {
      account,
      controls: [control("C3", iam.c3 ?? "PASS", { account })],
      ...(iam.status !== undefined ? { status: iam.status } : {}),
      ...(iam.reason !== undefined ? { reason: iam.reason } : {}),
    }),
    errors: iam.errors ?? [],
  });
  return [
    ...healthyReceipts().filter((r) => r.collector !== "iam"),
    iamReceipt(ACCOUNT),
    iamReceipt(member),
    receipt("ec2", { account: member }),
    receipt("eks", { account: member }),
  ];
}

export function v041Input(overrides: Partial<RuleCtxInput> = {}, iam: IamReceiptOpts = {}): RuleCtxInput {
  return baseInput({
    receipts: v041Receipts(iam),
    regions_by_account: { [ACCOUNT]: [REGION], [OTHER_ACCOUNT]: [REGION] },
    ...overrides,
  });
}

// ---- estates --------------------------------------------------------------------------------------------------

// Three QuickSight readers in the management account trusting a SAML provider that was deleted: the provider list was
// read, so the absence is a claim, and every principal is the missing provider.
export function samlLeftoversEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      ...orgRecords(),
      ...["quicksight-reader-a", "quicksight-reader-b", "quicksight-reader-c"].map((name) =>
        role(name, {
          trust: trust({ federated: [saml("Google")] }),
          inline: [QUICKSIGHT_READ],
          lastUsed: null,
          created: "2022-06-06T00:00:00.000Z",
        }),
      ),
    ],
  };
}

// Roles A–D and C's consumers: a scoped role its own account can assume, idle past 180 days, a Lambda role never used,
// an EC2 role still attached to a stopped instance, and an EC2 role with AdministratorAccess, on no instance and never
// used in 500 days.
export function rolesAToD(): EvidenceRecord[] {
  return [
    ...orgRecords(),
    role("app-a", { trust: trust({ aws: [root(ACCOUNT)] }), inline: [BUCKET_READ], lastUsed: daysAgo(200) }),
    role("lambda-b", {
      trust: trust({ service: ["lambda.amazonaws.com"] }),
      inline: [BUCKET_READ],
      lastUsed: null,
      created: daysAgo(300),
    }),
    role("worker-c", {
      trust: trust({ service: ["ec2.amazonaws.com"] }),
      inline: [BUCKET_READ],
      profiles: ["profile-c"],
      lastUsed: daysAgo(150),
    }),
    instanceProfile("profile-c", ["worker-c"]),
    instance("i-0c0c0c0c0c0c0c0c0", "profile-c", "stopped"),
    profileAssociation("iip-assoc-0c0c0c0c0c0c0c0c0", "profile-c"),
    role("admin-d", {
      trust: trust({ service: ["ec2.amazonaws.com"] }),
      attached: [ADMIN_ARN],
      lastUsed: null,
      created: daysAgo(500),
    }),
  ];
}

// Roles A–F: one per use finding a role can take. A's last use is the only one past 180 days.
export function idleRolesEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      ...rolesAToD(),
      // Lambda or the account itself: a mixed trust keeps "consumer status unknown", where lambda-b, which only
      // Lambda can assume, takes the service-trust check.
      role("lambda-or-ops-b2", {
        trust: trust({ service: ["lambda.amazonaws.com"], aws: [root(ACCOUNT)] }),
        inline: [BUCKET_READ],
        lastUsed: daysAgo(200),
      }),
      role("service-e", {
        trust: trust({ service: ["elasticbeanstalk.amazonaws.com"] }),
        roleClass: "service_linked",
        lastUsed: daysAgo(120),
      }),
      role("sso-f", {
        trust: trust({ federated: [saml("AWSSSO_0123456789abcdef_DO_NOT_DELETE")] }),
        inline: [BUCKET_READ],
        roleClass: "sso_reserved",
        lastUsed: null,
        created: daysAgo(200),
      }),
      samlProvider("AWSSSO_0123456789abcdef_DO_NOT_DELETE"),
    ],
  };
}

export function externalTrustEstate(): Pick<RuleCtxInput, "evidence" | "policy"> {
  return {
    evidence: [
      ...orgRecords(),
      role("vendor-g", {
        trust: trust({ aws: [root(EXTERNAL_ACCOUNT)] }),
        inline: [BUCKET_READ],
        lastUsed: daysAgo(150),
      }),
      role("vendor-h", {
        trust: trust({ aws: [root(EXTERNAL_ACCOUNT2)], condition: [externalIdCondition()] }),
        inline: [BUCKET_READ],
        lastUsed: daysAgo(150),
      }),
    ],
    policy: {
      allowlists: {
        known_external_accounts: [{ id: EXTERNAL_ACCOUNT2, reason: "monitoring vendor", expires: KNOWN_EXPIRES }],
      },
    },
  };
}

export const CI_ISSUER = "token.ci.example.test";

export function providersEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      ...orgRecords(),
      samlProvider("Okta"),
      oidcProvider("token.actions.githubusercontent.com", "other"),
      oidcProvider(CI_ISSUER, "other"),
      role("ci-deployer", { trust: trust({ federated: [oidc(CI_ISSUER, "other")] }), inline: [BUCKET_READ] }),
    ],
  };
}

// Users of the member account (OTHER_ACCOUNT): no management raise here, so the table reads as worked examples.
export function userCredentialsEstate(): Pick<RuleCtxInput, "evidence"> {
  const account = OTHER_ACCOUNT;
  return {
    evidence: [
      ...orgRecords(),
      user("alice", { account, console: true }),
      reportRow("alice", { account, password: { lastUsed: daysAgo(60) } }),
      user("bob", { account, console: true, mfa: true }),
      reportRow("bob", { account, password: { lastUsed: daysAgo(60) }, mfa: true }),
      user("deploy-bot", { account }),
      accessKey("AKIAV041DEPLOYBOT001", "deploy-bot", {
        account,
        status: "Active",
        created: daysAgo(400),
        lastUsed: daysAgo(100),
      }),
      reportRow("deploy-bot", { account, keys: [{ active: true, lastUsed: daysAgo(100) }] }),
      user("carol", { account, console: true, created: daysAgo(120) }),
      reportRow("carol", { account, created: daysAgo(120), password: { lastUsed: "no_information" } }),
      user("old-admin", { account, attached: [ADMIN_ARN], created: daysAgo(200) }),
      reportRow("old-admin", { account, created: daysAgo(200) }),
    ],
  };
}

export const BY_DESIGN_REVIEWED = "2026-08-20";
export const BY_DESIGN_EXPIRES = "2026-11-15";

export function dormantByDesignEstate(): Pick<RuleCtxInput, "evidence" | "policy"> {
  const account = OTHER_ACCOUNT;
  const entry = (name: string) => ({
    h: h(roleArn(name, account)),
    kind: "break_glass" as const,
    reviewed: BY_DESIGN_REVIEWED,
    expires: BY_DESIGN_EXPIRES,
  });
  return {
    evidence: [
      ...orgRecords(),
      role("break-glass-i", {
        account,
        trust: trust({ aws: [root(account)] }),
        attached: [ADMIN_ARN],
        lastUsed: daysAgo(150),
      }),
      role("break-glass-j", {
        account,
        trust: trust({ aws: [root(account)] }),
        attached: [ADMIN_ARN],
        lastUsed: daysAgo(7),
      }),
      // An owner's word lowers nothing on a policy known by its ARN alone.
      awsManagedPolicy(ADMIN_ARN, [{ document: WILDCARD_ADMIN_DOC, isDefault: true }]),
    ],
    policy: { dormant_by_design_h: [entry("break-glass-i"), entry("break-glass-j")] },
  };
}

// The board's copy of K's use finding, from the day Warden reported K idle: the same rule over K before the quarantine.
function baselineRoleUse(): Finding {
  const idle = role("retired-k", {
    trust: trust({ aws: [root(ACCOUNT)] }),
    inline: [BUCKET_READ],
    lastUsed: daysAgo(120),
  });
  const out = runEngine(
    [V041],
    buildRuleCtx(RuleCtxInput.parse(v041Input({ evidence: [...orgRecords(), idle] }))),
    "detect",
  );
  const f = out.findings.find((x) => x.evidence[0]?.ref === idle.eid && x.facts.check === "role_idle_consumer_unknown");
  if (f === undefined) throw new Error("quarantine scenario: the idle variant produced no idle finding");
  return { ...f, state: "PERSISTING", first_seen: daysAgo(30), last_seen: daysAgo(1), age_days: 29 };
}

export function quarantineEstate(): Pick<RuleCtxInput, "evidence" | "history"> {
  const baseline = baselineRoleUse();
  return {
    evidence: [
      ...orgRecords(),
      role("retired-k", {
        trust: trust({ aws: [root(ACCOUNT)] }),
        inline: [DENY_ALL, BUCKET_READ],
        lastUsed: hoursAgo(1),
      }),
    ],
    history: { baseline: [baseline] },
  };
}

export function instanceProfilesEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      ...orgRecords(),
      instanceProfile("empty-p1", []),
      instanceProfile("orphan-p2", ["worker-r"]),
      role("worker-r", {
        trust: trust({ service: ["ec2.amazonaws.com"] }),
        inline: [BUCKET_READ],
        profiles: ["orphan-p2"],
      }),
    ],
  };
}

// A cleanup's worst rows, shaped: a console-wizard Glue role holding IAMFullAccess, never used, in the management
// account; a condition-free role in a member account that can invoke a signing API; a user whose keys were rotated
// away but who still holds kms:Sign on a secp256k1 key.
export function worstRowsEstate(): Pick<RuleCtxInput, "evidence" | "policy"> {
  return {
    evidence: [
      ...orgRecords(),
      role("glue-service-default", {
        trust: trust({ service: ["glue.amazonaws.com"] }),
        attached: [IAM_FULL_ARN],
        lastUsed: null,
        created: "2023-03-01T00:00:00.000Z",
      }),
      role("report-service-local", {
        account: OTHER_ACCOUNT,
        trust: trust({ aws: [root(OTHER_ACCOUNT)] }),
        inline: [doc(statement(["execute-api:Invoke"], { resources: [h(`${SIGNING_API}/*`)] }))],
        lastUsed: daysAgo(120),
      }),
      user("signer-svc", { inline: [doc(statement(["kms:Sign"], { resources: [h(keyArn(SIGNING_KEY_ID))] }))] }),
      reportRow("signer-svc"),
      signingKeyRecord(SIGNING_KEY_ID),
    ],
    policy: { signing_apis_h: signingApiRefs([SIGNING_API], (resource) => h(resource)) },
  };
}

// D12: a parked * on * version beside a scoped default, and a switched-off key nobody used.
export function policyVersionsEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      ...orgRecords(),
      customerPolicy("deploy-tools", [
        { document: WILDCARD_ADMIN_DOC, isDefault: false },
        { document: BUCKET_READ, isDefault: true },
      ]),
      user("legacy-deployer", { console: true, mfa: true, passwordLastUsed: daysAgo(5) }),
      accessKey("AKIAV041LEGACY000001", "legacy-deployer", { status: "Inactive", created: CREATED, lastUsed: null }),
      reportRow("legacy-deployer", { password: { lastUsed: daysAgo(5) }, mfa: true, keys: [{ active: false }] }),
    ],
  };
}

// One member account where each aggregated check holds more than one identity at its floor, beside an identity the
// rule keeps apart: three service-linked roles, three Lambda roles and an AdministratorAccess one, two credential-less
// users and an admin one, and two profiles on no instance whose roles are in use.
export function aggregatesEstate(): Pick<RuleCtxInput, "evidence"> {
  const account = OTHER_ACCOUNT;
  const lambda = trust({ service: ["lambda.amazonaws.com"] });
  return {
    evidence: [
      ...orgRecords(),
      ...["linked-a", "linked-b", "linked-c"].map((name) =>
        role(name, {
          account,
          trust: trust({ service: ["elasticbeanstalk.amazonaws.com"] }),
          roleClass: "service_linked",
          lastUsed: daysAgo(120),
        }),
      ),
      ...["fn-a", "fn-b", "fn-c"].map((name) =>
        role(name, { account, trust: lambda, inline: [BUCKET_READ], lastUsed: null, created: daysAgo(300) }),
      ),
      role("fn-admin", { account, trust: lambda, attached: [ADMIN_ARN], lastUsed: null, created: daysAgo(300) }),
      ...["left-a", "left-b"].flatMap((name) => [
        user(name, { account, inline: [BUCKET_READ], created: daysAgo(200) }),
        reportRow(name, { account, created: daysAgo(200) }),
      ]),
      user("left-admin", { account, attached: [ADMIN_ARN], created: daysAgo(200) }),
      reportRow("left-admin", { account, created: daysAgo(200) }),
      role("worker-s", {
        account,
        trust: trust({ service: ["ec2.amazonaws.com"] }),
        inline: [BUCKET_READ],
        profiles: ["spare-p1", "spare-p2"],
      }),
      instanceProfile("spare-p1", ["worker-s"], account),
      instanceProfile("spare-p2", ["worker-s"], account),
    ],
  };
}

// The role AWS makes in every account created through Organizations: administrator, and only the management account can
// assume it.
export const MANAGED_MEMBER = "222222222222";
export function managementAccessEstate(): Pick<RuleCtxInput, "evidence" | "receipts" | "regions_by_account"> {
  return {
    receipts: v041Receipts({}, MANAGED_MEMBER),
    regions_by_account: { [ACCOUNT]: [REGION], [MANAGED_MEMBER]: [REGION] },
    evidence: [
      orgOrganizationRecord(ACCOUNT),
      orgAccountRecord(ACCOUNT),
      orgAccountRecord(MANAGED_MEMBER),
      role("org-access", {
        account: MANAGED_MEMBER,
        trust: trust({ aws: [root(ACCOUNT)] }),
        attached: [ADMIN_ARN],
        lastUsed: daysAgo(200),
      }),
    ],
  };
}

export const LEAKED_KEY = "AKIAV041LEAKED000001";

// Nothing to report: identities in use, too young to judge or wired to a consumer V-001 owns, a trusted provider, and
// the D12 shapes that are not findings (a default broader than the old version, AWS's own policy history, a young
// Inactive key).
export function cleanEstate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      ...orgRecords(),
      role("ops-admin", { trust: trust({ aws: [root(ACCOUNT)] }), attached: [ADMIN_ARN], lastUsed: daysAgo(10) }),
      role("new-role", {
        trust: trust({ aws: [root(ACCOUNT)] }),
        inline: [BUCKET_READ],
        lastUsed: null,
        created: daysAgo(10),
      }),
      role("okta-analyst", {
        trust: trust({ federated: [saml("Okta")] }),
        inline: [QUICKSIGHT_READ],
        lastUsed: daysAgo(4),
      }),
      samlProvider("Okta"),
      user("dana", { console: true, mfa: true, passwordLastUsed: daysAgo(5) }),
      reportRow("dana", { password: { lastUsed: daysAgo(5) }, mfa: true }),
      user("svc-ci"),
      accessKey("AKIAV041SVCCI0000001", "svc-ci", { status: "Active", lastUsed: daysAgo(1) }),
      reportRow("svc-ci", { keys: [{ active: true, lastUsed: daysAgo(1) }] }),
      user("svc-new", { created: daysAgo(30) }),
      accessKey("AKIAV041SVCNEW000001", "svc-new", { status: "Inactive", created: daysAgo(30), lastUsed: null }),
      reportRow("svc-new", { created: daysAgo(30), keys: [{ active: false }] }),
      user("svc-leak"),
      accessKey(LEAKED_KEY, "svc-leak", { status: "Active", lastUsed: daysAgo(100) }),
      reportRow("svc-leak", { keys: [{ active: true, lastUsed: daysAgo(100) }] }),
      workloadRecord("k8s.workload", "deploy/api", [
        { image_h: IMAGE_A, env: [{ inline: true, detector: "aws_access_key_id", hmac: h(LEAKED_KEY) }] },
      ]),
      customerPolicy("tightened", [
        { document: BUCKET_READ, isDefault: false },
        { document: WILDCARD_ADMIN_DOC, isDefault: true },
      ]),
      awsManagedPolicy("arn:aws:iam::aws:policy/ExampleServiceRolePolicy", [
        { document: WILDCARD_ADMIN_DOC, isDefault: false },
        { document: BUCKET_READ, isDefault: true },
      ]),
    ],
  };
}

// ---- fixture files ----------------------------------------------------------------------------------------------

export interface FixtureFile {
  path: string;
  fixture: RuleFixtureInput;
}

const fixture = (
  path: string,
  name: string,
  kind: RuleFixtureInput["kind"],
  input: RuleFixtureInput["input"],
  expect: RuleFixtureInput["expect"],
): FixtureFile => ({ path, fixture: { name, rule_id: "V-041", kind, input, expect } });

export function v041Fixtures(): FixtureFile[] {
  const dir = "fixtures/rules/V-041";
  return [
    fixture(
      `${dir}/pos/management-account-saml-leftovers.json`,
      "three management-account roles trust a deleted SAML provider: a missing provider each, no use finding",
      "positive",
      v041Input(samlLeftoversEstate()),
      {
        findings: 3,
        severities: { "check=role_trusts_missing_provider": "high" },
        facts: [
          {
            check: "role_trusts_missing_provider",
            provider_kind: "saml",
            all_principals_dangling: true,
            org_role: "management",
            privilege: "scoped",
            absence_of: "iam.saml_provider",
          },
        ],
        titles: ["IAM role trusts an identity provider that does not exist in its account"],
      },
    ),
    fixture(
      `${dir}/pos/idle-roles-and-consumer-scopes.json`,
      "idle roles by consumer scope, attachment, privilege and class",
      "positive",
      v041Input(idleRolesEstate()),
      {
        findings: 7,
        severities: {
          "idle_band=180d": "medium",
          "check=role_idle_consumer_unknown": "medium",
          "check=role_service_trust_idle": "low",
          "check=role_idle_consumer_attached": "medium",
          "privilege=admin": "critical",
          "check=service_linked_role_idle": "low",
          "check=sso_role_idle": "medium",
        },
        facts: [
          {
            check: "role_idle_consumer_unknown",
            use_state: "idle",
            consumer_gap: "account_consumers_unread",
            claims_nonuse: true,
          },
          {
            check: "role_idle_consumer_unknown",
            consumer_gap: "service_consumers_unread",
            trust_services_only: false,
            claims_nonuse: true,
          },
          {
            check: "role_service_trust_idle",
            consumer_gap: "service_consumers_unread",
            trust_services_only: true,
            claims_nonuse: true,
          },
          { check: "role_idle_consumer_attached", consumer_instances: 2, consumer_instance_profiles: 1 },
          {
            check: "role_idle",
            use_state: "none_in_tracking_window",
            privilege: "admin",
            org_role: "management",
            consumer_scope: "complete",
          },
          { check: "service_linked_role_idle", role_class: "service_linked" },
          { check: "sso_role_idle", role_class: "sso_reserved", use_state: "never_since_creation" },
        ],
      },
    ),
    fixture(
      `${dir}/pos/external-trust-idle.json`,
      "idle outside trusts: an unconditioned one goes critical, a conditioned declared vendor stays high",
      "positive",
      v041Input(externalTrustEstate()),
      {
        findings: 2,
        severities: { "known_external=false": "critical", "known_external=true": "high" },
        facts: [
          { check: "role_external_trust_idle", external_id_condition: false, trust_external: true },
          { check: "role_external_trust_idle", external_id_condition: true, known_external: true },
        ],
        titles: ["IAM role an outside account can assume, with no recorded use in 90 days"],
      },
    ),
    fixture(
      `${dir}/pos/providers-untrusted.json`,
      "a SAML and a third-party OIDC provider no role trusts; a trusted provider stays quiet",
      "positive",
      v041Input(providersEstate()),
      {
        findings: 2,
        severities: { "check=provider_untrusted": "medium" },
        facts: [
          {
            provider_kind: "saml",
            absence_of: "iam.role",
            non_role_consumers: "unread",
          },
          { provider_kind: "oidc_other", client_ids: 1, trusting_roles: 0 },
        ],
      },
    ),
    fixture(
      `${dir}/pos/user-credentials-idle.json`,
      "idle console passwords with and without MFA, an idle Active key and a credential-less admin user",
      "positive",
      v041Input(userCredentialsEstate()),
      {
        findings: 5,
        severities: {
          "mfa_active=false": "high",
          "mfa_active=true": "medium",
          "check=user_access_key_idle": "high",
          "check=user_no_credentials_idle": "medium",
        },
        facts: [
          { check: "user_password_idle", mfa_active: false, password_use_state: "used", org_role: "member" },
          { check: "user_password_idle", mfa_active: true, password_use_state: "used" },
          { check: "user_access_key_idle", key_use_state: "used", claims_nonuse: true },
          { check: "user_password_idle", password_use_state: "no_information" },
          { check: "user_no_credentials_idle", privilege: "admin" },
        ],
      },
    ),
    fixture(
      `${dir}/pos/dormant-by-design.json`,
      "a declared break-glass role idle is lowered by one; one used after its review is critical",
      "positive",
      v041Input(dormantByDesignEstate()),
      {
        findings: 2,
        severities: { "check=role_idle_consumer_unknown": "medium", "check=dormant_by_design_used": "critical" },
        facts: [
          {
            check: "role_idle_consumer_unknown",
            dormant_by_design: true,
            dormant_by_design_kind: "break_glass",
            floor_without_allowlist: "high",
          },
          { check: "dormant_by_design_used", identity: "role", freshness_sensitive: true },
        ],
      },
    ),
    fixture(
      `${dir}/pos/quarantine-assumed.json`,
      "a role Warden reported idle now carries deny-all and was assumed an hour ago",
      "positive",
      v041Input(quarantineEstate()),
      {
        findings: 1,
        severities: { "check=quarantined_role_assumed": "critical" },
        facts: [{ check: "quarantined_role_assumed", quarantined: true, freshness_sensitive: true }],
      },
    ),
    fixture(
      `${dir}/pos/instance-profiles.json`,
      "an empty instance profile, and one holding a role in use that no instance names",
      "positive",
      v041Input(instanceProfilesEstate()),
      {
        findings: 2,
        severities: { "check=instance_profile_empty": "low", "check=instance_profile_unattached": "low" },
        facts: [
          { check: "instance_profile_empty", roles_held: 0 },
          { check: "instance_profile_unattached", roles_held: 1, launch_templates_read: false, claims_nonuse: true },
        ],
      },
    ),
    fixture(
      `${dir}/pos/estate-worst-rows.json`,
      "an IAMFullAccess wizard role never used, a signing-API invoker and a kms:Sign user left credential-less",
      "positive",
      v041Input(worstRowsEstate()),
      {
        findings: 3,
        severities: {
          "check=role_service_trust_idle": "high",
          "check=role_idle_consumer_unknown": "high",
          "check=user_no_credentials_idle": "high",
        },
        facts: [
          { check: "role_service_trust_idle", privilege: "admin", org_role: "management", trust_services_only: true },
          { check: "role_idle_consumer_unknown", privilege: "funds", org_role: "member" },
          { check: "user_no_credentials_idle", privilege: "funds", org_role: "management" },
        ],
      },
    ),
    fixture(
      `${dir}/pos/policy-versions-and-inactive-keys.json`,
      "a non-default version granting * on * beside a scoped default, and an Inactive key never used",
      "positive",
      v041Input(policyVersionsEstate()),
      {
        findings: 2,
        severities: { "check=policy_version_broader_than_default": "high", "check=user_inactive_key_idle": "low" },
        facts: [
          { check: "policy_version_broader_than_default", broadest_tier: "admin", default_tier: "scoped" },
          { check: "user_inactive_key_idle", key_status: "inactive", key_use_state: "never" },
        ],
      },
    ),
    fixture(
      `${dir}/neg/used-new-and-wired.json`,
      "identities in use, too young, trusted or owned by V-001, and the policy shapes D12 leaves alone",
      "negative",
      v041Input(cleanEstate()),
      { findings: 0 },
    ),
    fixture(
      `${dir}/neg/no-organization-configured-accounts.json`,
      "org.mode none: a role trusted by a configured account and used recently",
      "negative",
      v041Input({
        evidence: [role("peer-trust", { trust: trust({ aws: [root(OTHER_ACCOUNT)] }), inline: [BUCKET_READ] })],
        receipts: [
          ...v041Receipts().filter((r) => r.collector !== "orgs"),
          receipt("orgs", { status: "SKIPPED", reason: "NoOrganization" }),
        ],
      }),
      { findings: 0 },
    ),
    fixture(
      `${dir}/empty/iam-receipt-failed.json`,
      "iam collector FAILED: the rule is UNOBSERVED, never clean",
      "empty",
      v041Input(idleRolesEstate(), { status: "FAILED", reason: "AccessDenied" }),
      { findings: 0, unobserved: true, skipped: true },
    ),
    fixture(
      `${dir}/empty/iam-partial-provider-list.json`,
      "iam PARTIAL on ListSAMLProviders: only UNOBSERVED forms, no decided role finding",
      "empty",
      v041Input(
        {
          evidence: [
            ...rolesAToD(),
            role("okta-analyst", {
              trust: trust({ federated: [saml("Okta")] }),
              inline: [QUICKSIGHT_READ],
              lastUsed: daysAgo(4),
            }),
          ],
        },
        {
          status: "PARTIAL",
          reason: "AccessDenied",
          errors: [{ api: "iam:ListSAMLProviders", code: "AccessDenied", count: 1 }],
        },
      ),
      {
        findings: 5,
        unobserved: true,
        facts: [
          { check: "role_use_unobserved", decidable: false, collector: "iam" },
          { check: "role_trust_provider_unobserved", decidable: false, provider_kind: "saml" },
        ],
      },
    ),
    fixture(
      `${dir}/empty/role-last-use-unread.json`,
      "iam OK, but the role records predate RoleLastUsedRead: last use is unobserved, never idle",
      "empty",
      v041Input({
        evidence: [
          ...orgRecords(),
          role("app-a", { trust: trust({ aws: [root(ACCOUNT)] }), inline: [BUCKET_READ], read: false }),
          role("admin-d", { trust: trust({ aws: [root(ACCOUNT)] }), attached: [ADMIN_ARN], read: false }),
        ],
      }),
      { findings: 2, unobserved: true, facts: [{ check: "role_use_unobserved", decidable: false }] },
    ),
    fixture(
      `${dir}/empty/credential-report-not-ready.json`,
      "the credential report was not ready: one per-account marker, no credential judged",
      "empty",
      v041Input(
        {
          evidence: [...orgRecords(), user("alice", { console: true }), user("bob", { console: true, mfa: true })],
        },
        {
          status: "PARTIAL",
          reason: "Timeout",
          errors: [{ api: "iam:GetCredentialReport", code: "CredentialReportNotReady", count: 1 }],
        },
      ),
      {
        findings: 1,
        unobserved: true,
        facts: [{ check: "user_credential_use_unobserved", marker: "account", users_unjudged: 2, decidable: false }],
      },
    ),
    // Last, whatever its kind: handles are numbered across the whole list, and a scenario added above would renumber
    // every file generated after it.
    fixture(
      `${dir}/pos/per-account-aggregates.json`,
      "floor-level identities of one check report once per account; a raised identity keeps its own finding",
      "positive",
      v041Input(aggregatesEstate()),
      {
        findings: 6,
        severities: {
          "identities=3": "low",
          "identities=2": "low",
          "privilege=admin": "medium",
        },
        facts: [
          { check: "service_linked_role_idle", identities: 3, role_class: "service_linked", org_role: "member" },
          { check: "role_service_trust_idle", identities: 3, trust_services_only: true, claims_nonuse: true },
          { check: "role_service_trust_idle", privilege: "admin", idle_band: "400d_or_never" },
          { check: "user_no_credentials_idle", identities: 2, keys_active: 0 },
          { check: "user_no_credentials_idle", privilege: "admin" },
          { check: "instance_profile_unattached", identities: 2, launch_templates_read: false, claims_nonuse: true },
        ],
        titles: [
          "Service-linked roles with no recorded use in 90 days",
          "IAM roles only an AWS service can assume, with no recorded use in 90 days; consumer status unknown",
          "IAM role only an AWS service can assume, with no recorded use in 90 days; consumer status unknown",
          "IAM users with no credentials and no recorded use in 90 days",
          "IAM user with no credentials and no recorded use in 90 days",
          "Instance profiles on no instance in any enabled region; consumer status unknown",
        ],
      },
    ),
    fixture(
      `${dir}/pos/management-access-role.json`,
      "an idle administrator role only the management account can assume: medium, and never a removal",
      "positive",
      v041Input(managementAccessEstate()),
      {
        findings: 1,
        severities: { "check=role_management_access_idle": "medium" },
        facts: [
          {
            check: "role_management_access_idle",
            privilege: "admin",
            org_role: "member",
            trust_external: false,
            removal_path: "restrict_trust",
          },
        ],
        titles: ["IAM role only the management account can assume, with no recorded use in 90 days"],
      },
    ),
  ];
}
