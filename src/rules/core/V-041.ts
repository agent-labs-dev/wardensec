import { z } from "zod";
import type {
  AccountId,
  ControlStatus,
  EvidenceCitation,
  EvidenceKind,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  Sev,
  SourceRef,
  StructuralNonuse,
  TemplateId,
} from "../../model/index.js";
import {
  AccountId as AccountIdSchema,
  DORMANT_BY_DESIGN_MAX_DAYS,
  fingerprintFor,
  KeyedHash as KeyedHashSchema,
  ruleMajor,
  SEV_ORDER,
} from "../../model/index.js";
import { documentStated } from "../../normalise/iam-posture-fields.js";
import type { UseAlertView } from "../../policy/delta.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { restrictingCondition } from "../conditions.js";
import { clampSev, type DormantByDesign, type OrgRole, type OrgSet, verifiedValue } from "../facts/index.js";
import {
  type IamIndex,
  listOf,
  PRIVILEGE_TIERS,
  type Principal,
  type Privilege,
  type PrivilegeTier,
  policiesUnread,
  policyVersionPrivilege,
  principalOf,
  profileOf,
  roleGrantsReadWhole,
  STALE_DAYS,
  tierOf,
} from "../iam/privilege.js";
import type { Rule, RuleCtx, ScopeRef } from "../types.js";

// Idle and dangling identity. The CloudTrail window is never asked; last-use values are never cited and days travel as
// bands, so a daily tick moves no fingerprint, citation hash or claim text.
const RULE_ID = "V-041";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws ID-18", "CIS 1.12", "attck T1078.004", "G2"];
const ATTCK = ["T1078.004"] as const;

// Titles state these numbers, so they are constants, not policy.
export const ROLE_IDLE_DAYS = STALE_DAYS;
export const CREDENTIAL_IDLE_DAYS = 45;
export const USER_IDLE_DAYS = 90;
export const INACTIVE_KEY_IDLE_DAYS = 90;
// Past IAM's last-use tracking window, no date reads "none in the tracking window", not "never".
export const TRACKING_WINDOW_DAYS = 400;
const DAY_MS = 24 * 3600 * 1000;
const MARKER_CITATIONS = 25;
// The most records one finding cites beside its anchor.
const MAX_CITATIONS = 25;

interface CheckSpec {
  // A changed consumer scope is retitled within the family, never NEW/RESOLVED.
  family: string;
  floor: Sev;
  ceiling: Sev;
  sources: readonly SourceRef[];
}

const ROLE_SOURCES: readonly SourceRef[] = ["aws ID-18", "attck T1078.004"];
const NONUSE_SOURCES: readonly SourceRef[] = ["aws ID-18", "attck T1078.004", "G2"];
const CREDENTIAL_SOURCES: readonly SourceRef[] = ["aws ID-18", "CIS 1.12", "attck T1078.004"];

export const CHECKS = {
  role_idle: { family: "role_use", floor: "medium", ceiling: "high", sources: NONUSE_SOURCES },
  role_idle_consumer_unknown: { family: "role_use", floor: "medium", ceiling: "high", sources: NONUSE_SOURCES },
  // Only AWS services can assume the role, so its unread consumer is the service's own use, which RoleLastUsed records.
  role_service_trust_idle: { family: "role_use", floor: "low", ceiling: "high", sources: NONUSE_SOURCES },
  role_idle_consumer_attached: { family: "role_use", floor: "medium", ceiling: "high", sources: ROLE_SOURCES },
  // AWS makes one in every account created through Organizations, so it is a board row, never a post per account.
  role_management_access_idle: { family: "role_use", floor: "medium", ceiling: "medium", sources: ROLE_SOURCES },
  role_external_trust_idle: { family: "role_use", floor: "high", ceiling: "critical", sources: ROLE_SOURCES },
  role_trusts_missing_provider: {
    family: "missing_provider",
    floor: "high",
    ceiling: "critical",
    sources: ROLE_SOURCES,
  },
  role_trust_provider_unobserved: {
    family: "missing_provider",
    floor: "medium",
    ceiling: "high",
    sources: ROLE_SOURCES,
  },
  sso_role_idle: { family: "role_use", floor: "medium", ceiling: "high", sources: ROLE_SOURCES },
  // AWS-owned, removed only through the owning service; reported, never exempt.
  service_linked_role_idle: { family: "role_use", floor: "low", ceiling: "medium", sources: ROLE_SOURCES },
  role_use_unobserved: { family: "role_use", floor: "medium", ceiling: "high", sources: ROLE_SOURCES },
  quarantined_role_assumed: { family: "quarantine_assumed", floor: "high", ceiling: "critical", sources: ROLE_SOURCES },
  provider_untrusted: { family: "provider_untrusted", floor: "medium", ceiling: "high", sources: ROLE_SOURCES },
  provider_trust_unobserved: { family: "provider_untrusted", floor: "medium", ceiling: "high", sources: ROLE_SOURCES },
  instance_profile_empty: { family: "instance_profile_empty", floor: "low", ceiling: "medium", sources: ROLE_SOURCES },
  instance_profile_unattached: {
    family: "instance_profile_unattached",
    floor: "low",
    ceiling: "medium",
    sources: NONUSE_SOURCES,
  },
  instance_profile_scope_unobserved: {
    family: "instance_profile_scope",
    floor: "low",
    ceiling: "medium",
    sources: ROLE_SOURCES,
  },
  user_password_idle: { family: "password_idle", floor: "medium", ceiling: "critical", sources: CREDENTIAL_SOURCES },
  user_access_key_idle: {
    family: "key_idle",
    floor: "high",
    ceiling: "critical",
    sources: [...CREDENTIAL_SOURCES, "G2"],
  },
  user_no_credentials_idle: { family: "user_idle", floor: "low", ceiling: "high", sources: CREDENTIAL_SOURCES },
  user_credential_use_unobserved: {
    family: "credential_use",
    floor: "medium",
    ceiling: "high",
    sources: CREDENTIAL_SOURCES,
  },
  dormant_by_design_used: { family: "by_design_used", floor: "high", ceiling: "critical", sources: ROLE_SOURCES },
  // One SetDefaultPolicyVersion away from being the grant; HIGH only in the management account.
  policy_version_broader_than_default: {
    family: "policy_version",
    floor: "medium",
    ceiling: "high",
    sources: ROLE_SOURCES,
  },
  // Grants nothing while Inactive, but one UpdateAccessKey away from granting again.
  user_inactive_key_idle: { family: "inactive_key", floor: "low", ceiling: "low", sources: CREDENTIAL_SOURCES },
} as const satisfies Record<string, CheckSpec>;
export type CheckCode = keyof typeof CHECKS;
export const CODES = Object.keys(CHECKS) as CheckCode[];

// Never "unused", "dormant" or "removable": off-estate consumers are always unknown.
export const TITLES = {
  role_idle: "IAM role with no recorded use in 90 days; no in-scope consumer found",
  role_idle_consumer_unknown: "IAM role with no recorded use in 90 days; consumer status unknown",
  role_service_trust_idle:
    "IAM role only an AWS service can assume, with no recorded use in 90 days; consumer status unknown",
  role_idle_consumer_attached: "IAM role with no recorded use in 90 days is still attached to a consumer",
  role_management_access_idle: "IAM role only the management account can assume, with no recorded use in 90 days",
  role_external_trust_idle: "IAM role an outside account can assume, with no recorded use in 90 days",
  role_trusts_missing_provider: "IAM role trusts an identity provider that does not exist in its account",
  role_trust_provider_unobserved: "IAM role trusts an identity provider; provider inventory unobserved",
  sso_role_idle: "Identity Center role with no recorded use in 90 days",
  service_linked_role_idle: "Service-linked role with no recorded use in 90 days",
  role_use_unobserved: "IAM role last use unobserved",
  quarantined_role_assumed: "IAM role quarantined for removal was assumed",
  provider_untrusted: "Identity provider that no IAM role in its account trusts",
  provider_trust_unobserved: "Identity provider trust references unobserved",
  instance_profile_empty: "Instance profile that holds no role",
  instance_profile_unattached: "Instance profile on no instance in any enabled region; consumer status unknown",
  instance_profile_scope_unobserved: "Instance profile consumers unobserved in an enabled region",
  user_password_idle: "IAM user console password with no recorded use in 45 days",
  user_access_key_idle: "Active IAM access key with no recorded use in 45 days; consumer status unknown",
  user_no_credentials_idle: "IAM user with no credentials and no recorded use in 90 days",
  user_credential_use_unobserved: "IAM user credential last use unobserved",
  dormant_by_design_used: "Identity kept idle by design was used",
  policy_version_broader_than_default: "Customer-managed policy keeps a non-default version broader than its default",
  user_inactive_key_idle: "Inactive IAM access key with no recorded use in 90 days",
} as const satisfies Record<CheckCode, string>;

// LOW findings that would be one row per identity, alike in all a reader does: one row per account, since a board that
// long is not read to the end.
export const AGGREGATE_TITLES = {
  role_service_trust_idle:
    "IAM roles only an AWS service can assume, with no recorded use in 90 days; consumer status unknown",
  service_linked_role_idle: "Service-linked roles with no recorded use in 90 days",
  instance_profile_unattached: "Instance profiles on no instance in any enabled region; consumer status unknown",
  user_no_credentials_idle: "IAM users with no credentials and no recorded use in 90 days",
} as const satisfies Partial<Record<CheckCode, string>>;
export type AggregateCode = keyof typeof AGGREGATE_TITLES;

// Only facts the check fixes for every member, so each is true of every cited record.
const AGGREGATE_FACTS: Readonly<Record<AggregateCode, readonly string[]>> = {
  role_service_trust_idle: [
    "role_class",
    "org_role",
    "quarantined",
    "trust_external",
    "trust_services_only",
    "consumer_scope",
    "consumer_gap",
    "resource_policy_scope",
    "claims_nonuse",
    "removal_path",
  ],
  service_linked_role_idle: ["role_class", "org_role", "quarantined", "removal_path"],
  instance_profile_unattached: [
    "org_role",
    "consumer_instances",
    "launch_templates_read",
    "claims_nonuse",
    "removal_path",
  ],
  user_no_credentials_idle: [
    "org_role",
    "keys_active",
    "ssh_public_keys_read",
    "service_specific_credentials_read",
    "removal_path",
  ],
};

// Refused as a class by the console (policy/bind.ts CLASS_ACCEPTANCE_REFUSED): each is a way in a class decision would
// tolerate wholesale.
export const NO_CLASS_ACCEPTANCE: readonly CheckCode[] = [
  "role_external_trust_idle",
  "role_trusts_missing_provider",
  "quarantined_role_assumed",
  "user_access_key_idle",
  "dormant_by_design_used",
];

// Raises act in the rule: calibration cannot go below a floor, and a calibration raise could not be lowered by an
// allowlist entry.
const PRIVILEGED_RAISE: ReadonlySet<CheckCode> = new Set<CheckCode>([
  "role_idle",
  "role_idle_consumer_unknown",
  "role_service_trust_idle",
  "role_idle_consumer_attached",
  "role_external_trust_idle",
  "role_trusts_missing_provider",
  "sso_role_idle",
  "user_password_idle",
  "user_access_key_idle",
  "user_no_credentials_idle",
]);
const MANAGEMENT_RAISE: ReadonlySet<CheckCode> = new Set<CheckCode>([
  ...PRIVILEGED_RAISE,
  "policy_version_broader_than_default",
]);
// A use of a declared or quarantined identity is the alert the entry promised: never lowered.
const NEVER_LOWERED: ReadonlySet<CheckCode> = new Set<CheckCode>([
  "quarantined_role_assumed",
  "dormant_by_design_used",
]);
// Funds counts like admin: signing value is the whole estate for a wallet.
const PRIVILEGED: ReadonlySet<PrivilegeTier> = new Set<PrivilegeTier>(["admin", "funds", "privesc", "data"]);
// A credential-less user that can sign takes a second step, so #18 at the funds tier is HIGH in any account, not only
// the management one.
const FUNDS_RAISE: ReadonlySet<CheckCode> = new Set<CheckCode>(["user_no_credentials_idle"]);
const REACH: ReadonlySet<PrivilegeTier> = new Set<PrivilegeTier>(["admin", "funds", "privesc"]);

const EC2_SERVICE = "ec2.amazonaws.com";
const EKS_SERVICE = "eks.amazonaws.com";
const POD_IDENTITY_SERVICE = "pods.eks.amazonaws.com";
// Services whose consumers Warden reads; a role trusting any other has an incomplete consumer scope.
const READ_SERVICES: ReadonlySet<string> = new Set([EC2_SERVICE, EKS_SERVICE, POD_IDENTITY_SERVICE]);
const EC2_KINDS: readonly EvidenceKind[] = ["ec2.instance", "ec2.instance_profile_assoc"];
const EKS_KINDS: readonly EvidenceKind[] = ["eks.cluster", "eks.nodegroup", "eks.pod_identity_assoc"];
const EXTERNAL_ID_KEY = "sts:externalid";
const ORG_ID_KEY = "aws:principalorgid";
const KEY_DETECTOR = "aws_access_key_id";

const ROLE_FIELDS: FieldPath[] = [
  "material.CreateDate",
  "material.AssumeRolePolicyDocument",
  "material.InstanceProfileList",
  "material.AttachedManagedPolicies",
  "material.RolePolicyList",
  "material.RoleLastUsedRead",
  "material.RoleClass",
  // Cited so an edited removal date is a CHANGED finding, not a silent extension of the hold.
  "material.QuarantineDeleteAfter",
];

// ---- material shapes ----

const AwsPrincipal = z.looseObject({
  h: KeyedHashSchema,
  account: AccountIdSchema.nullable().default(null),
  kind: z.string().default("other"),
});
const Federated = z.looseObject({
  h: KeyedHashSchema,
  kind: z.string().default("other"),
  host_h: KeyedHashSchema.optional(),
  host_kind: z.enum(["eks", "other"]).optional(),
});
type Federated = z.infer<typeof Federated>;
const ConditionEntry = z.looseObject({
  op: z.string(),
  key: z.string(),
  values: z.array(z.union([z.string(), z.number(), z.boolean()])).default([]),
});
const TrustStatement = z.looseObject({
  Effect: z.enum(["Allow", "Deny"]).optional(),
  Principal: z
    .looseObject({
      Any: z.boolean().optional(),
      AWS: z.array(AwsPrincipal.nullable()).default([]),
      Service: z.array(z.string()).default([]),
      Federated: z.array(Federated.nullable()).default([]),
    })
    .optional(),
  // A condition that cannot be read narrows nothing: the statement stays, as open as it is without it.
  Condition: z.array(ConditionEntry.nullable().catch(null)).default([]),
});
const TrustDocument = z.looseObject({ Statement: z.array(TrustStatement.nullable()).default([]) });
const DenyStatement = z.looseObject({
  Effect: z.string().optional(),
  Action: z.array(z.string()).optional(),
  Resource: z.array(z.string()).optional(),
  Condition: z.unknown().optional(),
});
// An inline policy on a role (RolePolicyList) or a user (UserPolicyList). One that was not read is stored as null, and
// must not take the rest of the record with it.
const InlinePolicy = z
  .looseObject({ PolicyDocument: z.looseObject({ Statement: z.array(z.unknown()).default([]) }).optional() })
  .catch({});
const RoleMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  CreateDate: z.string().optional(),
  AssumeRolePolicyDocument: z.unknown().optional(),
  RolePolicyList: listOf(InlinePolicy),
  InstanceProfileList: listOf(z.looseObject({ Arn_h: KeyedHashSchema.optional() }).catch({})),
  RoleLastUsedRead: z.boolean().optional(),
  RoleClass: z.enum(["service_linked", "sso_reserved", "customer"]).optional(),
  QuarantineDeleteAfter: z.string().optional().catch(undefined),
});
const RoleVolatile = z.looseObject({
  RoleLastUsed: z.looseObject({ LastUsedDate: z.string().optional() }).optional(),
});
const ProviderMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  CreateDate: z.string().optional(),
  UrlKind: z.enum(["eks", "other"]).optional(),
  ClientIDList_h: z.array(KeyedHashSchema).default([]),
});
const ProfileMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  CreateDate: z.string().optional(),
  Roles: z.array(z.looseObject({ Arn_h: KeyedHashSchema.optional() })).optional(),
});
const Ec2ProfileMaterial = z.looseObject({
  IamInstanceProfile: z.looseObject({ Arn_h: KeyedHashSchema.optional() }).optional(),
  State: z.unknown().optional(),
});
const RoleRefMaterial = z.looseObject({
  nodeRole_h: KeyedHashSchema.optional(),
  roleArn_h: KeyedHashSchema.optional(),
  irsa_role_arn_h: KeyedHashSchema.optional(),
  identity: z.looseObject({ oidc: z.looseObject({ issuer_h: KeyedHashSchema.optional() }).optional() }).optional(),
});
const UserMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  CreateDate: z.string().optional(),
  // One that cannot be read is still a password: nothing here may say the user has none.
  LoginProfile: z.looseObject({ CreateDate: z.string().optional() }).optional().catch({}),
  GroupList_h: listOf(z.unknown()),
  UserPolicyList: listOf(InlinePolicy),
  QuarantineDeleteAfter: z.string().optional().catch(undefined),
});
const UserVolatile = z.looseObject({ PasswordLastUsed: z.string().optional(), NonProduction: z.boolean().optional() });
const KeyMaterial = z.looseObject({
  AccessKeyId_h: KeyedHashSchema.optional(),
  Status: z.enum(["Active", "Inactive"]).optional(),
  CreateDate: z.string().optional(),
  UserId_h: KeyedHashSchema.optional(),
  AccessKeyLastUsedRead: z.boolean().optional(),
});
const KeyVolatile = z.looseObject({
  AccessKeyLastUsed: z.looseObject({ LastUsedDate: z.string().optional() }).optional(),
});
const ReportMaterial = z.looseObject({
  arn_h: KeyedHashSchema.optional(),
  user_creation_time: z.string().optional(),
  password_enabled: z.boolean().optional(),
  password_last_changed: z.string().optional(),
  mfa_active: z.boolean().optional(),
  access_key_1_active: z.boolean().optional(),
  access_key_2_active: z.boolean().optional(),
  // A user whose only credential is a signing certificate still has a credential.
  cert_1_active: z.boolean().optional(),
  cert_2_active: z.boolean().optional(),
  is_root: z.boolean().optional(),
});
const ReportVolatile = z.looseObject({
  password_last_used: z.string().optional(),
  password_last_used_state: z.enum(["used", "never", "no_information", "not_supported"]).optional(),
  access_key_1_last_used_date: z.string().optional(),
  access_key_1_last_used_state: z.enum(["used", "never"]).optional(),
  access_key_2_last_used_date: z.string().optional(),
  access_key_2_last_used_state: z.enum(["used", "never"]).optional(),
});
const PolicyMaterial = z.looseObject({
  Arn: z.string().optional(),
  Arn_h: KeyedHashSchema.optional(),
  DefaultVersionId: z.string().optional(),
  AttachmentCount: z.number().optional(),
  PolicyVersionList: z
    .array(z.looseObject({ VersionId: z.string().optional(), IsDefaultVersion: z.boolean().optional() }))
    .default([]),
});
const ResourcePolicyMaterial = z.looseObject({
  Policy: z
    .looseObject({
      Statement: z
        .array(
          z
            .looseObject({
              Principal: z
                .looseObject({ AWS: z.array(z.looseObject({ h: KeyedHashSchema }).nullable()).default([]) })
                .optional(),
            })
            .nullable(),
        )
        .default([]),
    })
    .optional(),
});

// ---- small readers ----

function present<T>(v: T | null | undefined): v is T {
  return v !== null && v !== undefined;
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

function timeOf(iso: string | undefined): number | undefined {
  if (iso === undefined) return undefined;
  const t = Date.parse(iso);
  return Number.isNaN(t) ? undefined : t;
}

// A saved removal date, and the day it names. It holds an identity's severity and its removal, so only a real day in
// the normaliser's own form counts: text after it, or a day the calendar does not have, is no date.
const SAVED_DATE = /^([0-9]{4}-[0-9]{2}-[0-9]{2})(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,3})?Z)?$/;
function removalDate(saved: string | undefined): Pick<Quarantine, "deleteAfter" | "deleteAfterDay"> {
  const day = SAVED_DATE.exec(saved ?? "")?.[1];
  const at = timeOf(saved);
  return day === undefined || at === undefined || new Date(at).toISOString().slice(0, 10) !== day
    ? { deleteAfter: undefined, deleteAfterDay: undefined }
    : { deleteAfter: at, deleteAfterDay: day };
}

function daysSince(now: number, then: number): number {
  return Math.max(0, Math.floor((now - then) / DAY_MS));
}

type Band = "45d" | "90d" | "180d" | "365d" | "400d_or_never";

// Coarse on purpose: a band moves a few times a year, a day count daily, and the claim sentence and model cache key on
// the facts.
function bandOf(days: number | undefined): Band {
  if (days === undefined || days >= TRACKING_WINDOW_DAYS) return "400d_or_never";
  if (days >= 365) return "365d";
  if (days >= 180) return "180d";
  if (days >= ROLE_IDLE_DAYS) return "90d";
  return "45d";
}

function push<K, V>(map: Map<K, V[]>, key: K, value: V): void {
  const list = map.get(key);
  if (list === undefined) map.set(key, [value]);
  else list.push(value);
}

function put(facts: Facts, key: string, value: Facts[string] | undefined): void {
  if (value !== undefined) facts[key] = value;
}

// ---- views of the estate ----

interface Allow {
  any: boolean;
  aws: z.infer<typeof AwsPrincipal>[];
  services: string[];
  federated: Federated[];
  externalId: boolean;
  orgIds: (string | number | boolean)[][];
}

// Allow statements only. Null when the trust document is missing or not the normaliser's tree.
function allowStatements(raw: unknown): Allow[] | null {
  const doc = TrustDocument.safeParse(raw);
  if (!doc.success) return null;
  return doc.data.Statement.filter(present)
    .filter((st) => st.Effect === "Allow")
    .map((st) => {
      const restricting = st.Condition.filter(present).filter((c) => restrictingCondition(c));
      const byKey = (key: string) => restricting.filter((c) => c.key.toLowerCase() === key);
      return {
        any: st.Principal?.Any === true,
        aws: (st.Principal?.AWS ?? []).filter(present),
        services: st.Principal?.Service ?? [],
        federated: (st.Principal?.Federated ?? []).filter(present),
        externalId: byKey(EXTERNAL_ID_KEY).length > 0,
        orgIds: byKey(ORG_ID_KEY).map((c) => c.values),
      };
    });
}

const treeOf = (v: unknown): Record<string, unknown> | undefined =>
  typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;

// The trust without the lists and principals that were saved as something else, so the statements beside them can still
// be read. What it leaves out may name anybody: it shows that an outsider is let in, never that one is not.
function readableTrust(raw: unknown): unknown {
  const doc = treeOf(raw);
  if (doc === undefined || !Array.isArray(doc.Statement)) return raw;
  const keepLists = (tree: Record<string, unknown>, names: readonly string[]) =>
    Object.fromEntries(Object.entries(tree).filter(([k, v]) => !names.includes(k) || Array.isArray(v)));
  return {
    ...doc,
    Statement: doc.Statement.map((statement) => {
      const st = treeOf(statement);
      if (st === undefined) return null;
      const { Principal, ...rest } = keepLists(st, ["Condition"]);
      const principal = treeOf(Principal);
      return principal === undefined
        ? rest
        : { ...rest, Principal: keepLists(principal, ["AWS", "Service", "Federated"]) };
    }),
  };
}

// R-16's quarantine shape, exactly: an inline Deny on every action and resource with no condition.
type InlineList = z.infer<typeof RoleMaterial>["RolePolicyList"];
function denyAlls(inline: InlineList): unknown[] {
  return (inline ?? []).flatMap((entry) =>
    (entry.PolicyDocument?.Statement ?? []).filter((raw) => {
      const st = DenyStatement.safeParse(raw);
      return (
        st.success &&
        st.data.Effect === "Deny" &&
        st.data.Condition === undefined &&
        st.data.Action?.length === 1 &&
        st.data.Action[0] === "*" &&
        st.data.Resource?.length === 1 &&
        st.data.Resource[0] === "*"
      );
    }),
  );
}

// In force only where the statement was kept whole: one that lost a piece proves nothing about what it denies.
function quarantined(inline: InlineList): boolean {
  return denyAlls(inline).some((statement) => documentStated({ Statement: [statement] }, "identity"));
}

// An inline policy nobody read, or a deny-all that lost a piece, may be that very deny.
function denyUnread(inline: InlineList): boolean {
  return (
    !quarantined(inline) &&
    (inline === null || inline.some((entry) => entry.PolicyDocument === undefined) || denyAlls(inline).length > 0)
  );
}

interface ProviderSets {
  saml: Map<AccountId, Set<KeyedHash>>;
  oidc: Map<AccountId, Set<KeyedHash>>;
}

// A provider's `Arn_h` equals its `resource.stable_id_h` and a trust's Federated `h`; the resource hash covers records
// predating `Arn_h`.
function providerHash(record: EvidenceRecord): KeyedHash {
  const m = ProviderMaterial.safeParse(record.material);
  return (m.success ? m.data.Arn_h : undefined) ?? record.resource.stable_id_h;
}

function providerSets(ctx: RuleCtx): ProviderSets {
  const out: ProviderSets = { saml: new Map(), oidc: new Map() };
  for (const [kind, map] of [
    ["iam.saml_provider", out.saml],
    ["iam.oidc_provider", out.oidc],
  ] as const) {
    for (const r of ctx.snapshot.byKind(kind)) {
      const set = map.get(r.source.account) ?? new Set<KeyedHash>();
      set.add(providerHash(r));
      map.set(r.source.account, set);
    }
  }
  return out;
}

interface ConsumerIndex {
  // Instance profile ARN hash → instances and live associations naming it.
  profileUsers: Map<KeyedHash, EvidenceRecord[]>;
  // Role ARN hash → instance profiles holding it (iam.instance_profile ∪ InstanceProfileList).
  profilesOfRole: Map<KeyedHash, Set<KeyedHash>>;
  nodegroups: Map<KeyedHash, EvidenceRecord[]>;
  podIdentities: Map<KeyedHash, EvidenceRecord[]>;
  serviceAccounts: Map<KeyedHash, EvidenceRecord[]>;
  clusterRoles: Map<KeyedHash, EvidenceRecord[]>;
  // Cluster OIDC issuer hash → the clusters that issue it.
  issuers: Map<KeyedHash, EvidenceRecord[]>;
}

function consumerIndex(ctx: RuleCtx): ConsumerIndex {
  const out: ConsumerIndex = {
    profileUsers: new Map(),
    profilesOfRole: new Map(),
    nodegroups: new Map(),
    podIdentities: new Map(),
    serviceAccounts: new Map(),
    clusterRoles: new Map(),
    issuers: new Map(),
  };
  const holds = (role: KeyedHash, profile: KeyedHash): void => {
    const set = out.profilesOfRole.get(role) ?? new Set<KeyedHash>();
    set.add(profile);
    out.profilesOfRole.set(role, set);
  };
  for (const kind of EC2_KINDS) {
    for (const r of [...ctx.snapshot.byKind(kind)].sort(byEid)) {
      const m = Ec2ProfileMaterial.safeParse(r.material);
      if (!m.success) continue;
      const arn = m.data.IamInstanceProfile?.Arn_h;
      // A disassociated association hands the profile to nothing.
      if (arn === undefined || (kind === "ec2.instance_profile_assoc" && m.data.State === "disassociated")) continue;
      push(out.profileUsers, arn, r);
    }
  }
  for (const r of ctx.snapshot.byKind("iam.instance_profile")) {
    const m = ProfileMaterial.safeParse(r.material);
    if (!m.success || m.data.Arn_h === undefined) continue;
    for (const role of m.data.Roles ?? []) if (role.Arn_h !== undefined) holds(role.Arn_h, m.data.Arn_h);
  }
  for (const r of ctx.snapshot.byKind("iam.role")) {
    const m = RoleMaterial.safeParse(r.material);
    if (!m.success || m.data.Arn_h === undefined) continue;
    for (const p of m.data.InstanceProfileList ?? []) if (p.Arn_h !== undefined) holds(m.data.Arn_h, p.Arn_h);
  }
  const joins: readonly [EvidenceKind, keyof z.infer<typeof RoleRefMaterial>, Map<KeyedHash, EvidenceRecord[]>][] = [
    ["eks.nodegroup", "nodeRole_h", out.nodegroups],
    ["eks.pod_identity_assoc", "roleArn_h", out.podIdentities],
    ["k8s.serviceaccount", "irsa_role_arn_h", out.serviceAccounts],
    ["eks.cluster", "roleArn_h", out.clusterRoles],
  ];
  for (const [kind, field, map] of joins) {
    for (const r of [...ctx.snapshot.byKind(kind)].sort(byEid)) {
      const m = RoleRefMaterial.safeParse(r.material);
      const h = m.success ? m.data[field] : undefined;
      if (typeof h === "string") push(map, h, r);
    }
  }
  for (const r of [...ctx.snapshot.byKind("eks.cluster")].sort(byEid)) {
    const m = RoleRefMaterial.safeParse(r.material);
    const issuer = m.success ? m.data.identity?.oidc?.issuer_h : undefined;
    if (issuer !== undefined) push(out.issuers, issuer, r);
  }
  return out;
}

interface Views {
  now: number;
  org: OrgSet;
  providers: ProviderSets;
  consumers: ConsumerIndex;
  index: IamIndex;
  // Key id hashes found in workload env or ConfigMaps: V-001 owns those keys.
  workloadKeys: ReadonlySet<KeyedHash>;
  // ARN hashes named as a principal in a read resource policy.
  resourcePolicyPrincipals: ReadonlySet<KeyedHash>;
  privileges: Map<string, Privilege>;
  // Held back to report once per (account, check).
  pool: Map<string, Emit[]>;
  // What floorClearances (policy/delta.ts) needs about #20, filled as identities are judged.
  useAlerts: { alertable: Set<string>; withheld: Set<string>; declared: Set<string> };
}

function views(ctx: RuleCtx): Views {
  const workloadKeys = new Set<KeyedHash>();
  for (const kind of ["k8s.workload", "k8s.pod", "k8s.configmap"] as const) {
    for (const r of ctx.snapshot.byKind(kind)) {
      for (const fp of Object.values(r.fingerprints)) if (fp.detector === KEY_DETECTOR) workloadKeys.add(fp.hmac);
    }
  }
  const resourcePolicyPrincipals = new Set<KeyedHash>();
  for (const kind of ["kms.key", "s3.bucket"] as const) {
    for (const r of ctx.snapshot.byKind(kind)) {
      const m = ResourcePolicyMaterial.safeParse(r.material);
      if (!m.success) continue;
      for (const st of (m.data.Policy?.Statement ?? []).filter(present)) {
        for (const p of (st.Principal?.AWS ?? []).filter(present)) resourcePolicyPrincipals.add(p.h);
      }
    }
  }
  return {
    now: Date.parse(ctx.clock.now),
    org: ctx.facts.ownership.orgSet(),
    providers: providerSets(ctx),
    consumers: consumerIndex(ctx),
    index: ctx.facts.reach.iamIndex(),
    workloadKeys,
    resourcePolicyPrincipals,
    privileges: new Map(),
    pool: new Map(),
    useAlerts: { alertable: new Set(), withheld: new Set(), declared: new Set() },
  };
}

// Use behind #20 this run saw, keyed by the eid a #20 finding anchors to, for floorClearances.
const USE_ALERTS = new WeakMap<RuleCtx, Views["useAlerts"]>();

export function dormantUseState(ctx: RuleCtx): UseAlertView {
  const seen = USE_ALERTS.get(ctx);
  if (seen === undefined) {
    return { ran: false, alertable: new Set(), withheld: new Set(), declared: new Set() };
  }
  return {
    ran: true,
    alertable: seen.alertable,
    withheld: seen.withheld,
    declared: seen.declared,
  };
}

function recordUseAlert(v: Views, eid: string, used: number | undefined, byDesign: DormantByDesign | undefined): void {
  if (used === undefined) return;
  v.useAlerts.alertable.add(eid);
  if (byDesign === undefined) return;
  v.useAlerts.declared.add(eid);
  if (!byDesign.listed) return;
  const from = useAlertFrom(byDesign, v.now);
  if (from !== undefined && used < from) v.useAlerts.withheld.add(eid);
}

// Removal priority reflects what would remain if the inline quarantine were lifted. The dated hold is
// applied separately, so an overdue quarantine cannot permanently lower the priority of an idle administrator.
function grantedPrincipal(ctx: RuleCtx, v: Views, record: EvidenceRecord, inQuarantine: boolean): Principal | null {
  const principal = principalOf(ctx, v.index, record);
  if (principal === null || !inQuarantine) return principal;
  const docs = principal.docs.map((doc) => {
    if (doc.origin !== "inline" || doc.record !== record) return doc;
    return {
      ...doc,
      statements: doc.statements.filter(
        (s) =>
          s.allow ||
          s.conditioned ||
          s.actions.length !== 1 ||
          s.actions[0] !== "*" ||
          s.resources.length !== 1 ||
          s.resources[0] !== "*",
      ),
    };
  });
  return { ...principal, docs };
}

function privilege(v: Views, principal: Principal | null): Privilege {
  if (principal === null) return { tier: "unresolved", docs: [], unresolved: 0 };
  let p = v.privileges.get(principal.record.eid);
  if (p === undefined) {
    p = tierOf(principal, v.index);
    v.privileges.set(principal.record.eid, p);
  }
  return p;
}

// Reading a bucket and its objects, or listing and describing anything else. Another service's Get can return a secret or
// a session, so it does not count.
const READ_ACTION = /^(?:s3:(?:get|list)|[a-z0-9-]+:(?:list|describe))/i;

// Reading objects is the most the role can do. Every Allow in every document, scoped or conditioned, must name reads
// alone: one write is enough to say nothing.
function objectReadsOnly(principal: Principal): boolean {
  return (
    profileOf(principal, "all").s3_get.length > 0 &&
    principal.docs.every((d) =>
      d.statements.every((s) => !s.allow || (s.notActions === null && s.actions.every((a) => READ_ACTION.test(a)))),
    )
  );
}

const iamScope = (account: AccountId): ScopeRef => ({ account, region: "global" });

function c3Of(ctx: RuleCtx, account: AccountId): ControlStatus | "ABSENT" {
  return ctx.coverage.controlStatus("C3", iamScope(account));
}

// A use claim rests on IAM's own tracker: the receipt drained, and the report and authorization details agree on who
// exists.
function useDecidable(ctx: RuleCtx, account: AccountId, kind: EvidenceKind): boolean {
  return ctx.coverage.needStatus(kind, iamScope(account)) === "OK" && c3Of(ctx, account) !== "FAIL";
}

// An absence claim over `kind` needs the same, run and passed, and no declared gap over that kind: withheld rather than
// rejected into a RULE_ERROR.
function absenceDecidable(ctx: RuleCtx, account: AccountId, kind: EvidenceKind): boolean {
  const c3 = c3Of(ctx, account);
  return (
    ctx.coverage.needStatus(kind, iamScope(account)) === "OK" &&
    (c3 === "PASS" || c3 === "NA") &&
    !ctx.coverage.declaredUnread(kind, iamScope(account))
  );
}

function readEverywhere(ctx: RuleCtx, account: AccountId, kinds: readonly EvidenceKind[]): boolean {
  const regions = ctx.coverage.regions_by_account[account] ?? [];
  if (regions.length === 0) return false;
  return regions.every((region) => kinds.every((kind) => ctx.coverage.needStatus(kind, { account, region }) === "OK"));
}

// Every cluster issuing `issuer` is read from inside: each cluster the plan knows in that account and region is
// resident with an OK k8s receipt.
function issuerResident(ctx: RuleCtx, v: Views, issuer: KeyedHash): boolean {
  const clusters = v.consumers.issuers.get(issuer) ?? [];
  if (clusters.length === 0) return false;
  return clusters.every((c) => {
    const refs = ctx.coverage.clusters.filter((r) => r.account === c.source.account && r.region === c.source.region);
    return (
      refs.length > 0 &&
      refs.every(
        (r) =>
          r.resident && ctx.coverage.needStatus("k8s.serviceaccount", { account: r.account, cluster: r.name }) === "OK",
      )
    );
  });
}

// ---- findings ----

interface Join {
  record: EvidenceRecord;
  fields: readonly FieldPath[];
}

interface Emit {
  code: CheckCode;
  // evidence[0]: the fingerprint keys on it.
  anchor: EvidenceRecord;
  fields: readonly FieldPath[];
  joins?: readonly Join[];
  // Account markers: the account and the records cited in place of an anchor's joins.
  account?: AccountId;
  facts: Facts;
  floor: Sev;
  ceiling: Sev;
  external?: boolean;
  coverage_note?: string;
  structural_nonuse?: StructuralNonuse;
  // An aggregate's plural title and citation cap: its joins are its members.
  title?: string;
  cap?: number;
}

function quarantinePhase(facts: Facts): string[] {
  if (typeof facts.quarantine_scheduled !== "boolean") return [];
  if (facts.quarantine_overdue === true) return ["quarantine:overdue"];
  if (facts.quarantine_hold === true) return ["quarantine:hold"];
  return facts.quarantine_scheduled ? ["quarantine:beyond_watch"] : ["quarantine:undated"];
}

// Recomputed by fingerprint from the finding alone.
function keysOf(code: CheckCode, ref: string, facts: Facts, account: string): string[] {
  if (typeof facts.identities === "number") return [`acct:${account}`, `check:${code}`, "aggregate"];
  const family = CHECKS[code].family;
  const unobserved = facts.decidable === false ? ["unobserved"] : [];
  const phase = quarantinePhase(facts);
  switch (family) {
    case "missing_provider":
      return [`ref:${ref}`, `family:${family}`, `provider:${String(facts.provider_h)}`, ...unobserved, ...phase];
    case "instance_profile_scope":
      return [`acct:${account}`, `family:${family}`, ...unobserved];
    case "credential_use":
      return facts.marker === "account"
        ? [`acct:${account}`, `family:${family}`, ...unobserved]
        : [`ref:${ref}`, `family:${family}`, ...unobserved, ...phase];
    default:
      return [`ref:${ref}`, `family:${family}`, ...unobserved, ...phase];
  }
}

function keyIdleFingerprint(eid: string): string {
  return fingerprintFor(RULE_ID, ruleMajor(VERSION), [`ref:${eid}`, "family:key_idle"]);
}

// R-17 deactivates an idle key and watches KEY_WATCH_DAYS before deleting it: a deleted key's secret cannot be put
// back.
const KEY_WATCH_DAYS = 14;
function inKeyWatch(ctx: RuleCtx, key: EvidenceRecord): boolean {
  const fp = keyIdleFingerprint(key.eid);
  if (ctx.history.baseline.some((b) => b.fingerprint === fp && b.state !== "RESOLVED")) return true;
  return ctx.history.resolvedWithin(fp, KEY_WATCH_DAYS, ctx.clock.now) !== undefined;
}

const USER_CHECKS: ReadonlySet<CheckCode> = new Set<CheckCode>([
  "user_password_idle",
  "user_access_key_idle",
  "user_no_credentials_idle",
  "user_credential_use_unobserved",
  "user_inactive_key_idle",
]);

// A joined record is cited only from a scope whose receipt could have produced it.
function citable(ctx: RuleCtx, record: EvidenceRecord): boolean {
  const scope: ScopeRef =
    record.source.cluster !== undefined
      ? { account: record.source.account, cluster: record.source.cluster }
      : { account: record.source.account, region: record.source.region };
  const status = ctx.coverage.needStatus(record.kind, scope);
  return status === "OK" || status === "PARTIAL" || status === "SUSPECT_ZERO";
}

function emit(rule: Rule, ctx: RuleCtx, e: Emit): Finding {
  const byRecord = new Map<string, { record: EvidenceRecord; fields: Set<FieldPath> }>();
  const own = { record: e.anchor, fields: new Set<FieldPath>(e.fields) };
  byRecord.set(e.anchor.eid, own);
  for (const j of e.joins ?? []) {
    if (j.record.eid !== e.anchor.eid && !citable(ctx, j.record)) continue;
    const entry = byRecord.get(j.record.eid);
    if (entry === undefined) byRecord.set(j.record.eid, { record: j.record, fields: new Set(j.fields) });
    else for (const f of j.fields) entry.fields.add(f);
  }
  // Highest signal first; the cap keeps the check's own joins and drops an unbounded tier join's tail; eid order makes
  // the citations and hashes identical run to run.
  const joined = [...byRecord.values()].filter((x) => x !== own);
  const kept = joined.slice(0, e.cap ?? MAX_CITATIONS).sort((a, b) => byEid(a.record, b.record));
  const ordered = [own, ...kept];
  const evidence: EvidenceCitation[] = ordered.map((x) => cite(x.record, [...x.fields].sort()));
  const resources: FindingResource[] = ordered.map((x) => resourceOf(x.record));
  const account = e.account ?? e.anchor.source.account;
  const facts: Facts = { check: e.code, ...e.facts };
  if (joined.length > kept.length) {
    // Every surface showing citations says what the finding rests on against what it prints; the join is reproducible
    // from the rule and bundle snapshot.
    facts.evidence_joined = joined.length + 1;
    facts.evidence_truncated = true;
  }
  const remediation: TemplateId = USER_CHECKS.has(e.code) ? "R-17" : "R-16";
  const { kind, observed_at, eid } = e.anchor;
  const externalPrincipal = ctx.facts.reach.externalPrincipal(e.external === true, kind, observed_at, [eid]);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: e.floor,
    ceiling: e.ceiling,
    band: rule.band,
    externalPrincipal,
  });
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: keysOf(e.code, e.anchor.eid, facts, account),
    mode: "state",
    title: e.title ?? TITLES[e.code],
    account,
    region: "global",
    resources,
    evidence,
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [...ATTCK], sources: [...CHECKS[e.code].sources] },
    exposure: graded.exposure,
    remediation,
    ...(e.coverage_note !== undefined ? { coverage_note: e.coverage_note } : {}),
    ...(e.structural_nonuse !== undefined ? { structural_nonuse: e.structural_nonuse } : {}),
  });
  return facts.decidable === false ? { ...f, state: "UNOBSERVED" } : f;
}

// Pooled only at LOW, the check's floor: a raise says this identity can do more than its neighbours, and a reader must
// see which.
function foldable(e: Emit, plain: boolean): boolean {
  return (
    plain &&
    e.floor === "low" &&
    Object.hasOwn(AGGREGATE_TITLES, e.code) &&
    e.structural_nonuse?.resource_policy_ref !== true
  );
}

function fileFinding(rule: Rule, ctx: RuleCtx, v: Views, out: Finding[], e: Emit, plain: boolean): void {
  if (foldable(e, plain)) push(v.pool, `${e.anchor.source.account}|${e.code}`, e);
  else out.push(emit(rule, ctx, e));
}

// Built once per run: a full board scan per pool and per pooled member grew with pool size times board size.
const OPEN_ON_BOARD = new WeakMap<RuleCtx, ReadonlySet<string>>();

// Open: the previous run reported it and nothing has resolved it since.
function standsOnBoard(ctx: RuleCtx, fingerprint: string): boolean {
  let open = OPEN_ON_BOARD.get(ctx);
  if (open === undefined) {
    open = new Set(ctx.history.baseline.filter((b) => b.state !== "RESOLVED").map((b) => b.fingerprint));
    OPEN_ON_BOARD.set(ctx, open);
  }
  return open.has(fingerprint);
}

// The account entry's fingerprint for `code`, whatever its members (keysOf).
function aggregateFingerprint(code: CheckCode, account: AccountId): string {
  return fingerprintFor(RULE_ID, ruleMajor(VERSION), keysOf(code, "", { identities: 0 }, account));
}

function ownFingerprint(e: Emit): string {
  const facts: Facts = { check: e.code, ...e.facts };
  return fingerprintFor(RULE_ID, ruleMajor(VERSION), keysOf(e.code, e.anchor.eid, facts, e.anchor.source.account));
}

// Reported as the board already reports it (`board_held`): the account's entry still stands for one identity, or a
// floor identity is still on its own row.
type BoardHeld = "aggregate" | "apart";

// One finding per (account, check) over pooled identities, or the identity's own where the pool holds one: an aggregate
// of one loses bands and tier and saves no row.
function aggregateFindings(rule: Rule, ctx: RuleCtx, v: Views): Finding[] {
  const out: Finding[] = [];
  for (const [, pooled] of [...v.pool.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const sorted = [...pooled].sort((a, b) => byEid(a.anchor, b.anchor));
    const lead = sorted[0];
    if (lead === undefined) continue;
    const standing = standsOnBoard(ctx, aggregateFingerprint(lead.code, lead.anchor.source.account));
    const apart = standing ? sorted.filter((m) => standsOnBoard(ctx, ownFingerprint(m))) : [];
    for (const m of apart) {
      out.push(emit(rule, ctx, { ...m, facts: { ...m.facts, board_held: "apart" satisfies BoardHeld } }));
    }
    const members = sorted.filter((m) => !apart.includes(m));
    const [first, ...rest] = members;
    if (first === undefined) continue;
    if (rest.length === 0 && !standing) {
      out.push(emit(rule, ctx, first));
      continue;
    }
    const code = first.code as AggregateCode;
    const facts: Facts = { identities: members.length };
    if (rest.length === 0) facts.board_held = "aggregate" satisfies BoardHeld;
    for (const key of AGGREGATE_FACTS[code]) {
      const value = first.facts[key];
      if (value !== undefined && rest.every((m) => m.facts[key] === value)) facts[key] = value;
    }
    const notes = [...new Set(members.flatMap((m) => m.coverage_note?.split("; ") ?? []))].sort();
    out.push(
      emit(rule, ctx, {
        code,
        title: AGGREGATE_TITLES[code],
        anchor: first.anchor,
        account: first.anchor.source.account,
        fields: first.fields,
        joins: rest.map((m) => ({ record: m.anchor, fields: m.fields })),
        cap: MAX_CITATIONS - 1,
        facts,
        floor: first.floor,
        ceiling: CHECKS[code].ceiling,
        ...(notes.length > 0 ? { coverage_note: notes.join("; ") } : {}),
        ...(first.structural_nonuse !== undefined ? { structural_nonuse: first.structural_nonuse } : {}),
      }),
    );
  }
  return out;
}

// The board's word this role was reported idle: its own use finding, whatever quarantine phase its fingerprint carries,
// or the account aggregate.
function reportedIdle(ctx: RuleCtx, r: RoleView): Finding[] {
  return ctx.history.baseline.filter((b) => {
    const check = String(b.facts.check);
    if (b.rule_id !== RULE_ID || !Object.hasOwn(CHECKS, check)) return false;
    if (CHECKS[check as CheckCode].family !== "role_use" || b.facts.decidable === false) return false;
    if (typeof b.facts.identities !== "number") return b.evidence[0]?.ref === r.record.eid;
    return (
      b.account === r.account && (b.facts.evidence_truncated === true || b.evidence.some((c) => c.ref === r.record.eid))
    );
  });
}

// The alert on this role is open: it stands for the watch, not until the next run.
function quarantineAlertOpen(ctx: RuleCtx, r: RoleView): boolean {
  return ctx.history.baseline.some(
    (b) =>
      b.rule_id === RULE_ID &&
      b.state !== "RESOLVED" &&
      b.facts.check === "quarantined_role_assumed" &&
      b.evidence.some((c) => c.ref === r.record.eid),
  );
}

interface Graded {
  floor: Sev;
  ceiling: Sev;
  facts: Facts;
}

// Floor raised for privilege, the management account and a password without MFA, lowered one for a live
// dormant_by_design entry; clamped to the check's ceiling and rule band.
function grade(
  rule: Rule,
  code: CheckCode,
  o: {
    tier?: PrivilegeTier;
    orgRole?: OrgRole;
    noMfa?: boolean;
    byDesign?: DormantByDesign;
    floor?: Sev;
    ceiling?: Sev;
    // What the identity can do was not read whole, so nothing shows it can do less than the worst.
    unproven?: boolean;
    // A policy of its own was not read, so no word about it lowers anything.
    unread?: boolean;
  },
): Graded {
  const spec = CHECKS[code];
  const ceiling = o.ceiling ?? spec.ceiling;
  let rank = SEV_ORDER[o.floor ?? spec.floor];
  if (o.tier !== undefined && PRIVILEGED_RAISE.has(code) && PRIVILEGED.has(o.tier)) rank += 1;
  if (o.tier === "funds" && FUNDS_RAISE.has(code)) rank += 1;
  if (o.tier !== undefined && MANAGEMENT_RAISE.has(code) && o.orgRole === "management" && o.tier !== "scoped")
    rank += 1;
  if (code === "user_password_idle" && o.noMfa === true) rank += 1;
  if (o.unproven === true && rank < SEV_ORDER.critical) rank = SEV_ORDER.critical;
  const without = clampSev(rank, rule.band[0], ceiling);
  const d = o.byDesign;
  if (d === undefined || NEVER_LOWERED.has(code)) return { floor: without, ceiling, facts: {} };
  const facts = byDesignFacts(d);
  if (!d.listed) return { floor: without, ceiling, facts };
  // The owner's word says why it sits idle, never what an unread policy lets an outsider do.
  if (o.unproven === true || o.unread === true)
    return { floor: without, ceiling, facts: { ...facts, lowering_withheld: true } };
  const floor = clampSev(rank - 1, rule.band[0], ceiling);
  // The entry lowered something only where the clamped floor moved.
  if (floor !== without) Object.assign(facts, { floor_without_allowlist: without, lowered_by: "dormant_by_design" });
  return { floor, ceiling, facts };
}

// The entry naming the identity: live, lapsed, or dated after the run.
function byDesignFacts(d: DormantByDesign): Facts {
  const facts: Facts = { dormant_by_design: d.listed };
  if (d.kind !== undefined) facts.dormant_by_design_kind = d.kind;
  if (d.expires !== undefined) facts.dormant_by_design_expires = d.expires;
  if (d.expired) facts.dormant_by_design_expired = true;
  if (d.misdated) facts.dormant_by_design_misdated = true;
  return facts;
}

function byDesignOf(ctx: RuleCtx, h: KeyedHash | undefined): DormantByDesign | undefined {
  if (h === undefined) return undefined;
  const d = verifiedValue(ctx.facts.ownership.dormantByDesign(h, ctx.policy.dormant_by_design_h), {
    listed: false,
    expired: false,
    misdated: false,
  });
  return d.listed || d.expired || d.misdated ? d : undefined;
}

// #20 counts a use from the day after the entry's review; the review day's own use is the reviewer's.
function useAlertFrom(d: DormantByDesign, now: number): number | undefined {
  if (d.reviewed === undefined) return undefined;
  return d.misdated ? now - DORMANT_BY_DESIGN_MAX_DAYS * DAY_MS : Date.parse(d.reviewed) + DAY_MS;
}

// Cited so a grant edit moves the finding; the principal's own fields merge into the anchor.
function privilegeJoins(p: Privilege): Join[] {
  if (!PRIVILEGED.has(p.tier)) return [];
  return p.docs.flatMap((d) => [
    { record: d.record, fields: d.fields },
    // A group grant cites the group, so a membership edit moves the finding.
    ...(d.via === undefined ? [] : [d.via]),
    ...(d.joins ?? []),
  ]);
}

// The tier stands in for "scoped" only where a membership's iam.group record was not read.
function groupsNote(p: Privilege): string | undefined {
  return p.tier === "unobserved_groups"
    ? "group-inherited grants unobserved (an iam.group record was not read this run)"
    : undefined;
}

// #18 reads the password, access keys and signing certificates the report names.
const CREDENTIALS_UNREAD = "SSH public keys and service-specific credentials unread (collector iam)";
function joinNotes(...notes: (string | undefined)[]): string {
  return notes.filter((n) => n !== undefined).join("; ");
}

// ---- roles ----

interface RoleView {
  record: EvidenceRecord;
  account: AccountId;
  arnH: KeyedHash | undefined;
  roleClass: "service_linked" | "sso_reserved" | "customer" | undefined;
  allow: Allow[] | null;
  // False when `allow` leaves out part of the trust, or all of it.
  trustRead: boolean;
  created: number | undefined;
  lastUsed: number | undefined;
  // GAAD answered for this record: a LastUsedDate on it is a recorded use, whatever the receipt.
  lastUseRead: boolean;
  read: boolean;
  unreadNote: string;
  young: boolean;
  recentUse: boolean;
  idle: boolean;
  quarantined: boolean;
  denyUnread: boolean;
  // The deny-all is there, whole or not: a use after it is news either way.
  denied: boolean;
  // R-16's removal date from the `delete-after` tag, epoch ms; absent on an unscheduled quarantine, which holds
  // nothing.
  deleteAfter: number | undefined;
  deleteAfterDay: string | undefined;
  profiles: KeyedHash[];
  profilesUnread: boolean;
}

function roleView(ctx: RuleCtx, v: Views, record: EvidenceRecord): RoleView {
  const m = RoleMaterial.safeParse(record.material);
  const vol = RoleVolatile.safeParse(record.volatile);
  const material = m.success ? m.data : undefined;
  const account = record.source.account;
  const created = timeOf(material?.CreateDate);
  const lastUsed = timeOf(vol.success ? vol.data.RoleLastUsed?.LastUsedDate : undefined);
  const trust = material?.AssumeRolePolicyDocument;
  const whole = material === undefined ? null : allowStatements(trust);
  const part = material === undefined || whole !== null ? null : allowStatements(readableTrust(trust));
  // Part of a trust is enough to show an outsider, and for nothing else.
  const allow = whole ?? (part !== null && externalOf(v.org, account, part).external ? part : null);
  const recentUse = lastUsed !== undefined && daysSince(v.now, lastUsed) < ROLE_IDLE_DAYS;
  const young = created !== undefined && daysSince(v.now, created) < ROLE_IDLE_DAYS;
  const decided = useDecidable(ctx, account, "iam.role");
  const read =
    decided &&
    material?.RoleLastUsedRead === true &&
    material.RoleClass !== undefined &&
    created !== undefined &&
    allow !== null;
  const arnH = material?.Arn_h;
  return {
    record,
    account,
    arnH,
    roleClass: material?.RoleClass,
    allow,
    trustRead: whole !== null,
    created,
    lastUsed,
    lastUseRead: material?.RoleLastUsedRead === true,
    read,
    unreadNote:
      decided && allow === null
        ? "role trust document unreadable (collector iam)"
        : "role last use unread (collector iam)",
    young,
    recentUse,
    idle: read && !young && !recentUse,
    quarantined: material !== undefined && quarantined(material.RolePolicyList),
    denyUnread: material !== undefined && denyUnread(material.RolePolicyList),
    denied: material !== undefined && denyAlls(material.RolePolicyList).length > 0,
    ...removalDate(material?.QuarantineDeleteAfter),
    profiles: arnH === undefined ? [] : [...(v.consumers.profilesOfRole.get(arnH) ?? [])].sort(),
    profilesUnread: material?.InstanceProfileList?.every((p) => p.Arn_h !== undefined) !== true,
  };
}

type ConsumerGap =
  | "none"
  | "ec2_unread"
  | "eks_unread"
  | "k8s_not_resident"
  | "service_consumers_unread"
  | "account_consumers_unread";

// A consumer class counts against a role only where its trust admits it.
function consumerScope(ctx: RuleCtx, v: Views, r: RoleView): ConsumerGap {
  const allow = r.allow ?? [];
  const services = new Set(allow.flatMap((st) => st.services));
  const issuers = allow.flatMap((st) =>
    st.federated.filter((f) => f.kind === "oidc" && f.host_kind === "eks" && f.host_h !== undefined),
  );
  const ec2Class = services.has(EC2_SERVICE) || r.profiles.length > 0;
  const eksClass = ec2Class || services.has(EKS_SERVICE) || services.has(POD_IDENTITY_SERVICE) || issuers.length > 0;
  if (r.profilesUnread || (ec2Class && !readEverywhere(ctx, r.account, EC2_KINDS))) return "ec2_unread";
  if (eksClass && !readEverywhere(ctx, r.account, EKS_KINDS)) return "eks_unread";
  if (issuers.some((f) => !issuerResident(ctx, v, f.host_h as KeyedHash))) return "k8s_not_resident";
  const webIdentity = allow.some((st) => st.federated.some((f) => f.kind === "web_identity"));
  if (webIdentity || [...services].some((s) => !READ_SERVICES.has(s))) return "service_consumers_unread";
  // Who in a trusted account would assume the role, or whether it is that account's way in, is read by nothing.
  if (allow.some((st) => st.any || st.aws.some((p) => p.kind !== "id"))) return "account_consumers_unread";
  return "none";
}

// Judged by trust, never by name: whether the organization's own management account is a way in to this member account,
// and whether it is the only one.
function managementAccess(org: OrgSet, account: AccountId, allow: readonly Allow[]): "none" | "shared" | "only" {
  const management = org.managementOf(account);
  if (management === undefined || management === account) return "none";
  const fromManagement = (p: Allow["aws"][number]): boolean => p.kind !== "id" && p.account === management;
  if (!allow.some((st) => st.aws.some(fromManagement))) return "none";
  const only = allow.every(
    (st) =>
      !st.any &&
      st.services.length === 0 &&
      st.federated.length === 0 &&
      st.aws.length > 0 &&
      st.aws.every(fromManagement),
  );
  return only ? "only" : "shared";
}

interface External {
  external: boolean;
  memberTrust: boolean;
  // Every statement that lets an outsider in carries a restricting sts:ExternalId.
  externalId: boolean;
  known: boolean;
}

// A restricting aws:PrincipalOrgID naming this organisation alone admits nobody outside it, whatever the principals
// say.
function orgPinned(st: Allow, id: string | undefined): boolean {
  return id !== undefined && st.orgIds.some((values) => values.length > 0 && values.every((x) => x === id));
}

// Out-of-organisation AWS principals and Principal "*".
function externalOf(org: OrgSet, account: AccountId, allow: readonly Allow[]): External {
  const orgId = org.idOf(account);
  let external = false;
  let externalId = true;
  let known = false;
  let memberTrust = false;
  for (const st of allow) {
    if (orgPinned(st, orgId) || (orgId === undefined && org.roleOf(account) !== "none" && st.orgIds.length > 0))
      continue;
    let outsider = st.any;
    for (const p of st.aws) {
      if (p.kind === "id" || p.account === null) continue;
      const membership = org.classify(p.account, account);
      memberTrust ||= membership === "org" && p.account !== account;
      if (membership !== "external" && membership !== "known_external") continue;
      outsider = true;
      known ||= membership === "known_external";
    }
    if (!outsider) continue;
    external = true;
    if (!st.externalId) externalId = false;
  }
  return { external, externalId: external && externalId, known, memberTrust };
}

function structuralNonuse(complete: boolean, resourcePolicyRef: boolean): StructuralNonuse {
  return {
    instance_profile: false,
    nodegroup_role: false,
    workload_env_ref: false,
    identity_ref: false,
    resource_policy_ref: resourcePolicyRef,
    off_estate_consumers: "unknown",
    scope_complete: complete,
  };
}

// A quarantine's held severity and until when: R-16 leaves an inline deny on every action and resource, and a
// `delete-after` removal date.
const QUARANTINE_CEILING: Sev = "medium";

// How far ahead a removal date may sit and still hold the cap.
const QUARANTINE_WATCH_DAYS = 14;
const QUARANTINE_HOLD_SLACK_DAYS = 7;
const QUARANTINE_HOLD_MAX_MS = (QUARANTINE_WATCH_DAYS + QUARANTINE_HOLD_SLACK_DAYS) * DAY_MS;

const minSev = (a: Sev, b: Sev): Sev => (SEV_ORDER[a] <= SEV_ORDER[b] ? a : b);

interface Quarantine {
  quarantined: boolean;
  denyUnread: boolean;
  deleteAfter: number | undefined;
  deleteAfterDay: string | undefined;
}

// Quarantined, with a removal date still ahead and near enough to be one: nothing removes the identity before it,
// whatever its severity. A date beside an inline policy nobody read counts too, and lowers nothing.
function inQuarantineWatch(r: Quarantine, now: number): boolean {
  const left = (r.quarantined || r.denyUnread) && r.deleteAfterDay !== undefined ? (r.deleteAfter ?? now) - now : 0;
  return left > 0 && left <= QUARANTINE_HOLD_MAX_MS;
}

// Whatever grant was read, one that was not may do more, so the tier never answers this. A deny-all in force settles it
// whatever the rest says.
const loweringBarred = (r: Quarantine, principal: Principal | null): boolean =>
  r.denyUnread || (!r.quarantined && (principal === null || policiesUnread(principal)));

function quarantineHold(r: Quarantine, now: number, g: Graded, policiesUnread = false): Graded {
  if (!r.quarantined && !inQuarantineWatch(r, now)) return g;
  const unproven = policiesUnread || !r.quarantined;
  const day = r.deleteAfterDay;
  if (r.deleteAfter === undefined || day === undefined) {
    return { ...g, facts: { ...g.facts, quarantine_hold: false, quarantine_scheduled: false } };
  }
  if (now >= r.deleteAfter) {
    return {
      ...g,
      facts: {
        ...g.facts,
        quarantine_hold: false,
        quarantine_scheduled: true,
        quarantine_overdue: true,
        quarantine_delete_after: day,
      },
    };
  }
  if (!inQuarantineWatch(r, now)) {
    return {
      ...g,
      facts: {
        ...g.facts,
        quarantine_hold: false,
        quarantine_scheduled: true,
        quarantine_overdue: false,
        quarantine_delete_after: day,
        quarantine_horizon_days: Math.floor((r.deleteAfter - now) / DAY_MS),
      },
    };
  }
  const facts: Facts = {
    ...g.facts,
    quarantine_hold: !unproven,
    quarantine_scheduled: true,
    quarantine_overdue: false,
    quarantine_delete_after: day,
  };
  if (unproven) return { ...g, facts: { ...facts, lowering_withheld: true } };
  const floor = minSev(g.floor, QUARANTINE_CEILING);
  // Stated on the finding, so the demotion is visible rather than a MEDIUM with no history.
  if (SEV_ORDER[g.floor] > SEV_ORDER[floor]) facts.severity_without_quarantine = g.floor;
  return { floor, ceiling: minSev(g.ceiling, QUARANTINE_CEILING), facts };
}

function roleFindings(rule: Rule, ctx: RuleCtx, v: Views, r: RoleView): Finding[] {
  const out: Finding[] = [];
  const orgRole = v.org.roleOf(r.account);
  const allow = r.allow ?? [];

  // 1. Use unanswered: one UNOBSERVED form, no use finding. A role used inside the window, or younger than it, needs no
  // answer.
  if (!r.read && !r.recentUse && !r.young) {
    out.push(
      emit(rule, ctx, {
        code: "role_use_unobserved",
        anchor: r.record,
        fields: ["material.RoleLastUsedRead"],
        facts: { decidable: false, collector: "iam", org_role: orgRole, removal_path: "investigate" },
        floor: CHECKS.role_use_unobserved.floor,
        ceiling: CHECKS.role_use_unobserved.ceiling,
        coverage_note: r.unreadNote,
      }),
    );
  }

  const principal = grantedPrincipal(ctx, v, r.record, r.quarantined);
  const p = privilege(v, principal);
  const barred = loweringBarred(r, principal);
  const byDesign = byDesignOf(ctx, r.arnH);
  const management = managementAccess(v.org, r.account, allow);
  const trustCounts: Facts = {
    ...(management === "none" ? {} : { trust_management: true }),
    trust_services: new Set(allow.flatMap((st) => st.services)).size,
    trust_federated: new Set(allow.flatMap((st) => st.federated.map((f) => f.h))).size,
    trust_account_roots: allow.flatMap((st) => st.aws.filter((a) => a.kind === "root" || a.kind === "account")).length,
  };
  const common: Facts = {
    ...(r.roleClass !== undefined ? { role_class: r.roleClass } : {}),
    privilege: p.tier,
    org_role: orgRole,
    quarantined: r.quarantined,
    ...(inQuarantineWatch(r, v.now) ? { quarantine_watch: true } : {}),
  };
  const note = groupsNote(p);

  // 2. Missing providers, judged apart from use: an absence claim over the provider kind in the role's account.
  const federated = new Map<KeyedHash, Federated>();
  for (const st of allow)
    for (const f of st.federated) if (f.kind === "saml" || f.kind === "oidc") federated.set(f.h, f);
  const missing: { f: Federated; kind: EvidenceKind; providerKind: string }[] = [];
  const unread: { f: Federated; kind: EvidenceKind; providerKind: string }[] = [];
  for (const f of [...federated.values()].sort((a, b) => (a.h < b.h ? -1 : 1))) {
    const saml = f.kind === "saml";
    const kind: EvidenceKind = saml ? "iam.saml_provider" : "iam.oidc_provider";
    const set = (saml ? v.providers.saml : v.providers.oidc).get(r.account);
    if (set?.has(f.h) === true) continue;
    const providerKind = saml ? "saml" : f.host_kind === "eks" ? "oidc_eks" : "oidc_other";
    (absenceDecidable(ctx, r.account, kind) ? missing : unread).push({ f, kind, providerKind });
  }
  const dangling = new Set(missing.map((x) => x.f.h));
  // Nobody can assume a role whose every principal is a missing provider: its finding is the missing provider, whose
  // copy says to delete the role.
  const allDangling =
    allow.length > 0 &&
    allow.every(
      (st) =>
        !st.any &&
        st.aws.length === 0 &&
        st.services.length === 0 &&
        st.federated.length > 0 &&
        st.federated.every((f) => dangling.has(f.h)),
    );
  for (const x of missing) {
    // An EKS issuer's provider goes with its cluster; a SAML or third-party issuer's can be recreated at will.
    const g = grade(rule, "role_trusts_missing_provider", {
      tier: p.tier,
      orgRole,
      unread: barred,
      ...(byDesign !== undefined ? { byDesign } : {}),
      floor: x.providerKind === "oidc_eks" ? "medium" : "high",
    });
    out.push(
      emit(rule, ctx, {
        code: "role_trusts_missing_provider",
        anchor: r.record,
        fields: ["material.AssumeRolePolicyDocument"],
        joins: privilegeJoins(p),
        facts: {
          ...common,
          ...trustCounts,
          provider_kind: x.providerKind,
          provider_h: x.f.h,
          missing_providers: missing.length,
          all_principals_dangling: allDangling,
          absence_based: true,
          absence_of: x.kind,
          removal_path: allDangling ? "delete" : "remove_statement",
          ...g.facts,
        },
        floor: g.floor,
        ceiling: g.ceiling,
        ...(note !== undefined ? { coverage_note: note } : {}),
      }),
    );
  }
  for (const x of unread) {
    out.push(
      emit(rule, ctx, {
        code: "role_trust_provider_unobserved",
        anchor: r.record,
        fields: ["material.AssumeRolePolicyDocument"],
        facts: {
          ...common,
          provider_kind: x.providerKind,
          provider_h: x.f.h,
          decidable: false,
          collector: "iam",
          removal_path: "investigate",
        },
        floor: CHECKS.role_trust_provider_unobserved.floor,
        ceiling: CHECKS.role_trust_provider_unobserved.ceiling,
        coverage_note: "identity provider inventory unread (collector iam)",
      }),
    );
  }

  // 5. A recorded use: a quarantine that did not hold, or a declared identity used.
  const used = r.lastUseRead && !allDangling && (r.young || r.recentUse) ? r.lastUsed : undefined;
  if (used !== undefined && r.denied) {
    // IAM's tracker lags, so a use can be dated before the scan that last called the role idle. A row that already
    // carried the quarantine said "no use in 90 days", so any use in the window is news.
    const since = reportedIdle(ctx, r).some((b) => b.facts.quarantined === true || used > Date.parse(b.last_seen));
    const standing = v.now - used <= QUARANTINE_WATCH_DAYS * DAY_MS && quarantineAlertOpen(ctx, r);
    if (since || standing) {
      const g = grade(rule, "quarantined_role_assumed", {});
      out.push(
        emit(rule, ctx, {
          code: "quarantined_role_assumed",
          anchor: r.record,
          fields: ["material.RolePolicyList", "material.RoleLastUsedRead"],
          facts: { ...common, freshness_sensitive: true, removal_path: "investigate" },
          floor: g.floor,
          ceiling: g.ceiling,
        }),
      );
    }
  }
  recordUseAlert(v, r.record.eid, used, byDesign);
  const alertFrom = byDesign === undefined ? undefined : useAlertFrom(byDesign, v.now);
  if (used !== undefined && byDesign !== undefined && alertFrom !== undefined && used >= alertFrom) {
    const g = grade(rule, "dormant_by_design_used", {});
    out.push(
      emit(rule, ctx, {
        code: "dormant_by_design_used",
        anchor: r.record,
        fields: ["material.Arn_h", "material.RoleLastUsedRead"],
        joins: privilegeJoins(p),
        facts: {
          ...common,
          identity: "role",
          ...byDesignFacts(byDesign),
          freshness_sensitive: true,
          removal_path: "investigate",
        },
        floor: g.floor,
        ceiling: g.ceiling,
      }),
    );
  }

  if (!r.read || allDangling || !r.idle) return out;

  // 4. Idle: one use finding, by class, then outside trust, then attachment, then scope.
  const created = r.created as number;
  const ageDays = daysSince(v.now, created);
  const idleDays = r.lastUsed === undefined ? undefined : daysSince(v.now, r.lastUsed);
  const useState =
    r.lastUsed !== undefined
      ? "idle"
      : ageDays <= TRACKING_WINDOW_DAYS
        ? "never_since_creation"
        : "none_in_tracking_window";
  const ext = externalOf(v.org, r.account, allow);
  const instances = r.profiles.flatMap((h) => v.consumers.profileUsers.get(h) ?? []);
  const nodegroups = r.arnH === undefined ? [] : (v.consumers.nodegroups.get(r.arnH) ?? []);
  const podIdentities = r.arnH === undefined ? [] : (v.consumers.podIdentities.get(r.arnH) ?? []);
  const serviceAccounts = r.arnH === undefined ? [] : (v.consumers.serviceAccounts.get(r.arnH) ?? []);
  const clusterRoles = r.arnH === undefined ? [] : (v.consumers.clusterRoles.get(r.arnH) ?? []);
  const found =
    instances.length + nodegroups.length + podIdentities.length + serviceAccounts.length + clusterRoles.length > 0;
  const gap = consumerScope(ctx, v, r);
  const complete = gap === "none";
  // Every Allow statement names AWS services and nothing else: no account, no federation, no `*`.
  const servicesOnly =
    allow.length > 0 &&
    allow.every((st) => !st.any && st.aws.length === 0 && st.federated.length === 0 && st.services.length > 0);
  const facts: Facts = {
    ...common,
    ...trustCounts,
    use_state: useState,
    idle_band: bandOf(idleDays),
    age_band: bandOf(ageDays),
    trust_external: ext.external,
    external_id_condition: ext.externalId,
    known_external: ext.known,
    consumer_instance_profiles: r.profiles.length,
    consumer_instances: instances.length,
    consumer_nodegroups: nodegroups.length,
    consumer_pod_identity: podIdentities.length,
    consumer_irsa_service_accounts: serviceAccounts.length,
    consumer_eks_clusters: clusterRoles.length,
    consumer_scope: complete ? "complete" : "partial",
    consumer_gap: gap,
    trust_services_only: servicesOnly,
    resource_policy_scope: "partial",
  };
  const reach = REACH.has(p.tier);
  let code: CheckCode;
  let removal: string;
  if (r.roleClass === "service_linked") {
    code = "service_linked_role_idle";
    removal = "delete_via_service";
  } else if (r.roleClass === "sso_reserved") {
    code = "sso_role_idle";
    removal = "remove_assignment";
  } else if (management === "only") {
    code = "role_management_access_idle";
    removal = "restrict_trust";
  } else if (ext.external) {
    code = "role_external_trust_idle";
    removal = "remove_statement";
  } else if (found) {
    code = "role_idle_consumer_attached";
    removal = "detach_consumer";
  } else if (complete) {
    code = "role_idle";
    removal = "delete";
  } else if (servicesOnly && gap === "service_consumers_unread") {
    code = "role_service_trust_idle";
    removal = "quarantine_then_delete";
  } else {
    code = "role_idle_consumer_unknown";
    // Something else can assume it too, but it may still be the management account's only way back in.
    removal = management === "shared" ? "restrict_trust" : "quarantine_then_delete";
  }
  const nonuse = code === "role_idle" || code === "role_idle_consumer_unknown" || code === "role_service_trust_idle";
  const outsider = code === "role_external_trust_idle" ? principal : null;
  const proven = outsider !== null && roleGrantsReadWhole(outsider);
  // A tier below admin rests on every document having been read: a lost grant leaves a role that looks scoped.
  const unproven = code === "role_external_trust_idle" && !proven;
  const g = quarantineHold(
    r,
    v.now,
    grade(rule, code, {
      tier: p.tier,
      orgRole,
      ...(nonuse && ext.memberTrust && p.tier === "scoped" ? { floor: "low" as const, ceiling: "low" as const } : {}),
      ...(byDesign !== undefined ? { byDesign } : {}),
      ...(nonuse && reach ? { ceiling: "critical" as Sev } : {}),
      unproven,
      unread: barred,
      // A vendor that must present its external id and can only read objects is not an open door.
      ...(proven && ext.externalId && p.tier === "data" && objectReadsOnly(outsider)
        ? { ceiling: "high" as const }
        : {}),
    }),
    unproven,
  );
  const consumerJoins: Join[] =
    code === "role_idle_consumer_attached"
      ? [
          ...instances.map((record) => ({ record, fields: ["material.IamInstanceProfile"] })),
          ...nodegroups.map((record) => ({ record, fields: ["material.nodeRole_h"] })),
          ...podIdentities.map((record) => ({ record, fields: ["material.roleArn_h"] })),
          ...serviceAccounts.map((record) => ({ record, fields: ["material.irsa_role_arn_h"] })),
          ...clusterRoles.map((record) => ({ record, fields: ["material.roleArn_h"] })),
        ]
      : [];
  fileFinding(
    rule,
    ctx,
    v,
    out,
    {
      code,
      anchor: r.record,
      fields: ROLE_FIELDS,
      joins: [...consumerJoins, ...privilegeJoins(p)],
      facts: { ...facts, removal_path: removal, ...(nonuse ? { claims_nonuse: true } : {}), ...g.facts },
      floor: g.floor,
      ceiling: g.ceiling,
      // Usable by an outsider as they are, or reaching admin, signing or escalation.
      external: code === "role_external_trust_idle" && (!ext.externalId || reach),
      ...(nonuse
        ? {
            structural_nonuse: structuralNonuse(
              code === "role_idle",
              r.arnH !== undefined && v.resourcePolicyPrincipals.has(r.arnH),
            ),
          }
        : {}),
      ...(note !== undefined ? { coverage_note: note } : {}),
    },
    Object.keys(g.facts).length === 0,
  );
  return out;
}

// ---- identity providers ----

function providerFindings(rule: Rule, ctx: RuleCtx, v: Views, roles: readonly RoleView[]): Finding[] {
  // Per account: STS federates a role only with a provider in the role's own account.
  const trusted = new Map<AccountId, Set<KeyedHash>>();
  const trustUnread = new Set<AccountId>();
  for (const r of roles) {
    if (!r.trustRead) trustUnread.add(r.account);
    const set = trusted.get(r.account) ?? new Set<KeyedHash>();
    for (const st of r.allow ?? []) for (const f of st.federated) set.add(f.h);
    trusted.set(r.account, set);
  }
  const out: Finding[] = [];
  const records = [...ctx.snapshot.byKind("iam.saml_provider"), ...ctx.snapshot.byKind("iam.oidc_provider")].sort(
    byEid,
  );
  for (const record of records) {
    const account = record.source.account;
    const h = providerHash(record);
    if (trusted.get(account)?.has(h) === true) continue;
    const m = ProviderMaterial.safeParse(record.material);
    const saml = record.kind === "iam.saml_provider";
    const created = timeOf(m.success ? m.data.CreateDate : undefined);
    const decidable = absenceDecidable(ctx, account, "iam.role") && !trustUnread.has(account);
    const facts: Facts = {
      provider_kind: saml ? "saml" : m.success && m.data.UrlKind === "eks" ? "oidc_eks" : "oidc_other",
      trusting_roles: 0,
      // No federation-baseline fact: the baseline counts only providers some role trusts.
      non_role_consumers: "unread",
      org_role: v.org.roleOf(account),
      removal_path: decidable ? "delete" : "investigate",
    };
    put(facts, "age_band", created === undefined ? undefined : bandOf(daysSince(v.now, created)));
    if (!saml) facts.client_ids = m.success ? m.data.ClientIDList_h.length : 0;
    if (decidable) {
      facts.absence_based = true;
      facts.absence_of = "iam.role";
    } else {
      facts.decidable = false;
      facts.collector = "iam";
    }
    const code: CheckCode = decidable ? "provider_untrusted" : "provider_trust_unobserved";
    out.push(
      emit(rule, ctx, {
        code,
        anchor: record,
        fields: ["material.Arn_h", "material.CreateDate"],
        facts,
        floor: CHECKS[code].floor,
        ceiling: CHECKS[code].ceiling,
        ...(decidable ? {} : { coverage_note: "role trust references unread (collector iam)" }),
      }),
    );
  }
  return out;
}

// ---- instance profiles ----

function profileFindings(rule: Rule, ctx: RuleCtx, v: Views, roles: readonly RoleView[]): Finding[] {
  const idleRoles = new Set(roles.filter((r) => r.idle && r.arnH !== undefined).map((r) => r.arnH as KeyedHash));
  const out: Finding[] = [];
  const unjudged = new Map<AccountId, EvidenceRecord[]>();
  for (const record of [...ctx.snapshot.byKind("iam.instance_profile")].sort(byEid)) {
    const m = ProfileMaterial.safeParse(record.material);
    if (!m.success || m.data.Roles === undefined) continue;
    const account = record.source.account;
    const created = timeOf(m.data.CreateDate);
    const base: Facts = { org_role: v.org.roleOf(account) };
    put(base, "age_band", created === undefined ? undefined : bandOf(daysSince(v.now, created)));
    const held = m.data.Roles.map((x) => x.Arn_h).filter(present);
    if (m.data.Roles.length === 0) {
      out.push(
        emit(rule, ctx, {
          code: "instance_profile_empty",
          anchor: record,
          fields: ["material.Roles", "material.CreateDate"],
          facts: { ...base, roles_held: 0, removal_path: "delete" },
          floor: CHECKS.instance_profile_empty.floor,
          ceiling: CHECKS.instance_profile_empty.ceiling,
        }),
      );
      continue;
    }
    // An idle role's own finding carries the profile; an attached profile has a consumer.
    if (held.some((h) => idleRoles.has(h))) continue;
    if (m.data.Arn_h !== undefined && (v.consumers.profileUsers.get(m.data.Arn_h)?.length ?? 0) > 0) continue;
    if (!readEverywhere(ctx, account, EC2_KINDS)) {
      push(unjudged, account, record);
      continue;
    }
    fileFinding(
      rule,
      ctx,
      v,
      out,
      {
        code: "instance_profile_unattached",
        anchor: record,
        fields: ["material.Roles", "material.CreateDate"],
        facts: {
          ...base,
          roles_held: m.data.Roles.length,
          consumer_instances: 0,
          // Launch templates and launch configurations are content-bearing and not read.
          launch_templates_read: false,
          claims_nonuse: true,
          removal_path: "investigate",
        },
        floor: CHECKS.instance_profile_unattached.floor,
        ceiling: CHECKS.instance_profile_unattached.ceiling,
        structural_nonuse: structuralNonuse(false, false),
      },
      true,
    );
  }
  for (const [account, records] of [...unjudged.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const cited = records.slice(0, MARKER_CITATIONS);
    const [anchor, ...rest] = cited;
    if (anchor === undefined) continue;
    out.push(
      emit(rule, ctx, {
        code: "instance_profile_scope_unobserved",
        anchor,
        account,
        fields: ["material.Arn_h"],
        joins: rest.map((record) => ({ record, fields: ["material.Arn_h"] })),
        facts: {
          decidable: false,
          collector: "ec2",
          profiles_unjudged: records.length,
          cited_profiles: cited.length,
          org_role: v.org.roleOf(account),
          removal_path: "investigate",
        },
        floor: CHECKS.instance_profile_scope_unobserved.floor,
        ceiling: CHECKS.instance_profile_scope_unobserved.ceiling,
        coverage_note: "instance consumers unread in an enabled region (collector ec2)",
      }),
    );
  }
  return out;
}

// ---- users and credentials ----

interface UserView {
  record: EvidenceRecord | undefined;
  row: EvidenceRecord | undefined;
  account: AccountId;
  arnH: KeyedHash | undefined;
  keys: EvidenceRecord[];
}

function latest(times: readonly (number | undefined)[]): number | undefined {
  const known = times.filter((t): t is number => t !== undefined);
  return known.length === 0 ? undefined : Math.max(...known);
}

function userFindings(rule: Rule, ctx: RuleCtx, v: Views): Finding[] {
  const users = new Map<string, UserView>();
  const byStableId = new Map<KeyedHash, UserView>();
  for (const record of [...ctx.snapshot.byKind("iam.user")].sort(byEid)) {
    const m = UserMaterial.safeParse(record.material);
    const arnH = m.success ? m.data.Arn_h : undefined;
    const u: UserView = { record, row: undefined, account: record.source.account, arnH, keys: [] };
    users.set(arnH ?? record.eid, u);
    byStableId.set(record.resource.stable_id_h, u);
  }
  for (const row of [...ctx.snapshot.byKind("iam.credential_report")].sort(byEid)) {
    const m = ReportMaterial.safeParse(row.material);
    if (!m.success || m.data.is_root === true) continue;
    const arnH = m.data.arn_h;
    const u = arnH === undefined ? undefined : users.get(arnH);
    if (u !== undefined) u.row = row;
    else users.set(arnH ?? row.eid, { record: undefined, row, account: row.source.account, arnH, keys: [] });
  }
  const orphanKeys: EvidenceRecord[] = [];
  for (const key of [...ctx.snapshot.byKind("iam.access_key")].sort(byEid)) {
    const m = KeyMaterial.safeParse(key.material);
    const owner = m.success && m.data.UserId_h !== undefined ? byStableId.get(m.data.UserId_h) : undefined;
    if (owner !== undefined) owner.keys.push(key);
    else orphanKeys.push(key);
  }

  const out: Finding[] = [];
  const unreadByAccount = new Map<AccountId, EvidenceRecord[]>();
  const markUnread = (account: AccountId, record: EvidenceRecord): void => push(unreadByAccount, account, record);

  const ordered = [...users.values()].sort((a, b) => {
    const ea = (a.record ?? a.row)?.eid ?? "";
    const eb = (b.record ?? b.row)?.eid ?? "";
    return ea < eb ? -1 : ea > eb ? 1 : 0;
  });
  for (const u of ordered) {
    const decidable = useDecidable(ctx, u.account, "iam.credential_report");
    const anchorRecord = u.record ?? u.row;
    if (anchorRecord === undefined) continue;
    const um = u.record === undefined ? undefined : UserMaterial.safeParse(u.record.material);
    const uv = u.record === undefined ? undefined : UserVolatile.safeParse(u.record.volatile);
    const rm = u.row === undefined ? undefined : ReportMaterial.safeParse(u.row.material);
    const rv = u.row === undefined ? undefined : ReportVolatile.safeParse(u.row.volatile);
    const report = rm?.success ? rm.data : undefined;
    const reportVol = rv?.success ? rv.data : undefined;
    // R-16 quarantines a user like a role: a deny-all inline policy and a delete-after tag.
    const quarantine: Quarantine = {
      quarantined: um?.success === true && quarantined(um.data.UserPolicyList),
      denyUnread: um?.success === true && denyUnread(um.data.UserPolicyList),
      ...removalDate(um?.success ? um.data.QuarantineDeleteAfter : undefined),
    };
    const principal = u.record === undefined ? null : grantedPrincipal(ctx, v, u.record, quarantine.quarantined);
    const p = privilege(v, principal);
    const unread = loweringBarred(quarantine, principal);
    const orgRole = v.org.roleOf(u.account);
    const byDesign = byDesignOf(ctx, u.arnH);
    const note = groupsNote(p);
    const groups = um?.success
      ? (um.data.GroupList_h?.filter((name) => KeyedHashSchema.safeParse(name).success).length ?? 0)
      : 0;
    const dated = quarantine.quarantined || inQuarantineWatch(quarantine, v.now);
    const quarantineJoin: Join[] =
      dated && u.record !== undefined
        ? [{ record: u.record, fields: ["material.UserPolicyList", "material.QuarantineDeleteAfter"] }]
        : [];
    const keyViews = u.keys.map((key) => {
      const km = KeyMaterial.safeParse(key.material);
      const kv = KeyVolatile.safeParse(key.volatile);
      return {
        key,
        material: km.success ? km.data : undefined,
        lastUsed: timeOf(kv.success ? kv.data.AccessKeyLastUsed?.LastUsedDate : undefined),
      };
    });
    const activeKeys = keyViews.filter((k) => k.material?.Status === "Active");
    // Set by the key loop: a key R-17 deactivated is in its watch, so #18 is reported but kept out of the weekly
    // removal prompt until the watch ends.
    let inWatch = false;
    const common: Facts = { privilege: p.tier, groups, org_role: orgRole, keys_active: activeKeys.length };
    if (quarantine.quarantined) common.quarantined = true;
    if (inQuarantineWatch(quarantine, v.now)) common.quarantine_watch = true;
    const created = timeOf(report?.user_creation_time) ?? timeOf(um?.success ? um.data.CreateDate : undefined);
    put(common, "age_band", created === undefined ? undefined : bandOf(daysSince(v.now, created)));

    const passwordUsed = latest([
      reportVol?.password_last_used_state === "used" ? timeOf(reportVol.password_last_used) : undefined,
      timeOf(uv?.success ? uv.data.PasswordLastUsed : undefined),
    ]);
    const reportKeyUses = [
      reportVol?.access_key_1_last_used_state === "used" ? timeOf(reportVol.access_key_1_last_used_date) : undefined,
      reportVol?.access_key_2_last_used_state === "used" ? timeOf(reportVol.access_key_2_last_used_date) : undefined,
    ];
    const lastUse = latest([passwordUsed, ...reportKeyUses, ...keyViews.map((k) => k.lastUsed)]);

    // #20 for a user: any recorded use after the entry's review, whatever the receipt.
    recordUseAlert(v, anchorRecord.eid, lastUse, byDesign);
    const alertFrom = byDesign === undefined ? undefined : useAlertFrom(byDesign, v.now);
    if (byDesign !== undefined && alertFrom !== undefined && lastUse !== undefined && lastUse >= alertFrom) {
      const g = grade(rule, "dormant_by_design_used", {});
      out.push(
        emit(rule, ctx, {
          code: "dormant_by_design_used",
          anchor: anchorRecord,
          fields: u.record !== undefined ? ["material.Arn_h", "material.CreateDate"] : ["material.arn_h"],
          joins: privilegeJoins(p),
          facts: {
            ...common,
            identity: "user",
            ...byDesignFacts(byDesign),
            freshness_sensitive: true,
            removal_path: "investigate",
          },
          floor: g.floor,
          ceiling: g.ceiling,
        }),
      );
    }

    // Judged on GetAccessKeyLastUsed; a key V-001 found in workload configuration has a consumer and is V-001's.
    for (const k of keyViews) {
      const material = k.material;
      if (material === undefined || material.AccessKeyId_h === undefined) continue;
      if (v.workloadKeys.has(material.AccessKeyId_h)) continue;
      const keyDecidable = useDecidable(ctx, u.account, "iam.access_key");
      if (!keyDecidable) continue;
      if (material.AccessKeyLastUsedRead !== true) {
        out.push(
          emit(rule, ctx, {
            code: "user_credential_use_unobserved",
            anchor: k.key,
            fields: ["material.Status", "material.AccessKeyLastUsedRead"],
            facts: {
              ...common,
              marker: "key",
              key_status: material.Status === "Active" ? "active" : "inactive",
              decidable: false,
              collector: "iam",
              removal_path: "investigate",
            },
            floor: CHECKS.user_credential_use_unobserved.floor,
            ceiling: CHECKS.user_credential_use_unobserved.ceiling,
            coverage_note: "access key last use unread (collector iam)",
          }),
        );
        continue;
      }
      const keyCreated = timeOf(material.CreateDate);
      if (keyCreated === undefined) continue;
      const threshold = material.Status === "Active" ? CREDENTIAL_IDLE_DAYS : INACTIVE_KEY_IDLE_DAYS;
      const since = k.lastUsed ?? keyCreated;
      if (daysSince(v.now, since) < threshold) continue;
      const keyFacts: Facts = {
        ...common,
        key_use_state: k.lastUsed === undefined ? "never" : "used",
        idle_band: bandOf(k.lastUsed === undefined ? undefined : daysSince(v.now, k.lastUsed)),
        key_age_band: bandOf(daysSince(v.now, keyCreated)),
      };
      if (material.Status === "Inactive") {
        const g = grade(rule, "user_inactive_key_idle", { ...(byDesign !== undefined ? { byDesign } : {}) });
        const watched = inKeyWatch(ctx, k.key);
        if (watched) inWatch = true;
        out.push(
          emit(rule, ctx, {
            code: "user_inactive_key_idle",
            anchor: k.key,
            fields: ["material.Status", "material.CreateDate", "material.UserId_h", "material.AccessKeyLastUsedRead"],
            facts: {
              ...keyFacts,
              key_status: "inactive",
              removal_path: "delete",
              ...(watched ? { credential_watch: true } : {}),
              ...g.facts,
            },
            floor: g.floor,
            ceiling: g.ceiling,
          }),
        );
        continue;
      }
      const nonProduction =
        uv?.success &&
        uv.data.NonProduction === true &&
        p.tier === "scoped" &&
        orgRole === "member" &&
        !quarantine.quarantined &&
        !quarantine.denyUnread &&
        !byDesign?.listed &&
        decidable;
      const g = quarantineHold(
        quarantine,
        v.now,
        grade(rule, "user_access_key_idle", {
          ...(nonProduction ? { floor: "medium" } : {}),
          tier: p.tier,
          orgRole,
          ...(byDesign !== undefined ? { byDesign } : {}),
          unread,
        }),
      );
      out.push(
        emit(rule, ctx, {
          code: "user_access_key_idle",
          anchor: k.key,
          fields: ["material.Status", "material.CreateDate", "material.UserId_h", "material.AccessKeyLastUsedRead"],
          joins: [
            ...quarantineJoin,
            ...(nonProduction && u.record ? [{ record: u.record, fields: ["volatile.NonProduction"] }] : []),
            ...privilegeJoins(p),
          ],
          facts: {
            ...keyFacts,
            key_status: "active",
            ...(nonProduction ? { lowered_by: "non_production_tag" } : {}),
            claims_nonuse: true,
            removal_path: "quarantine_then_delete",
            ...g.facts,
          },
          floor: g.floor,
          ceiling: g.ceiling,
          structural_nonuse: structuralNonuse(false, u.arnH !== undefined && v.resourcePolicyPrincipals.has(u.arnH)),
          ...(nonProduction
            ? { coverage_note: "Lower grade because the environment tag on the identity says non-production." }
            : note !== undefined
              ? { coverage_note: note }
              : {}),
        }),
      );
    }

    if (!decidable || u.row === undefined || report === undefined || reportVol === undefined) {
      markUnread(u.account, anchorRecord);
      continue;
    }
    const passwordEnabled = report.password_enabled === true;
    if (passwordEnabled) {
      const state = reportVol.password_last_used_state;
      const set =
        timeOf(report.password_last_changed) ??
        timeOf(um?.success ? um.data.LoginProfile?.CreateDate : undefined) ??
        created;
      const usedAt = timeOf(reportVol.password_last_used);
      // AWS writes no_information for a password never used, or not since IAM began tracking sign-ins in 2014, and N/A
      // (read as never) only for a user with no password (IAM User Guide, credential report format).
      const neverUsed = state === "never" || state === "no_information";
      const idleSince = state === "used" ? usedAt : neverUsed ? set : undefined;
      if (state === undefined || (state === "used" && usedAt === undefined) || (neverUsed && set === undefined)) {
        markUnread(u.account, anchorRecord);
      } else if (idleSince !== undefined && daysSince(v.now, idleSince) >= CREDENTIAL_IDLE_DAYS) {
        const noMfa = report.mfa_active !== true;
        const g = quarantineHold(
          quarantine,
          v.now,
          grade(rule, "user_password_idle", {
            tier: p.tier,
            orgRole,
            noMfa,
            ...(byDesign !== undefined ? { byDesign } : {}),
            unread,
          }),
        );
        out.push(
          emit(rule, ctx, {
            code: "user_password_idle",
            anchor: u.row,
            fields: [
              "material.password_enabled",
              "material.mfa_active",
              "material.user_creation_time",
              "material.password_last_changed",
            ],
            joins: [
              ...(u.record !== undefined ? [{ record: u.record, fields: ["material.Arn_h"] as FieldPath[] }] : []),
              ...quarantineJoin,
              ...privilegeJoins(p),
            ],
            facts: {
              ...common,
              password_enabled: true,
              mfa_active: !noMfa,
              password_use_state: state,
              idle_band: bandOf(state === "used" && usedAt !== undefined ? daysSince(v.now, usedAt) : undefined),
              removal_path: "delete",
              ...g.facts,
            },
            floor: g.floor,
            ceiling: g.ceiling,
            ...(note !== undefined ? { coverage_note: note } : {}),
          }),
        );
      }
      continue;
    }
    if (u.record === undefined || um === undefined || !um.success) continue;
    if (um.data.LoginProfile !== undefined || activeKeys.length > 0) continue;
    if (report.access_key_1_active === true || report.access_key_2_active === true) continue;
    // A signing certificate signs API requests, so #18's "no credentials" would be untrue.
    if (report.cert_1_active === true || report.cert_2_active === true) continue;
    // "No recorded use" needs answers for the password and every key, from the report and each key's own read.
    const keyStatesRead =
      reportVol.password_last_used_state !== undefined &&
      keyViews.every((k) => k.material?.AccessKeyLastUsedRead === true);
    if (!keyStatesRead) {
      markUnread(u.account, anchorRecord);
      continue;
    }
    if (created === undefined || daysSince(v.now, created) < USER_IDLE_DAYS) continue;
    if (lastUse !== undefined && daysSince(v.now, lastUse) < USER_IDLE_DAYS) continue;
    const g = quarantineHold(
      quarantine,
      v.now,
      grade(rule, "user_no_credentials_idle", {
        tier: p.tier,
        orgRole,
        ...(byDesign !== undefined ? { byDesign } : {}),
        unread,
      }),
    );
    fileFinding(
      rule,
      ctx,
      v,
      out,
      {
        code: "user_no_credentials_idle",
        anchor: u.record,
        fields: [
          "material.CreateDate",
          "material.LoginProfile",
          "material.AttachedManagedPolicies",
          "material.UserPolicyList",
          ...(dated ? (["material.QuarantineDeleteAfter"] as const) : []),
          // What the user still holds includes what its groups hold.
          ...(groups > 0 ? (["material.GroupList_h"] as const) : []),
        ],
        joins: [{ record: u.row, fields: ["material.password_enabled"] }, ...privilegeJoins(p)],
        facts: {
          ...common,
          password_enabled: false,
          certs_active: false,
          ssh_public_keys_read: false,
          service_specific_credentials_read: false,
          idle_band: bandOf(lastUse === undefined ? undefined : daysSince(v.now, lastUse)),
          removal_path: "quarantine_then_delete",
          ...(inWatch ? { credential_watch: true } : {}),
          ...g.facts,
        },
        floor: g.floor,
        ceiling: g.ceiling,
        coverage_note: joinNotes(note, CREDENTIALS_UNREAD),
      },
      Object.keys(g.facts).length === 0 && !inWatch,
    );
  }

  // Keys of owners not in the snapshot, and every user of an account whose report could not vouch, are unjudged: one
  // marker per account, never a silent pass.
  for (const key of orphanKeys) {
    const m = KeyMaterial.safeParse(key.material);
    if (m.success && m.data.AccessKeyId_h !== undefined && v.workloadKeys.has(m.data.AccessKeyId_h)) continue;
    markUnread(key.source.account, key);
  }
  for (const [account, records] of [...unreadByAccount.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const cited = records.slice(0, MARKER_CITATIONS);
    const [anchor, ...rest] = cited;
    if (anchor === undefined) continue;
    const fieldOf = (record: EvidenceRecord): FieldPath[] =>
      record.kind === "iam.user"
        ? ["material.Arn_h"]
        : record.kind === "iam.credential_report"
          ? ["material.arn_h"]
          : ["material.Status"];
    out.push(
      emit(rule, ctx, {
        code: "user_credential_use_unobserved",
        anchor,
        account,
        fields: fieldOf(anchor),
        joins: rest.map((record) => ({ record, fields: fieldOf(record) })),
        facts: {
          marker: "account",
          users_unjudged: records.length,
          cited_users: cited.length,
          decidable: false,
          collector: "iam",
          org_role: v.org.roleOf(account),
          removal_path: "investigate",
        },
        floor: CHECKS.user_credential_use_unobserved.floor,
        ceiling: CHECKS.user_credential_use_unobserved.ceiling,
        coverage_note: "credential report or key last use unread (collector iam)",
      }),
    );
  }
  return out;
}

// ---- policy versions ----

const AWS_MANAGED_ARN = /^arn:[a-z-]+:iam::aws:policy\//;

function tierRank(tier: PrivilegeTier): number {
  return PRIVILEGE_TIERS.indexOf(tier);
}

// Up to five versions are kept; one broader than the default is a grant one SetDefaultPolicyVersion away.
function policyVersionFindings(rule: Rule, ctx: RuleCtx, v: Views): Finding[] {
  const out: Finding[] = [];
  for (const record of [...ctx.snapshot.byKind("iam.policy")].sort(byEid)) {
    const m = PolicyMaterial.safeParse(record.material);
    if (!m.success || m.data.Arn_h === undefined || (m.data.Arn !== undefined && AWS_MANAGED_ARN.test(m.data.Arn)))
      continue;
    const versions = m.data.PolicyVersionList;
    let def = versions.findIndex((x) => x.IsDefaultVersion === true);
    if (def < 0 && m.data.DefaultVersionId !== undefined)
      def = versions.findIndex((x) => x.VersionId === m.data.DefaultVersionId);
    if (def < 0) continue;
    const defaultTier = policyVersionPrivilege(v.index, record, def).tier;
    if (defaultTier === "unresolved") continue;
    const broad = versions
      .map((_x, i) => ({ i, tier: i === def ? defaultTier : policyVersionPrivilege(v.index, record, i).tier }))
      .filter((x) => x.i !== def && REACH.has(x.tier) && tierRank(x.tier) < tierRank(defaultTier));
    const broadest = [...broad].sort((a, b) => tierRank(a.tier) - tierRank(b.tier))[0];
    if (broadest === undefined) continue;
    const orgRole = v.org.roleOf(record.source.account);
    const g = grade(rule, "policy_version_broader_than_default", { tier: broadest.tier, orgRole });
    out.push(
      emit(rule, ctx, {
        code: "policy_version_broader_than_default",
        anchor: record,
        fields: [
          "material.DefaultVersionId",
          `material.PolicyVersionList[${def}].Document`,
          ...broad.map((x) => `material.PolicyVersionList[${x.i}].Document`),
        ],
        facts: {
          nondefault_versions: versions.length - 1,
          broad_versions: broad.length,
          broadest_tier: broadest.tier,
          default_tier: defaultTier,
          attached: (m.data.AttachmentCount ?? 0) > 0,
          org_role: orgRole,
          removal_path: "delete",
        },
        floor: g.floor,
        ceiling: g.ceiling,
      }),
    );
  }
  return out;
}

export const V041: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Idle and dangling identity",
  titles: [...Object.values(TITLES), ...Object.values(AGGREGATE_TITLES)],
  pack: "core",
  mode: ["state"],
  // Removal is the fix; the floor rises with privilege and in the management account; unused outside trusts and
  // missing-provider trusts start HIGH.
  band: ["low", "critical"],
  sources: [...SOURCES],
  // Consumer kinds (ec2, eks, k8s, orgs) are not needs: a failed consumer read degrades to "consumer status unknown".
  needs: [
    "iam.role",
    "iam.user",
    "iam.group",
    "iam.access_key",
    "iam.credential_report",
    "iam.saml_provider",
    "iam.oidc_provider",
    "iam.instance_profile",
    "iam.policy",
  ],
  // An absence claim over roles or providers needs the report and GAAD user counts to agree.
  controls: ["C3"],
  // A role kept for removal, or an identity kept idle by design, was used.
  acts: ["quarantined_role_assumed", "dormant_by_design_used"],
  remediation: "R-16",
  remediations: ["R-17"],
  fixtures: {
    positive: [
      "fixtures/rules/V-041/pos/management-account-saml-leftovers.json",
      "fixtures/rules/V-041/pos/idle-roles-and-consumer-scopes.json",
      "fixtures/rules/V-041/pos/external-trust-idle.json",
      "fixtures/rules/V-041/pos/providers-untrusted.json",
      "fixtures/rules/V-041/pos/user-credentials-idle.json",
      "fixtures/rules/V-041/pos/dormant-by-design.json",
      "fixtures/rules/V-041/pos/quarantine-assumed.json",
      "fixtures/rules/V-041/pos/instance-profiles.json",
      "fixtures/rules/V-041/pos/estate-worst-rows.json",
      "fixtures/rules/V-041/pos/policy-versions-and-inactive-keys.json",
      "fixtures/rules/V-041/pos/per-account-aggregates.json",
      "fixtures/rules/V-041/pos/management-access-role.json",
    ],
    negative: [
      "fixtures/rules/V-041/neg/used-new-and-wired.json",
      "fixtures/rules/V-041/neg/no-organization-configured-accounts.json",
    ],
    empty: [
      "fixtures/rules/V-041/empty/iam-receipt-failed.json",
      "fixtures/rules/V-041/empty/iam-partial-provider-list.json",
      "fixtures/rules/V-041/empty/role-last-use-unread.json",
      "fixtures/rules/V-041/empty/credential-report-not-ready.json",
    ],
  },
  evaluate(ctx) {
    const v = views(ctx);
    const roles = [...ctx.snapshot.byKind("iam.role")].sort(byEid).map((record) => roleView(ctx, v, record));
    const out = [
      ...roles.flatMap((r) => roleFindings(V041, ctx, v, r)),
      ...providerFindings(V041, ctx, v, roles),
      ...profileFindings(V041, ctx, v, roles),
      ...userFindings(V041, ctx, v),
      ...policyVersionFindings(V041, ctx, v),
      // After the passes above fill the pools.
      ...aggregateFindings(V041, ctx, v),
    ];
    // Last, so a run that threw midway publishes nothing for floorClearances to read.
    USE_ALERTS.set(ctx, v.useAlerts);
    return out;
  },
  fingerprint(f) {
    const code = String(f.facts.check);
    if (!Object.hasOwn(CHECKS, code)) return fingerprintFor(RULE_ID, ruleMajor(VERSION), ["unknown"]);
    return fingerprintFor(
      RULE_ID,
      ruleMajor(VERSION),
      keysOf(code as CheckCode, f.evidence[0]?.ref ?? "", f.facts, f.account),
    );
  },
};
