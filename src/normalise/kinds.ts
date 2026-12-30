import { classifyCodingAgent } from "../collectors/aws/ai-surface.js";
import {
  CLOSURE_BASES,
  COVERAGE_STATUSES,
  FILTER_ACTIONS,
  FINDING_STATUSES,
  FINDING_TYPES,
  FIX_AVAILABLE,
  PROTOCOLS,
  RESOURCE_TYPES,
  SCAN_TYPES,
  SERVICE_STATES,
  SEVERITIES,
  YES_NO,
} from "../collectors/aws/inspector2.js";
import { deliveryErrorRecorded, lastDeliveryAttemptFailed } from "../collectors/aws/trail-status.js";
import { K8S_RESERVED_NS_RE, K8S_SYSTEM_SUBJECT_RE } from "../collectors/k8s/keys.js";
import { runningDigestIds } from "../collectors/k8s/meta.js";
import { GUARD_DUTY_FINDING_ID, GUARD_DUTY_FINDING_TYPE } from "../model/guardduty.js";
import type { EvidenceKind } from "../model/index.js";
import { ORG_ACCOUNT_STATES } from "../model/org-account.js";
import {
  IMAGE_REGISTRY_CLASSES,
  PACKAGE_REPORTERS,
  PACKAGE_SOURCES,
  PLATFORM_IDENTITY_CLASSES,
} from "../vulns/inventory.js";
import { INSPECTOR_SCAN_REASONS } from "../vulns/knowledge.js";
import { ECOSYSTEMS } from "../vulns/purl.js";
import {
  AGENT_CLASSES,
  CREDENTIAL_TYPES,
  fillsTokenSecret,
  IDENTITY_CLASSES,
  identityClass,
  impersonatesSelf,
  nodeIdentityClass,
  SELF_NAMESPACE,
} from "./eks-audit.js";
import {
  DEVICE_SERIAL,
  IAM_TS,
  INSTANCE_PROFILE_ARN,
  iamCredentialReportCoreFields,
  iamGroupName,
  iamGroupPostureFields,
  iamUserGroupFields,
  iamUserPostureFields,
  orgRootPostureFields,
  POLICY_ARN,
} from "./iam-posture-fields.js";
import { parseIp } from "./ipclass.js";
import {
  ACCT,
  ARN,
  B,
  CIDR,
  content,
  DIGEST,
  E,
  type Extractor,
  type FieldSpec,
  I,
  ID,
  type KindSpec,
  m,
  N,
  NAMED,
  POLICY,
  SHAPE,
  TOK,
  type TrustedSpec,
  TS,
  tags,
  u,
  v,
} from "./kind-fields.js";
import { oidcIssuerKind } from "./oidc.js";

// Allowlisted attributes per evidence kind.

export type { Extractor, FieldSpec, KindSpec, TrustedSpec } from "./kind-fields.js";

const K8S_RESERVED_NS: TrustedSpec = { t: "reserved", re: K8S_RESERVED_NS_RE };
const K8S_SYSTEM_SUBJECT: TrustedSpec = { t: "reserved", re: K8S_SYSTEM_SUBJECT_RE };

function publicIpv6(raw: Record<string, unknown>): true | undefined {
  if (!Array.isArray(raw.NetworkInterfaces)) return undefined;
  for (const eni of raw.NetworkInterfaces) {
    if (!Array.isArray(eni?.Ipv6Addresses)) continue;
    for (const entry of eni.Ipv6Addresses) {
      const ip = typeof entry?.Ipv6Address === "string" ? parseIp(entry.Ipv6Address) : null;
      // Global unicast (2000::/3). Keep the address itself out of the record.
      if (ip?.v === 6 && ip.n >> 125n === 1n) return true;
    }
  }
  return undefined;
}

// arn:<partition>:cloudtrail:<region>:<account>:trail/<name>
function trailArnAccount(arn: unknown): string | undefined {
  if (typeof arn !== "string") return undefined;
  const parts = arn.split(":");
  return parts.length >= 6 && parts[2] === "cloudtrail" ? parts[4] : undefined;
}

function trailStatusOf(
  raw: Record<string, unknown>,
  read: (s: Record<string, unknown>) => boolean,
): boolean | undefined {
  const status = raw.Status;
  return typeof status === "object" && status !== null && !Array.isArray(status)
    ? read(status as Record<string, unknown>)
    : undefined;
}

const get =
  (key: string): Extractor =>
  (raw) =>
    raw[key];
const path =
  (...keys: string[]): Extractor =>
  (raw) => {
    let cur: unknown = raw;
    for (const k of keys) {
      if (typeof cur !== "object" || cur === null) return undefined;
      cur = (cur as Record<string, unknown>)[k];
    }
    return cur;
  };

// A resource's own policy and whether it was read (the five kinds of collectors/aws/resource-policies.ts).
const resourcePolicy = (): FieldSpec[] => [m("Policy", POLICY), m("PolicyRead", E("present", "absent"))];

// A word on the material V-041 adds below, because it lands on records that already exist. Path itself is an untrusted
// handle (I5): the class is a trusted enum derived from the two prefixes alone, never from the name (the UrlKind
// precedent).
function roleClass(raw: Record<string, unknown>): string | undefined {
  const p = raw.Path;
  if (typeof p !== "string") return undefined;
  if (p.startsWith("/aws-service-role/")) return "service_linked";
  if (p.startsWith("/aws-reserved/sso.amazonaws.com/")) return "sso_reserved";
  return "customer";
}

// Whether an identity's name or IAM path identifies a coding agent (V-034).
const agentClass =
  (nameKey: "RoleName" | "UserName"): Extractor =>
  (raw) => {
    const n = raw[nameKey];
    return [n, raw.Path].some((part) => typeof part === "string" && classifyCodingAgent(part))
      ? "coding_agent"
      : undefined;
  };

// R-16's quarantine schedule, from the one tag key the runbook reserves for it.
export const DELETE_AFTER_TAG = "delete-after";

// A tag is free text, and the timestamp normaliser rolls an impossible day forward (`2026-02-30` becomes 2 March)
// rather than refusing it: a removal date nobody wrote would then set the hold and the day it ends. Hour 24 rolls the
// same way, and a time with no zone means whatever zone the reader runs in.
const TAG_DAY =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](?:\.[0-9]+)?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9]))?$/;
function realCalendarDay(value: unknown): unknown {
  if (typeof value !== "string") return undefined;
  const m = TAG_DAY.exec(value);
  if (m === null) return undefined;
  const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const t = new Date(Date.UTC(y, mo - 1, d));
  if (t.getUTCFullYear() !== y || t.getUTCMonth() !== mo - 1 || t.getUTCDate() !== d) return undefined;
  // An offset can carry the instant out of the four-digit years, and the text of such a year is not a stored date.
  const at = new Date(value);
  return !Number.isNaN(at.getTime()) && /^[0-9]{4}-/.test(at.toISOString()) ? value : undefined;
}

// An address as the one-host range an allowlist would write it ("a.b.c.d/32"), so V-021 can join a security group's or
// a load balancer's source range to the estate's own egress addresses by keyed hash, the address never read.
function hostRange(ip: unknown): string | undefined {
  return typeof ip === "string" && /^[0-9]{1,3}(\.[0-9]{1,3}){3}$/.test(ip) ? `${ip}/32` : undefined;
}
const eipHostRange = (raw: Record<string, unknown>): unknown => hostRange(raw.PublicIp);
function natHostRanges(raw: Record<string, unknown>): unknown {
  const list = Array.isArray(raw.NatGatewayAddresses) ? raw.NatGatewayAddresses : [];
  return list.flatMap((a) => {
    const r = typeof a === "object" && a !== null ? hostRange((a as Record<string, unknown>).PublicIp) : undefined;
    return r === undefined ? [] : [r];
  });
}

function quarantineDeleteAfter(raw: Record<string, unknown>): unknown {
  // Read here rather than through evidence.ts's tagEntries: kinds.ts is what evidence.ts imports, and a cycle back
  // would put this function in its dead zone for anything that ever calls it at module scope.
  const tags = raw.Tags;
  const pairs = Array.isArray(tags) ? tags : [];
  for (const t of pairs) {
    if (typeof t !== "object" || t === null) continue;
    const entry = t as Record<string, unknown>;
    const key = entry.Key ?? entry.key;
    if (key === DELETE_AFTER_TAG) return realCalendarDay(entry.Value ?? entry.value);
  }
  if (!Array.isArray(tags) && typeof tags === "object" && tags !== null) {
    return realCalendarDay((tags as Record<string, unknown>)[DELETE_AFTER_TAG]);
  }
  return undefined;
}

// Owner attribution (V-035): whether a principal carries a tag a person set to say who it belongs to or what uses it.
// Only the boolean leaves: the tag text stays an untrusted handle, and the key names are a closed word list compared
// whole.
const OWNER_TAG_KEYS: ReadonlySet<string> = new Set([
  "owner",
  "team",
  "service",
  "application",
  "app",
  "consumer",
  "project",
  "managedby",
  "managed-by",
  "contact",
]);
// Expose only the classification. Conflicting declarations cannot lower a grade.
function nonProduction(raw: Record<string, unknown>): true | undefined {
  if (!Array.isArray(raw.Tags)) return;
  const environment = raw.Tags.filter((tag) => typeof tag?.Key === "string" && tag.Key.toLowerCase() === "environment");
  if (
    environment.length === 1 &&
    typeof environment[0].Value === "string" &&
    /^non-?prod(?:uction)?$/i.test(environment[0].Value)
  )
    return true;
  return undefined;
}

function ownerTagged(raw: Record<string, unknown>): boolean {
  const tags = raw.Tags;
  const pairs: Array<[unknown, unknown]> = Array.isArray(tags)
    ? tags.flatMap(
        (t): Array<[unknown, unknown]> =>
          typeof t === "object" && t !== null
            ? [
                [
                  (t as Record<string, unknown>).Key ?? (t as Record<string, unknown>).key,
                  (t as Record<string, unknown>).Value ?? (t as Record<string, unknown>).value,
                ],
              ]
            : [],
      )
    : typeof tags === "object" && tags !== null
      ? Object.entries(tags as Record<string, unknown>)
      : [];
  return pairs.some(
    ([k, v]) =>
      typeof k === "string" && OWNER_TAG_KEYS.has(k.toLowerCase()) && typeof v === "string" && v.trim() !== "",
  );
}

// GetAccessKeyLastUsed answers a key nobody has used with ServiceName and Region "N/A" and no LastUsedDate.
function keyUseState(raw: Record<string, unknown>): string | undefined {
  const used = raw.AccessKeyLastUsed;
  if (typeof used !== "object" || used === null) return undefined;
  const date = (used as Record<string, unknown>).LastUsedDate;
  return date === undefined || date === null ? "never" : "used";
}

// The credential report spells its absences in the date columns (IAM User Guide, credential report format). In a key's
// last-used column N/A means no such key, or one never used (or not since IAM began tracking keys in 2015).
const PASSWORD_USE_STATES = ["used", "never", "no_information", "not_supported"] as const;
const KEY_USE_STATES = ["used", "never"] as const;
const REPORT_ABSENCES: ReadonlyMap<string, string> = new Map([
  ["N/A", "never"],
  ["no_information", "no_information"],
  ["not_supported", "not_supported"],
]);

function reportUseState(value: unknown, states: readonly string[]): string | undefined {
  if (typeof value !== "string") return undefined;
  const dated = /^\d{4}-\d{2}-\d{2}T/.test(value) && !Number.isNaN(Date.parse(value));
  const state = REPORT_ABSENCES.get(value) ?? (dated ? "used" : undefined);
  return state !== undefined && states.includes(state) ? state : undefined;
}

const attached = (): FieldSpec[] => [
  m("AttachedManagedPolicies[].PolicyArn", POLICY_ARN),
  u("AttachedManagedPolicies[].PolicyName"),
];

const pab = (prefix = "PublicAccessBlockConfiguration"): FieldSpec[] => [
  m(`${prefix}.BlockPublicAcls`, B),
  m(`${prefix}.IgnorePublicAcls`, B),
  m(`${prefix}.BlockPublicPolicy`, B),
  m(`${prefix}.RestrictPublicBuckets`, B),
];

// Collector-merged bucket shape: { Name, CreationDate, PublicAccessBlockConfiguration, Versioning, ObjectLock,
// Ownership, PolicyStatus, Policy, Logging, Lifecycle, Location, Reads, Acl, Encryption, Tags }.
const bucket = (): FieldSpec[] => [
  // arn:<partition>:s3:::<name>, so an event's resources[].arn_h joins the bucket record (V-002 tamper events).
  m("Arn", ARN),
  m("CreationDate", TS),
  ...pab(),
  m("Versioning.Status", E("Enabled", "Suspended")),
  m("Versioning.MFADelete", E("Enabled", "Disabled")),
  m("ObjectLock.ObjectLockEnabled", E("Enabled")),
  m("ObjectLock.Rule.DefaultRetention.Mode", E("GOVERNANCE", "COMPLIANCE")),
  m("ObjectLock.Rule.DefaultRetention.Days", I),
  m("ObjectLock.Rule.DefaultRetention.Years", I),
  m("Ownership", E("BucketOwnerEnforced", "BucketOwnerPreferred", "ObjectWriter")),
  m("PolicyStatus.IsPublic", B),
  m("Policy", POLICY),
  m("Logging.Enabled", B),
  m("Logging.TargetBucket", ID),
  m("Lifecycle.Rules[].Status", E("Enabled", "Disabled")),
  m("Lifecycle.Rules[].Expiration.Days", I),
  m("Lifecycle.Rules[].NoncurrentVersionExpiration.NoncurrentDays", I),
  m("Lifecycle.Rules[].AbortIncompleteMultipartUpload.DaysAfterInitiation", I),
  u("Lifecycle.Rules[].ID"),
  m("Location", TOK),
  // Which detail reads the API answered (run/pages/s3.ts): a rule tells a field the join never had from an absence it
  // spelled out (PAB_NONE, ObjectWriter, no policy document).
  m("Reads.location", B),
  m("Reads.public_access_block", B),
  m("Reads.policy_status", B),
  m("Reads.policy", B),
  m("Reads.ownership_controls", B),
  m("Reads.acl", B),
  m("Reads.versioning", B),
  m("Reads.logging", B),
  m("Reads.lifecycle", B),
  m("Acl.Grants[].Grantee.Type", E("CanonicalUser", "Group", "AmazonCustomerByEmail")),
  m("Acl.Grants[].Grantee.URI", TOK),
  m("Acl.Grants[].Grantee.ID", ID),
  m("Acl.Grants[].Permission", E("FULL_CONTROL", "WRITE", "WRITE_ACP", "READ", "READ_ACP")),
  m("Encryption.Rules[].ApplyServerSideEncryptionByDefault.SSEAlgorithm", E("AES256", "aws:kms", "aws:kms:dsse")),
  m("Encryption.Rules[].ApplyServerSideEncryptionByDefault.KMSMasterKeyID", ARN),
  m("Encryption.Rules[].BucketKeyEnabled", B),
  tags(),
];

// Pod template fields shared by k8s.pod and k8s.workload; `p` is the path of the pod spec.
const podSpec = (p: string): FieldSpec[] => [
  m(`${p}.serviceAccountName`, K8S_RESERVED_NS),
  m(`${p}.automountServiceAccountToken`, B),
  m(`${p}.hostNetwork`, B),
  m(`${p}.hostPID`, B),
  m(`${p}.hostIPC`, B),
  m(`${p}.nodeName`, ID),
  m(`${p}.securityContext.runAsUser`, I),
  m(`${p}.securityContext.runAsNonRoot`, B),
  m(`${p}.containers[].image`, NAMED),
  m(`${p}.containers[].name`, NAMED),
  m(`${p}.containers[].securityContext.privileged`, B),
  m(`${p}.containers[].securityContext.allowPrivilegeEscalation`, B),
  m(`${p}.containers[].securityContext.runAsUser`, I),
  m(`${p}.containers[].securityContext.runAsNonRoot`, B),
  m(`${p}.containers[].securityContext.readOnlyRootFilesystem`, B),
  m(`${p}.containers[].securityContext.capabilities.add[]`, TOK),
  m(`${p}.containers[].env[].name`, NAMED),
  m(`${p}.containers[].env[].name`, SHAPE),
  content(`${p}.containers[].env[].value`),
  m(`${p}.containers[].env[].valueFrom.secretKeyRef.name`, NAMED),
  m(`${p}.containers[].env[].valueFrom.configMapKeyRef.name`, NAMED),
  m(`${p}.containers[].envFrom[].secretRef.name`, NAMED),
  m(`${p}.containers[].envFrom[].configMapRef.name`, NAMED),
  m(`${p}.containers[].ports[].containerPort`, I),
  m(`${p}.containers[].ports[].hostPort`, I),
  m(`${p}.initContainers[].image`, NAMED),
  m(`${p}.initContainers[].securityContext.privileged`, B),
  content(`${p}.initContainers[].env[].value`),
  m(`${p}.initContainers[].env[].name`, NAMED),
  m(`${p}.initContainers[].env[].name`, SHAPE),
  m(`${p}.volumes[].hostPath.type`, TOK),
  u(`${p}.volumes[].hostPath.path`),
  m(`${p}.volumes[].secret.secretName`, NAMED),
  m(`${p}.volumes[].projected.sources[].serviceAccountToken.expirationSeconds`, I),
  m(`${p}.volumes[].projected.sources[].serviceAccountToken.audience`, NAMED),
];

const k8sMeta = (): FieldSpec[] => [
  m("metadata.name", NAMED),
  m("metadata.namespace", K8S_RESERVED_NS),
  m("metadata.creationTimestamp", TS),
  m("metadata.ownerReferences[].kind", TOK),
  m("metadata.ownerReferences[].name", NAMED),
  { path: "metadata.labels", cls: "tags" },
  { path: "metadata.annotations", cls: "tags" },
  v("metadata.uid", ID),
  v("metadata.resourceVersion", ID),
];

const k8sName = (raw: Record<string, unknown>): string | undefined => {
  const ns = path("metadata", "namespace")(raw);
  const name = path("metadata", "name")(raw);
  if (typeof name !== "string") return undefined;
  return typeof ns === "string" ? `${ns}/${name}` : name;
};
const k8sKindName = (raw: Record<string, unknown>): string | undefined => {
  const name = k8sName(raw);
  const kind = raw.kind;
  return name === undefined ? undefined : `${typeof kind === "string" ? kind : "?"}/${name}`;
};

const rbacRuleFields: FieldSpec[] = [
  m("rules[].verbs[]", TOK),
  m("rules[].apiGroups[]", { t: "reserved", re: /^(\*|[a-z0-9.-]*)$/ }),
  m("rules[].resources[]", TOK),
  u("rules[].resourceNames[]"),
  m("rules[].nonResourceURLs[]", TOK),
];

// One classified audit request tuple (who, verb, what, where, answer), shared by the request kinds; the class is the
// kind.
const AUDIT_REQUEST_KEY = ["username", "verb", "apiGroup", "resource", "subresource", "namespace", "decision", "code"];
// Who the request was, past its name: a request under a component's name with another credential or agent is its own
// record, never dropped as a repeat of the component's (run/collect.ts keeps one record per id).
const AUDIT_CALLER_KEY = ["iam_arn", "agent_class", "credential_type", "bound", "pod_bound", "impersonated"];
const auditRequestFields = (): FieldSpec[] => [
  m("username", NAMED),
  m("verb", TOK),
  m("apiGroup", TOK),
  m("resource", TOK),
  m("subresource", TOK),
  m("namespace", K8S_RESERVED_NS),
  m("decision", E("allow", "forbid")),
  m("code", I),
  m("has_credential", B),
  m("bound", B),
  m("impersonated", B),
  m("aws_auth", B),
  m("agent_class", E(...AGENT_CLASSES)),
  m("credential_type", E(...CREDENTIAL_TYPES)),
  m("iam_mapped", B),
  m("pod_bound", B),
  m("iam_arn", ARN),
  m("identity", E(...IDENTITY_CLASSES), (raw) => identityClass(raw)),
  // The object lives in the install's own namespace: decided on the raw name, so the rule never needs it.
  m("self_namespace", B, (raw) => raw.namespace === SELF_NAMESPACE),
  v("count", I),
  v("first", TS),
  v("last", TS),
  v("sources", I),
  v("workload_name", NAMED),
  u("clusterName"),
];
const auditRequestKey = (raw: Record<string, unknown>, keys: readonly string[]): string =>
  keys.map((k) => String(raw[k] ?? "")).join("|");
function auditRequestSpec(type: string): KindSpec {
  const rbacObject = (raw: Record<string, unknown>) =>
    raw.apiGroup === "rbac.authorization.k8s.io" && typeof raw.workload_name === "string"
      ? raw.workload_name
      : undefined;
  const keys = [...AUDIT_REQUEST_KEY, ...AUDIT_CALLER_KEY];
  return {
    type,
    stableId: (raw) => auditRequestKey(raw, rbacObject(raw) === undefined ? keys : [...keys, "workload_name"]),
    fields: [...auditRequestFields(), m("name", NAMED, rbacObject)],
  };
}

// A self-admission row: the request tuple plus the object's name, the impersonation target and the username a
// TokenRequest's token authenticates as, each keyed (V-029 matches the last two against `admission.managers` keyed the
// same way).
const SELF_ADMISSION_SPEC: KindSpec = {
  type: "K8s::AuditSelfAdmission",
  stableId: (raw) => auditRequestKey(raw, [...AUDIT_REQUEST_KEY, "name", "impersonated_user", ...AUDIT_CALLER_KEY]),
  fields: [
    ...auditRequestFields(),
    m("name", NAMED),
    m("impersonated_user", NAMED),
    m("token_subject", NAMED),
    m("impersonates_wardensec", B, (raw) => impersonatesSelf(raw.impersonated_user)),
    m("fills_token_secret", B, (raw) => (fillsTokenSecret(raw) ? true : undefined)),
  ],
};

// A node claim and where it came from: the claimed name keyed, the source address keyed like every other address the
// boundary holds (an instance's PrivateIpAddress is keyed the same way), the IAM role behind it keyed.
const NODE_IDENTITY_SPEC: KindSpec = {
  type: "K8s::AuditNodeIdentity",
  stableId: (raw) => auditRequestKey(raw, ["username", "source", "iam_arn", "iam_mapped", "impersonated"]),
  fields: [
    m("username", NAMED),
    m("source", ID),
    m("iam_arn", ARN),
    m("iam_mapped", B),
    m("impersonated", B),
    m("name_is_source", B),
    // The instance a resource-name host is, keyed as the instance record's stable id.
    m("instance", ID),
    m("identity", E("node", "other"), (raw) => nodeIdentityClass(raw)),
    v("count", I),
    v("first", TS),
    v("last", TS),
    u("clusterName"),
  ],
};

export const KIND_SPECS: Readonly<Record<EvidenceKind, KindSpec>> = {
  // GetAccountAuthorizationDetails UserDetailList item (+ collector-merged MFADevices).
  "iam.user": {
    type: "AWS::IAM::User",
    stableId: get("UserId"),
    arn: get("Arn"),
    tags: get("Tags"),
    fields: [
      m("IamJoinAmbiguous", B),
      m("Arn", ARN),
      m("CreateDate", IAM_TS),
      m("PermissionsBoundary.PermissionsBoundaryArn", POLICY_ARN),
      ...iamUserPostureFields(),
      ...attached(),
      u("UserName"),
      u("Path"),
      ...iamUserGroupFields(),
      m("UserPolicyList[].PolicyDocument", POLICY),
      u("UserPolicyList[].PolicyName"),
      m("MFADevices[].SerialNumber", DEVICE_SERIAL),
      m("MFADevices[].EnableDate", TS),
      m("LoginProfile.CreateDate", TS),
      m("LoginProfile.PasswordResetRequired", B),
      m("AgentClass", E("coding_agent"), agentClass("UserName")),
      // A user is quarantined the way a role is (R-16): a deny-all inline policy, and this tag for the day it goes.
      m("QuarantineDeleteAfter", TS, quarantineDeleteAfter),
      v("PasswordLastUsed", TS),
      // Volatile: a tag edit is not a change to what the user can do, so it moves no content hash and files no diff.
      v("OwnerTagged", B, ownerTagged),
      v("NonProduction", B, nonProduction),
      tags(),
    ],
  },
  "iam.role": {
    type: "AWS::IAM::Role",
    stableId: get("RoleId"),
    arn: get("Arn"),
    tags: get("Tags"),
    fields: [
      m("Arn", ARN),
      m("CreateDate", TS),
      m("MaxSessionDuration", I),
      m("AssumeRolePolicyDocument", POLICY),
      m("PermissionsBoundary.PermissionsBoundaryArn", POLICY_ARN),
      ...attached(),
      m("RolePolicyList[].PolicyDocument", POLICY),
      u("RolePolicyList[].PolicyName"),
      m("InstanceProfileList[].Arn", INSTANCE_PROFILE_ARN),
      u("RoleName"),
      u("Path"),
      u("Description"),
      // Whether this record answers the last-use question at all. GAAD returns `RoleLastUsed: {}` for a role with no
      // use in IAM's tracking window, so an absent key is a reader that never had the answer; without the marker "never
      // used" and "not read" leave the same empty volatile (V-041).
      m("RoleLastUsedRead", B, (raw) => Object.hasOwn(raw, "RoleLastUsed")),
      m("RoleClass", E("service_linked", "sso_reserved", "customer"), roleClass),
      m("AgentClass", E("coding_agent"), agentClass("RoleName")),
      m("QuarantineDeleteAfter", TS, quarantineDeleteAfter),
      v("RoleLastUsed.LastUsedDate", TS),
      v("RoleLastUsed.Region", TOK),
      v("RoleIdentityPoliciesEmpty", B, (raw) =>
        Array.isArray(raw.AttachedManagedPolicies) && Array.isArray(raw.RolePolicyList)
          ? raw.AttachedManagedPolicies.length === 0 && raw.RolePolicyList.length === 0
          : undefined,
      ),
      v("RoleLastUseEmpty", B, (raw) =>
        raw.RoleLastUsed !== null &&
        typeof raw.RoleLastUsed === "object" &&
        !Array.isArray(raw.RoleLastUsed) &&
        Object.keys(raw.RoleLastUsed).length === 0
          ? true
          : undefined,
      ),
      tags(),
    ],
  },
  // GetAccountAuthorizationDetails GroupDetailList item.
  "iam.group": {
    type: "AWS::IAM::Group",
    stableId: get("GroupId"),
    arn: get("Arn"),
    fields: [
      m("Arn", ARN),
      m("CreateDate", TS),
      m("GroupName", NAMED, (raw) => (iamGroupName(raw.GroupName) ? raw.GroupName : undefined)),
      ...iamGroupPostureFields(),
      ...attached(),
      m("GroupPolicyList[].PolicyDocument", POLICY),
      u("GroupPolicyList[].PolicyName"),
      u("Path"),
    ],
  },
  "iam.policy": {
    type: "AWS::IAM::Policy",
    stableId: get("PolicyId"),
    arn: get("Arn"),
    tags: get("Tags"),
    fields: [
      m("IamJoinAmbiguous", B),
      m("Arn", ARN),
      m("DefaultVersionId", TOK),
      m("AttachmentCount", I),
      m("PermissionsBoundaryUsageCount", I),
      m("IsAttachable", B),
      m("CreateDate", TS),
      m("UpdateDate", TS),
      m("PolicyVersionList[].VersionId", TOK),
      m("PolicyVersionList[].IsDefaultVersion", B),
      m("PolicyVersionList[].CreateDate", TS),
      m("PolicyVersionList[].Document", POLICY),
      u("PolicyName"),
      u("Path"),
      u("Description"),
      tags(),
    ],
  },
  // ListAccessKeys item merged with GetAccessKeyLastUsed.AccessKeyLastUsed and the owning UserId.
  "iam.access_key": {
    type: "AWS::IAM::AccessKey",
    stableId: get("AccessKeyId"),
    fields: [
      m("IamJoinAmbiguous", B),
      m("AccessKeyId", { t: "id", re: /^(AKIA|ASIA)[0-9A-Z]{16}$/ }),
      m("Status", E("Active", "Inactive", "Expired")),
      m("CreateDate", IAM_TS),
      m("UserId", ID),
      u("UserName"),
      // The join merges AccessKeyLastUsed only from a page GetAccessKeyLastUsed answered, so its absence is a read that
      // failed or never ran, not a key nobody used: that answer is present with no LastUsedDate (State never).
      m("AccessKeyLastUsedRead", B, (raw) => raw.AccessKeyLastUsed !== undefined),
      v("AccessKeyLastUsed.LastUsedDate", TS),
      v("AccessKeyLastUsed.ServiceName", TOK),
      v("AccessKeyLastUsed.Region", TOK),
      v("AccessKeyLastUsed.State", E(...KEY_USE_STATES), keyUseState),
    ],
  },
  // One credential-report row, keys as in the CSV header.
  "iam.credential_report": {
    type: "AWS::IAM::CredentialReportRow",
    stableId: get("arn"),
    arn: get("arn"),
    fields: [
      ...iamCredentialReportCoreFields(ARN, TS),
      v("access_key_2_last_used_date", TS),
      v("access_key_2_last_used_region", TOK),
      v("access_key_2_last_used_service", TOK),
      // The date columns spell their absences, which the timestamp specs above drop; the state keeps them (V-041).
      v("password_last_used_state", E(...PASSWORD_USE_STATES), (raw) =>
        reportUseState(raw.password_last_used, PASSWORD_USE_STATES),
      ),
      v("access_key_1_last_used_state", E(...KEY_USE_STATES), (raw) =>
        reportUseState(raw.access_key_1_last_used_date, KEY_USE_STATES),
      ),
      v("access_key_2_last_used_state", E(...KEY_USE_STATES), (raw) =>
        reportUseState(raw.access_key_2_last_used_date, KEY_USE_STATES),
      ),
    ],
  },
  "iam.oidc_provider": {
    type: "AWS::IAM::OIDCProvider",
    stableId: get("Arn"),
    arn: get("Arn"),
    tags: get("Tags"),
    fields: [
      // The ARN the collector asked about (GetOpenIDConnectProvider does not echo it): Arn_h equals
      // resource.stable_id_h and a trust's Federated h, and unlike the resource hash a rule can cite it.
      m("Arn", ARN),
      m("Url", ID),
      // Which issuer family the Url names, so V-009 asks "is the cluster still here" only of a provider EKS created; a
      // GitHub Actions or Google issuer has no cluster to match and is judged by its role trusts.
      m("UrlKind", E("eks", "other"), (raw) => (typeof raw.Url === "string" ? oidcIssuerKind(raw.Url) : undefined)),
      m("ClientIDList[]", ID),
      m("ThumbprintList[]", ID),
      m("CreateDate", TS),
      tags(),
    ],
  },
  "iam.saml_provider": {
    type: "AWS::IAM::SAMLProvider",
    stableId: get("Arn"),
    arn: get("Arn"),
    tags: get("Tags"),
    fields: [
      m("Arn", ARN),
      m("CreateDate", TS),
      m("ValidUntil", TS),
      // The collector reduces the metadata document to its sha256 and size at the boundary, so the digest is what lands
      // (the document never reaches the normaliser): a provider re-pointed at other metadata is CHANGED.
      m("SAMLMetadataDocumentSha256", { t: "id", re: /^[0-9a-f]{64}$/ }),
      m("SAMLMetadataDocumentBytes", I),
      tags(),
    ],
  },
  // ListInstanceProfiles item.
  "iam.instance_profile": {
    type: "AWS::IAM::InstanceProfile",
    stableId: get("InstanceProfileId"),
    arn: get("Arn"),
    tags: get("Tags"),
    fields: [
      m("Arn", ARN),
      m("CreateDate", TS),
      m("Roles[].Arn", ARN),
      m("Roles[].RoleId", ID),
      u("InstanceProfileName"),
      u("Path"),
      tags(),
    ],
  },
  // Singleton kinds carry a constant stable id.
  "iam.password_policy": {
    type: "AWS::IAM::PasswordPolicy",
    stableId: () => "password-policy",
    fields: [
      m("MinimumPasswordLength", I),
      m("RequireSymbols", B),
      m("RequireNumbers", B),
      m("RequireUppercaseCharacters", B),
      m("RequireLowercaseCharacters", B),
      m("AllowUsersToChangePassword", B),
      m("ExpirePasswords", B),
      m("MaxPasswordAge", I),
      m("PasswordReusePrevention", I),
      m("HardExpiry", B),
    ],
  },
  "orgs.organization": {
    type: "AWS::Organizations::Organization",
    stableId: get("Id"),
    arn: get("Arn"),
    fields: [
      m("Id", ID),
      m("MasterAccountId", ACCT),
      m("FeatureSet", E("ALL", "CONSOLIDATED_BILLING")),
      ...orgRootPostureFields(),
      m("AvailablePolicyTypes[].Type", TOK),
      m("AvailablePolicyTypes[].Status", E("ENABLED", "PENDING_ENABLE", "PENDING_DISABLE")),
      m("DelegatedAdministrators[].Id", ACCT),
      m("DelegatedAdministrators[].DelegationEnabledDate", TS),
      m("EnabledServicePrincipals[]", TOK),
    ],
  },
  "orgs.account": {
    type: "AWS::Organizations::Account",
    stableId: get("Id"),
    arn: get("Arn"),
    tags: get("Tags"),
    fields: [
      m("Id", ACCT),
      m("Status", E(...ORG_ACCOUNT_STATES)),
      m("JoinedMethod", E("INVITED", "CREATED")),
      m("JoinedTimestamp", TS),
      u("Name"),
      u("Email"),
      tags(),
    ],
  },
  // DescribePolicy merged with ListTargetsForPolicy.
  "orgs.policy": {
    type: "AWS::Organizations::Policy",
    stableId: path("PolicySummary", "Id"),
    arn: path("PolicySummary", "Arn"),
    fields: [
      m("PolicySummary.Type", TOK),
      m("PolicySummary.AwsManaged", B),
      m("Content", POLICY),
      m("TargetsRead", B),
      m("Targets[].TargetId", ID),
      m("Targets[].Type", E("ACCOUNT", "ORGANIZATIONAL_UNIT", "ROOT")),
      u("PolicySummary.Name"),
      u("PolicySummary.Description"),
    ],
  },
  // DescribeTrails item merged with { Status: GetTrailStatus, EventSelectors, AdvancedEventSelectors, Tags }.
  "cloudtrail.trail": {
    type: "AWS::CloudTrail::Trail",
    stableId: get("TrailARN"),
    arn: get("TrailARN"),
    tags: get("Tags"),
    fields: [
      m("IsMultiRegionTrail", B),
      m("IsOrganizationTrail", B),
      m("LogFileValidationEnabled", B),
      m("IncludeGlobalServiceEvents", B),
      m("HasCustomEventSelectors", B),
      m("HasInsightSelectors", B),
      m("HomeRegion", TOK),
      m("S3BucketName", ID),
      m("KmsKeyId", ARN),
      m("CloudWatchLogsLogGroupArn", ARN),
      m("CloudWatchLogsRoleArn", ARN),
      m("SnsTopicARN", ARN),
      // The account in the trail's ARN, derived (normalise/derived.ts): an organization trail a member reads is the
      // management account's, and its CloudWatch Logs group and role are configured there.
      m("trail_owner_account", ACCT, (raw) => trailArnAccount(raw.TrailARN)),
      m("Status.IsLogging", B),
      m("Status.TimeLoggingStopped", TS),
      m("EventSelectors[].ReadWriteType", E("ReadOnly", "WriteOnly", "All")),
      m("EventSelectors[].IncludeManagementEvents", B),
      // KMS or RDS Data events left out of the management events; an empty list keeps nothing.
      m("EventSelectors[].ExcludeManagementEventSources[]", TOK),
      m("EventSelectors[].DataResources[].Type", TOK),
      m("EventSelectors[].DataResources[].Values[]", ARN),
      m("AdvancedEventSelectors[].FieldSelectors[].Field", TOK),
      ...["Equals", "StartsWith", "EndsWith", "NotEquals", "NotStartsWith", "NotEndsWith"].map((op) =>
        m(`AdvancedEventSelectors[].FieldSelectors[].${op}[]`, { t: "token", trailSelector: true }),
      ),
      u("Name"),
      u("S3KeyPrefix"),
      u("Status.LatestDeliveryError"),
      u("Status.LatestCloudWatchLogsDeliveryError"),
      v("Status.LatestDeliveryTime", TS),
      v("Status.LatestNotificationTime", TS),
      v("Status.LatestCloudWatchLogsDeliveryTime", TS),
      v("Status.LatestDigestDeliveryTime", TS),
      v("Status.StartLoggingTime", TS),
      v("Status.StopLoggingTime", TS),
      // This Region's own delivery faults (collectors/aws/trail-status.ts), absent when its status was not read.
      v("Status.DeliveryErrorRecorded", B, (raw) => trailStatusOf(raw, deliveryErrorRecorded)),
      v("Status.LastDeliveryAttemptFailed", B, (raw) => trailStatusOf(raw, lastDeliveryAttemptFailed)),
      tags(),
    ],
  },
  "cloudtrail.trail_bucket": {
    type: "AWS::S3::Bucket",
    stableId: get("Name"),
    tags: get("Tags"),
    fields: [u("Name"), ...bucket()],
  },
  // DescribeKey.KeyMetadata merged with { Policy, RotationEnabled, Tags }.
  "kms.key": {
    type: "AWS::KMS::Key",
    stableId: get("KeyId"),
    arn: get("Arn"),
    tags: get("Tags"),
    keyUsage: get("KeyUsage"),
    fields: [
      m("Arn", ARN),
      m("KeyUsage", E("SIGN_VERIFY", "ENCRYPT_DECRYPT", "GENERATE_VERIFY_MAC", "KEY_AGREEMENT")),
      m("KeySpec", TOK),
      m("KeyState", TOK),
      m("Enabled", B),
      m("KeyManager", E("AWS", "CUSTOMER")),
      m("Origin", TOK),
      m("MultiRegion", B),
      m("MultiRegionConfiguration.MultiRegionKeyType", E("PRIMARY", "REPLICA")),
      m("CreationDate", TS),
      m("DeletionDate", TS),
      m("ValidTo", TS),
      m("PendingDeletionWindowInDays", I),
      m("Policy", POLICY),
      m("RotationEnabled", B),
      m("AWSAccountId", ACCT),
      u("Description"),
      tags(),
    ],
  },
  "kms.alias": {
    type: "AWS::KMS::Alias",
    stableId: get("AliasName"),
    arn: get("AliasArn"),
    fields: [u("AliasName"), m("TargetKeyId", ID), m("CreationDate", TS), m("LastUpdatedDate", TS)],
  },
  "kms.grant": {
    type: "AWS::KMS::Grant",
    stableId: get("GrantId"),
    fields: [
      m("KeyId", ID),
      m("GranteePrincipal", ARN),
      m("RetiringPrincipal", ARN),
      m("IssuingAccount", ARN),
      m("Operations[]", TOK),
      m("CreationDate", TS),
      m("Constraints.EncryptionContextSubset", DIGEST),
      m("Constraints.EncryptionContextEquals", DIGEST),
      u("Name"),
    ],
  },
  "s3.bucket": {
    type: "AWS::S3::Bucket",
    stableId: get("Name"),
    tags: get("Tags"),
    fields: [u("Name"), ...bucket()],
  },
  "s3.account_pab": {
    type: "AWS::S3::AccountPublicAccessBlock",
    stableId: () => "account-public-access-block",
    fields: pab(),
  },
  "ec2.instance": {
    type: "AWS::EC2::Instance",
    stableId: get("InstanceId"),
    tags: get("Tags"),
    fields: [
      m("InstanceType", TOK),
      m("State.Name", TOK),
      m("ImageId", ID),
      m("IamInstanceProfile.Arn", ARN),
      m("EnclaveOptions.Enabled", B),
      m("MetadataOptions.HttpTokens", E("optional", "required")),
      m("MetadataOptions.HttpPutResponseHopLimit", I),
      m("MetadataOptions.HttpEndpoint", E("enabled", "disabled")),
      m("MetadataOptions.InstanceMetadataTags", E("enabled", "disabled")),
      m("PublicIpAddress", ID),
      m("has_public_ipv6", B, publicIpv6),
      m("SubnetId", ID),
      m("VpcId", ID),
      m("SecurityGroups[].GroupId", ID),
      // The instance's interfaces, keyed like the flow-log sensor keys them (flow.* interface_id): volatile, since an
      // interface comes and goes without the instance changing, and the join must not move the material hash.
      v("NetworkInterfaces[].NetworkInterfaceId", ID),
      v("NetworkInterfaces[].SubnetId", ID),
      v("NetworkInterfaces[].Attachment.DeviceIndex", I),
      v("NetworkInterfaces[].Association.PublicIp", ID),
      v("NetworkInterfaces[].Groups[].GroupId", ID),
      v("NetworkInterfaces[].NodePortNetwork.subnet", ID),
      v("NetworkInterfaces[].NodePortNetwork.vpc", ID),
      v("NetworkInterfaces[].NodePortNetwork.table", ID),
      v("NetworkInterfaces[].NodePortNetwork.gateway", ID),
      v("NetworkInterfaces[].NodePortNetwork.route", E("direct", "blocked", "unknown")),
      v("NetworkInterfaces[].NodePortNetwork.routeReason", TOK),
      v("NetworkInterfaces[].NodePortNetwork.acl", ID),
      v("NetworkInterfaces[].NodePortNetwork.aclReason", TOK),
      v("NetworkInterfaces[].NodePortNetwork.entries[].number", I),
      v("NetworkInterfaces[].NodePortNetwork.entries[].egress", B),
      v("NetworkInterfaces[].NodePortNetwork.entries[].action", E("allow", "deny")),
      v("NetworkInterfaces[].NodePortNetwork.entries[].world", B),
      v("NetworkInterfaces[].NodePortNetwork.entries[].protocol", TOK),
      v("NetworkInterfaces[].NodePortNetwork.entries[].from", I),
      v("NetworkInterfaces[].NodePortNetwork.entries[].to", I),
      v("NetworkInterfaces[].NodePortNetwork.inventory_sha256", TOK),
      v("NetworkInterfaces[].NodePortNetwork.inventory_observed_at", TS),
      // The instance's own address, keyed as an interface's and an audit row's source are: V-029 holds a node claim
      // to it. Volatile for the same reason.
      v("PrivateIpAddress", ID),
      m("LaunchTime", TS),
      m("Platform", TOK),
      m("Architecture", TOK),
      m("RootDeviceType", TOK),
      m("SourceDestCheck", B),
      m("EnaSupport", B),
      m("LaunchTemplate.LaunchTemplateId", ID),
      m("LaunchTemplate.Version", TOK),
      // The launch key pair's type, joined by the ec2 collector from DescribeKeyPairs; the name stays untrusted.
      // Volatile: pair-type evidence must not move the instance's material hash or the fingerprints citing it.
      v("KeyPairType", E("rsa", "ed25519")),
      v("KeyPairsRead", B),
      v("KeyPairsState", E("read", "denied", "failed", "skipped")),
      v("KeyPairMatch", E("matched", "replaced", "ambiguous", "conflicting", "absent")),
      v("CurrentKeyPairType", E("rsa", "ed25519")),
      v("KeyPairCreateTime", TS),
      u("KeyName"),
      tags(),
    ],
  },
  // DescribeSecurityGroups item: the group and its ingress rules. Ports, protocols and the any-address CIDRs survive
  // literally; every other range is keyed with its prefix length beside it (V-014b reads the world-open rules and never
  // an address); peer groups and prefix lists are ids.
  "ec2.security_group": {
    type: "AWS::EC2::SecurityGroup",
    stableId: get("GroupId"),
    tags: get("Tags"),
    fields: [
      m("GroupId", ID),
      m("VpcId", ID),
      m("OwnerId", ID),
      m("IpPermissions[].IpProtocol", TOK),
      m("IpPermissions[].FromPort", I),
      m("IpPermissions[].ToPort", I),
      m("IpPermissions[].IpRanges[].CidrIp", CIDR),
      m("IpPermissions[].Ipv6Ranges[].CidrIpv6", CIDR),
      m("IpPermissions[].UserIdGroupPairs[].GroupId", ID),
      m("IpPermissions[].UserIdGroupPairs[].UserId", ID),
      m("IpPermissions[].PrefixListIds[].PrefixListId", ID),
      // Those of the lists above that are AWS's own of CloudFront's addresses (collectors/aws/ec2.ts).
      v("CloudFrontPrefixLists[].PrefixListId", ID),
      v("CloudFrontPrefixLists[].AddressFamily", E("IPv4", "IPv6")),
      m("IpPermissionsEgress[].IpProtocol", TOK),
      // AWS refuses "default" for a group anyone creates, so the name marks the VPC's own group.
      m("DefaultGroup", B, (raw) => (typeof raw.GroupName === "string" ? raw.GroupName === "default" : undefined)),
      u("GroupName"),
      u("Description"),
      tags(),
    ],
  },
  // DescribeSnapshots item merged with { CreateVolumePermissions } from DescribeSnapshotAttribute.
  "ec2.snapshot": {
    type: "AWS::EC2::Snapshot",
    stableId: get("SnapshotId"),
    tags: get("Tags"),
    fields: [
      m("Encrypted", B),
      m("KmsKeyId", ARN),
      m("VolumeId", ID),
      m("VolumeSize", I),
      m("OwnerId", ACCT),
      m("StartTime", TS),
      m("State", TOK),
      m("CreateVolumePermissions[].Group", E("all")),
      m("CreateVolumePermissions[].UserId", ACCT),
      u("Description"),
      tags(),
    ],
  },
  // DescribeImages item merged with { LaunchPermissions } from DescribeImageAttribute.
  "ec2.image": {
    type: "AWS::EC2::Image",
    stableId: get("ImageId"),
    tags: get("Tags"),
    fields: [
      m("Public", B),
      m("State", TOK),
      m("OwnerId", ACCT),
      m("CreationDate", TS),
      m("DeprecationTime", TS),
      m("Architecture", TOK),
      m("LaunchPermissions[].Group", E("all")),
      m("LaunchPermissions[].UserId", ACCT),
      u("Name"),
      u("Description"),
      tags(),
    ],
  },
  "ec2.imds_defaults": {
    type: "AWS::EC2::InstanceMetadataDefaults",
    stableId: () => "instance-metadata-defaults",
    fields: [
      m("HttpTokens", E("optional", "required", "no-preference")),
      m("HttpPutResponseHopLimit", I),
      m("HttpEndpoint", E("enabled", "disabled", "no-preference")),
      m("InstanceMetadataTags", E("enabled", "disabled", "no-preference")),
      m("ManagedBy", TOK),
      u("ManagedExceptionMessage"),
    ],
  },
  // One setting per account × region, like the IMDS defaults: the scope is the identity.
  "ec2.snapshot_block_public_access": {
    type: "AWS::EC2::SnapshotBlockPublicAccess",
    stableId: () => "snapshot-block-public-access",
    fields: [m("State", E("block-all-sharing", "block-new-sharing", "unblocked")), m("ManagedBy", TOK)],
  },
  "ec2.volume": {
    type: "AWS::EC2::Volume",
    stableId: get("VolumeId"),
    tags: get("Tags"),
    fields: [
      m("VolumeId", ID),
      m("Encrypted", B),
      m("KmsKeyId", ARN),
      m("State", TOK),
      m("VolumeType", TOK),
      m("Size", I),
      m("SnapshotId", ID),
      m("CreateTime", TS),
      m("Attachments[].InstanceId", ID),
      m("Attachments[].State", TOK),
      tags(),
    ],
  },
  "ec2.ebs_defaults": {
    type: "AWS::EC2::EbsEncryptionByDefault",
    stableId: () => "ebs-encryption-by-default",
    fields: [m("EbsEncryptionByDefault", B)],
  },
  "ec2.instance_profile_assoc": {
    type: "AWS::EC2::IamInstanceProfileAssociation",
    stableId: get("AssociationId"),
    fields: [m("InstanceId", ID), m("IamInstanceProfile.Arn", ARN), m("State", TOK), m("Timestamp", TS)],
  },
  "ec2.address": {
    type: "AWS::EC2::EIP",
    stableId: get("AllocationId"),
    tags: get("Tags"),
    fields: [
      m("PublicIp", ID),
      m("EgressHost", CIDR, eipHostRange),
      m("Domain", E("vpc", "standard")),
      m("AssociationId", ID),
      m("InstanceId", ID),
      m("NetworkInterfaceId", ID),
      m("NetworkBorderGroup", TOK),
      tags(),
    ],
  },
  "ec2.nat_gateway": {
    type: "AWS::EC2::NatGateway",
    stableId: get("NatGatewayId"),
    tags: get("Tags"),
    fields: [
      m("State", TOK),
      m("ConnectivityType", E("public", "private")),
      m("VpcId", ID),
      m("SubnetId", ID),
      m("NatGatewayAddresses[].PublicIp", ID),
      m("EgressHosts[]", CIDR, natHostRanges),
      m("NatGatewayAddresses[].AllocationId", ID),
      m("NatGatewayAddresses[].IsPrimary", B),
      m("CreateTime", TS),
      tags(),
    ],
  },
  "ec2.vpc_endpoint": {
    type: "AWS::EC2::VPCEndpoint",
    stableId: get("VpcEndpointId"),
    tags: get("Tags"),
    fields: [
      m("VpcEndpointType", TOK),
      m("ServiceName", TOK),
      m("VpcId", ID),
      m("State", TOK),
      m("PolicyDocument", POLICY),
      m("PrivateDnsEnabled", B),
      m("SubnetIds[]", ID),
      m("Groups[].GroupId", ID),
      m("NetworkInterfaceIds[]", ID),
      m("OwnerId", ACCT),
      m("CreationTimestamp", TS),
      tags(),
    ],
  },
  "ec2.eni": {
    type: "AWS::EC2::NetworkInterface",
    stableId: get("NetworkInterfaceId"),
    tags: get("TagSet"),
    fields: [
      m("InterfaceType", TOK),
      m("Status", TOK),
      m("VpcId", ID),
      m("SubnetId", ID),
      m("OwnerId", ACCT),
      m("PrivateIpAddress", ID),
      m("Association.PublicIp", ID),
      m("Groups[].GroupId", ID),
      m("RequesterManaged", B),
      m("SourceDestCheck", B),
      m("Ipv6Addresses[].Ipv6Address", ID),
      v("SubnetNetwork.subnet", ID),
      v("SubnetNetwork.vpc", ID),
      v("SubnetNetwork.table", ID),
      v("SubnetNetwork.gateway", ID),
      v("SubnetNetwork.route", E("direct", "blocked", "unknown")),
      v("SubnetNetwork.routeReason", TOK),
      v("SubnetNetwork.acl", ID),
      v("SubnetNetwork.aclReason", TOK),
      v("SubnetNetwork.entries[].number", I),
      v("SubnetNetwork.entries[].egress", B),
      v("SubnetNetwork.entries[].action", E("allow", "deny")),
      v("SubnetNetwork.entries[].world", B),
      v("SubnetNetwork.entries[].protocol", TOK),
      v("SubnetNetwork.entries[].from", I),
      v("SubnetNetwork.entries[].to", I),
      v("SubnetNetwork.inventory_sha256", TOK),
      u("RequesterId"),
      u("Description"),
      tags("TagSet"),
    ],
  },
  "rds.instance": {
    type: "AWS::RDS::DBInstance",
    stableId: get("DbiResourceId"),
    arn: get("DBInstanceArn"),
    tags: get("TagList"),
    fields: [
      m("DBInstanceArn", ARN),
      m("Engine", TOK),
      m("EngineVersion", TOK),
      m("DBInstanceClass", TOK),
      m("DBInstanceStatus", TOK),
      m("PubliclyAccessible", B),
      m("StorageEncrypted", B),
      m("KmsKeyId", ARN),
      m("MultiAZ", B),
      m("DeletionProtection", B),
      m("AutoMinorVersionUpgrade", B),
      m("IAMDatabaseAuthenticationEnabled", B),
      m("BackupRetentionPeriod", I),
      m("VpcSecurityGroups[].VpcSecurityGroupId", ID),
      m("DBSubnetGroup.VpcId", ID),
      m("Endpoint.Address", ID),
      m("Endpoint.Port", I),
      m("InstanceCreateTime", TS),
      u("DBInstanceIdentifier"),
      u("DBClusterIdentifier"),
      u("DBName"),
      u("MasterUsername"),
      v("LatestRestorableTime", TS),
      tags("TagList"),
    ],
  },
  "rds.cluster": {
    type: "AWS::RDS::DBCluster",
    stableId: get("DbClusterResourceId"),
    arn: get("DBClusterArn"),
    tags: get("TagList"),
    fields: [
      m("DBClusterArn", ARN),
      m("Engine", TOK),
      m("EngineMode", TOK),
      m("EngineVersion", TOK),
      m("Status", TOK),
      m("StorageEncrypted", B),
      m("KmsKeyId", ARN),
      m("DeletionProtection", B),
      m("IAMDatabaseAuthenticationEnabled", B),
      m("PubliclyAccessible", B),
      m("BackupRetentionPeriod", I),
      m("VpcSecurityGroups[].VpcSecurityGroupId", ID),
      m("ClusterCreateTime", TS),
      u("DBClusterIdentifier"),
      u("DatabaseName"),
      u("MasterUsername"),
      v("LatestRestorableTime", TS),
      v("EarliestRestorableTime", TS),
      tags("TagList"),
    ],
  },
  // DescribeDBSnapshots item merged with { Restore: DBSnapshotAttributes restore values } (cluster snapshots too).
  "rds.snapshot": {
    type: "AWS::RDS::DBSnapshot",
    stableId: get("DBSnapshotArn"),
    arn: get("DBSnapshotArn"),
    tags: get("TagList"),
    fields: [
      m("DBSnapshotArn", ARN),
      m("SnapshotType", TOK),
      m("Encrypted", B),
      m("KmsKeyId", ARN),
      m("Engine", TOK),
      m("Status", TOK),
      m("SnapshotCreateTime", TS),
      m("IAMDatabaseAuthenticationEnabled", B),
      m("Restore[]", { t: "reserved", re: /^(all|[0-9]{12})$/ }),
      u("DBSnapshotIdentifier"),
      u("DBInstanceIdentifier"),
      tags("TagList"),
    ],
  },
  "rds.export_task": {
    type: "AWS::RDS::ExportTask",
    stableId: get("ExportTaskIdentifier"),
    fields: [
      m("SourceArn", ARN),
      m("S3Bucket", ID),
      m("IamRoleArn", ARN),
      m("KmsKeyId", ARN),
      m("Status", TOK),
      m("SourceType", TOK),
      m("TaskStartTime", TS),
      m("TaskEndTime", TS),
      m("SnapshotTime", TS),
      m("ExportOnly[]", TOK),
      u("ExportTaskIdentifier"),
      u("S3Prefix"),
      u("FailureCause"),
      u("WarningMessage"),
      v("PercentProgress", I),
      v("TotalExtractedDataInGB", I),
    ],
  },
  "eks.cluster": {
    type: "AWS::EKS::Cluster",
    stableId: get("arn"),
    arn: get("arn"),
    tags: get("tags"),
    fields: [
      m("arn", ARN),
      m("version", TOK),
      m("platformVersion", TOK),
      m("status", TOK),
      m("roleArn", ARN),
      m("createdAt", TS),
      m("resourcesVpcConfig.endpointPublicAccess", B),
      m("resourcesVpcConfig.endpointPrivateAccess", B),
      m("resourcesVpcConfig.publicAccessCidrs[]", CIDR),
      m("resourcesVpcConfig.vpcId", ID),
      m("resourcesVpcConfig.subnetIds[]", ID),
      m("resourcesVpcConfig.securityGroupIds[]", ID),
      m("resourcesVpcConfig.clusterSecurityGroupId", ID),
      m("logging.clusterLogging[].types[]", TOK),
      m("logging.clusterLogging[].enabled", B),
      // DescribeCluster returns the issuer with its scheme, GetOpenIDConnectProvider the Url without one: hash the
      // host/path form so V-009 joins the two (-07).
      m("identity.oidc.issuer", ID, (raw) => {
        const v = path("identity", "oidc", "issuer")(raw);
        return typeof v === "string" ? v.replace(/^https?:\/\//, "").replace(/\/$/, "") : undefined;
      }),
      m("encryptionConfig[].provider.keyArn", ARN),
      m("encryptionConfig[].resources[]", TOK),
      m("accessConfig.authenticationMode", TOK),
      m("accessConfig.bootstrapClusterCreatorAdminPermissions", B),
      m("kubernetesNetworkConfig.ipFamily", TOK),
      m("upgradePolicy.supportType", TOK),
      u("name"),
      tags("tags"),
    ],
  },
  "eks.nodegroup": {
    type: "AWS::EKS::Nodegroup",
    stableId: get("nodegroupArn"),
    arn: get("nodegroupArn"),
    tags: get("tags"),
    fields: [
      m("status", TOK),
      m("nodeRole", ARN),
      m("amiType", TOK),
      m("capacityType", TOK),
      m("instanceTypes[]", TOK),
      m("diskSize", I),
      m("version", TOK),
      m("releaseVersion", TOK),
      m("scalingConfig.minSize", I),
      m("scalingConfig.maxSize", I),
      m("scalingConfig.desiredSize", I),
      m("subnets[]", ID),
      m("launchTemplate.id", ID),
      m("launchTemplate.version", TOK),
      m("resources.autoScalingGroups[].name", ID),
      m("remoteAccess.sourceSecurityGroups[]", ID),
      m("createdAt", TS),
      m("modifiedAt", TS),
      u("nodegroupName"),
      u("remoteAccess.ec2SshKey"),
      m("taints[].effect", TOK),
      u("taints[].key"),
      u("taints[].value"),
      { path: "labels", cls: "tags" },
      tags("tags"),
    ],
  },
  // DescribeAccessEntry merged with { accessPolicies: ListAssociatedAccessPolicies }.
  "eks.access_entry": {
    type: "AWS::EKS::AccessEntry",
    stableId: get("accessEntryArn"),
    arn: get("accessEntryArn"),
    tags: get("tags"),
    fields: [
      m("principalArn", ARN),
      m("type", TOK),
      m("kubernetesGroups[]", K8S_SYSTEM_SUBJECT),
      m("accessPolicies[].policyArn", ARN),
      m("accessPolicies[].accessScope.type", E("cluster", "namespace")),
      m("accessPolicies[].accessScope.namespaces[]", K8S_RESERVED_NS),
      m("createdAt", TS),
      m("modifiedAt", TS),
      m("username", NAMED),
      tags("tags"),
    ],
  },
  "eks.pod_identity_assoc": {
    type: "AWS::EKS::PodIdentityAssociation",
    stableId: get("associationArn"),
    arn: get("associationArn"),
    tags: get("tags"),
    fields: [
      m("roleArn", ARN),
      m("clusterName", ID),
      m("namespace", K8S_RESERVED_NS),
      m("serviceAccount", K8S_RESERVED_NS),
      m("createdAt", TS),
      m("modifiedAt", TS),
      m("ownerArn", ARN),
      tags("tags"),
    ],
  },
  "eks.addon": {
    type: "AWS::EKS::Addon",
    stableId: get("addonArn"),
    arn: get("addonArn"),
    tags: get("tags"),
    fields: [
      m("addonName", TOK),
      m("addonVersion", TOK),
      m("status", TOK),
      m("serviceAccountRoleArn", ARN),
      m("podIdentityAssociations[]", ARN),
      m("createdAt", TS),
      m("modifiedAt", TS),
      tags("tags"),
    ],
  },
  // GetDetector merged with { DetectorId, Features, Administrator, Filters, IPSets, ThreatIntelSets,
  // PublishingDestinations }.
  "eksaudit.stream": {
    type: "EKS::ControlPlaneStream",
    stableId: get("stream"),
    fields: [
      m("stream", E("audit", "authenticator")),
      // Silence is the fact a rule reads: false when the newest hour delivered nothing.
      m("active", B, (raw) => (typeof raw.events === "number" ? raw.events > 0 : undefined)),
      v("streams", I),
      v("events", I),
      v("bytes", I),
      v("first", TS),
      v("last", TS),
      v("from", TS),
      v("to", TS),
      u("clusterName"),
    ],
  },
  "eksaudit.principal": {
    type: "EKS::AuthenticatorMapping",
    stableId: (raw) =>
      `${String(raw.decision)}|${String(raw.arn)}|${typeof raw.username === "string" ? raw.username : ""}`,
    fields: [
      m("decision", E("granted", "denied")),
      m("arn", ARN),
      m("username", NAMED),
      m("groups[]", K8S_SYSTEM_SUBJECT),
      v("count", I),
      v("first", TS),
      v("last", TS),
      u("clusterName"),
    ],
  },
  "eksaudit.rbac_use": {
    type: "K8s::RbacUse",
    stableId: (raw) =>
      [raw.username, raw.binding_kind, raw.binding, raw.role_kind, raw.role].map((v) => String(v ?? "")).join("|"),
    fields: [
      m("username", NAMED),
      m("binding_kind", E("ClusterRoleBinding", "RoleBinding")),
      m("binding", NAMED),
      m("role_kind", E("ClusterRole", "Role")),
      m("role", K8S_SYSTEM_SUBJECT),
      m("subject_kind", TOK),
      m("subject", NAMED),
      v("count", I),
      v("first", TS),
      v("last", TS),
      u("clusterName"),
    ],
  },
  "eksaudit.rbac_write": auditRequestSpec("K8s::AuditRbacWrite"),
  "eksaudit.awsauth_write": auditRequestSpec("K8s::AuditAwsAuthWrite"),
  "eksaudit.sensitive_verb": auditRequestSpec("K8s::AuditSensitiveVerb"),
  "eksaudit.anonymous": auditRequestSpec("K8s::AuditAnonymous"),
  "eksaudit.legacy_token": auditRequestSpec("K8s::AuditLegacyToken"),
  "eksaudit.denied": auditRequestSpec("K8s::AuditDenied"),
  "eksaudit.delete": auditRequestSpec("K8s::AuditDelete"),
  "eksaudit.workload_write": auditRequestSpec("K8s::AuditWorkloadWrite"),
  "eksaudit.self_admission": SELF_ADMISSION_SPEC,
  "eksaudit.node_identity": NODE_IDENTITY_SPEC,
  // The flow-log sensor's aggregates (flowlogs row): what the internet did to an interface, per port and per source,
  // over the window.
  "flow.inbound_port": {
    type: "VPC::FlowInboundPort",
    stableId: (raw) =>
      `${String(raw.log_region)}|${String(raw.interface_id)}|${String(raw.port)}|${String(raw.protocol)}|${String(raw.action)}`,
    fields: [
      m("log_region", TOK),
      m("interface_id", ID),
      m("port", I),
      m("protocol", E("tcp", "udp", "other")),
      m("action", E("ACCEPT", "REJECT")),
      v("flows", I),
      v("sources", I),
      v("bytes", I),
      v("packets", I),
      v("from", TS),
      v("to", TS),
    ],
  },
  "flow.source": {
    type: "VPC::FlowSource",
    stableId: (raw) => `${String(raw.log_region)}|${String(raw.interface_id)}|${String(raw.src_h)}`,
    fields: [
      m("log_region", TOK),
      m("interface_id", ID),
      m("src_h", TOK),
      m("net_h", TOK),
      m("src_class", E("org_egress", "aws_service", "tor_exit", "known_bad", "aws_cloud", "unknown")),
      v("ports", I),
      v("refused_ports", I),
      v("flows", I),
      v("rejected", I),
      v("top_port", I),
      v("bytes", I),
      v("from", TS),
      v("to", TS),
    ],
  },
  // What each interface sent to the internet on connections it opened, per class of peer: the peers are classified and
  // dropped by the collector; the counts and volume move every run and stay volatile.
  "flow.egress_peer": {
    type: "VPC::FlowEgressPeer",
    stableId: (raw) => `${String(raw.log_region)}|${String(raw.interface_id)}|${String(raw.peer_class)}`,
    fields: [
      m("log_region", TOK),
      m("interface_id", ID),
      m("peer_class", E("org_egress", "aws_service", "tor_exit", "known_bad", "aws_cloud", "unknown")),
      v("peers_count", I),
      v("peers_total", I),
      v("flows", I),
      v("bytes", I),
      v("bytes_bucket", I),
      v("from", TS),
      v("to", TS),
    ],
  },
  "guardduty.detector": {
    type: "AWS::GuardDuty::Detector",
    stableId: get("DetectorId"),
    tags: get("Tags"),
    fields: [
      m("Status", E("ENABLED", "DISABLED")),
      m("FindingPublishingFrequency", TOK),
      m("ServiceRole", ARN),
      m("CreatedAt", TS),
      m("Features[].Name", TOK),
      m("Features[].Status", E("ENABLED", "DISABLED")),
      m("Features[].AdditionalConfiguration[].Name", TOK),
      m("Features[].AdditionalConfiguration[].Status", E("ENABLED", "DISABLED")),
      m("Administrator.AccountId", ACCT),
      m("Administrator.RelationshipStatus", TOK),
      m("Filters[].Action", E("NOOP", "ARCHIVE")),
      m("Filters[].Rank", I),
      m("Filters[].FindingCriteria", DIGEST),
      u("Filters[].Name"),
      m("IPSets[].Status", TOK),
      m("IPSets[].Format", TOK),
      m("IPSets[].Location", ID),
      u("IPSets[].Name"),
      m("ThreatIntelSets[].Status", TOK),
      m("ThreatIntelSets[].Location", ID),
      u("ThreatIntelSets[].Name"),
      m("PublishingDestinations[].DestinationType", TOK),
      m("PublishingDestinations[].Status", TOK),
      m("PublishingDestinations[].DestinationArn", ARN),
      v("UpdatedAt", TS),
      tags(),
    ],
  },
  "guardduty.finding": {
    type: "AWS::GuardDuty::Finding",
    stableId: get("Id"),
    arn: get("Arn"),
    fields: [
      // GuardDuty's fixed type syntax includes punctuation such as !DNS; arbitrary text stays a handle.
      m("Type", { t: "reserved", re: GUARD_DUTY_FINDING_TYPE }),
      m("Severity", N),
      m("Region", TOK),
      m("AccountId", ACCT),
      m("Resource.ResourceType", TOK),
      // The instance a finding is about, keyed like the instance record's own stable id (V-014b joins on it).
      m("Resource.InstanceDetails.InstanceId", ID),
      m("Resource.EcsClusterDetails.Arn", ARN),
      m("Resource.EcsClusterDetails.TaskDetails.Arn", ARN),
      m("Resource.EcsClusterDetails.TaskDetails.TaskCreatedAt", TS),
      m("Resource.ContainerDetails.Id", ID),
      m("Resource.LambdaDetails.FunctionArn", ARN),
      m("Resource.LambdaDetails.LastModifiedAt", TS),
      m("Service.Archived", B),
      m("Service.ServiceName", TOK),
      m("Service.Action.ActionType", TOK),
      m("CreatedAt", TS),
      u("Title"),
      u("Description"),
      v("Id", { t: "reserved", re: GUARD_DUTY_FINDING_ID }),
      v("Resource.EksClusterDetails.Name", ID),
      v("UpdatedAt", TS),
      v("Service.DetectorId", ID),
      v("Service.Count", I),
      v("Service.EventFirstSeen", TS),
      v("Service.EventLastSeen", TS),
      // The local ports a probe or connection was aimed at: integers the collector bounded, moving no hash.
      v("Service.Action.PortProbeAction.Blocked", B),
      v("Service.Action.PortProbeAction.PortProbeDetails[].LocalPortDetails.Port", I),
      v("Service.Action.NetworkConnectionAction.Blocked", B),
      v("Service.Action.NetworkConnectionAction.LocalPortDetails.Port", I),
    ],
  },
  "k8s.namespace": {
    type: "K8s::Namespace",
    stableId: k8sName,
    fields: [...k8sMeta(), m("status.phase", E("Active", "Terminating"))],
  },
  "k8s.node": {
    type: "K8s::Node",
    stableId: k8sName,
    fields: [
      ...k8sMeta(),
      m("spec.providerID", ID),
      m("spec.unschedulable", B),
      m("spec.taints[].effect", TOK),
      u("spec.taints[].key"),
      u("spec.taints[].value"),
      m("status.nodeInfo.kubeletVersion", TOK),
      m("status.nodeInfo.kubeProxyVersion", TOK),
      m("status.nodeInfo.containerRuntimeVersion", TOK),
      m("status.nodeInfo.kernelVersion", TOK),
      m("status.nodeInfo.operatingSystem", TOK),
      m("status.nodeInfo.architecture", TOK),
      u("status.nodeInfo.osImage"),
    ],
  },
  "k8s.pod": {
    type: "K8s::Pod",
    stableId: k8sName,
    fields: [
      ...k8sMeta(),
      ...podSpec("spec"),
      m("status.phase", TOK),
      // Every digest the pod's containers run, from the kubelet's image ids.
      m("running_digest_ids[]", TOK, (raw) => runningDigestIds(raw.status, raw.spec)),
      v("status.startTime", TS),
      v("status.podIP", ID),
      v("metadata.ownerReferences[].uid", ID),
    ],
  },
  "k8s.serviceaccount": {
    type: "K8s::ServiceAccount",
    stableId: k8sName,
    fields: [
      ...k8sMeta().filter((f) => f.path !== "metadata.uid"),
      // The SA UID is the true revocation state (V-012): material, unlike a pod's.
      m("metadata.uid", ID),
      m("automountServiceAccountToken", B),
      m("secrets[].name", NAMED),
      m("irsa_role_arn", ARN, path("metadata", "annotations", "eks.amazonaws.com/role-arn")),
      m("irsa_audience", TOK, path("metadata", "annotations", "eks.amazonaws.com/audience")),
    ],
  },
  "k8s.configmap": {
    type: "K8s::ConfigMap",
    stableId: k8sName,
    fields: [
      ...k8sMeta(),
      m("immutable", B),
      // The collector lists `data` as [{key, value}] so keys stay out of paths.
      m("data[].key", NAMED),
      m("data[].key", SHAPE),
      content("data[].value"),
      m("binaryData[].key", NAMED),
    ],
  },
  "k8s.service": {
    type: "K8s::Service",
    stableId: k8sName,
    fields: [
      ...k8sMeta(),
      m("spec.type", E("ClusterIP", "NodePort", "LoadBalancer", "ExternalName")),
      m("spec.clusterIP", ID),
      m("spec.ports[].port", I),
      m("spec.ports[].nodePort", I),
      m("spec.ports[].protocol", TOK),
      m("spec.externalIPs[]", ID),
      m("spec.loadBalancerSourceRanges[]", CIDR),
      m("spec.externalTrafficPolicy", TOK),
      m("spec.externalName", NAMED),
      m("status.loadBalancer.ingress[].hostname", ID),
      m("status.loadBalancer.ingress[].ip", ID),
    ],
  },
  // Deployment/StatefulSet/DaemonSet/Job/CronJob with `kind` and the pod template at spec.template.spec (the collector
  // lifts a CronJob's jobTemplate).
  "k8s.workload": {
    type: "K8s::Workload",
    stableId: k8sKindName,
    fields: [
      m("kind", E("Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob")),
      ...k8sMeta(),
      m("spec.replicas", I),
      m("spec.schedule", DIGEST),
      m("spec.suspend", B),
      ...podSpec("spec.template.spec"),
      v("metadata.generation", I),
    ],
  },
  "k8s.rbac_binding": {
    type: "K8s::RoleBinding",
    stableId: k8sKindName,
    fields: [
      m("kind", E("RoleBinding", "ClusterRoleBinding")),
      ...k8sMeta(),
      m("roleRef.kind", E("Role", "ClusterRole")),
      m("roleRef.name", K8S_SYSTEM_SUBJECT),
      m("subjects[].kind", E("User", "Group", "ServiceAccount")),
      m("subjects[].name", K8S_SYSTEM_SUBJECT),
      m("subjects[].namespace", K8S_RESERVED_NS),
    ],
  },
  "k8s.rbac_role": {
    type: "K8s::Role",
    stableId: k8sKindName,
    fields: [
      m("kind", E("Role", "ClusterRole")),
      ...k8sMeta(),
      ...rbacRuleFields,
      m("aggregationRule.clusterRoleSelectors[].matchLabels", DIGEST),
    ],
  },
  "k8s.webhook": {
    type: "K8s::Webhook",
    stableId: k8sKindName,
    fields: [
      m("kind", E("ValidatingWebhookConfiguration", "MutatingWebhookConfiguration")),
      ...k8sMeta(),
      m("webhooks[].name", NAMED),
      m("webhooks[].failurePolicy", E("Fail", "Ignore")),
      m("webhooks[].matchPolicy", E("Exact", "Equivalent")),
      m("webhooks[].sideEffects", TOK),
      m("webhooks[].timeoutSeconds", I),
      m("webhooks[].admissionReviewVersions[]", TOK),
      m("webhooks[].rules[].operations[]", TOK),
      m("webhooks[].rules[].apiGroups[]", { t: "reserved", re: /^(\*|[a-z0-9.-]*)$/ }),
      m("webhooks[].rules[].apiVersions[]", TOK),
      m("webhooks[].rules[].resources[]", TOK),
      m("webhooks[].rules[].scope", TOK),
      m("webhooks[].clientConfig.service.name", NAMED),
      m("webhooks[].clientConfig.service.namespace", K8S_RESERVED_NS),
      m("webhooks[].clientConfig.service.port", I),
      m("webhooks[].clientConfig.url", ID),
      m("webhooks[].clientConfig.caBundle", DIGEST),
      m("webhooks[].namespaceSelector", DIGEST),
      m("webhooks[].objectSelector", DIGEST),
    ],
  },
  "k8s.vap": {
    type: "K8s::ValidatingAdmissionPolicy",
    stableId: k8sKindName,
    fields: [
      m("kind", E("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding")),
      ...k8sMeta(),
      m("spec.failurePolicy", E("Fail", "Ignore")),
      m("spec.validations[].expression", DIGEST),
      m("spec.matchConstraints.resourceRules[].operations[]", TOK),
      m("spec.matchConstraints.resourceRules[].apiGroups[]", { t: "reserved", re: /^(\*|[a-z0-9.-]*)$/ }),
      m("spec.matchConstraints.resourceRules[].resources[]", TOK),
      m("spec.matchConstraints.namespaceSelector", DIGEST),
      m("spec.policyName", NAMED),
      m("spec.validationActions[]", TOK),
      m("spec.matchResources", DIGEST),
      m("spec.paramRef.name", NAMED),
    ],
  },
  "k8s.networkpolicy": {
    type: "K8s::NetworkPolicy",
    stableId: k8sName,
    fields: [
      ...k8sMeta(),
      m("spec.policyTypes[]", E("Ingress", "Egress")),
      m("spec.podSelector", DIGEST),
      m("spec.ingress[].from[].ipBlock.cidr", CIDR),
      m("spec.ingress[].from[].namespaceSelector", DIGEST),
      m("spec.ingress[].from[].podSelector", DIGEST),
      m("spec.ingress[].ports[].port", I),
      m("spec.ingress[].ports[].protocol", TOK),
      m("spec.egress[].to[].ipBlock.cidr", CIDR),
      m("spec.egress[].to[].namespaceSelector", DIGEST),
      m("spec.egress[].to[].podSelector", DIGEST),
      m("spec.egress[].ports[].port", I),
      m("spec.egress[].ports[].protocol", TOK),
    ],
  },
  "k8s.ingress": {
    type: "K8s::Ingress",
    stableId: k8sName,
    fields: [
      ...k8sMeta(),
      m("spec.ingressClassName", NAMED),
      m("spec.rules[].host", NAMED),
      u("spec.rules[].http.paths[].path"),
      m("spec.rules[].http.paths[].pathType", TOK),
      m("spec.rules[].http.paths[].backend.service.name", NAMED),
      m("spec.rules[].http.paths[].backend.service.port.number", I),
      m("spec.tls[].hosts[]", ID),
      m("spec.tls[].secretName", NAMED),
      m("status.loadBalancer.ingress[].hostname", ID),
    ],
  },
  // kube-system/aws-auth parsed by the collector: { metadata, mapRoles: [], mapUsers: [], mapAccounts: [] }.
  "k8s.aws_auth": {
    type: "K8s::AwsAuth",
    stableId: () => "kube-system/aws-auth",
    fields: [
      ...k8sMeta(),
      m("mapRoles[].rolearn", ARN),
      m("mapRoles[].username", NAMED),
      m("mapRoles[].groups[]", K8S_SYSTEM_SUBJECT),
      m("mapUsers[].userarn", ARN),
      m("mapUsers[].username", NAMED),
      m("mapUsers[].groups[]", K8S_SYSTEM_SUBJECT),
      m("mapAccounts[]", ACCT),
    ],
  },
  "k8s.externalsecret": {
    type: "K8s::ExternalSecret",
    stableId: k8sName,
    fields: [
      ...k8sMeta(),
      m("spec.secretStoreRef.kind", E("SecretStore", "ClusterSecretStore")),
      m("spec.secretStoreRef.name", NAMED),
      m("spec.refreshInterval", TOK),
      m("spec.target.name", NAMED),
      m("spec.target.creationPolicy", TOK),
      m("spec.data[].secretKey", NAMED),
      m("spec.data[].remoteRef.key", NAMED),
      m("spec.dataFrom[].extract.key", NAMED),
      m("status.conditions[].type", TOK),
      m("status.conditions[].status", TOK),
      m("status.conditions[].reason", TOK),
      v("status.refreshTime", TS),
      v("status.syncedResourceVersion", ID),
    ],
  },
  // /metrics counters read by the k8s collector: all counters are volatile (V-012 reads the per-run delta).
  "k8s.metrics": {
    type: "K8s::Metrics",
    stableId: () => "apiserver-metrics",
    fields: [
      // The legacy-token counters are the V-012 signal (a delta drives a finding): material.
      m("serviceaccount_legacy_tokens_total", I),
      m("serviceaccount_stale_tokens_total", I),
      m("serviceaccount_legacy_auto_token_secrets_total", I),
      m("serviceaccount_legacy_manual_secrets_total", I),
      m("legacy_tokens_seen", B),
      v("serviceaccount_valid_tokens_total", I),
      v("authentication_attempts", I),
      m("apis[]", TOK),
    ],
  },
  "events.rule": {
    type: "AWS::Events::Rule",
    stableId: get("Arn"),
    arn: get("Arn"),
    fields: [
      m("State", E("ENABLED", "DISABLED", "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS")),
      m("EventPattern", DIGEST),
      m("ScheduleExpression", TOK),
      m("RoleArn", ARN),
      m("EventBusName", NAMED),
      m("ManagedBy", TOK),
      m("Targets[].Arn", ARN),
      m("Targets[].RoleArn", ARN),
      u("Name"),
      u("Description"),
    ],
  },
  "logs.metric_filter": {
    type: "AWS::Logs::MetricFilter",
    stableId: get("filterName"),
    fields: [
      m("filterPattern", DIGEST),
      m("logGroupName", ID),
      m("creationTime", TS),
      m("metricTransformations[].metricName", TOK),
      m("metricTransformations[].metricNamespace", TOK),
      m("metricTransformations[].metricValue", TOK),
      m("metricTransformations[].defaultValue", N),
      u("filterName"),
    ],
  },
  "cloudwatch.alarm": {
    type: "AWS::CloudWatch::Alarm",
    stableId: get("AlarmArn"),
    arn: get("AlarmArn"),
    fields: [
      m("MetricName", TOK),
      m("Namespace", TOK),
      m("Statistic", TOK),
      m("Period", I),
      m("EvaluationPeriods", I),
      m("DatapointsToAlarm", I),
      m("Threshold", N),
      m("ComparisonOperator", TOK),
      m("TreatMissingData", TOK),
      m("ActionsEnabled", B),
      m("AlarmActions[]", ARN),
      m("InsufficientDataActions[]", ARN),
      m("OKActions[]", ARN),
      m("AlarmConfigurationUpdatedTimestamp", TS),
      u("AlarmName"),
      u("AlarmDescription"),
      v("StateValue", E("OK", "ALARM", "INSUFFICIENT_DATA")),
      v("StateUpdatedTimestamp", TS),
    ],
  },
  "sm.resource_policy": {
    type: "AWS::SecretsManager::ResourcePolicy",
    stableId: get("ARN"),
    arn: get("ARN"),
    fields: [m("ARN", ARN), m("ResourcePolicy", POLICY), u("Name")],
  },
  // The resource-policy collector: the listing's projection merged with the resource's own policy.
  "lambda.function": {
    type: "AWS::Lambda::Function",
    stableId: get("Arn"),
    arn: get("Arn"),
    fields: [
      m("Arn", ARN),
      m("Role", ARN),
      m("Runtime", TOK),
      m("PackageType", E("Zip", "Image")),
      ...resourcePolicy(),
      u("Name"),
    ],
  },
  "sqs.queue": {
    type: "AWS::SQS::Queue",
    stableId: get("Arn"),
    arn: get("Arn"),
    fields: [m("Arn", ARN), ...resourcePolicy(), u("Name")],
  },
  "sns.topic": {
    type: "AWS::SNS::Topic",
    stableId: get("Arn"),
    arn: get("Arn"),
    fields: [m("Arn", ARN), ...resourcePolicy(), u("Name")],
  },
  "ecr.repository": {
    type: "AWS::ECR::Repository",
    stableId: get("Arn"),
    arn: get("Arn"),
    fields: [
      m("Arn", ARN),
      m("RegistryId", ACCT),
      m("ImageTagMutability", E("MUTABLE", "IMMUTABLE", "MUTABLE_WITH_EXCLUSION", "IMMUTABLE_WITH_EXCLUSION")),
      m("ScanOnPush", B),
      m("CreatedAt", TS),
      ...resourcePolicy(),
      u("Name"),
    ],
  },
  "backup.vault": {
    type: "AWS::Backup::BackupVault",
    stableId: get("Arn"),
    arn: get("Arn"),
    fields: [m("Arn", ARN), m("Locked", B), ...resourcePolicy(), u("Name")],
  },
  "accessanalyzer.inventory": {
    type: "Wardensec::AccessAnalyzer::Inventory",
    stableId: (raw) => `analyzers-${raw.page}`,
    fields: [
      m("active_external", I),
      m("external", I),
      m("unused", I),
      m("internal", I),
      m("complete", B),
      m("classified", B),
    ],
  },
  "config.region": {
    type: "Wardensec::Config::Region",
    stableId: () => "config",
    fields: [m("recording_state", E("absent", "stopped", "recording", "unread")), m("recorders", I)],
  },
  // The other Config records (collectors/aws/config.ts, joined by run/pages/config.ts). The recorder's status
  // rides on the recorder item (`recording`, `last_status`); the error text never leaves the collector.
  "config.recorder": {
    type: "AWS::Config::ConfigurationRecorder",
    stableId: get("name"),
    fields: [
      m("roleARN", ARN),
      m("recordingGroup.allSupported", B),
      m("recordingGroup.includeGlobalResourceTypes", B),
      m("recordingGroup.resourceTypesCount", I),
      m("recordingGroup.exclusionsCount", I),
      m("recordingGroup.exclusionsOtherCount", I),
      m(
        "recordingGroup.strategy",
        E("ALL_SUPPORTED_RESOURCE_TYPES", "INCLUSION_BY_RESOURCE_TYPES", "EXCLUSION_BY_RESOURCE_TYPES"),
      ),
      m("recordingFrequency", E("CONTINUOUS", "DAILY")),
      m("StatusRead", E("present", "absent")),
      m("recording", B),
      m("lastStatus", E("PENDING", "SUCCESS", "FAILURE", "NOT_APPLICABLE")),
      m("lastErrorCode", TOK),
      v("lastStartTime", TS),
      v("lastStopTime", TS),
      v("lastStatusChangeTime", TS),
      u("name"),
    ],
  },
  "config.delivery": {
    type: "AWS::Config::DeliveryChannel",
    stableId: get("name"),
    fields: [
      m("s3BucketName", ID),
      m("s3KmsKeyArn", ARN),
      m("snsTopicARN", ARN),
      m("deliveryFrequency", TOK),
      u("name"),
    ],
  },
  // the AI and agent surface (collectors/aws/ai-surface.ts, joined by run/pages/ai-surface.ts). The tooling class is a
  // closed enum derived from function, handler or layer names; the URL address and its CORS origins never leave.
  "ai.endpoint": {
    type: "AWS::Lambda::Url",
    stableId: get("Arn"),
    arn: get("Arn"),
    fields: [
      m("Arn", ARN),
      m("Tooling", E("model-server", "mcp-server", "agent-builder", "agent-ui", "notebook", "ml-platform")),
      m("AuthType", E("NONE", "AWS_IAM")),
      m("CorsOpen", B),
    ],
  },
  // the secrets collector (collectors/aws/secrets.ts).
  "secretsmanager.secret": {
    type: "AWS::SecretsManager::Secret",
    stableId: get("Arn"),
    arn: get("Arn"),
    fields: [
      m("Arn", ARN),
      m("SecretNamed", B),
      m("TokenNamed", B),
      m("RecoveryNamed", B),
      m("CustomKey", B),
      m("KmsKeyArn", ARN),
      m("RotationEnabled", B),
      m("RotationDays", I),
      m("RotationLambdaArn", ARN),
      v("LastRotatedDate", TS),
      v("LastChangedDate", TS),
      v("LastAccessedDate", TS),
      m("CreatedDate", TS),
      m("ServiceManaged", B),
      m("Replica", B),
      ...resourcePolicy(),
      u("Name"),
    ],
  },
  "ssm.parameter": {
    type: "AWS::SSM::Parameter",
    stableId: get("Arn"),
    arn: get("Arn"),
    fields: [
      m("Arn", ARN),
      m("Type", E("String", "StringList", "SecureString")),
      m("Tier", E("Standard", "Advanced", "Intelligent-Tiering")),
      m("DataType", E("text", "aws:ec2:image")),
      m("SecretNamed", B),
      m("TokenNamed", B),
      m("RecoveryNamed", B),
      m("CustomKey", B),
      m("KmsKeyArn", ARN),
      m("HasExpiration", B),
      v("LastModifiedDate", TS),
      m("LastModifiedUser", ARN),
      u("Name"),
    ],
  },
  // the cicd-identity collector's two kinds (collectors/aws/cicd-identity.ts, joined by run/pages/cicd-identity.ts).
  "cicd.project": {
    type: "AWS::CodeBuild::Project",
    stableId: get("arn"),
    arn: get("arn"),
    fields: [
      m("serviceRole", ARN),
      m(
        "sourceType",
        E(
          "CODECOMMIT",
          "CODEPIPELINE",
          "GITHUB",
          "GITHUB_ENTERPRISE",
          "GITLAB",
          "GITLAB_SELF_MANAGED",
          "BITBUCKET",
          "S3",
          "NO_SOURCE",
        ),
      ),
      m("sourceAuthType", E("OAUTH", "BASIC_AUTH", "PERSONAL_ACCESS_TOKEN", "CODECONNECTIONS", "SECRETS_MANAGER")),
      m("buildspecInline", B),
      m("environmentType", TOK),
      m("imageKind", E("managed", "custom")),
      m("privilegedMode", B),
      m("envPlaintext", I),
      m("envParameterStore", I),
      m("envSecretsManager", I),
      m("envSecretNamed", I),
      m("visibility", E("PUBLIC_READ", "PRIVATE")),
      m("badgeEnabled", B),
      m("webhook", B),
      m("webhookGroups", I),
      m(
        "webhookEvents[]",
        E(
          "PUSH",
          "PULL_REQUEST_CREATED",
          "PULL_REQUEST_UPDATED",
          "PULL_REQUEST_REOPENED",
          "PULL_REQUEST_MERGED",
          "PULL_REQUEST_CLOSED",
          "RELEASED",
          "PRERELEASED",
          "WORKFLOW_JOB_QUEUED",
        ),
      ),
      m("webhookUntrustedEvents", B),
      m("webhookActorGated", B),
      u("name"),
    ],
  },
  "cicd.source_credential": {
    type: "AWS::CodeBuild::SourceCredential",
    stableId: get("arn"),
    arn: get("arn"),
    fields: [
      m(
        "serverType",
        E(
          "CODECOMMIT",
          "CODEPIPELINE",
          "GITHUB",
          "GITHUB_ENTERPRISE",
          "GITLAB",
          "GITLAB_SELF_MANAGED",
          "BITBUCKET",
          "S3",
          "NO_SOURCE",
        ),
      ),
      m("authType", E("OAUTH", "BASIC_AUTH", "PERSONAL_ACCESS_TOKEN", "CODECONNECTIONS", "SECRETS_MANAGER")),
    ],
  },
  // the cognito collector's user pool (collectors/aws/cognito-pools.ts, joined by run/pages/cognito.ts).
  "cognito.pool": {
    type: "AWS::Cognito::UserPool",
    stableId: get("arn"),
    arn: get("arn"),
    fields: [
      m("mfaConfiguration", E("OFF", "ON", "OPTIONAL")),
      m("selfSignup", B),
      m("autoVerifiedAttributes", I),
      m("passwordMinLength", I),
      m("passwordRequiredClasses", I),
      m("deletionProtection", E("ACTIVE", "INACTIVE")),
      m("clientsRead", B),
      m("clients[].secretSet", B),
      m("clients[].passwordFlow", B),
      m("clients[].passwordFlows[]", E("ALLOW_USER_PASSWORD_AUTH", "ALLOW_ADMIN_USER_PASSWORD_AUTH")),
      m("clients[].preventUserExistenceErrors", E("ENABLED", "LEGACY", "UNSET")),
      u("name"),
    ],
  },
  // the identity-center collector's six kinds (collectors/aws/identity-center.ts, joined by
  // run/pages/identity-center.ts).
  "identitycenter.instance": {
    type: "AWS::SSO::Instance",
    stableId: get("arn"),
    arn: get("arn"),
    fields: [m("ownerAccountId", ACCT), m("status", E("CREATE_IN_PROGRESS", "DELETE_IN_PROGRESS", "ACTIVE"))],
  },
  "identitycenter.permission_set": {
    type: "AWS::SSO::PermissionSet",
    stableId: get("permissionSetArn"),
    arn: get("permissionSetArn"),
    fields: [
      m("permissionSetArn", ARN),
      m("instanceArn", ARN),
      m("sessionDurationSeconds", I),
      m("relayState", B),
      u("name"),
    ],
  },
  "identitycenter.permission_policies": {
    type: "AWS::SSO::PermissionSetPolicies",
    stableId: get("permissionSetArn"),
    fields: [
      m("permissionSetArn", ARN),
      m("managedPolicies[]", ARN),
      m("customerManagedCount", I),
      m("inlinePresent", B),
      m("inlineAdmin", B),
      m("inlineWildcardAction", B),
    ],
  },
  "identitycenter.assignment": {
    type: "AWS::SSO::Assignment",
    stableId: get("key"),
    fields: [
      m("accountId", ACCT),
      m("permissionSetArn", ARN),
      m("principalType", E("USER", "GROUP")),
      m("principalId", { t: "id", re: /^([0-9a-f]{10}-)?[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i }),
    ],
  },
  "rolesanywhere.trust_anchor": {
    type: "AWS::RolesAnywhere::TrustAnchor",
    stableId: get("arn"),
    arn: get("arn"),
    fields: [
      m("enabled", B),
      m("sourceType", E("AWS_ACM_PCA", "CERTIFICATE_BUNDLE", "SELF_SIGNED_REPOSITORY")),
      u("name"),
    ],
  },
  "rolesanywhere.profile": {
    type: "AWS::RolesAnywhere::Profile",
    stableId: get("arn"),
    arn: get("arn"),
    fields: [
      m("enabled", B),
      m("roleArns[]", ARN),
      m("durationSeconds", I),
      m("requireInstanceProperties", B),
      m("sessionPolicy", B),
      m("managedPolicyCount", I),
      u("name"),
    ],
  },
  // the elb collector's load balancer (collectors/aws/elb.ts): its scheme and guards, its listeners, and the targets of its
  // target groups by kind. Ids and ARNs are keyed so a rule joins them to instances, addresses and functions.
  "elb.load_balancer": {
    type: "AWS::ElasticLoadBalancingV2::LoadBalancer",
    stableId: get("arn"),
    arn: get("arn"),
    fields: [
      m("type", E("application", "network", "gateway")),
      m("scheme", E("internet-facing", "internal")),
      m("state", TOK),
      m("securityGroups[]", ID),
      m("listeners[].arn", ARN),
      m("listeners[].port", I),
      m("listeners[].protocol", TOK),
      m("listeners[].sslPolicy", TOK),
      m("listeners[].certificateArns[]", ARN),
      // The described key algorithm and expiry of each referenced certificate, read by the elb collector.
      m("certificates[].arn", ARN),
      m("certificates[].keyAlgorithm", TOK),
      m("certificates[].notAfter", TS),
      m("certificates[].read", B),
      m("listenersRead", B),
      m("targetsRead", B),
      m("instanceTargets[]", ID),
      m("ipTargets[]", ID),
      m("ipTargetPaths[].address", ID),
      m("ipTargetPaths[].vpc", ID),
      m("ipTargetPaths[].port", I),
      m("ipTargetPaths[].listener", ARN),
      m("lambdaTargets[]", ARN),
      m("balancerTargets[]", ARN),
      // The load balancer behind a network load balancer: the listener that leads to it, and the port it is reached on.
      v("balancerTargetPaths[].balancer", ARN),
      v("balancerTargetPaths[].port", I),
      v("balancerTargetPaths[].listener", ARN),
      v("dnsName", ID),
      v("vpc", ID),
      v("nodePortTargets[].group", ARN),
      v("nodePortTargets[].listener", ARN),
      v("nodePortTargets[].instance", ID),
      v("nodePortTargets[].listenerPort", I),
      v("nodePortTargets[].protocol", E("TCP", "UDP")),
      v("nodePortTargets[].port", I),
      v("nodePortTargets[].preserveClientIp", B),
      v("nodePortTargets[].attributeReason", TOK),
    ],
  },
  // API deployment, default entry point and unauthenticated routes to functions, listeners, load balancers, Cloud Map
  // services (whose members are not read) and unresolved REST VPC links.
  "apigw.api": {
    type: "AWS::ApiGateway::RestApi",
    stableId: get("key"),
    fields: [
      m("apiType", E("rest", "http", "websocket")),
      m("endpointType", E("EDGE", "REGIONAL", "PRIVATE")),
      m("executeApiDisabled", B),
      m("securityPolicy", TOK),
      m("stageCount", I),
      m("stagesRead", B),
      m("targetsRead", B),
      m("openLambdaTargets[]", ARN),
      m("openListenerTargets[]", ARN),
      m("openBalancerTargets[]", ARN),
      m("openRestVpcLink", B),
      m("openDiscoveryTarget", B),
      // The version or alias each open method or route names, beside the function in openLambdaTargets.
      v("openLambdaRoutes[].function", ARN),
      v("openLambdaRoutes[].qualifier", E("latest", "version", "alias")),
      v("openLambdaRoutes[].target", ARN),
      // Custom domains mapped to this API, read by the apigateway collector; the domain name is a joined name only.
      m("customDomains[].domain", NAMED),
      m("customDomains[].securityPolicy", TOK),
      m("customDomains[].certificateArn", ARN),
      m("customDomains[].endpointType", E("EDGE", "REGIONAL")),
      m("domainRead", E("ok", "failed", "truncated", "skipped")),
      u("key"),
    ],
  },
  // the cloudhsm collector's cluster (collectors/aws/cloudhsm.ts, joined by run/pages/cloudhsm.ts). Closed enums,
  // booleans and counts; the cluster id is the stable id and a display handle, never a label.
  "cloudhsm.cluster": {
    type: "AWS::CloudHSM::Cluster",
    stableId: get("arn"),
    arn: get("arn"),
    fields: [
      m(
        "state",
        E(
          "CREATE_IN_PROGRESS",
          "UNINITIALIZED",
          "INITIALIZE_IN_PROGRESS",
          "INITIALIZED",
          "ACTIVE",
          "UPDATE_IN_PROGRESS",
          "DELETE_IN_PROGRESS",
          "DELETED",
          "DEGRADED",
        ),
      ),
      m("hsmType", TOK),
      m("mode", E("FIPS", "NON_FIPS")),
      m("networkType", E("IPV4", "DUALSTACK")),
      m("hsmCount", I),
      m("hsmActive", I),
      m("backupRetentionDays", I),
      m("fromBackup", B),
      u("clusterId"),
    ],
  },
  // the account contacts collector's security contact (collectors/aws/account-contacts.ts, joined by
  // run/pages/account-contacts.ts).
  "account.contact": {
    type: "AWS::Account::AlternateContact",
    stableId: get("contactType"),
    fields: [m("contactType", E("SECURITY")), m("state", E("set", "unset"))],
  },
  // 4.1, 4.8: the vulnerability inventory.
  "sw.package": {
    type: "Wardensec::Software::Package",
    stableId: get("key"),
    fields: [
      m("resource", NAMED),
      m("purl.ecosystem", E(...ECOSYSTEMS)),
      m("purl.distro", TOK),
      m("purl.name", NAMED),
      m("purl.version", NAMED),
      m("purl.repository_url", NAMED),
      m("purl.file_owner", NAMED),
      m("fixed_version", NAMED),
      m("source", E(...PACKAGE_SOURCES)),
      m("reported_by", E(...PACKAGE_REPORTERS)),
      m("lambda_modified_at", TS),
      v("captured_at", TS),
    ],
  },
  "sw.platform": {
    type: "Wardensec::Software::Platform",
    stableId: (raw) =>
      typeof raw.resource === "string" && typeof raw.identity_class === "string" && typeof raw.name === "string"
        ? `${raw.resource}\u0000${raw.identity_class}\u0000${raw.name}`
        : undefined,
    fields: [
      m("resource", NAMED),
      m("identity_class", E(...PLATFORM_IDENTITY_CLASSES)),
      m("name", TOK),
      m("version", TOK),
      m("version_reported", NAMED),
      m("reported_by", E(...PACKAGE_REPORTERS)),
    ],
  },
  "sw.image": {
    type: "Wardensec::Software::Image",
    stableId: get("digest"),
    fields: [
      m("digest", TOK),
      u("ref"),
      m("registry_class", E(...IMAGE_REGISTRY_CLASSES)),
      m("pushed_at", TS),
      m("scan_status", TOK),
      m("scan_completed_at", TS),
      m("running_in[]", NAMED),
      m("ecs_tasks[].task", ARN),
      m("ecs_tasks[].cluster", ARN),
      m("ecs_tasks[].created_at", TS),
      m("ecs_tasks[].runtime_ids[]", ID),
      m("ecs_tasks[].eni", ID),
      m("ecs_tasks[].task_role_h", TOK),
      v("last_pull", TS),
    ],
  },
  // 4.9: Amazon Inspector.
  "insp.status": {
    type: "Wardensec::Inspector::Status",
    stableId: get("key"),
    fields: [
      m("account", ACCT),
      m("state", E(...SERVICE_STATES)),
      m("ec2", E(...SERVICE_STATES)),
      m("ecr", E(...SERVICE_STATES)),
      m("lambda", E(...SERVICE_STATES)),
      m("lambda_code", E(...SERVICE_STATES)),
      m("error_code", TOK),
      m("ec2_scan_mode", TOK),
      m("ecr_rescan", TOK),
      m("delegated_admin", ACCT),
      m("delegated_status", TOK),
    ],
  },
  "insp.coverage": {
    type: "Wardensec::Inspector::Coverage",
    stableId: get("key"),
    fields: [
      m("account", ACCT),
      m("resource", NAMED),
      m("resource_type", E(...RESOURCE_TYPES)),
      m("scan_type", E(...SCAN_TYPES)),
      m("scan_status", E(...COVERAGE_STATUSES)),
      m("reason", E(...INSPECTOR_SCAN_REASONS, "OTHER")),
      v("last_scanned_at", TS),
      m("scan_mode", TOK),
      m("lambda_runtime", TOK),
      m("lambda_layers[]", NAMED),
    ],
  },
  "insp.filter": {
    type: "Wardensec::Inspector::Filter",
    stableId: get("key"),
    fields: [
      m("owner", ACCT),
      m("name", NAMED),
      m("action", E(...FILTER_ACTIONS)),
      m("criteria_keys[]", TOK),
      v("created_at", TS),
      v("updated_at", TS),
    ],
  },
  "insp.finding": {
    type: "Wardensec::Inspector::Finding",
    stableId: get("key"),
    fields: [
      m("account", ACCT),
      m("type", E(...FINDING_TYPES, "OTHER")),
      m("status", E(...FINDING_STATUSES)),
      m("severity", E(...SEVERITIES)),
      m("vuln_id", TOK),
      m("resource", NAMED),
      m("resource_type", E(...RESOURCE_TYPES)),
      m("region", TOK),
      m("exploit_available", E(...YES_NO)),
      m("fix_available", E(...FIX_AVAILABLE)),
      v("epss", N),
      v("inspector_score", N),
      m("network_reachable", B),
      m("port_from", I),
      m("port_to", I),
      m("protocol", E(...PROTOCOLS)),
      m("detector", NAMED),
      m("code_impact", E("takeover", "partial", "unknown")),
      v("first_observed_at", TS),
      v("last_observed_at", TS),
      v("updated_at", TS),
      v("in_use_count", I),
      v("last_in_use_at", TS),
      m("package_keys[]", NAMED),
      m("closure.basis", E(...CLOSURE_BASES)),
      m("closure.scan_status", E(...COVERAGE_STATUSES)),
      m("closure.reason", E(...INSPECTOR_SCAN_REASONS, "OTHER")),
      v("closure.last_scanned_at", TS),
    ],
  },
  // synthetic-secret fixture: pushed through the projector each run; the projector must reject it.
  canary: {
    type: "Wardensec::Canary",
    stableId: get("id"),
    fields: [m("seeded", B), m("nonce", DIGEST), content("value"), u("label")],
  },
};
