import { AccountId, type EvidenceKind, type JsonValue, KeyedHash, Token } from "../model/index.js";
import { B, E, type FieldSpec, I, ID, NAMED, TOK, type TrustedSpec } from "./kind-fields.js";

// IAM posture normalisation helpers keep unread or malformed policy lists distinct from omitted optional fields.
// Keeping these field builders beside the main registry ensures the credential report, user, group, and organization
// root posture checks enforce complete ISO timestamps and unambiguous policy inventories without inflating the main
// evidence-kind table.
export const IAM_TS: TrustedSpec = { t: "timestamp", completeIso: true };
export const IAM_SLOT_TS: TrustedSpec = { ...IAM_TS, notApplicable: true };

const PROFILE_ARN = /^arn:aws(?:-[a-z]+)*:iam::[0-9]{12}:instance-profile\/(?:[!-~]+\/)?[A-Za-z0-9_+=,.@-]{1,128}$/;
export const INSTANCE_PROFILE_ARN: TrustedSpec = { t: "arn", re: PROFILE_ARN };

// Text of spaces alone names nothing, and its hash would read as a device, a policy or a boundary that is there.
const NAMES_SOMETHING = /\S/;
export const DEVICE_SERIAL: TrustedSpec = { t: "id", re: NAMES_SOMETHING };
export const POLICY_ARN: TrustedSpec = { t: "arn", re: NAMES_SOMETHING };
const namesSomething = (value: unknown): boolean => typeof value === "string" && NAMES_SOMETHING.test(value);

function iamPolicyListPresent(value: unknown, member: string): boolean {
  return (
    value === undefined ||
    (Array.isArray(value) &&
      value.every((entry: unknown) => {
        if (typeof entry !== "object" || entry === null || Array.isArray(entry)) return false;
        const leaf = (entry as Record<string, unknown>)[member];
        return member === "PolicyArn" ? namesSomething(leaf) : leaf != null;
      }))
  );
}

export function iamGroupName(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9+=,.@_-]{1,128}$/.test(value);
}

function boundaryArn(raw: Record<string, unknown>): unknown {
  const pb = raw.PermissionsBoundary;
  return typeof pb === "object" && pb !== null && !Array.isArray(pb)
    ? (pb as Record<string, unknown>).PermissionsBoundaryArn
    : undefined;
}

function boundaryPresent(raw: Record<string, unknown>): boolean {
  return raw.PermissionsBoundary === undefined || namesSomething(boundaryArn(raw));
}

// The lists an identity's grants, devices and profiles come in, and the name each is stored under.
const GROUP_NAMES = "GroupList";
const IDENTITY_LISTS: Partial<Record<EvidenceKind, readonly string[]>> = {
  "iam.user": ["AttachedManagedPolicies", "UserPolicyList", "MFADevices", GROUP_NAMES],
  "iam.role": ["AttachedManagedPolicies", "RolePolicyList", "InstanceProfileList"],
  "iam.group": ["AttachedManagedPolicies", "GroupPolicyList"],
};

// Material omits an empty list, so what could not be read must not be omitted too: a list or a boundary that is not one,
// and an entry nothing was kept of, are stored as null. A rule then reads a fresh record as it reads a saved one.
export function keepUnreadMembers(
  kind: EvidenceKind,
  raw: Record<string, unknown>,
  material: Record<string, JsonValue>,
): void {
  const lists = IDENTITY_LISTS[kind];
  if (lists === undefined) return;
  for (const name of lists) {
    const given = raw[name];
    if (given === undefined) continue;
    const at = name === GROUP_NAMES ? `${name}_h` : name;
    if (!Array.isArray(given)) {
      material[at] = null;
      continue;
    }
    const stored = material[at];
    const kept: JsonValue[] = Array.isArray(stored) ? stored : [];
    // Group names are filtered before they are stored, so their places do not match.
    if (name === GROUP_NAMES) kept.push(...given.filter((group) => !iamGroupName(group)).map(() => null));
    else for (let i = 0; i < given.length; i++) kept[i] ??= null;
    if (kept.length > 0) material[at] = kept;
  }
  if (kind !== "iam.group" && raw.PermissionsBoundary !== undefined) material.PermissionsBoundary ??= null;
}

export const iamUserPostureFields = (): FieldSpec[] => [
  {
    // Whether the ARN ends in the name alone, as `user/${aws:username}` does.
    path: "AtRootPath",
    cls: "volatile",
    spec: B,
    from: (raw) => (typeof raw.Arn === "string" ? /:user\/[^/]+$/.test(raw.Arn) : undefined),
  },
  {
    path: "BoundaryAttachmentComplete",
    cls: "volatile",
    spec: B,
    from: boundaryPresent,
  },
  {
    path: "PolicyInventoryComplete",
    cls: "volatile",
    spec: B,
    from: (raw) =>
      iamPolicyListPresent(raw.AttachedManagedPolicies, "PolicyArn") &&
      iamPolicyListPresent(raw.UserPolicyList, "PolicyDocument"),
  },
];

export const iamUserGroupFields = (): FieldSpec[] => [
  {
    path: "GroupMembershipComplete",
    cls: "volatile",
    spec: B,
    from: (raw) => raw.GroupList === undefined || (Array.isArray(raw.GroupList) && raw.GroupList.every(iamGroupName)),
  },
  {
    path: "GroupList[]",
    cls: "material",
    spec: NAMED,
    from: (raw) => (Array.isArray(raw.GroupList) ? raw.GroupList.filter(iamGroupName) : undefined),
  },
];

export const iamGroupPostureFields = (): FieldSpec[] => [
  {
    path: "PolicyInventoryComplete",
    cls: "volatile",
    spec: B,
    from: (raw) =>
      iamPolicyListPresent(raw.AttachedManagedPolicies, "PolicyArn") &&
      iamPolicyListPresent(raw.GroupPolicyList, "PolicyDocument"),
  },
];

// The policies an identity holds, where losing any piece leaves a document that still reads as a shorter one. A role
// carries the inventory mark only when it is false: PolicyDocumentsComplete speaks for its trust as well.
const HELD_POLICIES: Partial<Record<EvidenceKind, RegExp>> = {
  "iam.user": /^material\.(?:AttachedManagedPolicies|UserPolicyList)\b/,
  "iam.role": /^material\.(?:AttachedManagedPolicies|RolePolicyList)\b/,
  "iam.group": /^material\.(?:AttachedManagedPolicies|GroupPolicyList)\b/,
};

export function markLostPolicies(
  kind: EvidenceKind,
  volatile: Record<string, JsonValue>,
  dropped: readonly string[],
): void {
  const held = HELD_POLICIES[kind];
  if (held !== undefined && dropped.some((path) => held.test(path))) volatile.PolicyInventoryComplete = false;
}

// Said of every record that holds an identity's policies: what each entry names is stored beside it, and a short ARN was
// completed before it was hashed. A record of before says none of it, and its hashes cannot be read back.
const HOLDS_POLICIES: ReadonlySet<EvidenceKind> = new Set(["iam.user", "iam.role", "iam.group", "iam.policy"]);
export const ENTRIES_READ = "PolicyEntriesRead";
export function markPolicyEntries(kind: EvidenceKind, volatile: Record<string, JsonValue>): void {
  if (HOLDS_POLICIES.has(kind)) volatile[ENTRIES_READ] = true;
}

// Policy evidence a role or a managed policy can lose: a field the normaliser refused, at any depth.
const POLICY_EVIDENCE: Partial<Record<EvidenceKind, RegExp>> = {
  "iam.role": /^material\.(?:AssumeRolePolicyDocument|AttachedManagedPolicies|RolePolicyList|PermissionsBoundary)\b/,
  "iam.policy": /^material\.(?:DefaultVersionId|PolicyVersionList)\b/,
};

const treeOf = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : {};

// What a document is for: a grant names resources and no principal, a trust names principals and no resource.
type PolicyDocumentUse = "identity" | "trust";

type Check = (value: unknown) => boolean;

// The actions a statement may name. The normaliser refuses any other text.
export const POLICY_ACTION = /^(\*|[a-zA-Z0-9*?.-]+:[A-Za-z0-9*?]+)$/;

const isAction: Check = (v) => typeof v === "string" && POLICY_ACTION.test(v);
const isHash: Check = (v) => KeyedHash.safeParse(v).success;
const isToken: Check = (v) => Token.safeParse(v).success;
// A resource as it is stored: a star, a keyed hash, or a keyed hash marked as a pattern.
const isEntry: Check = (v) => typeof v === "string" && (v === "*" || isHash(v.replace(/^wild:/, "")));

const optional = (value: unknown, ok: Check): boolean => value === undefined || ok(value);
const filled = (value: unknown, ok: Check): boolean => Array.isArray(value) && value.length > 0 && value.every(ok);

// A principal whose text names no account, identity, provider or service is one no rule can place. Of the AWS entries
// only a unique id stands without an account: a root, role, user or session that names none could be anybody's.
const AWS_KINDS: ReadonlySet<unknown> = new Set(["root", "role", "user", "assumed_role", "account", "other"]);
const FEDERATED_KINDS: ReadonlySet<unknown> = new Set(["oidc", "saml", "web_identity", "service"]);
const PRINCIPAL_ENTRY: Readonly<Record<string, Check>> = {
  AWS: (v) => {
    const { h, kind, account } = treeOf(v);
    const placed = AccountId.safeParse(account).success;
    return isHash(h) && (kind === "id" ? placed || account === null : placed && AWS_KINDS.has(kind));
  },
  Federated: (v) => {
    const { h, kind, host_h } = treeOf(v);
    return isHash(h) && FEDERATED_KINDS.has(kind) && optional(host_h, isHash);
  },
  Service: isToken,
  CanonicalUser: (v) => isHash(treeOf(v).h),
};

// An S3 canonical user cannot assume a role, so a trust that names nothing else names nobody.
function principalStated(value: unknown): boolean {
  const p = treeOf(value);
  const types = Object.keys(p);
  return (
    types.some((type) => type !== "CanonicalUser") &&
    types.every((type) => {
      const entry = Object.hasOwn(PRINCIPAL_ENTRY, type) ? PRINCIPAL_ENTRY[type] : undefined;
      return entry === undefined ? type === "Any" && p.Any === true : filled(p[type], entry);
    })
  );
}

const CONDITION_WORDS: ReadonlySet<unknown> = new Set(["true", "false", "NONE", "AWS_IAM"]);
function conditionStated(value: unknown): boolean {
  const { op, key, values, key_prefix_h, arn_scope } = treeOf(value);
  return (
    isToken(op) &&
    isToken(key) &&
    filled(values, (v) => typeof v === "boolean" || Number.isFinite(v) || CONDITION_WORDS.has(v) || isEntry(v)) &&
    optional(key_prefix_h, isHash) &&
    optional(arn_scope, (v) => typeof v === "string")
  );
}

function statementStated(value: unknown, use: PolicyDocumentUse): boolean {
  const st = treeOf(value);
  // Exactly one of the member and its Not form, with at least one entry and none that is malformed.
  const one = (member: string, ok: Check): boolean => {
    const not = `Not${member}`;
    return st[member] === undefined ? filled(st[not], ok) : st[not] === undefined && filled(st[member], ok);
  };
  const none = (member: string): boolean => st[member] === undefined && st[`Not${member}`] === undefined;
  return (
    (st.Effect === "Allow" || st.Effect === "Deny") &&
    optional(st.incomplete, (v) => v === false) &&
    one("Action", isAction) &&
    optional(st.Condition, (v) => filled(v, conditionStated)) &&
    (use === "trust"
      ? none("Resource") && st.NotPrincipal === undefined && principalStated(st.Principal)
      : none("Principal") && one("Resource", isEntry))
  );
}

export function documentStated(document: unknown, use: PolicyDocumentUse): boolean {
  const { Version, Statement } = treeOf(document);
  return optional(Version, isToken) && filled(Statement, (st) => statementStated(st, use));
}

// The lists and the boundary a role's material holds beside its documents, each in the form it is stored in. An absent
// one is an empty one that left no key; anything else in its place is a grant or a cap nobody has read.
// AWS's own policies are the only ARNs stored as they are; any other is its keyed hash.
const AWS_POLICY_ARN = /^arn:aws(?:-[a-z]+)*:iam::aws:policy\/[!-~]+$/;
const policyNamed = (tree: Record<string, unknown>, member: string): boolean => {
  const [plain, hash] = [tree[member], tree[`${member}_h`]];
  return plain === undefined ? isHash(hash) : typeof plain === "string" && AWS_POLICY_ARN.test(plain);
};
const profileNamed: Check = (v) => {
  const { Arn, Arn_h } = treeOf(v);
  return Arn === undefined && isHash(Arn_h);
};
function roleListsStated(material: Record<string, unknown>): boolean {
  const list = (value: unknown, ok: Check): boolean => optional(value, (v) => Array.isArray(v) && v.every(ok));
  return (
    list(material.RolePolicyList, (p) => documentStated(treeOf(p).PolicyDocument, "identity")) &&
    list(material.AttachedManagedPolicies, (p) => policyNamed(treeOf(p), "PolicyArn")) &&
    list(material.InstanceProfileList, profileNamed) &&
    optional(material.PermissionsBoundary, (b) => policyNamed(treeOf(b), "PermissionsBoundaryArn"))
  );
}

const rawProfileNamed: Check = (v) => {
  const { Arn } = treeOf(v);
  return typeof Arn === "string" && PROFILE_ARN.test(Arn);
};

// Whether a role's or a policy's material says in full what it grants. The normaliser asks before it marks a record and
// a rule asks again of the record it reads back, so neither is judged on easier terms. Every stored version counts: one
// call puts an older one in force.
export function policyDocumentsStated(kind: EvidenceKind, material: Record<string, unknown>): boolean {
  if (kind === "iam.policy")
    return filled(material.PolicyVersionList, (v) => documentStated(treeOf(v).Document, "identity"));
  return kind === "iam.role" && documentStated(material.AssumeRolePolicyDocument, "trust") && roleListsStated(material);
}

// True only when every policy document the item carries was returned and kept whole. Material cannot say so itself: it
// omits an empty list and a missing one alike, and a refused field leaves no trace there. The record carries the answer
// because a later run judges it again without the raw item.
export function policyDocumentsComplete(
  kind: EvidenceKind,
  raw: Record<string, unknown>,
  material: Record<string, unknown>,
  dropped: readonly string[],
): boolean {
  const evidence = POLICY_EVIDENCE[kind];
  if (evidence === undefined || dropped.some((path) => evidence.test(path))) return false;
  if (!policyDocumentsStated(kind, material)) return false;
  if (kind === "iam.policy")
    return (
      raw.IamJoinAmbiguous !== true &&
      Array.isArray(raw.PolicyVersionList) &&
      iamPolicyListPresent(raw.PolicyVersionList, "Document")
    );
  return (
    Array.isArray(raw.AttachedManagedPolicies) &&
    iamPolicyListPresent(raw.AttachedManagedPolicies, "PolicyArn") &&
    Array.isArray(raw.RolePolicyList) &&
    iamPolicyListPresent(raw.RolePolicyList, "PolicyDocument") &&
    optional(raw.InstanceProfileList, (v) => Array.isArray(v) && v.every(rawProfileNamed)) &&
    boundaryPresent(raw)
  );
}

export const orgRootPostureFields = (): FieldSpec[] => [
  { path: "PolicyRootsRead", cls: "material", spec: B },
  { path: "RootId", cls: "material", spec: ID },
  { path: "RootPolicyTypes[].Type", cls: "material", spec: TOK },
  { path: "RootPolicyTypes[].Status", cls: "material", spec: E("ENABLED", "PENDING_ENABLE", "PENDING_DISABLE") },
  { path: "ScpInventoryRead", cls: "material", spec: B },
  { path: "ListedScps", cls: "material", spec: I },
];

export const iamCredentialReportCoreFields = (arn: TrustedSpec, ts: TrustedSpec): FieldSpec[] => [
  { path: "IamJoinAmbiguous", cls: "material", spec: B },
  { path: "arn", cls: "material", spec: arn },
  { path: "user_creation_time", cls: "material", spec: IAM_TS },
  { path: "GeneratedTime", cls: "volatile", spec: IAM_TS },
  { path: "password_enabled", cls: "material", spec: B },
  { path: "password_last_changed", cls: "material", spec: ts },
  { path: "password_next_rotation", cls: "material", spec: ts },
  { path: "mfa_active", cls: "material", spec: B },
  { path: "access_key_1_active", cls: "material", spec: B },
  // A missing CSV cell must count as a dropped value. Only the AWS N/A sentinel is a valid absence.
  {
    path: "access_key_1_last_rotated",
    cls: "material",
    spec: IAM_SLOT_TS,
    from: (raw) => raw.access_key_1_last_rotated ?? false,
  },
  { path: "access_key_2_active", cls: "material", spec: B },
  {
    path: "access_key_2_last_rotated",
    cls: "material",
    spec: IAM_SLOT_TS,
    from: (raw) => raw.access_key_2_last_rotated ?? false,
  },
  { path: "cert_1_active", cls: "material", spec: B },
  { path: "cert_2_active", cls: "material", spec: B },
  { path: "is_root", cls: "material", spec: B },
  { path: "root_access_keys_present", cls: "material", spec: B },
  { path: "user", cls: "untrusted" },
  { path: "password_last_used", cls: "volatile", spec: ts },
  { path: "access_key_1_last_used_date", cls: "volatile", spec: ts },
  { path: "access_key_1_last_used_region", cls: "volatile", spec: TOK },
  { path: "access_key_1_last_used_service", cls: "volatile", spec: TOK },
];
