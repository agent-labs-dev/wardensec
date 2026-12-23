import { B, E, type FieldSpec, I, ID, NAMED, TOK, type TrustedSpec } from "./kind-fields.js";

// IAM posture normalisation helpers keep unread or malformed policy lists distinct from omitted optional fields.
// Keeping these field builders beside the main registry ensures the credential report, user, group, and organization
// root posture checks enforce complete ISO timestamps and unambiguous policy inventories without inflating the main
// evidence-kind table.
export const IAM_TS: TrustedSpec = { t: "timestamp", completeIso: true };
export const IAM_SLOT_TS: TrustedSpec = { ...IAM_TS, notApplicable: true };

function iamPolicyListPresent(value: unknown, member: string): boolean {
  return (
    value === undefined ||
    (Array.isArray(value) &&
      value.every((entry: unknown) => {
        if (typeof entry !== "object" || entry === null || Array.isArray(entry)) return false;
        const leaf = (entry as Record<string, unknown>)[member];
        return member === "PolicyArn" ? typeof leaf === "string" && leaf !== "" : leaf != null;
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

export const iamUserPostureFields = (): FieldSpec[] => [
  {
    path: "BoundaryAttachmentComplete",
    cls: "volatile",
    spec: B,
    from: (raw) => raw.PermissionsBoundary === undefined || typeof boundaryArn(raw) === "string",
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
