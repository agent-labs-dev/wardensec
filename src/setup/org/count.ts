// A15's per-target policy count.

export const SCP_DIRECT_LIMIT = 5;
export const RCP_DIRECT_LIMIT = 5;

// AWS's own full-access policy has this id in every organisation.
export const FULL_ACCESS_POLICY_ID = "p-FullAWSAccess";
export const RCP_FULL_ACCESS_POLICY_ID = "p-RCPFullAWSAccess";

// What the org stack attaches directly: the hub copy of the guard and the install guard to the hub account, the member
// copy to each target OU.
export const ORG_GUARD_POLICIES = {
  hub: ["Wardensec-Guard-Hub", "Wardensec-Install-Guard"],
  ou: ["Wardensec-Guard-Member"],
} as const;

export const ORG_RESOURCE_GUARD_POLICIES = {
  hub: ["Wardensec-NoData"],
  ou: ["Wardensec-NoData"],
} as const;

export interface PolicyKind {
  readonly limit: number;
  readonly fullId: string;
  readonly fullName: string;
  readonly ours: { readonly hub: readonly string[]; readonly ou: readonly string[] };
}

export const SCP_KIND: PolicyKind = {
  limit: SCP_DIRECT_LIMIT,
  fullId: FULL_ACCESS_POLICY_ID,
  fullName: "FullAWSAccess",
  ours: ORG_GUARD_POLICIES,
};

export const RCP_KIND: PolicyKind = {
  limit: RCP_DIRECT_LIMIT,
  fullId: RCP_FULL_ACCESS_POLICY_ID,
  fullName: "RCPFullAWSAccess",
  ours: ORG_RESOURCE_GUARD_POLICIES,
};

/** One entry of ListPoliciesForTarget's `Policies` (PolicySummary). */
export interface PolicySummary {
  readonly Id: string;
  readonly Name: string;
  readonly AwsManaged?: boolean;
}

export interface TargetRead {
  readonly id: string;
  readonly policies: readonly PolicySummary[];
}

export interface TargetCount {
  readonly id: string;
  readonly kind: "account" | "ou";
  readonly attached: number;
  readonly adding: readonly string[];
  readonly total: number;
}

export interface TargetRefusal {
  readonly id: string;
  readonly kind: "account" | "ou";
  readonly attached: readonly string[];
  readonly adding: readonly string[];
  readonly total: number;
}

export type AttachmentPlan =
  | { readonly ok: true; readonly targets: readonly TargetCount[] }
  | { readonly ok: false; readonly refused: readonly TargetRefusal[] };

const ACCOUNT_ID = /^[0-9]{12}$/;
const OU_ID = /^ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}$/;
const POLICY_ID = /^p-[0-9a-zA-Z_]{8,128}$/;
const PRINTABLE_NAME = /^[ -~]{1,128}$/;

function count(
  target: TargetRead,
  kind: "account" | "ou",
  ours: readonly string[],
  type: PolicyKind,
): { counted: TargetCount; names: string[] } {
  const byId = new Map<string, string>();
  for (const p of target.policies) {
    if (typeof p?.Id !== "string" || !POLICY_ID.test(p.Id)) throw new Error(`${target.id}: a policy id is malformed`);
    if (typeof p.Name !== "string" || p.Name.length === 0) throw new Error(`${target.id}: policy ${p.Id} has no name`);
    // Organizations allows any characters in a name; only a printable one reaches the administrator's card (principle
    // 10), any other is shown by its id.
    byId.set(p.Id, PRINTABLE_NAME.test(p.Name) ? p.Name : p.Id);
  }
  const names = [...byId.values()];
  const adding = [...(byId.has(type.fullId) ? [] : [type.fullName]), ...ours.filter((n) => !names.includes(n))];
  return {
    counted: { id: target.id, kind, attached: byId.size, adding, total: byId.size + adding.length },
    names,
  };
}

/** The org stack's attachments of one type, counted per target; refused when any target would pass its limit. */
export function planGuardAttachments(
  input: { hub: TargetRead; ous: readonly TargetRead[] },
  type: PolicyKind = SCP_KIND,
): AttachmentPlan {
  if (!ACCOUNT_ID.test(input.hub.id)) throw new Error("the hub's account id is malformed");
  for (const ou of input.ous) if (!OU_ID.test(ou.id)) throw new Error(`${ou.id}: not an OU id`);
  const all = [
    count(input.hub, "account", type.ours.hub, type),
    ...input.ous.map((ou) => count(ou, "ou", type.ours.ou, type)),
  ];
  const refused = all.filter((t) => t.counted.total > type.limit).map((t) => ({ ...t.counted, attached: t.names }));
  if (refused.length > 0) return { ok: false, refused };
  return { ok: true, targets: all.map((t) => t.counted) };
}
