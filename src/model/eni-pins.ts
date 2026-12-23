// The ENI pin rules, without a package: the scanner's EC2 collector (collectors/aws/ec2.ts) and the install gate's
// network pins (install/values-sources.ts, read in the gate's trust-path zip) judge an interface by the same functions.
export const ENI_DESCRIPTION_PREFIXES = { control_plane: "Amazon EKS ", endpoint: "VPC Endpoint Interface " } as const;
export type EniRole = keyof typeof ENI_DESCRIPTION_PREFIXES;
export const ENI_DESCRIPTION_FILTER_VALUES: readonly string[] = Object.values(ENI_DESCRIPTION_PREFIXES).map(
  (p) => `${p}*`,
);
export const ENDPOINT_INTERFACE_TYPE = "vpc_endpoint";

// The exact description EKS writes on one cluster's control-plane interfaces.
export function eksControlPlaneDescription(clusterName: string): string {
  return `${ENI_DESCRIPTION_PREFIXES.control_plane}${clusterName}`;
}

export function eniRoleOf(description: string | undefined): EniRole | null {
  if (description === undefined) return null;
  for (const [role, prefix] of Object.entries(ENI_DESCRIPTION_PREFIXES) as [EniRole, string][]) {
    if (description.startsWith(prefix)) return role;
  }
  return null;
}

export interface EniFacts {
  Description?: string | undefined;
  RequesterManaged?: boolean | undefined;
  InterfaceType?: string | undefined;
}

// The role an ENI may be pinned as, or null: description prefix (colour) AND service-managed AND, for an endpoint, the
// vpc_endpoint interface type or a listed endpoint's ENI.
export function eniPinRole(n: EniFacts, endpointEnis: ReadonlySet<string>, id: string | undefined): EniRole | null {
  const role = eniRoleOf(n.Description);
  if (role === null || n.RequesterManaged !== true) return null;
  if (role === "endpoint" && n.InterfaceType !== ENDPOINT_INTERFACE_TYPE && (id === undefined || !endpointEnis.has(id)))
    return null;
  return role;
}
