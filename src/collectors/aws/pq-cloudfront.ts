import type { AlbListing, AlbReadOutcome } from "./pq-alb.js";

interface TransportPolicy {
  readonly policy: string | null;
  readonly protocols: readonly string[] | null;
}

interface Origin extends TransportPolicy {
  readonly id: string;
  readonly domain: string;
  readonly kind: "custom" | "bucket" | "vpc" | "unknown";
  readonly vpcOriginId: string | null;
  readonly accessControlId: string | null;
}

interface VpcOrigin extends TransportPolicy {
  readonly arn: string;
}

interface Distribution {
  readonly id: string;
  readonly domain: string;
  readonly status: string;
  readonly mode: string | null;
  readonly enabled: boolean | null;
  readonly staging: boolean | null;
  readonly continuousDeploymentPolicyId: string | null;
  readonly aliases: readonly string[];
  readonly certificate: {
    readonly CloudFrontDefaultCertificate: boolean | null;
    readonly MinimumProtocolVersion: string | null;
    readonly ACMCertificateArn: string | null;
    readonly IAMCertificateId: string | null;
    readonly SSLSupportMethod: string | null;
  } | null;
  readonly origins: readonly Origin[];
  readonly groups: readonly { readonly id: string; readonly members: readonly string[] }[];
  readonly routes: readonly {
    readonly path: string | null;
    readonly target: string;
    readonly viewerProtocolPolicy: string | null;
  }[];
}

type InventoryOutcome = AlbReadOutcome & { readonly operation: string };

type Detail<T> = { readonly value: T } | { readonly outcome: Omit<InventoryOutcome, "operation"> };

interface Tenant {
  readonly Id: string;
  readonly DistributionId: string;
  readonly ConnectionGroupId: string | null;
  readonly Enabled: boolean | null;
  readonly Status: string | null;
  readonly Domains: readonly { Domain: string; Status: string | null; ServeOn: string | null }[] | null;
  readonly Customizations: { Certificate: { Arn: string } | null } | null;
}
interface ConnectionGroup {
  readonly Id: string;
  readonly RoutingEndpoint: string | null;
  readonly Enabled: boolean | null;
  readonly Status: string | null;
}
interface AccessControl {
  readonly signingBehavior: string;
  readonly originType: string;
}

export interface CloudFrontReads {
  readonly partition: "commercial" | "china" | "unsupported";
  listDistributionTenants(): Promise<AlbListing<Tenant>>;
  listConnectionGroups(): Promise<AlbListing<ConnectionGroup>>;
  getOriginAccessControl(id: string): Promise<Detail<AccessControl>>;
  listDistributions(): Promise<AlbListing<string>>;
  getDistribution(id: string): Promise<Detail<Distribution>>;
  getVpcOrigin(id: string): Promise<Detail<VpcOrigin>>;
}

interface OriginLeg {
  readonly origin: Origin;
  readonly endpoint: VpcOrigin | null;
  readonly accessControl: AccessControl | null;
  readonly groups: readonly string[];
  readonly routes: Distribution["routes"];
}

export async function collectCloudFrontInventory(client: CloudFrontReads) {
  const listed = await client.listDistributions();
  const tenants = await client.listDistributionTenants();
  const connectionGroups = await client.listConnectionGroups();
  const tenantRows = [...new Map(tenants.items.map((row) => [row.Id, row])).values()];
  const groupRows = new Map(connectionGroups.items.map((row) => [row.Id, row]));
  const empty =
    listed.complete &&
    tenants.complete &&
    connectionGroups.complete &&
    listed.items.length === 0 &&
    tenantRows.length === 0;
  const shared: InventoryOutcome[] = [];
  const originOutcomes: InventoryOutcome[] = [];
  const distributions: { distribution: Distribution; legs: OriginLeg[] }[] = [];
  const vpcOrigins = new Map<string, Detail<VpcOrigin>>();
  const accessControls = new Map<string, Detail<AccessControl>>();
  for (const [operation, result, reason] of [
    ["ListDistributionTenants", tenants, "Distribution tenants not fully enumerated"],
    ["ListConnectionGroups", connectionGroups, "Connection groups not fully enumerated"],
  ] as const) {
    shared.push({
      operation,
      ...(result.complete && (empty || (result.items.length === 0 && tenants.complete && tenantRows.length === 0))
        ? { status: "not-applicable", reason: "No tenant inputs returned" }
        : result.complete
          ? { status: "covered" }
          : {
              status: result.outcome?.status ?? "partial",
              reason: result.outcome?.reason ? `${reason}. ${result.outcome.reason}` : reason,
              unreadInputs: result.outcome?.unreadInputs ?? 1,
            }),
    });
  }
  shared.push({
    operation: "ListDistributions",
    ...(empty
      ? { status: "not-applicable", reason: "No distributions returned" }
      : (listed.outcome ?? { status: "partial", reason: "Listing incomplete", unreadInputs: 1 })),
  });

  const ids = new Set([...listed.items, ...tenantRows.map(({ DistributionId }) => DistributionId)]);
  for (const id of ids) {
    const result = await client.getDistribution(id);
    if ("outcome" in result) {
      shared.push({ operation: "GetDistribution", ...result.outcome });
      continue;
    }
    const distribution = result.value;
    shared.push({ operation: "GetDistribution", status: "covered" });
    const origins = new Map(distribution.origins.map((origin) => [origin.id, origin]));
    const groups = new Map(distribution.groups.map((group) => [group.id, group]));
    const unresolved =
      distribution.routes.filter(({ target }) => origins.has(target) === groups.has(target)).length +
      distribution.groups.flatMap(({ members }) => members).filter((member) => !origins.has(member)).length;
    const duplicates = distribution.origins.length - origins.size + distribution.groups.length - groups.size;
    if (unresolved + duplicates || origins.size === 0) {
      originOutcomes.push({
        operation: "GetDistribution",
        status: "partial",
        reason: "Origin identities or route references are incomplete",
        unreadInputs: Math.max(1, unresolved + duplicates),
      });
    }

    const legs: OriginLeg[] = [];
    for (const origin of origins.values()) {
      let endpoint = null;
      if (origin.vpcOriginId && origin.kind === "vpc") {
        let details = vpcOrigins.get(origin.vpcOriginId);
        if (!details) {
          details = await client.getVpcOrigin(origin.vpcOriginId);
          vpcOrigins.set(origin.vpcOriginId, details);
          originOutcomes.push({
            operation: "GetVpcOrigin",
            ...("outcome" in details ? details.outcome : { status: "covered" }),
          });
        }
        if ("value" in details) endpoint = details.value;
      }
      let accessControl = null;
      if (origin.accessControlId) {
        let details = accessControls.get(origin.accessControlId);
        if (!details) {
          details = await client.getOriginAccessControl(origin.accessControlId);
          accessControls.set(origin.accessControlId, details);
          originOutcomes.push({
            operation: "GetOriginAccessControl",
            ...("outcome" in details
              ? { ...details.outcome, reason: "Origin access control signing behavior could not be read" }
              : { status: "covered" }),
          });
        }
        if ("value" in details) accessControl = details.value;
      }
      const memberships = distribution.groups
        .filter(({ members }) => members.includes(origin.id))
        .map(({ id: groupId }) => groupId);
      legs.push({
        origin,
        endpoint,
        accessControl,
        groups: memberships,
        routes: distribution.routes.filter(({ target }) => target === origin.id || memberships.includes(target)),
      });
    }
    distributions.push({ distribution, legs });
  }

  if (!listed.complete || !tenants.complete) {
    shared.push({
      operation: "GetDistribution",
      status: "partial",
      reason: "Distribution or tenant parent listing incomplete",
      unreadInputs: 1,
    });
  } else if (ids.size === 0) {
    shared.push({ operation: "GetDistribution", status: "not-applicable", reason: "No distributions returned" });
  }
  const unexaminedOrigins =
    ids.size -
    distributions.length +
    distributions.flatMap(({ legs }) => legs).filter(({ origin }) => origin.kind === "unknown").length +
    Number(!listed.complete || !tenants.complete);
  if (unexaminedOrigins) {
    originOutcomes.push({
      operation: "GetVpcOrigin",
      status: "partial",
      reason: "Some VPC origin references could not be enumerated",
      unreadInputs: unexaminedOrigins,
    });
  } else if (vpcOrigins.size === 0) {
    originOutcomes.push({ operation: "GetVpcOrigin", status: "not-applicable", reason: "No VPC origins referenced" });
  }
  if (unexaminedOrigins) {
    originOutcomes.push({
      operation: "GetOriginAccessControl",
      status: "partial",
      reason: "Some origin access control references could not be enumerated",
      unreadInputs: unexaminedOrigins,
    });
  } else if (accessControls.size === 0) {
    originOutcomes.push({
      operation: "GetOriginAccessControl",
      status: "not-applicable",
      reason: "No origin access controls referenced",
    });
  }

  return {
    distributions,
    shared,
    originOutcomes,
    tenants: tenantRows.map((tenant) => ({
      id: tenant.Id,
      distributionId: tenant.DistributionId,
      connectionGroupId: tenant.ConnectionGroupId,
      enabled: tenant.Enabled,
      status: tenant.Status,
      domains: tenant.Domains ?? [],
      certificateOverride: tenant.Customizations?.Certificate?.Arn ?? null,
      connectionGroup: tenant.ConnectionGroupId ? (groupRows.get(tenant.ConnectionGroupId) ?? null) : null,
    })),
  };
}
