import { AwsError } from "../awslite/http.js";
import type { Page } from "../awslite/protocol.js";
import type { cloudFrontInventoryClient } from "../awslite/svc/cloudfront-inventory.js";
import { type CloudFrontReads, collectCloudFrontInventory } from "../collectors/aws/pq-cloudfront.js";
import { classifyEvidence } from "../pq/classify.js";
import { documentedCloudFrontOffer } from "../pq/cloudfront-policy-groups.js";
import { assessCoverage, type CollectorOutcome } from "../pq/coverage.js";
import { type ConfiguredOffer, canonicalEffectiveResource, type PostQuantumFinding } from "../pq/evidence.js";
import { listing, read } from "./pq-alb-reads.js";
import type { LoadBalancerPostQuantumReport } from "./pq-load-balancers.js";
import { scanReadPass } from "./scan-read.js";

const VIEWER = "06";
const ORIGIN = "07";
const SERVICE = "CloudFront";
const DETAIL = "GetDistribution";

export function cloudFrontReadsFrom(
  client: ReturnType<typeof cloudFrontInventoryClient>,
  ready: () => Promise<void>,
): CloudFrontReads {
  async function detail<T>(operation: () => Promise<T>) {
    try {
      return { value: await read(ready, operation) };
    } catch (error) {
      const status = error instanceof AwsError && error.kind === "denied" ? "access-denied" : "unavailable";
      return { outcome: { status, reason: "Referenced configuration could not be read", unreadInputs: 1 } } as const;
    }
  }
  function scan<T>(fetch: (token: string | null) => Promise<Page<T>>) {
    if (client.partition === "unsupported") {
      return Promise.resolve({
        items: [],
        complete: false,
        outcome: { status: "unavailable", reason: "CloudFront in this partition is not covered", unreadInputs: 1 },
      } as const);
    }
    return listing(ready, (token) => scanReadPass("aws_collector", () => fetch(token)));
  }
  return {
    partition: client.partition,
    listDistributions: () => scan(client.listDistributions),
    listDistributionTenants: () => scan(client.listDistributionTenants),
    listConnectionGroups: () => scan(client.listConnectionGroups),
    getOriginAccessControl: (id) =>
      detail(() => scanReadPass("aws_collector", () => client.getOriginAccessControl(id))),
    getDistribution: (id) => detail(() => scanReadPass("aws_collector", () => client.getDistribution(id))),
    getVpcOrigin: (id) => detail(() => scanReadPass("aws_collector", () => client.getVpcOrigin(id))),
  };
}

const originProtocols = new Set(["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2"]);

function viewerTransport(routes: readonly { viewerProtocolPolicy: string | null }[]) {
  const policies = routes.map(({ viewerProtocolPolicy }) => viewerProtocolPolicy);
  if (policies.includes("allow-all")) return "follows the viewer: plain HTTP possible";
  if (policies.length && policies.every((policy) => policy === "https-only" || policy === "redirect-to-https")) {
    return "TLS";
  }
  return "unknown";
}

export async function collectCloudFrontSurfaces(account: string, timestamp: string, client: CloudFrontReads) {
  const inventory = await collectCloudFrontInventory(client);
  const outcomes: CollectorOutcome[] = [];
  function receipt(
    surfaceId: string,
    outcome: Omit<CollectorOutcome, "account" | "location" | "service" | "surfaceId">,
  ) {
    outcomes.push({ account, service: SERVICE, location: { scope: "global" }, surfaceId, ...outcome });
  }
  for (const outcome of inventory.shared) {
    receipt(VIEWER, outcome);
    receipt(ORIGIN, outcome);
  }
  for (const outcome of inventory.originOutcomes) receipt(ORIGIN, outcome);

  const cloudFrontTenants = inventory.tenants.map((tenant) => {
    const bindingMissing =
      !tenant.connectionGroup ||
      !inventory.distributions.some(
        ({ distribution }) => distribution.id === tenant.distributionId && distribution.mode === "tenant-only",
      );
    for (const surface of [VIEWER, ORIGIN]) {
      receipt(surface, {
        operation: "ListDistributionTenants",
        status: bindingMissing ? "partial" : "visible-but-algorithm-unknown",
        reason: bindingMissing
          ? "Tenant distribution or connection group could not be joined"
          : "Effective tenant TLS settings are unknown",
        ...(bindingMissing ? { unreadInputs: 1 } : {}),
      });
    }
    if (tenant.connectionGroupId && !tenant.connectionGroup) {
      for (const surface of [VIEWER, ORIGIN]) {
        receipt(surface, {
          operation: "ListConnectionGroups",
          status: "partial",
          reason: "A tenant's referenced connection group was not returned",
          unreadInputs: 1,
        });
      }
    }
    return { ...tenant, binding: bindingMissing ? "incomplete" : "joined", effectiveTls: "unknown" as const };
  });
  const cloudFrontViewers = [];
  const cloudFrontOrigins = [];
  for (const { distribution, legs } of inventory.distributions) {
    const { id, domain, status, mode, aliases, certificate } = distribution;
    const resource = canonicalEffectiveResource({ kind: "service-id", namespace: "cloudfront-distribution", id });
    if (!resource) {
      for (const surface of [VIEWER, ORIGIN]) {
        receipt(surface, {
          operation: DETAIL,
          status: "partial",
          reason: "Distribution identity unavailable",
          unreadInputs: 1,
        });
      }
      continue;
    }
    const tenant =
      (mode !== null && mode !== "direct") || cloudFrontTenants.some(({ distributionId }) => distributionId === id);
    const configurationScope = tenant
      ? status === "Deployed"
        ? "tenant template"
        : "tenant template (desired configuration)"
      : status === "Deployed"
        ? "deployed configuration"
        : "desired configuration";
    const acm = certificate?.ACMCertificateArn || null;
    const iam = certificate?.IAMCertificateId || null;
    const defaultCertificate = certificate?.CloudFrontDefaultCertificate === true;
    const certificateSource =
      defaultCertificate && !acm && !iam
        ? "provider default"
        : !defaultCertificate && acm && !iam
          ? "ACM"
          : !defaultCertificate && iam && !acm
            ? "IAM"
            : "unknown";
    const returnedPolicy = certificate?.MinimumProtocolVersion ?? null;
    const sslSupportMethod = certificate?.SSLSupportMethod ?? null;
    const viewerLimitation = tenant
      ? "Distribution is a tenant template"
      : distribution.staging === true
        ? "Staging receives viewer traffic through a primary distribution"
        : certificateSource === "unknown" ||
            (defaultCertificate && aliases.length > 0) ||
            (!defaultCertificate && aliases.length === 0)
          ? "Viewer certificate source or applicability is ambiguous"
          : !defaultCertificate && sslSupportMethod !== "sni-only"
            ? "Effective viewer policy for this SSL support method is unknown"
            : client.partition !== "commercial"
              ? "The commercial viewer TLS group table does not cover this partition"
              : null;
    const policy = viewerLimitation ? null : certificateSource === "provider default" ? "TLSv1" : returnedPolicy;
    const documented = policy ? documentedCloudFrontOffer(policy) : undefined;
    const limitation =
      viewerLimitation ??
      (documented
        ? "Service-wide TLS 1.3 groups do not establish this policy’s exact offer"
        : "Exact viewer key exchange groups unavailable");
    const viewerIncomplete = client.partition === "commercial" && !tenant && (!policy || viewerLimitation !== null);
    receipt(VIEWER, {
      operation: DETAIL,
      status: viewerIncomplete ? "partial" : "visible-but-algorithm-unknown",
      reason: limitation,
      ...(viewerIncomplete ? { unreadInputs: 1 } : {}),
    });
    const parent = {
      account,
      region: "global",
      resource,
      use: "key-establishment",
      purpose: "key-establishment",
    } as const;
    const configuration = {
      scope: "configuration",
      timestamp,
      confidence: "direct",
      source: DETAIL,
      complete: false,
    } as const;
    const viewerConfiguration: ConfiguredOffer | undefined = policy
      ? {
          ...configuration,
          protocol: "TLS",
          protocolVersion: "unknown",
          policyName: policy,
          role: "server",
        }
      : undefined;
    const viewer: PostQuantumFinding = {
      parent: { ...parent, leg: "viewer" },
      exposure: tenant || distribution.staging || distribution.enabled === false ? "unknown" : "internet-facing",
      retention: "unknown",
      evidence: {
        use: "key-establishment",
        configured: viewerConfiguration,
        providerLimitation: { operation: DETAIL, source: SERVICE, reason: limitation },
      },
    };
    cloudFrontViewers.push({
      id,
      domain,
      status,
      mode,
      configurationScope,
      enabled: distribution.enabled,
      staging: distribution.staging,
      continuousDeploymentPolicyId: distribution.continuousDeploymentPolicyId,
      sslSupportMethod,
      viewerLimitation: limitation,
      aliases,
      certificateSource,
      certificateReference: acm ?? iam,
      certificateAlgorithms: { leaf: "unknown", chain: "unknown" } as const,
      returnedPolicy,
      policy,
      minimumProtocol: documented?.protocols.at(-1) ?? null,
      protocols: documented?.protocols ?? [],
      serviceGroupEvidence: documented?.serviceGroupEvidence ?? null,
      finding: viewer,
      classification: classifyEvidence(viewer.evidence),
    });

    if (tenant) {
      receipt(ORIGIN, {
        operation: DETAIL,
        status: "partial",
        reason: "Effective tenant origin settings were not read",
        unreadInputs: 1,
      });
    }
    for (const { origin, endpoint, accessControl, groups, routes } of legs) {
      const transport = endpoint ?? origin;
      const operation = origin.kind === "vpc" ? "GetVpcOrigin" : DETAIL;
      const signingBehavior = accessControl?.signingBehavior ?? null;
      const bucketControl = origin.kind === "bucket" && origin.accessControlId !== null;
      const validBucketControl =
        accessControl?.originType === "s3" &&
        (signingBehavior === "always" || signingBehavior === "never" || signingBehavior === "no-override");
      const declaredTransport =
        origin.kind === "bucket"
          ? bucketControl && !validBucketControl
            ? "unknown"
            : signingBehavior === "always"
              ? "TLS"
              : viewerTransport(routes)
          : transport.policy === "https-only"
            ? "TLS"
            : transport.policy === "http-only"
              ? "HTTP"
              : transport.policy === "match-viewer"
                ? viewerTransport(routes)
                : "unknown";
      const protocols = transport.protocols?.every((name) => originProtocols.has(name)) ? transport.protocols : [];
      const transportUnknown =
        origin.kind === "unknown" ||
        declaredTransport === "unknown" ||
        (origin.kind !== "bucket" && declaredTransport !== "HTTP" && protocols.length === 0);
      const effectiveTransport = tenant || transportUnknown ? "unknown" : declaredTransport;
      if (accessControl && bucketControl && !validBucketControl) {
        receipt(ORIGIN, {
          operation: "GetOriginAccessControl",
          status: "partial",
          reason: "S3 origin access control type or signing behavior is unknown",
          unreadInputs: 1,
        });
      }
      if (transportUnknown && (origin.kind !== "vpc" || endpoint) && (!bucketControl || accessControl)) {
        receipt(ORIGIN, {
          operation,
          status: "partial",
          reason: "Origin type, route policy or TLS protocols are incomplete",
          unreadInputs: 1,
        });
      } else if (effectiveTransport !== "HTTP" && effectiveTransport !== "unknown") {
        receipt(ORIGIN, {
          operation,
          status: "visible-but-algorithm-unknown",
          reason: "Exact origin key exchange groups are unavailable",
        });
      }
      const finding: PostQuantumFinding = {
        parent: { ...parent, leg: `origin:${origin.id}` },
        exposure: origin.kind === "vpc" ? "private" : "unknown",
        retention: "unknown",
        evidence: {
          use: "key-establishment",
          ...(effectiveTransport !== "unknown"
            ? {
                configured: {
                  ...configuration,
                  source: operation,
                  role: "client",
                  protocol: effectiveTransport,
                  protocolVersion: effectiveTransport === "HTTP" ? "not applicable" : protocols.join(", ") || "unknown",
                  policyName: transport.policy ?? undefined,
                },
              }
            : {}),
          providerLimitation: {
            operation,
            source: SERVICE,
            reason:
              effectiveTransport === "HTTP"
                ? "HTTP-only origin configuration"
                : tenant
                  ? "Origin belongs to a tenant template"
                  : "Exact origin key exchange groups unavailable",
          },
        },
      };
      cloudFrontOrigins.push({
        distributionId: id,
        id: origin.id,
        domain: origin.domain,
        kind: origin.kind,
        configurationScope,
        transport: effectiveTransport,
        accessControlId: origin.accessControlId,
        signingBehavior,
        policy: transport.policy,
        protocols,
        vpcOriginId: origin.vpcOriginId,
        endpointArn: endpoint?.arn ?? null,
        groups,
        routes,
        finding,
        classification: classifyEvidence(finding.evidence),
      });
    }
  }

  return { cloudFrontViewers, cloudFrontOrigins, cloudFrontTenants, outcomes };
}

export async function addCloudFrontSurfaces(report: LoadBalancerPostQuantumReport, client: CloudFrontReads) {
  const { account, timestamp, regions } = report;
  const surfaces = await collectCloudFrontSurfaces(account, timestamp, client);
  const outcomes = [...report.outcomes, ...surfaces.outcomes];
  return {
    ...report,
    ...surfaces,
    outcomes,
    coverage: assessCoverage({
      account,
      regions,
      requestedSurfaceIds: [...report.coverage.surfaces.map(({ surface }) => surface.id), VIEWER, ORIGIN],
      clustersRequested: [],
      eligibility: [],
      outcomes,
    }),
  };
}

export type CloudFrontPostQuantumReport = Awaited<ReturnType<typeof addCloudFrontSurfaces>>;
