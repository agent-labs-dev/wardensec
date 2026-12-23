import { createHash } from "node:crypto";
import { canonicalJson, type Json } from "../release/canon.js";

export const ecsPlanSha256 = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest("hex");
export const ECS_INSTALL_ID = /^[a-z2-7]{8}$/;
export const ECS_GENERATION_MAX = 999_999_999;
export const ECS_ZONE_ID = /^[a-z0-9-]+-az[1-9][0-9]*$/;

export const ECS_NETWORK_INTERFACE_SERVICES = ["ecr.api", "ecr.dkr", "logs", "sts", "secretsmanager", "ecs"] as const;
export const ecsNetworkCosts = {
  interfaceServices: ECS_NETWORK_INTERFACE_SERVICES,
  interfaceAvailabilityZones: 2,
  interfaceEndpointHoursPerHour: ECS_NETWORK_INTERFACE_SERVICES.length * 2,
  gatewayEndpoints: ["s3"],
  privateDnsNamespaces: 1,
  natGateways: 0,
  privateTaskPublicIpv4Addresses: 0,
  albKeyProxy: {
    publicIpv4AddressesPerReplica: 1,
    steadyReplicas: { small: 1, standard: 2 },
    vCpuPerReplica: 0.5,
    memoryGiBPerReplica: 1,
  },
  // Live rates, traffic and task count aren't known in the planner.
  monthlyUsd: null,
  lines: [
    "PrivateLink bills 12 endpoint-AZ hours for every hour provisioned, plus data processed.",
    "The S3 gateway endpoint has no endpoint-hour or processing fee. S3 usage is billed separately.",
    "Route 53 DNS Firewall bills inspected queries and stored domains under AWS pricing. Cloud Map and its private hosted zone have their own charges.",
    "Private workloads have no public IPv4 addresses. No NAT gateway is required.",
    "Each ALB key tunnel replica adds 0.5 Fargate vCPU, 1 GiB memory and one billed public IPv4 address while running. Allow one extra replica during replacement.",
    "The tunnel reuses the existing endpoints and hosted zone. Cloud Map registrations and queries, DNS Firewall usage, logs and data transfer add usage charges.",
    "Edge ALB and public IPv4, other Fargate workloads, ECR, logs and data services are separate charges.",
  ],
  rates: [
    "https://aws.amazon.com/privatelink/pricing/",
    "https://aws.amazon.com/route53/pricing/",
    "https://aws.amazon.com/cloud-map/pricing/",
    "https://aws.amazon.com/vpc/pricing/",
    "https://aws.amazon.com/fargate/pricing/",
  ],
};

export type EcsPlanScope = { installId: string; generation: number; account: string; region: string };

export function ecsNetworkScopeParameters({ installId, generation, account, region }: EcsPlanScope) {
  if (
    !ECS_INSTALL_ID.test(installId) ||
    !Number.isInteger(generation) ||
    generation < 1 ||
    generation > ECS_GENERATION_MAX ||
    !/^\d{12}$/.test(account) ||
    region.startsWith("us-gov-") ||
    !/^(us|af|ap|ca|eu|il|me|mx|sa)(-[a-z]+)+-\d+$/.test(region)
  )
    throw new Error("ECS owned network: invalid installation scope");
  return { InstallId: installId, Generation: String(generation) };
}

/** Both the operator's cost card and the reviewer's plan describe this recurring footprint. */
export function ecsNetworkFootprintMatches(template: Json): boolean {
  if (template === null || typeof template !== "object" || Array.isArray(template)) return false;
  const { Resources } = template as {
    Resources?: Record<string, { Type?: string; Condition?: unknown; Properties?: Record<string, Json> }>;
  };
  const resources = Object.values(Resources ?? {});
  const ofType = (type: string) => resources.filter((r) => r?.Type === type);
  const matches = (actual: Json | undefined, expected: Json) =>
    canonicalJson(actual ?? null) === canonicalJson(expected);
  const endpoints = ofType("AWS::EC2::VPCEndpoint");
  const expectedServices = [...ECS_NETWORK_INTERFACE_SERVICES, "s3"];
  const endpointMatches = (service: string) =>
    endpoints.filter((r) => {
      const p = r.Properties;
      return (
        r.Condition === undefined &&
        p?.VpcEndpointType === (service === "s3" ? "Gateway" : "Interface") &&
        matches(p.VpcId, { Ref: "Vpc" }) &&
        matches(p.ServiceName, { "Fn::Sub": `com.amazonaws.\${AWS::Region}.${service}` }) &&
        (service === "s3"
          ? matches(p.RouteTableIds, [{ Ref: "PrivateRoutes" }, { Ref: "AlbKeyProxyRoutes" }])
          : matches(p.SubnetIds, [{ Ref: "PrivateA" }, { Ref: "PrivateB" }]))
      );
    }).length === 1;
  const [namespace] = ofType("AWS::ServiceDiscovery::PrivateDnsNamespace");
  const discovery = ofType("AWS::ServiceDiscovery::Service");
  return (
    endpoints.length === expectedServices.length &&
    expectedServices.every(endpointMatches) &&
    ofType("AWS::ServiceDiscovery::PrivateDnsNamespace").length === 1 &&
    Resources?.ProxyNamespace === namespace &&
    namespace?.Condition === undefined &&
    matches(namespace?.Properties?.Vpc, { Ref: "Vpc" }) &&
    discovery.length === 2 &&
    ["ProxyDiscovery", "AlbKeyProxyDiscovery"].every((id) => {
      const service = Resources?.[id];
      return (
        service?.Type === "AWS::ServiceDiscovery::Service" &&
        service.Condition === undefined &&
        matches(service.Properties?.NamespaceId, { Ref: "ProxyNamespace" })
      );
    })
  );
}
