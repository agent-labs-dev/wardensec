import { z } from "zod";
import { formatEgressConfig } from "../egress/config.js";
import { requireEcsNetworkTemplate } from "../release/blob.js";
import type { VerifiedRelease } from "../release/verify.js";

import {
  ECS_GENERATION_MAX,
  ECS_INSTALL_ID,
  ECS_ZONE_ID,
  type EcsPlanScope,
  ecsNetworkCosts,
  ecsNetworkScopeParameters,
  ecsPlanSha256,
} from "./ecs-network-contract.js";

export { type EcsPlanScope, ecsPlanSha256 };
export const ecsInstallId = z.string().regex(ECS_INSTALL_ID);
export const ecsGeneration = z.number().int().min(1).max(ECS_GENERATION_MAX);
const zone = z.string().regex(ECS_ZONE_ID);
const prefixList = z.string().regex(/^pl-[0-9a-f]{8,17}$/);
const repository = z
  .string()
  .max(256)
  .regex(/^wardensec(\/[a-z0-9]+([._-][a-z0-9]+)*)*$/);
const cognitoPrefix = z.string().regex(/^wardensec-edge-[0-9a-f]{8}$/);

export const EcsNetworkSelection = z.strictObject({
  AuthorityGeneration: z.string().regex(/^(0[1-9]|[1-9][0-9])$/),
  ZoneA: zone,
  ZoneB: zone,
  S3PrefixListId: prefixList,
  ImageRepository: repository,
  EdgeCognitoDomainPrefix: cognitoPrefix.optional(),
});

const sg = z.string().regex(/^sg-[0-9a-f]{8,17}$/);
const endpoint = z.string().regex(/^vpce-[0-9a-f]{8,17}$/);
export const EcsNetworkOutputs = EcsNetworkSelection.extend({
  InstallId: ecsInstallId,
  Generation: z.string().regex(/^[1-9][0-9]{0,8}$/),
  VpcId: z.string().regex(/^vpc-[0-9a-f]{8,17}$/),
  PrivateSubnetA: z.string().regex(/^subnet-[0-9a-f]{8,17}$/),
  PrivateSubnetB: z.string().regex(/^subnet-[0-9a-f]{8,17}$/),
  PrivateRouteTableId: z.string().regex(/^rtb-[0-9a-f]{8,17}$/),
  AlbKeyProxySubnetA: z.string().regex(/^subnet-[0-9a-f]{8,17}$/),
  AlbKeyProxySubnetB: z.string().regex(/^subnet-[0-9a-f]{8,17}$/),
  AlbKeyProxyRouteTableId: z.string().regex(/^rtb-[0-9a-f]{8,17}$/),
  AlbKeyProxySecurityGroupId: sg,
  AlbKeyProxyHostname: z.string(),
  AlbKeyProxyDiscoveryArn: z.string(),
  ScannerSecurityGroupId: sg,
  PreviewSecurityGroupId: sg,
  LaneSecurityGroupId: sg,
  ConsoleSecurityGroupId: sg,
  ProxySecurityGroupId: sg,
  BootstrapEndpointsSecurityGroupId: sg,
  RuntimeEndpointsSecurityGroupId: sg,
  ProxyEndpointsSecurityGroupId: sg,
  EcrApiEndpointId: endpoint,
  EcrDockerEndpointId: endpoint,
  LogsEndpointId: endpoint,
  StsEndpointId: endpoint,
  SecretsEndpointId: endpoint,
  EcsReadEndpointId: endpoint,
  S3EndpointId: endpoint,
  ProxyHostname: z.string(),
  ProxyDiscoveryArn: z.string(),
  DnsFirewallAssociationId: z.string().regex(/^rslvr-frga-[a-z0-9]+$/),
  InternetGatewayId: z.string().regex(/^igw-[0-9a-f]{8,17}$/),
  EdgeSubnetCidrs: z.literal("10.96.2.0/26,10.96.2.64/26"),
  StateBucketName: z.string(),
  StatePrefix: z.string(),
});

export const ecsAlbKeyRouteBlocker =
  "Gate must read back the dedicated ALB key tunnel placement, console-only ingress, private DNS and immutable task binding. " +
  "Before marking the console ready, require its tunnel to be available and a real ALB sign-in to load the dashboard with an empty key cache. Verify a newly seen signing key on rotation.";

/** Inputs afford review of the actual network before infrastructure, roles or tasks exist. */
export function ecsOwnedNetworkPreview(
  chart: Uint8Array,
  release: VerifiedRelease,
  scope: EcsPlanScope,
  selection: unknown,
) {
  const { installId, generation, account, region } = scope;
  const scoped = ecsNetworkScopeParameters(scope);
  const selected = EcsNetworkSelection.parse(selection);
  if (selected.ZoneA === selected.ZoneB)
    throw new Error("ECS owned network: two distinct regional Availability Zone IDs are required");
  const parameters = { ...selected, ...scoped };
  const template = requireEcsNetworkTemplate(chart, release);
  const templateBody = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(template);
  const body = {
    v: 1,
    kind: "ecs-owned-network-preview",
    authorizesDeployment: false,
    scope: { installId, generation, account, region },
    releaseSha256: release.release_sha256,
    templateSha256: ecsPlanSha256(template),
    // Use a full body here to let an installer display exactly what will be hashed and approved.
    templateBody,
    parameters,
    costs: ecsNetworkCosts,
    authorityBlockers: [
      ecsAlbKeyRouteBlocker,
      "Network execution needs independently verified signed authorization, a scoped role and live checks.",
      "A gate reader must pin the two supported regional AZ IDs and the regional AWS-managed S3 prefix list before approval.",
    ],
  };
  return { ...body, previewSha256: ecsPlanSha256(JSON.stringify(body)) };
}

/** Same proxy config format as EKS. The runtime must pin private endpoint destinations before loading it. */
export const ecsPrivateProxyConfig = (region: string) =>
  formatEgressConfig([{ host: `ecs.${region}.amazonaws.com`, class: "regional_api" }]);
