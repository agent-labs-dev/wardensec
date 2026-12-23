import { regionalRates } from "../footprint/list-prices.js";
import { STACK_NAMES } from "../install/contract.js";
import { consoleHostnameFor, signingHostnameFor } from "../model/hostnames.js";
import { type Answers, alertEmailOf, consoleProviderOf, nodeGroupOf, noticeEmailOf } from "./answers.js";
import type { HostingKind } from "./hosting-view.js";
import { ECS_CLUSTER_NAME, EMPTY_RESOLUTION, type Resolution } from "./resolve.js";
import { DERIVED_SOURCES, keptSource, type ParameterSource, parseKeptSource } from "./sources.js";

const BASE = "wardensec-base";

const OUTPUT_OF: Readonly<Partial<Record<ParameterSource, { stack: string; output: string }>>> = {
  baseSecretsKeyArn: { stack: BASE, output: "SecretsKeyArn" },
  baseLedgerKeyArn: { stack: BASE, output: "LedgerKeyArn" },
  foundationEdgeUserPoolArn: { stack: BASE, output: "EdgeUserPoolArn" },
  foundationEdgeUserPoolId: { stack: BASE, output: "EdgeUserPoolId" },
  foundationEdgeClientId: { stack: BASE, output: "EdgeClientId" },
  foundationEdgeDomain: { stack: BASE, output: "EdgeDomain" },
  foundationEdgeWebAclArn: { stack: "wardensec-boundaries", output: "EdgeWebAclArn" },

  baseOwnVpcId: { stack: BASE, output: "OwnVpcId" },
  installId: { stack: BASE, output: "InstallId" },
  deployRoleArn: { stack: BASE, output: "DeployRoleArn" },
  installerRoleArn: { stack: BASE, output: "InstallerRoleArn" },
  releaseBucket: { stack: BASE, output: "ReleaseBucketName" },
};

const READ = "read from your account when the step runs";
const A03_RECORD = "A03's record of the object version it put";
const CARRIED = "read back from the hub stack on a re-run; the template's first-install value otherwise";
const FROM_RELEASE = "the verified release and A03's code record";
const RULES: Readonly<Partial<Record<ParameterSource, string>>> = {
  installId: "the id wardensec-base carries (its InstallId output); A02 draws it once",
  deployRoleArn: "wardensec-base's DeployRoleArn output",
  installerRoleArn: "wardensec-base's InstallerRoleArn output",
  releaseBucket: "wardensec-base's ReleaseBucketName output",
  release: "the release the launcher verified, named at the top of this plan",
  analystRoleName: "the analyst role wardensec-base made, or your account already held, confirmed with iam:GetRole",
  operatorRoleName: "the operator role wardensec-base made, or your account already held, confirmed with iam:GetRole",
  baseNodeRoleArn: "the node role wardensec-base names; empty when A05 creates wardensec-node",
  helperCodeVersion: A03_RECORD,
  responderCodeVersion: A03_RECORD,
  signerCodeVersion: A03_RECORD,
  clusterPrivateSubnetIds: `a private subnet of the cluster, ${READ}`,
  clusterPodIdentityAddon: `whether the cluster has the Pod Identity add-on, ${READ}`,
  clusterExistingOidcProviderArn: `the cluster's IAM OIDC provider if one is registered, ${READ}`,
  clusterOidcIssuerHost: `the cluster's OIDC issuer host, ${READ}`,
  clusterOidcProviderArn: "the OIDC provider A05 registered or reused",
  clusterSecurityGroupId: `the cluster security group, ${READ}`,
  clusterDefendEnabled: "no on a first install; read back from the cluster stack",
  clusterVerifierSecurityGroupId: "empty on a first install; read back from the cluster stack",
  clusterVpcId: `the cluster's VPC, ${READ}`,
  ecsChecksSubnetId: "empty on EKS",
  ecsEndpointSecurityGroupId: "empty on EKS",
  clusterEndpointSubnetIds: `the cluster's private subnets, ${READ}`,
  vpcRouteTableIds: `the VPC's route tables, ${READ}`,
  vpcEndpointIngressCidr: `the VPC's IPv4 ranges, ${READ}`,
  vpcNatEgressCidrs: `the VPC's NAT gateway addresses, ${READ}`,
  vpcS3EndpointId: `the VPC's S3 gateway endpoint if Warden may reuse it, ${READ}`,
  organizationId: "AWS Organizations; empty for a single account",
  trailLogGroupName: `the trail's log group, ${READ}`,
  trailLogGroupInAccount: `whether the trail's log group is in this account, ${READ}`,
  clusterAuditLogGroup: `the cluster's audit log group, ${READ}`,
  wardensecSourceAddressPrefix: `the address prefix of Warden's nodes, ${READ}`,
  authorityGeneration: "the generation the hub carries; 01 on a first install",
  genesisCommitment: "the hash of the setup words drawn before this plan",
  notaryReleaseBucket: FROM_RELEASE,
  notaryRelease: FROM_RELEASE,
  notaryCodeVersion: FROM_RELEASE,
  checksCodeVersion: FROM_RELEASE,
  advisoriesCodeVersion: FROM_RELEASE,
  notaryReleaseSha256: FROM_RELEASE,
  notaryKernelSha256: FROM_RELEASE,
  defendEnabled: `no until Defend is turned on; ${CARRIED}`,
  agentModelArns: CARRIED,
  agentRoutedModelArns: CARRIED,
  proxiedRegions: CARRIED,
  workloadEgressHosts: CARRIED,
  webhookHosts: CARRIED,
  flowLogsSensor: CARRIED,
  advisoriesFetch: CARRIED,
  sbomExport: CARRIED,
  sbomAdminAccount: CARRIED,
  a17Readback: CARRIED,
  alertTopicSubscriptions: CARRIED,
  noticeTopicSubscriptions: CARRIED,
  globalWatcherZones:
    "the global watchers’ existing zone list, with the console zones read from every enabled Region added",
  addressExistingZoneId: "the Route 53 zone in this account that already serves your name",
  addressZoneId: "the Route 53 zone in this account that serves your name",
  addressZoneNameServers: "the four name servers of that zone, which public DNS must delegate to before A10",
  addressVpcId: `the cluster's VPC, ${READ}`,
  addressClusterSecurityGroupId: `the cluster security group, ${READ}`,
  addressEdgeSubnetCidrs: `free address ranges for the console endpoint's subnets, ${READ}`,
  addressEdgeAvailabilityZones: `the zones of those subnets, ${READ}`,
  addressInternetGatewayId: `the VPC's internet gateway, ${READ}`,
  addressControllerRoleArn: `the load balancer controller's role, ${READ}`,
  addressControllerServiceAccount: `the load balancer controller's service account, ${READ}`,
  addressPagerTopicArn: "the hub's pager topic; empty when the hub has none yet",
  codeSigningConfigArn: "the code signing config in this account",
  signedCodeBucket: "the bucket that holds this account's signed code",
  signerSignedKey:
    "the signer zip as this account's own signing profile signs it, planned from the release's zip digest",
  signerCodeSha256: "the digest of that signed zip, planned from the release's zip digest",
};

const ELSEWHERE_RULES: Partial<Record<ParameterSource, string>> = {
  addressExistingZoneId:
    "empty: A02 creates the zone for external DNS and A09 prints its NS records for the parent domain",
  addressZoneId: "the zone A02 creates, read from wardensec-address ZoneId",
};

const ECS_INTERFACE_ENDPOINTS = keptSource("hub", "ReuseEndpointIds");

export const ECS_RULES: Partial<Record<ParameterSource, string>> = {
  ecsZoneA: "the first of two zones read from the Region, or the zone the network stack already holds",
  ecsZoneB: "the second of two zones read from the Region, or the zone the network stack already holds",
  s3PrefixListId: "the Region's AWS-owned S3 prefix list read by A02",
  clusterVpcId: "the administrator base’s VPC, read from the A05e network stack",
  clusterEndpointSubnetIds: "the private subnets A05e builds for Warden",
  ecsChecksSubnetId: "the proxy subnet from the dedicated network stack",
  ecsEndpointSecurityGroupId: "the interface endpoint security group from the dedicated network stack",
  [ECS_INTERFACE_ENDPOINTS]: "the interface endpoints A05e builds for Warden",
  vpcS3EndpointId: "the S3 gateway endpoint A05e builds for Warden",
  vpcRouteTableIds: "empty on ECS: the hub reuses the A05e gateway endpoint",
  clusterOidcProviderArn: "empty on ECS",
  clusterOidcIssuerHost: "empty on ECS",
  clusterAuditLogGroup: "empty on ECS",
  wardensecSourceAddressPrefix: "the private network A05e builds for Warden",
  addressVpcId: "the administrator base’s VPC, read from the A05e network stack",
  addressClusterSecurityGroupId: "the console security group A05e builds for Warden",
  addressEdgeSubnetCidrs: "the address ranges A05e leaves for the console endpoint",
  addressEdgeAvailabilityZones: "the two zones A05e uses for Warden's network",
  addressInternetGatewayId: "the internet gateway A05e builds for Warden",
  addressControllerRoleArn: "empty on ECS",
  addressControllerServiceAccount: "empty on ECS",
};

export function administratorCost(region: string, committed: Readonly<Record<string, string>>): number | null {
  return committed["wardensec-base DefendProduct"] === "defend" ? (regionalRates(region)?.kmsKeyMonth ?? null) : 0;
}

export function derivationRule(source: ParameterSource, answers?: Pick<Answers, "whereDnsLives">): string {
  const kept = parseKeptSource(source);
  if (kept) return "keep this stack's value if present, otherwise use the approved template's default";
  if (answers?.whereDnsLives === "elsewhere") return ELSEWHERE_RULES[source] ?? RULES[source] ?? READ;
  return RULES[source] ?? `${READ}`;
}

export const ECS_OUTPUTS: Partial<Record<ParameterSource, string>> = {
  [ECS_INTERFACE_ENDPOINTS]: "InterfaceEndpointIds",
  clusterVpcId: "VpcId",
  clusterEndpointSubnetIds: "AppSubnetIds",
  ecsChecksSubnetId: "ProxySubnetId",
  ecsEndpointSecurityGroupId: "EndpointSecurityGroupId",
  vpcS3EndpointId: "S3EndpointId",
  addressVpcId: "VpcId",
  addressClusterSecurityGroupId: "ConsoleSecurityGroupId",
  addressInternetGatewayId: "InternetGatewayId",
  addressEdgeSubnetCidrs: "EdgeSubnetCidrs",
  addressEdgeAvailabilityZones: "EdgeAvailabilityZones",
};

export function outputOf(
  source: string,
  answers: Answers,
  hosting?: HostingKind,
): { stack: string; output: string } | null {
  if (source === "addressZoneId" && answers.whereDnsLives === "elsewhere") {
    return { stack: STACK_NAMES.address, output: "ZoneId" };
  }
  if (hosting !== undefined && source === "addressPagerTopicArn") {
    return { stack: STACK_NAMES.hub, output: "PagerTopicArn" };
  }
  const runtimeOutput = hosting === "ecs" ? ECS_OUTPUTS[source as ParameterSource] : undefined;
  if (runtimeOutput !== undefined) return { stack: STACK_NAMES.runtime, output: runtimeOutput };
  return OUTPUT_OF[source as ParameterSource] ?? null;
}

export function computedValues(answers: Answers, region: string, hosting?: HostingKind): Resolution {
  const computed: Record<(typeof DERIVED_SOURCES)[number], string> = {
    consoleHostname: consoleHostnameFor(answers.zone),
    signingHostname: signingHostnameFor(answers.zone),
    consoleEnabled: consoleProviderOf(answers) === "alb-cognito" ? "true" : "false",
    noticeEmail: noticeEmailOf(answers),
    alertEmail: alertEmailOf(answers),
    nodeGroupName: nodeGroupOf(answers),
    hosting: hosting ?? "eks",
    consoleTargetNaming: hosting === "ecs" ? "legacy" : "install",
    consoleClusterName: hosting === "ecs" ? ECS_CLUSTER_NAME : answers.cluster,
    auditHubRegion: region,
  };
  const values = new Map<ParameterSource, string>(DERIVED_SOURCES.map((source) => [source, computed[source]]));
  return { ...EMPTY_RESOLUTION, values };
}
