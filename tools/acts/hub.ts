import { LANES } from "../../src/authority/kernel/policykeys/model-target.js";
import { modelLaneParam, SIGNED_MODEL_FIELDS } from "../../src/model/scanner-route.js";
import type { ActParameterSpec } from "./spec.js";

// The hub template's parameters and where each comes from, shared by every act that submits the hub template: A06
// builds it, A06b reissues the setup code and A18 starts a new generation.
export const HUB_PARAMETERS: readonly ActParameterSpec[] = [
  { name: "ClusterName", from: "cluster" },
  { name: "Hosting", from: "hosting" },
  { name: "InstallId", from: "installId" },
  { name: "ReviewedCapabilities", from: "capabilitiesSha256" },
  // The base stack's deploy and installer roles by ARN, and the optional analyst and operator roles by name, each
  // confirmed with iam:GetRole before it is offered rather than assumed from the convention.
  { name: "AnalystRoleName", from: "analystRoleName" },
  { name: "AuditorRoleName", from: "auditorRoleName" },
  { name: "OperatorRoleName", from: "operatorRoleName" },
  // The cluster and the VPC it runs in, read once for this act.
  { name: "OidcProviderArn", from: "clusterOidcProviderArn" },
  { name: "OidcIssuerHost", from: "clusterOidcIssuerHost" },
  { name: "VpcId", from: "clusterVpcId" },
  { name: "EndpointSubnetIds", from: "clusterEndpointSubnetIds" },
  { name: "EcsChecksSubnetId", from: "ecsChecksSubnetId" },
  { name: "EcsEndpointSecurityGroupId", from: "ecsEndpointSecurityGroupId" },
  { name: "RouteTableIds", from: "vpcRouteTableIds" },
  { name: "EndpointIngressCidr", from: "vpcEndpointIngressCidr" },
  { name: "NatEgressCidrs", from: "vpcNatEgressCidrs" },
  { name: "ReuseS3EndpointId", from: "vpcS3EndpointId" },
  // Without these the hub makes no console role, no Pod Identity association and no console bucket statements, and R6
  // says so after the fact — the act that builds the console's half of the estate could not be told the console exists.
  { name: "ConsoleEnabled", from: "consoleEnabled" },
  // Read, never left to the template's default of "". AWS Organizations' "not in use" resolves it to "" and the hub
  // pins its endpoint policies to this account; a refused read leaves it out, and the card says the default would then
  // shut the organization's other accounts out at the endpoints.
  { name: "ManagementAccount", from: "managementAccount" },
  { name: "OrgId", from: "organizationId" },
  { name: "SecretsKeyArn", from: "baseSecretsKeyArn" },
  { name: "LedgerKeyArn", from: "baseLedgerKeyArn" },
  { name: "TrailLogGroupName", from: "trailLogGroupName" },
  // The parameter that decides whether two trail alarms exist at all. It has a Default of "false", so an act that names
  // no source for it is not refused by AWS — CloudFormation quietly applies the default, the TrailInAccount condition
  // goes off, and both metric filters and both alarms are skipped.
  { name: "TrailLogGroupInAccount", from: "trailLogGroupInAccount" },
  // Read from the cluster, never defaulted: empty means no audit detector, and the card says so.
  { name: "ClusterAuditLogGroup", from: "clusterAuditLogGroup" },
  { name: "WardensecSourceAddressPrefix", from: "wardensecSourceAddressPrefix" },
  // The template defaults this to 400 and the card warns, in prose, that nobody can shorten a retain-until date
  // afterwards.
  { name: "StateRetentionDays", from: "stateRetentionDays" },
  // Where notices go: the answer noticeEmail, or empty when left out or the owner address, whose own subscription
  // already gets every notice (one address on two subscriptions of one topic is one subscription).
  { name: "NoticeEmail", from: "noticeEmail" },
  // Read back from this stack, so a re-run keeps the generation the authority bucket is at.
  { name: "AuthorityGeneration", from: "authorityGeneration" },
  // The setup code's commitment (flow G step 1).
  { name: "GenesisCommitment", from: "genesisCommitment" },
  // The notary's code and release pins. Derived from the release this run verified and A03's record of the zips'
  // object versions; kept from the stack only when this build carries no verified release.
  { name: "ReleaseBucket", from: "notaryReleaseBucket" },
  { name: "Release", from: "notaryRelease" },
  { name: "NotaryCodeVersion", from: "notaryCodeVersion" },
  // The checks function's code, the same way.
  { name: "ChecksCodeVersion", from: "checksCodeVersion" },
  // The advisory fetch function's code, the same way.
  { name: "AdvisoriesCodeVersion", from: "advisoriesCodeVersion" },
  { name: "ReleaseSha256", from: "notaryReleaseSha256" },
  { name: "KernelSha256", from: "notaryKernelSha256" },
  // Read back from this stack: left to the template's "no", a re-run would strip Defend's bucket statements,
  // DenyDefendDelete among them, from an estate where Defend is on. Only A17 turns it on.
  { name: "DefendEnabled", from: "defendEnabled" },
  // Read back from this stack: only the install service sets it, after the A17 readback.
  { name: "A17Readback", from: "a17Readback" },
  // Read back from this stack: left to the template's "", a re-run would turn the agents off where the model choice
  // turned them on.
  { name: "AgentModelArns", from: "agentModelArns" },
  // Read back beside it: the template has no default, and the profile calls are refused without it.
  { name: "AgentRoutedModelArns", from: "agentRoutedModelArns" },
  // Read back from this stack: only the install gate derives them; left to the template's "", a re-run would empty the
  // proxy's regions and allow lists until the next reconcile.
  { name: "ProxiedRegions", from: "proxiedRegions" },
  { name: "WorkloadEgressHosts", from: "workloadEgressHosts" },
  { name: "WebhookHosts", from: "webhookHosts" },
  { name: "FlowLogsSensor", from: "flowLogsSensor" },
  // the fetch cadence the install gate derives from intel.advisories.fetch; read back, never reset to live.
  { name: "AdvisoriesFetch", from: "advisoriesFetch" },
  // the optional SBOM export, derived by the gate; read back, never reset to off by a re-run.
  { name: "SbomExport", from: "sbomExport" },
  { name: "SbomAdminAccount", from: "sbomAdminAccount" },
  { name: "AlertTopicSubscriptions", from: "alertTopicSubscriptions" },
  { name: "NoticeTopicSubscriptions", from: "noticeTopicSubscriptions" },
  // The owner address: the first keeper's address typed at setup.
  { name: "OwnerEmail", from: "firstOperatorEmail" },
];

// The hourly check is always on the due list (values log.suspended), so an hourly check that stops pages.
export const HUB_MODEL_PARAMS: Readonly<Record<string, string>> = Object.fromEntries(
  LANES.flatMap((lane) =>
    SIGNED_MODEL_FIELDS.map((field) => [
      modelLaneParam(lane, field),
      "The install service reads this value from the effective signed model choice.",
    ]),
  ),
);

export const HUB_FIXED: Readonly<Record<string, string>> = { LogProfile: "true" };

// The ECS template's, shared the same way by the two acts that submit it: A05e (Workload=off) and A11e (on).
export const ECS_PARAMETERS: readonly ActParameterSpec[] = [
  { name: "InstallId", from: "installId" },
  { name: "Vpc", from: "baseOwnVpcId" },
  { name: "ZoneA", from: "ecsZoneA" },
  { name: "ZoneB", from: "ecsZoneB" },
  { name: "S3PrefixListId", from: "s3PrefixListId" },
  { name: "OrgId", from: "organizationId" },
];
