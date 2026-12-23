import { ANSWER_KEYS, type AnswerKey } from "./answers.js";

// Where one parameter's value comes from — the single definition, imported by src/setup/catalogue.ts (which parses
// acts.json) and by tools/acts.ts (which writes it).

// Computed from answers the operator already gave. No AWS call, no question.
export const DERIVED_SOURCES = [
  "consoleHostname",
  "signingHostname",
  "consoleEnabled",
  "noticeEmail",
  "alertEmail",
  "nodeGroupName",
  // Where Warden runs (eks, or ecs after --hosting ecs), and the cluster name the console endpoint carries on each.
  "hosting",
  "consoleClusterName",
  "consoleTargetNaming",
  "auditHubRegion",
] as const;

// The image's own facts.
export const IMAGE_SOURCES = ["capabilitiesSha256"] as const;

// The release manifest's facts, read by R0 on this same run.
export const RELEASE_SOURCES = [
  "helperCodeVersion",
  "responderCodeVersion",
  "signerCodeVersion",
  "releaseBucket",
  "release",
] as const;

// The address acts' facts (A08, A09).
export const ADDRESS_SOURCES = [
  "addressZoneId",
  "addressExistingZoneId",
  "addressZoneNameServers",
  "addressVpcId",
  "addressClusterSecurityGroupId",
  "addressEdgeSubnetCidrs",
  "addressEdgeAvailabilityZones",
  "addressInternetGatewayId",
  "addressControllerRoleArn",
  "addressControllerServiceAccount",
  "addressPagerTopicArn",
] as const;

// Read from the estate directly, with the operator's own session, through calls setup mode already holds.
export const ESTATE_SOURCES = [
  "globalWatcherZones",
  "clusterVpcId",
  "clusterSecurityGroupId",
  "clusterOidcIssuerHost",
  "clusterOidcProviderArn",
  "clusterEndpointSubnetIds",
  "ecsChecksSubnetId",
  "ecsEndpointSecurityGroupId",
  "clusterPrivateSubnetIds",
  "clusterPodIdentityAddon",
  "clusterExistingOidcProviderArn",
  // The node role wardensec-base names, or empty and A05 creates wardensec-node.
  "baseNodeRoleArn",
  "vpcRouteTableIds",
  "vpcEndpointIngressCidr",
  "vpcNatEgressCidrs",
  "vpcS3EndpointId",
  "managementAccount",
  "organizationId",
  // The cluster's EKS audit log group: /aws/eks/<cluster>/cluster when the cluster sends its audit log, and empty, said
  // on the card as a gap, when DescribeCluster answers that it does not.
  "clusterAuditLogGroup",
  // Whether two trail alarms are part of this install.
  "trailLogGroupInAccount",
  // Found when the hub act runs (section 3): the trail's log group from CloudTrail, the source prefix from the node
  // group's subnets.
  "trailLogGroupName",
  "wardensecSourceAddressPrefix",
  // The install's id. A02 draws it once into wardensec-base, and every later act reads it from there and
  // holds every other Warden stack to it (install-id.ts), so it is never redrawn and never typed.
  "installId",
  // The authority bucket's generation.
  "authorityGeneration",
  // The setup code's commitment (flow G step 1).
  "genesisCommitment",
  // A09b's: a new setup code before any genesis, typed, and refused once position 0 exists.
  "genesisReissue",
  // A18's: one generation past what the hub carries, only from a generation that was founded, and the new generation's
  // setup code, typed.
  "authorityGenerationNext",
  "genesisNewGeneration",
  // The notary's code and the release its fold is pinned to. Each is read back from the hub stack and carried forward.
  "notaryReleaseBucket",
  "notaryRelease",
  "notaryCodeVersion",
  // The checks function's code, kept the same way: a re-run would otherwise delete it.
  "checksCodeVersion",
  // The advisory fetch function's code, kept the same way.
  "advisoriesCodeVersion",
  "notaryReleaseSha256",
  "notaryKernelSha256",
  // Whether the hub carries Defend's state-bucket statements.
  "defendEnabled",
  // Defend's way into the cluster: the access entry lives in the cluster stack
  // under DefendEnabled and VerifierSecurityGroupId; the agents' two model lists live in the hub.
  "clusterDefendEnabled",
  "clusterVerifierSecurityGroupId",
  "agentModelArns",
  "agentRoutedModelArns",
  // The egress values the install gate derives. Only the gate's reconcile sets them; a hub act reads them back and
  // carries them, so a re-run never resets the proxy's regions or allow lists to empty.
  "proxiedRegions",
  "workloadEgressHosts",
  "webhookHosts",
  // the flow-log sensor and the keepers' e-mail subscriptions, derived the same way and carried the same way.
  "flowLogsSensor",
  // the advisory fetch cadence the gate derives; carried forward like the egress values.
  "advisoriesFetch",
  // the optional SBOM export and the account that administers Inspector, carried forward the same way.
  "sbomExport",
  "sbomAdminAccount",
  // the A17 readback the install service recorded; empty until then.
  "a17Readback",
  "alertTopicSubscriptions",
  "noticeTopicSubscriptions",
  // The ECS stack's two zones, and the S3 prefix list A02 read into the install service's stack.
  "baseSecretsKeyArn",
  "foundationConfirmKeyArn",
  "baseLedgerKeyArn",
  "foundationEdgeUserPoolArn",
  "foundationEdgeUserPoolId",
  "foundationEdgeClientId",
  "foundationEdgeDomain",
  "foundationEdgeWebAclArn",

  "baseOwnVpcId",
  "ecsZoneA",
  "ecsZoneB",
  "s3PrefixListId",
] as const;

// The roles the hub names.
export const ROLE_SOURCES = [
  "deployRoleArn",
  "installerRoleArn",
  "analystRoleName",
  "auditorRoleName",
  "operatorRoleName",
] as const;

// Act A17's (src/setup/resolve-defend.ts): the Defend stack's inputs.
export const DEFEND_SOURCES = [
  "hubStateBucket",
  "hubAuthorityBucket",
  "controlPlaneSubnetCidr1",
  "controlPlaneSubnetCidr2",
  "controlPlaneSubnetCidr3",
  "controlPlaneSubnetCidr4",
  "controlPlaneRouteTable1",
  "controlPlaneRouteTable2",
  "controlPlaneRouteTable3",
  "controlPlaneRouteTable4",
  "verifierCodeSha256",
  "verifierRuntimeVersionArn",
  "genesisSha256",
  // whether the verifier reserves concurrency 1, which Lambda allows only with 100 or more left unreserved.
  "verifierReserveConcurrency",
  // code signing.
  "codeSigningConfigArn",
  "signedCodeBucket",
  "verifierSignedKey",
  // A10's signer zip as the account's own profile signed it, and that signed zip's digest.
  "signerSignedKey",
  "signerCodeSha256",
] as const;

export const READ_SOURCES = [...ADDRESS_SOURCES, ...ESTATE_SOURCES, ...ROLE_SOURCES, ...DEFEND_SOURCES] as const;

export type DerivedSource = (typeof DERIVED_SOURCES)[number];
export type ImageSource = (typeof IMAGE_SOURCES)[number];
export type ReleaseSource = (typeof RELEASE_SOURCES)[number];
export type AddressSource = (typeof ADDRESS_SOURCES)[number];
export type EstateSource = (typeof ESTATE_SOURCES)[number];
export type RoleSource = (typeof ROLE_SOURCES)[number];
export type DefendSource = (typeof DEFEND_SOURCES)[number];
export type ReadSource = (typeof READ_SOURCES)[number];

// A value an approver chose and the step leaves to the template's default on a first install: read back from the step's
// own stack on every later run, so an update never changes what an approver chose. One source per (stack, parameter),
// `kept.<stack key>.<parameter>`; tools/acts writes one for every approver-chosen parameter a step defaults (the
// class model, tools/param-class.ts), so no list of them lives here.
export const KEPT_STACKS = ["address", "cluster", "defend", "edge", "hub", "hubGlobal", "runtime"] as const;
export type KeptStack = (typeof KEPT_STACKS)[number];
export type KeptSource = `kept.${KeptStack}.${string}`;
export const KEPT_SOURCE = /^kept\.(address|cluster|defend|edge|hub|hubGlobal|runtime)\.([A-Za-z][A-Za-z0-9]{0,254})$/;

export const keptSource = (stack: KeptStack, parameter: string): KeptSource => `kept.${stack}.${parameter}`;

export function parseKeptSource(source: string): { stack: KeptStack; parameter: string } | null {
  const m = KEPT_SOURCE.exec(source);
  return m === null ? null : { stack: m[1] as KeptStack, parameter: m[2] as string };
}

export type ParameterSource = AnswerKey | ImageSource | ReleaseSource | DerivedSource | ReadSource | KeptSource;

// Every source that is not an answer.
export type NonAnswerSource = Exclude<ParameterSource, AnswerKey>;

const EVERY: readonly string[] = [
  ...ANSWER_KEYS,
  ...IMAGE_SOURCES,
  ...RELEASE_SOURCES,
  ...DERIVED_SOURCES,
  ...READ_SOURCES,
];

export function isParameterSource(value: string): value is ParameterSource {
  return EVERY.includes(value) || KEPT_SOURCE.test(value);
}

// What a catalogue that names something else is told.
export const NOT_A_SOURCE =
  "which is neither a question Warden asks, a value the image knows about itself, a fact of the release, nor a value it reads from your environment";
