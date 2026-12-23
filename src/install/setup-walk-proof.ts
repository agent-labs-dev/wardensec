import { sha256, utf8 } from "../authority/kernel/intrinsics.js";
import { LANES } from "../authority/kernel/policykeys/model-target.js";
import { modelLaneParam, SIGNED_MODEL_FIELDS } from "../model/scanner-route.js";

export type WalkProofClass = "committed" | "source" | "release" | "bytes";
type Registry = Readonly<Record<string, WalkProofClass>>;

function parameters(groups: Partial<Record<WalkProofClass, string>>): Registry {
  const fields: Record<string, WalkProofClass> = Object.create(null);
  for (const [proof, names] of Object.entries(groups) as [WalkProofClass, string][]) {
    for (const name of names.trim().split(/\s+/)) {
      if (Object.hasOwn(fields, name)) throw new Error(`Duplicate setup proof for ${name}`);
      fields[name] = proof;
    }
  }
  return Object.freeze(fields);
}

function carried(registry: Registry, changed: Registry): Registry {
  for (const name of Object.keys(changed)) {
    if (!Object.hasOwn(registry, name)) throw new Error(`Unknown carried setup parameter ${name}`);
  }
  return Object.freeze({
    ...Object.fromEntries(Object.keys(registry).map((name) => [name, "source" as const])),
    ...changed,
  });
}

const base = parameters({
  committed: `
    ApprovedEksAuditLogGroupArn ApprovedEksNetwork ApprovedTrailLogGroupArn ConsoleHostname DefendProduct
    ExistingPublicZoneId GitHubOidcProviderArn Hosting InstallId InstallerClusterName InstallerMfaWindow
    InstallerPrincipals InstallerTrust NodeRoleArn OperatorPermissionSets OperatorRoles OrgId PermissionSetName
    PolicyCheckSubjects PublicZoneName SbomSourceAccount SigningHostname
  `,
  source: "DeployJournalVersion",
});
const baseDeploy = parameters({
  source: `
    ApprovedEksAuditLogGroupArn ApprovedPublicZoneId ApprovedTrailLogGroupArn EdgeUserPoolArn EdgeWebAclArn Hosting
    InstallId NodeRoleArn OwnVpcId
  `,
});
const releaseStore = parameters({
  committed: "BootstrapPrincipalArn Retiring",
  source: "DeployRoleSuffix InstallId NodeRoleArn",
  release: "GateTemplateSha256 GateZipSha256",
});
const applier = parameters({
  committed: "ApplierReserveConcurrency ApplierZipVersion DeploymentCustodianArn Hosting OrgId",
  source: "DeployRoleSuffix InstallId",
  release: "ApplierZipSha256",
});
const gate = parameters({
  committed: `
    AdministratorAlbSecurityGroupId AdministratorChecksSecurityGroupId AdministratorConsoleSecurityGroupId
    AdministratorHandsSecurityGroupId AdministratorNodeSecurityGroupId ApprovedEksReadersSha256 AuthorityBucket
    BootstrapObjectUIDs BreakglassPrincipals ClusterName ClusterSecurityGroupId GateBootstrap GateZipKey GenesisHash
    Hosting NodeRoleArn OwnerEmail PagerEmail PrivateSubnetIds S3PrefixListId VpcId
  `,
  source:
    "DeployRoleSuffix EdgeClientId EdgeDomain EdgeUserPoolArn EdgeUserPoolId EdgeWebAclArn GateZipVersion InstallId LogsKeyArn ReleaseBucket SbomKeyArn",
  release: "GateZipSha256",
});
const runtimeNetwork = parameters({
  committed: "FootprintSize OrgId S3PrefixListId SpokeRoleName WitnessAccountId Workload ZoneA ZoneB",
  source: "InstallId Vpc",
  release: `
    ConfigSha256 ConfigVersion ConsoleTargetGroupArn EgressConfigSha16 EgressConfigSha256 EgressConfigVersion
    FounderEmail ImageDigest InstallParams KernelSha256 LogConfigSha256 LogConfigVersion LogSuspended PushStagedSecretArn ReleaseSeq
    ReleaseSha256 ReleaseVersion
  `,
});
const hub = parameters({
  committed: `
    A17Readback AccessLogBucket AdvisoriesFetch AgentModelArns AgentRoutedModelArns AlertTopicSubscriptions
    AnalystRoleName AuditorRoleName AuthorityGeneration ClusterAuditLogGroup ClusterName ConsoleEnabled CoverageEvaluationPeriods
    CreateDashboard CreateUnusedAccessAnalyzer DeadmanEvaluationPeriods DefendEnabled DnsAlarmsPage
    FlowLogBucket FlowLogsSensor GenesisCommitment GlobalRegion Hosting LogProfile ManagedBy ManagementAccount NoticeEmail
    NoticeTopicSubscriptions OperatorRoleName OrgId OwnerEmail PagerEndpoint PagerProtocol ProxiedRegions ReconEnabled
    RegionalAuditOptOut RegionalAuditRegions SbomAdminAccount SbomExport SilenceCountsFrom SpokeRoleName
    ExportEventBridge ExportSecurityHub SpoolExportDays SpoolOutboxDays SpoolTailDays StateRetentionDays TrailLogGroupInAccount TrailLogGroupName
    WebhookHosts WitnessAccountId WorkloadEgressHosts
  `,
  source: `
    ${LANES.flatMap((lane) => SIGNED_MODEL_FIELDS.map((field) => modelLaneParam(lane, field))).join(" ")}
    AdministratorChecksSecurityGroupId AdvisoriesCodeVersion ChecksCodeVersion DeployRoleSuffix EcsChecksSubnetId EcsEndpointSecurityGroupId
    EndpointIngressCidr EndpointSubnetIds
    InstallId LedgerKeyArn NatEgressCidrs NotaryCodeVersion OidcIssuerHost OidcProviderArn ReleaseBucket ReuseEndpointIds
    ReuseS3EndpointId RouteTableIds SecretsKeyArn VpcId WardensecSourceAddressPrefix
  `,
  release: "KernelSha256 Release ReleaseSha256 ReviewedCapabilities",
});
const edge = parameters({
  committed: `
    AlertEmail ClusterName ConsoleHostname ConsoleIngressCidrs ConsoleTargetNaming ControllerDenyWaiver ControllerRoleArn
    ControllerServiceAccount EdgeDeletionProtection EdgeEnabled EdgeGeneration EdgeTraffic FirstOperatorDisplayName
    FirstOperatorEmail PasskeySignIn RepositoryUrl SessionHours SignerIngressCidrs SigningHostname
    SigningHostnameChange WhereDnsLives ZoneName
  `,
  source: `
    AdministratorAlbSecurityGroupId AdministratorConsoleSecurityGroupId ClusterSecurityGroupId CodeSigningConfigArn DeployRoleSuffix
    EdgeAvailabilityZones EdgeClientId EdgeDomain EdgeSubnetCidrs EdgeUserPoolArn EdgeUserPoolId EdgeWebAclArn
    InstallId InternetGatewayId PagerTopicArn ReleaseBucket SignedCodeBucket SignerCodeSha256 SignerCodeVersion
    SignerSignedKey VpcId ZoneId ZoneNameServers
  `,
  release: "Release ReviewedCapabilities",
});
const gateClose = carried(gate, parameters({ committed: "GateBootstrap" }));

/** Effective CloudFormation settings, including defaults and values carried through updates. */
export const WALK_STACK_PROOFS = Object.freeze({
  "A02:base": base,
  "A02:sign-in": parameters({
    committed: "ClusterName Hosting",
    source:
      "AuditorIamUser ConsoleHostname EdgeClientId EdgeDomain EdgeUserPoolId InstallId LedgerKeyArn OperatorPermissionSets OperatorRoles",
  }),
  "A02:boundaries": parameters({
    committed: "AgentModelArns AgentRoutedModelArns FlowLogBucket FlowLogsSensor OrgId SpokeRoleName WitnessAccountId",
    source: `
      AuthorityBucket ConsoleHostname DefendProduct DeployRoleSuffix EdgeClientId EdgeDomain EdgeUserPoolArn EdgeUserPoolId
      EdgeWebAclArn Hosting InstallId LedgerKeyArn LedgerLogGroup LogsKeyArn OwnVpcId ReleaseBucket SbomKeyArn
      SigningHostname StateBucket TrailLogGroupName
    `,
  }),
  "A02:deploy-ecs": baseDeploy,
  "A02:deploy-eks": Object.freeze({
    ...baseDeploy,
    ...parameters({
      committed: `
        ApprovedEksNetwork1 ApprovedEksNetwork2 ApprovedEksNetwork3 ApprovedEksNetwork4 ApprovedEksNetwork5
        ApprovedEksNetwork6 ApprovedEksSecurityGroupId ApprovedEksVpcId
      `,
      source: "InstallerClusterName",
    }),
  }),
  "A02:release": releaseStore,
  "A02:release-foundation": parameters({
    source: "InstallId ReleaseCustodyStage SetupCustodianArn",
    release: "GateTemplateSha256 GateZipSha256",
  }),
  "A02:seal": carried(releaseStore, parameters({ committed: "BootstrapPrincipalArn" })),
  "A02:store-follow": carried(releaseStore, {}),
  "A02:applier-create": applier,
  "A02:applier-activate": Object.freeze({ ...applier, ApplierZipVersion: "source" as const }),
  "A02:gate": gate,
  A05: parameters({
    committed: `
      AdministratorNodeSecurityGroupId AmiType CapacityType ClusterName ClusterSecurityGroupId DefendEnabled
      ExistingOidcProviderArn ExistingPodIdentityAddon FootprintSize InstanceTypes NodeCount NodeGroupName
      NodeRoleArn NodeSubnetIds OidcIssuerHost VerifierSecurityGroupId VolumeGiB
    `,
    source: "InstallId",
  }),
  A05e: runtimeNetwork,
  A06: hub,
  "A06c:gate": carried(gate, {}),
  A07: parameters({
    source: "DeployRoleSuffix EdgeZoneIds",
    committed: "GlobalRegion HubRegion ManagedBy PagerEndpoint PagerProtocol ReconHubRegion SpokeRoleName",
  }),
  A08: parameters({ committed: "ExistingZoneId WhereDnsLives ZoneName", source: "InstallId" }),
  A10: edge,
  A10b: carried(edge, parameters({ committed: "EdgeDeletionProtection" })),
  A11e: parameters({
    committed: "FootprintSize LogSuspended OrgId S3PrefixListId SpokeRoleName WitnessAccountId Workload ZoneA ZoneB",
    source: "ConsoleTargetGroupArn InstallId PushStagedSecretArn Vpc",
    release: "ImageDigest KernelSha256 ReleaseSeq ReleaseSha256 ReleaseVersion",
    bytes:
      "ConfigSha256 ConfigVersion EgressConfigSha16 EgressConfigSha256 EgressConfigVersion FounderEmail InstallParams LogConfigSha256 LogConfigVersion",
  }),
  "A11:close": gateClose,
  "A11e:close": gateClose,
  "A06:regional": parameters({
    committed:
      "GlobalRegion HubAccountId HubClusterName HubRegion ManagedBy NatEgressCidrs ReconEnabled RegionalAuditOnly SbomExportAccount SpokeRoleName VpceIds",
    source: "InstallId StateBucketName TrailLogGroupName",
  }),
});

export const WALK_OBJECT_PROOFS = Object.freeze({
  "A02:archive": parameters({ source: "Bucket", release: "Key Sha256" }),
  "A03:stock": parameters({ source: "Bucket", release: "Key Sha256" }),
  "A03:receipt": parameters({ source: "Bucket Key Sha256" }),
  "A06:licence": parameters({ committed: "Key Sha256", source: "Bucket" }),
  "A10:signer": parameters({ source: "Bucket Key Sha256" }),
  "A11e:document": parameters({ source: "Bucket", bytes: "Key Sha256" }),
  "A11r:readers": parameters({ source: "Bucket", committed: "Key Sha256" }),
});

export type WalkStackOperation = keyof typeof WALK_STACK_PROOFS;
export type WalkObjectOperation = keyof typeof WALK_OBJECT_PROOFS;
export type WalkWrite =
  | { kind: "stack"; operation: WalkStackOperation }
  | { kind: "object"; operation: WalkObjectOperation };
export type WalkProof = { readonly kind: WalkProofClass; readonly sha256: string };
export type WalkProofs = Readonly<Record<string, WalkProof | undefined>>;

export interface WalkObjectProof {
  readonly operation: WalkObjectOperation;
  readonly Bucket: string;
  readonly Key: string;
  readonly Sha256: string;
}

export function walkHash(value: string): string {
  return Buffer.from(sha256(utf8(value))).toString("hex");
}

export function walkValueProof(kind: WalkProofClass, value: string): WalkProof {
  return { kind, sha256: walkHash(value) };
}

export function requireWalkProof(
  write: WalkWrite,
  effective: Readonly<Record<string, string>>,
  proofs: WalkProofs,
): void {
  const registry: Registry =
    write.kind === "stack" ? WALK_STACK_PROOFS[write.operation] : WALK_OBJECT_PROOFS[write.operation];
  const refused = [...new Set([...Object.keys(registry), ...Object.keys(effective)])].filter((name) => {
    const proof = proofs[name];
    const kind = registry[name];
    const value = effective[name];
    if (
      write.kind === "stack" &&
      (name === "DeployJournalVersion" || name === "DeployRoleSuffix") &&
      value === undefined &&
      proof === undefined
    )
      return false;
    return !kind || !proof || proof.kind !== kind || value === undefined || walkHash(value) !== proof.sha256;
  });
  if (refused.length > 0)
    throw new Error(
      `${write.operation}: could not verify the approved ${refused.join(", ")}. Run warden setup go again.`,
    );
}

export function requireWalkObject(bucket: string, key: string, digest: string, proof: WalkObjectProof): void {
  const write = { kind: "object", operation: proof.operation } as const;
  const registry = WALK_OBJECT_PROOFS[proof.operation];
  const fields = { Bucket: bucket, Key: key, Sha256: digest };
  const proofs = Object.fromEntries(
    (["Bucket", "Key", "Sha256"] as const).map((name) => {
      const kind = registry[name];
      return [name, kind && walkValueProof(kind, proof[name])];
    }),
  );
  requireWalkProof(write, fields, proofs);
}
