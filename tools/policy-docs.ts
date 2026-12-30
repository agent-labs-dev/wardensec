import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { networkSlots } from "../src/install/contract.js";
import { awsOwnedStatement, estateCallersStatement } from "../src/install/s3-endpoint-policy.js";
import { ACCEPTED_PARTITIONS } from "../src/model/config.js";
import {
  CfnError,
  type CfnObject,
  type CfnValue,
  extractPolicyDocuments,
  findPolicyDoc,
  iamSize,
  type NormaliseMap,
  normalise,
  orgSizeBytes,
  type PolicyDoc,
  parseTemplate,
} from "./cfn.js";
import { compareInstants, isoInstant } from "./defend-iam.js";
import { iamDocument } from "./design.js";
import { longestAccepted, longestMap, type ParameterSpec } from "./param-longest.js";
import { glob } from "./policy-eval.js";
import { GLOBAL_MAP, HUB_MAP, REPRESENTATIVE_VALUES, SPOKE_MAP } from "./policy-maps.js";
import { type PlaceholderValues, renderJson } from "./render-placeholders.js";

// Every IAM-shaped document the repo ships, rendered at representative size in each partition the product installs into, against its AWS
// cap (6,144 IAM characters for a managed policy; Organizations' per-type caps below) — and the parity checks that prove the templates carry the design's JSON
// verbatim, and the CloudFormation quotas each template must fit.

export const ROOT = fileURLToPath(new URL("..", import.meta.url));

export const CAPS = {
  managedPolicy: 6144,
  trustPolicy: 2048,
  inlineRolePolicy: 10240,
  bucketPolicy: 20480,
  keyPolicy: 32768,
  secretResourcePolicy: 20480,
  endpointPolicy: 20480,
  topicPolicy: 30720,
  repositoryPolicy: 10240,
  eventPattern: 2048,
  // Organizations' maximum policy document sizes
  // (https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html).
  serviceControlPolicy: 10240,
  resourceControlPolicy: 5120,
  delegationPolicy: 40000,
} as const;

/** The kinds of organisation document the size gate measures, as Organizations names the first two. */
export type OrgPolicyType = "SERVICE_CONTROL_POLICY" | "RESOURCE_CONTROL_POLICY" | "DELEGATION_POLICY";

export const ORG_CAPS: Readonly<Record<OrgPolicyType, number>> = {
  SERVICE_CONTROL_POLICY: CAPS.serviceControlPolicy,
  RESOURCE_CONTROL_POLICY: CAPS.resourceControlPolicy,
  DELEGATION_POLICY: CAPS.delegationPolicy,
};

// The partitions the size gate measures every document in: exactly those config.yaml accepts, the partitions a stack
// may be created in. A document is held to its cap at its largest rendering over this set, so a partition added to the
// config is measured with no other change, and one the product refuses has nothing to apply.
export const GATE_PARTITIONS: readonly string[] = ACCEPTED_PARTITIONS;

/** Placeholder values moved to `partition`: <P>, and every ARN a value spells out. */
export function inPartition(values: PlaceholderValues, partition: string): PlaceholderValues {
  const move = (v: string): string => v.replaceAll("arn:aws:", `arn:${partition}:`);
  return Object.fromEntries(
    Object.entries(values).map(([k, v]) => [k, k === "P" ? partition : typeof v === "string" ? move(v) : v.map(move)]),
  );
}

function measuredIn(partitions: readonly string[]): readonly string[] {
  if (partitions.length === 0) throw new Error("the size gate was given no partition to measure in");
  return partitions;
}

// CloudFormation quotas (AWSCloudFormation/latest/UserGuide/cloudformation-limits.html): a template launched from S3 is
// at most 1 MB; 500 resources, 200 parameters, 200 outputs; a parameter value at most 4,096 bytes.
export const TEMPLATE_LIMITS = {
  s3Bytes: 1_000_000,
  inlineBytes: 51_200,
  resources: 500,
  parameters: 200,
  outputs: 200,
  parameterValueBytes: 4096,
} as const;

export interface Template {
  name: string;
  file: string;
  map: NormaliseMap;
}

// The hub reads as has it, the console and its secret off; the global template's edge watchers take the zone ids as a
// list placeholder.
export const HUB_TEMPLATE_MAP: NormaliseMap = {
  ...HUB_MAP,
  refs: {
    ...HUB_MAP.refs,
    SecretsKeyArn: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<SECRETS_KEY_ID>",
    SbomKeyArn: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<SBOM_KEY_ID>",
    LedgerKeyArn: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<LEDGER_KEY_ID>",
  },
  conditions: { ...HUB_MAP.conditions, CreateConsoleSecret: false, IncludesDefend: true },
};

export const GLOBAL_TEMPLATE_MAP: NormaliseMap = {
  ...GLOBAL_MAP,
  refs: { ...GLOBAL_MAP.refs, EdgeZoneIds: ["<EDGE_ZONE_IDS>"] },
};

export const ADDRESS_MAP: NormaliseMap = {
  refs: { ClusterName: "<CLUSTER>", InstallId: "<INSTALL_ID>" },
  getAtts: {},
  conditions: { Elsewhere: true },
};

// the gate stack, every branch on (bootstrap access, three break-glass entries).
const SIGN_IN_REFS = {
  ClusterName: "<CLUSTER>",
  ScannerPodBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/wardensec-pod-boundary-scanner",
  ConsolePodBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/wardensec-pod-boundary-console",
  SecretsKeyArn: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<SECRETS_KEY_ID>",
  ConfirmKeyArn: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<UUID>",
  DefendProduct: "defend",
  SbomKeyArn: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<SBOM_KEY_ID>",
  LogsKeyArn: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<UUID>",
  SbomSourceAccount: "<HUB_ACCT>",
  EdgeUserPoolId: "<REGION>_<POOL_SUFFIX>",
  EdgeUserPoolArn: "arn:<P>:cognito-idp:<REGION>:<HUB_ACCT>:userpool/<REGION>_<POOL_SUFFIX>",
  EdgeWebAclArn: "arn:<P>:wafv2:<REGION>:<HUB_ACCT>:regional/webacl/wardensec-edge/<UUID>",
  EdgeDomain: "wardensec-edge-abcdefgh",
  EdgeClientId: "abc123def456",
};
export const GATE_MAP: NormaliseMap = {
  refs: {
    DeployRoleSuffix: "",
    ...SIGN_IN_REFS,
    PagerTopic: "arn:<P>:sns:<REGION>:<HUB_ACCT>:wardensec-pager",
    InstallId: "<INSTALL_ID>",
    GenesisHash: "<HEX64>",
    GateBootstrap: "yes",
    Hosting: "eks",
    BreakglassPrincipals: "arn:<P>:iam::<HUB_ACCT>:role/<BREAKGLASS_1>",
    ClusterName: "<CLUSTER>",
    ClusterSecurityGroupId: "<CLUSTER_SG>",
    VpcId: "vpc-<HEX17>",
    PrivateSubnetIds: ["subnet-<HEX17>"],
    S3PrefixListId: "pl-<HEX17>",
    GateZipKey: "gate/<HEX16>/wardensec-gate.zip",
    GateZipVersion: "<VERSION_ID>",
    GateZipSha256: "<SHA256_HEX>",
    ReleaseBucket: "wardensec-release-<HUB_ACCT>-<INSTALL_ID>",
    AuthorityBucket: "wardensec-authority-<HUB_ACCT>-<INSTALL_ID>-g01",
    NodeRoleArn: "arn:<P>:iam::<HUB_ACCT>:role/wardensec-node",
    GateBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Gate",
    SchedulerBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Gate-Scheduler",
    RetireBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Gate-Retire",
    GateLogGroup: "/wardensec/gate",
    GateFunction: "wardensec-gate",
    HandsFunction: "wardensec-gate-kube",
    RetireFunction: "wardensec-gate-retire",
    RetireKubeFunction: "wardensec-gate-retire-kube",
    GateAlias: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate:live",
    HandsAlias: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate-kube:live",
    RetireAlias: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate-retire:live",
    RetireKubeAlias: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate-retire-kube:live",
    HandsSecurityGroup: "sg-<HEX17>",
    SweepScheduleGroup: "wardensec-gate",
  },
  getAtts: {
    "GateRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate",
    "HandsRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Kube",
    "RetireRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Retire",
    "RetireKubeRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Retire-Kube",
    "SchedulerRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Scheduler",
    "GateVersion.Version": "1",
    "HandsVersion.Version": "1",
    "RetireVersion.Version": "1",
    "RetireKubeVersion.Version": "1",
  },
  // EKS, which adds the Kubernetes half's statements; ECS only takes them away (tools/gate-hosting.test.ts).
  conditions: {
    HasExportKey: true,
    SerialDeploy: false,
    SerialDeployRole: false,
    MakeRepositories: true,
    Bootstrap: true,
    HasBreakglass1: true,
    HasBreakglass2: true,
    HasBreakglass3: true,
    HasNodeRole: true,
    HasPublicZone: true,
    HasTrailGroup: true,
    HasAuditGroup: true,
    IsEks: true,
    IsEcs: false,
    IncludesDefend: false,
    Breakglass1OnEks: true,
    Breakglass2OnEks: true,
    Breakglass3OnEks: true,
  },
};

// Every branch that adds to a document is on: setup open, passkeys on, a controller role, this stack's own topic.
export const EDGE_MAP: NormaliseMap = {
  refs: {
    DeployRoleSuffix: "",
    ...SIGN_IN_REFS,
    EdgeGeneration: "999999999999",
    EdgeDeletionProtection: "on",
    EdgeTraffic: "active",
    InstallId: "<INSTALL_ID>",
    ZoneId: "<EDGE_ZONE_ID>",
    ClusterName: "<CLUSTER>",
    VpcId: "<EDGE_VPC_ID>",
    ClusterSecurityGroupId: "<CLUSTER_SG>",
    NatEgressCidrs: ["<NAT_EIP>/32"],
    ControllerRoleArn: "<CONTROLLER_ROLE_ARN>",
    AdministratorAlbSecurityGroupId: "sg-<HEX17>",
    AdministratorConsoleSecurityGroupId: "sg-<HEX17>",
    BootstrapSecret:
      "arn:<P>:secretsmanager:<REGION>:<HUB_ACCT>:secret:wardensec/<INSTALL_ID>/bootstrap-operator-AbCdEf",
    EdgeLogBucket: "wardensec-edge-logs-<HUB_ACCT>-<INSTALL_ID>",
    EdgeTopic: "arn:<P>:sns:<REGION>:<HUB_ACCT>:wardensec-alerts",
    UserPool: "<REGION>_<POOL_SUFFIX>",
    Alb: "arn:<P>:elasticloadbalancing:<REGION>:<HUB_ACCT>:loadbalancer/app/wardensec/<HEX16>",
    Certificate: "arn:<P>:acm:<REGION>:<HUB_ACCT>:certificate/<UUID>",
    EdgeRouteTable: "rtb-<HEX17>",
    EdgeSubnetARouteTableAssociation: "rtbassoc-<HEX17>",
    EdgeSubnetBRouteTableAssociation: "rtbassoc-<HEX17>",
    EdgeSubnetA: "subnet-<HEX17>",
    EdgeSubnetB: "subnet-<HEX17>",
  },
  getAtts: {
    "UserPool.Arn": "arn:<P>:cognito-idp:<REGION>:<HUB_ACCT>:userpool/<REGION>_<POOL_SUFFIX>",
    "AlbSecurityGroup.GroupId": "sg-<HEX17>",
    "ClusterSgIngress.Id": "sgr-<HEX17>",
    "WebAcl.Arn": "arn:<P>:wafv2:<REGION>:<HUB_ACCT>:regional/webacl/wardensec/<UUID>",
  },
  conditions: {
    SetupOn: true,
    EdgeOn: true,
    PasskeysOn: true,
    ProtectEdgeLoadBalancer: true,
    EdgeTransferPending: false,
    ForwardEdgeTraffic: true,
    HasPagerTopic: false,
    OwnTopic: true,
    HasAlertEmail: true,
    OwnTopicWithEmail: true,
    HasSetupOperators: true,
    HasControllerRole: true,
    AdministratorOwnsAlbGroup: false,
    CreateAlbGroup: true,
    ElbLogServicePrincipal: false,
  },
  mappingDefaults: { ElbLogDelivery: "<ELB_LOG_ACCOUNT>" },
};

// The base stack at its largest (a Witness and the IAM-user trust shape, the longest of the three), and the release
// store's: a bootstrap admin still set, a Witness and a node role.
export const BASE_MAP: NormaliseMap = {
  pseudo: { "AWS::URLSuffix": "amazonaws.com" },
  refs: {
    DeployRoleSuffix: "",
    LedgerKeyArn: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<LEDGER_KEY_ID>",
    GateMeasurementPolicy: "arn:<P>:iam::<HUB_ACCT>:policy/wardensec/InventoryRead",
    GateMeasurementBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/wardensec/InventoryBoundary",
    ApprovedEksVpcId: "vpc-0123456789abcdef0",
    ApprovedEksSecurityGroupId: "sg-0123456789abcdef0",
    ...Object.fromEntries(
      Array.from({ length: 6 }, (_, i) => [
        `ApprovedEksNetwork${i + 1}`,
        [
          "arn:<P>:ec2:<REGION>:<HUB_ACCT>:subnet/subnet-0123456789abcdef0",
          "arn:<P>:ec2:<REGION>:<HUB_ACCT>:route-table/rtb-0123456789abcdef0",
        ],
      ]),
    ),

    ...SIGN_IN_REFS,
    PublicZoneName: "",
    ExistingPublicZoneId: "",
    PublicZone: "Z" + "0".repeat(31),
    OwnVpcId: "vpc-0123456789abcdef0",
    ApprovedTrailLogGroupArn: "arn:aws:logs:us-east-1:<HUB_ACCT>:log-group:/trail/approved:*",
    ApprovedEksAuditLogGroupArn: "arn:aws:logs:us-east-1:<HUB_ACCT>:log-group:/aws/eks/reference-cluster/cluster:*",
    ApprovedPublicZoneId: "Z0123456789ABCDEFGHIJ",
    Hosting: "eks",
    InstallId: "<INSTALL_ID>",
    DeploymentCustodianArn: "<BOOTSTRAP_PRINCIPAL_ARN>",
    DeploymentArtifacts: "wardensec-templates-<HUB_ACCT>-<REGION>-<INSTALL_ID>",
    ApplierZipSha256: "<SHA256_HEX>",
    ApplierZipVersion: "version",
    ApplierReadBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Applier-Read",
    ApplierBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Applier",
    ApplierGrants: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Applier-Grants",
    ApplierReadGrants: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Applier-ReadGrants",
    ApplierArtifactPins: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Applier-ArtifactPins",
    FuseClockBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Applier-Fuse",
    InstallerPrincipals: ["<INSTALLER_PRINCIPAL_ARNS>"],
    InstallerMfaWindow: "3600",
    InstallerClusterName: "<CLUSTER>",
    PermissionSetName: "<PERMISSION_SET>",
    BootstrapPrincipalArn: "<BOOTSTRAP_PRINCIPAL_ARN>",
    GateZipSha256: "<SHA256_HEX>",
    GateTemplateSha256: "<SHA256_HEX>",
    WitnessAccountId: "<WITNESS_ACCT>",
    OrgId: "<ORG_ID>",
    NodeRoleArn: "<NODE_ROLE_ARN>",
    OperatorRoles: "create",
    OperatorPermissionSets: "*",
    AuditorIamUser: "arn:<P>:iam::<HUB_ACCT>:user/installation-auditor",
    PolicyCheckSubjects: ["repo:example-org/warden:ref:refs/heads/main"],
    GitHubOidcProviderArn: "",
    GitHubOidcProvider: "arn:<P>:iam::<HUB_ACCT>:oidc-provider/token.actions.githubusercontent.com",
    ReleaseBucket: "wardensec-release-<HUB_ACCT>-<INSTALL_ID>",
    MemberAdminBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-MemberAdmin",
    InstallerBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Installer",
    BootstrapDeploymentBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-BootstrapDeployment",
    DeployBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Deploy",
  },
  getAtts: {
    "DeploymentArtifacts.Arn": "arn:<P>:s3:::wardensec-templates-<HUB_ACCT>-<REGION>-<INSTALL_ID>",
    "ApplierJournal.Arn": "arn:<P>:s3:::wardensec-apply-<HUB_ACCT>-<REGION>-<INSTALL_ID>",
    "ApplierRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Applier",
    "FuseClockRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Applier-Fuse",
    "SbomKey.Arn": "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<SBOM_KEY_ID>",
    "LogsKey.Arn": "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<UUID>",
    "InstallerRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Installer",
    "UserPool.Arn": "arn:<P>:cognito-idp:<REGION>:<HUB_ACCT>:userpool/<REGION>_<POOL_SUFFIX>",
    "DeployRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
    "IacDeployRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/wardensec-iac-deploy",
    "AnalystRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/wardensec-analyst",
    "AuditorRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/wardensec-auditor",
    "OperatorRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/wardensec-operator",
    "PolicyCheckRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/wardensec-policy-check",
  },
  conditions: {
    HasExportKey: true,
    SerialDeploy: false,
    SerialDeployRole: false,
    MakeRepositories: true,
    ActivateApplier: true,
    OwnZone: true,
    ...Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`Net${i + 1}`, true])),

    IsEcs: false,
    IncludesDefend: true,
    IsEks: true,
    HasBootstrap: true,
    HasWitness: true,
    HasNodeRole: true,
    HasPublicZone: true,
    HasTrailGroup: true,
    HasAuditGroup: true,
    InstallerClusterNamed: true,
    IamUserTrust: true,
    IdentityCenter: false,
    HasOrg: true,
    MakeOperatorRoles: true,
    NamedSets: false,
    HasOperatorSets: true,
    OperatorSetsNamed: false,
    UseAuditorIamUser: true,
    PolicyCheck: true,
    MakeGitHubProvider: true,
  },
};

// REPRESENTATIVE_VALUES plus the install templates' placeholders.
export const DEFEND_MAP: NormaliseMap = {
  refs: {
    DeployRoleSuffix: "",
    ConfirmKeyArn: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<UUID>",
    StateBucket: "<STATE_BUCKET>",
    InstallId: "<INSTALL_ID>",
    AuthorityBucket: "<AUTHORITY_BUCKET>",
    OrgId: "<ORG_ID>",
    DefendAccounts: ["<HUB_ACCT>", "<SPOKE_ACCT>"],
    Release: "v1.0.0",
    SignedCodeBucket: "<SIGNED_CODE_BUCKET>",
    VerifierSignedKey: "signed/wardensec-verifier/<SHA256_HEX>/<SIGNING_JOB_ID>",
    CodeSigningConfigArn: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:code-signing-config:<CSC_ID>",
    NatAddress: "<DEFEND_EIP>",
    StsEndpoint: "vpce-<HEX17>",
    S3Endpoint: "vpce-<HEX17>",
    DefendVpc: "vpc-<HEX17>",
    PrivateSubnetA: "subnet-<HEX17>",
    PrivateSubnetB: "subnet-<HEX17>",
    PublicSubnet: "subnet-<HEX17>",
    PrivateRouteTable: "rtb-<HEX17>",
    PublicRouteTable: "rtb-<HEX17>",
    VerifierSecurityGroup: "sg-<HEX17>",
    StsEndpointSecurityGroup: "sg-<HEX17>",
    NatGateway: "nat-<HEX17>",
    VerifierBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Defend-Verifier",
    VerifierFunction: "wardensec-defend",
    VerifierAlias: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-defend:live",
    LedgerDefendLogGroup: "/wardensec/ledger-defend",
    ConfirmKey: "<UUID>",
    ConfirmTopic: "arn:<P>:sns:<REGION>:<HUB_ACCT>:wardensec-defend-confirm",
  },
  getAtts: {
    "TrailQueue.Arn": "arn:<P>:sqs:<REGION>:<HUB_ACCT>:wardensec-defend-trail",
    "IntakeQueue.Arn": "arn:<P>:sqs:<REGION>:<HUB_ACCT>:wardensec-defend-intake",
    "OrderQueue.Arn": "arn:<P>:sqs:<REGION>:<HUB_ACCT>:wardensec-defend-orders",
    "OrderWideQueue.Arn": "arn:<P>:sqs:<REGION>:<HUB_ACCT>:wardensec-defend-orders-wide",
    "ConfirmKey.Arn": "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<UUID>",
    "VerifierRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Defend-Verifier",
    "SweepRule.Arn": "arn:<P>:events:<REGION>:<HUB_ACCT>:rule/wardensec-defend-sweep",
    "TrailRule.Arn": "arn:<P>:events:<REGION>:<HUB_ACCT>:rule/wardensec-trail/wardensec-defend-trail-in",
  },
  conditions: {
    DefendActive: true,
    HasClusterNetwork: true,
    HasClusterSubnet2: true,
    HasClusterSubnet3: true,
    HasClusterSubnet4: true,
    HasClusterRouteTable2: true,
    HasClusterRouteTable3: true,
    HasClusterRouteTable4: true,
    Reserved: true,
    HasOrg: true,
  },
};

// The Defend member stack (slices S33): one per Defend account, so its own account is the spoke's.
export const DEFEND_SPOKE_MAP: NormaliseMap = {
  pseudo: { "AWS::AccountId": "<SPOKE_ACCT>" },
  refs: {
    InstallId: "<INSTALL_ID>",
    HubAccountId: "<HUB_ACCT>",
    HubRegion: "<REGION>",
    DefendEip: "<DEFEND_EIP>",
    DefendStsVpce: "vpce-<HEX17>",
    DefendS3Vpce: "vpce-<HEX17>",
    EstateEgressCidrs: ["<NAT_EIP>/32"],
    ActBoundary: "arn:<P>:iam::<SPOKE_ACCT>:policy/Wardensec-Boundary-Defend-Act",
    K8sBoundary: "arn:<P>:iam::<SPOKE_ACCT>:policy/Wardensec-Boundary-Defend-K8s",
    FenceWriterBoundary: "arn:<P>:iam::<SPOKE_ACCT>:policy/Wardensec-Boundary-Defend-FenceWriter",
    ProtectedPrincipals: [
      "arn:<P>:iam::<SPOKE_ACCT>:role/<PERMISSION_SET>",
      "arn:<P>:iam::<SPOKE_ACCT>:user/<PERMISSION_SET>",
    ],
  },
  getAtts: {},
  conditions: { HasEgress: true, HasProtected: true, HubAccount: true, LocalDefendBoundaries: false },
};

// The organisation stack reads as the infra/org documents' placeholders: the estate's names come in as its parameters,
// and the target OUs as a list placeholder.
export const ORG_TEMPLATE_MAP: NormaliseMap = {
  refs: {
    DeployRoleSuffix: "<DEPLOY_ROLE_SUFFIX>",
    HubAccountId: "<HUB_ACCT>",
    InstallId: "<INSTALL_ID>",
    HubRegion: "<REGION>",
    GlobalRegion: "<GLOBAL_REGION>",
    ClusterName: "<CLUSTER>",
    SpokeRoleName: "<spoke_role_name>",
    ReuseEndpointIds: ["<VPCE_IDS>"],
    NatEgressCidrs: ["<NAT_EIP>/32"],
    TargetOus: ["<TARGET_OU_IDS>"],
    MemberRegions: ["none"],
    ExistingResourcePolicy: "no",
    HubGuards: "attached",
    FlowLogBucket: "<FLOWLOG_BUCKET>",
    AdminDoorUntil: "<ADMIN_DOOR_UNTIL>",
  },
  getAtts: {},
  conditions: {
    OneRegion: false,
    HasFlowLogBucket: true,
    MemberRegionsNone: true,
    CreateResourcePolicy: true,
    MergeResourcePolicy: false,
    HubGuardsAttached: true,
  },
};

export const INSTALL_VALUES: PlaceholderValues = {
  ...REPRESENTATIVE_VALUES,
  DEPLOY_ROLE_SUFFIX: "",
  // The organisation's door as wardensec-org.yaml defaults it: closed.
  ADMIN_DOOR_UNTIL: "1970-01-01T00:00:00Z",
  DEFEND_EIP: "203.0.113.7",
  EDGE_ZONE_ID: "Z0123456789ABCDEFGHIJKLMNOPQRSTU",
  EDGE_VPC_ID: "vpc-0123456789abcdef0",
  CLUSTER_SG: "sg-0123456789abcdef0",
  CONTROLLER_ROLE_ARN:
    "arn:aws:iam::000000000000:role/reference-cluster-with-a-long-name-0123456789-aws-load-balancer-controller",
  STACK_HEX: "3f9a1c2e",
  // Cognito UserPoolType.Id permits 55 characters including the region and its separator.
  POOL_SUFFIX: "A".repeat(55 - String(REPRESENTATIVE_VALUES.REGION).length - 1),
  HEX16: "0123456789abcdef",
  HEX17: "0123456789abcdef0",
  UUID: "3f9a1c2e-1111-4222-8333-444455556666",
  ELB_LOG_ACCOUNT: "000000000000",
  INSTALLER_PRINCIPAL_ARNS: [
    "arn:aws:iam::000000000000:user/first-installer-with-a-long-name",
    "arn:aws:iam::000000000000:user/second-installer-with-a-long-name",
    "arn:aws:iam::000000000000:user/third-installer-with-a-long-name",
  ],
  PERMISSION_SET: "WardensecInstallers0123456789abc",
  BOOTSTRAP_PRINCIPAL_ARN: "arn:aws:iam::000000000000:role/bootstrap-administrator-with-a-long-name",
  SHA256_HEX: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  NODE_ROLE_ARN: "arn:aws:iam::000000000000:role/reference-cluster-with-a-long-name-0123456789-node-role",
  EDGE_ZONE_IDS: ["Z0123456789ABCDEFGHIJ", "Z1123456789ABCDEFGHIJ", "Z2123456789ABCDEFGHIJ", "Z3123456789ABCDEFGHIJ"],
};

export const TEMPLATES: readonly Template[] = [
  { name: "hub", file: "infra/cloudformation/wardensec-hub.yaml", map: HUB_TEMPLATE_MAP },
  { name: "hub-global", file: "infra/cloudformation/wardensec-hub-global.yaml", map: GLOBAL_TEMPLATE_MAP },
  { name: "member", file: "infra/cloudformation/wardensec-member.yaml", map: SPOKE_MAP },
  { name: "address", file: "infra/cloudformation/wardensec-address.yaml", map: ADDRESS_MAP },
  { name: "edge", file: "infra/cloudformation/wardensec-edge.yaml", map: EDGE_MAP },
  { name: "base", file: "infra/cloudformation/wardensec-base.yaml", map: BASE_MAP },
  { name: "applier", file: "infra/cloudformation/wardensec-applier.yaml", map: BASE_MAP },
  // the release store, rendered with the base's parameters and the bootstrap still set: its largest form.
  { name: "release", file: "infra/cloudformation/wardensec-release.yaml", map: BASE_MAP },
  {
    name: "release-foundation",
    file: "infra/cloudformation/wardensec-release-foundation.yaml",
    map: {
      ...BASE_MAP,
      refs: { ...BASE_MAP.refs, SetupCustodianArn: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Setup" },
      conditions: { ...BASE_MAP.conditions, Sealed: true, Drain: false, SerialDeploy: true },
    },
  },
  { name: "gate", file: "infra/cloudformation/wardensec-gate.yaml", map: GATE_MAP },
  { name: "defend", file: "infra/cloudformation/wardensec-defend.yaml", map: DEFEND_MAP },
  { name: "member-defend", file: "infra/cloudformation/wardensec-member-defend.yaml", map: DEFEND_SPOKE_MAP },
  // the deploy role's generated managed policies, rendered with the base's parameters and node-role condition.
  { name: "base-deploy", file: "infra/cloudformation/wardensec-base-deploy.yaml", map: BASE_MAP },
  { name: "base-deploy-ecs", file: "infra/cloudformation/wardensec-base-deploy-ecs.yaml", map: BASE_MAP },
  { name: "base-sign-in", file: "infra/cloudformation/wardensec-base-sign-in.yaml", map: BASE_MAP },
  {
    name: "boundaries",
    file: "infra/cloudformation/wardensec-boundaries.yaml",
    map: {
      ...HUB_TEMPLATE_MAP,
      refs: {
        ...HUB_TEMPLATE_MAP.refs,
        ...GATE_MAP.refs,
        LedgerKeyArn: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<LEDGER_KEY_ID>",
      },
      getAtts: {
        ...HUB_TEMPLATE_MAP.getAtts,
        "ConfirmKey.Arn": "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<UUID>",
        "TrailBus.Arn": "arn:<P>:events:<REGION>:<HUB_ACCT>:event-bus/wardensec-trail",
        "TrailForwardRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Trail-Forward",
      },
      conditions: {
        ...GATE_MAP.conditions,
        ...HUB_TEMPLATE_MAP.conditions,
        IsEcs: false,
        IsEks: true,
        IncludesDefend: true,
      },
    },
  },
  {
    name: "member-fence-admin",
    file: "infra/cloudformation/wardensec-member-fence-admin.yaml",
    map: {
      ...DEFEND_SPOKE_MAP,
      refs: {
        ...DEFEND_SPOKE_MAP.refs,
        MemberActBoundary: "arn:<P>:iam::<SPOKE_ACCT>:policy/Wardensec-Boundary-Defend-MemberAct",
        MemberWriterBoundary: "arn:<P>:iam::<SPOKE_ACCT>:policy/Wardensec-Boundary-Defend-MemberWriter",
        MemberK8sBoundary: "arn:<P>:iam::<SPOKE_ACCT>:policy/Wardensec-Boundary-Defend-MemberK8s",
        ExecutionBoundary: "arn:<P>:iam::<SPOKE_ACCT>:policy/Wardensec-Boundary-MemberExec",
      },
      getAtts: {
        "FenceSigningConfig.CodeSigningConfigArn":
          "arn:<P>:lambda:<REGION>:<SPOKE_ACCT>:code-signing-config:csc-1a2b3c4d5e6f78901",
      },
    },
  },
];

export const ORG_FILES = {
  scp: "infra/org/scp-wardensec-guard.json",
  // The install guard: who may drive wardensec-* stacks, pass the deploy role, change the gate or Warden's access
  // entries, and rewrite a StackSet execution role.
  install: "infra/org/scp-wardensec-install.json",
  rcp: "infra/org/rcp-wardensec-nodata.json",
  delegation: "infra/org/wardensec-org-delegation.json",
} as const;

export const ORG_FILE_TYPES: Readonly<Record<keyof typeof ORG_FILES, OrgPolicyType>> = {
  scp: "SERVICE_CONTROL_POLICY",
  install: "SERVICE_CONTROL_POLICY",
  rcp: "RESOURCE_CONTROL_POLICY",
  delegation: "DELEGATION_POLICY",
};

/**
 * Endpoints whose policy is not estate pin, each for a stated reason and evaluated on its own: the model endpoint
 * admits one role and the pinned models only (tools/policy-docs.test.ts).
 */
// The S3 gateway endpoint's AWS-owned exception and its estate-callers statement, built from the one list the judge
// reads, in src so R5, the gate and the run judge by it.
export { awsOwnedStatement, estateCallersStatement, s3EndpointPolicy } from "../src/install/s3-endpoint-policy.js";
export { AWS_OWNED_BUCKET_PATHS, awsOwnedBucketArns, judgeS3EndpointPolicy } from "../src/install/s3-path.js";

export const NOT_ESTATE_PINNED_ENDPOINTS: readonly string[] = ["BedrockRuntimeEndpoint"];

export function loadTemplate(t: Template, root = ROOT): CfnObject {
  const template = parseTemplate(readTemplateText(t, root));
  if (t.name !== "base" && t.name !== "boundaries") return template;
  const restriction = (template.Rules as CfnObject | undefined)?.PartitionSupported as CfnObject | undefined;
  const assertions = restriction?.Assertions;
  if (
    !restriction ||
    restriction.RuleCondition !== undefined ||
    !Array.isArray(assertions) ||
    !assertions.some(
      (a) =>
        a &&
        typeof a === "object" &&
        !Array.isArray(a) &&
        JSON.stringify(a.Assert) === '{"Fn::Contains":[["aws"],{"Ref":"AWS::Partition"}]}',
    )
  )
    return template;

  // The IAM comparison uses a symbolic partition for both requests and the reference documents. Only
  // an unconditional commercial-partition rule makes a literal arn:aws: equivalent to that symbol.
  // Leave the release bytes, other partitions, resource names, principals and conditions untouched.
  const symbolicSubs = (node: CfnValue): void => {
    if (!node || typeof node !== "object") return;
    if (Array.isArray(node)) {
      node.forEach(symbolicSubs);
      return;
    }
    const sub = node["Fn::Sub"];
    if (typeof sub === "string") node["Fn::Sub"] = sub.replaceAll("arn:aws:", `arn:\${AWS::Partition}:`);
    if (Array.isArray(sub) && typeof sub[0] === "string")
      sub[0] = sub[0].replaceAll("arn:aws:", `arn:\${AWS::Partition}:`);
    Object.values(node).forEach(symbolicSubs);
  };
  for (const policy of extractPolicyDocuments(template)) symbolicSubs(policy.doc);
  return template;
}

export function readTemplateText(t: Template, root = ROOT): string {
  return readFileSync(new URL(t.file, `file://${root.replace(/\\/g, "/")}/`), "utf8");
}

export function loadOrgJson(name: keyof typeof ORG_FILES, root = ROOT): unknown {
  return JSON.parse(readFileSync(`${root}/${ORG_FILES[name]}`, "utf8"));
}

// Normalised (placeholder form) document; a Sub-string document is parsed to JSON.
export function placeholderDoc(doc: CfnValue, map: NormaliseMap): unknown {
  const n = normalise(doc, map);
  return typeof n === "string" ? JSON.parse(n) : n;
}

export interface SizedDoc {
  template: string;
  logicalId: string;
  path: string;
  type: string;
  cap: number;
  // The largest rendering over the partitions measured.
  size: number;
  // As the given values render it.
  doc: unknown;
}

function capFor(d: PolicyDoc): number {
  switch (d.type) {
    case "AWS::IAM::ManagedPolicy":
      return CAPS.managedPolicy;
    case "AWS::IAM::Role":
      return d.path === "AssumeRolePolicyDocument" ? CAPS.trustPolicy : CAPS.inlineRolePolicy;
    case "AWS::S3::BucketPolicy":
      return CAPS.bucketPolicy;
    case "AWS::KMS::Key":
      return CAPS.keyPolicy;
    case "AWS::SecretsManager::ResourcePolicy":
      return CAPS.secretResourcePolicy;
    case "AWS::EC2::VPCEndpoint":
      return CAPS.endpointPolicy;
    case "AWS::SNS::TopicPolicy":
      return CAPS.topicPolicy;
    case "AWS::ECR::Repository":
      return CAPS.repositoryPolicy;
    case "AWS::Events::Rule":
      return CAPS.eventPattern;
    default:
      return CAPS.inlineRolePolicy;
  }
}

/** The condition names a document's own Fn::If branches read, sorted. */
export function documentConditions(doc: CfnValue): string[] {
  const out = new Set<string>();
  const walk = (v: CfnValue): void => {
    if (Array.isArray(v)) for (const x of v) walk(x);
    else if (v !== null && typeof v === "object") {
      const f = (v as Record<string, CfnValue>)["Fn::If"];
      if (Array.isArray(f) && typeof f[0] === "string") out.add(f[0]);
      for (const x of Object.values(v)) walk(x as CfnValue);
    }
  };
  walk(doc);
  return [...out].sort();
}

/** Every assignment of the conditions a document reads, over the map's own (at most 2^8 renderings). */
export function conditionCombinations(map: NormaliseMap, names: readonly string[]): NormaliseMap[] {
  if (names.length > 8) throw new Error(`a document reads ${names.length} conditions; the size gate renders at most 8`);
  const out: NormaliseMap[] = [];
  for (let bits = 0; bits < 1 << names.length; bits++) {
    const conditions: Record<string, boolean> = { ...map.conditions };
    names.forEach((n, i) => {
      conditions[n] = (bits & (1 << i)) !== 0;
    });
    const refs =
      names.includes("SerialDeploy") && map.refs?.DeployRoleSuffix !== undefined
        ? { ...map.refs, DeployRoleSuffix: conditions.SerialDeploy ? "V2" : "" }
        : map.refs;
    out.push({ ...map, refs, conditions });
  }
  return out;
}

/** Render each policy with every assignment of the conditions it reads. */
export function* templatePolicyVariants(templates: readonly Template[] = TEMPLATES) {
  for (const t of templates) {
    for (const { logicalId, path, doc } of extractPolicyDocuments(loadTemplate(t))) {
      for (const map of conditionCombinations(t.map, documentConditions(doc))) {
        let rendered: unknown;
        try {
          rendered = renderJson(placeholderDoc(doc, map), INSTALL_VALUES, { strict: true });
        } catch (error) {
          // Some assignments name resources absent from the template's shape.
          if (error instanceof CfnError && /^unmapped /.test(error.message)) continue;
          throw error;
        }
        yield { template: t.name, logicalId, path, doc: rendered };
      }
    }
  }
}

/**
 * Each template's documents, as the map renders them, sized at the largest rendering any assignment of the conditions
 * the document reads gives in any of `partitions`, with the map's values and with every bounded parameter at the
 * longest value it accepts: a document that fits only with a sensor off, or only with a short name, is a stack that
 * fails the day a customer turns the sensor on or types a long name.
 */
export function sizedTemplateDocs(
  values: PlaceholderValues = INSTALL_VALUES,
  root = ROOT,
  partitions: readonly string[] = GATE_PARTITIONS,
): SizedDoc[] {
  const out: SizedDoc[] = [];
  const each = measuredIn(partitions).map((p) => inPartition(values, p));
  for (const t of TEMPLATES) {
    const template = loadTemplate(t, root);
    const maps = [t.map, longestMap(t.map, template)];
    for (const d of extractPolicyDocuments(template)) {
      const rendered = renderJson(placeholderDoc(d.doc, t.map), values, { strict: true });
      const resource = (template.Resources as Record<string, CfnObject>)[d.logicalId];
      const capacity = (resource?.Metadata as CfnObject | undefined)?.ApprovedNetworkCapacity;
      // Sizing uses the signed cap per document. The simulation fixture still renders both kinds of network ARNs.
      const sizedMaps =
        typeof capacity === "number"
          ? maps.map((map) => ({
              ...map,
              refs: { ...map.refs, ...Object.fromEntries(networkSlots.map((key) => [key, []])) },
            }))
          : maps;
      const networkBytes = typeof capacity === "number" ? capacity : 0;
      let size = 0;
      for (const v of each)
        size = Math.max(
          size,
          iamSize(renderJson(placeholderDoc(d.doc, sizedMaps[0] as NormaliseMap), v, { strict: true })),
        );
      for (const m of sizedMaps.flatMap((map) => conditionCombinations(map, documentConditions(d.doc))))
        for (const v of each) {
          // An assignment whose branch names a resource the map does not render is one no stack of the map's shape
          // holds; one that leaves no document has nothing to measure.
          let other: unknown;
          try {
            other = renderJson(placeholderDoc(d.doc, m), v, { strict: true });
          } catch (e) {
            if ((e instanceof CfnError && /^unmapped /.test(e.message)) || e instanceof SyntaxError) continue;
            throw e;
          }
          size = Math.max(size, iamSize(other));
        }
      out.push({
        template: t.name,
        logicalId: d.logicalId,
        path: d.path,
        type: d.type,
        cap: capFor(d),
        size: size + networkBytes,
        doc: rendered,
      });
    }
  }
  return out;
}

// The service-managed StackSet execution roles, as the guard's exemption lists name them.
export const STACKSET_EXEC_ROLE = "arn:<P>:iam::*:role/stacksets-exec-*";

// The self-managed StackSet execution role: an estate whose management account is off limits deploys the member
// templates as the hub's SELF_MANAGED StackSets, which run in each member account as this role.
export const SELF_MANAGED_EXEC_ROLE = "arn:<P>:iam::*:role/AWSCloudFormationStackSetExecutionRole";

// The guard statements whose resources the member StackSet (wardensec-member) deploys: its roles and policies, and its
// wardensec-trail* rules.
export const MEMBER_STACKSET_SIDS = ["ProtectRoles", "ProtectStateLedgerAndAlarms"] as const;

// In a member account those two statements match only what wardensec-member deploys, with one exception: ProtectRoles'
// role/Wardensec-* also matches Defend's roles (wardensec-member-defend).
export const MEMBER_STACKSET_DEFEND_DENY = {
  Sid: "NoStackSetOnDefend",
  Effect: "Deny",
  Action: "*",
  // One pattern for all three, to fit the ceiling: "*" crosses "/", so it matches role/Wardensec-Defend-*,
  // policy/wardensec/Wardensec-Defend-* and the Defend roles' boundaries, policy/Wardensec-Boundary-Defend-*.
  Resource: "arn:<P>:iam::*:*Wardensec-*Defend-*",
  Condition: { ArnLike: { "aws:PrincipalArn": STACKSET_EXEC_ROLE } },
} as const;

/** The placeholder of the flow-log sensor's bucket, which an install without the sensor leaves out of every document. */
export const FLOWLOG_BUCKET = "<FLOWLOG_BUCKET>";

/** A document with every value naming the flow-log bucket dropped: the form an org template with no FlowLogBucket holds. */
export function withoutFlowLogBucket<T>(doc: T): T {
  const strip = (v: unknown): unknown =>
    Array.isArray(v)
      ? v.filter((x) => !(typeof x === "string" && x.includes(FLOWLOG_BUCKET))).map(strip)
      : v !== null && typeof v === "object"
        ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, strip(x)]))
        : v;
  return strip(doc) as T;
}

/**
 * The guard's ConfineS3AndChain in the member copy: no flow-log bucket names (member principals never call Athena and
 * the copy has no room for them), and Athena's forward reads exempt instead. The hub inherits this copy; there the hub
 * copy names the two buckets exactly, and NoData refuses an Athena read of any other bucket in the estate.
 */
const MEMBER_ATHENA = { StringNotEqualsIfExists: { "aws:CalledViaFirst": "athena.amazonaws.com" } } as const;
const SENSOR_BUCKETS = /wardensec-athena-|<FLOWLOG_BUCKET>/;

/** The deploy window's four writes on role/<IAC_DEPLOY_ROLE> (the window opens and closes by them). */
export const WINDOW_ROLE_ACTIONS: readonly string[] = [
  "iam:AttachRolePolicy",
  "iam:DetachRolePolicy",
  "iam:TagRole",
  "iam:UntagRole",
];
export const FUSE_VERSION_ACTIONS = ["iam:CreatePolicyVersion", "iam:DeletePolicyVersion"];
/** Additional restrictions for window operations in both guard copies. */
export const WINDOW_SIDS: readonly string[] = [
  "ProtectDeployWindow",
  "DeployWindowHubOnly",
  "DeployWindowPolicies",
  "DeployWindowTags",
  "DeployPoliciesOnDeployOnly",
  "WindowTagsOnDeployOnly",
  "ProtectPolicyVersions",
  "ProtectFuseVersions",
  "OnlyFuseVersions",
];
export const ADMIN_DOOR_UNTIL = "<ADMIN_DOOR_UNTIL>";
const WINDOW_OPENERS = [
  "arn:<P>:iam::*:role/Wardensec-Gate",
  "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Applier",
  "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-BootstrapDeployment",
  "arn:<P>:iam::*:role/Wardensec-Gate-Retire",
];
const DEPLOY_ROLE = "arn:<P>:iam::*:role/<IAC_DEPLOY_ROLE>";
const DEPLOY_POLICIES = "arn:<P>:iam::*:policy/<IAC_DEPLOY_ROLE>-*";
const WINDOW_TAG_KEYS = "wardensec:window:*";

/**
 * ProtectRoles' four window calls, split out of it. An SCP condition cannot name a resource, so "these calls on the
 * deploy role only" is held by two sides: on Warden's roles a call is refused unless its policy is a deploy policy
 * and its tag keys are window keys (DeployWindowPolicies, DeployWindowTags), and a call that attaches a deploy policy
 * or writes a window key is refused on every role but the deploy role (DeployPoliciesOnDeployOnly,
 * WindowTagsOnDeployOnly). Who may make the pinned calls is ProtectDeployWindow: the gate, applier, bootstrap deployment and retire roles, and, while
 * aws:CurrentTime is before the organisation's door, any principal it binds; in the member copy DeployWindowHubOnly keeps
 * that door to the hub account's principals. Each keeps ProtectRoles' own exemptions.
 */
function deployWindow(
  copy: "hub" | "member",
  protect: { Resource: string[]; exempt: string[]; versionExempt: string[] },
) {
  // SpokeRoleName is constrained to Wardensec-*, already in the role list.
  const roles = protect.Resource.filter((r) => r.includes(":role/") && !r.endsWith("/<spoke_role_name>"));
  const fuses = [
    "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Deploy-Fuse",
    "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Deploy-Ecs-Fuse",
  ];
  // A Resource wildcard cannot subtract two names. Keep every non-fuse family under
  // an unconditional deny, checked against the entire managed policy inventory.
  const permanent = [
    "Wardensec-Applier*",
    "Wardensec-Boundary*",
    "Wardensec-Defend*",
    "Wardensec-Deny*",
    "Wardensec-Deploy*-?",
    "Wardensec-Gate*",
    "Wardensec-ReadExtras*",
    "Wardensec-Sbom*",
    "wardensec/*",
    "wardensec-*",
  ].map((name) => `arn:<P>:iam::*:policy/${name}`);
  const attach = WINDOW_ROLE_ACTIONS.filter((a) => a.endsWith("RolePolicy"));
  const tag = WINDOW_ROLE_ACTIONS.filter((a) => !a.endsWith("RolePolicy"));
  // The standing writers are hub roles. Other hub principals need an open door.
  const writers = [...WINDOW_OPENERS, "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Applier-Fuse"].map((arn) =>
    arn.replace("::*:role/", "::<HUB_ACCT>:role/"),
  );
  const deny = (Sid: string, rest: Record<string, unknown>) => ({ Sid, Effect: "Deny", ...rest });
  return [
    deny("ProtectDeployWindow", {
      Action: [...WINDOW_ROLE_ACTIONS],
      Resource: roles,
      Condition: {
        ArnNotLike: { "aws:PrincipalArn": [...protect.exempt, ...WINDOW_OPENERS] },
        DateGreaterThan: { "aws:CurrentTime": ADMIN_DOOR_UNTIL },
      },
    }),
    ...(copy === "member"
      ? [
          deny("DeployWindowHubOnly", {
            Action: [...WINDOW_ROLE_ACTIONS, ...FUSE_VERSION_ACTIONS],
            Resource: [...roles, "arn:<P>:iam::*:policy/Wardensec-Deploy-*Fuse"],
            Condition: {
              ArnNotLike: { "aws:PrincipalArn": [...protect.exempt] },
              StringNotEquals: { "aws:PrincipalAccount": "<HUB_ACCT>" },
            },
          }),
        ]
      : []),
    deny("DeployWindowPolicies", {
      Action: attach,
      Resource: roles,
      Condition: { ArnNotLike: { "aws:PrincipalArn": [...protect.exempt], "iam:PolicyARN": DEPLOY_POLICIES } },
    }),
    deny("DeployWindowTags", {
      Action: tag,
      Resource: roles,
      Condition: {
        ArnNotLike: { "aws:PrincipalArn": [...protect.exempt] },
        "ForAnyValue:StringNotLike": { "aws:TagKeys": WINDOW_TAG_KEYS },
      },
    }),
    deny("DeployPoliciesOnDeployOnly", {
      Action: attach,
      NotResource: DEPLOY_ROLE,
      Condition: { ArnLike: { "iam:PolicyARN": DEPLOY_POLICIES } },
    }),
    deny("WindowTagsOnDeployOnly", {
      Action: tag,
      NotResource: DEPLOY_ROLE,
      Condition: { "ForAnyValue:StringLike": { "aws:TagKeys": WINDOW_TAG_KEYS } },
    }),
    deny("ProtectPolicyVersions", {
      Action: FUSE_VERSION_ACTIONS,
      Resource: permanent,
      Condition: { ArnNotLike: { "aws:PrincipalArn": protect.versionExempt } },
    }),
    deny("ProtectFuseVersions", {
      Action: FUSE_VERSION_ACTIONS,
      Resource: fuses,
      Condition: {
        ArnNotLike: { "aws:PrincipalArn": [DEPLOY_ROLE, ...writers] },
        DateGreaterThan: { "aws:CurrentTime": ADMIN_DOOR_UNTIL },
      },
    }),
    deny("OnlyFuseVersions", {
      Action: FUSE_VERSION_ACTIONS,
      NotResource: fuses,
      Condition: { ArnLike: { "aws:PrincipalArn": writers } },
    }),
  ];
}

/** The guard rendered twice. */
export function guardCopy(copy: "hub" | "member", root = ROOT): unknown {
  const doc = structuredClone(loadOrgJson("scp", root)) as {
    Statement: { Sid: string; Condition?: { ArnNotLike?: Record<string, string | string[]> } }[];
  };
  for (const s of doc.Statement) {
    const keep = copy === "member" && (MEMBER_STACKSET_SIDS as readonly string[]).includes(s.Sid);
    const exempt = s.Condition?.ArnNotLike;
    const principals = exempt?.["aws:PrincipalArn"];
    if (exempt === undefined || !Array.isArray(principals)) continue;
    if (keep) {
      if (principals.includes(STACKSET_EXEC_ROLE)) {
        exempt["aws:PrincipalArn"] = [...principals, SELF_MANAGED_EXEC_ROLE];
      }
      continue;
    }
    exempt["aws:PrincipalArn"] = principals.filter((p) => p !== STACKSET_EXEC_ROLE);
  }
  if (copy === "member") {
    const confine = doc.Statement.find((s) => s.Sid === "ConfineS3AndChain") as unknown as {
      NotResource: string[];
      Condition: Record<string, unknown>;
    };
    confine.NotResource = confine.NotResource.filter((r) => !SENSOR_BUCKETS.test(r));
    Object.assign(confine.Condition, structuredClone(MEMBER_ATHENA));
    doc.Statement.push(structuredClone(MEMBER_STACKSET_DEFEND_DENY) as (typeof doc.Statement)[number]);
  }
  const at = doc.Statement.findIndex((s) => s.Sid === "ProtectRoles");
  const protect = doc.Statement[at] as unknown as { Action: string[]; Resource: string[] };
  const exempt = [doc.Statement[at]?.Condition?.ArnNotLike?.["aws:PrincipalArn"] ?? []].flat();
  const versionExempt = [...exempt];
  const roleGuard = doc.Statement[at]?.Condition?.ArnNotLike;
  if (copy === "member" && roleGuard) {
    // The enrolled executor creates Defend roles. It never operates the deploy window.
    versionExempt.push("arn:<P>:iam::*:role/Wardensec-MemberExec");
    roleGuard["aws:PrincipalArn"] = versionExempt;
  }
  const window = deployWindow(copy, { ...protect, exempt, versionExempt });
  protect.Action = protect.Action.filter((a) => !WINDOW_ROLE_ACTIONS.includes(a) && !FUSE_VERSION_ACTIONS.includes(a));
  doc.Statement.splice(at + 1, 0, ...(window as unknown as (typeof doc.Statement)[number][]));
  return doc;
}

// The organisation stack carries the organisation documents' placeholders as its parameters.
export const ORG_TEMPLATE_FILE = "infra/cloudformation/wardensec-org.yaml";

/** `values` with each placeholder the organisation stack takes as a bounded parameter at the longest it accepts. */
export function atLongest(values: PlaceholderValues, root = ROOT): PlaceholderValues {
  const template = loadTemplate({ name: "org", file: ORG_TEMPLATE_FILE, map: ORG_TEMPLATE_MAP }, root);
  const out: PlaceholderValues = { ...values };
  for (const [name, p] of Object.entries((template.Parameters ?? {}) as Record<string, ParameterSpec>)) {
    const ref = ORG_TEMPLATE_MAP.refs[name];
    const one = Array.isArray(ref) ? (ref.length === 1 ? ref[0] : undefined) : ref;
    const placeholder = typeof one === "string" ? /^<([A-Za-z][A-Za-z0-9_]*)>$/.exec(one)?.[1] : undefined;
    const w = longestAccepted(p);
    const current = placeholder === undefined ? undefined : values[placeholder];
    if (placeholder === undefined || typeof w !== "string" || current === undefined) continue;
    out[placeholder] = Array.isArray(current) ? current.map(() => w) : w;
  }
  return out;
}

/**
 * One organisation document against its type's cap, at its largest rendering over `partitions`, with the given values
 * and with the organisation stack's bounded parameters at their longest. Each SCP is measured with both deploy role
 * suffixes in both parameter sets. `render` turns placeholder values into the document.
 */
export function sizedOrgDoc(
  where: { logicalId: string; path: string; type: OrgPolicyType },
  values: PlaceholderValues,
  render: (values: PlaceholderValues) => unknown,
  partitions: readonly string[] = GATE_PARTITIONS,
): SizedDoc {
  const scenarios = [values, atLongest(values)];
  const measurements =
    where.type === "SERVICE_CONTROL_POLICY"
      ? scenarios.flatMap((v) => [
          { ...v, DEPLOY_ROLE_SUFFIX: "" },
          { ...v, DEPLOY_ROLE_SUFFIX: "V2" },
        ])
      : scenarios;
  return {
    template: "org",
    logicalId: where.logicalId,
    path: where.path,
    type: where.type,
    cap: ORG_CAPS[where.type],
    size: Math.max(
      ...measurements.flatMap((v) => measuredIn(partitions).map((p) => orgSizeBytes(render(inPartition(v, p))))),
    ),
    doc: render(values),
  };
}

export function sizedOrgDocs(
  values: PlaceholderValues = INSTALL_VALUES,
  root = ROOT,
  partitions: readonly string[] = GATE_PARTITIONS,
): SizedDoc[] {
  const sized = (logicalId: string, path: string, type: OrgPolicyType, doc: unknown): SizedDoc =>
    sizedOrgDoc(
      { logicalId, path, type },
      { DEPLOY_ROLE_SUFFIX: "", ...values },
      (v) => renderJson(doc, v, { strict: true }),
      partitions,
    );
  return [
    ...(Object.keys(ORG_FILES) as (keyof typeof ORG_FILES)[]).map((name) =>
      sized(name, ORG_FILES[name], ORG_FILE_TYPES[name], loadOrgJson(name, root)),
    ),
    sized("scp-hub", `${ORG_FILES.scp} (hub copy)`, "SERVICE_CONTROL_POLICY", guardCopy("hub", root)),
    sized("scp-member", `${ORG_FILES.scp} (member copy)`, "SERVICE_CONTROL_POLICY", guardCopy("member", root)),
  ];
}

export function sizeIssues(docs: readonly SizedDoc[]): string[] {
  const out: string[] = [];
  const inlineTotals = new Map<string, { size: number; count: number }>();
  for (const d of docs) {
    const s = d.doc as { Version?: unknown; Statement?: unknown; source?: unknown };
    const isPolicy = d.type !== "AWS::Events::Rule";
    if (isPolicy && (s.Version !== "2012-10-17" || !Array.isArray(s.Statement))) {
      out.push(`${d.template}/${d.logicalId}.${d.path}: not a policy document (Version/Statement)`);
    }
    if (d.size > d.cap) out.push(`${d.template}/${d.logicalId}.${d.path}: ${d.size} > cap ${d.cap}`);
    // AWS caps the sum of all inline policies on one IAM role at 10,240 characters.
    if (d.type === "AWS::IAM::Role" && d.path.startsWith("Policies[")) {
      const key = `${d.template}/${d.logicalId}`;
      const prev = inlineTotals.get(key) ?? { size: 0, count: 0 };
      inlineTotals.set(key, { size: prev.size + d.size, count: prev.count + 1 });
    }
  }
  for (const [key, { size, count }] of inlineTotals) {
    if (count > 1 && size > CAPS.inlineRolePolicy) {
      out.push(`${key}.Policies (combined): ${size} > cap ${CAPS.inlineRolePolicy}`);
    }
  }
  return out;
}

// ---- CloudFormation quotas ----------------------------------------------------------------------------------------

export interface TemplateSize {
  template: string;
  bytes: number;
  resources: number;
  parameters: number;
  outputs: number;
  // The longest parameter default, in bytes.
  longestDefault: number;
}

export function templateSizes(root = ROOT): TemplateSize[] {
  return TEMPLATES.map((t) => {
    const text = readTemplateText(t, root);
    const template = parseTemplate(text);
    const count = (v: CfnValue | undefined) => (v !== null && typeof v === "object" ? Object.keys(v).length : 0);
    const params = (template.Parameters ?? {}) as Record<string, { Default?: unknown }>;
    const defaults = Object.values(params).map((p) => Buffer.byteLength(String(p.Default ?? "")));
    return {
      template: t.name,
      bytes: Buffer.byteLength(text),
      resources: count(template.Resources),
      parameters: count(template.Parameters),
      outputs: count(template.Outputs),
      longestDefault: Math.max(0, ...defaults),
    };
  });
}

export function templateQuotaIssues(sizes: readonly TemplateSize[]): string[] {
  const out: string[] = [];
  for (const s of sizes) {
    if (s.bytes > TEMPLATE_LIMITS.s3Bytes) out.push(`${s.template}: ${s.bytes} bytes > ${TEMPLATE_LIMITS.s3Bytes}`);
    if (s.resources > TEMPLATE_LIMITS.resources) out.push(`${s.template}: ${s.resources} resources > 500`);
    if (s.parameters > TEMPLATE_LIMITS.parameters) out.push(`${s.template}: ${s.parameters} parameters > 200`);
    if (s.outputs > TEMPLATE_LIMITS.outputs) out.push(`${s.template}: ${s.outputs} outputs > 200`);
    if (s.longestDefault > TEMPLATE_LIMITS.parameterValueBytes) {
      out.push(`${s.template}: a parameter default of ${s.longestDefault} bytes > 4096`);
    }
  }
  return out;
}

// ---- parity ----------------------------------------------------------------------------------------------------

type Policy = { Version: string; Statement: { Sid?: string; [k: string]: unknown }[] };

function canonical(v: unknown): string {
  return JSON.stringify(sortKeys(v));
}

function sortKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortKeys);
  if (v !== null && typeof v === "object") {
    const o = v as Record<string, unknown>;
    return Object.fromEntries(
      Object.keys(o)
        .sort()
        .map((k) => [k, sortKeys(o[k])]),
    );
  }
  return v;
}

function same(label: string, actual: unknown, expected: unknown, issues: string[]): void {
  if (canonical(actual) !== canonical(expected)) issues.push(`${label}: differs from data/iam/documents.json`);
}

// Only the hub scanner verifies the signed model binding before invoking a lane.
export const HUB_MODEL_READS = ["bedrock:GetInferenceProfile", "bedrock:GetProvisionedModelThroughput"];

export function parityIssues(root = ROOT): string[] {
  const issues: string[] = [];
  const hubTemplate = TEMPLATES[0] as Template;
  const globalTemplate = TEMPLATES[1] as Template;
  const spokeTemplate = TEMPLATES[2] as Template;
  const hub = loadTemplate(hubTemplate, root);
  const global = loadTemplate(globalTemplate, root);
  const spoke = loadTemplate(spokeTemplate, root);
  const hubDocs = extractPolicyDocuments(hub);
  const spokeDocs = extractPolicyDocuments(spoke);
  const globalDocs = extractPolicyDocuments(global);
  const h = (id: string, path = "PolicyDocument"): unknown =>
    placeholderDoc(findPolicyDoc(hubDocs, id, path), hubTemplate.map);
  const s = (id: string, path = "PolicyDocument"): unknown =>
    placeholderDoc(findPolicyDoc(spokeDocs, id, path), spokeTemplate.map);

  const hubTrust = iamDocument<Policy>("hub-trust", root);
  const spokeTrust = iamDocument<Policy>("member-trust", root);
  const readExtras = iamDocument<Policy>("read-extras", root);
  const readLedger = iamDocument<Policy>("read-ledger", root);
  const denySecrets = iamDocument<Policy>("deny-secrets", root);
  const denyDataPlane = iamDocument<Policy>("deny-data-plane", root);
  const boundary = iamDocument<Policy>("boundary", root);
  const scp = iamDocument<Policy>("scp-guard", root);
  const rcp = iamDocument<Policy>("rcp-no-data", root);
  const bucket = iamDocument<Policy>("state-bucket", root);

  same("hub HubRole trust (§8.1)", h("HubRole", "AssumeRolePolicyDocument"), hubTrust, issues);
  same("member SpokeRole trust (§8.1)", s("SpokeRole", "AssumeRolePolicyDocument"), spokeTrust, issues);
  const validate = h("ValidateRole", "AssumeRolePolicyDocument") as Policy;
  same(
    "hub ValidateRole trust statements 0..n = member trust (§8.1, §8.15)",
    // The member trust's ChecksAssume is the checks function's way to a member account's cluster; the validate role is
    // the hub's and does not carry it.
    validate.Statement.slice(0, spokeTrust.Statement.filter((st) => st.Sid !== "ChecksAssume").length),
    spokeTrust.Statement.filter((st) => st.Sid !== "ChecksAssume"),
    issues,
  );
  same("hub Wardensec-ReadExtras (§8.2)", h("ReadExtras"), readExtras, issues);
  same("hub HubRole SpoolWrite", h("HubRole", "Policies[1].PolicyDocument"), iamDocument("hub-spool", root), issues);
  same("hub Wardensec-ReadExtras-Ledger, Defend off", h("ReadLedger"), readLedger, issues);
  const spokeExtras = {
    ...readExtras,
    Statement: readExtras.Statement.filter((st) => st.Sid === "AuditLogReads" || st.Sid === "ScannerReads"),
  };
  same("member Wardensec-ReadExtras = §8.2 minus Ledger/State/Chain/SelfCheck", s("ReadExtras"), spokeExtras, issues);
  same("hub Wardensec-Deny-Secrets (§8.3)", h("DenySecrets"), denySecrets, issues);
  same("member Wardensec-Deny-Secrets (§8.3)", s("DenySecrets"), denySecrets, issues);
  const replayObject = "arn:<P>:s3:::wardensec-advisories-<HUB_ACCT>-<INSTALL_ID>-n/r";
  const noticeReadPlane = {
    ...denyDataPlane,
    Statement: denyDataPlane.Statement.flatMap((row) => {
      if (row.Sid === "B2DenyDataPlaneCodeAndUnconsumedContent") {
        const state = "arn:<P>:s3:::<STATE_BUCKET>";
        return [
          {
            Sid: "ControlWrites",
            Effect: "Deny",
            Action: "s3:PutObject",
            Resource: ["console", "checks", "pair"].map((dir) => `${state}/wardensec/*/${dir}/*`),
          },
          {
            Sid: "IntentKey",
            Effect: "Deny",
            Action: "s3:GetObject*",
            Resource: `${state}/wardensec/*/console/intent-key.json`,
          },
          {
            Sid: "StateDirectories",
            Effect: "Deny",
            Action: "s3:ListBucket*",
            Resource: state,
            Condition: { StringNotLikeIfExists: { "s3:prefix": "wardensec/<INSTALL_ID>/?*/*" } },
          },
          {
            Sid: "ConsoleListings",
            Effect: "Deny",
            Action: "s3:ListBucket*",
            Resource: state,
            Condition: {
              StringLike: { "s3:prefix": "wardensec/<INSTALL_ID>/console/*" },
              StringNotLikeIfExists: { "s3:prefix": "wardensec/<INSTALL_ID>/console/runs/*" },
            },
          },
          row,
        ];
      }
      // Only the hub scanner reads the ECS runtime's egress output.
      if (row.Sid === "B6DenyStackReadsExceptHub")
        return {
          ...row,
          NotResource: [row.NotResource, "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/wardensec-ecs/*"],
        };
      if (row.Sid !== "B1DenyS3Data") return row;
      const resources = row.NotResource as string[];
      return { ...row, NotResource: [...resources.slice(0, 2), replayObject, ...resources.slice(2)] };
    }),
  };
  same("hub Wardensec-Deny-DataPlane (§8.3)", h("DenyDataPlane"), noticeReadPlane, issues);
  same("member Wardensec-Deny-DataPlane (§8.3)", s("DenyDataPlane"), denyDataPlane, issues);
  const ceilings = TEMPLATES.find((t) => t.name === "boundaries") as Template;
  const installed = findPolicyDoc(extractPolicyDocuments(loadTemplate(ceilings, root)), "Boundary", "PolicyDocument");
  const noticeBoundary = {
    ...boundary,
    Statement: boundary.Statement.flatMap((row) => {
      if (row.Action === "lambda:Invoke*")
        return [
          { Effect: "Deny", Action: "lambda:Invoke*", Resource: "*" },
          {
            Effect: "Deny",
            Action: "s3:*Object*",
            Resource: ["console/intent-key.json", "console/defend/*", "checks/*", "pair/*"].map(
              (path) => `arn:<P>:s3:::*/wardensec/*/${path}`,
            ),
          },
        ];
      const { Sid, ...rule } = row;
      if (Sid === "Ceiling") return { ...row, Action: [...(row.Action as string[]), ...HUB_MODEL_READS] };
      if (Sid === "DenyS3Data") return rule;
      if (Sid === "Exact")
        return {
          ...rule,
          Action: [...(row.Action as string[]), "securityhub:BatchImportFindings", "events:PutEvents"],
          Resource: [
            ...(row.Resource as string[]),
            "arn:<P>:securityhub:<REGION>:<HUB_ACCT>:product/<HUB_ACCT>/default",
            "arn:<P>:events:<REGION>:<HUB_ACCT>:event-bus/default",
          ],
        };
      if (Sid === "DenyS3Put") return { ...rule, NotResource: [replayObject, ...(row.NotResource as string[])] };
      return Sid === "DenyLogReads" ? rule : row;
    }),
  };
  same("administrator Wardensec-Boundary (§8.4)", placeholderDoc(installed, ceilings.map), noticeBoundary, issues);
  same("member Wardensec-Boundary (§8.4)", s("Boundary"), boundary, issues);
  same("SCP Wardensec-Guard (§8.5)", loadOrgJson("scp", root), scp, issues);
  same("RCP Wardensec-NoData (§8.6)", loadOrgJson("rcp", root), rcp, issues);
  same("hub state bucket policy (§8.7)", h("StateBucketPolicy"), bucket, issues);

  const watcher = iamDocument("iam-role-watcher-pattern", root);
  same(
    "global IAM role watcher pattern (§8.14)",
    placeholderDoc(findPolicyDoc(globalDocs, "IamRoleWatcherRule", "EventPattern"), globalTemplate.map),
    watcher,
    issues,
  );

  same(
    "global deploy attachments watcher pattern",
    placeholderDoc(findPolicyDoc(globalDocs, "DeployAttachmentsWatcherRule", "EventPattern"), globalTemplate.map),
    iamDocument("deploy-attachments-watcher-pattern", root),
    issues,
  );

  issues.push(...endpointParityIssues(hub, root));
  return issues;
}

// endpoint policies, in both forms.
const ORG_TO_ACCOUNT: Readonly<Record<string, string>> = {
  "aws:PrincipalOrgID": "aws:PrincipalAccount",
  "aws:ResourceOrgID": "aws:ResourceAccount",
};

function withoutOrganization(statement: unknown, estate: readonly string[]): unknown {
  const s = statement as { Condition?: { StringEquals?: Record<string, unknown> } };
  // The AWS-owned exception carries no condition in either form.
  if (s.Condition === undefined) return s;
  const equals = s.Condition?.StringEquals ?? {};
  const keys = Object.keys(equals);
  if (!keys.some((key) => ORG_TO_ACCOUNT[key] !== undefined)) return s;
  const swapped = Object.fromEntries(
    keys.map((key) => (ORG_TO_ACCOUNT[key] === undefined ? [key, equals[key]] : [ORG_TO_ACCOUNT[key], [...estate]])),
  );
  return { ...s, Condition: { ...s.Condition, StringEquals: swapped } };
}

export function endpointParityIssues(hub: CfnObject, root = ROOT): string[] {
  const issues: string[] = [];
  const hubTemplate = TEMPLATES[0] as Template;
  const endpointPolicy = {
    Effect: "Allow",
    Principal: "*",
    Action: "*",
    Resource: "*",
    Condition: { StringEquals: { "aws:PrincipalOrgID": "<ORG_ID>" } },
  };
  const webIdentity = {
    Sid: "WebIdentityIntoOrgRoles",
    Effect: "Allow",
    Principal: "*",
    Action: "sts:AssumeRoleWithWebIdentity",
    Resource: "*",
    Condition: { StringEquals: { "aws:ResourceOrgID": "<ORG_ID>" } },
  };
  const listBuckets = { Sid: "ListAllMyBuckets", ...endpointPolicy, Action: "s3:ListAllMyBuckets" };
  const s3First = {
    ...endpointPolicy,
    Condition: { StringEquals: { "aws:PrincipalOrgID": "<ORG_ID>", "aws:ResourceOrgID": "<ORG_ID>" } },
  };
  // What has for each endpoint.
  const expectedFor = (logicalId: string): unknown[] =>
    logicalId === "StsEndpoint"
      ? [endpointPolicy, webIdentity]
      : logicalId === "S3Endpoint"
        ? [
            s3First,
            listBuckets,
            awsOwnedStatement("<P>", "<REGION>"),
            estateCallersStatement({ orgId: "<ORG_ID>" }, "<P>", "<spoke_role_name>"),
          ]
        : logicalId === "SignedModelEndpoint"
          ? iamDocument<Policy>("signed-model-endpoint", root).Statement
          : [endpointPolicy];
  const forms: { label: string; map: NormaliseMap; estate: readonly string[] | null }[] = [
    { label: "", map: hubTemplate.map, estate: null },
    {
      label: " without an organization",
      map: { ...hubTemplate.map, conditions: { ...hubTemplate.map.conditions, HasOrg: false, HasWitness: false } },
      estate: ["<HUB_ACCT>"],
    },
    {
      label: " without an organization, with a Witness account",
      map: { ...hubTemplate.map, conditions: { ...hubTemplate.map.conditions, HasOrg: false, HasWitness: true } },
      estate: ["<HUB_ACCT>", "<WITNESS_ACCT>"],
    },
  ];
  const docs = extractPolicyDocuments(hub).filter(
    (x) => x.type === "AWS::EC2::VPCEndpoint" && !NOT_ESTATE_PINNED_ENDPOINTS.includes(x.logicalId),
  );
  for (const form of forms) {
    for (const d of docs) {
      const doc = placeholderDoc(d.doc, form.map) as Policy;
      const estate = form.estate;
      const expected = expectedFor(d.logicalId).map((st) => (estate === null ? st : withoutOrganization(st, estate)));
      expected.forEach((st, i) => {
        same(`hub ${d.logicalId} endpoint policy statement ${i}${form.label} (§8.11)`, doc.Statement[i], st, issues);
      });
      same(`hub ${d.logicalId} statement count${form.label} (§8.11)`, doc.Statement.length, expected.length, issues);
    }
  }
  return issues;
}

// ---- organisation policies, as Organizations decides them ------------------------------------------------------------

export type ScpContextValue = string | readonly string[];

export interface ScpRequest {
  principal: string;
  action: string;
  resource: string;
  // Request keys other than aws:PrincipalArn. A key that is not here is absent from the request, never unknown.
  context?: Readonly<Record<string, ScpContextValue>>;
}

type ScpStatement = {
  Sid?: string;
  Effect: string;
  Action?: ScpContextValue;
  NotAction?: ScpContextValue;
  Resource?: ScpContextValue;
  NotResource?: ScpContextValue;
  Condition?: Record<string, Record<string, ScpContextValue>>;
};

const scpList = (v: ScpContextValue | undefined): string[] =>
  v === undefined ? [] : typeof v === "string" ? [v] : [...v];

function ipv4(addr: string): number {
  const parts = addr.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    throw new Error(`not an IPv4 address: ${addr}`);
  }
  return parts.reduce((a, n) => a * 256 + n, 0);
}

function inCidr(cidr: string, addr: string): boolean {
  const [base = "", bits = "32"] = cidr.split("/");
  const span = 2 ** (32 - Number(bits));
  const start = Math.floor(ipv4(base) / span) * span;
  const at = ipv4(addr);
  return at >= start && at < start + span;
}

const SCP_DATE_OPERATORS = ["DateGreaterThan", "DateLessThan"];

// A Date operator's policy value: an ISO 8601 date and time with a zone (no policy variable, no wildcard).
function scpPolicyInstant(operator: string, value: string) {
  const at = isoInstant(value);
  if (at === null) throw new Error(`the SCP evaluator does not model the ${operator} value ${value}`);
  return at;
}

// One value against one operator's list. Arn and String comparisons are case-sensitive; *Like takes IAM's wildcards;
// the Date operators compare instants, the request's strictly after (DateGreaterThan) or before (DateLessThan).
function scpMatch(base: string, want: readonly string[], have: string, key = "the key"): boolean {
  if (SCP_DATE_OPERATORS.includes(base)) {
    const now = isoInstant(have);
    if (now === null) throw new Error(`${key} is not an ISO 8601 date and time with a zone: ${have}`);
    const sign = base === "DateGreaterThan" ? 1 : -1;
    return want.some((w) => Math.sign(compareInstants(now, scpPolicyInstant(base, w))) === sign);
  }
  switch (base) {
    case "ArnLike":
    case "ArnEquals":
    case "StringLike":
      return want.some((w) => glob(w, have, false));
    case "StringEquals":
    case "Bool":
      return want.includes(have);
    case "IpAddress":
      return want.some((w) => inCidr(w, have));
    default:
      throw new Error(`the SCP evaluator does not model the condition operator ${base}`);
  }
}

const NEGATED: Readonly<Record<string, string>> = {
  ArnNotLike: "ArnLike",
  ArnNotEquals: "ArnEquals",
  StringNotLike: "StringLike",
  StringNotEquals: "StringEquals",
  NotIpAddress: "IpAddress",
};

// IAM's reading of one condition clause. A single-valued positive operator fails on an absent key and a negated one
// holds, and any operator with IfExists holds on an absent key; `ForAnyValue:` holds when some value of the request's
// set matches (for a negated operator: some value matches none of the policy's), and never on an absent or empty set.
function scpClause(
  operator: string,
  want: readonly string[],
  have: ScpContextValue | undefined,
  key = "the key",
): boolean {
  if (operator.startsWith("ForAnyValue:")) {
    const base = operator.slice("ForAnyValue:".length);
    const positive = NEGATED[base] ?? base;
    if (!["ArnLike", "ArnEquals", "StringLike", "StringEquals"].includes(positive)) {
      throw new Error(`the SCP evaluator does not model the condition operator ${operator}`);
    }
    const negated = positive !== base;
    return scpList(have).some((h) => scpMatch(positive, want, h, key) !== negated);
  }
  // IfExists: an absent key holds, whatever the operator; a present one is read as the operator without the suffix.
  if (operator.endsWith("IfExists")) {
    const base = operator.slice(0, -"IfExists".length);
    // A malformed policy value is refused whether or not the request holds the key.
    if (SCP_DATE_OPERATORS.includes(base)) for (const w of want) scpPolicyInstant(base, w);
    if (have === undefined) return true;
    return scpClause(base, want, have, key);
  }
  const known = [
    "ArnLike",
    "ArnEquals",
    "StringLike",
    "StringEquals",
    "Bool",
    "IpAddress",
    ...SCP_DATE_OPERATORS,
    ...Object.keys(NEGATED),
  ];
  if (!known.includes(operator)) throw new Error(`the SCP evaluator does not model the condition operator ${operator}`);
  if (SCP_DATE_OPERATORS.includes(operator)) for (const w of want) scpPolicyInstant(operator, w);
  if (Array.isArray(have)) throw new Error(`${operator} takes a single-valued key`);
  const one = have as string | undefined;
  const positive = NEGATED[operator];
  if (positive !== undefined) return one === undefined ? true : !scpMatch(positive, want, one, key);
  return one === undefined ? false : scpMatch(operator, want, one, key);
}

/**
 * The Sids of an organisation policy's Deny statements that bind one request: its action, its resource and every
 * condition hold.
 */
export function scpDeniedBy(doc: unknown, req: ScpRequest): string[] {
  const statements = (doc as { Statement: ScpStatement[] }).Statement;
  // aws:PrincipalArn and aws:PrincipalAccount are in every request's context; the account is the principal ARN's.
  const context: Record<string, ScpContextValue> = {
    "aws:PrincipalAccount": req.principal.split(":")[4] ?? "",
    ...(req.context ?? {}),
    "aws:PrincipalArn": req.principal,
  };
  const out: string[] = [];
  statements.forEach((s, i) => {
    if (s.Effect !== "Deny") return;
    const action =
      s.NotAction !== undefined
        ? !scpList(s.NotAction).some((p) => glob(p, req.action, true))
        : scpList(s.Action).some((p) => glob(p, req.action, true));
    const resource =
      s.NotResource !== undefined
        ? !scpList(s.NotResource).some((p) => glob(p, req.resource, false))
        : scpList(s.Resource).some((p) => glob(p, req.resource, false));
    if (!action || !resource) return;
    for (const [operator, keys] of Object.entries(s.Condition ?? {})) {
      for (const [key, want] of Object.entries(keys)) {
        if (!scpClause(operator, scpList(want), context[key], key)) return;
      }
    }
    out.push(s.Sid ?? `statement ${i}`);
  });
  return out;
}
