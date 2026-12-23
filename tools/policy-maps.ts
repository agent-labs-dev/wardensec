import type { NormaliseMap } from "./cfn.js";
import type { PlaceholderValues } from "./render-placeholders.js";

// How each CloudFormation template's parameters/resources read as placeholders (for parity tests), and one
// representative value set that renders every placeholder at a realistic length (for the size caps).

const MODEL_LANES = ["Lead", "Triage", "Hunt", "Refuter"] as const;
const MODEL_DIRECT = "arn:<P>:bedrock:<REGION>::foundation-model/example.model-v1:0";
const MODEL_GLOBAL = "arn:<P>:bedrock:::foundation-model/example.model-v1:0";
const MODEL_LANE_REFS = Object.fromEntries(
  MODEL_LANES.flatMap((lane) => [
    [`ModelLane${lane}Role`, `Wardensec-Model-${lane.toLowerCase()}-${"a".repeat(39)}`],
    [`ModelLane${lane}DirectArn`, MODEL_DIRECT],
    [`ModelLane${lane}BackingArns`, [MODEL_DIRECT]],
    [`ModelLane${lane}GlobalArn`, MODEL_GLOBAL],
    [`ModelLane${lane}EndpointBackingArns`, [MODEL_DIRECT, MODEL_GLOBAL]],
  ]),
);
const MODEL_LANE_CONDITIONS = Object.fromEntries(
  MODEL_LANES.flatMap((lane) => [
    [`SignedModel${lane}`, true],
    [`SignedModel${lane}Backings`, false],
    [`SignedModel${lane}Global`, false],
  ]),
);

export const HUB_MAP: NormaliseMap = {
  refs: {
    DeployRoleSuffix: "",
    ...MODEL_LANE_REFS,
    SignedModelEndpoint: "vpce-<HEX17>",
    LedgerKeyArn: "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<LEDGER_KEY_ID>",
    InstallId: "<INSTALL_ID>",
    ClusterName: "<CLUSTER>",
    GlobalRegion: "<GLOBAL_REGION>",
    SpokeRoleName: "<spoke_role_name>",
    TrailLogGroupName: "<TRAIL_LOG_GROUP>",
    ManagementAccount: "false",
    OrgId: "<ORG_ID>",
    ClusterAuditLogGroup: "<CLUSTER_AUDIT_LOG_GROUP>",
    DeployRoleArn: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy",
    InstallerRoleArn: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Installer",
    AnalystRoleName: "<ANALYST_ROLE>",
    AuditorRoleName: "<AUDITOR_ROLE>",
    OperatorRoleName: "<OPERATOR_ROLE>",
    OidcProviderArn: "<OIDC_PROVIDER_ARN>",
    OidcIssuerHost: "<OIDC_ISSUER_HOST>",
    WardensecSourceAddressPrefix: "<WARDEN_SRC_PREFIX>",
    ReuseEndpointIds: ["<VPCE_IDS>"],
    // The reused S3 gateway's id, as its notice rule's pattern names it.
    ReuseS3EndpointId: "vpce-<HEX17>",
    NatEgressCidrs: ["<NAT_EIP>/32"],
    AgentModelArns: ["<AGENT_MODEL_ARNS>"],
    AgentRoutedModelArns: ["<AGENT_ROUTED_MODEL_ARNS>"],
    StateBucket: "<STATE_BUCKET>",
    AuthorityBucket: "<AUTHORITY_BUCKET>",
    SpoolBucket: "<SPOOL_BUCKET>",
    FirstNoticeBucket: "wardensec-advisories-<HUB_ACCT>-<INSTALL_ID>-n",
    SignedCodeBucket: "<SIGNED_CODE_BUCKET>",
    AuthorityGeneration: "<AUTHORITY_GENERATION>",
    FlowLogBucket: "<FLOWLOG_BUCKET>",
    HubRole: "Wardensec-Hub-ReadOnly",
    LedgerLogGroup: "/wardensec/ledger/<INSTALL_ID>",
    PagerTopic: "arn:<P>:sns:<REGION>:<HUB_ACCT>:wardensec-pager",
    NoticeTopic: "arn:<P>:sns:<REGION>:<HUB_ACCT>:wardensec-notice",
    SecretsKey: "<SECRETS_KEY_ID>",
    WitnessAccountId: "<WITNESS_ACCT>",
    ReleaseBucket: "<RELEASE_BUCKET>",
    Release: "<RELEASE>",
    NotaryCodeVersion: "<NOTARY_CODE_VERSION>",
    ChecksCodeVersion: "<CHECKS_CODE_VERSION>",
    ReleaseSha256: "<RELEASE_SHA256>",
    KernelSha256: "<KERNEL_SHA256>",
    NotaryBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Notary",
    NotaryFunction: "wardensec-authority-notary",
    NotaryAlias: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-authority-notary:live",
    NotaryVersion: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-authority-notary:1",
    ChecksBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Checks",
    ChecksFunction: "wardensec-checks",
    ChecksAlias: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-checks:live",
    ChecksVersion: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-checks:1",
    ChecksSecurityGroup: "<CHECKS_SG_ID>",
    // the advisory fetch function.
    AdvisoriesCodeVersion: "<ADVISORIES_CODE_VERSION>",
    AdvisoriesFetch: "live",
    AdvisoriesBucket: "wardensec-advisories-<HUB_ACCT>-<INSTALL_ID>",
    AdvisoriesBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Advisories",
    AdvisoriesFunction: "wardensec-advisories",
    AdvisoriesAlias: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-advisories:live",
    AdvisoriesVersion: "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-advisories:1",
    // the optional SBOM export, read on, administered by the hub.
    SbomExport: "yes",
    SbomAdminAccount: "",
    SbomBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Sbom",
    SbomFunction: "wardensec-sbom",
    TrailForwardBoundary: "arn:<P>:iam::<HUB_ACCT>:policy/Wardensec-Boundary-Forwarder",
  },
  getAtts: {
    "HubRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Hub-ReadOnly",
    "SecretsReaderRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/wardensec-secrets-reader",
    "ConsoleRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Console",
    "SecretsKey.Arn": "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<SECRETS_KEY_ID>",
    "LedgerKey.Arn": "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<LEDGER_KEY_ID>",
    "NotaryRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Authority-Notary",
    "AgentInvokeRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Agent-Invoke",
    "NotaryVersion.Version": "<NOTARY_VERSION>",
    "ChecksRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Checks",
    "ChecksVersion.Version": "<CHECKS_VERSION>",
    "AdvisoriesRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Advisories-Fetch",
    "AdvisoriesVersion.Version": "<ADVISORIES_VERSION>",
    "AdvisoriesScheduleRule.Arn": "arn:<P>:events:<REGION>:<HUB_ACCT>:rule/wardensec-advisories-fetch",
    "SbomKey.Arn": "arn:<P>:kms:<REGION>:<HUB_ACCT>:key/<SBOM_KEY_ID>",
    "SbomRole.Arn": "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Sbom-Export",
    "SbomFunction.Arn": "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-sbom",
    "SbomScheduleRule.Arn": "arn:<P>:events:<REGION>:<HUB_ACCT>:rule/wardensec-sbom-export",
    "NotaryDrainRule.Arn": "arn:<P>:events:<REGION>:<HUB_ACCT>:rule/wardensec-notary-drain",
    // The event lane.
    "LaneQueue.Arn": "arn:<P>:sqs:<REGION>:<HUB_ACCT>:wardensec-lane",
    "LanePriorityQueue.Arn": "arn:<P>:sqs:<REGION>:<HUB_ACCT>:wardensec-lane-priority",
    "CodeSigningProfile.ProfileName": "<SIGNING_PROFILE>",
    "CodeSigningProfile.ProfileVersionArn":
      "arn:<P>:signer:<REGION>:<HUB_ACCT>:/signing-profiles/<SIGNING_PROFILE>/<SIGNING_PROFILE_VERSION>",
    "CodeSigningConfig.CodeSigningConfigArn": "arn:<P>:lambda:<REGION>:<HUB_ACCT>:code-signing-config:<CSC_ID>",
  },
  // CreateConsole false: the documents read as has them; tools/policy-docs.test.ts renders the console on.
  conditions: {
    ...MODEL_LANE_CONDITIONS,
    ReadAccountBill: true,
    CreateEndpoints: false,
    ReuseS3Endpoint: false,
    CreateGlobalEndpoints: false,
    CreateConsole: false,
    HasFlowLogBucket: false,
    HasWitness: true,
    // HasAnalyst and HasOperator true: names both roles; the hub-template test renders them empty.
    HasAnalyst: true,
    HasAuditor: true,
    HasOperator: true,
    NotaryForOperator: true,
    // AuditLogs true: the cluster's audit detectors and the install watcher's audit-log branches are sized with them.
    AuditLogs: true,
    HasOrg: true,
    ReconOn: false,
    HasNotary: true,
    NotaryWithConsole: false,
    // HasChecks true: the checks function's role and boundary are read as the release that names its code builds them.
    HasChecks: true,
    ChecksWithConsole: false,
    // HasAdvisories true: the fetch function's bucket, role and boundary as the release that names its code builds
    // them, on its default live schedule.
    HasAdvisories: true,
    AdvisoriesScheduled: true,
    AdvisoriesLive: true,
    AdvisoriesHourly: false,
    AdvisoriesWithConsole: false,
    SbomOn: true,
    SbomInMember: false,
    // AgentsRouted true: the routed models' conditioned statement is sized with the agents' grants.
    AgentsRouted: true,
    // DefendOn false: Defend off is the hub as writes it; tools/policy-docs.test.ts sizes and proves the on render
    // itself.
    DefendOn: false,
    // IsEcs false: the hub on EKS, as every install before ECS hosting; the size gate renders both branches, and
    // tools/hosting-trust.test.ts proves the ECS one.
    IsEcs: false,
    IsEks: true,
  },
};

export const SPOKE_MAP: NormaliseMap = {
  pseudo: { "AWS::AccountId": "<SPOKE_ACCT>" },
  refs: {
    InstallId: "<INSTALL_ID>",
    HubAccountId: "<HUB_ACCT>",
    HubRegion: "<REGION>",
    HubClusterName: "<CLUSTER>",
    SpokeRoleName: "<spoke_role_name>",
    TrailLogGroupName: "<TRAIL_LOG_GROUP>",
    StateBucketName: "<STATE_BUCKET>",
    VpceIds: ["<VPCE_IDS>"],
    NatEgressCidrs: ["<NAT_EIP>/32"],
    GlobalRegion: "<GLOBAL_REGION>",
    RegionalAuditOnly: "no",
    ReconEnabled: "no",
    TrailForwardBoundary: "arn:<P>:iam::<SPOKE_ACCT>:policy/Wardensec-Boundary-Forwarder",
  },
  getAtts: {},
  // InHubAccount false: the member read role exists only outside the hub account (ReadRoleHere), which is the one
  // branch in which its trust names the checks function.
  conditions: { InHubAccount: false, HubOnEcs: false },
};

export const GLOBAL_MAP: NormaliseMap = {
  pseudo: { "AWS::Region": "<GLOBAL_REGION>" },
  refs: {
    DeployRoleSuffix: "",
    GlobalRegion: "<GLOBAL_REGION>",
    SpokeRoleName: "<spoke_role_name>",
    GlobalPagerTopic: "arn:<P>:sns:<GLOBAL_REGION>:<HUB_ACCT>:wardensec-pager-global",
  },
  getAtts: {},
  conditions: {},
};

const EU_CLAUDE = ["haiku-5-5", "opus-5-5", "sonnet-5-5"];

// Sixteen interface endpoints + the S3 gateway, three NAT gateways, long role and log-group names: a ceiling-shaped
// estate. Every value here a template parameter bounds is a value it accepts; the size gate also renders each such
// parameter at the longest value it accepts (tools/param-longest.ts).
export const REPRESENTATIVE_VALUES: PlaceholderValues = {
  P: "aws",
  REGION: "ap-southeast-2",
  GLOBAL_REGION: "us-east-1",
  HUB_ACCT: "000000000000",
  INSTALL_ID: "abcdefgh",
  SPOKE_ACCT: "111111111111",
  // The Witness account, when the install has one in an account of its own.
  WITNESS_ACCT: "222222222222",
  CLUSTER: "reference-cluster-with-a-long-name-0123456789",
  spoke_role_name: "Wardensec-Spoke-ReadOnly",
  TRAIL_LOG_GROUP: "aws-cloudtrail-logs-000000000000-organization-trail-012345",
  CLUSTER_AUDIT_LOG_GROUP: "/aws/eks/reference-cluster-with-a-long-name-0123456789/cluster",
  STATE_BUCKET: "wardensec-state-000000000000-abcdefgh",
  // the release bucket, whose door/ prefix the notary writes.
  RELEASE_BUCKET: "wardensec-release-000000000000-abcdefgh",
  // The first generation of this install's authority bucket (authority-and-license.md 3.4).
  AUTHORITY_BUCKET: "wardensec-authority-000000000000-abcdefgh-g01",
  AUTHORITY_GENERATION: "01",
  // The spool bucket: run tails, push batches and file exports, expiring by lifecycle.
  SPOOL_BUCKET: "wardensec-spool-000000000000-abcdefgh",
  // the install's own code signing: the signed-code bucket, the profile and its config.
  SIGNED_CODE_BUCKET: "wardensec-signed-000000000000-abcdefgh",
  SIGNING_PROFILE: "wardensec_signing_profile_generated_by_cloudformation_0123456789a",
  SIGNING_PROFILE_VERSION: "a1b2c3d4e5",
  CSC_ID: "csc-0123456789abcdef0",
  FLOWLOG_BUCKET: "example-flowlogs-000000000000-with-a-long-name",
  VPCE_IDS: Array.from({ length: 17 }, (_, i) => `vpce-0${i.toString(16).padStart(16, "a")}`),
  NAT_EIP: ["198.51.100.10", "198.51.100.11", "198.51.100.12"],
  // The longest grant the gate derives (src/gate/derived/agent-models.ts, every home region and signed choice tried): a
  // London hub whose keeper chose the EU profile of every Claude model, each routing to seven regions, and the
  // on-demand refuter. AGENT_MODEL_ARNS holds the three profiles and the on-demand model, and the grants name it twice
  // (as resources and as the profiles the routed models are reached through); AGENT_ROUTED_MODEL_ARNS holds the
  // profiles' foundation models.
  AGENT_MODEL_ARNS: [
    ...EU_CLAUDE.map((m) => `arn:aws:bedrock:eu-west-2:000000000000:inference-profile/eu.anthropic.claude-${m}`),
    "arn:aws:bedrock:eu-west-2::foundation-model/openai.gpt-oss-120b-1:0",
  ],
  AGENT_ROUTED_MODEL_ARNS: EU_CLAUDE.flatMap((m) =>
    ["eu-central-1", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-2", "eu-west-3"].map(
      (r) => `arn:aws:bedrock:${r}::foundation-model/anthropic.claude-${m}`,
    ),
  ),
  IAC_DEPLOY_ROLE: "organization-infrastructure-deploy-role-oidc-main",
  POLICY_CHECK_ROLE: "wardensec-policy-check-github-oidc-role",
  ANALYST_ROLE: "wardensec-analyst-readonly-role",
  AUDITOR_ROLE: "wardensec-auditor-readonly-role",
  OPERATOR_ROLE: "wardensec-operator-mfa-role",
  PER_TENANT_UUIDv4: "12345678-1234-4123-8123-123456789012",
  ORG_ID: "o-abcdefghijklmnop",
  OIDC_PROVIDER_ARN:
    "arn:aws:iam::000000000000:oidc-provider/oidc.eks.ap-southeast-2.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF",
  OIDC_ISSUER_HOST: "oidc.eks.ap-southeast-2.amazonaws.com/id/0123456789ABCDEF0123456789ABCDEF",
  WARDEN_SRC_PREFIX: "10.42.7.",
  SECRETS_KEY_ID: "01234567-89ab-cdef-0123-456789abcdef",
  SBOM_KEY_ID: "89abcdef-0123-4567-89ab-cdef01234567",
  LEDGER_KEY_ID: "fedcba98-7654-3210-fedc-ba9876543210",
};

// The parameters a sized document reads that no pattern bounds, each sized at its representative value above, and why
// that value is its longest. A list's count is the represented estate's: CloudFormation bounds no list's length.
const exactArnWidths = {
  key: "An administrator-reserved KMS key ARN has a 36-character key ID and the install account and Region.",
  pool: "The reserved Cognito pool ID is sized at its 55-character service maximum, including the Region.",
  firewall: "The reserved regional web ACL has the fixed wardensec-edge name and a 36-character ID.",
  trail: "The approved CloudTrail log group has the hub's 58-character maximum name in the install account and Region.",
  audit: "The audit log group includes the EKS cluster's 100-character maximum name between /aws/eks/ and /cluster.",
  zone: "The verified public hosted zone ID is sized at 32 characters.",
};
export const SIZED_AS_REPRESENTED: Readonly<Record<string, string>> = {
  ...Object.fromEntries(
    [
      "hub.LedgerKeyArn",
      "hub.SecretsKeyArn",
      "base-sign-in.LedgerKeyArn",
      "gate.SbomKeyArn",
      "defend.ConfirmKeyArn",
      "boundaries.LedgerKeyArn",
      "boundaries.SbomKeyArn",
    ].map((k) => [k, exactArnWidths.key]),
  ),
  ...Object.fromEntries(
    ["edge.EdgeUserPoolId", "edge.EdgeUserPoolArn", "gate.EdgeUserPoolArn", "boundaries.EdgeUserPoolArn"].map((k) => [
      k,
      exactArnWidths.pool,
    ]),
  ),
  "edge.EdgeWebAclArn": exactArnWidths.firewall,
  ...Object.fromEntries(
    ["base-deploy", "base-deploy-ecs"].flatMap((t) => [
      [t + ".ApprovedPublicZoneId", exactArnWidths.zone],
      [t + ".ApprovedTrailLogGroupArn", exactArnWidths.trail],
      [t + ".EdgeUserPoolArn", exactArnWidths.pool],
      [t + ".EdgeWebAclArn", exactArnWidths.firewall],
    ]),
  ),
  "base-deploy.ApprovedEksAuditLogGroupArn": exactArnWidths.audit,
  "boundaries.TrailLogGroupName": exactArnWidths.trail,
  "boundaries.AgentModelArns": "The same derived model ARN list as the hub, with no installed route in this release.",
  "boundaries.AgentRoutedModelArns":
    "The same derived routed model ARN list as the hub, with no installed route in this release.",
  "member.HubRegion": "a Region code AWS issues; the longest is 14 characters (ap-southeast-2 above)",
  "member-defend.HubRegion": "a Region code AWS issues; the longest is 14 characters (ap-southeast-2 above)",
  "member-fence-admin.HubRegion": "a Region code AWS issues; the longest is 14 characters (ap-southeast-2 above)",
  "hub.OidcProviderArn": "the cluster's EKS issuer, whose variable parts are the Region and a 32-hex id",
  "hub.OidcIssuerHost": "the cluster's EKS issuer, whose variable parts are the Region and a 32-hex id",
  "hub.ReuseEndpointIds":
    "endpoint ids AWS issues (vpce- and 17 hex), the hub's sixteen interface endpoints and gateway",
  "member.VpceIds": "endpoint ids AWS issues (vpce- and 17 hex), the hub's sixteen interface endpoints and gateway",
  "hub.NatEgressCidrs": "the estate's NAT addresses, three /32s",
  "member.NatEgressCidrs": "the estate's NAT addresses, three /32s",
  "member-defend.EstateEgressCidrs": "the estate's NAT addresses, three /32s",
  ...Object.fromEntries(
    MODEL_LANES.flatMap((lane) =>
      ["DirectArn", "BackingArns", "EndpointBackingArns", "GlobalArn"].map((field) => [
        `hub.ModelLane${lane}${field}`,
        "Their aggregate signed grant is bounded by the 2,048-character STS policy, before submission. The endpoint adds only fixed condition and role fields to those same ARNs.",
      ]),
    ),
  ),
  "hub.AgentModelArns": "derived by the gate; the longest grant it derives (above)",
  "hub.AgentRoutedModelArns": "derived by the gate; the longest grant it derives (above)",
  "hub-global.EdgeZoneIds": "Route 53 zone ids AWS issues, four zones",
  "base.InstallerPrincipals": "the installer principals, three long user ARNs",
  "base.PolicyCheckSubjects": "the one subject setup passes, a repository's main branch, of at most 164 characters",
  "member-defend.ProtectedPrincipals": "the permission set's role and user in a member account",
};
