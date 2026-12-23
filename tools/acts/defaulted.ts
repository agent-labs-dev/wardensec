// ---- the parameters each act means to leave to its template's default ---------------------------------------------

import { LANE_FOOTPRINT_BUDGETS } from "../../src/install/footprint-size.js";

// A10 submits the edge template and leaves these five to it. SetupOpen, BootstrapNonce and SetupOperators went with the
// setup plane.
export const EDGE_DEFAULTED: Readonly<Record<string, string>> = {
  EdgeTraffic: "Fresh installs forward traffic. Only a signed replacement releases the approved target groups.",
  EdgeDeletionProtection:
    "Create the load balancer unprotected so rollback can delete it. Protect it in the next step after creation succeeds. On retry, keep its current setting.",
  EdgeGeneration: "Start with generation 1. An approved replacement advances the existing generation by one.",
  ControllerDenyWaiver:
    'Default "". The waiver is a sentence a person wrote to accept, in writing, that the load balancer controller may still edit Warden\'s listener rules, and install row R9 reads it back off the stack. Nothing can compose that sentence on their behalf, so a first install submits the empty default; a stack that holds a waiver keeps it, because this step reads it back from the stack and submits it as it is, so a re-run never erases a waiver somebody recorded. Change or withdraw it with --parameter ControllerDenyWaiver=<your words>.',
  EdgeEnabled:
    'Default "yes". A value of "no" closes the console and keeps the signing page reachable. A new release keeps the installed setting. Use warden edge stop or warden edge start to prepare a signed switching plan.',
  FirstOperatorDisplayName:
    'Default "". Optional display name recorded on the initial owner account in Cognito. The owner chooses their roster display name during first sign-in.',
  ConsoleIngressCidrs:
    'Default "0.0.0.0/0" on Fargate. Approving with this value opens the console endpoint to the internet behind sign-in. Use --parameter ConsoleIngressCidrs=<CIDRs> to limit incoming addresses. An administrator-owned load balancer security group sets this boundary on EKS.',
  SignerIngressCidrs:
    'Default "". The signing page uses the load balancer security group. Use --parameter SignerIngressCidrs=<CIDRs> to require up to three source IPv4 ranges as well.',
  PasskeySignIn:
    'Default "on". New installs offer a sign-in passkey while keeping your password and authenticator app for recovery. This plan keeps the installed value on updates. Sign PasskeySignIn=off under Install, Parameters after setup to require password and authenticator app only.',
  RepositoryUrl:
    'Default "". There is no repository to link, so setup asks for none and the step submits the empty default until the parameter is retired from the console endpoint template.',
  SessionHours:
    "Default 8. How long a Cognito sign-in lasts. A stack that holds another window keeps it: this step reads it back from the stack, so a re-run never loosens a shorter window somebody chose; --parameter SessionHours=<1..24> changes it. It is not an answer because the questions are the ones every install must answer and this one has a defensible default.",
  SigningHostnameChange:
    'Default "", and the only other value is discard-every-decision, which stops every recorded decision applying for good. A step that carried anything else forward would be a step that could discard a decision ledger without being asked.',
};

// The defaults A06 and A07 share, because they are the same estate described twice: one hub, one set of global watchers.
export const HUB_SHARED_DEFAULTED: Readonly<Record<string, string>> = {
  GlobalRegion:
    "Default us-east-1, which is the global region for partition aws and the only place the iam, organizations and account endpoints exist. It is a property of the partition rather than of the environment, and an install in another partition needs a release built for that partition, not a different value here.",
  SpokeRoleName:
    "Default Wardensec-Spoke-ReadOnly. The watched account roles are created by A07b, which is a hand-off: setup mode holds no sts:AssumeRole, cannot look into a member account, and so cannot read back the name somebody used. The convention is the whole agreement. An operator who renamed the watched account role must pass --parameter SpokeRoleName=<name> to both this step and the StackSet, or the policies and watchers that name it name a role that is not there. The name must start with Wardensec- (the template refuses any other): the deploy role creates and the organization policy protects only Wardensec- roles.",
  ManagedBy:
    "Default cloudformation, which is the managed-by tag on every resource here and is true by construction: these resources are made by this CloudFormation stack. Any other value would be a tag saying something the environment itself contradicts.",
};

export const DEPLOY_ROLE_RENDERED = {
  DeployRoleSuffix: "The install service reads the deploy role generation fixed by the administrator's base stack.",
} as const;

export const HUB_DEFAULTED: Readonly<Record<string, string>> = {
  ...HUB_SHARED_DEFAULTED,
  RegionalAuditOptOut: "The setup approval lists the exact Regions opted out.",
  RegionalAuditRegions: "The whole setup approval supplies the exact additional Regions.",
  PagerEndpoint:
    'Default "". Guided setup supplies its alert email to the regional Gate and the global watchers. This parameter controls an additional hub Pager subscription.',
  PagerProtocol: "Default email. Used only when an additional hub Pager endpoint is supplied.",
  ReconEnabled:
    'Default "no". A fresh hub starts with selected management reads off. After the first signature, the install service applies the effective signed hub choice when these steps revisit the stack.',
  FlowLogBucket:
    'Default "", so the flowlogs collector is granted nothing: no read of any flow-log bucket, no Athena, no Glue. The sensor stack is launched by hand in the region of the bucket (runbooks/R-flowlogs.md), and its hub update is a change set the operator reviews. --parameter FlowLogBucket=<bucket> then.',
  AccessLogBucket:
    'Default "", so the state bucket gets no S3 server access logging. The destination is an organization-wide log bucket belonging to whoever runs the organization, and its policy has to already admit S3 logging for this bucket; nothing in setup mode can read either fact, and a guess costs a rolled-back hub. --parameter AccessLogBucket=<bucket> when there is one.',
  CreateUnusedAccessAnalyzer:
    'Default "false". The analyzer is optional and billed per IAM user or role analyzed. Use --parameter CreateUnusedAccessAnalyzer=true to include it in the approved plan.',
  DnsAlarmsPage:
    "Default \"true\", which is also the only shape a stack predating the parameter can be in, so an update that does not name it leaves such a stack as it was. It governs whether wardensec-dns-nxdomain and wardensec-dns-long-qname reach the pager, and nothing else: both alarms and both filters exist either way. The step keeps the default because paging is the wider detection, and because the fact that decides it is not one this step reads: whether WardensecSourceAddressPrefix matches Warden's lookups and nothing else depends on how wide the node subnets are and on where the CoreDNS pods run, and setup mode holds no Kubernetes credential. Where the prefix had to be wider than Warden's own nodes, or CoreDNS runs outside the Warden node group, the alarms count the whole cluster: a person must re-run this step with --parameter DnsAlarmsPage=false, or they mail all day and teach an operator to ignore the pager that also carries the dead-man. A stack that holds false keeps it: this step reads the value back from the stack and submits it as it is, so a re-run never puts both alarms back on the pager behind the person who turned paging off; --parameter DnsAlarmsPage=true turns it back on.",
  SilenceCountsFrom:
    "Default 0 for upgrades. On first creation the install service sets it to the hub's creation time and keeps that value on updates.",
  DeadmanEvaluationPeriods:
    "Default 25, which is ceil((schedule interval + 30 min) / 1 h) for the daily schedule this release ships, and the number V-025 asserts. It follows the scanner's schedule in the environment's values file, which setup mode does not read, so it is changed here only together with that schedule.",
  WitnessAccountId:
    'Default "", so the install has no Watchdog: nothing is admitted to the state bucket for one, and its witness/ prefix is closed to everyone (resilience 3.5). No Watchdog is required, and setup mode has no answer that names one. A stack that names one keeps it: this step reads the value back from the stack, so a re-run never takes the watchdog\'s write grant away; --parameter WitnessAccountId=<its account id> changes it.',
  CoverageEvaluationPeriods:
    "Default 25, which is ceil((schedule interval + 45 min) / 1 h) for the daily schedule this release ships, at most 168. It follows the scanner's schedule in the environment's values file, which setup mode does not read, so it is changed here only together with that schedule, and the self-check reports a value that no longer spans the interval.",
  CreateDashboard:
    'Default "true", which creates the wardensec-health dashboard. It shows run counts, coverage and the alarms and grants nothing, and the default is the wider view this step keeps: passing "false" is a decision to see less, and that belongs to a person.',
  // The spool bucket's three lifecycles.
  SpoolTailDays:
    "Default 30, the design's retention for run tails in the spool bucket (7 to 90). A stack that holds another retention keeps it: this step reads the value back from the stack, so a re-run never changes the bucket's lifecycle back; --parameter SpoolTailDays=<days> changes it.",
  SpoolOutboxDays:
    "Default 14, the design's retention for push batches in the spool bucket (3 to 30). A stack that holds another retention keeps it: this step reads the value back from the stack, so a re-run never changes the bucket's lifecycle back; --parameter SpoolOutboxDays=<days> changes it.",
  ExportEventBridge: "Default no. A signed export target also needs permission to put findings on the hub default bus.",
  ExportSecurityHub: "Default no. A signed export target also needs permission to import findings in the hub account.",
  SpoolExportDays:
    "Default 90, the design's retention for file exports in the spool bucket (7 to 400). A stack that holds another retention keeps it: this step reads the value back from the stack, so a re-run never changes the bucket's lifecycle back; --parameter SpoolExportDays=<days> changes it.",
  ReuseEndpointIds:
    "On EKS, Warden reuses the qualified interface endpoints with their existing policies and private DNS. On Fargate, it uses the endpoints in its own network. Setup reads the S3 gateway separately.",
};

export const GLOBAL_DEFAULTED: Readonly<Record<string, string>> = {
  ReconHubRegion:
    "The first install stages global management reads off. The installed gate enables them only after signed hub consent.",
  ...HUB_SHARED_DEFAULTED,
  PagerProtocol: "Default email. The recipient confirms the global Pager subscription.",
};

// ---- the ECS template's, which A05e and A11e share ----------------------------------------------------------------

export const ECS_DEFAULTED: Readonly<Record<string, string>> = {
  FootprintSize: `Default standard: two console and two egress proxy tasks, and a ${LANE_FOOTPRINT_BUDGETS.standard.memoryMib} MiB event lane rated up to ${LANE_FOOTPRINT_BUDGETS.standard.ratedEventsPerSec} events/s. --parameter FootprintSize=small runs one of each and a ${LANE_FOOTPRINT_BUDGETS.small.memoryMib} MiB event lane rated up to ${LANE_FOOTPRINT_BUDGETS.small.ratedEventsPerSec} events/s, and is chosen before the first signature: after it this release cannot change the ECS stack in place. This step reads the value back from the stack, so a re-run never resets it.`,
  WitnessAccountId:
    'Default "", so the endpoints admit this account and its organization only: this release ships no Watchdog. A stack that names one keeps it, because this step reads the value back from the stack.',
  SpokeRoleName:
    "Default Wardensec-Spoke-ReadOnly, the same name the hub's own default gives the watched account roles, which the S3 endpoint holds to Warden's paths.",
};

/** Said for each task parameter A05e leaves empty: with Workload=off the stack makes no task. */
export const ECS_WORKLOAD_OFF =
  'Default "", and with Workload=off nothing reads it: this step makes no task. A11e starts the tasks, and the install service fills it on that plan.';

/** The parameters only a task reads, which the install service renders on A11e's plan. */
export const ECS_RENDERED: Readonly<Record<string, string>> = {
  ImageDigest: "the verified release's image index digest, which every task runs",
  ConsoleTargetGroupArn: "the console endpoint stack's console target group, which the console tasks register in",
  ConfigSha256: "the config document it writes to the release bucket for the tasks, by its sha256",
  ConfigVersion: "that config document's object version",
  LogConfigSha256: "the scanner's log-reading config document it writes, by its sha256",
  LogConfigVersion: "that document's object version",
  EgressConfigSha256: "the egress proxy's allowlist document it writes, by its sha256",
  EgressConfigVersion: "that document's object version",
  PushStagedSecretArn: "the hub's staged push secret ARN for the scanner",
  EgressConfigSha16: "the allowlist's short content address",
  FounderEmail: "the first operator's address, for the console's first sign-in",
  ReleaseVersion: "the verified release's version, for the console's first sign-in",
  ReleaseSha256: "the verified release's digest, for the console's first sign-in",
  ReleaseSeq: "the verified release's sequence number, for the console's first sign-in",
  KernelSha256: "the verified release's kernel digest, for the console's first sign-in",
  InstallParams: "the install parameters as it renders them, shown at the console's first sign-in",
  LogSuspended: "whether log reading is suspended, from signed state",
};

/** A05e leaves every rendered parameter to its empty default: it starts no task. */
export const ECS_OFF_DEFAULTED: Readonly<Record<string, string>> = Object.fromEntries(
  Object.keys(ECS_RENDERED).map((name) => [name, ECS_WORKLOAD_OFF]),
);

// Both create and protection use the same signed console endpoint template and parameter sources.
export const EDGE_STACK = {
  nameKey: "edge",
  template: "edge",
  region: "session",
  parameters: [
    { name: "InstallId", from: "installId" },
    { name: "EdgeUserPoolArn", from: "foundationEdgeUserPoolArn" },
    { name: "EdgeUserPoolId", from: "foundationEdgeUserPoolId" },
    { name: "EdgeClientId", from: "foundationEdgeClientId" },
    { name: "EdgeDomain", from: "foundationEdgeDomain" },
    { name: "EdgeWebAclArn", from: "foundationEdgeWebAclArn" },

    { name: "ConsoleTargetNaming", from: "consoleTargetNaming" },
    // The answered EKS cluster, or on ECS the cluster wardensec the ECS stack makes; the template needs a name.
    { name: "ClusterName", from: "consoleClusterName" },
    // The edge template is the one that takes it, and on a first install it is REQUIRED: with no hub yet there is no
    // pager topic, and the template asserts that change alerts have somewhere to go.
    { name: "AlertEmail", from: "alertEmail" },
    { name: "ReleaseBucket", from: "releaseBucket" },
    { name: "Release", from: "release" },
    { name: "SignerCodeVersion", from: "signerCodeVersion" },
    // the signer runs under the hub's code signing config, from the zip this account's own profile signs
    // (src/setup/code-signing.ts): the key the signing job writes and that zip's digest. Both exist only after a
    // job has run, so the plan carries them planned from the release's zip digest (plannedSignedKey) and `do`
    // settles them after the approval (src/setup/dispatch.ts settleSigner); the plan hash never waits for a job.
    { name: "CodeSigningConfigArn", from: "codeSigningConfigArn" },
    { name: "SignedCodeBucket", from: "signedCodeBucket" },
    { name: "SignerSignedKey", from: "signerSignedKey" },
    { name: "SignerCodeSha256", from: "signerCodeSha256" },
    { name: "ReviewedCapabilities", from: "capabilitiesSha256" },
    // Two are answers, two are its answers joined the way the template's own Description spells them, ten are what
    // setup read with the operator's own session (src/setup/address.ts), and the last is the one thing nothing can
    // fill in for anybody.
    { name: "ZoneName", from: "zone" },
    { name: "WhereDnsLives", from: "whereDnsLives" },
    { name: "ConsoleHostname", from: "consoleHostname" },
    { name: "SigningHostname", from: "signingHostname" },
    { name: "ZoneId", from: "addressZoneId" },
    { name: "ZoneNameServers", from: "addressZoneNameServers" },
    { name: "VpcId", from: "addressVpcId" },
    { name: "ClusterSecurityGroupId", from: "addressClusterSecurityGroupId" },
    { name: "EdgeSubnetCidrs", from: "addressEdgeSubnetCidrs" },
    { name: "EdgeAvailabilityZones", from: "addressEdgeAvailabilityZones" },
    { name: "InternetGatewayId", from: "addressInternetGatewayId" },
    { name: "ControllerRoleArn", from: "addressControllerRoleArn" },
    { name: "ControllerServiceAccount", from: "addressControllerServiceAccount" },
    { name: "PagerTopicArn", from: "addressPagerTopicArn" },
    { name: "FirstOperatorEmail", from: "firstOperatorEmail" },
  ],
  rendered: {
    ...DEPLOY_ROLE_RENDERED,
    AdministratorAlbSecurityGroupId:
      "The install service reads the administrator’s alb security group from the installation service’s stack outputs.",
    AdministratorConsoleSecurityGroupId:
      "The install service reads the administrator’s console security group from the installation service’s stack outputs.",
  },
  defaulted: EDGE_DEFAULTED,
  // The signer's zip changes with a release, and a new zip is a new Lambda version, which CloudFormation always
  // reports as a replacement when the stack is updated. The change-set gate refuses any replacement the card
  // did not predict, so the step names it. No sentence: a first install makes the version and replaces nothing, so
  // the first-install card lists nothing as irreversible; the update's card words the replacement itself.
  replaces: { SignerVersion: "" },
} as const;
