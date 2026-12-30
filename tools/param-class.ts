import { LANES } from "../src/authority/kernel/policykeys/model-target.js";
import { networkInputs, networkSlots } from "../src/install/contract.js";
import { modelLaneParam, SIGNED_MODEL_FIELDS } from "../src/model/scanner-route.js";
import { parseTemplateStrict } from "../src/release/canon.js";

// `params.json`: every parameter of every released template with its class, its effect when changed and the sentence
// that says why.

export class ParamClassError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ParamClassError";
  }
}

export const EFFECTS = ["widens", "quiets", "narrows", "louder", "neutral"] as const;
export type Effect = (typeof EFFECTS)[number];
export type ParamClass = {
  class: "derived" | "keeper";
  effect: Effect;
  because: string;
  public: boolean;
  ahead?: true;
};

/** The fixed widening list: always `keeper`, always `widens` (including NoticeEmail beside AlertEmail). */
export const WIDENING = [
  "AlertEmail",
  "BreakglassPrincipals",
  "ClusterAuditLogGroup",
  "GateBootstrap",
  "GitopsServiceAccount",
  "InstallerPrincipals",
  "NatEgressCidrs",
  "NoticeEmail",
];

/** Time-boxed parameters: an `install.params` change needs `expires` within 24 hours, and the sweep reverts it. */
export const TIME_BOXED = ["BreakglassPrincipals", "GateBootstrap"];

/**
 * Keeper parameters whose value is an act of its own and must never be carried from a stack to the next run: carrying
 * SigningHostnameChange would repeat the one discard-every-decision a person made, on every update after it.
 */
export const ONE_SHOT = ["SigningHostnameChange"];

/**
 * Derived parameters that setup mode also lets a person set (`--parameter`), and that an update must keep rather than
 * recompute: DnsAlarmsPage is worked out from the source prefix, but a person who turned paging off chose that, and
 * setup must not turn it back on. Class stays `derived` for the install service, which owns the value.
 */
export const SETUP_CARRIED = ["DnsAlarmsPage", "FirstOperatorDisplayName"];

/**
 * Whether a step reads this parameter back from its own stack on an update, instead of leaving it to the template's
 * default: what an approver chose (class keeper), less the one-shot ones, and the derived ones setup also carries.
 */
export function carriedOnUpdate(name: string): boolean {
  return (classify(name)?.class === "keeper" && !ONE_SHOT.includes(name)) || SETUP_CARRIED.includes(name);
}

/** The keeper choices of 3.10.5 that today's templates carry, by the parameter that carries each. */
export const KEEPER_CHOICE_PARAMS = {
  reconEnabled: "ReconEnabled",
  alertEmail: "AlertEmail",
  firstKeeperEmail: "FirstOperatorEmail",
  zone: "ZoneName",
  clusterName: "ClusterName",
  witnessAccountId: "WitnessAccountId",
  natEgressCidrs: "NatEgressCidrs",
  analystRoleName: "AnalystRoleName",
  auditorRoleName: "AuditorRoleName",
  operatorRoleName: "OperatorRoleName",
  footprintSize: "FootprintSize",
  dnsAlarmsPage: "DnsAlarmsPage",
} as const;

/**
 * A02 derives deploy inputs from administrator stack parameters and outputs. On EKS it packs the approved
 * network selection into the individual lists the deploy documents consume.
 */
export const FOLLOWS: Readonly<Record<string, string>> = Object.freeze({
  "wardensec-base-deploy.yaml": "wardensec-base.yaml",
  "wardensec-base-deploy-ecs.yaml": "wardensec-base.yaml",
});

/** Resources a change set may never replace (3.9.3 step 5): the state and authority buckets, the keys, the ledger. */
export const NEVER_REPLACE: Record<string, string[]> = {
  "wardensec-base.yaml": ["LedgerKey", "OwnVpc", "SbomKey", "SecretsKey"],
  "wardensec-base-sign-in.yaml": ["LogsKey"],
  "wardensec-gate.yaml": ["GateLogGroup"],
  "wardensec-boundaries.yaml": ["ConfirmKey"],
  "wardensec-hub.yaml": ["AuthorityBucket", "LedgerLogGroup", "StateBucket"],
};

const k = (effect: Effect, because: string, pub = true): ParamClass => ({
  class: "keeper",
  effect,
  because,
  public: pub,
});
const d = (effect: Effect, because: string): ParamClass => ({ class: "derived", effect, because, public: true });
const ahead = (c: ParamClass): ParamClass => ({ ...c, ahead: true });

export const CLASSES: Record<string, ParamClass> = {
  // The fixed widening list.
  AlertEmail: k("widens", "Where the pager's alarm mail goes; moving it can take every alarm away from the approvers."),
  NoticeEmail: k(
    "widens",
    "Where alarm notices go, beside AlertEmail; moving it can take notices away from approvers.",
  ),
  NatEgressCidrs: k(
    "widens",
    "The source addresses a role is pinned to; another range lets other hosts use that role.",
  ),
  InstallerPrincipals: k("widens", "Principals that may become the installer; adding one adds a way in."),
  // Derived by the install gate from effective state: keeper parameters whose signed value is the effective state the
  // bell computes, each classed as widening because adding to it adds reach.
  ProxiedRegions: k("widens", "The regions the egress proxy may reach; adding one adds reach."),
  WorkloadEgressHosts: k("widens", "Outside hosts every proxied workload may reach; adding one adds an egress path."),
  WebhookHosts: k(
    "widens",
    "The egress proxy allows these approved hosts while a webhook channel is active. Adding a host extends outbound access.",
  ),
  // also derived by the install gate; turning the sensor off and removing a subscription quiet what was there.
  FlowLogsSensor: k("quiets", "Off withdraws the flow-log sensor's reads, so network detections stop."),
  // derived from intel.advisories.fetch; more often, the feed's hosts see more requests from this install.
  AdvisoriesFetch: k(
    "widens",
    "How often the fetch function calls the feed's hosts; more often is more requests they see.",
  ),
  // derived from intel.advisories.sbom_export and sbom_admin_account.
  SbomExport: k("louder", "Runs the daily Inspector export with the reserved key and approved source account."),
  SbomAdminAccount: k(
    "widens",
    "The member account the SBOM export role is made in; naming one gives Warden reach there.",
  ),
  SbomExportAccount: k(
    "widens",
    "The member account whose stack makes the SBOM export role; naming one gives Warden reach there.",
  ),
  AlertTopicSubscriptions: k("quiets", "Who the pager topic mails; removing one takes alarms away from an approver."),
  NoticeTopicSubscriptions: k(
    "quiets",
    "Who the notice topic mails; removing one takes notices away from an approver.",
  ),
  // the member StackSet's targets, every account scope.accounts has ever included; they only grow.
  MemberAccountFilter: k(
    "widens",
    "How the member StackSet reads its account list; another filter reaches more accounts.",
  ),
  MemberAccounts: k(
    "widens",
    "The accounts the member StackSet's filter names; a change can add a read role somewhere.",
  ),
  PagerEmail: k("quiets", "The address setup asks to confirm for the regional Pager."),
  OwnerEmail: k("widens", "The owner address every readback and waiting-change notice goes to; moving it moves them."),
  GitopsServiceAccount: ahead(
    k("widens", "The service account that may apply Warden's manifests; a new one adds a way in."),
  ),
  EsoServiceAccount: ahead(
    k(
      "quiets",
      "The External Secrets controller whose writes to Warden's own Secrets are its work; another one is not judged there.",
    ),
  ),
  BreakglassPrincipals: ahead(
    k("widens", "Principals that may bypass the install service in an emergency; time-boxed and reverted."),
  ),
  GateBootstrap: ahead(
    k("widens", "Opens the install service's bootstrap path before the first signature; time-boxed and reverted."),
  ),
  GenesisHash: k(
    "widens",
    "The ledger's first signature the install service holds to; setting it is louder, clearing it widens.",
  ),
  ClusterAuditLogGroup: k("widens", "The audit log group the admission detectors read; another group can hide them."),

  // Observability (observability fit 1.3).
  "observability.endpoint": ahead(k("widens", "A metrics endpoint is a new listener a scraper can reach.")),
  "observability.scrapers": ahead(k("widens", "Who may scrape the metrics endpoint; adding one adds a reader.")),
  "observability.otlp.*": ahead(k("widens", "An OTLP export sends telemetry to a host outside the install.")),
  SpoolTailDays: k("quiets", "How long the tail spool keeps records; shorter keeps less evidence."),
  SpoolOutboxDays: k("quiets", "How long push batches are kept; shorter can expire one before the relay sends it."),
  ExportEventBridge: k("widens", "Allows sending findings to the default event bus in the hub account."),
  ExportSecurityHub: k("widens", "Allows importing findings into the hub account's default Security Hub product."),
  SpoolExportDays: k("quiets", "How long export records are kept; shorter keeps less evidence."),
  CreateDashboard: k("louder", "Whether the install creates its own dashboard; it shows more, it grants nothing."),
  CoverageEvaluationPeriods: d(
    "quiets",
    "Computed from the signed scan interval, so a coverage alarm cannot be slowed by hand.",
  ),

  // Keeper choices and other choices a person makes.
  ClusterName: k("widens", "The cluster Warden watches and is granted rights in; another cluster is another reach."),
  Hosting: d(
    "widens",
    "Where Warden's tasks run, and so whom its roles trust: one EKS cluster's pods, or the ECS tasks of the cluster wardensec. Set from the signed cluster name for every stack, the install service's own included.",
  ),
  ZoneName: k("widens", "The DNS name the console and signing page answer under; moving it moves where people sign."),
  FirstOperatorEmail: k("widens", "The first person who can sign in; changing it hands the console to someone else."),
  FirstOperatorDisplayName: d(
    "neutral",
    "Optional display name on the initial owner's Cognito account; grants nothing.",
  ),
  WitnessAccountId: k("widens", "The account the Watchdog runs in and that may read the install's records."),
  InstallerMfaWindow: d("widens", "The whole setup plan sets the allowed age of an installer MFA sign-in."),
  InstallerClusterName: d("widens", "The embedded cluster whose controller identity the installer can read."),
  InstallerTrust: k("widens", "Which kind of identity may become the installer; another shape admits other callers."),
  PermissionSetName: k(
    "widens",
    "The permission set whose sessions may become the installer; another set admits other people.",
  ),
  BootstrapPrincipalArn: k(
    "widens",
    "The bootstrap admin who may put the install service zip and template; set only until the base and gate exist, then cleared.",
  ),
  AnalystRoleName: k(
    "widens",
    "The role given read access to the state prefix; empty names none, and another name grants another role.",
  ),
  AuditorRoleName: k(
    "widens",
    "The role given read-only audit access to signed records, run records and the run log group; empty names none, and another name grants another role.",
  ),
  OperatorRoleName: k(
    "widens",
    "The role that may touch the two secrets with MFA and hand the ledger writer a record; empty names none.",
  ),
  OperatorRoles: k(
    "widens",
    "Whether the base makes the operator roles people assume from Identity Center; create adds three roles, existing adds none.",
  ),
  OperatorPermissionSets: k(
    "widens",
    "The Identity Center permission sets whose sessions may assume the operator roles; empty admits every one of the account's.",
  ),
  PolicyCheckSubjects: k(
    "widens",
    "The one repository and branch whose workflow may assume the policy-check role; another subject admits another workflow.",
  ),
  GitHubOidcProviderArn: k(
    "widens",
    "The GitHub identity provider the policy-check role trusts; another provider admits another issuer.",
  ),
  NodeRoleArn: k("widens", "A supplied node role may carry more power than the minimal one this stack creates."),
  Retiring: d(
    "widens",
    "Lets the release store's delete empty its repositories; yes only to remove an install that never reached the first signature.",
  ),
  ReuseEndpointIds: k("widens", "Reused endpoints keep their own policies, which may allow more than the stack's."),
  ReuseS3EndpointId: k(
    "widens",
    "A reused S3 gateway endpoint keeps its own policy, which may allow more; Warden leaves that policy alone.",
  ),
  ControllerDenyWaiver: k("widens", "A written waiver to finish setup before the controller Deny applies."),
  EdgeTraffic: d("widens", "The signed edge replacement changes routing only while the recorded transfer is pending."),
  ConsoleIngressCidrs: k(
    "widens",
    "Source addresses admitted by the security group Warden creates for the load balancer.",
  ),
  SignerIngressCidrs: k("widens", "A separate source address restriction for the signing page."),
  EdgeDeletionProtection: d("widens", "Controls whether CloudFormation may delete the edge load balancer."),
  EdgeGeneration: d("widens", "Creates the next numbered edge load balancer for an approved replacement."),
  PasskeySignIn: k("widens", "Adds passkey sign-in. Password sign-in still requires an authenticator app."),
  SessionHours: k("widens", "How long a console sign-in lasts; longer keeps a stolen session useful longer."),
  SigningHostnameChange: k(
    "widens",
    "Changes the signing hostname on purpose; every recorded decision stops applying.",
  ),
  AuthorityGeneration: k(
    "widens",
    "Which ledger bucket records are written to; a new approver set starts a new record set.",
  ),
  GenesisCommitment: k(
    "widens",
    "Names the setup code that may found the install; before the first signature a new one hands founding to whoever holds its words.",
  ),
  EdgeEnabled: k("quiets", "No closes the console. The separate signing page stays available for a reopening plan."),
  PagerEndpoint: k("quiets", "Where pages are delivered; moving it can take pages away from the approvers."),
  PagerProtocol: k("quiets", "How pages are delivered; changing it can stop delivery."),
  AccessLogBucket: k("quiets", "Empty turns off access logging for the state and authority buckets."),
  FlowLogBucket: k("quiets", "The flow-log bucket the flow-log collector reads; another bucket can hide traffic."),
  TrailLogGroupName: k("quiets", "The trail log group the metric filters read; another group can hide events."),
  StateRetentionDays: k("quiets", "Object Lock retention for state; shorter keeps less evidence."),
  CreateUnusedAccessAnalyzer: k(
    "quiets",
    "Whether the unused-access analyzer exists; turning it off removes its findings.",
  ),
  LogProfile: d("louder", "Creates the hourly check's own dead-man alarm and filter; the hourly check always runs."),
  RepositoryUrl: k("neutral", "A link the setup page shows; it grants nothing and runs nothing."),
  WhereDnsLives: k("neutral", "Which provider serves the zone, so the right records are shown; it grants nothing."),
  AmiType: k("neutral", "The node architecture; the image is published for both platforms."),
  CapacityType: k("neutral", "On-demand or spot nodes; it changes availability, not power."),
  InstanceTypes: k("neutral", "The node instance type; it changes capacity, not power."),
  NodeCount: k("neutral", "How many nodes; it changes capacity, not power."),
  FootprintSize: k("neutral", "How many console and egress replicas run; it changes capacity, not power."),
  NodeGroupName: k("neutral", "The node group's name, which the deploy values must repeat; it grants nothing."),
  VolumeGiB: k("neutral", "The node's data volume size; it changes capacity, not power."),
  EdgeSubnetCidrs: k("neutral", "Free private ranges for the load balancer; they hold nothing else."),

  // Values the gate computes from its own reads.
  InstallId: d("neutral", "A base stack output; the install service reads it, a caller never supplies it."),
  DeployJournalVersion: d(
    "widens",
    "The immutable initial admission version, chosen once before the fresh deployment role exists.",
  ),
  DeployRoleSuffix: d(
    "widens",
    "The verified deployment role generation of this installation, fixed from the base stack.",
  ),
  ReleaseCustodyStage: d(
    "widens",
    "The administrator's release bucket phase, including the approved final removal drain.",
  ),
  SetupCustodianArn: d("widens", "The exact administrator identity bound to the fresh release foundation."),
  DeploymentCustodianArn: d("widens", "The administrator who can stock verified deployment artifacts."),
  ApplierZipSha256: d("widens", "Digest of the administrator-installed deployment applier."),
  ApplierReserveConcurrency: d(
    "neutral",
    "Whether the account can reserve two Lambda executions (one each for the applier and fuse clock).",
  ),
  ApplierZipVersion: d("widens", "Version of the administrator-installed deployment applier archive."),
  Release: d("widens", "The release line of the verified release.txt; new code always widens until adopted."),
  ReleaseBucket: d("neutral", "A base stack output naming the release bucket."),
  GateZipSha256: d("widens", "The verified release's gate ZIP hash."),
  GateTemplateSha256: d(
    "widens",
    "The install service template's hash from the verified release; the bootstrap may put it at that key alone, for CloudFormation to read.",
  ),
  // the gate stack (wardensec-gate.yaml).
  ApprovedEksReadersSha256: d("widens", "The exact digest of the approved EKS reader receipts."),
  BootstrapObjectUIDs: d(
    "widens",
    "The recorded creation UIDs bound at bootstrap constrain the objects removal can delete.",
  ),
  GateZipKey: d(
    "widens",
    "The install service's own copy of its zip under gate/, or stock (the loaded sha256/ zip) on the first create; it pins the code the install service runs.",
  ),
  GateZipVersion: d("widens", "The object version the install service uses to pin its code."),
  PrivateSubnetIds: d("neutral", "The cluster's private node subnets, read by the install service."),
  S3PrefixListId: d("neutral", "This region's AWS-owned S3 prefix list, read by the install service."),
  SignerCodeVersion: d(
    "widens",
    "The object version of the release's signer zip; it pins the code that renders decisions.",
  ),
  NotaryCodeVersion: d(
    "widens",
    "The object version of the release's ledger writer zip; it pins the code that writes authority.",
  ),
  ChecksCodeVersion: d(
    "widens",
    "The object version of the release's checks zip; it pins the code behind the console's Check buttons.",
  ),
  AdvisoriesCodeVersion: d(
    "widens",
    "The object version of the release's advisories zip; it pins the code that fetches and verifies the feed.",
  ),
  ReleaseSha256: d(
    "widens",
    "The verified release.txt's hash; the ledger writer folds with it, so it pins what the release trusts.",
  ),
  KernelSha256: d(
    "widens",
    "The verified authority kernel's hash; the ledger writer folds with it, so it pins the kernel.",
  ),
  ReviewedCapabilities: d("neutral", "The capabilities.json hash of the verified release, not a person's statement."),
  ConsoleHostname: d("neutral", "Computed from the signed zone as console.<zone>."),
  SigningHostname: d("neutral", "Computed from the signed zone as sign.<zone>; permanent after the first decision."),
  PagerTopicArn: d("quiets", "The hub's pager topic output; another topic would take alarms away from the approvers."),
  ZoneId: d("neutral", "The address stack's output for the signed zone."),
  ApprovedEksAuditLogGroupArn: d(
    "widens",
    "The physical audit log group verified by setup before approving metric filters.",
  ),
  ApprovedTrailLogGroupArn: d(
    "widens",
    "The physical trail log group verified by setup before approving metric filters.",
  ),
  ExistingPublicZoneId: d("widens", "The verified public zone for records in an existing domain."),
  PublicZoneName: d("widens", "The delegated zone selected in the administrator's approved plan."),
  OwnVpcId: d("neutral", "The physical VPC read from the administrator base."),
  ApprovedPublicZoneId: d("widens", "The exact zone ID supplied by the administrator base."),
  ExistingZoneId: d("neutral", "Read from Route 53: the zone that already serves the signed zone's name, or empty."),
  ZoneNameServers: d("neutral", "Read from Route 53: the signed zone's four name servers, checked against public DNS."),
  EdgeZoneIds: d("neutral", "The address stack's zone id outputs."),
  AdministratorConsoleSecurityGroupId: d("widens", "The verified embedded console security group."),
  AdministratorAlbSecurityGroupId: d("widens", "The verified embedded alb security group."),
  AdministratorChecksSecurityGroupId: d("widens", "The verified embedded checks function security group."),
  AdministratorHandsSecurityGroupId: d("widens", "The verified install and removal function security group."),
  AdministratorNodeSecurityGroupId: d("widens", "The verified security group for the dedicated node group."),
  ClusterSecurityGroupId: d("neutral", "Read by the install service with eks:DescribeCluster."),
  ConsoleTargetNaming: d("neutral", "Carries the installed console target group naming mode to preserve its identity."),
  ControllerRoleArn: d("neutral", "Read by the install service from the cluster's load balancer controller identity."),
  ControllerServiceAccount: d(
    "neutral",
    "Read by the install service from the cluster's load balancer controller deployment.",
  ),
  EdgeAvailabilityZones: d("neutral", "Read by the install service from the console endpoint subnets' zones."),
  InternetGatewayId: d("neutral", "Read by the install service from the cluster VPC's route tables."),
  VpcId: d("neutral", "Read by the install service with eks:DescribeCluster."),
  EcsChecksSubnetId: d("widens", "The dedicated network stack's NAT-routed subnet for the checks function."),
  EcsEndpointSecurityGroupId: d(
    "widens",
    "The dedicated network stack's group for interface endpoints reachable by the workers.",
  ),
  NodeSubnetIds: d("neutral", "Read by the install service: a private subnet of the cluster's VPC."),
  EndpointSubnetIds: d("neutral", "Read by the install service: the subnets the node group uses, one per zone."),
  RouteTableIds: d(
    "neutral",
    "Read from the VPC: only route tables whose every subnet held Warden's own interfaces alone when read, or none; the S3 endpoint governs all their S3 traffic.",
  ),
  EndpointIngressCidr: d(
    "widens",
    "Computed from every IPv4 range associated with the cluster's VPC, each admitted to the private-DNS endpoints; a wider range admits more callers.",
  ),
  ExistingOidcProviderArn: d(
    "neutral",
    "Read by the install service from IAM: the provider already registered for the issuer.",
  ),
  ExistingPodIdentityAddon: d("neutral", "Read by the install service with eks:DescribeAddon."),
  OidcIssuerHost: d("neutral", "Read by the install service with eks:DescribeCluster."),
  OidcProviderArn: d("neutral", "Read by the install service from IAM for the cluster's issuer."),
  ManagementAccount: d(
    "widens",
    "Read from AWS Organizations. Outside the management account the scanner may read its own primary billing view.",
  ),
  OrgId: d("neutral", "Read by the install service with organizations:DescribeOrganization."),
  GlobalRegion: d("neutral", "Fixed per partition by the release."),
  ManagedBy: d("neutral", "Fixed by the release; it names the managing tool."),
  SpokeRoleName: d("neutral", "Fixed by the release; watched account are created with this name."),
  // The organisation stack, run by the organisation's administrator.
  TargetOus: k("widens", "The OUs whose accounts get the read role and forwarder, and the guard's member copy."),
  MemberRegions: d(
    "quiets",
    "The other regions with a live forwarder in every member account; its administrator names them on the stack's form.",
  ),
  ExistingResourcePolicy: d(
    "neutral",
    "Whether the organization has its own resource policy; with yes, its administrator merges Warden's two statements.",
  ),
  HubGuards: d("widens", "Its administrator lifts both guards from the hub account during a removal, never the gate."),
  CallAs: d("neutral", "Who runs the member StackSet: the management account, or a delegated StackSets administrator."),
  AdminDoorUntil: d(
    "widens",
    "Set by warden org --admin-door, two hours ahead: until then the hub's principals may use the deploy window.",
  ),
  ConsoleEnabled: d(
    "widens",
    "True once the console endpoint stack exists, read by the install service; it adds the console role.",
  ),
  A17Readback: d(
    "widens",
    "Set by the install service once a person typed yes to the first signature's Defend readback; Defend's choice starts.",
  ),
  DefendEnabled: d(
    "widens",
    "Yes once the Defend stack exists after a signed defend.enable; it admits the verifier to the state bucket.",
  ),
  SilenceCountsFrom: d("quiets", "The hub's creation time, set once by the install service."),
  DeadmanEvaluationPeriods: d(
    "quiets",
    "Computed from the signed scan interval, so the dead-man alarm cannot be slowed by hand.",
  ),
  DnsAlarmsPage: k(
    "quiets",
    "Whether the two DNS alarms reach the pager; a signed false override turns paging off even when the source prefix matches only Warden, and never forces paging on when the prefix is shared.",
  ),
  WardensecSourceAddressPrefix: d(
    "quiets",
    "Read by the install service from the node subnets; a wrong prefix would hide DNS alarms.",
  ),
  TrailLogGroupInAccount: k(
    "quiets",
    "Whether the signed trail group is local. A group in another account omits both local alarms.",
  ),
  // The Defend stack's enclave.
  HubVpcId: d(
    "neutral",
    "Read by the install service with eks:DescribeCluster: the resident cluster's VPC, peered with the isolated network.",
  ),
  EnclaveCidr: d(
    "neutral",
    "Fixed by the release: the isolated network's own /24; an overlap is refused by the peering.",
  ),
  ...Object.fromEntries(
    [1, 2, 3, 4].flatMap((n) => [
      [
        `ClusterSubnetCidr${n}`,
        d(
          "widens",
          "Read by the install service: a control-plane subnet; the isolated network routes to it, so another range opens more.",
        ),
      ],
      [
        `ClusterRouteTable${n}`,
        d(
          "widens",
          "Read by the install service: a control-plane route table, given the one return route to the isolated network.",
        ),
      ],
    ]),
  ),
  StateBucket: d("neutral", "The hub stack's output; the S3 endpoint admits the verifier to it."),
  AuthorityBucket: d("neutral", "The hub stack's output; the S3 endpoint admits the verifier to it."),
  // The Defend stack's verifier.
  VerifierCodeSha256: d(
    "widens",
    "The signed verifier zip's digest, signed after the release digest matched; new code.",
  ),
  CodeSigningConfigArn: d(
    "widens",
    "The hub's output: the code signing config; another one could trust another signer.",
  ),
  SignedCodeBucket: d("widens", "The hub's output: where the signed verifier zip is read from; new code if moved."),
  VerifierSignedKey: d("widens", "The signed verifier zip the signing step wrote; a new value runs new code."),
  VerifierSignedVersion: d("widens", "The protected S3 version of the signed verifier archive."),
  DefendAccounts: d(
    "widens",
    "Derived from the signed Defend scope's accounts: whose Defend writes, arriving on the hub's trail bus, page.",
  ),
  // the signer and the fence writer run signed zips too.
  SignerSignedKey: d("widens", "The signed signer zip the signing step wrote; a new value runs new code."),
  SignerCodeSha256: d("widens", "The signed signer zip's digest, signed after the release digest matched; new code."),
  FenceWriterSignedKey: d(
    "widens",
    "The signed session cutoff writer zip the signing step wrote; a new value runs new code.",
  ),
  FenceWriterSignedVersion: d("widens", "The protected S3 version of the signed member fence writer archive."),
  SigningProfileVersionArn: d(
    "widens",
    "The hub's signing profile version the session cutoff writer's code signing config trusts; another could trust another signer.",
  ),
  VerifierRuntimeVersionArn: d(
    "widens",
    "Read by the install service: the pinned runtime; a new value runs the verifier on it.",
  ),
  GenesisSha256: d(
    "neutral",
    "Read by the install service from the ledger bucket: the first signature the environment was founded with.",
  ),
  SigningHost: d("neutral", "Built from the signed zone: sign.<zone>, whose challenges the verifier checks."),
  ReserveConcurrency: d(
    "neutral",
    "Read by the install service: yes only where the account keeps 100 unreserved after it.",
  ),
  // The ECS stack (wardensec-ecs.yaml): every one is set by the install service, none by a person. Workload is fixed by
  // the act (off for the network, on for the tasks); the config pins are the documents it wrote for the tasks to fetch.
  Workload: d(
    "widens",
    "Fixed by the setup step: off makes the network and roles, on starts the tasks and the schedule.",
  ),
  LedgerLogGroup: d("neutral", "The ledger log group named for this install."),
  EdgeUserPoolId: d("neutral", "The sign-in pool ID from the administrator base."),
  EdgeUserPoolArn: d("neutral", "The sign-in pool ARN from the administrator base."),
  EdgeClientId: d("neutral", "The app client ID from the administrator base."),
  EdgeDomain: d("neutral", "The sign-in domain from the administrator base."),
  EdgeWebAclArn: d("neutral", "The web ACL ARN from the administrator base."),
  ApprovedEksNetwork: d("neutral", "The exact shared subnet and route-table IDs verified for the signed plan."),
  ApprovedEksVpcId: d("neutral", "The resident cluster VPC verified at approval."),
  ApprovedEksSecurityGroupId: d("neutral", "The resident cluster security group verified at approval."),
  ...Object.fromEntries(
    networkSlots.map((name) => [name, d("neutral", "Exact shared network ARNs allocated to this deployment policy.")]),
  ),
  SecretsKeyArn: d("neutral", "The administrator-owned secrets key."),
  ConfirmKeyArn: d("neutral", "The administrator-owned verifier key for the licensed Defend product."),
  DefendProduct: d("neutral", "The product included in the verified setup licence."),
  SbomKeyArn: d("neutral", "The dedicated SBOM key reserved by the administrator."),
  AuditorIamUser: d("neutral", "The verified administrator base names the IAM users admitted to audit with MFA."),
  LogsKeyArn: d("neutral", "The administrator-owned key encrypting the install service and DNS query log groups."),
  SbomSourceAccount: d("neutral", "The approved Inspector source account."),
  LedgerKeyArn: d("neutral", "The physical ledger key created by the administrator base."),
  Vpc: d("neutral", "The VPC ID from the administrator base for this install."),
  ZoneA: d(
    "neutral",
    "Read by the install service: the first of the two availability zones the ECS network's subnets use.",
  ),
  ZoneB: d("neutral", "Read by the install service: the second availability zone, which must differ from the first."),
  ImageDigest: d("widens", "The verified release's image digest; it pins the code every ECS task runs."),
  ConsoleTargetGroupArn: d(
    "neutral",
    "The console endpoint stack's target group, which the console service registers into.",
  ),
  ConfigSha256: d(
    "widens",
    "The hash of the config document the install service wrote for the tasks; each task refuses any other.",
  ),
  ConfigVersion: d("widens", "The object version of that config document, so a task reads that one version only."),
  LogConfigSha256: d("widens", "The hash of the log config document the install service wrote for the scan task."),
  LogConfigVersion: d("widens", "The object version of the log config document, read by version only."),
  EgressConfigSha256: d("widens", "The hash of the allowlist the install service wrote for the egress proxy."),
  EgressConfigVersion: d("widens", "The object version of the egress allowlist, read by version only."),
  PushStagedSecretArn: d("widens", "The hub's exact staged push secret, injected only into the scan task."),
  EgressConfigSha16: d(
    "widens",
    "The short content address of the egress allowlist, checked against the proxy's copy.",
  ),
  FounderEmail: d(
    "neutral",
    "The first operator's address from the signed first signature, which the console's first sign-in seals.",
  ),
  ReleaseVersion: d("neutral", "The verified release's version, which the console's first sign-in records."),
  ReleaseSeq: d("neutral", "The verified release's sequence number, which the console's first sign-in records."),
  InstallParams: d(
    "neutral",
    "The install parameters as the install service rendered them, shown at the console's first sign-in.",
  ),
  LogSuspended: d(
    "quiets",
    "True while log reading is suspended for this install; the install service reads it from signed state.",
  ),
  // The Defend spoke and per-cluster stacks.
  HubAccountId: d(
    "widens",
    "The account the install service runs in; its verifier is the one principal the Defend roles trust.",
  ),
  HubRegion: d(
    "neutral",
    "The region the install service runs in, where the session cutoff writer runs and the act role invokes it.",
  ),
  DeploymentStage: d("widens", "The signed preparation leaves Defend off until a separate approval activates it."),
  DefendEip: d("widens", "The Defend stack's output: the one address every act session is admitted from."),
  DefendStsVpce: d("widens", "The Defend stack's output: the endpoint the Defend roles' trust requires."),
  DefendS3Vpce: d("widens", "The Defend stack's output: the gateway endpoint for bucket controls."),
  VerifierSecurityGroupId: d("widens", "The Defend stack's output: the group the resident cluster admits on 443."),
  // The agents' model path.
  ...Object.fromEntries(
    LANES.flatMap((lane) =>
      SIGNED_MODEL_FIELDS.map((field) => [
        modelLaneParam(lane, field),
        d("widens", "The hub account model role follows the effective signed lane choice."),
      ]),
    ),
  ),
  AgentModelArns: d("widens", "The legacy shared model list, kept empty by the install service."),
  AgentRoutedModelArns: d(
    "widens",
    "The legacy shared list of profile destinations, kept empty by the install service.",
  ),
  // The member-defend stack (fence writer).
  MemberExecutionRoleName: d("widens", "The administrator-verified member execution role name, empty for the hub."),
  FencePolicyArn: d("widens", "The exact member policy ARN from administrator enrollment, empty for the hub."),
  FenceWriterCodeSha256: d(
    "widens",
    "The signed session cutoff writer zip's digest, signed after the release digest matched; new code.",
  ),
  BlockSets: d("widens", "Read by the install service from the signed defend.settings block_sets choice."),
  ProtectedPrincipals: d(
    "narrows",
    "Read by the install service from the signed break-glass and deploy-assumer sets; the session cutoff writer refuses each one.",
  ),
  EstateEgressCidrs: d(
    "widens",
    "Read by the install service: the environment's own egress addresses; a fenced role's credentials still work from each one.",
  ),
  // the member, spoke, flow-log and self-test templates, now released.
  HubClusterName: d("widens", "The hub stack's ClusterName: the cluster whose service account the read role trusts."),
  StateBucketName: d("widens", "The hub stack's state bucket, the one bucket exempted from the S3 data denies."),
  VpceIds: d("widens", "The hub stack's VPC endpoints, from which the read role's requests are admitted (Deny G)."),
  ReconHubRegion: d(
    "neutral",
    "The gate derives the hub destination from signed management-read consent and regional scope.",
  ),
  RegionalAuditOptOut: d("neutral", "The exact additional Region opt-outs reviewed in setup."),
  RegionalAuditRegions: d("neutral", "The exact additional Regions reviewed in the setup plan."),
  RegionalAuditOnly: d("neutral", "A regional audit stack creates only the three audit forwarders."),
  ReconEnabled: k(
    "widens",
    "Authorizes delivery of ten named management reads. Review cross-account EventBridge, queue and retention costs before opting in.",
  ),
  BytesScannedCutoffGB: k(
    "quiets",
    "The per-query cap (sensors.flowlogs max_gb_per_run); a lower one cancels queries.",
  ),
  FlowLogAccount: d("quiets", "Fixed by the release: the delivery prefix names the account the stack is launched in."),
  Regions: k(
    "quiets",
    "The regions the flow-log table names (sensors.flowlogs regions); a region left out is never queried.",
  ),
  StartDay: d("quiets", "Fixed by the release: the first day the flow-log table names; earlier days are not queried."),
  LauncherArn: d(
    "widens",
    "Typed by whoever launches the stack by hand (runbooks/R-flowlogs.md): the one identity beside the hub role the results bucket admits.",
  ),
};

/** The class of a parameter or chart value by name (`observability.otlp.*` matches one level below `otlp`). */
export function classify(name: string): ParamClass | null {
  const exact = CLASSES[name];
  if (exact !== undefined) return exact;
  for (const [pattern, c] of Object.entries(CLASSES)) {
    if (!pattern.endsWith(".*")) continue;
    const prefix = pattern.slice(0, -1);
    if (name.startsWith(prefix) && /^[A-Za-z0-9]+$/.test(name.slice(prefix.length))) return c;
  }
  return null;
}

/** The exact bytes of params.json for these released templates. Any parameter without a class is refused by name. */
export function paramsJson(templates: readonly { name: string; bytes: Uint8Array }[]): Buffer {
  const out: Record<string, Record<string, Omit<ParamClass, "ahead">>> = {};
  const missing: string[] = [];
  const declared = new Map(
    templates.map((t) => [
      t.name,
      Object.keys((parseTemplateStrict(t.bytes) as { Parameters?: Record<string, unknown> }).Parameters ?? {}),
    ]),
  );
  for (const [follower, leader] of Object.entries(FOLLOWS)) {
    const own = declared.get(follower);
    if (own === undefined) continue;
    const theirs = declared.get(leader);
    if (theirs === undefined)
      throw new ParamClassError(`${follower} takes ${leader}'s values, and ${leader} is absent`);
    const leaderTemplate = templates.find((t) => t.name === leader);
    const outputs =
      leaderTemplate === undefined
        ? {}
        : ((parseTemplateStrict(leaderTemplate.bytes) as { Outputs?: Record<string, unknown> }).Outputs ?? {});
    const liveOutputs = ["OwnVpcId", "ApprovedPublicZoneId", "EdgeUserPoolArn"];
    const signInTemplate = templates.find((t) => t.name === "wardensec-base-sign-in.yaml");
    const signInOutputs = signInTemplate
      ? ((parseTemplateStrict(signInTemplate.bytes) as { Outputs?: Record<string, unknown> }).Outputs ?? {})
      : {};
    const packedInputs =
      follower === "wardensec-base-deploy.yaml" && theirs.includes("ApprovedEksNetwork") ? networkInputs : [];
    const extra = own.filter(
      (p) =>
        !theirs.includes(p) &&
        !(p === "EdgeWebAclArn" && Object.hasOwn(signInOutputs, p)) &&
        !(liveOutputs.includes(p) && Object.hasOwn(outputs, p)) &&
        !packedInputs.some((name) => name === p),
    );
    if (extra.length > 0) {
      throw new ParamClassError(`${extra.map((p) => `${follower} ${p}`).join(", ")}: not declared by ${leader}`);
    }
  }
  for (const t of [...templates].sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const doc = parseTemplateStrict(t.bytes) as { Parameters?: Record<string, unknown> };
    const params: Record<string, Omit<ParamClass, "ahead">> = {};
    for (const p of Object.keys(doc.Parameters ?? {}).sort()) {
      const c =
        t.name === "wardensec-gate.yaml" && (p === "GateZipSha256" || p === "GateZipVersion")
          ? k("widens", "The exact gate ZIP hash or object version of the adopted release.")
          : classify(p);
      if (c === null) {
        missing.push(`${t.name} ${p}`);
        continue;
      }
      if (WIDENING.includes(p) && (c.class !== "keeper" || c.effect !== "widens")) {
        throw new ParamClassError(`${t.name} ${p}: the fixed widening list is approver and widens`);
      }
      params[p] = { class: c.class, effect: c.effect, because: c.because, public: c.public };
    }
    out[t.name] = params;
  }
  if (missing.length > 0) throw new ParamClassError(`parameters with no class: ${missing.join(", ")}`);
  const body = {
    v: 1,
    widening: [...WIDENING].sort(),
    time_boxed: [...TIME_BOXED].sort(),
    never_replace: NEVER_REPLACE,
    templates: out,
  };
  return Buffer.from(`${JSON.stringify(body, null, 1)}\n`, "utf8");
}
