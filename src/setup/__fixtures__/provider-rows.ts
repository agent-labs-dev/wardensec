// See docs/SETUPROWS.md for the capture and substitution contract.
import { memberAuditRegion } from "../../install/regional-audit.js";
import capturedPages from "./change-rows/executed.json" with { type: "json" };
import { NETWORK_CREATIONS, WORKLOAD_ADDITIONS } from "./runtime-rows.js";

type ExpectedTable = { readonly checkedAgainstAws: boolean; readonly rows: readonly (readonly [string, string])[] };

// Default ECS Watch, with the public zone variant below. Review the condition set when changing an install fixture.
export const PROVIDER_CREATIONS: Readonly<Record<string, ExpectedTable>> = {
  "wardensec-address": {
    checkedAgainstAws: false,
    rows: [["NothingToCreate", "AWS::CloudFormation::WaitConditionHandle"]],
  },
  "wardensec-base": {
    checkedAgainstAws: false,
    rows: [
      ["AnalystRole", "AWS::IAM::Role"],
      ["DeployBoundary", "AWS::IAM::ManagedPolicy"],
      ["DeployRole", "AWS::IAM::Role"],
      ["FenceDenyPolicy", "AWS::IAM::ManagedPolicy"],
      ["GateMeasurementBoundary", "AWS::IAM::ManagedPolicy"],
      ["GateMeasurementPolicy", "AWS::IAM::ManagedPolicy"],
      ["GateMeasurementRole", "AWS::IAM::Role"],
      ["IacDeployRole", "AWS::IAM::Role"],
      ["InstallerBoundary", "AWS::IAM::ManagedPolicy"],
      ["InstallerRole", "AWS::IAM::Role"],
      ["LedgerKey", "AWS::KMS::Key"],
      ["LedgerKeyAlias", "AWS::KMS::Alias"],
      ["ModelLaneBoundary", "AWS::IAM::ManagedPolicy"],
      ["OperatorRole", "AWS::IAM::Role"],
      ["OwnVpc", "AWS::EC2::VPC"],
      ["SecretsKey", "AWS::KMS::Key"],
      ["SecretsKeyAlias", "AWS::KMS::Alias"],
      ["TrailForwardBoundary", "AWS::IAM::ManagedPolicy"],
      ["UserPool", "AWS::Cognito::UserPool"],
      ["UserPoolClient", "AWS::Cognito::UserPoolClient"],
      ["UserPoolDomain", "AWS::Cognito::UserPoolDomain"],
    ],
  },
  "wardensec-base-deploy": {
    checkedAgainstAws: false,
    rows: [
      ["DeployPolicy1", "AWS::IAM::ManagedPolicy"],
      ["DeployPolicy2", "AWS::IAM::ManagedPolicy"],
      ["DeployPolicy3", "AWS::IAM::ManagedPolicy"],
      ["DeployPolicy4", "AWS::IAM::ManagedPolicy"],
      ["DeployPolicy5", "AWS::IAM::ManagedPolicy"],
      ["DeployPolicy6", "AWS::IAM::ManagedPolicy"],
      ["DeployPolicyDefend1", "AWS::IAM::ManagedPolicy"],
      ["DeployFusePolicy", "AWS::IAM::ManagedPolicy"],
      ["EcsPreviewBoundary", "AWS::IAM::ManagedPolicy"],
    ],
  },
  "wardensec-base-sign-in": {
    checkedAgainstAws: false,
    rows: [
      ["LogsKey", "AWS::KMS::Key"],
      ["ManagedLoginBranding", "AWS::Cognito::ManagedLoginBranding"],
      ["SignerBoundary", "AWS::IAM::ManagedPolicy"],
      ["WebAcl", "AWS::WAFv2::WebACL"],
    ],
  },
  "wardensec-boundaries": {
    checkedAgainstAws: false,
    rows: [
      ["ActBoundary", "AWS::IAM::ManagedPolicy"],
      ["AdvisoriesBoundary", "AWS::IAM::ManagedPolicy"],
      ["Boundary", "AWS::IAM::ManagedPolicy"],
      ["ChecksBoundary", "AWS::IAM::ManagedPolicy"],
      ["ConsoleBoundary", "AWS::IAM::ManagedPolicy"],
      ["CoverageByRunQuery", "AWS::Logs::QueryDefinition"],
      ["DeliveryPolicy", "AWS::Logs::ResourcePolicy"],
      ["DnsQueryLogGroup", "AWS::Logs::LogGroup"],
      ["DnsQueryLoggingAssociation", "AWS::Route53Resolver::ResolverQueryLoggingConfigAssociation"],
      ["DnsQueryLoggingConfig", "AWS::Route53Resolver::ResolverQueryLoggingConfig"],
      ["EcsBoundary", "AWS::IAM::ManagedPolicy"],
      ["FenceWriterBoundary", "AWS::IAM::ManagedPolicy"],
      ["GateBoundary", "AWS::IAM::ManagedPolicy"],
      ["NotaryBoundary", "AWS::IAM::ManagedPolicy"],
      ["NoticesQuery", "AWS::Logs::QueryDefinition"],
      ["RetireBoundary", "AWS::IAM::ManagedPolicy"],
      ["RunsByStateQuery", "AWS::Logs::QueryDefinition"],
      ["SbomBoundary", "AWS::IAM::ManagedPolicy"],
      ["SelfCriticalNewQuery", "AWS::Logs::QueryDefinition"],
      ["TrailBus", "AWS::Events::EventBus"],
      ["TrailBusDenyOtherWriters", "AWS::Events::EventBusPolicy"],
      ["TrailBusPermission", "AWS::Events::EventBusPolicy"],
      ["TrailForwardRole", "AWS::IAM::Role"],
      ["VerifierBoundary", "AWS::IAM::ManagedPolicy"],
      ["WafLogGroup", "AWS::Logs::LogGroup"],
      ["WafLogging", "AWS::WAFv2::LoggingConfiguration"],
      ["WebAclPoolAssociation", "AWS::WAFv2::WebACLAssociation"],
    ],
  },
  "wardensec-edge": {
    checkedAgainstAws: false,
    rows: [
      ["Alb", "AWS::ElasticLoadBalancingV2::LoadBalancer"],
      ["AlbSecurityGroup", "AWS::EC2::SecurityGroup"],
      ["CaaRecords", "AWS::Route53::RecordSet"],
      ["Certificate", "AWS::CertificateManager::Certificate"],
      ["CertificateExpiryAlarm", "AWS::CloudWatch::Alarm"],
      ["ClusterSgIngress", "AWS::EC2::SecurityGroupIngress"],
      ["ConsoleAddress", "AWS::Route53::RecordSet"],
      ["ConsoleNoHealthyTargetsAlarm", "AWS::CloudWatch::Alarm"],
      ["ConsoleRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
      ["ConsoleSignInRestartRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
      ["ConsoleTargetGroup", "AWS::ElasticLoadBalancingV2::TargetGroup"],
      ["ConsoleUnhealthyTargetsAlarm", "AWS::CloudWatch::Alarm"],
      ["EdgeCertificateWatcherRule", "AWS::Events::Rule"],
      ["EdgeDefaultRoute", "AWS::EC2::Route"],
      ["EdgeFirewallWatcherRule", "AWS::Events::Rule"],
      ["EdgeLoadBalancerWatcherRule", "AWS::Events::Rule"],
      ["EdgeLogBucket", "AWS::S3::Bucket"],
      ["EdgeLogBucketPolicy", "AWS::S3::BucketPolicy"],
      ["EdgePoolWatcherRule", "AWS::Events::Rule"],
      ["EdgeRegistrationNoSessionWatcherRule", "AWS::Events::Rule"],
      ["EdgeRegistrationWatcherRule", "AWS::Events::Rule"],
      ["EdgeRouteTable", "AWS::EC2::RouteTable"],
      ["EdgeRouteWatcherRule", "AWS::Events::Rule"],
      ["EdgeSecurityGroupWatcherRule", "AWS::Events::Rule"],
      ["EdgeSignerWatcherRule", "AWS::Events::Rule"],
      ["EdgeSubnetA", "AWS::EC2::Subnet"],
      ["EdgeSubnetARouteTableAssociation", "AWS::EC2::SubnetRouteTableAssociation"],
      ["EdgeSubnetB", "AWS::EC2::Subnet"],
      ["EdgeSubnetBRouteTableAssociation", "AWS::EC2::SubnetRouteTableAssociation"],
      ["FirstOperator", "AWS::Cognito::UserPoolUser"],
      ["HttpListener", "AWS::ElasticLoadBalancingV2::Listener"],
      ["HttpsListener", "AWS::ElasticLoadBalancingV2::Listener"],
      ["SignInHelpRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
      ["SignedOutRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
      ["SignerAddress", "AWS::Route53::RecordSet"],
      ["SignerAlias", "AWS::Lambda::Alias"],
      ["SignerCaaRecords", "AWS::Route53::RecordSet"],
      ["SignerFunction", "AWS::Lambda::Function"],
      ["SignerInvokePermission", "AWS::Lambda::Permission"],
      ["SignerLogGroup", "AWS::Logs::LogGroup"],
      ["SignerNoHealthyTargetsAlarm", "AWS::CloudWatch::Alarm"],
      ["SignerRole", "AWS::IAM::Role"],
      ["SignerRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
      ["SignerSignOutRule", "AWS::ElasticLoadBalancingV2::ListenerRule"],
      ["SignerTargetGroup", "AWS::ElasticLoadBalancingV2::TargetGroup"],
      ["SignerUnhealthyTargetsAlarm", "AWS::CloudWatch::Alarm"],
      ["SignerVersion", "AWS::Lambda::Version"],
      ["WebAclAlbAssociation", "AWS::WAFv2::WebACLAssociation"],
    ],
  },
  "wardensec-gate": {
    checkedAgainstAws: false,
    rows: [
      ["BellOnRecord", "AWS::Events::Rule"],
      ["BellSchedule", "AWS::Scheduler::Schedule"],
      ["BellScheduleGroup", "AWS::Scheduler::ScheduleGroup"],
      ["GateAlias", "AWS::Lambda::Alias"],
      ["GateBaseAdminPendingAlarm", "AWS::CloudWatch::Alarm"],
      ["GateBellRefusingAlarm", "AWS::CloudWatch::Alarm"],
      ["GateBellRuleFailedAlarm", "AWS::CloudWatch::Alarm"],
      ["GateBellSilentAlarm", "AWS::CloudWatch::Alarm"],
      ["GateBellTargetErrorsAlarm", "AWS::CloudWatch::Alarm"],
      ["GateBootstrapNarrowedAlarm", "AWS::CloudWatch::Alarm"],
      ["GateClusterRecordRefusedAlarm", "AWS::CloudWatch::Alarm"],
      ["GateDeployWindowStaleAlarm", "AWS::CloudWatch::Alarm"],
      ["GateDriftAlarm", "AWS::CloudWatch::Alarm"],
      ["GateFoldFailedAlarm", "AWS::CloudWatch::Alarm"],
      ["GateFunction", "AWS::Lambda::Function"],
      ["GateHeadErrorsAlarm", "AWS::CloudWatch::Alarm"],
      ["GateHeadUninvokedAlarm", "AWS::CloudWatch::Alarm"],
      ["GateInvokedByBell", "AWS::Lambda::Permission"],
      ["GateInvokedByInstaller", "AWS::Lambda::Permission"],
      ["GateInvokedBySchedule", "AWS::Lambda::Permission"],
      ["GateLogGroup", "AWS::Logs::LogGroup"],
      ["GateMeasurementAccess", "AWS::IAM::ManagedPolicy"],
      ["GateReconcileDriftAlarm", "AWS::CloudWatch::Alarm"],
      ["GateRegionalAuditPolicy", "AWS::IAM::ManagedPolicy"],
      ["GateRole", "AWS::IAM::Role"],
      ["GateSweepRefusingAlarm", "AWS::CloudWatch::Alarm"],
      ["GateSweepSilentAlarm", "AWS::CloudWatch::Alarm"],
      ["GateSweepTargetErrorsAlarm", "AWS::CloudWatch::Alarm"],
      ["GateVersion", "AWS::Lambda::Version"],
      ["PagerSubscription", "AWS::SNS::Subscription"],
      ["PagerTopic", "AWS::SNS::Topic"],
      ["PagerTopicPolicy", "AWS::SNS::TopicPolicy"],
      ["RetireAlias", "AWS::Lambda::Alias"],
      ["RetireFunction", "AWS::Lambda::Function"],
      ["RetireRole", "AWS::IAM::Role"],
      ["RetireVersion", "AWS::Lambda::Version"],
      ["SchedulerRole", "AWS::IAM::Role"],
      ["SweepSchedule", "AWS::Scheduler::Schedule"],
      ["SweepScheduleGroup", "AWS::Scheduler::ScheduleGroup"],
      ["UninstallAlias", "AWS::Lambda::Alias"],
    ],
  },
  "wardensec-hub": {
    checkedAgainstAws: false,
    rows: [
      ["AdvisoriesAlias", "AWS::Lambda::Alias"],
      ["AdvisoriesBucket", "AWS::S3::Bucket"],
      ["AdvisoriesBucketPolicy", "AWS::S3::BucketPolicy"],
      ["AdvisoriesFunction", "AWS::Lambda::Function"],
      ["AdvisoriesInvokeByConsole", "AWS::Lambda::Permission"],
      ["AdvisoriesInvokeBySchedule", "AWS::Lambda::Permission"],
      ["AdvisoriesLogGroup", "AWS::Logs::LogGroup"],
      ["AdvisoriesRole", "AWS::IAM::Role"],
      ["AdvisoriesScheduleRule", "AWS::Events::Rule"],
      ["AdvisoriesVersion", "AWS::Lambda::Version"],
      ["AuthorityAlarm", "AWS::CloudWatch::Alarm"],
      ["AuthorityAlarmFilter", "AWS::Logs::MetricFilter"],
      ["AuthorityBucket", "AWS::S3::Bucket"],
      ["AuthorityBucketPolicy", "AWS::S3::BucketPolicy"],
      ["AuthorityBucketWatcherRule", "AWS::Events::Rule"],
      ["ChecksAlias", "AWS::Lambda::Alias"],
      ["ChecksFunction", "AWS::Lambda::Function"],
      ["ChecksInvokeByConsole", "AWS::Lambda::Permission"],
      ["ChecksLogGroup", "AWS::Logs::LogGroup"],
      ["ChecksRole", "AWS::IAM::Role"],
      ["ChecksSecurityGroup", "AWS::EC2::SecurityGroup"],
      ["ChecksVersion", "AWS::Lambda::Version"],
      ["CodeSigningConfig", "AWS::Lambda::CodeSigningConfig"],
      ["CodeSigningProfile", "AWS::Signer::SigningProfile"],
      ["CodeSigningWatcherRule", "AWS::Events::Rule"],
      ["ConsoleRole", "AWS::IAM::Role"],
      ["CoverageLowAlarm", "AWS::CloudWatch::Alarm"],
      ["CoveragePctFilter", "AWS::Logs::MetricFilter"],
      ["CreatorHistoryGapFilter", "AWS::Logs::MetricFilter"],
      ["DeadmanAlarm", "AWS::CloudWatch::Alarm"],
      ["DenyDataPlane", "AWS::IAM::ManagedPolicy"],
      ["DenySecrets", "AWS::IAM::ManagedPolicy"],
      ["DnsLongQnameAlarm", "AWS::CloudWatch::Alarm"],
      ["DnsLongQnameFilter", "AWS::Logs::MetricFilter"],
      ["DnsNxdomainAlarm", "AWS::CloudWatch::Alarm"],
      ["DnsNxdomainFilter", "AWS::Logs::MetricFilter"],
      ["EcsBootRead", "AWS::IAM::ManagedPolicy"],
      ["EcsChangeWatcherRule", "AWS::Events::Rule"],
      ["EcsOverrideWatcherRule", "AWS::Events::Rule"],
      ["EcsRoleUseWatcherRule", "AWS::Events::Rule"],
      ["EcsScheduleWatcherRule", "AWS::Events::Rule"],
      ["EmbersSecret", "AWS::SecretsManager::Secret"],
      ["EmbersSecretPolicy", "AWS::SecretsManager::ResourcePolicy"],
      ["EndpointDeletionWatcherRule", "AWS::Events::Rule"],
      ["EndpointWatcherRule", "AWS::Events::Rule"],
      ["FirstNoticeBucket", "AWS::S3::Bucket"],
      ["FirstNoticeBucketPolicy", "AWS::S3::BucketPolicy"],
      ["FoundingAlias", "AWS::Lambda::Alias"],
      ["HealthDashboard", "AWS::CloudWatch::Dashboard"],
      ["HubRole", "AWS::IAM::Role"],
      ["HubSpoke", "AWS::IAM::Role"],
      ["HubTrailDecoys", "AWS::Events::Rule"],
      ["HubTrailForwarder", "AWS::Events::Rule"],
      ["HubTrailForwarderEcr", "AWS::Events::Rule"],
      ["HubTrailIntegrity", "AWS::Events::Rule"],
      ["HubTrailStackSetAdmin", "AWS::Events::Rule"],
      ["InstallWatcherRule", "AWS::Events::Rule"],
      ["LedgerProtectionRule", "AWS::Events::Rule"],
      ["InstallerNoticeRule", "AWS::Events::Rule"],
      ["LaneEcrInRule", "AWS::Events::Rule"],
      ["LaneInRule", "AWS::Events::Rule"],
      ["LanePriorityInRule", "AWS::Events::Rule"],
      ["LanePriorityQueue", "AWS::SQS::Queue"],
      ["LanePriorityQueuePolicy", "AWS::SQS::QueuePolicy"],
      ["LanePriorityStalledAlarm", "AWS::CloudWatch::Alarm"],
      ["LaneQueue", "AWS::SQS::Queue"],
      ["LaneQueuePolicy", "AWS::SQS::QueuePolicy"],
      ["LaneReconInRule", "AWS::Events::Rule"],
      ["LaneStalledAlarm", "AWS::CloudWatch::Alarm"],
      ["LaneUndeliveredAlarm", "AWS::CloudWatch::Alarm"],
      ["LaneWatcherRule", "AWS::Events::Rule"],
      ["LedgerLogGroup", "AWS::Logs::LogGroup"],
      ["LogDeadmanAlarm", "AWS::CloudWatch::Alarm"],
      ["LogRanFilter", "AWS::Logs::MetricFilter"],
      ["NotaryAlias", "AWS::Lambda::Alias"],
      ["NotaryDrainRule", "AWS::Events::Rule"],
      ["NotaryFunction", "AWS::Lambda::Function"],
      ["NotaryInvokeByConsole", "AWS::Lambda::Permission"],
      ["NotaryInvokeByOperator", "AWS::Lambda::Permission"],
      ["NotaryInvokeBySchedule", "AWS::Lambda::Permission"],
      ["NotaryLogGroup", "AWS::Logs::LogGroup"],
      ["NotaryRefusalsAlarm", "AWS::CloudWatch::Alarm"],
      ["NotaryRole", "AWS::IAM::Role"],
      ["NotaryVersion", "AWS::Lambda::Version"],
      ["NotaryWatcherRule", "AWS::Events::Rule"],
      ["NoticeNewAlarm", "AWS::CloudWatch::Alarm"],
      ["NoticeNewFilter", "AWS::Logs::MetricFilter"],
      ["NoticeTopic", "AWS::SNS::Topic"],
      ["NoticeTopicPolicy", "AWS::SNS::TopicPolicy"],
      ["ObsBlockMissingAlarm", "AWS::CloudWatch::Alarm"],
      ["ObservedFilter", "AWS::Logs::MetricFilter"],
      ["OwnerSubscription", "AWS::SNS::Subscription"],
      ["PeopleKeySecret", "AWS::SecretsManager::Secret"],
      ["PeopleKeySecretPolicy", "AWS::SecretsManager::ResourcePolicy"],
      ["PushStagedSecret", "AWS::SecretsManager::Secret"],
      ["PushStagedSecretPolicy", "AWS::SecretsManager::ResourcePolicy"],
      ["RanFilter", "AWS::Logs::MetricFilter"],
      ["ReadExtras", "AWS::IAM::ManagedPolicy"],
      ["ReadLedger", "AWS::IAM::ManagedPolicy"],
      ["ReleaseWatcherRule", "AWS::Events::Rule"],
      ["ReusedS3EndpointNoticeRule", "AWS::Events::Rule"],
      ["RunIncompleteFilter", "AWS::Logs::MetricFilter"],
      ["RunsIncompleteAlarm", "AWS::CloudWatch::Alarm"],
      ["ScannerSecret", "AWS::SecretsManager::Secret"],
      ["ScannerSecretPolicy", "AWS::SecretsManager::ResourcePolicy"],
      ["SecretPolicyWatcherRule", "AWS::Events::Rule"],
      ["SelfCriticalNewAlarm", "AWS::CloudWatch::Alarm"],
      ["SelfCriticalNewFilter", "AWS::Logs::MetricFilter"],
      ["SignedCodeBucket", "AWS::S3::Bucket"],
      ["SignedCodeBucketPolicy", "AWS::S3::BucketPolicy"],
      ["SpoolBucket", "AWS::S3::Bucket"],
      ["SpoolBucketPolicy", "AWS::S3::BucketPolicy"],
      ["StackCallWatcherRule", "AWS::Events::Rule"],
      ["StackSetAdminRoleWatcherRule", "AWS::Events::Rule"],
      ["StackSetWatcherRule", "AWS::Events::Rule"],
      ["StackWatcherRule", "AWS::Events::Rule"],
      ["StateBucket", "AWS::S3::Bucket"],
      ["StateBucketPolicy", "AWS::S3::BucketPolicy"],
      ["UndeliveredNewAlarm", "AWS::CloudWatch::Alarm"],
      ["UndeliveredNewFilter", "AWS::Logs::MetricFilter"],
      ["ValidateRole", "AWS::IAM::Role"],
      ["VerdictReadFailedAlarm", "AWS::CloudWatch::Alarm"],
    ],
  },
  "wardensec-hub-global": {
    checkedAgainstAws: false,
    rows: [
      ["DeployAttachmentsWatcherRule", "AWS::Events::Rule"],
      ["DeployFuseWatcherRule", "AWS::Events::Rule"],
      ["ForwarderWatcherRule", "AWS::Events::Rule"],
      ["GlobalInstallerNoticeRule", "AWS::Events::Rule"],
      ["GlobalPagerSubscription", "AWS::SNS::Subscription"],
      ["GlobalPagerTopic", "AWS::SNS::Topic"],
      ["GlobalPagerTopicPolicy", "AWS::SNS::TopicPolicy"],
      ["HubTrailGlobalAudit", "AWS::Events::Rule"],
      ["IamBoundaryWatcherRule", "AWS::Events::Rule"],
      ["IamPolicyWatcherRule", "AWS::Events::Rule"],
      ["IamRoleWatcherRule", "AWS::Events::Rule"],
      ["IamServiceRoleWatcherRule", "AWS::Events::Rule"],
    ],
  },
  "wardensec-release": {
    checkedAgainstAws: false,
    rows: [
      ["ChartRepository", "AWS::ECR::Repository"],
      ["ImageRepository", "AWS::ECR::Repository"],
      ["ReleaseBucket", "AWS::S3::Bucket"],
      ["ReleaseBucketPolicy", "AWS::S3::BucketPolicy"],
    ],
  },
};

export const BASE_PUBLIC_ZONE = {
  checkedAgainstAws: false,
  rows: [["PublicZone", "AWS::Route53::HostedZone"]],
} as const satisfies ExpectedTable;

// Embedded Watch on the admitted fixture's shared VPC. These rows are checked against the signed templates.
const EKS_PROVIDER_CHANGES: Readonly<
  Record<
    string,
    {
      readonly checkedAgainstAws: false;
      readonly removes: readonly string[];
      readonly adds: readonly (readonly [string, string])[];
    }
  >
> = {
  "wardensec-base": {
    checkedAgainstAws: false,
    removes: ["OwnVpc"],
    adds: [
      ["K8sBoundary", "AWS::IAM::ManagedPolicy"],
      ["NodeBoundary", "AWS::IAM::ManagedPolicy"],
      ["SecretsReaderBoundary", "AWS::IAM::ManagedPolicy"],
    ],
  },
  "wardensec-base-sign-in": {
    checkedAgainstAws: false,
    removes: [],
    adds: [
      ["ConsolePodBoundary", "AWS::IAM::ManagedPolicy"],
      ["ConsolePodIdentity", "AWS::EKS::PodIdentityAssociation"],
      ["ConsolePodRole", "AWS::IAM::Role"],
      ["ScannerPodBoundary", "AWS::IAM::ManagedPolicy"],
      ["ScannerPodIdentity", "AWS::EKS::PodIdentityAssociation"],
      ["ScannerPodRole", "AWS::IAM::Role"],
    ],
  },
  "wardensec-boundaries": {
    checkedAgainstAws: false,
    removes: ["DnsQueryLogGroup", "DnsQueryLoggingAssociation", "DnsQueryLoggingConfig", "EcsBoundary"],
    adds: [],
  },
  "wardensec-gate": {
    checkedAgainstAws: false,
    removes: [],
    adds: [
      ["HandsAccessEntry", "AWS::EKS::AccessEntry"],
      ["HandsAlias", "AWS::Lambda::Alias"],
      ["HandsFunction", "AWS::Lambda::Function"],
      ["HandsInvokedByHead", "AWS::Lambda::Permission"],
      ["HandsRole", "AWS::IAM::Role"],
      ["HandsVersion", "AWS::Lambda::Version"],
      ["InstallerAccessEntry", "AWS::EKS::AccessEntry"],
      ["RetireKubeAccessEntry", "AWS::EKS::AccessEntry"],
      ["RetireKubeAlias", "AWS::Lambda::Alias"],
      ["RetireKubeFunction", "AWS::Lambda::Function"],
      ["RetireKubeInvokedByRetire", "AWS::Lambda::Permission"],
      ["RetireKubeRole", "AWS::IAM::Role"],
      ["RetireKubeVersion", "AWS::Lambda::Version"],
    ],
  },
  "wardensec-cluster": {
    checkedAgainstAws: false,
    removes: [],
    adds: [
      ["NodeGroup", "AWS::EKS::Nodegroup"],
      ["NodeLaunchTemplate", "AWS::EC2::LaunchTemplate"],
      ["NodeRole", "AWS::IAM::Role"],
      ["PodIdentityAgent", "AWS::EKS::Addon"],
    ],
  },
  "wardensec-hub": {
    checkedAgainstAws: false,
    removes: [
      "ChecksSecurityGroup",
      "DnsLongQnameAlarm",
      "DnsLongQnameFilter",
      "DnsNxdomainAlarm",
      "DnsNxdomainFilter",
      "EcsBootRead",
      "EcsChangeWatcherRule",
      "EcsOverrideWatcherRule",
      "EcsRoleUseWatcherRule",
      "EcsScheduleWatcherRule",
      "ReusedS3EndpointNoticeRule",
    ],
    adds: [
      ["AdmissionChangedAlarm", "AWS::CloudWatch::Alarm"],
      ["AdmissionChangedFilter", "AWS::Logs::MetricFilter"],
      ["AuditHeartbeatFilter", "AWS::Logs::MetricFilter"],
      ["AuditSilentAlarm", "AWS::CloudWatch::Alarm"],
      ["NamespaceDeletedAlarm", "AWS::CloudWatch::Alarm"],
      ["NamespaceDeletedFilter", "AWS::Logs::MetricFilter"],
      ["NamespaceEnteredAlarm", "AWS::CloudWatch::Alarm"],
      ["NamespaceEnteredFilter", "AWS::Logs::MetricFilter"],
      ["PodIdentityWatcherRule", "AWS::Events::Rule"],
      ["SecretsReaderRole", "AWS::IAM::Role"],
    ],
  },
  "wardensec-base-deploy": {
    checkedAgainstAws: false,
    removes: ["EcsPreviewBoundary"],
    adds: [["DeployPolicyDefend2", "AWS::IAM::ManagedPolicy"]],
  },
  "wardensec-edge": {
    checkedAgainstAws: false,
    removes: ["AlbSecurityGroup", "ClusterSgIngress"],
    adds: [],
  },
};

export function providerRows(
  stack: string,
  parameters: Readonly<Record<string, string>>,
  hosting: "ecs" | "eks" = "ecs",
) {
  if (stack === "wardensec-ecs")
    return parameters.Workload === "on" ? [...NETWORK_CREATIONS, ...WORKLOAD_ADDITIONS] : NETWORK_CREATIONS;
  if (memberAuditRegion(stack) && parameters.RegionalAuditOnly === "yes")
    return ["TrailForwarder", "TrailForwarderEcr", "TrailIntegrity"].map((logicalId) => ({
      logicalId,
      type: "AWS::Events::Rule",
    }));
  const table = PROVIDER_CREATIONS[stack];
  const eks = hosting === "eks" ? EKS_PROVIDER_CHANGES[stack] : undefined;
  if (table === undefined && eks === undefined) throw new Error(`No provider inventory for ${stack}`);
  const base = table?.rows ?? [];
  const selected = eks === undefined ? base : [...base.filter(([id]) => !eks.removes.includes(id)), ...eks.adds];
  const rows =
    stack === "wardensec-base" && parameters.PublicZoneName
      ? [...selected, ...BASE_PUBLIC_ZONE.rows]
      : stack === "wardensec-base-sign-in" && parameters.OperatorRoles === "create"
        ? [...selected, ["AuditorRole", "AWS::IAM::Role"] as const]
        : selected;
  const result = rows.map(([logicalId, type]) => ({ logicalId, type }));
  if (stack === "wardensec-edge" && parameters.SignerIngressCidrs?.split(",").length === 3)
    result.push({ logicalId: "SignerSignOutThirdRangeRule", type: "AWS::ElasticLoadBalancingV2::ListenerRule" });
  if (stack === "wardensec-base" && parameters.OrgId)
    result.push(
      { logicalId: "MemberAdminBoundary", type: "AWS::IAM::ManagedPolicy" },
      { logicalId: "MemberStackSetAdministrator", type: "AWS::IAM::Role" },
    );
  if (stack === "wardensec-hub" && parameters.CreateUnusedAccessAnalyzer === "true")
    result.push({ logicalId: "UnusedAccessAnalyzer", type: "AWS::AccessAnalyzer::Analyzer" });
  if (
    stack === "wardensec-hub-global" &&
    (parameters.GlobalRegion ?? "us-east-1") === "us-east-1" &&
    parameters.EdgeZoneIds
  ) {
    result.push(
      { logicalId: "EdgeDomainWatcherRule", type: "AWS::Events::Rule" },
      { logicalId: "EdgeZoneWatcherRule", type: "AWS::Events::Rule" },
    );
  }
  return result;
}

type ProviderResourceChange = {
  readonly Action: string;
  readonly LogicalResourceId: string;
  readonly ResourceType: string;
  readonly Scope: readonly string[];
  readonly Details: readonly unknown[];
};
type ProviderChange = { readonly Type: string; readonly ResourceChange: ProviderResourceChange };

const capturedByStack: Readonly<Record<string, readonly (readonly ProviderChange[])[]>> = capturedPages;

export const capturedChanges = (name: string): readonly ProviderChange[] => capturedByStack[name]?.flat() ?? [];

export function capturedCreateRows(
  stack: string,
  rows: readonly { logicalId: string; type: string }[],
): readonly ProviderChange[] {
  const live = new Map(capturedChanges(stack).map((row) => [row.ResourceChange.LogicalResourceId, row]));
  return rows.map(
    ({ logicalId, type }) =>
      live.get(logicalId) ?? {
        Type: "Resource",
        ResourceChange: { Action: "Add", LogicalResourceId: logicalId, ResourceType: type, Scope: [], Details: [] },
      },
  );
}
