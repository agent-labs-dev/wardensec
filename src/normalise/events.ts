import { type EmberMatchSet, matchEvent, partitionOf } from "../embers/match.js";
import { baitPaths } from "../fieldpolicy/detectors.js";
import { markerRef } from "../install/deploy-window.js";
import { windowDeployRoleName } from "../install/deploy-window-fuse.js";
import { parseUnknown } from "../json/parse.js";
import {
  type DeployerVia,
  EVENT_FAMILIES,
  type EventFamily,
  EventRecord,
  type EventRequest,
  familyOf,
  type LoginFailure,
  type PrincipalType,
  type RequestValue,
  type SessionIssuerType,
  sha256Hex,
  type Tid,
  Token,
  tidFor,
  type UaClass,
  type UaFlags,
} from "../model/index.js";
import { loadPinnedPsl, type PublicSuffixList } from "../model/psl.js";
import { byteOrder } from "../release/files.js";
import {
  canonicalBoundedFuse,
  fuseClockArn,
  isDeployFuse,
  isDeployWindowPolicy,
  isDeployWindowTag,
  WINDOW_TAG_KEY,
} from "../rules/shared/deploy-window.js";
import { globToRegExp } from "./assets.js";
import { connOf } from "./conn.js";
import type { HandleTable, KeyedHasher } from "./handles.js";
import { identityCenterKey } from "./identity-center.js";
import { intentIdFacts } from "./intent-id.js";
import { type IpClassifier, inheritOrigins, isPrivateAddress, netPrefix, networkBehind, parseIp } from "./ipclass.js";
import { lineageFactsOf, principalNames, serviceOnlyRoleTrust } from "./lineage.js";
import { endpointFacts, secretNameFacts } from "./named-secrets.js";
import { nameFormOf } from "./nameform.js";
import { EKS_ISSUER } from "./oidc.js";
import { parsePolicyJson, policyDocumentKey } from "./policy-json.js";
import { trailAttachmentFields } from "./trail.js";

// CloudTrail record → EventRecord.

export interface EventContext {
  keyed: KeyedHasher;
  handles: HandleTable;
  ipClass: IpClassifier;
  // Accounts of the organisation (in_org := principal.account ∈ orgAccounts).
  orgAccounts: ReadonlySet<string>;
  orgDirectoryComplete?: boolean;
  // allowlists.deployer_principals ARN patterns (I7): sets principal.is_deployer, nothing else.
  deployerPrincipals?: readonly string[];
  // The install's own deploy roles (role ARNs, `*` for any account): deployers only when CloudFormation invoked them.
  installDeployers?: readonly string[];
  installDeploy?: string;
  installHosting?: "eks" | "ecs";
  // The run's watched embers (V-045, src/embers/match.ts): each event is matched locally and keeps only the hashes.
  embers?: EmberMatchSet;
  // The shipped prefix-to-ASN table: the source address's AS number. Absent when the run has none.
  asn?: { lookup(address: string): { asn: number } | null };
  // Full and log scans keep these few inputs in memory until the final policy projection, never in a record.
  observe?: (tid: Tid, observation: EventObservation) => void;
}

export interface EventObservation {
  readonly address: string;
  readonly endpoint: boolean;
  /** The endpoint is not the estate's own, so the address is one its owner picked. */
  readonly foreign: boolean;
  readonly invokerPresent: boolean;
  readonly actor: string | undefined;
  readonly issuer: string | undefined;
  readonly passed: string | undefined;
}

// Warden's run sessions carry `sourceIdentity = wardensec-run-<ULID>` (src/collectors/controls.ts).
const WD_RUN_IDENTITY = /^wardensec-run-[0-9A-HJKMNP-TV-Z]{26}$/;

export type EventResult =
  | { ok: true; record: EventRecord; dropped: string[] }
  | { ok: false; reason: "Parse" | "Schema"; detail: string };

type RequestType =
  | "principal"
  | "name_form"
  | "resource"
  | "str"
  | "hash"
  | "arn"
  | "bool"
  | "int"
  | "min_int"
  | "enum"
  | "token"
  | "timestamp"
  | "count"
  | "any_eq"
  | "sha256"
  | "policy_any"
  // Every element of a list keyed, as `<out>.<i>` for i below HASH_EACH_MAX, beside `<out>.count` (an alarm-path call
  // that names several targets is matched on each).
  | "hash_each"
  // The topic name of an SNS topic or subscription ARN (arn:…:sns:<region>:<account>:<topic>[:<id>]), keyed.
  | "sns_topic"
  // How many of the values are one of `values` (each read as text, so a JSON true is "true").
  | "count_in";

interface RequestField {
  // Path under requestParameters (or "additionalEventData."/"responseElements." prefixed); "[]" expands, the first
  // element feeds scalar types, "count"/"any_eq" aggregate.
  key: string;
  out?: string;
  t: RequestType;
  values?: readonly string[];
  eq?: string;
  // Read only on these event sources; absent = every source.
  sources?: readonly string[];
  // A "count" over a list that is present and empty is 0, not absent: an empty list switches everything it names off.
  empty?: true;
}

// CloudWatch's DeleteAlarms and DisableAlarmActions take at most 100 names: every one is keyed.
export const HASH_EACH_MAX = 100;
const SNS_ARN = /^arn:[a-z-]+:sns:[a-z0-9-]+:[0-9]{12}:([A-Za-z0-9_.-]{1,256})(?::[A-Za-z0-9-]+)?$/;

const r = (key: string, t: RequestType, extra: Partial<RequestField> = {}): RequestField => ({ key, t, ...extra });

// The request allowlist (EventRecord.request).
const SH = ["securityhub.amazonaws.com"];
const CFG = ["config.amazonaws.com"];
const CT = ["cloudtrail.amazonaws.com"];
const GD = ["guardduty.amazonaws.com"];
const EKS = ["eks.amazonaws.com"];
const SH_SEVERITIES = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const SH_SUPPRESS_FIELDS: readonly RequestField[] = (
  [
    ["Actions[].FindingFieldsUpdate.Workflow.Status", "Actions[].FindingFieldsUpdate.Severity.Label"],
    ["actions[].findingFieldsUpdate.workflow.status", "actions[].findingFieldsUpdate.severity.label"],
    [
      "UpdateAutomationRulesRequestItems[].Actions[].FindingFieldsUpdate.Workflow.Status",
      "UpdateAutomationRulesRequestItems[].Actions[].FindingFieldsUpdate.Severity.Label",
    ],
    [
      "updateAutomationRulesRequestItems[].actions[].findingFieldsUpdate.workflow.status",
      "updateAutomationRulesRequestItems[].actions[].findingFieldsUpdate.severity.label",
    ],
  ] as const
)
  .flatMap(([workflow, severity]) => [
    r(workflow, "any_eq", { out: "rule.suppress", eq: "SUPPRESSED", sources: SH }),
    r(severity, "count", { out: "rule.severity.count", sources: SH }),
  ])
  .concat([
    r("Workflow.Status", "enum", {
      out: "workflow.status",
      values: ["NEW", "NOTIFIED", "RESOLVED", "SUPPRESSED"],
      sources: SH,
    }),
    r("workflow.status", "enum", {
      out: "workflow.status",
      values: ["NEW", "NOTIFIED", "RESOLVED", "SUPPRESSED"],
      sources: SH,
    }),
    r("Severity.Label", "enum", { out: "severity.label", values: SH_SEVERITIES, sources: SH }),
    r("severity.label", "enum", { out: "severity.label", values: SH_SEVERITIES, sources: SH }),
  ]);

// A trail's destinations: naming one may carry the logs away from the owner; naming one empty removes it.
const TRAIL_DESTINATIONS = [
  "s3BucketName",
  "s3KeyPrefix",
  "snsTopicName",
  "cloudWatchLogsLogGroupArn",
  "cloudWatchLogsRoleArn",
  "kmsKeyId",
] as const;
const TRAIL_REMOVABLE = ["snsTopicName", "cloudWatchLogsLogGroupArn", "cloudWatchLogsRoleArn"] as const;
const GD_AUTO_ON = ["NEW", "ALL"];
const DIRECTION_REQUEST_FIELDS: readonly RequestField[] = [
  // CloudTrail: where a trail delivers, every basic selector's management scope, the advanced and the insight
  // selectors.
  ...TRAIL_DESTINATIONS.map((k) => r(k, "count", { out: `dest.${k}`, sources: CT })),
  ...TRAIL_REMOVABLE.map((k) => r(k, "any_eq", { out: `cleared.${k}`, eq: "", sources: CT })),
  r("eventSelectors[]", "count", { out: "eventSelectors.count", sources: CT, empty: true }),
  r("eventSelectors[].includeManagementEvents", "count_in", {
    out: "eventSelectors.mgmtOff.count",
    values: ["false"],
    sources: CT,
  }),
  r("eventSelectors[].excludeManagementEventSources[]", "count", { out: "eventSelectors.excluded.count", sources: CT }),
  r("advancedEventSelectors[]", "count", { out: "advancedEventSelectors.count", sources: CT }),
  r("insightSelectors[]", "count", { out: "insightSelectors.count", sources: CT, empty: true }),
  r("insightSelectors[].insightType", "any_eq", { out: "insight.callRate", eq: "ApiCallRateInsight", sources: CT }),
  r("insightSelectors[].insightType", "any_eq", { out: "insight.errorRate", eq: "ApiErrorRateInsight", sources: CT }),
  // GuardDuty: a detector's or its members' data sources and features, and the organisation's automatic enrolment.
  r("dataSources.s3Logs.enable", "bool", { out: "ds.s3Logs", sources: GD }),
  r("dataSources.kubernetes.auditLogs.enable", "bool", { out: "ds.eksAudit", sources: GD }),
  r("dataSources.malwareProtection.scanEc2InstanceWithFindings.ebsVolumes", "bool", { out: "ds.ebs", sources: GD }),
  r("features[].status", "count", { out: "features.status.count", sources: GD }),
  r("features[].status", "count_in", { out: "features.on.count", values: ["ENABLED"], sources: GD }),
  r("features[].additionalConfiguration[]", "count", { out: "features.extra.count", sources: GD }),
  r("features[].additionalConfiguration[].status", "count", { out: "features.extra.status.count", sources: GD }),
  r("features[].additionalConfiguration[].status", "count_in", {
    out: "features.extra.on.count",
    values: ["ENABLED"],
    sources: GD,
  }),
  r("autoEnable", "bool", { sources: GD }),
  r("autoEnableOrganizationMembers", "enum", { values: ["NEW", "ALL", "NONE"], sources: GD }),
  r("dataSources.s3Logs.autoEnable", "bool", { out: "ds.s3Logs.auto", sources: GD }),
  r("dataSources.kubernetes.auditLogs.autoEnable", "bool", { out: "ds.eksAudit.auto", sources: GD }),
  r("dataSources.malwareProtection.scanEc2InstanceWithFindings.ebsVolumes.autoEnable", "bool", {
    out: "ds.ebs.auto",
    sources: GD,
  }),
  r("features[].autoEnable", "count", { out: "features.auto.count", sources: GD }),
  r("features[].autoEnable", "count_in", { out: "features.auto.on.count", values: GD_AUTO_ON, sources: GD }),
  r("features[].additionalConfiguration[].autoEnable", "count", { out: "features.extra.auto.count", sources: GD }),
  r("features[].additionalConfiguration[].autoEnable", "count_in", {
    out: "features.extra.auto.on.count",
    values: GD_AUTO_ON,
    sources: GD,
  }),
  // Security Hub: a control switched on or off.
  r("controlStatus", "enum", { values: ["ENABLED", "DISABLED"], sources: SH }),
  // EKS: how many control-plane logging entries switch their types on, and how many off.
  r("logging.clusterLogging[].enabled", "count_in", { out: "logging.on.count", values: ["true"], sources: EKS }),
  r("logging.clusterLogging[].enabled", "count_in", { out: "logging.off.count", values: ["false"], sources: EKS }),
];

export const REQUEST_FIELDS: readonly RequestField[] = [
  r("userName", "principal"),
  r("roleName", "principal"),
  // The name's form: a closed token beside the handle, only when the name is not plain, so V-003 and V-009 can raise a
  // floor on an impersonating name without reading it.
  r("userName", "name_form", { out: "userName.form" }),
  r("roleName", "name_form", { out: "roleName.form" }),
  r("groupName", "resource"),
  r("groupName", "hash", { out: "groupName_h", sources: ["iam.amazonaws.com"] }),
  r("instanceProfileName", "resource"),
  r("policyArn", "arn"),
  r("policyArn", "hash", { out: "policyArn_h" }), // joins an iam.policy record's Arn_h across runs (V-003)
  r("policyName", "resource"),
  r("setAsDefault", "bool"),
  r("versionId", "token"),
  // IAM's key status, and Access Analyzer's finding status (UpdateFindings to ARCHIVED is alert-cut, V-024).
  r("status", "enum", { values: ["Active", "Inactive", "ACTIVE", "ARCHIVED"] }),
  r("accessKeyId", "hash"),
  r("serialNumber", "resource"),
  r("passwordResetRequired", "bool"),
  r("path", "str"),
  r("permissionsBoundary", "arn"),
  r("permissionsBoundary", "hash", { out: "permissionsBoundary_h", sources: ["iam.amazonaws.com"] }),
  r("maxSessionDuration", "int"),
  r("policyDocument", "sha256", { out: "policyDocument.sha256" }),
  r("policyDocument", "policy_any", { out: "policyDocument.principal_any" }),
  r("assumeRolePolicyDocument", "sha256", { out: "assumeRolePolicyDocument.sha256" }),
  r("assumeRolePolicyDocument", "policy_any", { out: "assumeRolePolicyDocument.principal_any" }),
  r("roleArn", "resource"),
  // CloudFormation's service role (CreateStack and kin): a keyed id, so a stack's writes can be joined to the call that
  // passed it (ipclass.ts inheritOrigins); whether it is a deployer role is set beside it by the normaliser.
  r("roleARN", "hash", { out: "roleARN_h" }),
  r("roleSessionName", "str"),
  r("externalId", "hash"),
  r("durationSeconds", "int"),
  r("sourceIdentity", "str"),
  r("url", "hash"),
  r("clientIDList[]", "count", { out: "clientIDList.count" }),
  r("openIDConnectProviderArn", "resource"),
  r("clientID", "hash"),
  // Cognito user pools (V-020a): the pool and app client as keyed ids, the delivery and alias switches as values; the
  // username, password and attributes never (CloudTrail hides them; the allowlist would not carry them anyway).
  r("userPoolId", "hash"),
  r("clientId", "hash"),
  r("messageAction", "token"),
  r("forceAliasCreation", "bool"),
  r("permanent", "bool"),
  r("desiredDeliveryMediums[]", "count", { out: "desiredDeliveryMediums.count" }),
  r("limit", "int"),
  r("attributesToGet[]", "count", { out: "attributesToGet.count" }),
  r("name", "resource"),
  r("trailName", "resource"),
  r("isMultiRegionTrail", "bool"),
  r("enableLogFileValidation", "bool"),
  r("includeGlobalServiceEvents", "bool"),
  r("isOrganizationTrail", "bool"),
  r("s3BucketName", "resource"),
  r("cloudWatchLogsLogGroupArn", "resource"),
  r("kmsKeyId", "resource"),
  r("eventSelectors[].readWriteType", "token", { out: "eventSelectors.readWriteType" }),
  r("eventSelectors[].includeManagementEvents", "bool", { out: "eventSelectors.includeManagementEvents" }),
  r("keyId", "resource"),
  r("pendingWindowInDays", "int"),
  r("keyUsage", "token"),
  r("keySpec", "token"),
  r("origin", "token"),
  r("multiRegion", "bool"),
  r("signingAlgorithm", "token"),
  r("encryptionAlgorithm", "token"),
  r("messageType", "token"),
  r("numberOfBytes", "int"),
  r("bucketName", "resource"),
  // S3 impact (V-027): the bucket again as keyed(name), the join to s3.bucket stable ids, the trail's S3BucketName_h
  // and policy.assets.sensitive_buckets; the bucket name itself never travels.
  r("bucketName", "hash", { out: "bucketName_h" }),
  r("LifecycleConfiguration.Rule[]", "count", { out: "lifecycle.rules" }),
  r("LifecycleConfiguration.Rule[].Expiration.Days", "min_int", { out: "lifecycle.expirationDays" }),
  r("LifecycleConfiguration.Rule[].Expiration", "count", { out: "lifecycle.expirations" }),
  r("LifecycleConfiguration.Rule[].NoncurrentVersionExpiration", "count", { out: "lifecycle.noncurrentExpirations" }),
  r("VersioningConfiguration.Status", "enum", { out: "versioning.status", values: ["Enabled", "Suspended"] }),
  r("ReplicationConfiguration.Rule[]", "count", { out: "replication.rules" }),
  // Only the applied encryption mode and header presence are needed. Never retain key material.
  r("additionalEventData.SSEApplied", "enum", {
    out: "SSEApplied",
    sources: ["s3.amazonaws.com"],
    values: ["SSE_C", "SSE_S3", "SSE_KMS", "DSSE_KMS"],
  }),
  r("x-amz-server-side-encryption-customer-algorithm", "count", { out: "sseCustomer.count" }),
  r("Delete.Object[]", "count", { out: "delete.objects" }),
  // The CDN's control plane (V-037): the distribution as a keyed id; its configuration, origins and function code never
  // travel.
  r("id", "hash", { out: "distributionId_h", sources: ["cloudfront.amazonaws.com"] }),
  r("snapshotId", "resource"),
  r("sourceSnapshotId", "resource"),
  r("imageId", "resource"),
  r("attribute", "token"),
  r("attributeType", "token"),
  r("operationType", "enum", { values: ["add", "remove"] }),
  r("createVolumePermission.add.items[]", "count", { out: "createVolumePermission.add.count" }),
  r("createVolumePermission.add.items[].group", "any_eq", { out: "createVolumePermission.add.public", eq: "all" }),
  r("createVolumePermission.add.items[].userId", "token", { out: "createVolumePermission.add.userId" }),
  r("launchPermission.add.items[]", "count", { out: "launchPermission.add.count" }),
  r("launchPermission.add.items[].group", "any_eq", { out: "launchPermission.add.public", eq: "all" }),
  r("launchPermission.add.items[].userId", "token", { out: "launchPermission.add.userId" }),
  r("userIds[]", "count", { out: "userIds.count", sources: ["ec2.amazonaws.com"] }),
  r("userIds[]", "token", { out: "userIds.account", sources: ["ec2.amazonaws.com"] }),
  r("groupNames[]", "count", { out: "groupNames.count", sources: ["ec2.amazonaws.com"] }),
  r("groupNames[]", "any_eq", { out: "groupNames.public", eq: "all", sources: ["ec2.amazonaws.com"] }),
  r("sourceRegion", "token"),
  r("destinationRegion", "token"),
  r("encrypted", "bool"),
  r("instanceType", "token"),
  // Compute and mail hijack (V-026): whether a call turned an account's mail sending on or asked for production access.
  // Which identity, address or model is never read.
  r("enabled", "bool"),
  r("productionAccessEnabled", "bool"),
  r("dBInstanceIdentifier", "resource"),
  r("dBClusterIdentifier", "resource"),
  r("dBClusterSnapshotIdentifier", "resource"),
  r("sourceDBClusterSnapshotIdentifier", "resource"),
  r("targetDBClusterSnapshotIdentifier", "resource"),
  r("dBSnapshotIdentifier", "resource"),
  r("sourceDBSnapshotIdentifier", "resource"),
  r("targetDBSnapshotIdentifier", "resource"),
  r("attributeName", "token"),
  r("valuesToAdd[]", "count", { out: "valuesToAdd.count" }),
  r("valuesToAdd[]", "any_eq", { out: "valuesToAdd.public", eq: "all" }),
  r("valuesToAdd[]", "token", { out: "valuesToAdd.account" }),
  r("publiclyAccessible", "bool"),
  r("deletionProtection", "bool"),
  r("copyTags", "bool"),
  r("exportTaskIdentifier", "resource"),
  r("sourceArn", "resource"),
  r("iamRoleArn", "resource"),
  r("clusterName", "resource"),
  r("principalArn", "resource"),
  r("principalArn", "hash", { out: "accessEntry.principal_h", sources: ["eks.amazonaws.com"] }),
  r("clusterName", "hash", { out: "accessEntry.cluster_h", sources: ["eks.amazonaws.com"] }),
  r("type", "token"),
  r("kubernetesGroups[]", "count", { out: "kubernetesGroups.count" }),
  r("kubernetesGroups[]", "any_eq", { out: "kubernetesGroups.systemMasters", eq: "system:masters" }),
  r("accessScope.type", "enum", { values: ["cluster", "namespace"] }),
  r("namespace", "str"),
  r("serviceAccount", "str"),
  r("logging.clusterLogging[]", "count", { out: "logging.count" }),
  r("resourcesVpcConfig.endpointPublicAccess", "bool"),
  r("resourcesVpcConfig.endpointPrivateAccess", "bool"),
  r("resourcesVpcConfig.publicAccessCidrs[]", "count", { out: "resourcesVpcConfig.publicAccessCidrs.count" }),
  r("resourcesVpcConfig.publicAccessCidrs[]", "any_eq", {
    out: "resourcesVpcConfig.publicAccessCidrs.open",
    eq: "0.0.0.0/0",
  }),
  r("detectorId", "resource"),
  r("detectorId", "hash", { out: "detectorId_h", sources: ["guardduty.amazonaws.com"] }),
  r("findingIds[]", "hash_each", { out: "findingIds_h", sources: ["guardduty.amazonaws.com"] }),
  r("enable", "bool"),
  r("findingPublishingFrequency", "token"),
  r("features[]", "count", { out: "features.count" }),
  // GuardDuty's filter action (NOOP, ARCHIVE) and Inspector's (NONE, SUPPRESS): a suppressing filter is V-024's
  // SUPPRESSION_RULE_ADDED.
  r("action", "enum", { values: ["NOOP", "ARCHIVE", "NONE", "SUPPRESS"] }),
  r("rank", "int"),
  r("activate", "bool"),
  r("format", "token"),
  r("location", "hash"),
  r("threatIntelSetId", "resource"),
  r("ipSetId", "resource"),
  r("filterName", "resource"),
  r("destinationId", "resource"),
  r("findingIds[]", "count", { out: "findingIds.count" }),
  r("secretId", "resource"),
  // Whether a parameter read asked for the decrypted value (V-018: a path walked with decryption is a harvest).
  r("withDecryption", "bool"),
  // Whether a KMS grant handed out the right to sign (V-006): the operations themselves are a closed list, only Sign matters.
  r("operations[]", "any_eq", { out: "operations.sign", eq: "Sign", sources: ["kms.amazonaws.com"] }),
  r("granteePrincipal", "resource", { sources: ["kms.amazonaws.com"] }),
  r("versionStage", "token"),
  r("repositoryName", "resource"),
  r("registryId", "token"),
  r("modelId", "resource"),
  // Host execution (V-032): which instance, how many, and whether the call rewrote user data. The user data itself
  // never travels (CloudTrail redacts it; the allowlist would not carry it anyway), only that it was there.
  r("instanceId", "resource"),
  r("instanceIds[]", "count", { out: "instanceIds.count" }),
  r("groupId", "resource"),
  r("target", "resource"),
  r("userData", "count", { out: "userData.count" }),
  // CloudHSM control plane (V-038): which cluster, backup and HSM, where a backup was copied, and whether a cluster was
  // built from a backup.
  r("ClusterId", "resource"),
  r("BackupId", "resource"),
  r("SourceBackupId", "resource"),
  r("HsmId", "resource"),
  r("DestinationRegion", "token"),
  // Which way a tamper or alert-cut call moved what records or alerts (normalise/direction.ts). Only switches, states,
  // counts and whether a field was named travel; no name, bucket, topic, role or key does.
  ...DIRECTION_REQUEST_FIELDS,
  // V-024.
  ...SH_SUPPRESS_FIELDS,
  // Config's recorder rewritten to record less (V-024): what it records, never its name or role.
  r("configurationRecorder.recordingGroup.allSupported", "bool", { out: "recorder.allSupported", sources: CFG }),
  r("configurationRecorder.recordingGroup.exclusionByResourceTypes.resourceTypes[]", "count", {
    out: "recorder.excluded.count",
    sources: CFG,
  }),
  r("configurationRecorder.recordingGroup.recordingStrategy.useOnly", "enum", {
    out: "recorder.useOnly",
    values: ["ALL_SUPPORTED_RESOURCE_TYPES", "INCLUSION_BY_RESOURCE_TYPES", "EXCLUSION_BY_RESOURCE_TYPES"],
    sources: CFG,
  }),
  // Warden's own alarm path (V-024 SELF_ALARM_PATH_CUT): each call's target, keyed by its bare name, on its own
  // service only. The name never travels.
  r("alarmNames[]", "hash_each", { out: "alarmNames_h", sources: ["monitoring.amazonaws.com"] }),
  r("alarmName", "hash", { out: "alarmName_h", sources: ["monitoring.amazonaws.com"] }),
  r("topicArn", "sns_topic", { out: "topicArn.topic_h", sources: ["sns.amazonaws.com"] }),
  r("subscriptionArn", "sns_topic", { out: "subscriptionArn.topic_h", sources: ["sns.amazonaws.com"] }),
  r("name", "hash", { out: "rule_h", sources: ["events.amazonaws.com"] }),
  r("rule", "hash", { out: "rule_h", sources: ["events.amazonaws.com"] }),
  r("logGroupName", "hash", { out: "logGroupName_h", sources: ["logs.amazonaws.com"] }),
  r("additionalEventData.MFAUsed", "enum", { out: "MFAUsed", values: ["Yes", "No"] }),
  r("responseElements.ConsoleLogin", "enum", { out: "ConsoleLogin", values: ["Success", "Failure"] }),
  // ECS task definitions are immutable revisions. Keep the two keyed response identifiers, never the definition body.
  r("responseElements.taskDefinition.taskDefinitionArn", "hash", {
    out: "ecs.definition_h",
    sources: ["ecs.amazonaws.com"],
  }),
  r("responseElements.taskDefinition.taskRoleArn", "hash", { out: "ecs.taskRole_h", sources: ["ecs.amazonaws.com"] }),
  // The unique id AWS gave a role or user it made: a containment pins it, so a later one of the same name is not taken.
  r("responseElements.role.roleId", "token", { out: "role.roleId", sources: ["iam.amazonaws.com"] }),
  r("responseElements.role.roleId", "hash", { out: "role.roleId_h", sources: ["iam.amazonaws.com"] }),
  r("responseElements.user.userId", "token", { out: "user.userId", sources: ["iam.amazonaws.com"] }),
];

const AWS_OWNED_ARN = /^arn:[a-z-]+:[a-z0-9-]+:[a-z0-9-]*:aws:/;
const PRINCIPAL_TYPES: ReadonlySet<string> = new Set([
  "IAMUser",
  "AssumedRole",
  "Root",
  "AWSService",
  "FederatedUser",
  "WebIdentityUser",
]);
const ISSUER_TYPES: ReadonlySet<string> = new Set(["Role", "User", "Root"]);

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

function at(obj: unknown, path: string): unknown {
  let cur = obj;
  for (const seg of path.split(".")) {
    if (!isObject(cur)) return undefined;
    cur = cur[seg];
  }
  return cur;
}

// Values at "a.b[].c": the array under a.b expanded; without "[]" a single value.
function collect(obj: unknown, key: string): unknown[] {
  const i = key.indexOf("[]");
  if (i === -1) {
    const v = at(obj, key);
    return v === undefined ? [] : [v];
  }
  // CloudTrail renders S3's XML bodies with a one-element list as the element itself (`Rule: {…}`): one item.
  const found = at(obj, key.slice(0, i));
  const head = isObject(found) ? [found] : found;
  if (!Array.isArray(head)) return [];
  const rest = key.slice(i + 2).replace(/^\./, "");
  return head.flatMap((item) => (rest === "" ? [item] : collect(item, rest)));
}

// ---- user agent ----

export function classifyUserAgent(ua: string | undefined): { ua_class: UaClass; ua_flags: UaFlags } {
  const s = ua ?? "";
  const ua_class: UaClass = /terraform|APN\/1\.0 HashiCorp/i.test(s)
    ? "terraform"
    : /argo-?cd|fluxcd|flux\/|source-controller|kustomize-controller|helm-controller/i.test(s)
      ? "gitops"
      : /^aws-cli\//i.test(s)
        ? "aws_cli"
        : /aws-sdk-(js|nodejs)|@aws-sdk/i.test(s)
          ? "aws_sdk_js"
          : /boto3|botocore|aws-sdk-python/i.test(s)
            ? "aws_sdk_python"
            : /aws-sdk-rust/i.test(s)
              ? "aws_sdk_rust"
              : /aws-sdk-go/i.test(s)
                ? "aws_sdk_go"
                : /console\.amazonaws\.com|signin\.amazonaws\.com|^AWS Internal|^Mozilla\/|S3Console/i.test(s)
                  ? "console"
                  : /python-requests|python-urllib|aiohttp/i.test(s)
                    ? "python_requests"
                    : "other";
  const features = /\bm\/([A-Za-z0-9,+-]+)/.exec(s)?.[1]?.split(",") ?? [];
  const boto3_m_e = /^Boto3\//.test(s) && features.includes("E");
  const os = new Set<string>();
  for (const m of s.matchAll(/(?:\bos\/|\bmd\/os#)(windows|linux|macos|darwin|other)/gi)) {
    os.add((m[1] as string).toLowerCase() === "darwin" ? "macos" : (m[1] as string).toLowerCase());
  }
  for (const m of s.matchAll(/\b(Windows|Linux|Darwin|macOS)\/\d/g)) {
    const o = (m[1] as string).toLowerCase();
    os.add(o === "darwin" ? "macos" : o);
  }
  return { ua_class, ua_flags: { boto3_m_e, os_mismatch: os.size > 1 } };
}

// ---- request allowlist ----

// Without a context (the plain read, which asks only for the plain types) nothing is keyed or handled.
function requestValue(field: RequestField, raw: unknown[], ctx: EventContext | undefined): RequestValue | undefined {
  const first = raw[0];
  const s = str(first);
  switch (field.t) {
    case "count":
      return raw.length;
    case "any_eq":
      return raw.some((v) => v === field.eq);
    case "principal":
      return s === undefined ? undefined : ctx?.handles.principal(s);
    case "name_form": {
      if (s === undefined) return undefined;
      const form = nameFormOf(s, { psl: pinnedPsl() });
      return form === "plain" ? undefined : form;
    }
    case "resource":
      return s === undefined ? undefined : ctx?.handles.resource(s);
    case "str":
      return s === undefined ? undefined : ctx?.handles.string(s);
    case "hash":
      return s === undefined ? undefined : ctx?.keyed(s);
    case "sns_topic": {
      const topic = s === undefined ? undefined : SNS_ARN.exec(s)?.[1];
      return topic === undefined ? undefined : ctx?.keyed(topic);
    }
    case "hash_each":
      // Written element by element in normaliseRequest; here only the count.
      return raw.length;
    case "count_in":
      return raw.filter((v) => field.values?.includes(String(v)) === true).length;
    case "arn":
      if (s === undefined) return undefined;
      return AWS_OWNED_ARN.test(s) && Token.safeParse(s).success ? s : ctx?.handles.resource(s);
    case "bool":
      return typeof first === "boolean" ? first : first === "true" ? true : first === "false" ? false : undefined;
    case "min_int": {
      let min: number | undefined;
      for (const v of raw) {
        const n = typeof v === "string" && /^\d+$/.test(v) ? Number(v) : v;
        if (typeof n === "number" && Number.isSafeInteger(n) && n >= 0 && (min === undefined || n < min)) min = n;
      }
      return min;
    }
    case "int":
      return typeof first === "number" && Number.isInteger(first)
        ? first
        : s !== undefined && /^\d+$/.test(s)
          ? Number(s)
          : undefined;
    case "enum":
      return s !== undefined && field.values?.includes(s) ? s : undefined;
    case "token":
      return s !== undefined && Token.safeParse(s).success ? s : undefined;
    case "timestamp": {
      const t = s === undefined ? Number.NaN : Date.parse(s);
      return Number.isNaN(t) ? undefined : new Date(t).toISOString();
    }
    case "sha256":
      return first === undefined ? undefined : sha256Hex(typeof first === "string" ? first : JSON.stringify(first));
    case "policy_any": {
      let doc: unknown = first;
      if (typeof first === "string") {
        try {
          doc = parsePolicyJson(first);
        } catch {
          return undefined;
        }
      }
      if (!isObject(doc)) return undefined;
      const statements = Array.isArray(doc.Statement) ? doc.Statement : [doc.Statement];
      return statements.some((st) => {
        if (!isObject(st) || st.Effect !== "Allow") return false;
        const p = st.Principal;
        if (p === "*") return true;
        if (!isObject(p)) return false;
        const aws = Array.isArray(p.AWS) ? p.AWS : [p.AWS];
        return aws.includes("*");
      });
    }
  }
}

// The pinned public-suffix list `url_like` reads, loaded once per process on first use.
let PSL: PublicSuffixList | undefined;
function pinnedPsl(): PublicSuffixList {
  PSL ??= loadPinnedPsl();
  return PSL;
}

// The request key every tamper or alert-cut call normalised with the direction fields carries. A call stored before
// they were read lacks it: what it does not name it may still have changed, so its direction stays unresolved.
export const DIRECTION_FIELDS = "dir_fields";

export function normaliseRequest(record: Record<string, unknown>, ctx: EventContext, dropped: string[]): EventRequest {
  return readRequest(record, ctx, dropped, REQUEST_FIELDS);
}

// The fields that need no keyed hash or handle: switches, states, counts, closed tokens.
const PLAIN_TYPES: ReadonlySet<RequestType> = new Set([
  "bool",
  "int",
  "min_int",
  "enum",
  "token",
  "count",
  "any_eq",
  "count_in",
]);
const PLAIN_FIELDS = REQUEST_FIELDS.filter((f) => PLAIN_TYPES.has(f.t));

/**
 * The plain part of a call's request, read the same way the normaliser reads it, for a reader that holds no keyed
 * hasher (the lane's critical rule): enough to say which way a tamper or alert-cut call went, never a name.
 */
export function plainRequest(record: Record<string, unknown>): EventRequest {
  return readRequest(record, undefined, [], PLAIN_FIELDS);
}

// Positions keep an omitted account from being paired with another rule's destination bucket.
// Keep the original scalar keys at position zero for existing readers.
function replicationDestinations(out: EventRequest, rules: unknown[], ctx?: EventContext) {
  rules.forEach((rule, i) => {
    const suffix = i === 0 ? "" : `.${i}`;
    const account = str(at(rule, "Destination.Account"));
    const bucket = str(at(rule, "Destination.Bucket"));
    if (account && /^\d{12}$/.test(account)) out[`replication.destinationAccount${suffix}`] = account;
    if (bucket && ctx) out[`replication.destinationBucket_h${suffix}`] = ctx.keyed(bucket);
  });
}

const SHARE_ACCOUNTS = new Set([
  "createVolumePermission.add.userId",
  "launchPermission.add.userId",
  "userIds.account",
  "valuesToAdd.account",
]);

function readRequest(
  record: Record<string, unknown>,
  ctx: EventContext | undefined,
  dropped: string[],
  fields: readonly RequestField[],
): EventRequest {
  const params = record.requestParameters;
  const out: EventRequest = {};
  const eventSource = typeof record.eventSource === "string" ? record.eventSource : "";
  const eventName = typeof record.eventName === "string" ? record.eventName : "";
  const family = familyOf(eventSource, eventName);
  if (family === "tamper" || family === "alert_cut") out[DIRECTION_FIELDS] = true;
  for (const field of fields) {
    if (field.sources !== undefined && !field.sources.includes(eventSource)) continue;
    const source =
      field.key.startsWith("additionalEventData.") || field.key.startsWith("responseElements.") ? record : params;
    const raw = collect(source, field.key);
    if (raw.length === 0) {
      if (field.empty === true && Array.isArray(at(source, field.key.replace(/\[\]$/, "")))) {
        out[field.out ?? field.key.replace(/\[\]/g, "")] = 0;
      }
      continue;
    }
    if (ctx === undefined && !PLAIN_TYPES.has(field.t)) continue;
    const value = requestValue(field, raw, ctx);
    const key = field.out ?? field.key.replace(/\[\]/g, "");
    if (key === "replication.rules") replicationDestinations(out, raw, ctx);
    if (SHARE_ACCOUNTS.has(key)) {
      raw.forEach((id, i) => {
        if (typeof id === "string" && /^\d{12}$/.test(id)) out[i === 0 ? key : `${key}.${i}`] = id;
      });
      continue;
    }
    if (field.t === "hash_each" && ctx !== undefined) {
      out[`${key}.count`] = raw.length;
      raw.slice(0, HASH_EACH_MAX).forEach((v, i) => {
        const one = str(v);
        if (one === undefined) dropped.push(`request.${key}.${i}`);
        else out[`${key}.${i}`] = ctx.keyed(one);
      });
      continue;
    }
    // A plain name has no form to record: nothing was dropped.
    if (value === undefined && field.t === "name_form") continue;
    if (value === undefined) dropped.push(`request.${key}`);
    else out[key] = value;
  }
  return out;
}

// ---- records ----

// CloudTrail's two wordings for a failed sign-in (CloudTrail User Guide, ConsoleLogin examples); anything else,
// including a message from a future console, is "other" rather than a guess.
export function loginFailureOf(message: string | undefined): LoginFailure {
  const m = (message ?? "").toLowerCase();
  if (m.includes("no username found")) return "no_such_user";
  if (m.includes("failed authentication")) return "bad_credentials";
  return "other";
}

export const CLOUDFORMATION_PRINCIPAL = "cloudformation.amazonaws.com";
const ASSUMED_ROLE_ARN = /^arn:([a-z-]+):sts::([0-9]{12}):assumed-role\/([^/]+)\/.+$/;

// An assumed-role session ARN in the role form its deployer_principals pattern is written in (baseline:
// `arn:…:role/‹gitops-…›`); anything else is itself.
function roleForm(arn: string): string {
  const m = ASSUMED_ROLE_ARN.exec(arn);
  return m === null ? arn : `arn:${m[1]}:iam::${m[2]}:role/${m[3]}`;
}

// I7 as one conjunction, computed here and nowhere else: principal.arn ∈ deployer_principals ∧ type == AssumedRole ∧
// (invoked_by == cloudformation.amazonaws.com ∨ session issuer ∈ deployer_principals).
export function isDeployer(
  arn: string | undefined,
  issuer: string | undefined,
  invokedBy: string | undefined,
  type: PrincipalType,
  patterns: readonly string[],
  install: readonly string[] = [],
): boolean {
  if (arn === undefined || type !== "AssumedRole") return false;
  // The install's own deploy roles count only as CloudFormation's sessions: the issuer branch would admit any session.
  if (invokedBy === CLOUDFORMATION_PRINCIPAL && install.some((p) => globToRegExp(p).test(roleForm(arn)))) return true;
  if (patterns.length === 0) return false;
  const res = patterns.map(globToRegExp);
  const matches = (a: string | undefined): boolean =>
    a !== undefined && res.some((re) => re.test(a) || re.test(roleForm(a)));
  // STS omits the role path. Authorize the full issuer and bind it to this session's partition, account and role.
  if (issuer !== undefined && matches(issuer)) {
    const role = /^arn:([a-z-]+):iam::([0-9]{12}):role\/(?:[^/]+\/)*([^/]+)$/.exec(issuer);
    if (
      role !== null &&
      ASSUMED_ROLE_ARN.test(arn) &&
      roleForm(arn) === `arn:${role[1]}:iam::${role[2]}:role/${role[3]}`
    )
      return true;
  }
  return invokedBy === CLOUDFORMATION_PRINCIPAL && matches(arn);
}

export type DeployRoleGeneration = "1" | "2";

export function installDeployRoleArn(partition: string, hub: string, generation: DeployRoleGeneration): string {
  const role = windowDeployRoleName(generation === "2" ? { roleGeneration: "2" } : {});
  return `arn:${partition}:iam::${hub}:role/${role}`;
}

// Only the installed deploy role in the hub. In an organization, also the hub's StackSet administration role and
// each in-org account's execution roles. The org SCP and the hub's StackSet pager bound those role names.
export function installDeployersOf(
  partition: string,
  hub: string,
  orgAccounts: readonly string[],
  generation: DeployRoleGeneration | null,
): string[] {
  const own = generation === null ? [] : [installDeployRoleArn(partition, hub, generation)];
  if (orgAccounts.length === 0) return own;
  return [
    ...own,
    `arn:${partition}:iam::${hub}:role/AWSCloudFormationStackSetAdministrationRole`,
    ...orgAccounts.flatMap((a) => [
      `arn:${partition}:iam::${a}:role/AWSCloudFormationStackSetExecutionRole`,
      `arn:${partition}:iam::${a}:role/stacksets-exec-*`,
    ]),
  ];
}

export function installContextOf(
  partition: string,
  hub: string,
  orgAccounts: readonly string[],
  generation: DeployRoleGeneration | null,
  hosting: "eks" | "ecs" = "eks",
): Pick<EventContext, "installDeployers" | "installDeploy" | "installHosting"> {
  return {
    installHosting: hosting,
    installDeployers: installDeployersOf(partition, hub, orgAccounts, generation),
    ...(generation === null ? {} : { installDeploy: installDeployRoleArn(partition, hub, generation) }),
  };
}

// The org guard lets only the hub's installed deploy role write the alarm path as CloudFormation.
export function isInstallDeploy(
  arn: string | undefined,
  invokedBy: string | undefined,
  type: PrincipalType,
  deploy: string | undefined,
): boolean {
  return (
    arn !== undefined &&
    deploy !== undefined &&
    type === "AssumedRole" &&
    invokedBy === CLOUDFORMATION_PRINCIPAL &&
    roleForm(arn) === deploy
  );
}

// deployer_via for one record: a session of a deployer role itself (its own role, in role form, matches
// deployer_principals; a chained session or an IAM user is not one) is `iac` when CloudFormation invoked it and
// `direct` otherwise.
export function deployerVia(
  arn: string | undefined,
  invokedBy: string | undefined,
  type: PrincipalType,
  patterns: readonly string[],
): DeployerVia | undefined {
  if (patterns.length === 0 || arn === undefined || type !== "AssumedRole") return undefined;
  const res = patterns.map(globToRegExp);
  if (!res.some((re) => re.test(arn) || re.test(roleForm(arn)))) return undefined;
  return invokedBy === CLOUDFORMATION_PRINCIPAL ? "iac" : "direct";
}

function matchesDeployer(arn: string, patterns: readonly string[]): boolean {
  return patterns.map(globToRegExp).some((re) => re.test(arn) || re.test(roleForm(arn)));
}

// A service-linked role lives under /aws-service-role/, a path no customer can create.
const SERVICE_LINKED_ROLE = /^arn:[a-z-]+:iam::[0-9]{12}:role\/aws-service-role\//;
const SSO_ROLE = /:role\/aws-reserved\/sso\.amazonaws\.com\//;

export function isServiceLinked(arn: string | undefined, issuerArn: string | undefined): boolean {
  return [arn, issuerArn].some((a) => a !== undefined && SERVICE_LINKED_ROLE.test(a));
}

// The principal CreateRole/CreateUser made, by the ARN AWS wrote in its response.
function createdPrincipalOf(raw: Record<string, unknown>): { type: string; arn: string } | undefined {
  if (str(raw.eventSource) !== "iam.amazonaws.com") return undefined;
  const name = str(raw.eventName);
  const arn =
    name === "CreateRole"
      ? str(at(raw, "responseElements.role.arn"))
      : name === "CreateUser"
        ? str(at(raw, "responseElements.user.arn"))
        : undefined;
  if (arn === undefined) return undefined;
  return { type: name === "CreateRole" ? "AWS::IAM::Role" : "AWS::IAM::User", arn };
}

// The trail a CloudTrail call names, as the ARN its record's stable id is keyed by: a bare name is the trail of that
// name in the call's own account and region (the record itself lists no resources).
function trailArnOf(raw: Record<string, unknown>, account: string, region: string): string | undefined {
  if (str(raw.eventSource) !== "cloudtrail.amazonaws.com" || !isObject(raw.requestParameters)) return undefined;
  const name = str(raw.requestParameters.name) ?? str(raw.requestParameters.trailName);
  if (name === undefined || name === "") return undefined;
  return name.startsWith("arn:") ? name : `arn:${partitionOf(region)}:cloudtrail:${region}:${account}:trail/${name}`;
}

// A plain word, as CloudTrail writes its eventType; anything else is left out, and the lane check owes the record.
const EVENT_TYPE = /^[A-Za-z]{1,64}$/;

const ROLE_ID = /^AROA[A-Z0-9]{16,28}$/;
const ROLE_ARN = /^arn:aws:iam::([0-9]{12}):role\/(?:[A-Za-z0-9_+=,.@-]+\/)*([A-Za-z0-9_+=,.@-]+)$/;
const ROLE_SESSION = /^arn:aws:sts::([0-9]{12}):assumed-role\/([A-Za-z0-9_+=,.@-]+)\/([A-Za-z0-9_+=,.@-]+)$/;
const SERVICE_ACCOUNT = /^system:serviceaccount:[a-z0-9][a-z0-9.-]{0,62}:[a-z0-9][a-z0-9.-]{0,252}$/;
const EKS_PROVIDER = /^arn:aws:iam::([0-9]{12}):oidc-provider\/(.+)$/;
const SYNC_READ_NAMES = new Set([
  "GetSecretValue",
  "BatchGetSecretValue",
  "GetParameter",
  "GetParameters",
  "GetParametersByPath",
]);

function roleId(roleArn: string | undefined, arn: string | undefined, id: string | undefined, account: string) {
  const role = ROLE_ARN.exec(roleArn ?? "");
  const session = ROLE_SESSION.exec(arn ?? "");
  if (role === null || session === null || role[1] !== account || role[1] !== session[1] || role[2] !== session[2])
    return undefined;
  const unique = id?.split(":")[0];
  return unique !== undefined && ROLE_ID.test(unique) && id === `${unique}:${session[3]}` ? unique : undefined;
}

function mintExpiry(raw: string | undefined): number {
  if (raw === undefined) return Number.NaN;
  // CloudTrail's documented STS response also writes an English UTC date without a zone.
  if (/^[A-Z][a-z]{2} \d{1,2}, \d{4}, \d{1,2}:\d{2}:\d{2} [AP]M$/.test(raw)) return Date.parse(`${raw} UTC`);
  return /^\d{4}-\d{2}-\d{2}T.*(?:Z|[+-]\d{2}:\d{2})$/.test(raw) ? Date.parse(raw) : Number.NaN;
}

// AWS-written session evidence accompanies the reduced request. No token, role id, service account or provider
// name leaves the normaliser in the clear. Imported historical records simply lack this evidence.
function secretSyncEvidence(
  raw: Record<string, unknown>,
  identity: Record<string, unknown>,
  issuer: Record<string, unknown>,
  account: string,
  ctx: EventContext,
): EventRequest {
  const source = str(raw.eventSource);
  const name = str(raw.eventName) ?? "";
  if ((source === "secretsmanager.amazonaws.com" || source === "ssm.amazonaws.com") && SYNC_READ_NAMES.has(name)) {
    const arn = str(issuer.arn);
    const id = roleId(arn, str(identity.arn), str(identity.principalId), str(identity.accountId) ?? "");
    if (
      identity.type !== "AssumedRole" ||
      issuer.type !== "Role" ||
      id === undefined ||
      id !== issuer.principalId ||
      arn === undefined ||
      issuer.accountId !== identity.accountId
    )
      return {};
    const provider = str(at(identity, "sessionContext.webIdFederationData.federatedProvider"));
    const host = EKS_PROVIDER.exec(provider ?? "")?.[2] ?? provider ?? "";
    const agent = str(raw.userAgent);
    const credential = str(identity.accessKeyId);
    const params = raw.requestParameters;
    const currentVersion =
      source === "secretsmanager.amazonaws.com" &&
      name === "GetSecretValue" &&
      isObject(params) &&
      typeof params.secretId === "string" &&
      params.versionId === undefined &&
      (params.versionStage === undefined || params.versionStage === "AWSCURRENT");
    return {
      ...(agent === undefined ? {} : { role_ua_h: ctx.keyed(agent) }),
      ...(currentVersion ? { sync_current_version: true } : {}),
      ...(credential === undefined
        ? {}
        : {
            role_session_handle: ctx.handles.principal(
              `Session ${ctx.keyed(`sync-session:${credential}`).slice(0, 16)}`,
            ),
          }),
      role_instance_h: ctx.keyed(id),
      role_issuer_handle: ctx.handles.principal(arn),
      ...(EKS_ISSUER.test(host) ? { eks_session_hint: true } : {}),
    };
  }
  if (
    source !== "sts.amazonaws.com" ||
    name !== "AssumeRoleWithWebIdentity" ||
    raw.errorCode !== undefined ||
    identity.type !== "WebIdentityUser"
  )
    return {};
  const provider = str(at(raw, "responseElements.provider"));
  const oidc = EKS_PROVIDER.exec(provider ?? "");
  const subject = str(at(raw, "responseElements.subjectFromWebIdentityToken"));
  const target = str(at(raw, "requestParameters.roleArn"));
  const session = str(at(raw, "responseElements.assumedRoleUser.arn"));
  const id = roleId(target, session, str(at(raw, "responseElements.assumedRoleUser.assumedRoleId")), account);
  const issuedKey = str(at(raw, "responseElements.credentials.accessKeyId"));
  const expires = mintExpiry(str(at(raw, "responseElements.credentials.expiration")));
  const issued = Date.parse(str(raw.eventTime) ?? "");
  const region = str(raw.awsRegion);
  const host = str(at(raw, "tlsDetails.clientProvidedHostHeader"));
  const endpointType = at(raw, "additionalEventData.RequestDetails.endpointType");
  const serving = at(raw, "additionalEventData.RequestDetails.awsServingRegion");
  const endpoint =
    endpointType === "global" &&
    region === "us-east-1" &&
    (host === undefined || host === "sts.amazonaws.com" || /^sts-global\.[a-z0-9-]+\.amazonaws\.com$/.test(host))
      ? "global"
      : region !== undefined &&
          ((endpointType === "regional" &&
            serving === region &&
            (host === undefined || host === `sts.${region}.amazonaws.com`)) ||
            (endpointType === undefined && host === `sts.${region}.amazonaws.com`))
        ? "regional"
        : undefined;
  if (
    oidc?.[1] !== account ||
    !EKS_ISSUER.test(oidc[2] ?? "") ||
    provider !== identity.identityProvider ||
    subject === undefined ||
    !SERVICE_ACCOUNT.test(subject) ||
    at(raw, "responseElements.audience") !== "sts.amazonaws.com" ||
    target === undefined ||
    session === undefined ||
    id === undefined ||
    !/^ASIA[A-Z0-9]{16,124}$/.test(issuedKey ?? "") ||
    !(expires > issued && expires - issued <= 12 * 3_600_000)
  )
    return {};
  return {
    ...(endpoint === undefined ? {} : { workload_endpoint: endpoint }),
    workload_h: ctx.keyed(JSON.stringify([provider, subject])),
    workload_role_h: ctx.keyed(target),
    workload_role_instance_h: ctx.keyed(id),
    workload_session_h: ctx.keyed(session),
    workload_expires: new Date(expires).toISOString(),
  };
}

// Bind approved window work before replacing request identifiers with handles and policy documents with digests.
const ACCESS_GROUPS = new Map([
  ["Wardensec-Defend-K8s", "wardensec-defend"],
  ["Wardensec-Gate-Kube", "wardensec-gate"],
  ["Wardensec-Gate-Retire-Kube", "wardensec-retire"],
  ["Wardensec-Installer", "wardensec-installers"],
]);

function installAccessEntry(raw: Record<string, unknown>, account: string, ctx: EventContext): EventRequest {
  if (
    raw.eventSource !== "eks.amazonaws.com" ||
    raw.eventName !== "CreateAccessEntry" ||
    !isObject(raw.requestParameters)
  )
    return {};
  const req = raw.requestParameters;
  const prefix = `arn:${partitionOf(str(raw.awsRegion) ?? "")}:iam::${account}:role/`;
  const arn = str(req.principalArn);
  if (!arn?.startsWith(prefix)) return {};
  const name = arn.slice(prefix.length);
  const group = ACCESS_GROUPS.get(name);
  const defend = name === "Wardensec-Defend-K8s";
  const username = defend
    ? "wardensec-defend:{{SessionName}}"
    : name === "Wardensec-Installer"
      ? "wardensec-installer"
      : group;
  if (
    !group ||
    typeof req.clusterName !== "string" ||
    (req.username !== undefined && req.username !== username) ||
    !Array.isArray(req.kubernetesGroups) ||
    req.kubernetesGroups.length !== 1 ||
    req.kubernetesGroups[0] !== group ||
    (req.type !== undefined && req.type !== "STANDARD") ||
    Object.keys(req).some(
      (k) =>
        !["clusterName", "principalArn", "kubernetesGroups", "type", "username", "clientRequestToken", "tags"].includes(
          k,
        ),
    )
  )
    return {};
  const entry = at(raw, "responseElements.accessEntry");
  if (
    entry !== undefined &&
    (!isObject(entry) ||
      entry.principalArn !== arn ||
      entry.clusterName !== req.clusterName ||
      !Array.isArray(entry.kubernetesGroups) ||
      entry.kubernetesGroups.length !== 1 ||
      entry.kubernetesGroups[0] !== group ||
      entry.policyArn !== undefined ||
      entry.accessPolicies !== undefined ||
      (entry.username !== undefined && entry.username !== username) ||
      (entry.type !== undefined && entry.type !== "STANDARD"))
  )
    return {};
  const stack = (name: string) => ctx.keyed(`${raw.awsRegion} ${name}`);
  return {
    "accessEntry.exactPair": true,
    "accessEntry.role": ctx.handles.resource(name),
    "accessEntry.stack_h": stack(defend ? "wardensec-cluster" : "wardensec-gate"),
    ...(defend ? { "accessEntry.additionalStack_h": stack(`wardensec-defend-cluster-${req.clusterName}`) } : {}),
  };
}

function deployWindowFacts(
  raw: Record<string, unknown>,
  ctx: EventContext,
  account: string,
  type: PrincipalType,
  identity: Record<string, unknown>,
  issuer: Record<string, unknown>,
): EventRequest {
  if (raw.eventSource !== "iam.amazonaws.com" || !isObject(raw.requestParameters)) return {};
  const deployRole = ctx.installDeploy;
  const deploy = /^arn:(aws(?:-[a-z]+)*):iam::([0-9]{12}):role\/(Wardensec-Deploy(?:V2)?)$/.exec(deployRole ?? "");
  const partition = deploy?.[1];
  const session = str(identity.arn);
  // STS omits the role path (including an administrator's sign-in path). Keep the full issuer
  // for the opener check, even when the session names the same role in a different path.
  const role = /^arn:([a-z-]+):iam::([0-9]{12}):role\/(?:[^/]+\/)*([^/]+)$/.exec(str(issuer.arn) ?? "");
  if (
    partition === undefined ||
    deploy?.[2] !== account ||
    deployRole === undefined ||
    ctx.installHosting === undefined ||
    type !== "AssumedRole" ||
    identity.accountId !== account ||
    (issuer.accountId !== undefined && issuer.accountId !== account) ||
    issuer.type !== "Role" ||
    session === undefined ||
    !ASSUMED_ROLE_ARN.test(session) ||
    role?.[1] !== partition ||
    role[2] !== account ||
    roleForm(session) !== `arn:${partition}:iam::${account}:role/${role[3]}`
  )
    return {};
  const req = raw.requestParameters;
  const fuse = isDeployFuse(req.policyArn, partition, account, ctx.installHosting);
  if (fuse && issuer.arn === fuseClockArn(partition, account)) {
    // IAM permits pruning only a non-default version. It does not carry the creation document.
    if (
      raw.eventName === "DeletePolicyVersion" &&
      typeof req.versionId === "string" &&
      /^v[1-9][0-9]*$/.test(req.versionId)
    )
      return { "deployWindow.fusePrune": true };
    if (
      raw.eventName === "CreatePolicyVersion" &&
      req.setAsDefault === true &&
      canonicalBoundedFuse(req.policyDocument, Date.parse(str(raw.eventTime) ?? ""))
    )
      return { "deployWindow.fuseRotation": true };
  }
  if (
    raw.eventName === "PassRole" &&
    req.roleArn === deployRole &&
    req.passedToService === CLOUDFORMATION_PRINCIPAL &&
    (req.roleName === undefined || req.roleName === deploy[3])
  )
    return { "deployWindow.passedRole_h": ctx.keyed(deployRole) };
  if (req.roleName !== deploy[3]) return {};
  if (raw.eventName === "AttachRolePolicy" || raw.eventName === "DetachRolePolicy") {
    // The serial deploy role keeps its deny fuse attached between windows. It is never a grant.
    if (fuse && deploy[3] === "Wardensec-DeployV2")
      return { "deployWindow.approved": raw.eventName === "AttachRolePolicy", "deployWindow.retainedFuse": true };
    return { "deployWindow.approved": isDeployWindowPolicy(req.policyArn, partition, account, ctx.installHosting) };
  }
  // A renewal can add a stack marker after opening. Recovery removes the resulting inventory in
  // one call. Keep keyed tag identities for that comparison, never the names or stack tokens.
  const tagSet = (keys: string[]): EventRequest => {
    if (keys.length > 50 || new Set(keys).size !== keys.length) return { "deployWindow.approved": false };
    const facts: EventRequest = {
      "deployWindow.approved": true,
      "deployWindow.tagSet_h": ctx.keyed(JSON.stringify(keys.sort())),
      "deployWindow.keys": keys.length,
    };
    keys.forEach((key, i) => {
      facts[`deployWindow.key_h.${i}`] = ctx.keyed(key);
    });
    return facts;
  };
  if (raw.eventName === "TagRole" && Array.isArray(req.tags)) {
    if (
      !req.tags.length ||
      !req.tags.every((tag: unknown) => isDeployWindowTag(tag, partition, account, ctx.installHosting))
    )
      return { "deployWindow.approved": false };
    const facts = tagSet(req.tags.map((tag) => tag.key ?? tag.Key));
    let stacks = 0;
    for (const tag of req.tags) {
      const key = tag.key ?? tag.Key;
      if (key.startsWith("wardensec:window:stack:")) {
        const ref = markerRef(key, tag.value ?? tag.Value);
        if (ref?.token && (!ref.exact || ref.exact.stackId.split(":")[4] === account)) {
          facts[`deployWindow.stack_h.${stacks++}`] = ctx.keyed(`${ref.region} ${ref.stack}`);
        }
      }
      if (!/^wardensec:window:(gate|retire|admin):[a-f0-9]{16}$/.test(key)) continue;
      if (facts["deployWindow.lease_h"] !== undefined) return { "deployWindow.approved": false };
      facts["deployWindow.lease_h"] = ctx.keyed(key);
      const expiry = tag.value ?? tag.Value;
      const stamp =
        /^([0-9]{1,12})(?::[0-9]{1,16}:(attach|detach|tag|untag|empty|settling):(?:intent|confirmed))?$/.exec(expiry);
      if (stamp) {
        facts["deployWindow.expires"] = Number(stamp[1]) * 1000;
        // Only a tag write can carry a renewed deadline (sessionWritePort).
        // A journalled tag can renew the lease, but only a bare timestamp can hand it off.
        if (stamp[2] === "tag") facts["deployWindow.journalTag"] = true;
        else if (stamp[2]) facts["deployWindow.journalPhase"] = true;
      }
    }
    return facts;
  }
  if (raw.eventName === "UntagRole" && Array.isArray(req.tagKeys)) {
    if (
      !req.tagKeys.length ||
      !req.tagKeys.every((key: unknown) => typeof key === "string" && WINDOW_TAG_KEY.test(key))
    )
      return { "deployWindow.approved": false };
    return tagSet([...req.tagKeys]);
  }
  return {};
}

// A parsed CloudTrail record (the CloudTrailEvent JSON of LookupEvents, a cwlogs row, a Lake row).
export function normaliseCloudTrailRecord(raw: unknown, ctx: EventContext): EventResult {
  if (!isObject(raw)) return { ok: false, reason: "Parse", detail: "record is not an object" };
  const eventId = str(raw.eventID) ?? str(raw.eventId);
  if (eventId === undefined) return { ok: false, reason: "Parse", detail: "missing eventID" };
  let tid: Tid;
  try {
    tid = tidFor(eventId);
  } catch {
    return { ok: false, reason: "Parse", detail: "eventID is not a UUID" };
  }
  const dropped: string[] = [];
  const identity = isObject(raw.userIdentity) ? raw.userIdentity : {};
  const session = isObject(identity.sessionContext) ? identity.sessionContext : {};
  const issuer = isObject(session.sessionIssuer) ? session.sessionIssuer : {};
  const attributes = isObject(session.attributes) ? session.attributes : {};
  const additional = isObject(raw.additionalEventData) ? raw.additionalEventData : {};
  const account = str(raw.recipientAccountId) ?? "";
  const invokedBy = str(identity.invokedBy);
  const rawType = str(identity.type) ?? "Unknown";
  const type: PrincipalType = PRINCIPAL_TYPES.has(rawType) ? (rawType as PrincipalType) : "Unknown";
  const principalArn =
    str(identity.arn) ??
    identityCenterKey(identity.onBehalfOf) ??
    (rawType === "IdentityCenterUser" ? `unresolved:${account}:${eventId}` : undefined) ??
    (type === "AWSService" ? (invokedBy ?? "AWSService") : (str(identity.principalId) ?? "unknown"));
  const callerAccount = str(identity.accountId);
  const principalAccount = callerAccount ?? account;
  const accountKnown = callerAccount !== undefined && /^\d{12}$/.test(callerAccount);
  const inOrg =
    ctx.orgDirectoryComplete === undefined
      ? ctx.orgAccounts.has(principalAccount)
      : accountKnown && (ctx.orgAccounts.has(principalAccount) || principalAccount === account);
  const membershipUnknown =
    !inOrg && ctx.orgDirectoryComplete !== undefined && (!ctx.orgDirectoryComplete || !accountKnown);
  const issuerArn = str(issuer.arn);
  const issuerType = str(issuer.type);
  const sourceIdentity = str(session.sourceIdentity);
  const accessKeyId = str(identity.accessKeyId);
  const sourceIp = str(raw.sourceIPAddress) ?? "";
  const eventType = typeof raw.eventType === "string" && EVENT_TYPE.test(raw.eventType) ? raw.eventType : undefined;
  const endpointId = str(raw.vpcEndpointId);
  const endpointOwner = str(raw.vpcEndpointAccountId);
  const prefix = netPrefix(sourceIp);
  const net =
    prefix !== null && endpointId && !ctx.ipClass.watchesOwner(endpointOwner)
      ? networkBehind(endpointId, prefix)
      : prefix;
  const parsedIp = parseIp(sourceIp.trim());
  const addr =
    parsedIp === null ? undefined : parsedIp.v === 6 ? "v6" : isPrivateAddress(sourceIp) ? "private" : undefined;
  const ua = classifyUserAgent(str(raw.userAgent));
  const readOnly = raw.readOnly === true || raw.readOnly === "true";
  const errorCodeRaw = str(raw.errorCode);
  const errorCode =
    errorCodeRaw === undefined ? undefined : errorCodeRaw.replace(/[^A-Za-z0-9._]/g, "").slice(0, 64) || "Unknown";
  const invokedByOk = invokedBy !== undefined && /^[A-Za-z0-9 ._-]{1,64}$/.test(invokedBy) ? invokedBy : undefined;
  if (invokedBy !== undefined && invokedByOk === undefined) dropped.push("invoked_by");

  const responseKey =
    str(at(raw, "responseElements.credentials.accessKeyId")) ?? str(at(raw, "responseElements.accessKey.accessKeyId"));

  const resourcesRaw = Array.isArray(raw.resources) ? raw.resources : [];
  const resources = resourcesRaw.flatMap((res) => {
    if (!isObject(res)) return [];
    const rtype = str(res.type) ?? str(res.ResourceType) ?? "Unknown";
    const arn = str(res.ARN) ?? str(res.arn) ?? str(res.ResourceName);
    if (arn === undefined || !Token.safeParse(rtype).success) {
      dropped.push("resources");
      return [];
    }
    return [{ type: rtype, arn_h: ctx.keyed(arn), handle: ctx.handles.resource(arn) }];
  });
  const created = createdPrincipalOf(raw);
  if (created !== undefined && !resources.some((r) => r.type === created.type)) {
    resources.push({ type: created.type, arn_h: ctx.keyed(created.arn), handle: ctx.handles.resource(created.arn) });
  }

  if (
    raw.eventSource === "eks.amazonaws.com" &&
    raw.eventName === "UpdateAccessEntry" &&
    !resources.some((r) => r.type === "AWS::EKS::AccessEntry")
  ) {
    const arn = str(at(raw, "responseElements.accessEntry.accessEntryArn"));
    const scope = arn === undefined ? null : /^arn:aws(?:-[a-z]+)*:eks:([^:]+):([0-9]{12}):access-entry\/.+$/.exec(arn);
    if (arn !== undefined && scope !== null && scope[1] === raw.awsRegion && scope[2] === account)
      resources.push({ type: "AWS::EKS::AccessEntry", arn_h: ctx.keyed(arn), handle: ctx.handles.resource(arn) });
  }

  const request = {
    ...normaliseRequest(raw, ctx, dropped),
    ...intentIdFacts(raw),
    ...secretNameFacts(raw, ctx.keyed),
    ...endpointFacts(raw, ctx.ipClass),
    ...secretSyncEvidence(raw, identity, issuer, account, ctx),
    ...deployWindowFacts(raw, ctx, account, type, identity, issuer),
    ...installAccessEntry(raw, account, ctx),
  };
  if (raw.eventSource === "iam.amazonaws.com" && raw.eventName === "CreateRole") {
    if (serviceOnlyRoleTrust(at(raw, "requestParameters.assumeRolePolicyDocument")))
      request["role.serviceOnlyAtCreation"] = true;
    // A change check has no current IAM record. Preserve the exact target including its path, and require any
    // response ARN to agree with the request before pairing it with the requested boundary.
    const name = str(at(raw, "requestParameters.roleName"));
    const path = at(raw, "requestParameters.path");
    if (request.permissionsBoundary_h !== undefined && name && (path === undefined || typeof path === "string")) {
      const arn = `arn:${partitionOf(str(raw.awsRegion) ?? "")}:iam::${account}:role${path ?? "/"}${name}`;
      if (created === undefined || created.arn === arn) request["role.arn_h"] = ctx.keyed(arn);
    }
  }
  if (
    raw.eventSource === "iam.amazonaws.com" &&
    (raw.eventName === "CreatePolicyVersion" || raw.eventName === "SetDefaultPolicyVersion") &&
    /^arn:aws:iam::[0-9]{12}:policy\/Wardensec-(?:Boundary(?:-|$)|Deploy-)/.test(
      str(at(raw, "requestParameters.policyArn")) ?? "",
    )
  ) {
    request["policyVersion.installTarget"] = true;
    const version = at(raw, "responseElements.policyVersion");
    if (
      raw.eventName === "CreatePolicyVersion" &&
      at(raw, "requestParameters.setAsDefault") === true &&
      isObject(version) &&
      version.isDefaultVersion === true &&
      typeof version.versionId === "string" &&
      /^v[1-9][0-9]*$/.test(version.versionId)
    ) {
      const hash = policyDocumentKey(at(raw, "requestParameters.policyDocument"), ctx.keyed);
      if (hash) {
        request["policyVersion.document_h"] = hash;
        request["policyVersion.id"] = version.versionId;
      }
    }
  }
  const issuerId = str(issuer.principalId);
  if (
    type === "AssumedRole" &&
    issuer.type === "Role" &&
    str(identity.accountId) !== undefined &&
    (issuer.accountId === undefined || issuer.accountId === principalAccount) &&
    issuerId !== undefined &&
    str(identity.principalId)?.split(":", 1)[0] === issuerId &&
    /^AROA[A-Z0-9]{8,32}$/.test(issuerId)
  )
    request["roleUse.issuerId_h"] = ctx.keyed(issuerId);
  if (!readOnly && raw.readOnly !== false && raw.readOnly !== "false") request.readOnlyUnknown = true;
  const trail = trailArnOf(raw, account, str(raw.awsRegion) ?? "");
  if (trail !== undefined) {
    request.trail_h = ctx.keyed(trail);
    if (raw.eventName === "UpdateTrail" && trail.startsWith(`arn:aws:cloudtrail:${raw.awsRegion}:${account}:trail/`))
      Object.assign(request, trailAttachmentFields(raw.requestParameters, ctx.keyed));
  }
  // A missing challenge result is not evidence that MFA was skipped. Keep the session's boolean separate.
  if (raw.eventName === "ConsoleLogin" && request.MFAUsed === undefined) request.MFAUsed = "Unknown";
  // A failed console sign-in carries its reason in errorMessage and nowhere else; the message is free text, so only an
  // enum of it travels (V-017a reads it: a username the account does not hold is a knock from someone who knows the
  // account number, a wrong password is a different thing).
  const loginError = str(raw.errorMessage);
  if (str(raw.eventName) === "ConsoleLogin" && (request.ConsoleLogin === "Failure" || loginError !== undefined)) {
    request.LoginFailure = loginFailureOf(loginError);
  }
  // Whether a stack call handed CloudFormation a deployer role (V-003 DEPLOYER_ROLE_PASSED): decided here against the
  // policy's patterns, so the role's ARN never travels; only the boolean and the keyed id do.
  const passedRole = isObject(raw.requestParameters) ? str(raw.requestParameters.roleARN) : undefined;
  if (str(raw.eventSource) === CLOUDFORMATION_PRINCIPAL && passedRole !== undefined) {
    request["roleARN.deployer"] = matchesDeployer(passedRole, ctx.deployerPrincipals ?? []);
  }
  const via = deployerVia(str(identity.arn), invokedBy, type, ctx.deployerPrincipals ?? []);
  // Instruction bait: which fields carried it, decided here while the raw text is in memory.
  const bait = baitPaths(raw);
  // Embers: matched here, while the identifiers are in memory; only hashes leave.
  const ember = ctx.embers === undefined ? [] : matchEvent(ctx.embers, raw).slice(0, 64);
  // Lineage facts: what the call created or handed on, and the names its own identity is keyed by.
  const names = principalNames(identity, principalAccount, ctx.keyed);
  const lineage = lineageFactsOf(raw, account, ctx.orgAccounts, ctx.keyed);
  // The address's AS, only for an address: a service principal's source is a name.
  const asn = net === null ? undefined : ctx.asn?.lookup(sourceIp)?.asn;
  const record = {
    tid,
    time: (() => {
      const t = Date.parse(str(raw.eventTime) ?? "");
      return Number.isNaN(t) ? "" : new Date(t).toISOString();
    })(),
    account,
    region: str(raw.awsRegion) ?? "",
    event_source: str(raw.eventSource) ?? "",
    event_name: str(raw.eventName) ?? "",
    read_only: readOnly,
    ...(errorCode === undefined ? {} : { error_code: errorCode }),
    ...(invokedByOk === undefined ? {} : { invoked_by: invokedByOk }),
    ...(raw.vpcEndpointId === undefined || raw.vpcEndpointId === null ? {} : { vpc_endpoint: true as const }),
    principal: {
      arn_h: ctx.keyed(principalArn),
      handle: ctx.handles.principal(principalArn),
      type,
      account: principalAccount,
      in_org: inOrg,
      ...(membershipUnknown ? { org_membership_unknown: true } : {}),
      ...(accessKeyId === undefined ? {} : { access_key_h: ctx.keyed(accessKeyId) }),
      ...(issuerArn === undefined ? {} : { session_issuer_h: ctx.keyed(issuerArn) }),
      ...(issuerType !== undefined && ISSUER_TYPES.has(issuerType)
        ? { session_issuer_type: issuerType as SessionIssuerType }
        : {}),
      ...(sourceIdentity === undefined ? {} : { source_identity_h: ctx.keyed(sourceIdentity) }),
      ...names,
      mfa:
        attributes.mfaAuthenticated === "true" || attributes.mfaAuthenticated === true || additional.MFAUsed === "Yes",
      is_deployer: isDeployer(
        str(identity.arn),
        issuerArn,
        invokedBy,
        type,
        ctx.deployerPrincipals ?? [],
        ctx.installDeployers ?? [],
      ),
      ec2_role_delivery: session.ec2RoleDelivery !== undefined,
      ...(isServiceLinked(str(identity.arn), issuerArn) ? { slr: true as const } : {}),
      ...(issuerArn !== undefined && SSO_ROLE.test(issuerArn) ? { sso: true as const } : {}),
      ...(sourceIdentity !== undefined && WD_RUN_IDENTITY.test(sourceIdentity) ? { wd_run: true as const } : {}),
      ...(isInstallDeploy(str(identity.arn), invokedBy, type, ctx.installDeploy) ? { wd_own: true as const } : {}),
    },
    src: {
      ip_class: ctx.ipClass.classify(sourceIp, invokedBy, endpointId, endpointOwner, ctx.observe === undefined),
      ip_h: ctx.keyed(sourceIp),
      ...(net === null ? {} : { net_h: ctx.keyed(net) }),
      ...(addr === undefined ? {} : { addr }),
      ...(asn === undefined ? {} : { asn }),
    },
    ua_class: ua.ua_class,
    ua_flags: ua.ua_flags,
    request,
    ...(responseKey === undefined ? {} : { response_ref: { access_key_h: ctx.keyed(responseKey) } }),
    resources,
    ...(via === undefined ? {} : { deployer_via: via }),
    ...(bait.length === 0 ? {} : { bait }),
    ...(ember.length === 0 ? {} : { ember: ember.map((t) => ({ kind: t.kind, h: t.h, field: t.field, via: t.via })) }),
    ...(lineage === undefined ? {} : { lineage }),
    conn: connOf(raw),
    ...(eventType === undefined ? {} : { event_type: eventType }),
  };
  const parsed = EventRecord.safeParse(record);
  if (!parsed.success) {
    const first = parsed.error.issues[0];
    return { ok: false, reason: "Schema", detail: `${first?.path.join(".") ?? ""}: ${first?.message ?? "invalid"}` };
  }
  if (ctx.observe !== undefined) {
    const bounded = (value: string | undefined) => (value !== undefined && value.length <= 1024 ? value : undefined);
    ctx.observe(tid, {
      address: bounded(sourceIp) ?? "",
      endpoint: raw.vpcEndpointId !== undefined && raw.vpcEndpointId !== null,
      foreign: ctx.ipClass.foreignEndpoint(endpointId, endpointOwner),
      invokerPresent: Object.hasOwn(identity, "invokedBy"),
      actor: bounded(str(identity.arn)),
      issuer: issuerType === "Role" ? bounded(issuerArn) : undefined,
      passed: bounded(passedRole),
    });
  }
  return { ok: true, record: parsed.data, dropped };
}

// A LookupEvents Event: the CloudTrailEvent field carries the full record as a JSON string.
export function normaliseLookupEvent(event: unknown, ctx: EventContext): EventResult {
  if (!isObject(event)) return { ok: false, reason: "Parse", detail: "event is not an object" };
  const body = event.CloudTrailEvent;
  if (typeof body !== "string") return { ok: false, reason: "Parse", detail: "missing CloudTrailEvent" };
  let parsed: unknown;
  try {
    parsed = parseUnknown(body);
  } catch {
    return { ok: false, reason: "Parse", detail: "CloudTrailEvent is not JSON" };
  }
  return normaliseCloudTrailRecord(parsed, ctx);
}

// The family a normalised event belongs to, by `event_source|event_name`: a GuardDuty CreateFilter is tamper, an
// Inspector one alert_cut, and a name LookupEvents returned for one family's query but filed by another service is not
// that family's.
export function eventFamilyOf(e: Pick<EventRecord, "event_source" | "event_name">): EventFamily | undefined {
  return familyOf(e.event_source, e.event_name);
}

// ---- cross-event passes ----

const DEPLOY_PASS_EVENTS: ReadonlySet<string> = new Set(EVENT_FAMILIES.deploy);
export const DEPLOYER_TAINT_MS = 60 * 60_000;
export const SLR_ATTRIBUTION_MS = 5 * 60_000;

// A DEPLOYER_ROLE_PASSED call: a stack-starting call that succeeded, handed CloudFormation a deployer role, and was
// made by a principal that is not itself `iac` (AWS checked iam:PassRole, so the caller may pass it).
export function passesDeployerRole(e: EventRecord): boolean {
  return (
    e.event_source === CLOUDFORMATION_PRINCIPAL &&
    DEPLOY_PASS_EVENTS.has(e.event_name) &&
    e.error_code === undefined &&
    e.request["roleARN.deployer"] === true &&
    e.deployer_via !== "iac"
  );
}

// `iac` events within DEPLOYER_TAINT_MS after a pass in the same account become `iac_tainted`: the pipeline's identity
// now carries a stack someone else started.
export function taintDeployers(events: readonly EventRecord[]): EventRecord[] {
  const passes = new Map<string, number[]>();
  for (const e of events) {
    if (!passesDeployerRole(e)) continue;
    const list = passes.get(e.account) ?? [];
    list.push(Date.parse(e.time));
    passes.set(e.account, list);
  }
  if (passes.size === 0) return [...events];
  return events.map((e) => {
    if (e.deployer_via !== "iac") return e;
    const ms = Date.parse(e.time);
    const tainted = (passes.get(e.account) ?? []).some((p) => p <= ms && ms - p <= DEPLOYER_TAINT_MS);
    return tainted ? { ...e, deployer_via: "iac_tainted" } : e;
  });
}

// The human calls that make a service-linked role act, keyed by the slr event they cause.
const SLR_CAUSES: Readonly<Record<string, readonly string[]>> = {
  "config.amazonaws.com|DeleteConfigRule": [
    "securityhub.amazonaws.com|UpdateStandardsControl",
    "securityhub.amazonaws.com|BatchDisableStandards",
  ],
};

// An slr event with a known cause takes `caused_by` = the latest successful cause by a person (not an slr, not an AWS
// service) in the same account within SLR_ATTRIBUTION_MS before it.
export function attributeServiceLinked(events: readonly EventRecord[]): EventRecord[] {
  return events.map((e) => {
    const causes = e.principal.slr === true ? SLR_CAUSES[`${e.event_source}|${e.event_name}`] : undefined;
    if (causes === undefined) return e;
    const ms = Date.parse(e.time);
    let best: EventRecord | undefined;
    let bestMs = -Infinity;
    for (const c of events) {
      if (c.account !== e.account || c.error_code !== undefined || c.principal.slr === true) continue;
      if (c.principal.type === "AWSService" || !causes.includes(`${c.event_source}|${c.event_name}`)) continue;
      const cms = Date.parse(c.time);
      if (cms > ms || ms - cms > SLR_ATTRIBUTION_MS || cms < bestMs) continue;
      best = c;
      bestMs = cms;
    }
    return best === undefined ? e : { ...e, caused_by: best.tid };
  });
}

// The normalise step's pass over the deduplicated run: deployer taint, service-linked attribution, origin inheritance.
export function linkEvents(events: readonly EventRecord[]): EventRecord[] {
  return inheritOrigins(attributeServiceLinked(taintDeployers(events)));
}

// Account, region, time, id, whatever order regions answered in; stable, so copies of one event keep arrival order.
export function orderEvents(events: readonly EventRecord[]): EventRecord[] {
  return [...events].sort(
    (a, b) =>
      byteOrder(a.account, b.account) ||
      byteOrder(a.region, b.region) ||
      byteOrder(a.time, b.time) ||
      byteOrder(a.tid, b.tid),
  );
}

// Same-account copies repeat across sources. A cross-account collision has no unambiguous citation.
export function dedupeEvents(events: Iterable<EventRecord>): {
  events: EventRecord[];
  duplicates: number;
  ambiguous: number;
} {
  const seen = new Map<Tid, string>();
  const ambiguous = new Set<Tid>();
  const out: EventRecord[] = [];
  let duplicates = 0;
  for (const e of events) {
    const account = seen.get(e.tid);
    if (account !== undefined) {
      if (account === e.account) duplicates++;
      else ambiguous.add(e.tid);
      continue;
    }
    seen.set(e.tid, e.account);
    out.push(e);
  }
  return { events: out.filter((e) => !ambiguous.has(e.tid)), duplicates, ambiguous: ambiguous.size };
}

// sha256 over the sorted tids (manifest.event_ids_sha256).
export function eventIdsSha256(events: Iterable<EventRecord>): string {
  return sha256Hex(
    [...events]
      .map((e) => e.tid)
      .sort()
      .join("\n"),
  );
}
