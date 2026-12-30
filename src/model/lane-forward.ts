// What the lane's forwarders send and leave out (5.), as data: src/lane/noise.ts re-exports these and holds the member
// template to them; the lane's object reader (src/collectors/aws/trail-stream.ts) reads them to know which names an
// absence from the lane can speak for.

export const NOISE_NAMES: readonly string[] = Object.freeze([
  "CreateLogStream",
  "DeliverConfigSnapshot",
  "PutComplianceItems",
  "PutEvaluations",
  "PutInventory",
  "RetireGrant",
  "UpdateInstanceAssociationStatus",
  "UpdateInstanceInformation",
]);

export const READ_MANAGEMENT_COLLECTOR = "lane-read-management";

export function laneRouteId(account: string, region: string, eventId: string): string {
  return `${account}:${region}:${eventId.toLowerCase()}`;
}

export const RECON_SERVICES = {
  "iam.amazonaws.com": {
    source: "aws.iam",
    actions: [
      "GetAccountAuthorizationDetails",
      "ListUsers",
      "ListRoles",
      "ListAccessKeys",
      "ListAttachedUserPolicies",
      "ListAttachedRolePolicies",
      "SimulatePrincipalPolicy",
    ],
  },
  "s3.amazonaws.com": { source: "aws.s3", actions: ["ListBuckets"] },
  "secretsmanager.amazonaws.com": { source: "aws.secretsmanager", actions: ["ListSecrets"] },
  "sts.amazonaws.com": { source: "aws.sts", actions: ["GetCallerIdentity"] },
} as const;

export const RECON_NAMES: readonly string[] = Object.freeze(
  Object.values(RECON_SERVICES).flatMap((s) => [...s.actions]),
);

/** The selected service and name pairs, using the event-family key format. */
export const RECON_KEYS: readonly string[] = Object.freeze(
  Object.entries(RECON_SERVICES).flatMap(([service, { actions }]) => actions.map((name) => `${service}|${name}`)),
);

export const RECON_PATTERN = {
  source: [{ prefix: "aws." }],
  "detail-type": ["AWS API Call via CloudTrail"],
  detail: { readOnly: [true], eventCategory: ["Management"] },
  $or: Object.entries(RECON_SERVICES).map(([service, { source, actions }]) => ({
    source: [source],
    detail: { eventSource: [service], eventName: [...actions] },
  })),
};

export function selectedReadKey(
  source: unknown,
  detailType: unknown,
  service: string,
  action: string,
  category: unknown,
): string | null {
  if (
    detailType !== "AWS API Call via CloudTrail" ||
    category !== "Management" ||
    !Object.hasOwn(RECON_SERVICES, service)
  )
    return null;
  const entry = RECON_SERVICES[service as keyof typeof RECON_SERVICES];
  return source === entry.source && (entry.actions as readonly string[]).includes(action)
    ? `${service}:${action}`
    : null;
}

/**
 * CloudTrail categories the lane never keeps. A trail that records S3 data events puts every object write on the bus,
 * the lane's own writes to the state bucket included: storing one would make the next.
 */
const UNCARRIED_CATEGORIES = ["Data", "NetworkActivity"] as const;

/**
 * The hub rules' `eventCategory` filter (LaneInRule, IntakeRule, OrderWideRule). A record that names no category is
 * kept, so a sign-in never depends on the field.
 */
export const MANAGEMENT_ONLY = [{ "anything-but": UNCARRIED_CATEGORIES }, { exists: false }] as const;

/**
 * Whether MANAGEMENT_ONLY drops this category. The lane drain asks the same question of what reaches its queue, and
 * the verifier's intake refuses the same categories (verifier/intake/authentic.ts): an event the intake indexed and the
 * drain dropped would read as a suppressed lane.
 */
export function uncarriedCategory(category: unknown): boolean {
  return (UNCARRIED_CATEGORIES as readonly unknown[]).includes(category);
}

/** A cheap first look: whether a message's text names an uncarried category anywhere. */
export function mentionsUncarriedCategory(body: string): boolean {
  return UNCARRIED_CATEGORIES.some((c) => body.includes(`"${c}"`));
}

/**
 * Family names the lane never carries: read-only calls (CloudTrail `readOnly: true`), which the forwarders'
 * `readOnly: [false, absent]` pattern drops, and S3 data events. An object write is no read, so the forwarders do pass
 * it on, and the hub bus's rules and the lane drain drop it (MANAGEMENT_ONLY).
 */
export const LANE_UNCARRIED_NAMES: readonly string[] = Object.freeze([
  // ember_probe: secret and parameter reads, and the role assumption a decoy key makes.
  "GetSecretValue",
  "BatchGetSecretValue",
  "GetParameter",
  "GetParameters",
  "GetParametersByPath",
  "AssumeRole",
  // session_mint
  "GetSessionToken",
  "GetFederationToken",
  "AssumeRoleWithWebIdentity",
  // sign: KMS cryptographic operations are read-only events.
  "Sign",
  "GetPublicKey",
  "Decrypt",
  "Encrypt",
  "GenerateDataKey",
  "GenerateDataKeyWithoutPlaintext",
  // secret_recon: listing and harvesting reads (ListSecrets is carried with the recon set).
  "DescribeParameters",
  "GetPasswordData",
  "GetLaunchTemplateData",
  // cognito, and iam_recon's identity listings (the recon set carries some when recon is on).
  "ListUsers",
  "GetAccountAuthorizationDetails",
  "GetAccountSummary",
  "ListAccountAliases",
  "GetAccountPasswordPolicy",
  "GetCredentialReport",
  "ListRoles",
  "ListGroups",
  "ListPolicies",
  "ListInstanceProfiles",
  "ListSAMLProviders",
  "ListOpenIDConnectProviders",
  "ListVirtualMFADevices",
  "ListAttachedUserPolicies",
  "ListAttachedRolePolicies",
  "ListAttachedGroupPolicies",
  "ListUserPolicies",
  "ListRolePolicies",
  "ListGroupsForUser",
  "ListAccessKeys",
  "ListMFADevices",
  "ListEntitiesForPolicy",
  // object_data: S3 data events, read through the lake or CloudWatch Logs, never the lane.
  "GetObject",
  "PutObject",
  "CopyObject",
  "CreateMultipartUpload",
  "DeleteObject",
  "DeleteObjects",
  "InitiateMultipartUpload",
  "UploadPart",
  "UploadPartCopy",
]);

/**
 * Family names CloudTrail records as writes (`readOnly: false`) and nothing else: every call of one is in the
 * ReadOnly=false sample, so a sample that read its window whole holds every row of these names. Never a name of
 * LANE_UNCARRIED_NAMES; a family name on neither list (a sign-in, a session start, an SSH key push) is not vouched for.
 */
export const WRITE_NAMES: readonly string[] = Object.freeze([
  "AddClientIDToOpenIDConnectProvider",
  "AddPermission",
  "AddUserToGroup",
  "AdminAddUserToGroup",
  "AdminCreateUser",
  "AdminDeleteUser",
  "AdminSetUserPassword",
  "ApplyArchiveRule",
  "ArchiveFindings",
  "AssociateAccessPolicy",
  "AssociateResourceShare",
  "AttachUserPolicy",
  "AuthorizeSecurityGroupIngress",
  "BatchDisableStandards",
  "BatchUpdateAutomationRules",
  "BatchUpdateFindings",
  "CopyBackupToRegion",
  "CopyDBClusterSnapshot",
  "CopyDBSnapshot",
  "CopySnapshot",
  "CreateAccessEntry",
  "CreateAccessKey",
  "CreateArchiveRule",
  "CreateAutomationRule",
  "CreateChangeSet",
  "CreateCluster",
  "CreateComputeEnvironment",
  "CreateDistribution",
  "CreateEmailIdentity",
  "CreateFilter",
  "CreateFleet",
  "CreateFoundationModelAgreement",
  "CreateFunction",
  "CreateFunctionUrlConfig",
  "CreateGrant",
  "CreateHsm",
  "CreateIPSet",
  "CreateKey",
  "CreateLoginProfile",
  "CreateNotebookInstance",
  "CreateOpenIDConnectProvider",
  "CreatePodIdentityAssociation",
  "CreatePolicyVersion",
  "CreateResourceShare",
  "CreateRole",
  "CreateSAMLProvider",
  "CreateStack",
  "CreateStackSet",
  "CreateTrainingJob",
  "CreateTrustedEntitySet",
  "CreateUser",
  "CreateUserPoolClient",
  "DeactivateMFADevice",
  "DeleteAccessKey",
  "DeleteAccountPublicAccessBlock",
  "DeleteAlarms",
  "DeleteAnalyzer",
  "DeleteBackup",
  "DeleteBucketEncryption",
  "DeleteBucketPolicy",
  "DeleteBucketPublicAccessBlock",
  "DeleteCluster",
  "DeleteConfigRule",
  "DeleteConfigurationRecorder",
  "DeleteDeliveryChannel",
  "DeleteDetector",
  "DeleteDistribution",
  "DeleteFindingAggregator",
  "DeleteFlowLogs",
  "DeleteGuardrail",
  "DeleteHsm",
  "DeleteIPSet",
  "DeleteLogGroup",
  "DeleteMembers",
  "DeleteMetricFilter",
  "DeleteModelInvocationLoggingConfiguration",
  "DeleteOriginAccessControl",
  "DeletePublishingDestination",
  "DeleteResourcePolicy",
  "DeleteRule",
  "DeleteSubscriptionFilter",
  "DeleteThreatIntelSet",
  "DeleteTopic",
  "DeleteTrail",
  "DeleteUserPool",
  "DeleteUserPoolClient",
  "DeleteVirtualMFADevice",
  "Disable",
  "DisableAlarmActions",
  "DisableDelegatedAdminAccount",
  "DisableImportFindingsForProduct",
  "DisableKey",
  "DisableOrganizationAdminAccount",
  "DisableRule",
  "DisableSecurityHub",
  "DisassociateFromAdministratorAccount",
  "DisassociateFromMasterAccount",
  "DisassociateMembers",
  "EnableSerialConsoleAccess",
  "ExecuteChangeSet",
  "ImportKeyMaterial",
  "ModifyBackupAttributes",
  "ModifyCluster",
  "ModifyDBClusterSnapshotAttribute",
  "ModifyDBInstance",
  "ModifyDBSnapshotAttribute",
  "ModifyImageAttribute",
  "ModifyInstanceAttribute",
  "ModifySecurityGroupRules",
  "ModifySnapshotAttribute",
  "PublishFunction",
  "PutAccessPointPolicy",
  "PutAccountDetails",
  "PutAccountPublicAccessBlock",
  "PutBackupVaultAccessPolicy",
  "PutBucketAcl",
  "PutBucketLifecycle",
  "PutBucketLifecycleConfiguration",
  "PutBucketPolicy",
  "PutBucketPublicAccessBlock",
  "PutBucketReplication",
  "PutBucketVersioning",
  "PutConfigurationRecorder",
  "PutEventSelectors",
  "PutFoundationModelEntitlement",
  "PutInsightSelectors",
  "PutKeyPolicy",
  "PutMetricAlarm",
  "PutResourcePolicy",
  "PutRetentionPolicy",
  "PutRule",
  "PutUseCaseForModelAccess",
  "PutUserPolicy",
  "RemoveTargets",
  "ReplicateKey",
  "RequestSpotFleet",
  "RequestSpotInstances",
  "RestoreBackup",
  "RestoreDBClusterFromSnapshot",
  "RestoreDBInstanceFromDBSnapshot",
  "RunInstances",
  "ScheduleKeyDeletion",
  "SendCommand",
  "SetDefaultPolicyVersion",
  "SetQueueAttributes",
  "SetRepositoryPolicy",
  "SetSubscriptionAttributes",
  "SetTopicAttributes",
  "StartExportTask",
  "StartLogging",
  "StopConfigurationRecorder",
  "StopLogging",
  "StopMonitoringMembers",
  "Unsubscribe",
  "UpdateAccessEntry",
  "UpdateAccessKey",
  "UpdateAccountSendingEnabled",
  "UpdateAlias",
  "UpdateArchiveRule",
  "UpdateAssumeRolePolicy",
  "UpdateClusterConfig",
  "UpdateDetector",
  "UpdateDetectorFeatures",
  "UpdateDistribution",
  "UpdateDistributionWithStagingConfig",
  "UpdateFilter",
  "UpdateFindings",
  "UpdateFunction",
  "UpdateFunctionUrlConfig",
  "UpdateIPSet",
  "UpdateLoginProfile",
  "UpdateMemberDetectors",
  "UpdateOrganizationConfiguration",
  "UpdateOriginAccessControl",
  "UpdateStack",
  "UpdateStackSet",
  "UpdateStandardsControl",
  "UpdateTrail",
  "UpdateTrustedEntitySet",
  "UpdateUserPool",
  "UpdateUserPoolClient",
  "VerifyDomainIdentity",
  "VerifyEmailIdentity",
]);

/** The CloudTrail event types the member rule forwards, each with the EventBridge detail-type it arrives under. */
export const LANE_TRAIL_TYPES: Readonly<Record<string, string>> = Object.freeze({
  AwsApiCall: "AWS API Call via CloudTrail",
  AwsConsoleSignIn: "AWS Console Sign In via CloudTrail",
});

/** Whether the forwarders carry a CloudTrail event type. A record that names none is owed, as an API call is. */
export function laneCarriesType(eventType: string | undefined): boolean {
  return eventType === undefined || Object.hasOwn(LANE_TRAIL_TYPES, eventType);
}

const UNCARRIED: ReadonlySet<string> = new Set(LANE_UNCARRIED_NAMES);
const NOISE: ReadonlySet<string> = new Set(NOISE_NAMES);
const RECON: ReadonlySet<string> = new Set(RECON_NAMES);

/** Whether the forwarders carry an event name: a write outside NOISE_NAMES, or a recon name when recon is on. */
export function laneCarries(name: string, recon: boolean): boolean {
  if (recon && RECON.has(name)) return true;
  return !NOISE.has(name) && !UNCARRIED.has(name);
}
