import { z } from "zod";
import {
  AccountId,
  addIssue,
  EventName,
  FieldPath,
  Handle,
  IsoDateTime,
  KeyedHash,
  NonNegInt,
  Region,
  ResHandle,
  Tid,
  Token,
  UserHandle,
} from "./primitives.js";
import { ReceiptReason } from "./receipt.js";

// Event families. `sign` = crypto-signing pack via cwlogs only. New families are appended so a family's position in
// this enum never moves.
export const EventFamily = z.enum([
  "tamper",
  "identity",
  "key",
  "trust",
  "snapshot",
  "eks",
  "cognito",
  "write_sample",
  "sign",
  "alert_cut",
  "alarm_path",
  "exposure",
  "ember_probe",
  "deploy",
  "session_mint",
  "host_exec",
  "defend",
  "compute",
  "bucket_impact",
  "object_data",
  "secret_recon",
  "key_control",
  "frontend",
  "hsm_control",
  "iam_recon",
  "trail_start",
]);
export type EventFamily = z.infer<typeof EventFamily>;

// A family member is keyed by `event_source|event_name`, because names collide across services (`AddPermission` is
// Lambda's and SNS's, `CreateFilter` GuardDuty's and Inspector's). The key, never the bare name, says which family an
// event belongs to.
export type EventKey = `${string}.amazonaws.com|${string}`;
export function eventKey(source: string, name: string): EventKey {
  return `${source}|${name}` as EventKey;
}

const svc = (service: string, names: readonly string[]): EventKey[] =>
  names.map((n) => eventKey(`${service}.amazonaws.com`, n));

// EventFamily → EventKey[], the source of record (table). No key is in two families (src/model/event.families.test.ts).
export const EVENT_FAMILY_KEYS: Readonly<Record<EventFamily, readonly EventKey[]>> = {
  // A trail turned back on, read by name over the whole window like the stops it answers: a start that only the
  // capped write sample carries is lost whenever the sample stops short, and the stop it answered then reads as open.
  trail_start: svc("cloudtrail", ["StartLogging"]),
  tamper: [
    ...svc("cloudtrail", ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "PutInsightSelectors"]),
    ...svc("kms", ["DisableKey", "ScheduleKeyDeletion"]),
    ...svc("s3", ["PutBucketLifecycle", "PutBucketLifecycleConfiguration", "DeleteBucketPolicy"]),
    ...svc("eks", ["UpdateClusterConfig"]),
    // GuardDuty's filter, IP-set and archive writes stay here, where V-002 owns them; they are not repeated in
    // alert_cut.
    ...svc("guardduty", [
      "UpdateDetector",
      "UpdateDetectorFeatures",
      "CreateFilter",
      "UpdateFilter",
      "CreateIPSet",
      "UpdateIPSet",
      "CreateTrustedEntitySet",
      "UpdateTrustedEntitySet",
      "DeleteThreatIntelSet",
      "DeletePublishingDestination",
      "DisassociateFromAdministratorAccount",
      "DisassociateFromMasterAccount",
      "ArchiveFindings",
    ]),
  ],
  identity: [
    ...svc("iam", [
      "CreateUser",
      "CreateRole",
      "AttachRolePolicy",
      "DetachRolePolicy",
      "PutRolePolicy",
      "DeleteRolePolicy",
      "PutRolePermissionsBoundary",
      "DeleteRolePermissionsBoundary",
      "DeleteRole",
      "AttachUserPolicy",
      "PutUserPolicy",
      "AddUserToGroup",
      "CreateLoginProfile",
      "UpdateLoginProfile",
      "CreatePolicyVersion",
      "SetDefaultPolicyVersion",
      "AddRoleToInstanceProfile",
      "TagRole",
    ]),
    ...svc("signin", ["ConsoleLogin"]),
    ...svc("iam", ["DeactivateMFADevice", "DeleteVirtualMFADevice"]),
  ],
  key: svc("iam", ["CreateAccessKey", "DeleteAccessKey", "UpdateAccessKey"]),
  trust: [
    ...svc("iam", [
      "UpdateAssumeRolePolicy",
      "CreateOpenIDConnectProvider",
      "AddClientIDToOpenIDConnectProvider",
      "CreateSAMLProvider",
    ]),
    ...svc("eks", ["CreatePodIdentityAssociation"]),
  ],
  snapshot: [
    ...svc("ec2", ["ModifySnapshotAttribute", "ModifyImageAttribute"]),
    ...svc("rds", [
      "ModifyDBSnapshotAttribute",
      "CopyDBSnapshot",
      "ModifyDBClusterSnapshotAttribute",
      "CopyDBClusterSnapshot",
      "RestoreDBClusterFromSnapshot",
    ]),
    ...svc("ec2", ["CopySnapshot"]),
    ...svc("rds", ["StartExportTask", "RestoreDBInstanceFromDBSnapshot", "ModifyDBInstance"]),
    ...svc("kms", ["CreateKey"]),
    // Jewel propagation's creates (CreateDBSnapshot, CreateDBClusterSnapshot, CreateSnapshot,
    // CreateDBInstanceReadReplica) join with the rule that reads them; watched by no rule today, they would only move
    // V-008's content hash and cost four lookups per scope.
  ],
  eks: svc("eks", ["CreateAccessEntry", "AssociateAccessPolicy", "UpdateAccessEntry"]),
  // The customer identity pool (cognito pack, V-020a): accounts minted by hand, the pool walked, sign-ups at volume,
  // the pool's own configuration changed.
  cognito: svc("cognito-idp", [
    "AdminCreateUser",
    "AdminSetUserPassword",
    "AdminAddUserToGroup",
    "AdminDeleteUser",
    "ListUsers",
    "SignUp",
    "CreateUserPoolClient",
    "UpdateUserPoolClient",
    "DeleteUserPoolClient",
    "UpdateUserPool",
    "DeleteUserPool",
  ]),
  // No EventName filter: ReadOnly=false, newest first, until the scope budget is spent.
  write_sample: [],
  sign: svc("kms", [
    "Sign",
    "GetPublicKey",
    "Decrypt",
    "GenerateDataKey",
    "GenerateDataKeyWithoutPlaintext",
    "Encrypt",
  ]),
  // The other tools' alarms switched off or told to look away, read right after tamper.
  alert_cut: [
    ...svc("config", [
      "StopConfigurationRecorder",
      "DeleteConfigurationRecorder",
      "PutConfigurationRecorder",
      "DeleteDeliveryChannel",
      "DeleteConfigRule",
    ]),
    ...svc("securityhub", [
      "DisableSecurityHub",
      "BatchDisableStandards",
      "UpdateStandardsControl",
      "DisableImportFindingsForProduct",
      "CreateAutomationRule",
      "BatchUpdateAutomationRules",
      "BatchUpdateFindings",
      "DeleteFindingAggregator",
    ]),
    ...svc("inspector2", ["Disable", "CreateFilter", "UpdateFilter", "DisableDelegatedAdminAccount"]),
    ...svc("access-analyzer", [
      "DeleteAnalyzer",
      "CreateArchiveRule",
      "UpdateArchiveRule",
      "ApplyArchiveRule",
      "UpdateFindings",
    ]),
    ...svc("ec2", ["DeleteFlowLogs"]),
    ...svc("guardduty", [
      "DeleteDetector",
      "DisassociateMembers",
      "DeleteMembers",
      "UpdateOrganizationConfiguration",
      "DisableOrganizationAdminAccount",
      "DeleteIPSet",
      "UpdateMemberDetectors",
      "StopMonitoringMembers",
    ]),
  ],
  // Warden's own alarm path: judged only when the target is one of Warden's own resources, matched in code
  // against names from the install record (V-024 SELF_ALARM_PATH_CUT).
  alarm_path: [
    ...svc("monitoring", ["DisableAlarmActions", "DeleteAlarms", "PutMetricAlarm"]),
    ...svc("sns", ["Unsubscribe", "SetSubscriptionAttributes", "DeleteTopic"]),
    ...svc("events", ["DisableRule", "DeleteRule", "RemoveTargets", "PutRule"]),
    ...svc("logs", ["PutRetentionPolicy", "DeleteLogGroup", "DeleteMetricFilter", "DeleteSubscriptionFilter"]),
  ],
  // A resource opened to someone (V-008 EXPOSED_THEN_REVERTED).
  exposure: [
    ...svc("s3", [
      "PutBucketPolicy",
      "PutBucketAcl",
      "DeleteBucketPublicAccessBlock",
      "PutBucketPublicAccessBlock",
      "PutAccessPointPolicy",
      "PutAccountPublicAccessBlock",
      "DeleteAccountPublicAccessBlock",
    ]),
    ...svc("ec2", ["AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules"]),
    ...svc("lambda", ["AddPermission", "CreateFunctionUrlConfig", "UpdateFunctionUrlConfig"]),
    ...svc("kms", ["PutKeyPolicy", "CreateGrant"]),
    ...svc("secretsmanager", ["PutResourcePolicy"]),
    ...svc("ecr", ["SetRepositoryPolicy"]),
    ...svc("sqs", ["SetQueueAttributes"]),
    ...svc("sns", ["SetTopicAttributes", "AddPermission"]),
    ...svc("ram", ["CreateResourceShare", "AssociateResourceShare"]),
    ...svc("backup", ["PutBackupVaultAccessPolicy"]),
  ],
  // Stack-starting calls (V-003 DEPLOYER_ROLE_PASSED): who handed a deployer role to CloudFormation. Their own family,
  // so a flood of stack calls never leaves the identity family unvouched.
  deploy: svc("cloudformation", [
    "CreateStack",
    "UpdateStack",
    "CreateChangeSet",
    "ExecuteChangeSet",
    "CreateStackSet",
    "UpdateStackSet",
  ]),
  // Defend's own writes: selected by the AWS-written session issuer (a Defend role), never by name, so no name is a
  // member; read hourly in the `log` profile, never by LookupEvents (src/defend/audit.ts).
  defend: [],
  // Reads of secrets, parameters and roles, by event name only; no query names an ember.
  ember_probe: [
    ...svc("secretsmanager", ["GetSecretValue", "BatchGetSecretValue"]),
    ...svc("ssm", ["GetParameter", "GetParameters", "GetParametersByPath"]),
    ...svc("sts", ["AssumeRole"]),
  ],
  // Long-lived credentials turned into sessions (V-016, aws ID-09): a session minted by a key outlives that key's
  // deletion, so its response credential is the lineage a revocation has to follow.
  session_mint: svc("sts", ["GetSessionToken", "GetFederationToken", "AssumeRoleWithWebIdentity"]),
  // A shell on a host through the cloud's own APIs (V-032, aws PS-05): run a command, open a session, push an SSH key
  // for a minute, rewrite what the instance runs at boot, or open the serial console.
  host_exec: [
    ...svc("ssm", ["SendCommand", "StartSession"]),
    ...svc("ec2-instance-connect", ["SendSSHPublicKey", "SendSerialConsoleSSHPublicKey"]),
    ...svc("ec2", ["ModifyInstanceAttribute", "EnableSerialConsoleAccess"]),
  ],
  // Someone else's bill (V-026, aws CP-02, CP-03, PS-08): instances and fleets launched, ML jobs and compute
  // environments created, foundation-model access opened or its logging and guardrails removed, and an account's mail
  // sending enabled or new sending identities verified.
  compute: [
    ...svc("ec2", ["RunInstances", "RequestSpotInstances", "RequestSpotFleet", "CreateFleet"]),
    ...svc("sagemaker", ["CreateNotebookInstance", "CreateTrainingJob"]),
    ...svc("batch", ["CreateComputeEnvironment"]),
    ...svc("bedrock", [
      "PutUseCaseForModelAccess",
      "CreateFoundationModelAgreement",
      "PutFoundationModelEntitlement",
      "DeleteModelInvocationLoggingConfiguration",
      "DeleteGuardrail",
    ]),
    ...svc("ses", [
      "PutAccountDetails",
      "UpdateAccountSendingEnabled",
      "VerifyEmailIdentity",
      "VerifyDomainIdentity",
      "CreateEmailIdentity",
    ]),
  ],
  // A bucket made ready for destruction or copied away (V-027, aws DT-02): versioning suspended, its default encryption
  // removed, or its objects replicated somewhere.
  bucket_impact: svc("s3", ["PutBucketVersioning", "DeleteBucketEncryption", "PutBucketReplication"]),
  // S3 object reads, writes and deletes (V-027, aws DT-02/DT-03): data events, which LookupEvents never returns.
  object_data: svc("s3", [
    "GetObject",
    "PutObject",
    "CopyObject",
    "CreateMultipartUpload",
    "DeleteObject",
    "DeleteObjects",
    "InitiateMultipartUpload",
    "UploadPart",
    "UploadPartCopy",
  ]),
  // The listing and harvesting reads that precede a credential sweep (V-018, aws SC-01, SC-02, CP-04): a secrets or
  // parameters listing, the administrator password of an instance, and a launch template's data (its user data).
  // Read-only events, which the forwarders never carry (model/lane-forward.ts).
  secret_recon: [
    ...svc("secretsmanager", ["ListSecrets"]),
    ...svc("ssm", ["DescribeParameters"]),
    ...svc("ec2", ["GetPasswordData", "GetLaunchTemplateData"]),
  ],
  // The key control plane beyond what other families already hold (V-006, aws): an alias re-pointed to another key, a
  // key replicated to another region, key material imported.
  key_control: svc("kms", ["UpdateAlias", "ReplicateKey", "ImportKeyMaterial"]),
  // The control plane of a CDN in front of a front end (V-037, aws): a distribution created, repointed or deleted, an
  // edge function (CloudFront Functions) created, changed or published, an origin access control changed.
  frontend: svc("cloudfront", [
    "CreateDistribution",
    "UpdateDistribution",
    "DeleteDistribution",
    "UpdateDistributionWithStagingConfig",
    "CreateFunction",
    "UpdateFunction",
    "PublishFunction",
    "UpdateOriginAccessControl",
    "DeleteOriginAccessControl",
  ]),
  // CloudHSM's control plane (V-038, aws): clusters and HSMs made or destroyed, a cluster built from a backup, a backup
  // copied to another region, deleted or its retention changed, and a backup's resource policy.
  hsm_control: svc("cloudhsm", [
    "CreateCluster",
    "DeleteCluster",
    "ModifyCluster",
    "CreateHsm",
    "DeleteHsm",
    "CopyBackupToRegion",
    "DeleteBackup",
    "RestoreBackup",
    "ModifyBackupAttributes",
    "PutResourcePolicy",
    "DeleteResourcePolicy",
  ]),
  // The IAM listings an enumeration walks (V-043), not the single-resource reads infrastructure code makes. Read-only
  // events, which the forwarders never carry.
  iam_recon: svc("iam", [
    "GetAccountAuthorizationDetails",
    "GetAccountSummary",
    "ListAccountAliases",
    "GetAccountPasswordPolicy",
    "GetCredentialReport",
    "ListUsers",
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
  ]),
};

const nameOf = (k: EventKey): EventName => k.slice(k.indexOf("|") + 1);

function namesOf(keys: readonly EventKey[]): EventName[] {
  return [...new Set(keys.map(nameOf))];
}

// EventFamily → EventName[]: what LookupEvents is asked for, one query per name.
export const EVENT_FAMILIES: Readonly<Record<EventFamily, readonly EventName[]>> = {
  tamper: namesOf(EVENT_FAMILY_KEYS.tamper),
  identity: namesOf(EVENT_FAMILY_KEYS.identity),
  key: namesOf(EVENT_FAMILY_KEYS.key),
  trust: namesOf(EVENT_FAMILY_KEYS.trust),
  snapshot: namesOf(EVENT_FAMILY_KEYS.snapshot),
  eks: namesOf(EVENT_FAMILY_KEYS.eks),
  cognito: namesOf(EVENT_FAMILY_KEYS.cognito),
  write_sample: namesOf(EVENT_FAMILY_KEYS.write_sample),
  sign: namesOf(EVENT_FAMILY_KEYS.sign),
  alert_cut: namesOf(EVENT_FAMILY_KEYS.alert_cut),
  alarm_path: namesOf(EVENT_FAMILY_KEYS.alarm_path),
  exposure: namesOf(EVENT_FAMILY_KEYS.exposure),
  ember_probe: namesOf(EVENT_FAMILY_KEYS.ember_probe),
  deploy: namesOf(EVENT_FAMILY_KEYS.deploy),
  session_mint: namesOf(EVENT_FAMILY_KEYS.session_mint),
  host_exec: namesOf(EVENT_FAMILY_KEYS.host_exec),
  defend: namesOf(EVENT_FAMILY_KEYS.defend),
  compute: namesOf(EVENT_FAMILY_KEYS.compute),
  bucket_impact: namesOf(EVENT_FAMILY_KEYS.bucket_impact),
  object_data: namesOf(EVENT_FAMILY_KEYS.object_data),
  secret_recon: namesOf(EVENT_FAMILY_KEYS.secret_recon),
  key_control: namesOf(EVENT_FAMILY_KEYS.key_control),
  frontend: namesOf(EVENT_FAMILY_KEYS.frontend),
  hsm_control: namesOf(EVENT_FAMILY_KEYS.hsm_control),
  iam_recon: namesOf(EVENT_FAMILY_KEYS.iam_recon),
  trail_start: namesOf(EVENT_FAMILY_KEYS.trail_start),
};

const FAMILY_BY_KEY: ReadonlyMap<string, EventFamily> = new Map(
  EventFamily.options.flatMap((f) => EVENT_FAMILY_KEYS[f].map((k) => [k, f] as const)),
);

// The family an event belongs to, by its source and name; undefined when the pair is in no family.
export function familyOf(source: string, name: string): EventFamily | undefined {
  return FAMILY_BY_KEY.get(eventKey(source, name));
}

// `lookup` runs families in this order: tamper first, alert_cut right after, the write sample last. `sign` and
// `object_data` are read through cwlogs (or the lake), never LookupEvents; `defend` by issuer in the `log` profile.
export const LOOKUP_FAMILY_ORDER: readonly EventFamily[] = [
  "tamper",
  "alert_cut",
  "trail_start",
  "identity",
  "key",
  "trust",
  "deploy",
  "snapshot",
  "eks",
  // Before cognito: watching IAM's ListUsers never selects the cognito family, whose pool listing shares the name.
  "iam_recon",
  "cognito",
  "exposure",
  "ember_probe",
  "alarm_path",
  "session_mint",
  "host_exec",
  "compute",
  "bucket_impact",
  "secret_recon",
  "key_control",
  "frontend",
  "hsm_control",
  "write_sample",
];

export const STREAM_ONLY_FAMILIES = ["sign", "object_data"] as const;
export type StreamOnlyFamily = (typeof STREAM_ONLY_FAMILIES)[number];

// The lookup families a set of watched names asks for, in lookup order. A name held by one family selects it; a name
// two families share (`CreateFilter`) selects only the first of them in lookup order, so watching GuardDuty's filter
// writes never pulls in the whole alert_cut family.
export function familiesWatched(watched: Iterable<EventName>): EventFamily[] {
  const names = new Set(watched);
  const claimed = new Set<EventName>();
  const out: EventFamily[] = [];
  for (const f of LOOKUP_FAMILY_ORDER) {
    const hit = EVENT_FAMILIES[f].filter((n) => names.has(n));
    if (hit.some((n) => !claimed.has(n))) out.push(f);
    for (const n of hit) claimed.add(n);
  }
  return out;
}

// Rule.needs token for an event family, "ev:tamper", or for one name the check reads, "ev:tamper/StopLogging" (per-name
// vouching). A name must belong to its family's table; the ReadOnly=false sample has no names, so it is only ever
// needed whole.
const EventFamilyNeed = z.templateLiteral(["ev:", EventFamily]);
const EventNameNeed = z.templateLiteral(["ev:", EventFamily, "/", z.string()]);
export const EventNeed = z.union([EventFamilyNeed, EventNameNeed]).check((ctx) => {
  const { family, name } = splitNeed(ctx.value);
  if (name !== undefined && !EVENT_FAMILIES[family].includes(name)) {
    addIssue(ctx, [], `expected an event name of the ${family} family`);
  }
});
export type EventNeed = z.infer<typeof EventNeed>;

function splitNeed(need: `ev:${EventFamily}` | `ev:${EventFamily}/${string}`): {
  family: EventFamily;
  name?: string;
} {
  const body = need.slice("ev:".length);
  const slash = body.indexOf("/");
  if (slash < 0) return { family: body as EventFamily };
  return { family: body.slice(0, slash) as EventFamily, name: body.slice(slash + 1) };
}

export function parseEventNeed(need: EventNeed): { family: EventFamily; name?: EventName } {
  return splitNeed(need);
}

// How a paginated read of one event name stopped (the collectors' StopReason, closed here so a receipt can carry it).
export const EventReadStop = z.enum([
  "PageBudget",
  "ApiBudget",
  "SecondsBudget",
  "ByteBudget",
  "Throttled",
  "AccessDenied",
  "Timeout",
  "NotFound",
  "Error",
  // The source never carries this name (ReceiptReason NotForwarded).
  "NotForwarded",
]);
export type EventReadStop = z.infer<typeof EventReadStop>;

// One event name's read in one account-region: pages fetched, rows seen, and whether pagination drained the window.
// Only an exhausted name vouches for absence; an undrained one names its stop.
export const EventNameOutcome = z
  .strictObject({
    name: EventName,
    pages: NonNegInt,
    rows: NonNegInt,
    exhausted: z.boolean(),
    stop: EventReadStop.optional(),
  })
  .check((ctx) => {
    const n = ctx.value;
    if (n.exhausted && n.stop !== undefined) addIssue(ctx, ["stop"], "an exhausted name carries no stop");
    if (!n.exhausted && n.stop === undefined) addIssue(ctx, ["stop"], "an undrained name names its stop");
  });
export type EventNameOutcome = z.infer<typeof EventNameOutcome>;

// A family's per-name receipt: every name of the family's table, in table order, so no name is ever silently missing.
export const EventFamilyCoverage = z
  .strictObject({
    family: EventFamily,
    status: z.enum(["OK", "PARTIAL"]),
    reason: ReceiptReason.optional(),
    names: z.array(EventNameOutcome),
  })
  .check((ctx) => {
    const c = ctx.value;
    const want = EVENT_FAMILIES[c.family];
    const got = c.names.map((n) => n.name);
    // Historical receipts must match the exact previous prefix. Only a full list vouches for today's family.
    const legacy =
      (c.family === "session_mint" && got.length === 2) || (c.family === "object_data" && got.length === 6);
    if ((!legacy && got.length !== want.length) || got.some((n, i) => n !== want[i])) {
      addIssue(ctx, ["names"], `expected every ${c.family} name once, in table order`);
    }
    if (c.status === "OK") {
      if (c.reason !== undefined) addIssue(ctx, ["reason"], "an OK family carries no reason");
      if (c.names.some((n) => !n.exhausted)) addIssue(ctx, ["status"], "an OK family drained every name");
    } else if (c.reason === undefined) {
      addIssue(ctx, ["reason"], "a PARTIAL family names its reason");
    }
  });
export type EventFamilyCoverage = z.infer<typeof EventFamilyCoverage>;

// Whether the per-name receipts of one account-region vouch for a need: a name need when that name drained, a family
// need when the whole family did. A family the scope never read vouches for nothing.
export function eventNeedVouched(need: EventNeed, families: readonly EventFamilyCoverage[]): boolean {
  const { family, name } = parseEventNeed(need);
  const coverage = families.find((f) => f.family === family);
  if (coverage === undefined) return false;
  if (name === undefined) return coverage.status === "OK" && coverage.names.length === EVENT_FAMILIES[family].length;
  return coverage.names.some((n) => n.name === name && n.exhausted);
}

// One row of the manifest's coverage `families[]` (observability §manifest): how a family read across every planned
// event scope of the run.
export const EventFamilyOutcome = z.enum(["ok", "partial", "unobserved"]);
export type EventFamilyOutcome = z.infer<typeof EventFamilyOutcome>;
export const EventFamilySummary = z
  .strictObject({ family: EventFamily, outcome: EventFamilyOutcome, names_not_drained: NonNegInt })
  .check((ctx) => {
    if (ctx.value.outcome === "ok" && ctx.value.names_not_drained !== 0) {
      addIssue(ctx, ["names_not_drained"], "an ok family drained every name");
    }
  });
export type EventFamilySummary = z.infer<typeof EventFamilySummary>;

type ScopeState = "ok" | "some" | "none";

function scopeState(c: EventFamilyCoverage | undefined): ScopeState {
  if (c === undefined) return "none";
  if (c.status === "OK" && c.names.length === EVENT_FAMILIES[c.family].length) return "ok";
  return c.names.some((n) => n.exhausted) ? "some" : "none";
}

export function summariseFamilies(
  planned: readonly EventFamily[],
  scopes: number,
  read: readonly (readonly EventFamilyCoverage[])[],
): EventFamilySummary[] {
  if (scopes <= 0) return [];
  const out: EventFamilySummary[] = [];
  for (const family of new Set(planned)) {
    const perScope = read.map((r) => r.find((c) => c.family === family));
    const missing = Math.max(0, scopes - read.length);
    const states = [...perScope.map(scopeState), ...Array.from({ length: missing }, (): ScopeState => "none")];
    const undrained = new Set<EventName>();
    for (const c of perScope) {
      const seen = new Set(c?.names.filter((n) => n.exhausted).map((n) => n.name));
      for (const n of EVENT_FAMILIES[family]) if (!seen.has(n)) undrained.add(n);
    }
    if (missing > 0) for (const n of EVENT_FAMILIES[family]) undrained.add(n);
    const outcome: EventFamilyOutcome = states.every((s) => s === "ok")
      ? "ok"
      : states.every((s) => s === "none")
        ? "unobserved"
        : "partial";
    out.push({ family, outcome, names_not_drained: undrained.size });
  }
  return out;
}

export const PrincipalType = z.enum([
  "IAMUser",
  "AssumedRole",
  "Root",
  "AWSService",
  "FederatedUser",
  "WebIdentityUser",
  "Unknown",
]);
export type PrincipalType = z.infer<typeof PrincipalType>;

export const SessionIssuerType = z.enum(["Role", "User", "Root"]);
export type SessionIssuerType = z.infer<typeof SessionIssuerType>;

// P1 enum.
export const IpClass = z.enum(["org_egress", "aws_service", "tor_exit", "known_bad", "aws_cloud", "unknown"]);
export type IpClass = z.infer<typeof IpClass>;

export const UaClass = z.enum([
  "aws_cli",
  "aws_sdk_js",
  "aws_sdk_python",
  "aws_sdk_rust",
  "aws_sdk_go",
  "console",
  "terraform",
  "gitops",
  "python_requests",
  "other",
]);
export type UaClass = z.infer<typeof UaClass>;

export const EventPrincipal = z.strictObject({
  arn_h: KeyedHash,
  handle: UserHandle,
  type: PrincipalType,
  account: AccountId,
  in_org: z.boolean(),
  org_membership_unknown: z.literal(true).optional(),
  access_key_h: KeyedHash.optional(),
  session_issuer_h: KeyedHash.optional(),
  session_issuer_type: SessionIssuerType.optional(),
  source_identity_h: KeyedHash.optional(),
  // The identity behind the call, keyed as the lineage facts key a created one: `user:<account>:<userName>` for an IAM
  // user, `role:<account>:<role name>` for a role session (from the AWS-written session issuer). Absent for any other
  // principal type.
  name_h: KeyedHash.optional(),
  // A role session's AWS-written session name, keyed: an instance role's is the instance id, a function's the function
  // name, a task's the task id (joins a workload's sessions to the lineage by it).
  session_name_h: KeyedHash.optional(),
  mfa: z.boolean(),
  is_deployer: z.boolean(),
  ec2_role_delivery: z.boolean(),
  // A service-linked role session: its role sits under /aws-service-role/, a path no customer can create Absent
  // otherwise.
  slr: z.literal(true).optional(),
  // An Identity Center session (role under /aws-reserved/sso.amazonaws.com/): its session name is the person's.
  sso: z.literal(true).optional(),
  // The session carries a sourceIdentity of Warden's run form (`wardensec-run-<id>`, src/collectors/controls.ts),
  // decided while the raw value is in memory.
  wd_run: z.literal(true).optional(),
  // The hub's Wardensec-Deploy acting through CloudFormation (normalise/events.ts isInstallDeploy).
  wd_own: z.literal(true).optional(),
});
export type EventPrincipal = z.infer<typeof EventPrincipal>;

export function outsideOrg(principal: Pick<EventPrincipal, "in_org" | "org_membership_unknown">): boolean {
  return !principal.in_org && principal.org_membership_unknown !== true;
}

// The network an address sits in, as a keyed hash of its /24 (v4) or /48 (v6) prefix: enough to say "the same network
// as last week" and "a network this principal has never used", never where it is (no ASN, no geography).
export const EventSrc = z.strictObject({
  ip_class: IpClass,
  ip_h: KeyedHash,
  net_h: KeyedHash.optional(),
  // The AS that originates the address, from the shipped prefix-to-ASN table (A1.8): a number, never a name or a place.
  // Absent when the run has no table (an obs signal says so) or the table has no entry.
  asn: z.number().int().min(1).max(4_294_967_294).optional(),
  origin_class: IpClass.optional(),
  origin_tid: Tid.optional(),
  // The kind of a source address that is not a public IPv4 literal (`TrailView`): a private IPv4 address (RFC 1918,
  // CGNAT, link-local, loopback) or any IPv6 address. Absent for a public IPv4 literal and for a source that is not an
  // address (then net_h is absent too).
  addr: z.enum(["private", "v6"]).optional(),
});
export type EventSrc = z.infer<typeof EventSrc>;

// Why a console sign-in failed, from CloudTrail's errorMessage: a username the account does not hold, a wrong password
// or second factor, or anything else. An enum the rule may discriminate on; the message never travels.
export const LoginFailure = z.enum(["no_such_user", "bad_credentials", "other"]);
export type LoginFailure = z.infer<typeof LoginFailure>;

// ID-19 modifier input and colour; never a severity input alone.
export const UaFlags = z.strictObject({
  boto3_m_e: z.boolean(),
  os_mismatch: z.boolean(),
});
export type UaFlags = z.infer<typeof UaFlags>;

// Only schema-marked trusted enum/number/boolean/timestamp or format-validated ids (keyed-hashed); userName, roleName,
// policyArn, snapshotIdentifier, Sid, Resource ARNs are handles.
export const RequestValue = z.union([z.number(), z.boolean(), IsoDateTime, KeyedHash, Handle, Token]);
export type RequestValue = z.infer<typeof RequestValue>;
const RequestKey = z.string().regex(/^[A-Za-z0-9_.]{1,64}$/, "expected a request parameter name");
export const EventRequest = z.record(RequestKey, RequestValue);
export type EventRequest = z.infer<typeof EventRequest>;

// Reserved, scanner-computed tokens in the existing bounded event fact map. CloudTrail request normalization never
// reads these keys from a caller. Older readers can retain the event shape and ignore these tokens.
export const SIGNED_NETWORK = "signed_network";
export const SIGNED_DEPLOYER = "signed_deployer";

export function signedNetwork(event: Pick<EventRecord, "request">): "inside" | "outside" | undefined {
  const value = event.request[SIGNED_NETWORK];
  return value === "inside" || value === "outside" ? value : undefined;
}

export function signedDeployer(event: Pick<EventRecord, "request">): "matched" | "unmatched" | undefined {
  const value = event.request[SIGNED_DEPLOYER];
  return value === "matched" || value === "unmatched" ? value : undefined;
}

// AssumeRole/GetFederationToken/CreateAccessKey response credential.
export const ResponseRef = z.strictObject({
  access_key_h: KeyedHash,
});
export type ResponseRef = z.infer<typeof ResponseRef>;

export const EventResource = z.strictObject({
  type: Token,
  arn_h: KeyedHash,
  handle: ResHandle,
});
export type EventResource = z.infer<typeof EventResource>;

const EventSource = z.string().regex(/^[a-z0-9.-]+\.amazonaws\.com$/, "expected <service>.amazonaws.com");
const ErrorCode = z.string().regex(/^[A-Za-z0-9._]{1,64}$/, "expected an error code");
const InvokedBy = z.string().regex(/^[A-Za-z0-9 ._-]{1,64}$/, "expected a service principal");

// How a deployer role's session was used: `iac` = CloudFormation invoked it; `iac_tainted` = such a call within 60
// minutes after a DEPLOYER_ROLE_PASSED in the same account; `direct` = the session with no CloudFormation invokedBy.
// Absent when the session is not a deployer role's.
export const DeployerVia = z.enum(["iac", "iac_tainted", "direct"]);
export type DeployerVia = z.infer<typeof DeployerVia>;

// An ember the event touched (V-045), matched locally by src/embers/match.ts while the raw record is in memory: the
// registry hash (already in the signed `assets.embers` body), its kind, the closed field it was found in and whether
// the event was made with it (`caller`) or on it (`target`).
export const EMBER_TOUCH_KINDS = ["access_key", "role", "parameter", "secret", "kms_key"] as const;
export const EMBER_FIELDS = [
  "caller_key",
  "resource_arn",
  "access_key_id",
  "role_arn",
  "role_name",
  "parameter_name",
  "parameter_names",
  "parameter_path",
  "secret_id",
  "secret_id_list",
  "kms_key_id",
] as const;
export const EmberTouch = z.strictObject({
  kind: z.enum(EMBER_TOUCH_KINDS),
  h: z.string().regex(/^[0-9a-f]{64}$/, "expected 64 lower-case hex digits"),
  field: z.enum(EMBER_FIELDS),
  via: z.enum(["caller", "target"]),
});
export type EmberTouch = z.infer<typeof EmberTouch>;

// What a call created, minted or handed on, from AWS-written request and response fields, keyed: the facts the lineage tree is built from. Never a name or an identifier in the clear; an outside account
// is an account id, which the principal already carries in the clear.
//   user_h / role_h: the IAM user or role the call named or assumed, keyed as EventPrincipal.name_h keys them.
//   cred_h: a service-specific credential the call returned.
//   workload / passed_h / workloads_h: the kind of workload the call created, the role, instance profile or principal
//     it handed that workload (AWS checked iam:PassRole), and the ids the workload's role sessions are named by.
//   outside: AWS accounts outside the organisation and the event's account that a trust policy the call wrote names.
export const WORKLOAD_KINDS = ["instance", "function", "task", "service", "access_entry", "pod_identity"] as const;
export const WorkloadKind = z.enum(WORKLOAD_KINDS);
export type WorkloadKind = z.infer<typeof WorkloadKind>;
export const LINEAGE_WORKLOADS_MAX = 64;
export const LINEAGE_OUTSIDE_MAX = 16;
export const LineageFacts = z.strictObject({
  user_h: KeyedHash.optional(),
  role_h: KeyedHash.optional(),
  cred_h: KeyedHash.optional(),
  workload: WorkloadKind.optional(),
  passed_h: KeyedHash.optional(),
  workloads_h: z.array(KeyedHash).min(1).max(LINEAGE_WORKLOADS_MAX).optional(),
  outside: z.array(AccountId).min(1).max(LINEAGE_OUTSIDE_MAX).optional(),
});
export type LineageFacts = z.infer<typeof LineageFacts>;

// The tooling fingerprint uses the connection and credential facts AWS records. Caller-supplied text is excluded.
export const TLS_VERSIONS = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "other"] as const;
export const TLS_CIPHERS = [
  "TLS_AES_128_GCM_SHA256",
  "TLS_AES_256_GCM_SHA384",
  "TLS_CHACHA20_POLY1305_SHA256",
  "ECDHE-RSA-AES128-GCM-SHA256",
  "ECDHE-RSA-AES256-GCM-SHA384",
  "ECDHE-RSA-CHACHA20-POLY1305",
  "ECDHE-ECDSA-AES128-GCM-SHA256",
  "ECDHE-ECDSA-AES256-GCM-SHA384",
  "ECDHE-ECDSA-CHACHA20-POLY1305",
  "ECDHE-RSA-AES128-SHA256",
  "ECDHE-RSA-AES256-SHA384",
  "ECDHE-RSA-AES128-SHA",
  "ECDHE-RSA-AES256-SHA",
  "AES128-GCM-SHA256",
  "AES256-GCM-SHA384",
  "AES128-SHA256",
  "AES256-SHA256",
  "AES128-SHA",
  "AES256-SHA",
  "other",
] as const;
// The host header's form: `<service>.amazonaws.com`, `<service>.<region>.amazonaws.com`, a FIPS endpoint, a dual-stack
// one (`.api.aws`), a VPC endpoint name, or anything else.
export const HOST_FORMS = ["global", "regional", "fips", "dualstack", "vpce", "other"] as const;
export const KEY_TYPES = ["temporary", "long_term", "none"] as const;
export const EventConn = z.strictObject({
  tls: z.enum(TLS_VERSIONS).optional(),
  cipher: z.enum(TLS_CIPHERS).optional(),
  host: z.enum(HOST_FORMS).optional(),
  // The call came through a VPC endpoint (vpcEndpointId present).
  vpce: z.boolean(),
  // An AWS-issued key's kind by its AWS-written prefix: ASIA temporary, AKIA long-term.
  key: z.enum(KEY_TYPES),
  // sessionCredentialFromConsole: the session's credentials were the console's.
  console: z.boolean(),
});
export type EventConn = z.infer<typeof EventConn>;

// Provenance = CloudTrail eventID.
export const EventRecord = z.strictObject({
  tid: Tid,
  time: IsoDateTime,
  account: AccountId,
  region: Region,
  event_source: EventSource,
  event_name: EventName,
  read_only: z.boolean(),
  error_code: ErrorCode.optional(),
  invoked_by: InvokedBy.optional(),
  // The call arrived through a VPC endpoint (CloudTrail `vpcEndpointId` present; `TrailView`). Whose endpoint is
  // ip_class's business (org_egress for the estate's own); the id never travels.
  vpc_endpoint: z.literal(true).optional(),
  principal: EventPrincipal,
  src: EventSrc,
  ua_class: UaClass,
  ua_flags: UaFlags,
  request: EventRequest,
  response_ref: ResponseRef.optional(),
  resources: z.array(EventResource),
  deployer_via: DeployerVia.optional(),
  // A service-linked role's event attributed to the human call that caused it: judged as that call's.
  caused_by: Tid.optional(),
  // The request fields that carried instruction bait (V-044): paths only, sorted, never the text.
  bait: z.array(FieldPath).min(1).max(64).optional(),
  // The embers the event touched (V-045), present only when the run watches embers and one matched.
  ember: z.array(EmberTouch).min(1).max(64).optional(),
  // What the call created or handed on, present only when it named something the lineage tree reads.
  lineage: LineageFacts.optional(),
  // How the call reached AWS. Optional so records normalised before it parse.
  conn: EventConn.optional(),
  // CloudTrail's eventType (AwsApiCall, AwsServiceEvent, ...): which forwarder, if any, carries the record.
  event_type: z
    .string()
    .regex(/^[A-Za-z]{1,64}$/)
    .optional(),
});
export type EventRecord = z.infer<typeof EventRecord>;

/**
 * The network of a call made through a VPC endpoint that is not the estate's own, undefined for every other call. The
 * endpoint's owner picks the address such a call shows, so the address alone never says two calls share a source.
 */
export function foreignNetwork(e: Pick<EventRecord, "vpc_endpoint" | "src">): KeyedHash | undefined {
  return e.vpc_endpoint === true && e.src.ip_class !== "org_egress" ? e.src.net_h : undefined;
}

const UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;

export function tidFor(eventId: string): Tid {
  if (!UUID.test(eventId)) throw new RangeError("CloudTrail eventID must be a UUID");
  return `t/${eventId.toLowerCase()}`;
}
