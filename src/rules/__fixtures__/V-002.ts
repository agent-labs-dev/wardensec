// Builders and scenarios for V-002 (audit-logging & detection posture/tamper). Records carry the shape
// normalise/kinds.ts emits: ids and ARNs as `<field>_h` keyed hashes, enums literal, scalar lists sorted. The joins the
// rule makes are the design's (catalog): trail.S3BucketName_h == bucket.stable_id_h, trail.KmsKeyId_h == key.Arn_h,
// event.resources[].arn_h == record.stable_id_h. Nothing here names a real estate.

import type { z } from "zod";
import type {
  AssetClass,
  ControlResult,
  EventRecord,
  EvidenceKind,
  EvidenceRecord,
  JsonValue,
  KeyedHash,
  RequestValue,
} from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  control,
  event,
  healthyReceipts,
  NOW,
  nextHandle,
  OTHER_ACCOUNT,
  REGION,
  REGION2,
  RUN_ID,
  receipt,
} from "./estate.js";

type Obj = Record<string, JsonValue>;

// A fixture-side keyed hash: deterministic, 32 hex, never a real HMAC.
export function h(value: string): KeyedHash {
  return sha256Hex(`fixture|${value}`).slice(0, 32);
}

export const TRAIL_ARN_H = h("arn:aws:cloudtrail:us-east-1:123456789012:trail/org-trail");
export const TRAIL2_ARN_H = h("arn:aws:cloudtrail:us-east-1:123456789012:trail/regional");
export const BUCKET_NAME = "org-trail-logs-123456789012";
export const BUCKET_H = h(BUCKET_NAME);
export const CMK_ARN_H = h("arn:aws:kms:us-east-1:123456789012:key/11111111-2222-3333-4444-555555555555");
export const OTHER_KEY_ARN_H = h("arn:aws:kms:us-east-1:123456789012:key/99999999-8888-7777-6666-555555555555");
export const LOG_GROUP_H = h("arn:aws:logs:us-east-1:123456789012:log-group:org-trail:*");
export const CLUSTER_ARN_H = h("arn:aws:eks:us-west-2:123456789012:cluster/reference-cluster");
export const DETECTOR_ID = "12abc34d567e8fa901bc2d34e56789f0";
export const OUT_OF_ORG_ACCOUNT = "999999999999";
// The management account that owns an organization trail a member account sees only as its shadow.
export const TRAIL_OWNER_ACCOUNT = "999988887777";
export const SENSITIVE_BUCKET = "customer-exports-123456789012";

function minutesAgo(minutes: number): string {
  return new Date(Date.parse(NOW) - minutes * 60_000).toISOString();
}

interface RecordSpec {
  kind: EvidenceKind;
  stableId: string;
  stableIdH?: KeyedHash;
  api: string;
  type: string;
  material: Obj;
  volatile?: Obj;
  untrusted?: Record<string, string>;
  account?: string;
  region?: string;
  assetClass?: AssetClass;
}

function record(spec: RecordSpec): EvidenceRecord {
  const account = spec.account ?? ACCOUNT;
  const region = spec.region ?? REGION;
  const material = spec.material;
  return {
    eid: eidFor(spec.kind, account, region, spec.stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${JSON.stringify(spec.volatile ?? {})}`),
    kind: spec.kind,
    source: {
      api: spec.api,
      account,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${spec.kind}|${spec.stableId}`),
      request: {},
    },
    resource: { type: spec.type, stable_id_h: spec.stableIdH ?? h(spec.stableId), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: spec.volatile ?? {},
    untrusted: spec.untrusted ?? {},
    fingerprints: {},
    asset_class: spec.assetClass ?? "none",
    collector_run_id: RUN_ID,
  };
}

// ---- cloudtrail.trail --------------------------------------------------------------------------------------

export type SelectorShape =
  | "all"
  | "read_only"
  | "no_management"
  | "advanced_management"
  | "advanced_read_only"
  | "absent";

export interface TrailOpts {
  account?: string;
  region?: string;
  arn_h?: KeyedHash;
  multi_region?: boolean;
  organization?: boolean;
  logging?: boolean;
  validation?: boolean;
  selectors?: SelectorShape;
  // Advanced data-event selectors: the literal `resources.ARN` values (Token-shaped, kept by the spec) or "all".
  data_events?: { buckets: readonly string[] | "all" } | { basic_hashed: true };
  bucket_h?: KeyedHash | null;
  cmk_h?: KeyedHash | null;
  log_group?: boolean;
  delivered_minutes_ago?: number | null;
  cwlogs_delivered_minutes_ago?: number | null;
  untrusted?: Record<string, string>;
  // The trail's home Region when the record was read elsewhere (a shadow copy): defaults to the record's Region.
  home_region?: string;
  // The account in the trail's ARN (normalise/kinds.ts trail_owner_account): unset, the record carries none.
  owner_account?: string;
  // GetTrailStatus: a delivery or notification error recorded, or a last attempt that did not succeed.
  delivery_error?: boolean;
  attempt_failed?: boolean;
  // GetTrailStatus did not answer for this copy: no logging state and no delivery times.
  status_read?: false;
}

function basicSelector(shape: SelectorShape): Obj[] | undefined {
  switch (shape) {
    case "all":
      return [{ ReadWriteType: "All", IncludeManagementEvents: true }];
    case "read_only":
      return [{ ReadWriteType: "ReadOnly", IncludeManagementEvents: true }];
    case "no_management":
      return [{ ReadWriteType: "All", IncludeManagementEvents: false }];
    default:
      return undefined;
  }
}

// A trail carries basic or advanced selectors, never both: advanced whenever the shape or a data-event selector
// asks for them, with the management part expressed in the same form.
function advancedSelectors(shape: SelectorShape, data: TrailOpts["data_events"]): Obj[] | undefined {
  const dataBuckets = data !== undefined && "buckets" in data;
  if (shape !== "advanced_management" && shape !== "advanced_read_only" && !dataBuckets) return undefined;
  const out: Obj[] = [];
  if (shape !== "no_management" && shape !== "absent") {
    const fields: Obj[] = [{ Field: "eventCategory", Equals: ["Management"] }];
    if (shape === "read_only" || shape === "advanced_read_only") fields.push({ Field: "readOnly", Equals: ["true"] });
    out.push({ FieldSelectors: fields });
  }
  if (dataBuckets) {
    const fields: Obj[] = [
      { Field: "eventCategory", Equals: ["Data"] },
      { Field: "resources.type", Equals: ["AWS::S3::Object"] },
    ];
    if (data.buckets !== "all") {
      fields.push({ Field: "resources.ARN", StartsWith: data.buckets.map((b) => `arn:aws:s3:::${b}/`) });
    }
    out.push({ FieldSelectors: fields });
  }
  return out;
}

export function trailRecord(stableId: string, opts: TrailOpts = {}): EvidenceRecord {
  const selectors = opts.selectors ?? "all";
  const material: Obj = {
    IsMultiRegionTrail: opts.multi_region ?? true,
    IsOrganizationTrail: opts.organization ?? true,
    LogFileValidationEnabled: opts.validation ?? true,
    IncludeGlobalServiceEvents: true,
    HomeRegion: opts.home_region ?? opts.region ?? REGION,
    ...(opts.status_read === false ? {} : { Status: { IsLogging: opts.logging ?? true } }),
  };
  if (opts.owner_account !== undefined) material.trail_owner_account = opts.owner_account;
  const bucket = opts.bucket_h === undefined ? BUCKET_H : opts.bucket_h;
  if (bucket !== null) material.S3BucketName_h = bucket;
  const cmk = opts.cmk_h === undefined ? CMK_ARN_H : opts.cmk_h;
  if (cmk !== null) material.KmsKeyId_h = cmk;
  if (opts.log_group === true) material.CloudWatchLogsLogGroupArn_h = LOG_GROUP_H;
  const advanced = advancedSelectors(selectors, opts.data_events);
  const basic = advanced === undefined ? basicSelector(selectors) : undefined;
  if (advanced !== undefined) material.AdvancedEventSelectors = advanced;
  if (basic !== undefined) {
    if (opts.data_events !== undefined && "basic_hashed" in opts.data_events) {
      basic[0] = { ...basic[0], DataResources: [{ Type: "AWS::S3::Object", Values_h: [h("arn:aws:s3:::")] }] };
    }
    material.EventSelectors = basic;
  }
  const volatile: Obj = {};
  const delivered = opts.delivered_minutes_ago === undefined ? 5 : opts.delivered_minutes_ago;
  if (delivered !== null && opts.status_read !== false) volatile.Status = { LatestDeliveryTime: minutesAgo(delivered) };
  if (opts.cwlogs_delivered_minutes_ago !== undefined && opts.cwlogs_delivered_minutes_ago !== null) {
    volatile.Status = {
      ...(volatile.Status as Obj | undefined),
      LatestCloudWatchLogsDeliveryTime: minutesAgo(opts.cwlogs_delivered_minutes_ago),
    };
  }
  if (opts.delivery_error !== undefined || opts.attempt_failed !== undefined) {
    volatile.Status = {
      ...(volatile.Status as Obj | undefined),
      ...(opts.delivery_error !== undefined ? { DeliveryErrorRecorded: opts.delivery_error } : {}),
      ...(opts.attempt_failed !== undefined ? { LastDeliveryAttemptFailed: opts.attempt_failed } : {}),
    };
  }
  return record({
    kind: "cloudtrail.trail",
    stableId,
    stableIdH: opts.arn_h ?? TRAIL_ARN_H,
    api: "cloudtrail:DescribeTrails",
    type: "AWS::CloudTrail::Trail",
    material,
    volatile,
    untrusted: opts.untrusted ?? { "material.Name": "STR#11" },
    assetClass: "audit_log",
    ...(opts.account !== undefined ? { account: opts.account } : {}),
    ...(opts.region !== undefined ? { region: opts.region } : {}),
  });
}

// ---- s3.bucket (the trail bucket, M1 slice ∪ the posture slice's fields) ----------------------------------

export interface BucketOpts {
  account?: string;
  region?: string;
  name?: string;
  pab?: boolean;
  versioning?: "Enabled" | "Suspended" | "absent";
  public?: boolean;
  // "vacuous": a source condition that binds nothing (IfExists operator on a `*` value); "acl_unconditioned": the
  // AWS-generated AclCheck read grant bare, the write grant pinned — the shape a real trail bucket carries.
  policy?: PolicyShape | "absent";
  logging?: boolean | "absent";
  lifecycle?: "absent" | "expire_short" | "expire_long" | "noncurrent_only" | "disabled_short";
  object_lock?: boolean;
  untrusted?: Record<string, string>;
  // Which s3 detail reads answered (run/pages/s3.ts Reads): all true by default; "none" is the refused bucket the
  // live estate carries (listing fields only); "unspelled" is a record from a build before Reads existed. A read
  // marked false drops the field the join would not have merged.
  reads?: "none" | "unspelled" | Partial<Record<BucketRead, boolean>>;
}

export type BucketRead =
  | "location"
  | "public_access_block"
  | "policy_status"
  | "policy"
  | "ownership_controls"
  | "acl"
  | "versioning";
const BUCKET_READS: readonly BucketRead[] = [
  "location",
  "public_access_block",
  "policy_status",
  "policy",
  "ownership_controls",
  "acl",
  "versioning",
];
const READ_FIELD: Record<BucketRead, string> = {
  location: "Location",
  public_access_block: "PublicAccessBlockConfiguration",
  policy_status: "PolicyStatus",
  policy: "Policy",
  ownership_controls: "Ownership",
  acl: "Acl",
  versioning: "Versioning",
};

const PAB_ON: Obj = {
  BlockPublicAcls: true,
  IgnorePublicAcls: true,
  BlockPublicPolicy: true,
  RestrictPublicBuckets: true,
};
const PAB_OFF: Obj = { ...PAB_ON, BlockPublicPolicy: false };

type PolicyShape = "conditioned" | "unconditioned" | "acl_unconditioned" | "pattern_unconditioned" | "vacuous";

function trailBucketPolicy(policy: PolicyShape): Obj {
  const pinned = [
    {
      op: "StringEquals",
      key: "aws:SourceArn",
      values: [h("arn:aws:cloudtrail:us-east-1:123456789012:trail/org-trail")],
    },
  ];
  const condition =
    policy === "conditioned" || policy === "acl_unconditioned" || policy === "pattern_unconditioned"
      ? pinned
      : policy === "vacuous"
        ? [{ op: "ArnLikeIfExists", key: "aws:SourceArn", values: ["*"] }]
        : [];
  return {
    Version: "2012-10-17",
    Statement: [
      {
        Effect: "Allow",
        Action: ["s3:GetBucketAcl"],
        Resource: [h(`arn:aws:s3:::${BUCKET_NAME}`)],
        Principal: { Service: ["cloudtrail.amazonaws.com"] },
        Condition: policy === "acl_unconditioned" ? [] : condition,
      },
      {
        Effect: "Allow",
        Action: ["s3:PutObject"],
        Resource: [`wild:${h(`arn:aws:s3:::${BUCKET_NAME}/AWSLogs/*`)}`],
        Principal: { Service: ["cloudtrail.amazonaws.com"] },
        Condition: condition,
      },
      // A second write grant spelled as a pattern, unconditioned: the put it covers is the same put.
      ...(policy === "pattern_unconditioned"
        ? [
            {
              Effect: "Allow",
              Action: ["s3:PutObj*"],
              Resource: [`wild:${h(`arn:aws:s3:::${BUCKET_NAME}/AWSLogs/*`)}`],
              Principal: { Service: ["cloudtrail.amazonaws.com"] },
              Condition: [],
            },
          ]
        : []),
    ],
  };
}

function bucketReads(opts: BucketOpts["reads"]): Obj | undefined {
  if (opts === "unspelled") return undefined;
  const out: Obj = {};
  for (const r of BUCKET_READS) out[r] = opts === "none" ? false : (opts?.[r] ?? true);
  return out;
}

export function trailBucketRecord(opts: BucketOpts = {}): EvidenceRecord {
  const name = opts.name ?? BUCKET_NAME;
  const material: Obj = {
    // run/pages/s3.ts spells the ARN; keyed, it is what a tamper event's resources[].arn_h names.
    Arn_h: h(`arn:aws:s3:::${name}`),
    CreationDate: "2025-01-01T00:00:00.000Z",
    PublicAccessBlockConfiguration: opts.pab === false ? PAB_OFF : PAB_ON,
    Ownership: "BucketOwnerEnforced",
    PolicyStatus: { IsPublic: opts.public === true },
    Location: opts.region ?? REGION,
  };
  const versioning = opts.versioning ?? "Enabled";
  if (versioning !== "absent") material.Versioning = { Status: versioning };
  const policy = opts.policy ?? "conditioned";
  if (policy !== "absent") material.Policy = trailBucketPolicy(policy);
  if (opts.public === true) {
    material.Policy = {
      Version: "2012-10-17",
      Statement: [
        { Effect: "Allow", Action: ["s3:GetObject"], Resource: ["*"], Principal: { Any: true }, Condition: [] },
      ],
    };
  }
  const logging = opts.logging ?? true;
  if (logging !== "absent") material.Logging = { Enabled: logging, TargetBucket_h: h("access-logs-123456789012") };
  switch (opts.lifecycle ?? "expire_long") {
    case "absent":
      break;
    case "expire_short":
      material.Lifecycle = { Rules: [{ Status: "Enabled", Expiration: { Days: 30 } }] };
      break;
    case "expire_long":
      material.Lifecycle = { Rules: [{ Status: "Enabled", Expiration: { Days: 730 } }] };
      break;
    case "noncurrent_only":
      material.Lifecycle = { Rules: [{ Status: "Enabled", NoncurrentVersionExpiration: { NoncurrentDays: 90 } }] };
      break;
    case "disabled_short":
      material.Lifecycle = { Rules: [{ Status: "Disabled", Expiration: { Days: 7 } }] };
      break;
  }
  if (opts.object_lock === true) material.ObjectLock = { ObjectLockEnabled: "Enabled" };
  const reads = bucketReads(opts.reads);
  if (reads !== undefined) {
    // A read that did not answer left nothing for the join to merge.
    for (const r of BUCKET_READS) if (reads[r] === false) delete material[READ_FIELD[r]];
    material.Reads = reads;
  }
  return record({
    kind: "s3.bucket",
    stableId: name,
    stableIdH: h(name),
    api: "s3:ListBuckets",
    type: "AWS::S3::Bucket",
    material,
    untrusted: opts.untrusted ?? { "material.Name": "STR#12" },
    ...(opts.account !== undefined ? { account: opts.account } : {}),
    ...(opts.region !== undefined ? { region: opts.region } : {}),
  });
}

// ---- kms.key -----------------------------------------------------------------------------------------------

export interface KeyOpts {
  account?: string;
  region?: string;
  arn_h?: KeyedHash;
  state?: "Enabled" | "Disabled" | "PendingDeletion";
  pending_days?: number;
}

export function cmkRecord(keyId: string, opts: KeyOpts = {}): EvidenceRecord {
  const state = opts.state ?? "Enabled";
  const material: Obj = {
    Arn_h: opts.arn_h ?? CMK_ARN_H,
    KeyUsage: "ENCRYPT_DECRYPT",
    KeySpec: "SYMMETRIC_DEFAULT",
    KeyState: state,
    Enabled: state === "Enabled",
    KeyManager: "CUSTOMER",
    Origin: "AWS_KMS",
    MultiRegion: false,
    CreationDate: "2025-01-01T00:00:00.000Z",
    RotationEnabled: true,
    AWSAccountId: opts.account ?? ACCOUNT,
  };
  if (state === "PendingDeletion") {
    material.DeletionDate = minutesAgo(-7 * 24 * 60);
    material.PendingDeletionWindowInDays = opts.pending_days ?? 7;
  }
  return record({
    kind: "kms.key",
    stableId: keyId,
    api: "kms:DescribeKey",
    type: "AWS::KMS::Key",
    material,
    untrusted: { "material.Description": "STR#13" },
    ...(opts.account !== undefined ? { account: opts.account } : {}),
    ...(opts.region !== undefined ? { region: opts.region } : {}),
  });
}

// ---- eks.cluster -------------------------------------------------------------------------------------------

export interface ClusterOpts {
  account?: string;
  region?: string;
  arn_h?: KeyedHash;
  audit?: boolean;
  authenticator?: boolean;
  // No `logging` block at all: the cluster was described without its logging section.
  logging_absent?: boolean;
}

export function eksClusterRecord(name: string, opts: ClusterOpts = {}): EvidenceRecord {
  const enabled: string[] = ["api"];
  const disabled: string[] = ["controllerManager", "scheduler"];
  ((opts.audit ?? true) ? enabled : disabled).push("audit");
  ((opts.authenticator ?? true) ? enabled : disabled).push("authenticator");
  const material: Obj = {
    arn_h: opts.arn_h ?? CLUSTER_ARN_H,
    version: "1.33",
    status: "ACTIVE",
    resourcesVpcConfig: { endpointPublicAccess: false, endpointPrivateAccess: true },
    accessConfig: { authenticationMode: "API_AND_CONFIG_MAP", bootstrapClusterCreatorAdminPermissions: false },
  };
  if (opts.logging_absent !== true) {
    material.logging = {
      clusterLogging: [
        { enabled: true, types: [...enabled].sort() },
        { enabled: false, types: [...disabled].sort() },
      ],
    };
  }
  return record({
    kind: "eks.cluster",
    stableId: `arn:aws:eks:${opts.region ?? REGION}:${opts.account ?? ACCOUNT}:cluster/${name}`,
    stableIdH: opts.arn_h ?? CLUSTER_ARN_H,
    api: "eks:DescribeCluster",
    type: "AWS::EKS::Cluster",
    material,
    untrusted: { "material.name": "STR#14" },
    ...(opts.account !== undefined ? { account: opts.account } : {}),
    ...(opts.region !== undefined ? { region: opts.region } : {}),
  });
}

// ---- guardduty.detector ------------------------------------------------------------------------------------

export interface DetectorOpts {
  account?: string;
  region?: string;
  id?: string;
  status?: "ENABLED" | "DISABLED";
  features?: Partial<Record<"s3" | "eks_audit" | "runtime" | "malware", boolean>>;
  // null = no administrator relationship at all.
  administrator?: { account: string; status: string } | null;
  destinations?: readonly { status: string }[];
  archive_filter?: boolean;
  untrusted?: Record<string, string>;
}

export function detectorRecord(opts: DetectorOpts = {}): EvidenceRecord {
  const f = { s3: true, eks_audit: true, runtime: true, malware: true, ...opts.features };
  const status = (on: boolean): string => (on ? "ENABLED" : "DISABLED");
  const material: Obj = {
    Status: opts.status ?? "ENABLED",
    FindingPublishingFrequency: "FIFTEEN_MINUTES",
    ServiceRole: "arn:aws:iam::aws:policy/aws-service-role/AmazonGuardDutyServiceRolePolicy",
    CreatedAt: "2025-01-01T00:00:00.000Z",
    Features: [
      { Name: "EBS_MALWARE_PROTECTION", Status: status(f.malware) },
      { Name: "EKS_AUDIT_LOGS", Status: status(f.eks_audit) },
      { Name: "RUNTIME_MONITORING", Status: status(f.runtime) },
      { Name: "S3_DATA_EVENTS", Status: status(f.s3) },
    ],
    Filters:
      opts.archive_filter === true ? [{ Action: "ARCHIVE", Rank: 1, FindingCriteria_sha256: sha256Hex("c") }] : [],
    IPSets: [],
    ThreatIntelSets: [],
    PublishingDestinations: (opts.destinations ?? []).map((d, i) => ({
      DestinationType: "S3",
      Status: d.status,
      DestinationArn_h: h(`arn:aws:s3:::findings-${i}`),
    })),
  };
  const admin = opts.administrator === undefined ? { account: OTHER_ACCOUNT, status: "Enabled" } : opts.administrator;
  if (admin !== null) material.Administrator = { AccountId: admin.account, RelationshipStatus: admin.status };
  return record({
    kind: "guardduty.detector",
    stableId: opts.id ?? DETECTOR_ID,
    api: "guardduty:GetDetector",
    type: "AWS::GuardDuty::Detector",
    material,
    volatile: { UpdatedAt: minutesAgo(30) },
    untrusted: opts.untrusted ?? {},
    ...(opts.account !== undefined ? { account: opts.account } : {}),
    ...(opts.region !== undefined ? { region: opts.region } : {}),
  });
}

// ---- orgs / iam anchors ------------------------------------------------------------------------------------

// The orgs cell runs once, under the delegated administrator's session: the hub account in this estate.
export function orgAccountRecord(id: string, collector = ACCOUNT): EvidenceRecord {
  return record({
    kind: "orgs.account",
    stableId: id,
    api: "organizations:ListAccounts",
    type: "AWS::Organizations::Account",
    material: { Id: id, Status: "ACTIVE", JoinedMethod: "CREATED" },
    untrusted: { "material.Name": "STR#15" },
    account: collector,
    region: "global",
  });
}

export function organizationRecord(
  management = OTHER_ACCOUNT,
  delegated: readonly string[] = [],
  collector = ACCOUNT,
): EvidenceRecord {
  return record({
    kind: "orgs.organization",
    stableId: "o-exampleorgid",
    api: "organizations:DescribeOrganization",
    type: "AWS::Organizations::Organization",
    material: {
      Id_h: h("o-exampleorgid"),
      MasterAccountId: management,
      FeatureSet: "ALL",
      DelegatedAdministrators: delegated.map((id) => ({ Id: id })),
    },
    account: collector,
    region: "global",
  });
}

export function passwordPolicyRecord(account = ACCOUNT): EvidenceRecord {
  return record({
    kind: "iam.password_policy",
    stableId: "account",
    api: "iam:GetAccountPasswordPolicy",
    type: "AWS::IAM::AccountPasswordPolicy",
    material: { Exists: true, MinimumPasswordLength: 14 },
    account,
    region: "global",
  });
}

// ---- tamper events ------------------------------------------------------------------------------------------

export interface TamperEventOpts {
  source?: string;
  resource?: { type: string; arn_h: KeyedHash } | null;
  request?: Record<string, RequestValue>;
  principal_h?: KeyedHash;
  is_deployer?: boolean;
  type?: EventRecord["principal"]["type"];
  in_org?: boolean;
  error_code?: string;
  account?: string;
  region?: string;
  time?: string;
  ua_class?: EventRecord["ua_class"];
  handle?: string;
}

const SOURCE_BY_EVENT: Readonly<Record<string, string>> = {
  StopLogging: "cloudtrail.amazonaws.com",
  DeleteTrail: "cloudtrail.amazonaws.com",
  UpdateTrail: "cloudtrail.amazonaws.com",
  PutEventSelectors: "cloudtrail.amazonaws.com",
  PutInsightSelectors: "cloudtrail.amazonaws.com",
  DisableKey: "kms.amazonaws.com",
  ScheduleKeyDeletion: "kms.amazonaws.com",
  PutBucketLifecycle: "s3.amazonaws.com",
  PutBucketLifecycleConfiguration: "s3.amazonaws.com",
  DeleteBucketPolicy: "s3.amazonaws.com",
  UpdateClusterConfig: "eks.amazonaws.com",
};

export function tamperEvent(name: string, opts: TamperEventOpts = {}): EventRecord {
  const base = event({
    name,
    source: opts.source ?? SOURCE_BY_EVENT[name] ?? "guardduty.amazonaws.com",
    ...(opts.principal_h !== undefined ? { principal_h: opts.principal_h } : {}),
    ...(opts.is_deployer !== undefined ? { is_deployer: opts.is_deployer } : {}),
    ...(opts.type !== undefined ? { type: opts.type } : {}),
    ...(opts.error_code !== undefined ? { error_code: opts.error_code } : {}),
    ...(opts.account !== undefined ? { account: opts.account } : {}),
    ...(opts.region !== undefined ? { region: opts.region } : {}),
    ...(opts.time !== undefined ? { time: opts.time } : {}),
    ...(opts.ua_class !== undefined ? { ua_class: opts.ua_class } : {}),
  });
  const resource = opts.resource === undefined ? { type: "AWS::CloudTrail::Trail", arn_h: TRAIL_ARN_H } : opts.resource;
  return {
    ...base,
    principal: {
      ...base.principal,
      in_org: opts.in_org ?? true,
      ...(opts.handle !== undefined ? { handle: opts.handle } : {}),
    },
    request: opts.request ?? {},
    resources: resource === null ? [] : [{ type: resource.type, arn_h: resource.arn_h, handle: nextHandle() }],
  };
}

// ---- estates ------------------------------------------------------------------------------------------------

// A representative estate as the phase-1 collectors deliver it: one org trail with its bucket (M1 s3 slice: no
// logging/lifecycle facts) and CMK, one EKS cluster, one GuardDuty detector, the org's account list.
export function referenceEvidence(): EvidenceRecord[] {
  return [
    trailRecord("org-trail"),
    trailBucketRecord({ logging: "absent", lifecycle: "absent" }),
    cmkRecord("11111111-2222-3333-4444-555555555555"),
    eksClusterRecord("reference-cluster"),
    detectorRecord(),
    organizationRecord(),
    orgAccountRecord(ACCOUNT),
    orgAccountRecord(OTHER_ACCOUNT),
    passwordPolicyRecord(),
  ];
}

// Every clause decidable and clean: the posture slice's bucket facts present, CloudWatch Logs delivered, one
// GenerateDataKey by the trail on its CMK inside the window.
export function healthyEvidence(clusterRegion = REGION): EvidenceRecord[] {
  return [
    trailRecord("org-trail", { log_group: true, cwlogs_delivered_minutes_ago: 3 }),
    trailBucketRecord({ object_lock: true }),
    cmkRecord("11111111-2222-3333-4444-555555555555"),
    eksClusterRecord("reference-cluster", { region: clusterRegion }),
    detectorRecord(),
    organizationRecord(),
    orgAccountRecord(ACCOUNT),
    orgAccountRecord(OTHER_ACCOUNT),
    passwordPolicyRecord(),
  ];
}

export function cmkUseEvent(): EventRecord {
  return tamperEvent("GenerateDataKey", {
    source: "kms.amazonaws.com",
    type: "AWSService",
    resource: { type: "AWS::KMS::Key", arn_h: CMK_ARN_H },
    principal_h: h("cloudtrail.amazonaws.com"),
  });
}

// (NA: no detector expected) and PASS, as an absence claim needs them (I1).
export function absenceControls(): ControlResult[] {
  return [control("C6", "NA"), control("C9", "PASS")];
}

export function twoRegionInput(overrides: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({
    controls: absenceControls(),
    receipts: [
      ...healthyReceipts(),
      receipt("cloudtrail-posture", { region: REGION2 }),
      receipt("cloudtrail-events", { region: REGION2 }),
      receipt("kms", { region: REGION2 }),
      receipt("ec2", { region: REGION2 }),
      receipt("rds", { region: REGION2 }),
      receipt("eks", { region: REGION2 }),
      receipt("guardduty", { region: REGION2 }),
    ],
    regions_by_account: { [ACCOUNT]: [REGION, REGION2] },
    ...overrides,
  });
}

// The serialised form (defaults unapplied): what tools/gen-rule-fixtures.ts writes and RuleFixture.parse reads.
export type RuleFixtureInput = z.input<typeof RuleFixture>;

export interface FixtureScenario {
  rel: string;
  fixture: RuleFixtureInput;
}

const USER_A = h("arn:aws:iam::123456789012:user/ops-a");
const ROLE_DEPLOYER = h("arn:aws:sts::123456789012:assumed-role/gitops-deployer/run-1");
const OUTSIDER = h("arn:aws:iam::999999999999:user/outsider");

export function tamperEvents(): EventRecord[] {
  return [
    tamperEvent("StopLogging", { principal_h: USER_A }),
    tamperEvent("StopLogging", { principal_h: USER_A, time: minutesAgo(90) }),
    tamperEvent("DeleteTrail", { principal_h: USER_A, error_code: "AccessDenied" }),
    tamperEvent("UpdateTrail", { principal_h: OUTSIDER, in_org: false, request: { isMultiRegionTrail: false } }),
    tamperEvent("PutEventSelectors", {
      principal_h: USER_A,
      request: {
        "eventSelectors.count": 1,
        "eventSelectors.readWriteType": "ReadOnly",
        "eventSelectors.includeManagementEvents": true,
      },
    }),
    tamperEvent("ScheduleKeyDeletion", {
      principal_h: USER_A,
      resource: { type: "AWS::KMS::Key", arn_h: CMK_ARN_H },
      request: { pendingWindowInDays: 7 },
    }),
    tamperEvent("DisableKey", { principal_h: USER_A, resource: { type: "AWS::KMS::Key", arn_h: OTHER_KEY_ARN_H } }),
    tamperEvent("PutBucketLifecycleConfiguration", {
      principal_h: ROLE_DEPLOYER,
      is_deployer: true,
      type: "AssumedRole",
      resource: { type: "AWS::S3::Bucket", arn_h: h(`arn:aws:s3:::${BUCKET_NAME}`) },
      request: { "lifecycle.rules": 1, "lifecycle.expirationDays": 30 },
    }),
    tamperEvent("UpdateClusterConfig", {
      principal_h: ROLE_DEPLOYER,
      is_deployer: true,
      type: "AssumedRole",
      region: REGION2,
      resource: { type: "AWS::EKS::Cluster", arn_h: CLUSTER_ARN_H },
      request: { "logging.count": 2 },
    }),
    tamperEvent("UpdateClusterConfig", {
      principal_h: ROLE_DEPLOYER,
      is_deployer: true,
      type: "AssumedRole",
      region: REGION2,
      resource: { type: "AWS::EKS::Cluster", arn_h: CLUSTER_ARN_H },
      request: { "resourcesVpcConfig.endpointPublicAccess": false },
    }),
    tamperEvent("UpdateDetector", { principal_h: USER_A, resource: null, request: { enable: false } }),
    tamperEvent("CreateFilter", { principal_h: USER_A, resource: null, request: { action: "ARCHIVE", rank: 1 } }),
    tamperEvent("ArchiveFindings", { principal_h: USER_A, resource: null, request: { "findingIds.count": 12 } }),
    tamperEvent("DisassociateFromAdministratorAccount", { principal_h: USER_A, resource: null }),
    // Insights switched off: none left.
    tamperEvent("PutInsightSelectors", {
      principal_h: USER_A,
      request: { dir_fields: true, "insightSelectors.count": 0 },
    }),
    tamperEvent("DeleteBucketPolicy", {
      principal_h: USER_A,
      resource: { type: "AWS::S3::Bucket", arn_h: h(`arn:aws:s3:::${BUCKET_NAME}`) },
    }),
    tamperEvent("UpdateFilter", { principal_h: USER_A, resource: null, request: { action: "ARCHIVE", rank: 1 } }),
    tamperEvent("CreateIPSet", { principal_h: USER_A, resource: null, request: { activate: true } }),
    tamperEvent("UpdateIPSet", { principal_h: USER_A, resource: null, request: { activate: true } }),
    tamperEvent("DeleteThreatIntelSet", { principal_h: USER_A, resource: null }),
    tamperEvent("DeletePublishingDestination", { principal_h: USER_A, resource: null }),
  ];
}

const T = {
  trail_not_logging: "CloudTrail trail not logging",
  cmk_state: "Trail KMS key disabled or pending deletion",
  bucket_versioning: "Trail bucket versioning not enabled",
  bucket_slice: "Trail bucket lifecycle and access logging unobserved",
  cmk_use: "Trail KMS key use unobserved",
  detector_absent: "GuardDuty detector absent in an enabled region",
  feature_off: "GuardDuty protection feature disabled",
  admin_out_of_org: "GuardDuty administrator outside the organization",
  eks_audit: "EKS audit logging disabled",
  eks_authenticator: "EKS authenticator logging disabled",
  stop_logging: "CloudTrail logging stopped or trail deleted",
  detector_changed: "GuardDuty detector changed",
  filter_changed: "GuardDuty finding filter created or changed",
  cmk_tamper: "Trail KMS key disabled or scheduled for deletion",
  bucket_tamper: "Trail bucket lifecycle or policy changed",
  insights_changed: "CloudTrail insight selectors changed",
  ipset_changed: "GuardDuty trusted IP set created or changed",
  threatintel_deleted: "GuardDuty threat intel set deleted",
  destination_deleted: "GuardDuty publishing destination deleted",
  detector_unobserved: "GuardDuty detector presence unobserved",
} as const;

export const V002_FIXTURES: readonly FixtureScenario[] = [
  {
    rel: "fixtures/rules/V-002/pos/trail-stopped-cmk-pending.json",
    fixture: {
      name: "org trail stopped, its CMK pending deletion, its bucket versioning suspended",
      rule_id: "V-002",
      kind: "positive",
      input: baseInput({
        evidence: [
          trailRecord("org-trail", { logging: false }),
          trailBucketRecord({ versioning: "Suspended", logging: "absent", lifecycle: "absent" }),
          cmkRecord("11111111-2222-3333-4444-555555555555", { state: "PendingDeletion" }),
          eksClusterRecord("reference-cluster"),
          detectorRecord(),
          organizationRecord(),
          orgAccountRecord(ACCOUNT),
          orgAccountRecord(OTHER_ACCOUNT),
          passwordPolicyRecord(),
        ],
      }),
      expect: {
        min_findings: 4,
        // The trail bucket is an audit log by structure: adds one to its HIGH floor.
        severities: {
          "check=trail_logging": "critical",
          "check=trail_cmk_state": "critical",
          "check=bucket_versioning": "critical",
        },
        facts: [
          { check: "trail_logging", is_logging: false },
          { check: "trail_cmk_state", key_state: "PendingDeletion" },
          { check: "bucket_versioning" },
          { check: "bucket_slice", unobserved_collector: "s3" },
          { check: "trail_cmk_use", unobserved_collector: "cloudtrail-events" },
        ],
        titles: [T.trail_not_logging, T.cmk_state, T.bucket_versioning, T.bucket_slice, T.cmk_use],
      },
    },
  },
  {
    rel: "fixtures/rules/V-002/pos/detection-gaps.json",
    fixture: {
      name: "detector absent in one region, S3 protection off and an out-of-org administrator; EKS audit logging off",
      rule_id: "V-002",
      kind: "positive",
      input: twoRegionInput({
        evidence: [
          ...healthyEvidence().filter((r) => r.kind !== "guardduty.detector" && r.kind !== "eks.cluster"),
          detectorRecord({
            features: { s3: false },
            administrator: { account: OUT_OF_ORG_ACCOUNT, status: "Enabled" },
          }),
          eksClusterRecord("reference-cluster", { audit: false, authenticator: false }),
        ],
        events: [cmkUseEvent()],
      }),
      expect: {
        severities: {
          "check=gd_detector_absent": "high",
          "check=gd_feature_off": "high",
          "check=gd_admin_out_of_org": "critical",
          "check=eks_audit_logging": "high",
          "check=eks_authenticator_logging": "high",
        },
        facts: [
          { check: "gd_detector_absent", absence_based: true },
          { check: "gd_feature_off", s3_data_events: false, eks_audit_logs: true },
          { check: "gd_admin_out_of_org" },
          { check: "eks_audit_logging", audit: false },
          { check: "eks_authenticator_logging", authenticator: false },
        ],
        titles: [T.detector_absent, T.feature_off, T.admin_out_of_org, T.eks_audit, T.eks_authenticator],
      },
    },
  },
  {
    rel: "fixtures/rules/V-002/pos/absence-guard-blocked.json",
    fixture: {
      name: "no detector page in two regions, C6 FAIL in one and a PARTIAL guardduty read in the other: never claimed absent",
      rule_id: "V-002",
      kind: "positive",
      input: twoRegionInput({
        evidence: healthyEvidence().filter((r) => r.kind !== "guardduty.detector"),
        events: [cmkUseEvent()],
        controls: [control("C6", "FAIL", { account: ACCOUNT, region: REGION }), control("C9", "PASS")],
        receipts: (twoRegionInput().receipts ?? []).map((r) =>
          r.collector === "guardduty" && r.region === REGION2
            ? receipt("guardduty", { region: REGION2, status: "PARTIAL", reason: "Throttled" })
            : r,
        ),
      }),
      expect: {
        findings: 2,
        unobserved: true,
        severities: { "check=gd_detector_unobserved": "high" },
        facts: [{ check: "gd_detector_unobserved", unobserved_collector: "run", detectors: 0 }],
        titles: [T.detector_unobserved],
      },
    },
  },
  {
    rel: "fixtures/rules/V-002/pos/tamper-events.json",
    fixture: {
      name: "tamper events on the trail, its CMK, its bucket, the detector and the cluster; a deployer session lowers nothing",
      rule_id: "V-002",
      kind: "positive",
      input: twoRegionInput({ evidence: healthyEvidence(REGION2), events: [cmkUseEvent(), ...tamperEvents()] }),
      expect: {
        severities: {
          "event=StopLogging": "critical",
          "event=DeleteTrail": "critical",
          "event=UpdateTrail": "critical",
          "event=PutEventSelectors": "critical",
          // A trail or its bucket is an audit log: adds one to the HIGH floors.
          "event=PutInsightSelectors": "critical",
          "event=ScheduleKeyDeletion": "critical",
          "event=PutBucketLifecycleConfiguration": "critical",
          "event=DeleteBucketPolicy": "critical",
          "event=UpdateClusterConfig": "high",
          "event=UpdateDetector": "critical",
          "event=CreateFilter": "critical",
          "event=UpdateFilter": "critical",
          "event=CreateIPSet": "high",
          "event=UpdateIPSet": "high",
          "event=DeleteThreatIntelSet": "high",
          "event=DeletePublishingDestination": "high",
          "event=ArchiveFindings": "high",
          "event=DisassociateFromAdministratorAccount": "critical",
        },
        facts: [
          { event: "StopLogging", events: 1, target: "trail", succeeded: true },
          { event: "DeleteTrail", succeeded: false },
          { event: "UpdateTrail", in_org: false, multi_region_off: true },
          { event: "PutInsightSelectors", target: "trail" },
          { event: "ScheduleKeyDeletion", target: "trail_cmk" },
          { event: "PutBucketLifecycleConfiguration", target: "trail_bucket", by_deployer: true, expiration_days: 30 },
          { event: "DeleteBucketPolicy", target: "trail_bucket", succeeded: true },
          { event: "UpdateClusterConfig", target: "eks_cluster", by_deployer: true, events: 1 },
          { event: "UpdateDetector", enable: false, target: "detector" },
          { event: "UpdateFilter", action: "ARCHIVE", target: "detector" },
          { event: "CreateIPSet", activate: true },
          { event: "UpdateIPSet", activate: true },
          { event: "DeleteThreatIntelSet", target: "detector" },
          { event: "DeletePublishingDestination", target: "detector" },
        ],
        titles: [
          T.stop_logging,
          "CloudTrail refused an attempt to stop logging or delete a trail",
          T.insights_changed,
          T.cmk_tamper,
          T.bucket_tamper,
          T.detector_changed,
          T.filter_changed,
          T.ipset_changed,
          T.threatintel_deleted,
          T.destination_deleted,
        ],
      },
    },
  },
  {
    rel: "fixtures/rules/V-002/neg/healthy-estate.json",
    fixture: {
      name: "every clause decidable and clean; a DisableKey on a key that is not the trail CMK is not this rule's",
      rule_id: "V-002",
      kind: "negative",
      input: baseInput({
        evidence: healthyEvidence(REGION2),
        events: [
          cmkUseEvent(),
          tamperEvent("DisableKey", {
            principal_h: USER_A,
            resource: { type: "AWS::KMS::Key", arn_h: OTHER_KEY_ARN_H },
          }),
          tamperEvent("UpdateClusterConfig", {
            principal_h: USER_A,
            region: REGION2,
            resource: { type: "AWS::EKS::Cluster", arn_h: CLUSTER_ARN_H },
            request: { "resourcesVpcConfig.endpointPublicAccess": false },
          }),
        ],
      }),
      expect: { findings: 0 },
    },
  },
  {
    rel: "fixtures/rules/V-002/empty/posture-receipt-failed.json",
    fixture: {
      name: "cloudtrail-posture FAILED: the rule is UNOBSERVED, never clean",
      rule_id: "V-002",
      kind: "empty",
      input: baseInput({
        evidence: healthyEvidence().filter((r) => r.kind !== "cloudtrail.trail"),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-posture"),
          receipt("cloudtrail-posture", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];
