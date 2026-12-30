import { z } from "zod";
import type {
  AttckId,
  CollectorId,
  EventRecord,
  EvidenceCitation,
  EvidenceKind,
  EvidenceRecord,
  Exposure,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  Region,
  RegionOrGlobal,
  Sev,
  SourceRef,
  TemplateId,
  Token,
} from "../../model/index.js";
import {
  CloudTrailSource,
  EVENT_FAMILIES,
  fingerprintFor,
  KeyedHash as KeyedHashSchema,
  Region as RegionSchema,
  ruleMajor,
  sevRank,
  sha256Hex,
} from "../../model/index.js";
import { type CutDirection, requestDirection } from "../../normalise/direction.js";
import { priorTrails, type TrailProof } from "../../normalise/trail.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { gateChecks, HELD_MAX_AGE_HOURS } from "../checks.js";
import { conditionKey, parseConditions, restrictingCondition } from "../conditions.js";
import { isVerifiedTrue, verified, verifiedValue } from "../facts/index.js";
import { factKey } from "../facts/scope.js";
import { policyView } from "../posture/V-015.js";
import { actionCovers } from "../shared/glob.js";
import { requestTitles } from "../shared/request-titles.js";
import type { CheckDecl, Rule, RuleCtx, RuleNeed, RunInfo, ScopeRef } from "../types.js";

// V-002 Audit-logging & detection posture/tamper (aws LG-01..07,-13; H12).
const RULE_ID = "V-002";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = [
  "aws LG-01",
  "aws LG-02",
  "aws LG-03",
  "aws LG-04",
  "aws LG-05",
  "aws LG-06",
  "aws LG-07",
  "aws K8-13",
  "CIS 3.3",
  "H12",
];
const BAND: [Sev, Sev] = ["high", "critical"];
const CWLOGS_ABSENT_TITLE = "Trail has no CloudWatch Logs destination";
export const CONFIG_ABSENT_TITLE = "AWS Config has no customer-managed recorder";
// bound, applied to the trail's own delivery times.
export const FRESH_MINUTES = 60;
// An enabled expiration below this on the trail bucket deletes audit logs inside any review horizon.
const TRAIL_RETENTION_MIN_DAYS = 365;
const CLOUDTRAIL_SERVICE = "cloudtrail.amazonaws.com";
// The action that lets CloudTrail deliver into the bucket: the write grant is the one a source condition must bind. The
// AWS-generated AclCheck statement (s3:GetBucketAcl) is a read and is counted apart, never graded.
const PUT_OBJECT_ACTION = "s3:putobject";
const TRAIL_BUCKET_ACTIONS = [
  "s3:GetObject",
  "s3:ListBucket",
  "s3:PutObject",
  "s3:DeleteObject",
  "s3:DeleteObjectVersion",
  "s3:PutBucketPolicy",
  "s3:DeleteBucketPolicy",
  "s3:PutBucketAcl",
  "s3:PutLifecycleConfiguration",
] as const;
// Lower-case, as rules/conditions.ts compares keys.
const SOURCE_CONDITION_KEYS: ReadonlySet<string> = new Set(["aws:sourcearn", "aws:sourceaccount"]);
const CMK_TEMPLATE: TemplateId = "R-11";
const GD_RUNTIME_FEATURES: ReadonlySet<string> = new Set(["RUNTIME_MONITORING", "EKS_RUNTIME_MONITORING"]);
const CMK_USE_EVENTS: ReadonlySet<string> = new Set(
  EVENT_FAMILIES.sign.filter((n) => n !== "Sign" && n !== "GetPublicKey"),
);

const LOGGING_DISABLED: readonly AttckId[] = ["T1562.008", "T1685.002"];
const DEFENSE_TOOL: readonly AttckId[] = ["T1562.001"];

interface CheckSpec {
  title: string;
  floor: Sev;
  source: SourceRef;
  attck: readonly AttckId[];
}

export const CHECKS = {
  trail_coverage: {
    title: "No multi-region trail covers the account",
    floor: "critical",
    source: "aws LG-01",
    attck: LOGGING_DISABLED,
  },
  trail_coverage_unobserved: {
    title: "Multi-region trail coverage unobserved",
    floor: "high",
    source: "aws LG-01",
    attck: [],
  },
  org_trail: {
    title: "No multi-region organization trail",
    floor: "high",
    source: "aws LG-01",
    attck: LOGGING_DISABLED,
  },
  org_trail_unobserved: {
    title: "Organization trail requirement unobserved",
    floor: "high",
    source: "aws LG-01",
    attck: [],
  },
  trail_logging: {
    title: "CloudTrail trail not logging",
    floor: "critical",
    source: "aws LG-01",
    attck: LOGGING_DISABLED,
  },
  trail_validation: {
    title: "CloudTrail log file validation disabled",
    floor: "high",
    source: "aws LG-02",
    attck: LOGGING_DISABLED,
  },
  trail_management_events: {
    title: "CloudTrail management events not fully recorded",
    floor: "high",
    source: "aws LG-03",
    attck: LOGGING_DISABLED,
  },
  trail_selectors_unobserved: {
    title: "CloudTrail event selectors unobserved",
    floor: "high",
    source: "aws LG-03",
    attck: [],
  },
  trail_delivery: {
    title: "CloudTrail delivery stale beyond 60 min",
    floor: "high",
    source: "aws LG-01",
    attck: LOGGING_DISABLED,
  },
  trail_delivery_unobserved: {
    title: "CloudTrail delivery unobserved",
    floor: "high",
    source: "aws LG-01",
    attck: [],
  },
  trail_cwlogs: {
    title: "Trail CloudWatch Logs delivery is stale",
    floor: "high",
    source: "aws LG-04",
    attck: LOGGING_DISABLED,
  },
  trail_cwlogs_unobserved: {
    title: "Trail CloudWatch Logs delivery decision unobserved",
    floor: "high",
    source: "aws LG-04",
    attck: [],
  },
  trail_data_events: {
    title: "S3 data events not recorded for a sensitive bucket",
    floor: "high",
    source: "aws LG-05",
    attck: LOGGING_DISABLED,
  },
  trail_data_events_unobserved: {
    title: "S3 data-event coverage undecidable",
    floor: "high",
    source: "aws LG-05",
    attck: [],
  },
  trail_cmk_state: {
    title: "Trail KMS key disabled or pending deletion",
    floor: "critical",
    source: "aws LG-06",
    attck: LOGGING_DISABLED,
  },
  trail_cmk_unresolved: { title: "Trail KMS key unobserved", floor: "high", source: "aws LG-06", attck: [] },
  trail_cmk_use: { title: "Trail KMS key use unobserved", floor: "high", source: "aws LG-06", attck: [] },
  bucket_unresolved: { title: "Trail bucket unobserved", floor: "high", source: "aws LG-06", attck: [] },
  bucket_pab: {
    title: "Trail bucket public access block incomplete",
    floor: "high",
    source: "aws LG-06",
    attck: ["T1530"],
  },
  bucket_versioning: {
    title: "Trail bucket versioning not enabled",
    floor: "high",
    source: "aws LG-06",
    attck: ["T1485"],
  },
  bucket_public: { title: "Trail bucket policy public", floor: "high", source: "aws LG-06", attck: ["T1530"] },
  bucket_policy_condition: {
    title: "Trail bucket policy missing or grants CloudTrail without a source condition",
    floor: "high",
    source: "aws LG-06",
    attck: ["T1530"],
  },
  bucket_logging: {
    title: "Trail bucket access logging disabled",
    floor: "high",
    source: "aws LG-06",
    attck: LOGGING_DISABLED,
  },
  bucket_lifecycle: {
    title: "Trail bucket lifecycle expires audit logs early",
    floor: "high",
    source: "aws LG-06",
    attck: ["T1485"],
  },
  bucket_slice: {
    title: "Trail bucket lifecycle and access logging unobserved",
    floor: "high",
    source: "aws LG-06",
    attck: [],
  },
  eks_audit_logging: {
    title: "EKS audit logging disabled",
    floor: "high",
    source: "aws K8-13",
    attck: LOGGING_DISABLED,
  },
  eks_authenticator_logging: {
    title: "EKS authenticator logging disabled",
    floor: "medium",
    source: "aws K8-13",
    attck: LOGGING_DISABLED,
  },
  eks_logging_unobserved: {
    title: "EKS control-plane logging unobserved",
    floor: "high",
    source: "aws K8-13",
    attck: [],
  },
  gd_detector_absent: {
    title: "GuardDuty detector absent in an enabled region",
    floor: "high",
    source: "aws LG-07",
    attck: DEFENSE_TOOL,
  },
  gd_detector_unobserved: {
    title: "GuardDuty detector presence unobserved",
    floor: "high",
    source: "aws LG-07",
    attck: [],
  },
  config_recorder_off: {
    title: "AWS Config recorder is stopped",
    floor: "medium",
    source: "CIS 3.3",
    attck: [],
  },
  gd_disabled: { title: "GuardDuty detector disabled", floor: "critical", source: "aws LG-07", attck: DEFENSE_TOOL },
  gd_feature_off: {
    title: "GuardDuty protection feature disabled",
    floor: "high",
    source: "aws LG-07",
    attck: DEFENSE_TOOL,
  },
  gd_admin_out_of_org: {
    title: "GuardDuty administrator outside the organization",
    floor: "high",
    source: "aws LG-07",
    attck: DEFENSE_TOOL,
  },
  gd_admin_relationship: {
    title: "GuardDuty administrator relationship not enabled",
    floor: "high",
    source: "aws LG-07",
    attck: DEFENSE_TOOL,
  },
  gd_not_delegated: {
    title: "GuardDuty account not a member of the organization administrator",
    floor: "high",
    source: "aws LG-07",
    attck: DEFENSE_TOOL,
  },
  gd_admin_org_unobserved: {
    title: "GuardDuty administrator membership unobserved",
    floor: "high",
    source: "aws LG-07",
    attck: [],
  },
  gd_destination_failing: {
    title: "GuardDuty publishing destination failing",
    floor: "high",
    source: "aws LG-07",
    attck: DEFENSE_TOOL,
  },
  gd_destination_owner_unobserved: {
    title: "GuardDuty publishing destination owner unobserved",
    floor: "high",
    source: "aws LG-07",
    attck: [],
  },
  ev_trail_stop: {
    title: "CloudTrail logging stopped or trail deleted",
    floor: "critical",
    source: "aws LG-01",
    attck: LOGGING_DISABLED,
  },
  ev_trail_update: {
    title: "CloudTrail trail configuration changed",
    floor: "high",
    source: "aws LG-01",
    attck: LOGGING_DISABLED,
  },
  ev_trail_selectors: {
    title: "CloudTrail event selectors changed",
    floor: "high",
    source: "aws LG-03",
    attck: LOGGING_DISABLED,
  },
  ev_trail_insights: {
    title: "CloudTrail insight selectors changed",
    floor: "high",
    source: "aws LG-03",
    attck: LOGGING_DISABLED,
  },
  ev_cmk: {
    title: "Trail KMS key disabled or scheduled for deletion",
    floor: "critical",
    source: "aws LG-06",
    attck: LOGGING_DISABLED,
  },
  ev_cmk_unresolved: {
    title: "Key tamper event on an unobserved trail set",
    floor: "high",
    source: "aws LG-06",
    attck: [],
  },
  ev_bucket: {
    title: "Trail bucket lifecycle or policy changed",
    floor: "high",
    source: "aws LG-06",
    attck: ["T1485"],
  },
  ev_bucket_unresolved: {
    title: "Trail bucket tamper event target unresolved",
    floor: "high",
    source: "aws LG-06",
    attck: [],
  },
  ev_eks_logging: {
    title: "EKS control-plane logging configuration changed",
    floor: "high",
    source: "aws K8-13",
    attck: LOGGING_DISABLED,
  },
  ev_detector: { title: "GuardDuty detector changed", floor: "high", source: "aws LG-07", attck: DEFENSE_TOOL },
  ev_filter: {
    title: "GuardDuty finding filter created or changed",
    floor: "high",
    source: "aws LG-07",
    attck: DEFENSE_TOOL,
  },
  ev_ipset: {
    title: "GuardDuty trusted IP set created or changed",
    floor: "high",
    source: "aws LG-07",
    attck: DEFENSE_TOOL,
  },
  ev_threatintel: {
    title: "GuardDuty threat intel set deleted",
    floor: "high",
    source: "aws LG-07",
    attck: DEFENSE_TOOL,
  },
  ev_destination: {
    title: "GuardDuty publishing destination deleted",
    floor: "high",
    source: "aws LG-07",
    attck: DEFENSE_TOOL,
  },
  ev_disassociate: {
    title: "GuardDuty account disassociated from its administrator",
    floor: "critical",
    source: "aws LG-07",
    attck: DEFENSE_TOOL,
  },
  ev_archive: { title: "GuardDuty findings archived", floor: "high", source: "aws LG-07", attck: DEFENSE_TOOL },
} as const satisfies Record<string, CheckSpec>;
export type CheckId = keyof typeof CHECKS;

// The tamper checks read by which way the call went (normalise/direction.ts). A call that cuts keeps its check's title,
// floor and text; one that only switched something on or widened it is told as that, at INFO; one whose direction its
// fields do not carry says so, at the check's floor.
export const DIRECTED_TITLES: Readonly<Partial<Record<CheckId, { readonly on?: string; readonly open: string }>>> = {
  ev_trail_update: { on: "CloudTrail trail setting switched on", open: "CloudTrail trail change not read in full" },
  ev_trail_selectors: { open: "CloudTrail event selector change not read in full" },
  ev_trail_insights: { on: "CloudTrail insights switched on", open: "CloudTrail insight change not read in full" },
  ev_eks_logging: {
    on: "EKS control-plane logging switched on",
    open: "EKS control-plane logging change not read in full",
  },
  ev_detector: { on: "GuardDuty protection switched on", open: "GuardDuty detector change not read in full" },
  ev_ipset: {
    on: "GuardDuty trusted list made inactive",
    open: "GuardDuty trusted list change not read in full",
  },
};

// An entity set trusts domain names as well as addresses; an IP set addresses alone.
export const ENTITY_SET_TITLE = "GuardDuty trusted entity set created or changed";
const ENTITY_SET_EVENTS: ReadonlySet<string> = new Set(["CreateTrustedEntitySet", "UpdateTrustedEntitySet"]);
const BUCKET_ACCESS_TITLE = "Trail bucket access settings changed";
const BUCKET_ACCESS_EVENTS: ReadonlySet<string> = new Set([
  "PutBucketAcl",
  "PutBucketPublicAccessBlock",
  "DeleteBucketPublicAccessBlock",
]);
// Who may reach a bucket is read under the exposure family, for every bucket: this rule judges the trail's alone.
const BUCKET_EXPOSURE_EVENTS = ["PutBucketPolicy", ...BUCKET_ACCESS_EVENTS];

function directedTitle(check: CheckId, direction: CutDirection | undefined, event: string): string {
  const t = DIRECTED_TITLES[check];
  if (check === "ev_bucket" && BUCKET_ACCESS_EVENTS.has(event)) return BUCKET_ACCESS_TITLE;
  if (t === undefined || direction === undefined || direction === "cut")
    return ENTITY_SET_EVENTS.has(event) ? ENTITY_SET_TITLE : CHECKS[check].title;
  return direction === "unresolved" ? t.open : (t.on ?? t.open);
}

// ---- material shapes (normalise/kinds.ts output) ----

const Bool = z.boolean().optional();
const DataResource = z.looseObject({ Type: z.string().optional(), Values_h: z.array(KeyedHashSchema).optional() });
const BasicSelector = z.looseObject({
  ReadWriteType: z.enum(["ReadOnly", "WriteOnly", "All"]).optional(),
  IncludeManagementEvents: Bool,
  ExcludeManagementEventSources: z.array(z.string()).optional(),
  DataResources: z.array(DataResource).optional(),
});
const SelectorValues = z.array(z.string()).optional();
const FieldSelector = z.looseObject({
  Field: z.string().optional(),
  Equals: SelectorValues,
  StartsWith: SelectorValues,
  EndsWith: SelectorValues,
  NotEquals: SelectorValues,
  NotStartsWith: SelectorValues,
  NotEndsWith: SelectorValues,
});

function excludes(f: z.infer<typeof FieldSelector>): boolean {
  return Boolean(f.NotEquals?.length || f.NotStartsWith?.length || f.NotEndsWith?.length);
}
const AdvancedSelector = z.looseObject({ FieldSelectors: z.array(FieldSelector).optional() });
export const TrailMaterial = z.looseObject({
  HomeRegion: z.string().optional(),
  // The account in the trail's ARN; absent on a record from a build before it was spelled: read as this account's.
  trail_owner_account: z.string().optional(),
  IsMultiRegionTrail: Bool,
  IsOrganizationTrail: Bool,
  LogFileValidationEnabled: Bool,
  S3BucketName_h: KeyedHashSchema.optional(),
  KmsKeyId_h: KeyedHashSchema.optional(),
  CloudWatchLogsLogGroupArn_h: KeyedHashSchema.optional(),
  Status: z.looseObject({ IsLogging: Bool }).optional(),
  EventSelectors: z.array(BasicSelector).optional(),
  AdvancedEventSelectors: z.array(AdvancedSelector).optional(),
});
export type TrailMaterial = z.infer<typeof TrailMaterial>;
const TrailVolatile = z.looseObject({
  Status: z
    .looseObject({
      LatestDeliveryTime: z.string().optional(),
      LatestCloudWatchLogsDeliveryTime: z.string().optional(),
      DeliveryErrorRecorded: Bool,
      LastDeliveryAttemptFailed: Bool,
    })
    .optional(),
});

const Principal = z.looseObject({ Any: Bool, Service: z.array(z.string()).optional() });
const Statement = z.looseObject({
  Effect: z.enum(["Allow", "Deny"]).optional(),
  Principal: Principal.optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Condition: z.array(z.unknown()).optional(),
});
const LifecycleRule = z.looseObject({
  Status: z.enum(["Enabled", "Disabled"]).optional(),
  Expiration: z.looseObject({ Days: z.number().optional() }).optional(),
});
const BucketMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  PublicAccessBlockConfiguration: z
    .looseObject({
      BlockPublicAcls: Bool,
      IgnorePublicAcls: Bool,
      BlockPublicPolicy: Bool,
      RestrictPublicBuckets: Bool,
    })
    .optional(),
  Versioning: z.looseObject({ Status: z.enum(["Enabled", "Suspended"]).optional() }).optional(),
  PolicyStatus: z.looseObject({ IsPublic: Bool }).optional(),
  Policy: z.looseObject({ Statement: z.array(Statement).optional() }).optional(),
  Logging: z.looseObject({ Enabled: Bool }).optional(),
  Lifecycle: z.looseObject({ Rules: z.array(LifecycleRule).optional() }).optional(),
  // Which s3 detail reads the API answered (run/pages/s3.ts); absent on a record from a build before it was spelled.
  Reads: z
    .looseObject({
      public_access_block: Bool,
      policy_status: Bool,
      policy: Bool,
      versioning: Bool,
    })
    .optional(),
});
type BucketMaterial = z.infer<typeof BucketMaterial>;

const KeyMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  KeyState: z.string().optional(),
  Enabled: Bool,
  PendingDeletionWindowInDays: z.number().optional(),
});

const ClusterLogging = z.looseObject({ enabled: Bool, types: z.array(z.string()).optional() });
const ClusterMaterial = z.looseObject({
  logging: z.looseObject({ clusterLogging: z.array(ClusterLogging).optional() }).optional(),
});

const Feature = z.looseObject({ Name: z.string().optional(), Status: z.enum(["ENABLED", "DISABLED"]).optional() });
const Destination = z.looseObject({ Status: z.string().optional() });
const DetectorMaterial = z.looseObject({
  Status: z.enum(["ENABLED", "DISABLED"]).optional(),
  Features: z.array(Feature).optional(),
  Administrator: z
    .looseObject({ AccountId: z.string().optional(), RelationshipStatus: z.string().optional() })
    .optional(),
  PublishingDestinations: z.array(Destination).optional(),
});

const OrgAccountMaterial = z.looseObject({ Id: z.string().optional() });

// ---- run context ----

type CloudTrailSourceValue = z.infer<typeof CloudTrailSource>;

// cloudtrail.source decides whether CloudWatch Logs delivery is required (auto/cwlogs) or declined (lookup). A run
// that did not say (a fixture without the field) leaves the clause UNOBSERVED, never a daily finding on an estate that
// declined delivery.
function cloudtrailSource(run: RunInfo): CloudTrailSourceValue | undefined {
  return CloudTrailSource.safeParse(run.cloudtrail_source).success ? run.cloudtrail_source : undefined;
}

// ---- view ----

interface Trail {
  record: EvidenceRecord;
  m: TrailMaterial;
  multi: boolean;
  org: boolean;
  logging: boolean;
}

// One trail, however many Regions and accounts read it: DescribeTrails with shadow trails lists a multi-region trail in
// every Region, an organization trail in every member too. Its posture is judged once, from `subject`; the copies are
// evidence of coverage and of each Region's own delivery.
interface TrailGroup {
  subject: Trail;
  copies: Trail[];
}

function statusRead(t: Trail): boolean {
  return t.m.Status?.IsLogging !== undefined;
}

// Read in the trail's home Region; a record that names no home Region is taken as read there.
function atHome(t: Trail): boolean {
  return t.m.HomeRegion === undefined || t.record.source.region === t.m.HomeRegion;
}

// The account that read the record owns the trail. Unspelled: as before the owner was read, this account's.
function ownedHere(t: Trail): boolean {
  return t.m.trail_owner_account === undefined || t.m.trail_owner_account === t.record.source.account;
}

function ownerOf(t: Trail): string {
  return t.m.trail_owner_account ?? t.record.source.account;
}

// A trail's lag is judged in its home Region: whether any copy read there answered its status.
function homeJudged(g: TrailGroup): boolean {
  return g.copies.some((c) => statusRead(c) && atHome(c));
}

// The subject: a copy whose status was read, the owner's before a member's, the home Region's before another, then by
// account and Region so the choice never depends on read order.
function subjectRank(t: Trail): string {
  const bit = (b: boolean) => (b ? "0" : "1");
  return `${bit(statusRead(t))}${bit(ownedHere(t))}${bit(atHome(t))}|${t.record.source.account}|${t.record.source.region}`;
}

function groupTrails(trails: readonly Trail[]): TrailGroup[] {
  const byH = new Map<KeyedHash, Trail[]>();
  for (const t of trails) {
    const key = t.record.resource.stable_id_h;
    byH.set(key, [...(byH.get(key) ?? []), t]);
  }
  return [...byH.values()].map((copies) => {
    const ranked = [...copies].sort((a, b) => (subjectRank(a) < subjectRank(b) ? -1 : 1));
    return { subject: ranked[0] as Trail, copies: ranked };
  });
}

interface View {
  // Every copy read, one per account and Region.
  trails: Trail[];
  // One per trail.
  groups: TrailGroup[];
  trailsByH: Map<KeyedHash, Trail>;
  bucketsByH: Map<KeyedHash, EvidenceRecord>;
  // Buckets by their keyed ARN (run/pages/s3.ts spells it): what an event's resources[].arn_h names.
  bucketsByArnH: Map<KeyedHash, EvidenceRecord>;
  // Every bucket a trail delivers to, by stable id hash.
  trailBucketHashes: Set<KeyedHash>;
  keysByArnH: Map<KeyedHash, EvidenceRecord>;
  clustersByH: Map<KeyedHash, EvidenceRecord>;
  detectorsByScope: Map<string, EvidenceRecord[]>;
  detectors: EvidenceRecord[];
  // null: the orgs collector delivered no account list this run.
  orgAccounts: Set<string> | null;
  organization: EvidenceRecord | undefined;
  orgsOk: boolean;
  noOrganization: boolean;
  anchors: Map<string, EvidenceRecord>;
  accounts: string[];
}

const scopeKey = (account: string, region: string) => factKey("guardduty.detector", account, region, "");

function buildView(ctx: RuleCtx): View {
  const trails: Trail[] = [];
  for (const record of ctx.snapshot.byKind("cloudtrail.trail")) {
    const parsed = TrailMaterial.safeParse(record.material);
    if (!parsed.success) continue;
    const m = parsed.data;
    trails.push({
      record,
      m,
      multi: m.IsMultiRegionTrail === true,
      org: m.IsOrganizationTrail === true,
      logging: m.Status?.IsLogging === true,
    });
  }
  // An event names a trail by its ARN: the last copy read answers for it, as before copies were grouped, so an event
  // finding keeps the identity it had.
  const trailsByH = new Map<KeyedHash, Trail>(trails.map((t) => [t.record.resource.stable_id_h, t]));
  const bucketsByH = new Map<KeyedHash, EvidenceRecord>();
  const bucketsByArnH = new Map<KeyedHash, EvidenceRecord>();
  for (const r of ctx.snapshot.byKind("s3.bucket")) {
    bucketsByH.set(r.resource.stable_id_h, r);
    const m = BucketMaterial.safeParse(r.material);
    if (m.success && m.data.Arn_h !== undefined) bucketsByArnH.set(m.data.Arn_h, r);
  }
  const trailBucketHashes = new Set(
    trails.flatMap((t) => (t.m.S3BucketName_h === undefined ? [] : [t.m.S3BucketName_h])),
  );
  const keysByArnH = new Map<KeyedHash, EvidenceRecord>();
  for (const r of ctx.snapshot.byKind("kms.key")) {
    const m = KeyMaterial.safeParse(r.material);
    if (m.success && m.data.Arn_h !== undefined) keysByArnH.set(m.data.Arn_h, r);
  }
  const clustersByH = new Map<KeyedHash, EvidenceRecord>();
  for (const r of ctx.snapshot.byKind("eks.cluster")) clustersByH.set(r.resource.stable_id_h, r);
  const detectors = [...ctx.snapshot.byKind("guardduty.detector")];
  const detectorsByScope = new Map<string, EvidenceRecord[]>();
  for (const r of detectors) {
    const key = scopeKey(r.source.account, r.source.region);
    detectorsByScope.set(key, [...(detectorsByScope.get(key) ?? []), r]);
  }
  const orgsReceipts = ctx.coverage.receiptsFor("orgs");
  const orgsOk = orgsReceipts.length > 0 && orgsReceipts.every((r) => r.status === "OK");
  const noOrganization =
    orgsReceipts.length > 0 && orgsReceipts.every((r) => r.status === "SKIPPED" && r.reason === "NoOrganization");
  const orgAccountRecords = ctx.snapshot.byKind("orgs.account");
  const orgAccounts =
    orgAccountRecords.length === 0
      ? null
      : new Set(
          orgAccountRecords.flatMap((r) => {
            const m = OrgAccountMaterial.safeParse(r.material);
            return m.success && m.data.Id !== undefined ? [m.data.Id] : [];
          }),
        );
  const anchors = new Map<string, EvidenceRecord>();
  // An absence claim cites the account's anchor page: its Organizations entry when the orgs collector answered OK (I9:
  // a page from a scope without a usable receipt cannot be cited), else an IAM account-level page.
  if (orgsOk) {
    for (const r of orgAccountRecords) {
      const m = OrgAccountMaterial.safeParse(r.material);
      if (m.success && m.data.Id !== undefined && !anchors.has(m.data.Id)) anchors.set(m.data.Id, r);
    }
  }
  for (const kind of ["iam.password_policy", "iam.credential_report"] as const) {
    for (const r of ctx.snapshot.byKind(kind)) if (!anchors.has(r.source.account)) anchors.set(r.source.account, r);
  }
  return {
    trails,
    groups: groupTrails(trails),
    trailsByH,
    bucketsByH,
    bucketsByArnH,
    trailBucketHashes,
    keysByArnH,
    clustersByH,
    detectorsByScope,
    detectors,
    orgAccounts,
    organization: ctx.snapshot.byKind("orgs.organization")[0],
    orgsOk,
    noOrganization,
    anchors,
    accounts: Object.keys(ctx.coverage.regions_by_account).sort(),
  };
}

// ---- receipts ----

function scopeOk(ctx: RuleCtx, collector: CollectorId, account: string, region: string): boolean {
  const receipts = ctx.coverage.receiptsFor(collector, account).filter((r) => r.region === region);
  return receipts.length > 0 && receipts.every((r) => r.status === "OK");
}

// Every enabled region of the account read OK by the collector (I4 for a per-account absence claim).
function accountRegionsOk(ctx: RuleCtx, collector: CollectorId, account: string): boolean {
  const regions = ctx.coverage.regions_by_account[account] ?? [];
  return regions.length > 0 && regions.every((region) => scopeOk(ctx, collector, account, region));
}

// What I1 will re-check on an absence claim at `scope`: every need of the rule OK there (an account-granular
// collector's one receipt vouches for its regions), no declared gap over the kind the claim is about — the trail bucket
// left unread by the allowlist says nothing about whether a multi-region trail or a detector exists — and no declared
// control FAIL or missing.
function absenceBlocker(ctx: RuleCtx, rule: Rule, scope: ScopeRef, absenceOf: EvidenceKind): string | null {
  for (const need of rule.needs) {
    const status = ctx.coverage.needStatus(need, scope);
    if (status !== "OK") return `${need.replace("ev:", "events ")} receipt ${status}`;
  }
  if (ctx.coverage.declaredUnread(absenceOf, scope)) return `${absenceOf} declared unread`;
  for (const id of rule.controls ?? []) {
    const status = ctx.coverage.controlStatus(id, scope);
    if (status === "FAIL" || status === "ABSENT") return `control ${id} ${status}`;
  }
  return null;
}

// An absence claim cites the account's anchor page by its identity only, so an unrelated change on that page (a
// credential-report row, a password-policy edit) never lapses a suppression bound to the claim.
function anchorFields(anchor: EvidenceRecord): FieldPath[] {
  return anchor.kind === "orgs.account" ? ["material.Id"] : [];
}

// ---- finding builders ----

type KeyedBy = "record" | "scope" | "bucket" | "event";

interface StateSpec {
  check: CheckId;
  subject: EvidenceRecord;
  fields: FieldPath[];
  facts: Facts;
  keyedBy?: KeyedBy;
  account?: string;
  region?: RegionOrGlobal;
  resources?: EvidenceRecord[];
  // The subject's resource class, when the rule knows it by structure (the trail bucket is an audit log).
  subjectClass?: FindingResource["asset_class"];
  extra?: EvidenceCitation[];
  exposure?: Exposure;
  unobserved?: CollectorId | "run";
  note?: string;
  remediation?: TemplateId;
  s3Delivered?: true;
  // A statement of what this account cannot see, graded INFO under its own title (ELSEWHERE_TITLES).
  elsewhere?: true;
}

// A trail another account owns (an organization trail read from a member): its CloudWatch Logs delivery is configured
// in that account and cannot be read from this one. The check keeps its identity; the title says which gap it is.
export const ELSEWHERE_TITLES = {
  trail_cwlogs_unobserved: "Trail CloudWatch Logs delivery set in the trail's owning account",
} satisfies Partial<Record<CheckId, string>>;

// These retain each predicate's lifecycle identity while describing only a gap in observation.
export const BUCKET_UNOBSERVED_TITLES = {
  bucket_pab: "Trail bucket public access block not checked",
  bucket_versioning: "Trail bucket versioning not checked",
  bucket_public: "Trail bucket policy public access not checked",
  bucket_policy_condition: "Trail bucket policy source condition not checked",
} satisfies Partial<Record<CheckId, string>>;

function floorOf(check: CheckId): Sev {
  const floor = CHECKS[check].floor;
  return sevRank(floor) < sevRank(BAND[0]) ? BAND[0] : floor;
}

function conditionKeys(
  check: CheckId,
  keyedBy: KeyedBy,
  f: { account: string; region?: string; facts: Facts; eid?: string },
): string[] {
  switch (keyedBy) {
    case "scope":
      return [check, f.account, f.region ?? "-"];
    case "bucket":
      return [check, `b:${String(f.facts.bucket_digest ?? "")}`];
    case "event":
      return [
        `ev:${String(f.facts.event ?? "")}`,
        `p:${String(f.facts.principal_h ?? "")}`,
        `t:${String(f.facts.target_key ?? "")}`,
        // Each call by anyone but a deployment identity is its own finding: a repeat is never folded into an open one.
        ...(f.facts.by_deployer === true ? [] : [`e:${f.eid ?? ""}`]),
        // A deployment identity's calls are grouped, so a row of them that switched something on, or whose direction is
        // unread, is its own finding beside a cut on the same target. Anyone else's row is one call already: its key
        // stays the one it always had, so a row filed before direction was read is never filed new again.
        ...(f.facts.by_deployer === true && (f.facts.direction === "not_cut" || f.facts.direction === "unresolved")
          ? [`d:${f.facts.direction}`]
          : []),
        // Nor does a deployment identity's refused call stand for one that went through: the refused row is the marked
        // one, so a call that succeeded keeps the identity it always had.
        ...(f.facts.by_deployer === true && f.facts.succeeded === false ? ["o:refused"] : []),
      ];
    case "record":
      return [check, f.eid ?? ""];
  }
}

function stateFinding(rule: Rule, ctx: RuleCtx, spec: StateSpec): Finding {
  const keyedBy = spec.keyedBy ?? "record";
  const account = spec.account ?? spec.subject.source.account;
  const region =
    spec.region ?? (keyedBy === "record" && !spec.check.startsWith("bucket_") ? spec.subject.source.region : undefined);
  const facts: Facts = { ...spec.facts, check: spec.check, keyed_by: keyedBy };
  if (spec.unobserved !== undefined) facts.unobserved_collector = spec.unobserved;
  const check = CHECKS[spec.check];
  // A trail bucket left unread, or what another account owns: a statement of a gap, graded INFO under its own title.
  const infoGap = spec.unobserved !== undefined && (spec.check.startsWith("bucket_") || spec.elsewhere === true);
  const streamingOff = spec.check === "trail_cwlogs" && facts.log_group === false;
  const optionalOff = spec.check === "gd_feature_off" && facts.eks_audit_logs === true;
  const idle = optionalOff && facts.optional_workloads === "none";
  const configOff = spec.check === "config_recorder_off";
  const grade = infoGap ? "info" : (streamingOff && spec.s3Delivered) || configOff ? "medium" : idle ? "low" : null;
  const prov = {
    source: spec.subject.kind,
    kind: "evidence" as const,
    observed_at: spec.subject.observed_at,
    refs: [spec.subject.eid],
  };
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: grade ?? floorOf(spec.check),
    ceiling:
      grade ??
      (spec.check === "trail_coverage_unobserved" || spec.check === "gd_detector_absent" ? check.floor : BAND[1]),
    band: rule.band,
    internet: ctx.facts.reach.internet(spec.exposure?.internet === true, prov.source, prov.observed_at, prov.refs),
    externalPrincipal: ctx.facts.reach.externalPrincipal(
      spec.exposure?.external_principal === true,
      prov.source,
      prov.observed_at,
      prov.refs,
    ),
    basis: [verified("environment", `check:${spec.check}`, grade ?? floorOf(spec.check), prov)],
  });
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: conditionKeys(spec.check, keyedBy, {
      account,
      ...(region !== undefined ? { region } : {}),
      facts,
      eid: spec.subject.eid,
    }),
    // A trail that stopped logging is the one posture check the hourly run reads: there it is an hourly observation,
    // closed by the window like any log finding; the daily run keeps it as posture.
    mode: spec.check === "trail_logging" && ctx.run.profile === "log" ? "log" : "state",
    title: infoGap
      ? spec.elsewhere === true
        ? (ELSEWHERE_TITLES[spec.check as keyof typeof ELSEWHERE_TITLES] ?? check.title)
        : (BUCKET_UNOBSERVED_TITLES[spec.check as keyof typeof BUCKET_UNOBSERVED_TITLES] ?? check.title)
      : streamingOff
        ? CWLOGS_ABSENT_TITLE
        : configOff && facts.recording_state === "absent"
          ? CONFIG_ABSENT_TITLE
          : check.title,
    account,
    ...(region !== undefined ? { region } : {}),
    resources: (spec.resources ?? [spec.subject]).map((r) =>
      r === spec.subject && spec.subjectClass !== undefined
        ? { ...resourceOf(r), asset_class: spec.subjectClass }
        : resourceOf(r),
    ),
    evidence: [cite(spec.subject, spec.fields), ...(spec.extra ?? [])],
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: grade !== null ? [] : [...check.attck], sources: [check.source] },
    exposure: graded.exposure,
    ...(spec.note !== undefined ? { coverage_note: spec.note } : {}),
    ...(spec.remediation !== undefined ? { remediation: spec.remediation } : {}),
  });
  return spec.unobserved === undefined ? f : { ...f, state: "UNOBSERVED" };
}

function minutesSince(now: string, iso: string | undefined): number | null {
  if (iso === undefined) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  return Math.max(0, Math.floor((Date.parse(now) - t) / 60_000));
}

// One record per trail: the copies other Regions and accounts read are the same trail.
function subjects(view: View): Trail[] {
  return view.groups.map((g) => g.subject);
}

function distinct(trails: readonly Trail[]): number {
  return new Set(trails.map((t) => t.record.resource.stable_id_h)).size;
}

// ---- trail coverage (per account) ----

function coverageFindings(rule: Rule, ctx: RuleCtx, view: View): Finding[] {
  const out: Finding[] = [];
  for (const account of view.accounts) {
    const own = view.trails.filter((t) => t.record.source.account === account);
    const multi = own.filter((t) => t.multi);
    if (multi.some((t) => t.logging)) continue;
    const unread = multi.find((t) => t.m.Status?.IsLogging === undefined);
    if (unread !== undefined) {
      out.push(
        stateFinding(rule, ctx, {
          check: "trail_coverage_unobserved",
          subject: unread.record,
          account,
          keyedBy: "scope",
          fields: ["material.IsMultiRegionTrail", "material.IsOrganizationTrail"],
          facts: { multi_region_trails: distinct(multi) },
          unobserved: "cloudtrail-posture",
          note: "A multi-region trail is present. Its logging status could not be confirmed.",
        }),
      );
    }
    // A confirmed stop has its own trail_logging finding.
    if (multi.length > 0 || !accountRegionsOk(ctx, "cloudtrail-posture", account)) continue;
    const anchor = view.anchors.get(account);
    if (anchor === undefined) continue;
    const blocker = absenceBlocker(ctx, rule, { account }, "cloudtrail.trail");
    const facts: Facts = {
      own_trails: own.length,
      multi_region_trails: 0,
      org_trails: subjects(view).filter((t) => t.org).length,
    };
    out.push(
      stateFinding(rule, ctx, {
        check: blocker === null ? "trail_coverage" : "trail_coverage_unobserved",
        subject: anchor,
        fields: anchorFields(anchor),
        keyedBy: "scope",
        account,
        resources: own.map((t) => t.record),
        extra: own.map((t) => cite(t.record, ["material.IsMultiRegionTrail", "material.Status.IsLogging"])),
        facts: blocker === null ? { ...facts, absence_based: true, absence_of: "cloudtrail.trail" } : facts,
        ...(blocker === null ? {} : { unobserved: "run" as const, note: `absence claim blocked: ${blocker}` }),
      }),
    );
  }
  return out;
}

// ---- organization trail (once) ----

function orgTrailFindings(rule: Rule, ctx: RuleCtx, view: View): Finding[] {
  if (view.noOrganization) return [];
  // Structural: a multi-region org trail exists; whether it logs is trail_logging's (one defect, one finding).
  const orgTrails = subjects(view).filter((t) => t.org);
  if (orgTrails.some((t) => t.multi)) return [];
  const hub = ctx.run.hub_account;
  const facts: Facts = { org_trails: orgTrails.length, multi_region_org_trails: 0 };
  const extra = orgTrails.map((t) =>
    cite(t.record, ["material.IsOrganizationTrail", "material.IsMultiRegionTrail", "material.Status.IsLogging"]),
  );
  if (!view.orgsOk || view.organization === undefined) {
    const anchor = view.anchors.get(hub);
    if (anchor === undefined) return [];
    return [
      stateFinding(rule, ctx, {
        check: "org_trail_unobserved",
        subject: anchor,
        fields: anchorFields(anchor),
        keyedBy: "scope",
        account: hub,
        resources: orgTrails.map((t) => t.record),
        extra,
        facts,
        unobserved: "orgs",
        note: "organization membership not read this run",
      }),
    ];
  }
  return [
    stateFinding(rule, ctx, {
      check: "org_trail",
      subject: view.organization,
      fields: ["material.MasterAccountId"],
      keyedBy: "scope",
      account: hub,
      resources: orgTrails.map((t) => t.record),
      extra,
      facts,
    }),
  ];
}

// ---- per-trail posture ----

type Side = "read" | "write";
const SIDES: readonly Side[] = ["read", "write"];

// The management calls one advanced selector records whole: both sides, or the one its readOnly field names. Any other
// field narrows it.
function advancedSides(s: z.infer<typeof AdvancedSelector>): readonly Side[] {
  const fields = s.FieldSelectors ?? [];
  const exact = (f: z.infer<typeof FieldSelector>): boolean =>
    !excludes(f) && !f.StartsWith?.length && !f.EndsWith?.length;
  if (!fields.some((f) => f.Field === "eventCategory")) return [];
  let sides = SIDES;
  for (const f of fields) {
    if (!exact(f)) return [];
    if (f.Field === "eventCategory" && f.Equals?.includes("Management")) continue;
    if (f.Field !== "readOnly") return [];
    sides = sides.filter((side) => f.Equals?.includes(String(side === "read")));
  }
  return sides;
}

function basicSides(s: z.infer<typeof BasicSelector>): readonly Side[] {
  if (s.IncludeManagementEvents !== true || s.ExcludeManagementEventSources?.length) return [];
  if (s.ReadWriteType === "All") return SIDES;
  return s.ReadWriteType === "ReadOnly" ? ["read"] : s.ReadWriteType === "WriteOnly" ? ["write"] : [];
}

// The management calls a trail records with no source left out, over all its selectors; null when they were not read.
function managementSides(m: TrailMaterial): ReadonlySet<Side> | null {
  const advanced = m.AdvancedEventSelectors ?? [];
  if (advanced.length > 0) return new Set(advanced.flatMap(advancedSides));
  return m.EventSelectors === undefined ? null : new Set(m.EventSelectors.flatMap(basicSides));
}

// Whether `other` records wherever `g` does: it logs in every Region, and for the organization, or for the one account
// `g` belongs to. An organization trail covers an account that lists it.
function recordsBeside(other: TrailGroup, g: TrailGroup): boolean {
  const t = other.subject;
  if (other === g || !t.logging || !t.multi) return false;
  const { org } = g.subject;
  const account = ownerOf(g.subject);
  if (org) return t.org && ownerOf(t) === account;
  return t.org ? other.copies.some((c) => c.record.source.account === account) : ownerOf(t) === account;
}

type ManagementCoverage = "full" | "partial" | "unobserved";

// What the trail and those beside it record together: a second trail kept for data events is no gap.
function managementCoverage(g: TrailGroup, groups: readonly TrailGroup[]): ManagementCoverage {
  const own = managementSides(g.subject.m);
  if (own === null) return "unobserved";
  const recorded = new Set(own);
  for (const other of groups) {
    if (recordsBeside(other, g)) for (const side of managementSides(other.subject.m) ?? []) recorded.add(side);
  }
  return SIDES.every((side) => recorded.has(side)) ? "full" : "partial";
}

interface Delivery {
  // The copies whose staleness is evidence of a fault: the home Region stale, or a Region that recorded one.
  flagged: { t: Trail; lag: number | null }[];
  faultRegions: number;
  // Copies away from home with nothing delivered within the bound and no error recorded: context, never a finding.
  quietRegions: number;
}

// Each copy's delivery times are its own Region's (GetTrailStatus answers for one Region). An idle Region delivers
// nothing because it has nothing to deliver; the home Region carries the global-service events and is never idle long.
function deliveryOf(g: TrailGroup, now: string): Delivery {
  const flagged: Delivery["flagged"] = [];
  const faulted = new Set<string>();
  const quiet = new Set<string>();
  for (const t of g.copies) {
    if (!statusRead(t) || !t.logging) continue;
    const volatile = TrailVolatile.safeParse(t.record.volatile);
    const status = volatile.success ? volatile.data.Status : undefined;
    const lag = minutesSince(now, status?.LatestDeliveryTime);
    if (lag !== null && lag < FRESH_MINUTES) continue;
    const fault = status?.DeliveryErrorRecorded === true || status?.LastDeliveryAttemptFailed === true;
    const region = `${t.record.source.account}/${t.record.source.region}`;
    if (fault) faulted.add(region);
    if (atHome(t) || fault) flagged.push({ t, lag });
    else quiet.add(region);
  }
  return { flagged, faultRegions: faulted.size, quietRegions: quiet.size };
}

function trailFindings(rule: Rule, ctx: RuleCtx, view: View): Finding[] {
  const out: Finding[] = [];
  const now = ctx.clock.now;
  for (const g of view.groups) {
    const t = g.subject;
    if (!(t.multi || t.org)) continue;
    const record = t.record;
    if (t.m.Status?.IsLogging === undefined) continue;
    if (!t.logging) {
      out.push(
        stateFinding(rule, ctx, {
          check: "trail_logging",
          subject: record,
          fields: ["material.Status.IsLogging"],
          facts: { is_logging: false, multi_region: t.multi, organization_trail: t.org },
        }),
      );
      continue;
    }
    if (t.m.LogFileValidationEnabled !== true) {
      out.push(
        stateFinding(rule, ctx, {
          check: "trail_validation",
          subject: record,
          fields: ["material.LogFileValidationEnabled"],
          facts: { validation: false },
        }),
      );
    }
    const management = managementCoverage(g, view.groups);
    if (management === "unobserved") {
      out.push(
        stateFinding(rule, ctx, {
          check: "trail_selectors_unobserved",
          subject: record,
          fields: ["material.EventSelectors", "material.AdvancedEventSelectors"],
          facts: {},
          unobserved: "cloudtrail-posture",
          note: "GetEventSelectors not read for this trail",
        }),
      );
    } else if (management === "partial") {
      out.push(
        stateFinding(rule, ctx, {
          check: "trail_management_events",
          subject: record,
          fields: ["material.EventSelectors", "material.AdvancedEventSelectors"],
          facts: { management_events: "partial" },
        }),
      );
    }
    const volatile = TrailVolatile.safeParse(record.volatile);
    const status = volatile.success ? volatile.data.Status : undefined;
    const delivery = deliveryOf(g, now);
    if (delivery.flagged.length > 0) {
      const lags = delivery.flagged.map((d) => d.lag);
      const lag = lags.includes(null) ? null : Math.max(...lags.filter((l): l is number => l !== null));
      const faultFields: FieldPath[] = [
        "volatile.Status.LatestDeliveryTime",
        "volatile.Status.DeliveryErrorRecorded",
        "volatile.Status.LastDeliveryAttemptFailed",
      ];
      out.push(
        stateFinding(rule, ctx, {
          check: "trail_delivery",
          subject: record,
          fields: ["volatile.Status.LatestDeliveryTime"],
          extra: delivery.flagged.filter((d) => d.t !== t).map((d) => cite(d.t.record, faultFields)),
          facts: {
            delivery_lag_minutes: lag ?? -1,
            delivered: lag !== null,
            ...(delivery.faultRegions > 0 ? { fault_regions: delivery.faultRegions } : {}),
            ...(delivery.quietRegions > 0 ? { quiet_regions: delivery.quietRegions } : {}),
          },
        }),
      );
    } else if (!homeJudged(g)) {
      out.push(deliveryUnobserved(rule, ctx, t, delivery.quietRegions));
    }
    const s3Lag = minutesSince(now, status?.LatestDeliveryTime);
    const s3Delivered = t.logging && delivery.flagged.length === 0 && s3Lag !== null && s3Lag < FRESH_MINUTES;
    out.push(
      ...cwlogsFindings(rule, ctx, view, g, minutesSince(now, status?.LatestCloudWatchLogsDeliveryTime), s3Delivered),
    );
  }
  return out;
}

// No copy was read in the trail's home Region, where its lag is judged, and no Region recorded a fault: whether it
// delivers on time is undecided, said once for the trail with the home Region and why it went unread.
function deliveryUnobserved(rule: Rule, ctx: RuleCtx, t: Trail, quietRegions: number): Finding {
  const home = t.m.HomeRegion ?? t.record.source.region;
  // The Regions scanned in this trail's own account: another account's read of that Region says nothing of it.
  const scanned = ctx.coverage
    .receiptsFor("cloudtrail-posture", t.record.source.account)
    .some((r) => r.region === home && r.status !== "SKIPPED");
  return stateFinding(rule, ctx, {
    check: "trail_delivery_unobserved",
    subject: t.record,
    fields: ["material.HomeRegion", "volatile.Status.LatestDeliveryTime"],
    facts: {
      home_region: home,
      home_read: scanned ? "unread" : "outside_scan",
      ...(quietRegions > 0 ? { quiet_regions: quietRegions } : {}),
    },
    unobserved: "cloudtrail-posture",
    note: scanned
      ? `The status of this trail could not be read in its home Region ${home}, where its delivery is judged.`
      : `This trail has its home in ${home}, outside the Regions this scan reads, and its delivery is judged only there.`,
  });
}

function cwlogsFindings(
  rule: Rule,
  ctx: RuleCtx,
  view: View,
  g: TrailGroup,
  cwLag: number | null,
  s3Delivered: boolean,
): Finding[] {
  const t = g.subject;
  const logGroup = t.m.CloudWatchLogsLogGroupArn_h !== undefined;
  if (logGroup && cwLag !== null && cwLag < FRESH_MINUTES) return [];
  const source = cloudtrailSource(ctx.run);
  if (source === "lookup") return [];
  const fields: FieldPath[] = [
    "material.CloudWatchLogsLogGroupArn_h",
    "volatile.Status.LatestCloudWatchLogsDeliveryTime",
  ];
  const facts: Facts = {
    code: !logGroup ? "CWLOGS_ABSENT" : cwLag === null ? "CWLOGS_UNREAD" : "CWLOGS_STALE",
    log_group: logGroup,
    cwlogs_lag_minutes: cwLag ?? -1,
  };
  // An organization trail another account owns: its log group and the role that writes to it are that account's, and
  // a member reads neither. Nothing here can say whether it delivers, so it is said once, as what cannot be seen.
  const owner = t.m.trail_owner_account;
  if (!ownedHere(t) && owner !== undefined) {
    // The owner is in this scan and listed the trail, but its status there went unread (else its copy would be the
    // subject): the owner is told its own trail's delivery is undecided, and no member is told it is judged there.
    const ownerCopy = view.accounts.includes(owner) ? g.copies.find(ownedHere) : undefined;
    if (ownerCopy !== undefined) {
      return [
        stateFinding(rule, ctx, {
          check: "trail_cwlogs_unobserved",
          subject: ownerCopy.record,
          fields,
          facts: { ...facts, owner_account: owner },
          unobserved: "cloudtrail-posture",
          note: "The status of this trail could not be read in its own account, so its delivery to CloudWatch Logs is undecided.",
        }),
      ];
    }
    return [
      stateFinding(rule, ctx, {
        check: "trail_cwlogs_unobserved",
        subject: t.record,
        fields: ["material.trail_owner_account", ...fields],
        facts: { ...facts, owner_account: owner },
        unobserved: "cloudtrail-posture",
        elsewhere: true,
        note: view.accounts.includes(owner)
          ? `This organization trail belongs to account ${owner}, which is in this scan but whose trails were not read this run. Its delivery to CloudWatch Logs is configured there.`
          : `This organization trail belongs to account ${owner}. Its delivery to CloudWatch Logs is configured in that account and is not visible from this one.`,
      }),
    ];
  }
  if (source === undefined) {
    return [
      stateFinding(rule, ctx, {
        check: "trail_cwlogs_unobserved",
        subject: t.record,
        fields,
        facts,
        unobserved: "run",
        note: "cloudtrail.source not carried by the run context",
      }),
    ];
  }
  if (logGroup && cwLag === null) {
    return [
      stateFinding(rule, ctx, {
        check: "trail_cwlogs_unobserved",
        subject: t.record,
        fields,
        facts: { ...facts, source },
        unobserved: "cloudtrail-posture",
        note: "The trail has a CloudWatch Logs destination. Its latest delivery time could not be confirmed.",
      }),
    ];
  }
  const deliversToS3 = !logGroup && s3Delivered;
  return [
    stateFinding(rule, ctx, {
      check: "trail_cwlogs",
      subject: t.record,
      fields: deliversToS3 ? [...fields, "material.Status.IsLogging", "volatile.Status.LatestDeliveryTime"] : fields,
      facts: { ...facts, source },
      ...(deliversToS3
        ? { s3Delivered: true, note: "CloudTrail was logging and recently delivered audit events to S3." }
        : {}),
    }),
  ];
}

// ---- S3 data events for assets.sensitive_buckets ----

type DataCoverage = "yes" | "no" | "undecidable";

// The object calls on one bucket an advanced selector records whole: both sides, or the one its readOnly field names. A
// field this does not understand (eventName, eventSource, a user identity) narrows the selector, so it covers neither.
function advancedDataSides(s: z.infer<typeof AdvancedSelector>, names: (arn: string) => boolean): readonly Side[] {
  const fields = s.FieldSelectors ?? [];
  if (!["eventCategory", "resources.type"].every((name) => fields.some((f) => f.Field === name))) return [];
  let sides = SIDES;
  for (const f of fields) {
    if (excludes(f) || f.EndsWith?.length) return [];
    if (f.Field === "resources.ARN") {
      // A prefix takes in the bucket's objects. An exact value is one ARN, and an object's is never the bucket's.
      if (f.Equals?.length || !f.StartsWith?.some(names)) return [];
      continue;
    }
    if (f.StartsWith?.length) return [];
    if (f.Field === "eventCategory" && f.Equals?.includes("Data")) continue;
    if (f.Field === "resources.type" && f.Equals?.includes("AWS::S3::Object")) continue;
    if (f.Field !== "readOnly") return [];
    sides = sides.filter((side) => f.Equals?.includes(String(side === "read")));
  }
  return sides;
}

// Basic selector values are keyed-hashed by the kind spec: which buckets they name cannot be read here, only which side
// of the object calls they could record.
function basicDataSides(s: z.infer<typeof BasicSelector>): readonly Side[] {
  if (!s.DataResources?.some((d) => d.Type === "AWS::S3::Object" && (d.Values_h ?? []).length > 0)) return [];
  return s.ReadWriteType === "ReadOnly" ? ["read"] : s.ReadWriteType === "WriteOnly" ? ["write"] : SIDES;
}

type Directory = Pick<View, "orgAccounts" | "orgsOk">;

interface Place {
  readonly account: string;
  readonly region: string;
}

// Whether a trail records the calls of one account in one Region: every Region or its home one, and its owner's account
// or, for an organization trail, each account of the organization. Null when the organization's accounts were not all
// read, this one is not among those that were, and no copy of the trail was seen in it.
function recordsAt(g: TrailGroup, at: Place, { orgAccounts, orgsOk }: Directory): boolean | null {
  const t = g.subject;
  if (!t.multi && (t.m.HomeRegion ?? t.record.source.region) !== at.region) return false;
  const owner = ownerOf(t);
  if (owner === at.account) return true;
  if (!t.org) return false;
  if (g.copies.some((c) => c.record.source.account === at.account)) return true;
  if (orgAccounts === null) return null;
  if (orgAccounts.has(owner) && orgAccounts.has(at.account)) return true;
  return orgsOk ? false : null;
}

// Where the bucket's calls are recorded: its own account and Region, or every one the run plans where either is not
// known.
function bucketPlaces(ctx: RuleCtx, bucket: EvidenceRecord | undefined): Place[] {
  const location = RegionSchema.safeParse(bucket?.material.Location);
  const account = bucket?.source.account;
  if (account !== undefined && location.success) return [{ account, region: location.data }];
  return Object.entries(ctx.coverage.regions_by_account)
    .filter(([a]) => account === undefined || a === account)
    .flatMap(([a, regions]) => regions.map((region) => ({ account: a, region })));
}

// Whether the logging trails that record this place together record the bucket's object reads and its object writes. One
// side alone is not coverage: a trail of writes says nothing of what was read out.
function coverageAt(
  trails: readonly TrailGroup[],
  at: Place,
  directory: Directory,
  names: (value: string) => boolean,
): DataCoverage {
  const read = new Set<Side>();
  const possible = new Set<Side>();
  for (const g of trails) {
    const records = recordsAt(g, at, directory);
    if (records === false) continue;
    const { m } = g.subject;
    const sure = records === true ? read : possible;
    for (const s of m.AdvancedEventSelectors ?? []) for (const side of advancedDataSides(s, names)) sure.add(side);
    for (const s of m.EventSelectors ?? []) for (const side of basicDataSides(s)) possible.add(side);
  }
  if (SIDES.every((side) => read.has(side))) return "yes";
  return SIDES.every((side) => read.has(side) || possible.has(side)) ? "undecidable" : "no";
}

function dataEventCoverage(
  trails: readonly TrailGroup[],
  places: readonly Place[],
  directory: Directory,
  bucket: string,
  hash: KeyedHash | undefined,
): DataCoverage {
  const names = (value: string): boolean => {
    if (hash !== undefined && value === `bucket:${hash}`) return true;
    // Earlier records kept literal ARNs.
    return /^arn:[a-z0-9-]+:s3:::([^/]+)\/?$/.exec(value)?.[1] === bucket;
  };
  const each = new Set(places.map((at) => coverageAt(trails, at, directory, names)));
  return each.size === 1 ? ([...each][0] as DataCoverage) : "undecidable";
}

function dataEventFindings(rule: Rule, ctx: RuleCtx, view: View): Finding[] {
  const buckets = ctx.policy.policy.assets.sensitive_buckets;
  const trails = view.groups.filter((g) => g.subject.logging);
  const logging = trails.map((g) => g.subject);
  if (buckets.length === 0 || logging.length === 0) return [];
  const out: Finding[] = [];
  const fields: FieldPath[] = ["material.EventSelectors", "material.AdvancedEventSelectors"];
  buckets.forEach((bucket, i) => {
    const hash = ctx.policy.sensitive_buckets_h[i];
    const places = bucketPlaces(ctx, hash === undefined ? undefined : view.bucketsByH.get(hash));
    const coverage = dataEventCoverage(trails, places, view, bucket, hash);
    if (coverage === "yes") return;
    const first = logging[0] as Trail;
    const facts: Facts = {
      bucket_digest: sha256Hex(bucket).slice(0, 32),
      sensitive_bucket_index: i,
      trails: logging.length,
    };
    const common = {
      subject: first.record,
      fields,
      keyedBy: "bucket" as const,
      account: ctx.run.hub_account,
      resources: [],
      extra: logging.slice(1).map((t) => cite(t.record, fields)),
    };
    if (coverage === "undecidable") {
      out.push(
        stateFinding(rule, ctx, {
          check: "trail_data_events_unobserved",
          ...common,
          facts,
          ...(places.length === 1
            ? {
                unobserved: "cloudtrail-posture",
                note: "the buckets a basic selector names, or the accounts of an organization trail, could not be read",
              }
            : {
                unobserved: "s3",
                note: "the account or Region of the bucket was not read, and trails differ between them",
              }),
        }),
      );
    } else {
      out.push(
        stateFinding(rule, ctx, { check: "trail_data_events", ...common, facts: { ...facts, data_events: false } }),
      );
    }
  });
  return out;
}

// ---- trail bucket ----

type BucketRead = "pab" | "policy" | "versioning";
const READ_FIELDS: Record<BucketRead, FieldPath> = {
  pab: "material.PublicAccessBlockConfiguration",
  policy: "material.Policy",
  versioning: "material.Versioning.Status",
};

interface BucketReads {
  pab: boolean;
  policy: boolean;
  policyStatus: boolean;
  versioning: boolean;
  unmade: BucketRead[];
}

// Which of the bucket's s3 reads the rule may judge. With `Reads` spelled, the join's word decides.
function bucketReads(m: BucketMaterial): BucketReads {
  const r = m.Reads;
  const pab = r === undefined ? m.PublicAccessBlockConfiguration !== undefined : r.public_access_block === true;
  const policy = r === undefined ? m.Policy !== undefined : r.policy === true;
  const policyStatus = r === undefined ? m.PolicyStatus !== undefined : r.policy_status === true;
  const versioning = r === undefined ? m.Versioning !== undefined : r.versioning === true;
  const unmade: BucketRead[] = [];
  if (!pab) unmade.push("pab");
  if (!policy) unmade.push("policy");
  if (!versioning) unmade.push("versioning");
  return { pab, policy, policyStatus, versioning, unmade };
}

// A statement that lets its principal put objects: the grant a source condition must bind.
function writesObjects(s: z.infer<typeof Statement>): boolean {
  if (s.NotAction) return !s.NotAction.some((a) => actionCovers(a, PUT_OBJECT_ACTION));
  if (s.Action === undefined) return true;
  return s.Action.some((a) => actionCovers(a, PUT_OBJECT_ACTION));
}

function bucketFindings(rule: Rule, ctx: RuleCtx, view: View): Finding[] {
  const out: Finding[] = [];
  const byBucket = new Map<KeyedHash, Trail[]>();
  for (const t of subjects(view)) {
    if (!(t.multi || t.org) || t.m.S3BucketName_h === undefined) continue;
    byBucket.set(t.m.S3BucketName_h, [...(byBucket.get(t.m.S3BucketName_h) ?? []), t]);
  }
  for (const [bucketH, trails] of byBucket) {
    const first = trails[0] as Trail;
    const trailCitations = trails.map((t) => cite(t.record, ["material.S3BucketName_h"]));
    const bucket = view.bucketsByH.get(bucketH);
    if (bucket === undefined) {
      out.push(
        stateFinding(rule, ctx, {
          check: "bucket_unresolved",
          subject: first.record,
          fields: ["material.S3BucketName_h"],
          extra: trailCitations.slice(1),
          facts: { trails: trails.length },
          unobserved: "s3",
          note: "trail bucket not in the s3 slice: other account, region pin or slice cut",
        }),
      );
      continue;
    }
    const parsed = BucketMaterial.safeParse(bucket.material);
    if (!parsed.success) continue;
    const m = parsed.data;
    const location = RegionSchema.safeParse(m.Location);
    // The bucket a trail delivers to is an audit log by structure: its class never comes from a tag.
    const emit = (check: CheckId, fields: FieldPath[], facts: Facts, over: Partial<StateSpec> = {}): void => {
      out.push(
        stateFinding(rule, ctx, {
          check,
          subject: bucket,
          subjectClass: "audit_log",
          fields,
          facts: { ...facts, trails: trails.length },
          extra: trailCitations,
          ...(location.success ? { region: location.data } : {}),
          ...over,
        }),
      );
    };
    // A field the join never had is not an absence (I1): the s3 join spells every answered read, and an answered
    // absence always leaves a value (PAB_NONE, no policy document with Reads.policy true, an empty versioning body).
    const read = bucketReads(m);
    const unread = (check: CheckId, field: FieldPath): void =>
      emit(
        check,
        [field],
        { read_made: false },
        { unobserved: "s3", note: "trail bucket read not answered: refused (region pin), failed or never made" },
      );
    if (!read.pab) unread("bucket_pab", READ_FIELDS.pab);
    if (!read.policy) unread("bucket_policy_condition", READ_FIELDS.policy);
    if (!read.versioning) unread("bucket_versioning", READ_FIELDS.versioning);
    const pab = m.PublicAccessBlockConfiguration;
    const pabOn =
      pab?.BlockPublicAcls === true &&
      pab.IgnorePublicAcls === true &&
      pab.BlockPublicPolicy === true &&
      pab.RestrictPublicBuckets === true;
    if (read.pab && !pabOn)
      emit("bucket_pab", ["material.PublicAccessBlockConfiguration"], {
        pab_all: false,
        pab_present: pab !== undefined,
      });
    const versioning = m.Versioning?.Status;
    if (read.versioning && versioning !== "Enabled")
      emit("bucket_versioning", ["material.Versioning.Status"], { versioning: versioning ?? "none" });
    const statements = m.Policy?.Statement;
    // Public is a positive claim: whichever of the two policy reads answered can make it, neither can deny it.
    const policy = policyView(
      m.Policy === undefined ? undefined : { ...m.Policy, Statement: statements ?? [] },
      TRAIL_BUCKET_ACTIONS,
    );
    const policyProvesPublic = read.policy && !policy.invalid && !policy.deny_present && policy.public_statements > 0;
    const publicByPolicy = (read.policyStatus && m.PolicyStatus?.IsPublic === true) || policyProvesPublic;
    if (publicByPolicy) {
      const fields: FieldPath[] = [];
      if (read.policyStatus && m.PolicyStatus?.IsPublic === true) fields.push("material.PolicyStatus.IsPublic");
      if (policyProvesPublic) fields.push("material.Policy");
      emit("bucket_public", fields, { public: true }, { exposure: { internet: true, external_principal: false } });
    } else if (!read.policyStatus || !read.policy) {
      // Either read can independently prove public access. Both must answer before a prior positive can resolve.
      unread("bucket_public", "material.PolicyStatus.IsPublic");
    }
    const cloudtrailGrants = (statements ?? []).filter(
      (s) => s.Effect === "Allow" && (s.Principal?.Service ?? []).includes(CLOUDTRAIL_SERVICE),
    );
    // A source condition binds the grant only when it restricts (rules/conditions.ts): a positive non-IfExists operator
    // on aws:SourceArn/aws:SourceAccount with no wildcard value.
    const sourceConditions = (s: z.infer<typeof Statement>) =>
      parseConditions(s.Condition).filter((c) => SOURCE_CONDITION_KEYS.has(conditionKey(c)));
    const conditioned = (s: z.infer<typeof Statement>) => sourceConditions(s).some(restrictingCondition);
    const writeGrants = cloudtrailGrants.filter(writesObjects);
    const unconditioned = writeGrants.filter((s) => !conditioned(s));
    const aclCheckUnconditioned = cloudtrailGrants.filter((s) => !writesObjects(s) && !conditioned(s)).length;
    const vacuous = cloudtrailGrants.reduce(
      (n, s) => n + sourceConditions(s).filter((c) => !restrictingCondition(c)).length,
      0,
    );
    if (read.policy && (statements === undefined || writeGrants.length === 0 || unconditioned.length > 0)) {
      emit("bucket_policy_condition", ["material.Policy"], {
        policy_present: statements !== undefined,
        cloudtrail_grants: cloudtrailGrants.length,
        write_grants: writeGrants.length,
        unconditioned_grants: unconditioned.length,
        acl_check_unconditioned: aclCheckUnconditioned,
        vacuous_source_conditions: vacuous,
      });
    }
    const loggingObserved = m.Logging?.Enabled !== undefined;
    if (loggingObserved && m.Logging?.Enabled !== true)
      emit("bucket_logging", ["material.Logging.Enabled"], { logging: false });
    const rules = m.Lifecycle?.Rules;
    const lifecycleObserved = rules !== undefined;
    const early = (rules ?? []).flatMap((r) =>
      r.Status === "Enabled" && r.Expiration?.Days !== undefined && r.Expiration.Days < TRAIL_RETENTION_MIN_DAYS
        ? [r.Expiration.Days]
        : [],
    );
    if (early.length > 0)
      emit("bucket_lifecycle", ["material.Lifecycle"], {
        expiration_days: Math.min(...early),
        retention_min_days: TRAIL_RETENTION_MIN_DAYS,
      });
    if (!loggingObserved || !lifecycleObserved) {
      emit(
        "bucket_slice",
        ["material.Logging", "material.Lifecycle"],
        { logging_observed: loggingObserved, lifecycle_observed: lifecycleObserved },
        // The s3 slice makes both reads (GetBucketLogging, GetBucketLifecycleConfiguration). Either fact missing is a
        // read that was refused, failed or never made, and the receipt says which.
        {
          unobserved: "s3",
          note: "trail bucket access logging or lifecycle read not answered: refused, failed or never made",
        },
      );
    }
  }
  return out;
}

// ---- trail CMK ----

function cmkFindings(rule: Rule, ctx: RuleCtx, view: View): Finding[] {
  const out: Finding[] = [];
  const byKey = new Map<KeyedHash, Trail[]>();
  for (const t of subjects(view)) {
    if (!(t.multi || t.org) || t.m.KmsKeyId_h === undefined) continue;
    byKey.set(t.m.KmsKeyId_h, [...(byKey.get(t.m.KmsKeyId_h) ?? []), t]);
  }
  for (const [keyH, trails] of byKey) {
    const first = trails[0] as Trail;
    const trailCitations = trails.map((t) => cite(t.record, ["material.KmsKeyId_h"]));
    const key = view.keysByArnH.get(keyH);
    const useEvents = ctx.events.filter(
      (e) =>
        e.event_source === "kms.amazonaws.com" &&
        CMK_USE_EVENTS.has(e.event_name) &&
        e.error_code === undefined &&
        e.resources.some((r) => r.arn_h === keyH),
    );
    if (key === undefined) {
      const kmsOk = accountRegionsOk(ctx, "kms", first.record.source.account);
      out.push(
        stateFinding(rule, ctx, {
          check: "trail_cmk_unresolved",
          subject: first.record,
          fields: ["material.KmsKeyId_h"],
          extra: trailCitations.slice(1),
          facts: { trails: trails.length, kms_receipts_ok: kmsOk },
          unobserved: "kms",
          note: kmsOk
            ? "trail CMK not in the kms slice of the trail account: other account or per-key denial"
            : "kms receipt not OK in the trail account",
        }),
      );
    } else {
      const m = KeyMaterial.safeParse(key.material);
      const state = m.success ? (m.data.KeyState ?? "unknown") : "unknown";
      const enabled = m.success && m.data.Enabled === true && state === "Enabled";
      if (!enabled) {
        const facts: Facts = { key_state: state, enabled: m.success && m.data.Enabled === true, trails: trails.length };
        if (m.success && m.data.PendingDeletionWindowInDays !== undefined)
          facts.pending_days = m.data.PendingDeletionWindowInDays;
        out.push(
          stateFinding(rule, ctx, {
            check: "trail_cmk_state",
            subject: key,
            fields: ["material.KeyState", "material.Enabled"],
            resources: [key, ...trails.map((t) => t.record)],
            extra: trailCitations,
            facts,
            remediation: CMK_TEMPLATE,
          }),
        );
      }
    }
    // Per-key Decrypt/GenerateDataKey lookups are not read (cloudtrail-events); only their presence decides.
    if (useEvents.length === 0) {
      out.push(
        stateFinding(rule, ctx, {
          check: "trail_cmk_use",
          subject: key ?? first.record,
          fields: key === undefined ? ["material.KmsKeyId_h"] : ["material.Arn_h"],
          extra: key === undefined ? trailCitations.slice(1) : trailCitations,
          facts: { trails: trails.length, use_events: 0 },
          unobserved: "cloudtrail-events",
          note: "per-key Decrypt and GenerateDataKey use of the trail key is not read",
        }),
      );
    }
  }
  return out;
}

// ---- EKS control-plane logging ----

function eksFindings(rule: Rule, ctx: RuleCtx, view: View): Finding[] {
  const out: Finding[] = [];
  for (const cluster of view.clustersByH.values()) {
    const m = ClusterMaterial.safeParse(cluster.material);
    const logging = m.success ? m.data.logging?.clusterLogging : undefined;
    const fields: FieldPath[] = ["material.logging.clusterLogging"];
    if (logging === undefined) {
      out.push(
        stateFinding(rule, ctx, {
          check: "eks_logging_unobserved",
          subject: cluster,
          fields,
          facts: {},
          unobserved: "eks",
          note: "DescribeCluster carried no logging section",
        }),
      );
      continue;
    }
    const enabled = new Set(logging.filter((l) => l.enabled === true).flatMap((l) => l.types ?? []));
    const facts: Facts = {
      audit: enabled.has("audit"),
      authenticator: enabled.has("authenticator"),
      api: enabled.has("api"),
    };
    if (!enabled.has("audit"))
      out.push(stateFinding(rule, ctx, { check: "eks_audit_logging", subject: cluster, fields, facts }));
    if (!enabled.has("authenticator"))
      out.push(stateFinding(rule, ctx, { check: "eks_authenticator_logging", subject: cluster, fields, facts }));
  }
  return out;
}

// ---- GuardDuty ----

function adminAccountsNamed(view: View): Set<string> {
  const out = new Set<string>();
  for (const d of view.detectors) {
    const m = DetectorMaterial.safeParse(d.material);
    const admin = m.success ? m.data.Administrator?.AccountId : undefined;
    if (admin !== undefined) out.add(admin);
  }
  return out;
}

function configReadiness(rule: Rule, ctx: RuleCtx): Finding[] {
  return ctx.snapshot.byKind("config.region").flatMap((regionRead) => {
    const { account, region } = regionRead.source;
    const { recording_state, recorders } = regionRead.material;
    const status = ctx.coverage.needStatus("config.region", { account, region });
    const running = ctx.facts.environment.runningInstanceCount(account, region).atLeast;
    if ((status !== "OK" && status !== "PARTIAL") || running <= 0) return [];
    if (recording_state !== "absent" && recording_state !== "stopped") return [];
    return [
      stateFinding(rule, ctx, {
        check: "config_recorder_off",
        subject: regionRead,
        fields: ["material.recording_state", "material.recorders"],
        resources: [],
        facts: { kind: "config.region", recording_state, ...(typeof recorders === "number" ? { recorders } : {}) },
      }),
    ];
  });
}

function guardDutyFindings(rule: Rule, ctx: RuleCtx, view: View): Finding[] {
  const out: Finding[] = [];
  for (const account of view.accounts) {
    const anchor = view.anchors.get(account);
    if (anchor === undefined) continue;
    const absent: Region[] = [];
    const facts: Facts = {
      detectors: 0,
      detectors_in_account: view.detectors.filter((d) => d.source.account === account).length,
    };
    for (const region of ctx.coverage.regions_by_account[account] ?? []) {
      const detectors = view.detectorsByScope.get(scopeKey(account, region)) ?? [];
      const read = scopeOk(ctx, "guardduty", account, region);
      if (read && detectors.some((d) => d.material.Status === "ENABLED" || d.material.Status === "DISABLED")) continue;
      // No detector page in an enabled region: absent when the guardduty read and every other need vouch for the scope
      // and did not fail; otherwise undecided, never clean (I9).
      const blocker = !read
        ? "guardduty receipt not OK"
        : detectors.length > 0
          ? "guardduty detector status not read"
          : absenceBlocker(ctx, rule, { account, region }, "guardduty.detector");
      if (blocker === null) absent.push(region);
      else
        out.push(
          stateFinding(rule, ctx, {
            check: "gd_detector_unobserved",
            subject: anchor,
            fields: anchorFields(anchor),
            keyedBy: "scope",
            account,
            region,
            resources: [],
            facts,
            unobserved: "run",
            note: `absence claim blocked: ${blocker}`,
          }),
        );
    }
    if (absent.length > 0) {
      out.push(
        stateFinding(rule, ctx, {
          check: "gd_detector_absent",
          subject: anchor,
          fields: anchorFields(anchor),
          keyedBy: "scope",
          account,
          resources: [],
          facts: {
            ...facts,
            absence_based: true,
            absence_of: "guardduty.detector",
            ...Object.fromEntries(absent.sort().map((region, i) => [`absent_region_${i + 1}`, region])),
          },
        }),
      );
    }
  }
  const admins = adminAccountsNamed(view);
  const organization = ctx.facts.ownership.orgSet();
  for (const d of view.detectors) {
    const parsed = DetectorMaterial.safeParse(d.material);
    if (!parsed.success) continue;
    const m = parsed.data;
    const emit = (check: CheckId, fields: FieldPath[], facts: Facts, over: Partial<StateSpec> = {}): void => {
      out.push(stateFinding(rule, ctx, { check, subject: d, fields, facts, ...over }));
    };
    if (m.Status === "DISABLED") {
      emit("gd_disabled", ["material.Status"], { status: "DISABLED" });
      continue;
    }
    const on = new Set(
      (m.Features ?? []).filter((f) => f.Status === "ENABLED").flatMap((f) => (f.Name === undefined ? [] : [f.Name])),
    );
    const optional: Facts = {
      s3_data_events: on.has("S3_DATA_EVENTS"),
      runtime_monitoring: [...on].some((n) => GD_RUNTIME_FEATURES.has(n)),
      ebs_malware_protection: on.has("EBS_MALWARE_PROTECTION"),
    };
    const eksAudit = on.has("EKS_AUDIT_LOGS");
    // policy.guardduty.optional_protections: the three priced add-ons are an estate's own decision under `ignore`; EKS
    // audit-log delivery is not optional under either setting, and every state is still cited.
    const mode = ctx.policy.policy.guardduty.optional_protections;
    const optionalOff = Object.values(optional).some((v) => v === false);
    if (!eksAudit || (mode === "report" && optionalOff)) {
      const disabled = (m.Features ?? []).filter((f) => f.Status === "DISABLED").map((f) => f.Name);
      const plansObserved =
        (optional.s3_data_events === true || disabled.includes("S3_DATA_EVENTS")) &&
        (optional.runtime_monitoring === true || disabled.includes("RUNTIME_MONITORING")) &&
        (optional.ebs_malware_protection === true || disabled.includes("EBS_MALWARE_PROTECTION"));
      const observed =
        plansObserved && m.Status === "ENABLED" && scopeOk(ctx, "guardduty", d.source.account, d.source.region);
      const reach = !eksAudit
        ? null
        : observed
          ? verifiedValue(ctx.facts.environment.guardDutyOptionalWorkloads(d, optional), "unread")
          : "unread";
      if (
        !(
          reach === "none" &&
          ctx.policy.policy.guardduty.empty_region_exceptions.includes(`${d.source.account}:${d.source.region}`)
        )
      )
        emit(
          "gd_feature_off",
          ["material.Features"],
          {
            ...optional,
            eks_audit_logs: eksAudit,
            optional_protections: mode,
            ...(reach === null ? {} : { optional_workloads: reach }),
          },
          reach === "none"
            ? { note: "The inventories showed no resources these optional plans would cover in this Region." }
            : reach === "unread"
              ? { note: "Inventory reads were incomplete for the plans listed here." }
              : {},
        );
    }
    const admin = m.Administrator;
    const account = d.source.account;
    if (admin?.AccountId !== undefined) {
      const adminFields: FieldPath[] = ["material.Administrator"];
      const adminMembership = organization.classify(admin.AccountId, account);
      const completeDirectory = view.orgAccounts !== null || view.noOrganization;
      if (adminMembership === "unknown" || (adminMembership === "external" && !completeDirectory)) {
        emit(
          "gd_admin_org_unobserved",
          adminFields,
          { admin_in_scope_accounts: view.accounts.includes(admin.AccountId) },
          {
            unobserved: "orgs",
            note: "organization account list not read this run",
          },
        );
      } else if (adminMembership === "external" || adminMembership === "known_external") {
        emit(
          "gd_admin_out_of_org",
          adminFields,
          { admin_in_org: false },
          { exposure: { internet: false, external_principal: true } },
        );
      }
      if (admin.RelationshipStatus !== "Enabled") {
        emit("gd_admin_relationship", adminFields, { relationship: admin.RelationshipStatus ?? "unknown" });
      }
    } else if ([...admins].some((a) => a !== account)) {
      emit("gd_not_delegated", ["material.Administrator"], { administrators_named: admins.size });
    }
    const destinations = m.PublishingDestinations ?? [];
    const failing = destinations.filter((x) => x.Status !== "PUBLISHING");
    if (failing.length > 0) {
      emit("gd_destination_failing", ["material.PublishingDestinations"], {
        destinations: destinations.length,
        failing: failing.length,
        destination_status: failing[0]?.Status ?? "unknown",
      });
    }
    if (destinations.length > 0) {
      emit(
        "gd_destination_owner_unobserved",
        ["material.PublishingDestinations"],
        { destinations: destinations.length },
        {
          unobserved: "s3",
          note: "the destination bucket owner is not read",
        },
      );
    }
  }
  return out;
}

// ---- tamper events ----

type Target = "trail" | "trail_cmk" | "trail_bucket" | "eks_cluster" | "detector" | "unresolved";

interface Classified {
  check: CheckId;
  floor: Sev;
  target: Target;
  record?: EvidenceRecord;
  facts: Facts;
  unobserved?: CollectorId;
  note?: string;
  // Read for the checks in DIRECTED_TITLES only.
  direction?: CutDirection;
}

function requestBool(e: EventRecord, key: string): boolean | undefined {
  const v = e.request[key];
  return typeof v === "boolean" ? v : undefined;
}

function requestNumber(e: EventRecord, key: string): number | undefined {
  const v = e.request[key];
  return typeof v === "number" ? v : undefined;
}

function requestToken(e: EventRecord, key: string): Token | undefined {
  const v = e.request[key];
  return typeof v === "string" ? v : undefined;
}

function resolveResource<T>(e: EventRecord, index: Map<KeyedHash, T>): T | undefined {
  for (const r of e.resources) {
    const hit = index.get(r.arn_h);
    if (hit !== undefined) return hit;
  }
  return undefined;
}

function trailProof(e: EventRecord, ctx: RuleCtx, trail: Trail | undefined): TrailProof | undefined {
  if (
    !trail ||
    e.event_name !== "UpdateTrail" ||
    e.error_code !== undefined ||
    !e.request["attach.cloudWatchLogsLogGroupArn_h"] ||
    trail.record.source.account !== e.account ||
    trail.record.source.region !== e.region ||
    trail.record.collector_run_id !== ctx.run.run_id ||
    e.resources.some((r) => r.type === "AWS::CloudTrail::Trail" && r.arn_h !== e.request.trail_h)
  )
    return undefined;
  const reads = ctx.run.prior_trails?.filter((t) => t.trail_h === e.request.trail_h);
  const before = reads?.[0],
    after = priorTrails([trail.record])[0];
  if (!before || reads?.length !== 1 || !after) return undefined;
  if (
    ctx.events.some(
      (other) =>
        other.tid !== e.tid &&
        other.account === e.account &&
        other.event_source === e.event_source &&
        other.error_code === undefined &&
        ["UpdateTrail", "StopLogging", "DeleteTrail", "CreateTrail"].includes(other.event_name) &&
        (!other.request.trail_h || other.request.trail_h === before.trail_h) &&
        other.time >= before.at &&
        other.time <= after.at,
    )
  )
    return undefined;
  return { before, after, time: e.time };
}

function classifyCloudTrail(e: EventRecord, view: View, ctx: RuleCtx): Classified | null {
  const trail =
    e.event_name === "UpdateTrail" && e.request.trail_h
      ? view.trails.find(
          (t) =>
            t.record.resource.stable_id_h === e.request.trail_h &&
            t.record.source.region === e.region &&
            t.record.source.account === e.account,
        )
      : resolveResource(e, view.trailsByH);
  const direction = requestDirection(e, trailProof(e, ctx, trail));
  const base = {
    target: trail === undefined ? ("unresolved" as const) : ("trail" as const),
    ...(trail === undefined ? {} : { record: trail.record }),
    ...(direction === undefined ? {} : { direction }),
  };
  switch (e.event_name) {
    case "StopLogging":
    case "DeleteTrail":
      return { check: "ev_trail_stop", floor: "critical", facts: {}, ...base };
    case "UpdateTrail": {
      const multiOff = requestBool(e, "isMultiRegionTrail") === false;
      const validationOff = requestBool(e, "enableLogFileValidation") === false;
      return {
        check: "ev_trail_update",
        floor: multiOff || validationOff ? "critical" : "high",
        facts: { multi_region_off: multiOff, validation_off: validationOff },
        ...base,
      };
    }
    case "PutEventSelectors": {
      const mgmtOff = requestBool(e, "eventSelectors.includeManagementEvents") === false;
      const rw = requestToken(e, "eventSelectors.readWriteType");
      const narrowed = rw !== undefined && rw !== "All";
      const facts: Facts = { management_events_off: mgmtOff, read_write_narrowed: narrowed };
      if (rw !== undefined) facts.read_write_type = rw;
      return { check: "ev_trail_selectors", floor: mgmtOff || narrowed ? "critical" : "high", facts, ...base };
    }
    case "PutInsightSelectors":
      return { check: "ev_trail_insights", floor: "high", facts: {}, ...base };
    default:
      return null;
  }
}

function classifyKms(e: EventRecord, ctx: RuleCtx, view: View): Classified | null {
  if (e.event_name !== "DisableKey" && e.event_name !== "ScheduleKeyDeletion") return null;
  const cmks = new Set(view.trails.flatMap((t) => (t.m.KmsKeyId_h === undefined ? [] : [t.m.KmsKeyId_h])));
  const hit = e.resources.find((r) => cmks.has(r.arn_h));
  const facts: Facts = {};
  const pending = requestNumber(e, "pendingWindowInDays");
  if (pending !== undefined) facts.pending_window_days = pending;
  if (hit !== undefined) {
    const key = view.keysByArnH.get(hit.arn_h);
    return {
      check: "ev_cmk",
      floor: "critical",
      target: "trail_cmk",
      facts,
      ...(key === undefined ? {} : { record: key }),
    };
  }
  // Not a trail CMK when the trail set was read; any other key's lifecycle is V-006's.
  const trailsObserved = view.trails.length > 0 || accountRegionsOk(ctx, "cloudtrail-posture", e.account);
  if (trailsObserved) return null;
  return {
    check: "ev_cmk_unresolved",
    floor: "high",
    target: "unresolved",
    facts,
    unobserved: "cloudtrail-posture",
    note: "no trail read this run: the key cannot be matched to a trail CMK",
  };
}

const BUCKET_EVENTS: ReadonlySet<string> = new Set([
  "PutBucketLifecycle",
  "PutBucketLifecycleConfiguration",
  "DeleteBucketPolicy",
  ...BUCKET_EXPOSURE_EVENTS,
]);

const BLOCK_WRITES: ReadonlySet<string> = new Set(["PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"]);

// The call does not say which way it set the block. A read made since that shows all four settings on does, for the last
// write before it: an earlier one may have opened the bucket until a later one closed it. A refused call set nothing.
function blockLeftOn(e: EventRecord, bucket: EvidenceRecord, ctx: RuleCtx, view: View): boolean {
  const read = Date.parse(bucket.observed_at);
  const at = Date.parse(e.time);
  if (e.event_name !== "PutBucketPublicAccessBlock" || e.error_code !== undefined || read <= at) return false;
  const rewritten = ctx.events.some(
    (l) =>
      l.tid !== e.tid &&
      l.error_code === undefined &&
      BLOCK_WRITES.has(l.event_name) &&
      Date.parse(l.time) >= at &&
      Date.parse(l.time) < read &&
      resolveResource(l, view.bucketsByArnH) === bucket,
  );
  if (rewritten) return false;
  const pab = BucketMaterial.safeParse(bucket.material).data?.PublicAccessBlockConfiguration;
  return (
    pab?.BlockPublicAcls === true &&
    pab.IgnorePublicAcls === true &&
    pab.BlockPublicPolicy === true &&
    pab.RestrictPublicBuckets === true
  );
}

// The event carries keyed(bucket ARN); the s3 slice keeps the same hash as the bucket's Arn_h. It carries keyed(bucket
// name) too, the hash a trail names its bucket by: that places a bucket no read listed.
function classifyS3(e: EventRecord, ctx: RuleCtx, view: View): Classified | null {
  if (!BUCKET_EVENTS.has(e.event_name)) return null;
  const facts: Facts = {};
  const rules = requestNumber(e, "lifecycle.rules");
  if (rules !== undefined) facts.lifecycle_rules = rules;
  const days = requestNumber(e, "lifecycle.expirationDays");
  if (days !== undefined) facts.expiration_days = days;
  const bucket = resolveResource(e, view.bucketsByArnH);
  if (bucket !== undefined) {
    if (!view.trailBucketHashes.has(bucket.resource.stable_id_h) || blockLeftOn(e, bucket, ctx, view)) return null;
    return { check: "ev_bucket", floor: "high", target: "trail_bucket", record: bucket, facts };
  }
  const name = KeyedHashSchema.safeParse(e.request.bucketName_h);
  if (name.success) {
    if (view.trailBucketHashes.has(name.data))
      return { check: "ev_bucket", floor: "high", target: "trail_bucket", facts };
    const trails = ctx.coverage.receiptsFor("cloudtrail-posture");
    if (trails.length > 0 && trails.every((r) => r.status === "OK")) return null;
  }
  const s3 = ctx.coverage.receiptsFor("s3");
  if (s3.length > 0 && s3.every((r) => r.status === "OK")) return null;
  return {
    check: "ev_bucket_unresolved",
    floor: "high",
    target: "unresolved",
    facts,
    unobserved: "s3",
    note: "bucket ARN hash absent from an incomplete s3 slice: the trail bucket cannot be matched",
  };
}

function classifyEks(e: EventRecord, view: View): Classified | null {
  if (e.event_name !== "UpdateClusterConfig" || requestNumber(e, "logging.count") === undefined) return null;
  const cluster = resolveResource(e, view.clustersByH);
  const direction = requestDirection(e);
  return {
    check: "ev_eks_logging",
    floor: "high",
    target: cluster === undefined ? "unresolved" : "eks_cluster",
    facts: { logging_entries: requestNumber(e, "logging.count") ?? 0 },
    ...(cluster === undefined ? {} : { record: cluster }),
    ...(direction === undefined ? {} : { direction }),
  };
}

const GD_EVENT_CHECK: Readonly<Record<string, CheckId>> = {
  UpdateDetector: "ev_detector",
  UpdateDetectorFeatures: "ev_detector",
  CreateFilter: "ev_filter",
  UpdateFilter: "ev_filter",
  CreateIPSet: "ev_ipset",
  UpdateIPSet: "ev_ipset",
  CreateTrustedEntitySet: "ev_ipset",
  UpdateTrustedEntitySet: "ev_ipset",
  DeleteThreatIntelSet: "ev_threatintel",
  DeletePublishingDestination: "ev_destination",
  DisassociateFromAdministratorAccount: "ev_disassociate",
  // The same call under its older name, which GuardDuty still accepts.
  DisassociateFromMasterAccount: "ev_disassociate",
  ArchiveFindings: "ev_archive",
};

function classifyGuardDuty(e: EventRecord, view: View): Classified | null {
  const check = GD_EVENT_CHECK[e.event_name];
  if (check === undefined) return null;
  const detectors = view.detectorsByScope.get(scopeKey(e.account, e.region)) ?? [];
  const detector = detectors.length === 1 ? detectors[0] : undefined;
  const facts: Facts = {};
  let floor: Sev = CHECKS[check].floor;
  const enable = requestBool(e, "enable");
  if (enable !== undefined) {
    facts.enable = enable;
    if (!enable) floor = "critical";
  }
  const action = requestToken(e, "action");
  if (action !== undefined) {
    facts.action = action;
    if (action === "ARCHIVE") floor = "critical";
  }
  const activate = requestBool(e, "activate");
  if (activate !== undefined) facts.activate = activate;
  const findingIds = requestNumber(e, "findingIds.count");
  if (findingIds !== undefined) facts.finding_ids = findingIds;
  const direction = DIRECTED_TITLES[check] === undefined ? undefined : requestDirection(e);
  return {
    check,
    floor,
    target: detector === undefined ? "unresolved" : "detector",
    facts,
    ...(detector === undefined ? {} : { record: detector }),
    ...(direction === undefined ? {} : { direction }),
  };
}

function classify(e: EventRecord, ctx: RuleCtx, view: View): Classified | null {
  switch (e.event_source) {
    case "cloudtrail.amazonaws.com":
      return classifyCloudTrail(e, view, ctx);
    case "kms.amazonaws.com":
      return classifyKms(e, ctx, view);
    case "s3.amazonaws.com":
      return classifyS3(e, ctx, view);
    case "eks.amazonaws.com":
      return classifyEks(e, view);
    case "guardduty.amazonaws.com":
      return classifyGuardDuty(e, view);
    default:
      return null;
  }
}

const REFUSED_TRAIL_STOP = "CloudTrail refused an attempt to stop logging or delete a trail";

const WATCHED_EVENTS = [...EVENT_FAMILIES.tamper, ...BUCKET_EXPOSURE_EVENTS];
const TAMPER_EVENTS: ReadonlySet<string> = new Set(WATCHED_EVENTS);

interface EventGroup {
  first: Classified;
  events: EventRecord[];
}

function targetKey(c: Classified, e: EventRecord): string {
  if (c.record !== undefined) return c.record.eid;
  return e.resources[0]?.arn_h ?? "-";
}

function tamperFindings(rule: Rule, ctx: RuleCtx, view: View): Finding[] {
  const groups = new Map<string, EventGroup>();
  const sorted = [...ctx.events]
    .filter((e) => TAMPER_EVENTS.has(e.event_name))
    .sort((a, b) => (a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : 1));
  for (const e of sorted) {
    const c = classify(e, ctx, view);
    if (c === null) continue;
    const key = `${e.event_name}|${c.direction ?? "-"}|${e.error_code === undefined}|${e.principal.arn_h}|${targetKey(c, e)}${e.principal.is_deployer ? "" : `|${e.tid}`}`;
    const g = groups.get(key);
    if (g === undefined) groups.set(key, { first: c, events: [e] });
    else g.events.push(e);
  }
  const out: Finding[] = [];
  for (const g of groups.values()) {
    const c = g.first;
    const first = g.events[0] as EventRecord;
    const succeeded = g.events.some((e) => e.error_code === undefined);
    const before =
      g.events.length > 0 && g.events.every((e) => isVerifiedTrue(ctx.facts.environment.beforeWatch(e.time)));
    const judged = succeeded ? c.floor : "high";
    const on = c.direction === "not_cut" && DIRECTED_TITLES[c.check]?.on !== undefined;
    const evGraded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: before || on ? "info" : sevRank(judged) < sevRank(BAND[0]) ? BAND[0] : judged,
      ceiling:
        before || on
          ? "info"
          : !succeeded && c.check === "ev_trail_stop" && c.target === "unresolved"
            ? "high"
            : BAND[1],
      band: rule.band,
      externalPrincipal: ctx.facts.ownership.callerOutsideOrg(first),
      basis: [ctx.facts.use.eventSucceeded(first)],
    });
    const facts: Facts = {
      ...c.facts,
      check: c.check,
      keyed_by: "event",
      event: first.event_name,
      events: g.events.length,
      ...lastCallOf(g.events),
      succeeded,
      by_deployer: g.events.every((e) => e.principal.is_deployer),
      principal_type: first.principal.type,
      in_org: first.principal.in_org,
      mfa: first.principal.mfa,
      ip_class: first.src.ip_class,
      target: c.target,
      principal_h: first.principal.arn_h,
      target_key: targetKey(c, first),
      ...(before ? { before_install: true } : {}),
      ...(c.direction === undefined ? {} : { direction: c.direction }),
    };
    if (c.unobserved !== undefined) facts.unobserved_collector = c.unobserved;
    const spec = CHECKS[c.check];
    const evidence: EvidenceCitation[] = g.events.map((e) =>
      citeEvent(e, ["event_name", "principal.arn_h", "resources", "error_code"]),
    );
    if (c.record !== undefined) evidence.push(cite(c.record, ["resource.stable_id_h"]));
    const resource =
      c.record === undefined
        ? []
        : [
            c.target === "trail_bucket"
              ? { ...resourceOf(c.record), asset_class: "audit_log" as const }
              : resourceOf(c.record),
          ];
    const f = makeFinding(rule, ctx.clock, {
      conditionKeys: conditionKeys(c.check, "event", {
        account: first.account,
        region: first.region,
        facts,
        eid: first.tid,
      }),
      mode: "log",
      title: succeeded
        ? directedTitle(c.check, c.direction, first.event_name)
        : c.check === "ev_trail_stop"
          ? REFUSED_TRAIL_STOP
          : requestTitles[RULE_ID],
      account: first.account,
      region: first.region,
      resources: resource,
      ...(c.check === "ev_cmk" ? { remediation: CMK_TEMPLATE } : {}),
      evidence,
      facts,
      floor: evGraded.floor,
      ceiling: evGraded.ceiling,
      // Switching a tool on impairs no defence: no technique is claimed for it.
      attack: { attck: on ? [] : [...spec.attck], sources: [spec.source] },
      exposure: evGraded.exposure,
      ...(c.note !== undefined ? { coverage_note: c.note } : {}),
    });
    out.push(c.unobserved === undefined ? f : { ...f, state: "UNOBSERVED" });
  }
  return out;
}

// Hourly checks resolve calls against the last full read within its age limit, and against the trails this check read: one
// made or repointed since then names a bucket the full read did not know as a trail's.
function tamperView(ctx: RuleCtx, own: View): View {
  const held = ctx.held;
  if (held === undefined || held.status !== "read") return own;
  if (held.age_hours === null || held.age_hours > HELD_MAX_AGE_HOURS) return own;
  const last = buildView({ ...ctx, snapshot: held.snapshot, coverage: held.coverage });
  return { ...last, trailBucketHashes: new Set([...last.trailBucketHashes, ...own.trailBucketHashes]) };
}

// ---- rule ----

function dedupe(findings: readonly Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    if (seen.has(f.fingerprint)) continue;
    seen.add(f.fingerprint);
    out.push(f);
  }
  return out;
}

const NEEDS: RuleNeed[] = [
  "cloudtrail.trail",
  "s3.bucket",
  "kms.key",
  "eks.cluster",
  "guardduty.detector",
  "ev:tamper",
];
const STATE_NEEDS: RuleNeed[] = NEEDS.filter((n) => !n.startsWith("ev:"));
const BUCKET_EXPOSURE_NEEDS = BUCKET_EXPOSURE_EVENTS.map((name): RuleNeed => `ev:exposure/${name}`);
const STATE_KINDS: EvidenceKind[] = ["cloudtrail.trail", "s3.bucket", "kms.key", "eks.cluster", "guardduty.detector"];

// Per-check needs: each check names the kinds it reads, so a kind unread in one account holds only the checks that read
// it there (I11).
function needsOf(id: CheckId): RuleNeed[] {
  if (id.startsWith("bucket_")) return ["cloudtrail.trail", "s3.bucket"];
  if (id.startsWith("trail_cmk_")) return ["cloudtrail.trail", "kms.key"];
  if (id.startsWith("eks_")) return ["eks.cluster"];
  if (id === "gd_destination_failing" || id === "gd_destination_owner_unobserved") {
    return ["guardduty.detector", "s3.bucket"];
  }
  if (id.startsWith("gd_")) return ["guardduty.detector"];
  return ["cloudtrail.trail"];
}

export const CHECK_DECLS: readonly CheckDecl[] = (Object.keys(CHECKS) as CheckId[]).map((id): CheckDecl => {
  if (id === "config_recorder_off")
    return {
      id,
      mode: "state",
      needs: [],
      record_kind_fact: "kind",
      record_kinds: ["config.region"],
      titles: [CHECKS[id].title, CONFIG_ABSENT_TITLE],
    };
  if (id.startsWith("ev_")) {
    return {
      id,
      mode: "log",
      needs: ["ev:tamper"],
      optional: id.startsWith("ev_bucket") ? [...STATE_NEEDS, ...BUCKET_EXPOSURE_NEEDS] : STATE_NEEDS,
      snapshot_needs: { kinds: STATE_KINDS, max_age_hours: HELD_MAX_AGE_HOURS, optional: true },
    };
  }
  return { id, mode: id === "trail_logging" ? "log" : "state", needs: needsOf(id) };
});

export const V002: Rule = {
  thresholds: { delivery_minutes: FRESH_MINUTES, minimum_trail_retention_days: TRAIL_RETENTION_MIN_DAYS },
  id: RULE_ID,
  version: VERSION,
  title: "Audit-logging and detection posture and tamper",
  titles: [
    ...new Set([
      ...Object.values(CHECKS).map((c) => c.title),
      REFUSED_TRAIL_STOP,
      requestTitles[RULE_ID],
      CWLOGS_ABSENT_TITLE,
      CONFIG_ABSENT_TITLE,
      ENTITY_SET_TITLE,
      BUCKET_ACCESS_TITLE,
      ...Object.values(BUCKET_UNOBSERVED_TITLES),
      ...Object.values(ELSEWHERE_TITLES),
      ...Object.values(DIRECTED_TITLES).flatMap((t) => [...(t.on === undefined ? [] : [t.on]), t.open]),
    ]),
  ],
  pack: "core",
  mode: ["state", "log"],
  // A tamper call made before the install first watched is shown at INFO; everything else stays in BAND.
  band: ["info", BAND[1]],
  sources: [...SOURCES],
  needs: NEEDS,
  checkFact: "check",
  checks: CHECK_DECLS,
  eventWatch: WATCHED_EVENTS,
  // I1 re-checks the two absence claims against every need and these controls; the rule only makes a claim
  // absence_based when that check would pass (absenceBlocker), else the claim leaves in its UNOBSERVED form.
  controls: ["C6", "C9"],
  // A detector or a trail bucket's settings the read could not see is a gap in the read, not a cut.
  conditions: ["gd_detector_unobserved", "bucket_slice"],
  remediation: "R-03",
  // The trail-CMK checks render the CancelKeyDeletion decision.
  remediations: [CMK_TEMPLATE],
  fixtures: {
    positive: [
      "fixtures/rules/V-002/pos/trail-stopped-cmk-pending.json",
      "fixtures/rules/V-002/pos/detection-gaps.json",
      "fixtures/rules/V-002/pos/absence-guard-blocked.json",
      "fixtures/rules/V-002/pos/tamper-events.json",
    ],
    negative: ["fixtures/rules/V-002/neg/healthy-estate.json"],
    empty: ["fixtures/rules/V-002/empty/posture-receipt-failed.json"],
  },
  evaluate(ctx) {
    const view = buildView(ctx);
    const out = dedupe([
      ...coverageFindings(V002, ctx, view),
      ...orgTrailFindings(V002, ctx, view),
      ...trailFindings(V002, ctx, view),
      ...dataEventFindings(V002, ctx, view),
      ...bucketFindings(V002, ctx, view),
      ...cmkFindings(V002, ctx, view),
      ...eksFindings(V002, ctx, view),
      ...guardDutyFindings(V002, ctx, view),
      ...configReadiness(V002, ctx),
      ...tamperFindings(V002, ctx, tamperView(ctx, view)),
    ]);
    return gateChecks(V002, ctx, out);
  },
  fingerprint(f) {
    const check = String(f.facts.check ?? "") as CheckId;
    const keyedBy = String(f.facts.keyed_by ?? "record") as KeyedBy;
    const keys = conditionKeys(check, keyedBy, {
      account: f.account,
      ...(f.region !== undefined ? { region: f.region } : {}),
      facts: f.facts,
      eid: f.evidence[0]?.ref ?? "",
    });
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
  },
};
