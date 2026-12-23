import { z } from "zod";
import { ControlResult } from "./control.js";
import {
  AccountId,
  ApiName,
  addIssue,
  ClusterName,
  IamAction,
  IsoDateTime,
  KeyedHash,
  NonNegInt,
  PosInt,
  Region,
  RegionOrGlobal,
  RunId,
  Sha256Hex,
  Token,
} from "./primitives.js";

// Collector catalog names. Phase-1 first, then the P2 set; `selfcheck` vouches for 1c evidence.
export const CollectorId = z.enum([
  "iam",
  "orgs",
  "cloudtrail-posture",
  "cloudtrail-events",
  "kms",
  "s3",
  "ec2",
  "rds",
  "eks",
  "guardduty",
  "k8s",
  "selfcheck",
  "elb",
  // API Gateway REST and HTTP APIs: the stages that hand traffic to a function or a load balancer.
  "apigateway",
  "lambda",
  "ecr",
  "secretsmanager",
  "ssm",
  "sns",
  "sqs",
  "cognito",
  "accessanalyzer",
  "config",
  "securityhub",
  "wafv2",
  "route53",
  "cloudfront",
  "events",
  "logs",
  "eks-audit",
  "flowlogs",
  // the organisation trail's log group, read with Logs Insights.
  "trail-stream",
  // AWS Backup vault policies, beside the other resource policies.
  "backup",
  "inspector2",
  // vulnerability-scanner inventory sources.
  "beanstalk",
  "dataservices",
  // Lambda function URLs that serve model tooling, agent builders and MCP servers.
  "ai-surface",
  "cicd-identity",
  "cloudhsm",
  "identity-center",
  // metadata only, never a value.
  "ssm-parameters",
  "account-contacts",
]);
export type CollectorId = z.infer<typeof CollectorId>;
export const PHASE1_COLLECTORS: readonly CollectorId[] = [
  "iam",
  "orgs",
  "cloudtrail-posture",
  "cloudtrail-events",
  "kms",
  "s3",
  "ec2",
  "rds",
  "eks",
  "guardduty",
  "k8s",
  // one receipt per discovered cluster.
  "eks-audit",
  "flowlogs",
  // and collectors, planned per region.
  "identity-center",
  "ssm-parameters",
  "secretsmanager",
  "accessanalyzer",
  // the AWS Config recorder and the five other resource-policy services, planned per region.
  "config",
  "lambda",
  "sqs",
  "sns",
  "ecr",
  "backup",
  "cicd-identity",
  "ai-surface",
  // account-contacts once per account at the global scope.
  "cognito",
  "cloudhsm",
  "account-contacts",
  // load balancers and API Gateway stages, per region.
  "elb",
  "apigateway",
  // on the full run; the vulnerability rules declare a missing cell ABSENT themselves.
  "dataservices",
];

// Collectors that leave one receipt per account at the planner's chosen region (the s3 M1 slice): that receipt vouches
// for the account's other regions too (V-025 granularity `account`; coverage.needStatus, I1).
export const ACCOUNT_GRANULAR_COLLECTORS: ReadonlySet<CollectorId> = new Set<CollectorId>(["s3"]);

export const ReceiptStatus = z.enum(["OK", "PARTIAL", "FAILED", "SKIPPED", "SUSPECT_ZERO"]);
export type ReceiptStatus = z.infer<typeof ReceiptStatus>;

export const ReceiptReason = z.enum([
  "Throttled",
  "AccessDenied",
  // the resource itself refused (a key policy or an SCP), not Warden's allow set.
  "ResourcePolicy",
  "Timeout",
  "BudgetExhausted",
  // Reserved for what the word says: a list whose next token was never followed.
  "PaginationIncomplete",
  "ReadFailed",
  "EksEndpointUnreachable",
  "ByteBudget",
  "HighVolumeSkipped",
  "WriteStreamQuiet",
  "DeliveryLag",
  "FieldPolicy",
  // the server served a shape this build does not accept, so the object is unseen (FieldPolicy is a value read and
  // not carried).
  "SchemaRejected",
  // Retired: the register replaced it with `NoInClusterReader`, and no producer emits it again.
  "NotResident",
  "ByPolicy",
  "NoOrganization",
  // a `log` run files the cells outside its profile here, so V-025 still sees a receipt for every collector.
  "ByProfile",
  // The cluster register's vocabulary: one word per condition, so the board, the digest and the console never
  // have to infer why a cluster was not read from inside.
  "NoInClusterReader",
  // Mode `collector`, from U15's ingest: the cluster was promised an inside read and none arrived (FAILED), or the
  // bundle is older than the register's `max_age_minutes` (PARTIAL). Deliberately louder than a cluster that was never
  // promised a reader.
  "CollectorSilent",
  "CollectorStale",
  // A bundle that failed verification: signature/key/body hash/prefix (SignatureUnverified), chain, anchor or seq
  // (LedgerBroken), a freshness token this scanner never issued (BeaconUnknown), the `kube-system` UID moving under a
  // reused cluster name (ClusterIdentityChanged), an envelope version outside the supported window (CollectorSkew), or
  // a reduction under a field policy this scanner did not load (PolicySkew).
  "SignatureUnverified",
  "LedgerBroken",
  "BeaconUnknown",
  "ClusterIdentityChanged",
  "CollectorSkew",
  "PolicySkew",
  // A region `config.regions` excluded: its clusters were never enumerated, so nobody knows what is in it. The
  // register's promise is that the denominator comes from discovery and never from config, and the one way
  // config can still shrink it is by narrowing the regions discovery runs in.
  "ClustersNotEnumerated",
  "AuditLogAbsent",
  // SUSPECT_ZERO: a cluster's audit stream delivered nothing in the newest hour. An empty stream is the exact shape of
  // both "nothing happened" and "logging was turned off an hour ago", and the product must not guess.
  "StreamSilent",
  "ControlFailed",
  // A footprint control could not confirm Warden's own previous run in this trail.
  "FootprintUnverified",
  "MassGone",
  // An event source that by construction does not carry these names: the lane's forwarders send writes only (and the
  // opt-in recon names), so a read-only or data event never reaches it. Not a read that failed, and never an absence: a
  // family holding such a name is PARTIAL from that source.
  "NotForwarded",
]);
export type ReceiptReason = z.infer<typeof ReceiptReason>;

// Which policy layer refused a denied read, when AWS said so.
export const DenialCause = z.enum(["IdentityPolicy", "PermissionBoundary", "ScpDeny", "VpceDeny", "ResourcePolicy"]);
export type DenialCause = z.infer<typeof DenialCause>;

// Counted, never quoted: an error message is untrusted text.
export const ReceiptError = z.strictObject({
  api: ApiName,
  code: Token,
  count: PosInt,
  // The layer AWS named for a denial (collectors/aws/errors.ts `DenialCause`), when the collector knew it: a service
  // control policy, a VPC endpoint policy or the resource's own each has a different fix, and the digest can name it
  // only if the receipt carries it.
  cause: DenialCause.optional(),
});
export type ReceiptError = z.infer<typeof ReceiptError>;

const LISTED_READ_GAP = /^(ListedResourceVanished|ListedResourceUnread)(?:\.([0-9a-f]{32}))?$/;

// Older Organizations receipts recorded a policy that vanished with the service's own error code.
function legacyDisappearance(error: ReceiptError): boolean {
  return (
    error.code === "PolicyNotFoundException" &&
    (error.api === "organizations:DescribePolicy" || error.api === "organizations:ListTargetsForPolicy")
  );
}

function listedReadGap(error: ReceiptError): string | undefined {
  const match = LISTED_READ_GAP.exec(error.code);
  if (!match && !legacyDisappearance(error)) return undefined;
  const subject = `${error.api}${match?.[2] === undefined ? "" : ` (resource ${match[2]})`}`;
  const count = `${error.count} ${error.count === 1 ? "resource" : "resources"}`;
  return match?.[1] !== "ListedResourceUnread"
    ? `${count} vanished after listing before ${subject}`
    : `${count} left unread by ${subject}`;
}

type ReadError = Pick<ReceiptError, "code"> & Partial<ReceiptError>;

export function receiptReadGaps<E extends ReadError>(receipt: { errors?: readonly E[] | undefined }) {
  return (
    receipt.errors?.flatMap((error) => {
      if (error.api === undefined || error.count === undefined) return [];
      const detail = listedReadGap({ api: error.api, count: error.count, code: error.code });
      return detail === undefined ? [] : [{ error, detail }];
    }) ?? []
  );
}

// A read that was not made and will not be made: correct, deliberate, and true for the life of the install — a key
// whose own policy refuses the account's administrators, a bucket outside the region the egress allowlist was rendered
// for.
export const DeclaredGap = z.strictObject({
  // Why the read was not made, from the collector's own closed vocabulary.
  code: Token,
  // What class of thing went unread ("keys", "trail_bucket"). A token, never an estate name.
  subject: Token,
  counted: NonNegInt,
  total: NonNegInt,
  // Identity of the unread set, so a swap at a constant count is visible without the names ever being carried: sha256
  // over the sorted member identifiers.
  members_hash: Sha256Hex,
  // The unread subjects by the keyed hash evidence carries as `stable_id_h`, so the differ can tell a record that went
  // unread from one that went away.
  members: z.array(KeyedHash).optional(),
  // Where the unread subject lives, when the collector learned it: the trail bucket's own region is the host the egress
  // allowlist must name for the read to happen, so the digest can say which.
  region: Region.optional(),
});
export type DeclaredGap = z.infer<typeof DeclaredGap>;

// The declared-gap code for a service whose regional host the egress proxy's allow list does not carry (a config
// change): the region is read, the service in it is named as not open.
export const ENDPOINT_REFUSED = "ServiceEndpointRefused";
// The declared-gap code for a service whose listed regional host has no address from the egress proxy
// (EGRESS_RESOLVE_FAILED) while another service in the region answered: AWS does not offer the service there (MemoryDB
// in ap-northeast-3). The region is read, the service in it is named as not open; the next scan asks again.
export const ENDPOINT_UNRESOLVED = "ServiceEndpointUnresolved";
export const ENDPOINT_NOT_OPEN: ReadonlySet<string> = new Set([ENDPOINT_REFUSED, ENDPOINT_UNRESOLVED]);

// Declared-gap codes for a read that cannot apply where the install runs, decided from AWS's own answer and what the
// install knows about itself, never from a guess. The read was asked, AWS refused or said the source does not exist,
// and the reason is the estate's shape, not a fault: it leaves the receipt OK, so it neither makes a run PARTIAL nor
// counts as an incomplete run, and it is still listed as not read with this reason.
//
// An organization-wide read (accounts, policies, trusted access, delegated administrators) asked from an account the
// planner resolved as a plain member: only the management account or a delegated administrator may make it, and AWS
// refused without naming a policy layer.
export const ORG_ADMIN_ONLY = "OrgAdminOnly";
// Identity Center's permission sets, asked of an instance another account owns (an organization's instance seen from a
// member account): only its owner or that instance's delegated administrator may read them, and AWS refused without
// naming a policy layer.
export const IDENTITY_CENTER_ELSEWHERE = "IdentityCenterElsewhere";
// A cluster control-plane log stream that is absent because the cluster's own logging setting has that log type
// switched off (eks:DescribeCluster said so). The setting itself is a finding where the rules make it one.
export const CLUSTER_LOG_OFF = "ClusterLogOff";
// The error code of a Logs Insights query that answered its fixed result cap: the read is PARTIAL(HighVolumeSkipped)
// with no budget narrowing it.
export const RESULT_CAP = "ResultCap";
export const NOT_APPLICABLE_HERE: ReadonlySet<string> = new Set([
  ORG_ADMIN_ONLY,
  IDENTITY_CENTER_ELSEWHERE,
  CLUSTER_LOG_OFF,
]);

export function notApplicableHere(d: Pick<DeclaredGap, "code">): boolean {
  return NOT_APPLICABLE_HERE.has(d.code);
}

// A skip the install's shape guarantees: a scope the config excluded, an estate with no organisation. It is written
// down as a receipt so the scope is never silent, and it is a scope only the findings inside it depend on: it withholds
// nothing from the rest of the account.
export const EXPECTED_SKIP: ReadonlySet<ReceiptReason> = new Set<ReceiptReason>([
  "ByPolicy",
  "ByProfile",
  "NoOrganization",
]);

// The register's reasons, which no release may move into EXPECTED_SKIP or EXPECTED_PARTIAL.
export const CLUSTER_REASONS: readonly ReceiptReason[] = [
  "NotResident",
  "NoInClusterReader",
  "CollectorSilent",
  "CollectorStale",
  "SignatureUnverified",
  "LedgerBroken",
  "BeaconUnknown",
  "ClusterIdentityChanged",
  "CollectorSkew",
  "PolicySkew",
  "ClustersNotEnumerated",
];

export function expectedSkip(r: Pick<CollectorReceipt, "status" | "reason">): boolean {
  return r.status === "SKIPPED" && r.reason !== undefined && EXPECTED_SKIP.has(r.reason);
}

// Reasons the PLANNER writes, before any call is made: a scope the config excluded, an estate with no organisation, a
// cluster with no reader inside it, a region whose clusters were never enumerated.
export const PRE_CALL_SKIP_REASONS: ReadonlySet<ReceiptReason> = new Set<ReceiptReason>([
  "ByPolicy",
  "ByProfile",
  "NoOrganization",
  "NotResident",
  "NoInClusterReader",
  "ClustersNotEnumerated",
]);

export function preCallSkip(r: Pick<CollectorReceipt, "status" | "reason">): boolean {
  return r.status === "SKIPPED" && r.reason !== undefined && PRE_CALL_SKIP_REASONS.has(r.reason);
}

// A PARTIAL that is the estate or the install being itself, not a read that did not finish: a bulk stream capped as
// configured, a scope the config excluded, a resource whose own policy refuses everyone when the collector cannot count
// which.
export const EXPECTED_PARTIAL: ReadonlySet<ReceiptReason> = new Set<ReceiptReason>([
  "HighVolumeSkipped",
  "ByPolicy",
  "ResourcePolicy",
]);

export function expectedPartial(r: Pick<CollectorReceipt, "status" | "reason">): boolean {
  return r.status === "PARTIAL" && r.reason !== undefined && EXPECTED_PARTIAL.has(r.reason);
}

// A non-OK receipt every ratio and every sentence counts as reported, never as a gap.
export function receiptExpected(r: Pick<CollectorReceipt, "status" | "reason">): boolean {
  return expectedPartial(r) || expectedSkip(r);
}

const ReadDenial = z.strictObject({
  permission: IamAction.optional(),
  role: z
    .string()
    .max(512)
    .regex(
      /^(?:arn:[a-z0-9-]+:iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_/-]+|system:serviceaccount:[a-z0-9.-]+:[a-z0-9.-]+)$/,
    )
    .optional(),
});

export const ReadObservation = z.discriminatedUnion("status", [
  z.strictObject({ subject: Token, status: z.literal("absent") }),
  z.strictObject({ subject: Token, status: z.literal("unread"), cause: Token, denial: ReadDenial.optional() }),
  z.strictObject({
    subject: Token,
    status: z.literal("stale"),
    cause: Token,
    observed_at: IsoDateTime,
    previous_run_id: RunId,
    denial: ReadDenial.optional(),
  }),
]);
export type ReadObservation = z.infer<typeof ReadObservation>;
export function isReadObservationStatus(status: string): status is ReadObservation["status"] {
  return status === "absent" || status === "unread" || status === "stale";
}

const ReadObservations = z.array(ReadObservation).min(1).max(64).optional();
export const ReceiptObservations = z
  .array(
    z.strictObject({
      index: NonNegInt,
      observations: z.array(ReadObservation).min(1).max(64),
    }),
  )
  .max(100_000);

// Completeness receipt, one per collector × scope. Caps are receipts, never silent.
export const StoredCollectorReceipt = z
  .strictObject({
    collector: CollectorId,
    account: AccountId,
    region: RegionOrGlobal.optional(),
    cluster: ClusterName.optional(),
    cluster_region: Region.optional(),
    status: ReceiptStatus,
    reason: ReceiptReason.optional(),
    pages: NonNegInt,
    next_token_exhausted: z.boolean(),
    items: NonNegInt,
    bytes: NonNegInt,
    api_calls: NonNegInt,
    duration_ms: NonNegInt,
    // Carry-over point of a capped `cloudtrail-events` scope (#7).
    reached_from: IsoDateTime.optional(),
    // Pages a cap or throttle left unread, when the collector can count them.
    pages_skipped: NonNegInt.optional(),
    errors: z.array(ReceiptError),
    // Reads deliberately not made, with their counted denominators, on an OK receipt. Absent when there are none.
    declared: z.array(DeclaredGap).optional(),
    controls: z.array(ControlResult),
    expected_actions_denied: z.array(IamAction),
  })
  .check((ctx) => {
    const r = ctx.value;
    const scopes = Number(r.region !== undefined) + Number(r.cluster !== undefined);
    if (scopes !== 1) addIssue(ctx, ["region"], "a receipt scope is exactly one of region or cluster");
    if (r.status === "OK") {
      if (r.reason !== undefined) addIssue(ctx, ["reason"], "an OK receipt carries no reason");
      if (!r.next_token_exhausted) addIssue(ctx, ["next_token_exhausted"], "an OK receipt drained pagination");
    } else if (r.reason === undefined) {
      addIssue(ctx, ["reason"], `a ${r.status} receipt names its reason`);
    }
  });
export type StoredCollectorReceipt = z.infer<typeof StoredCollectorReceipt>;

export const CollectorReceipt = StoredCollectorReceipt.safeExtend({ read_observations: ReadObservations });
export type CollectorReceipt = z.infer<typeof CollectorReceipt>;

export function fullyRead(receipt: CollectorReceipt): boolean {
  return (
    receipt.status === "OK" &&
    receipt.next_token_exhausted &&
    receipt.errors.length === 0 &&
    (receipt.declared?.length ?? 0) === 0
  );
}

// "<account>/<region|cluster>", the key used by scope-indexed structures (manifest event_window, coverage lines).
export function receiptScopeKey(
  r: Pick<CollectorReceipt, "account" | "region" | "cluster" | "cluster_region"> & { collector?: CollectorId },
): string {
  if (r.collector === "eks-audit" && r.cluster && r.cluster_region)
    return `${r.account}/${r.cluster_region}/${r.cluster}`;
  return `${r.account}/${r.region ?? r.cluster ?? "?"}`;
}
