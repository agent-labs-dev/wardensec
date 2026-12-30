import { z } from "zod";
import { baselinePrincipal } from "../../diff/aggregates.js";
import type {
  AccountId,
  AttckId,
  EventRecord,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  Region,
  Sev,
  Sha256Hex,
  SourceRef,
} from "../../model/index.js";
import {
  EVENT_FAMILIES,
  fingerprintFor,
  KeyedHash as KeyedHashSchema,
  Region as RegionSchema,
  ruleMajor,
} from "../../model/index.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { HELD_MAX_AGE_HOURS, liveChecks } from "../checks.js";
import { isVerifiedTrue, type Membership, verified, verifiedValue } from "../facts/index.js";
import type { CheckDecl, Rule, RuleCtx, RuleNeed } from "../types.js";
import { stateSnapshot } from "../types.js";

// V-027 S3 impact and exfiltration (row V-027; aws DT-02, DT-03). Bucket names never travel: the bucket is keyed(name)
// (request.bucketName_h) and a display handle (I5).
const RULE_ID = "V-027";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws DT-02", "aws DT-03"];
const MAX_CITATIONS = 25;

export const CODES = {
  VERSIONING_SUSPENDED: "VERSIONING_SUSPENDED",
  LIFECYCLE_EXPIRY: "LIFECYCLE_EXPIRY",
  ENCRYPTION_REMOVED: "ENCRYPTION_REMOVED",
  REPLICATION_OUT: "REPLICATION_OUT",
  SSE_C_WRITE: "SSE_C_WRITE",
  DELETE_BURST: "DELETE_BURST",
  READ_BURST: "READ_BURST",
  EGRESS_VOLUME: "EGRESS_VOLUME",
  DATA_UNREAD: "DATA_UNREAD",
} as const;
type Code = (typeof CODES)[keyof typeof CODES];

export const TITLES: Readonly<Record<Code, string>> = {
  VERSIONING_SUSPENDED: "Bucket versioning suspended",
  LIFECYCLE_EXPIRY: "Lifecycle rule set to expire a bucket's objects",
  ENCRYPTION_REMOVED: "Bucket default encryption removed",
  REPLICATION_OUT: "Bucket replicated to a destination outside the organization",
  SSE_C_WRITE: "Objects written under a customer-supplied encryption key",
  DELETE_BURST: "Burst of object deletions from one bucket by one principal",
  READ_BURST: "Burst of object reads from a sensitive bucket by one principal",
  EGRESS_VOLUME: "Host sending a large volume to unknown internet hosts",
  DATA_UNREAD: "S3 object activity not observed",
};

const ATTCK: Readonly<Record<Code, readonly AttckId[]>> = {
  VERSIONING_SUSPENDED: ["T1490"],
  LIFECYCLE_EXPIRY: ["T1485"],
  ENCRYPTION_REMOVED: ["T1485"],
  REPLICATION_OUT: ["T1537"],
  SSE_C_WRITE: ["T1486"],
  DELETE_BURST: ["T1485"],
  READ_BURST: ["T1530"],
  EGRESS_VOLUME: ["T1048", "T1041"],
  DATA_UNREAD: ["T1530"],
};
const CHECK_SOURCES: Readonly<Record<Code, readonly SourceRef[]>> = {
  VERSIONING_SUSPENDED: ["aws DT-02"],
  LIFECYCLE_EXPIRY: ["aws DT-02"],
  ENCRYPTION_REMOVED: ["aws DT-02"],
  REPLICATION_OUT: ["aws DT-03"],
  SSE_C_WRITE: ["aws DT-02"],
  DELETE_BURST: ["aws DT-02"],
  READ_BURST: ["aws DT-03"],
  EGRESS_VOLUME: ["aws DT-03"],
  DATA_UNREAD: ["aws DT-02", "aws DT-03"],
};

const IMPACT: readonly RuleNeed[] = ["ev:bucket_impact"];
const LIFECYCLE: readonly RuleNeed[] = ["ev:tamper/PutBucketLifecycle", "ev:tamper/PutBucketLifecycleConfiguration"];
const DATA: readonly RuleNeed[] = ["ev:object_data"];

export const CHECKS: readonly CheckDecl[] = [
  { id: CODES.VERSIONING_SUSPENDED, mode: "log", needs: IMPACT, titles: [TITLES.VERSIONING_SUSPENDED] },
  { id: CODES.LIFECYCLE_EXPIRY, mode: "log", needs: LIFECYCLE, titles: [TITLES.LIFECYCLE_EXPIRY] },
  { id: CODES.ENCRYPTION_REMOVED, mode: "log", needs: IMPACT, titles: [TITLES.ENCRYPTION_REMOVED] },
  { id: CODES.REPLICATION_OUT, mode: "log", needs: IMPACT, titles: [TITLES.REPLICATION_OUT] },
  { id: CODES.SSE_C_WRITE, mode: "log", needs: DATA, titles: [TITLES.SSE_C_WRITE] },
  { id: CODES.DELETE_BURST, mode: "log", needs: DATA, titles: [TITLES.DELETE_BURST] },
  { id: CODES.READ_BURST, mode: "log", needs: DATA, titles: [TITLES.READ_BURST] },
  { id: CODES.EGRESS_VOLUME, mode: "log", needs: ["flow.egress_peer"], titles: [TITLES.EGRESS_VOLUME] },
  {
    id: CODES.DATA_UNREAD,
    mode: "log",
    needs: DATA,
    snapshot_needs: { kinds: ["cloudtrail.trail"], max_age_hours: HELD_MAX_AGE_HOURS },
    titles: [TITLES.DATA_UNREAD],
  },
];

// Thresholds. Bursts count objects (a DeleteObjects call counts the keys it named, at least one) over the window.
export const DELETE_BURST = 1000;
export const DELETE_BURST_SENSITIVE = 100;
// CloudTrail records a DeleteObjects call without the keys it named, and one call names at most a thousand. A job that
// clears its own temporary objects makes one or two; from this many by one role, on whichever buckets, they are a burst.
export const DELETE_BATCH_CALLS = 3;
// The sessions of one role a row names.
const MAX_SESSIONS = 10;
export const READ_BURST = 1000;
export const READ_BURST_CRITICAL = 10_000;
export const SSE_C_OBJECTS_CRITICAL = 100;
// flow.egress_peer bytes_bucket is floor(log2(bytes)): 2^30 = 1 GiB, 2^34 = 16 GiB.
export const EGRESS_BYTES_BUCKET = 30;
export const EGRESS_BYTES_BUCKET_CRITICAL = 34;
// An expiry further off than this leaves time to see it and take it back.
export const EXPIRY_ROUTINE_DAYS = 30;

const EVENT_FIELDS: FieldPath[] = [
  "event_name",
  "principal.arn_h",
  "principal.is_deployer",
  "principal.in_org",
  "request",
];
const TRAIL_FIELDS: FieldPath[] = ["material.EventSelectors", "material.AdvancedEventSelectors"];
const EGRESS_FIELDS: FieldPath[] = [
  "material.interface_id_h",
  "material.peer_class",
  "volatile.peers_count",
  "volatile.peers_total",
  "volatile.flows",
  "volatile.bytes_bucket",
];
const ACCOUNT_RE = /^[0-9]{12}$/;

// ---- what the request says ----

const num = (v: unknown): number | undefined => (typeof v === "number" ? v : undefined);
const str = (v: unknown): string | undefined => (typeof v === "string" && v !== "" ? v : undefined);

function bucketOf(e: EventRecord): KeyedHash | undefined {
  const h = KeyedHashSchema.safeParse(e.request.bucketName_h);
  return h.success ? h.data : undefined;
}

function bucketResource(e: EventRecord): FindingResource | undefined {
  const handle = str(e.request.bucketName);
  return handle === undefined
    ? undefined
    : ({ handle, type: "AWS::S3::Bucket", asset_class: "none" } as FindingResource);
}

const DATA_WRITES: ReadonlySet<string> = new Set([
  "PutObject",
  "CopyObject",
  "CreateMultipartUpload",
  "InitiateMultipartUpload",
  "UploadPart",
  "UploadPartCopy",
]);

function codeOf(e: EventRecord): Code | null {
  if (e.event_source !== "s3.amazonaws.com") return null;
  switch (e.event_name) {
    case "PutBucketVersioning":
      return e.request["versioning.status"] === "Suspended" ? CODES.VERSIONING_SUSPENDED : null;
    case "PutBucketLifecycle":
    case "PutBucketLifecycleConfiguration":
      return (num(e.request["lifecycle.expirations"]) ?? 0) + (num(e.request["lifecycle.noncurrentExpirations"]) ?? 0) >
        0 || num(e.request["lifecycle.expirationDays"]) !== undefined
        ? CODES.LIFECYCLE_EXPIRY
        : null;
    case "DeleteBucketEncryption":
      return CODES.ENCRYPTION_REMOVED;
    case "PutBucketReplication":
      return CODES.REPLICATION_OUT;
    case "GetObject":
      return CODES.READ_BURST;
    case "DeleteObject":
    case "DeleteObjects":
      return CODES.DELETE_BURST;
    default:
      if (!DATA_WRITES.has(e.event_name)) return null;
      return (
        e.request.SSEApplied === undefined
          ? (num(e.request["sseCustomer.count"]) ?? 0) > 0
          : e.request.SSEApplied === "SSE_C"
      )
        ? CODES.SSE_C_WRITE
        : null;
  }
}

function judged(e: EventRecord): boolean {
  if (e.error_code !== undefined) return false;
  const p = e.principal;
  return !p.is_deployer && p.type !== "AWSService" && p.slr !== true;
}

// A lifecycle whose one expiration names its days, and a number past EXPIRY_ROUTINE_DAYS. A date, a delete marker, a
// noncurrent version's expiry or a second expiration carries no day count of its own, so none of them is proven routine.
function routineExpiry(e: EventRecord): boolean {
  const days = num(e.request["lifecycle.expirationDays"]);
  return (
    days !== undefined &&
    days > EXPIRY_ROUTINE_DAYS &&
    num(e.request["lifecycle.expirations"]) === 1 &&
    (num(e.request["lifecycle.noncurrentExpirations"]) ?? 0) === 0
  );
}

// A batch delete whose size the trail did not record.
function uncountedBatch(e: EventRecord): boolean {
  return e.event_name === "DeleteObjects" && num(e.request["delete.objects"]) === undefined;
}

// Who a row is about. Deletes add up across a role's sessions, and across the names a user gives federated sessions, so
// splitting them hides none; everything else is counted per session.
function actorOf(e: EventRecord): KeyedHash {
  if (codeOf(e) !== CODES.DELETE_BURST) return e.principal.arn_h;
  return e.principal.type === "FederatedUser"
    ? (e.principal.session_issuer_h ?? e.principal.arn_h)
    : baselinePrincipal(e);
}

// One actor's uncounted batches in an account, over every bucket and Region: spreading them hides none either.
const batchKey = (e: EventRecord): string => `${e.account}|${actorOf(e)}`;

// The objects one call touched: the keys a DeleteObjects named (at least one), else one.
function objectsOf(e: EventRecord): number {
  return e.event_name === "DeleteObjects" ? Math.max(1, num(e.request["delete.objects"]) ?? 0) : 1;
}

// ---- the estate as the state read it ----

const BasicSelector = z.looseObject({
  DataResources: z.array(z.looseObject({ Type: z.string().optional() })).optional(),
});
const AdvancedSelector = z.looseObject({
  FieldSelectors: z
    .array(z.looseObject({ Field: z.string().optional(), Equals: z.array(z.string()).optional() }))
    .optional(),
});
const TrailMaterial = z.looseObject({
  IsOrganizationTrail: z.boolean().optional(),
  S3BucketName_h: KeyedHashSchema.optional(),
  Status: z.looseObject({ IsLogging: z.boolean().optional() }).optional(),
  EventSelectors: z.array(BasicSelector).optional(),
  AdvancedEventSelectors: z.array(AdvancedSelector).optional(),
});
type TrailMaterial = z.infer<typeof TrailMaterial>;
const BucketMaterial = z.looseObject({ Arn_h: KeyedHashSchema.optional() });

interface Trail {
  record: EvidenceRecord;
  m: TrailMaterial;
}

function trailsOf(ctx: RuleCtx): Trail[] {
  const out: Trail[] = [];
  for (const record of stateSnapshot(ctx).byKind("cloudtrail.trail")) {
    const m = TrailMaterial.safeParse(record.material);
    if (m.success) out.push({ record, m: m.data });
  }
  return out.sort((a, b) => (a.record.eid < b.record.eid ? -1 : a.record.eid > b.record.eid ? 1 : 0));
}

// Whether a trail selects S3 object data events, for any bucket: an advanced selector on eventCategory Data and
// resources.type AWS::S3::Object, or a basic selector with an AWS::S3::Object data resource.
function selectsS3Data(m: TrailMaterial): boolean {
  for (const s of m.AdvancedEventSelectors ?? []) {
    const fields = s.FieldSelectors ?? [];
    const eq = (field: string): string[] => fields.filter((f) => f.Field === field).flatMap((f) => f.Equals ?? []);
    if (eq("eventCategory").includes("Data") && eq("resources.type").includes("AWS::S3::Object")) return true;
  }
  return (m.EventSelectors ?? []).some((s) => (s.DataResources ?? []).some((d) => d.Type === "AWS::S3::Object"));
}

// The S3 data events of an account were read when a logging trail covering it (its own, or an organization trail)
// selects them AND the trail-stream or lake reader answered OK.
type DataRead = { read: true } | { read: false; reason: "no_data_events" | "not_read"; trails: Trail[] };

function dataReadOf(ctx: RuleCtx, account: AccountId, trails: readonly Trail[], region?: Region): DataRead {
  const covering = trails.filter(
    (t) => t.m.Status?.IsLogging === true && (t.record.source.account === account || t.m.IsOrganizationTrail === true),
  );
  if (!covering.some((t) => selectsS3Data(t.m))) return { read: false, reason: "no_data_events", trails: covering };
  return isVerifiedTrue(ctx.facts.environment.s3DataEventsRead(account, region))
    ? { read: true }
    : { read: false, reason: "not_read", trails: covering };
}

// ---- event checks ----

interface Group {
  code: Code;
  account: AccountId;
  region: Region;
  bucket_h: KeyedHash | undefined;
  events: EventRecord[];
}

interface View {
  trailBuckets: ReadonlySet<KeyedHash>;
  estateBucketArns: ReadonlySet<KeyedHash>;
}

function conditionKeys(code: string, principal: string, account: string, region: string, bucket: string): string[] {
  return [code, `p:${principal}`, `scope:${account}/${region}`, `b:${bucket}`];
}

// Where a replication sends the bucket: an estate bucket by its ARN hash, else the destination account named.
function destinationOf(ctx: RuleCtx, e: EventRecord, view: View, suffix: string): Membership | "unstated" {
  const bucket = KeyedHashSchema.safeParse(e.request[`replication.destinationBucket_h${suffix}`]);
  if (bucket.success && view.estateBucketArns.has(bucket.data)) return "org";
  const account = str(e.request[`replication.destinationAccount${suffix}`]);
  if (account === undefined || !ACCOUNT_RE.test(account)) return "unstated";
  return verifiedValue(ctx.facts.ownership.accountMembership(account, e.account), "unknown");
}

const DESTINATION_ORDER: readonly (Membership | "unstated")[] = [
  "external",
  "unknown",
  "unstated",
  "known_external",
  "org",
];

interface Judged {
  floor: Sev;
  facts: Facts;
}

function judgeGroup(ctx: RuleCtx, g: Group, view: View, batchesBy: ReadonlyMap<string, number>): Judged | null {
  const sensitive = g.bucket_h !== undefined && isVerifiedTrue(ctx.facts.ownership.sensitiveBucket(g.bucket_h));
  const escalates = ctx.facts.reach.callerEscalates(g.events);
  const hostile = isVerifiedTrue(escalates);
  // What an ordinary job's shape can excuse: a named bucket nobody marked sensitive, and a caller proven to be neither
  // root nor outside the organization, and not at a listed address. An organization that was not read proves nothing.
  const ordinary =
    g.bucket_h !== undefined &&
    !sensitive &&
    escalates.status === "verified" &&
    !hostile &&
    !isVerifiedTrue(ctx.facts.reach.callerHostileIp(g.events));
  const objects = g.events.reduce((n, e) => n + objectsOf(e), 0);
  const base: Facts = { sensitive_bucket: sensitive };
  switch (g.code) {
    case CODES.VERSIONING_SUSPENDED:
    case CODES.ENCRYPTION_REMOVED:
      return { floor: sensitive || hostile ? "critical" : "high", facts: base };
    case CODES.LIFECYCLE_EXPIRY: {
      const days = g.events.flatMap((e) => {
        const d = num(e.request["lifecycle.expirationDays"]);
        return d === undefined ? [] : [d];
      });
      if (ordinary && g.events.every(routineExpiry)) return null;
      const facts: Facts = { ...base };
      if (days.length > 0) facts.min_expiration_days = Math.min(...days);
      return { floor: sensitive || hostile ? "critical" : "high", facts };
    }
    case CODES.REPLICATION_OUT: {
      let worst: Membership | "unstated" = "org";
      for (const e of g.events) {
        // Walk only the indexed fields actually present, never a count supplied by a stored event.
        const positions = new Set([""]);
        for (const key of Object.keys(e.request)) {
          const suffix = /^replication\.destination(?:Account|Bucket_h)(\.\d+)$/.exec(key)?.[1];
          if (suffix) positions.add(suffix);
        }
        const take = (m: Membership | "unstated") => {
          if (DESTINATION_ORDER.indexOf(m) < DESTINATION_ORDER.indexOf(worst)) worst = m;
        };
        if ((num(e.request["replication.rules"]) ?? 0) > positions.size) take("unstated");
        for (const suffix of positions) take(destinationOf(ctx, e, view, suffix));
      }
      if (worst === "org") return null;
      return {
        floor: worst === "external" || hostile ? "critical" : "high",
        facts: { ...base, destination: worst },
      };
    }
    case CODES.SSE_C_WRITE:
      return {
        floor: sensitive || hostile || objects >= SSE_C_OBJECTS_CRITICAL ? "critical" : "high",
        facts: { ...base, objects },
      };
    case CODES.DELETE_BURST: {
      // CloudTrail can record the batch request without its XML body. Its size is unknown.
      const batches = g.events.filter(uncountedBatch).length;
      const enough = ordinary ? DELETE_BATCH_CALLS : 1;
      const made = batches === 0 ? 0 : (batchesBy.get(batchKey(g.events[0] as EventRecord)) ?? batches);
      if (made < enough && objects < (sensitive ? DELETE_BURST_SENSITIVE : DELETE_BURST)) return null;
      return {
        floor: (sensitive && objects >= DELETE_BURST) || hostile ? "critical" : "high",
        facts: batches ? { ...base, bulk_delete_calls: batches } : { ...base, objects },
      };
    }
    case CODES.READ_BURST: {
      if (!sensitive || objects < READ_BURST) return null;
      return { floor: objects >= READ_BURST_CRITICAL || hostile ? "critical" : "high", facts: { ...base, objects } };
    }
    default:
      return null;
  }
}

// A group's first calls in time, and always its latest: the call that dates the row (facts.last_call_at), so a row judged
// on a call after the watch start cites that call however many earlier ones it groups.
function citedOf<T>(events: readonly T[]): T[] {
  if (events.length <= MAX_CITATIONS) return [...events];
  return [...events.slice(0, MAX_CITATIONS - 1), events[events.length - 1] as T];
}

function eventFindings(rule: Rule, ctx: RuleCtx, live: ReadonlySet<string>, view: View, trails: Trail[]): Finding[] {
  const dataRead = new Map<string, boolean>();
  const isRead = (account: AccountId, region: Region): boolean => {
    const key = `${account}|${region}`;
    let r = dataRead.get(key);
    if (r === undefined) {
      r = dataReadOf(ctx, account, trails, region).read;
      dataRead.set(key, r);
    }
    return r;
  };
  const groups = new Map<string, Group>();
  const events = [...ctx.events].sort((a, b) =>
    a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0,
  );
  for (const e of events) {
    const code = codeOf(e);
    if (code === null || !live.has(code) || !judged(e)) continue;
    const bucket_h = bucketOf(e);
    // The trail's own bucket is V-002's (ev_bucket); every other bucket's lifecycle is this rule's.
    if (code === CODES.LIFECYCLE_EXPIRY && bucket_h !== undefined && view.trailBuckets.has(bucket_h)) continue;
    // Object events count only where the account's data events were read whole; elsewhere DATA_UNREAD holds them.
    if (
      (code === CODES.SSE_C_WRITE || code === CODES.DELETE_BURST || code === CODES.READ_BURST) &&
      !isRead(e.account, e.region)
    )
      continue;
    const k = conditionKeys(code, actorOf(e), e.account, e.region, bucket_h ?? "?").join("|");
    const g = groups.get(k);
    if (g === undefined) groups.set(k, { code, account: e.account, region: e.region, bucket_h, events: [e] });
    else g.events.push(e);
  }
  const batchesBy = new Map<string, number>();
  for (const g of groups.values()) {
    for (const e of g.events) if (uncountedBatch(e)) batchesBy.set(batchKey(e), (batchesBy.get(batchKey(e)) ?? 0) + 1);
  }
  const out: Finding[] = [];
  for (const g of groups.values()) {
    const j = judgeGroup(ctx, g, view, batchesBy);
    if (j === null) continue;
    const head = g.events[0] as EventRecord;
    const bucket = bucketResource(head);
    const outsideFact = ctx.facts.reach.callerOutsideOrgAny(g.events);
    const rootFact = ctx.facts.reach.callerRootAny(g.events);
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: j.floor,
      ceiling: "critical",
      band: rule.band,
      externalPrincipal: outsideFact,
      basis: [rootFact],
    });
    const facts: Facts = {
      code: g.code,
      principal_h: actorOf(head),
      principal_type: head.principal.type,
      calls: g.events.length,
      ...lastCallOf(g.events),
      outside_org: isVerifiedTrue(outsideFact),
      by_root: isVerifiedTrue(rootFact),
      ...j.facts,
    };
    if (g.bucket_h !== undefined) facts.bucket_h = g.bucket_h;
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: conditionKeys(g.code, actorOf(head), g.account, g.region, g.bucket_h ?? "?"),
        mode: "log",
        title: TITLES[g.code],
        account: g.account,
        region: g.region,
        resources: [
          ...(bucket === undefined ? [] : [bucket]),
          ...[...new Set(g.events.map((e) => e.principal.handle))]
            .slice(0, MAX_SESSIONS)
            .map((handle) => ({ handle, type: "AWS::IAM::Principal", asset_class: "identity" as const })),
        ],
        evidence: citedOf(g.events).map((e) => citeEvent(e, EVENT_FIELDS)),
        facts,
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: [...ATTCK[g.code]], sources: [...CHECK_SOURCES[g.code]] },
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

// ---- EGRESS_VOLUME ----

const EgressMaterial = z.looseObject({
  log_region: RegionSchema.optional(),
  interface_id_h: KeyedHashSchema.optional(),
  peer_class: z.string().optional(),
});
const EgressVolatile = z.looseObject({
  peers_count: z.number().int().nonnegative().optional(),
  peers_total: z.number().int().nonnegative().optional(),
  flows: z.number().int().nonnegative().optional(),
  bytes_bucket: z.number().int().nonnegative().optional(),
});

function egressFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const records = [...ctx.snapshot.byKind("flow.egress_peer")].sort((a, b) =>
    a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0,
  );
  for (const record of records) {
    const m = EgressMaterial.safeParse(record.material);
    if (!m.success || m.data.peer_class !== "unknown" || m.data.interface_id_h === undefined) continue;
    const v = EgressVolatile.safeParse(record.volatile);
    const vol = v.success ? v.data : {};
    const bucket = vol.bytes_bucket ?? 0;
    if (bucket < EGRESS_BYTES_BUCKET) continue;
    const region = m.data.log_region ?? record.source.region;
    const egressHighFact = verified("use", "egress_volume_critical", bucket >= EGRESS_BYTES_BUCKET_CRITICAL, {
      source: record.kind,
      kind: "evidence",
      observed_at: record.observed_at,
      refs: [record.eid],
    });
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "high",
      ceiling: "critical",
      band: rule.band,
      escalate: [{ when: egressHighFact, to: "critical" }],
    });
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: [CODES.EGRESS_VOLUME, record.source.account, region, m.data.interface_id_h],
        mode: "log",
        title: TITLES.EGRESS_VOLUME,
        account: record.source.account,
        ...(region === "global" ? {} : { region }),
        resources: [resourceOf(record)],
        evidence: [cite(record, [...EGRESS_FIELDS])],
        facts: {
          code: CODES.EGRESS_VOLUME,
          interface_h: m.data.interface_id_h,
          peer_class: "unknown",
          peers: vol.peers_count ?? 0,
          peers_total: vol.peers_total ?? vol.peers_count ?? 0,
          flows: vol.flows ?? 0,
          bytes_bucket: bucket,
        },
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: [...ATTCK.EGRESS_VOLUME], sources: [...CHECK_SOURCES.EGRESS_VOLUME] },
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

// ---- DATA_UNREAD ----

const UNREAD_NOTE: Record<"no_data_events" | "not_read", string> = {
  no_data_events:
    "no logging trail covering this account selects S3 data events, so object reads, writes and deletes are never recorded; V-002 names each sensitive bucket no trail selects",
  not_read:
    "a trail selects S3 data events but neither the trail stream in CloudWatch Logs nor the lake was read whole this run; V-002 names each sensitive bucket no trail selects",
};

function unreadFindings(rule: Rule, ctx: RuleCtx, trails: Trail[]): Finding[] {
  const sensitive = ctx.policy.sensitive_buckets_h.length;
  if (sensitive === 0) return [];
  const accounts = [...new Set([ctx.run.hub_account, ...Object.keys(ctx.coverage.regions_by_account)])].sort();
  const out: Finding[] = [];
  for (const account of accounts) {
    const r = dataReadOf(ctx, account, trails);
    if (r.read) continue;
    const firstTrail = r.trails[0];
    if (firstTrail === undefined) continue;
    const headTrail = firstTrail.record;
    const unreadBasis =
      r.reason === "not_read"
        ? ctx.facts.environment.s3DataEventsRead(account)
        : verified("environment", "s3_trail_data_events", false, {
            source: headTrail.kind,
            kind: "evidence",
            observed_at: headTrail.observed_at,
            refs: [headTrail.eid],
          });
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "high",
      ceiling: "critical",
      band: rule.band,
      basis: [unreadBasis],
    });
    const f = makeFinding(rule, ctx.clock, {
      conditionKeys: [CODES.DATA_UNREAD, account],
      mode: "log",
      title: TITLES.DATA_UNREAD,
      account,
      resources: [],
      evidence: r.trails.slice(0, MAX_CITATIONS).map((t) => cite(t.record, TRAIL_FIELDS)),
      facts: { code: CODES.DATA_UNREAD, reason: r.reason, trails: r.trails.length, sensitive_buckets: sensitive },
      floor: graded.floor,
      ceiling: graded.ceiling,
      attack: { attck: [...ATTCK.DATA_UNREAD], sources: [...CHECK_SOURCES.DATA_UNREAD] },
      exposure: graded.exposure,
      coverage_note: UNREAD_NOTE[r.reason],
    });
    // An unmade read is declared, not graded (I9).
    out.push({ ...f, state: "UNOBSERVED" });
  }
  return out;
}

// ---- the rule ----

export const V027: Rule = {
  thresholds: {
    delete_burst: DELETE_BURST,
    delete_burst_sensitive: DELETE_BURST_SENSITIVE,
    read_burst: READ_BURST,
    read_burst_critical: READ_BURST_CRITICAL,
    sse_c_objects_critical: SSE_C_OBJECTS_CRITICAL,
    egress_bytes: 2 ** EGRESS_BYTES_BUCKET,
    egress_bytes_critical: 2 ** EGRESS_BYTES_BUCKET_CRITICAL,
  },
  id: RULE_ID,
  version: VERSION,
  title: "S3 impact and exfiltration",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["log"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: [...IMPACT, ...LIFECYCLE, ...DATA, "flow.egress_peer", "cloudtrail.trail"],
  checkFact: "code",
  checks: CHECKS,
  // The lifecycle writes are tamper's, watched by V-002 (always on, core phase 1): V-027 reads the same events and
  // needs only their names drained (LIFECYCLE above).
  eventWatch: [...EVENT_FAMILIES.bucket_impact, ...EVENT_FAMILIES.object_data],
  remediation: "R-14",
  fixtures: {
    positive: [
      "fixtures/rules/V-027/pos/bucket-readied-and-replicated-out.json",
      "fixtures/rules/V-027/pos/objects-locked-and-deleted.json",
      "fixtures/rules/V-027/pos/host-sends-gigabytes-out.json",
    ],
    negative: ["fixtures/rules/V-027/neg/deployer-trail-bucket-and-own-replica.json"],
    empty: ["fixtures/rules/V-027/empty/events-and-flow-receipts-failed.json"],
  },
  evaluate(ctx) {
    const live = liveChecks(V027, ctx);
    const trails = trailsOf(ctx);
    const estateBucketArns = new Set<KeyedHash>();
    for (const r of stateSnapshot(ctx).byKind("s3.bucket")) {
      const m = BucketMaterial.safeParse(r.material);
      if (m.success && m.data.Arn_h !== undefined) estateBucketArns.add(m.data.Arn_h);
    }
    const view: View = {
      trailBuckets: new Set(trails.flatMap((t) => (t.m.S3BucketName_h === undefined ? [] : [t.m.S3BucketName_h]))),
      estateBucketArns,
    };
    return [
      ...eventFindings(V027, ctx, live, view, trails),
      ...(live.has(CODES.EGRESS_VOLUME) ? egressFindings(V027, ctx) : []),
      ...(live.has(CODES.DATA_UNREAD) ? unreadFindings(V027, ctx, trails) : []),
    ];
  },
  fingerprint(f): Sha256Hex {
    const fp = (keys: readonly string[]): Sha256Hex => fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
    const code = String(f.facts.code);
    if (code === CODES.EGRESS_VOLUME)
      return fp([code, f.account, String(f.region ?? "global"), String(f.facts.interface_h ?? "")]);
    if (code === CODES.DATA_UNREAD) return fp([code, f.account]);
    return fp(
      conditionKeys(code, String(f.facts.principal_h), f.account, String(f.region), String(f.facts.bucket_h ?? "?")),
    );
  },
};
