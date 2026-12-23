// V-027 scenarios for src/rules/core/V-027.test.ts and the generated fixtures/rules/V-027/* files. Events are shaped
// as normalise/events.ts emits them (the bucket as a display handle and as keyed(name) in `bucketName_h`, versioning,
// lifecycle and replication as their allowlisted fields, SSE-C and DeleteObjects as counts); every id is a keyed hash
// derived from a label. Nothing here names a real estate.
import type { z } from "zod";
import { EVENT_FAMILIES } from "../../model/event.js";
import type { EventRecord, EvidenceRecord, KeyedHash } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  OTHER_ACCOUNT,
  REGION,
  receipt,
} from "./estate.js";
import { flowEgressRecord } from "./flow.js";
import { BUCKET_H, h as fixtureH, trailBucketRecord, trailRecord } from "./V-002.js";

export function h(label: string): KeyedHash {
  return sha256Hex(label).slice(0, 32);
}
export const OPERATOR_H = h("arn:operator");
export const OUTSIDER_H = h("arn:outsider");
export const DEPLOYER_H = h("arn:deployer");
export const DATA_H = h("bucket:data");
export const SENSITIVE_H = h("bucket:sensitive");
export const TRAIL_BUCKET_H = BUCKET_H;
// V-002's bucket builder keys the ARN its own way; the replica's ARN hash is that one.
export const ESTATE_REPLICA_ARN_H = fixtureH("arn:aws:s3:::replica");

const NOW_MS = Date.parse(NOW);
export const minutesAgo = (m: number): string => new Date(NOW_MS - m * 60_000).toISOString();

export function s3Call(name: string, at: string, bucket: KeyedHash, opts: EventOpts = {}): EventRecord {
  const { request, ...rest } = opts;
  return event({
    time: at,
    source: "s3.amazonaws.com",
    name,
    principal_h: OPERATOR_H,
    type: "AssumedRole",
    mfa: true,
    request: { bucketName: bucket === SENSITIVE_H ? "res-41" : "res-40", bucketName_h: bucket, ...request },
    ...rest,
  });
}

export const suspendVersioning = (at: string, bucket = DATA_H, opts: EventOpts = {}): EventRecord =>
  s3Call("PutBucketVersioning", at, bucket, {
    ...opts,
    request: { "versioning.status": "Suspended", ...opts.request },
  });
export const expireObjects = (at: string, bucket = DATA_H, days = 1, opts: EventOpts = {}): EventRecord =>
  s3Call("PutBucketLifecycle", at, bucket, {
    ...opts,
    request: { "lifecycle.rules": 1, "lifecycle.expirations": 1, "lifecycle.expirationDays": days, ...opts.request },
  });
export const dropEncryption = (at: string, bucket = DATA_H, opts: EventOpts = {}): EventRecord =>
  s3Call("DeleteBucketEncryption", at, bucket, opts);
export const replicate = (at: string, account: string | null, bucket = DATA_H, opts: EventOpts = {}): EventRecord =>
  s3Call("PutBucketReplication", at, bucket, {
    ...opts,
    request: {
      "replication.rules": 1,
      "replication.destinationBucket_h": h("arn:aws:s3:::elsewhere"),
      ...(account === null ? {} : { "replication.destinationAccount": account }),
      ...opts.request,
    },
  });
export const sseCWrite = (at: string, bucket = DATA_H, opts: EventOpts = {}): EventRecord =>
  s3Call("PutObject", at, bucket, { ...opts, request: { "sseCustomer.count": 1, ...opts.request } });
export const deleteObjects = (at: string, keys: number, bucket = DATA_H, opts: EventOpts = {}): EventRecord =>
  s3Call("DeleteObjects", at, bucket, { ...opts, request: { "delete.objects": keys, ...opts.request } });
export const getObjects = (from: number, n: number, bucket = SENSITIVE_H, opts: EventOpts = {}): EventRecord[] =>
  Array.from({ length: n }, (_, i) =>
    s3Call("GetObject", minutesAgo(from - i / 100), bucket, { read_only: true, ...opts }),
  );

// A logging organization trail that selects S3 data events, and one that does not.
export const dataTrail = (): EvidenceRecord => trailRecord("org-trail", { data_events: { buckets: "all" } });
export const plainTrail = (): EvidenceRecord => trailRecord("org-trail");

// The receipts of an estate whose S3 data events were read: the trail-stream reader answered OK.
/**
 * The per-name read that vouches for an account's S3 data events: the object_data family drained in its region (review
 * An OK reader receipt alone proves nothing for an account).
 */
export function objectDataRead(accounts: readonly string[] = [ACCOUNT]): NonNullable<RuleCtxInput["event_families"]> {
  return accounts.map((account) => ({
    account,
    region: REGION,
    families: [
      {
        family: "object_data" as const,
        status: "OK" as const,
        names: EVENT_FAMILIES.object_data.map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
      },
    ],
  }));
}

export function streamReceipts(): ReturnType<typeof healthyReceipts> {
  return [...healthyReceipts(), receipt("trail-stream"), receipt("flowlogs")];
}

export function bucketReadied(): EventRecord[] {
  return [
    suspendVersioning(minutesAgo(120)),
    expireObjects(minutesAgo(115)),
    dropEncryption(minutesAgo(110), SENSITIVE_H),
    replicate(minutesAgo(100), OTHER_ACCOUNT),
    replicate(minutesAgo(90), null, DATA_H, {
      principal_h: OUTSIDER_H,
      in_org: false,
      principal_account: "999988887777",
    }),
  ];
}

export function objectsHit(): EventRecord[] {
  return [
    sseCWrite(minutesAgo(80)),
    sseCWrite(minutesAgo(79)),
    deleteObjects(minutesAgo(70), 700),
    deleteObjects(minutesAgo(69), 600),
  ];
}

export function quietDay(): EventRecord[] {
  return [
    // The deployer turns versioning off on a scratch bucket; an operator turns it on.
    suspendVersioning(minutesAgo(100), DATA_H, { principal_h: DEPLOYER_H, is_deployer: true }),
    s3Call("PutBucketVersioning", minutesAgo(99), DATA_H, { request: { "versioning.status": "Enabled" } }),
    // The trail bucket's lifecycle is V-002's; a transition-only lifecycle expires nothing.
    expireObjects(minutesAgo(90), TRAIL_BUCKET_H),
    s3Call("PutBucketLifecycle", minutesAgo(89), DATA_H, { request: { "lifecycle.rules": 1 } }),
    // Replication to the estate's own account and to one of its own buckets.
    replicate(minutesAgo(80), ACCOUNT),
    replicate(minutesAgo(79), null, DATA_H, { request: { "replication.destinationBucket_h": ESTATE_REPLICA_ARN_H } }),
    // A refused encryption removal and an AWS service acting for itself.
    dropEncryption(minutesAgo(70), DATA_H, { error_code: "AccessDenied" }),
    dropEncryption(minutesAgo(69), DATA_H, { type: "AWSService", principal_h: h("s3.amazonaws.com") }),
    // Object work below every burst threshold; reads of an ordinary bucket are never counted.
    deleteObjects(minutesAgo(60), 999),
    deleteObjects(minutesAgo(59), 99, SENSITIVE_H),
    // (a read burst needs 1,000 events: V-027.test.ts holds its threshold, these files stay small)
    ...getObjects(50, 20),
    ...getObjects(40, 20, DATA_H),
    s3Call("PutObject", minutesAgo(30), DATA_H),
  ];
}

// The estate's own replica: an s3.bucket record whose ARN hash the replication names.
export const replicaRecord = (): EvidenceRecord => trailBucketRecord({ name: "replica" });

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

const POLICY = { sensitive_buckets_h: [SENSITIVE_H] };

export const V027_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-027/pos/bucket-readied-and-replicated-out.json",
    fixture: {
      name: "versioning suspended, objects set to expire, a sensitive bucket's encryption removed, replication out",
      rule_id: "V-027",
      kind: "positive",
      input: baseInput({ events: bucketReadied(), receipts: streamReceipts(), policy: POLICY }),
      expect: {
        findings: 5,
        codes: ["VERSIONING_SUSPENDED", "LIFECYCLE_EXPIRY", "ENCRYPTION_REMOVED", "REPLICATION_OUT"],
        severities: { VERSIONING_SUSPENDED: "high", LIFECYCLE_EXPIRY: "high", ENCRYPTION_REMOVED: "critical" },
        facts: [
          { code: "ENCRYPTION_REMOVED", sensitive_bucket: true },
          { code: "LIFECYCLE_EXPIRY", min_expiration_days: 1 },
        ],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-027/pos/objects-locked-and-deleted.json",
    fixture: {
      name: "objects rewritten under a customer key and 1,300 deleted from one bucket",
      rule_id: "V-027",
      kind: "positive",
      input: baseInput({
        events: objectsHit(),
        evidence: [dataTrail()],
        receipts: streamReceipts(),
        event_families: objectDataRead(),
        policy: POLICY,
      }),
      expect: {
        findings: 2,
        codes: ["SSE_C_WRITE", "DELETE_BURST"],
        severities: { SSE_C_WRITE: "high", DELETE_BURST: "high" },
        facts: [{ code: "DELETE_BURST", objects: 1300, calls: 2 }],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-027/pos/host-sends-gigabytes-out.json",
    fixture: {
      name: "one host sends 2 GiB to unknown hosts, another 20 GiB",
      rule_id: "V-027",
      kind: "positive",
      input: baseInput({
        evidence: [
          flowEgressRecord("batch", "unknown", { peers_count: 3, peers_total: 3, flows: 40, bytes: 2 * 2 ** 30 }),
          flowEgressRecord("etl", "unknown", { peers_count: 1, peers_total: 1, flows: 9, bytes: 20 * 2 ** 30 }),
        ],
        receipts: streamReceipts(),
      }),
      expect: {
        findings: 2,
        codes: ["EGRESS_VOLUME"],
        facts: [{ code: "EGRESS_VOLUME", bytes_bucket: 31 }],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-027/neg/deployer-trail-bucket-and-own-replica.json",
    fixture: {
      name: "the deployer's write, the trail bucket's lifecycle, own replicas, refused calls, work below each threshold",
      rule_id: "V-027",
      kind: "negative",
      input: baseInput({
        events: quietDay(),
        evidence: [
          dataTrail(),
          replicaRecord(),
          flowEgressRecord("web", "unknown", { bytes: 2 ** 29 }),
          flowEgressRecord("web", "aws_cloud", { bytes: 40 * 2 ** 30 }),
          flowEgressRecord("web", "org_egress", { bytes: 40 * 2 ** 30 }),
        ],
        receipts: streamReceipts(),
        event_families: objectDataRead(),
        policy: POLICY,
      }),
      expect: { findings: 0, unobserved: false },
    },
  },
  {
    path: "fixtures/rules/V-027/empty/events-and-flow-receipts-failed.json",
    fixture: {
      name: "the cloudtrail-events and flowlogs receipts failed",
      rule_id: "V-027",
      kind: "empty",
      input: baseInput({
        events: bucketReadied(),
        evidence: [flowEgressRecord("etl", "unknown", { bytes: 20 * 2 ** 30 })],
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
          receipt("flowlogs", { status: "FAILED", reason: "AccessDenied" }),
        ],
        policy: POLICY,
      }),
      expect: { findings: 0, unobserved: true },
    },
  },
];
