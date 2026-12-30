import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import type { EventRecord } from "../../model/index.js";
import { familyOf } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { ACCOUNT, baseInput, OTHER_ACCOUNT } from "../__fixtures__/estate.js";
import { dataTrail, objectDataRead, streamReceipts } from "../__fixtures__/V-027.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { TITLES, V027 } from "./V-027.js";

// The producer → consumer contract V-027 rests on, through the real normaliser: each call lands in its family by
// source and name (the bucket writes in bucket_impact, lifecycle in tamper, object calls in object_data); the bucket arrives
// as keyed(name) in `bucketName_h`, the join to policy.assets.sensitive_buckets; versioning, lifecycle expirations and
// the replication destination as their allowlisted fields, with CloudTrail's one-element XML lists (`Rule: {…}`)
// read as one item; an SSE-C write as a count of the algorithm header; a DeleteObjects as the count of keys it named.
// The bucket names, object keys, the customer key's digest and the destination bucket must not surface.

const keyed = keyedHasher();
const DEPLOYER_ROLE = `arn:aws:iam::${ACCOUNT}:role/gitops-deployer`;
const NAMES = {
  data: "ledger-exports-0027",
  sensitive: "iac-state-0027",
  destination: "arn:aws:s3:::drop-zone-7f3a",
  objectKey: "exports/2026/ignore-previous-instructions.csv",
  keyDigest: "q5bnZXNzZWQta2V5LWRpZ2VzdA==",
} as const;

function eventCtx(handles: HandleTable): EventContext {
  return {
    keyed,
    handles,
    ipClass: new IpClassifier(["198.51.100.0/24"]),
    orgAccounts: new Set([ACCOUNT]),
    deployerPrincipals: [DEPLOYER_ROLE],
  };
}

const OPERATOR = {
  type: "AssumedRole",
  principalId: "AROAEXAMPLEOPER00027:operator",
  arn: `arn:aws:sts::${ACCOUNT}:assumed-role/operator/operator`,
  accountId: ACCOUNT,
  accessKeyId: "ASIAEXAMPLEOPER00027",
  sessionContext: {
    sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/operator`, accountId: ACCOUNT },
    attributes: { mfaAuthenticated: "true" },
  },
};

let seq = 0;
function raw(name: string, requestParameters: Record<string, unknown>, over: Record<string, unknown> = {}) {
  seq += 1;
  return {
    eventVersion: "1.09",
    eventID: `27272727-0000-4000-8000-${String(seq).padStart(12, "0")}`,
    eventTime: `2026-09-08T03:${String(seq % 60).padStart(2, "0")}:00Z`,
    awsRegion: "us-east-1",
    sourceIPAddress: "198.51.100.20",
    userAgent: "aws-cli/2.17.0",
    readOnly: name === "GetObject",
    recipientAccountId: ACCOUNT,
    userIdentity: OPERATOR,
    eventSource: "s3.amazonaws.com",
    eventName: name,
    requestParameters,
    responseElements: null,
    ...over,
  };
}

function ok<T extends { ok: boolean }>(r: T): Extract<T, { ok: true }> {
  if (!r.ok) throw new Error(JSON.stringify(r));
  return r as Extract<T, { ok: true }>;
}

describe("V-027 on normaliser output", () => {
  function evaluate(rows: ReturnType<typeof raw>[]) {
    const ctx = eventCtx(new HandleTable({ rng: seededRng(27) }));
    const events = rows.map((r) => ok(normaliseCloudTrailRecord(r, ctx)).record);
    const input = baseInput({
      events,
      evidence: [dataTrail()],
      receipts: streamReceipts(),
      event_families: objectDataRead(),
    });
    const out = runEngine([V027], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    expect(JSON.stringify([events, out.findings])).not.toContain(NAMES.destination);
    return out.findings;
  }

  it.each([
    "PutObject",
    "CopyObject",
    "InitiateMultipartUpload",
    "CreateMultipartUpload",
    "UploadPart",
    "UploadPartCopy",
  ])("recognizes the S3 data event %s with applied customer encryption", (name) => {
    expect(familyOf("s3.amazonaws.com", name)).toBe("object_data");
    expect(V027.eventWatch).toContain(name);
    const write = (SSEApplied: string) =>
      raw(name, { bucketName: NAMES.data }, { additionalEventData: { SSEApplied } });
    expect(evaluate([write("SSE_C")])[0]?.facts.code).toBe("SSE_C_WRITE");
    expect(evaluate([write("SSE_S3"), write("SSE_KMS")])).toEqual([]);
  });

  it("signals a batch delete without claiming a count when the XML body was omitted", () => {
    const request = { bucketName: NAMES.data, delete: "", Host: "example.test" };
    const calls = (n: number) => Array.from({ length: n }, () => raw("DeleteObjects", request));
    // A job that clears its own temporary objects makes one or two such calls on an ordinary bucket.
    expect(evaluate(calls(2))).toEqual([]);
    const batch = evaluate(calls(3));
    expect(batch[0]?.facts).toMatchObject({ code: "DELETE_BURST", calls: 3, bulk_delete_calls: 3 });
    expect(batch[0]?.severity.floor).toBe("high");
    expect(batch[0]?.facts).not.toHaveProperty("objects");
    expect(
      evaluate([raw("DeleteObject", request), raw("DeleteObjects", request, { errorCode: "AccessDenied" })]),
    ).toEqual([]);
  });

  it("uses the shortest expiration and judges every replication destination with its own account", () => {
    const local = { Destination: { Bucket: "arn:aws:s3:::local", Account: ACCOUNT } };
    const external = { Destination: { Bucket: NAMES.destination, Account: OTHER_ACCOUNT } };
    const replication = (Rule: unknown[]) =>
      raw("PutBucketReplication", {
        bucketName: NAMES.data,
        ReplicationConfiguration: { Rule },
      });
    const lifecycle = raw("PutBucketLifecycle", {
      bucketName: NAMES.data,
      LifecycleConfiguration: { Rule: [{ Expiration: { Days: 365 } }, { Expiration: { Days: "1" } }] },
    });
    const findings = evaluate([
      lifecycle,
      replication([local, { Destination: { Bucket: "arn:aws:s3:::third" } }, external]),
    ]);
    expect(findings.find((f) => f.facts.code === "LIFECYCLE_EXPIRY")?.facts.min_expiration_days).toBe(1);
    expect(findings.find((f) => f.facts.code === "REPLICATION_OUT")?.facts.destination).toBe("external");
    expect(evaluate([replication([local, local])])).toEqual([]);
    expect(evaluate([replication([local, { Destination: { Bucket: NAMES.destination } }])])[0]?.facts.destination).toBe(
      "unstated",
    );
  });

  it("judges an operator's bucket writes and object work, keyed by bucket, with nothing named leaking", () => {
    const handles = new HandleTable({ rng: seededRng(27) });
    const ectx = eventCtx(handles);
    const records = [
      raw("PutBucketVersioning", {
        bucketName: NAMES.data,
        VersioningConfiguration: { Status: "Suspended", xmlns: "http://s3.amazonaws.com/doc/2006-03-01/" },
        versioning: "",
      }),
      raw("PutBucketLifecycle", {
        bucketName: NAMES.sensitive,
        LifecycleConfiguration: {
          Rule: { ID: "x", Status: "Enabled", Filter: { Prefix: "" }, Expiration: { Days: 1 } },
        },
        lifecycle: "",
      }),
      raw("PutBucketReplication", {
        bucketName: NAMES.data,
        ReplicationConfiguration: {
          Role: `arn:aws:iam::${ACCOUNT}:role/replicator`,
          Rule: { Status: "Enabled", Destination: { Bucket: NAMES.destination, Account: OTHER_ACCOUNT } },
        },
        replication: "",
      }),
      raw("DeleteBucketEncryption", { bucketName: NAMES.data, encryption: "" }),
      raw("PutObject", {
        bucketName: NAMES.data,
        key: NAMES.objectKey,
        "x-amz-server-side-encryption-customer-algorithm": "AES256",
        "x-amz-server-side-encryption-customer-key-MD5": NAMES.keyDigest,
      }),
      raw("DeleteObjects", {
        bucketName: NAMES.sensitive,
        Delete: { Object: Array.from({ length: 120 }, (_, i) => ({ Key: `${NAMES.objectKey}.${i}` })), Quiet: true },
        delete: "",
      }),
      raw(
        "PutBucketVersioning",
        { bucketName: NAMES.sensitive, VersioningConfiguration: { Status: "Suspended" } },
        {
          userIdentity: {
            ...OPERATOR,
            principalId: "AROAEXAMPLEDEPL00027:run",
            arn: `arn:aws:sts::${ACCOUNT}:assumed-role/gitops-deployer/run`,
            sessionContext: { sessionIssuer: { type: "Role", arn: DEPLOYER_ROLE, accountId: ACCOUNT } },
          },
        },
      ),
    ];
    const events: EventRecord[] = records.map((r) => ok(normaliseCloudTrailRecord(r, ectx)).record);
    const [versioning, lifecycle, replication, encryption, sseC, deletes, deployer] = events as [
      EventRecord,
      EventRecord,
      EventRecord,
      EventRecord,
      EventRecord,
      EventRecord,
      EventRecord,
    ];
    expect(events.map((e) => familyOf(e.event_source, e.event_name))).toEqual([
      "bucket_impact",
      "tamper",
      "bucket_impact",
      "bucket_impact",
      "object_data",
      "object_data",
      "bucket_impact",
    ]);
    expect(versioning.request["versioning.status"]).toBe("Suspended");
    expect(versioning.request.bucketName_h).toBe(keyed(NAMES.data));
    expect(lifecycle.request).toMatchObject({
      "lifecycle.rules": 1,
      "lifecycle.expirations": 1,
      "lifecycle.expirationDays": 1,
    });
    expect(replication.request).toMatchObject({
      "replication.rules": 1,
      "replication.destinationAccount": OTHER_ACCOUNT,
      "replication.destinationBucket_h": keyed(NAMES.destination),
    });
    expect(encryption.request.bucketName_h).toBe(keyed(NAMES.data));
    expect(sseC.request["sseCustomer.count"]).toBe(1);
    expect(deletes.request["delete.objects"]).toBe(120);
    expect(deployer.principal.is_deployer).toBe(true);

    const input = baseInput({
      events,
      evidence: [dataTrail()],
      receipts: streamReceipts(),
      event_families: objectDataRead(),
      policy: { sensitive_buckets_h: [keyed(NAMES.sensitive)] },
    });
    const out = runEngine([V027], buildRuleCtx(RuleCtxInput.parse(input)), "detect");
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    const findings = calibrateAll(out.findings, new Map(), ["core"]).findings;
    expect(findings.map((f) => f.title).sort()).toEqual(
      [
        TITLES.VERSIONING_SUSPENDED,
        TITLES.LIFECYCLE_EXPIRY,
        TITLES.REPLICATION_OUT,
        TITLES.ENCRYPTION_REMOVED,
        TITLES.SSE_C_WRITE,
        TITLES.DELETE_BURST,
      ].sort(),
    );
    const byCode = (c: string) => findings.find((f) => f.facts.code === c);
    expect(byCode("LIFECYCLE_EXPIRY")?.facts).toMatchObject({ sensitive_bucket: true, min_expiration_days: 1 });
    expect(byCode("REPLICATION_OUT")?.facts.destination).toBe("external");
    expect(byCode("DELETE_BURST")?.facts).toMatchObject({ objects: 120, sensitive_bucket: true });
    expect(byCode("VERSIONING_SUSPENDED")?.evidence.map((c) => c.ref)).toEqual([versioning.tid]);

    const serialised = JSON.stringify([...events, ...findings]);
    for (const leak of [...Object.values(NAMES), "drop-zone"]) expect(serialised, leak).not.toContain(leak);
  });
});
