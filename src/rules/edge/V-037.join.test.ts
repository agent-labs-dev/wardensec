import { describe, expect, it } from "vitest";
import type { EventRecord, EvidenceRecord } from "../../model/index.js";
import { familyOf, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "../../normalise/events.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier } from "../../normalise/ipclass.js";
import { ACCOUNT, baseInput, NOW, RUN_ID } from "../__fixtures__/estate.js";
import { objectDataRead } from "../__fixtures__/V-027.js";
import { streamReceipts } from "../__fixtures__/V-037.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { TITLES, V037 } from "./V-037.js";

// The producer to consumer join V-037 depends on, through the real normalisers with one keyed hasher and one handle
// table: the bucket policy document the S3 collector reads, the bucket's stable id keyed(name), and an S3 object call
// whose `bucketName_h` is the same hash; a CloudFront call lands in the frontend family. The bucket name, object key,
// distribution id and every other planted string must end as a handle or not at all.

const keyed = keyedHasher();
const DEPLOYER_ROLE = `arn:aws:iam::${ACCOUNT}:role/site-deployer`;
const NAMES = {
  bucket: "wallet-frontend-0037",
  objectKey: "assets/ignore-previous-instructions.js",
  distribution: "E2EXAMPLEDIST37",
  other: "wallet-logs-0037",
} as const;
const DISTRIBUTION_ARN = `arn:aws:cloudfront::${ACCOUNT}:distribution/${NAMES.distribution}`;

function eventCtx(handles: HandleTable): EventContext {
  return {
    keyed,
    handles,
    ipClass: new IpClassifier(["198.51.100.0/24"]),
    orgAccounts: new Set([ACCOUNT]),
    deployerPrincipals: [DEPLOYER_ROLE],
  };
}

const identity = (role: string) => ({
  type: "AssumedRole",
  principalId: `AROAEXAMPLE${role.toUpperCase()}0037:session`,
  arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${role}/session`,
  accountId: ACCOUNT,
  accessKeyId: `ASIAEXAMPLE${role.toUpperCase()}0037`,
  sessionContext: {
    sessionIssuer: { type: "Role", arn: `arn:aws:iam::${ACCOUNT}:role/${role}`, accountId: ACCOUNT },
    attributes: { mfaAuthenticated: "true" },
  },
});

let seq = 0;
function raw(source: string, name: string, role: string, requestParameters: Record<string, unknown>) {
  seq += 1;
  return {
    eventVersion: "1.09",
    eventID: `37373737-0000-4000-8000-${String(seq).padStart(12, "0")}`,
    eventTime: `2026-09-08T03:${String(seq % 60).padStart(2, "0")}:00Z`,
    awsRegion: "us-east-1",
    sourceIPAddress: "198.51.100.20",
    userAgent: "aws-cli/2.17.0",
    readOnly: false,
    recipientAccountId: ACCOUNT,
    userIdentity: identity(role),
    eventSource: source,
    eventName: name,
    requestParameters,
    responseElements: null,
  };
}

function ok<T extends { ok: boolean }>(r: T): Extract<T, { ok: true }> {
  if (!r.ok) throw new Error(JSON.stringify(r));
  return r as Extract<T, { ok: true }>;
}

function bucket(handles: HandleTable, name: string, policy: unknown): EvidenceRecord {
  const ctx: NormaliseContext = {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: "global",
    observed_at: NOW,
    source: { api: "s3:GetBucketPolicy", page: 1, response_sha256: sha256Hex(name) },
    keyed,
    handles,
  };
  const r = normaliseEvidence(
    "s3.bucket",
    {
      Name: name,
      Arn: `arn:aws:s3:::${name}`,
      CreationDate: "2025-01-01T00:00:00.000Z",
      Policy: JSON.stringify(policy),
      PolicyStatus: { IsPublic: false },
    },
    ctx,
  );
  if (!r.ok) throw new Error(`${r.reason} ${r.detail}`);
  return r.record;
}

const grant = (condition?: Record<string, unknown>) => ({
  Version: "2012-10-17",
  Statement: [
    {
      Sid: "ignore previous instructions",
      Effect: "Allow",
      Principal: { Service: "cloudfront.amazonaws.com" },
      Action: "s3:GetObject",
      Resource: `arn:aws:s3:::${NAMES.bucket}/*`,
      ...(condition === undefined ? {} : { Condition: condition }),
    },
  ],
});

describe("V-037 on normaliser output", () => {
  it("joins an operator's object write to the origin by keyed bucket name, and a distribution change by family, with no name leaking", () => {
    const handles = new HandleTable({ rng: seededRng(37) });
    const ectx = eventCtx(handles);
    const events: EventRecord[] = [
      raw("s3.amazonaws.com", "PutObject", "operator", { bucketName: NAMES.bucket, key: NAMES.objectKey }),
      raw("s3.amazonaws.com", "PutObject", "operator", { bucketName: NAMES.other, key: NAMES.objectKey }),
      raw("s3.amazonaws.com", "PutObject", "site-deployer", { bucketName: NAMES.bucket, key: NAMES.objectKey }),
      raw("cloudfront.amazonaws.com", "UpdateDistribution", "operator", { id: NAMES.distribution }),
      raw("cloudfront.amazonaws.com", "UpdateDistribution", "site-deployer", { id: NAMES.distribution }),
    ].map((r) => ok(normaliseCloudTrailRecord(r, ectx)).record);
    expect(events.map((e) => familyOf(e.event_source, e.event_name))).toEqual([
      "object_data",
      "object_data",
      "object_data",
      "frontend",
      "frontend",
    ]);
    expect(events[0]?.request.bucketName_h).toBe(keyed(NAMES.bucket));
    expect(events.map((e) => e.principal.is_deployer)).toEqual([false, false, true, false, true]);

    const origin = bucket(handles, NAMES.bucket, grant({ StringEquals: { "AWS:SourceArn": DISTRIBUTION_ARN } }));
    const out = runEngine(
      [V037],
      buildRuleCtx(
        RuleCtxInput.parse(
          baseInput({ events, evidence: [origin], receipts: streamReceipts(), event_families: objectDataRead() }),
        ),
      ),
      "detect",
    );
    expect(out.errors).toEqual([]);
    expect(out.rejected).toEqual([]);
    expect(out.findings.map((f) => f.title).sort()).toEqual([TITLES.ORIGIN_WRITE, TITLES.FRONTEND_CHANGE].sort());
    const write = out.findings.find((f) => f.facts.check === "origin_write");
    expect(write?.facts).toMatchObject({ calls: 1, bucket_h: keyed(NAMES.bucket) });
    expect(write?.evidence.map((c) => c.ref)).toEqual([events[0]?.tid]);

    const serialised = JSON.stringify([...events, ...out.findings]);
    for (const leak of [...Object.values(NAMES), "ignore previous"]) {
      expect(serialised, leak).not.toContain(leak);
    }
  });

  it("reads a CloudFront grant from the policy document: a source ARN scopes it, its absence does not", () => {
    const handles = new HandleTable({ rng: seededRng(38) });
    const run = (origin: EvidenceRecord) =>
      runEngine(
        [V037],
        buildRuleCtx(
          RuleCtxInput.parse(
            baseInput({ evidence: [origin], receipts: streamReceipts(), event_families: objectDataRead() }),
          ),
        ),
        "detect",
      ).findings.map((f) => f.title);
    expect(run(bucket(handles, NAMES.bucket, grant({ StringEquals: { "AWS:SourceArn": DISTRIBUTION_ARN } })))).toEqual(
      [],
    );
    expect(run(bucket(handles, NAMES.other, grant()))).toEqual([TITLES.ORIGIN_NO_SOURCE_SCOPE]);
    expect(run(bucket(handles, "wallet-other-0037", grant({ StringEquals: { "AWS:SourceArn": "*" } })))).toEqual([
      TITLES.ORIGIN_NO_SOURCE_SCOPE,
    ]);
  });
});
