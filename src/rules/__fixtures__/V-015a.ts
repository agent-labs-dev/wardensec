// V-015a scenarios: builders for the s3 M1 slice's kinds (s3.account_pab, s3.bucket, cloudtrail.trail) as
// normalise/kinds.ts emits them, plus the fixtures/rules/V-015a/* specs the generator writes. Nothing here names
// a real estate; handles are fixed so the generated files are byte-stable.

import type { z } from "zod";
import type { CollectorReceipt, EvidenceRecord, KeyedHash, ReceiptError, RegionOrGlobal } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { FixtureExpect, FixtureKind } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, OTHER_ACCOUNT, REGION, RUN_ID, receipt } from "./estate.js";

export const TRAIL_BUCKET_H: KeyedHash = "77777777777777777777777777777777";
export const OTHER_BUCKET_H: KeyedHash = "88888888888888888888888888888888";
export const ACCOUNT_PAB_H: KeyedHash = "99999999999999999999999999999999";
export const OWNER_H: KeyedHash = "abababababababababababababababab";
export const TRAIL_ARN = `arn:aws:cloudtrail:${REGION}:${ACCOUNT}:trail/org`;
export const TRAIL_BUCKET_NAME = "org-trail-bucket";
export const OTHER_BUCKET_NAME = `app-assets-${ACCOUNT}`;
export const ALL_USERS_URI = "http://acs.amazonaws.com/groups/global/AllUsers";
export const AUTHENTICATED_USERS_URI = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers";
export const ACCOUNT_PAB_API = "s3control:GetPublicAccessBlock";
export const S3_CONTROL_UNROUTED_CODE = "S3ControlUnrouted";
export const LOCATION_API = "s3:GetBucketLocation";

export interface PabFlags {
  BlockPublicAcls: boolean;
  IgnorePublicAcls: boolean;
  BlockPublicPolicy: boolean;
  RestrictPublicBuckets: boolean;
}

export const PAB_ALL_TRUE: PabFlags = {
  BlockPublicAcls: true,
  IgnorePublicAcls: true,
  BlockPublicPolicy: true,
  RestrictPublicBuckets: true,
};
export const PAB_PARTIAL: PabFlags = {
  BlockPublicAcls: true,
  IgnorePublicAcls: false,
  BlockPublicPolicy: true,
  RestrictPublicBuckets: false,
};
// What the pages arm spells out for an answered NoSuchPublicAccessBlockConfiguration.
export const PAB_NONE: PabFlags = {
  BlockPublicAcls: false,
  IgnorePublicAcls: false,
  BlockPublicPolicy: false,
  RestrictPublicBuckets: false,
};

export type Ownership = "BucketOwnerEnforced" | "BucketOwnerPreferred" | "ObjectWriter";

export interface RecordOpts {
  account?: string;
  region?: RegionOrGlobal;
  handle?: `res-${number}`;
  str?: `STR#${number}`;
}

// The trail bucket's M1 slice as pages/s3.ts merges it; every key absent = that read unmade.
export interface BucketDetail {
  pab?: PabFlags;
  ownership?: Ownership;
  policy_public?: boolean;
  acl_public?: boolean;
  acl?: false;
  // run/pages/s3.ts Reads: which detail reads answered; a scenario that leaves it out is a pre-Reads record.
  reads?: Record<string, boolean>;
}

// The refused trail bucket: every detail read unmade.
export const READS_NONE: Record<string, boolean> = {
  location: false,
  public_access_block: false,
  policy_status: false,
  policy: false,
  ownership_controls: false,
  acl: false,
  versioning: false,
};

function source(api: string, account: string, region: RegionOrGlobal, stableId: string, request = {}) {
  return { api, account, region, page: 1, response_sha256: sha256Hex(`page|${stableId}`), request };
}

export function accountPabRecord(pab: PabFlags, opts: RecordOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const material = { PublicAccessBlockConfiguration: { ...pab } };
  return {
    eid: eidFor("s3.account_pab", account, region, "account"),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex("v|account"),
    kind: "s3.account_pab",
    source: source(ACCOUNT_PAB_API, account, region, `pab|${account}`),
    resource: { type: "AWS::S3::AccountPublicAccessBlock", stable_id_h: ACCOUNT_PAB_H, handle: opts.handle ?? "res-1" },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function bucketRecord(
  name: string,
  hash: KeyedHash,
  detail: BucketDetail = {},
  opts: RecordOpts = {},
): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const grants: Record<string, unknown>[] = [
    { Grantee: { Type: "CanonicalUser", ID_h: OWNER_H }, Permission: "FULL_CONTROL" },
  ];
  if (detail.acl_public === true) grants.push({ Grantee: { Type: "Group", URI: ALL_USERS_URI }, Permission: "READ" });
  const material: Record<string, unknown> = {
    CreationDate: "2025-01-02T03:04:05.000Z",
    Location: region,
    ...(detail.pab !== undefined ? { PublicAccessBlockConfiguration: { ...detail.pab } } : {}),
    ...(detail.ownership !== undefined ? { Ownership: detail.ownership } : {}),
    ...(detail.policy_public !== undefined ? { PolicyStatus: { IsPublic: detail.policy_public } } : {}),
    ...(detail.acl !== false && (detail.acl_public !== undefined || detail.ownership !== undefined)
      ? { Acl: { Grants: grants }, Versioning: { Status: "Enabled", MFADelete: "Disabled" } }
      : {}),
    // The join's word on which reads answered (run/pages/s3.ts); unspelled unless the scenario says.
    ...(detail.reads !== undefined ? { Reads: detail.reads } : {}),
  };
  return {
    eid: eidFor("s3.bucket", account, region, name),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${name}`),
    kind: "s3.bucket",
    source: source("s3:ListBuckets", account, region, name, { MaxBuckets: 1000 }),
    resource: { type: "AWS::S3::Bucket", stable_id_h: hash, handle: opts.handle ?? "res-2" },
    observed_at: NOW,
    material: material as EvidenceRecord["material"],
    volatile: {},
    untrusted: { "material.Name": opts.str ?? "STR#1" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

// A cloudtrail.trail record: the bucket name survives only as its keyed hash (kinds.ts S3BucketName: id).
export function trailRecord(arn: string, bucketHash: KeyedHash, opts: RecordOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const material = {
    IsMultiRegionTrail: true,
    IsOrganizationTrail: true,
    LogFileValidationEnabled: true,
    IncludeGlobalServiceEvents: true,
    HomeRegion: region,
    S3BucketName_h: bucketHash,
    Status: { IsLogging: true },
  };
  return {
    eid: eidFor("cloudtrail.trail", account, region, arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "cloudtrail.trail",
    source: source("cloudtrail:DescribeTrails", account, region, arn, { includeShadowTrails: false }),
    resource: {
      type: "AWS::CloudTrail::Trail",
      stable_id_h: sha256Hex(arn).slice(0, 32),
      handle: opts.handle ?? "res-3",
    },
    observed_at: NOW,
    material,
    volatile: { Status: { LatestDeliveryTime: "2026-09-08T05:40:00.000Z" } },
    untrusted: { "material.Name": opts.str ?? "STR#2" },
    fingerprints: {},
    asset_class: "audit_log",
    collector_run_id: RUN_ID,
  };
}

export interface S3ReceiptOpts {
  account?: string;
  region?: string;
  status?: CollectorReceipt["status"];
  reason?: CollectorReceipt["reason"];
  errors?: ReceiptError[];
}

// The s3 slice's receipt; `errors` is how it declares a read it did not make (S3ControlUnrouted, the region pin).
export function s3Receipt(opts: S3ReceiptOpts = {}): CollectorReceipt {
  const r = receipt("s3", {
    ...(opts.account !== undefined ? { account: opts.account } : {}),
    ...(opts.region !== undefined ? { region: opts.region } : {}),
    ...(opts.status !== undefined ? { status: opts.status } : {}),
    ...(opts.reason !== undefined ? { reason: opts.reason } : {}),
  });
  return { ...r, errors: opts.errors ?? [] };
}

export const UNROUTED_ERROR: ReceiptError = { api: ACCOUNT_PAB_API, code: S3_CONTROL_UNROUTED_CODE, count: 1 };

export function unroutedS3Receipt(opts: Omit<S3ReceiptOpts, "errors" | "status" | "reason"> = {}): CollectorReceipt {
  return s3Receipt({ ...opts, errors: [UNROUTED_ERROR] });
}

export function receiptsWithS3(s3: CollectorReceipt): CollectorReceipt[] {
  return [...healthyReceipts().filter((r) => r.collector !== "s3"), s3];
}

// A scenario: the records a run would hold, plus the receipts when they differ from the healthy estate's.
export interface Scenario {
  evidence: EvidenceRecord[];
  receipts?: CollectorReceipt[];
}

export const TRAIL_BUCKET_OK: BucketDetail = {
  pab: PAB_ALL_TRUE,
  ownership: "BucketOwnerEnforced",
  policy_public: false,
};

// The healthy estate: account PAB all-true, the org trail's bucket enforced and blocked, one plain bucket.
export function v015aHealthy(): Scenario {
  return {
    evidence: [
      accountPabRecord(PAB_ALL_TRUE),
      bucketRecord(TRAIL_BUCKET_NAME, TRAIL_BUCKET_H, TRAIL_BUCKET_OK, { handle: "res-2", str: "STR#1" }),
      bucketRecord(OTHER_BUCKET_NAME, OTHER_BUCKET_H, {}, { handle: "res-4", str: "STR#3" }),
      trailRecord(TRAIL_ARN, TRAIL_BUCKET_H),
    ],
  };
}

export function v015aAccountPabPartial(): Scenario {
  const healthy = v015aHealthy().evidence;
  return { evidence: [accountPabRecord(PAB_PARTIAL), ...healthy.filter((r) => r.kind !== "s3.account_pab")] };
}

export function v015aTrailBucketWeak(): Scenario {
  return {
    evidence: [
      accountPabRecord(PAB_ALL_TRUE),
      bucketRecord(
        TRAIL_BUCKET_NAME,
        TRAIL_BUCKET_H,
        { pab: PAB_PARTIAL, ownership: "BucketOwnerPreferred", policy_public: false, acl_public: true },
        { handle: "res-2", str: "STR#1" },
      ),
      bucketRecord(OTHER_BUCKET_NAME, OTHER_BUCKET_H, {}, { handle: "res-4", str: "STR#3" }),
      trailRecord(TRAIL_ARN, TRAIL_BUCKET_H),
    ],
  };
}

// No s3.account_pab record at all: the build has no S3 Control route (STATUS B31).
export function v015aUnrouted(): Scenario {
  const healthy = v015aHealthy().evidence;
  return {
    evidence: healthy.filter((r) => r.kind !== "s3.account_pab"),
    receipts: receiptsWithS3(unroutedS3Receipt()),
  };
}

// The trail bucket listed but its regional reads refused by the region pin: no PAB, no Ownership material.
export function v015aTrailReadsUnmade(): Scenario {
  return {
    evidence: [
      accountPabRecord(PAB_ALL_TRUE),
      bucketRecord(TRAIL_BUCKET_NAME, TRAIL_BUCKET_H, { reads: READS_NONE }, { handle: "res-2", str: "STR#1" }),
      trailRecord(TRAIL_ARN, TRAIL_BUCKET_H),
    ],
    receipts: receiptsWithS3(
      s3Receipt({
        status: "PARTIAL",
        reason: "PaginationIncomplete",
        errors: [{ api: LOCATION_API, code: "TrailBucketRegionMismatch", count: 1 }],
      }),
    ),
  };
}

export interface FixtureSpec {
  path: string;
  fixture: {
    name: string;
    rule_id: "V-015a";
    kind: FixtureKind;
    input: RuleCtxInput;
    expect: z.input<typeof FixtureExpect>;
  };
}

const failed = (collector: "s3" | "cloudtrail-posture") =>
  receipt(collector, { status: "FAILED", reason: "AccessDenied" });

// fixtures/rules/V-015a/{pos,neg,empty}: the generator writes these verbatim; the rule test asserts the files
// on disk equal this output.
export function v015aFixtures(): FixtureSpec[] {
  return [
    {
      path: "fixtures/rules/V-015a/pos/account-pab-not-all-true.json",
      fixture: {
        name: "account public access block with two flags off; the trail bucket is clean",
        rule_id: "V-015a",
        kind: "positive",
        input: baseInput(v015aAccountPabPartial()),
        expect: {
          findings: 1,
          severities: { "*": "medium" },
          facts: [
            {
              check: "account_pab",
              observed: true,
              block_public_acls: true,
              ignore_public_acls: false,
              block_public_policy: true,
              restrict_public_buckets: false,
              flags_false: 2,
            },
          ],
          titles: ["Account public access block not fully enabled"],
        },
      },
    },
    {
      path: "fixtures/rules/V-015a/pos/trail-bucket-weak-pab-and-acl-ownership.json",
      fixture: {
        name: "trail bucket: PAB with two flags off, ObjectOwnership BucketOwnerPreferred, AllUsers ACL grant",
        rule_id: "V-015a",
        kind: "positive",
        input: baseInput(v015aTrailBucketWeak()),
        expect: {
          findings: 2,
          severities: { "*": "medium" },
          facts: [
            {
              check: "trail_bucket_pab",
              observed: true,
              flags_false: 2,
              acl_public: true,
              policy_public: false,
              trails: 1,
            },
            { check: "trail_bucket_ownership", observed: true, ownership: "BucketOwnerPreferred", acl_public: true },
          ],
          titles: [
            "Trail bucket public access block not fully enabled",
            "Trail bucket object ownership not BucketOwnerEnforced",
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-015a/pos/account-pab-unrouted.json",
      fixture: {
        name: "no S3 Control route: the account check is UNOBSERVED naming the s3 collector and S3ControlUnrouted",
        rule_id: "V-015a",
        kind: "positive",
        input: baseInput(v015aUnrouted()),
        expect: {
          findings: 1,
          severities: { "*": "info" },
          facts: [
            {
              check: "account_pab",
              observed: false,
              collector: "s3",
              api: ACCOUNT_PAB_API,
              reason: S3_CONTROL_UNROUTED_CODE,
              buckets: 2,
            },
          ],
          titles: ["Account public access block not observed"],
        },
      },
    },
    {
      path: "fixtures/rules/V-015a/pos/trail-bucket-reads-unmade.json",
      fixture: {
        name: "trail bucket regional reads refused by the region pin: both sub-checks UNOBSERVED on a PARTIAL receipt",
        rule_id: "V-015a",
        kind: "positive",
        input: baseInput(v015aTrailReadsUnmade()),
        expect: {
          findings: 2,
          unobserved: true,
          severities: { "*": "info" },
          facts: [
            { check: "trail_bucket_pab", observed: false, collector: "s3", reason: "TrailBucketRegionMismatch" },
            { check: "trail_bucket_ownership", observed: false, collector: "s3", reason: "TrailBucketRegionMismatch" },
          ],
          titles: ["Trail bucket public access block not observed", "Trail bucket object ownership not observed"],
        },
      },
    },
    {
      path: "fixtures/rules/V-015a/neg/all-true-and-owner-enforced.json",
      fixture: {
        name: "account PAB all-true; trail bucket PAB all-true and BucketOwnerEnforced; a plain bucket unread by design",
        rule_id: "V-015a",
        kind: "negative",
        input: baseInput({
          evidence: [
            ...v015aHealthy().evidence,
            // Another account's trail names a bucket this account does not list: not this scope's to decide.
            trailRecord(`arn:aws:cloudtrail:${REGION}:${OTHER_ACCOUNT}:trail/other`, OTHER_BUCKET_H, {
              account: OTHER_ACCOUNT,
              handle: "res-5",
              str: "STR#4",
            }),
          ],
        }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-015a/empty/s3-receipt-failed.json",
      fixture: {
        name: "s3 collector FAILED: the rule is UNOBSERVED, never clean",
        rule_id: "V-015a",
        kind: "empty",
        input: baseInput({ ...v015aAccountPabPartial(), receipts: receiptsWithS3(failed("s3")) }),
        expect: { findings: 0, unobserved: true, skipped: true },
      },
    },
    {
      path: "fixtures/rules/V-015a/empty/cloudtrail-posture-receipt-failed.json",
      fixture: {
        name: "cloudtrail-posture FAILED: the trail join cannot be made, the rule is UNOBSERVED",
        rule_id: "V-015a",
        kind: "empty",
        input: baseInput({
          ...v015aTrailBucketWeak(),
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-posture"),
            failed("cloudtrail-posture"),
          ],
        }),
        expect: { findings: 0, unobserved: true, skipped: true },
      },
    },
  ];
}
