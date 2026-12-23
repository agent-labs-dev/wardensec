import { describe, expect, it } from "vitest";
import { S3_APIS } from "../../collectors/aws/s3.js";
import type { RawPage } from "../../collectors/aws/types.js";
import { type EvidenceRecord, type Finding, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { S3Join } from "../../run/pages/s3.js";
import type { KindItem } from "../../run/pages.js";
import { ACCOUNT, baseInput, NOW, REGION, RUN_ID } from "../__fixtures__/estate.js";
import { receiptsWithS3, unroutedS3Receipt } from "../__fixtures__/V-015a.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { CHECK, TITLES, V015A } from "./V-015a.js";

// The producer → consumer join V-015a rests on (s3 row): the s3 pages arm merges the trail bucket's slice onto its
// listing entry, the normaliser keeps the trail's bucket name only as a keyed hash and the bucket's stable id as the
// same hash, and the rule joins the two without ever seeing the name.

const TRAIL = "org-trail-bucket";
const OTHER = `app-assets-${ACCOUNT}`;
const TRAIL_ARN = `arn:aws:cloudtrail:${REGION}:${ACCOUNT}:trail/org`;
const OWNER_ID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers";
const SHA = sha256Hex("page");
const POLICY = JSON.stringify({
  Version: "2012-10-17",
  Statement: [
    {
      Sid: "AWSCloudTrailWrite",
      Effect: "Allow",
      Principal: { Service: "cloudtrail.amazonaws.com" },
      Action: "s3:PutObject",
      Resource: `arn:aws:s3:::${TRAIL}/AWSLogs/o-exampleorgid/*`,
    },
  ],
});
const PAB_PARTIAL = {
  BlockPublicAcls: true,
  IgnorePublicAcls: false,
  BlockPublicPolicy: true,
  RestrictPublicBuckets: false,
};
const PAB_ALL_TRUE = {
  BlockPublicAcls: true,
  IgnorePublicAcls: true,
  BlockPublicPolicy: true,
  RestrictPublicBuckets: true,
};

function page(api: string, body: RawPage["body"]): RawPage {
  return {
    collector: "s3",
    source: { api, account: ACCOUNT, region: REGION, page: 1, response_sha256: SHA, request: {} },
    observed_at: NOW,
    items: 1,
    body,
  };
}

interface Scenario {
  accountPab: typeof PAB_ALL_TRUE | "absent" | "unrouted";
  bucketPab: typeof PAB_ALL_TRUE | "absent";
  ownership: "BucketOwnerEnforced" | "absent";
  publicAcl: boolean;
}

// The pages the s3 collector streams for one account: the listing, the account block, the trail bucket's slice.
function collectPages(s: Scenario): KindItem[] {
  const join = new S3Join();
  join.absorb(
    page(S3_APIS.list, {
      Buckets: [
        { Name: OTHER, CreationDate: "2026-01-02T03:04:05.000Z", BucketRegion: REGION },
        { Name: TRAIL, CreationDate: "2025-01-02T03:04:05.000Z", BucketRegion: REGION },
      ],
      Owner: { ID: OWNER_ID },
    }),
  );
  const items: KindItem[] = [];
  if (s.accountPab === "absent") {
    items.push(
      ...join.absorb(
        page(S3_APIS.accountPab, { PublicAccessBlockConfiguration: null, AccountId: ACCOUNT, Exists: false }),
      ),
    );
  } else if (s.accountPab !== "unrouted") {
    items.push(
      ...join.absorb(
        page(S3_APIS.accountPab, { PublicAccessBlockConfiguration: s.accountPab, AccountId: ACCOUNT, Exists: true }),
      ),
    );
  }
  join.absorb(page(S3_APIS.location, { LocationConstraint: null, Region: REGION, Bucket: TRAIL }));
  if (s.bucketPab === "absent") {
    join.absorb(page(S3_APIS.pab, { PublicAccessBlockConfiguration: null, Bucket: TRAIL, Exists: false }));
  } else {
    join.absorb(page(S3_APIS.pab, { PublicAccessBlockConfiguration: s.bucketPab, Bucket: TRAIL, Exists: true }));
  }
  join.absorb(page(S3_APIS.policyStatus, { PolicyStatus: { IsPublic: false }, Bucket: TRAIL, Exists: true }));
  join.absorb(page(S3_APIS.policy, { Policy: POLICY, Bucket: TRAIL, Exists: true }));
  if (s.ownership === "absent") {
    join.absorb(page(S3_APIS.ownership, { OwnershipControls: null, Bucket: TRAIL, Exists: false }));
  } else {
    join.absorb(
      page(S3_APIS.ownership, {
        OwnershipControls: { Rules: [{ ObjectOwnership: s.ownership }] },
        Bucket: TRAIL,
        Exists: true,
      }),
    );
  }
  const grants: Record<string, unknown>[] = [
    { Grantee: { Type: "CanonicalUser", ID: OWNER_ID }, Permission: "FULL_CONTROL" },
  ];
  if (s.publicAcl) grants.push({ Grantee: { Type: "Group", URI: ALL_USERS }, Permission: "READ" });
  join.absorb(page(S3_APIS.acl, { Owner: { ID: OWNER_ID }, Grants: grants as RawPage["body"][], Bucket: TRAIL }));
  join.absorb(page(S3_APIS.versioning, { Status: "Enabled", MFADelete: "Disabled", Bucket: TRAIL }));
  items.push(...join.finish());
  return items;
}

const keyed = keyedHasher();

function ctxFor(source: { api: string; page: number }, handles: HandleTable): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: REGION,
    observed_at: NOW,
    source: { api: source.api, page: source.page, response_sha256: SHA },
    keyed,
    handles,
  };
}

function normalise(s: Scenario): EvidenceRecord[] {
  const handles = new HandleTable({ rng: seededRng(11) });
  const out: EvidenceRecord[] = [];
  for (const item of collectPages(s)) {
    const r = normaliseEvidence(item.kind, item.raw, ctxFor(item.source, handles));
    expect(r.ok, `${item.kind}: ${r.ok ? "" : r.detail}`).toBe(true);
    if (r.ok) out.push(r.record);
  }
  const trail = normaliseEvidence(
    "cloudtrail.trail",
    {
      TrailARN: TRAIL_ARN,
      Name: "org",
      S3BucketName: TRAIL,
      S3KeyPrefix: "audit",
      IsMultiRegionTrail: true,
      IsOrganizationTrail: true,
      LogFileValidationEnabled: true,
      HomeRegion: REGION,
      Status: { IsLogging: true, LatestDeliveryTime: "2026-09-08T05:40:00Z" },
    },
    ctxFor({ api: "cloudtrail:DescribeTrails", page: 1 }, handles),
  );
  expect(trail.ok).toBe(true);
  if (trail.ok) out.push(trail.record);
  return out;
}

function run(evidence: EvidenceRecord[], receipts?: ReturnType<typeof receiptsWithS3>) {
  const data = RuleCtxInput.parse(baseInput({ evidence, ...(receipts === undefined ? {} : { receipts }) }));
  const out = runEngine([V015A], buildRuleCtx(data), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

describe("V-015a on collector output", () => {
  it("S3Join → normaliseEvidence → V-015a joins the trail to its bucket by keyed name and grades both halves", () => {
    const evidence = normalise({
      accountPab: PAB_PARTIAL,
      bucketPab: PAB_ALL_TRUE,
      ownership: "absent",
      publicAcl: true,
    });
    const bucket = evidence.find((r) => r.kind === "s3.bucket" && r.material.Ownership !== undefined) as EvidenceRecord;
    const trail = evidence.find((r) => r.kind === "cloudtrail.trail") as EvidenceRecord;
    // The join key: the trail keeps the bucket name only as keyed(name); the bucket's stable id is the same hash.
    expect(trail.material.S3BucketName_h).toBe(keyed(TRAIL));
    expect(bucket.resource.stable_id_h).toBe(keyed(TRAIL));
    // No ownership controls answered = the legacy ObjectWriter, spelled out by the pages arm.
    expect(bucket.material.Ownership).toBe("ObjectWriter");

    const findings = run(evidence);
    expect(findings.map((f) => f.facts.check).sort()).toEqual([CHECK.account_pab, CHECK.trail_bucket_ownership]);
    const account = findings.find((f) => f.facts.check === CHECK.account_pab) as Finding;
    expect(account).toMatchObject({
      title: TITLES.account_pab,
      state: "NEW",
      severity: { assigned: "medium" },
      facts: { flags_false: 2, ignore_public_acls: false, restrict_public_buckets: false },
    });
    expect(account.evidence[0]?.ref).toBe(evidence.find((r) => r.kind === "s3.account_pab")?.eid);
    const ownership = findings.find((f) => f.facts.check === CHECK.trail_bucket_ownership) as Finding;
    expect(ownership).toMatchObject({
      title: TITLES.trail_bucket_ownership,
      severity: { assigned: "high" },
      exposure: { internet: true, external_principal: false },
      facts: { ownership: "ObjectWriter", acl_public: true, acl_grants: 2, policy_public: false, trails: 1 },
    });
    expect(ownership.evidence.map((c) => c.ref)).toEqual([bucket.eid, trail.eid]);
    expect(ownership.resources.map((r) => [r.type, r.asset_class])).toEqual([
      ["AWS::S3::Bucket", "audit_log"],
      ["AWS::CloudTrail::Trail", "audit_log"],
    ]);
    // Neither the bucket name, the owner id nor the trail name reaches a finding.
    const serialised = JSON.stringify(findings);
    for (const raw of [TRAIL, OTHER, OWNER_ID, "org-trail", TRAIL_ARN]) expect(serialised).not.toContain(raw);
  });

  it("an answered absence of the bucket block reads as four flags off, and an all-true estate is quiet", () => {
    const none = run(
      normalise({ accountPab: PAB_ALL_TRUE, bucketPab: "absent", ownership: "BucketOwnerEnforced", publicAcl: false }),
    );
    expect(none.map((f) => [f.facts.check, f.facts.flags_false, f.exposure.internet])).toEqual([
      [CHECK.trail_bucket_pab, 4, false],
    ]);
    expect(
      run(
        normalise({
          accountPab: PAB_ALL_TRUE,
          bucketPab: PAB_ALL_TRUE,
          ownership: "BucketOwnerEnforced",
          publicAcl: false,
        }),
      ),
    ).toEqual([]);
    // The account block answered absent is the AWS default, all four flags off.
    const absent = run(
      normalise({ accountPab: "absent", bucketPab: PAB_ALL_TRUE, ownership: "BucketOwnerEnforced", publicAcl: false }),
    );
    expect(absent.map((f) => [f.facts.check, f.facts.flags_false])).toEqual([[CHECK.account_pab, 4]]);
  });

  it("the build's own S3 Control binding (no page, S3ControlUnrouted on the receipt) yields the UNOBSERVED account check", () => {
    const evidence = normalise({
      accountPab: "unrouted",
      bucketPab: PAB_ALL_TRUE,
      ownership: "BucketOwnerEnforced",
      publicAcl: false,
    });
    expect(evidence.some((r) => r.kind === "s3.account_pab")).toBe(false);
    const findings = run(evidence, receiptsWithS3(unroutedS3Receipt()));
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      state: "UNOBSERVED",
      title: TITLES.account_pab_unobserved,
      facts: { check: CHECK.account_pab, observed: false, collector: "s3", reason: "S3ControlUnrouted", buckets: 2 },
    });
    const listed = evidence
      .filter((r) => r.kind === "s3.bucket")
      .map((r) => r.eid)
      .sort();
    expect(findings[0]?.evidence.map((c) => c.ref).sort()).toEqual(listed);
  });
});
