import { describe, expect, it } from "vitest";
import { S3_APIS } from "../../collectors/aws/s3.js";
import type { RawPage } from "../../collectors/aws/types.js";
import { ACCOUNT, RUN_ID, T0 } from "../../model/__fixtures__/samples.js";
import { type EvidenceSource, eidFor, sha256Hex } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import type { KindItem } from "../pages.js";
import { isS3Page, S3Join } from "./s3.js";

const HOME: EvidenceSource["region"] = "eu-west-1";
const TRAIL = "org-trail-bucket";
const OTHER = "app-assets-123456789012";
const SHA = "a".repeat(64);
const AT = "2026-09-08T06:00:00.000Z";
const OWNER_ID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const READS_NONE = {
  location: false,
  public_access_block: false,
  policy_status: false,
  policy: false,
  ownership_controls: false,
  acl: false,
  versioning: false,
  logging: false,
  lifecycle: false,
};
const READS_ALL = Object.fromEntries(Object.keys(READS_NONE).map((k) => [k, true]));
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

function page(api: string, body: RawPage["body"], n = 1): RawPage {
  return {
    collector: "s3",
    source: { api, account: ACCOUNT, region: HOME, page: n, response_sha256: SHA, request: {} },
    observed_at: AT,
    items: 1,
    body,
  };
}

function listing(): RawPage {
  return page(S3_APIS.list, {
    Buckets: [
      { Name: OTHER, CreationDate: "2026-01-02T03:04:05.000Z", BucketRegion: HOME },
      { Name: TRAIL, CreationDate: "2025-01-02T03:04:05.000Z", BucketRegion: "us-west-2" },
    ],
    Owner: { ID: OWNER_ID },
  });
}

function trailSlice(join: S3Join): void {
  join.absorb(page(S3_APIS.location, { LocationConstraint: "us-west-2", Region: "us-west-2", Bucket: TRAIL }));
  join.absorb(
    page(S3_APIS.pab, {
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: true,
        IgnorePublicAcls: true,
        BlockPublicPolicy: true,
        RestrictPublicBuckets: true,
      },
      Bucket: TRAIL,
      Exists: true,
    }),
  );
  join.absorb(page(S3_APIS.policyStatus, { PolicyStatus: { IsPublic: false }, Bucket: TRAIL, Exists: true }));
  join.absorb(page(S3_APIS.policy, { Policy: POLICY, Bucket: TRAIL, Exists: true }));
  join.absorb(
    page(S3_APIS.ownership, {
      OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] },
      Bucket: TRAIL,
      Exists: true,
    }),
  );
  join.absorb(
    page(S3_APIS.acl, {
      Owner: { ID: OWNER_ID },
      Grants: [
        { Grantee: { Type: "CanonicalUser", ID: OWNER_ID }, Permission: "FULL_CONTROL" },
        { Grantee: { Type: "Group", URI: "http://acs.amazonaws.com/groups/global/AllUsers" }, Permission: "READ" },
      ],
      Bucket: TRAIL,
    }),
  );
  join.absorb(page(S3_APIS.versioning, { Status: "Enabled", MFADelete: "Disabled", Bucket: TRAIL }));
  join.absorb(
    page(S3_APIS.logging, { LoggingEnabled: { TargetBucket: "access-logs", TargetPrefix: "t/" }, Bucket: TRAIL }),
  );
  join.absorb(
    page(S3_APIS.lifecycle, {
      Rules: [{ ID: "keep", Status: "Enabled", Expiration: { Days: 2557 } }],
      Bucket: TRAIL,
      Exists: true,
    }),
  );
}

function ctxFor(item: KindItem): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: item.source.account,
    region: item.source.region,
    observed_at: T0,
    source: { api: item.source.api, page: item.source.page, response_sha256: sha256Hex("page") },
    keyed: keyedHasher(),
    handles: new HandleTable({ rng: seededRng(5) }),
  };
}

describe("S3Join", () => {
  it("merges the trail bucket's slice onto its listing entry; other buckets leave with name and region; the account PAB leaves at once", () => {
    const join = new S3Join();
    expect(isS3Page(listing())).toBe(true);
    expect(join.absorb(listing())).toEqual([]);
    expect(
      join.absorb(
        page(S3_APIS.accountPab, {
          PublicAccessBlockConfiguration: {
            BlockPublicAcls: true,
            IgnorePublicAcls: false,
            BlockPublicPolicy: true,
            RestrictPublicBuckets: false,
          },
          AccountId: ACCOUNT,
          Exists: true,
        }),
      ),
    ).toEqual([
      expect.objectContaining({
        kind: "s3.account_pab",
        raw: {
          PublicAccessBlockConfiguration: {
            BlockPublicAcls: true,
            IgnorePublicAcls: false,
            BlockPublicPolicy: true,
            RestrictPublicBuckets: false,
          },
        },
      }),
    ]);
    trailSlice(join);
    expect(join.absorb(page("s3:GetBucketTagging", { Bucket: TRAIL }))).toEqual([]);
    const items = join.finish();
    expect(items.map((i) => i.kind)).toEqual(["s3.bucket", "s3.bucket"]);
    // A listed bucket with no detail page: every read unmade.
    expect(items[0]?.raw).toEqual({
      Name: OTHER,
      Arn: `arn:aws:s3:::${OTHER}`,
      CreationDate: "2026-01-02T03:04:05.000Z",
      Location: HOME,
      Reads: READS_NONE,
    });
    expect(items[1]?.raw).toEqual({
      Name: TRAIL,
      Arn: `arn:aws:s3:::${TRAIL}`,
      CreationDate: "2025-01-02T03:04:05.000Z",
      Location: "us-west-2",
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: true,
        IgnorePublicAcls: true,
        BlockPublicPolicy: true,
        RestrictPublicBuckets: true,
      },
      PolicyStatus: { IsPublic: false },
      Policy: POLICY,
      Ownership: "BucketOwnerEnforced",
      Acl: {
        Grants: [
          { Grantee: { Type: "CanonicalUser", ID: OWNER_ID }, Permission: "FULL_CONTROL" },
          { Grantee: { Type: "Group", URI: "http://acs.amazonaws.com/groups/global/AllUsers" }, Permission: "READ" },
        ],
      },
      Versioning: { Status: "Enabled", MFADelete: "Disabled" },
      Logging: { Enabled: true, TargetBucket: "access-logs" },
      Lifecycle: { Rules: [{ ID: "keep", Status: "Enabled", Expiration: { Days: 2557 } }] },
      Reads: READS_ALL,
    });
    // The joined item carries the listing page's provenance.
    expect(items[1]?.source.api).toBe(S3_APIS.list);
    expect(join.unmapped).toEqual({ "s3:GetBucketTagging": 1 });
    expect(join.finish()).toEqual([]);
  });

  it("an answered absence becomes the AWS default: no PAB blocks nothing, no ownership controls is ObjectWriter, no policy is not public", () => {
    const join = new S3Join();
    expect(
      join.absorb(
        page(S3_APIS.accountPab, { PublicAccessBlockConfiguration: null, AccountId: ACCOUNT, Exists: false }),
      )[0]?.raw,
    ).toEqual({
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: false,
        IgnorePublicAcls: false,
        BlockPublicPolicy: false,
        RestrictPublicBuckets: false,
      },
    });
    join.absorb(listing());
    join.absorb(page(S3_APIS.pab, { PublicAccessBlockConfiguration: null, Bucket: TRAIL, Exists: false }));
    join.absorb(page(S3_APIS.policyStatus, { PolicyStatus: null, Bucket: TRAIL, Exists: false }));
    join.absorb(page(S3_APIS.policy, { Policy: null, Bucket: TRAIL, Exists: false }));
    join.absorb(page(S3_APIS.ownership, { OwnershipControls: null, Bucket: TRAIL, Exists: false }));
    join.absorb(page(S3_APIS.versioning, { Bucket: TRAIL }));
    const trail = join.finish().find((i) => i.raw.Name === TRAIL);
    expect(trail?.raw).toEqual({
      Name: TRAIL,
      Arn: `arn:aws:s3:::${TRAIL}`,
      CreationDate: "2025-01-02T03:04:05.000Z",
      Location: "us-west-2",
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: false,
        IgnorePublicAcls: false,
        BlockPublicPolicy: false,
        RestrictPublicBuckets: false,
      },
      PolicyStatus: { IsPublic: false },
      Ownership: "ObjectWriter",
      // The policy and versioning pages carried nothing to merge; Reads still says the API answered them.
      Reads: {
        ...READS_NONE,
        public_access_block: true,
        policy_status: true,
        policy: true,
        ownership_controls: true,
        versioning: true,
      },
    });
  });

  it("access logging off and no lifecycle configuration are answers: Enabled false and an empty rule list, both reads made", () => {
    const join = new S3Join();
    join.absorb(listing());
    // GetBucketLogging answers a bucket that logs nothing with no LoggingEnabled at all.
    join.absorb(page(S3_APIS.logging, { Bucket: TRAIL }));
    join.absorb(page(S3_APIS.lifecycle, { Rules: null, Bucket: TRAIL, Exists: false }));
    const trail = join.finish().find((i) => i.raw.Name === TRAIL);
    expect(trail?.raw.Logging).toEqual({ Enabled: false });
    expect(trail?.raw.Lifecycle).toEqual({ Rules: [] });
    expect(trail?.raw.Reads).toEqual({ ...READS_NONE, logging: true, lifecycle: true });
  });

  it("a refused trail bucket leaves with its listing fields and every read false: what the rule reads as unobserved, never as absent", () => {
    const join = new S3Join();
    join.absorb(listing());
    const trail = join.finish().find((i) => i.raw.Name === TRAIL);
    expect(trail?.raw).toEqual({
      Name: TRAIL,
      Arn: `arn:aws:s3:::${TRAIL}`,
      CreationDate: "2025-01-02T03:04:05.000Z",
      Location: "us-west-2",
      Reads: READS_NONE,
    });
    // A page that failed to arrive for one read leaves only that read false.
    const again = new S3Join();
    again.absorb(listing());
    again.absorb(page(S3_APIS.pab, { PublicAccessBlockConfiguration: null, Bucket: TRAIL, Exists: false }));
    expect(again.finish().find((i) => i.raw.Name === TRAIL)?.raw.Reads).toEqual({
      ...READS_NONE,
      public_access_block: true,
    });
  });

  it("an answered absence with no listing still leaves as a bucket that carries its read", () => {
    const join = new S3Join();
    expect(join.absorb(page(S3_APIS.policy, { Bucket: TRAIL, Policy: null, Exists: false }))).toEqual([]);
    const items = join.finish();
    expect(items).toHaveLength(1);
    const raw = items[0]?.raw as Record<string, unknown>;
    expect(raw.Name).toBe(TRAIL);
    expect(raw.Policy).toBeUndefined();
    expect((raw.Reads as Record<string, boolean>).policy).toBe(true);
    expect((raw.Reads as Record<string, boolean>).versioning).toBe(false);
  });

  it("a bucket whose listing page was never reached still leaves from its own pages", () => {
    const join = new S3Join();
    join.absorb(page(S3_APIS.versioning, { Status: "Suspended", Bucket: TRAIL }));
    const items = join.finish();
    expect(items).toEqual([
      expect.objectContaining({
        kind: "s3.bucket",
        raw: {
          Name: TRAIL,
          Arn: `arn:aws:s3:::${TRAIL}`,
          Versioning: { Status: "Suspended" },
          Reads: { ...READS_NONE, versioning: true },
        },
      }),
    ]);
    expect(items[0]?.source.api).toBe(S3_APIS.versioning);
  });

  it("the joined items normalise to the s3.bucket and s3.account_pab specs", () => {
    const join = new S3Join();
    join.absorb(listing());
    const [pab] = join.absorb(
      page(S3_APIS.accountPab, { PublicAccessBlockConfiguration: null, AccountId: ACCOUNT, Exists: false }),
    );
    trailSlice(join);
    const items = join.finish();
    const trail = items.find((i) => i.raw.Name === TRAIL);
    const other = items.find((i) => i.raw.Name === OTHER);
    if (pab === undefined || trail === undefined || other === undefined) throw new Error("items missing");

    const p = normaliseEvidence(pab.kind, pab.raw, ctxFor(pab));
    if (!p.ok) throw new Error(`${p.reason}: ${p.detail}`);
    expect(p.record.eid).toBe(eidFor("s3.account_pab", ACCOUNT, HOME, "account-public-access-block"));
    expect(p.record.material).toEqual({
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: false,
        IgnorePublicAcls: false,
        BlockPublicPolicy: false,
        RestrictPublicBuckets: false,
      },
    });

    const t = normaliseEvidence(trail.kind, trail.raw, ctxFor(trail));
    if (!t.ok) throw new Error(`${t.reason}: ${t.detail}`);
    expect(t.record.eid).toBe(eidFor("s3.bucket", ACCOUNT, HOME, TRAIL));
    expect(t.record.resource.type).toBe("AWS::S3::Bucket");
    expect(t.record.material).toMatchObject({
      Location: "us-west-2",
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: true,
        IgnorePublicAcls: true,
        BlockPublicPolicy: true,
        RestrictPublicBuckets: true,
      },
      PolicyStatus: { IsPublic: false },
      Policy: { Version: "2012-10-17", Statement: [expect.objectContaining({ Effect: "Allow" })] },
      Ownership: "BucketOwnerEnforced",
      Versioning: { Status: "Enabled", MFADelete: "Disabled" },
      Reads: READS_ALL,
      Acl: {
        Grants: [
          {
            Grantee: { Type: "CanonicalUser", ID_h: expect.stringMatching(/^[0-9a-f]{32}$/) },
            Permission: "FULL_CONTROL",
          },
          { Grantee: { Type: "Group", URI: "http://acs.amazonaws.com/groups/global/AllUsers" }, Permission: "READ" },
        ],
      },
    });
    expect(JSON.stringify(t.record)).not.toContain(OWNER_ID);
    expect(t.record.untrusted["material.Name"]).toMatch(/^STR#\d+$/);

    const o = normaliseEvidence(other.kind, other.raw, ctxFor(other));
    if (!o.ok) throw new Error(`${o.reason}: ${o.detail}`);
    expect(o.record.material).toEqual({
      Arn_h: expect.stringMatching(/^[0-9a-f]{32}$/),
      CreationDate: "2026-01-02T03:04:05.000Z",
      Location: HOME,
      Reads: READS_NONE,
    });
  });
});
