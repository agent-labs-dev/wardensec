import {
  GetBucketAclCommand,
  GetBucketLifecycleConfigurationCommand,
  GetBucketLocationCommand,
  GetBucketLoggingCommand,
  GetBucketOwnershipControlsCommand,
  GetBucketPolicyCommand,
  GetBucketPolicyStatusCommand,
  GetBucketVersioningCommand,
  GetPublicAccessBlockCommand,
  ListBucketsCommand,
  type ListBucketsCommandInput,
  type S3Client,
} from "@aws-sdk/client-s3";
import { type AwsClientStub, mockClient } from "aws-sdk-client-mock";
import { describe, expect, it } from "vitest";
import { calibrateAll } from "../../calibrate/severity.js";
import { ACCOUNT_PAB_STABLE_ID, EvidenceSource } from "../../model/evidence.js";
import { sha256Hex } from "../../model/primitives.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import { baseInput, healthyReceipts } from "../../rules/__fixtures__/estate.js";
import { healthyEvidence } from "../../rules/__fixtures__/V-002.js";
import { V002 } from "../../rules/core/V-002.js";
import { buildRuleCtx, RuleCtxInput } from "../../rules/ctx.js";
import { runEngine } from "../../rules/engine.js";
import { V015 } from "../../rules/posture/V-015.js";
import { V015A } from "../../rules/posture/V-015a.js";
import { digestItems, ledgerCounts } from "../../run/digest.js";
import { S3Join } from "../../run/pages/s3.js";
import { ACCOUNT, accessDenied, HOME_REGION, makeCtx, throttled } from "./__fixtures__/context.js";
import {
  ACL_PUBLIC_READ,
  noOwnershipControls,
  noSuchBucket,
  noSuchBucketPolicy,
  noSuchPab,
  type OfflineS3,
  OTHER_BUCKET,
  OWNER,
  offlineS3,
  PAB_ALL_TRUE,
  permanentRedirect,
  THIRD_BUCKET,
  TRAIL_BUCKET,
  TRAIL_BUCKET_POLICY,
  TRAIL_BUCKET_REGION,
} from "./__fixtures__/s3.js";
import { collectS3, regionOfLocationConstraint, S3_APIS } from "./s3.js";
import { ApiCallBudget, type RawPage } from "./types.js";

type Stub = AwsClientStub<S3Client>;
type Bucket = { Name: string; CreationDate: Date; BucketRegion?: string };

const CREATED = new Date("2026-01-02T03:04:05Z");
const TRAIL = { name: TRAIL_BUCKET, regions: [TRAIL_BUCKET_REGION] } as const;
const KEYED = keyedHasher();
// The commands this collector may send; anything else on a client is a data-plane or write call.
const ALLOWED_COMMANDS = new Set([
  "ListBucketsCommand",
  "GetBucketLocationCommand",
  "GetPublicAccessBlockCommand",
  "GetBucketPolicyStatusCommand",
  "GetBucketPolicyCommand",
  "GetBucketOwnershipControlsCommand",
  "GetBucketAclCommand",
  "GetBucketVersioningCommand",
  "GetBucketLoggingCommand",
  "GetBucketLifecycleConfigurationCommand",
]);

function bucket(name: string, region?: string): Bucket {
  return region === undefined
    ? { Name: name, CreationDate: CREATED }
    : { Name: name, CreationDate: CREATED, BucketRegion: region };
}

interface Mocks {
  fx: OfflineS3;
  home: Stub;
  remote: Stub;
}

// Two listing pages from the home endpoint; the trail bucket's slice answered by its own regional host.
function happyMocks(fx: OfflineS3, opts: { regions?: boolean; trailOnSecondPage?: boolean } = {}): Mocks {
  const withRegion = opts.regions ?? true;
  const home = mockClient(fx.client(HOME_REGION));
  const remote = mockClient(fx.client(TRAIL_BUCKET_REGION));
  const first: Bucket[] = [bucket(OTHER_BUCKET, withRegion ? HOME_REGION : undefined)];
  const second: Bucket[] = [bucket(THIRD_BUCKET, withRegion ? HOME_REGION : undefined)];
  (opts.trailOnSecondPage ? second : first).push(bucket(TRAIL_BUCKET, withRegion ? TRAIL_BUCKET_REGION : undefined));
  home
    .on(ListBucketsCommand)
    .callsFake((input: ListBucketsCommandInput) =>
      input.ContinuationToken === undefined
        ? { Buckets: first, Owner: OWNER, ContinuationToken: "c2" }
        : { Buckets: second, Owner: OWNER },
    );
  for (const stub of [home, remote]) {
    stub.on(GetBucketLocationCommand).resolves({ LocationConstraint: TRAIL_BUCKET_REGION });
    stub.on(GetPublicAccessBlockCommand).resolves({ PublicAccessBlockConfiguration: PAB_ALL_TRUE });
    stub.on(GetBucketPolicyStatusCommand).resolves({ PolicyStatus: { IsPublic: false } });
    stub.on(GetBucketPolicyCommand).resolves({ Policy: TRAIL_BUCKET_POLICY });
    stub
      .on(GetBucketOwnershipControlsCommand)
      .resolves({ OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] } });
    stub.on(GetBucketAclCommand).resolves(ACL_PUBLIC_READ);
    stub.on(GetBucketVersioningCommand).resolves({ Status: "Enabled", MFADelete: "Disabled" });
    stub.on(GetBucketLoggingCommand).resolves({ LoggingEnabled: { TargetBucket: "access-logs", TargetPrefix: "t/" } });
    stub
      .on(GetBucketLifecycleConfigurationCommand)
      .resolves({ Rules: [{ ID: "keep", Status: "Enabled", Expiration: { Days: 2557 } }] });
  }
  return { fx, home, remote };
}

function apisOf(pages: RawPage[]): string[] {
  return pages.map((p) => p.source.api);
}

function commandsSent(stub: Stub): string[] {
  return stub.calls().map((c) => c.args[0].constructor.name);
}

function bucketReads(stub: Stub): number {
  return commandsSent(stub).filter((c) => c !== "ListBucketsCommand").length;
}

describe("regionOfLocationConstraint", () => {
  it("maps the legacy spellings and refuses anything that is not a region", () => {
    expect(regionOfLocationConstraint(undefined)).toBe("us-east-1");
    expect(regionOfLocationConstraint(null)).toBe("us-east-1");
    expect(regionOfLocationConstraint("")).toBe("us-east-1");
    expect(regionOfLocationConstraint("EU")).toBe("eu-west-1");
    expect(regionOfLocationConstraint("ap-southeast-1")).toBe("ap-southeast-1");
    expect(regionOfLocationConstraint("not a region")).toBeNull();
  });
});

describe("s3 collector", () => {
  it.each(["unconfigured", "denied", "malformed", "absent", "negative"] as const)(
    "keeps %s bucket reads distinct through collection, joining, normalization and the rule engine",
    async (scenario) => {
      const { fx, remote } = happyMocks(offlineS3());
      if (scenario === "denied") remote.on(GetPublicAccessBlockCommand).rejects(accessDenied());
      if (scenario === "denied")
        remote.on(GetBucketOwnershipControlsCommand).resolves({
          OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerPreferred" }] },
        });
      if (scenario === "malformed") remote.on(GetPublicAccessBlockCommand).resolves({});
      if (scenario === "absent") remote.on(GetPublicAccessBlockCommand).rejects(noSuchPab());
      if (scenario === "negative")
        remote.on(GetPublicAccessBlockCommand).resolves({
          PublicAccessBlockConfiguration: { ...PAB_ALL_TRUE, BlockPublicPolicy: false },
        });
      // The policy is independently adverse: its CloudTrail write grant has no SourceArn/SourceAccount condition.
      const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
      const collected = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, {
        trail_bucket: scenario === "unconfigured" ? { name: TRAIL_BUCKET } : TRAIL,
      });
      const join = new S3Join();
      for (const page of pages) join.absorb(page);
      const item = join.finish().find((item) => item.raw.Name === TRAIL_BUCKET);
      expect(item).toBeDefined();
      if (item === undefined) throw new Error("missing listed bucket");
      const normalized = normaliseEvidence(item.kind, item.raw, {
        run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
        account: item.source.account,
        region: item.source.region,
        observed_at: item.observed_at,
        source: item.source,
        keyed: KEYED,
        handles: new HandleTable({ rng: seededRng(5) }),
      });
      expect(normalized.ok).toBe(true);
      if (!normalized.ok) throw new Error("bucket normalization failed");
      const evidence = healthyEvidence();
      const trail = evidence[0];
      if (trail === undefined) throw new Error("missing trail fixture");
      evidence[0] = { ...trail, material: { ...trail.material, S3BucketName_h: KEYED(TRAIL_BUCKET) } };
      evidence[1] = normalized.record;
      const engine = runEngine(
        [V002, V015A, V015],
        buildRuleCtx(
          RuleCtxInput.parse(
            baseInput({
              evidence,
              receipts: [...healthyReceipts().filter((r) => r.collector !== "s3"), collected.receipt],
            }),
          ),
        ),
        "detect",
      );
      expect(engine.errors).toEqual([]);
      expect(engine.rejected).toEqual([]);
      const findings = calibrateAll(engine.findings, new Map(), ["core"]).findings.filter(
        (f) => f.rule_id === "V-002" && String(f.facts.check).startsWith("bucket_"),
      );
      const slice = engine.findings.filter(
        (f) => f.rule_id === "V-015a" && String(f.facts.check).startsWith("trail_bucket_"),
      );
      expect(slice.every((f) => f.region === TRAIL_BUCKET_REGION)).toBe(true);
      if (scenario === "unconfigured") {
        expect(slice).toHaveLength(2);
        expect(slice.every((f) => f.state === "UNOBSERVED" && f.severity.assigned === "info")).toBe(true);
      }
      if (scenario === "denied") {
        expect(slice.find((f) => f.facts.check === "trail_bucket_pab")).toMatchObject({
          state: "UNOBSERVED",
          severity: { assigned: "info" },
        });
        expect(slice.find((f) => f.facts.check === "trail_bucket_ownership")).toMatchObject({
          state: "NEW",
          severity: { assigned: "high" },
          facts: { ownership: "BucketOwnerPreferred" },
        });
      }
      const exposureGaps = engine.findings.filter((f) => f.rule_id === "V-015" && f.state === "UNOBSERVED");
      expect(exposureGaps.every((f) => f.severity.assigned === "info")).toBe(true);
      expect(
        exposureGaps.filter((f) => f.facts.check === "bucket_detail_unread").every((f) => f.region === undefined),
      ).toBe(true);
      expect(findings.every((f) => f.region === TRAIL_BUCKET_REGION)).toBe(true);
      const gaps = findings.filter((f) => f.state === "UNOBSERVED");
      expect(ledgerCounts(gaps, null)).toMatchObject({
        open_critical: 0,
        open_high: 0,
        by_severity: { critical: 0, high: 0, info: gaps.length },
      });
      expect(
        digestItems({
          findings: gaps,
          byEid: new Map(),
          handles: new HandleTable({ rng: seededRng(5) }),
          ranking: null,
          verdicts: null,
          repost: new Set(),
        }),
      ).toEqual([]);
      const pab = findings.find((f) => f.facts.check === "bucket_pab");
      expect(pab).toBeDefined();
      if (scenario === "unconfigured" || scenario === "denied" || scenario === "malformed") {
        expect(pab).toMatchObject({
          state: "UNOBSERVED",
          title: "Trail bucket public access block not checked",
          severity: { floor: "info", ceiling: "info", assigned: "info" },
        });
      } else {
        expect(pab?.state).not.toBe("UNOBSERVED");
        expect(pab?.severity.assigned).toBe("critical");
      }
      if (scenario === "unconfigured") {
        expect(findings.every((f) => f.state === "UNOBSERVED" && f.severity.assigned === "info")).toBe(true);
        expect(collected.trail_bucket?.reads.public_access_block).toBe("unread");
        expect(commandsSent(remote)).toEqual([]);
      } else {
        const policy = findings.find((f) => f.facts.check === "bucket_policy_condition");
        expect(policy).toMatchObject({
          title: "Trail bucket policy missing or grants CloudTrail without a source condition",
          severity: { assigned: "critical" },
          facts: { unconditioned_grants: 1 },
        });
        expect(policy?.state).not.toBe("UNOBSERVED");
        expect(policy?.evidence[0]?.fields).toEqual(["material.Policy"]);
        expect(collected.trail_bucket?.reads.public_access_block).toBe(
          scenario === "absent" ? "absent" : scenario === "negative" ? "ok" : "failed",
        );
      }
    },
  );

  it("refuses the global scope", async () => {
    const { ctx, sink } = makeCtx();
    await expect(collectS3(ctx, { clients: offlineS3().clients, keyed: KEYED }, sink)).rejects.toThrow(/home-region/);
  });

  it("lists every bucket from the home endpoint, reads the account PAB, and reads the trail bucket on its own regional host only", async () => {
    const { fx, home, remote } = happyMocks(offlineS3());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, { trail_bucket: TRAIL });
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "s3",
      region: HOME_REGION,
      status: "OK",
      pages: 12,
      items: 13,
      api_calls: 12,
      next_token_exhausted: true,
      errors: [],
      expected_actions_denied: [],
    });
    expect(r).toMatchObject({
      buckets: 3,
      listing_exhausted: true,
      account_pab: "ok",
      trail_bucket: {
        status: "read",
        region: TRAIL_BUCKET_REGION,
        region_source: "listed",
        region_mismatch: false,
        reads: {
          location: "ok",
          public_access_block: "ok",
          policy_status: "ok",
          policy: "ok",
          ownership_controls: "ok",
          acl: "ok",
          versioning: "ok",
          logging: "ok",
          lifecycle: "ok",
        },
      },
    });

    // Hosts: the home endpoint for the listing, s3.<TRAIL_BUCKET_REGION> for every bucket read, nothing else.
    expect(fx.requested).toEqual([
      { account: ACCOUNT, region: HOME_REGION },
      { account: ACCOUNT, region: TRAIL_BUCKET_REGION },
    ]);
    expect(commandsSent(home)).toEqual(["ListBucketsCommand", "ListBucketsCommand"]);
    expect(bucketReads(remote)).toBe(9);
    for (const stub of [home, remote]) for (const c of commandsSent(stub)) expect(ALLOWED_COMMANDS.has(c)).toBe(true);
    expect(home.commandCalls(ListBucketsCommand)[0]?.args[0].input).toEqual({
      MaxBuckets: 1000,
      ContinuationToken: undefined,
    });
    expect(home.commandCalls(ListBucketsCommand)[1]?.args[0].input).toEqual({
      MaxBuckets: 1000,
      ContinuationToken: "c2",
    });
    expect(remote.commandCalls(GetBucketPolicyCommand)[0]?.args[0].input).toEqual({ Bucket: TRAIL_BUCKET });
    expect(fx.control.calls).toEqual([{ AccountId: ACCOUNT }]);

    for (const p of pages) {
      expect(EvidenceSource.parse(p.source)).toEqual(p.source);
      expect(p.collector).toBe("s3");
      expect(p.source.region).toBe(HOME_REGION);
    }
    expect(apisOf(pages)).toEqual([
      S3_APIS.list,
      S3_APIS.list,
      S3_APIS.accountPab,
      S3_APIS.location,
      S3_APIS.pab,
      S3_APIS.policyStatus,
      S3_APIS.policy,
      S3_APIS.ownership,
      S3_APIS.acl,
      S3_APIS.versioning,
      S3_APIS.logging,
      S3_APIS.lifecycle,
    ]);
    expect(pages.filter((p) => p.source.api === S3_APIS.list).map((p) => p.source.page)).toEqual([1, 2]);
    expect(pages[0]?.source.request).toEqual({ MaxBuckets: 1000 });
    expect(pages[3]?.source.request).toEqual({});

    const listing = JSON.stringify(pages[0]?.body);
    expect(listing).toContain(OWNER.ID);
    expect(listing).not.toContain(OWNER.DisplayName);
    expect(pages[0]?.body).toMatchObject({
      Buckets: [
        expect.objectContaining({ Name: OTHER_BUCKET, BucketRegion: HOME_REGION }),
        expect.objectContaining({ Name: TRAIL_BUCKET, BucketRegion: TRAIL_BUCKET_REGION }),
      ],
    });
    expect(pages[2]?.body).toEqual({ PublicAccessBlockConfiguration: PAB_ALL_TRUE, AccountId: ACCOUNT, Exists: true });
    expect(pages[3]?.body).toEqual({
      LocationConstraint: TRAIL_BUCKET_REGION,
      Region: TRAIL_BUCKET_REGION,
      Bucket: TRAIL_BUCKET,
    });
    expect(pages[4]?.body).toEqual({
      PublicAccessBlockConfiguration: PAB_ALL_TRUE,
      Bucket: TRAIL_BUCKET,
      Exists: true,
    });
    expect(pages[6]?.body).toEqual({ Policy: TRAIL_BUCKET_POLICY, Bucket: TRAIL_BUCKET, Exists: true });
    expect(pages[7]?.body).toMatchObject({
      OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] },
    });
    const acl = JSON.stringify(pages[8]?.body);
    expect(acl).toContain("http://acs.amazonaws.com/groups/global/AllUsers");
    expect(acl).toContain(OWNER.ID);
    expect(acl).not.toContain("DisplayName");
    expect(acl).not.toContain("EmailAddress");
    expect(acl).not.toContain("someone@example.test");
    expect(pages[9]?.body).toEqual({ Status: "Enabled", MFADelete: "Disabled", Bucket: TRAIL_BUCKET });
  });

  it("a missing public access block, policy or ownership control is an answered absence: a page saying so, no error", async () => {
    const fx = offlineS3(() => Promise.reject(noSuchPab()));
    const { remote } = happyMocks(fx);
    remote.on(GetPublicAccessBlockCommand).rejects(noSuchPab());
    remote.on(GetBucketPolicyStatusCommand).rejects(noSuchBucketPolicy());
    remote.on(GetBucketPolicyCommand).rejects(noSuchBucketPolicy());
    remote.on(GetBucketOwnershipControlsCommand).rejects(noOwnershipControls());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, { trail_bucket: TRAIL });
    expect(r.receipt).toMatchObject({ status: "OK", errors: [], pages: 12, api_calls: 12 });
    expect(r.account_pab).toBe("absent");
    expect(r.trail_bucket?.reads).toMatchObject({
      public_access_block: "absent",
      policy_status: "absent",
      policy: "absent",
      ownership_controls: "absent",
      acl: "ok",
    });
    const body = (api: string) => pages.find((p) => p.source.api === api)?.body;
    expect(body(S3_APIS.accountPab)).toEqual({
      PublicAccessBlockConfiguration: null,
      AccountId: ACCOUNT,
      Exists: false,
    });
    expect(body(S3_APIS.pab)).toEqual({ PublicAccessBlockConfiguration: null, Bucket: TRAIL_BUCKET, Exists: false });
    expect(body(S3_APIS.policyStatus)).toEqual({ PolicyStatus: null, Bucket: TRAIL_BUCKET, Exists: false });
    expect(body(S3_APIS.policy)).toEqual({ Policy: null, Bucket: TRAIL_BUCKET, Exists: false });
    expect(body(S3_APIS.ownership)).toEqual({ OwnershipControls: null, Bucket: TRAIL_BUCKET, Exists: false });
  });

  it("a denied GetBucketPolicy is PARTIAL(AccessDenied) naming the action; the other reads still land", async () => {
    const { fx, remote } = happyMocks(offlineS3());
    remote.on(GetBucketPolicyCommand).rejects(accessDenied("AccessDenied"));
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, { trail_bucket: TRAIL });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      next_token_exhausted: false,
      expected_actions_denied: ["s3:GetBucketPolicy"],
      errors: [{ api: S3_APIS.policy, code: "AccessDenied", count: 1 }],
    });
    expect(r.trail_bucket).toMatchObject({
      status: "read",
      reads: { policy: "failed", policy_status: "ok", ownership_controls: "ok", acl: "ok", versioning: "ok" },
    });
    expect(apisOf(pages)).not.toContain(S3_APIS.policy);
    expect(apisOf(pages)).toContain(S3_APIS.versioning);
    expect(remote.commandCalls(GetBucketPolicyCommand)).toHaveLength(1);
  });

  it("a denied ListBuckets is FAILED(AccessDenied) and calls nothing else", async () => {
    const { fx, home, remote } = happyMocks(offlineS3());
    home.on(ListBucketsCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, { trail_bucket: TRAIL });
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      pages: 0,
      api_calls: 1,
      next_token_exhausted: false,
      expected_actions_denied: ["s3:ListAllMyBuckets"],
      errors: [{ api: S3_APIS.list, code: "AccessDeniedException", count: 1 }],
    });
    expect(r).toMatchObject({ buckets: 0, account_pab: "unread", trail_bucket: { status: "unlisted" } });
    expect(pages).toHaveLength(0);
    expect(fx.control.calls).toEqual([]);
    expect(commandsSent(remote)).toEqual([]);
    expect(fx.requested).toEqual([{ account: ACCOUNT, region: HOME_REGION }]);
  });

  it("the trail bucket is read only by the account that lists it; elsewhere the slice is not_owned and costs nothing", async () => {
    const { fx, remote } = happyMocks(offlineS3());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, {
      trail_bucket: { name: "log-archive-trail-bucket", regions: [TRAIL_BUCKET_REGION] },
    });
    expect(r.receipt).toMatchObject({ status: "OK", pages: 3, api_calls: 3 });
    expect(r.trail_bucket).toMatchObject({ status: "not_owned", region: null, reads: { location: "unread" } });
    expect(fx.requested).toEqual([{ account: ACCOUNT, region: HOME_REGION }]);
    expect(commandsSent(remote)).toEqual([]);
    expect(apisOf(pages)).toEqual([S3_APIS.list, S3_APIS.list, S3_APIS.accountPab]);

    const none = await collectS3(makeCtx({ region: HOME_REGION }).ctx, { clients: fx.clients, keyed: KEYED }, sink);
    expect(none.trail_bucket).toBeNull();
    expect(none.receipt.status).toBe("OK");
  });

  it("an unknown trail-bucket region is asked of the home endpoint: a legacy EU answer resolves to eu-west-1 and the reads stay home", async () => {
    const { fx, home, remote } = happyMocks(offlineS3(), { regions: false });
    home.on(GetBucketLocationCommand).resolves({ LocationConstraint: "EU" });
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, {
      trail_bucket: { name: TRAIL_BUCKET },
    });
    expect(r.receipt).toMatchObject({ status: "OK", pages: 12, api_calls: 12 });
    expect(r.trail_bucket).toMatchObject({
      status: "read",
      region: "eu-west-1",
      region_source: "located",
      region_mismatch: false,
      reads: { location: "ok", acl: "ok" },
    });
    expect(HOME_REGION).toBe("eu-west-1");
    expect(fx.requested).toEqual([{ account: ACCOUNT, region: HOME_REGION }]);
    expect(commandsSent(remote)).toEqual([]);
    expect(bucketReads(home)).toBe(9);
    expect(apisOf(pages).filter((a) => a === S3_APIS.location)).toHaveLength(1);
    expect(pages.find((p) => p.source.api === S3_APIS.location)?.body).toEqual({
      LocationConstraint: "EU",
      Region: "eu-west-1",
      Bucket: TRAIL_BUCKET,
    });
  });

  it("a redirect from the home endpoint leaves the region unresolved: PARTIAL with the code, no other host touched", async () => {
    const { fx, home, remote } = happyMocks(offlineS3(), { regions: false });
    home.on(GetBucketLocationCommand).rejects(permanentRedirect());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, {
      trail_bucket: { name: TRAIL_BUCKET },
    });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "ReadFailed",
      next_token_exhausted: false,
      expected_actions_denied: [],
      errors: [{ api: S3_APIS.location, code: "PermanentRedirect", count: 1 }],
    });
    expect(r.trail_bucket).toMatchObject({
      status: "region_unresolved",
      region: null,
      reads: { location: "failed", public_access_block: "unread" },
    });
    expect(fx.requested).toEqual([{ account: ACCOUNT, region: HOME_REGION }]);
    expect(commandsSent(home)).toEqual(["ListBucketsCommand", "ListBucketsCommand", "GetBucketLocationCommand"]);
    expect(commandsSent(remote)).toEqual([]);
    expect(apisOf(pages)).toEqual([S3_APIS.list, S3_APIS.list, S3_APIS.accountPab]);
  });

  it("the deploy's region serves when the listing carries none; a listing that disagrees with it stops the slice, no other host dialled", async () => {
    const configured = happyMocks(offlineS3(), { regions: false });
    const first = makeCtx({ region: HOME_REGION });
    const a = await collectS3(first.ctx, { clients: configured.fx.clients, keyed: KEYED }, first.sink, {
      trail_bucket: TRAIL,
    });
    expect(a.receipt.status).toBe("OK");
    expect(a.trail_bucket).toMatchObject({
      status: "read",
      region: TRAIL_BUCKET_REGION,
      region_source: "configured",
      region_mismatch: false,
      reads: { location: "ok" },
    });
    expect(configured.fx.requested).toEqual([
      { account: ACCOUNT, region: HOME_REGION },
      { account: ACCOUNT, region: TRAIL_BUCKET_REGION },
    ]);
    expect(bucketReads(configured.remote)).toBe(9);
    expect(bucketReads(configured.home)).toBe(0);

    // The pin is the host the proxy allowlist was rendered for: a listing that names another region is a
    // mismatch to report, never a host to dial.
    const stale = happyMocks(offlineS3());
    const second = makeCtx({ region: HOME_REGION });
    const b = await collectS3(second.ctx, { clients: stale.fx.clients, keyed: KEYED }, second.sink, {
      trail_bucket: { name: TRAIL_BUCKET, regions: ["eu-central-1"] },
    });
    // A refusal to dial a host the egress allowlist was never rendered for is a declared gap, not a partial
    // read: the receipt is OK and names what went unread, and V-002's and V-015a's bucket halves go UNOBSERVED.
    expect(b.receipt).toMatchObject({
      status: "OK",
      next_token_exhausted: true,
      expected_actions_denied: [],
      errors: [{ api: S3_APIS.location, code: "TrailBucketRegionMismatch", count: 1 }],
    });
    // The gap names the bucket as the differ knows it (its stable id, keyed) and the host the allowlist lacks.
    expect(b.receipt.declared).toEqual([
      {
        code: "TrailBucketRegionMismatch",
        subject: "trail_bucket",
        counted: 1,
        total: 1,
        members_hash: expect.stringMatching(/^[0-9a-f]{64}$/),
        members: [KEYED(TRAIL_BUCKET)],
        region: TRAIL_BUCKET_REGION,
      },
    ]);
    expect(b.trail_bucket).toMatchObject({
      status: "region_mismatch",
      region: TRAIL_BUCKET_REGION,
      region_source: "listed",
      region_mismatch: true,
      reads: { location: "unread", policy: "unread" },
    });
    expect(stale.fx.requested).toEqual([{ account: ACCOUNT, region: HOME_REGION }]);
    expect(commandsSent(stale.remote)).toEqual([]);
    expect(apisOf(second.pages)).toEqual([S3_APIS.list, S3_APIS.list, S3_APIS.accountPab]);
  });

  it("the pinned host answering another region for the bucket stops the slice with the mismatch", async () => {
    const { fx, remote } = happyMocks(offlineS3(), { regions: false });
    remote.on(GetBucketLocationCommand).resolves({ LocationConstraint: "eu-central-1" });
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, { trail_bucket: TRAIL });
    expect(r.receipt).toMatchObject({
      status: "OK",
      errors: [{ api: S3_APIS.location, code: "TrailBucketRegionMismatch", count: 1 }],
    });
    expect(r.trail_bucket).toMatchObject({
      status: "region_mismatch",
      region: "eu-central-1",
      region_source: "configured",
      region_mismatch: true,
      reads: { location: "ok", public_access_block: "unread" },
    });
    expect(commandsSent(remote)).toEqual(["GetBucketLocationCommand"]);
    expect(apisOf(pages)).toEqual([S3_APIS.list, S3_APIS.list, S3_APIS.accountPab, S3_APIS.location]);
  });

  it("an unknown location constraint from the authorized host stops all detail reads", async () => {
    const { fx, remote } = happyMocks(offlineS3());
    remote.on(GetBucketLocationCommand).resolves({ LocationConstraint: "not-a-region" as never });
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const result = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, { trail_bucket: TRAIL });
    expect(result.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "ReadFailed",
      errors: [{ api: S3_APIS.location, code: "UnknownLocationConstraint", count: 1 }],
    });
    expect(result.trail_bucket).toMatchObject({
      status: "region_unresolved",
      reads: { public_access_block: "unread", policy: "unread", versioning: "unread" },
    });
    expect(commandsSent(remote)).toEqual(["GetBucketLocationCommand"]);
  });

  it("malformed detail bodies remain failed reads while valid empty defaults are answered", async () => {
    const { fx, remote } = happyMocks(offlineS3());
    remote.on(GetBucketPolicyCommand).resolves({ Policy: "{}" });
    remote.on(GetBucketPolicyStatusCommand).resolves({ PolicyStatus: {} });
    remote.on(GetBucketLifecycleConfigurationCommand).resolves({});
    remote.on(GetBucketLoggingCommand).resolves({ LoggingEnabled: {} as never });
    remote.on(GetBucketVersioningCommand).resolves({});
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const result = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, { trail_bucket: TRAIL });
    expect(result.receipt.status).toBe("PARTIAL");
    expect(result.trail_bucket?.reads).toMatchObject({
      policy: "failed",
      policy_status: "failed",
      lifecycle: "failed",
      logging: "failed",
      versioning: "ok",
    });
    expect(apisOf(pages)).not.toContain(S3_APIS.policy);
    expect(apisOf(pages)).not.toContain(S3_APIS.logging);
    expect(apisOf(pages)).not.toContain(S3_APIS.lifecycle);
    expect(apisOf(pages)).toContain(S3_APIS.versioning);
  });

  it("reads a trail bucket in any configured region: the second of two is dialled, and no other host", async () => {
    const { fx, home, remote } = happyMocks(offlineS3());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, {
      trail_bucket: { name: TRAIL_BUCKET, regions: ["eu-central-1", TRAIL_BUCKET_REGION] },
    });
    expect(r.receipt).toMatchObject({ status: "OK", errors: [], pages: 12, api_calls: 12 });
    expect(r.receipt.declared ?? []).toEqual([]);
    expect(r.trail_bucket).toMatchObject({
      status: "read",
      region: TRAIL_BUCKET_REGION,
      region_source: "listed",
      region_mismatch: false,
      reads: { location: "ok", public_access_block: "ok", policy: "ok", versioning: "ok" },
    });
    expect(fx.requested).toEqual([
      { account: ACCOUNT, region: HOME_REGION },
      { account: ACCOUNT, region: TRAIL_BUCKET_REGION },
    ]);
    expect(bucketReads(remote)).toBe(9);
    expect(bucketReads(home)).toBe(0);
    expect(apisOf(pages).filter((a) => a === S3_APIS.location)).toHaveLength(1);
  });

  it("still refuses a trail bucket outside every configured region: declared, no host beyond home dialled", async () => {
    const { fx, remote } = happyMocks(offlineS3());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, {
      trail_bucket: { name: TRAIL_BUCKET, regions: ["eu-central-1", "us-east-1"] },
    });
    expect(r.receipt).toMatchObject({
      status: "OK",
      errors: [{ api: S3_APIS.location, code: "TrailBucketRegionMismatch", count: 1 }],
    });
    expect(r.receipt.declared).toEqual([
      expect.objectContaining({
        code: "TrailBucketRegionMismatch",
        subject: "trail_bucket",
        members: [KEYED(TRAIL_BUCKET)],
        region: TRAIL_BUCKET_REGION,
      }),
    ]);
    expect(r.trail_bucket).toMatchObject({
      status: "region_mismatch",
      region: TRAIL_BUCKET_REGION,
      region_source: "listed",
      region_mismatch: true,
      reads: { location: "unread", policy: "unread" },
    });
    expect(fx.requested).toEqual([{ account: ACCOUNT, region: HOME_REGION }]);
    expect(commandsSent(remote)).toEqual([]);
    expect(apisOf(pages)).toEqual([S3_APIS.list, S3_APIS.list, S3_APIS.accountPab]);
  });

  it("with several regions and none on the listing the home endpoint names it: inside the list its host confirms and reads; outside, nothing more is dialled", async () => {
    const inside = happyMocks(offlineS3(), { regions: false });
    const first = makeCtx({ region: HOME_REGION });
    const a = await collectS3(first.ctx, { clients: inside.fx.clients, keyed: KEYED }, first.sink, {
      trail_bucket: { name: TRAIL_BUCKET, regions: ["eu-central-1", TRAIL_BUCKET_REGION] },
    });
    expect(a.receipt).toMatchObject({ status: "OK", errors: [], pages: 13, api_calls: 13 });
    expect(a.trail_bucket).toMatchObject({
      status: "read",
      region: TRAIL_BUCKET_REGION,
      region_source: "located",
      region_mismatch: false,
      reads: { location: "ok", acl: "ok" },
    });
    expect(inside.fx.requested).toEqual([
      { account: ACCOUNT, region: HOME_REGION },
      { account: ACCOUNT, region: TRAIL_BUCKET_REGION },
    ]);
    expect(commandsSent(inside.home)).toEqual(["ListBucketsCommand", "ListBucketsCommand", "GetBucketLocationCommand"]);
    expect(bucketReads(inside.remote)).toBe(9);

    const outside = happyMocks(offlineS3(), { regions: false });
    const second = makeCtx({ region: HOME_REGION });
    const b = await collectS3(second.ctx, { clients: outside.fx.clients, keyed: KEYED }, second.sink, {
      trail_bucket: { name: TRAIL_BUCKET, regions: ["eu-central-1", "us-east-1"] },
    });
    expect(b.receipt).toMatchObject({
      status: "OK",
      pages: 4,
      api_calls: 4,
      errors: [{ api: S3_APIS.location, code: "TrailBucketRegionMismatch", count: 1 }],
    });
    expect(b.trail_bucket).toMatchObject({
      status: "region_mismatch",
      region: TRAIL_BUCKET_REGION,
      region_source: "located",
      region_mismatch: true,
      reads: { location: "ok", public_access_block: "unread" },
    });
    expect(outside.fx.requested).toEqual([{ account: ACCOUNT, region: HOME_REGION }]);
    expect(commandsSent(outside.remote)).toEqual([]);
  });

  it("without a configured region only the home host may be dialled: an off-home listing is region_unconfigured", async () => {
    const { fx, remote } = happyMocks(offlineS3());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, {
      trail_bucket: { name: TRAIL_BUCKET },
    });
    expect(r.receipt).toMatchObject({
      status: "OK",
      errors: [{ api: S3_APIS.location, code: "TrailBucketRegionUnconfigured", count: 1 }],
    });
    expect(r.trail_bucket).toMatchObject({
      status: "region_unconfigured",
      region: TRAIL_BUCKET_REGION,
      region_source: "listed",
      region_mismatch: false,
    });
    expect(fx.requested).toEqual([{ account: ACCOUNT, region: HOME_REGION }]);
    expect(commandsSent(remote)).toEqual([]);
    expect(apisOf(pages)).toEqual([S3_APIS.list, S3_APIS.list, S3_APIS.accountPab]);
  });

  it("a build with no S3 Control route declares the account PAB unmade: an error entry on an OK receipt, no page", async () => {
    const { fx, home } = happyMocks(offlineS3());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: { ...fx.clients, s3control: () => null }, keyed: KEYED }, sink, {
      trail_bucket: TRAIL,
    });
    expect(r.receipt).toMatchObject({
      status: "OK",
      next_token_exhausted: true,
      pages: 11,
      api_calls: 11,
      expected_actions_denied: [],
      errors: [{ api: S3_APIS.accountPab, code: "S3ControlUnrouted", count: 1 }],
    });
    expect(r.account_pab).toBe("unrouted");
    // The gap's identity hashes the same stable id its members list keys; hashing the account would let the two
    // disagree about which subject went unread.
    expect(r.receipt.declared).toEqual([
      {
        code: "S3ControlUnrouted",
        subject: "account_pab",
        counted: 1,
        total: 1,
        members_hash: sha256Hex(ACCOUNT_PAB_STABLE_ID),
        members: [KEYED(ACCOUNT_PAB_STABLE_ID)],
      },
    ]);
    expect(r.trail_bucket?.status).toBe("read");
    expect(fx.control.calls).toEqual([]);
    expect(apisOf(pages)).not.toContain(S3_APIS.accountPab);
    expect(commandsSent(home)).toEqual(["ListBucketsCommand", "ListBucketsCommand"]);
  });

  it("a NoSuchBucket on a read that has an absence code is an error, not an answer", async () => {
    const { fx, remote } = happyMocks(offlineS3());
    remote.on(GetPublicAccessBlockCommand).rejects(noSuchBucket());
    const { ctx, sink, pages } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, { trail_bucket: TRAIL });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "ReadFailed",
      errors: [{ api: S3_APIS.pab, code: "NoSuchBucket", count: 1 }],
    });
    expect(r.trail_bucket?.reads).toMatchObject({ public_access_block: "failed", policy_status: "ok" });
    expect(apisOf(pages)).not.toContain(S3_APIS.pab);
  });

  it("persistent throttling on the second listing page is PARTIAL(Throttled); a trail bucket beyond the cut is unlisted", async () => {
    const { fx, home, remote } = happyMocks(offlineS3(), { trailOnSecondPage: true });
    home.on(ListBucketsCommand, { ContinuationToken: "c2" }).rejects(throttled());
    const { ctx, sink, pages, clock } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, { trail_bucket: TRAIL });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "Throttled", next_token_exhausted: false });
    expect(r.receipt.errors).toContainEqual({ api: S3_APIS.list, code: "ThrottlingException", count: 3 });
    expect(clock.sleeps.length).toBeGreaterThanOrEqual(2);
    expect(ctx.limiters.bucket(`s3/${ACCOUNT}`).currentRate).toBe(0.625);
    expect(r).toMatchObject({
      buckets: 1,
      listing_exhausted: false,
      account_pab: "ok",
      trail_bucket: { status: "unlisted" },
    });
    expect(apisOf(pages)).toEqual([S3_APIS.list, S3_APIS.accountPab]);
    expect(commandsSent(remote)).toEqual([]);
  });

  it("stops with BudgetExhausted when the account's call budget runs out", async () => {
    const { fx } = happyMocks(offlineS3());
    const { ctx, sink } = makeCtx({ region: HOME_REGION, budget: { api_calls: new ApiCallBudget(2) } });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, { trail_bucket: TRAIL });
    expect(r.receipt).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted", api_calls: 2, pages: 2 });
    expect(r.account_pab).toBe("failed");
    expect(fx.control.calls).toEqual([]);
    // The location confirm on the pinned host was the first read the budget refused; the rest were never asked.
    expect(r.trail_bucket).toMatchObject({ status: "region_unresolved", reads: { location: "failed", acl: "unread" } });
  });

  it("an invalid trail-bucket name never reaches a request", async () => {
    const { fx, remote } = happyMocks(offlineS3());
    const { ctx, sink } = makeCtx({ region: HOME_REGION });
    const r = await collectS3(ctx, { clients: fx.clients, keyed: KEYED }, sink, {
      trail_bucket: { name: "Not_A_Bucket/../x" },
    });
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "FieldPolicy",
      errors: [{ api: S3_APIS.location, code: "InvalidBucketName", count: 1 }],
    });
    expect(r.trail_bucket?.status).toBe("invalid_name");
    expect(fx.requested).toEqual([{ account: ACCOUNT, region: HOME_REGION }]);
    expect(commandsSent(remote)).toEqual([]);
  });
});
