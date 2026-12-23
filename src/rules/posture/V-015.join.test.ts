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
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { CHECK, TITLES, V015 } from "./V-015.js";

// The producer → consumer join V-015 rests on: the s3 pages arm merges each bucket's detail reads onto its listing
// entry, the normaliser keys the policy's resources and condition values but keeps actions and condition-key names
// literal, and the rule reads the keyed bucket name as the stable id the allowlist is keyed to (run/analyse.ts).

const SITE = "example-site-assets";
const MEDIA = "example-media";
const QUIET = "example-quiet";
const OWNER_ID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers";
const SHA = sha256Hex("page");

const policy = (bucket: string, statements: Record<string, unknown>[]) =>
  JSON.stringify({
    Version: "2012-10-17",
    Statement: statements.map((s) => ({ Resource: `arn:aws:s3:::${bucket}/*`, ...s })),
  });

const SITE_POLICY = policy(SITE, [
  {
    Sid: "PublicRead",
    Effect: "Allow",
    Principal: "*",
    Action: "s3:GetObject",
    Condition: { Bool: { "aws:SecureTransport": "true" } },
  },
  {
    Sid: "FromVpc",
    Effect: "Allow",
    Principal: { AWS: "*" },
    Action: "s3:PutObject",
    Condition: { StringEquals: { "aws:SourceVpce": "vpce-0example" } },
  },
]);
const MEDIA_POLICY = policy(MEDIA, [
  {
    Sid: "HotlinkOnly",
    Effect: "Allow",
    Principal: { AWS: "*" },
    Action: ["s3:GetObject"],
    Condition: { StringLike: { "aws:Referer": ["https://www.example.test/*"] } },
  },
]);

function page(api: string, body: RawPage["body"]): RawPage {
  return {
    collector: "s3",
    source: { api, account: ACCOUNT, region: REGION, page: 1, response_sha256: SHA, request: {} },
    observed_at: NOW,
    items: 1,
    body,
  };
}

function detail(join: S3Join, bucket: string, doc: string, publicAcl: boolean): void {
  join.absorb(page(S3_APIS.location, { LocationConstraint: null, Region: REGION, Bucket: bucket }));
  join.absorb(page(S3_APIS.pab, { PublicAccessBlockConfiguration: null, Bucket: bucket, Exists: false }));
  join.absorb(page(S3_APIS.policyStatus, { PolicyStatus: { IsPublic: true }, Bucket: bucket, Exists: true }));
  join.absorb(page(S3_APIS.policy, { Policy: doc, Bucket: bucket, Exists: true }));
  join.absorb(page(S3_APIS.ownership, { OwnershipControls: null, Bucket: bucket, Exists: false }));
  const grants: Record<string, unknown>[] = [
    { Grantee: { Type: "CanonicalUser", ID: OWNER_ID }, Permission: "FULL_CONTROL" },
  ];
  if (publicAcl) grants.push({ Grantee: { Type: "Group", URI: ALL_USERS }, Permission: "READ" });
  join.absorb(page(S3_APIS.acl, { Owner: { ID: OWNER_ID }, Grants: grants as RawPage["body"][], Bucket: bucket }));
}

// The listing, the account block (absent: nothing blocked), two buckets read in full and one only listed.
function collectPages(): KindItem[] {
  const join = new S3Join();
  join.absorb(
    page(S3_APIS.list, {
      Buckets: [
        { Name: SITE, CreationDate: "2026-01-02T03:04:05.000Z", BucketRegion: REGION },
        { Name: MEDIA, CreationDate: "2026-01-03T03:04:05.000Z", BucketRegion: REGION },
        { Name: QUIET, CreationDate: "2026-01-04T03:04:05.000Z", BucketRegion: REGION },
      ],
      Owner: { ID: OWNER_ID },
    }),
  );
  const items = join.absorb(
    page(S3_APIS.accountPab, { PublicAccessBlockConfiguration: null, AccountId: ACCOUNT, Exists: false }),
  );
  detail(join, SITE, SITE_POLICY, true);
  detail(join, MEDIA, MEDIA_POLICY, false);
  return [...items, ...join.finish()];
}

const keyed = keyedHasher();

function normalise(): EvidenceRecord[] {
  const handles = new HandleTable({ rng: seededRng(15) });
  return collectPages().map((item) => {
    const ctx: NormaliseContext = {
      run_id: RUN_ID,
      account: ACCOUNT,
      region: REGION,
      observed_at: NOW,
      source: { api: item.source.api, page: item.source.page, response_sha256: SHA },
      keyed,
      handles,
    };
    const r = normaliseEvidence(item.kind, item.raw, ctx);
    expect(r.ok, `${item.kind}: ${r.ok ? "" : r.detail}`).toBe(true);
    if (!r.ok) throw new Error(r.detail);
    return r.record;
  });
}

function run(evidence: EvidenceRecord[], policyView: Record<string, unknown> = {}): Finding[] {
  const base = baseInput({ evidence });
  const data = RuleCtxInput.parse({ ...base, policy: policyView });
  const out = runEngine([V015], buildRuleCtx(data), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out.findings;
}

const stableId = (evidence: EvidenceRecord[], name: string): string =>
  (evidence.find((r) => r.kind === "s3.bucket" && r.resource.stable_id_h === keyed(name)) as EvidenceRecord).eid;

describe("V-015 on collector output", () => {
  it("S3Join → normaliseEvidence → V-015 grades the public read, the Referer gate and the open blocks", () => {
    const evidence = normalise();
    // The normaliser keeps actions and condition-key names, and keys the values (I5).
    const site = evidence.find((r) => r.resource.stable_id_h === keyed(SITE)) as EvidenceRecord;
    const statements = (site.material.Policy as { Statement: Record<string, unknown>[] }).Statement;
    expect(statements[0]).toMatchObject({ Effect: "Allow", Action: ["s3:GetObject"], Principal: { Any: true } });
    expect(JSON.stringify(site.material)).not.toContain("vpce-0example");
    expect(JSON.stringify(evidence.map((r) => r.material))).not.toContain(SITE);

    const findings = run(evidence);
    const ofBucket = (name: string) => findings.filter((f) => f.facts.bucket_ref === stableId(evidence, name));
    expect(
      ofBucket(SITE)
        .map((f) => f.facts.check)
        .sort(),
    ).toEqual([CHECK.bucket_pab, CHECK.public_read]);
    expect(ofBucket(SITE).find((f) => f.facts.check === CHECK.public_read)).toMatchObject({
      title: TITLES.public_read,
      severity: { assigned: "critical" },
      // The SecureTransport-only read is public; the VPC-endpoint write is narrowed and is not a read anyway.
      facts: { public_statements: 1, policy_public: true, acl_public: true, policy_status_public: true },
    });
    expect(
      ofBucket(MEDIA)
        .map((f) => f.facts.check)
        .sort(),
    ).toEqual([CHECK.bucket_pab, CHECK.referer_only]);
    // The listed-only bucket is counted, never cleared.
    const unread = findings.find((f) => f.facts.check === CHECK.bucket_detail_unread) as Finding;
    expect(unread).toMatchObject({ state: "UNOBSERVED", facts: { buckets: 1, reason: "DetailNotRead" } });
    expect(unread.evidence[0]?.ref).toBe(stableId(evidence, QUIET));
  });

  it("joins allowlists.intentionally_public_buckets by the keyed name analyse hands the rule", () => {
    const evidence = normalise();
    const findings = run(evidence, { intentionally_public_buckets_h: [{ h: keyed(SITE) }] });
    const site = findings.filter((f) => f.facts.bucket_ref === stableId(evidence, SITE));
    expect(site.map((f) => f.facts.check)).toEqual([CHECK.public_read]);
    expect(site[0]).toMatchObject({
      severity: { assigned: "high", floor: "high" },
      facts: { intentionally_public: true, floor_without_allowlist: "critical" },
    });
  });
});
