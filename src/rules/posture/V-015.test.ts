import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  DETAIL_BUDGET_EXHAUSTED,
  REGION_OUTSIDE_SCOPE,
  S3_APIS,
  S3_CONTROL_UNROUTED,
} from "../../collectors/aws/s3.js";
import { type EvidenceRecord, type Finding, Finding as FindingSchema } from "../../model/index.js";
import { keyedHasher } from "../../normalise/__fixtures__/ctx.js";
import { normalisePolicyDocument } from "../../normalise/evidence.js";
import { floorDemotions } from "../../policy/delta.js";
import { baseInput, NOW } from "../__fixtures__/estate.js";
import {
  type Condition,
  DATA_BUCKET,
  DATA_BUCKET_H,
  detailBucket,
  PUBLIC_READ,
  READS_ALL,
  READS_NONE,
  SITE_BUCKET,
  SITE_BUCKET_H,
  statement,
  v015Blocked,
  v015Fixtures,
  v015PublicPolicyAndAcl,
} from "../__fixtures__/V-015.js";
import {
  accountPabRecord,
  PAB_ALL_TRUE,
  PAB_NONE,
  PAB_PARTIAL,
  receiptsWithS3,
  TRAIL_ARN,
  trailRecord,
  unroutedS3Receipt,
} from "../__fixtures__/V-015a.js";
import { catalogEntry, catalogMismatches, loadCatalog } from "../catalog.js";
import { restricted } from "../conditions.js";
import { buildRuleCtx, type RuleCtxInput as Input, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { loadRuleFixture, repoRoot, runFixture } from "../fixtures.js";
import { ruleContractViolations } from "../invariants.js";
import { ACL_API, CHECK, DETAIL_SCAN_CODE, POLICY_API, policyView, TITLES, V015 } from "./V-015.js";
import { TITLES as V015A_TITLES } from "./V-015a.js";

type Ctx = Partial<Input> & { policy?: Record<string, unknown> };

function run(input: Ctx = {}) {
  const { policy, ...rest } = input;
  const base = baseInput(rest);
  const data = RuleCtxInput.parse(policy === undefined ? base : { ...base, policy });
  const out = runEngine([V015], buildRuleCtx(data), "detect");
  expect(out.errors).toEqual([]);
  expect(out.rejected).toEqual([]);
  return out;
}

const byCheck = (findings: readonly Finding[], check: string): Finding[] =>
  findings.filter((f) => f.facts.check === check);

const one = (findings: readonly Finding[], check: string): Finding => {
  const hits = byCheck(findings, check);
  expect(hits, check).toHaveLength(1);
  return hits[0] as Finding;
};

// One bucket under an account block that leaves everything open, its own block off too.
function openBucket(statements: Record<string, unknown>[], extra: Partial<Parameters<typeof detailBucket>[2]> = {}) {
  return {
    evidence: [
      accountPabRecord(PAB_NONE),
      detailBucket(
        SITE_BUCKET,
        SITE_BUCKET_H,
        { pab: PAB_NONE, statements, status: false, acl_public: false, ownership: "BucketOwnerEnforced", ...extra },
        { handle: "res-2", str: "STR#1" },
      ),
    ],
  };
}

const conditioned = (...conditions: Condition[]) => statement({ conditions });

describe("V-015 S3 public exposure", () => {
  it("declares its checks, matches the catalog row and passes the rule contract", () => {
    expect(V015).toMatchObject({ band: ["info", "critical"], remediation: "R-13", pack: "core", checkFact: "check" });
    expect(V015.checks?.map((c) => c.id)).toEqual([
      CHECK.bucket_pab,
      CHECK.public_read,
      CHECK.referer_only,
      CHECK.bucket_detail_unread,
    ]);
    expect(ruleContractViolations(V015)).toEqual([]);
    expect(catalogMismatches(V015, catalogEntry(loadCatalog(), "V-015"))).toEqual([]);
    // The detail APIs it names are the collector's own strings.
    expect([POLICY_API, ACL_API]).toEqual([S3_APIS.policy, S3_APIS.acl]);
    expect(DETAIL_SCAN_CODE).toEqual({ budget: DETAIL_BUDGET_EXHAUSTED, region: REGION_OUTSIDE_SCOPE });
    // Adds to the slice, never repeats it: no title of V-015a's.
    for (const t of Object.values(V015A_TITLES)) expect(Object.values(TITLES)).not.toContain(t);
  });

  it("ships fixtures that hold, and the files on disk equal the scenarios", () => {
    const specs = v015Fixtures();
    expect(specs.map((s) => s.path).sort()).toEqual(
      [...V015.fixtures.positive, ...V015.fixtures.negative, ...V015.fixtures.empty].sort(),
    );
    for (const spec of specs) {
      const onDisk = JSON.parse(readFileSync(resolve(repoRoot(), spec.path), "utf8"));
      expect(onDisk, spec.path).toEqual(JSON.parse(JSON.stringify(spec.fixture)));
      expect(runFixture(V015, loadRuleFixture(spec.path)).failures, spec.path).toEqual([]);
    }
  });

  it("grades a world-readable bucket CRITICAL on the internet, cites the bucket first and round-trips its fingerprint", () => {
    const out = run(v015PublicPolicyAndAcl());
    const f = one(out.findings, CHECK.public_read);
    expect(FindingSchema.safeParse(f).success).toBe(true);
    expect(f).toMatchObject({
      title: TITLES.public_read,
      state: "NEW",
      severity: { floor: "critical", ceiling: "critical" },
      exposure: { internet: true, external_principal: false },
      facts: { policy_public: true, acl_public: true, policy_basis: "statements", public_statements: 1 },
    });
    const bucket = out.findings[0]?.evidence[0]?.ref;
    expect(f.evidence[0]?.ref).toBe(bucket);
    expect(f.facts.bucket_ref).toBe(bucket);
    expect(V015.fingerprint(f)).toBe(f.fingerprint);
    // The open bucket block is its own finding, HIGH and not on the internet.
    expect(one(out.findings, CHECK.bucket_pab)).toMatchObject({
      severity: { floor: "high" },
      exposure: { internet: false },
      facts: { flags_not_in_force: 4, sensitive: false, block_public_acls: false },
    });
  });

  it("reads conditions as the AWS public evaluation does: only a narrowing key under a positive operator restricts", () => {
    const vpce: Condition = { op: "StringEquals", key: "aws:SourceVpce", values: ["67676767676767676767676767676767"] };
    const restricted = [
      conditioned(vpce),
      conditioned({ op: "ArnEquals", key: "aws:PrincipalArn", values: ["12121212121212121212121212121212"] }),
      conditioned({ op: "Bool", key: "aws:SecureTransport", values: ["true"] }, vpce),
    ];
    for (const st of restricted) expect(policyView({ Statement: [st] }).public_statements, JSON.stringify(st)).toBe(0);
    const open = [
      PUBLIC_READ,
      conditioned({ op: "Bool", key: "aws:SecureTransport", values: ["true"] }),
      conditioned({ op: "StringNotEquals", key: "aws:SourceVpce", values: ["67676767676767676767676767676767"] }),
      conditioned({ op: "StringEqualsIfExists", key: "aws:SourceVpce", values: ["67676767676767676767676767676767"] }),
      conditioned({ op: "StringLike", key: "aws:PrincipalArn", values: ["*"] }),
      conditioned({ op: "Null", key: "aws:SourceVpce", values: ["true"] }),
      // Null … false only demands the key's presence (any caller's own endpoint), and a
      // pattern, a policy variable ("wild:<h>") or a "*" anywhere in the list is not a fixed value.
      conditioned({ op: "Null", key: "aws:SourceVpce", values: ["false"] }),
      conditioned({ op: "ArnLike", key: "aws:SourceArn", values: ["wild:34343434343434343434343434343434"] }),
      conditioned({ op: "StringEquals", key: "aws:SourceVpce", values: ["*", "67676767676767676767676767676767"] }),
      conditioned({
        op: "StringEquals",
        key: "aws:SourceVpce",
        values: ["67676767676767676767676767676767", "wild:56565656565656565656565656565656"],
      }),
      statement({ actions: ["s3:*"] }),
      statement({ actions: ["*"] }),
      statement({ actions: ["s3:Get*"] }),
      statement({ actions: ["s3:ListBucket"] }),
      statement({ principal: { Any: true, AWS: [] } }),
    ];
    for (const st of open) expect(policyView({ Statement: [st] }).public_statements, JSON.stringify(st)).toBe(1);
    // A write-only grant, or one to named principals, is not a public read.
    expect(policyView({ Statement: [statement({ actions: ["s3:PutObject"] })] }).public_statements).toBe(0);
    expect(policyView({ Statement: [statement({ principal: { AWS: [] } })] }).public_statements).toBe(0);
    // NotAction leaving a read out of the exclusion grants it.
    const notAction = { ...statement({}), Action: undefined, NotAction: ["s3:PutObject"] };
    expect(policyView({ Statement: [notAction] }).public_statements).toBe(1);
    // Referer under a negated operator gates nothing; under a positive one it is the Referer case.
    expect(
      policyView({ Statement: [conditioned({ op: "StringNotLike", key: "aws:Referer", values: ["wild:7878"] })] }),
    ).toMatchObject({ public_statements: 1, referer_statements: 0 });
    expect(
      policyView({ Statement: [conditioned({ op: "StringLike", key: "aws:Referer", values: ["wild:7878"] }, vpce)] }),
    ).toMatchObject({ public_statements: 0, referer_statements: 0 });
  });

  it("files nothing for a restricted policy, and falls to AWS's own policy status when a Deny may decide", () => {
    const vpce = conditioned({
      op: "StringEquals",
      key: "aws:SourceVpce",
      values: ["67676767676767676767676767676767"],
    });
    expect(byCheck(run(openBucket([vpce])).findings, CHECK.public_read)).toEqual([]);
    const deny = statement({ effect: "Deny", actions: ["s3:*"], conditions: [] });
    // A Deny to everyone covering reads: the statements prove nothing; AWS's status says private.
    expect(byCheck(run(openBucket([PUBLIC_READ, deny])).findings, CHECK.public_read)).toEqual([]);
    // The same, AWS's status saying public: the status is the proof.
    const viaStatus = one(run(openBucket([PUBLIC_READ, deny], { status: true })).findings, CHECK.public_read);
    expect(viaStatus.facts).toMatchObject({ policy_basis: "status", policy_status_public: true });
    // A policy the statements cannot settle and no status read: undecided, counted, never clean.
    const unread = run(openBucket([PUBLIC_READ, deny], { reads: { ...READS_ALL, policy_status: false } }));
    expect(byCheck(unread.findings, CHECK.public_read)).toEqual([]);
    expect(one(unread.findings, CHECK.bucket_detail_unread)).toMatchObject({ state: "UNOBSERVED" });
  });

  it("holds an ACL grant only where it reaches callers: ACLs disabled or IgnorePublicAcls in force stop it", () => {
    const enforced = run(openBucket([], { acl_public: true, ownership: "BucketOwnerEnforced" }));
    expect(byCheck(enforced.findings, CHECK.public_read)).toEqual([]);
    const live = one(run(openBucket([], { acl_public: true, ownership: "ObjectWriter" })).findings, CHECK.public_read);
    expect(live.facts).toMatchObject({ acl_public: true, policy_public: false });
    const ignored = run({
      evidence: [
        accountPabRecord({ ...PAB_NONE, IgnorePublicAcls: true }),
        detailBucket(
          SITE_BUCKET,
          SITE_BUCKET_H,
          { pab: PAB_NONE, statements: [], status: false, acl_public: true, ownership: "ObjectWriter" },
          { handle: "res-2", str: "STR#1" },
        ),
      ],
    });
    expect(byCheck(ignored.findings, CHECK.public_read)).toEqual([]);
  });

  it("files a Referer-gated read CRITICAL, and nothing once RestrictPublicBuckets is in force", () => {
    const referer = conditioned({ op: "StringLike", key: "aws:Referer", values: ["wild:7878"] });
    const f = one(run(openBucket([referer], { status: true })).findings, CHECK.referer_only);
    expect(f).toMatchObject({ severity: { floor: "critical" }, facts: { referer_statements: 1 } });
    // AWS calls it public too, but the Referer statement is what the reader acts on: not a second public_read.
    expect(byCheck(run(openBucket([referer], { status: true })).findings, CHECK.public_read)).toEqual([]);
    const held = run(openBucket([referer], { pab: { ...PAB_NONE, RestrictPublicBuckets: true } }));
    expect(byCheck(held.findings, CHECK.referer_only)).toEqual([]);
  });

  it("is quiet under an all-true account block, deciding even buckets whose detail was never read", () => {
    expect(run(v015Blocked()).findings).toEqual([]);
  });

  it("raises a declared-sensitive bucket's open block to CRITICAL and keeps the intentionally public one HIGH", () => {
    const evidence = openBucket([]).evidence;
    const sensitive = run({ evidence, policy: { sensitive_buckets_h: [SITE_BUCKET_H] } });
    expect(one(sensitive.findings, CHECK.bucket_pab)).toMatchObject({
      severity: { floor: "critical" },
      facts: { sensitive: true },
    });
    // On the list: the open block is the point, so bucket_pab does not stand; the exposure is lowered, not dropped.
    const listed = run({
      ...openBucket([PUBLIC_READ]),
      policy: { intentionally_public_buckets_h: [{ h: SITE_BUCKET_H }] },
    });
    expect(byCheck(listed.findings, CHECK.bucket_pab)).toEqual([]);
    const f = one(listed.findings, CHECK.public_read);
    expect(f).toMatchObject({
      severity: { floor: "high", ceiling: "critical" },
      exposure: { internet: false },
      facts: { intentionally_public: true, floor_without_allowlist: "critical" },
    });
    // I10 names the list that held a would-be CRITICAL down.
    expect(floorDemotions([f])).toEqual(["intentionally_public_buckets"]);
  });

  it("leaves the trail bucket's own block to V-015a and still files its exposure, as an audit log", () => {
    const out = run({
      evidence: [...openBucket([PUBLIC_READ]).evidence, trailRecord(TRAIL_ARN, SITE_BUCKET_H)],
    });
    expect(byCheck(out.findings, CHECK.bucket_pab)).toEqual([]);
    const f = one(out.findings, CHECK.public_read);
    expect(f.resources[0]?.asset_class).toBe("audit_log");
    expect(f.facts.trails).toBe(1);
  });

  it("counts buckets it cannot decide in one UNOBSERVED per account, naming the unread account block", () => {
    const out = run({
      evidence: [
        detailBucket(
          SITE_BUCKET,
          SITE_BUCKET_H,
          { pab: PAB_PARTIAL, statements: [] },
          { handle: "res-2", str: "STR#1" },
        ),
        detailBucket(DATA_BUCKET, DATA_BUCKET_H, { reads: READS_NONE }, { handle: "res-4", str: "STR#3" }),
      ],
      receipts: receiptsWithS3(unroutedS3Receipt()),
    });
    expect(out.findings).toHaveLength(1);
    const f = one(out.findings, CHECK.bucket_detail_unread);
    expect(f).toMatchObject({
      state: "UNOBSERVED",
      title: TITLES.bucket_detail_unread,
      severity: { floor: "info", ceiling: "info", assigned: "info" },
      facts: { observed: false, buckets: 2, buckets_cited: 2, account_block_unread: true, collector: "s3" },
    });
    expect(f.region).toBeUndefined();
    expect(f.evidence).toHaveLength(2);
    expect(V015.fingerprint(f)).toBe(f.fingerprint);
    // A bucket whose own block holds everything is decided without the account's.
    const own = run({
      evidence: [
        detailBucket(
          SITE_BUCKET,
          SITE_BUCKET_H,
          { pab: PAB_ALL_TRUE, statements: [PUBLIC_READ], status: true, acl_public: true, ownership: "ObjectWriter" },
          { handle: "res-2", str: "STR#1" },
        ),
      ],
      receipts: receiptsWithS3(unroutedS3Receipt()),
    });
    expect(own.findings).toEqual([]);
    // The reason the first undecided bucket carries is the receipt's code when the account block is what is missing.
    const weak = run({
      evidence: [
        detailBucket(SITE_BUCKET, SITE_BUCKET_H, { pab: PAB_NONE, statements: [] }, { handle: "res-2", str: "STR#1" }),
      ],
      receipts: receiptsWithS3(unroutedS3Receipt()),
    });
    expect(one(weak.findings, CHECK.bucket_detail_unread).facts.reason).toBe(S3_CONTROL_UNROUTED);
  });

  it("says why the daily scan left each bucket unread: the Region it is in, or the scan's own limit", () => {
    const far = `${REGION_OUTSIDE_SCOPE}.us-west-2`;
    const errors = [
      { api: S3_APIS.list, code: DETAIL_BUDGET_EXHAUSTED, count: 1 },
      { api: S3_APIS.list, code: far, count: 1 },
    ];
    const away = detailBucket(SITE_BUCKET, SITE_BUCKET_H, { reads: READS_NONE }, { handle: "res-2", str: "STR#1" });
    away.material.Location = "us-west-2";
    const waiting = detailBucket(DATA_BUCKET, DATA_BUCKET_H, { reads: READS_NONE }, { handle: "res-4", str: "STR#3" });
    const reasonOf = (record: EvidenceRecord) =>
      one(
        run({
          evidence: [accountPabRecord(PAB_NONE), record],
          receipts: receiptsWithS3({ ...unroutedS3Receipt(), errors }),
        }).findings,
        CHECK.bucket_detail_unread,
      ).facts.reason;
    expect(reasonOf(away)).toBe(far);
    expect(reasonOf(waiting)).toBe(DETAIL_BUDGET_EXHAUSTED);
    const both = one(
      run({
        evidence: [accountPabRecord(PAB_NONE), away, waiting],
        receipts: receiptsWithS3({ ...unroutedS3Receipt(), errors }),
      }).findings,
      CHECK.bucket_detail_unread,
    );
    expect(both.facts.buckets).toBe(2);
    expect(both.coverage_note).toContain(far);
    expect(both.coverage_note).toContain(DETAIL_BUDGET_EXHAUSTED);
  });

  it("keeps a standing finding UNOBSERVED under its own fingerprint when the next run cannot read the bucket", () => {
    const first = one(run(openBucket([PUBLIC_READ])).findings, CHECK.public_read);
    const board: Finding = { ...first, state: "NEW", last_seen: NOW };
    const unread = detailBucket(SITE_BUCKET, SITE_BUCKET_H, { reads: READS_NONE }, { handle: "res-2", str: "STR#1" });
    unread.material.Location = "us-west-2";
    const out = run({
      evidence: [accountPabRecord(PAB_NONE), unread],
      history: { baseline: [board], resolved: [] },
    } as Ctx);
    const f = one(out.findings, CHECK.public_read);
    expect(f).toMatchObject({
      state: "UNOBSERVED",
      title: TITLES.public_read_unobserved,
      fingerprint: first.fingerprint,
      region: "us-west-2",
      severity: { floor: "info", ceiling: "info", assigned: "info" },
    });
    expect(f.facts).toMatchObject({ observed: false, api: POLICY_API, reason: "DetailNotRead" });
    // The bucket_pab check the board did not hold for it is counted, not filed per bucket.
    expect(one(out.findings, CHECK.bucket_detail_unread).facts.buckets).toBe(1);
  });

  it("reads keyed hashes, booleans and enums only: no bucket name reaches a finding", () => {
    const out = run(v015PublicPolicyAndAcl());
    const text = JSON.stringify(out.findings);
    for (const name of [SITE_BUCKET, DATA_BUCKET]) expect(text).not.toContain(name);
    const records: EvidenceRecord[] = v015PublicPolicyAndAcl().evidence;
    expect(records.every((r) => !JSON.stringify(r.material).includes(SITE_BUCKET))).toBe(true);
  });
});

describe("public grants and transport enforcement", () => {
  it("retains raw escapes and normalises broad grants and conditions consistently", () => {
    const keyed = keyedHasher();
    const resource = "arn:aws:s3:::example/100%/%22";
    for (const condition of [
      { IpAddress: { "aws:SourceIp": "0.0.0.0/0" } },
      { IpAddress: { "aws:SourceIp": "::/0" } },
      { Null: { "aws:PrincipalAccount": false } },
      { Null: { "aws:SourceIp": "false" } },
      { "ForAllValues:StringEquals": { "aws:PrincipalOrgID": "o-example" } },
    ]) {
      const raw = JSON.stringify({
        Statement: {
          Effect: "Allow",
          Principal: "*",
          Action: ["*:Get*", "*:*"],
          Resource: resource,
          Condition: condition,
        },
      });
      for (const doc of [raw, encodeURIComponent(raw)]) {
        const result = normalisePolicyDocument(doc, "policy", keyed);
        expect(result?.dropped).toEqual([]);
        expect(result?.policy).toMatchObject({
          Statement: [{ Action: ["*:*", "*:Get*"], Resource: [keyed(resource)] }],
        });
        const list = result?.policy.Statement;
        if (!Array.isArray(list)) throw new Error("expected policy statements");
        expect(policyView({ Statement: list }).public_statements).toBe(1);
        expect(restricted((list[0] as { Condition: unknown }).Condition)).toBe(false);
      }
    }
  });

  it("keeps public and referer grants visible under transport-only denials", () => {
    const referer = conditioned({ op: "StringLike", key: "aws:Referer", values: ["wild:site"] });
    const deny = (conditions: Condition[]) => statement({ effect: "Deny", actions: ["s3:*"], conditions });
    const tls = { op: "Bool", key: "aws:SecureTransport", values: ["false"] };
    for (const c of [tls, { op: "NumericLessThan", key: "s3:TlsVersion", values: [1.2] }]) {
      expect(policyView({ Statement: [PUBLIC_READ, referer, deny([c])] })).toMatchObject({
        deny_present: false,
        public_statements: 1,
        referer_statements: 1,
      });
    }
    for (const conditions of [
      [],
      [{ ...tls, values: ["true"] }],
      [tls, { op: "StringEquals", key: "aws:PrincipalAccount", values: ["account"] }],
    ]) {
      expect(policyView({ Statement: [PUBLIC_READ, deny(conditions)] }).deny_present).toBe(true);
    }
  });
});
