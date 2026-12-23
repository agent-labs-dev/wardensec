// V-015 scenarios: s3.bucket records with the detail reads the s3 pages arm merges (public access block, policy as
// normalise/evidence.ts keys it, policy status, ACL, ownership, Reads), plus the fixtures/rules/V-015/* specs the
// generator writes. Builds on the V-015a builders; nothing here names a real estate, handles are fixed so the
// generated files are byte-stable.

import type { z } from "zod";
import type { CollectorReceipt, EvidenceRecord, KeyedHash } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { FixtureExpect, FixtureKind } from "../fixtures.js";
import { ahashOf, baseInput, receipt } from "./estate.js";
import {
  ALL_USERS_URI,
  accountPabRecord,
  bucketRecord,
  OWNER_H,
  PAB_ALL_TRUE,
  PAB_NONE,
  PAB_PARTIAL,
  type PabFlags,
  receiptsWithS3,
} from "./V-015a.js";

export const SITE_BUCKET_H: KeyedHash = "15151515151515151515151515151515";
export const DATA_BUCKET_H: KeyedHash = "25252525252525252525252525252525";
export const STATE_BUCKET_H: KeyedHash = "35353535353535353535353535353535";
export const MEDIA_BUCKET_H: KeyedHash = "45454545454545454545454545454545";
export const SITE_BUCKET = "example-site-assets";
export const DATA_BUCKET = "example-data-exports";
export const STATE_BUCKET = "example-iac-state";
export const MEDIA_BUCKET = "example-media";
// keyed(arn:aws:s3:::<bucket>/*) as the normaliser keys a statement's Resource: a fixed stand-in.
export const OBJECTS_RESOURCE_H = "wild:56565656565656565656565656565656";
export const VPCE_H = "67676767676767676767676767676767";
export const REFERER_H = "wild:78787878787878787878787878787878";

const OWNER_ENFORCED = "BucketOwnerEnforced" as const;

export const READS_ALL: Record<string, boolean> = {
  location: true,
  public_access_block: true,
  policy_status: true,
  policy: true,
  ownership_controls: true,
  acl: true,
  versioning: true,
  logging: true,
  lifecycle: true,
};

export const READS_NONE: Record<string, boolean> = Object.fromEntries(Object.keys(READS_ALL).map((k) => [k, false]));

export type Condition = { op: string; key: string; values: (string | boolean | number)[] };

// One statement as normalisePolicyDocument emits it: Principal "*" is { Any: true }, resources keyed.
export function statement(o: {
  effect?: "Allow" | "Deny";
  actions?: string[];
  conditions?: Condition[];
  principal?: Record<string, unknown>;
}): Record<string, unknown> {
  return {
    Effect: o.effect ?? "Allow",
    Action: [...(o.actions ?? ["s3:GetObject"])].sort(),
    Resource: [OBJECTS_RESOURCE_H],
    Principal: o.principal ?? { Any: true },
    ...(o.conditions !== undefined ? { Condition: o.conditions } : {}),
  };
}

export const PUBLIC_READ = statement({});
export const REFERER_READ = statement({
  conditions: [{ op: "StringLike", key: "aws:Referer", values: [REFERER_H] }],
});
export const VPCE_READ = statement({
  conditions: [{ op: "StringEquals", key: "aws:SourceVpce", values: [VPCE_H] }],
});

export interface Detail {
  pab?: PabFlags;
  statements?: Record<string, unknown>[] | null;
  status?: boolean;
  acl_public?: boolean;
  ownership?: "BucketOwnerEnforced" | "BucketOwnerPreferred" | "ObjectWriter";
  reads?: Record<string, boolean>;
}

// A bucket as the pages arm leaves it once every detail read answered (or none did: `reads: READS_NONE`, no fields).
export function detailBucket(
  name: string,
  hash: KeyedHash,
  d: Detail,
  opts: { handle: `res-${number}`; str: `STR#${number}`; account?: string },
): EvidenceRecord {
  const base = bucketRecord(
    name,
    hash,
    {},
    { handle: opts.handle, str: opts.str, ...(opts.account ? { account: opts.account } : {}) },
  );
  const material: Record<string, unknown> = { ...base.material };
  if (d.pab !== undefined) material.PublicAccessBlockConfiguration = { ...d.pab };
  if (d.statements !== undefined && d.statements !== null) {
    material.Policy = { Version: "2012-10-17", Statement: d.statements };
  }
  if (d.status !== undefined) material.PolicyStatus = { IsPublic: d.status };
  if (d.acl_public !== undefined) {
    const grants: Record<string, unknown>[] = [
      { Grantee: { Type: "CanonicalUser", ID_h: OWNER_H }, Permission: "FULL_CONTROL" },
    ];
    if (d.acl_public) grants.push({ Grantee: { Type: "Group", URI: ALL_USERS_URI }, Permission: "READ" });
    material.Acl = { Grants: grants };
  }
  if (d.ownership !== undefined) material.Ownership = d.ownership;
  material.Reads = d.reads ?? READS_ALL;
  return { ...base, material: material as EvidenceRecord["material"], ahash: ahashOf(material, {}) };
}

export interface Scenario {
  evidence: EvidenceRecord[];
  receipts?: CollectorReceipt[];
  policy?: Record<string, unknown>;
}

// A website bucket open to the world: no block anywhere, an unconditioned public read, an AllUsers ACL grant.
export function v015PublicPolicyAndAcl(): Scenario {
  return {
    evidence: [
      accountPabRecord(PAB_NONE),
      detailBucket(
        SITE_BUCKET,
        SITE_BUCKET_H,
        { pab: PAB_NONE, statements: [PUBLIC_READ], status: true, acl_public: true, ownership: "ObjectWriter" },
        { handle: "res-2", str: "STR#1" },
      ),
    ],
  };
}

// A media bucket whose only gate is a Referer header; RestrictPublicBuckets is the one flag off.
export function v015RefererOnly(): Scenario {
  const restrictOff: PabFlags = { ...PAB_ALL_TRUE, RestrictPublicBuckets: false };
  return {
    evidence: [
      accountPabRecord(PAB_NONE),
      detailBucket(
        MEDIA_BUCKET,
        MEDIA_BUCKET_H,
        { pab: restrictOff, statements: [REFERER_READ], status: true, acl_public: false, ownership: OWNER_ENFORCED },
        { handle: "res-2", str: "STR#1" },
      ),
    ],
  };
}

// An IaC state bucket the operator declares sensitive, and a data bucket, both with blocks the account does not
// complete; neither is public today.
export function v015PabWeak(): Scenario {
  return {
    evidence: [
      accountPabRecord(PAB_PARTIAL),
      detailBucket(
        STATE_BUCKET,
        STATE_BUCKET_H,
        { pab: PAB_NONE, statements: null, status: false, acl_public: false, ownership: OWNER_ENFORCED },
        { handle: "res-2", str: "STR#1" },
      ),
      detailBucket(
        DATA_BUCKET,
        DATA_BUCKET_H,
        { pab: PAB_PARTIAL, statements: [VPCE_READ], status: false, acl_public: false, ownership: OWNER_ENFORCED },
        { handle: "res-4", str: "STR#3" },
      ),
    ],
    policy: { sensitive_buckets_h: [STATE_BUCKET_H] },
  };
}

// The website bucket again, on allowlists.intentionally_public_buckets: reported one step down, never dropped.
export function v015IntentionallyPublic(): Scenario {
  return { ...v015PublicPolicyAndAcl(), policy: { intentionally_public_buckets_h: [{ h: SITE_BUCKET_H }] } };
}

// Two buckets the collector listed but did not read the detail of, under an account block that leaves policies open.
export function v015DetailUnread(): Scenario {
  return {
    evidence: [
      accountPabRecord(PAB_PARTIAL),
      detailBucket(DATA_BUCKET, DATA_BUCKET_H, { reads: READS_NONE }, { handle: "res-2", str: "STR#1" }),
      detailBucket(MEDIA_BUCKET, MEDIA_BUCKET_H, { reads: READS_NONE }, { handle: "res-4", str: "STR#3" }),
    ],
  };
}

// The account block all-true: every bucket below is held whatever it says, and unread ones need no read.
export function v015Blocked(): Scenario {
  return {
    evidence: [
      accountPabRecord(PAB_ALL_TRUE),
      detailBucket(
        SITE_BUCKET,
        SITE_BUCKET_H,
        {
          pab: PAB_NONE,
          statements: [PUBLIC_READ, REFERER_READ],
          status: true,
          acl_public: true,
          ownership: "ObjectWriter",
        },
        { handle: "res-2", str: "STR#1" },
      ),
      detailBucket(DATA_BUCKET, DATA_BUCKET_H, { reads: READS_NONE }, { handle: "res-4", str: "STR#3" }),
    ],
  };
}

export interface FixtureSpec {
  path: string;
  fixture: {
    name: string;
    rule_id: "V-015";
    kind: FixtureKind;
    input: RuleCtxInput;
    expect: z.input<typeof FixtureExpect>;
  };
}

function input(s: Scenario): RuleCtxInput {
  const { policy, ...rest } = s;
  const base = baseInput(rest);
  return policy === undefined
    ? base
    : { ...base, policy: { ...(base.policy ?? {}), ...policy } as RuleCtxInput["policy"] };
}

export function v015Fixtures(): FixtureSpec[] {
  return [
    {
      path: "fixtures/rules/V-015/pos/public-policy-and-acl.json",
      fixture: {
        name: "no block anywhere: an unconditioned public read and an AllUsers grant, and the open bucket block",
        rule_id: "V-015",
        kind: "positive",
        input: input(v015PublicPolicyAndAcl()),
        expect: {
          findings: 2,
          severities: { "check=public_read": "critical", "check=bucket_pab": "high" },
          facts: [
            {
              check: "public_read",
              observed: true,
              policy_public: true,
              acl_public: true,
              policy_basis: "statements",
              public_statements: 1,
            },
            { check: "bucket_pab", observed: true, flags_not_in_force: 4, sensitive: false },
          ],
          titles: ["Bucket readable by anyone", "Bucket public access block not fully enabled"],
        },
      },
    },
    {
      path: "fixtures/rules/V-015/pos/referer-only-policy.json",
      fixture: {
        name: "a public read gated only on aws:Referer with RestrictPublicBuckets off",
        rule_id: "V-015",
        kind: "positive",
        input: input(v015RefererOnly()),
        expect: {
          findings: 2,
          severities: { "check=referer_only": "critical", "check=bucket_pab": "high" },
          facts: [
            { check: "referer_only", observed: true, referer_statements: 1 },
            { check: "bucket_pab", observed: true, flags_not_in_force: 1, restrict_public_buckets: false },
          ],
          titles: [
            "Bucket policy admits anyone who sends a chosen Referer header",
            "Bucket public access block not fully enabled",
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-015/pos/bucket-pab-weak-sensitive.json",
      fixture: {
        name: "account block partial: a declared-sensitive state bucket CRITICAL, a VPC-endpoint-only data bucket HIGH",
        rule_id: "V-015",
        kind: "positive",
        input: input(v015PabWeak()),
        expect: {
          findings: 2,
          severities: { "sensitive=true": "critical", "sensitive=false": "high" },
          facts: [
            { check: "bucket_pab", sensitive: true, flags_not_in_force: 2 },
            { check: "bucket_pab", sensitive: false, flags_not_in_force: 2 },
          ],
          titles: ["Bucket public access block not fully enabled"],
        },
      },
    },
    {
      path: "fixtures/rules/V-015/pos/intentionally-public-lowered.json",
      fixture: {
        name: "the public website bucket on intentionally_public_buckets: HIGH, stating the CRITICAL it would have been",
        rule_id: "V-015",
        kind: "positive",
        input: input(v015IntentionallyPublic()),
        expect: {
          findings: 1,
          severities: { "*": "high" },
          facts: [
            {
              check: "public_read",
              intentionally_public: true,
              floor_without_allowlist: "critical",
              policy_public: true,
            },
          ],
          titles: ["Bucket readable by anyone"],
        },
      },
    },
    {
      path: "fixtures/rules/V-015/pos/detail-unread.json",
      fixture: {
        name: "two buckets listed, their detail never read: one UNOBSERVED per account naming the gap, never clean",
        rule_id: "V-015",
        kind: "positive",
        input: input(v015DetailUnread()),
        expect: {
          findings: 1,
          unobserved: true,
          severities: { "*": "info" },
          facts: [
            {
              check: "bucket_detail_unread",
              observed: false,
              collector: "s3",
              reason: "DetailNotRead",
              buckets: 2,
              buckets_cited: 2,
              account_block_unread: false,
            },
          ],
          titles: ["Bucket public exposure not observed"],
        },
      },
    },
    {
      path: "fixtures/rules/V-015/neg/blocked-and-restricted.json",
      fixture: {
        name: "account block all-true: a public policy, a Referer gate and an AllUsers grant held; an unread bucket needs no read",
        rule_id: "V-015",
        kind: "negative",
        input: input(v015Blocked()),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-015/empty/s3-receipt-failed.json",
      fixture: {
        name: "s3 collector FAILED: the rule is UNOBSERVED, never clean",
        rule_id: "V-015",
        kind: "empty",
        input: input({
          ...v015PublicPolicyAndAcl(),
          receipts: receiptsWithS3(receipt("s3", { status: "FAILED", reason: "AccessDenied" })),
        }),
        expect: { findings: 0, unobserved: true, skipped: true },
      },
    },
  ];
}
