import type { z } from "zod";
import type { EventRecord, EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { normalisePolicyDocument } from "../../normalise/evidence.js";
import type { RuleCtxInput } from "../ctx.js";
import { TITLES } from "../edge/V-037.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  type EventOpts,
  event,
  healthyReceipts,
  NOW,
  nextHandle,
  OTHER_ACCOUNT,
  REGION,
  RUN_ID,
  receipt,
} from "./estate.js";
import { orgOrganizationRecord } from "./V-009.js";
import { objectDataRead } from "./V-027.js";

// V-037 scenario builders and the fixtures/rules/V-037/* files they generate (tools/gen-rule-fixtures.ts). A bucket's
// policy is written as AWS returns it and stored as the normaliser leaves it (normalisePolicyDocument with `h` as the
// keyed hash), the bucket name only as a handle and as keyed(name) in the stable id; an event as normalise/events.ts
// emits it (the bucket as `bucketName_h`). Nothing here names a real estate.
export const RULE_ID = "V-037";

type Tree = { [key: string]: JsonValue };
export const h = (label: string): KeyedHash => sha256Hex(label).slice(0, 32);
export const bucketH = (name: string): KeyedHash => h(name);
export const DEPLOYER_H = h("arn:deployer");
export const OPERATOR_H = h("arn:operator");
export const OUTSIDER_H = h("arn:outsider");
const NOW_MS = Date.parse(NOW);
export const minutesAgo = (m: number): string => new Date(NOW_MS - m * 60_000).toISOString();
let strCounter = 3700;
const nextStr = (): `STR#${number}` => {
  strCounter += 1;
  return `STR#${strCounter}`;
};

// A condition as AWS writes it, one operator, key and its values.
export interface Cond {
  op: string;
  key: string;
  values: string[];
}
export const SOURCE_ARN: Cond = { op: "StringEquals", key: "AWS:SourceArn", values: ["distribution"] };
export const ANY_SOURCE: Cond = { op: "StringEquals", key: "AWS:SourceArn", values: ["*"] };
export const ORG_ONLY: Cond = { op: "StringEquals", key: "aws:PrincipalOrgID", values: ["o-example"] };

function condition(conditions: Cond[]): Tree {
  const out: Record<string, Tree> = {};
  for (const c of conditions) out[c.op] = { ...out[c.op], [c.key]: c.values };
  return out;
}

export const rootArn = (account: string): string => `arn:aws:iam::${account}:root`;
export const roleArn = (account: string, name = "publisher"): string => `arn:aws:iam::${account}:role/${name}`;
export const userArn = (account: string, name = "bob"): string => `arn:aws:iam::${account}:user/${name}`;
export const sessionArn = (account: string, name = "publisher"): string =>
  `arn:aws:sts::${account}:assumed-role/${name}/session`;

export function cdnStatement(conditions: Cond[] = []): Tree {
  const st: Tree = {
    Effect: "Allow",
    Action: ["s3:GetObject"],
    Resource: ["*"],
    Principal: { Service: ["cloudfront.amazonaws.com"] },
  };
  if (conditions.length > 0) st.Condition = condition(conditions);
  return st;
}

export function writeStatement(who: "any" | { account: string }, conditions: Cond[] = []): Tree {
  const st: Tree = {
    Effect: "Allow",
    Action: ["s3:PutObject", "s3:DeleteObject"],
    Resource: ["*"],
    Principal: who === "any" ? "*" : { AWS: [rootArn(who.account)] },
  };
  if (conditions.length > 0) st.Condition = condition(conditions);
  return st;
}

// The policy as the normaliser stores it, from statements as AWS returns them. A statement already in the stored
// shape, or one the normaliser would drop part of, is a fixture error.
export function storedPolicy(statements: Tree[]): Tree {
  if (statements.some((st) => Array.isArray(st.Condition) || JSON.stringify(st.Principal ?? "").includes('"Any"')))
    throw Error("V-037 fixtures take policy statements as AWS returns them");
  const out = normalisePolicyDocument({ Version: "2012-10-17", Statement: statements }, "material.Policy", h);
  if (out === null || out.dropped.length > 0) throw Error(`the normaliser dropped ${out?.dropped.join(", ")}`);
  return out.policy;
}

export interface BucketOpts {
  statements?: Tree[] | null;
  isPublic?: boolean;
}

export function bucketRecord(name: string, o: BucketOpts = {}): EvidenceRecord {
  const material: Tree = {
    Arn_h: h(`arn:aws:s3:::${name}`),
    CreationDate: "2025-01-01T00:00:00.000Z",
    PolicyStatus: { IsPublic: o.isPublic ?? false },
    Location: REGION,
  };
  if (o.statements !== null && o.statements !== undefined) material.Policy = storedPolicy(o.statements);
  return {
    eid: eidFor("s3.bucket", ACCOUNT, "global", name),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${name}`),
    kind: "s3.bucket",
    source: {
      api: "s3:ListBuckets",
      account: ACCOUNT,
      region: "global",
      page: 1,
      response_sha256: sha256Hex(`page|${name}`),
      request: {},
    },
    resource: { type: "AWS::S3::Bucket", stable_id_h: bucketH(name), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.Name": nextStr() },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function objectCall(name: string, at: string, bucket: string, opts: EventOpts = {}): EventRecord {
  const { request, ...rest } = opts;
  return event({
    time: at,
    source: "s3.amazonaws.com",
    name,
    principal_h: OPERATOR_H,
    type: "AssumedRole",
    mfa: true,
    request: { bucketName: "res-50", bucketName_h: bucketH(bucket), ...request },
    ...rest,
  });
}

export function cloudfrontCall(name: string, at: string, opts: EventOpts = {}): EventRecord {
  return event({
    time: at,
    source: "cloudfront.amazonaws.com",
    name,
    principal_h: OPERATOR_H,
    type: "AssumedRole",
    mfa: true,
    region: "us-east-1",
    ...opts,
  });
}

export function streamReceipts(): ReturnType<typeof healthyReceipts> {
  return [...healthyReceipts(), receipt("trail-stream")];
}

// By default the estate's S3 data events were read whole (a stream reader answered and vouches for object_data); a test of
// the unread case overrides both.
export function v037Input(evidence: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({ evidence, receipts: streamReceipts(), event_families: objectDataRead(), ...over });
}

export function gapEstate(): EvidenceRecord[] {
  return [
    // Any distribution can read it.
    bucketRecord("site-unscoped", { statements: [cdnStatement()] }),
    bucketRecord("site-any-source", { statements: [cdnStatement([ANY_SOURCE])] }),
    // Scoped, but also public.
    bucketRecord("site-public", { statements: [cdnStatement([SOURCE_ARN])], isPublic: true }),
    // Scoped, but everyone may write, and another account may.
    bucketRecord("site-open-write", { statements: [cdnStatement([SOURCE_ARN]), writeStatement("any")] }),
    bucketRecord("site-outside-write", {
      statements: [cdnStatement([SOURCE_ARN]), writeStatement({ account: OTHER_ACCOUNT })],
    }),
  ];
}

// Conditions that narrow nothing: a write to everyone over TLS, a NotPrincipal write, any distribution by pattern.
export const SECURE_ONLY: Cond = { op: "Bool", key: "aws:SecureTransport", values: ["true"] };
export const WILD_SOURCE: Cond = { op: "StringLike", key: "aws:SourceArn", values: ["distribution/*"] };
export function vacuousEstate(): EvidenceRecord[] {
  const notPrincipal = { ...writeStatement({ account: ACCOUNT }) };
  notPrincipal.NotPrincipal = notPrincipal.Principal as Tree;
  delete notPrincipal.Principal;
  return [
    bucketRecord("site-tls-write", { statements: [cdnStatement([SOURCE_ARN]), writeStatement("any", [SECURE_ONLY])] }),
    bucketRecord("site-notprincipal-write", { statements: [cdnStatement([SOURCE_ARN]), notPrincipal] }),
    bucketRecord("site-wild-source", { statements: [cdnStatement([WILD_SOURCE])] }),
  ];
}

export function quietEstate(): EvidenceRecord[] {
  return [
    bucketRecord("site-good", { statements: [cdnStatement([SOURCE_ARN])] }),
    // A write grant narrowed to the organization, one for the estate's own account, and a bucket no CDN reads.
    bucketRecord("site-org-write", {
      statements: [cdnStatement([SOURCE_ARN]), writeStatement({ account: OTHER_ACCOUNT }, [ORG_ONLY])],
    }),
    bucketRecord("site-own-write", {
      statements: [cdnStatement([SOURCE_ARN]), writeStatement({ account: ACCOUNT })],
    }),
    bucketRecord("not-a-cdn", { statements: [writeStatement("any")], isPublic: true }),
    bucketRecord("no-policy", { statements: null }),
    orgOrganizationRecord(),
  ];
}

export function writtenAndChanged(): EventRecord[] {
  return [
    objectCall("PutObject", minutesAgo(60), "site-good"),
    objectCall("DeleteObjects", minutesAgo(59), "site-good", { request: { "delete.objects": 40 } }),
    objectCall("PutObject", minutesAgo(50), "site-good", {
      principal_h: OUTSIDER_H,
      in_org: false,
      principal_account: "999988887777",
    }),
    cloudfrontCall("UpdateDistribution", minutesAgo(40)),
    cloudfrontCall("PublishFunction", minutesAgo(39)),
    cloudfrontCall("UpdateOriginAccessControl", minutesAgo(38)),
  ];
}

export function quietDay(): EventRecord[] {
  return [
    // The build pipeline deploys the site and the distribution.
    objectCall("PutObject", minutesAgo(60), "site-good", { principal_h: DEPLOYER_H, is_deployer: true }),
    cloudfrontCall("UpdateDistribution", minutesAgo(55), { principal_h: DEPLOYER_H, is_deployer: true }),
    // A refused write, a service acting for itself, a bucket that is no origin, and a read.
    objectCall("PutObject", minutesAgo(50), "site-good", { error_code: "AccessDenied" }),
    objectCall("PutObject", minutesAgo(49), "site-good", { type: "AWSService", principal_h: h("s3.amazonaws.com") }),
    objectCall("PutObject", minutesAgo(48), "not-a-cdn"),
    objectCall("GetObject", minutesAgo(47), "site-good", { read_only: true }),
    // A refused distribution change.
    cloudfrontCall("UpdateDistribution", minutesAgo(45), { error_code: "AccessDenied" }),
  ];
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V037_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-037/pos/origin-policy-gaps.json",
    fixture: {
      name: "origin buckets any distribution can read, a public origin and origins others can write",
      rule_id: RULE_ID,
      kind: "positive",
      input: v037Input(gapEstate()),
      expect: {
        findings: 5,
        severities: {
          "check=origin_no_source_scope": "high",
          "check=origin_public": "high",
          "everyone=true": "critical",
          "outside_account=true": "critical",
        },
        titles: [TITLES.ORIGIN_NO_SOURCE_SCOPE, TITLES.ORIGIN_PUBLIC, TITLES.ORIGIN_WRITABLE],
        facts: [
          { check: "origin_no_source_scope", statements: 1 },
          { check: "origin_public" },
          { check: "origin_writable", everyone: true },
          { check: "origin_writable", outside_account: true },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-037/pos/origin-written-and-distribution-changed.json",
    fixture: {
      name: "an origin bucket written and emptied by an operator and by an outsider, and the distribution changed by hand",
      rule_id: RULE_ID,
      kind: "positive",
      input: v037Input([bucketRecord("site-good", { statements: [cdnStatement([SOURCE_ARN])] })], {
        events: writtenAndChanged(),
      }),
      expect: {
        findings: 3,
        severities: { "outside_org=true": "critical", "distribution_changed=true": "high" },
        titles: [TITLES.ORIGIN_WRITE, TITLES.FRONTEND_CHANGE],
        facts: [
          { check: "origin_write", calls: 2, deletes: true },
          { check: "origin_write", calls: 1, outside_org: true },
          { check: "frontend_change", calls: 3, distribution_changed: true, function_changed: true },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-037/neg/scoped-origin-deployer-and-other-buckets.json",
    fixture: {
      name: "scoped origins, org-narrowed and own-account writes, the deployer's work, refused calls and a bucket no CDN reads",
      rule_id: RULE_ID,
      kind: "negative",
      input: v037Input(quietEstate(), { events: quietDay() }),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-037/empty/bucket-and-events-receipts-failed.json",
    fixture: {
      name: "the S3 and CloudTrail receipts FAILED: UNOBSERVED, never clean, even with open origins in hand",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        evidence: gapEstate(),
        events: writtenAndChanged(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "s3" && r.collector !== "cloudtrail-events"),
          receipt("s3", { status: "FAILED", reason: "AccessDenied" }),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
  {
    path: "fixtures/rules/V-037/pos/origin-conditions-that-narrow-nothing.json",
    fixture: {
      name: "origins anyone may write over TLS or by NotPrincipal, and one any distribution matches by pattern",
      rule_id: RULE_ID,
      kind: "positive",
      input: v037Input(vacuousEstate()),
      expect: {
        findings: 3,
        severities: { "check=origin_no_source_scope": "high", "everyone=true": "critical" },
        titles: [TITLES.ORIGIN_NO_SOURCE_SCOPE, TITLES.ORIGIN_WRITABLE],
        facts: [
          { check: "origin_no_source_scope", statements: 1 },
          { check: "origin_writable", everyone: false },
          { check: "origin_writable", everyone: true },
        ],
      },
    },
  },
];
