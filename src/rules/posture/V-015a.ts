import { z } from "zod";
import type {
  AccountId,
  ApiName,
  CollectorReceipt,
  EvidenceCitation,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  RegionOrGlobal,
  Token,
} from "../../model/index.js";
import { fingerprintFor, KeyedHash as KeyedHashSchema, Region, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { type AnyVerifiedFact, citationProvenance, verified } from "../facts/index.js";
import type { Rule, RuleCtx } from "../types.js";

// V-015a S3 public-access slice (aws DT-01 slice, CIS 2.1.4). Three named checks over the s3 M1 slice
// (s3 row), each its own finding with its own fingerprint:
//   account_pab s3.account_pab PublicAccessBlockConfiguration not all-true
//   trail_bucket_pab the trail's bucket — s3.bucket joined to cloudtrail.trail by
//                           material.S3BucketName_h == resource.stable_id_h — PAB not all-true
//   trail_bucket_ownership that bucket's ObjectOwnership != BucketOwnerEnforced (ACLs still live)
// A read the slice declared unmade is UNOBSERVED, never a pass (I9): a build with no S3 Control route leaves no
// s3.account_pab record and sets `S3ControlUnrouted` on an otherwise OK s3 receipt, so the
// account check is emitted in state UNOBSERVED naming the collector, the API and the code — under the same
// fingerprint the observed form carries, so a standing finding goes UNOBSERVED rather than RESOLVED when the
// route is lost. A trail bucket whose regional reads were refused (region pin) carries no PAB / Ownership
// material and `Reads.<read>: false` from the join (run/pages/s3.ts), and each sub-check is UNOBSERVED the same
// way: a read the join says did not answer is never judged, whatever the field holds. Inputs are booleans, enums,
// fixed AWS group URIs and keyed hashes; no name, tag, policy Sid or ACL identity is read (I5).
const RULE_ID = "V-015a";
const VERSION = "1.0";
const SOURCES = ["aws DT-01", "CIS 2.1.4"] as const;
const ATTCK = ["T1530"] as const;
const COLLECTOR = "s3";

// The slice's APIs as the receipt names them (collectors/aws/s3.ts S3_APIS; the test pins the strings) — named here so
// the rule stays off the SDK import graph.
export const S3_API = {
  accountPab: "s3control:GetPublicAccessBlock",
  location: "s3:GetBucketLocation",
  pab: "s3:GetPublicAccessBlock",
  ownership: "s3:GetBucketOwnershipControls",
} as const satisfies Record<string, ApiName>;

// Reasons the rule assigns itself when the receipt names none.
export const REASON = {
  record_absent: "RecordAbsent",
  field_absent: "FieldAbsent",
  material_invalid: "MaterialInvalid",
} as const;

export const CHECK = {
  account_pab: "account_pab",
  trail_bucket_pab: "trail_bucket_pab",
  trail_bucket_ownership: "trail_bucket_ownership",
} as const;
export type Check = (typeof CHECK)[keyof typeof CHECK];

export const TITLES = {
  account_pab: "Account public access block not fully enabled",
  account_pab_unobserved: "Account public access block not observed",
  trail_bucket_pab: "Trail bucket public access block not fully enabled",
  trail_bucket_pab_unobserved: "Trail bucket public access block not observed",
  trail_bucket_ownership: "Trail bucket object ownership not BucketOwnerEnforced",
  trail_bucket_ownership_unobserved: "Trail bucket object ownership not observed",
} as const;

const PAB_PATH = "PublicAccessBlockConfiguration";
const PAB_FLAGS = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"] as const;
const PAB_FIELDS: FieldPath[] = PAB_FLAGS.map((f) => `material.${PAB_PATH}.${f}`);
const OWNERSHIP_FIELD: FieldPath = "material.Ownership";
const TRAIL_BUCKET_FIELD: FieldPath = "material.S3BucketName_h";
const OWNER_ENFORCED = "BucketOwnerEnforced";
const OWNERSHIP_VALUES: ReadonlySet<string> = new Set(["BucketOwnerEnforced", "BucketOwnerPreferred", "ObjectWriter"]);
// The two predefined groups that make an ACL grant public (fixed vocabulary; kinds.ts keeps the URI as a token).
const PUBLIC_GROUP_URIS: ReadonlySet<string> = new Set([
  "http://acs.amazonaws.com/groups/global/AllUsers",
  "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
]);

const Pab = z.looseObject({
  BlockPublicAcls: z.boolean(),
  IgnorePublicAcls: z.boolean(),
  BlockPublicPolicy: z.boolean(),
  RestrictPublicBuckets: z.boolean(),
});
type Pab = z.infer<typeof Pab>;
const Grant = z.looseObject({ Grantee: z.looseObject({ URI: z.string().optional() }).optional() });
// Typed where the rule reads; every other bucket attribute stays unread.
const BucketMaterial = z.looseObject({
  PublicAccessBlockConfiguration: z.unknown().optional(),
  Ownership: z.unknown().optional(),
  PolicyStatus: z.looseObject({ IsPublic: z.boolean().optional() }).optional(),
  Acl: z.looseObject({ Grants: z.array(Grant).default([]) }).optional(),
  // Which detail reads the API answered; absent on a record from a build before the join spelled them.
  Reads: z
    .looseObject({
      public_access_block: z.boolean().optional(),
      policy_status: z.boolean().optional(),
      ownership_controls: z.boolean().optional(),
      acl: z.boolean().optional(),
    })
    .optional(),
});
const TrailMaterial = z.looseObject({ S3BucketName_h: KeyedHashSchema.optional() });

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

// The engine evaluates a rule while any receipt of a need is OK or PARTIAL; the same bar per account here.
function evaluable(r: CollectorReceipt): boolean {
  return r.status === "OK" || r.status === "PARTIAL";
}

function s3Receipts(ctx: RuleCtx, account: AccountId): CollectorReceipt[] {
  return ctx.coverage
    .receiptsFor(COLLECTOR, account)
    .filter(evaluable)
    .sort((a, b) => (a.region ?? "").localeCompare(b.region ?? ""));
}

function accountsInScope(ctx: RuleCtx): AccountId[] {
  return [
    ...new Set(
      ctx.coverage
        .receiptsFor(COLLECTOR)
        .filter(evaluable)
        .map((r) => r.account),
    ),
  ].sort();
}

function ofAccount(ctx: RuleCtx, kind: "s3.bucket" | "s3.account_pab" | "cloudtrail.trail", account: AccountId) {
  return ctx.snapshot
    .byKind(kind)
    .filter((r) => r.source.account === account)
    .sort(byEid);
}

// The first error the account's s3 receipts recorded for an API: the code an unmade read is declared with.
function receiptError(receipts: readonly CollectorReceipt[], api: ApiName): Token | undefined {
  for (const r of receipts) for (const e of r.errors) if (e.api === api) return e.code;
  return undefined;
}

function pabFalse(pab: Pab): number {
  return PAB_FLAGS.filter((f) => !pab[f]).length;
}

function pabFacts(pab: Pab): Facts {
  return {
    block_public_acls: pab.BlockPublicAcls,
    ignore_public_acls: pab.IgnorePublicAcls,
    block_public_policy: pab.BlockPublicPolicy,
    restrict_public_buckets: pab.RestrictPublicBuckets,
    flags_false: pabFalse(pab),
  };
}

// CoverageNote charset is narrower than Token's: a code outside it is left out, the phrase stays.
function unreadNote(what: string, reason: Token): string {
  const code = /^[A-Za-z0-9.:/=+-]{1,64}$/.test(reason) ? `: ${reason}` : "";
  return `${what} not read (${COLLECTOR} collector${code})`;
}

export interface Unread {
  api: ApiName;
  reason: Token;
  note: string;
}

// What the account check can read this run: the s3.account_pab record, or why there is none.
export interface AccountPabObservation {
  account: AccountId;
  region: RegionOrGlobal | undefined;
  record: EvidenceRecord | null;
  unread: Unread | null;
}

export function accountPabObservation(ctx: RuleCtx, account: AccountId): AccountPabObservation {
  const receipts = s3Receipts(ctx, account);
  const record = ofAccount(ctx, "s3.account_pab", account)[0] ?? null;
  if (record !== null) return { account, region: record.source.region, record, unread: null };
  const reason = receiptError(receipts, S3_API.accountPab) ?? REASON.record_absent;
  return {
    account,
    region: receipts[0]?.region,
    record: null,
    unread: { api: S3_API.accountPab, reason, note: unreadNote("account public access block", reason) },
  };
}

interface Spec {
  check: Check;
  account: AccountId;
  region: RegionOrGlobal | undefined;
  title: string;
  conditionKeys: readonly string[];
  resources: FindingResource[];
  evidence: EvidenceCitation[];
  facts: Facts;
  internet: boolean;
  protectedBy?: EvidenceRecord;
  unread?: Unread;
}

function build(rule: Rule, ctx: RuleCtx, spec: Spec): Finding {
  const grade =
    spec.unread !== undefined
      ? "info"
      : spec.check === CHECK.account_pab || spec.protectedBy !== undefined
        ? "medium"
        : "high";
  const prov = citationProvenance(ctx, spec.evidence, "receipt:s3", "receipt");
  const internetFact =
    spec.unread !== undefined
      ? ctx.facts.reach.unknownInternet(`s3_${spec.check}_unread`, prov.source, prov.observed_at, prov.refs, prov.kind)
      : ctx.facts.reach.internet(spec.internet, prov.source, prov.observed_at, prov.refs, prov.kind);
  const basis: AnyVerifiedFact[] = [];
  if (spec.protectedBy !== undefined) {
    basis.push(
      verified("environment", "account_pab_enforced", true, {
        source: spec.protectedBy.kind,
        kind: "evidence",
        observed_at: spec.protectedBy.observed_at,
        refs: [spec.protectedBy.eid],
      }),
    );
  }
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: grade,
    ceiling: grade,
    band: rule.band,
    internet: internetFact,
    basis,
  });
  const facts: Facts = { check: spec.check, observed: spec.unread === undefined, ...spec.facts };
  if (spec.unread !== undefined) {
    facts.collector = COLLECTOR;
    facts.api = spec.unread.api;
    facts.reason = spec.unread.reason;
  }
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: spec.conditionKeys,
    mode: "state",
    title: spec.title,
    account: spec.account,
    ...(spec.region !== undefined ? { region: spec.region } : {}),
    resources: spec.resources,
    evidence: spec.protectedBy === undefined ? spec.evidence : [...spec.evidence, cite(spec.protectedBy, PAB_FIELDS)],
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: spec.unread === undefined ? [...ATTCK] : [], sources: [...SOURCES] },
    exposure: graded.exposure,
    ...(spec.unread !== undefined ? { coverage_note: spec.unread.note } : {}),
  });
  // An unmade read is declared, not graded: the lifecycle passes an engine-declared UNOBSERVED through.
  return spec.unread === undefined ? f : { ...f, state: "UNOBSERVED" };
}

function accountPabFindings(rule: Rule, ctx: RuleCtx, account: AccountId): Finding[] {
  const obs = accountPabObservation(ctx, account);
  const conditionKeys = [CHECK.account_pab, account];
  const base = { check: CHECK.account_pab, account, region: obs.region, conditionKeys, internet: false };
  if (obs.record === null) {
    // No page to cite for the read itself: the account's listed buckets are what the missing block governs.
    const buckets = ofAccount(ctx, "s3.bucket", account);
    if (obs.unread === null || buckets.length === 0) return [];
    return [
      build(rule, ctx, {
        ...base,
        title: TITLES.account_pab_unobserved,
        resources: [],
        evidence: buckets.map((b) => cite(b, [])),
        facts: { buckets: buckets.length },
        unread: obs.unread,
      }),
    ];
  }
  const record = obs.record;
  const pab = Pab.safeParse((record.material as Record<string, unknown>)[PAB_PATH]);
  if (!pab.success) {
    const reason = REASON.material_invalid;
    return [
      build(rule, ctx, {
        ...base,
        title: TITLES.account_pab_unobserved,
        resources: [resourceOf(record)],
        evidence: [cite(record, PAB_FIELDS)],
        facts: {},
        unread: { api: S3_API.accountPab, reason, note: unreadNote("account public access block", reason) },
      }),
    ];
  }
  if (pabFalse(pab.data) === 0) return [];
  return [
    build(rule, ctx, {
      ...base,
      title: TITLES.account_pab,
      resources: [resourceOf(record)],
      evidence: [cite(record, PAB_FIELDS)],
      facts: pabFacts(pab.data),
    }),
  ];
}

// Trails delivering to each bucket hash: the join key is the trail's keyed S3BucketName (s3 row).
function trailsByBucket(ctx: RuleCtx, account: AccountId): Map<KeyedHash, EvidenceRecord[]> {
  const out = new Map<KeyedHash, EvidenceRecord[]>();
  for (const t of ofAccount(ctx, "cloudtrail.trail", account)) {
    const m = TrailMaterial.safeParse(t.material);
    if (!m.success || m.data.S3BucketName_h === undefined) continue;
    const list = out.get(m.data.S3BucketName_h);
    if (list === undefined) out.set(m.data.S3BucketName_h, [t]);
    else list.push(t);
  }
  return out;
}

function trailBucketFindings(rule: Rule, ctx: RuleCtx, account: AccountId): Finding[] {
  const receipts = s3Receipts(ctx, account);
  const trails = trailsByBucket(ctx, account);
  const accountBlock = accountPabObservation(ctx, account).record;
  const accountPab = Pab.safeParse(accountBlock?.material[PAB_PATH]);
  const protectedBy = accountPab.success && pabFalse(accountPab.data) === 0 ? accountBlock : null;
  const out: Finding[] = [];
  for (const bucket of ofAccount(ctx, "s3.bucket", account)) {
    const delivering = trails.get(bucket.resource.stable_id_h);
    if (delivering === undefined) continue;
    const location = Region.safeParse(bucket.material.Location);
    const region = location.success ? location.data : undefined;
    // The bucket a trail delivers to is an audit log by structure, whatever its tags say (asset_class).
    const resources = [{ ...resourceOf(bucket), asset_class: "audit_log" as const }, ...delivering.map(resourceOf)];
    const trailCites = delivering.map((t) => cite(t, [TRAIL_BUCKET_FIELD]));
    const common: Facts = { bucket_ref: bucket.eid, trails: delivering.length };
    const unread = (check: Check, title: string, field: FieldPath, api: ApiName, fallback: Token): Finding => {
      const reason = receiptError(receipts, api) ?? receiptError(receipts, S3_API.location) ?? fallback;
      const what = check === CHECK.trail_bucket_pab ? "trail bucket public access block" : "trail bucket ownership";
      return build(rule, ctx, {
        check,
        account,
        region,
        title,
        conditionKeys: [check, account, bucket.eid],
        resources,
        evidence: [cite(bucket, [field]), ...trailCites],
        facts: common,
        internet: false,
        unread: { api, reason, note: unreadNote(what, reason) },
      });
    };
    const m = BucketMaterial.safeParse(bucket.material);
    if (!m.success) {
      out.push(
        unread(
          CHECK.trail_bucket_pab,
          TITLES.trail_bucket_pab_unobserved,
          PAB_FIELDS[0] ?? "material",
          S3_API.pab,
          REASON.material_invalid,
        ),
        unread(
          CHECK.trail_bucket_ownership,
          TITLES.trail_bucket_ownership_unobserved,
          OWNERSHIP_FIELD,
          S3_API.ownership,
          REASON.material_invalid,
        ),
      );
      continue;
    }
    const mat = m.data;
    // A read the join says did not answer is unread whatever the field holds; unspelled, the field decides.
    const answered = (read: keyof NonNullable<typeof mat.Reads>): boolean => mat.Reads?.[read] !== false;
    const grants = answered("acl") ? (mat.Acl?.Grants ?? []) : [];
    const aclPublic = grants.some((g) => g.Grantee?.URI !== undefined && PUBLIC_GROUP_URIS.has(g.Grantee.URI));
    const policyPublic = answered("policy_status") ? mat.PolicyStatus?.IsPublic : undefined;
    const publicNow = aclPublic || policyPublic === true;
    const exposureFacts: Facts = {
      ...(mat.Acl !== undefined && answered("acl") ? { acl_public: aclPublic, acl_grants: grants.length } : {}),
      ...(policyPublic !== undefined ? { policy_public: policyPublic } : {}),
    };

    if (mat.PublicAccessBlockConfiguration === undefined || !answered("public_access_block")) {
      out.push(
        unread(
          CHECK.trail_bucket_pab,
          TITLES.trail_bucket_pab_unobserved,
          PAB_FIELDS[0] ?? "material",
          S3_API.pab,
          REASON.field_absent,
        ),
      );
    } else {
      const pab = Pab.safeParse(mat.PublicAccessBlockConfiguration);
      if (!pab.success) {
        out.push(
          unread(
            CHECK.trail_bucket_pab,
            TITLES.trail_bucket_pab_unobserved,
            PAB_FIELDS[0] ?? "material",
            S3_API.pab,
            REASON.material_invalid,
          ),
        );
      } else if (pabFalse(pab.data) > 0) {
        out.push(
          build(rule, ctx, {
            check: CHECK.trail_bucket_pab,
            account,
            region,
            title: TITLES.trail_bucket_pab,
            conditionKeys: [CHECK.trail_bucket_pab, account, bucket.eid],
            resources,
            evidence: [cite(bucket, PAB_FIELDS), ...trailCites],
            facts: { ...common, ...pabFacts(pab.data), ...exposureFacts },
            internet: publicNow,
            ...(protectedBy !== null ? { protectedBy } : {}),
          }),
        );
      }
    }

    const ownership = answered("ownership_controls") ? mat.Ownership : undefined;
    if (typeof ownership !== "string" || !OWNERSHIP_VALUES.has(ownership)) {
      const fallback = ownership === undefined ? REASON.field_absent : REASON.material_invalid;
      out.push(
        unread(
          CHECK.trail_bucket_ownership,
          TITLES.trail_bucket_ownership_unobserved,
          OWNERSHIP_FIELD,
          S3_API.ownership,
          fallback,
        ),
      );
    } else if (ownership !== OWNER_ENFORCED) {
      out.push(
        build(rule, ctx, {
          check: CHECK.trail_bucket_ownership,
          account,
          region,
          title: TITLES.trail_bucket_ownership,
          conditionKeys: [CHECK.trail_bucket_ownership, account, bucket.eid],
          resources,
          evidence: [cite(bucket, [OWNERSHIP_FIELD]), ...trailCites],
          facts: { ...common, ownership, ...exposureFacts },
          internet: publicNow,
          ...(protectedBy !== null ? { protectedBy } : {}),
        }),
      );
    }
  }
  return out;
}

export const V015A: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "S3 public-access blocks",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["info", "high"],
  sources: [...SOURCES],
  needs: ["s3.account_pab", "s3.bucket", "cloudtrail.trail"],
  remediation: "R-13",
  fixtures: {
    positive: [
      "fixtures/rules/V-015a/pos/account-pab-not-all-true.json",
      "fixtures/rules/V-015a/pos/trail-bucket-weak-pab-and-acl-ownership.json",
      "fixtures/rules/V-015a/pos/account-pab-unrouted.json",
      "fixtures/rules/V-015a/pos/trail-bucket-reads-unmade.json",
    ],
    negative: ["fixtures/rules/V-015a/neg/all-true-and-owner-enforced.json"],
    empty: [
      "fixtures/rules/V-015a/empty/s3-receipt-failed.json",
      "fixtures/rules/V-015a/empty/cloudtrail-posture-receipt-failed.json",
    ],
  },
  evaluate(ctx) {
    const out: Finding[] = [];
    for (const account of accountsInScope(ctx)) {
      out.push(...accountPabFindings(V015A, ctx, account), ...trailBucketFindings(V015A, ctx, account));
    }
    return out;
  },
  fingerprint(f) {
    const check = String(f.facts.check);
    const keys = [check, f.account];
    if (check !== CHECK.account_pab) keys.push(String(f.facts.bucket_ref ?? ""));
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
  },
};
