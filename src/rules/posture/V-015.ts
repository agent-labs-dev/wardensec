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
  Sev,
  Token,
} from "../../model/index.js";
import { fingerprintFor, KeyedHash as KeyedHashSchema, Region, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { isChangeRecord } from "../change-records.js";
import { positiveOperator } from "../conditions.js";
import { type AnyVerifiedFact, citationProvenance, isVerifiedTrue } from "../facts/index.js";
import { actionCovers } from "../shared/glob.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";
import { accountPabObservation, REASON, S3_API } from "./V-015a.js";

// V-015 S3 public exposure (aws DT-01, T1530). Adds to the V-015a slice (account block, the trail bucket's block
// and ownership) and never emits one of its findings: every bucket the s3 collector read the detail of is judged on
// what the account and bucket blocks leave in force together (each flag is in force when either block sets it).
//   bucket_pab the bucket's effective public access block is not all-true, the bucket is not on
//                         allowlists.intentionally_public_buckets and no trail delivers to it (V-015a's). HIGH; a
//                         bucket the operator declares sensitive (assets.sensitive_buckets: where an IaC state bucket
//                         belongs) CRITICAL. A state bucket is known by the operator's word, never by its name (I5).
//   public_read anyone can read it now: an Allow to any principal granting GetObject or ListBucket under
//                         no condition the AWS public-policy evaluation counts as restricting, or the bucket's own
//                         PolicyStatus.IsPublic, with RestrictPublicBuckets not in force; or an ACL grant to AllUsers
//                         or AuthenticatedUsers with IgnorePublicAcls not in force and ACLs not disabled.
//   referer_only such an Allow gated only on aws:Referer, a header every client sets as it likes.
// The exposure checks are CRITICAL; an intentionally_public_buckets entry lowers the floor to HIGH and states the floor
// it would have had (I7 lowers, never exempts; I10 reads floor_without_allowlist, policy/delta.ts).
// A check this run cannot decide — a detail read the collector did not make, the account block unread — is never a
// pass (I9): where the board holds that check's finding for the bucket it goes UNOBSERVED under the same fingerprint,
// and every other undecided bucket is counted in one UNOBSERVED `bucket_detail_unread` per account, citing them.
// Inputs are booleans, enums, fixed AWS group URIs, condition-key names and keyed hashes; no name or tag is read (I5).
const RULE_ID = "V-015";
const VERSION = "1.0";
const SOURCES = ["aws DT-01"] as const;
const ATTCK = ["T1530"] as const;
const COLLECTOR = "s3";
// The bucket records an aggregate cites; the count is a fact.
export const MAX_CITED = 25;

export const CHECK = {
  bucket_pab: "bucket_pab",
  public_read: "public_read",
  referer_only: "referer_only",
  bucket_detail_unread: "bucket_detail_unread",
} as const;
export type Check = (typeof CHECK)[keyof typeof CHECK];
type BucketCheck = Exclude<Check, "bucket_detail_unread">;

export const TITLES = {
  bucket_pab: "Bucket public access block not fully enabled",
  bucket_pab_unobserved: "Bucket public access block not observed",
  public_read: "Bucket readable by anyone",
  public_read_unobserved: "Bucket public read exposure not observed",
  referer_only: "Bucket policy admits anyone who sends a chosen Referer header",
  referer_only_unobserved: "Bucket Referer-gated policy not observed",
  bucket_detail_unread: "Bucket public exposure not observed",
} as const;

// Reasons the rule assigns itself when no receipt names one.
export const V015_REASON = {
  ...REASON,
  detail_not_read: "DetailNotRead",
} as const;

export const CHECKS: readonly CheckDecl[] = [
  {
    id: CHECK.bucket_pab,
    mode: "state",
    needs: ["s3.bucket", "s3.account_pab"],
    optional: ["cloudtrail.trail"],
    titles: [TITLES.bucket_pab, TITLES.bucket_pab_unobserved],
  },
  {
    id: CHECK.public_read,
    mode: "state",
    needs: ["s3.bucket", "s3.account_pab"],
    optional: ["cloudtrail.trail"],
    titles: [TITLES.public_read, TITLES.public_read_unobserved],
  },
  {
    id: CHECK.referer_only,
    mode: "state",
    needs: ["s3.bucket", "s3.account_pab"],
    optional: ["cloudtrail.trail"],
    titles: [TITLES.referer_only, TITLES.referer_only_unobserved],
  },
  { id: CHECK.bucket_detail_unread, mode: "state", needs: ["s3.bucket"], titles: [TITLES.bucket_detail_unread] },
];

const PAB_PATH = "PublicAccessBlockConfiguration";
const PAB_FLAGS = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"] as const;
type PabFlag = (typeof PAB_FLAGS)[number];
const PAB_FIELDS: FieldPath[] = PAB_FLAGS.map((f) => `material.${PAB_PATH}.${f}`);
const POLICY_FIELD: FieldPath = "material.Policy";
const STATUS_FIELD: FieldPath = "material.PolicyStatus.IsPublic";
const ACL_FIELD: FieldPath = "material.Acl.Grants";
const OWNERSHIP_FIELD: FieldPath = "material.Ownership";
const TRAIL_BUCKET_FIELD: FieldPath = "material.S3BucketName_h";
const OWNER_ENFORCED = "BucketOwnerEnforced";
const OWNERSHIP_VALUES: ReadonlySet<string> = new Set(["BucketOwnerEnforced", "BucketOwnerPreferred", "ObjectWriter"]);
const PUBLIC_GROUP_URIS: ReadonlySet<string> = new Set([
  "http://acs.amazonaws.com/groups/global/AllUsers",
  "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
]);
// The reads a public grant serves; an Action (or the complement of a NotAction) covering one is a read grant.
const READ_ACTIONS = ["s3:GetObject", "s3:ListBucket"] as const;
// The condition keys the AWS public-policy evaluation counts as restricting a statement to a fixed set of callers or
// networks (S3 "the meaning of public"): a statement conditioned on none of them is public whatever else it tests.
export const RESTRICTING_KEYS: ReadonlySet<string> = new Set([
  "aws:sourceip",
  "aws:sourcevpc",
  "aws:sourcevpce",
  "aws:sourcearn",
  "aws:sourceaccount",
  "aws:sourceowner",
  "aws:sourceorgid",
  "aws:sourceorgpaths",
  "aws:principalarn",
  "aws:principalaccount",
  "aws:principalorgid",
  "aws:principalorgpaths",
  "aws:principalservicename",
  "aws:principalservicenameslist",
  "aws:userid",
  "s3:dataaccesspointarn",
  "s3:dataaccesspointaccount",
]);
const REFERER_KEY = "aws:referer";
// The detail reads V-015a's S3_API does not name (collectors/aws/s3.ts S3_APIS; the test pins the strings).
export const POLICY_API: ApiName = "s3:GetBucketPolicy";
export const ACL_API: ApiName = "s3:GetBucketAcl";
// Why the daily scan left a listed bucket unread (collectors/aws/s3.ts DETAIL_BUDGET_EXHAUSTED, REGION_OUTSIDE_SCOPE).
export const DETAIL_SCAN_CODE = { budget: "DetailBudgetExhausted", region: "RegionOutsideScope" } as const;

const Pab = z.looseObject({
  BlockPublicAcls: z.boolean(),
  IgnorePublicAcls: z.boolean(),
  BlockPublicPolicy: z.boolean(),
  RestrictPublicBuckets: z.boolean(),
});
type Pab = z.infer<typeof Pab>;
const Grant = z.looseObject({
  Permission: z.string().optional(),
  Grantee: z.looseObject({ URI: z.string().optional() }).optional(),
});
const Condition = z.looseObject({ op: z.string(), key: z.string(), values: z.array(z.unknown()).default([]) });
const Principal = z.looseObject({ Any: z.boolean().optional() });
const Statement = z.looseObject({
  Effect: z.string().optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Principal: Principal.optional(),
  NotPrincipal: z.unknown().optional(),
  Condition: z.array(Condition).optional(),
});
type Statement = z.infer<typeof Statement>;
const BucketMaterial = z.looseObject({
  PublicAccessBlockConfiguration: z.unknown().optional(),
  Ownership: z.unknown().optional(),
  PolicyStatus: z.looseObject({ IsPublic: z.boolean().optional() }).optional(),
  Policy: z.looseObject({ Statement: z.array(z.unknown()).default([]) }).optional(),
  Acl: z.looseObject({ Grants: z.array(Grant).default([]) }).optional(),
  Reads: z
    .looseObject({
      public_access_block: z.boolean().optional(),
      policy_status: z.boolean().optional(),
      policy: z.boolean().optional(),
      ownership_controls: z.boolean().optional(),
      acl: z.boolean().optional(),
    })
    .optional(),
});
type BucketMaterial = z.infer<typeof BucketMaterial>;
const TrailMaterial = z.looseObject({ S3BucketName_h: KeyedHashSchema.optional() });

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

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

function ofAccount(ctx: RuleCtx, kind: "s3.bucket" | "cloudtrail.trail", account: AccountId): EvidenceRecord[] {
  return ctx.snapshot
    .byKind(kind)
    .filter((r) => r.source.account === account)
    .sort(byEid);
}

function receiptError(receipts: readonly CollectorReceipt[], api: ApiName): Token | undefined {
  for (const r of receipts) for (const e of r.errors) if (e.api === api) return e.code;
  return undefined;
}

// Why the scan never asked about this bucket, when the receipts say so: its Region, or the scan's limit.
function scanReason(record: EvidenceRecord, receipts: readonly CollectorReceipt[]): Token | undefined {
  const codes = new Set(receipts.flatMap((r) => r.errors.map((e) => e.code)));
  const region = `${DETAIL_SCAN_CODE.region}.${String(record.material.Location)}`;
  if (codes.has(region)) return region;
  return codes.has(DETAIL_SCAN_CODE.budget) ? DETAIL_SCAN_CODE.budget : undefined;
}

// CoverageNote charset is narrower than Token's: a code outside it is left out, the phrase stays.
const NOTE_CODES = 3;
function unreadNote(what: string, ...reasons: readonly Token[]): string {
  const codes = [...new Set(reasons)].filter((r) => /^[A-Za-z0-9.:/=+-]{1,64}$/.test(r));
  const shown: string[] = [];
  for (const c of codes.slice(0, NOTE_CODES)) if ([...shown, c].join(", ").length <= 120) shown.push(c);
  const more = codes.length > shown.length ? `, +${codes.length - shown.length} more` : "";
  return `${what} not read (${COLLECTOR} collector${shown.length === 0 ? "" : `: ${shown.join(", ")}${more}`})`;
}

// ---- policy statements ----

function covers(patterns: readonly string[], action: string): boolean {
  return patterns.some((p) => actionCovers(p, action));
}

// An Action naming one of the checked actions, or a NotAction leaving one out.
function grantsAction(st: Statement, actions: readonly string[]): boolean {
  if (st.Action !== undefined) return actions.some((a) => covers(st.Action ?? [], a));
  if (st.NotAction !== undefined) return actions.some((a) => !covers(st.NotAction ?? [], a));
  return false;
}

// Any principal: `Principal: "*"` / `{"AWS": "*"}` (the normaliser's Any), or an Allow on NotPrincipal (everyone else).
function anyPrincipal(st: Statement): boolean {
  return st.Principal?.Any === true || st.NotPrincipal !== undefined;
}

type ConditionClass = "restricting" | "referer" | "open";

// One condition entry, as the AWS public-policy evaluation reads it: a restricting key narrows the callers only under a
// positive operator with fixed values.
function classify(c: z.infer<typeof Condition>): ConditionClass {
  const key = c.key.toLowerCase();
  const op = c.op;
  const loose = !positiveOperator(op);
  const any = c.values.length === 0 || c.values.some((v) => v === "*");
  const wildcard = any || c.values.some((v) => typeof v === "string" && v.startsWith("wild:"));
  if (key === REFERER_KEY) return loose || any ? "open" : "referer";
  if (!RESTRICTING_KEYS.has(key)) return "open";
  return loose || wildcard ? "open" : "restricting";
}

// Transport requirements still let an anonymous caller read over HTTPS.
function transportOnly(s: Statement): boolean {
  const conditions = s.Condition ?? [];
  return (
    s.incomplete !== true &&
    conditions.length > 0 &&
    conditions.every(({ op, key, values }) => {
      if (values.length === 0) return false;
      if (key.toLowerCase() === "aws:securetransport" && op === "Bool")
        return values.every((v) => v === false || v === "false");
      return key.toLowerCase() === "s3:tlsversion" && op === "NumericLessThan";
    })
  );
}

export interface PolicyView {
  // Allow statements open to anyone that grant a checked action under no restricting or Referer condition.
  public_statements: number;
  // The same, gated by aws:Referer and nothing restricting.
  referer_statements: number;
  // A Deny to any principal covering a checked action: the statements alone cannot prove what reaches a caller.
  deny_present: boolean;
  invalid: boolean;
}

export function policyView(policy: BucketMaterial["Policy"], actions: readonly string[] = READ_ACTIONS): PolicyView {
  const view: PolicyView = { public_statements: 0, referer_statements: 0, deny_present: false, invalid: false };
  for (const raw of policy?.Statement ?? []) {
    const st = Statement.safeParse(raw);
    if (!st.success) {
      view.invalid = true;
      continue;
    }
    const s = st.data;
    if (!anyPrincipal(s) || !grantsAction(s, actions)) continue;
    if (s.Effect === "Deny") {
      if (!transportOnly(s)) view.deny_present = true;
      continue;
    }
    if (s.Effect !== "Allow") continue;
    const classes = (s.Condition ?? []).map(classify);
    if (classes.includes("restricting")) continue;
    if (classes.includes("referer")) view.referer_statements += 1;
    else view.public_statements += 1;
  }
  return view;
}

// ---- one bucket's view ----

type Tri = boolean | undefined;

interface Unread {
  api: ApiName;
  reason: Token;
}

interface BucketView {
  record: EvidenceRecord;
  material: BucketMaterial | null;
  // The bucket's own block, when read and well-formed.
  pab: Pab | undefined;
  policy: PolicyView | undefined;
  status: Tri;
  acl_public: Tri;
  acl_grants: number | undefined;
  ownership: string | undefined;
  // Why a read this bucket needs did not answer, in check order: the first one blocks the check.
  unread: { pab?: Unread; policy?: Unread; acl?: Unread; ownership?: Unread };
}

function bucketView(record: EvidenceRecord, receipts: readonly CollectorReceipt[], trail: boolean): BucketView {
  const parsed = BucketMaterial.safeParse(record.material);
  const asked = !parsed.success || Object.values(parsed.data.Reads ?? {}).includes(true);
  // The trail bucket has a read of its own, outside the scan.
  const skipped = asked || trail ? undefined : scanReason(record, receipts);
  // Asked about, then left partway with no error on the read itself: the scan's limit stopped it.
  const cut = asked && !trail && receipts.some((r) => r.errors.some((e) => e.code === DETAIL_SCAN_CODE.budget));
  const why = (api: ApiName, fallback: Token): Unread => ({
    api,
    reason:
      skipped ??
      receiptError(receipts, api) ??
      receiptError(receipts, S3_API.location) ??
      (cut && fallback === V015_REASON.detail_not_read ? DETAIL_SCAN_CODE.budget : fallback),
  });
  const view: BucketView = {
    record,
    material: parsed.success ? parsed.data : null,
    pab: undefined,
    policy: undefined,
    status: undefined,
    acl_public: undefined,
    acl_grants: undefined,
    ownership: undefined,
    unread: {},
  };
  if (!parsed.success) {
    const invalid = V015_REASON.material_invalid;
    view.unread = {
      pab: why(S3_API.pab, invalid),
      policy: why(POLICY_API, invalid),
      acl: why(ACL_API, invalid),
      ownership: why(S3_API.ownership, invalid),
    };
    return view;
  }
  const m = parsed.data;
  // A read is answered when the join says so, or (a record from before the join spelled it) its field is present.
  const answered = (read: keyof NonNullable<BucketMaterial["Reads"]>, present: boolean): boolean =>
    m.Reads?.[read] === true || (m.Reads?.[read] === undefined && present);
  const absentReason = (present: boolean): Token => (present ? V015_REASON.field_absent : V015_REASON.detail_not_read);

  if (answered("public_access_block", m.PublicAccessBlockConfiguration !== undefined)) {
    const pab = Pab.safeParse(m.PublicAccessBlockConfiguration);
    if (pab.success) view.pab = pab.data;
    else view.unread.pab = why(S3_API.pab, V015_REASON.material_invalid);
  } else {
    view.unread.pab = why(S3_API.pab, absentReason(m.Reads?.public_access_block === true));
  }
  // An answered absence of a policy is no statement at all.
  if (answered("policy", m.Policy !== undefined)) {
    view.policy = policyView(m.Policy);
  } else {
    view.unread.policy = why(POLICY_API, V015_REASON.detail_not_read);
  }
  if (answered("policy_status", m.PolicyStatus?.IsPublic !== undefined)) view.status = m.PolicyStatus?.IsPublic;
  if (answered("acl", m.Acl !== undefined)) {
    const grants = m.Acl?.Grants ?? [];
    view.acl_grants = grants.length;
    view.acl_public = grants.some(
      (g) =>
        (g.Permission === "READ" || g.Permission === "FULL_CONTROL") &&
        g.Grantee?.URI !== undefined &&
        PUBLIC_GROUP_URIS.has(g.Grantee.URI),
    );
  } else {
    view.unread.acl = why(ACL_API, V015_REASON.detail_not_read);
  }
  if (answered("ownership_controls", m.Ownership !== undefined)) {
    if (typeof m.Ownership === "string" && OWNERSHIP_VALUES.has(m.Ownership)) view.ownership = m.Ownership;
    else view.unread.ownership = why(S3_API.ownership, V015_REASON.material_invalid);
  } else {
    view.unread.ownership = why(S3_API.ownership, V015_REASON.detail_not_read);
  }
  return view;
}

// Whether a flag is in force: set on the bucket or on the account. Unknown when neither says yes and one is unread.
function inForce(flag: PabFlag, bucket: Pab | undefined, account: Pab | null): Tri {
  if (bucket?.[flag] === true || account?.[flag] === true) return true;
  if (bucket === undefined || account === null) return undefined;
  return false;
}

// ---- the decisions ----

// A check decided: the finding's substance, or nothing to report; undecided: the read that blocked it.
type Decision =
  | { kind: "finding"; title: string; floor: Sev; internet: boolean; facts: Facts; fields: FieldPath[] }
  | { kind: "clear" }
  | { kind: "undecided"; unread: Unread };

interface Context {
  account: Pab | null;
  account_unread: Unread | null;
  account_record: EvidenceRecord | null;
}

function undecided(unread: Unread | undefined, ctx: Context): Decision {
  return {
    kind: "undecided",
    unread: unread ?? ctx.account_unread ?? { api: S3_API.pab, reason: REASON.field_absent },
  };
}

function bucketFlagFacts(pab: Pab): Facts {
  return {
    block_public_acls: pab.BlockPublicAcls,
    ignore_public_acls: pab.IgnorePublicAcls,
    block_public_policy: pab.BlockPublicPolicy,
    restrict_public_buckets: pab.RestrictPublicBuckets,
  };
}

function decidePab(b: BucketView, c: Context, sensitive: boolean): Decision {
  const flags = PAB_FLAGS.map((f) => inForce(f, b.pab, c.account));
  // The account's block alone may settle it; otherwise the bucket's own block has to have been read.
  if (flags.every((f) => f === true)) return { kind: "clear" };
  if (b.pab === undefined) return undecided(b.unread.pab, c);
  if (!flags.includes(false)) return undecided(undefined, c);
  return {
    kind: "finding",
    title: TITLES.bucket_pab,
    floor: sensitive ? "critical" : "high",
    internet: false,
    facts: {
      ...bucketFlagFacts(b.pab),
      flags_not_in_force: flags.filter((f) => f === false).length,
      sensitive,
    },
    fields: PAB_FIELDS,
  };
}

// The bucket's policy exposes it: proven true, proven false, or unknown.
function policyExposure(b: BucketView, c: Context): { exposed: Tri; basis: "statements" | "status" | null } {
  const restrict = inForce("RestrictPublicBuckets", b.pab, c.account);
  if (restrict === true) return { exposed: false, basis: null };
  const p = b.policy;
  // A public statement is proof on its own; a policy whose statements cannot settle it falls to AWS's own status.
  let open: Tri;
  let basis: "statements" | "status" | null = null;
  if (p !== undefined && p.public_statements > 0 && !p.deny_present) {
    open = true;
    basis = "statements";
  } else if (b.status === true && (p === undefined || p.referer_statements === 0)) {
    open = true;
    basis = "status";
  } else if (p !== undefined && !p.invalid && !p.deny_present && p.public_statements === 0) {
    open = false;
  } else if (b.status === false) {
    open = false;
  }
  if (open === false) return { exposed: false, basis: null };
  if (open === undefined || restrict === undefined) return { exposed: undefined, basis: null };
  return { exposed: true, basis };
}

// ACLs disabled (BucketOwnerEnforced) or IgnorePublicAcls in force: no grant reaches a caller, read or not.
function aclExposure(b: BucketView, c: Context): Tri {
  const ignore = inForce("IgnorePublicAcls", b.pab, c.account);
  if (ignore === true || b.ownership === OWNER_ENFORCED) return false;
  if (b.acl_public === undefined) return undefined;
  if (!b.acl_public) return false;
  return ignore === undefined || b.ownership === undefined ? undefined : true;
}

function decidePublic(b: BucketView, c: Context): Decision {
  const policy = policyExposure(b, c);
  const acl = aclExposure(b, c);
  if (policy.exposed === false && acl === false) return { kind: "clear" };
  if (policy.exposed !== true && acl !== true) {
    const blocking =
      policy.exposed === undefined
        ? (b.unread.policy ?? b.unread.pab)
        : (b.unread.acl ?? b.unread.ownership ?? b.unread.pab);
    return undecided(blocking, c);
  }
  const facts: Facts = {
    ...(policy.exposed === undefined ? {} : { policy_public: policy.exposed }),
    ...(acl === undefined ? {} : { acl_public: acl }),
    ...(policy.basis !== null ? { policy_basis: policy.basis } : {}),
    ...(b.policy !== undefined ? { public_statements: b.policy.public_statements } : { policy_read: false }),
    ...(b.status !== undefined ? { policy_status_public: b.status } : {}),
    ...(b.acl_grants !== undefined ? { acl_grants: b.acl_grants } : { acl_read: false }),
  };
  return {
    kind: "finding",
    title: TITLES.public_read,
    floor: "critical",
    internet: true,
    facts,
    fields: [POLICY_FIELD, STATUS_FIELD, ACL_FIELD, OWNERSHIP_FIELD, ...PAB_FIELDS],
  };
}

function decideReferer(b: BucketView, c: Context): Decision {
  const restrict = inForce("RestrictPublicBuckets", b.pab, c.account);
  if (restrict === true) return { kind: "clear" };
  if (b.policy === undefined) return undecided(b.unread.policy, c);
  if (b.policy.referer_statements === 0) return { kind: "clear" };
  if (restrict === undefined || b.policy.deny_present) return undecided(b.unread.pab, c);
  return {
    kind: "finding",
    title: TITLES.referer_only,
    floor: "critical",
    internet: true,
    facts: { referer_statements: b.policy.referer_statements },
    fields: [POLICY_FIELD, ...PAB_FIELDS],
  };
}

const UNOBSERVED_TITLE: Record<BucketCheck, string> = {
  bucket_pab: TITLES.bucket_pab_unobserved,
  public_read: TITLES.public_read_unobserved,
  referer_only: TITLES.referer_only_unobserved,
};
const WHAT: Record<BucketCheck, string> = {
  bucket_pab: "bucket public access block",
  public_read: "bucket public read exposure",
  referer_only: "bucket policy",
};

function fingerprintOf(check: Check, account: AccountId, bucketRef?: string): string {
  const keys = bucketRef === undefined ? [check, account] : [check, account, bucketRef];
  return fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
}

function standing(ctx: RuleCtx): Set<string> {
  return new Set(
    ctx.history.baseline.filter((f) => f.rule_id === RULE_ID && f.state !== "RESOLVED").map((f) => f.fingerprint),
  );
}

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

interface Emit {
  check: Check;
  account: AccountId;
  region: RegionOrGlobal | undefined;
  title: string;
  floor: Sev;
  ceiling?: Sev;
  resources: FindingResource[];
  evidence: EvidenceCitation[];
  facts: Facts;
  internet: boolean;
  conditionKeys: string[];
  unread?: { api: ApiName; reason: Token; note: string };
  basis?: readonly AnyVerifiedFact[];
}

function emit(rule: Rule, ctx: RuleCtx, e: Emit): Finding {
  const facts: Facts = { check: e.check, observed: e.unread === undefined, ...e.facts };
  if (e.unread !== undefined) {
    facts.collector = COLLECTOR;
    facts.api = e.unread.api;
    facts.reason = e.unread.reason;
  }
  const prov = citationProvenance(ctx, e.evidence, "receipt:s3", "receipt");
  const internetFact =
    e.unread !== undefined
      ? ctx.facts.reach.unknownInternet(`s3_${e.check}_unread`, prov.source, prov.observed_at, prov.refs, prov.kind)
      : ctx.facts.reach.internet(e.internet, prov.source, prov.observed_at, prov.refs, prov.kind);
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: e.unread === undefined ? e.floor : "info",
    ceiling: e.unread === undefined ? (e.ceiling ?? rule.band[1]) : "info",
    band: rule.band,
    internet: internetFact,
    ...(e.basis === undefined ? {} : { basis: e.basis }),
  });
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: e.conditionKeys,
    mode: "state",
    title: e.title,
    account: e.account,
    ...(e.region !== undefined ? { region: e.region } : {}),
    resources: e.resources,
    evidence: e.evidence,
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: e.unread === undefined ? [...ATTCK] : [], sources: [...SOURCES] },
    exposure: graded.exposure,
    ...(e.unread !== undefined ? { coverage_note: e.unread.note } : {}),
  });
  // An unmade read is declared, not graded: the lifecycle passes an engine-declared UNOBSERVED through.
  return e.unread === undefined ? f : { ...f, state: "UNOBSERVED" };
}

function accountFindings(rule: Rule, ctx: RuleCtx, account: AccountId, held: ReadonlySet<string>): Finding[] {
  const receipts = s3Receipts(ctx, account);
  const obs = accountPabObservation(ctx, account);
  let accountPab: Pab | null = null;
  let accountUnread: Unread | null = obs.unread === null ? null : { api: obs.unread.api, reason: obs.unread.reason };
  if (obs.record !== null) {
    const parsed = Pab.safeParse((obs.record.material as Record<string, unknown>)[PAB_PATH]);
    if (parsed.success) accountPab = parsed.data;
    else accountUnread = { api: S3_API.accountPab, reason: V015_REASON.material_invalid };
  }
  const c: Context = { account: accountPab, account_unread: accountUnread, account_record: obs.record };
  const trails = trailsByBucket(ctx, account);
  const out: Finding[] = [];
  const unreadBuckets: { record: EvidenceRecord; unread: Unread }[] = [];

  for (const record of ofAccount(ctx, "s3.bucket", account)) {
    const h = record.resource.stable_id_h;
    const delivering = trails.get(h) ?? [];
    // A refresh has its own read marks. The sweep receipt can only explain the sweep's reads.
    const b = bucketView(record, isChangeRecord(record) ? [] : receipts, delivering.length > 0);
    const publicFact = ctx.facts.ownership.intentionallyPublicBucket(h);
    const sensitiveFact = ctx.facts.ownership.sensitiveBucket(h);
    const listed = isVerifiedTrue(publicFact);
    const sensitive = isVerifiedTrue(sensitiveFact);
    const resources: FindingResource[] = [
      delivering.length > 0 ? { ...resourceOf(record), asset_class: "audit_log" } : resourceOf(record),
    ];
    const extra = [
      ...(c.account_record !== null ? [cite(c.account_record, PAB_FIELDS)] : []),
      ...delivering.map((t) => cite(t, [TRAIL_BUCKET_FIELD])),
    ];
    const decisions: [BucketCheck, Decision][] = [];
    // The trail's own bucket block is V-015a's; the allowlist names buckets whose open block is the point.
    if (delivering.length === 0 && !listed) decisions.push([CHECK.bucket_pab, decidePab(b, c, sensitive)]);
    decisions.push([CHECK.public_read, decidePublic(b, c)], [CHECK.referer_only, decideReferer(b, c)]);

    let counted = false;
    for (const [check, d] of decisions) {
      if (d.kind === "clear") continue;
      const conditionKeys = [check, account, record.eid];
      const location = Region.safeParse(record.material.Location);
      const common = { check, account, region: location.success ? location.data : undefined, resources, conditionKeys };
      if (d.kind === "undecided") {
        if (held.has(fingerprintOf(check, account, record.eid))) {
          out.push(
            emit(rule, ctx, {
              ...common,
              title: UNOBSERVED_TITLE[check],
              floor: rule.band[0],
              evidence: [cite(record, []), ...extra],
              facts: { bucket_ref: record.eid },
              internet: false,
              unread: { ...d.unread, note: unreadNote(WHAT[check], d.unread.reason) },
              basis: [publicFact, sensitiveFact],
            }),
          );
        } else if (!counted) {
          unreadBuckets.push({ record, unread: d.unread });
          counted = true;
        }
        continue;
      }
      const facts: Facts = { bucket_ref: record.eid, ...d.facts };
      let floor = d.floor;
      let ceiling: Sev | undefined;
      let internet = d.internet;
      // An intentionally public bucket's exposure is reported one step down, the floor it would have had stated (I7, I10).
      if (listed && check !== CHECK.bucket_pab) {
        facts.intentionally_public = true;
        facts.floor_without_allowlist = d.floor;
        floor = "high";
        ceiling = rule.band[1];
        internet = false;
      }
      if (delivering.length > 0) facts.trails = delivering.length;
      out.push(
        emit(rule, ctx, {
          ...common,
          title: d.title,
          floor,
          ...(ceiling !== undefined ? { ceiling } : {}),
          evidence: [cite(record, d.fields), ...extra],
          facts,
          internet,
          basis: [publicFact, sensitiveFact],
        }),
      );
    }
  }

  if (unreadBuckets.length > 0) {
    const first = unreadBuckets[0] as { record: EvidenceRecord; unread: Unread };
    const cited = unreadBuckets.slice(0, MAX_CITED);
    out.push(
      emit(rule, ctx, {
        check: CHECK.bucket_detail_unread,
        account,
        // This note aggregates unread buckets across the account, potentially in different regions.
        region: undefined,
        title: TITLES.bucket_detail_unread,
        floor: rule.band[0],
        resources: [],
        evidence: [
          ...cited.map((u) => cite(u.record, [])),
          ...(c.account_record !== null ? [cite(c.account_record, [])] : []),
        ],
        facts: {
          buckets: unreadBuckets.length,
          buckets_cited: cited.length,
          account_block_unread: c.account_unread !== null,
        },
        internet: false,
        conditionKeys: [CHECK.bucket_detail_unread, account],
        unread: { ...first.unread, note: unreadNote("bucket detail", ...unreadBuckets.map((u) => u.unread.reason)) },
      }),
    );
  }
  return out;
}

export const V015: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "S3 public exposure",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["info", "critical"],
  sources: [...SOURCES],
  needs: ["s3.bucket", "s3.account_pab"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-13",
  fixtures: {
    positive: [
      "fixtures/rules/V-015/pos/public-policy-and-acl.json",
      "fixtures/rules/V-015/pos/referer-only-policy.json",
      "fixtures/rules/V-015/pos/bucket-pab-weak-sensitive.json",
      "fixtures/rules/V-015/pos/intentionally-public-lowered.json",
      "fixtures/rules/V-015/pos/detail-unread.json",
    ],
    negative: ["fixtures/rules/V-015/neg/blocked-and-restricted.json"],
    empty: ["fixtures/rules/V-015/empty/s3-receipt-failed.json"],
  },
  evaluate(ctx) {
    const held = standing(ctx);
    const out: Finding[] = [];
    for (const account of accountsInScope(ctx)) out.push(...accountFindings(V015, ctx, account, held));
    return out;
  },
  fingerprint(f) {
    const check = String(f.facts.check) as Check;
    return check === CHECK.bucket_detail_unread
      ? fingerprintOf(check, f.account)
      : fingerprintOf(check, f.account, String(f.facts.bucket_ref ?? ""));
  },
};
