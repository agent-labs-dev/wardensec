import { z } from "zod";
import type { AccountId, EvidenceKind, EvidenceRecord, FieldPath, Finding } from "../../model/index.js";
import { expectedSkip, fingerprintFor, KeyedHash, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { ACCOUNT_RE, isVerifiedTrue, type OrgSet, verified } from "../facts/index.js";
import { publicPolicyRestricted } from "../shared/bucket-policy.js";
import { isElbLogAccount } from "../shared/elb-log-accounts.js";
import { GLOB_MAX, globMatch } from "../shared/glob.js";
import { openValues, scopesBy, scopesService } from "../shared/scope.js";
import { type CheckDecl, type IamPostureEvidence, type Rule, type RuleCtx, stateSnapshot } from "../types.js";

// V-011 Resource-policy and organization perimeter (row V-011; aws PS-07).
const RULE_ID = "V-011";
const VERSION = "1.0";
const SOURCES = ["aws PS-07", "aws PS-10"] as const;

interface Target {
  readonly check: string;
  readonly kind: EvidenceKind;
  readonly service: string;
  readonly title: string;
  readonly unresolved: string;
  readonly unreadCaller: string;
  // The kinds whose open-to-anyone grant another rule owns.
  readonly anyElsewhere: boolean;
}

// Not known membership keeps the outside grade under a title that says what was not read: the organization's account
// list, or the caller a condition names, which reading that list would not settle.
const unknownTitles = (noun: string) => ({
  unresolved: `${noun} policy admits accounts whose organization membership was not read`,
  unreadCaller: `${noun} policy admits a caller this run could not identify`,
});

const SERVICE_TITLE = "AWS service grant lacks a source restriction";
const SERVICE_CHECK = "service_principal";
const FUNCTION_URL_TITLE = "Function URL policy allows AuthType NONE";
const ORG_NOTE = "The organization account list was not read this run, so membership of the named account is unknown.";

const CALLER_NOTE =
  "A condition holds this grant to a caller that matches no identity this run read, so whose it is stays unknown.";

const TARGETS: readonly Target[] = [
  {
    check: "lambda_policy",
    kind: "lambda.function",
    service: "lambda",
    title: "Function policy admits callers outside your organization",
    ...unknownTitles("Function"),
    anyElsewhere: false,
  },
  {
    check: "sqs_policy",
    kind: "sqs.queue",
    service: "sqs",
    title: "Queue policy admits callers outside your organization",
    ...unknownTitles("Queue"),
    anyElsewhere: false,
  },
  {
    check: "sns_policy",
    kind: "sns.topic",
    service: "sns",
    title: "Topic policy admits callers outside your organization",
    ...unknownTitles("Topic"),
    anyElsewhere: false,
  },
  {
    check: "ecr_policy",
    kind: "ecr.repository",
    service: "ecr",
    title: "Repository policy admits callers outside your organization",
    ...unknownTitles("Repository"),
    anyElsewhere: false,
  },
  {
    check: "backup_policy",
    kind: "backup.vault",
    service: "backup",
    title: "Backup vault policy admits callers outside your organization",
    ...unknownTitles("Backup vault"),
    anyElsewhere: false,
  },
  {
    check: "secret_policy",
    kind: "secretsmanager.secret",
    service: "secretsmanager",
    title: "Secret policy admits callers outside your organization",
    ...unknownTitles("Secret"),
    anyElsewhere: false,
  },
  {
    check: "key_policy",
    kind: "kms.key",
    service: "kms",
    title: "Key policy admits accounts outside your organization",
    ...unknownTitles("Key"),
    anyElsewhere: true,
  },
  {
    check: "bucket_policy",
    kind: "s3.bucket",
    service: "s3",
    title: "Bucket policy admits accounts outside your organization",
    ...unknownTitles("Bucket"),
    anyElsewhere: true,
  },
];

export type CheckId =
  | "lambda_policy"
  | "sqs_policy"
  | "sns_policy"
  | "ecr_policy"
  | "backup_policy"
  | "secret_policy"
  | "key_policy"
  | "bucket_policy";
export const TITLES = Object.fromEntries(TARGETS.map((t) => [t.check, t.title])) as Readonly<Record<CheckId, string>>;

const CHECKS: readonly CheckDecl[] = [
  ...TARGETS.map((t) => ({
    id: t.check,
    mode: "state" as const,
    needs: [t.kind],
    optional: ["orgs.account" as const],
    titles: [t.title, t.unresolved, t.unreadCaller, ...(t.kind === "lambda.function" ? [FUNCTION_URL_TITLE] : [])],
  })),
  {
    id: SERVICE_CHECK,
    mode: "state",
    needs: [],
    record_kind_fact: "kind",
    record_kinds: TARGETS.map((t) => t.kind),
    titles: [SERVICE_TITLE],
  },
];

const SCOPE_KEYS: ReadonlySet<string> = new Set([
  "aws:principalorgid",
  "aws:principalorgpaths",
  "aws:sourceorgid",
  "aws:sourceorgpaths",
  "aws:sourceaccount",
  "aws:sourceowner",
  "aws:principalaccount",
  "aws:principalarn",
  "aws:sourcearn",
  "aws:sourcevpc",
  "aws:sourcevpce",
  "aws:userid",
  "kms:calleraccount",
]);

// Keys whose values are account ids, organization ids and organization paths: whose value it is decides the scope.
const ACCOUNT_KEYS: ReadonlySet<string> = new Set([
  "aws:principalaccount",
  "aws:sourceaccount",
  "aws:sourceowner",
  "kms:calleraccount",
]);
const ORG_ID_KEYS: ReadonlySet<string> = new Set(["aws:principalorgid", "aws:sourceorgid"]);
const ORG_PATH_KEYS: ReadonlySet<string> = new Set(["aws:principalorgpaths", "aws:sourceorgpaths"]);

const Condition = z.looseObject({
  op: z.string(),
  key: z.string(),
  values: z.array(z.unknown()).default([]),
  arn_scope: z.string().optional(),
});
type Condition = z.infer<typeof Condition>;
const PrincipalEntry = z.looseObject({ account: z.string().nullable().optional() });
const PrincipalShape = z.looseObject({
  Any: z.boolean().optional(),
  AWS: z.array(PrincipalEntry).optional(),
  Service: z.array(z.string()).optional(),
  Federated: z.array(z.unknown()).optional(),
  CanonicalUser: z.array(z.unknown()).optional(),
});
const ResourceShape = z.looseObject({ s3_bucket_h: z.string(), s3_log_account: z.string().optional() });
const Statement = z.looseObject({
  Effect: z.string().optional(),
  incomplete: z.boolean().optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Principal: z.union([z.literal("*"), PrincipalShape]).optional(),
  NotPrincipal: z.union([z.literal("*"), PrincipalShape]).optional(),
  Resource: z.array(z.string()).optional(),
  ResourceShape: z.array(ResourceShape).optional(),
  NotResource: z.unknown().optional(),
  Condition: z.array(Condition).optional(),
});
type Statement = z.infer<typeof Statement>;
const Material = z.looseObject({
  PolicyRead: z.string().optional(),
  Policy: z.looseObject({ Statement: z.array(z.unknown()).default([]) }).optional(),
});

// Whom a condition holds a grant to: a caller of this organization, one outside it, one this run could not place, or
// nobody in particular.
type Scope = "inside" | "outside" | "unresolved" | "open";
interface Held {
  readonly scope: Scope;
  // The values that decided "outside" or "unresolved": keyed, counted, never printed.
  readonly values: readonly string[];
  readonly orgIdUnread?: boolean;
  // The values are the callers' own ARNs, not accounts.
  readonly callers?: boolean;
}
const INSIDE: Held = { scope: "inside", values: [] };
const OPEN: Held = { scope: "open", values: [] };

interface Placer {
  readonly org: OrgSet;
  readonly account: string;
  readonly posture: IamPostureEvidence;
  // keyed(<ARN of a role or user this run read>)
  readonly identities: ReadonlySet<string>;
  // keyed(<account id>) as the ARN of that account's root.
  readonly rootOf: (id: string) => KeyedHash;
}

function placeAccount(v: unknown, p: Placer): Scope {
  // JSON may write an account id as a number, which drops its leading zeros.
  const h = KeyedHash.safeParse(typeof v === "number" ? p.posture.keyed(String(v).padStart(12, "0")) : v);
  if (!h.success) return "unresolved";
  const m = p.org.classifyHash(h.data, p.account, p.posture.keyed);
  return m === "external" ? "outside" : m === "unknown" ? "unresolved" : "inside";
}

// The first segment of a path pattern is the organization. A wildcard or a policy variable there names none.
function placeOrgPath(v: unknown, own: string | undefined, p: Placer): Scope {
  if (typeof v !== "string" || v === "*") return "open";
  if (!v.startsWith("wild:")) return "inside";
  const head = p.posture.pattern(v)?.split("/")[0];
  if (head === undefined || head === "" || /[*?$]/.test(head)) return "open";
  return own === undefined || p.posture.keyed(head) === own ? "inside" : "outside";
}

function placeCaller(v: unknown, p: Placer): Scope {
  if (typeof v !== "string") return "unresolved";
  if (p.identities.has(v)) return "inside";
  const h = KeyedHash.safeParse(v);
  if (!h.success) return "unresolved";
  const m = p.org.classifyHash(h.data, p.account, p.rootOf);
  return m === "org" || m === "known_external" ? "inside" : "unresolved";
}

function held(values: readonly unknown[], place: (v: unknown) => Scope): Held {
  const placed = values.map((v) => ({ v: String(v), scope: place(v) }));
  if (placed.some((x) => x.scope === "open")) return OPEN;
  for (const scope of ["outside", "unresolved"] as const) {
    const hits = placed.filter((x) => x.scope === scope).map((x) => x.v);
    if (hits.length > 0) return { scope, values: hits };
  }
  return INSIDE;
}

// The values of one condition, whatever its operator. Without the run's names every fixed value counts as a scope.
function placeValues(c: Condition, p: Placer | undefined): Held {
  const key = c.key.toLowerCase();
  if (p !== undefined && ORG_PATH_KEYS.has(key)) {
    const own = p.org.idOf(p.account);
    const at = held(c.values, (v) => placeOrgPath(v, own, p));
    return at.scope === "inside" && own === undefined ? { ...INSIDE, orgIdUnread: true } : at;
  }
  // Without the names an organization path is placed by the full scan, which has them.
  if (p === undefined && ORG_PATH_KEYS.has(key) && c.values.length > 0 && !c.values.includes("*")) return INSIDE;
  if (openValues(c)) return OPEN;
  if (p === undefined) return INSIDE;
  if (ACCOUNT_KEYS.has(key)) return held(c.values, (v) => placeAccount(v, p));
  if (ORG_ID_KEYS.has(key)) {
    const own = p.org.idOf(p.account);
    return own === undefined
      ? { ...INSIDE, orgIdUnread: true }
      : held(c.values, (v) => (v === own ? "inside" : "outside"));
  }
  return key === "aws:principalarn" ? { ...held(c.values, (v) => placeCaller(v, p)), callers: true } : INSIDE;
}

// A positive operator on a scoping key. The values are placed one by one, so the operator is judged on a fixed one.
const positiveScope = (c: Condition): boolean =>
  c.values.length > 0 && scopesBy({ ...c, values: ["fixed"] }, SCOPE_KEYS);

// Conditions are ANDed: one that holds the grant inside is enough, whatever the others name.
function scopeOf(conditions: readonly Condition[], p: Placer | undefined): Held {
  const all = conditions.filter(positiveScope).map((c) => placeValues(c, p));
  for (const scope of ["inside", "outside", "unresolved"] as const) {
    const hits = all.filter((x) => x.scope === scope);
    if (hits.length > 0) {
      return {
        scope,
        values: hits.flatMap((x) => x.values),
        orgIdUnread: hits.every((x) => x.orgIdUnread === true),
        callers: hits.every((x) => x.callers === true),
      };
    }
  }
  return OPEN;
}

// A negated operator on a scoping key: a Deny under it refuses everyone outside the named set. A caller escapes by
// matching any one value, so a value that is verified outside leaves no perimeter. ForAnyValue is false when the key is
// absent, which spares every caller without an organization.
function perimeter(c: Condition, p: Placer | undefined): boolean {
  if (!SCOPE_KEYS.has(c.key.toLowerCase()) || openValues(c)) return false;
  return /Not/.test(c.op) && !/^For(?:Any|All)Values?:/.test(c.op) && placeValues(c, p).scope !== "outside";
}

// The exemption for AWS's own calls. An unsigned request carries no aws:PrincipalIsAWSService, so only IfExists still
// refuses it; aws:ViaAWSService is in every request.
function sparesAwsCalls(c: Condition): boolean {
  const key = c.key.toLowerCase();
  if (c.op !== "BoolIfExists" && !(c.op === "Bool" && key === "aws:viaawsservice")) return false;
  if (key !== "aws:principalisawsservice" && key !== "aws:viaawsservice") return false;
  return c.values.length > 0 && c.values.every((v) => v === false || v === "false");
}

function principalAny(p: Statement["Principal"]): boolean {
  return p === "*" || (typeof p === "object" && p !== null && p.Any === true);
}
function everyone(s: Statement): boolean {
  return principalAny(s.Principal) || (s.NotPrincipal !== undefined && !principalAny(s.NotPrincipal));
}

const READ_ONLY = /^[a-z0-9-]+:(?:get|list|describe|batchget|batchcheck|receivemessage)/i;

// An action in the Allow beyond reads. A NotAction (everything but a list) and a bare wildcard include writes.
function writes(s: Statement): boolean {
  if (s.NotAction !== undefined) return true;
  return (s.Action ?? []).some((a) => a === "*" || !READ_ONLY.test(a));
}

// Whether the perimeter Denies refuse every action the Allow grants. Both sides are attacker-written: a glob or an
// action past GLOB_MAX is never matched, so an over-long pattern can only leave the Allow open.
interface Denies {
  all: boolean;
  patterns: string[];
}

function covered(allow: Statement, denies: Denies): boolean {
  if (denies.all) return true;
  if (allow.NotAction !== undefined || allow.Action === undefined || allow.Action.length === 0) return false;
  const fits = (x: string) => x.length <= GLOB_MAX;
  return allow.Action.every(
    (a) => fits(a) && denies.patterns.some((d) => fits(d) && globMatch(d.toLowerCase(), a.toLowerCase())),
  );
}

// A Deny that refuses every caller outside the named set on this resource, whatever else the request carries.
function perimeterDeny(s: Statement, self: string, p: Placer | undefined): boolean {
  if (s.Effect !== "Deny" || s.incomplete || !principalAny(s.Principal) || s.NotPrincipal !== undefined) return false;
  if (s.NotAction !== undefined || s.NotResource !== undefined) return false;
  if (s.Resource === undefined || !s.Resource.some((r) => r === "*" || r === self)) return false;
  const conds = s.Condition ?? [];
  return conds.some((c) => perimeter(c, p)) && conds.every((c) => perimeter(c, p) || sparesAwsCalls(c));
}

function functionUrlGrant(s: Statement): boolean {
  const cond = s.Condition?.[0];
  if (
    !principalAny(s.Principal) ||
    s.NotPrincipal !== undefined ||
    s.NotAction !== undefined ||
    s.Action?.length !== 1 ||
    s.Condition?.length !== 1 ||
    cond?.values.length !== 1
  )
    return false;
  switch (s.Action[0]?.toLowerCase()) {
    case "lambda:invokefunctionurl":
      return (
        cond.op === "StringEquals" &&
        cond.key.toLowerCase() === "lambda:functionurlauthtype" &&
        cond.values[0] === "NONE"
      );
    case "lambda:invokefunction":
      return (
        cond.op === "Bool" &&
        cond.key.toLowerCase() === "lambda:invokedviafunctionurl" &&
        [true, "true"].includes(cond.values[0] as boolean | string)
      );
    default:
      return false;
  }
}

interface LogBucket {
  readonly id: string;
  // Where the bucket is, which is not where its record was read. Unknown, no account is its Region's.
  readonly region: string | undefined;
}
const logBucketOf = (record: EvidenceRecord): LogBucket => ({
  id: record.resource.stable_id_h,
  region: typeof record.material.Location === "string" ? record.material.Location : undefined,
});

// The grant a load balancer's access logs need in an older Region: AWS's own account for the bucket's Region may put
// objects in the log folder of an account that is ours, and nothing else. Any wider statement is judged like every other.
function loadBalancerLogs(s: Statement, bucket: LogBucket, ours: (id: string) => boolean): boolean {
  if (s.NotAction !== undefined || s.Action?.length !== 1 || s.Action[0]?.toLowerCase() !== "s3:putobject")
    return false;
  if (s.NotResource !== undefined || s.NotPrincipal !== undefined || typeof s.Principal !== "object") return false;
  const { AWS: named = [], ...others } = s.Principal;
  if (named.length === 0 || Object.values(others).some((v) => v !== undefined)) return false;
  if (!named.every((p) => typeof p.account === "string" && isElbLogAccount(p.account, bucket.region))) return false;
  const shapes = s.ResourceShape ?? [];
  return (
    shapes.length > 0 &&
    shapes.length === s.Resource?.length &&
    shapes.every((r) => r.s3_bucket_h === bucket.id && r.s3_log_account !== undefined && ours(r.s3_log_account))
  );
}

interface View {
  publicStatements: number;
  namedExternal: number;
  serviceStatements: number;
  urlStatements: number;
  urlAllowsAnonymous: boolean;
  external: Set<string>;
  unknown: Set<string>;
  // An account, and not only a caller's ARN, is among the unknown.
  unknownAccount: boolean;
  scoped: number;
  orgIdUnread: number;
  write: boolean;
  invalid: boolean;
}

function inspect(
  statements: readonly unknown[],
  org: OrgSet,
  target: Target,
  self: string,
  account: string,
  placer: Placer | undefined,
  // The bucket, and whether an account's load balancer logs may arrive in it; absent on anything but a bucket no trail
  // delivers to.
  logs: { readonly bucket: LogBucket; readonly ours: (id: string) => boolean } | undefined,
  // Only AWS services and the bucket's own account get past RestrictPublicBuckets.
  restricted: boolean,
): View {
  const view: View = {
    publicStatements: 0,
    namedExternal: 0,
    serviceStatements: 0,
    urlStatements: 0,
    urlAllowsAnonymous: false,
    external: new Set(),
    unknown: new Set(),
    unknownAccount: false,
    scoped: 0,
    orgIdUnread: 0,
    write: false,
    invalid: false,
  };
  const parsed: Statement[] = [];
  for (const raw of statements) {
    const st = Statement.safeParse(raw);
    if (st.success) parsed.push(st.data);
    else view.invalid = true;
  }
  const denies: Denies = { all: false, patterns: [] };
  // The Denies that refuse an AWS service too: only these scope a service grant.
  const serviceDenies: Denies = { all: false, patterns: [] };
  for (const s of parsed) {
    if (!perimeterDeny(s, self, placer)) continue;
    const into = (s.Condition ?? []).some(sparesAwsCalls) ? [denies] : [denies, serviceDenies];
    for (const d of into) {
      for (const a of s.Action ?? []) {
        if (a === "*") d.all = true;
        else d.patterns.push(a);
      }
    }
  }
  for (const s of parsed) {
    if (s.Effect !== "Allow") continue;
    if (logs !== undefined && loadBalancerLogs(s, logs.bucket, logs.ours)) continue;
    const outside = new Set<string>();
    const unresolved = new Set<string>();
    for (const p of !restricted && typeof s.Principal === "object" ? (s.Principal.AWS ?? []) : []) {
      const id = p.account ?? undefined;
      if (id === undefined || !ACCOUNT_RE.test(id)) continue;
      const membership = org.classify(id, account);
      if (membership === "external") outside.add(id);
      else if (membership === "unknown") unresolved.add(id);
    }
    const scope = scopeOf(s.Condition ?? [], placer);
    // Held to an outside caller, a grant to everyone is open to that caller alone: no other rule reads it as public.
    const anyone = !restricted && everyone(s) && (!target.anyElsewhere || scope.scope === "outside");
    // A fixed canonical user (including a CloudFront origin access identity) gives no evidence of
    // outside membership. Service grants have a separate confused-deputy check, even in mixed statements.
    const principal = typeof s.Principal === "object" ? s.Principal : undefined;
    const named = !restricted && (principal?.Federated?.length ?? 0) > 0;
    const service = (principal?.Service?.length ?? 0) > 0;
    if (!anyone && !named && !service && outside.size === 0 && unresolved.size === 0) continue;
    if (scope.scope === "inside" || covered(s, serviceDenies)) {
      view.scoped += 1;
      if (scope.orgIdUnread === true) view.orgIdUnread += 1;
      continue;
    }
    let serviceHeld = !service;
    if (service) {
      const kms = target.kind === "kms.key";
      const services = principal?.Service;
      const cloudTrail = kms && services?.length === 1 && services[0] === "cloudtrail.amazonaws.com";
      const describeOnly =
        cloudTrail &&
        s.NotAction === undefined &&
        s.Action?.length === 1 &&
        s.Action[0]?.toLowerCase() === "kms:describekey";
      serviceHeld = s.Condition?.some((c) => scopesService(c, account, kms, cloudTrail)) === true;
      if (serviceHeld) view.scoped += 1;
      else if (!describeOnly && scope.scope === "open") view.serviceStatements += 1;
    }
    const others = anyone || named || outside.size > 0 || unresolved.size > 0;
    if (others && covered(s, denies)) {
      if (!service) view.scoped += 1;
      continue;
    }
    if (anyone && target.kind === "lambda.function" && functionUrlGrant(s)) {
      view.urlStatements += 1;
      view.urlAllowsAnonymous ||= s.Action?.[0]?.toLowerCase() === "lambda:invokefunctionurl";
      continue;
    }
    if (named) view.namedExternal += 1;
    // An account the principal names and its condition names again is one account.
    for (const id of outside) view.external.add(placer?.posture.keyed(id) ?? id);
    if (scope.scope === "open") {
      if (anyone) view.publicStatements += 1;
      for (const id of unresolved) view.unknown.add(placer?.posture.keyed(id) ?? id);
      if (unresolved.size > 0) view.unknownAccount = true;
    } else if (others || !serviceHeld) {
      const into = scope.scope === "outside" ? view.external : view.unknown;
      if (outside.size === 0) {
        for (const v of scope.values) into.add(v);
        if (scope.scope === "unresolved" && scope.callers !== true) view.unknownAccount = true;
      }
    }
    if ((anyone || named) && writes(s)) view.write = true;
  }
  return view;
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

const partitionFor = (region: string): string =>
  region.startsWith("cn-") ? "aws-cn" : region.startsWith("us-gov-") ? "aws-us-gov" : "aws";

type PlacerFor = (account: string, region: string) => Placer;

// Condition values are hashes: naming whose they are needs the run's keyer and the names it read, which only a full scan
// carries.
function placers(ctx: RuleCtx, org: OrgSet): PlacerFor | undefined {
  const posture = ctx.iamPosture;
  if (posture === undefined) return undefined;
  const identities = new Set<string>();
  for (const kind of ["iam.role", "iam.user"] as const) {
    for (const r of stateSnapshot(ctx).byKind(kind)) {
      if (typeof r.material.Arn_h === "string") identities.add(r.material.Arn_h);
    }
  }
  const roots = new Map<string, (id: string) => KeyedHash>();
  return (account, region) => {
    const partition = partitionFor(region);
    const rootOf = roots.get(partition) ?? ((id: string) => posture.keyed(`arn:${partition}:iam::${id}:root`));
    roots.set(partition, rootOf);
    return { org, account, posture, identities, rootOf };
  };
}

const PolicyStatements = z.looseObject({ Statement: z.array(z.unknown()) });
const BucketRead = z.looseObject({
  Policy: z.unknown().optional(),
  Reads: z.looseObject({ policy: z.boolean().optional() }).optional(),
});

// Whether a standing bucket finding went unjudged: the bucket is listed and its policy was not read (a scan reads so many
// buckets a day, and a bucket may refuse), or its policy holds the load balancer grant and the trails that rule out the
// exemption were not read.
export function bucketUnjudged(ctx: RuleCtx, f: Finding): boolean {
  if (f.rule_id !== RULE_ID) return false;
  const cited = f.evidence[0]?.ref;
  const record = cited === undefined ? undefined : ctx.snapshot.byEid(cited);
  const read = BucketRead.safeParse(record?.material);
  if (record?.kind !== "s3.bucket" || !read.success) return false;
  if (read.data.Policy === undefined) return read.data.Reads !== undefined && read.data.Reads.policy !== true;
  const statements = PolicyStatements.safeParse(read.data.Policy).data?.Statement ?? [];
  const exempt = statements.some((raw) => {
    const s = Statement.safeParse(raw);
    return s.success && s.data.Effect === "Allow" && loadBalancerLogs(s.data, logBucketOf(record), () => true);
  });
  if (!exempt || f.facts.check !== "bucket_policy") return false;
  return trailsUnread(ctx, record.source.account);
}

// Whether the trails of any account that may deliver to the bucket went unread: every account of the run, for a trail
// of one may deliver to a bucket of another, and every Region of each. A PARTIAL receipt has the trails: a list that did
// not answer is a FAILED one. A Region the run was told not to read says nothing; the bucket's own account has to answer.
function trailsUnread(ctx: RuleCtx, own: string): boolean {
  const receipts = ctx.coverage.receiptsFor("cloudtrail-posture");
  const accounts = new Set([own, ...Object.keys(ctx.coverage.regions_by_account), ...receipts.map((r) => r.account)]);
  return [...accounts].some((account) => {
    const all = receipts.filter((r) => r.account === account);
    if (all.length === 0 || (account === own && all.every(expectedSkip))) return true;
    const planned = ctx.coverage.regions_by_account[account as AccountId] ?? [];
    return (
      planned.some((region) => !all.some((r) => r.region === region)) ||
      all.some((r) => !expectedSkip(r) && r.status !== "OK" && r.status !== "PARTIAL")
    );
  });
}

// The buckets a trail of any account read delivers to: nobody outside may write beside the audit log.
function trailBuckets(ctx: RuleCtx): ReadonlySet<string> {
  const trails = stateSnapshot(ctx).byKind("cloudtrail.trail");
  return new Set(
    trails.flatMap((r) => (typeof r.material.S3BucketName_h === "string" ? [r.material.S3BucketName_h] : [])),
  );
}

function evaluateTarget(
  rule: Rule,
  ctx: RuleCtx,
  t: Target,
  org: OrgSet,
  placerFor: PlacerFor | undefined,
  trails: ReadonlySet<string>,
): Finding[] {
  const out: Finding[] = [];
  // The run's own records. The held ones are judged once, in the pass a change check makes over them.
  for (const record of [...ctx.snapshot.byKind(t.kind)].sort(byEid)) {
    if (!isVerifiedTrue(ctx.facts.environment.evidenceUsable(record))) continue;
    const m = Material.safeParse(record.material);
    if (!m.success || m.data.Policy === undefined) continue;
    if (t.kind !== "kms.key" && t.kind !== "s3.bucket" && m.data.PolicyRead !== "present") continue;
    const { account, region } = record.source;
    const placer = placerFor?.(account, region);
    const self = record.resource.stable_id_h;
    const estate = (id: string): boolean => {
      const membership = ctx.facts.ownership.accountMembership(id, account);
      return membership.status === "verified" && membership.value === "org";
    };
    const logs =
      t.kind === "s3.bucket" && !trails.has(self) ? { bucket: logBucketOf(record), ours: estate } : undefined;
    const restricted = t.kind === "s3.bucket" && publicPolicyRestricted(ctx, record);
    const v = inspect(m.data.Policy.Statement, org, t, self, account, placer, logs, restricted);
    if (v.serviceStatements > 0) {
      out.push(
        makeFinding(rule, ctx.clock, {
          conditionKeys: [SERVICE_CHECK, record.eid],
          mode: "state",
          title: SERVICE_TITLE,
          account: record.source.account,
          region: record.source.region,
          resources: [resourceOf(record)],
          evidence: [cite(record, ["material.Policy"])],
          facts: { check: SERVICE_CHECK, kind: t.kind, service: t.service, service_statements: v.serviceStatements },
          floor: "medium",
          ceiling: "medium",
          exposure: { internet: false, external_principal: false },
          attack: { attck: [], sources: [...SOURCES] },
        }),
      );
    }
    if (
      v.urlAllowsAnonymous &&
      v.publicStatements === 0 &&
      v.namedExternal === 0 &&
      v.external.size === 0 &&
      v.unknown.size === 0
    ) {
      const pbdFact = ctx.facts.ownership.publicByDesign(record);
      const internetFact = ctx.facts.reach.internet(true, record.kind, record.observed_at, [record.eid]);
      const graded = ctx.facts.grade({
        ruleId: RULE_ID,
        base: "medium",
        ceiling: "medium",
        band: rule.band,
        internet: internetFact,
        basis: [pbdFact],
      });
      out.push(
        makeFinding(rule, ctx.clock, {
          conditionKeys: [t.check, record.eid],
          mode: "state",
          title: FUNCTION_URL_TITLE,
          account: record.source.account,
          region: record.source.region,
          resources: [resourceOf(record)],
          evidence: [cite(record, ["material.Policy"])],
          facts: {
            check: t.check,
            service: t.service,
            auth_type: "NONE",
            public_statements: v.urlStatements,
            public_by_design: isVerifiedTrue(pbdFact),
          },
          floor: graded.floor,
          ceiling: graded.ceiling,
          attack: { attck: [], sources: [...SOURCES] },
          exposure: graded.exposure,
        }),
      );
      continue;
    }
    if (v.publicStatements === 0 && v.namedExternal === 0 && v.external.size === 0 && v.unknown.size === 0) continue;
    const isPublic = v.publicStatements > 0;
    const unresolvedOnly = !isPublic && v.namedExternal === 0 && v.external.size === 0;
    const listUnread = v.unknownAccount && !org.directoryObserved(account);
    // A public Function URL grant beside another outside grant stays on this one finding as internet exposure.
    const internet = isPublic || v.urlAllowsAnonymous;
    const internetFact = ctx.facts.reach.internet(internet, record.kind, record.observed_at, [record.eid]);
    const writeFact = verified("reach", "resource_policy_write", v.write, {
      source: record.kind,
      kind: "evidence",
      observed_at: record.observed_at,
      refs: [record.eid],
    });
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "high",
      ceiling: rule.band[1],
      band: rule.band,
      internet: internetFact,
      basis: [writeFact],
    });
    const fields: FieldPath[] = ["material.Policy"];
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: [t.check, record.eid],
        mode: "state",
        title: !unresolvedOnly ? t.title : listUnread ? t.unresolved : t.unreadCaller,
        account: record.source.account,
        region: record.source.region,
        resources: [resourceOf(record)],
        evidence: [cite(record, fields)],
        facts: {
          check: t.check,
          service: t.service,
          shape: isPublic ? "public" : unresolvedOnly ? "unresolved" : "external",
          public_statements: v.publicStatements,
          external_accounts: v.external.size,
          ...(v.namedExternal > 0 ? { external_principal_statements: v.namedExternal } : {}),
          ...(v.unknown.size > 0 ? { unknown_accounts: v.unknown.size } : {}),
          ...(v.urlAllowsAnonymous ? { function_url_statements: v.urlStatements } : {}),
          scoped_statements: v.scoped,
          ...(v.orgIdUnread > 0 ? { org_id_unread_statements: v.orgIdUnread } : {}),
          write: v.write,
          org_source: org.source,
        },
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: ["T1537"], sources: [...SOURCES] },
        exposure: graded.exposure,
        ...(v.unknown.size > 0 ? { coverage_note: listUnread ? ORG_NOTE : CALLER_NOTE } : {}),
      }),
    );
  }
  return out;
}

export const V011: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Resource-policy and organization perimeter",
  titles: [...TARGETS.flatMap((t) => [t.title, t.unresolved, t.unreadCaller]), FUNCTION_URL_TITLE, SERVICE_TITLE],
  pack: "core",
  mode: ["state"],
  band: ["medium", "critical"],
  sources: [...SOURCES],
  needs: TARGETS.map((t) => t.kind),
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-12",
  fixtures: {
    positive: [
      "fixtures/rules/V-011/pos/public-queue-and-external-function.json",
      "fixtures/rules/V-011/pos/external-bucket-key-and-secret.json",
      "fixtures/rules/V-011/pos/perimeter-deny-bypasses.json",
    ],
    negative: ["fixtures/rules/V-011/neg/scoped-in-org-and-perimeter.json"],
    empty: ["fixtures/rules/V-011/empty/queue-receipt-failed.json"],
  },
  evaluate(ctx) {
    const org = ctx.facts.ownership.orgSet();
    const placerFor = placers(ctx, org);
    const trails = trailBuckets(ctx);
    return TARGETS.flatMap((t) => evaluateTarget(V011, ctx, t, org, placerFor, trails));
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
