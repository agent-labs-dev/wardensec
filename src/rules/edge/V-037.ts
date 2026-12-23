import { z } from "zod";
import { type Tri, triAnd, triNot, triOr } from "../../graph/eval.js";
import type {
  AccountId,
  EventRecord,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingResource,
  KeyedHash,
  Region,
  Sev,
  SourceRef,
} from "../../model/index.js";
import {
  EVENT_FAMILIES,
  fingerprintFor,
  KeyedHash as KeyedHashSchema,
  Region as RegionSchema,
  ruleMajor,
  sha256Hex,
} from "../../model/index.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { gateChecks, liveChecks } from "../checks.js";
import { isVerifiedTrue, type UnknownFact, unknown, type VerifiedFact, verified } from "../facts/index.js";
import { factKey } from "../facts/scope.js";
import { actionCovers } from "../shared/glob.js";
import { scopesBy } from "../shared/scope.js";
import { type CheckDecl, type Rule, type RuleCtx, stateSnapshot } from "../types.js";

// V-037 Frontend asset integrity (row V-037; aws; the edge pack). Bucket names never travel: a bucket is keyed(name)
// and a display handle.
const RULE_ID = "V-037";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws CS-09"];
const MAX_CITATIONS = 25;
const CLOUDFRONT = "cloudfront.amazonaws.com";
const S3_SOURCE = "s3.amazonaws.com";
export const WRITE_ACTIONS = ["s3:PutObject", "s3:DeleteObject", "s3:PutBucketPolicy"];
const OBJECT_WRITES: ReadonlySet<string> = new Set([
  "PutObject",
  "CopyObject",
  "CreateMultipartUpload",
  "DeleteObject",
  "DeleteObjects",
]);
const ACCOUNT_RE = /^[0-9]{12}$/;

const DENY_WRITE_TITLE = "CDN origin bucket policy contains a write Allow and an explicit Deny";
const UNVERIFIED_WRITE_TITLE = "CDN origin bucket could accept writes from outside the environment";

export const TITLES = {
  ORIGIN_WRITE_UNREAD: "S3 object writes to CDN origin buckets not observed",
  ORIGIN_NO_SOURCE_SCOPE: "CDN origin bucket lets any CloudFront distribution read it",
  ORIGIN_PUBLIC: "CDN origin bucket is also public",
  ORIGIN_WRITABLE: "CDN origin bucket accepts writes from outside the environment",
  ORIGIN_WRITE: "CDN origin bucket written to",
  FRONTEND_CHANGE: "CDN distribution or edge function changed",
} as const;
type Code = keyof typeof TITLES;

const CHECK: Readonly<Record<Code, string>> = {
  ORIGIN_WRITE_UNREAD: "origin_write_unread",
  ORIGIN_NO_SOURCE_SCOPE: "origin_no_source_scope",
  ORIGIN_PUBLIC: "origin_public",
  ORIGIN_WRITABLE: "origin_writable",
  ORIGIN_WRITE: "origin_write",
  FRONTEND_CHANGE: "frontend_change",
};

const CHECKS: readonly CheckDecl[] = [
  { id: CHECK.ORIGIN_NO_SOURCE_SCOPE, mode: "state", needs: ["s3.bucket"], titles: [TITLES.ORIGIN_NO_SOURCE_SCOPE] },
  { id: CHECK.ORIGIN_PUBLIC, mode: "state", needs: ["s3.bucket"], titles: [TITLES.ORIGIN_PUBLIC] },
  {
    id: CHECK.ORIGIN_WRITABLE,
    mode: "state",
    needs: ["s3.bucket"],
    titles: [TITLES.ORIGIN_WRITABLE, UNVERIFIED_WRITE_TITLE, DENY_WRITE_TITLE],
  },
  {
    id: CHECK.ORIGIN_WRITE,
    mode: "log",
    needs: ["ev:object_data", "s3.bucket"],
    titles: [TITLES.ORIGIN_WRITE],
  },
  {
    id: CHECK.ORIGIN_WRITE_UNREAD,
    mode: "log",
    needs: ["ev:object_data", "s3.bucket"],
    titles: [TITLES.ORIGIN_WRITE_UNREAD],
  },
  { id: CHECK.FRONTEND_CHANGE, mode: "log", needs: ["ev:frontend"], titles: [TITLES.FRONTEND_CHANGE] },
];

const Shape = z.looseObject({
  s3_entry: z.string(),
  s3_bucket_h: z.string(),
  s3_key: z.enum(["bucket", "all", "exact", "pattern"]),
});
type S3KeyClass = z.infer<typeof Shape>["s3_key"];
const Condition = z.looseObject({ op: z.string(), key: z.string(), values: z.array(z.unknown()).optional() });
const Principal = z.looseObject({
  Any: z.boolean().optional(),
  Service: z.array(z.string()).optional(),
  AWS: z
    .array(
      z.looseObject({
        h: KeyedHashSchema,
        kind: z.string().optional(),
        account: z.string().nullable().optional(),
        role_name_h: z.string().optional(),
      }),
    )
    .optional(),
});
const Statement = z.looseObject({
  Effect: z.enum(["Allow", "Deny"]).optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Resource: z.array(z.string()).optional(),
  NotResource: z.array(z.string()).optional(),
  ResourceShape: z.array(Shape).optional(),
  NotResourceShape: z.array(Shape).optional(),
  Principal: Principal.optional(),
  NotPrincipal: Principal.optional(),
  Condition: z.array(Condition).optional(),
});
type Statement = z.infer<typeof Statement> & { policyIndex: number };
const BucketMaterial = z.looseObject({
  Policy: z.looseObject({ Statement: z.array(z.unknown()).optional() }).optional(),
  PolicyStatus: z.looseObject({ IsPublic: z.boolean().optional() }).optional(),
});

const byEid = (a: EvidenceRecord, b: EvidenceRecord): number => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);

function includesAction(s: Statement, action: string): boolean {
  if (s.NotAction) return !s.NotAction.some((pattern) => actionCovers(pattern, action));
  return s.Action?.some((pattern) => actionCovers(pattern, action)) ?? false;
}

type Grantee = NonNullable<NonNullable<Statement["Principal"]>["AWS"]>[number];

function otherGrantees(value: unknown): Grantee[] {
  return z.array(z.object({ h: KeyedHashSchema })).safeParse(value).data ?? [];
}

function principalOverlap(allow: Statement, deny: Statement, grantee?: Grantee): Tri {
  const matches = (p: Grantee) =>
    grantee !== undefined &&
    (p.h === grantee.h ||
      ((p.kind === "root" || p.kind === "account") && !!p.account && p.account === grantee.account));
  if (deny.Principal?.Any) return "yes";
  if (deny.NotPrincipal) {
    if (deny.NotPrincipal.Any) return "no";
    if (!grantee) return JSON.stringify(deny.NotPrincipal) === JSON.stringify(allow.NotPrincipal) ? "yes" : "maybe";
    // AWS's NotPrincipal reference: a principal is excepted only when the Deny names its own ARN and its account's ARN
    // (a role session: the account, its role and that session). Naming part of it may still deny it.
    const own = ownPrincipals(deny.NotPrincipal, grantee);
    if (accountGrant(grantee)) return own.length === 0 ? "yes" : namesAccount(own) ? "no" : "maybe";
    const exception = exceptionOf(deny.NotPrincipal, grantee);
    return exception.excepted ? "no" : exception.missing.length === exception.needed ? "yes" : "maybe";
  }
  if (deny.Principal?.AWS?.some(matches)) return "yes";
  // A Deny on a role applies to its sessions.
  if (grantee?.kind === "assumed_role" && deny.Principal?.AWS?.some((p) => sameRole(p, grantee))) return "yes";
  if (!grantee?.account || deny.Principal?.CanonicalUser || deny.Principal?.Federated) return "maybe";
  // A Deny naming one principal of the granted account leaves every other principal that account authorises writing.
  return deny.Principal?.AWS?.some((p) => !p.account) ? "maybe" : "no";
}

const accountGrant = (p: Grantee): boolean => p.kind === "root" || p.kind === "account";
// The users and roles of the grantee's account a Deny names. A role session is never needed to except its role, so
// sessions are set aside here.
const ownPrincipals = (s: z.infer<typeof Principal> | undefined, grantee: Grantee): Grantee[] =>
  s?.AWS?.filter((p) => p.account === grantee.account && p.kind !== "assumed_role") ?? [];
const namesAccount = (own: readonly Grantee[]): boolean => own.some(accountGrant);
const sameRole = (p: Grantee, session: Grantee): boolean =>
  p.kind === "role" && p.account === session.account && !!p.role_name_h && p.role_name_h === session.role_name_h;

// What a NotPrincipal Deny must name to except a granted user or role (its own ARN and the account's ARN) or a role
// session (the account's ARN, its role's ARN and that session's ARN), and which of those it leaves out.
function exceptionOf(
  s: z.infer<typeof Principal> | undefined,
  who: Grantee,
): { excepted: boolean; missing: string[]; needed: number } {
  const named = s?.AWS?.filter((p) => p.account === who.account) ?? [];
  const parts: [boolean, string][] =
    who.kind === "assumed_role"
      ? [
          [named.some(accountGrant), "the ARN of the account"],
          [named.some((p) => sameRole(p, who)), "the ARN of its role"],
          [named.some((p) => p.h === who.h), "the ARN of the session"],
        ]
      : [
          [named.some(accountGrant), "the ARN of the account"],
          [named.some((p) => p.h === who.h), `the own ARN of the granted ${KIND_WORDS[who.kind ?? ""] ?? "principal"}`],
        ];
  const missing = parts.filter(([has]) => !has).map(([, what]) => what);
  return { excepted: missing.length === 0, missing, needed: parts.length };
}

const listed = (items: readonly string[]): string =>
  items.length < 2 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;

// Whether a Deny without a condition covers every allowed write of the grant, by resource and by action.
function coversWrites(allow: Statement, deny: Statement, actions: readonly string[], bucket: string): boolean {
  if (!actions.length || deny.Condition?.length) return false;
  return actions.every(
    (action) =>
      includesAction(deny, action) &&
      (allow.Resource ?? ["*"]).every(
        (entry) => resourceDeny(allow, deny, grantRes(allow, entry, action, bucket)).full === "yes",
      ),
  );
}

const KIND_WORDS: Readonly<Record<string, string>> = { role: "role", user: "user", assumed_role: "role session" };
const BOUNDARY = "AWS still denies an excepted principal that has a permissions boundary.";
const plural = (n: number, one: string, many: string): string => (n === 1 ? one : many);

interface Remainder {
  proven?: string;
  possible?: string;
}

// Which principals of a granted account the covering Denies leave writing, combining every Deny: a NotPrincipal Deny
// leaves only the principals it excepts (its account's ARN named), a Principal Deny removes those it names. Counts,
// never hashes.
function remainderOf(
  allow: Statement,
  denies: readonly Statement[],
  grantee: Grantee,
  actions: readonly string[],
  bucket: string,
): Remainder {
  const account = grantee.account;
  const covering = denies.filter((deny) => coversWrites(allow, deny, actions, bucket));
  if (!accountGrant(grantee)) {
    const word = KIND_WORDS[grantee.kind ?? ""] ?? "principal";
    let excepted = false;
    for (const deny of covering) {
      if (!deny.NotPrincipal) continue;
      const exception = exceptionOf(deny.NotPrincipal, grantee);
      if (exception.excepted) excepted = true;
      else if (exception.missing.length < exception.needed)
        return {
          possible: `Write may be possible: a Deny excepting the granted ${word} of account ${account} does not name ${listed(exception.missing)}, so AWS may deny it too.`,
        };
    }
    return excepted ? { proven: `A Deny excepts the granted ${word} of account ${account}. ${BOUNDARY}` } : {};
  }
  const named = new Set<string>();
  let only: Set<string> | undefined;
  let unsure = false;
  for (const deny of covering) {
    for (const p of ownPrincipals(deny.Principal, grantee)) if (!accountGrant(p)) named.add(p.h);
    const own = ownPrincipals(deny.NotPrincipal, grantee);
    if (!own.length) continue;
    if (!namesAccount(own)) unsure = true;
    // The account named as its root ARN or as its bare ID is one principal, its root user.
    const excepted = new Set(own.map((p) => (accountGrant(p) ? `account:${p.account}` : p.h)));
    only = only === undefined ? excepted : new Set([...only].filter((h) => excepted.has(h)));
  }
  if (unsure)
    return {
      possible: `Write may be possible: a Deny excepts principals of account ${account} without naming the ARN of the account, so AWS may deny them too.`,
    };
  if (only !== undefined) {
    // Every NotPrincipal Deny names the account's ARN, so its root user stays among the principals left.
    const left = [...only].filter((h) => !named.has(h)).length;
    return {
      proven: `Only ${plural(left, "the one principal", `these ${left} principals`)} of account ${account} that the Deny excepts can still write; it covers every other principal. ${BOUNDARY}`,
    };
  }
  if (named.size === 0) return {};
  const count = covering.filter((deny) => ownPrincipals(deny.Principal, grantee).some((p) => !accountGrant(p))).length;
  return {
    proven: `Every principal account ${account} authorises can still write, except ${plural(named.size, "one principal", `${named.size} principals`)} the ${plural(count, "Deny names", "Denies name")}.`,
  };
}

// A resource entry as stored (normalise/s3-resource.ts): "*", or an S3 ARN's bucket (keyed as the bucket record's
// stable id) and object-key class beside its keyed entry. An entry without a shape is one the store cannot match.
interface Res {
  entry: string;
  bucket?: string;
  key?: S3KeyClass;
}

function resOf(s: Statement, entry: string): Res {
  const shape = [...(s.ResourceShape ?? []), ...(s.NotResourceShape ?? [])].find((x) => x.s3_entry === entry);
  return shape ? { entry, bucket: shape.s3_bucket_h, key: shape.s3_key } : { entry };
}

// A granted resource for one action: Resource "*" in a bucket's own policy is the bucket for PutBucketPolicy and every
// object in it for an object write.
function grantRes(allow: Statement, entry: string, action: string, bucket: string): Res {
  if (entry !== "*" || allow.NotResource) return resOf(allow, entry);
  return { entry, bucket, key: action === "s3:PutBucketPolicy" ? "bucket" : "all" };
}

// Whether pattern p covers all of resource g, and whether it meets any of it. Two exact resources meet only if equal,
// and one exact object never covers a wildcard grant.
function relation(p: Res, g: Res): { covers: Tri; meets: Tri } {
  if (p.entry === "*" || p.entry === g.entry) return { covers: "yes", meets: "yes" };
  if (p.key === undefined || g.key === undefined) return { covers: "maybe", meets: "maybe" };
  const same = (t: Tri): { covers: Tri; meets: Tri } => ({ covers: t, meets: t });
  if (p.bucket !== g.bucket || p.key === "bucket" || g.key === "bucket") return same("no");
  if (p.key === "all") return same("yes");
  if (g.key === "all") return { covers: p.key === "exact" ? "no" : "maybe", meets: "yes" };
  if (p.key === "exact") return { covers: "no", meets: g.key === "exact" ? "no" : "maybe" };
  return same("maybe");
}

// Whether a Deny covers all of a grant's resource (full) and whether it denies any of it (part).
function resourceDeny(allow: Statement, deny: Statement, grant: Res): { full: Tri; part: Tri } {
  if (allow.NotResource) {
    const full: Tri = deny.Resource?.includes("*")
      ? "yes"
      : deny.NotResource?.every((r) => allow.NotResource?.includes(r))
        ? "yes"
        : "maybe";
    return { full, part: full === "yes" ? "yes" : "maybe" };
  }
  const relations = (deny.NotResource ?? deny.Resource ?? ["*"]).map((e) => relation(resOf(deny, e), grant));
  const any = (k: "covers" | "meets"): Tri => relations.reduce<Tri>((r, x) => triOr(r, x[k]), "no");
  // A NotResource Deny applies outside the resources it names.
  return deny.NotResource
    ? { full: triNot(any("meets")), part: triNot(any("covers")) }
    : { full: any("covers"), part: any("meets") };
}

function addressesWrite(allow: Statement, res: Res, action: string, bucket: string): Tri {
  if (allow.NotResource) return allow.NotResource.includes("*") ? "no" : "maybe";
  if (res.entry === "*") return "yes";
  if (res.key === undefined) return "maybe";
  if (res.bucket !== bucket) return "no";
  return (res.key === "bucket") === (action === "s3:PutBucketPolicy") ? "yes" : "no";
}

function effectiveWrites(allow: Statement, actions: string[], denies: Statement[], bucket: string, grantee?: Grantee) {
  const conditions = new Set((allow.Condition ?? []).map((condition) => JSON.stringify(condition)));
  const matching = denies.map((deny) => ({
    deny,
    applies: triAnd(
      principalOverlap(allow, deny, grantee),
      deny.Condition?.some((condition) => !conditions.has(JSON.stringify(condition))) ? "maybe" : "yes",
    ),
  }));
  const allowed: string[] = [];
  const unresolved: string[] = [];
  for (const action of actions) {
    let reachable: Tri = "no";
    for (const entry of allow.Resource ?? (allow.NotResource ? ["*"] : [])) {
      const res = grantRes(allow, entry, action, bucket);
      const addresses = addressesWrite(allow, res, action, bucket);
      if (addresses === "no") continue;
      let blocked: Tri = "no";
      let partial = 0;
      let open = 0;
      for (const { deny, applies } of matching) {
        if (!includesAction(deny, action)) continue;
        const cover = resourceDeny(allow, deny, res);
        blocked = triOr(blocked, triAnd(applies, cover.full));
        if (triAnd(applies, cover.part) === "no") continue;
        partial++;
        if (!deny.Resource?.every((e) => resOf(deny, e).key === "exact")) open++;
      }
      // Denies that each cover part of the grant may together cover all of it, unless all of them name exact objects:
      // finitely many objects never cover a grant that is not itself one exact object.
      if (blocked === "no" && partial > 1 && open > 0) blocked = "maybe";
      reachable = triOr(reachable, triAnd(addresses, triNot(blocked)));
    }
    if (reachable === "yes" && !allow.Condition?.length) allowed.push(action);
    else if (reachable !== "no") unresolved.push(action);
  }
  return { allowed, unresolved };
}

// A condition that narrows a CloudFront grant to named distributions: a positive aws:SourceArn with fixed values (a
// pattern such as `arn:aws:cloudfront::*:distribution/*` admits every distribution in every account).
const SOURCE_ARN: ReadonlySet<string> = new Set(["aws:sourcearn"]);
const sourceScoped = (s: Statement): boolean => (s.Condition ?? []).some((c) => scopesBy(c, SOURCE_ARN));

function localOrgOnly(ctx: RuleCtx, account: string, s: Statement): boolean {
  return (
    s.Condition?.some((c) => {
      if (c.key.toLowerCase() !== "aws:principalorgid" || c.op !== "StringEquals" || !c.values?.length) return false;
      const org = ctx.facts.ownership.orgId(account);
      return org.status === "verified" && c.values.every((v) => v === org.value);
    }) ?? false
  );
}

interface Origin {
  record: EvidenceRecord;
  statements: Statement[];
  isPublic: boolean;
  cloudfront: Statement[];
}

function originsOf(ctx: RuleCtx): Origin[] {
  const out: Origin[] = [];
  for (const record of [...stateSnapshot(ctx).byKind("s3.bucket")].sort(byEid)) {
    const m = BucketMaterial.safeParse(record.material);
    if (!m.success) continue;
    const statements = (m.data.Policy?.Statement ?? []).flatMap((s, policyIndex) => {
      const p = Statement.safeParse(s);
      return p.success ? [{ ...p.data, policyIndex }] : [];
    });
    const cloudfront = statements.filter(
      (s) => s.Effect === "Allow" && (s.Principal?.Service ?? []).includes(CLOUDFRONT),
    );
    if (cloudfront.length === 0) continue;
    out.push({ record, statements, isPublic: m.data.PolicyStatus?.IsPublic === true, cloudfront });
  }
  return out;
}

function stateFinding(
  rule: Rule,
  ctx: RuleCtx,
  code: Code,
  origin: Origin,
  fields: FieldPath[],
  facts: Facts,
  floor: Sev,
  opts?: {
    externalPrincipal?: VerifiedFact<boolean>;
    coverage_note?: string;
    hasDeny?: boolean;
    grantee?: string;
  },
): Finding {
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: floor,
    ceiling: "critical",
    band: rule.band,
    // Only a write grant to everyone is an internet exposure of the origin's integrity: that a public origin can be
    // read around the CDN changes where visitors can get the files, not who can change them.
    internet: ctx.facts.reach.internet(facts.everyone === true, origin.record.kind, origin.record.observed_at, [
      origin.record.eid,
    ]),
    externalPrincipal:
      opts?.externalPrincipal ??
      ctx.facts.reach.externalPrincipal(
        facts.everyone === true || facts.outside_account === true,
        origin.record.kind,
        origin.record.observed_at,
        [origin.record.eid],
      ),
    basis: [
      verified("reach", `origin:${CHECK[code]}`, true, {
        source: origin.record.kind,
        kind: "evidence",
        observed_at: origin.record.observed_at,
        refs: [origin.record.eid],
      }),
    ],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [CHECK[code], origin.record.eid, ...(opts?.grantee ? [opts.grantee] : [])],
    mode: "state",
    title: opts?.hasDeny
      ? DENY_WRITE_TITLE
      : opts?.externalPrincipal?.status === "unknown"
        ? UNVERIFIED_WRITE_TITLE
        : TITLES[code],
    account: origin.record.source.account,
    region: origin.record.source.region,
    resources: [resourceOf(origin.record)],
    evidence: [cite(origin.record, fields.slice(0, MAX_CITATIONS))],
    facts: { check: CHECK[code], ...facts, ...(opts?.grantee ? { unresolved_grantee_h: opts.grantee } : {}) },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1189", "T1554"], sources: [...SOURCES] },
    exposure: graded.exposure,
    ...(opts?.coverage_note === undefined ? {} : { coverage_note: opts.coverage_note }),
  });
}

function stateFindings(rule: Rule, ctx: RuleCtx, live: ReadonlySet<string>, origins: readonly Origin[]): Finding[] {
  const out: Finding[] = [];
  for (const origin of origins) {
    if (live.has(CHECK.ORIGIN_NO_SOURCE_SCOPE)) {
      const open = origin.cloudfront.filter((s) => !sourceScoped(s));
      if (open.length > 0) {
        out.push(
          stateFinding(
            rule,
            ctx,
            "ORIGIN_NO_SOURCE_SCOPE",
            origin,
            ["material.Policy"],
            { statements: open.length },
            "high",
          ),
        );
      }
    }
    if (live.has(CHECK.ORIGIN_PUBLIC) && origin.isPublic) {
      out.push(stateFinding(rule, ctx, "ORIGIN_PUBLIC", origin, ["material.PolicyStatus.IsPublic"], {}, "high"));
    }
    if (live.has(CHECK.ORIGIN_WRITABLE)) {
      const denies = origin.statements.filter((s) => s.Effect === "Deny");
      let blockedEveryone = false;
      let blockedOutside = false;
      let blockedIdentity = false;
      let verifiedEveryone = false;
      let verifiedOutside = false;
      const unresolved = new Map<string, { note: string; fields: FieldPath[] }>();
      const recordCondition = (
        s: Statement,
        grantee: string,
        actions: string[],
        unknownMembership = false,
        explained?: string,
      ) => {
        if (!actions.length) return;
        const statement = `material.Policy.Statement[${s.policyIndex}]`;
        const detail = [
          `${statement}.${s.NotPrincipal ? "NotPrincipal" : "Principal"}`,
          `${statement}.${s.NotAction ? "NotAction" : "Action"}`,
          `${statement}.${s.NotResource ? "NotResource" : "Resource"}`,
          ...(s.Condition?.length ? [`${statement}.Condition`] : []),
        ];
        const keys = [...new Set((s.Condition ?? []).map((c) => c.key.replace(/[^A-Za-z0-9:/.-]/g, " ")))].join(", ");
        const reason = s.Condition?.length
          ? "unresolved condition"
          : unknownMembership
            ? "unread account membership"
            : "unresolved policy scope or condition";
        const prefix = `Write may be possible: ${reason} for grantee ${grantee}, ${actions.join(", ")}.`;
        const suffix = keys ? ` Keys: ${keys}` : "";
        const note =
          explained ?? (prefix.length + suffix.length < 200 ? `${prefix}${suffix}${suffix ? "." : ""}` : prefix);
        const previous = unresolved.get(grantee);
        unresolved.set(grantee, {
          note: previous?.note ?? note,
          fields: [...new Set([...(previous?.fields ?? []), ...detail])],
        });
      };
      let everyone = false;
      let outside = false;
      let unknownMember: { fact: UnknownFact; account?: string } | undefined;
      let remaining: string | undefined;
      for (const s of origin.statements) {
        if (s.Effect !== "Allow") continue;
        const actions = WRITE_ACTIONS.filter((a) => includesAction(s, a));
        if (!actions.length) continue;
        if (localOrgOnly(ctx, origin.record.source.account, s) || s.NotPrincipal?.Any) continue;
        // A NotPrincipal Allow is everyone but the principals it names.
        if (s.Principal?.Any === true || s.NotPrincipal !== undefined) {
          const writes = effectiveWrites(s, actions, denies, origin.record.resource.stable_id_h);
          if (writes.allowed.length || writes.unresolved.length) {
            everyone = true;
            recordCondition(s, s.Principal?.Any ? "everyone" : "NotPrincipal", writes.unresolved);
            verifiedEveryone ||= writes.allowed.length > 0;
          } else blockedEveryone = true;
        } else {
          const unlocated = [
            ...(s.Principal?.AWS ?? []).filter((p) => !p.account || !ACCOUNT_RE.test(p.account)),
            ...otherGrantees(s.Principal?.CanonicalUser),
            ...otherGrantees(s.Principal?.Federated),
          ];
          for (const p of unlocated) {
            const writes = effectiveWrites(s, actions, denies, origin.record.resource.stable_id_h, p);
            const possible = [...writes.allowed, ...writes.unresolved];
            if (!possible.length) continue;
            recordCondition(s, p.h, possible, true);
            unknownMember ??= {
              fact: unknown("reach", "external_principal", "grantee_account_unobserved", {
                source: origin.record.kind,
                kind: "evidence",
                observed_at: origin.record.observed_at,
                refs: [origin.record.eid],
              }),
            };
          }
          for (const p of s.Principal?.AWS ?? []) {
            if (typeof p.account === "string" && ACCOUNT_RE.test(p.account)) {
              const member = ctx.facts.ownership.accountMembership(p.account, origin.record.source.account);
              if (member.status === "verified" && member.value === "external") {
                const writes = effectiveWrites(s, actions, denies, origin.record.resource.stable_id_h, p);
                if (writes.allowed.length || writes.unresolved.length) {
                  outside = true;
                  const bucket = origin.record.resource.stable_id_h;
                  const unsure = remainderOf(s, denies, p, writes.unresolved, bucket).possible;
                  recordCondition(s, `${p.account} (${p.h})`, writes.unresolved, false, unsure);
                  verifiedOutside ||= writes.allowed.length > 0;
                  remaining ??= remainderOf(s, denies, p, writes.allowed, bucket).proven;
                } else {
                  blockedOutside = true;
                  blockedIdentity ||= p.kind !== "root" && p.kind !== "account";
                }
              } else if (member.status === "unknown") {
                const writes = effectiveWrites(s, actions, denies, origin.record.resource.stable_id_h, p);
                const possible = [...writes.allowed, ...writes.unresolved];
                if (possible.length) {
                  recordCondition(s, `${p.account} (${p.h})`, possible, true);
                  unknownMember ??= { fact: member, account: p.account };
                }
              }
            }
          }
        }
      }
      const [[, first] = [], ...additional] = [...unresolved].sort(([a], [b]) => a.localeCompare(b));
      const fields: FieldPath[] = ["material.Policy", ...(first?.fields ?? [])];
      const unresolvedFact = unknown("reach", "external_principal", "unresolved_origin_write", {
        source: origin.record.kind,
        kind: "evidence",
        observed_at: origin.record.observed_at,
        refs: [origin.record.eid],
      });
      if (everyone || outside || blockedEveryone || blockedOutside || unknownMember !== undefined) {
        const unreadMember = !everyone && !outside ? unknownMember : undefined;
        const hasDeny = !everyone && !outside && !unreadMember && (blockedEveryone || blockedOutside);
        out.push(
          stateFinding(
            rule,
            ctx,
            "ORIGIN_WRITABLE",
            origin,
            fields,
            {
              everyone: verifiedEveryone,
              ...(unreadMember === undefined ? { outside_account: verifiedOutside } : {}),
              ...(unreadMember !== undefined ? { org_membership_observed: false } : {}),
            },
            everyone || blockedEveryone || blockedIdentity ? "critical" : "high",
            hasDeny
              ? {
                  hasDeny,
                  coverage_note: "Every granted outside write is denied by the bucket policy.",
                  externalPrincipal: unknown("reach", "external_principal", "policy_has_deny", {
                    source: origin.record.kind,
                    kind: "evidence",
                    observed_at: origin.record.observed_at,
                    refs: [origin.record.eid],
                  }),
                }
              : unreadMember !== undefined
                ? {
                    externalPrincipal: unknown(
                      "reach",
                      "external_principal",
                      unreadMember.fact.reason,
                      unreadMember.fact.provenance,
                    ),
                    coverage_note:
                      first?.note ??
                      (unreadMember.account
                        ? `Organization membership was not read for grantee account ${unreadMember.account}.`
                        : "The grantee could not be matched to an account."),
                  }
                : first !== undefined
                  ? {
                      ...(verifiedEveryone || verifiedOutside
                        ? {}
                        : {
                            externalPrincipal: unresolvedFact,
                          }),
                      coverage_note: first.note,
                    }
                  : remaining !== undefined
                    ? { coverage_note: remaining }
                    : undefined,
          ),
        );
      }
      for (const [grantee, { note, fields }] of additional) {
        out.push(
          stateFinding(rule, ctx, "ORIGIN_WRITABLE", origin, ["material.Policy", ...fields], {}, "high", {
            grantee: sha256Hex(grantee).slice(0, 32),
            coverage_note: note,
            externalPrincipal: unresolvedFact,
          }),
        );
      }
    }
  }
  return out;
}

// ---- event checks ----

const EVENT_FIELDS: FieldPath[] = [
  "event_name",
  "principal.arn_h",
  "principal.is_deployer",
  "principal.in_org",
  "request",
];

function judged(e: EventRecord): boolean {
  if (e.error_code !== undefined) return false;
  const p = e.principal;
  return !p.is_deployer && p.type !== "AWSService" && p.slr !== true;
}

function bucketOf(e: EventRecord): KeyedHash | undefined {
  const h = KeyedHashSchema.safeParse(e.request.bucketName_h);
  return h.success ? h.data : undefined;
}

interface Group {
  code: Code;
  account: AccountId;
  region: Region;
  bucket_h: KeyedHash | undefined;
  events: EventRecord[];
}

function eventFindings(rule: Rule, ctx: RuleCtx, live: ReadonlySet<string>, origins: readonly Origin[]): Finding[] {
  const originBuckets = new Map<string, EvidenceRecord>();
  // Bucket names are account-scoped here. The inventory region may be global or the collector's home.
  const originKey = (account: string, hash: string) => factKey("s3.bucket", account, undefined, hash);
  for (const { record } of origins) {
    originBuckets.set(originKey(record.source.account, record.resource.stable_id_h), record);
  }
  const groups = new Map<string, Group>();
  const events = [...ctx.events].sort((a, b) =>
    a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0,
  );
  for (const e of events) {
    if (!judged(e)) continue;
    let code: Code | null = null;
    let bucket_h: KeyedHash | undefined;
    if (
      e.event_source === S3_SOURCE &&
      OBJECT_WRITES.has(e.event_name) &&
      live.has(CHECK.ORIGIN_WRITE) &&
      isVerifiedTrue(ctx.facts.environment.s3DataEventsRead(e.account, e.region))
    ) {
      bucket_h = bucketOf(e);
      if (bucket_h === undefined) continue;
      const origin = originBuckets.get(originKey(e.account, bucket_h));
      if (origin === undefined) continue;
      const location = RegionSchema.safeParse(origin.material.Location).data;
      if (location === undefined || location === e.region) code = "ORIGIN_WRITE";
    } else if (
      e.event_source === CLOUDFRONT &&
      EVENT_FAMILIES.frontend.includes(e.event_name) &&
      live.has(CHECK.FRONTEND_CHANGE)
    ) {
      code = "FRONTEND_CHANGE";
    }
    if (code === null) continue;
    const key = [CHECK[code], e.principal.arn_h, e.account, e.region, bucket_h ?? "?"].join("|");
    const g = groups.get(key);
    if (g === undefined) groups.set(key, { code, account: e.account, region: e.region, bucket_h, events: [e] });
    else g.events.push(e);
  }
  const out: Finding[] = [];
  for (const g of groups.values()) {
    const head = g.events[0] as EventRecord;
    const names = new Set(g.events.map((e) => e.event_name));
    const outsideFact = ctx.facts.reach.callerOutsideOrgAny(g.events);
    const rootFact = ctx.facts.reach.callerRootAny(g.events);
    const escalatesFact = ctx.facts.reach.callerEscalates(g.events);
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "high",
      ceiling: "critical",
      band: rule.band,
      escalate: [{ when: escalatesFact, to: "critical" }],
      externalPrincipal: outsideFact,
      basis: [rootFact],
    });
    const facts: Facts = {
      check: CHECK[g.code],
      principal_h: head.principal.arn_h,
      principal_type: head.principal.type,
      calls: g.events.length,
      ...lastCallOf(g.events),
      outside_org: isVerifiedTrue(outsideFact),
      by_root: isVerifiedTrue(rootFact),
    };
    if (g.code === "ORIGIN_WRITE") {
      facts.deletes = g.events.some((e) => e.event_name.startsWith("Delete"));
      if (g.bucket_h !== undefined) facts.bucket_h = g.bucket_h;
    } else {
      facts.distribution_changed = [...names].some((n) => n.includes("Distribution"));
      facts.function_changed = [...names].some((n) => n.includes("Function"));
      facts.access_control_changed = [...names].some((n) => n.includes("OriginAccessControl"));
    }
    const record = g.bucket_h === undefined ? undefined : originBuckets.get(originKey(g.account, g.bucket_h));
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: [CHECK[g.code], head.principal.arn_h, g.account, g.region, g.bucket_h ?? "?"],
        mode: "log",
        title: TITLES[g.code],
        account: g.account,
        region: g.region,
        resources: [
          ...(record === undefined ? [] : originNamed(head, record)),
          { handle: head.principal.handle, type: "AWS::IAM::Principal", asset_class: "identity" },
        ],
        evidence: g.events.slice(0, MAX_CITATIONS).map((e) => citeEvent(e, EVENT_FIELDS)),
        facts,
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: ["T1189", "T1565"], sources: [...SOURCES] },
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

function unreadRegionNote(regions: readonly string[]): string {
  if (!regions.length) return "S3 data events were not fully read. Writes to these origin buckets cannot be ruled out.";
  const prefix = `Unread Regions (${regions.length}): `;
  for (let shown = regions.length; shown >= 0; shown--) {
    const rest = regions.length - shown;
    const note = prefix + [...regions.slice(0, shown), ...(rest ? [`and ${rest} more`] : [])].join(", ");
    if (note.length <= 200) return note;
  }
  return prefix;
}

// One UNOBSERVED row per account that holds an origin bucket whose object writes could not be read: an unmade read is
// declared, not graded (I9), and silence from the writes check there is not a clean result.
function unreadFindings(rule: Rule, ctx: RuleCtx, live: ReadonlySet<string>, origins: readonly Origin[]): Finding[] {
  if (!live.has(CHECK.ORIGIN_WRITE_UNREAD)) return [];
  const byAccount = new Map<AccountId, Origin[]>();
  for (const o of origins) {
    const list = byAccount.get(o.record.source.account) ?? [];
    list.push(o);
    byAccount.set(o.record.source.account, list);
  }
  const out: Finding[] = [];
  for (const [account, list] of [...byAccount.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    const dataFact = ctx.facts.environment.s3DataEventsRead(account);
    const planned = new Set(ctx.coverage.regions_by_account[account]);
    const bucketRegions = new Set<Region>();
    for (const { record } of list) {
      const location = RegionSchema.safeParse(record.material.Location);
      if (location.success && !planned.has(location.data)) bucketRegions.add(location.data);
    }
    const reads = [
      dataFact,
      ...[...bucketRegions].map((region) => ctx.facts.environment.s3DataEventsRead(account, region)),
    ];
    if (reads.every(isVerifiedTrue)) continue;
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "high",
      ceiling: "critical",
      band: rule.band,
      basis: reads,
    });
    const regions = [...new Set(reads.flatMap((read) => read.unreadRegions))].sort();
    const f = makeFinding(rule, ctx.clock, {
      conditionKeys: [CHECK.ORIGIN_WRITE_UNREAD, account],
      mode: "log",
      title: TITLES.ORIGIN_WRITE_UNREAD,
      account,
      resources: [],
      evidence: list.slice(0, MAX_CITATIONS).map((o) => cite(o.record, ["material.Policy"])),
      facts: {
        check: CHECK.ORIGIN_WRITE_UNREAD,
        origins: list.length,
        ...Object.fromEntries(regions.map((region, i) => [`unread_region_${i + 1}`, region])),
      },
      floor: graded.floor,
      ceiling: graded.ceiling,
      attack: { attck: ["T1565"], sources: [...SOURCES] },
      exposure: graded.exposure,
      coverage_note: unreadRegionNote(regions),
    });
    out.push({ ...f, state: "UNOBSERVED" });
  }
  return out;
}

export const V037: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Frontend asset integrity",
  titles: [...Object.values(TITLES), UNVERIFIED_WRITE_TITLE, DENY_WRITE_TITLE],
  pack: "edge",
  mode: ["log", "state"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: ["s3.bucket", "ev:object_data", "ev:frontend"],
  checkFact: "check",
  checks: CHECKS,
  eventWatch: [...EVENT_FAMILIES.frontend, ...EVENT_FAMILIES.object_data],
  remediation: "R-14",
  fixtures: {
    positive: [
      "fixtures/rules/V-037/pos/origin-policy-gaps.json",
      "fixtures/rules/V-037/pos/origin-written-and-distribution-changed.json",
      "fixtures/rules/V-037/pos/origin-conditions-that-narrow-nothing.json",
    ],
    negative: ["fixtures/rules/V-037/neg/scoped-origin-deployer-and-other-buckets.json"],
    empty: ["fixtures/rules/V-037/empty/bucket-and-events-receipts-failed.json"],
  },
  evaluate(ctx) {
    const live = liveChecks(V037, ctx);
    const origins = originsOf(ctx);
    return gateChecks(V037, ctx, [
      ...stateFindings(V037, ctx, live, origins),
      ...eventFindings(V037, ctx, live, origins),
      ...unreadFindings(V037, ctx, live, origins),
    ]);
  },
  fingerprint(f): ReturnType<Rule["fingerprint"]> {
    const check = String(f.facts.check);
    if (check === CHECK.ORIGIN_WRITE_UNREAD) return fingerprintFor(RULE_ID, ruleMajor(VERSION), [check, f.account]);
    if (f.mode === "log") {
      return fingerprintFor(RULE_ID, ruleMajor(VERSION), [
        check,
        String(f.facts.principal_h),
        f.account,
        String(f.region ?? "global"),
        String(f.facts.bucket_h ?? "?"),
      ]);
    }
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [
      check,
      f.evidence[0]?.ref ?? "",
      ...(typeof f.facts.unresolved_grantee_h === "string" ? [f.facts.unresolved_grantee_h] : []),
    ]);
  },
};

// The origin bucket by the write's own handle for it: a change check's origin record carries another run's handle.
function originNamed(e: EventRecord, record: EvidenceRecord): FindingResource[] {
  const handle = e.request.bucketName;
  return typeof handle === "string" ? [{ ...resourceOf(record), handle: handle as FindingResource["handle"] }] : [];
}
