import { z } from "zod";
import type { EvidenceKind, EvidenceRecord, FieldPath, Finding } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { ACCOUNT_RE, isVerifiedTrue, type OrgSet, verified } from "../facts/index.js";
import { GLOB_MAX, globMatch } from "../shared/glob.js";
import { openValues, scopesBy, scopesService } from "../shared/scope.js";
import { type CheckDecl, type Rule, type RuleCtx, stateSnapshot } from "../types.js";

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
  // The kinds whose open-to-anyone grant another rule owns.
  readonly anyElsewhere: boolean;
}

// Not known membership keeps the outside grade under a title that says the organization's account list was not read.
const unresolvedTitle = (noun: string) => `${noun} policy admits accounts whose organization membership was not read`;

const SERVICE_TITLE = "AWS service grant lacks a source restriction";
const SERVICE_CHECK = "service_principal";
const FUNCTION_URL_TITLE = "Function URL policy allows AuthType NONE";
const ORG_NOTE = "The organization account list was not read this run, so membership of the named account is unknown.";

const TARGETS: readonly Target[] = [
  {
    check: "lambda_policy",
    kind: "lambda.function",
    service: "lambda",
    title: "Function policy admits callers outside your organization",
    unresolved: unresolvedTitle("Function"),
    anyElsewhere: false,
  },
  {
    check: "sqs_policy",
    kind: "sqs.queue",
    service: "sqs",
    title: "Queue policy admits callers outside your organization",
    unresolved: unresolvedTitle("Queue"),
    anyElsewhere: false,
  },
  {
    check: "sns_policy",
    kind: "sns.topic",
    service: "sns",
    title: "Topic policy admits callers outside your organization",
    unresolved: unresolvedTitle("Topic"),
    anyElsewhere: false,
  },
  {
    check: "ecr_policy",
    kind: "ecr.repository",
    service: "ecr",
    title: "Repository policy admits callers outside your organization",
    unresolved: unresolvedTitle("Repository"),
    anyElsewhere: false,
  },
  {
    check: "backup_policy",
    kind: "backup.vault",
    service: "backup",
    title: "Backup vault policy admits callers outside your organization",
    unresolved: unresolvedTitle("Backup vault"),
    anyElsewhere: false,
  },
  {
    check: "secret_policy",
    kind: "secretsmanager.secret",
    service: "secretsmanager",
    title: "Secret policy admits callers outside your organization",
    unresolved: unresolvedTitle("Secret"),
    anyElsewhere: false,
  },
  {
    check: "key_policy",
    kind: "kms.key",
    service: "kms",
    title: "Key policy admits accounts outside your organization",
    unresolved: unresolvedTitle("Key"),
    anyElsewhere: true,
  },
  {
    check: "bucket_policy",
    kind: "s3.bucket",
    service: "s3",
    title: "Bucket policy admits accounts outside your organization",
    unresolved: unresolvedTitle("Bucket"),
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
    titles: t.kind === "lambda.function" ? [t.title, t.unresolved, FUNCTION_URL_TITLE] : [t.title, t.unresolved],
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
const Statement = z.looseObject({
  Effect: z.string().optional(),
  incomplete: z.boolean().optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Principal: z.union([z.literal("*"), PrincipalShape]).optional(),
  NotPrincipal: z.union([z.literal("*"), PrincipalShape]).optional(),
  Resource: z.array(z.string()).optional(),
  NotResource: z.unknown().optional(),
  Condition: z.array(Condition).optional(),
});
type Statement = z.infer<typeof Statement>;
const Material = z.looseObject({
  PolicyRead: z.string().optional(),
  Policy: z.looseObject({ Statement: z.array(z.unknown()).default([]) }).optional(),
});

// A positive operator on a scoping key with fixed values.
const scopes = (c: Condition): boolean => scopesBy(c, SCOPE_KEYS);

// A negated operator on a scoping key: a Deny under it refuses everyone outside the named set.
function perimeter(c: Condition): boolean {
  if (!SCOPE_KEYS.has(c.key.toLowerCase())) return false;
  const op = c.op.replace(/^ForAnyValue:/, "");
  return /Not/.test(op) && !/^ForAllValues:/.test(op) && !openValues(c);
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
function perimeterDeny(s: Statement, self: string): boolean {
  if (s.Effect !== "Deny" || s.incomplete || !principalAny(s.Principal) || s.NotPrincipal !== undefined) return false;
  if (s.NotAction !== undefined || s.NotResource !== undefined) return false;
  if (s.Resource === undefined || !s.Resource.some((r) => r === "*" || r === self)) return false;
  const conds = s.Condition ?? [];
  return conds.length > 0 && conds.every(perimeter);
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

interface View {
  publicStatements: number;
  namedExternal: number;
  serviceStatements: number;
  urlStatements: number;
  urlAllowsAnonymous: boolean;
  external: Set<string>;
  unknown: Set<string>;
  scoped: number;
  write: boolean;
  invalid: boolean;
}

function inspect(statements: readonly unknown[], org: OrgSet, target: Target, self: string, account: string): View {
  const view: View = {
    publicStatements: 0,
    namedExternal: 0,
    serviceStatements: 0,
    urlStatements: 0,
    urlAllowsAnonymous: false,
    external: new Set(),
    unknown: new Set(),
    scoped: 0,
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
  for (const s of parsed) {
    if (!perimeterDeny(s, self)) continue;
    for (const a of s.Action ?? []) {
      if (a === "*") denies.all = true;
      else denies.patterns.push(a);
    }
  }
  for (const s of parsed) {
    if (s.Effect !== "Allow") continue;
    const outside = new Set<string>();
    const unresolved = new Set<string>();
    for (const p of typeof s.Principal === "object" ? (s.Principal.AWS ?? []) : []) {
      const id = p.account ?? undefined;
      if (id === undefined || !ACCOUNT_RE.test(id)) continue;
      const membership = org.classify(id, account);
      if (membership === "external") outside.add(id);
      else if (membership === "unknown") unresolved.add(id);
    }
    const anyone = everyone(s) && !target.anyElsewhere;
    // A fixed canonical user (including a CloudFront origin access identity) gives no evidence of
    // outside membership. Service grants have a separate confused-deputy check, even in mixed statements.
    const principal = typeof s.Principal === "object" ? s.Principal : undefined;
    const named = (principal?.Federated?.length ?? 0) > 0;
    const service = (principal?.Service?.length ?? 0) > 0;
    if (!anyone && !named && !service && outside.size === 0 && unresolved.size === 0) continue;
    if ((s.Condition ?? []).some(scopes) || covered(s, denies)) {
      view.scoped += 1;
      continue;
    }
    if (service) {
      const kms = target.kind === "kms.key";
      const services = principal?.Service;
      const cloudTrail = kms && services?.length === 1 && services[0] === "cloudtrail.amazonaws.com";
      const describeOnly =
        cloudTrail &&
        s.NotAction === undefined &&
        s.Action?.length === 1 &&
        s.Action[0]?.toLowerCase() === "kms:describekey";
      if (s.Condition?.some((c) => scopesService(c, account, kms, cloudTrail))) view.scoped += 1;
      else if (!describeOnly) view.serviceStatements += 1;
    }
    if (anyone && target.kind === "lambda.function" && functionUrlGrant(s)) {
      view.urlStatements += 1;
      view.urlAllowsAnonymous ||= s.Action?.[0]?.toLowerCase() === "lambda:invokefunctionurl";
      continue;
    }
    if (anyone) view.publicStatements += 1;
    if (named) view.namedExternal += 1;
    for (const id of outside) view.external.add(id);
    for (const id of unresolved) view.unknown.add(id);
    if ((anyone || named) && writes(s)) view.write = true;
  }
  return view;
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

function evaluateTarget(rule: Rule, ctx: RuleCtx, t: Target, org: OrgSet): Finding[] {
  const out: Finding[] = [];
  for (const record of [...stateSnapshot(ctx).byKind(t.kind)].sort(byEid)) {
    if (!isVerifiedTrue(ctx.facts.environment.evidenceUsable(record))) continue;
    const m = Material.safeParse(record.material);
    if (!m.success || m.data.Policy === undefined) continue;
    if (t.kind !== "kms.key" && t.kind !== "s3.bucket" && m.data.PolicyRead !== "present") continue;
    const v = inspect(m.data.Policy.Statement, org, t, record.resource.stable_id_h, record.source.account);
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
        title: unresolvedOnly ? t.unresolved : t.title,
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
          write: v.write,
          org_source: org.source,
        },
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: ["T1537"], sources: [...SOURCES] },
        exposure: graded.exposure,
        ...(v.unknown.size > 0 ? { coverage_note: ORG_NOTE } : {}),
      }),
    );
  }
  return out;
}

export const V011: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Resource-policy and organization perimeter",
  titles: [...TARGETS.flatMap((t) => [t.title, t.unresolved]), FUNCTION_URL_TITLE, SERVICE_TITLE],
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
    return TARGETS.flatMap((t) => evaluateTarget(V011, ctx, t, org));
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
