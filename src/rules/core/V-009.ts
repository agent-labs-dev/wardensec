import { z } from "zod";
import type {
  EventRecord,
  EvidenceCitation,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  FindingMode,
  FindingResource,
  KeyedHash,
  Sev,
  SourceRef,
} from "../../model/index.js";
import {
  AccountId as AccountIdSchema,
  EVENT_FAMILIES,
  fingerprintFor,
  KeyedHash as KeyedHashSchema,
  ruleMajor,
  sevRank,
} from "../../model/index.js";
import { cite, citeEvent, lastCallOf, makeFinding, resourceOf } from "../build.js";
import { gateChecks } from "../checks.js";
import { positiveOperator, restrictingCondition, wildcardValue } from "../conditions.js";
import {
  type AnyVerifiedFact,
  citationProvenance,
  clampSev,
  isVerifiedTrue,
  type OrgSet,
  unknown,
  type VerifiedFact,
  verified,
  verifiedValue,
} from "../facts/index.js";
import type { CheckDecl, Rule, RuleCtx, RuleNeed } from "../types.js";
import { trustChange } from "./V-009.trust-diff.js";

// V-009 Trust surface.
const RULE_ID = "V-009";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws ID-10", "aws ID-11", "aws ID-17", "aws K8-06", "aws K8-07", "aws DR-01"];
const ATTCK = ["T1098.003"] as const;
const POD_IDENTITY_SERVICE = "pods.eks.amazonaws.com";
const COGNITO_HOST = "cognito-identity.amazonaws.com";
const EXTERNAL_ID_KEY = "sts:externalid";
// The audience keys per federation: OIDC and Cognito `:aud`, Login with Amazon `:app_id`.
const AUDIENCE_SUFFIXES = [":aud", ":app_id"] as const;
const SOURCE_KEYS: ReadonlySet<string> = new Set(["aws:sourceaccount", "aws:sourcearn"]);
const TAG_KEY_RE = /^aws:(requesttag|principaltag)\//;
const TRUST_EVENTS: ReadonlySet<string> = new Set(EVENT_FAMILIES.trust);
const TRUST_DOCUMENT: FieldPath = "material.AssumeRolePolicyDocument";
// Request keys a trust event may carry (normalise/events.ts REQUEST_FIELDS) that the citation names.
const ANY_PRINCIPAL_KEYS: readonly string[] = [
  "policyDocument.principal_any",
  "assumeRolePolicyDocument.principal_any",
];
const CITED_REQUEST_KEYS: readonly string[] = [
  "roleName.form",
  "policyDocument.sha256",
  "policyDocument.principal_any",
  "assumeRolePolicyDocument.sha256",
  "assumeRolePolicyDocument.principal_any",
  "url",
  "clientIDList.count",
  "clientID",
];
const ASSOCIATION_FIELDS: readonly string[] = [
  "roleArn_h",
  "namespace",
  "namespace_h",
  "serviceAccount",
  "serviceAccount_h",
];

interface CheckSpec {
  // Findings of one family share a fingerprint: a fix that only moves the check code is CHANGED, not NEW.
  family: string;
  floor: Sev;
  sources: readonly SourceRef[];
}

// Each clause of the row as a named check with its source id.
export const CHECKS = {
  // A trust to an outside account that carries sts:ExternalId is the shape every SaaS integration takes; it is the
  // finding a reader decides on (allowlist it, or not), not the one they contain.
  external_account_trust: { family: "external_account", floor: "high", sources: ["aws ID-10"] },
  third_party_no_external_id: { family: "external_account", floor: "critical", sources: ["aws ID-17"] },
  principal_any: { family: "principal_any", floor: "critical", sources: ["aws ID-10"] },
  // IAM rewrites a deleted principal's ARN in a trust document to that principal's unique id, and a unique id is never
  // issued twice: a user recreated under the old name gets a new one.
  bare_principal_id: { family: "bare_principal_id", floor: "low", sources: ["aws ID-10"] },
  web_identity_unbound: { family: "web_identity", floor: "critical", sources: ["aws ID-11", "aws K8-06"] },
  web_identity_unbound_unobserved: { family: "web_identity", floor: "high", sources: ["aws ID-11"] },
  web_identity_wildcard_sub: { family: "web_identity", floor: "critical", sources: ["aws ID-11", "aws K8-06"] },
  oidc_provider_dangling: { family: "oidc_provider", floor: "high", sources: ["aws ID-11"] },
  pod_identity_default_sa: { family: "pod_identity_default_sa", floor: "high", sources: ["aws K8-07"] },
  pod_identity_assoc_diff: { family: "pod_identity_assoc_diff", floor: "high", sources: ["aws K8-07", "aws DR-01"] },
  // The install's own binding — its own role, in its own namespace (ctx.run.self_*) — in the same family, so a binding
  // that stops being the install's reads CHANGED rather than NEW.
  pod_identity_assoc_self: { family: "pod_identity_assoc_diff", floor: "info", sources: ["aws K8-07", "aws DR-01"] },
  pod_identity_trust_unconditioned: { family: "pod_identity_trust", floor: "high", sources: ["aws K8-07"] },
  trust_document_unreadable: { family: "trust_document", floor: "high", sources: ["aws DR-01"] },
  trust_event: { family: "trust_event", floor: "high", sources: ["aws DR-01"] },
} as const satisfies Record<string, CheckSpec>;
export type CheckCode = keyof typeof CHECKS;

const MEMBERSHIP_UNREAD = "Role trust to an account with unread membership";
const CROSS_ACCOUNT_TRUST = "Cross-account role trust without sts:ExternalId";

export const TITLES = {
  external_account_trust: "Role trust to an account outside the organization",
  third_party_no_external_id: "Third-party role trust without sts:ExternalId",
  principal_any: "Role trust to any principal",
  bare_principal_id: "Role trust to a bare principal id (deleted principal residue)",
  web_identity_unbound: "Web-identity trust without a subject or audience condition",
  web_identity_unbound_unobserved: "Web-identity trust provider host unobserved",
  web_identity_wildcard_sub: "Web-identity trust with a wildcard subject",
  oidc_provider_dangling: "OIDC provider with no matching EKS cluster issuer",
  pod_identity_default_sa: "Pod Identity association on the default service account",
  pod_identity_assoc_added: "Pod Identity association added",
  pod_identity_assoc_changed: "Pod Identity association changed",
  pod_identity_assoc_self_added: "Pod Identity association of the Warden install added",
  pod_identity_assoc_self_changed: "Pod Identity association of the Warden install changed",
  pod_identity_trust_unconditioned: "Pod Identity trust without tag or source conditions",
  trust_document_unreadable: "Role trust document unreadable",
  UpdateAssumeRolePolicy: "Role trust policy updated",
  CreateOpenIDConnectProvider: "OIDC provider created",
  AddClientIDToOpenIDConnectProvider: "OIDC provider client id added",
  CreateSAMLProvider: "SAML provider created",
  CreatePodIdentityAssociation: "Pod Identity association created",
} as const;

// The trust family (EVENT_FAMILIES.trust): the static title and the check each event realises.
const EVENTS: Readonly<Record<string, { title: string; source: SourceRef }>> = {
  UpdateAssumeRolePolicy: { title: TITLES.UpdateAssumeRolePolicy, source: "aws ID-10" },
  CreateOpenIDConnectProvider: { title: TITLES.CreateOpenIDConnectProvider, source: "aws ID-11" },
  AddClientIDToOpenIDConnectProvider: { title: TITLES.AddClientIDToOpenIDConnectProvider, source: "aws ID-11" },
  CreateSAMLProvider: { title: TITLES.CreateSAMLProvider, source: "aws ID-11" },
  CreatePodIdentityAssociation: { title: TITLES.CreatePodIdentityAssociation, source: "aws K8-07" },
};

// ---- material shapes (normalise/kinds.ts + normalisePolicyDocument) ----

const PrincipalKind = z.enum(["root", "role", "user", "assumed_role", "account", "id", "other"]);
const AwsPrincipal = z.looseObject({
  h: KeyedHashSchema,
  account: AccountIdSchema.nullable().default(null),
  kind: PrincipalKind.default("other"),
});
const Federated = z.looseObject({
  h: KeyedHashSchema,
  kind: z.enum(["oidc", "saml", "service", "web_identity", "other"]).default("other"),
  // keyed(provider host): what a condition's key_prefix_h must equal to bind this provider.
  host_h: KeyedHashSchema.optional(),
  // The fixed web-identity host, literal (normalise/evidence.ts WEB_IDENTITY_HOSTS).
  service: z.string().optional(),
});
type Federated = z.infer<typeof Federated>;
const Principal = z.looseObject({
  Any: z.boolean().optional(),
  AWS: z.array(AwsPrincipal.nullable()).default([]),
  Service: z.array(z.string()).default([]),
  Federated: z.array(Federated.nullable()).default([]),
});
const ConditionEntry = z.looseObject({
  op: z.string(),
  key: z.string(),
  values: z.array(z.union([z.string(), z.number(), z.boolean()])).default([]),
  key_prefix_h: KeyedHashSchema.optional(),
});
type ConditionEntry = z.infer<typeof ConditionEntry>;
const Statement = z.looseObject({
  Effect: z.enum(["Allow", "Deny"]).optional(),
  Action: z.array(z.string()).default([]),
  Principal: Principal.optional(),
  Condition: z.array(ConditionEntry.nullable()).default([]),
});
type Statement = z.infer<typeof Statement>;
const TrustDocument = z.looseObject({ Statement: z.array(Statement.nullable()).default([]) });
const RoleMaterial = z.looseObject({ AssumeRolePolicyDocument: TrustDocument.optional() });
const ProviderMaterial = z.looseObject({
  Url_h: KeyedHashSchema.optional(),
  // normalise/kinds.ts derives it from the Url; absent on a record normalised before the field existed.
  UrlKind: z.enum(["eks", "other"]).optional(),
  ClientIDList_h: z.array(KeyedHashSchema).default([]),
});
const ClusterMaterial = z.looseObject({
  identity: z.looseObject({ oidc: z.looseObject({ issuer_h: KeyedHashSchema.optional() }).optional() }).optional(),
});
const AssociationMaterial = z.looseObject({
  namespace: z.string().optional(),
  namespace_h: z.string().optional(),
  serviceAccount: z.string().optional(),
  roleArn_h: z.string().optional(),
});

interface Allow {
  aws: z.infer<typeof AwsPrincipal>[];
  service: string[];
  federated: z.infer<typeof Federated>[];
  any: boolean;
  conditions: z.infer<typeof ConditionEntry>[];
}

function present<T>(v: T | null): v is T {
  return v !== null;
}

// An Allow statement that admits somebody who still exists: a service, a federated provider, any principal, or an AWS
// principal that is not a bare id.
function namesLiving(st: {
  aws: readonly { kind: string }[];
  service: readonly unknown[];
  federated: readonly unknown[];
  any: boolean;
}): boolean {
  return st.any || st.service.length > 0 || st.federated.length > 0 || st.aws.some((p) => p.kind !== "id");
}

// Allow statements only: a Deny grants nothing. Array holes the normaliser left (settle) are dropped.
function allowStatements(doc: z.infer<typeof TrustDocument>): Allow[] {
  return doc.Statement.filter(present)
    .filter((st: Statement) => st.Effect === "Allow")
    .map((st) => ({
      aws: (st.Principal?.AWS ?? []).filter(present),
      service: st.Principal?.Service ?? [],
      federated: (st.Principal?.Federated ?? []).filter(present),
      any: st.Principal?.Any === true,
      conditions: st.Condition.filter(present),
    }));
}

function keyOf(c: { key: string }): string {
  return c.key.toLowerCase();
}

// Presence is not restriction: an IfExists or negated operator, or a `*`/`wild:` value, binds nothing.
function hasExternalId(st: Allow): boolean {
  return st.conditions.some((c) => keyOf(c) === EXTERNAL_ID_KEY && restrictingCondition(c));
}

function hasSourceCondition(st: Allow): boolean {
  return st.conditions.some((c) => SOURCE_KEYS.has(keyOf(c)) && restrictingCondition(c));
}

function hasTagCondition(st: Allow): boolean {
  return st.conditions.some((c) => TAG_KEY_RE.test(keyOf(c)) && restrictingCondition(c));
}

function isWebIdentity(f: Federated): boolean {
  return f.kind === "oidc" || f.kind === "web_identity";
}

interface WebBinding {
  sub: boolean;
  aud: boolean;
  sub_wildcard: boolean;
  // The provider carries a host hash the conditions could be matched against.
  host_known: boolean;
  host_matched: boolean;
}

// How one federated provider is bound by a statement's conditions. Only a condition whose key host is this provider's
// counts.
function webBinding(st: Allow, f: Federated, providers: ProviderView, account: string): WebBinding {
  const own = f.host_h === undefined ? [] : st.conditions.filter((c) => c.key_prefix_h === f.host_h);
  const withSuffix = (suffix: string): ConditionEntry[] => own.filter((c) => keyOf(c).endsWith(suffix));
  const restricting = (list: readonly ConditionEntry[]): boolean => list.some(restrictingCondition);
  const subs = withSuffix(":sub");
  const auds = AUDIENCE_SUFFIXES.flatMap((s) => withSuffix(s));
  const cognito = f.kind === "web_identity" && f.service === COGNITO_HOST;
  // A subject condition is present under a positive operator; a wildcard value is its own defect (wildcard_sub), a
  // negated or IfExists operator is no subject condition at all.
  const positiveSubs = subs.filter((c) => positiveOperator(c.op) && c.values.length > 0);
  // One registered client id, and the provider read to know it: the audience is settled at the provider.
  const singleAudience =
    f.kind === "oidc" && f.host_h !== undefined && providers.audiences.get(providerKey(account, f.host_h)) === 1;
  return {
    sub: f.kind === "oidc" ? positiveSubs.length > 0 : true,
    aud: singleAudience || (restricting(auds) && (!cognito || restricting(withSuffix(":amr")))),
    sub_wildcard: positiveSubs.some((c) => c.values.some(wildcardValue)),
    host_known: f.host_h !== undefined,
    host_matched: own.length > 0,
  };
}

// ---- views of the estate ----

// The OIDC providers this run read: how many client ids each registers, keyed by the account that holds it and the hash
// a trust document's federated principal carries.
interface ProviderView {
  audiences: ReadonlyMap<string, number>;
}

function providerKey(account: string, url: KeyedHash): string {
  return `${account}|${url}`;
}

function providerView(ctx: RuleCtx): ProviderView {
  const audiences = new Map<string, number>();
  for (const r of ctx.snapshot.byKind("iam.oidc_provider")) {
    const m = ProviderMaterial.safeParse(r.material);
    if (!m.success || m.data.Url_h === undefined) continue;
    // Two records for one provider in one account settle on the widest audience list: the narrower claim is the
    // one that would silence a finding.
    const key = providerKey(r.source.account, m.data.Url_h);
    const seen = audiences.get(key);
    const count = m.data.ClientIDList_h.length;
    audiences.set(key, seen === undefined ? count : Math.max(seen, count));
  }
  return { audiences };
}

interface EksView {
  issuers: ReadonlySet<KeyedHash>;
  clusters: number;
  // Every planned account × region read its clusters (OK): the only ground for "no cluster issues this URL".
  observed: boolean;
}

function eksView(ctx: RuleCtx): EksView {
  const issuers = new Set<KeyedHash>();
  let clusters = 0;
  for (const r of ctx.snapshot.byKind("eks.cluster")) {
    clusters += 1;
    const m = ClusterMaterial.safeParse(r.material);
    const h = m.success ? m.data.identity?.oidc?.issuer_h : undefined;
    if (h !== undefined) issuers.add(h);
  }
  const receipts = ctx.coverage.receiptsFor("eks");
  let observed = receipts.length > 0 && receipts.every((r) => r.status === "OK");
  for (const [account, regions] of Object.entries(ctx.coverage.regions_by_account)) {
    for (const region of regions) {
      if (ctx.coverage.needStatus("eks.cluster", { account, region }) !== "OK") observed = false;
    }
  }
  return { issuers, clusters, observed };
}

// ---- findings ----

interface Emit {
  code: CheckCode;
  title: string;
  mode: FindingMode;
  account: string;
  region?: string;
  resources: FindingResource[];
  evidence: EvidenceCitation[];
  facts: Facts;
  external: boolean | VerifiedFact<boolean>;
  sources?: readonly SourceRef[];
  // Set when the clause could not be decided: state UNOBSERVED, the collector named in facts and the note.
  coverage_note?: string;
  known?: boolean;
  knownFact?: VerifiedFact<boolean>;
  basis?: readonly AnyVerifiedFact[];
  // The trusted role's name imitates a reserved or existing one: the floor rises one step.
  raised?: boolean;
}

// Name forms: the normaliser records a role name's closed form beside its handle when the name is not plain.
const FLOOR_RAISING_FORMS: ReadonlySet<string> = new Set(["reserved_lookalike", "mimics_existing"]);
const NAME_FORM_KEY = "roleName.form";

// The condition keys of a finding, recomputed by fingerprint from the finding alone.
function keysOf(input: { family: string; ref: string; facts: Facts; account: string; region?: string }): string[] {
  const { family, ref, facts } = input;
  const unobserved = facts.decidable === false ? ["unobserved"] : [];
  switch (family) {
    case "external_account":
      return [
        `ref:${ref}`,
        "family:external_account",
        `principal:${String(facts.principal_h)}`,
        facts.known_external === true ? "known:active" : "known:none",
        ...unobserved,
      ];
    case "trust_event":
      return [
        "family:trust_event",
        `event:${String(facts.event)}`,
        `principal:${String(facts.principal_h)}`,
        `resource:${String(facts.resource_h ?? ref)}`,
        `account:${input.account}`,
        `region:${input.region ?? "-"}`,
      ];
    default:
      return [`ref:${ref}`, `family:${family}`, ...unobserved];
  }
}

function emit(rule: Rule, ctx: RuleCtx, e: Emit): Finding {
  const spec = CHECKS[e.code];
  const facts: Facts = { check: e.code, ...e.facts };
  const prov = citationProvenance(ctx, e.evidence, RULE_ID);
  const externalFact =
    typeof e.external === "boolean"
      ? ctx.facts.reach.externalPrincipal(e.external, prov.source, prov.observed_at, prov.refs, prov.kind)
      : e.external;
  // A live known_external_accounts entry floors the trust at HIGH here, below an unconditioned trust's own floor, where
  // calibration never sees it: the finding states the floor it would have had, which is what I10 reads (policy/delta.ts
  // floorDemotions).
  if (e.known === true) facts.floor_without_allowlist = clampSev(sevRank(spec.floor), rule.band[0], rule.band[1]);
  const ref = e.evidence[0]?.ref ?? "";
  const keys = keysOf({ family: spec.family, ref, facts, account: e.account, region: e.region });
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: spec.floor,
    ceiling: rule.band[1],
    band: rule.band,
    ...(e.raised === true ? { escalate: [{ when: verified("reach", "name_form_raised", true, prov), step: 1 }] } : {}),
    ...(e.knownFact !== undefined ? { lower: [{ when: e.knownFact, to: "high" }] } : {}),
    externalPrincipal: externalFact,
    basis: [verified("reach", `trust:${e.code}`, true, prov), ...(e.basis ?? [])],
  });
  const f = makeFinding(rule, ctx.clock, {
    conditionKeys: keys,
    mode: e.mode,
    title: e.title,
    account: e.account,
    ...(e.region !== undefined ? { region: e.region } : {}),
    resources: e.resources,
    evidence: e.evidence,
    facts,
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: [...ATTCK], sources: [...(e.sources ?? spec.sources)] },
    exposure: graded.exposure,
    ...(e.coverage_note !== undefined ? { coverage_note: e.coverage_note } : {}),
  });
  return facts.decidable === false ? { ...f, state: "UNOBSERVED" } : f;
}

function byEid(records: readonly EvidenceRecord[]): EvidenceRecord[] {
  return [...records].sort((a, b) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0));
}

function scopeOf(record: EvidenceRecord): { account: string; region: string } {
  return { account: record.source.account, region: record.source.region };
}

function roleFindings(rule: Rule, ctx: RuleCtx, org: OrgSet, providers: ProviderView): Finding[] {
  const out: Finding[] = [];
  for (const record of byEid(ctx.snapshot.byKind("iam.role"))) {
    const base = {
      ...scopeOf(record),
      resources: [resourceOf(record)],
      evidence: [cite(record, [TRUST_DOCUMENT])],
    };
    const parsed = RoleMaterial.safeParse(record.material);
    const doc = parsed.success ? parsed.data.AssumeRolePolicyDocument : undefined;
    if (doc === undefined) {
      out.push(
        emit(rule, ctx, {
          ...base,
          code: "trust_document_unreadable",
          title: TITLES.trust_document_unreadable,
          mode: "state",
          facts: { decidable: false, collector: "iam" },
          external: false,
          coverage_note: "trust document unreadable (collector iam)",
        }),
      );
      continue;
    }
    const allow = allowStatements(doc);
    out.push(...externalAccountFindings(rule, ctx, allow, org, base));

    const anyStatements = allow.filter((st) => st.any);
    if (anyStatements.length > 0) {
      out.push(
        emit(rule, ctx, {
          ...base,
          code: "principal_any",
          title: TITLES.principal_any,
          mode: "state",
          facts: {
            statements: anyStatements.length,
            conditioned: anyStatements.every((st) => st.conditions.length > 0),
          },
          external: true,
        }),
      );
    }

    const bare = allow.flatMap((st) => st.aws.filter((p) => p.kind === "id"));
    if (bare.length > 0) {
      out.push(
        emit(rule, ctx, {
          ...base,
          code: "bare_principal_id",
          title: TITLES.bare_principal_id,
          mode: "state",
          // A statement can name a dead id beside somebody who still exists, so the two are counted apart: the
          // statements that admit a living principal (the role is live for them), and among those the ones that also
          // carry a dead id, where only the id is to be removed and never the statement.
          facts: {
            bare_ids: bare.length,
            live_statements: allow.filter(namesLiving).length,
            mixed_statements: allow.filter((st) => st.aws.some((p) => p.kind === "id") && namesLiving(st)).length,
          },
          external: false,
        }),
      );
    }

    const webIdentity = allow.filter((st) => st.federated.some(isWebIdentity));
    if (webIdentity.length > 0) {
      const bindings = webIdentity.flatMap((st) =>
        st.federated.filter(isWebIdentity).map((f) => webBinding(st, f, providers, record.source.account)),
      );
      const sub = bindings.every((b) => b.sub);
      const aud = bindings.every((b) => b.aud);
      const wildcard = bindings.some((b) => b.sub_wildcard);
      const hostKnown = bindings.every((b) => b.host_known);
      const facts: Facts = {
        statements: webIdentity.length,
        providers: bindings.length,
        web_identity_providers: webIdentity.flatMap((st) => st.federated.filter((f) => f.kind === "web_identity"))
          .length,
        sub_condition: sub,
        aud_condition: aud,
        sub_wildcard: wildcard,
        host_matched: bindings.every((b) => b.host_matched),
      };
      if (!hostKnown) {
        // A provider entry without a host hash cannot be matched against any key: undecided, never bound.
        out.push(
          emit(rule, ctx, {
            ...base,
            code: "web_identity_unbound_unobserved",
            title: TITLES.web_identity_unbound_unobserved,
            mode: "state",
            facts: { ...facts, decidable: false, collector: "iam" },
            external: true,
            coverage_note: "federated provider host unobserved (collector iam)",
          }),
        );
      } else if (!sub || !aud || wildcard) {
        const code = !sub || !aud ? "web_identity_unbound" : "web_identity_wildcard_sub";
        out.push(emit(rule, ctx, { ...base, code, title: TITLES[code], mode: "state", facts, external: true }));
      }
    }

    const podIdentity = allow.filter((st) => st.service.includes(POD_IDENTITY_SERVICE));
    const holes = podIdentity.filter((st) => !hasTagCondition(st) && !hasSourceCondition(st));
    if (holes.length > 0) {
      out.push(
        emit(rule, ctx, {
          ...base,
          code: "pod_identity_trust_unconditioned",
          title: TITLES.pod_identity_trust_unconditioned,
          mode: "state",
          facts: {
            statements: podIdentity.length,
            unconditioned_statements: holes.length,
            tag_condition: podIdentity.every(hasTagCondition),
            source_condition: podIdentity.every(hasSourceCondition),
          },
          external: false,
        }),
      );
    }
  }
  return out;
}

interface Candidate {
  h: KeyedHash;
  kind: z.infer<typeof PrincipalKind>;
  account: string;
  statements: number;
  external_id: boolean;
}

// One finding per (role, principal outside the organisation).
function externalAccountFindings(
  rule: Rule,
  ctx: RuleCtx,
  allow: readonly Allow[],
  org: OrgSet,
  base: Pick<Emit, "account" | "region" | "resources" | "evidence">,
): Finding[] {
  const candidates = new Map<KeyedHash, Candidate>();
  for (const st of allow) {
    const externalId = hasExternalId(st);
    for (const p of st.aws) {
      if (
        p.kind === "id" ||
        p.account === null ||
        p.account === base.account ||
        org.managementOf(base.account) === p.account
      )
        continue;
      const c = candidates.get(p.h) ?? { h: p.h, kind: p.kind, account: p.account, statements: 0, external_id: true };
      c.statements += 1;
      c.external_id = c.external_id && externalId;
      candidates.set(p.h, c);
    }
  }
  const out: Finding[] = [];
  for (const c of [...candidates.values()].sort((a, b) => (a.h < b.h ? -1 : 1))) {
    const knownRes = ctx.facts.ownership.knownExternal(c.account);
    const known = verifiedValue(knownRes, {
      known: false,
      expired: false,
      expires: undefined,
    });
    const membershipFact = ctx.facts.ownership.accountMembership(c.account, base.account, { orgOnly: true });
    const membership = verifiedValue(membershipFact, "unknown");
    const sameOrganization = membership === "org";
    if (sameOrganization) continue;
    const membershipUnverified = membershipFact.status === "unknown";
    const decidable = !membershipUnverified || !c.external_id;
    const code = c.external_id ? "external_account_trust" : "third_party_no_external_id";
    const facts: Facts = {
      principal_h: c.h,
      principal_kind: c.kind,
      statements: c.statements,
      external_id_condition: c.external_id,
      known_external: known.known,
      org_membership_observed: ctx.facts.ownership.orgDirectory(base.account).status === "verified",
      decidable,
    };
    if (known.expires !== undefined) facts.known_external_expires = known.expires;
    if (known.expired) facts.known_external_expired = true;
    if (!decidable) facts.collector = "orgs";
    const knownBool = verified("ownership", "known_external_trust", known.known, knownRes.provenance);
    out.push(
      emit(rule, ctx, {
        ...base,
        code,
        title: !membershipUnverified ? TITLES[code] : c.external_id ? MEMBERSHIP_UNREAD : CROSS_ACCOUNT_TRUST,
        mode: "state",
        facts,
        // The exposure modifier (calibration) is for a path an outsider can take as they are.
        external: membershipUnverified
          ? unknown("reach", "external_principal", membershipFact.reason, membershipFact.provenance)
          : !c.external_id,
        known: known.known,
        knownFact: knownBool,
        basis: [membershipFact],
        ...(membershipUnverified ? { coverage_note: "organization membership unverified (collector orgs)" } : {}),
      }),
    );
  }
  return out;
}

function providerFindings(rule: Rule, ctx: RuleCtx, eks: EksView): Finding[] {
  const out: Finding[] = [];
  for (const record of byEid(ctx.snapshot.byKind("iam.oidc_provider"))) {
    const m = ProviderMaterial.safeParse(record.material);
    const url = m.success ? m.data.Url_h : undefined;
    const base = { ...scopeOf(record), resources: [resourceOf(record)], evidence: [cite(record, ["material.Url_h"])] };
    if (url === undefined) {
      out.push(
        emit(rule, ctx, {
          ...base,
          code: "oidc_provider_dangling",
          title: TITLES.oidc_provider_dangling,
          mode: "state",
          facts: { decidable: false, collector: "iam" },
          external: true,
          coverage_note: "provider url unreadable (collector iam)",
        }),
      );
      continue;
    }
    if (eks.issuers.has(url)) continue;
    // Only an issuer EKS minted can be dangling.
    if (!m.success || m.data.UrlKind !== "eks") continue;
    const facts: Facts = {
      live_issuers: 0,
      clusters_observed: eks.clusters,
      client_ids: m.success ? m.data.ClientIDList_h.length : 0,
      eks_clusters_observed: eks.observed,
      decidable: eks.observed,
    };
    if (!eks.observed) facts.collector = "eks";
    out.push(
      emit(rule, ctx, {
        ...base,
        code: "oidc_provider_dangling",
        title: TITLES.oidc_provider_dangling,
        mode: "state",
        facts,
        external: true,
        ...(eks.observed ? {} : { coverage_note: "EKS clusters not fully observed (collector eks)" }),
      }),
    );
  }
  return out;
}

function associationFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of byEid(ctx.snapshot.byKind("eks.pod_identity_assoc"))) {
    const m = AssociationMaterial.safeParse(record.material);
    const namespace = m.success ? m.data.namespace : undefined;
    const defaultSa = m.success && m.data.serviceAccount === "default";
    const fields = ASSOCIATION_FIELDS.filter((f) => record.material[f] !== undefined).map((f) => `material.${f}`);
    const base = { ...scopeOf(record), resources: [resourceOf(record)], evidence: [cite(record, fields)] };
    const shape: Facts = { default_service_account: defaultSa, namespace_reserved: namespace !== undefined };
    if (namespace !== undefined) shape.namespace = namespace;
    if (defaultSa) {
      out.push(
        emit(rule, ctx, {
          ...base,
          code: "pod_identity_default_sa",
          title: TITLES.pod_identity_default_sa,
          mode: "state",
          facts: shape,
          external: false,
        }),
      );
    }
    // The first run's inventory is the baseline, not a set of additions; a GONE association cannot be cited.
    const change = ctx.diff.byEid(record.eid);
    if (isVerifiedTrue(ctx.facts.environment.isBootstrap()) || change === undefined || change.kind === "GONE") continue;
    // The install's own binding: its own role, in its own namespace (run/self.ts). Either leg alone is not it.
    const own =
      m.success &&
      m.data.roleArn_h !== undefined &&
      isVerifiedTrue(ctx.facts.ownership.isOwnPrincipalHash(m.data.roleArn_h as KeyedHash)) &&
      m.data.namespace_h !== undefined &&
      isVerifiedTrue(ctx.facts.ownership.isOwnNamespaceHash(m.data.namespace_h as KeyedHash));
    out.push(
      emit(rule, ctx, {
        ...base,
        code: own ? "pod_identity_assoc_self" : "pod_identity_assoc_diff",
        title: own
          ? change.kind === "NEW"
            ? TITLES.pod_identity_assoc_self_added
            : TITLES.pod_identity_assoc_self_changed
          : change.kind === "NEW"
            ? TITLES.pod_identity_assoc_added
            : TITLES.pod_identity_assoc_changed,
        mode: "diff",
        facts: {
          ...shape,
          change: change.kind,
          changed_paths: change.changed_paths.length,
          ...(own ? { install_binding: true } : {}),
        },
        external: false,
      }),
    );
  }
  return out;
}

function eventFields(e: EventRecord): FieldPath[] {
  return ["event_name", ...CITED_REQUEST_KEYS.filter((k) => e.request[k] !== undefined).map((k) => `request.${k}`)];
}

function eventResources(e: EventRecord): FindingResource[] {
  const out: FindingResource[] = [
    { handle: e.principal.handle, type: `principal:${e.principal.type}`, asset_class: "identity" },
  ];
  for (const r of e.resources) {
    if (!out.some((x) => x.handle === r.handle)) out.push({ handle: r.handle, type: r.type, asset_class: "identity" });
  }
  return out;
}

// One finding per (account, region, event, principal, resource) over the window; a resource-less IAM event keys on its
// own id.
function eventFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const groups = new Map<string, EventRecord[]>();
  for (const e of ctx.events) {
    if (!TRUST_EVENTS.has(e.event_name) || e.error_code !== undefined) continue;
    const resource = e.resources[0]?.arn_h ?? e.tid;
    const key = [e.account, e.region, e.event_name, e.principal.arn_h, resource].join("|");
    const list = groups.get(key);
    if (list === undefined) groups.set(key, [e]);
    else list.push(e);
  }
  const out: Finding[] = [];
  // The run holds one net diff of a role's trust: it belongs to a trust update only when one group of updates in the
  // run names that role (V-009.trust-diff.ts), never to each of several.
  const updatesByRole = new Map<string, number>();
  for (const key of groups.keys()) {
    const [, , event, , role] = key.split("|");
    if (event === "UpdateAssumeRolePolicy" && role !== undefined)
      updatesByRole.set(role, (updatesByRole.get(role) ?? 0) + 1);
  }
  for (const key of [...groups.keys()].sort()) {
    const events = [...(groups.get(key) ?? [])].sort((a, b) => (a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0));
    const first = events[0] as EventRecord;
    const name = first.event_name;
    const facts: Facts = {
      event: name,
      events: events.length,
      ...lastCallOf(events),
      principal_h: first.principal.arn_h,
      principal_type: first.principal.type,
      in_org: first.principal.in_org,
      is_deployer: events.every((e) => e.principal.is_deployer),
      mfa: first.principal.mfa,
      ip_class: first.src.ip_class,
    };
    const resource = first.resources[0]?.arn_h;
    if (resource !== undefined) facts.resource_h = resource;
    const anyFlags = events.flatMap((e) => ANY_PRINCIPAL_KEYS.map((k) => e.request[k]));
    if (anyFlags.some((v) => typeof v === "boolean")) facts.principal_any = anyFlags.some((v) => v === true);
    // Every event of the group names the same role; the first form recorded is the role's.
    const form = events.map((e) => e.request[NAME_FORM_KEY]).find((v): v is string => typeof v === "string");
    const raised = form !== undefined && FLOOR_RAISING_FORMS.has(form);
    if (form !== undefined) facts.name_form = form;
    if (raised) facts.name_form_raised = true;
    const spec = EVENTS[name];
    const attributable = resource !== undefined && updatesByRole.get(resource) === 1;
    const trust = name === "UpdateAssumeRolePolicy" && attributable ? trustChange(ctx, resource) : null;
    if (trust !== null) {
      facts.principals_added = trust.added;
      facts.principals_removed = trust.removed;
    }
    out.push(
      emit(rule, ctx, {
        code: "trust_event",
        title: spec?.title ?? TITLES.UpdateAssumeRolePolicy,
        mode: "log",
        account: first.account,
        region: first.region,
        resources: eventResources(first),
        evidence: events.map((e) => citeEvent(e, eventFields(e))),
        facts,
        external: ctx.facts.ownership.callerOutsideOrg(first),
        raised,
        sources: spec === undefined ? CHECKS.trust_event.sources : [...CHECKS.trust_event.sources, spec.source],
      }),
    );
  }
  return out;
}

// Per-check needs: each check names the kinds it reads, so a kind unread in one account holds only the checks that read
// it there (I11).
function needsOf(code: CheckCode): RuleNeed[] {
  switch (code) {
    case "trust_event":
      return ["ev:trust"];
    case "web_identity_unbound":
    case "web_identity_unbound_unobserved":
    case "web_identity_wildcard_sub":
      return ["iam.role", "iam.oidc_provider"];
    case "oidc_provider_dangling":
      return ["iam.oidc_provider", "eks.cluster"];
    case "pod_identity_default_sa":
    case "pod_identity_assoc_diff":
    case "pod_identity_assoc_self":
      return ["eks.pod_identity_assoc"];
    default:
      return ["iam.role"];
  }
}
const MODE: Partial<Record<CheckCode, CheckDecl["mode"]>> = {
  trust_event: "log",
  pod_identity_assoc_diff: "diff",
  pod_identity_assoc_self: "diff",
};
export const CHECK_DECLS: readonly CheckDecl[] = (Object.keys(CHECKS) as CheckCode[]).map(
  (id): CheckDecl => ({ id, mode: MODE[id] ?? "state", needs: needsOf(id) }),
);

export const V009: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Trust surface",
  titles: [...Object.values(TITLES), CROSS_ACCOUNT_TRUST, MEMBERSHIP_UNREAD],
  pack: "core",
  mode: ["state", "diff", "log"],
  // an external admin path is CRITICAL; a bare id is LOW residue (it admits nobody); a dangling provider, a default-SA
  // association, a known (allowlisted) external account or an association diff floors at HIGH.
  band: ["info", "critical"],
  sources: [...SOURCES],
  needs: ["iam.role", "iam.oidc_provider", "eks.cluster", "eks.pod_identity_assoc", "ev:trust"],
  checkFact: "check",
  checks: CHECK_DECLS,
  eventWatch: [...EVENT_FAMILIES.trust],
  remediation: "R-07",
  fixtures: {
    positive: [
      "fixtures/rules/V-009/pos/trust-surface-estate.json",
      "fixtures/rules/V-009/pos/no-organization-run-accounts.json",
      "fixtures/rules/V-009/pos/web-identity-vacuous-and-cognito.json",
      "fixtures/rules/V-009/pos/known-external-account.json",
      "fixtures/rules/V-009/pos/trust-events.json",
      "fixtures/rules/V-009/pos/oidc-provider-eks-partial.json",
    ],
    negative: ["fixtures/rules/V-009/neg/clean-trust-surface.json"],
    empty: ["fixtures/rules/V-009/empty/iam-receipt-failed.json", "fixtures/rules/V-009/empty/eks-receipt-failed.json"],
  },
  evaluate(ctx) {
    const org = ctx.facts.ownership.orgSet();
    const eks = eksView(ctx);
    const providers = providerView(ctx);
    return gateChecks(V009, ctx, [
      ...roleFindings(V009, ctx, org, providers),
      ...providerFindings(V009, ctx, eks),
      ...associationFindings(V009, ctx),
      ...eventFindings(V009, ctx),
    ]);
  },
  fingerprint(f) {
    const code = String(f.facts.check);
    const family = Object.hasOwn(CHECKS, code) ? CHECKS[code as CheckCode].family : "unknown";
    const keys = keysOf({
      family,
      ref: f.evidence[0]?.ref ?? "",
      facts: f.facts,
      account: f.account,
      ...(f.region !== undefined ? { region: f.region } : {}),
    });
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), keys);
  },
};
