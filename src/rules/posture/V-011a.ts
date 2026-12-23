import { z } from "zod";
import type {
  AccountId,
  AttckId,
  EvidenceCitation,
  EvidenceRecord,
  Facts,
  Finding,
  KeyedHash,
  SourceRef,
} from "../../model/index.js";
import {
  AccountId as AccountIdSchema,
  fingerprintFor,
  KeyedHash as KeyedHashSchema,
  ruleMajor,
} from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { type AnyVerifiedFact, verified, verifiedValue } from "../facts/index.js";
import { actionCovers } from "../shared/glob.js";
import type { Rule, RuleCtx, ScopeRef } from "../types.js";

// V-011a Organization perimeter slice (aws PS-06, NW-05, DR-03; H10).
const RULE_ID = "V-011a";
const VERSION = "1.1";
const SOURCES: readonly SourceRef[] = ["aws PS-06", "aws NW-05", "aws DR-03", "H10"];

type Clause = "rcp_root_org_pin" | "scp_tamper_deny" | "management_workloads" | "management_scanner";

interface ClauseSpec {
  title: string;
  sources: readonly SourceRef[];
  attck: readonly AttckId[];
}

const CLAUSES: Readonly<Record<Clause, ClauseSpec>> = {
  rcp_root_org_pin: {
    title: "No root-attached resource control policy requires aws:PrincipalOrgID",
    sources: ["aws NW-05", "aws PS-06"],
    attck: ["T1078.004"],
  },
  scp_tamper_deny: {
    title: "Root-attached service control policies do not deny every guarded tamper action",
    sources: ["aws PS-06"],
    attck: ["T1562.008", "T1685.002"],
  },
  management_workloads: {
    title: "Management account hosts EC2, EKS or RDS workloads",
    sources: ["aws DR-03", "H10"],
    attck: ["T1078.004"],
  },
  management_scanner: {
    title: "Scanner hub or watched account session in the management account",
    sources: ["aws DR-03", "H10"],
    attck: [],
  },
};

export const TITLES: Readonly<Record<Clause, string>> = {
  rcp_root_org_pin: CLAUSES.rcp_root_org_pin.title,
  scp_tamper_deny: CLAUSES.scp_tamper_deny.title,
  management_workloads: CLAUSES.management_workloads.title,
  management_scanner: CLAUSES.management_scanner.title,
};

// The action set, with the fact each one reports under.
export const GUARDED_ACTIONS: readonly { action: string; fact: string }[] = [
  { action: "kms:DisableKey", fact: "scp_denies_kms_disable_key" },
  { action: "kms:PutKeyPolicy", fact: "scp_denies_kms_put_key_policy" },
  { action: "cloudtrail:StopLogging", fact: "scp_denies_cloudtrail_stop_logging" },
  { action: "ec2:ModifyInstanceMetadataOptions", fact: "scp_denies_ec2_modify_instance_metadata_options" },
  { action: "organizations:LeaveOrganization", fact: "scp_denies_organizations_leave_organization" },
  { action: "cloudtrail:DeleteTrail", fact: "scp_denies_cloudtrail_delete_trail" },
  { action: "cloudtrail:UpdateTrail", fact: "scp_denies_cloudtrail_update_trail" },
  { action: "cloudtrail:PutEventSelectors", fact: "scp_denies_cloudtrail_put_event_selectors" },
  { action: "cloudtrail:DeleteEventDataStore", fact: "scp_denies_cloudtrail_delete_event_data_store" },
  { action: "guardduty:DeleteDetector", fact: "scp_denies_guardduty_delete_detector" },
  { action: "config:StopConfigurationRecorder", fact: "scp_denies_config_stop_configuration_recorder" },
  { action: "iam:CreateAccessKey", fact: "scp_denies_iam_create_access_key" },
  { action: "iam:UpdateAssumeRolePolicy", fact: "scp_denies_iam_update_assume_role_policy" },
];

const SCP = "SERVICE_CONTROL_POLICY";
const RCP = "RESOURCE_CONTROL_POLICY";
const ORG_ID_KEY = "aws:principalorgid";
const WORKLOAD_KINDS = ["ec2.instance", "eks.cluster", "rds.instance", "rds.cluster"] as const;
type WorkloadKind = (typeof WORKLOAD_KINDS)[number];
const WORKLOAD_FACT: Readonly<Record<WorkloadKind, string>> = {
  "ec2.instance": "ec2_instances",
  "eks.cluster": "eks_clusters",
  "rds.instance": "rds_instances",
  "rds.cluster": "rds_clusters",
};

// A Deny that only carves out named principals (the break-glass / IaC-role shape) still denies the organisation: the
// operator negates, the key names a principal, and every value is a keyed hash — an exact name.
const EXEMPTION_OPS: ReadonlySet<string> = new Set([
  "ArnNotLike",
  "ArnNotEquals",
  "StringNotLike",
  "StringNotEquals",
  "StringNotEqualsIgnoreCase",
]);
const EXEMPTION_KEY_RE = /^aws:principal(arn|tag\/.+)$/i;
// The RCP pin: a negated match on the organisation's own id, and nothing else.
const ORG_PIN_OPS: ReadonlySet<string> = new Set(["StringNotEquals", "StringNotEqualsIfExists"]);

const Organization = z.looseObject({
  Id_h: KeyedHashSchema,
  MasterAccountId: AccountIdSchema.optional(),
  AvailablePolicyTypes: z.array(z.unknown()).default([]),
});
const PolicyTypeEntry = z.looseObject({ Type: z.string(), Status: z.string().optional() });
const Condition = z.looseObject({
  op: z.string(),
  key: z.string(),
  values: z.array(z.union([z.string(), z.number(), z.boolean()])).default([]),
});
type Condition = z.infer<typeof Condition>;
const Statement = z.looseObject({
  Effect: z.enum(["Allow", "Deny"]).optional(),
  incomplete: z.boolean().optional(),
  Action: z.array(z.string()).optional(),
  NotAction: z.array(z.string()).optional(),
  Resource: z.array(z.string()).optional(),
  NotResource: z.array(z.string()).optional(),
  Condition: z.array(z.unknown()).optional(),
});
type Statement = z.infer<typeof Statement>;
const Target = z.looseObject({ Type: z.enum(["ACCOUNT", "ORGANIZATIONAL_UNIT", "ROOT"]).optional() });
const Policy = z.looseObject({
  PolicySummary: z.looseObject({ Type: z.string().optional(), AwsManaged: z.boolean().optional() }).optional(),
  Content: z.looseObject({ Statement: z.array(z.unknown()).default([]) }).optional(),
  Targets: z.array(z.unknown()).default([]),
});
const InstanceState = z.looseObject({ State: z.looseObject({ Name: z.string().optional() }).optional() });

function parseEach<T>(schema: z.ZodType<T>, items: readonly unknown[]): T[] {
  const out: T[] = [];
  for (const item of items) {
    const parsed = schema.safeParse(item);
    if (parsed.success) out.push(parsed.data);
  }
  return out;
}

function byEid(a: { eid: string }, b: { eid: string }): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

interface Org {
  record: EvidenceRecord;
  id_h: KeyedHash;
  management: AccountId | undefined;
  scp_enabled: boolean;
  rcp_enabled: boolean;
}

function organizationsOf(ctx: RuleCtx): Org[] {
  const out: Org[] = [];
  for (const record of [...ctx.snapshot.byKind("orgs.organization")].sort(byEid)) {
    const parsed = Organization.safeParse(record.material);
    if (!parsed.success) continue;
    const enabled = (type: string): boolean =>
      parseEach(PolicyTypeEntry, parsed.data.AvailablePolicyTypes).some(
        (t) => t.Type === type && t.Status === "ENABLED",
      );
    out.push({
      record,
      id_h: parsed.data.Id_h,
      management: parsed.data.MasterAccountId,
      scp_enabled: enabled(SCP),
      rcp_enabled: enabled(RCP),
    });
  }
  return out;
}

interface OrgPolicy {
  record: EvidenceRecord;
  type: string;
  at_root: boolean;
  below_root: boolean;
  statements: Statement[];
}

function policiesOf(ctx: RuleCtx, reader: AccountId, type: string): OrgPolicy[] {
  const out: OrgPolicy[] = [];
  for (const record of [...ctx.snapshot.byKind("orgs.policy")].sort(byEid)) {
    if (record.source.account !== reader) continue;
    const parsed = Policy.safeParse(record.material);
    if (!parsed.success || parsed.data.PolicySummary?.Type !== type) continue;
    const targets = parseEach(Target, parsed.data.Targets);
    out.push({
      record,
      type,
      at_root: targets.some((t) => t.Type === "ROOT"),
      below_root: targets.some((t) => t.Type === "ACCOUNT" || t.Type === "ORGANIZATIONAL_UNIT"),
      statements: parseEach(Statement, parsed.data.Content?.Statement ?? []),
    });
  }
  return out;
}

function conditionsOf(st: Statement): Condition[] {
  return parseEach(Condition, st.Condition ?? []);
}

function exactValues(c: Condition): boolean {
  return c.values.length > 0 && c.values.every((v) => typeof v === "string" && KeyedHashSchema.safeParse(v).success);
}

function exemptionOnly(st: Statement): boolean {
  return conditionsOf(st).every((c) => {
    const op = c.op.replace(/^ForA(?:ll|ny)Values?:/, "").replace(/IfExists$/, "");
    return EXEMPTION_OPS.has(op) && EXEMPTION_KEY_RE.test(c.key) && exactValues(c);
  });
}

// A hashed pattern may cover only a subset of resources.
function resourceWide(st: Statement): boolean {
  return st.NotResource === undefined && st.Resource?.includes("*") === true;
}

type Deny = "unconditional" | "conditional";

function denies(st: Statement, action: string): Deny | null {
  if (st.Effect !== "Deny" || st.incomplete) return null;
  const listed =
    st.Action !== undefined
      ? st.Action.some((p) => actionCovers(p, action))
      : st.NotAction !== undefined
        ? !st.NotAction.some((p) => actionCovers(p, action))
        : false;
  if (!listed) return null;
  return exemptionOnly(st) && resourceWide(st) ? "unconditional" : "conditional";
}

type OrgPin = "pinned" | "other" | "none";

// "pinned": a Deny keyed on aws:PrincipalOrgID with a negated operator and only this organisation's id (the condition
// value is keyed like the organisation record's Id_h).
function orgPin(p: OrgPolicy, idH: KeyedHash): OrgPin {
  let other = false;
  for (const st of p.statements) {
    if (st.Effect !== "Deny" || st.incomplete) continue;
    for (const c of conditionsOf(st)) {
      if (c.key.toLowerCase() !== ORG_ID_KEY) continue;
      if (ORG_PIN_OPS.has(c.op) && c.values.length > 0 && c.values.every((v) => v === idH)) return "pinned";
      other = true;
    }
  }
  return other ? "other" : "none";
}

interface DenySets {
  // Denied by an unconditional statement of a root-attached SCP: the org-wide guarantee.
  root: Set<string>;
  // Denied at the root, but only with a scoping condition or a restricted resource.
  root_any: Set<string>;
  // Denied by any SCP anywhere, however attached or conditioned.
  anywhere: Set<string>;
}

function denySets(scps: readonly OrgPolicy[]): DenySets {
  const sets: DenySets = { root: new Set(), root_any: new Set(), anywhere: new Set() };
  for (const p of scps) {
    for (const { action } of GUARDED_ACTIONS) {
      let best: Deny | null = null;
      for (const st of p.statements) {
        const d = denies(st, action);
        if (d === "unconditional") best = d;
        else if (d === "conditional" && best === null) best = d;
      }
      if (best === null) continue;
      sets.anywhere.add(action);
      if (!p.at_root) continue;
      sets.root_any.add(action);
      if (best === "unconditional") sets.root.add(action);
    }
  }
  return sets;
}

function policyCitations(org: Org, policies: readonly OrgPolicy[]): EvidenceCitation[] {
  return [
    cite(org.record, ["material.AvailablePolicyTypes"]),
    ...policies.map((p) => cite(p.record, ["material.Content", "material.PolicySummary.Type", "material.Targets"])),
  ];
}

function keysFor(clause: Clause, orgH: KeyedHash, account: AccountId): string[] {
  const keys = [`org:${orgH}`, `clause:${clause}`];
  if (clause === "management_workloads" || clause === "management_scanner") keys.push(`acct:${account}`);
  return keys;
}

interface Spec {
  clause: Clause;
  org: Org;
  account: AccountId;
  records: readonly EvidenceRecord[];
  evidence: EvidenceCitation[];
  facts: Facts;
  floor?: "medium";
  basis?: readonly AnyVerifiedFact[];
}

function build(rule: Rule, ctx: RuleCtx, spec: Spec): Finding {
  const c = CLAUSES[spec.clause];
  const base = spec.floor ?? "high";
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base,
    ceiling: base,
    band: rule.band,
    ...(spec.basis === undefined ? {} : { basis: spec.basis }),
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: keysFor(spec.clause, spec.org.id_h, spec.account),
    mode: "state",
    floor: graded.floor,
    ceiling: graded.ceiling,
    title: c.title,
    account: spec.account,
    // Organizations is a global service (I4): the finding is org-scoped, its cited records carry their own regions.
    region: "global",
    resources: spec.records.map(resourceOf),
    evidence: spec.evidence,
    facts: { ...spec.facts, clause: spec.clause, org_h: spec.org.id_h },
    attack: { attck: [...c.attck], sources: [...c.sources] },
    exposure: graded.exposure,
  });
}

function usable(status: string): boolean {
  return status === "OK" || status === "PARTIAL" || status === "SUSPECT_ZERO";
}

// A session read something in the account this run: a receipt that is not FAILED/SKIPPED/absent.
function accountObserved(ctx: RuleCtx, account: AccountId): boolean {
  return ctx.coverage.receipts.some((r) => r.account === account && usable(r.status));
}

function perimeterFindings(
  rule: Rule,
  ctx: RuleCtx,
  org: Org,
  context: Facts,
  policyStatus: AnyVerifiedFact,
): Finding[] {
  const out: Finding[] = [];
  const reader = org.record.source.account;
  const orgIdFact = ctx.facts.ownership.orgId(reader);

  const rcps = policiesOf(ctx, reader, RCP);
  const rootPinned = org.rcp_enabled && rcps.some((p) => p.at_root && orgPin(p, org.id_h) === "pinned");
  if (!rootPinned) {
    const partial = org.rcp_enabled && rcps.some((p) => !p.at_root && p.below_root && orgPin(p, org.id_h) === "pinned");
    const partialFact = verified("environment", "rcp_org_pinned_below_root", partial, {
      source: rcps.length > 0 ? "orgs.organization+orgs.policy" : org.record.kind,
      kind: "evidence",
      observed_at: org.record.observed_at,
      refs: [org.record.eid, ...rcps.map((p) => p.record.eid)],
    });
    out.push(
      build(rule, ctx, {
        clause: "rcp_root_org_pin",
        org,
        account: reader,
        records: [org.record, ...rcps.map((p) => p.record)],
        evidence: policyCitations(org, rcps),
        ...(partial ? { floor: "medium" as const } : {}),
        basis: [policyStatus, orgIdFact, partialFact],
        facts: {
          ...context,
          rcp_type_enabled: org.rcp_enabled,
          rcp_count: rcps.length,
          rcp_root_count: rcps.filter((p) => p.at_root).length,
          rcp_org_pinned_below_root: rcps.some((p) => !p.at_root && orgPin(p, org.id_h) === "pinned"),
          rcp_pins_other_org: rcps.some((p) => p.at_root && orgPin(p, org.id_h) === "other"),
        },
      }),
    );
  }

  const scps = policiesOf(ctx, reader, SCP);
  // A disabled policy type leaves every SCP inert: the root deny set is empty whatever the documents say.
  const sets = org.scp_enabled
    ? denySets(scps)
    : { root: new Set<string>(), root_any: new Set<string>(), anywhere: new Set<string>() };
  const missing = GUARDED_ACTIONS.filter(({ action }) => !sets.root.has(action)).length;
  if (missing > 0) {
    const facts: Facts = {
      ...context,
      scp_type_enabled: org.scp_enabled,
      scp_count: scps.length,
      scp_root_count: scps.filter((p) => p.at_root).length,
      scp_missing_actions: missing,
      scp_conditional_only: [...sets.root_any].filter((a) => !sets.root.has(a)).length,
      scp_below_root_only: [...sets.anywhere].filter((a) => !sets.root_any.has(a)).length,
    };
    for (const { action, fact } of GUARDED_ACTIONS) facts[fact] = sets.root.has(action);
    out.push(
      build(rule, ctx, {
        clause: "scp_tamper_deny",
        org,
        account: reader,
        records: [org.record, ...scps.map((p) => p.record)],
        evidence: policyCitations(org, scps),
        basis: [policyStatus, orgIdFact],
        facts,
      }),
    );
  }
  return out;
}

function hostedIn(ctx: RuleCtx, account: AccountId, kind: WorkloadKind): EvidenceRecord[] {
  return [...ctx.snapshot.byKind(kind)]
    .filter((r) => r.source.account === account)
    .filter((r) => kind !== "ec2.instance" || InstanceState.safeParse(r.material).data?.State?.Name !== "terminated")
    .sort(byEid);
}

function managementFindings(rule: Rule, ctx: RuleCtx, org: Org): Finding[] {
  const management = org.management;
  if (management === undefined) return [];
  const out: Finding[] = [];
  const roleFact = ctx.facts.ownership.orgRole(management);
  const hub = ctx.run.hub_account === management;
  const spoke = !hub && accountObserved(ctx, management);
  const presence: Facts = { org_role: "management", hub_in_management: hub, spoke_in_management: spoke };
  const orgCitation = cite(org.record, ["material.MasterAccountId"]);

  const hosted = WORKLOAD_KINDS.map((kind) => ({ kind, records: hostedIn(ctx, management, kind) }));
  const records = hosted.flatMap((h) => h.records);
  if (records.length > 0) {
    const facts: Facts = {
      ...presence,
      workloads: records.length,
      regions: new Set(records.map((r) => r.source.region)).size,
    };
    for (const h of hosted) facts[WORKLOAD_FACT[h.kind]] = h.records.length;
    out.push(
      build(rule, ctx, {
        clause: "management_workloads",
        org,
        account: management,
        records: [org.record, ...records],
        evidence: [orgCitation, ...records.map((r) => cite(r, ["source.account"]))],
        basis: [roleFact],
        facts,
      }),
    );
  }
  if (hub || spoke) {
    out.push(
      build(rule, ctx, {
        clause: "management_scanner",
        org,
        account: management,
        records: [org.record],
        evidence: [orgCitation],
        basis: [roleFact],
        facts: presence,
      }),
    );
  }
  return out;
}

// An OK/PARTIAL orgs receipt vouches for an organization record; its absence is a producer defect, reported as
// RULE_ERROR rather than read as a clean perimeter.
class OrganizationRecordMissing extends Error {
  constructor() {
    super("orgs receipt usable but no orgs.organization record");
    this.name = "OrganizationRecordMissing";
  }
}

export const V011A: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Organization guardrails",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["medium", "high"],
  sources: [...SOURCES],
  needs: ["orgs.organization", "orgs.policy", "ec2.instance", "eks.cluster", "rds.instance", "rds.cluster"],
  remediation: "R-12",
  fixtures: {
    positive: [
      "fixtures/rules/V-011a/pos/perimeter-gaps.json",
      "fixtures/rules/V-011a/pos/vacuous-exemptions.json",
      "fixtures/rules/V-011a/pos/management-hosts-workloads.json",
    ],
    negative: ["fixtures/rules/V-011a/neg/hardened-perimeter.json"],
    empty: ["fixtures/rules/V-011a/empty/orgs-receipt-failed.json", "fixtures/rules/V-011a/empty/org-mode-none.json"],
  },
  evaluate(ctx) {
    const orgs = organizationsOf(ctx);
    if (orgs.length === 0) throw new OrganizationRecordMissing();
    const out: Finding[] = [];
    for (const org of orgs) {
      const scope: ScopeRef = { account: org.record.source.account, region: "global" };
      const context: Facts = {
        management_account_observed: org.management !== undefined && accountObserved(ctx, org.management),
      };
      // The absence claims need the whole policy set: only an OK receipt drained every DescribePolicy page.
      const policyStatus = ctx.facts.environment.scopeNeedStatus("orgs.policy", scope);
      if (verifiedValue(policyStatus) === "OK") out.push(...perimeterFindings(V011A, ctx, org, context, policyStatus));
      out.push(...managementFindings(V011A, ctx, org));
    }
    return out;
  },
  fingerprint(f) {
    const clause = String(f.facts.clause) as Clause;
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), keysFor(clause, String(f.facts.org_h), f.account));
  },
};
