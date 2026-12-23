import type { EvidenceRecord, Finding, Sha256Hex } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { checkCoverage } from "../engine.js";
import { verified } from "../facts/index.js";
import { type PrivilegeTier, privilegeOf } from "../iam/privilege.js";
import type { CheckDecl, Rule, RuleCtx } from "../types.js";

// V-034 AI and agent surface (row V-034; aws SP-05; collector, rule).
const RULE_ID = "V-034";
const VERSION = "1.0";
const SOURCES = ["aws SP-05"] as const;

export const V034_CHECKS = {
  endpoint: "ENDPOINT_OPEN",
  agent: "AGENT_WRITE_ACCESS",
} as const;

export const TITLES = {
  ENDPOINT_OPEN: "AI or agent tooling reachable from the internet without authentication",
  AGENT_WRITE_ACCESS: "AI coding agent identity with administrative or escalation access",
} as const;

const CHECKS: readonly CheckDecl[] = [
  { id: V034_CHECKS.endpoint, mode: "state", needs: ["ai.endpoint"], titles: [TITLES.ENDPOINT_OPEN] },
  {
    id: V034_CHECKS.agent,
    mode: "state",
    // privilegeOf resolves attachments through groups and managed policies.
    needs: ["iam.role", "iam.user", "iam.group", "iam.policy"],
    titles: [TITLES.AGENT_WRITE_ACCESS],
  },
];

const WRITE_TIERS: ReadonlySet<PrivilegeTier> = new Set<PrivilegeTier>(["admin", "funds", "privesc"]);

// Fields are read one by one, never through a schema: parsing a record's material rebuilds a copy of it, and the rules
// step holds no second copy of the estate (run/rules-heap.test.ts).
const field = (r: EvidenceRecord, key: string): unknown => (r.material as Record<string, unknown>)[key];

const byEid = (a: EvidenceRecord, b: EvidenceRecord): number => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0);

function endpointFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of [...ctx.snapshot.byKind("ai.endpoint")].sort(byEid)) {
    const tooling = field(record, "Tooling");
    if (field(record, "AuthType") !== "NONE" || typeof tooling !== "string") continue;
    const internetFact = ctx.facts.reach.internet(true, record.kind, record.observed_at, [record.eid]);
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "high",
      ceiling: rule.band[1],
      band: rule.band,
      internet: internetFact,
    });
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: [V034_CHECKS.endpoint, record.eid],
        mode: "state",
        title: TITLES.ENDPOINT_OPEN,
        account: record.source.account,
        region: record.source.region,
        resources: [resourceOf(record)],
        evidence: [cite(record, ["material.AuthType", "material.Tooling", "material.CorsOpen"])],
        facts: {
          check: V034_CHECKS.endpoint,
          tooling,
          auth_type: "NONE",
          cors_open: field(record, "CorsOpen") === true,
          endpoint_h: record.resource.stable_id_h,
        },
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: ["T1190"], sources: [...SOURCES] },
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

function agentFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const candidates: EvidenceRecord[] = [];
  for (const kind of ["iam.role", "iam.user"] as const) {
    for (const r of ctx.snapshot.byKind(kind)) {
      if (
        field(r, "AgentClass") === "coding_agent" &&
        (kind === "iam.user" || field(r, "RoleClass") === "customer") &&
        field(r, "QuarantineDeleteAfter") === undefined
      )
        candidates.push(r);
    }
  }
  if (candidates.length === 0) return out;
  const index = ctx.facts.reach.iamIndex();
  for (const record of candidates.sort(byEid)) {
    const tier = privilegeOf(ctx, index, record).tier;
    if (!WRITE_TIERS.has(tier)) continue;
    const graded = ctx.facts.grade({
      ruleId: RULE_ID,
      base: "high",
      ceiling: rule.band[1],
      band: rule.band,
      basis: [
        verified("reach", "coding_agent_write_tier", tier, {
          source: record.kind,
          kind: "evidence",
          observed_at: record.observed_at,
          refs: [record.eid],
        }),
      ],
    });
    out.push(
      makeFinding(rule, ctx.clock, {
        conditionKeys: [V034_CHECKS.agent, record.eid],
        mode: "state",
        title: TITLES.AGENT_WRITE_ACCESS,
        account: record.source.account,
        region: record.source.region,
        resources: [resourceOf(record)],
        evidence: [cite(record, ["material.AgentClass"])],
        facts: {
          check: V034_CHECKS.agent,
          tier,
          principal_kind: record.kind === "iam.role" ? "role" : "user",
          principal_h: record.resource.stable_id_h,
        },
        floor: graded.floor,
        ceiling: graded.ceiling,
        attack: { attck: ["T1078.004"], sources: [...SOURCES] },
        exposure: graded.exposure,
      }),
    );
  }
  return out;
}

export const V034: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "AI and agent surface",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["medium", "high"],
  sources: [...SOURCES],
  needs: ["ai.endpoint", "iam.role", "iam.user", "iam.group", "iam.policy"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-13",
  fixtures: {
    positive: [
      "fixtures/rules/V-034/pos/open-urls-by-tooling-class.json",
      "fixtures/rules/V-034/pos/coding-agent-with-admin.json",
    ],
    negative: ["fixtures/rules/V-034/neg/iam-urls-scoped-agents-and-quarantine.json"],
    empty: ["fixtures/rules/V-034/empty/ai-surface-receipt-failed.json"],
  },
  // The endpoint receipt measures Lambda URLs only. Keep other runtimes out of the observed inventory.
  unobserved() {
    return ["ECS_AGENT_INVENTORY", "BEDROCK_AGENT_INVENTORY"].map((check) => ({
      rule_id: RULE_ID,
      check,
      check_fact: "check" as const,
      need: "ai.endpoint" as const,
      status: "ABSENT" as const,
    }));
  },
  evaluate(ctx) {
    const live = new Set(checkCoverage(V034, ctx.coverage, ctx.held).flatMap((c) => (c.evaluable ? [c.check] : [])));
    return [
      ...(live.has(V034_CHECKS.endpoint) ? endpointFindings(V034, ctx) : []),
      ...(live.has(V034_CHECKS.agent) ? agentFindings(V034, ctx) : []),
    ];
  },
  fingerprint(f): Sha256Hex {
    const ref = f.evidence[0]?.ref ?? "";
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), ref]);
  },
};
