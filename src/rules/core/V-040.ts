import { z } from "zod";
import type { EvidenceRecord, Facts, FieldPath, Finding } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { verified, verifiedValue } from "../facts/index.js";
import { type CheckDecl, type Rule, type RuleCtx, stateCoverage, stateSnapshot } from "../types.js";

// V-040 Application token stores and plaintext recovery secrets (row V-040; aws SC-07, SC-08).
const RULE_ID = "V-040";
const VERSION = "1.0";
const SOURCES = ["aws SC-07", "aws SC-08"] as const;
const MAX_CITATIONS = 25;
export const STALE_DAYS = 365;
const PLAINTEXT_TYPES: ReadonlySet<string> = new Set(["String", "StringList"]);

export const TITLES = {
  PLAINTEXT_RECOVERY: "Recovery secret stored as a plain-text parameter",
  PLAINTEXT_SECRET: "Secret stored as a plain-text parameter",
  TOKEN_NO_EXPIRY: "Application token parameter has no expiry and has not changed in a year",
  SECRET_TOKEN_UNROTATED: "Application token secret is never rotated and has not changed in a year",
} as const;
type Code = keyof typeof TITLES;

const CHECK: Readonly<Record<Code, string>> = {
  PLAINTEXT_RECOVERY: "plaintext_recovery",
  PLAINTEXT_SECRET: "plaintext_secret",
  TOKEN_NO_EXPIRY: "token_no_expiry",
  SECRET_TOKEN_UNROTATED: "secret_token_unrotated",
};

const CHECKS: readonly CheckDecl[] = [
  { id: CHECK.PLAINTEXT_RECOVERY, mode: "state", needs: ["ssm.parameter"], titles: [TITLES.PLAINTEXT_RECOVERY] },
  { id: CHECK.PLAINTEXT_SECRET, mode: "state", needs: ["ssm.parameter"], titles: [TITLES.PLAINTEXT_SECRET] },
  { id: CHECK.TOKEN_NO_EXPIRY, mode: "state", needs: ["ssm.parameter"], titles: [TITLES.TOKEN_NO_EXPIRY] },
  {
    id: CHECK.SECRET_TOKEN_UNROTATED,
    mode: "state",
    needs: ["secretsmanager.secret"],
    titles: [TITLES.SECRET_TOKEN_UNROTATED],
  },
];

const FLOOR = {
  PLAINTEXT_RECOVERY: "critical",
  PLAINTEXT_SECRET: "high",
  TOKEN_NO_EXPIRY: "high",
  SECRET_TOKEN_UNROTATED: "high",
} as const satisfies Record<Code, string>;

const ParameterMaterial = z.looseObject({
  Type: z.string().optional(),
  Tier: z.string().optional(),
  SecretNamed: z.boolean().optional(),
  TokenNamed: z.boolean().optional(),
  RecoveryNamed: z.boolean().optional(),
  HasExpiration: z.boolean().optional(),
});
const ParameterVolatile = z.looseObject({ LastModifiedDate: z.string().optional() });
const SecretMaterial = z.looseObject({
  TokenNamed: z.boolean().optional(),
  RotationEnabled: z.boolean().optional(),
  ServiceManaged: z.boolean().optional(),
  Replica: z.boolean().optional(),
});
const SecretVolatile = z.looseObject({ LastChangedDate: z.string().optional() });

function usable(ctx: RuleCtx, collector: "ssm-parameters" | "secretsmanager"): boolean {
  return stateCoverage(ctx)
    .receiptsFor(collector)
    .some((r) => r.status === "OK" || r.status === "PARTIAL");
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

// Whole days since an ISO time, or null when it is missing or unreadable (no proof of age is no finding).
function ageDays(ctx: RuleCtx, iso: string | undefined): number | null {
  return verifiedValue(ctx.facts.use.ageDays(iso), null);
}

function finding(rule: Rule, ctx: RuleCtx, code: Code, record: EvidenceRecord, fields: FieldPath[], facts: Facts) {
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: FLOOR[code],
    ceiling: rule.band[1],
    band: rule.band,
    basis: [
      verified("use", `token_store_${CHECK[code]}`, true, {
        source: record.kind,
        kind: "evidence",
        observed_at: record.observed_at,
        refs: [record.eid],
      }),
    ],
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: [CHECK[code], record.eid],
    mode: "state",
    title: TITLES[code],
    account: record.source.account,
    region: record.source.region,
    resources: [resourceOf(record)],
    evidence: [cite(record, fields.slice(0, MAX_CITATIONS))],
    facts: { check: CHECK[code], ...facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1552", "T1528"], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

function parameterFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of [...stateSnapshot(ctx).byKind("ssm.parameter")].sort(byEid)) {
    const m = ParameterMaterial.safeParse(record.material);
    if (!m.success) continue;
    const p = m.data;
    const type = p.Type ?? "unknown";
    if (PLAINTEXT_TYPES.has(type) && p.RecoveryNamed === true) {
      out.push(finding(rule, ctx, "PLAINTEXT_RECOVERY", record, ["material.Type", "material.RecoveryNamed"], { type }));
      continue;
    }
    if (PLAINTEXT_TYPES.has(type) && p.SecretNamed === true) {
      out.push(finding(rule, ctx, "PLAINTEXT_SECRET", record, ["material.Type", "material.SecretNamed"], { type }));
      continue;
    }
    if (p.TokenNamed !== true || p.HasExpiration !== false) continue;
    const v = ParameterVolatile.safeParse(record.volatile);
    const age = ageDays(ctx, v.success ? v.data.LastModifiedDate : undefined);
    if (age === null || age < STALE_DAYS) continue;
    out.push(
      finding(rule, ctx, "TOKEN_NO_EXPIRY", record, ["material.TokenNamed", "material.HasExpiration"], {
        type,
        tier: p.Tier ?? "unknown",
        age_days: age,
      }),
    );
  }
  return out;
}

function secretFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of [...stateSnapshot(ctx).byKind("secretsmanager.secret")].sort(byEid)) {
    const m = SecretMaterial.safeParse(record.material);
    if (!m.success) continue;
    const s = m.data;
    if (s.TokenNamed !== true || s.RotationEnabled !== false || s.ServiceManaged === true || s.Replica === true)
      continue;
    const v = SecretVolatile.safeParse(record.volatile);
    const age = ageDays(ctx, v.success ? v.data.LastChangedDate : undefined);
    if (age === null || age < STALE_DAYS) continue;
    out.push(
      finding(rule, ctx, "SECRET_TOKEN_UNROTATED", record, ["material.TokenNamed", "material.RotationEnabled"], {
        age_days: age,
      }),
    );
  }
  return out;
}

export const V040: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Application token stores and plaintext recovery secrets",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["high", "critical"],
  sources: [...SOURCES],
  needs: ["ssm.parameter", "secretsmanager.secret"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-04",
  fixtures: {
    positive: [
      "fixtures/rules/V-040/pos/plaintext-recovery-and-secret-parameters.json",
      "fixtures/rules/V-040/pos/stale-token-parameter-and-secret.json",
    ],
    negative: ["fixtures/rules/V-040/neg/secure-rotated-recent-and-managed.json"],
    empty: ["fixtures/rules/V-040/empty/secret-stores-receipts-failed.json"],
  },
  evaluate(ctx) {
    return [
      ...(usable(ctx, "ssm-parameters") ? parameterFindings(V040, ctx) : []),
      ...(usable(ctx, "secretsmanager") ? secretFindings(V040, ctx) : []),
    ];
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
