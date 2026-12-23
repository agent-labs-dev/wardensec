import { z } from "zod";
import type { CognitoPool } from "../../model/config.js";
import type { EvidenceRecord, FieldPath, Finding, Sev } from "../../model/index.js";
import { eidFor, fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { isVerifiedTrue } from "../facts/index.js";
import { type CheckDecl, type Rule, type RuleCtx, stateSnapshot } from "../types.js";

// V-020 Cognito posture and abuse, the state half (the cognito pack). Every discriminator is an enum, a boolean or a
// count: a pool name, client id or user never reaches a record (I5).
const RULE_ID = "V-020";
const VERSION = "1.0";
const SOURCES = ["attck T1078.004", "attck T1136.003"] as const;
export const MIN_PASSWORD = 8;

export const TITLES = {
  signup_open: "User pool lets anyone sign up without verifying who they are",
  mfa_off: "User pool offers no second factor",
  password_weak: "User pool accepts short passwords",
  client_password_flow: "App client lets the password be sent to the service",
  client_enumeration: "App client tells a caller which users exist",
} as const;
export type CheckId = keyof typeof TITLES;

const IDS = Object.keys(TITLES) as CheckId[];

const CHECKS: readonly CheckDecl[] = IDS.map((id) => ({
  id,
  mode: "state" as const,
  needs: ["cognito.pool" as const],
  titles: [TITLES[id]],
}));

const ClientMaterial = z.looseObject({
  secretSet: z.boolean().optional(),
  passwordFlow: z.boolean().optional(),
  passwordFlows: z.array(z.string()).optional(),
  preventUserExistenceErrors: z.string().optional(),
});
const PoolMaterial = z.looseObject({
  mfaConfiguration: z.string().optional(),
  selfSignup: z.boolean().optional(),
  autoVerifiedAttributes: z.number().optional(),
  passwordMinLength: z.number().optional(),
  clientsRead: z.boolean().optional(),
  clients: z.array(ClientMaterial).optional(),
});
type Pool = z.infer<typeof PoolMaterial>;

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

interface Hit {
  check: CheckId;
  floor: Sev;
  fields: FieldPath[];
  facts: Record<string, string | number | boolean>;
  internet?: boolean;
}

function hits(m: Pool, expected?: CognitoPool): Hit[] {
  const out: Hit[] = [];
  const open = m.selfSignup === true;
  const mfaOff = m.mfaConfiguration === "OFF";
  if (open && expected?.self_signup !== true && m.autoVerifiedAttributes === 0) {
    out.push({
      check: "signup_open",
      floor: mfaOff ? "high" : "medium",
      fields: ["material.selfSignup", "material.autoVerifiedAttributes", "material.mfaConfiguration"],
      facts: { mfa_off: mfaOff },
      internet: true,
    });
  }
  if (mfaOff) {
    out.push({
      check: "mfa_off",
      floor: open ? "medium" : "low",
      fields: ["material.mfaConfiguration", "material.selfSignup"],
      facts: { self_signup: open },
    });
  }
  if (m.passwordMinLength !== undefined && m.passwordMinLength < MIN_PASSWORD) {
    out.push({
      check: "password_weak",
      floor: "low",
      fields: ["material.passwordMinLength"],
      facts: { min_length: m.passwordMinLength },
    });
  }
  if (m.clientsRead === true) {
    const clients = m.clients ?? [];
    // A legacy observation without the grant names cannot prove a match.
    const flow = clients.filter(
      (c) =>
        c.passwordFlow === true &&
        (!c.passwordFlows?.length || c.passwordFlows.some((f) => !expected?.auth_flows.includes(f))),
    );
    if (flow.length > 0) {
      out.push({
        check: "client_password_flow",
        floor: "low",
        fields: ["material.clients[].passwordFlow", "material.clients[].secretSet"],
        facts: {
          clients: flow.length,
          public_clients: flow.filter((c) => c.secretSet !== true).length,
        },
      });
    }
    const leaky = clients.filter((c) => c.preventUserExistenceErrors !== "ENABLED");
    if (leaky.length > 0) {
      out.push({
        check: "client_enumeration",
        floor: "low",
        fields: ["material.clients[].preventUserExistenceErrors"],
        facts: { clients: leaky.length },
      });
    }
  }
  return out;
}

function evaluatePools(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of [...stateSnapshot(ctx).byKind("cognito.pool")].sort(byEid)) {
    const usable = ctx.facts.environment.evidenceUsable(record);
    if (!isVerifiedTrue(usable)) continue;
    const parsed = PoolMaterial.safeParse(record.material);
    if (!parsed.success) continue;
    // Evidence retains the id of the pool ARN, never the pool name or raw id.
    const { account, region } = record.source;
    const pools = ctx.policy.policy.cognito.pools;
    const poolId = Object.keys(pools).find(
      (id) =>
        id.startsWith(`${region}_`) &&
        eidFor("cognito.pool", account, region, `arn:aws:cognito-idp:${region}:${account}:userpool/${id}`) ===
          record.eid,
    );
    for (const hit of hits(parsed.data, poolId === undefined ? undefined : pools[poolId])) {
      const graded = ctx.facts.grade({
        ruleId: rule.id,
        base: hit.floor,
        ceiling: rule.band[1],
        band: rule.band,
        internet: ctx.facts.reach.internet(hit.internet === true, record.kind, record.observed_at, [record.eid]),
        basis: [usable],
      });
      out.push(
        makeFinding(rule, ctx.clock, {
          conditionKeys: [hit.check, record.eid],
          mode: "state",
          title: TITLES[hit.check],
          account: record.source.account,
          region: record.source.region,
          resources: [resourceOf(record)],
          evidence: [cite(record, hit.fields)],
          facts: { check: hit.check, ...hit.facts },
          floor: graded.floor,
          ceiling: graded.ceiling,
          attack: { attck: ["T1078.004", "T1136.003"], sources: [...SOURCES] },
          exposure: graded.exposure,
        }),
      );
    }
  }
  return out;
}

export const V020: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "Cognito posture and abuse",
  titles: Object.values(TITLES),
  pack: "cognito",
  mode: ["state"],
  band: ["low", "high"],
  sources: [...SOURCES],
  needs: ["cognito.pool"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-14",
  fixtures: {
    positive: [
      "fixtures/rules/V-020/pos/open-signup-no-second-factor.json",
      "fixtures/rules/V-020/pos/weak-password-and-leaky-clients.json",
    ],
    negative: ["fixtures/rules/V-020/neg/admin-only-verified-and-hardened.json"],
    empty: ["fixtures/rules/V-020/empty/cognito-receipt-failed.json"],
  },
  evaluate(ctx) {
    return evaluatePools(V020, ctx);
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
