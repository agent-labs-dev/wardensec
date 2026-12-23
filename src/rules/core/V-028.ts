import { z } from "zod";
import type { EvidenceRecord, Facts, FieldPath, KeyedHash } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { verified } from "../facts/index.js";
import { type CheckDecl, type Rule, type RuleCtx, stateCoverage, stateSnapshot } from "../types.js";

// V-028 Identity Center principals and assignments (row V-028; aws ID-14). What the rule does not do: it never names a
// user, a group or a permission set in a finding (the identity store's names and addresses are outside the read
// boundary on purpose; a name is an untrusted handle at most).
const RULE_ID = "V-028";
const VERSION = "1.0";
const SOURCES = ["aws ID-14"] as const;
// AdministratorAccess in every partition (aws, aws-us-gov, aws-cn, and the isolated ones).
const ADMIN_POLICY = /^arn:aws[a-z-]*:iam::aws:policy\/AdministratorAccess$/;
// A session longer than this (eight hours) on an administrator set is long. The service default is one hour and the
// limit twelve.
export const LONG_SESSION_SECONDS = 8 * 3600;

export const TITLES = {
  ADMIN_TO_USER: "Administrator access is assigned to an individual user",
  ADMIN_IN_MANAGEMENT: "Administrator access is assigned in the Identity Center management account",
  LONG_ADMIN_SESSION: "Administrator permission set keeps sessions open for more than eight hours",
} as const;
type Code = keyof typeof TITLES;

const CHECK: Readonly<Record<Code, string>> = {
  ADMIN_TO_USER: "admin_to_user",
  ADMIN_IN_MANAGEMENT: "admin_in_management",
  LONG_ADMIN_SESSION: "long_admin_session",
};

const CHECKS: readonly CheckDecl[] = [
  {
    id: CHECK.ADMIN_TO_USER,
    mode: "state",
    needs: ["identitycenter.assignment", "identitycenter.permission_policies"],
    titles: [TITLES.ADMIN_TO_USER],
  },
  {
    id: CHECK.ADMIN_IN_MANAGEMENT,
    mode: "state",
    needs: ["identitycenter.assignment", "identitycenter.permission_policies", "identitycenter.instance"],
    titles: [TITLES.ADMIN_IN_MANAGEMENT],
  },
  {
    id: CHECK.LONG_ADMIN_SESSION,
    mode: "state",
    needs: ["identitycenter.permission_set", "identitycenter.permission_policies"],
    titles: [TITLES.LONG_ADMIN_SESSION],
  },
];

export const FLOOR = {
  ADMIN_TO_USER: "high",
  ADMIN_IN_MANAGEMENT: "high",
  LONG_ADMIN_SESSION: "medium",
} as const satisfies Record<Code, string>;

const Policies = z.looseObject({
  permissionSetArn_h: z.string().optional(),
  managedPolicies: z.array(z.string()).optional(),
  inlineAdmin: z.boolean().optional(),
});
const SetMaterial = z.looseObject({
  permissionSetArn_h: z.string().optional(),
  sessionDurationSeconds: z.number().optional(),
});
const Assignment = z.looseObject({
  accountId: z.string().optional(),
  permissionSetArn_h: z.string().optional(),
  principalType: z.string().optional(),
});
const Instance = z.looseObject({ ownerAccountId: z.string().optional() });

function usable(ctx: RuleCtx): boolean {
  return stateCoverage(ctx)
    .receiptsFor("identity-center")
    .some((r) => r.status === "OK" || r.status === "PARTIAL");
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

// The permission sets that grant administrator, by the keyed ARN every kind carries, and the page that proved it.
function adminSets(ctx: RuleCtx): Map<KeyedHash, EvidenceRecord> {
  const out = new Map<KeyedHash, EvidenceRecord>();
  for (const record of [...stateSnapshot(ctx).byKind("identitycenter.permission_policies")].sort(byEid)) {
    const p = Policies.safeParse(record.material);
    if (!p.success || p.data.permissionSetArn_h === undefined) continue;
    if (p.data.inlineAdmin === true || p.data.managedPolicies?.some((arn) => ADMIN_POLICY.test(arn)) === true) {
      out.set(p.data.permissionSetArn_h as KeyedHash, record);
    }
  }
  return out;
}

function finding(
  rule: Rule,
  ctx: RuleCtx,
  code: Code,
  record: EvidenceRecord,
  fields: FieldPath[],
  facts: Facts,
  proof: EvidenceRecord,
) {
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: FLOOR[code],
    ceiling: rule.band[1],
    band: rule.band,
    basis: [
      verified("ownership", `identitycenter_${CHECK[code]}`, true, {
        source: record.kind === proof.kind ? record.kind : `${record.kind}+${proof.kind}`,
        kind: "evidence",
        observed_at: record.observed_at,
        refs: [record.eid, proof.eid],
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
    evidence: [cite(record, fields), cite(proof, ["material.managedPolicies", "material.inlineAdmin"])],
    facts: { check: CHECK[code], ...facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: ["T1098.003", "T1078.004"], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

function evaluate(rule: Rule, ctx: RuleCtx) {
  const admins = adminSets(ctx);
  if (admins.size === 0) return [];
  const owners = new Set<string>();
  for (const i of stateSnapshot(ctx).byKind("identitycenter.instance")) {
    const m = Instance.safeParse(i.material);
    if (m.success && m.data.ownerAccountId !== undefined) owners.add(m.data.ownerAccountId);
  }
  const out = [];
  for (const record of [...stateSnapshot(ctx).byKind("identitycenter.assignment")].sort(byEid)) {
    const a = Assignment.safeParse(record.material);
    if (!a.success || a.data.permissionSetArn_h === undefined) continue;
    const proof = admins.get(a.data.permissionSetArn_h as KeyedHash);
    if (proof === undefined) continue;
    if (a.data.principalType === "USER") {
      out.push(
        finding(
          rule,
          ctx,
          "ADMIN_TO_USER",
          record,
          ["material.principalType", "material.permissionSetArn_h"],
          { account_id: a.data.accountId ?? "unknown" },
          proof,
        ),
      );
    }
    if (a.data.accountId !== undefined && owners.has(a.data.accountId)) {
      out.push(
        finding(
          rule,
          ctx,
          "ADMIN_IN_MANAGEMENT",
          record,
          ["material.accountId", "material.permissionSetArn_h"],
          { principal_type: a.data.principalType ?? "unknown" },
          proof,
        ),
      );
    }
  }
  for (const record of [...stateSnapshot(ctx).byKind("identitycenter.permission_set")].sort(byEid)) {
    const s = SetMaterial.safeParse(record.material);
    if (!s.success || s.data.permissionSetArn_h === undefined || s.data.sessionDurationSeconds === undefined) continue;
    const proof = admins.get(s.data.permissionSetArn_h as KeyedHash);
    if (proof === undefined || s.data.sessionDurationSeconds <= LONG_SESSION_SECONDS) continue;
    out.push(
      finding(
        rule,
        ctx,
        "LONG_ADMIN_SESSION",
        record,
        ["material.sessionDurationSeconds"],
        { session_hours: Math.round(s.data.sessionDurationSeconds / 3600) },
        proof,
      ),
    );
  }
  return out;
}

export const V028: Rule = {
  thresholds: { long_session_seconds: LONG_SESSION_SECONDS },
  id: RULE_ID,
  version: VERSION,
  title: "Identity Center principals and assignments",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["medium", "high"],
  sources: [...SOURCES],
  needs: [
    "identitycenter.instance",
    "identitycenter.permission_set",
    "identitycenter.permission_policies",
    "identitycenter.assignment",
  ],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-05",
  fixtures: {
    positive: [
      "fixtures/rules/V-028/pos/admin-to-user-in-management-account.json",
      "fixtures/rules/V-028/pos/inline-admin-long-session.json",
    ],
    negative: ["fixtures/rules/V-028/neg/groups-scoped-sets-and-short-sessions.json"],
    empty: ["fixtures/rules/V-028/empty/identity-center-receipt-failed.json"],
  },
  evaluate(ctx) {
    if (!usable(ctx)) return [];
    return evaluate(V028, ctx);
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
