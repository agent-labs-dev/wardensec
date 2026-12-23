import { z } from "zod";
import type { EvidenceRecord, Facts, FieldPath, Finding, KeyedHash } from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { cite, makeFinding, resourceOf } from "../build.js";
import { isVerified, verified } from "../facts/index.js";
import { administratorGrants, profileOf } from "../iam/privilege.js";
import { type CheckDecl, type Rule, type RuleCtx, stateCoverage, stateSnapshot } from "../types.js";

// V-033 CI/CD identity and project surface (row V-033; aws SP-01).
const RULE_ID = "V-033";
const VERSION = "1.0";
const SOURCES = ["aws SP-01"] as const;
const MAX_CITATIONS = 25;
const STATIC_AUTH: ReadonlySet<string> = new Set(["BASIC_AUTH", "PERSONAL_ACCESS_TOKEN"]);

export const TITLES = {
  ROLE_ADMIN: "Build project runs as an administrator role",
  WEBHOOK_OPEN: "Build project starts from pull requests anyone can open",
  PROJECT_PUBLIC: "Build project is readable by anyone",
  PLAINTEXT_SECRET: "Build project holds secret-named variables in plaintext",
  STATIC_CREDENTIAL: "Source-provider credential is a long-lived token",
} as const;
type Code = keyof typeof TITLES;

const CHECK: Readonly<Record<Code, string>> = {
  ROLE_ADMIN: "role_admin",
  WEBHOOK_OPEN: "webhook_open",
  PROJECT_PUBLIC: "project_public",
  PLAINTEXT_SECRET: "plaintext_secret",
  STATIC_CREDENTIAL: "static_credential",
};

const CHECKS: readonly CheckDecl[] = [
  { id: CHECK.ROLE_ADMIN, mode: "state", needs: ["cicd.project", "iam.role"], titles: [TITLES.ROLE_ADMIN] },
  {
    id: CHECK.WEBHOOK_OPEN,
    mode: "state",
    needs: ["cicd.project"],
    optional: ["iam.role"],
    titles: [TITLES.WEBHOOK_OPEN],
  },
  { id: CHECK.PROJECT_PUBLIC, mode: "state", needs: ["cicd.project"], titles: [TITLES.PROJECT_PUBLIC] },
  { id: CHECK.PLAINTEXT_SECRET, mode: "state", needs: ["cicd.project"], titles: [TITLES.PLAINTEXT_SECRET] },
  {
    id: CHECK.STATIC_CREDENTIAL,
    mode: "state",
    needs: ["cicd.source_credential"],
    titles: [TITLES.STATIC_CREDENTIAL],
  },
];

const FLOOR = {
  ROLE_ADMIN: "high",
  WEBHOOK_OPEN: "high",
  PROJECT_PUBLIC: "high",
  PLAINTEXT_SECRET: "medium",
  STATIC_CREDENTIAL: "medium",
} as const satisfies Record<Code, string>;

const ProjectMaterial = z.looseObject({
  serviceRole_h: z.string().optional(),
  sourceType: z.string().optional(),
  privilegedMode: z.boolean().optional(),
  visibility: z.string().optional(),
  envSecretNamed: z.number().optional(),
  webhook: z.boolean().optional(),
  webhookEvents: z.array(z.string()).optional(),
  webhookUntrustedEvents: z.boolean().optional(),
  webhookActorGated: z.boolean().optional(),
});
const CredentialMaterial = z.looseObject({ serverType: z.string().optional(), authType: z.string().optional() });

function usable(ctx: RuleCtx, collector: "cicd-identity" | "iam"): boolean {
  return stateCoverage(ctx)
    .receiptsFor(collector)
    .some((r) => r.status === "OK" || r.status === "PARTIAL");
}

function byEid(a: EvidenceRecord, b: EvidenceRecord): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

function finding(rule: Rule, ctx: RuleCtx, code: Code, record: EvidenceRecord, fields: FieldPath[], facts: Facts) {
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: FLOOR[code],
    ceiling: rule.band[1],
    band: rule.band,
    internet: ctx.facts.reach.internet(
      code === "PROJECT_PUBLIC" || code === "WEBHOOK_OPEN",
      record.kind,
      record.observed_at,
      [record.eid],
    ),
    basis: [
      verified("reach", `cicd_${CHECK[code]}`, true, {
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
    attack: { attck: ["T1195.002", "T1078.004"], sources: [...SOURCES] },
    exposure: graded.exposure,
  });
}

// The roles of the IAM snapshot by the keyed ARN a project names its service role by, and which of them are
// administrators in V-010's reading.
function adminRoles(ctx: RuleCtx): Map<KeyedHash, EvidenceRecord> | null {
  if (!usable(ctx, "iam")) return null;
  const out = new Map<KeyedHash, EvidenceRecord>();
  const all = new Map<KeyedHash, true>();
  for (const role of stateSnapshot(ctx).byKind("iam.role")) {
    const arnH = (role.material as { Arn_h?: unknown }).Arn_h;
    if (typeof arnH !== "string") continue;
    all.set(arnH as KeyedHash, true);
    const pFact = ctx.facts.reach.principal(role);
    if (!isVerified(pFact)) continue;
    const pr = profileOf(pFact.value);
    if (administratorGrants(pr).length > 0) {
      out.set(arnH as KeyedHash, role);
    }
  }
  return out;
}

function projectFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  const admins = adminRoles(ctx);
  for (const record of [...stateSnapshot(ctx).byKind("cicd.project")].sort(byEid)) {
    const parsed = ProjectMaterial.safeParse(record.material);
    if (!parsed.success) continue;
    const m = parsed.data;
    const role = m.serviceRole_h === undefined ? undefined : admins?.get(m.serviceRole_h as KeyedHash);
    if (role !== undefined) {
      out.push({
        ...finding(rule, ctx, "ROLE_ADMIN", record, ["material.serviceRole_h"], {
          privileged_mode: m.privilegedMode === true,
          webhook: m.webhook === true,
          source_type: m.sourceType ?? "unknown",
        }),
        evidence: [cite(record, ["material.serviceRole_h"]), cite(role, ["material.Arn_h"])],
      });
    }
    if (m.webhookUntrustedEvents === true && m.webhookActorGated !== true) {
      out.push(
        finding(rule, ctx, "WEBHOOK_OPEN", record, ["material.webhookUntrustedEvents", "material.webhookActorGated"], {
          events: m.webhookEvents?.length ?? 0,
          privileged_mode: m.privilegedMode === true,
          role_admin: role !== undefined,
          source_type: m.sourceType ?? "unknown",
        }),
      );
    }
    if (m.visibility === "PUBLIC_READ") {
      out.push(finding(rule, ctx, "PROJECT_PUBLIC", record, ["material.visibility"], { public: true }));
    }
    if ((m.envSecretNamed ?? 0) > 0) {
      out.push(
        finding(rule, ctx, "PLAINTEXT_SECRET", record, ["material.envSecretNamed"], {
          variables: m.envSecretNamed ?? 0,
        }),
      );
    }
  }
  return out;
}

function credentialFindings(rule: Rule, ctx: RuleCtx): Finding[] {
  const out: Finding[] = [];
  for (const record of [...stateSnapshot(ctx).byKind("cicd.source_credential")].sort(byEid)) {
    const parsed = CredentialMaterial.safeParse(record.material);
    if (!parsed.success || parsed.data.authType === undefined || !STATIC_AUTH.has(parsed.data.authType)) continue;
    out.push(
      finding(rule, ctx, "STATIC_CREDENTIAL", record, ["material.authType"], {
        auth_type: parsed.data.authType,
        server_type: parsed.data.serverType ?? "unknown",
      }),
    );
  }
  return out;
}

export const V033: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "CI/CD identity and project surface",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["state"],
  band: ["medium", "high"],
  sources: [...SOURCES],
  needs: ["cicd.project", "cicd.source_credential", "iam.role"],
  checkFact: "check",
  checks: CHECKS,
  remediation: "R-08",
  fixtures: {
    positive: [
      "fixtures/rules/V-033/pos/admin-role-open-webhook-public-project.json",
      "fixtures/rules/V-033/pos/plaintext-secret-and-token-credential.json",
    ],
    negative: ["fixtures/rules/V-033/neg/gated-scoped-private-and-oauth.json"],
    empty: ["fixtures/rules/V-033/empty/cicd-identity-receipt-failed.json"],
  },
  evaluate(ctx) {
    if (!usable(ctx, "cicd-identity")) return [];
    return [...projectFindings(V033, ctx), ...credentialFindings(V033, ctx)];
  },
  fingerprint(f) {
    return fingerprintFor(RULE_ID, ruleMajor(VERSION), [String(f.facts.check), f.evidence[0]?.ref ?? ""]);
  },
};
