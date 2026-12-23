import type {
  AccountId,
  ClusterName,
  EvidenceKind,
  FieldPath,
  Finding,
  KeyedHash,
  RegionOrGlobal,
  Sha256Hex,
  SourceRef,
} from "../../model/index.js";
import { fingerprintFor, ruleMajor } from "../../model/index.js";
import { auditRowAt, cite, lastCallAt, makeFinding, resourceOf } from "../build.js";
import { checkCoverage } from "../engine.js";
import { verified } from "../facts/index.js";
import type { CheckDecl, Rule, RuleCtx, RuleNeed } from "../types.js";
import { answered, auditIdentity, isDeployer, type Row, rows } from "./V-029.js";

// V-030 GitOps drift (row V-030; aws-12). Without `admission.managers` there is no GitOps identity to hold a request
// against, so the checks are unwired and UNOBSERVED, never a list of every write.
const RULE_ID = "V-030";
const VERSION = "1.0";
const SOURCES: readonly SourceRef[] = ["aws K8-12", "aws DR-02"];
const MAX_CITED = 25;
const KIND: EvidenceKind = "eksaudit.workload_write";

export const CODES = {
  WORKLOAD: "WORKLOAD_OUTSIDE_GITOPS",
  CRONJOB: "CRONJOB_OUTSIDE_GITOPS",
  WEBHOOK: "WEBHOOK_OUTSIDE_GITOPS",
} as const;
export type Code = (typeof CODES)[keyof typeof CODES];

export const TITLES: Readonly<Record<Code, string>> = {
  WORKLOAD_OUTSIDE_GITOPS: "Workload written outside the GitOps identity",
  CRONJOB_OUTSIDE_GITOPS: "Scheduled job written outside the GitOps identity",
  WEBHOOK_OUTSIDE_GITOPS: "Admission webhook written outside the GitOps identity",
};

const CODE_LIST: readonly Code[] = [CODES.WORKLOAD, CODES.CRONJOB, CODES.WEBHOOK];

export const CHECKS: readonly CheckDecl[] = CODE_LIST.map((id) => ({
  id,
  mode: "log" as const,
  needs: [KIND],
  titles: [TITLES[id]],
}));

function codeOf(resource: string | undefined): Code | null {
  switch (resource) {
    case "deployments":
    case "statefulsets":
    case "daemonsets":
    case "jobs":
      return CODES.WORKLOAD;
    case "cronjobs":
      return CODES.CRONJOB;
    case "mutatingwebhookconfigurations":
    case "validatingwebhookconfigurations":
      return CODES.WEBHOOK;
    default:
      return null;
  }
}

const FIELDS: readonly FieldPath[] = [
  "material.username_h",
  "material.identity",
  "material.verb",
  "material.resource",
  "material.subresource",
  "material.decision",
  "material.code",
  "volatile.count",
];

interface Group {
  code: Code;
  principal: string;
  account: AccountId;
  region: RegionOrGlobal;
  cluster: ClusterName | undefined;
  rows: Row[];
}

function conditionKeys(
  code: string,
  account: string,
  region: string | undefined,
  cluster: string,
  principal: string,
): string[] {
  return [code, `acct:${account}`, ...(region ? [`region:${region}`] : []), `cluster:${cluster}`, `k:${principal}`];
}

function groupRows(ctx: RuleCtx, managers: ReadonlySet<string>, live: ReadonlySet<string>): Group[] {
  const groups = new Map<string, Group>();
  for (const row of rows(ctx, KIND)) {
    const m = row.m;
    const code = codeOf(m.resource);
    if (code === null || !live.has(code) || !answered(m)) continue;
    // The control plane runs the controllers and a kubelet writes no workload: neither is a person or a pipeline.
    if (m.identity === "control_plane" || m.identity === "node" || isDeployer(m, managers)) continue;
    const r = row.record;
    const principal = m.username_h ?? "";
    const k = conditionKeys(code, r.source.account, r.source.region, r.source.cluster ?? "", principal).join("|");
    const g = groups.get(k);
    if (g === undefined)
      groups.set(k, {
        code,
        principal,
        account: r.source.account,
        region: r.source.region,
        cluster: r.source.cluster,
        rows: [row],
      });
    else g.rows.push(row);
  }
  return [...groups.values()];
}

function findingOf(rule: Rule, ctx: RuleCtx, g: Group): Finding {
  const head = g.rows[0] as Row;
  const cited = g.rows.slice(0, MAX_CITED);
  const resources = new Set(g.rows.map((r) => r.m.resource ?? ""));
  const daemonset = resources.has("daemonsets");
  const prov = {
    source: head.record.kind,
    kind: "evidence" as const,
    observed_at: head.record.observed_at,
    refs: [head.record.eid],
  };
  const elevatedFact = verified("reach", "gitops_drift_high_impact", g.code !== CODES.WORKLOAD || daemonset, prov);
  const graded = ctx.facts.grade({
    ruleId: RULE_ID,
    base: "medium",
    ceiling: "high",
    band: rule.band,
    escalate: [{ when: elevatedFact, to: "high" }],
  });
  const identity = auditIdentity(ctx, rule, g.code, g.account, g.region, g.cluster, g.principal);
  return makeFinding(rule, ctx.clock, {
    conditionKeys: identity.keys,
    mode: "log",
    title: TITLES[g.code],
    account: g.account,
    ...(g.region === "global" ? {} : { region: g.region }),
    ...(g.cluster === undefined ? {} : { cluster: g.cluster }),
    resources: [resourceOf(head.record)],
    evidence: cited.map((r) => cite(r.record, [...FIELDS])),
    facts: {
      code: g.code,
      ...identity.facts,
      cluster_key: g.cluster ?? "",
      key: g.principal,
      principal_h: g.principal,
      identity: head.m.identity ?? "other",
      requests: g.rows.reduce((n, r) => n + r.count, 0),
      rows: g.rows.length,
      rows_cited: cited.length,
      ...lastCallAt(g.rows.map((r) => auditRowAt(r.record))),
      kinds_of_object: resources.size,
      created: g.rows.some((r) => r.m.verb === "create"),
      daemonset,
    },
    floor: graded.floor,
    ceiling: graded.ceiling,
    // Graded here from what was done; the identity's privileges are V-012's.
    exposure: graded.exposure,
    attack: { attck: ["T1610", "T1053.007"], sources: [...SOURCES] },
  });
}

export const V030: Rule = {
  id: RULE_ID,
  version: VERSION,
  title: "GitOps and IaC drift",
  titles: Object.values(TITLES),
  pack: "core",
  mode: ["log"],
  band: ["medium", "high"],
  sources: [...SOURCES],
  needs: [KIND],
  checkFact: "code",
  checks: CHECKS,
  remediation: "R-01",
  fixtures: {
    positive: [
      "fixtures/rules/V-030/pos/person-writes-workloads-jobs-and-webhooks.json",
      "fixtures/rules/V-030/pos/service-account-and-daemonset.json",
    ],
    negative: ["fixtures/rules/V-030/neg/gitops-controllers-and-nodes.json"],
    empty: ["fixtures/rules/V-030/empty/eks-audit-receipt-failed.json"],
  },
  // No GitOps identity configured, nothing to hold a write against; and the hourly run never reads the classes rows.
  unwired(ctx) {
    if (ctx.run.profile !== "log" && ctx.run.admission_managers_h.length > 0) return [];
    return CODE_LIST.map((check) => ({ check, need: KIND as RuleNeed }));
  },
  evaluate(ctx) {
    if (ctx.run.profile === "log" || ctx.run.admission_managers_h.length === 0) return [];
    const live = new Set(checkCoverage(V030, ctx.coverage).flatMap((c) => (c.evaluable ? [c.check] : [])));
    const managers: ReadonlySet<string> = new Set<KeyedHash>(ctx.run.admission_managers_h);
    return groupRows(ctx, managers, live).map((g) => findingOf(V030, ctx, g));
  },
  fingerprint(f): Sha256Hex {
    return fingerprintFor(
      RULE_ID,
      ruleMajor(VERSION),
      conditionKeys(
        String(f.facts.code),
        f.account,
        f.facts.cluster_region === undefined ? undefined : (f.region ?? "global"),
        String(f.facts.cluster_key ?? ""),
        String(f.facts.key ?? ""),
      ),
    );
  },
};
