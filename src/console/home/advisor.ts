// The home page's advisor (item 7): AWS features that would let Warden see or act more, each with what it adds and
// its price.

import type { FoldState } from "../../authority/kernel/fold.js";
import type { Finding } from "../../model/index.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import type { CheckId } from "../../rules/core/V-002.js";
import { v002CheckFacts } from "../../rules/finding-checks.js";
import { OPEN_STATES } from "../../run/digest.js";
import { money as usd } from "./costs.js";

export type AdvisorState = "on" | "partial" | "off" | "unknown";

export interface AdvisorFeature {
  id: string;
  title: string;
  adds: string;
  price: string;
  enable: string;
  // The scan verdict or read that decides the row's state, or that none does.
  basis: string;
}

/** Setup's PRICES.logsPerGb and PRICES.eventBridgeCrossAccountPerMillion: us-east-1 list. */
export const ADVISOR_PRICES = {
  logsPerGb: 0.5,
  eventBridgeCrossAccountPerMillion: 1,
} as const;

export const ADVISOR_FEATURES: readonly AdvisorFeature[] = Object.freeze([
  {
    id: "org-trail",
    title: "An organization trail",
    adds: "Every account's management events in one trail, so a key that moves into a new account is still seen and a stopped member trail is noticed.",
    price: "No charge for the first copy of management events; $2.00 per 100,000 events for a further copy.",
    enable: "In the management account, create a CloudTrail trail for the organization, all regions.",
    basis:
      "The scan reads every trail it can see; its trail check turns this Off when no trail covers the organization in every Region or the trail is not logging.",
  },
  {
    id: "data-events",
    title: "CloudTrail data events on S3 and Lambda",
    adds: "Object reads and writes and function invocations, so exfiltration from a bucket and use of a function are evidence, not inference.",
    price: "$0.10 per 100,000 data events; scope it to sensitive buckets to bound it.",
    enable: "Add data event selectors to your trail for the buckets and functions that hold what matters.",
    basis:
      "The scan compares each trail's data event selectors with the buckets marked sensitive; a finding names each bucket whose objects are not recorded.",
  },
  {
    id: "eks-audit",
    title: "EKS audit logs on every cluster",
    adds: "Who did what inside each cluster, so a pod that borrows a role is tied to the workload and the person behind it.",
    price: `${usd(ADVISOR_PRICES.logsPerGb)} per GB ingested into CloudWatch Logs, plus storage; busy clusters write several GB a month.`,
    enable: "Turn on the audit log type in each cluster's logging configuration.",
    basis:
      "The scan reads each cluster's logging configuration; its logging check turns this Off when the audit log type is off.",
  },
  {
    id: "vpc-flow-logs",
    title: "VPC flow logs",
    adds: "Which addresses your workloads talked to, so data leaving the network and a beacon to an unknown host are seen.",
    price: `From ${usd(ADVISOR_PRICES.logsPerGb)} per GB into CloudWatch Logs, or less delivered to S3.`,
    enable: "Create a flow log on each VPC that runs workloads, to S3 or CloudWatch Logs.",
    basis: "No scan check judges whether a VPC has a flow log.",
  },
  {
    id: "guardduty-runtime",
    title: "GuardDuty runtime monitoring, as a second source",
    adds: "A second, independent view of process and network activity on nodes and containers, which Warden cites beside its own.",
    price: "$1.50 per vCPU a month for the first 500 vCPUs monitored, less beyond.",
    enable: "Turn on Runtime Monitoring in GuardDuty for EKS, ECS and EC2 in each region you use.",
    basis:
      "The scan reads each Region's GuardDuty detector and its protection features; their findings say where one is absent or disabled.",
  },
  {
    id: "bedrock-access",
    title: "Bedrock model access per role",
    adds: "The agents: triage within seconds, investigation of active cases, the checked narrative and the chat. Without it Warden runs on fixed rules only.",
    price:
      "No charge to enable; calls are billed per token at the model's list price, held under the agents' daily ceilings.",
    enable: "Request access to the pinned models in the Bedrock console of the hub's region.",
    basis: "No scan check reads model access.",
  },
  {
    id: "recon-rule",
    title: "Forward selected management reads",
    adds: "Sends ten selected management reads, including lists of roles, keys and buckets, to Watch when a logging trail covers them.",
    price: `No charge for rules on AWS service events; ${usd(ADVISOR_PRICES.eventBridgeCrossAccountPerMillion)} per million events sent across accounts.`,
    enable:
      "After reviewing costs, sign a change to Selected management reads in Install Parameters. Warden applies the approval in the home Region and to checks that run across Regions. Other Regions need an enrolled forwarder.",
    basis: "No scan check reads it; the signed setting is under Install Parameters.",
  },
  {
    id: "cost-tag",
    title: "The cost allocation tag",
    adds: "What the install was actually billed, beside its list-price estimate on Footprint.",
    price: "No charge.",
    enable: "Activate the wardensec cost allocation tag in the Billing console of the management account.",
    basis: "No scan check reads whether the cost allocation tag is active.",
  },
]);

// What the read role reads, by the ids a source reports, folded onto the advisor's rows. An id not listed is ignored.
const FOLD: Readonly<Record<string, string>> = {
  "bedrock-lead": "bedrock-access",
  "bedrock-triage": "bedrock-access",
  "bedrock-hunt": "bedrock-access",
  "bedrock-refuter": "bedrock-access",
  "s3-data-events": "data-events",
  "lambda-data-events": "data-events",
};

const ORDER: Readonly<Record<AdvisorState, number>> = {
  off: 0,
  partial: 1,
  unknown: 2,
  on: 3,
};

export interface AdvisorRow extends AdvisorFeature {
  state: AdvisorState;
  finding?: { fid: string; title: string };
}

export type AdvisorFinding = Pick<Finding, "finding_id" | "rule_id" | "facts">;

const OFF_CHECKS: Readonly<Partial<Record<CheckId, string>>> = {
  org_trail: "org-trail",
  trail_logging: "org-trail",
  eks_audit_logging: "eks-audit",
};
const FACT_CHECKS: Readonly<Partial<Record<CheckId, string>>> = {
  trail_data_events: "data-events",
  gd_detector_absent: "guardduty-runtime",
  gd_disabled: "guardduty-runtime",
  gd_feature_off: "guardduty-runtime",
};

const READ: Readonly<Record<string, { collectors: readonly string[]; checks: ReadonlySet<CheckId> }>> = {
  "org-trail": {
    collectors: ["orgs", "cloudtrail-posture"],
    checks: new Set<CheckId>(["org_trail", "org_trail_unobserved", "trail_logging", "trail_coverage_unobserved"]),
  },
  "eks-audit": {
    collectors: ["eks"],
    checks: new Set<CheckId>(["eks_audit_logging", "eks_logging_unobserved"]),
  },
  "guardduty-runtime": {
    collectors: ["guardduty"],
    checks: new Set<CheckId>(["gd_detector_absent", "gd_disabled", "gd_feature_off"]),
  },
};

const AGENT_CHECK = /"- check = ([a-z_]+)(?: - |")/;
const AGENT_ORG_TRAIL = /"- organization_trail = (true|false)(?: - |")/;

function v002CheckOf(
  f: DashboardInput["findings"][number],
  byFid: ReadonlyMap<string, AdvisorFinding>,
): { readonly check: CheckId; readonly organizationTrail: boolean } | null {
  if (f.rule_id !== "V-002") return null;
  const saved = byFid.get(f.fid);
  if (saved !== undefined) {
    const facts = v002CheckFacts(saved);
    return facts === null ? null : { check: facts.check as CheckId, organizationTrail: facts.organizationTrail };
  }
  const check = typeof f.agent === "string" ? AGENT_CHECK.exec(f.agent)?.[1] : undefined;
  if (check === undefined) return null;
  const org = typeof f.agent === "string" ? AGENT_ORG_TRAIL.exec(f.agent)?.[1] : undefined;
  return { check: check as CheckId, organizationTrail: org === "true" };
}

function countsForOrgTrail(c: { readonly check: CheckId; readonly organizationTrail: boolean }): boolean {
  return c.check !== "trail_logging" || c.organizationTrail;
}

/** The settings the last full scan and signed policy decide: from findings, complete reads, or signed params. */
export function boardFeatureStates(
  board: DashboardInput | null,
  findings?: readonly AdvisorFinding[] | null,
  fold?: FoldState | null,
): Map<string, Pick<AdvisorRow, "state" | "finding">> {
  const out = new Map<string, Pick<AdvisorRow, "state" | "finding">>();
  if (fold !== undefined && fold !== null) {
    const recon =
      fold.install_records?.params?.find((p) => p.stack === "hub" && p.name === "ReconEnabled")?.shown ??
      fold.genesis?.params?.find((p) => p.stack === "hub" && p.name === "ReconEnabled")?.shown;
    if (recon === "yes") out.set("recon-rule", { state: "on" });
    else if (recon === "no") out.set("recon-rule", { state: "off" });
  }
  if (board === null) return out;
  const byFid = new Map((findings ?? []).map((f): [string, AdvisorFinding] => [f.finding_id, f]));
  const cov = board.coverage;
  const applies: Readonly<Record<string, boolean>> = {
    "org-trail": cov.organization?.role === "management" || cov.organization?.role === "member",
    "eks-audit": (cov.clusters_from_aws ?? cov.clusters)[1] > 0,
    "guardduty-runtime": cov.receipts.some((r) => r.collector === "guardduty"),
  };
  const gdReceipts = cov.receipts.filter((r) => r.collector === "guardduty");
  const gdAllOk = gdReceipts.length > 0 && gdReceipts.every((r) => r.status === "OK");
  for (const f of board.findings ?? []) {
    if (!OPEN_STATES.has(f.state)) continue;
    const c = v002CheckOf(f, byFid);
    if (c === null) continue;
    const off = OFF_CHECKS[c.check];
    const fact = FACT_CHECKS[c.check];
    if (off !== undefined && (off !== "org-trail" || (applies["org-trail"] && countsForOrgTrail(c)))) {
      if (out.get(off)?.state !== "off") out.set(off, { state: "off", finding: { fid: f.fid, title: f.title } });
    } else if (fact === "guardduty-runtime" && gdAllOk) {
      if (out.get(fact)?.state !== "off") out.set(fact, { state: "off", finding: { fid: f.fid, title: f.title } });
    } else if (fact !== undefined && !out.has(fact)) {
      out.set(fact, {
        state: "unknown",
        finding: { fid: f.fid, title: f.title },
      });
    }
  }
  for (const [id, read] of Object.entries(READ)) {
    const receipts = cov.receipts.filter((r) => read.collectors.includes(r.collector));
    const complete = read.collectors.every((c) => receipts.some((r) => r.collector === c));
    const said = (board.findings ?? []).some((f) => {
      if (f.state === "RESOLVED") return false;
      const c = v002CheckOf(f, byFid);
      return c !== null && read.checks.has(c.check) && (id !== "org-trail" || countsForOrgTrail(c));
    });
    if (applies[id] && complete && receipts.every((r) => r.status === "OK") && !said && !out.has(id))
      out.set(id, { state: "on" });
  }
  return out;
}

/** The advisor's rows: every feature in the list, its state from what was read, off and partly on first. */
export function advise(
  observed: readonly { feature_id: string; state: "on" | "partial" | "off" }[] | null,
  scanned: ReadonlyMap<string, Pick<AdvisorRow, "state" | "finding">> = new Map(),
  installed = false,
): AdvisorRow[] {
  const seen = new Map<string, Set<"on" | "partial" | "off">>();
  for (const o of observed ?? []) {
    const id = FOLD[o.feature_id] ?? o.feature_id;
    if (!ADVISOR_FEATURES.some((f) => f.id === id)) continue;
    const set = seen.get(id) ?? new Set();
    set.add(o.state);
    seen.set(id, set);
  }
  const stateOf = (id: string): AdvisorState => {
    const s = seen.get(id);
    if (s === undefined || s.size === 0) return "unknown";
    if (s.size === 1) return [...s][0] as AdvisorState;
    return "partial";
  };
  const rowOf = (f: AdvisorFeature): AdvisorRow => {
    const state = stateOf(f.id);
    const scan = scanned.get(f.id);
    return state !== "unknown" || scan === undefined ? { ...f, state } : { ...f, ...scan };
  };
  return ADVISOR_FEATURES.filter((f) => !installed || f.id !== "bedrock-access")
    .map((f, i) => ({ row: rowOf(f), i }))
    .sort((a, b) => ORDER[a.row.state] - ORDER[b.row.state] || a.i - b.i)
    .map((x) => x.row);
}
