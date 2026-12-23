import { join } from "node:path";
import { terminalWidth, wrapLines } from "../cli/terminal.js";
import { PRICES, regionalPriceSource } from "../footprint/list-prices.js";
import { usesDefaultEventBus } from "../footprint/plan-inventory.js";
import { DELEGATION_TTL_SECONDS } from "../install/dns-records.js";
import { NO_TRAIL_GROUP, NO_TRAIL_PLAN } from "../install/trail-group.js";
import { usd } from "./act.js";
import { approvalAdmissionWords } from "./admission.js";
import { WATCH_SCOPE_CHOICES } from "./answers.js";
import type { Parsed, SetupDeps } from "./dispatch-surface.js";
import { earlierRetainedLines } from "./earlier-retained.js";
import { pageGoPlan, writeGoPlan } from "./go-output.js";
import type { WholePlan } from "./go-plan.js";
import { wholePlanSha256 } from "./go-plan.js";
import {
  alertConfirmationApprovalLines,
  alertConfirmationPlanLines,
  boundNetworkLines,
  certificateDnsLine,
  committedOf,
  compactAnalyzerPrice,
  wholePlanLines as detailedPlanLines,
  existingChangeLines,
  foundationDigestLines,
  goStepLabel,
  installWindowDuration,
  monthlyWithUsage,
  type PlanView,
  plansUnusedAccessAnalyzer,
  reachLines,
  removalRetention,
  type SummaryFacts,
  sbomStandingPriceLine,
  setupLicenseLines,
  setupSessionWorkLine,
  undoneRows,
} from "./go-summary.js";
import type { HostingKind } from "./hosting-view.js";
import { laneCapacitySummaryLines, plannedFootprintSize } from "./lane-capacity.js";

import { logPolicyQuotaLine } from "./log-policy.js";
import { durationEstimateLine, estimateRunDuration } from "./time-estimate.js";
import { trailAlarmPlanLines } from "./trail-alarms.js";

interface ApprovalView {
  readonly facts?: SummaryFacts | undefined;
  readonly filePath?: string;
  readonly decision?: string;
  readonly window?: string;
}

export const planHosting = (plan: WholePlan): HostingKind =>
  plan.acts.some(({ id }) => id === "A05e" || id === "A11e") ? "ecs" : "eks";

export const approvalQuestion = (short: string): string => `Approve: type ${short}`;

function irreversibleItems(plan: WholePlan, facts?: SummaryFacts): string[] {
  return [...new Set(undoneRows(plan, facts).map(({ text }) => text))];
}

function forwardingLines(plan: WholePlan): string[] {
  const audit = plan.regional_audit;
  if (audit === undefined || audit.regions.length === 0) return [];
  if (audit.deployment !== "planned")
    return ["Regional forwarding is unpriced because its template could not be read."];
  const counts = [...new Set(audit.regions.map(({ rules }) => rules.length))];
  const resources =
    counts.length === 1 ? `1 stack and ${counts[0]} EventBridge rules` : "1 stack, with rules listed in the full plan";
  return [
    `Regional forwarding: ${audit.regions.length} ${audit.regions.length === 1 ? "Region" : "Regions"}, ${resources} per Region.`,
    `  Event delivery: ${usd(PRICES.eventBridgeCrossAccountPerMillion)} per million events, plus transfer, queue and storage usage.`,
  ];
}

function sharedQuotaLines(plan: WholePlan, facts?: SummaryFacts, compact = false): string[] {
  const byStack = new Map<string, Set<string>>();
  for (const act of plan.acts) {
    const key = act.stack ?? act.id;
    const names = byStack.get(key) ?? new Set<string>();
    for (const row of act.creation ?? []) {
      if (usesDefaultEventBus(row)) names.add(row.logicalId);
    }
    byStack.set(key, names);
  }
  const names = [...byStack.values()].flatMap((rows) => [...rows]);
  const count = names.length + (plan.foundation_default_bus_rules ?? 0);
  return [
    ...(facts?.logPoliciesAfterInstall === undefined
      ? []
      : [logPolicyQuotaLine(facts.logPoliciesAfterInstall, compact)]),
    ...(count === 0
      ? []
      : [
          `${count} EventBridge ${count === 1 ? "rule uses" : "rules use"} the default event bus in the planned stacks.`,
        ]),
    ...(plan.acts.some((act) => act.creation?.some((row) => row.logicalId === "StackSetWatcherRule"))
      ? compact
        ? ["Warden pages you when anyone else changes a StackSet in this account."]
        : [
            "StackSet changes by anyone but Warden's install service page in this account.",
            "watch-stacksets reports an administrator change. Health alarms are separate.",
          ]
      : []),
    ...(names.includes("HubTrailStackSetAdmin")
      ? [
          compact
            ? "Tracking StackSet administration can add small EventBridge charges."
            : "HubTrailStackSetAdmin matches read-only sts:AssumeRole for the StackSet administration role. These events can incur EventBridge charges.",
        ]
      : []),
  ];
}

function trailFilterLines(plan: WholePlan): string[] {
  const hub = plan.acts.find(({ id }) => id === "A06");
  const group = hub?.committed.TrailLogGroupName;
  if (hub?.committed.TrailLogGroupInAccount !== "true" || !group || group === NO_TRAIL_GROUP) return [];
  const filters = (hub.creation ?? []).flatMap(({ type, targets }) =>
    type === "AWS::Logs::MetricFilter" && targets.LogGroupName === group && targets.FilterName
      ? [targets.FilterName]
      : [],
  );
  return filters.length === 0
    ? []
    : [`Changes to existing resources: log group ${group} gets metric filters ${filters.join(" and ")}.`];
}

function scopeLines(plan: WholePlan, hosting: HostingKind, compact = false, width = 80): string[] {
  const hub = plan.acts.find(({ id }) => id === "A06")?.committed;
  const edge = plan.acts.find(({ id }) => id === "A10")?.committed;
  const cluster = hub?.ClusterName ?? edge?.ClusterName;
  const owner = edge?.FirstOperatorEmail ?? hub?.OwnerEmail;
  const alerts = edge?.AlertEmail;
  const [license, ...licenseSteps] = setupLicenseLines(plan, width);
  const consoleAddress = edge?.ConsoleHostname ? ` Console: https://${edge.ConsoleHostname}` : "";
  return [
    `AWS account ${plan.account} · ${plan.region} · ${plan.release} · ${license}`,
    ...(plan.baselineSha256 ? [`Baseline SHA256 ${plan.baselineSha256}`] : []),
    hosting === "ecs" ? "Runs on ECS Fargate." : cluster ? `Runs in EKS cluster ${cluster}.` : "Runs on EKS.",
    `Watch scope: ${WATCH_SCOPE_CHOICES[plan.watch_scope]}.${consoleAddress}`,
    ...licenseSteps,
    ...approvalAdmissionWords(plan, compact),
    ...(owner
      ? [
          !alerts || alerts === owner
            ? `First approver and alerts: ${owner}.`
            : `First approver: ${owner}. Alerts: ${alerts}.`,
        ]
      : []),
  ];
}

function costLines(plan: WholePlan, facts?: SummaryFacts): string[] {
  return [
    `Cost · ${plan.cost_incomplete ? "Incomplete Watch subtotal: " : ""}${monthlyWithUsage(plan.usd_per_month)}.`,
    regionalPriceSource(plan.region),
    ...sbomStandingPriceLine(plan),
    ...(plansUnusedAccessAnalyzer(plan) ? [compactAnalyzerPrice(plan, facts?.analyzerPrincipals)] : []),
    ...forwardingLines(plan),
    ...earlierRetainedLines(facts?.earlierRetained, facts?.columns),
  ];
}

function setupLines(plan: WholePlan, hosting: HostingKind, facts?: SummaryFacts, compact = false): string[] {
  const dns = plan.acts.find(({ id }) => id === "A09")?.committed;
  const trail = plan.acts.find(({ id }) => id === "A06")?.committed;
  const mfa = facts?.mfaWindowMinutes;
  const trailNote = facts?.trailNote ?? NO_TRAIL_PLAN;
  const estimate = estimateRunDuration(plan, hosting, plan.watch_scope, facts?.typicalMs);
  return [
    `${plan.acts.length} steps · one approval. ${durationEstimateLine(estimate)}`,
    ...(mfa === undefined ? [] : [`AWS MFA session: ${installWindowDuration(Math.round(mfa * 60))}.`]),
    ...reachLines(plan, compact),
    ...(facts?.sessionWork
      ? [setupSessionWorkLine(facts.sessionWork, true)]
      : facts?.approvalMfa
        ? ["Enter an MFA code after approval and again each time the session ends."]
        : []),
    ...(dns?.whereDnsLives === "elsewhere"
      ? [
          compact
            ? `DNS: setup assigns four NS records for external DNS (TTL ${dns.nsTtlSeconds ?? DELEGATION_TTL_SECONDS}s).`
            : `Console DNS: setup assigns four NS records for ${dns.zone ?? "the console zone"} (TTL ${dns.nsTtlSeconds ?? DELEGATION_TTL_SECONDS}s); add once at your external DNS.`,
        ]
      : dns?.whereDnsLives === "route53-here"
        ? [`Use existing console DNS. ${certificateDnsLine(dns.zone ?? "<zone>")}`]
        : []),
    ...(trail === undefined ? [] : trailAlarmPlanLines(trail, compact, trailNote)),
    ...(plan.acts.some(({ deploy_window }) => deploy_window)
      ? [
          "Warden's deploy role shares six permissions policies across stack steps for up to 60 minutes. A running operation may overrun and closes before another dispatch.",
        ]
      : []),
  ];
}

/** The screen keeps disclosures intact. Full parameters and diagnostics are in the saved plan. */
export function renderApprovalScreen(plan: WholePlan, hosting: HostingKind, view: ApprovalView = {}): string[] {
  const committed = committedOf(plan);
  const decision = view.decision ?? `${approvalQuestion(wholePlanSha256(plan).slice(0, 8))} or press Enter to stop.`;
  const [firstIrreversible, ...otherIrreversible] = irreversibleItems(plan, view.facts);
  return wrapLines(
    [
      "Approve the Warden install",
      firstIrreversible === undefined ? "What cannot be undone" : `What cannot be undone · ${firstIrreversible}`,
      ...otherIrreversible.map((text) => `  - ${text}`),
      decision,
      ...scopeLines(plan, hosting, true, terminalWidth(view.facts?.columns ?? 80)),
      ...alertConfirmationApprovalLines(plan),
      ...boundNetworkLines(committed),
      ...(hosting === "eks" && committed.get("A02 wardensec-gate BootstrapObjectUIDs")
        ? ["Approved Kubernetes object UIDs are listed in the full plan."]
        : []),
      ...foundationDigestLines(committed),
      ...costLines(plan, view.facts),
      ...laneCapacitySummaryLines(plannedFootprintSize(plan), view.facts?.laneWriteRatePerSec, hosting),
      ...removalRetention(plan, "approval"),
      ...trailFilterLines(plan),
      ...sharedQuotaLines(plan, view.facts, true),
      ...setupLines(plan, hosting, view.facts, true),
      ...(view.window === undefined ? [] : [view.window]),
      view.filePath === undefined
        ? "Use --full for parameters, resource changes and preflight details."
        : `Full plan: ${view.filePath} (--full shows it here)`,
      "Remove Warden later: `warden uninstall`.",
    ],
    terminalWidth(view.facts?.columns ?? 80),
  );
}

export function goSummaryLines(plan: WholePlan, facts: SummaryFacts = {}): string[] {
  return renderApprovalScreen(plan, planHosting(plan), { facts });
}

export function renderPlanSummary(plan: WholePlan, hosting: HostingKind, view: PlanView = {}): string[] {
  const changes = existingChangeLines(plan, hosting === "ecs", (act) => `${goStepLabel(plan, act)}:`);
  return wrapLines(
    [
      "Warden install plan",
      ...scopeLines(plan, hosting, false, terminalWidth(view.facts?.columns ?? 80)),
      ...alertConfirmationPlanLines(plan),
      "What cannot be undone",
      ...irreversibleItems(plan, view.facts).map((text) => `  - ${text}`),
      ...removalRetention(plan, "full"),
      ...costLines(plan, view.facts),
      ...laneCapacitySummaryLines(plannedFootprintSize(plan), view.facts?.laneWriteRatePerSec, hosting),
      ...setupLines(plan, hosting, view.facts),
      ...sharedQuotaLines(plan, view.facts),
      "Creates and configures",
      ...plan.acts.map((act, i) => {
        const count = act.chart?.length ?? act.creation?.length ?? act.resourceIds?.length;
        const resources = count ? ` · ${count} resources` : "";
        return `  ${i + 1}. ${goStepLabel(plan, act)}${resources}`;
      }),
      "Changes to existing resources",
      ...(changes.length === 0 ? ["  See the full plan for resource changes."] : changes.map((line) => `  ${line}`)),
      ...(view.approve === undefined ? [] : [`  approve it:  ${view.approve}`]),
      "Use --full for every plan value. To remove Warden later, run warden uninstall.",
    ],
    terminalWidth(view.facts?.columns ?? 80),
  );
}

export function wholePlanLines(plan: WholePlan, view: PlanView & { details?: boolean } = {}): string[] {
  return view.file || view.details ? detailedPlanLines(plan, view) : renderPlanSummary(plan, planHosting(plan), view);
}

/** Save the same complete plan for both display modes before showing any approval instructions. */
export async function showGoPlan(
  deps: Pick<SetupDeps, "files" | "prompt" | "stdout" | "stdoutRows">,
  parsed: Pick<Parsed, "full" | "verbose">,
  plan: WholePlan,
  view: PlanView,
  target: {
    readonly dir: string;
    readonly hostDir: string;
    readonly short: string;
    readonly terminal: boolean;
    readonly approvalEnd: number;
    readonly diagnostics: readonly string[];
  },
): Promise<boolean> {
  const name = `plan-${target.short}.txt`;
  const window = `If you approve now, you can continue this plan until ${new Date(target.approvalEnd).toISOString()}.`;
  const full = [...wholePlanLines(plan, { ...view, file: true }), window, "Preflight notes", ...target.diagnostics];
  writeGoPlan(target.dir, name, `${full.join("\n")}\n`, deps.files);
  const columns = view.facts?.columns ?? 80;
  const display = (lines: readonly string[]) => deps.stdout(`${lines.join("\n")}\n`);
  if (parsed.full && target.terminal && deps.prompt !== undefined) {
    const pager = deps.prompt();
    try {
      return await pageGoPlan(wrapLines(full, columns), { columns, rows: deps.stdoutRows?.() ?? 24 }, display, (q) =>
        pager.ask(q),
      );
    } finally {
      pager.close();
    }
  } else if (parsed.full) display(full);
  else if (parsed.verbose)
    display(wrapLines([...target.diagnostics, ...wholePlanLines(plan, { ...view, details: true }), window], columns));
  else {
    const decision =
      plan.eksReaders?.some(({ publicEndpoint }) => publicEndpoint) && plan.eksReaderInstallId === undefined
        ? "Review the cluster reader prerequisites in the full plan before approval."
        : target.terminal
          ? `${approvalQuestion(target.short)} or press Enter to stop.`
          : "To approve, use the command below after reviewing the plan.";
    display(
      renderApprovalScreen(plan, planHosting(plan), {
        facts: view.facts,
        decision,
        window,
        filePath: join(target.hostDir, name),
      }),
    );
  }
  return true;
}
