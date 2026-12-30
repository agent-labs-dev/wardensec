import { basename, join } from "node:path";
import { terminalWidth, wrapLines } from "../cli/terminal.js";
import { PRICES, regionalPriceSource } from "../footprint/list-prices.js";
import { usesDefaultEventBus } from "../footprint/plan-inventory.js";
import { DELEGATION_TTL_SECONDS } from "../install/dns-records.js";
import { NO_TRAIL_GROUP, NO_TRAIL_PLAN } from "../install/trail-group.js";
import { usd } from "./act.js";
import { approvalAdmissionWords } from "./admission.js";
import { WATCH_SCOPE_CHOICES } from "./answers.js";
import type { Parsed, SetupDeps } from "./dispatch-surface.js";
import { earlierRetainedBrief, earlierRetainedCounts, earlierRetainedLines } from "./earlier-retained.js";
import type { SetupAdvice } from "./edge-network.js";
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
  reachBrief,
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
import { trailAlarmPlanLines, trailAlarmsSkipped } from "./trail-alarms.js";
import { scopeApprovalNotes } from "./watch-scope.js";

interface ApprovalView {
  readonly facts?: SummaryFacts | undefined;
  readonly filePath?: string;
  readonly decision?: string;
  readonly window?: string;
  readonly advice?: readonly SetupAdvice[];
  /** What the chosen scope costs, said above the approval. */
  readonly notes?: readonly string[];
  /** Leave the reference rows to the full plan, and keep a path too long for one row to its start and file name. */
  readonly shortest?: true;
}

/** What a person can check before approving, which setup could not settle or does not refuse over. */
export function approvalAdvice(
  rows: readonly {
    readonly id: string;
    readonly status: string;
    readonly sentence: string;
    readonly brief?: string;
    readonly short?: string;
  }[],
): SetupAdvice[] {
  return rows
    .filter(
      ({ id, status }) =>
        id === "PRIVATE_ZONE_SHADOW" || id === "SUBNET_ADDRESSES_LOW" || (id === "CLUSTER_APIS" && status === "unread"),
    )
    .map(({ id, sentence, brief = sentence, short = brief }) => ({ brief, short, topic: TOPICS[id], sentence }));
}

const TOPICS: Readonly<Record<string, string>> = {
  PRIVATE_ZONE_SHADOW: "private DNS",
  SUBNET_ADDRESSES_LOW: "free subnet addresses",
  CLUSTER_APIS: "cluster API access",
};

/** The most rows an approval screen takes. */
const APPROVAL_ROWS = 50;
/** The rows a terminal draws, a word wider than the screen running on to the next one. */
const drawnRows = (lines: readonly string[], width: number): number =>
  lines.reduce((rows, line) => rows + Math.max(1, Math.ceil(line.length / width)), 0);

/** The longest a name is on a screen that is still too long with everything else in brief, tried in this order. */
const NAME_LENGTHS = [48, 44, 40, 36, 32, 28, 24] as const;
const CUT_NAMES = "Names cut with … are whole in the full plan.";

/** How much of a cut name is its end: an address is known by its start, a user's ARN by its end. */
const endShare = (value: string): number => (value.includes("@") ? 1 / 3 : value.startsWith("arn:") ? 3 / 4 : 1 / 2);

/** Cuts the plan's own long names (addresses, DNS names, users) in the middle, never two of them to the same words. */
function cutNames(plan: WholePlan, length: number): (row: string) => string {
  const values = [...committedOf(plan).values()].flatMap((value) => [value, ...value.split(",")]);
  const long = [...new Set(values)].filter((value) => value.length > length && !/^[0-9a-f]{64}$/.test(value));
  const taken = new Set<string>();
  const cuts = long
    .sort((a, b) => b.length - a.length || a.localeCompare(b))
    .map((value) => {
      for (let n = 1; ; n += 1) {
        const mark = n === 1 ? "…" : `…${n}…`;
        const tail = Math.ceil((length - mark.length) * endShare(value));
        const cut = `${value.slice(0, length - mark.length - tail)}${mark}${value.slice(-tail)}`;
        if (taken.has(cut)) continue;
        taken.add(cut);
        return [value, cut] as const;
      }
    });
  return (row) => cuts.reduce((text, [value, cut]) => text.replaceAll(value, cut), row);
}
const SHOWN_HERE = " (--full shows it here)";

/** The full plan's place on one row: the start of its path and its whole file name. */
function placeRow(path: string, width: number): string {
  const whole = `Full plan: ${path}`;
  if (whole.length <= width) return whole;
  const end = `…/${basename(path)}${SHOWN_HERE}`;
  return `${whole.slice(0, Math.max("Full plan: ".length, width - end.length))}${end}`;
}
const CHECK_FIRST = "Check before you approve (see the full plan) · ";

/**
 * The approval screen says what to check; how to check it is in the full plan, whose place the screen names. The
 * second form gives counts where the first lists names, and the last only what each check is about.
 */
function adviceBrief(advice: readonly SetupAdvice[] = [], width = 80): string[][] {
  const [first, ...others] = advice.map(({ brief }) => brief);
  if (first === undefined) return [[]];
  const topics = [...new Set(advice.map(({ topic, short, brief }) => topic ?? short ?? brief))]
    .map((topic) => topic.replace(/\.$/, ""))
    .join(", ");
  const named = `${CHECK_FIRST}${topics}.`;
  return [
    [`${CHECK_FIRST}${first}`, ...others.map((text) => `  - ${text}`)],
    [`${CHECK_FIRST}${advice.map(({ brief, short = brief }) => short).join(" ")}`],
    [named.length <= width ? named : `Check in the full plan: ${topics}.`],
  ];
}

const LEFT_TO_PLAN = "Quotas, capacity and shared permissions are in the full plan.";
const OBJECT_UIDS = "Approved Kubernetes object UIDs are listed in the full plan.";
const DEPLOY_ROLE_WINDOW =
  "Warden's deploy role shares six permissions policies across stack steps for up to 60 minutes. A running operation may overrun and closes before another dispatch.";
const DEPLOY_ROLE_BRIEF = "Warden's deploy role shares six policies for up to 60 minutes and may overrun.";
const REMOVE_LATER = "Remove Warden later: `warden uninstall`.";
const hasDeployWindow = (plan: WholePlan): boolean => plan.acts.some(({ deploy_window }) => deploy_window);

/** Rows a crowded approval screen says in brief. */
function referenceRows(plan: WholePlan, facts?: SummaryFacts): string[] {
  const committed = committedOf(plan);
  const trail = plan.acts.find(({ id }) => id === "A06")?.committed;
  return [
    ...foundationDigestLines(committed),
    ...boundNetworkLines(committed).slice(0, 1),
    ...sharedQuotaLines(plan, facts, true),
    ...(trail === undefined ? [] : trailAlarmPlanLines(trail, true, facts?.trailNote)),
    ...(hasDeployWindow(plan) ? [DEPLOY_ROLE_WINDOW] : []),
  ];
}

function referenceBrief(plan: WholePlan): string[] {
  const trail = plan.acts.find(({ id }) => id === "A06")?.committed;
  return [
    ...(trail !== undefined && trailAlarmsSkipped(trail)
      ? ["No trail to CloudWatch Logs. Setup skips two alarms (see the full plan)."]
      : []),
    ...(hasDeployWindow(plan) ? [DEPLOY_ROLE_BRIEF] : []),
    committedOf(plan).has("A02 wardensec-gate BootstrapObjectUIDs")
      ? "Approved Kubernetes object UIDs, hashes and quotas are listed in the full plan."
      : "Template hashes and shared quotas are listed in the full plan.",
  ];
}

const capacityLines = (plan: WholePlan, hosting: HostingKind, facts?: SummaryFacts): string[] =>
  laneCapacitySummaryLines(plannedFootprintSize(plan), facts?.laneWriteRatePerSec, hosting);

/** The rows of the shortest form that only refer to the full plan, which has each of them. */
const spareRows = (plan: WholePlan, hosting: HostingKind, facts?: SummaryFacts): string[] => [
  DEPLOY_ROLE_BRIEF,
  ...referenceBrief(plan).slice(-1),
  ...capacityLines(plan, hosting, facts),
  ...removalRetention(plan, "crowded").filter((row) => row.startsWith("Kept by their stacks")),
  REMOVE_LATER,
];

/** Every row some form of the approval screen shortens or leaves out, in full. */
function fullRows(plan: WholePlan, facts?: SummaryFacts): string[] {
  const trail = plan.acts.find(({ id }) => id === "A06")?.committed;
  return [
    ...foundationDigestLines(committedOf(plan)),
    ...boundNetworkLines(committedOf(plan)),
    ...sharedQuotaLines(plan, facts),
    ...(trail === undefined ? [] : trailAlarmPlanLines(trail, false, facts?.trailNote)),
    ...(hasDeployWindow(plan) ? [DEPLOY_ROLE_WINDOW] : []),
    `${regionalPriceSource(plan.region)}.`,
    ...forwardingLines(plan),
    ...reachLines(plan),
    ...mfaSessionLine(facts),
    ...(facts?.sessionWork ? [setupSessionWorkLine(facts.sessionWork, true)] : []),
    ...consoleDnsLine(plan),
    ...setupLicenseLines(plan).slice(1),
    ...capacityLines(plan, planHosting(plan), facts),
    REMOVE_LATER,
  ];
}

/** The rows a plan's own text does not already carry. */
function referenceNotes(plan: WholePlan, facts: SummaryFacts | undefined, body: readonly string[]): string[] {
  const rows = fullRows(plan, facts)
    .map((row) => row.trim())
    .filter((row) => !body.some((line) => line.includes(row)));
  return rows.length === 0 ? [] : ["Also part of this approval", ...rows.map((row) => `  - ${row}`)];
}

const adviceLines = (advice: readonly SetupAdvice[]): string[] =>
  advice.length === 0 ? [] : ["Check before you approve", ...advice.map(({ sentence }) => `  - ${sentence}`)];

export const planHosting = (plan: WholePlan): HostingKind =>
  plan.acts.some(({ id }) => id === "A05e" || id === "A11e") ? "ecs" : "eks";

export const approvalQuestion = (short: string): string => `Approve: type ${short}`;

function irreversibleItems(plan: WholePlan, facts?: SummaryFacts): string[] {
  return [...new Set(undoneRows(plan, facts).map(({ text }) => text))];
}

/** How much of the reference detail the approval screen carries. Each form after the first drops some to the saved plan. */
type Form = "full" | "earlier-brief" | "brief" | "crowded";

function forwardingLines(plan: WholePlan, form: Form = "full"): string[] {
  const audit = plan.regional_audit;
  if (audit === undefined || audit.regions.length === 0) return [];
  if (audit.deployment !== "planned")
    return ["Regional forwarding is unpriced because its template could not be read."];
  const counts = [...new Set(audit.regions.map(({ rules }) => rules.length))];
  const delivery = `${usd(PRICES.eventBridgeCrossAccountPerMillion)} per million events`;
  if (form === "crowded")
    return [
      `Regional forwarding: ${audit.regions.length} ${audit.regions.length === 1 ? "Region" : "Regions"}, 1 stack each, ${delivery} plus usage.`,
    ];
  const resources =
    counts.length === 1 ? `1 stack and ${counts[0]} EventBridge rules` : "1 stack, with rules listed in the full plan";
  return [
    `Regional forwarding: ${audit.regions.length} ${audit.regions.length === 1 ? "Region" : "Regions"}, ${resources} per Region.`,
    `  Event delivery: ${delivery}, plus transfer, queue and storage usage.`,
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

function scopeLines(plan: WholePlan, hosting: HostingKind, compact = false, width = 80, crowded = false): string[] {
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
    ...(crowded ? [] : licenseSteps),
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

function costLines(plan: WholePlan, facts?: SummaryFacts, form: Form = "full"): string[] {
  return [
    `Cost · ${plan.cost_incomplete ? "Incomplete Watch subtotal: " : ""}${monthlyWithUsage(plan.usd_per_month)}.`,
    ...(form === "crowded" ? [] : [regionalPriceSource(plan.region)]),
    ...sbomStandingPriceLine(plan),
    ...(plansUnusedAccessAnalyzer(plan) ? [compactAnalyzerPrice(plan, facts?.analyzerPrincipals)] : []),
    ...forwardingLines(plan, form),
    ...(form === "full"
      ? earlierRetainedLines(facts?.earlierRetained, facts?.columns)
      : form === "crowded"
        ? earlierRetainedCounts(facts?.earlierRetained)
        : earlierRetainedBrief(facts?.earlierRetained)),
  ];
}

const mfaSessionLine = (facts?: SummaryFacts): string[] =>
  facts?.mfaWindowMinutes === undefined
    ? []
    : [`AWS MFA session: ${installWindowDuration(Math.round(facts.mfaWindowMinutes * 60))}.`];

function consoleDnsLine(plan: WholePlan, compact = false, crowded = false): string[] {
  const dns = plan.acts.find(({ id }) => id === "A09")?.committed;
  const ttl = dns?.nsTtlSeconds ?? DELEGATION_TTL_SECONDS;
  if (dns?.whereDnsLives === "elsewhere")
    return [
      compact
        ? `DNS: setup assigns four NS records for external DNS (TTL ${ttl}s).`
        : `Console DNS: setup assigns four NS records for ${dns.zone ?? "the console zone"} (TTL ${ttl}s); add once at your external DNS.`,
    ];
  if (dns?.whereDnsLives !== "route53-here") return [];
  return [
    crowded
      ? "Existing console DNS: ACM adds two validation CNAME records to your zone."
      : `Use existing console DNS. ${certificateDnsLine(dns.zone ?? "<zone>")}`,
  ];
}

function setupLines(
  plan: WholePlan,
  hosting: HostingKind,
  facts?: SummaryFacts,
  compact = false,
  crowded = false,
): string[] {
  const trail = plan.acts.find(({ id }) => id === "A06")?.committed;
  const trailNote = facts?.trailNote ?? NO_TRAIL_PLAN;
  const estimate = estimateRunDuration(plan, hosting, plan.watch_scope, facts?.typicalMs);
  return [
    `${plan.acts.length} steps · one approval. ${durationEstimateLine(estimate)}`,
    ...(crowded && facts?.sessionWork ? [] : mfaSessionLine(facts)),
    ...(crowded ? reachBrief(plan) : reachLines(plan, compact)),
    ...(facts?.sessionWork
      ? [setupSessionWorkLine(facts.sessionWork, true, crowded)]
      : facts?.approvalMfa
        ? ["Enter an MFA code after approval and again each time the session ends."]
        : []),
    ...consoleDnsLine(plan, compact, crowded),
    ...(trail === undefined ? [] : trailAlarmPlanLines(trail, compact, trailNote)),
    ...(hasDeployWindow(plan) ? [DEPLOY_ROLE_WINDOW] : []),
  ];
}

/**
 * The screen keeps disclosures intact. Full parameters and diagnostics are in the saved plan. When it would pass its
 * rows, the warnings give counts first, then what earlier installs left is counted, then the reference rows go to
 * brief ones, then the warnings only name what they are about, and then every row that explains is cut to its fact.
 * Then the reference rows are left to the full plan and its path is cut to one row, then long names are cut, and last
 * the scope's notes go to brief ones.
 */
export function renderApprovalScreen(plan: WholePlan, hosting: HostingKind, view: ApprovalView = {}): string[] {
  const width = terminalWidth(view.facts?.columns ?? 80);
  const fits = (lines: readonly string[]) => drawnRows(lines, width) <= APPROVAL_ROWS;
  const whole = approvalScreens(plan, hosting, view).find(fits);
  if (whole !== undefined) return whole;
  const cut = { ...view, shortest: true } as const;
  let screen: string[] = [];
  for (const shorter of view.notes?.length ? [cut, { ...cut, notes: scopeApprovalNotes(plan, true) }] : [cut])
    for (const length of [undefined, ...NAME_LENGTHS]) {
      const names = length === undefined ? undefined : cutNames(plan, length);
      screen = approvalScreens(plan, hosting, shorter, names).at(-1) as string[];
      if (fits(screen)) return screen;
    }
  return screen;
}

/** The screen in each of its forms, the fullest first. The last is the one a plan with everything on it falls back to. */
export function approvalScreens(
  plan: WholePlan,
  hosting: HostingKind,
  view: ApprovalView = {},
  cut?: (row: string) => string,
): string[][] {
  const committed = committedOf(plan);
  const width = terminalWidth(view.facts?.columns ?? 80);
  const decision = view.decision ?? `${approvalQuestion(wholePlanSha256(plan).slice(0, 8))} or press Enter to stop.`;
  const [firstIrreversible, ...otherIrreversible] = irreversibleItems(plan, view.facts);
  const reference = new Set([OBJECT_UIDS, ...referenceRows(plan, view.facts)]);
  const screen = (advice: readonly string[], form: Form) => {
    const brief = form === "brief" || form === "crowded";
    const crowded = form === "crowded";
    const place =
      view.filePath === undefined
        ? "Use --full for parameters, resource changes and preflight details."
        : view.shortest
          ? placeRow(view.filePath, width)
          : `Full plan: ${view.filePath}${crowded ? "" : SHOWN_HERE}`;
    const rows = [
      ...(view.notes ?? []),
      "Approve the Warden install",
      firstIrreversible === undefined ? "What cannot be undone" : `What cannot be undone · ${firstIrreversible}`,
      ...otherIrreversible.map((text) => `  - ${text}`),
      decision,
      ...advice,
      ...scopeLines(plan, hosting, true, width, crowded),
      ...alertConfirmationApprovalLines(plan),
      ...(crowded ? [] : boundNetworkLines(committed)),
      ...(hosting === "eks" && committed.get("A02 wardensec-gate BootstrapObjectUIDs") ? [OBJECT_UIDS] : []),
      ...foundationDigestLines(committed),
      ...costLines(plan, view.facts, form),
      ...capacityLines(plan, hosting, view.facts),
      ...removalRetention(plan, crowded ? "crowded" : "approval"),
      ...trailFilterLines(plan),
      ...sharedQuotaLines(plan, view.facts, true),
      ...setupLines(plan, hosting, view.facts, true, crowded),
      ...(brief ? referenceBrief(plan) : []),
      ...(view.window === undefined ? [] : [view.window]),
      place,
      REMOVE_LATER,
    ];
    const spare = new Set(view.shortest ? spareRows(plan, hosting, view.facts) : []);
    const shown = (brief ? rows.filter((row) => !reference.has(row) && !spare.has(row)) : rows).flatMap((row) =>
      row === place && view.shortest ? [LEFT_TO_PLAN, row] : [row],
    );
    return wrapLines(
      // Where the full plan is stays whole: the rest of each name is read there.
      cut === undefined ? shown : shown.flatMap((row) => (row === place ? [CUT_NAMES, row] : [cut(row)])),
      width,
    );
  };
  const advice = adviceBrief(view.advice, width);
  return [
    ...advice.slice(0, 2).map((lines) => screen(lines, "full")),
    ...advice.slice(0, 2).map((lines) => screen(lines, "earlier-brief")),
    ...advice.map((lines) => screen(lines, "brief")),
    screen(advice.at(-1) ?? [], "crowded"),
  ];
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
      ...capacityLines(plan, hosting, view.facts),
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
    readonly advice: readonly SetupAdvice[];
    readonly diagnostics: readonly string[];
  },
): Promise<boolean> {
  const name = `plan-${target.short}.txt`;
  const window = `If you approve now, you can continue this plan until ${new Date(target.approvalEnd).toISOString()}.`;
  const advice = adviceLines(target.advice);
  const notes = scopeApprovalNotes(plan);
  const diagnostics = [...notes, ...target.diagnostics];
  const saved = wholePlanLines(plan, { ...view, file: true });
  const full = [
    ...saved,
    window,
    ...advice,
    ...referenceNotes(plan, view.facts, saved),
    "Preflight notes",
    ...diagnostics,
  ];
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
  else if (parsed.verbose) {
    const detailed = wholePlanLines(plan, { ...view, details: true });
    display(
      wrapLines(
        [...diagnostics, ...advice, ...referenceNotes(plan, view.facts, detailed), ...detailed, window],
        columns,
      ),
    );
  } else {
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
        advice: target.advice,
        notes,
        filePath: join(target.hostDir, name),
      }),
    );
  }
  return true;
}
