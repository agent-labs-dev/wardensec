import type { FoldState } from "../../authority/kernel/fold.js";
import { NEVER_QUIET } from "../../authority/kernel/policykeys.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { laneHourOf } from "../../lane/obs.js";
import { LANE_RULE_WHAT, LANE_SEVERITY_BANDS, type LaneRuleId } from "../../lane/rules/index.js";
import type { EvidenceKind } from "../../model/evidence.js";
import type { AttckId } from "../../model/finding.js";
import { isEcsHosting } from "../../model/hosting-words.js";
import { GLOBAL_REGION, RunId } from "../../model/primitives.js";
import { managementRoute, managementSigned } from "../../model/read-management.js";
import type { CollectorId } from "../../model/receipt.js";
import type { RuleSummaryRule } from "../../model/rule-summary.js";
import { errorInfo } from "../../obs/errors.js";
import { SCAN_KIND_WORDS } from "../../obs/words.js";
import { escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { ATTCK_NAMES } from "../../render/templates.js";
import type { CatalogFile } from "../../rules/catalog.js";
import { catalogEntry, loadCatalog, techniquesOf } from "../../rules/catalog.js";
import { CHECKS as AUDIT_CHECKS, CONFIG_ABSENT_TITLE } from "../../rules/core/V-002.js";
import { FIELDS_SHA256 } from "../../rules/custom/fields.js";
import type { PackRule } from "../../rules/custom/types.js";
import { Wdc1Rule } from "../../rules/custom/types.js";
import { projectScope } from "../../rules/evidence-view.js";
import { RULES } from "../../rules/index.js";
import type { Rule, RuleNeed } from "../../rules/types.js";
import { laneRuleSummary } from "../../run/rule-summary.js";
import { readBakedMap } from "../../selfplay/baked-map.js";
import { parseTechniqueMap, type TechniqueMap } from "../../selfplay/map.js";
import { ulidTime } from "../../state/manifest.js";
import { readQuickLooks } from "../../state/quick-looks.js";
import { listingFailureWords, type StateStore } from "../../state/s3.js";
import { isVulnNeed } from "../../vulns/view.js";
import { draftedPolicyChange } from "../authority/draft.js";
import type { LiveRead } from "../live-read.js";
import { readLive } from "../live-read.js";
import { accountReadsOf, readManagementOf } from "../model/account-reads.js";
import { readCaseLane } from "../model/case-freshness.js";
import { collectorsOf, ruleReadsOf } from "../model/completeness.js";
import { type LiveAudit, liveAudit, readLiveAudit, ruleAudit } from "../model/live-audit.js";
import type { readRulesEventOutcomes } from "../model/read-model.js";
import { type SkippedCheck, type UnavailableCause, unavailableCause } from "../model/rule-unavailable.js";
import { type ScanCounts, scanCountsOf, wholeCountsOf } from "../model/scan-counts.js";
import { eventHistoryReadOf, readRouteGaps } from "../model/scan-read.js";
import { runningSourceCommit, stockedFor } from "../stocked-releases.js";
import type { ConsoleDeps } from "../types.js";
import {
  BOOK_WORDS,
  LANE_TECHNIQUES,
  RULE_UNAVAILABLE_WORDS,
  ruleScreenTitle,
  SOURCE_WORDS,
  STATUS_WORDS,
  UPDATE_WORDS,
} from "../words/rules.js";
import { gapReceipt, plannedSkip, QUICK_LOOK } from "../words/run-gaps.js";
import { SCAN_READ_WORDS } from "../words/scan-read.js";
import { STATUS_WORDS as SHARED_STATUS_WORDS } from "../words/status.js";
import { dateTimeWords, isoDateWords } from "../words/when.js";
import { findingsHref, NO_FILTERS, standingOf } from "./findings.js";
import { releaseSourceHtml } from "./release.js";
import { renderEventOutcomes } from "./rule-event-outcomes.js";

// The Rules page: one row per rule from the four sources, built once here from what the console already reads, so the
// list and the rule page cannot disagree.

export const SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"] as const;
export type SeverityName = (typeof SEVERITY_ORDER)[number];
export const SEVERITY_LABEL: Readonly<Record<SeverityName, string>> = Object.freeze({
  info: "Info",
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
});

export const SOURCE_KINDS = ["warden", "pack", "lane", "yours"] as const;
export type SourceKind = (typeof SOURCE_KINDS)[number];
export const STATUS_KEYS = [
  "live",
  "shadow",
  "not_adopted",
  "withdrawn",
  "field_changed",
  "off",
  "unavailable",
] as const;
export type StatusKey = (typeof STATUS_KEYS)[number];

export const HISTORY_DAYS = 30;
const DAY_MS = 86_400_000;

/** One run's (or one lane cycle's) record of what a rule did. */
export interface Observed {
  readonly oldestEventSeconds?: number;
  readonly at_ms: number;
  readonly kind?: "change_check" | "quick_look";
  /** The scanner run's id; null for a lane cycle or quick look. */
  readonly run_id: string | null;
  readonly rules: readonly RuleSummaryRule[];
}

/** A vendor rule pack as the console reads it. */
export interface PackView {
  readonly serial: number;
  readonly adopted: boolean;
  readonly withdrawn: boolean;
  readonly rules: readonly PackRule[];
  readonly changelog: readonly string[];
}

export interface PendingRuleTurnOff {
  readonly body_sha256: string;
  readonly until_ms: number | null;
  readonly moreApprovals: number;
}

export interface BookInput {
  readonly now_ms: number;
  readonly catalog: CatalogFile;
  readonly registry: readonly Rule[];
  readonly laneWhat: Readonly<Record<string, string>>;
  readonly board: DashboardInput | null;
  /** Scanner runs, newest first; null when they could not be read. */
  readonly runs: readonly Observed[] | null;
  /**
   * From when `runs` holds every run, epoch ms: the window's start, or the oldest run read when the reader's cap cut
   * the window. A day before it is not read, never zero. Absent: the whole window.
   */
  readonly runs_from_ms?: number;
  /** Quick looks, newest first; null when their records could not be read. */
  readonly quickLooks?: readonly Observed[] | null;
  /** Lane cycles, newest first; null when they could not be read. */
  readonly lane: readonly Observed[] | null;
  readonly latestLaneCycle?: Pick<Observed, "at_ms" | "oldestEventSeconds">;
  readonly laneHour?: LaneHour;
  readonly audit?: LiveAudit;
  readonly live: LiveRead;
  readonly fold: FoldState | null;
  readonly packs: readonly PackView[];
  /** The newest change check's board: a case can hold a finding it found since the full scan. */
  readonly hourly?: DashboardInput | null;
  /**
   * Live-event input proved for every watched Region: each Region's newest forwarding record says deployed and the
   * newest live-event cycle completed recently. Absent or false: the live-event rules are unavailable.
   */
  readonly laneInput?: boolean;
  readonly managementReady?: boolean;
  /** Pending/locked turn-off decisions by rule id (rules.status=shadow or rules.custom unset). */
  readonly pendingRuleTurnOff?: ReadonlyMap<string, PendingRuleTurnOff>;
  /** True when one or more pending policy.change bodies could not be read. */
  readonly pendingRuleTurnOffUnread?: boolean;
  /** The install runs on ECS: no reader runs inside a Kubernetes cluster. */
  readonly ecs?: boolean;
}

export interface CheckRow {
  readonly id: string;
  readonly what: string;
  readonly needs: readonly RuleNeed[];
}

export interface CoverageCount {
  readonly places: number;
  readonly runId?: string;
  readonly inputMissing?: boolean;
  /** Where the reads that came back whole were made: accounts, account regions and clusters, each counted once. */
  readonly where?: { readonly accounts: number; readonly regions: number; readonly clusters: number };
  readonly unread: number;
  /** `earlier`: of `unchecked`, the findings an earlier scan raised; the rest this scan raised and could not decide. */
  readonly history?: {
    readonly runId: string;
    readonly unchecked: number;
    readonly earlier: number;
    readonly leftOut: number;
    /** The rule's input reads, counted as Runs counts them (model/completeness.ts ruleReadsOf): reads, not places. */
    readonly reads?: { readonly places: number; readonly unread: number };
  };
  /** Of `unread`, the places read in part: the read began and stopped short, so it is not a place read nothing of. */
  readonly partial?: number;
  // A log source the rule reads that is off in part of the estate, where the receipts read clean because there was
  // nothing to read.
  readonly source?: SourceGap;
  readonly unreadEventRegions?: readonly string[];
  readonly unreadPlaces?: readonly string[];
}

export type SourceGap =
  | { readonly kind: "cluster_audit"; readonly off: number; readonly of: number | null }
  | { readonly kind: "object_reads"; readonly off: number }
  | { readonly kind: "flow_logs"; readonly state: "off" | "partial" };

export interface LastResult {
  readonly kind?: Observed["kind"];
  readonly outcome?: ReturnType<typeof outcomeOf>;
  readonly at_ms: number;
  /** The scanner run the result is from; null for a lane cycle. */
  readonly run_id: string | null;
  /** Warden's own rows of this rule open after that run (its self checks): apart from every estate count. */
  readonly own?: number;
  /** The result is the install's first full scan's: nothing was there before it to be new against. */
  readonly first?: boolean;
  readonly fresh: number;
  readonly open: number | null;
  readonly unread: number;
  readonly skipped: number;
  readonly evaluated?: number;
  readonly incomplete?: boolean;
  /** The checks that run skipped, with the inputs each was missing as the run recorded them. */
  readonly skippedChecks?: readonly SkippedCheck[];
}

export type Fed =
  | { readonly kind: "ok"; readonly cases: readonly string[]; readonly agents: number }
  | { readonly kind: "none" }
  | { readonly kind: "unread" };

export interface CustomRecord {
  readonly version: number;
  readonly mode: "shadow" | "live";
  readonly previewed: boolean;
  readonly entry?: Readonly<Record<string, Json>>;
  readonly versions: number;
}

export interface RuleRow {
  readonly id: string;
  readonly title: string;
  readonly what: string;
  readonly source: SourceKind;
  /** The severities the rule may take; empty for a lane rule, whose match sets it. */
  readonly severities: readonly SeverityName[];
  readonly status: StatusKey;
  readonly shadow_until: string | null;
  readonly heldSilent?: boolean;
  readonly pendingTurnOff?: PendingRuleTurnOff | null;
  readonly pendingTurnOffUnread?: boolean;
  readonly collectors: readonly CollectorId[];
  readonly needs: readonly RuleNeed[];
  readonly checks: readonly CheckRow[];
  /** Null when the board could not be read. */
  readonly coverage: CoverageCount | null;
  /** Open finding count from the latest full scan, independent of change-check skips. */
  readonly fullScanOpen?: number;
  /** Latest change-check or quick-look result when shown separately from the full scan. */
  readonly changeCheckLast?: LastResult | null;
  /** Canonical live-audit status text for live-event rules. */
  readonly laneStatusText?: string | null;
  readonly audit?: {
    readonly missing: readonly string[];
    readonly newestEvent: string | null;
    readonly observedFrom: string | null;
  };
  readonly laneHits?: number;
  readonly configRecorderGaps?: readonly string[];
  readonly optionalInputNeeds?: readonly RuleNeed[];
  readonly inputCalls?: readonly string[];
  readonly last: LastResult | null;
  /** Oldest first, one count of new findings per day. */
  /** New findings per day, oldest first; null for a day whose runs were not all read. */
  readonly daily: readonly (number | null)[];
  readonly found7: boolean;
  readonly fed: Fed;
  readonly techniques: readonly string[];
  readonly remediation: string | null;
  readonly custom: CustomRecord | null;
  readonly changelog: readonly string[];
  /** For a rule that could not run: its missing input, why, and the next step (model/rule-unavailable.ts). */
  readonly unavailable?: UnavailableCause;
}

interface LaneHour {
  readonly at: number;
  readonly hits: Readonly<Partial<Record<string, number>>>;
}

export interface RuleBook {
  readonly runListingWarnings?: readonly string[];
  readonly laneHour?: LaneHour;
  readonly sourceCommit?: string;
  readonly rows: readonly RuleRow[];
  readonly summary: {
    readonly checks: number;
    readonly rules: number;
    readonly packs: number;
    readonly techniques: number;
    readonly yours: number;
  };
  readonly runsRead: boolean;
  /** Whether the event lane's receipts were read: a lane rule's last result is "not read" otherwise, never "none". */
  readonly laneRead: boolean;
  readonly latestLaneCycle?: Pick<Observed, "at_ms" | "oldestEventSeconds">;
  readonly observed: readonly Observed[];
  /** False when the quick-look records could not be read: the history then holds no quick look, and says why. */
  readonly quickLooksRead?: false;
  readonly board: DashboardInput | null;
}

// ---- coverage ----

export function receiptPlacesFor(board: DashboardInput, collectors: readonly CollectorId[]) {
  const selected = new Set<string>(collectors);
  const places = new Map<
    string,
    {
      account: string;
      region?: string;
      cluster?: string;
      complete: boolean;
      partial: boolean;
    }
  >();
  let leftOut = 0;
  for (const r of board.coverage.receipts) {
    if (!selected.has(r.collector)) continue;
    if (plannedSkip(r)) {
      leftOut++;
      continue;
    }
    const region = r.region === "global" ? undefined : r.region;
    const key = JSON.stringify([r.account, region, r.cluster]);
    const complete = !gapReceipt(r);
    const previous = places.get(key);
    places.set(key, {
      account: r.account,
      ...(region === undefined ? {} : { region }),
      ...(r.cluster === undefined ? {} : { cluster: r.cluster }),
      complete: complete && (previous?.complete ?? true),
      partial: r.status === "PARTIAL" || previous?.partial === true,
    });
  }
  if (selected.has("orgs")) {
    for (const a of board.accounts) {
      if (board.coverage.receipts.some((r) => r.collector === "orgs" && r.account === a.id)) continue;
      const key = JSON.stringify([a.id, undefined, undefined]);
      places.set(key, { account: a.id, complete: false, partial: false });
    }
  }
  return { rows: [...places.values()], leftOut };
}

// The audit-logging rule's own open findings say where a log source is off: a cluster that sends no audit log, a
// sensitive bucket whose object reads are not recorded. A rule that reads that source cannot see there.
const AUDIT_OFF_TITLE = AUDIT_CHECKS.eks_audit_logging.title;
const READS_OFF_TITLE = AUDIT_CHECKS.trail_data_events.title;

function openSourceRows(board: DashboardInput, title: string): DashboardInput["findings"] {
  return board.findings.filter((f) => f.rule_id === "V-002" && f.title === title && standingOf(f) === "open");
}

// The advisor's id for the VPC flow logs (home/advisor.ts).
const FLOW_LOGS_FEATURE = "vpc-flow-logs";

// Whether the VPC flow logs are on, from the same record Install's list of what would let Warden see more reads.
// Null when that record is not read or does not say.
export type FlowLogs = "on" | "partial" | "off" | null;

export function flowLogsOf(live: LiveRead): FlowLogs {
  if (live.kind !== "ok") return null;
  return live.snap.features.find((f) => f.feature_id === FLOW_LOGS_FEATURE)?.state ?? null;
}

export function sourceGapOf(
  board: DashboardInput,
  collectors: readonly CollectorId[],
  needs: readonly RuleNeed[],
  flows: FlowLogs = null,
): SourceGap | undefined {
  if (collectors.includes("eks-audit")) {
    // A cluster is its account, region and name: two accounts may each hold a cluster of the same name.
    const off = new Set(
      openSourceRows(board, AUDIT_OFF_TITLE).map((f) => `${f.account.id}/${f.region}/${f.cluster ?? ""}`),
    );
    if (off.size > 0) return { kind: "cluster_audit", off: off.size, of: board.coverage.cluster_rows?.length ?? null };
  }
  if (needs.includes("ev:object_data" as RuleNeed)) {
    const off = openSourceRows(board, READS_OFF_TITLE).length;
    if (off > 0) return { kind: "object_reads", off };
  }
  if (collectors.includes("flowlogs") && (flows === "off" || flows === "partial"))
    return { kind: "flow_logs", state: flows };
  return undefined;
}

export function coverageOf(
  board: DashboardInput | null,
  collectors: readonly CollectorId[],
  needs: readonly RuleNeed[] = [],
  flows: FlowLogs = null,
  unchecked = 0,
  earlier = unchecked,
): CoverageCount | null {
  // Vulnerability readers write their own scoped receipts with the run's software inventory.
  if (board === null || (collectors.length === 0 && needs.some(isVulnNeed))) return null;
  const { rows, leftOut } = receiptPlacesFor(board, collectors);
  const read = rows.filter((r) => r.complete);
  const places = rows.length;
  const unread = places - read.length;
  const partial = rows.filter((r) => !r.complete && r.partial).length;
  const unreadEventRegions = collectors.includes("cloudtrail-events") ? eventHistoryReadOf(board).regions : [];
  const unreadPlaces = [
    ...new Set(rows.filter((r) => !r.complete).map((r) => r.cluster ?? r.region ?? r.account)),
  ].sort();
  const source = sourceGapOf(board, collectors, needs, flows);
  return {
    places,
    runId: board.run.run_id,
    ...(places === 0 && collectors.length > 0 ? { inputMissing: true } : {}),
    where: {
      accounts: new Set(read.map((r) => r.account)).size,
      regions: new Set(
        read.flatMap((r) =>
          r.cluster === undefined && r.region !== undefined && r.region !== "global"
            ? [`${r.account}/${r.region}`]
            : [],
        ),
      ).size,
      clusters: new Set(read.flatMap((r) => (r.cluster === undefined ? [] : [`${r.account}/${r.region}/${r.cluster}`])))
        .size,
    },
    unread,
    ...(unchecked === 0 || collectors.length === 0
      ? {}
      : { history: { runId: board.run.run_id, unchecked, earlier, leftOut, reads: ruleReadsOf(board, collectors) } }),
    ...(partial === 0 ? {} : { partial }),
    ...(source === undefined ? {} : { source }),
    ...(unreadEventRegions.length === 0 ? {} : { unreadEventRegions }),
    ...(unreadPlaces.length === 0 ? {} : { unreadPlaces }),
  };
}

export function coverageWords(
  c: CoverageCount | null,
  hasNeeds: boolean,
  skipped: { readonly skipped: number; readonly checks: number; readonly incomplete?: boolean } | null = null,
): { text: string; gap: boolean } {
  const w = coverageReadWords(c, hasNeeds);
  const history = c?.history;
  const notes = [
    ...(skipped === null
      ? []
      : [
          skipped.skipped === skipped.checks
            ? BOOK_WORDS.not_evaluated
            : skipped.skipped > 0 || skipped.incomplete || w.gap || history !== undefined
              ? BOOK_WORDS.part_evaluated
              : BOOK_WORDS.evaluated,
        ]),
    ...(c === null || history === undefined
      ? [`${BOOK_WORDS.input_reads}: ${w.text}`]
      : [
          `${BOOK_WORDS.input_reads}: ${BOOK_WORDS.rule_read_counts(history.reads ?? c, history.leftOut, history.unchecked, history.earlier)}`,
          ...(c.source !== undefined && c.places > 0 && c.unread === 0 ? [w.text] : []),
        ]),
    ...(c?.unreadEventRegions === undefined ? [] : [BOOK_WORDS.event_history_unread(c.unreadEventRegions.join(", "))]),
    ...(skipped === null || skipped.skipped === 0
      ? []
      : [BOOK_WORDS.n_checks_not_run(skipped.skipped, skipped.checks)]),
  ];
  return { text: notes.join("; "), gap: w.gap || (skipped?.skipped ?? 0) > 0 || history !== undefined };
}

function coverageReadWords(c: CoverageCount | null, hasNeeds: boolean): { text: string; gap: boolean } {
  if (c === null) return { text: BOOK_WORDS.coverage_unknown, gap: false };
  if (!hasNeeds) return { text: BOOK_WORDS.read_nothing_needed, gap: false };
  // Nothing read is said only where no read began: a place read in part is said as read in part.
  const partial = c.partial ?? 0;
  if (c.places === 0 || c.unread - partial === c.places) return { text: BOOK_WORDS.read_nothing, gap: true };
  if (c.unread > 0 && partial === c.unread) return { text: BOOK_WORDS.read_part(partial, c.places), gap: true };
  if (c.unread > 0 && partial > 0)
    return { text: BOOK_WORDS.not_read_part(c.unread - partial, partial, c.places), gap: true };
  if (c.unread > 0) return { text: BOOK_WORDS.not_read(c.unread, c.places), gap: true };
  if (c.source?.kind === "cluster_audit") return { text: BOOK_WORDS.audit_off(c.source.off, c.source.of), gap: true };
  if (c.source?.kind === "object_reads") return { text: BOOK_WORDS.reads_off(c.source.off), gap: true };
  if (c.source?.kind === "flow_logs") return { text: BOOK_WORDS.flows_off[c.source.state], gap: true };
  return { text: c.where === undefined ? BOOK_WORDS.read_all(c.places) : BOOK_WORDS.read_in(c.where), gap: false };
}

// ---- the run summaries ----

function entryOf(o: Observed, id: string): RuleSummaryRule | undefined {
  return o.rules.find((r) => r.rule === id);
}

export function outcomeOf(e: RuleSummaryRule): "ran" | "unobserved" | "skipped" {
  if (e.checks.every((c) => c.outcome === "skipped")) return "skipped";
  return e.checks.some((c) => c.outcome === "unobserved" || c.outcome === "skipped") ? "unobserved" : "ran";
}

// The board's run history holds this many runs at most (render/dashboard-types.ts DashboardHistory).
const HISTORY_CAP = 400;

// The install's first full scan, when the board's run history still holds it: the oldest run of a history that has not
// reached its cap. Null when the history is full or empty.
export function firstFullScanOf(board: DashboardInput | null): string | null {
  const runs = board?.history.runs ?? [];
  return runs.length === 0 || runs.length >= HISTORY_CAP ? null : (runs[0]?.run_id ?? null);
}

function lastOf(observed: readonly Observed[], id: string, firstRun: string | null = null): LastResult | null {
  for (const o of observed) {
    const e = entryOf(o, id);
    if (e === undefined) continue;
    const opens = e.checks.map((c) => c.findings_open);
    return {
      at_ms: o.at_ms,
      ...(o.kind === undefined ? {} : { kind: o.kind, outcome: outcomeOf(e) }),
      run_id: o.run_id,
      ...(o.run_id !== null && o.run_id === firstRun ? { first: true } : {}),
      fresh: e.checks.reduce((n, c) => n + c.findings_new, 0),
      open: opens.some((x) => x === null) ? null : opens.reduce<number>((n, x) => n + (x ?? 0), 0),
      // A rule's checks read the same places, each counting the ones it missed: the rule missed the most any one did.
      unread: e.checks.reduce((n, c) => Math.max(n, c.unobserved_scopes), 0),
      incomplete: outcomeOf(e) !== "ran",
      evaluated: e.checks.filter((c) => c.outcome !== "skipped").length,
      skipped: e.checks.filter((c) => c.outcome === "skipped").length,
      skippedChecks: e.checks
        .filter((c) => c.outcome === "skipped")
        .map((c) => ({ id: c.id, missing: c.missing_inputs ?? [] })),
    };
  }
  return null;
}

function dailyOf(observed: readonly Observed[], id: string, now_ms: number, from_ms: number): (number | null)[] {
  const out = new Array<number | null>(HISTORY_DAYS).fill(0);
  for (let age = 0; age < HISTORY_DAYS; age++) {
    if (now_ms - (age + 1) * DAY_MS < from_ms) out[HISTORY_DAYS - 1 - age] = null;
  }
  for (const o of observed) {
    const e = entryOf(o, id);
    const age = Math.floor((now_ms - o.at_ms) / DAY_MS);
    if (e === undefined || age < 0 || age >= HISTORY_DAYS) continue;
    const day = out[HISTORY_DAYS - 1 - age];
    if (day === null || day === undefined) continue;
    out[HISTORY_DAYS - 1 - age] = day + e.checks.reduce((n, c) => n + c.findings_new, 0);
  }
  return out;
}

function found7Of(observed: readonly Observed[], id: string, now_ms: number): boolean {
  return observed.some((o) => {
    const e = entryOf(o, id);
    return e !== undefined && now_ms - o.at_ms < 7 * DAY_MS && e.checks.some((c) => c.findings_new > 0);
  });
}

/**
 * A result of the run the board is: its open count is the board's own (scanCountsOf), the one Findings lists, so the
 * rules' counts add up to the Findings total; Warden's own rows of the rule are counted apart.
 */
// The vulnerability rules' findings are listed on Vulnerabilities, from their own store, never on the board: their
// counts stay the run's own.
const OFF_BOARD_RULES: ReadonlySet<string> = new Set(["V-046", "V-047"]);

export function withBoardCounts(l: LastResult | null, id: string, counts: ScanCounts | null): LastResult | null {
  if (l === null || counts === null || l.run_id === null || l.run_id !== counts.run_id) return l;
  if (OFF_BOARD_RULES.has(id)) return l;
  const own = counts.ownByRule[id] ?? 0;
  return { ...l, open: counts.openByRule[id] ?? 0, ...(own > 0 ? { own } : {}) };
}

// ---- what a rule fed ----

/**
 * The casefile links: cases (30 days) holding a finding of `rule`, by the full scan's and the newest change check's
 * boards, and the agents' triage units citing one.
 */
function fedBy(
  live: LiveRead,
  board: DashboardInput | null,
  now_ms: number,
  hourly: DashboardInput | null = null,
): (rule: string) => Fed {
  if (live.kind !== "ok") return () => ({ kind: live.kind });
  const ruleOf = new Map<string, string>(
    [...(hourly?.findings ?? []), ...(board?.findings ?? [])].map((f) => [f.fid, f.rule_id]),
  );
  const since = now_ms - HISTORY_DAYS * DAY_MS;
  const cases = live.snap.cases.filter((c) => Date.parse(c.updated_at) >= since);
  const units = live.snap.triage ?? [];
  return (rule) => ({
    kind: "ok",
    cases: cases.filter((c) => c.findings.some((f) => ruleOf.get(f) === rule)).map((c) => c.case_id),
    agents: new Set(units.filter((u) => u.finding_ids.some((f) => ruleOf.get(f) === rule)).map((u) => u.unit_key)).size,
  });
}

// ---- the book ----

function bandOf([lo, hi]: readonly [string, string]): SeverityName[] {
  const a = SEVERITY_ORDER.indexOf(lo as SeverityName);
  const b = SEVERITY_ORDER.indexOf(hi as SeverityName);
  return SEVERITY_ORDER.slice(Math.max(0, a), Math.max(a, b) + 1);
}

function foldMap(state: FoldState | null, key: string): Readonly<Record<string, Readonly<Record<string, unknown>>>> {
  const v = state?.policy[key];
  return typeof v === "object" && v !== null && !Array.isArray(v)
    ? (v as Readonly<Record<string, Readonly<Record<string, unknown>>>>)
    : {};
}

export function adoptedPacks(state: FoldState | null): readonly string[] | null {
  if (state === null) return null;
  const v = state?.policy["rules.packs"];
  return Array.isArray(v) && v.length > 0 ? (v as string[]) : ["core"];
}

function shadowUntil(board: DashboardInput | null, id: string): string | null {
  const s = board?.rules?.find((r) => r.rule_id === id);
  if (s === undefined || s.status !== "shadow") return null;
  const since = Date.parse(s.since);
  return Number.isFinite(since) ? new Date(since + s.shadow_days * DAY_MS).toISOString() : null;
}

function customRows(
  input: BookInput,
  common: (
    id: string,
    collectors: readonly CollectorId[],
  ) => Pick<RuleRow, "coverage" | "last" | "daily" | "found7" | "fed">,
): RuleRow[] {
  const entries = foldMap(input.fold, "rules.custom");
  const changes = input.fold?.policy_changes["rules.custom"] ?? [];
  const pendingUnread = input.pendingRuleTurnOffUnread === true;
  const versionsOf = (id: string): number => changes.filter((c) => c.change.subject === id).length;
  const ids = new Set<string>(Object.keys(entries));
  for (const c of changes)
    if (typeof c.change.subject === "string" && /^CR-[0-9]{3}$/.test(c.change.subject)) ids.add(c.change.subject);
  const out: RuleRow[] = [];
  for (const id of [...ids].sort()) {
    const e = entries[id];
    const pendingTurnOff = input.pendingRuleTurnOff?.get(id) ?? null;
    if (e === undefined) {
      out.push({
        id,
        title: id,
        what: BOOK_WORDS.off_record,
        source: "yours",
        severities: [],
        status: "off",
        shadow_until: null,
        ...(pendingTurnOff !== null ? { pendingTurnOff } : {}),
        ...(pendingUnread ? { pendingTurnOffUnread: true } : {}),
        collectors: [],
        needs: [],
        checks: [],
        ...common(id, []),
        techniques: [],
        remediation: null,
        custom: { version: 0, mode: "shadow", previewed: false, versions: versionsOf(id) },
        changelog: [],
      });
      continue;
    }
    let body: Wdc1Rule | null = null;
    try {
      const parsed = Wdc1Rule.safeParse(JSON.parse(String(e.body)));
      body = parsed.success && parsed.data.id === id ? parsed.data : null;
    } catch {
      body = null;
    }
    const sev = SEVERITY_ORDER.includes(e.severity as SeverityName) ? [e.severity as SeverityName] : [];
    const collectors: CollectorId[] =
      body === null
        ? []
        : body.match.over === "asset"
          ? collectorsOf([body.match.kind as EvidenceKind])
          : ["cloudtrail-events"];
    const mode = e.status === "live" ? "live" : "shadow";
    out.push({
      id,
      title: body?.title ?? id,
      what: body?.what ?? BOOK_WORDS.off_record,
      source: "yours",
      severities: sev,
      status: body !== null && body.fields_sha256 !== FIELDS_SHA256 ? "field_changed" : mode,
      shadow_until: null,
      ...(pendingTurnOff !== null ? { pendingTurnOff } : {}),
      ...(pendingUnread ? { pendingTurnOffUnread: true } : {}),
      collectors,
      needs: [],
      checks: body === null ? [] : [{ id, what: body.what, needs: [] }],
      ...common(id, collectors),
      ...(body?.match.over === "event" ? { inputCalls: body.match.calls } : {}),
      techniques: [...(body?.techniques ?? [])].sort(),
      remediation: body?.fix ?? null,
      custom: {
        version: Number(e.version) || 0,
        ...(body === null ? {} : { entry: e as Readonly<Record<string, Json>> }),
        mode,
        previewed: typeof e.preview_sha256 === "string" && e.preview_sha256.length === 64,
        versions: versionsOf(id),
      },
      changelog: [],
    });
  }
  return out;
}

// A vendor title is older than the screen words: keeps one word off every screen, so the page says "setup".

export function buildRuleBook(input: BookInput): RuleBook {
  const runs = input.runs ?? [];
  const fullRuns = runs.filter((r) => r.kind === undefined);
  const changeRuns = [...runs.filter((r) => r.kind !== undefined), ...(input.quickLooks ?? [])].sort(
    (a, b) => b.at_ms - a.at_ms,
  );
  const lane = input.lane ?? [];
  const recorded = [...runs, ...lane];
  const observed = [...recorded, ...(input.quickLooks ?? [])].sort((a, b) => b.at_ms - a.at_ms);
  const fed = fedBy(input.live, input.board, input.now_ms, input.hourly ?? null);
  const flows = flowLogsOf(input.live);
  const firstRun = firstFullScanOf(input.board);
  // Only a board that holds the whole run counts for it: one cut to its worst rows does not.
  const counts = input.board === null ? null : wholeCountsOf(input.board, input.board.run.run_id);
  const common = (
    id: string,
    collectors: readonly CollectorId[],
    needs: readonly RuleNeed[] = [],
    unchecked = 0,
    earlier = 0,
  ) => {
    const fullLast = withBoardCounts(lastOf(fullRuns, id, firstRun), id, counts);
    const changeLast = lastOf(changeRuns, id, firstRun);
    const latestObserved = withBoardCounts(lastOf(observed, id, firstRun), id, counts);
    const openOnFull = counts?.openByRule[id] ?? fullLast?.open ?? 0;
    const changeSkipped = changeLast !== null && changeLast.skipped > 0 && changeLast.evaluated === 0;
    const fullRan = openOnFull > 0 || (fullLast !== null && (fullLast.evaluated ?? 0) > 0);
    const last = changeSkipped && fullRan && fullLast !== null ? fullLast : latestObserved;
    return {
      coverage: coverageOf(input.board, collectors, needs, flows, unchecked, earlier),
      last,
      ...(openOnFull > 0 ? { fullScanOpen: openOnFull } : {}),
      ...(changeLast !== null && last !== changeLast ? { changeCheckLast: changeLast } : {}),
      daily: dailyOf(recorded, id, input.now_ms, input.runs_from_ms ?? input.now_ms - HISTORY_DAYS * DAY_MS),
      found7: found7Of(recorded, id, input.now_ms),
      fed: fed(id),
    };
  };
  const rows: RuleRow[] = [];
  // The rule book keeps the release's default pack when no fold was read, as before; the board's extras say unknown.
  const adopted = adoptedPacks(input.fold) ?? ["core"];
  const rawSignedStatuses = input.fold?.policy["rules.status"];
  const signedStatuses: Readonly<Record<string, unknown>> =
    typeof rawSignedStatuses === "object" && rawSignedStatuses !== null && !Array.isArray(rawSignedStatuses)
      ? (rawSignedStatuses as Readonly<Record<string, unknown>>)
      : {};
  const pendingUnread = input.pendingRuleTurnOffUnread === true;

  for (const rule of input.registry) {
    const entry = catalogEntry(input.catalog, rule.id);
    const checks: CheckRow[] = (rule.checks ?? [{ id: rule.id, needs: rule.needs }]).map((c) => ({
      id: c.id,
      what: entry?.checks[c.id] ?? entry?.what ?? rule.title,
      needs: c.needs,
    }));
    const collectors = collectorsOf(rule.needs);
    const until = shadowUntil(input.board, rule.id);
    const heldSilent = signedStatuses[rule.id] === "shadow";
    const pendingTurnOff = input.pendingRuleTurnOff?.get(rule.id) ?? null;
    rows.push({
      id: rule.id,
      title: ruleScreenTitle(entry?.title ?? rule.title),
      what: entry?.what ?? rule.title,
      source: "warden",
      severities: bandOf(rule.band),
      status: !adopted.includes(rule.pack) ? "not_adopted" : heldSilent || until !== null ? "shadow" : "live",
      shadow_until: until,
      ...(heldSilent ? { heldSilent: true } : {}),
      ...(pendingTurnOff !== null ? { pendingTurnOff } : {}),
      ...(pendingUnread ? { pendingTurnOffUnread: true } : {}),
      collectors,
      needs: rule.needs,
      optionalInputNeeds: rule.checks?.flatMap((check) => check.optional ?? []) ?? [],
      checks,
      ...common(
        rule.id,
        collectors,
        rule.needs,
        counts?.uncheckedByRule[rule.id],
        counts?.uncheckedEarlierByRule[rule.id],
      ),
      techniques: entry === undefined ? [] : techniquesOf(entry),
      remediation: rule.remediation,
      custom: null,
      changelog: [],
    });
  }

  for (const pack of input.packs) {
    for (const r of pack.rules) {
      const collectors: CollectorId[] =
        r.match.over === "asset" ? collectorsOf([r.match.kind as EvidenceKind]) : ["cloudtrail-events"];
      const until = shadowUntil(input.board, r.id);
      const heldSilent = signedStatuses[r.id] === "shadow";
      const pendingTurnOff = input.pendingRuleTurnOff?.get(r.id) ?? null;
      rows.push({
        id: r.id,
        title: r.title,
        what: r.what,
        source: "pack",
        severities: [r.severity],
        status: pack.withdrawn
          ? "withdrawn"
          : !pack.adopted
            ? "not_adopted"
            : heldSilent || until !== null
              ? "shadow"
              : "live",
        shadow_until: until,
        ...(heldSilent ? { heldSilent: true } : {}),
        ...(pendingTurnOff !== null ? { pendingTurnOff } : {}),
        ...(pendingUnread ? { pendingTurnOffUnread: true } : {}),
        collectors,
        needs: [],
        checks: [{ id: r.id, what: r.what, needs: [] }],
        ...common(r.id, collectors),
        ...(r.match.over === "event" ? { inputCalls: r.match.calls } : {}),
        techniques: [...(r.techniques ?? [])].sort(),
        remediation: r.fix ?? null,
        custom: null,
        changelog: pack.changelog,
      });
    }
  }

  const configRecorderGaps = [
    ...new Set(
      input.board?.findings.flatMap((f) => {
        const { region } = projectScope(f);
        return f.rule_id === "V-002" &&
          f.title === CONFIG_ABSENT_TITLE &&
          f.state !== "RESOLVED" &&
          f.state !== "UNOBSERVED" &&
          region !== null &&
          region !== "global"
          ? [region]
          : [];
      }) ?? [],
    ),
  ].sort();
  for (const id of Object.keys(input.laneWhat).sort()) {
    const collectors: CollectorId[] = ["cloudtrail-events"];
    const laneHits = input.laneHour?.hits[id] ?? 0;
    const audit = ruleAudit(input.audit, id, laneHits, input.managementReady);
    const available =
      id === "LR-10"
        ? input.managementReady === true && (input.audit === undefined ? input.laneInput === true : audit.available)
        : laneHits > 0 || audit.receiving || (input.audit === undefined ? input.laneInput === true : audit.available);
    const history = lane.filter((o) => entryOf(o, id)?.checks.some((c) => c.findings_new > 0));
    rows.push({
      id,
      title: BOOK_WORDS.lane_titles[id] ?? BOOK_WORDS.lane_title_unknown,
      what: input.laneWhat[id] ?? "",
      source: "lane",
      severities: laneSeverities(id),
      status: available ? "live" : "unavailable",
      shadow_until: null,
      collectors,
      needs: [],
      checks: [{ id, what: input.laneWhat[id] ?? "", needs: [] }],
      ...common(id, collectors),
      last: lastOf(history, id) ?? (available ? lastOf(lane, id) : null),
      coverage: null,
      audit: {
        missing: audit.missing,
        newestEvent: input.audit?.newestEvent ?? null,
        observedFrom: audit.observedFrom,
      },
      ...(laneHits > 0 ? { laneHits } : {}),
      ...(audit.statusText === null ? {} : { laneStatusText: audit.statusText }),
      ...(id === "LR-01" && configRecorderGaps.length > 0 ? { configRecorderGaps } : {}),
      techniques: [...(LANE_TECHNIQUES[id] ?? [])].sort(),
      remediation: null,
      custom: null,
      changelog: [],
    });
  }

  rows.push(...customRows(input, common));

  const vendor = rows.filter((r) => r.source !== "yours");
  const techniques = new Set(rows.flatMap((r) => r.techniques));
  const latestLaneCycle =
    input.latestLaneCycle ??
    input.lane?.reduce<Observed | null>((last, seen) => (last === null || seen.at_ms > last.at_ms ? seen : last), null);
  return {
    ...(input.quickLooks === null ? { quickLooksRead: false as const } : {}),
    rows: rows
      .map(
        (row): RuleRow =>
          row.status === "live" &&
          (row.fullScanOpen ?? 0) === 0 &&
          (row.last?.open ?? 0) === 0 &&
          row.last !== null &&
          row.last.skipped > 0 &&
          row.last.evaluated === 0
            ? { ...row, status: "unavailable" }
            : row,
      )
      .map((row) =>
        row.status === "unavailable"
          ? { ...row, unavailable: unavailableCause(row, input.board, input.ecs === true) }
          : row,
      ),
    summary: {
      checks: vendor.reduce((n, r) => n + r.checks.length, 0),
      rules: vendor.length,
      packs: new Set(input.registry.map((r) => r.pack)).size + input.packs.filter((p) => p.adopted).length,
      techniques: techniques.size,
      yours: rows.filter((r) => r.source === "yours" && r.status !== "off").length,
    },
    runsRead: input.runs !== null,
    laneRead: input.lane !== null,
    ...(input.laneHour === undefined ? {} : { laneHour: input.laneHour }),
    ...(latestLaneCycle == null ? {} : { latestLaneCycle }),
    observed,
    board: input.board,
  };
}

// ---- the filters ----

export interface RuleFilters {
  readonly source: SourceKind | null;
  readonly sev: SeverityName | null;
  readonly sevs?: readonly SeverityName[];
  readonly status: StatusKey | null;
  readonly tech: string | null;
  readonly found: boolean;
  readonly unread: boolean;
}

export const NO_RULE_FILTERS: RuleFilters = Object.freeze({
  source: null,
  sev: null,
  status: null,
  tech: null,
  found: false,
  unread: false,
});

const TECH = /^T[0-9]{4}(?:\.[0-9]{3})?$/;

/** The filters in an address. */
export function parseRuleFilters(q: URLSearchParams): { filters: RuleFilters; unknown: boolean } {
  let unknown = false;
  const pick = <T extends string>(name: string, ok: (v: string) => v is T): T | null => {
    const v = q.get(name);
    if (v === null || v === "") return null;
    if (ok(v)) return v;
    unknown = true;
    return null;
  };
  const flag = (name: string, want: string): boolean => {
    const v = q.get(name);
    if (v === null || v === "") return false;
    if (v === want) return true;
    unknown = true;
    return false;
  };
  const rawSevs = q.getAll("sev").filter((v) => v !== "");
  const sevs: SeverityName[] = [];
  for (const v of rawSevs) {
    if ((SEVERITY_ORDER as readonly string[]).includes(v)) {
      if (!sevs.includes(v as SeverityName)) sevs.push(v as SeverityName);
    } else {
      unknown = true;
    }
  }
  const filters: RuleFilters = {
    source: pick("source", (v): v is SourceKind => (SOURCE_KINDS as readonly string[]).includes(v)),
    sev: sevs[0] ?? null,
    ...(sevs.length > 1 ? { sevs } : {}),
    status: pick("status", (v): v is StatusKey => (STATUS_KEYS as readonly string[]).includes(v)),
    tech: pick("tech", (v): v is string => TECH.test(v)),
    found: flag("found", "7"),
    unread: flag("unread", "1"),
  };
  return { filters, unknown };
}

export function ruleHasUnreadGap(r: Pick<RuleRow, "coverage" | "last">): boolean {
  if (
    r.coverage !== null &&
    (r.coverage.unread > 0 ||
      r.coverage.inputMissing === true ||
      r.coverage.source !== undefined ||
      (r.coverage.unreadEventRegions?.length ?? 0) > 0)
  )
    return true;
  return r.last !== null && (r.last.unread > 0 || r.last.skipped > 0);
}

export function ruleMatches(r: RuleRow, f: RuleFilters): boolean {
  if (f.source !== null && r.source !== f.source) return false;
  const sevs = f.sevs !== undefined && f.sevs.length > 0 ? f.sevs : f.sev === null ? [] : [f.sev];
  if (sevs.length > 0 && !r.severities.some((s) => sevs.includes(s))) return false;
  if (f.status !== null && r.status !== f.status) return false;
  if (f.tech !== null && !r.techniques.includes(f.tech)) return false;
  if (f.found && !r.found7) return false;
  if (f.unread && !ruleHasUnreadGap(r)) return false;
  return true;
}

// ---- drawing ----

export const rulePath = (id: string): string => `/rules/${id}`;

/** The severities a rule may give. The worst of them takes its severity colour, as on every other page. */
export function severityRangeHtml(r: Pick<RuleRow, "severities">): string {
  const lo = r.severities[0];
  const hi = r.severities[r.severities.length - 1];
  if (lo === undefined || hi === undefined) return escHtml(BOOK_WORDS.varies);
  const worst = `<span class="sev-${hi}">${escHtml(SEVERITY_LABEL[hi])}</span>`;
  return lo === hi ? worst : BOOK_WORDS.sev_range(escHtml(SEVERITY_LABEL[lo]), worst);
}

export function statusWords(
  r: Pick<RuleRow, "status" | "shadow_until"> & Partial<Pick<RuleRow, "audit" | "source" | "id">>,
): string {
  if (r.status === "shadow" && r.shadow_until !== null) return BOOK_WORDS.shadow_until(isoDateWords(r.shadow_until));
  if (r.status === "unavailable" && r.source === "lane" && r.id !== "LR-10") return SHARED_STATUS_WORDS.not_receiving;
  return STATUS_WORDS[r.status];
}

export function whenWords(at_ms: number): string {
  return dateTimeWords(at_ms);
}

export function configRecorderWords(r: Pick<RuleRow, "configRecorderGaps">): string | null {
  return r.configRecorderGaps === undefined ? null : BOOK_WORDS.config_recorder_gap(r.configRecorderGaps);
}

export function ruleRunWhen(at: number, kind: Observed["kind"], when = whenWords(at)): string {
  return kind === "quick_look"
    ? `${QUICK_LOOK} · ${when}`
    : kind === "change_check"
      ? `${SCAN_KIND_WORDS.change} · ${when}`
      : when;
}

export function lastWords(
  r: Pick<RuleRow, "last" | "source" | "id"> &
    Partial<Pick<RuleRow, "checks" | "coverage" | "status" | "configRecorderGaps" | "laneHits" | "laneStatusText">>,
  runsRead: boolean,
): string {
  if (r.id === "LR-10" && r.status === "unavailable") return BOOK_WORDS.recon_threshold_unavailable;
  if (r.source === "lane" && (r.laneHits ?? 0) > 0) {
    const n = r.laneHits as number;
    const hitLine = `${n} ${n === 1 ? "hit" : "hits"} in the last hour`;
    return r.laneStatusText ? `${hitLine} · ${r.laneStatusText}` : hitLine;
  }
  if (r.source === "lane" && r.status === "unavailable" && r.id !== "LR-10")
    return runsRead ? BOOK_WORDS.lane_input_unavailable : BOOK_WORDS.last_unread_lane;
  const gap = configRecorderWords(r);
  if (gap !== null && (r.last?.fresh ?? 0) === 0) return gap;
  if (r.last === null) {
    if (runsRead) return BOOK_WORDS.last_none;
    return r.source === "lane" ? BOOK_WORDS.last_unread_lane : BOOK_WORDS.last_unread;
  }
  const l = r.last;
  if (l.kind === "quick_look" && l.outcome !== undefined) {
    const outcome = BOOK_WORDS.outcome[l.outcome];
    const found = l.outcome === "ran" || l.fresh > 0 ? `. ${BOOK_WORDS.look_found(l.fresh)}` : "";
    return `${ruleRunWhen(l.at_ms, l.kind)}: ${outcome}${found}`;
  }
  // A rule none of whose checks could run found nothing because it looked at nothing: said so, never "Nothing found".
  const own0 = l.own ?? 0;
  if (
    l.skipped > 0 &&
    l.skipped >= (r.checks?.length ?? l.skipped) &&
    (l.open ?? 0) === 0 &&
    l.fresh === 0 &&
    own0 === 0
  )
    return `${ruleRunWhen(l.at_ms, l.kind)}: ${BOOK_WORDS.not_run_all}`;
  if (r.coverage?.unreadEventRegions !== undefined && l.fresh === 0 && (l.open ?? 0) === 0 && own0 === 0)
    return `${ruleRunWhen(l.at_ms, l.kind)}: ${BOOK_WORDS.part_evaluated}`;
  // The first full scan files what it finds as the starting point, not as new: it says what it found, as Runs counts it.
  // Warden's own rows (its self checks) are named apart and never in the found count, as Findings leaves them out.
  const own = l.own ?? 0;
  const ownOnly = own > 0 && (l.open ?? 0) === 0;
  const coverage = r.coverage?.runId === undefined || r.coverage.runId === l.run_id ? r.coverage : null;
  const unread = Math.max(l.unread, coverage?.unread ?? 0);
  const undecided = coverage?.history?.unchecked ?? 0;
  const incomplete = resultIncomplete({ last: l, coverage: coverage ?? null });
  const first = l.open ?? l.fresh;
  const found =
    l.first === true
      ? first > 0
        ? BOOK_WORDS.n_first(first)
        : incomplete
          ? null
          : ownOnly
            ? BOOK_WORDS.nothing_estate_first
            : BOOK_WORDS.n_first(0)
      : null;
  const parts = [
    ...(found !== null
      ? [found]
      : [
          ...(l.fresh > 0 && !ownOnly
            ? [BOOK_WORDS.n_new(l.fresh)]
            : incomplete
              ? []
              : [r.source === "lane" ? BOOK_WORDS.lane_no_match : BOOK_WORDS.nothing_new]),
          ...(l.open !== null && l.open > 0 ? [BOOK_WORDS.n_open(l.open)] : []),
        ]),
    ...(own > 0 ? [BOOK_WORDS.n_own(own)] : []),
    ...(undecided > 0 ? [BOOK_WORDS.findings_undecided(undecided)] : []),
    ...(unread > 0 ? [BOOK_WORDS.n_places(unread)] : []),
  ];
  if (parts.length === 0) parts.push(BOOK_WORDS.result_incomplete);
  return `${ruleRunWhen(l.at_ms, l.kind)}: ${parts.join(", ")}`;
}

export function resultIncomplete({ last, coverage }: Pick<RuleRow, "last" | "coverage">): boolean {
  return (
    last === null ||
    last.incomplete === true ||
    last.unread > 0 ||
    last.skipped > 0 ||
    (coverage !== null &&
      (coverage.unread > 0 ||
        coverage.inputMissing === true ||
        coverage.source !== undefined ||
        coverage.history !== undefined))
  );
}

/** Whether the 30-day strip says anything: scanner runs on two days or more. One day's strip is a row's number again. */
export function historyShown(book: Pick<RuleBook, "observed">): boolean {
  const days = new Set(book.observed.filter((o) => o.run_id !== null).map((o) => Math.floor(o.at_ms / DAY_MS)));
  return days.size >= 2;
}

/** A small bar strip, oldest day first; the bars are SVG so no style attribute is needed. */
export function stripHtml(daily: readonly (number | null)[]): string {
  const read = daily.filter((n): n is number => n !== null);
  const max = Math.max(1, ...read);
  const total = read.reduce((a, b) => a + b, 0);
  const bars = daily
    .map((n, i) => {
      // A day not read is drawn as a hollow tick, never as a zero bar.
      if (n === null) return `<rect x="${i * 4}" y="17" width="3" height="1" opacity="0.08"/>`;
      const h = n === 0 ? 1 : Math.max(2, Math.round((n / max) * 16));
      return `<rect x="${i * 4}" y="${18 - h}" width="3" height="${h}"${n === 0 ? ' opacity="0.25"' : ""}/>`;
    })
    .join("");
  const label =
    read.length === daily.length
      ? BOOK_WORDS.history_label(total)
      : BOOK_WORDS.history_label_partial(total, read.length);
  return `<svg class="strip" role="img" width="${daily.length * 4}" height="18" viewBox="0 0 ${daily.length * 4} 18" fill="currentColor" aria-label="${escHtml(label)}">${bars}</svg>`;
}

export function fedHtml(f: Fed): string {
  if (f.kind === "unread") return escHtml(BOOK_WORDS.fed_unread);
  if (f.kind === "none") return `<span class="muted">${escHtml(BOOK_WORDS.fed_none)}</span>`;
  const parts = [
    ...(f.cases.length > 0 ? [BOOK_WORDS.fed_cases(f.cases.length)] : []),
    ...(f.agents > 0 ? [BOOK_WORDS.fed_agents(f.agents)] : []),
  ];
  return parts.length === 0 ? `<span class="muted">${escHtml(BOOK_WORDS.fed_none)}</span>` : escHtml(parts.join(", "));
}

export function rulesHref(f: RuleFilters): string {
  const q = new URLSearchParams();
  if (f.source !== null) q.set("source", f.source);
  if (f.sev !== null) q.set("sev", f.sev);
  if (f.status !== null) q.set("status", f.status);
  if (f.tech !== null) q.set("tech", f.tech);
  if (f.found) q.set("found", "7");
  if (f.unread) q.set("unread", "1");
  const s = q.toString();
  return s === "" ? "/rules" : `/rules?${s}`;
}

function select(
  name: string,
  label: string,
  options: readonly (readonly [string, string])[],
  value: string | null,
): string {
  const opts = [["", BOOK_WORDS.any] as const, ...options]
    .map(([v, t]) => `<option value="${escHtml(v)}"${(value ?? "") === v ? " selected" : ""}>${escHtml(t)}</option>`)
    .join("");
  return `<label>${escHtml(label)} <select name="${name}">${opts}</select></label>`;
}

/** A technique's public name, or "" when the table has none. */
export function techniqueName(id: string): string {
  return ATTCK_NAMES[id as AttckId] ?? "";
}

/** A technique id with its public name when the table has one: "T1078.004 cloud accounts". */
function techniqueLabel(id: string): string {
  const name = ATTCK_NAMES[id as AttckId];
  return name === undefined ? id : `${id} ${name}`;
}

function filterBar(book: RuleBook, f: RuleFilters): string {
  const techs = [...new Set(book.rows.flatMap((r) => r.techniques))].sort();
  const chosenSevs = new Set(f.sevs !== undefined && f.sevs.length > 0 ? f.sevs : f.sev === null ? [] : [f.sev]);
  const sevChecks = SEVERITY_ORDER.map(
    (s) =>
      `<label><input type="checkbox" name="sev" value="${s}"${chosenSevs.has(s) ? " checked" : ""}> ${escHtml(SEVERITY_LABEL[s])}</label>`,
  ).join("");
  return `<form class="rules-filters card" method="get" action="/rules" data-auto-submit><div class="grid">${select(
    "source",
    BOOK_WORDS.filter_source,
    SOURCE_KINDS.map((s) => [s, SOURCE_WORDS[s]] as const),
    f.source,
  )}${select(
    "status",
    BOOK_WORDS.filter_status,
    STATUS_KEYS.map((s) => [s, STATUS_WORDS[s]] as const),
    f.status,
  )}${select(
    "tech",
    BOOK_WORDS.filter_technique,
    techs.map((t) => [t, techniqueLabel(t)] as const),
    f.tech,
  )}</div><div class="filter-group"><div class="filter-group" role="group" aria-label="${escHtml(BOOK_WORDS.filter_severity)}"><span class="muted">${escHtml(BOOK_WORDS.filter_severity)}</span> ${sevChecks}</div><label><input type="checkbox" name="found" value="7"${f.found ? " checked" : ""}> ${escHtml(BOOK_WORDS.filter_found)}</label><label><input type="checkbox" name="unread" value="1"${f.unread ? " checked" : ""}> ${escHtml(BOOK_WORDS.filter_unread)}</label><noscript><button type="submit" class="control">${escHtml(BOOK_WORDS.filter_apply)}</button></noscript><a class="control" href="/rules">${escHtml(BOOK_WORDS.clear)}</a></div></form>`;
}

/** The health record a live rule's coverage is answered from: Install's live-event reader block. */
export const LANE_HEALTH_HREF = "/install/reference/health#lane";

function missingRegions(missing: readonly string[]): string {
  if (!missing.length) return "";
  return `<details class="fold"><summary>${missing.length} ${missing.length === 1 ? "region" : "regions"} awaiting live events</summary><p>${escHtml(BOOK_WORDS.lane_missing(missing.join(", ")))}</p></details>`;
}

export function laneCoverageHtml(
  r: RuleRow,
  detail = false,
  cycle?: Pick<Observed, "at_ms" | "oldestEventSeconds">,
): string {
  const missing = r.audit?.missing ?? [];
  const gap = missingRegions(missing);
  const event = detail ? r.audit?.newestEvent : r.audit?.observedFrom;
  const label = detail ? BOOK_WORDS.lane_last_event : BOOK_WORDS.lane_observed;
  const time =
    event != null
      ? `<div>${escHtml(label)} <time datetime="${escHtml(event)}">${escHtml(whenWords(Date.parse(event)))}</time></div>`
      : "";
  return `<a href="${LANE_HEALTH_HREF}">${escHtml(BOOK_WORDS.lane_scope)}</a>${gap}${time}${cycle?.oldestEventSeconds === undefined ? "" : `. ${escHtml(BOOK_WORDS.lane_oldest(cycle.oldestEventSeconds, whenWords(cycle.at_ms)))}`}`;
}

/** How many of a rule's checks its last run could not run, beside how many it has; null before any run. */
export function skippedOf(
  r: Pick<RuleRow, "last" | "checks">,
): { skipped: number; checks: number; incomplete: boolean } | null {
  return r.last === null
    ? null
    : {
        incomplete: r.last.incomplete === true || r.last.unread > 0,
        skipped: r.last.skipped,
        checks:
          r.last.evaluated === undefined
            ? Math.max(r.checks.length, r.last.skipped)
            : r.last.evaluated + r.last.skipped,
      };
}

// A status that means the rule is not working as shipped stands out from Live.
const STATUS_LOOK: Readonly<Partial<Record<StatusKey, string>>> = {
  unavailable: "warn",
  field_changed: "warn",
  withdrawn: "warn",
  off: "muted",
  not_adopted: "muted",
};

export function statusHtml(r: Pick<RuleRow, "status" | "shadow_until">): string {
  const look = STATUS_LOOK[r.status];
  return look === undefined
    ? escHtml(statusWords(r))
    : `<span class="${look}">${look === "warn" ? "● " : ""}${escHtml(statusWords(r))}</span>`;
}

function laneSeverities(id: string): readonly SeverityName[] {
  const band = LANE_SEVERITY_BANDS[id as LaneRuleId];
  return band === undefined ? [] : bandOf(band);
}

let replayMap: TechniqueMap | null | undefined;

export function publicTestWords(r: Pick<RuleRow, "id" | "source">): string {
  if (r.source === "pack" || r.source === "yours") return BOOK_WORDS.tested_unavailable;
  if (replayMap === undefined) {
    const bytes = readBakedMap();
    replayMap = bytes === null ? null : parseTechniqueMap(bytes);
  }
  if (replayMap === null) return BOOK_WORDS.tested_unavailable;
  const row = replayMap.techniques.find((t) => t.rules.includes(r.id));
  if (row?.replay === undefined || row.variants === 0 || row.replay.total === 0) return BOOK_WORDS.not_tested;
  return BOOK_WORDS.replayed(row.replay.covered, row.replay.total);
}

function gapPlaceWords(r: RuleRow): string {
  const c = r.coverage;
  if (c?.unreadEventRegions !== undefined && c.unreadEventRegions.length > 0) {
    return c.unreadEventRegions.length === 1
      ? (c.unreadEventRegions[0] as string)
      : `${c.unreadEventRegions[0]} +${c.unreadEventRegions.length - 1}`;
  }
  if (c?.unreadPlaces !== undefined && c.unreadPlaces.length > 0) {
    return c.unreadPlaces.length === 1
      ? (c.unreadPlaces[0] as string)
      : `${c.unreadPlaces[0]} +${c.unreadPlaces.length - 1}`;
  }
  if (c?.source?.kind === "cluster_audit") return "cluster audit logs";
  if (c?.source?.kind === "object_reads") return "object reads";
  if (c?.source?.kind === "flow_logs") return "flow logs";
  const unread = Math.max(c?.unread ?? 0, r.last?.unread ?? 0);
  if (unread > 0) return `${unread} ${unread === 1 ? "place" : "places"}`;
  return "some inputs";
}

export function tableStatusOf(r: RuleRow): {
  readonly category: "running" | "gaps" | "waiting" | "off";
  readonly text: string;
  readonly cls: string;
} {
  if (r.status === "off" || r.status === "not_adopted" || r.status === "withdrawn" || r.status === "field_changed") {
    return { category: "off", text: BOOK_WORDS.status_off, cls: "pill muted" };
  }
  if (r.status === "unavailable") {
    return { category: "waiting", text: BOOK_WORDS.status_waiting, cls: "pill warn" };
  }
  const hasGap =
    (r.coverage !== null &&
      (r.coverage.unread > 0 ||
        r.coverage.inputMissing === true ||
        r.coverage.source !== undefined ||
        (r.coverage.unreadEventRegions?.length ?? 0) > 0)) ||
    (r.last !== null && (r.last.unread > 0 || r.last.skipped > 0));
  if (r.heldSilent === true) {
    return { category: "off", text: STATUS_WORDS.shadow, cls: "pill muted" };
  }
  if (r.status === "shadow") {
    return { category: hasGap ? "gaps" : "running", text: statusWords(r), cls: hasGap ? "pill warn" : "pill ok" };
  }
  if (hasGap) {
    return { category: "gaps", text: BOOK_WORDS.status_gaps(gapPlaceWords(r)), cls: "pill warn" };
  }
  return { category: "running", text: BOOK_WORDS.status_running, cls: "pill ok" };
}

function rowActionHtml(r: RuleRow): string {
  if (r.status === "not_adopted") {
    return `<div class="muted"><a href="/rules/updates">${escHtml(BOOK_WORDS.adopt_row_link)}</a></div>`;
  }
  if (r.source === "lane" || r.status === "off" || r.heldSilent === true) return "";
  if (r.pendingTurnOff != null) {
    return `<div class="muted"><a href="/pending">${escHtml(BOOK_WORDS.turn_off_waiting_link)}</a></div>`;
  }
  if (r.pendingTurnOffUnread === true) return "";
  if (NEVER_QUIET.rules.includes(r.id)) {
    return `<div class="muted">${escHtml(BOOK_WORDS.cannot_turn_off)}</div>`;
  }
  return `<div class="muted"><a href="${rulePath(r.id)}#turn-off">${escHtml(BOOK_WORDS.turn_off_row_link)}</a></div>`;
}

/** A rule's missing input and its next step, as the list, the rule's page and its How to fix all say it. */
export function causeHtml(c: UnavailableCause): string {
  const link =
    c.next.href === undefined ? "" : ` <a href="${escHtml(c.next.href)}">${escHtml(c.next.linkText ?? "")}</a>`;
  return `${escHtml(RULE_UNAVAILABLE_WORDS.line(c.input, c.why))} ${escHtml(c.next.text)}${link}`;
}

/** Every rule in exactly one of the header's groups, so its numbers add up to the rows below it. */
export function rulePartition(rows: readonly RuleRow[]) {
  const off = (r: RuleRow) => r.status === "off" || r.status === "withdrawn" || r.status === "field_changed";
  const notAdopted = rows.filter((r) => r.status === "not_adopted").length;
  const offN = rows.filter(off).length;
  const active = rows.filter((r) => r.status !== "not_adopted" && !off(r));
  // A rule that cannot run counts there whatever its kind: a live-event rule with no input is not waiting for events.
  const unavailable = active.filter((r) => r.status === "unavailable").length;
  const lane = active.filter((r) => r.source === "lane" && r.status !== "unavailable").length;
  const ran = active.filter((r) => r.source !== "lane" && r.status !== "unavailable").length;
  return { total: rows.length, ran, unavailable, notAdopted, lane, off: offN };
}

function rowHtml(r: RuleRow, runsRead: boolean, laneRead: boolean, strip: boolean, showFed: boolean): string {
  const st = tableStatusOf(r);
  const statusCell = `<span class="${st.cls}" data-rule-status="${st.category}">${escHtml(st.text)}</span>`;
  const fullScanOpenHtml =
    (r.fullScanOpen ?? 0) > 0
      ? `<div data-rule-full-scan><a href="${escHtml(findingsOfRuleHref(r.id))}">${escHtml(BOOK_WORDS.full_scan_evaluated_open(r.fullScanOpen as number, st.category === "gaps"))}</a></div>`
      : "";
  const changeCheckHtml =
    r.changeCheckLast != null
      ? `<div class="muted" data-rule-change-check>${escHtml(
          r.changeCheckLast.skipped > 0 && (r.changeCheckLast.evaluated ?? 0) === 0
            ? `${ruleRunWhen(r.changeCheckLast.at_ms, r.changeCheckLast.kind)}: ${BOOK_WORDS.change_check_not_run}`
            : lastWords({ ...r, last: r.changeCheckLast }, runsRead),
        )}</div>`
      : "";
  const coverageUnknown =
    r.source !== "lane" && r.coverage === null
      ? `<div class="muted">${escHtml(`${BOOK_WORDS.input_reads}: ${BOOK_WORDS.coverage_unknown}`)}</div>`
      : "";
  const cause =
    r.unavailable === undefined ? "" : `<div class="muted" data-rule-unavailable>${causeHtml(r.unavailable)}</div>`;
  const missing = r.source === "lane" ? (r.audit?.missing ?? []) : [];
  const laneGap = missingRegions(missing);
  const rowAction = rowActionHtml(r);
  return `<tr><th scope="row"><code>${escHtml(r.id)}</code></th><td><a href="${rulePath(r.id)}" title="${escHtml(r.title)}">${escHtml(r.title)}</a></td><td>${severityRangeHtml(r)}</td><td>${statusCell}</td><td>${fullScanOpenHtml}${escHtml(lastWords(r, r.source === "lane" ? laneRead : runsRead))}${changeCheckHtml}${cause}${coverageUnknown}${laneGap}</td>${strip ? `<td>${stripHtml(r.daily)}</td>` : ""}${showFed ? `<td>${fedHtml(r.fed)}</td>` : ""}<td data-label="${rowAction ? "Action" : ""}">${rowAction}</td></tr>`;
}

/** Auto-submit the Rules filter form whenever any checkbox or dropdown changes. */
export function rulesFilterScript(nonce: string): string {
  return `<style nonce="${escHtml(nonce)}">
main form.rules-filters>.grid{width:100%;margin:0;grid-template-columns:repeat(auto-fit,minmax(min(100%,14rem),1fr))}
main form.rules-filters>.grid label{display:grid;min-width:0;gap:var(--s-1);margin:0}
main form.rules-filters>.grid select{width:100%;min-width:0}
main form.rules-filters>.filter-group{width:100%}
main form.rules-filters .filter-group label{display:flex;gap:var(--s-1);align-items:center}
</style><script nonce="${escHtml(nonce)}">(function(){document.querySelectorAll('form[data-auto-submit]').forEach(function(f){f.addEventListener('change',function(){f.requestSubmit?f.requestSubmit():f.submit();});});})();</script>`;
}

/** What the last full scan found, by rule, in the numbers Findings shows: null before a board exists. */
function foundLine(book: RuleBook, hourlyFailure?: string, checkLine?: string): string {
  const checks = checkLine ? ` <a href="/install#needs">${escHtml(checkLine)}</a>` : "";
  if (book.board === null) return checks;
  const c = scanCountsOf(book.board);
  const found = Object.values(c.openByRule).filter((n) => n > 0).length;
  const rules = book.rows.filter((r) => r.source === "warden" || r.source === "pack").length;
  const summary = BOOK_WORDS.found_summary(found, rules, c.open, checkLine === undefined ? c.own : 0);
  return hourlyFailure === undefined
    ? `<p class="summary-line">${escHtml(summary)}${checks}</p>`
    : `<p class="summary-line">${escHtml(`${summary} ${hourlyFailure}`)}${checks}</p>`;
}

export function ruleListingWarnings(book: RuleBook): string {
  return (book.runListingWarnings ?? []).map((warning) => `<p class="warn">${escHtml(warning)}</p>`).join("");
}

export function renderRulesPage(
  book: RuleBook,
  query: URLSearchParams,
  canWrite: boolean,
  hourlyFailure?: string,
  nonce?: string,
  eventOutcomes?: Awaited<ReturnType<typeof readRulesEventOutcomes>>,
  checkLine?: string,
): { title: string; body: string } {
  const { filters, unknown } = parseRuleFilters(query);
  const matching = unknown ? [] : book.rows.filter((r) => ruleMatches(r, filters));
  const pageSize = 25;
  const pages = Math.ceil(matching.length / pageSize);
  const requested = Number(query.get("page"));
  const page = Number.isSafeInteger(requested) && requested > 0 && requested <= pages ? requested : 1;
  const shown = matching.slice((page - 1) * pageSize, page * pageSize);
  const pageLink = (target: number, rel: string, label: string) => {
    const q = new URLSearchParams(query);
    q.set("page", String(target));
    return `<a rel="${rel}" href="/rules?${escHtml(q.toString())}#rule-list">${label}</a>`;
  };
  const nav =
    pages > 1
      ? `<nav class="owned" aria-label="Rule pages">${page > 1 ? pageLink(page - 1, "prev", "Previous") : ""}<span>Page ${page} of ${pages} · ${matching.length} rules</span>${page < pages ? pageLink(page + 1, "next", "Next") : ""}</nav>`
      : "";
  const s = book.summary;
  const write = `<p>${canWrite ? `<a class="control primary" href="/rules/new">${escHtml(BOOK_WORDS.write)}</a> ` : ""}<a class="control" href="/rules/updates">${escHtml(UPDATE_WORDS.tab)}</a></p>`;
  const strip = historyShown(book);
  const showFed = shown.some((r) => r.fed.kind === "ok" && (r.fed.cases.length > 0 || r.fed.agents > 0));
  const head = [
    "id",
    "rule",
    "severity",
    "status",
    "last",
    ...(strip ? ["history"] : []),
    ...(showFed ? ["fed"] : []),
    "action",
  ]
    .map((k) => {
      const t = {
        id: BOOK_WORDS.col_id,
        rule: BOOK_WORDS.col_rule,
        severity: BOOK_WORDS.col_severity,
        status: BOOK_WORDS.col_status,
        last: BOOK_WORDS.col_last,
        history: BOOK_WORDS.col_history,
        fed: BOOK_WORDS.col_fed,
        action: "Action",
      }[k];
      return `<th scope="col">${escHtml(t ?? "")}</th>`;
    })
    .join("");
  const fedUnread = shown.some((r) => r.fed.kind === "unread")
    ? `<p class="warn">${escHtml(BOOK_WORDS.fed_unread)}</p>`
    : "";
  const table = unknown
    ? `<p class="warn">${escHtml(BOOK_WORDS.filter_unknown)}</p>`
    : shown.length === 0
      ? `<p>${escHtml(BOOK_WORDS.none_match)}</p>`
      : `${fedUnread}<div class="scroll"><table class="rules"><thead><tr>${head}</tr></thead><tbody>${shown.map((r) => rowHtml(r, book.runsRead, book.laneRead, strip, showFed)).join("")}</tbody></table></div>`;
  const script = nonce === undefined ? "" : rulesFilterScript(nonce);
  const source =
    book.sourceCommit == null
      ? ""
      : `<details class="fold"><summary>Release details</summary>${releaseSourceHtml(book.sourceCommit)}<a href="/install/reference/version">View release checks</a></details>`;
  return {
    title: BOOK_WORDS.title,
    body: `<h1>${escHtml(BOOK_WORDS.title)}</h1><p class="lede">${escHtml(BOOK_WORDS.list_lede)}</p><p class="summary-line">${escHtml(BOOK_WORDS.summary(s.checks, s.rules, s.packs, s.techniques, s.yours))}</p><p class="summary-line" data-rule-partition>${escHtml(RULE_UNAVAILABLE_WORDS.partition(rulePartition(book.rows)))}</p>${foundLine(book, hourlyFailure, checkLine)}${write}${filterBar(book, filters)}${ruleListingWarnings(book)}<p class="muted" data-read-basis>${escHtml(SCAN_READ_WORDS.basis)}</p><div id="rule-list">${nav}${table}${nav}</div>${eventOutcomes === undefined ? "" : renderEventOutcomes(eventOutcomes, query)}${source}${script}`,
  };
}

// Kept for the rule page's link into the grouped drill-down.
export function findingsOfRuleHref(id: string): string {
  return findingsHref({ ...NO_FILTERS, rule: id }, 1, { view: "rule", link: null });
}

// ---- reading ----

// A run's rule summary is written once and never changes, so a read is kept for the life of the process.
let summaryMemo = new WeakMap<StateStore, Map<string, Observed>>();
// Bound the history by both the lookback and the number of saved runs.
const RUNS_MAX = 1_000;

export function forgetRuleReads(): void {
  summaryMemo = new WeakMap();
}

async function readRuns(
  deps: ConsoleDeps,
  now_ms: number,
  store: StateStore,
  kind?: "change_check",
): Promise<{
  readonly runs: Observed[];
  readonly from_ms: number;
  readonly warning?: string;
  readonly unread?: boolean;
} | null> {
  try {
    const root = deps.store.state;
    const memo = summaryMemo.get(root) ?? new Map<string, Observed>();
    summaryMemo.set(root, memo);
    const listing = await store.listRunsPartial(now_ms - HISTORY_DAYS * DAY_MS);
    const listed = listing.runs.filter((r) => r.manifest && !r.failed && !r.died && !r.unrecorded);
    const all = listed
      .map((r) => ({ id: r.run_id, at: ulidTime(r.run_id).getTime() }))
      .filter((r) => r.at <= now_ms && now_ms - r.at < HISTORY_DAYS * DAY_MS)
      .sort((a, b) => b.at - a.at);
    const inWindow = all.slice(0, RUNS_MAX);
    const cut = all.length > inWindow.length;
    const from_ms = cut ? (inWindow.at(-1)?.at ?? now_ms) : now_ms - HISTORY_DAYS * DAY_MS;
    const out: Observed[] = [];
    let next = 0;
    const worker = async (): Promise<void> => {
      while (next < inWindow.length) {
        const r = inWindow[next++];
        if (r === undefined) continue;
        const key = `${kind ?? "full"}:${r.id}`;
        let entry = memo.get(key);
        if (entry === undefined) {
          const id = RunId.parse(r.id);
          const [summary, manifest] = await Promise.all([
            store.getRuleSummary(id),
            kind === "change_check" ? store.getManifest(id) : null,
          ]);
          if (summary === null || (kind === "change_check" && manifest?.run_id !== id)) continue;
          entry = {
            at_ms: manifest === null ? r.at : Date.parse(manifest.started),
            run_id: r.id,
            ...(kind === undefined ? {} : { kind }),
            rules: summary.rules,
          };
          if (memo.size >= 2 * RUNS_MAX) memo.clear();
          memo.set(key, entry);
        }
        out.push(entry);
      }
    };
    await Promise.all(Array.from({ length: Math.min(6, inWindow.length) }, worker));
    const label = kind === "change_check" ? "Change check list" : "Full scan list";
    return {
      runs: out,
      from_ms,
      ...(listing.failure && {
        unread: listing.failure.page === 1,
        warning: `${label} incomplete. ${listingFailureWords(listing.failure)}`,
      }),
    };
  } catch (e) {
    deps.log.warn("console.read.failed", { read: "rule_summaries", error: errorInfo(e) });
    return null;
  }
}

async function pendingRuleTurnOffsOf(
  deps: ConsoleDeps,
  fold: FoldState | null,
  foldFailed = false,
): Promise<{ readonly pending: ReadonlyMap<string, PendingRuleTurnOff>; readonly unread: boolean }> {
  const pending = new Map<string, PendingRuleTurnOff>();
  if (foldFailed) return { pending, unread: true };
  if (fold === null) return { pending, unread: false };
  const allWaiting = fold.decisions.filter(
    (d) => d.kind === "policy.change" && (d.status === "pending" || d.status === "locked"),
  );
  const waiting = allWaiting.slice(0, 50);
  const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
    typeof v === "object" && v !== null && !Array.isArray(v);
  let unread = allWaiting.length > waiting.length;
  for (const d of waiting) {
    let change: {
      readonly key?: unknown;
      readonly op?: unknown;
      readonly subject?: unknown;
      readonly value?: unknown;
    } | null = null;
    if (deps.authority?.body !== undefined) {
      try {
        const text = await deps.authority.body(d.body_sha256);
        if (text !== null) {
          const parsed = parseStrict(text);
          if (parsed.ok && isRecord(parsed.value) && isRecord(parsed.value.change)) change = parsed.value.change;
        }
      } catch (e) {
        deps.log.debug("console.read.failed", { read: "authority_body", error: errorInfo(e) });
        unread = true;
      }
    }
    if (change === null) {
      const remembered = draftedPolicyChange(d.body_sha256);
      if (remembered !== undefined) change = remembered;
    }
    if (change === null) {
      unread = true;
      continue;
    }
    const isRuleTurnOff =
      (change.key === "rules.status" && change.op === "set" && change.value === "shadow") ||
      (change.key === "rules.custom" && change.op === "unset");
    if (isRuleTurnOff && typeof change.subject === "string") {
      pending.set(change.subject, {
        body_sha256: d.body_sha256,
        until_ms: d.effective_at ?? d.apply_at ?? null,
        moreApprovals: Math.max(0, d.need - d.counted.length),
      });
    }
  }
  return { pending, unread };
}

/** Everything the Rules page and the rule page draw from, read once for the request. */
export async function loadRuleBook(
  ctx: { readonly deps: ConsoleDeps; readonly now: Date },
  board: DashboardInput | null,
  hourly: DashboardInput | null = null,
  includeSource = false,
): Promise<RuleBook> {
  const now_ms = ctx.now.getTime();
  const { deps } = ctx;
  let fold: FoldState | null = null;
  let foldFailed = false;
  try {
    fold = (await deps.authority?.fold()) ?? null;
  } catch (e) {
    foldFailed = true;
    deps.log.warn("console.read.failed", { read: "rules_fold", error: errorInfo(e) });
  }
  let packs: readonly PackView[] = [];
  try {
    packs = (await deps.rulePacks?.()) ?? [];
  } catch (e) {
    deps.log.warn("console.read.failed", { read: "rule_packs", error: errorInfo(e) });
  }
  const store = deps.store.state;
  const [full, checks, quick, laneRead, live, stocked, routes, cycle, planned, management, pendingTurnOffs] =
    await Promise.all([
      readRuns(deps, now_ms, store),
      typeof store.withProfile !== "function" ? null : readRuns(deps, now_ms, store.withProfile("log"), "change_check"),
      readQuickLooks(store, now_ms).catch((e) => {
        deps.log.debug("console.read.failed", { read: "quick_looks", error: errorInfo(e) });
        return null;
      }),
      readLiveAudit(deps, new Date(now_ms)),
      readLive({ deps }),
      includeSource && deps.authority?.stocked !== undefined
        ? (fold === null ? deps.authority.stocked(null) : stockedFor(deps.authority.stocked, fold)).catch(() => null)
        : null,
      readRouteGaps(deps.regionalAudit, now_ms),
      deps.config.installedScanner ? readCaseLane(deps, now_ms) : null,
      accountReadsOf({ deps }, board),
      readManagementOf({ deps }, board),
      pendingRuleTurnOffsOf(deps, fold, foldFailed),
    ]);
  const hour =
    laneRead?.hasLaneReceipts && !laneRead.receiptsIncomplete ? laneHourOf(laneRead.receipts, laneRead.now_ms) : null;
  const latest = hour?.receipts.find((r) => Date.parse(r.ended) <= now_ms);
  const audit = liveAudit(laneRead, now_ms, fold, board, planned);
  const lane =
    hour === null
      ? null
      : audit.receipts
          .filter((r) => r.persisted > 0)
          .map((r) => ({
            oldestEventSeconds: r.oldest_age_s,
            at_ms: Date.parse(r.ended),
            run_id: null,
            rules: laneRuleSummary(r).rules,
          }));
  const sourceCommit = runningSourceCommit(stocked);
  const runs =
    (!full || full.unread) && (!checks || checks.unread) ? null : [...(full?.runs ?? []), ...(checks?.runs ?? [])];
  const quickLooks: Observed[] | null =
    quick === null
      ? null
      : quick.receipts.map((item) => ({
          kind: "quick_look",
          at_ms: Date.parse(item.ended),
          run_id: null,
          rules: item.rules,
        }));
  const scope = fold?.policy["scope.regions"];
  const book = buildRuleBook({
    now_ms,
    ecs: isEcsHosting(deps.config),
    catalog: loadCatalog(),
    registry: RULES,
    laneWhat: LANE_RULE_WHAT,
    board,
    runs,
    quickLooks,
    ...(full === null ? {} : { runs_from_ms: Math.max(full.from_ms, checks?.from_ms ?? full.from_ms) }),
    lane,
    ...(latest === undefined
      ? {}
      : { latestLaneCycle: { at_ms: Date.parse(latest.ended), oldestEventSeconds: latest.oldest_age_s } }),
    ...(hour === null ? {} : { laneHour: { at: hour.at, hits: hour.counts.hits } }),
    audit,
    live,
    fold,
    packs,
    hourly,
    pendingRuleTurnOff: pendingTurnOffs.pending,
    pendingRuleTurnOffUnread: pendingTurnOffs.unread,
    managementReady:
      managementSigned(fold) &&
      management !== null &&
      board !== null &&
      Date.parse(board.run.finished) <= now_ms &&
      now_ms - Date.parse(board.run.finished) <= 25 * 3_600_000 &&
      management.rows.some((row) => row.region === GLOBAL_REGION && managementRoute(row)),
    laneInput:
      routes.kind === "read" &&
      scope !== null &&
      typeof scope === "object" &&
      "mode" in scope &&
      "regions" in scope &&
      scope.mode === "only" &&
      Array.isArray(scope.regions) &&
      routes.deployed.includes(GLOBAL_REGION) &&
      scope.regions.every((region) => typeof region === "string" && routes.deployed.includes(region)) &&
      cycle?.kind === "observed",
  });
  const runListingWarnings = [
    full?.warning,
    checks?.warning,
    quick?.warning && `Quick looks incomplete. ${quick.warning}`,
    ...(audit.receiptWarnings ?? []),
  ].filter((warning): warning is string => warning !== undefined);
  return { ...book, runListingWarnings, ...(sourceCommit !== null && { sourceCommit }) };
}
