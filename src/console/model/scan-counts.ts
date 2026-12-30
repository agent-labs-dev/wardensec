import { countOpenFindings, firstRaised, OPEN_STATES } from "../../model/finding-counts.js";
import { anchorMinutes, nextGridPoint } from "../../model/grid.js";
import { LOOK_ORDER, SEV_ORDER } from "../../render/dashboard.js";
import {
  BOARD_REFS,
  type DashboardInput,
  isBoardNodePortAssessment,
  isNotRechecked,
} from "../../render/dashboard-types.js";
import { projectRefs } from "../../rules/evidence-view.js";
import { defaultSchedule, LOG_CADENCE, pauseWords, type ScanSchedule } from "../../run/schedule.js";
import { readFailures } from "../words/read-failures.js";
import { estateBoard, ownCount, ownHealthOf, withEstateFindings } from "./own-health.js";
import { isPassThrough, type ProvenanceCounts, provenanceCounts } from "./provenance.js";

type BoardFinding = DashboardInput["findings"][number];
type Severity = BoardFinding["severity"];

/** Canonical open finding states across every console surface, API, mail, and CLI summary. */
export const OPEN_FINDING_STATES: ReadonlySet<BoardFinding["state"]> = OPEN_STATES;

/** Shipped fallback scan intervals (seconds) used when no custom schedule is signed. */
export const SHIPPED_INTERVALS = Object.freeze({
  full: defaultSchedule("unread", "full").interval_seconds,
  change: LOG_CADENCE.interval_seconds,
} as const);

export type FindingStanding =
  | "open"
  | "parked"
  | "unread"
  | "build"
  | "assessed"
  | "learning"
  | "shadow"
  | "suppressed"
  | "fixed";

const STANDING_ORDER: Readonly<Record<FindingStanding, number>> = {
  open: 0,
  parked: 1,
  unread: 2,
  build: 3,
  assessed: 4,
  learning: 5,
  shadow: 6,
  suppressed: 7,
  fixed: 8,
};

export function standingOfFinding(f: BoardFinding): FindingStanding {
  switch (f.state) {
    case "UNOBSERVED":
      if (isBoardNodePortAssessment(f)) return "assessed";
      return (f.cause ?? "build") === "build" ? "build" : "unread";
    case "LEARNING":
      return "learning";
    case "SHADOW":
      return "shadow";
    case "SUPPRESSED":
      return "suppressed";
    case "RESOLVED":
      return "fixed";
    default:
      return f.parked === undefined ? "open" : "parked";
  }
}

const OWNER_RULES: ReadonlySet<string> = new Set(["V-022"]);
const ACCESS_RULES: ReadonlySet<string> = new Set(["V-003", "V-004", "V-009", "V-010", "V-016", "V-017a", "V-028"]);
const EXPOSURE_RULES: ReadonlySet<string> = new Set([
  "V-001",
  "V-008",
  "V-011",
  "V-014",
  "V-014a",
  "V-014b",
  "V-015",
  "V-015a",
  "V-021",
  "V-027",
]);
const BLIND_RULES: ReadonlySet<string> = new Set(["V-002", "V-013", "V-013a", "V-019a"]);

/** Kind of risk as a rank: 0 owner/root, 1 identity access, 2 external exposure, 3 blind spot, 4 other. */
export function riskRankOf(f: Pick<BoardFinding, "rule_id">): number {
  if (OWNER_RULES.has(f.rule_id)) return 0;
  if (ACCESS_RULES.has(f.rule_id)) return 1;
  if (EXPOSURE_RULES.has(f.rule_id)) return 2;
  return BLIND_RULES.has(f.rule_id) ? 3 : 4;
}

/**
 * One canonical "worst first" comparator shared by Overview, Findings, Risks, Home, and fallback tables:
 * open before parked, not re-checked, learning, suppressed, and fixed; Warden's own before another service's alerts;
 * critical before info;
 * reopened/new/changed first; risk kind; oldest first; rule id; finding id.
 */
export function compareWorstFirst(a: BoardFinding, b: BoardFinding): number {
  return (
    STANDING_ORDER[standingOfFinding(a)] - STANDING_ORDER[standingOfFinding(b)] ||
    Number(isPassThrough(a)) - Number(isPassThrough(b)) ||
    SEV_ORDER[a.severity] - SEV_ORDER[b.severity] ||
    (LOOK_ORDER[a.state] ?? 9) - (LOOK_ORDER[b.state] ?? 9) ||
    riskRankOf(a) - riskRankOf(b) ||
    b.age_days - a.age_days ||
    a.rule_id.localeCompare(b.rule_id) ||
    a.fid.localeCompare(b.fid)
  );
}

/**
 * One run's board counted once for every page that states it: the estate's rows, as Findings lists them, without
 * Warden's own self codes (`own` counts them).
 */
export interface ScanCounts extends ProvenanceCounts {
  readonly run_id: string;
  /** Every row the estate's list holds. */
  readonly rows: number;
  /** Raised first by this run: new, or the first scan's starting point. */
  readonly found: number;
  readonly changed: number;
  readonly reopened: number;
  readonly fixed: number;
  readonly open: number;
  readonly openBy: Readonly<Record<Severity, number>>;
  /** Not re-checked: the run could not read where they are. A NodePort path assessment is not one. */
  readonly unchecked: number;
  readonly suppressed: number;
  /** Warden's own open self codes on the same board, left out of every count above. */
  readonly own: number;
  /** The same, by severity. */
  readonly ownBy: Readonly<Record<Severity, number>>;
  /** The first full scan: nothing earlier to compare with, so every row it raised is new. */
  readonly first: boolean;
  /** The open estate rows by rule: they add up to `open`, as Findings lists them; Rules states each one. */
  readonly openByRule: Readonly<Record<string, number>>;
  readonly uncheckedByRule: Readonly<Record<string, number>>;
  /** Of those, the rows an earlier scan raised: a row this scan raised and could not decide is not "from earlier". */
  readonly uncheckedEarlierByRule: Readonly<Record<string, number>>;
  /** Warden's own open rows by rule (its self checks, and its own property another rule files): apart from `open`. */
  readonly ownByRule: Readonly<Record<string, number>>;
}

function byRule(rows: readonly BoardFinding[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const f of rows) out[f.rule_id] = (out[f.rule_id] ?? 0) + 1;
  return out;
}

const COUNTS = new WeakMap<DashboardInput, ScanCounts>();

export function scanCountsOf(board: DashboardInput): ScanCounts {
  const estate = estateBoard(board);
  const kept = COUNTS.get(estate);
  if (kept !== undefined) return kept;
  const rows = estate.findings;
  const state = (s: BoardFinding["state"]) => rows.filter((f) => f.state === s).length;
  const unchecked = rows.filter(isNotRechecked);
  const started = Date.parse(estate.run.started);
  const earlier = unchecked.filter((f) => Date.parse(f.first_seen) < started);
  const open = rows.filter((f) => OPEN_STATES.has(f.state));
  const counts = countOpenFindings(open, (f) => f.severity);
  const counted = new Set(ownCount(estate).notes.map((n) => n.fid));
  const ownOpen = ownHealthOf(estate).filter((f) => counted.has(f.fid));
  const own = countOpenFindings(ownOpen, (f) => f.severity);
  const out: ScanCounts = {
    run_id: estate.run.run_id,
    rows: rows.length,
    found: rows.filter(firstRaised).length,
    changed: state("CHANGED"),
    reopened: state("REOPENED"),
    fixed: state("RESOLVED"),
    open: counts.open,
    openBy: counts.by,
    unchecked: unchecked.length,
    uncheckedByRule: byRule(unchecked),
    uncheckedEarlierByRule: byRule(earlier),
    suppressed: state("SUPPRESSED"),
    own: own.open,
    ownBy: own.by,
    first: estate.history.runs.filter((r) => r.run_id !== estate.run.run_id).length === 0,
    openByRule: byRule(open),
    ...provenanceCounts(open),
    ownByRule: byRule(ownOpen),
  };
  COUNTS.set(estate, out);
  return out;
}

/** The board's counts when they are the whole run's: none when the board kept only its worst rows. */
export function wholeCountsOf(board: DashboardInput | null | undefined, runId: string): ScanCounts | null {
  if (board === null || board === undefined || board.run.run_id !== runId) return null;
  if ((board.findings_truncated ?? 0) > 0) return null;
  return scanCountsOf(board);
}

type RunSummary = DashboardInput["history"]["runs"][number];

/** One run's open critical and high about the estate, and whether they are the estate's alone. */
export interface RunOpen {
  readonly critical: number;
  readonly high: number;
  /** False for a run recorded before its estate counts were: its counts are the ledger's, Warden's own rows included. */
  readonly estate: boolean;
}

/**
 * A run's open critical and high as every page states them: the estate's counts the run recorded; for the board's own
 * run, the board's counts (the same rows Findings lists); else the ledger's, marked as including Warden's own rows.
 */
export function runOpenOf(r: RunSummary, board: DashboardInput | null = null): RunOpen {
  const e = r.counts.estate;
  if (e !== undefined) return { critical: e.open_critical, high: e.open_high, estate: true };
  const whole = board === null ? null : wholeCountsOf(board, r.run_id);
  if (whole !== null) return { critical: whole.openBy.critical, high: whole.openBy.high, estate: true };
  return { critical: r.counts.open_critical, high: r.counts.open_high, estate: false };
}

/** A run's new and fixed rows about the estate, by the same rule. */
export function runChangeOf(r: RunSummary, board: DashboardInput | null = null): { found: number; fixed: number } {
  const e = r.counts.estate;
  if (e !== undefined) return { found: e.new, fixed: e.resolved };
  const whole = board === null ? null : wholeCountsOf(board, r.run_id);
  if (whole !== null) return { found: whole.found, fixed: whole.fixed };
  return { found: r.counts.new, fixed: r.counts.resolved };
}

// The newest hourly read and its board: what it found that this full scan's list does not hold open is listed
// beside it, each row opening its own finding.
export interface HourlyRead {
  readonly started: string;
  readonly state: string;
  // null: the change check left no board, or (with unread) its board could not be read.
  readonly board: DashboardInput | null;
  readonly unread?: true;
  readonly earlier?: readonly DashboardInput[];
  readonly incomplete?: boolean;
  readonly summariesOnly?: boolean;
  readonly earlierFailure?: string;
}

/** Whether a change check since the full scan left something that could not be read. The scan answers for older ones. */
export function changesUnread(full: DashboardInput, hourly: HourlyRead | null): boolean {
  if (hourly === null || !(Date.parse(hourly.started) > Date.parse(full.run.finished))) return false;
  return hourly.unread === true || (hourly.incomplete === true && hourly.summariesOnly !== true);
}

export function changeRows(full: DashboardInput, hourly: HourlyRead): Map<string, BoardFinding> {
  const rows = new Map<string, BoardFinding>();
  const boards = [...(hourly.earlier ?? []), ...(hourly.board === null ? [] : [hourly.board])];
  for (const check of boards.sort((a, b) => a.run.started.localeCompare(b.run.started))) {
    if (!(Date.parse(check.run.started) > Date.parse(full.run.finished))) continue;
    for (const f of estateBoard(check).findings) {
      if (f.state !== "UNOBSERVED" || !rows.has(f.fid)) rows.set(f.fid, f);
    }
  }
  return rows;
}

/** Exact change-check start timestamp for each finding raised or updated after the full scan. */
export function changeCheckTimes(full: DashboardInput, hourly: HourlyRead | null): ReadonlyMap<string, string> {
  const times = new Map<string, string>();
  if (hourly === null || !(Date.parse(hourly.started) > Date.parse(full.run.finished))) return times;
  const boards = [...(hourly.earlier ?? []), ...(hourly.board === null ? [] : [hourly.board])];
  for (const check of boards.sort((a, b) => a.run.started.localeCompare(b.run.started))) {
    if (!(Date.parse(check.run.started) > Date.parse(full.run.finished))) continue;
    for (const f of estateBoard(check).findings) {
      if (f.state !== "UNOBSERVED" || !times.has(f.fid)) times.set(f.fid, check.run.started);
    }
  }
  return times;
}

/** Prior full-scan severity for findings whose severity a change check raised. */
export function changeCheckPriorSeverities(
  full: DashboardInput,
  since: readonly BoardFinding[],
): ReadonlyMap<string, Severity> {
  const held = new Map(
    estateBoard(full)
      .findings.filter((f) => OPEN_STATES.has(f.state))
      .map((f) => [f.fid, f.severity] as const),
  );
  const prior = new Map<string, Severity>();
  for (const f of since) {
    const was = held.get(f.fid);
    if (was !== undefined && SEV_ORDER[f.severity] < SEV_ORDER[was]) prior.set(f.fid, was);
  }
  return prior;
}

// A full scan's history row (baseline, or carried at info) gives way to the hourly row filed above info on other calls;
// a row told at the rule's severity, only to an hourly row with a later burst. With bursts, sharing a call is the same
// burst; without, an hourly row citing every call of the full row's and one more is that later call.
export function newerHourly(full: BoardFinding, hourly: BoardFinding): boolean {
  const laterBurst =
    hourly.last_burst_at !== undefined &&
    (full.last_burst_at === undefined || Date.parse(hourly.last_burst_at) > Date.parse(full.last_burst_at));
  const bursts = full.last_burst_at !== undefined || hourly.last_burst_at !== undefined;
  const fullRefs = projectRefs(full);
  const hourlyRefs = projectRefs(hourly);
  const shared = hourlyRefs.some((ref) => fullRefs.includes(ref));
  const own = hourlyRefs.some((ref) => !fullRefs.includes(ref));
  // A row listed in part (boardRefs) covers by the full row's first refs and a larger count of calls.
  const fullCited = full.evidence_cited ?? fullRefs.length;
  const hourlyCited = hourly.evidence_cited ?? hourlyRefs.length;
  const cut = fullCited > fullRefs.length || hourlyCited > hourlyRefs.length;
  const covers =
    fullRefs.slice(0, cut ? BOARD_REFS - 1 : undefined).every((ref) => hourlyRefs.includes(ref)) &&
    (!cut || hourlyCited > fullCited);
  return (
    (full.state === "BASELINE" || full.severity === "info" || laterBurst) &&
    hourly.severity !== "info" &&
    hourly.state !== "BASELINE" &&
    OPEN_STATES.has(hourly.state) &&
    own &&
    (!shared || (!bursts && full.severity === "info" && covers))
  );
}

/** A check can contribute a newly open ID or newer evidence for an ID the full scan already holds. */
export function hourlyReplaces(prior: BoardFinding | undefined, row: BoardFinding): boolean {
  return (
    OPEN_STATES.has(row.state) && (prior === undefined || !OPEN_STATES.has(prior.state) || newerHourly(prior, row))
  );
}

/** Rows to use for current findings. Coverage and scan history stay on the full board. */
export function observedFindingsOf(
  board: DashboardInput,
  hourly: HourlyRead | null,
): {
  board: DashboardInput;
  since: BoardFinding[];
} {
  const full = estateBoard(board);
  if (hourly == null || !(Date.parse(hourly.started) > Date.parse(full.run.finished))) {
    return { board: full, since: [] };
  }
  const current = new Map(full.findings.map((f) => [f.fid, f]));
  const updates = new Map<string, BoardFinding>();
  for (const f of changeRows(full, hourly).values()) {
    const prior = current.get(f.fid);
    if (hourlyReplaces(prior, f)) updates.set(f.fid, f);
  }
  if (updates.size === 0) return { board: full, since: [] };
  for (const [id, row] of updates) current.set(id, row);
  return { board: withEstateFindings(full, [...current.values()]), since: [...updates.values()] };
}

export interface CanonicalOpenFindings {
  readonly board: DashboardInput | null;
  readonly open: readonly BoardFinding[];
  readonly counts: ScanCounts | null;
  readonly since: readonly BoardFinding[];
}

/**
 * One canonical open-finding population across every surface: unique estate finding instances
 * whose state is in `OPEN_FINDING_STATES` (`NEW | BASELINE | REOPENED | CHANGED | PERSISTING | OPEN`),
 * evaluated on the newest complete-or-partial full scan overlaid with newer change-check deltas
 * without double-counting, ordered worst-first.
 */
export function canonicalOpenFindings(
  board: DashboardInput | null,
  hourly: HourlyRead | null = null,
): CanonicalOpenFindings {
  if (board === null) return { board: null, open: [], counts: null, since: [] };
  const observed = observedFindingsOf(board, hourly);
  const seen = new Set<string>();
  const open: BoardFinding[] = [];
  for (const row of observed.board.findings) {
    if (!OPEN_FINDING_STATES.has(row.state) || seen.has(row.fid)) continue;
    seen.add(row.fid);
    open.push(row);
  }
  open.sort(compareWorstFirst);
  const counts = scanCountsOf(observed.board);
  return { board: observed.board, open, counts, since: observed.since };
}

export type NextScheduledScan =
  | {
      readonly kind: "scheduled";
      readonly atMs: number;
      readonly source: "signed schedule" | "default schedule";
    }
  | { readonly kind: "paused"; readonly untilWords: string }
  | { readonly kind: "suspended"; readonly schedule: string }
  | { readonly kind: "unknown"; readonly reason: string };

export interface NextScheduledRunOptions {
  readonly suspended?: boolean;
  readonly cronSchedule?: string;
  readonly cronValid?: boolean;
  readonly scheduleReadFailed?: boolean;
}

/**
 * Compute the next full scan time once for Rail, /api/status, /live.json, Home, Install, Runs,
 * and Settings. Falls back to `SHIPPED_INTERVALS.full` ("default schedule") when no custom
 * schedule is signed; returns "unknown" only when the schedule read itself failed or the CronJob
 * expression is unparseable.
 */
export function nextScheduledRun(
  signedSchedule: ScanSchedule | null,
  _lastRun: string | null,
  now: Date,
  options: NextScheduledRunOptions = {},
): NextScheduledScan {
  if (options.scheduleReadFailed === true) {
    return {
      kind: "unknown",
      reason: readFailures.scanCadence("incomplete"),
    };
  }
  if (options.suspended === true) {
    return { kind: "suspended", schedule: options.cronSchedule ?? "" };
  }
  if (signedSchedule !== null && signedSchedule.paused !== null) {
    return { kind: "paused", untilWords: pauseWords(signedSchedule.paused, now.getTime()) };
  }
  if (options.cronValid === false) {
    return { kind: "unknown", reason: "the schedule was not understood" };
  }
  const effective = signedSchedule ?? defaultSchedule("defaults", "full");
  const intervalSeconds =
    Number.isFinite(effective.interval_seconds) && effective.interval_seconds > 0
      ? effective.interval_seconds
      : SHIPPED_INTERVALS.full;
  const anchor = effective.anchor_utc || defaultSchedule("defaults", "full").anchor_utc;
  const atMs = nextGridPoint(now.getTime(), anchorMinutes(anchor), intervalSeconds);
  const source = signedSchedule !== null && signedSchedule.source === "ledger" ? "signed schedule" : "default schedule";
  return { kind: "scheduled", atMs, source };
}
