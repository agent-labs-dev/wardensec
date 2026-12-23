// The Health verdict (.1, 3.6.2): is Warden watching? Time is an argument, and lateness is measured from AWS time
// only (the clock rule): without an AWS reading a time-bound check is `unknown`, never computed from the node clock. A
// check that cannot be evaluated is `unknown`, never `pass`.

import type { RunState } from "../model/manifest.js";
import { CollectorId } from "../model/receipt.js";
import { DEFEND_DEPLOY_WINDOW_MS, RUN_LATE_GRACE_S } from "../plane/constants.js";
import { CELL_STATUSES, type Cell, type CellStatus, concentration } from "../rules/coverage/cells.js";
import { ASSURANCE_ROWS, type AssuranceRowState, POSTURE_ONLY_ROWS } from "../rules/selfcodes/core.js";
import { CHANGE_CHECK_ANSWERED } from "../rules/selfcodes/index.js";
import { CLOCK_SKEW_LIMIT_MS, type TrustedTime } from "../time/trusted.js";
import { changeEnd, watchingChanges } from "./change-read.js";
import { ALARM_TOKENS, HEALTH_CHECK_IDS, type LABEL_DOMAINS, type SCRAPER_IDS } from "./labels.js";
import type { HealthVerdict, RunTelemetry, WitnessView } from "./telemetry.js";
import { thresholdValue } from "./thresholds.js";
import { type CheckStatus, checkRunbook, type HealthCheckId, onlyLateSteps } from "./words.js";

export type { CheckStatus, HealthCheckId };
export type Scope = "full" | "integrity";
export type Verdict = HealthVerdict["verdict"];
export type Driver = HealthVerdict["driver"];

// The checks every surface outside the console shows ("I" in 3.6.2).
export const INTEGRITY_CHECKS: ReadonlySet<HealthCheckId> = new Set<HealthCheckId>([
  "cadence.full",
  "cadence.log",
  "run.state",
  "run.died",
  "coverage.reads",
  "coverage.places",
  "coverage.families",
  "freshness.trail",
  "chain.run",
  "chain.authority",
  "witness.fresh",
  "witness.checks",
  "license",
  "obs.telemetry",
  "obs.filters",
  "log.override",
  "assurance.drift",
]);

// In the integrity scope these count only when they fail ("I (fail only)").
const INTEGRITY_FAIL_ONLY: ReadonlySet<HealthCheckId> = new Set<HealthCheckId>(["chain.authority"]);

// An unknown among these makes at least `attention` (rule 2, closes AB H3).
export const CORE_CHECKS = Object.freeze([
  "cadence.full",
  "run.state",
  "coverage.reads",
  "chain.run",
  "witness.fresh",
  "obs.telemetry",
] as const satisfies readonly HealthCheckId[]);
const CORE: ReadonlySet<HealthCheckId> = new Set(CORE_CHECKS);

// Model trouble and the license reach `attention` at most (rule 5).
/**
 * How many whole days before its end a license asks a person to look. The license itself counts as expiring from 30
 * days, so a 30-day license is expiring from its first minute; that alone is not something to do yet.
 */
export const LICENSE_LOOK_DAYS = 14;

/** The license check: a valid license, or one expiring with more than LICENSE_LOOK_DAYS left, passes. */
export function licenseCheckStatus(state: string, daysLeft: number | null): CheckStatus {
  if (state === "valid") return "pass";
  if (state === "expiring" && daysLeft !== null && daysLeft > LICENSE_LOOK_DAYS) return "pass";
  return "attention";
}

const NEVER_FAIL: ReadonlySet<HealthCheckId> = new Set<HealthCheckId>(["model.canary", "model.spend", "license"]);

// Checks whose attention is advisory: a step that finished past its soft time budget, its results whole. The row keeps
// its attention and its numbers; the verdict, its headline and Needs you leave it out. A cut step still fails.
const ADVISORY: ReadonlySet<HealthCheckId> = new Set<HealthCheckId>(["steps.budget"]);

/** A check row at advisory attention: shown on its own row, never raising the verdict. */
export function isAdvisory(c: { readonly id: HealthCheckId; readonly status: CheckStatus }): boolean {
  return ADVISORY.has(c.id) && c.status === "attention";
}

// Checks whose failure is the Witness speaking (rule 4), and the check whose failure is the clock (rule 3).
const WITNESS_CHECKS: ReadonlySet<HealthCheckId> = new Set<HealthCheckId>(["witness.fresh", "witness.checks"]);
const CLOCK_CHECK: HealthCheckId = "cadence.full";

/**
 * A step that ran past its wall: `cut` when the breach cut its results, `missing` the reads a collect step left undone.
 */
export interface StepOverrun {
  step: RunTelemetry["steps"][number]["step"];
  duration_ms: number;
  wall_ms: number;
  cut: boolean;
  missing?: number;
}

const COLLECT_STEPS: ReadonlySet<string> = new Set(["collect_aws", "collect_k8s"]);

/**
 * The run's own record of its overruns, cut ones first, then the largest. A step the deadline stopped carries the error
 * it threw (run/lifecycle.ts). A collect step stops itself at its wall and returns without one, so its cut is the reads
 * it left unvisited or in flight there (run/collect.ts). Any other step that returned late wrote its results whole.
 */
export function stepOverruns(t: RunTelemetry): StepOverrun[] {
  const left = t.collect.unvisited + t.collect.inflight_at_wall;
  const out = t.steps.flatMap((s): StepOverrun[] => {
    if (s.outcome !== "breached" || s.wall_ms === null) return [];
    const short = COLLECT_STEPS.has(s.step) && left > 0;
    const row = { step: s.step, duration_ms: s.duration_ms, wall_ms: s.wall_ms };
    return [{ ...row, cut: s.error !== undefined || short, ...(short ? { missing: left } : {}) }];
  });
  const over = (o: StepOverrun) => o.duration_ms - o.wall_ms;
  return out.sort((a, b) => Number(b.cut) - Number(a.cut) || over(b) - over(a));
}

// The alarms on the notice topic; every other alarm pages.
const NOTICE_ALARMS: ReadonlySet<string> = new Set([
  "obs_block_missing",
  "runs_incomplete",
  "coverage_low",
  "notice_new",
]);
export const PAGER_ALARMS: readonly (typeof ALARM_TOKENS)[number][] = Object.freeze(
  ALARM_TOKENS.filter((a) => !NOTICE_ALARMS.has(a)),
);

// Heartbeat alarms whose first report can explain an older alarm reading.
const DEADMAN_ALARMS: ReadonlySet<string> = new Set([
  "deadman_anchor",
  "deadman_full",
  "deadman_log",
  "defend_deadman",
]);

export function dnsTrafficAlarm(alarm: (typeof ALARM_TOKENS)[number]): boolean {
  return alarm === "dns_nxdomain" || alarm === "dns_long_qname";
}

export function healthFailureCode(code: string, band: string): boolean {
  return band === "critical" || code === "DEADMAN_UNSUBSCRIBED";
}

/** A paging alarm in alarm at its newest read, named as itself, with when it was read. */
export interface PagingAlarm {
  readonly alarm: (typeof ALARM_TOKENS)[number];
  readonly since: string | null;
  /** When the run that read it read the alarms: the state is true as of then, not now. */
  readonly read_at: string;
  /**
   * A dead-man alarm in alarm since before the install's first full run started, while that run is the only one on
   * record and within the alarm's settle time of its start: it has not yet counted the install's first heartbeat.
   * Starting, not stopped. One still in alarm after that, or once a second full run is on record, is firing.
   */
  readonly starting: boolean;
  /** Defend's dead-man alarm while Defend is being set up (defendSetupOf), read before `due`. Not firing. */
  readonly defend_setup?: { readonly kind: DefendSetup; readonly due: string };
  /** Defend's dead-man alarm in alarm since before Defend's first report, at this time, read within its settle time. */
  readonly defend_reported?: string;
}

/** Defend chosen at setup with its set-up step not run, or on with its first self-check not due yet. */
export type DefendSetup = "owed" | "deploying";

/** Defend being set up, with when its first self-check is due (epoch ms) once it is on. */
export type DefendSetupState = { readonly kind: "owed" } | { readonly kind: "deploying"; readonly due: number };

/**
 * Whether Defend is still being set up, from the console's reads: chosen with its set-up step not run, or on with no
 * self-check yet inside its window (`firstDue`). Null once it reported or the window passed.
 */
export function defendSetupOf(
  fold: DefendFold | null | undefined,
  firstDue: number | null | undefined,
): DefendSetupState | null {
  if (fold === "owed") return { kind: "owed" };
  return fold === "on" && typeof firstDue === "number" && Number.isFinite(firstDue)
    ? { kind: "deploying", due: firstDue }
    : null;
}

type AlarmRow = RunTelemetry["alarms"][number];

/**
 * Each alarm's newest read: from the full run's telemetry or the newest change check's, whichever read the alarms
 * later. Both runs read every alarm of the plane in one call, so the change check's hourly read replaces the full run's
 * daily one. Null when neither run read the alarms.
 */
export function alarmReads(
  full: RunTelemetry | null,
  log: RunTelemetry | null,
): readonly { readonly row: AlarmRow; readonly read_at: string }[] | null {
  const reads = [full, log].flatMap((t) => {
    const at = ms(t?.alarms_read_at);
    return t === null || at === null ? [] : [{ t, at }];
  });
  if (reads.length === 0) return null;
  const newest = new Map<string, { row: AlarmRow; read_at: string; at: number }>();
  for (const { t, at } of reads) {
    for (const row of t.alarms) {
      const kept = newest.get(row.alarm);
      if (kept === undefined || at > kept.at) newest.set(row.alarm, { row, read_at: isoOf(at), at });
    }
  }
  return ALARM_TOKENS.flatMap((a) => {
    const r = newest.get(a);
    return r === undefined ? [] : [{ row: r.row, read_at: r.read_at }];
  });
}

// A dead-man alarm's window: one hour (src/selfcheck/deadman.ts, period_seconds), and the change checks' alarm judges
// two of them (infra/cloudformation/wardensec-hub.yaml, wardensec-deadman-log).
const DEADMAN_PERIOD_S = 3600;
const DEADMAN_LOG_PERIODS = 2;
// Defend's verifier ticks every minute and its alarm judges five one-minute windows: three of those spans.
const DEFEND_DEADMAN_SETTLE_S = 15 * 60;

/**
 * How long after the install's first full scan started a dead-man alarm may still be in alarm from before it without
 * anything having stopped: the full scans' alarm until the next full scan reads it, the change checks' alarm one change
 * check and its own two windows later, Defend's within minutes of its ticks.
 */
export function deadmanSettleS(
  alarm: (typeof ALARM_TOKENS)[number],
  intervals: { readonly full: number; readonly log: number | null },
): number {
  switch (alarm) {
    case "deadman_log":
      return (intervals.log ?? intervals.full) + DEADMAN_LOG_PERIODS * DEADMAN_PERIOD_S;
    case "defend_deadman":
      return DEFEND_DEADMAN_SETTLE_S;
    default:
      return intervals.full;
  }
}

/**
 * The paging alarms in alarm at their newest read (alarmReads). `runs` is how many full runs are on record (the recent
 * window, at least the last three): 1 means `full` is the install's first, whose start a dead-man alarm is judged by.
 * A dead-man alarm is starting while it has been in alarm since before that start and was read within its settle time
 * of it (deadmanSettleS); read in alarm after that, it is firing. Defend's, while Defend is still being set up (`setup`,
 * defendSetupOf), is the set-up when read before its first self-check is due; read at or after that, firing.
 */
export function pagingAlarms(
  full: RunTelemetry | null,
  log: RunTelemetry | null,
  runs: number,
  intervals: { readonly full: number; readonly log: number | null },
  setup: DefendSetupState | null = null,
  reportedAt: number | null = null,
): PagingAlarm[] {
  const started = runs <= 1 ? ms(full?.started) : null;
  return (alarmReads(full, log) ?? []).flatMap(({ row, read_at }): PagingAlarm[] => {
    if (row.state !== "ALARM" || !(PAGER_ALARMS as readonly string[]).includes(row.alarm)) return [];
    const since = ms(row.since);
    const read = ms(read_at);
    // Chosen and not run, no window has begun: it is bounded by its own time in alarm.
    const due =
      row.alarm !== "defend_deadman" || setup === null
        ? null
        : setup.kind === "deploying"
          ? setup.due
          : since === null
            ? null
            : since + DEFEND_DEPLOY_WINDOW_MS;
    if (setup !== null && due !== null && read !== null && read < due)
      return [
        {
          alarm: row.alarm,
          since: row.since,
          read_at,
          starting: false,
          defend_setup: { kind: setup.kind, due: isoOf(due) },
        },
      ];
    // In alarm since before Defend's first report, read before CloudWatch can have counted that report.
    if (
      row.alarm === "defend_deadman" &&
      reportedAt !== null &&
      since !== null &&
      read !== null &&
      since < reportedAt &&
      read < reportedAt + DEFEND_DEADMAN_SETTLE_S * 1000
    )
      return [{ alarm: row.alarm, since: row.since, read_at, starting: false, defend_reported: isoOf(reportedAt) }];
    const starting =
      DEADMAN_ALARMS.has(row.alarm) &&
      since !== null &&
      started !== null &&
      read !== null &&
      since < started &&
      read < started + deadmanSettleS(row.alarm, intervals) * 1000;
    return [{ alarm: row.alarm, since: row.since, read_at, starting }];
  });
}

/** A paging alarm that has not had time to settle: a dead-man alarm before its first count, or Defend's set-up. */
export const settling = (a: PagingAlarm): boolean =>
  a.starting || a.defend_setup !== undefined || a.defend_reported !== undefined;

// ---- Input ----

// The newest ledger record of a profile, from the reader's own fold.
export interface RunHead {
  run_id: string;
  state: RunState | "DIED";
  finished_at: string;
  // When the record was ingested into the ledger; null when not known.
  ingested_at: string | null;
}

// What the repeat conditions need from one full run ("twice in 7 days", "2 of the last 3 runs", "3 consecutive").
export interface RecentRun {
  at: string;
  boot_delay_s: number | null;
  // The largest share of its wall any step used; null when no step had a wall.
  step_wall_max: number | null;
  heap_ratio: number | null;
  rss_ratio: number | null;
  // Event families unobserved in that run.
  unobserved: readonly string[];
}

export interface ExportStatus {
  sink: (typeof LABEL_DOMAINS.sink)[number];
  enabled: boolean;
  // When the oldest record still waiting for the sink was made; null when nothing waits.
  backlog_since: string | null;
}

export interface ScrapeStatus {
  tokens: readonly {
    id: (typeof SCRAPER_IDS)[number];
    enabled: boolean;
    last_at: string | null;
    // A scrape receipt arrived before it could have.
    early: boolean;
  }[];
}

export interface HealthInput {
  dns_scope?: "shared" | "dedicated";
  telemetry: { full: RunTelemetry | null; log: RunTelemetry | null; orders: RunTelemetry | null };
  heads: { full: RunHead | null; log: RunHead | null; orders: RunHead | null };
  /** The newest full run's own marks (its board's degraded_by), when the reader holds that run's board. */
  full_marks?: readonly string[];
  /**
   * The newest read of changes of either kind (obs/change-read.ts), and whether a newer hourly check did not read.
   * Absent: the same rule over this input's heads.
   */
  log_read?: { at: string | null; missed: boolean; change_at: string | null };
  // Full runs, newest first, as far back as 7 days (at least the last three).
  recent_full: readonly RecentRun[];
  // The orders profile is on.
  orders_on: boolean;
  // The newest Witness statement, its signature checked by the reader, and the one before it.
  witness: WitnessView | null;
  witness_prev: WitnessView | null;
  // WITNESS_ABSENT is open: no Witness is registered or reachable.
  witness_absent: boolean;
  // false: the signed ledger binds no Witness at all (the launch release ships none), so there is nothing to read and the freshness
  // check does not apply. Absent or true: a Witness is expected, and a statement not read is unknown.
  witness_expected?: boolean;
  // From the signed projection or the reader's own fold.
  intervals_s: { full: number; log: number | null };
  exports: readonly ExportStatus[];
  // null: no scraper token is enabled.
  scrape: ScrapeStatus | null;
  // When the metrics pod's projection was made; null: this reader serves no projection.
  projection_at: string | null;
  // The filters and alarms of 3.7 against the release; null when not read.
  filters: "match" | "differ" | null;
  // Closed days or months without a rollup, and rollups not sealed; null when not read.
  rollups: { missing: number; unsealed: number } | null;
  // AWS time: the Date header of the reader's newest AWS response.
  now: TrustedTime;
  // Inputs this reader never reads: the checks that need only them are not run by it, which is not the same as an input
  // that should have come and did not.
  not_read?: readonly NotReadInput[];
  // The assurance panel's rows, each with whether its live state departed from the signed row. Only drift reaches the
  // verdict; a row's value (the posture) is never an input. Absent or null: not read.
  assurance?: AssuranceRead | null;
  // Defend in the console's own fold: on, chosen at setup with its set-up step not run, or off. Absent or null: not read.
  defend_fold?: DefendFold | null;
  // When Defend's first self-check is due, while it has not reported and its deployment window is open (the console's
  // own reads: the verifier's heartbeat and when Defend came on). Absent or null: due already, or not told.
  defend_first_due?: number | null;
  /** When Defend first reported since it came on (defend-first-due.ts); null when it has not or was not read. */
  defend_reported_at?: number | null;
  /** When Defend's deployment window ends, from when it came on (defend-first-due.ts); absent or null: not told. */
  defend_deploy_until?: number | null;
}

export type DefendFold = "on" | "owed" | "off";

export type NotReadInput = "filters" | "rollups";

export interface AssuranceRead {
  readonly rows: readonly AssuranceRowState[];
}

// ---- Helpers ----

const ms = (iso: string | null | undefined): number | null => {
  if (iso === null || iso === undefined) return null;
  const t = Date.parse(iso);
  return Number.isFinite(t) ? t : null;
};
const isoOf = (t: number): string => new Date(t).toISOString();
const ratio = (a: number, b: number | null): number | null => (b !== null && b > 0 ? a / b : null);

interface Result {
  status: CheckStatus;
  value?: number | null;
  target?: number | null;
  since?: string | null;
}
const PASS: Result = { status: "pass" };
const UNKNOWN: Result = { status: "unknown" };
const FAIL: Result = { status: "fail" };
const LEDGER_FAULTS: ReadonlySet<string> = new Set(["tampered", "ledger_broken"]);
const LEDGER_CODES: ReadonlySet<string> = new Set(["DEFEND_LEDGER_BROKEN", "DEFEND_LEDGER_TAMPERED"]);

// The facts the repeat conditions need, from one run's telemetry.
export function recentRunOf(t: RunTelemetry): RecentRun {
  let step: number | null = null;
  for (const s of t.steps) {
    const r = ratio(s.duration_ms, s.wall_ms);
    if (r !== null) step = Math.max(step ?? 0, r);
  }
  return {
    at: t.sealed_at,
    boot_delay_s: t.boot_delay_ms === null ? null : t.boot_delay_ms / 1000,
    step_wall_max: step,
    heap_ratio: ratio(t.memory.heap_peak_mb, t.memory.heap_limit_mb),
    rss_ratio: ratio(t.memory.rss_peak_mb, t.memory.container_limit_mb),
    unobserved: t.collect.families.filter((f) => f.outcome === "unobserved").map((f) => f.family),
  };
}

// The newest finish of a profile, from its telemetry or its ledger head.
function lastFinish(t: RunTelemetry | null, head: RunHead | null): number | null {
  const a = ms(t?.sealed_at);
  const b = ms(head?.finished_at);
  if (a === null) return b;
  if (b === null) return a;
  return Math.max(a, b);
}

// The newest read of changes: the reader's, or the same rule over this input's heads. Null: no hourly check has run.
function changeReadOf(c: HealthInput): { at: number | null; missed: boolean; change: number | null } | null {
  const r = c.log_read;
  if (r !== undefined) return { at: ms(r.at), missed: r.missed, change: ms(r.change_at) };
  if (c.telemetry.log === null && c.heads.log === null) return null;
  const readOf = (t: RunTelemetry | null, h: RunHead | null) =>
    h !== null && changeEnd(h.state, null, t).read ? lastFinish(t, h) : null;
  const log = readOf(c.telemetry.log, c.heads.log);
  const full = readOf(c.telemetry.full, c.heads.full);
  return { at: log === null ? full : full === null ? log : Math.max(log, full), missed: log === null, change: log };
}

// The cells of a run's scope vectors, for the concentration rule.
function cellsOf(t: RunTelemetry): Cell[] {
  const cells: Cell[] = [];
  for (const v of t.collect.by_scope) {
    v.status_by_collector.forEach((i, k) => {
      const status = CELL_STATUSES[i] as CellStatus | undefined;
      const collector = CollectorId.options[k];
      if (i < 0 || status === undefined || collector === undefined) return;
      if (v.region !== null) cells.push({ collector, account: v.account, status, region: v.region } as Cell);
      else if (v.cluster !== null) cells.push({ collector, account: v.account, status, cluster: v.cluster } as Cell);
    });
  }
  return cells;
}

const GAP_ATTENTION: readonly CellStatus[] = ["SUSPECT_ZERO", "DENIED", "CAPPED", "STARVED"];

// "x in 2 of the last 3 runs"
function nearRepeats(runs: readonly RecentRun[], near: (r: RecentRun) => boolean): boolean {
  const last = runs.slice(0, thresholdValue("near_limit.runs"));
  return last.filter(near).length >= thresholdValue("near_limit.repeats");
}

// ---- The checks ----

type Ctx = HealthInput & { at: number | null; runs: readonly RecentRun[] };

// No healthy sweep read while Defend deploys, unpaused: young (not due), late (the read's run started past the settle
// time after the first report), window (passed) or unknown. Never beside DEFEND_VERIFIER_SILENT: a verifier that swept.
export type DefendSweepState = "young" | "late" | "window" | "unknown";

export function defendSweepState(input: HealthInput): DefendSweepState | null {
  const t = input.telemetry.full;
  const d = t?.integrity.defend;
  if (t == null || d == null || d.paused || d.tick_age_s <= thresholdValue("defend.sweep.silence")) return null;
  const codes = new Set(t.self_codes.map((s) => s.code));
  if (!codes.has("DEFEND_DEPLOYING") || codes.has("DEFEND_VERIFIER_SILENT")) return null;
  const until = input.defend_deploy_until;
  if (typeof until !== "number" || !Number.isFinite(until)) return "unknown";
  if ((input.now.aws_ms ?? input.now.local_ms) >= until) return "window";
  const reported = input.defend_reported_at;
  const read = ms(defendReadRun(t, input.telemetry.log).started);
  const late = typeof reported === "number" && read !== null && read > reported + DEFEND_DEADMAN_SETTLE_S * 1000;
  return late ? "late" : "young";
}

export function defendSweepDue(input: HealthInput): number | null {
  const until = input.defend_deploy_until;
  if (typeof until !== "number") return null;
  const reported = input.defend_reported_at;
  return typeof reported === "number" ? Math.min(until, reported + DEFEND_DEADMAN_SETTLE_S * 1000) : until;
}

export const defendSweepNotDue = (input: HealthInput): boolean => defendSweepState(input) === "young";

/** The run whose Defend proof the verdict reads: the newest change check when withChangeCheckCodes took its numbers. */
function defendReadRun(full: RunTelemetry, log: RunTelemetry | null): RunTelemetry {
  const taken =
    log !== null &&
    log.profile === "log" &&
    log.integrity.defend !== null &&
    Date.parse(log.sealed_at) > Date.parse(full.sealed_at);
  return taken ? log : full;
}

/** DEFEND_DEPLOYING is told by defend.sweep's own row while young and past the window. */
export function defendDeployingTold(input: HealthInput): boolean {
  const s = defendSweepState(input);
  return s === "young" || s === "window";
}

const CHECKS: Readonly<Record<HealthCheckId, (c: Ctx) => Result>> = {
  "cadence.full": (c) => {
    const last = lastFinish(c.telemetry.full, c.heads.full);
    if (c.at === null || last === null) return UNKNOWN;
    const interval = c.intervals_s.full;
    const age_s = (c.at - last) / 1000;
    const failAt = interval + thresholdValue("cadence.full.fail_grace");
    const attendAt = interval + thresholdValue("cadence.full.attention_grace");
    const value = Math.floor(age_s);
    if (age_s > failAt) return { status: "fail", value, target: interval, since: isoOf(last + failAt * 1000) };
    if (age_s > attendAt) return { status: "attention", value, target: interval, since: isoOf(last + attendAt * 1000) };
    const window = thresholdValue("cadence.full.boot_delay_window") * 1000;
    const slow = c.runs.filter((r) => {
      const t = ms(r.at);
      return (
        t !== null &&
        c.at !== null &&
        c.at - t <= window &&
        (r.boot_delay_s ?? 0) > thresholdValue("cadence.full.boot_delay")
      );
    }).length;
    if (slow >= thresholdValue("cadence.full.boot_delay_repeats"))
      return { status: "attention", value, target: interval };
    return { status: "pass", value, target: interval };
  },
  "cadence.log": (c) => {
    const read = changeReadOf(c);
    if (read === null) return PASS; // the log profile has never run
    if (c.at === null) return UNKNOWN;
    const late = thresholdValue("cadence.log.late");
    if (read.at === null) return { status: "fail", target: late };
    const value = Math.floor((c.at - read.at) / 1000);
    if (!watchingChanges(read.at, c.at, late * 1000))
      return { status: "fail", value, target: late, since: isoOf(read.at + late * 1000) };
    // Watching on an earlier read while the newest hourly check did not read: a look, never a stop.
    return { status: read.missed ? "attention" : "pass", value, target: late };
  },
  "cadence.orders": (c) => {
    if (!c.orders_on) return PASS;
    if (c.at === null) return UNKNOWN;
    const last = lastFinish(c.telemetry.orders, c.heads.orders);
    const late = thresholdValue("cadence.orders.late");
    if (last === null) return { status: "fail", target: late };
    const age_s = (c.at - last) / 1000;
    return { status: age_s > late ? "fail" : "pass", value: Math.floor(age_s), target: late };
  },
  "run.state": (c) => {
    const s = c.heads.full?.state;
    if (s === undefined) return UNKNOWN;
    if (s === "FAILED" || s === "DIED") return { status: "fail" };
    if (s === "COMPLETE") return PASS;
    // Marked down only by steps that returned late, every read made: complete; steps.budget names the step.
    const t = c.telemetry.full;
    if (s === "DEGRADED" && c.full_marks !== undefined && onlyLateSteps(c.full_marks) && t !== null) {
      const { ok, wanted } = wantedReads(t.collect.status);
      if (wanted > 0 && ok === wanted && stepOverruns(t).every((o) => !o.cut)) return PASS;
    }
    return { status: "attention" };
  },
  "run.died": (c) => {
    if (c.at === null || (c.telemetry.full === null && c.telemetry.log === null)) return UNKNOWN;
    const window = thresholdValue("run.died.window") * 1000;
    const ids = new Set<string>();
    for (const t of [c.telemetry.full, c.telemetry.log]) {
      for (const d of t?.died ?? []) {
        const at = ms(d.started);
        if (at !== null && c.at - at <= window) ids.add(d.run_id);
      }
    }
    const n = ids.size;
    if (n >= thresholdValue("run.died.fail")) return { status: "fail", value: n };
    if (n >= thresholdValue("run.died.attention")) return { status: "attention", value: n };
    return { status: "pass", value: n };
  },
  "coverage.reads": (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    const st = t.collect.status;
    const { ok, wanted } = wantedReads(st);
    if (wanted <= 0) return UNKNOWN;
    const r = ok / wanted;
    const target = thresholdValue("coverage.reads.attention");
    const concentrated = concentration(cellsOf(t), thresholdValue("coverage.reads.concentration")).length > 0;
    if (r < thresholdValue("coverage.reads.fail") || concentrated) return { status: "fail", value: r, target };
    if (r < target || GAP_ATTENTION.some((s) => st[s] > 0)) return { status: "attention", value: r, target };
    return { status: "pass", value: r, target };
  },
  "coverage.places": (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    const u = t.collect.unwatched;
    const known = u.accounts + u.regions + u.clusters;
    if (u.new_since_prev > 0) return { status: "fail", value: known };
    return { status: known > 0 ? "attention" : "pass", value: known };
  },
  "coverage.families": (c) => {
    if (c.runs.length === 0) return UNKNOWN;
    const streak = thresholdValue("coverage.families.streak");
    const newest = c.runs[0] as RecentRun;
    if (c.runs.length >= streak) {
      let common = new Set(newest.unobserved);
      for (const r of c.runs.slice(1, streak)) common = new Set(r.unobserved.filter((f) => common.has(f)));
      if (common.size > 0) return { status: "fail", value: common.size };
    }
    return { status: newest.unobserved.length > 0 ? "attention" : "pass", value: newest.unobserved.length };
  },
  "freshness.trail": (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    const lags = [t.collect.trail.delivery_lag_s_max, t.collect.trail.stream_lag_s].filter(
      (x): x is number => x !== null,
    );
    if (lags.length === 0) return UNKNOWN;
    const lag = Math.max(...lags);
    if (lag > thresholdValue("freshness.trail.fail")) return { status: "fail", value: lag };
    const target = thresholdValue("freshness.trail.attention");
    return { status: lag > target ? "attention" : "pass", value: lag, target };
  },
  "steps.budget": (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    // a step that overran and still wrote its results is advisory attention; only an overrun that cut a step fails.
    const first = stepOverruns(t)[0];
    if (first !== undefined) {
      const value = first.duration_ms / 1000;
      return { status: first.cut ? "fail" : "attention", value, target: first.wall_ms / 1000 };
    }
    const near = thresholdValue("steps.budget.near");
    return { status: nearRepeats(c.runs, (r) => (r.step_wall_max ?? 0) > near) ? "attention" : "pass" };
  },
  memory: (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    const now = recentRunOf(t);
    const peak = Math.max(now.heap_ratio ?? 0, now.rss_ratio ?? 0);
    if (peak > thresholdValue("memory.fail")) return { status: "fail", value: peak };
    const near = thresholdValue("memory.attention");
    const repeated = nearRepeats(c.runs, (r) => Math.max(r.heap_ratio ?? 0, r.rss_ratio ?? 0) > near);
    return { status: repeated ? "attention" : "pass", value: peak, target: near };
  },
  "chain.run": (c) => {
    const t = c.telemetry.full;
    if (t === null || t.integrity.rc === null) return UNKNOWN;
    return { status: t.integrity.rc.verified ? "pass" : "fail" };
  },
  "chain.authority": (c) => {
    const a = c.telemetry.full?.integrity.authority;
    if (a === null || a === undefined) return UNKNOWN;
    if (!a.ok) return { status: "fail" };
    return { status: a.refused_new > 0 || a.pending_locked > 0 ? "attention" : "pass" };
  },
  "chain.defend": (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    // Off: nothing to verify. A ledger the run read verified as a chain against its head; one it could not read is
    // unknown, or failing when it read as tampered or broken.
    const unread = t.integrity.defend_unread;
    if (unread?.read === "ledger") return LEDGER_FAULTS.has(unread.reason) ? FAIL : UNKNOWN;
    if (t.integrity.defend === null && unread === undefined) return PASS;
    return t.self_codes.some((s) => LEDGER_CODES.has(s.code)) ? FAIL : PASS;
  },
  "defend.sweep": (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    const d = t.integrity.defend;
    if (d === null) return t.integrity.defend_unread === undefined ? PASS : UNKNOWN;
    const silence = thresholdValue("defend.sweep.silence");
    if (d.tick_age_s > silence) {
      // a verifier that has not ticked yet while Defend's stacks are still being created is the deployment.
      // DEFEND_VERIFIER_SILENT beside it is a verifier that swept and went quiet: failing, as any silence.
      const codes = new Set(t.self_codes.map((s) => s.code));
      const deploying = codes.has("DEFEND_DEPLOYING") && !codes.has("DEFEND_VERIFIER_SILENT");
      if (deploying && d.paused) return { status: "attention" };
      if (deploying && defendSweepNotDue(c)) return UNKNOWN;
      return { status: deploying ? "attention" : "fail", value: d.tick_age_s, target: silence };
    }
    return { status: d.paused ? "attention" : "pass", value: d.tick_age_s, target: silence };
  },
  "witness.fresh": (c) => {
    const w = c.witness;
    if (w === null) return c.witness_absent ? { status: "fail" } : c.witness_expected === false ? PASS : UNKNOWN;
    if (!w.verified) return { status: "fail" };
    const at = ms(w.at);
    if (c.at === null || at === null) return UNKNOWN;
    const max = thresholdValue("witness.fresh.max_age");
    const age_s = (c.at - at) / 1000;
    return age_s > max
      ? { status: "fail", value: Math.floor(age_s), target: max, since: isoOf(at + max * 1000) }
      : { status: "pass", value: Math.max(0, Math.floor(age_s)), target: max };
  },
  "witness.checks": (c) => {
    const w = c.witness;
    if (w === null || !w.verified) return UNKNOWN;
    const checks = Object.entries(w.integrity);
    if (checks.some(([, s]) => s === "FAIL")) return { status: "fail" };
    const prev = c.witness_prev;
    if (prev?.verified) {
      const prevIntegrity = prev.integrity as Record<string, string>;
      if (checks.some(([k, s]) => s === "UNREAD" && prevIntegrity[k] === "UNREAD")) return { status: "attention" };
    }
    return PASS;
  },
  "self.critical": (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    if (t.self_codes.some((s) => healthFailureCode(s.code, s.band))) return { status: "fail" };
    const held = defendDeployingTold(c);
    const high = t.self_codes.some((s) => s.band === "high" && !(held && s.code === "DEFEND_DEPLOYING"));
    return { status: high ? "attention" : "pass" };
  },
  // fails on any departure from a signed row. Posture rows that are not drift never reach it, and a read that is not
  // exactly every panel row, each once, with boolean drift is unknown, never pass (principle 7: a row that was not read
  // is not a row that did not drift).
  "assurance.drift": (c) => {
    const a = c.assurance;
    if (a === null || a === undefined || typeof a !== "object" || !Array.isArray(a.rows)) return UNKNOWN;
    const known: ReadonlySet<string> = new Set(ASSURANCE_ROWS);
    const drifted = new Set<string>();
    const seen = new Set<string>();
    for (const r of a.rows as readonly unknown[]) {
      if (r === null || typeof r !== "object") return UNKNOWN;
      const { id, drift } = r as { id?: unknown; drift?: unknown };
      if (typeof id !== "string" || !known.has(id) || seen.has(id) || typeof drift !== "boolean") return UNKNOWN;
      seen.add(id);
      if (drift && !POSTURE_ONLY_ROWS.has(id as AssuranceRowState["id"])) drifted.add(id);
    }
    if (seen.size !== known.size) return UNKNOWN;
    return { status: drifted.size > 0 ? "fail" : "pass", value: drifted.size, target: 0 };
  },
  "model.canary": (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    const trouble = t.intel.canary.hits.length > 0 || t.intel.model_state === "tripped";
    return { status: trouble ? "attention" : "pass" };
  },
  "model.spend": (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    const i = t.intel;
    const share = ratio(i.day_usd_micros, i.day_cap_micros);
    let reported = 0;
    let list = 0;
    for (const call of i.calls) {
      if (call.usd_list_micros === null) continue;
      reported += call.usd_reported_micros;
      list += call.usd_list_micros;
    }
    const drift = list > 0 ? Math.abs(reported - list) / list : 0;
    const high =
      (share ?? 0) > thresholdValue("model.spend.day_cap") || drift > thresholdValue("model.spend.cost_drift");
    return { status: high ? "attention" : "pass", value: share, target: thresholdValue("model.spend.day_cap") };
  },
  license: (c) => {
    const t = c.telemetry.full;
    if (t === null || t.license.state === null) return UNKNOWN;
    return { status: licenseCheckStatus(t.license.state, t.license.days_left), value: t.license.days_left };
  },
  "delivery.notify": (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    const d = t.delivery_prev;
    if (d === null) return PASS;
    const configured = [d.email, ...d.webhooks].filter((s) => s !== "skipped");
    const allFailed = configured.length > 0 && configured.every((s) => s === "failed" || s === "refused");
    return { status: allFailed ? "attention" : "pass" };
  },
  "export.lag": (c) => {
    const enabled = c.exports.filter((e) => e.enabled);
    if (enabled.length === 0) return PASS;
    if (c.at === null) return UNKNOWN;
    const limit_s = thresholdValue("export.lag.intervals") * c.intervals_s.full;
    let oldest = 0;
    for (const e of enabled) {
      const since = ms(e.backlog_since);
      if (since !== null) oldest = Math.max(oldest, (c.at - since) / 1000);
    }
    return { status: oldest > limit_s ? "attention" : "pass", value: Math.floor(oldest), target: limit_s };
  },
  "alarms.pager": (c) => {
    const reads = alarmReads(c.telemetry.full, c.telemetry.log);
    if (reads === null) return UNKNOWN;
    const setup = defendSetupOf(c.defend_fold, c.defend_first_due);
    const firing = pagingAlarms(
      c.telemetry.full,
      c.telemetry.log,
      c.runs.length,
      c.intervals_s,
      setup,
      c.defend_reported_at ?? null,
    );
    const active = firing.filter((a) => !settling(a));
    const sharedDns = (a: PagingAlarm) => c.dns_scope === "shared" && dnsTrafficAlarm(a.alarm);
    const fired = active.filter((a) => !sharedDns(a));
    if (fired.length > 0) {
      // Failing since the earliest of the firing alarms went into alarm, when CloudWatch said when.
      const at = fired.flatMap((a) => (ms(a.since) === null ? [] : [ms(a.since) as number]));
      return { status: "fail", since: at.length === 0 ? null : isoOf(Math.min(...at)) };
    }
    // A dead-man alarm that has not yet counted the install's first run has no answer until the next full scan, and
    // Defend's none while Defend is set up: unansweredOf says when that is due.
    if (active.some(sharedDns)) return { status: "attention" };
    if (firing.length > 0) return UNKNOWN;
    const after = thresholdValue("alarms.pager.insufficient_after") * 1000;
    const stale = reads.some(({ row, read_at }) => {
      const since = ms(row.since);
      const read = ms(read_at);
      return (
        (PAGER_ALARMS as readonly string[]).includes(row.alarm) &&
        row.state === "INSUFFICIENT_DATA" &&
        since !== null &&
        read !== null &&
        read - since > after
      );
    });
    return { status: stale ? "attention" : "pass" };
  },
  "obs.telemetry": (c) => {
    const have = c.telemetry.full?.run_id ?? null;
    const named = c.witness?.verified ? c.witness.heads.full : null;
    const head = c.heads.full;
    if (named === null && head === null) return UNKNOWN;
    if (named !== null && named !== have) {
      // The Witness names a full run with no telemetry: failing once the run has been in the ledger for the grace.
      const ingested = head !== null && head.run_id === named ? ms(head.ingested_at) : null;
      if (c.at === null || ingested === null) return UNKNOWN;
      if ((c.at - ingested) / 1000 > thresholdValue("obs.telemetry.ingest_grace")) return { status: "fail" };
    }
    return { status: head !== null && head.run_id !== have ? "attention" : "pass" };
  },
  "obs.rollup": (c) => {
    if (c.rollups === null) return UNKNOWN;
    return { status: c.rollups.missing + c.rollups.unsealed > 0 ? "attention" : "pass" };
  },
  "obs.scrape": (c) => {
    if (c.scrape === null) return PASS;
    const enabled = c.scrape.tokens.filter((s) => s.enabled);
    if (enabled.length === 0) return PASS;
    if (enabled.some((s) => s.early)) return { status: "attention" };
    if (c.at === null) return UNKNOWN;
    const silence = thresholdValue("obs.scrape.silence") * 1000;
    const quiet = enabled.some((s) => {
      const last = ms(s.last_at);
      return last === null || (c.at as number) - last > silence;
    });
    return { status: quiet ? "attention" : "pass" };
  },
  "obs.filters": (c) => (c.filters === null ? UNKNOWN : { status: c.filters === "match" ? "pass" : "fail" }),
  "obs.projection": (c) => {
    const at = ms(c.projection_at);
    if (c.projection_at === null) return PASS;
    if (c.at === null || at === null) return UNKNOWN;
    const max = thresholdValue("obs.projection.max_age");
    const age_s = (c.at - at) / 1000;
    return { status: age_s > max ? "attention" : "pass", value: Math.floor(age_s), target: max };
  },
  "log.override": (c) => {
    const t = c.telemetry.full;
    if (t === null) return UNKNOWN;
    return { status: t.log_level_override ? "fail" : "pass" };
  },
};

// The late grace the Witness pages on is the one cadence.full fails on.
if (thresholdValue("cadence.full.fail_grace") !== RUN_LATE_GRACE_S) throw new Error("cadence.full late grace drifted");
// The input carries two statements, the newest and the one before: "UNREAD twice" is exactly that pair.
if (thresholdValue("witness.checks.unread_repeats") !== 2) throw new Error("witness.checks reads two statements");

// ---- Checks with no answer, and why ----

/**
 * Why a check that has no answer has none, when that is known. `not_due`: its first input cannot have come yet, and
 * `due` is when it can (a dead-man alarm the install's first full scan found in alarm is due when it should have settled).
 * `not_run`: nothing on this install feeds it (no Watchdog is bound, this reader does not read its input, or
 * the run reads event history, which has no trail stream to be late). Every other unknown check should have had an
 * input and had none: the console says it cannot tell.
 */
export type Unanswered =
  | { readonly id: HealthCheckId; readonly kind: "not_due"; readonly due: string }
  | { readonly id: HealthCheckId; readonly kind: "not_run" };

export function unansweredOf(input: HealthInput, v: Pick<HealthVerdict, "checks">): Unanswered[] {
  const notRead = new Set(input.not_read ?? []);
  const at = input.now.aws_ms ?? input.now.local_ms;
  const full = input.telemetry.full;
  const why = (id: HealthCheckId): Unanswered | null => {
    switch (id) {
      case "alarms.pager": {
        const runs = input.recent_full.length > 0 ? input.recent_full.length : full === null ? 0 : 1;
        const setup = defendSetupOf(input.defend_fold, input.defend_first_due);
        const firing = pagingAlarms(
          full,
          input.telemetry.log,
          runs,
          input.intervals_s,
          setup,
          input.defend_reported_at ?? null,
        );
        const started = ms(full?.started);
        if (firing.length === 0 || !firing.every(settling)) return null;
        // Due when the last of them should have settled: Defend's at the end of its window, each other at its own
        // settle time after the first full scan started.
        const dues = firing.map((a) =>
          a.defend_setup !== undefined
            ? ms(a.defend_setup.due)
            : a.defend_reported !== undefined
              ? (ms(a.defend_reported) ?? 0) + DEFEND_DEADMAN_SETTLE_S * 1000
              : started === null
                ? null
                : started + deadmanSettleS(a.alarm, input.intervals_s) * 1000,
        );
        if (dues.some((d) => d === null)) return null;
        const due = Math.max(...(dues as number[]));
        return at < due ? { id, kind: "not_due", due: isoOf(due) } : null;
      }
      case "defend.sweep":
        return defendSweepNotDue(input) ? { id, kind: "not_due", due: isoOf(defendSweepDue(input) as number) } : null;
      // No Watchdog is bound: nothing on this install makes the checks. A bound one that is not read stays unknown.
      case "witness.checks":
        return input.witness === null && input.witness_expected === false ? { id, kind: "not_run" } : null;
      case "obs.filters":
        return input.filters === null && notRead.has("filters") ? { id, kind: "not_run" } : null;
      case "obs.rollup":
        return input.rollups === null && notRead.has("rollups") ? { id, kind: "not_run" } : null;
      case "freshness.trail": {
        const trail = full?.collect.trail;
        return full?.collect.event_source === "lookup_events" &&
          trail?.delivery_lag_s_max === null &&
          trail.stream_lag_s === null
          ? { id, kind: "not_run" }
          : null;
      }
      default:
        return null;
    }
  };
  return v.checks.flatMap((c) => {
    if (c.status !== "unknown") return [];
    const u = why(c.id);
    return u === null ? [] : [u];
  });
}

// ---- The verdict ----

// The reads a run wanted and the ones it made: every planned cell but the excluded ones, and the cells read whole.
export function wantedReads(status: Readonly<Record<CellStatus, number>>): { ok: number; wanted: number } {
  let expected = 0;
  for (const s of CELL_STATUSES) expected += status[s];
  return { ok: status.OK, wanted: expected - status.EXCLUDED };
}

export interface CheckRow {
  id: HealthCheckId;
  status: CheckStatus;
}

// Rules 2 to 6 over check statuses: the verdict and its driver, and the check the headline names.
export function verdictFrom(
  checks: readonly CheckRow[],
  scope: Scope,
): { verdict: Exclude<Verdict, "unknown">; driver: Driver; first: HealthCheckId | null; n: number } {
  const rows = scopedRows(checks, scope);
  const failing = rows.filter((c) => c.status === "fail");
  if (failing.length > 0) {
    const witness = failing.find((c) => WITNESS_CHECKS.has(c.id));
    const clock = failing.find((c) => c.id === CLOCK_CHECK);
    const first = witness ?? clock ?? (failing[0] as CheckRow);
    const driver: Driver = witness !== undefined ? "witness" : clock !== undefined ? "clock" : "scanner";
    return { verdict: "failing", driver, first: first.id, n: failing.length };
  }
  const attention = rows.filter((c) => c.status === "attention" || (c.status === "unknown" && CORE.has(c.id)));
  if (attention.length > 0) {
    const first = attention[0] as CheckRow;
    return {
      verdict: "attention",
      driver: WITNESS_CHECKS.has(first.id) ? "witness" : "scanner",
      first: first.id,
      n: attention.length,
    };
  }
  return { verdict: "healthy", driver: "none", first: null, n: 0 };
}

// The rows a scope evaluates, with rule 5, the advisory rows and the fail-only rows applied.
function scopedRows(checks: readonly CheckRow[], scope: Scope): CheckRow[] {
  const out: CheckRow[] = [];
  for (const c of checks) {
    let status = c.status;
    if (NEVER_FAIL.has(c.id) && status === "fail") status = "attention";
    if (isAdvisory({ id: c.id, status })) status = "pass";
    if (scope === "integrity") {
      if (!INTEGRITY_CHECKS.has(c.id)) continue;
      if (INTEGRITY_FAIL_ONLY.has(c.id) && status !== "fail") status = "pass";
    }
    out.push({ id: c.id, status });
  }
  return out;
}

// The local clock differs from AWS time by more than the limit: the reader shows CLOCK_SKEW and still uses AWS time.
export function isClockSkewed(input: HealthInput): boolean {
  const skew = input.now.skew_ms;
  return input.now.skewed || (skew !== null && Math.abs(skew) > CLOCK_SKEW_LIMIT_MS);
}

// what an hourly change check answers as well as the daily run, from reads it makes every hour: Defend being
// deployed, its verifier's healthy ticks and the undo ledger's numbers. Without this what the daily run read while
// Defend's stacks were being created would stay on the header for a day after they stood. A Defend role the check still
// reads absent once the deployment's window has passed is drift, added to the daily run's own.
const CHANGE_CHECK_CODES: ReadonlySet<string> = new Set(["DEFEND_DEPLOYING", "DEFEND_VERIFIER_SILENT"]);
const CHANGE_CHECK_ADDS: ReadonlySet<string> = new Set(["DEFEND_DRIFT"]);

/**
 * The newest full run's telemetry with the Defend codes and numbers a change check answers taken from the newest
 * change check instead, when that check is newer and its Defend proof read the verifier's ticks and the undo ledger;
 * otherwise unchanged.
 */
export function withChangeCheckCodes(
  full: RunTelemetry,
  log: RunTelemetry | null,
  resolved: ReadonlySet<string> = new Set(),
): RunTelemetry {
  if (log === null || log.profile !== "log") return full;
  if (!(Date.parse(log.sealed_at) > Date.parse(full.sealed_at))) return full;
  return withDefendAnswers(withAnsweredCodes(full, log, resolved), log);
}

/**
 * The codes a change check reads exactly as the full scan does (selfcodes CHANGE_CHECK_ANSWERED), as the newest change
 * check that started after this full scan sealed answered them: one it carries is its row; one its board resolved after
 * the full scan sealed (`resolved`) is gone; any other keeps the full scan's row, since the check may have read nothing.
 */
function withAnsweredCodes(full: RunTelemetry, log: RunTelemetry, resolved: ReadonlySet<string>): RunTelemetry {
  if (!(Date.parse(log.started) > Date.parse(full.sealed_at))) return full;
  const carried = new Set(log.self_codes.filter((c) => CHANGE_CHECK_ANSWERED.has(c.code)).map((c) => c.code));
  const self_codes = [
    ...full.self_codes.filter(
      (c) => !carried.has(c.code) && !(CHANGE_CHECK_ANSWERED.has(c.code) && resolved.has(c.code)),
    ),
    ...log.self_codes.filter((c) => carried.has(c.code)),
  ];
  return { ...full, self_codes };
}

function withDefendAnswers(full: RunTelemetry, log: RunTelemetry): RunTelemetry {
  const { defend_unread: _, ...integrity } = full.integrity;
  if (log.integrity.defend === null) {
    const unread = log.integrity.defend_unread;
    return unread === undefined ? full : { ...full, integrity: { ...integrity, defend: null, defend_unread: unread } };
  }
  const kept = full.self_codes.filter((c) => !CHANGE_CHECK_CODES.has(c.code));
  const self_codes = [
    ...kept,
    ...log.self_codes.filter(
      (c) => CHANGE_CHECK_CODES.has(c.code) || (CHANGE_CHECK_ADDS.has(c.code) && !kept.some((k) => k.code === c.code)),
    ),
  ];
  return { ...full, self_codes, integrity: { ...integrity, defend: log.integrity.defend } };
}

export function healthOf(input: HealthInput, scope: Scope): HealthVerdict {
  const at = input.now.aws_ms;
  const runs =
    input.recent_full.length > 0
      ? input.recent_full
      : input.telemetry.full !== null
        ? [recentRunOf(input.telemetry.full)]
        : [];
  const ctx: Ctx = { ...input, at, runs };

  const all = HEALTH_CHECK_IDS.map((id) => {
    const r = CHECKS[id](ctx);
    let status = r.status;
    if (NEVER_FAIL.has(id) && status === "fail") status = "attention";
    return {
      id,
      status,
      since: r.since ?? null,
      value: r.value === undefined || (r.value !== null && !Number.isFinite(r.value)) ? null : r.value,
      target: r.target ?? null,
      runbook: checkRunbook(id),
    };
  });
  // The integrity scope shows only its own checks, each as the verdict counts it: a fail-only check that needs only
  // attention shows as pass, so nothing outside the console says more than the integrity verdict does.
  const shown =
    scope === "integrity"
      ? scopedRows(all, scope).map((r) => ({
          ...(all.find((c) => c.id === r.id) as (typeof all)[number]),
          status: r.status,
        }))
      : all;
  const as_of = isoOf(at ?? input.now.local_ms);

  // Rule 1: nothing to judge by.
  const verifiedWitness = input.witness?.verified;
  if (input.telemetry.full === null && !verifiedWitness) {
    return {
      scope,
      verdict: "unknown",
      driver: "none",
      as_of,
      headline: "unknown",
      slots: {},
      checks: shown,
    } as HealthVerdict;
  }

  const v = verdictFrom(all, scope);
  const slots: HealthVerdict["slots"] = {};
  const ageOf = (iso: string | null | undefined): number | undefined => {
    const t = ms(iso);
    return at === null || t === null ? undefined : Math.max(0, Math.floor((at - t) / 1000));
  };
  if (v.verdict === "healthy") {
    const full = lastFinish(input.telemetry.full, input.heads.full);
    const log = changeReadOf(input)?.change ?? null;
    const fullAgo = full === null ? undefined : ageOf(isoOf(full));
    const logAgo = log === null ? undefined : ageOf(isoOf(log));
    const witnessAgo = verifiedWitness ? ageOf(input.witness?.at) : undefined;
    if (fullAgo !== undefined) slots.full_ago_s = fullAgo;
    if (logAgo !== undefined) slots.log_ago_s = logAgo;
    if (witnessAgo !== undefined) slots.witness_ago_s = witnessAgo;
    const t = input.telemetry.full;
    if (t !== null) {
      const st = t.collect.status;
      let expected = 0;
      for (const s of CELL_STATUSES) expected += st[s];
      slots.ok = st.OK;
      slots.wanted = expected - st.EXCLUDED;
    }
  } else if (v.first !== null) {
    slots.check = v.first;
    slots.n = v.n;
    const since = all.find((c) => c.id === v.first)?.since ?? null;
    if (v.verdict === "failing" && since !== null) slots.since = since;
  }
  return {
    scope,
    verdict: v.verdict,
    driver: v.driver,
    as_of,
    headline: v.verdict,
    slots,
    checks: shown,
  } as HealthVerdict;
}
