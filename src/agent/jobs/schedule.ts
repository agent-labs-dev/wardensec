import { AGENT_JOBS, type AgentJob } from "../turn.js";
import { VULN_INVESTIGATIONS_PER_DAY } from "./vulns.js";

// The agents' job schedule. The step runs inside each full scan, at whatever cadence the scan keeps, so the schedule is
// keyed to what earlier steps finished: HARDEN once per UTC day and after a case closes, HUNT over the day once per UTC
// day and over the time since the last look otherwise. A job a trip, the wall or a ceiling cut short counts as not run.

export type HuntWindow = "hour" | "day";

export const HUNT_WINDOW_MS: Readonly<Record<HuntWindow, number>> = Object.freeze({
  hour: 60 * 60_000,
  day: 24 * 60 * 60_000,
});

const DAY_MS = HUNT_WINDOW_MS.day;

/** What earlier steps finished, from their records; every field empty on an install where none did. */
export interface PreviousStep {
  // The start of the latest step whose HARDEN ran to its end.
  readonly harden_at_ms: number | null;
  // The start of the latest step whose HUNT looked over its whole span, over either window; and over the day.
  readonly hunt_at_ms: number | null;
  readonly day_hunt_at_ms: number | null;
  // The closed cases HARDEN has already run after, as of the newest record.
  readonly closed: readonly string[];
}

export const NO_PREVIOUS_STEP: PreviousStep = Object.freeze({
  harden_at_ms: null,
  hunt_at_ms: null,
  day_hunt_at_ms: null,
  closed: Object.freeze([]) as readonly string[],
});

export interface ScheduleInput {
  // The step's start on the AWS clock, in ms.
  readonly now_ms: number;
  readonly prev: PreviousStep;
  readonly attack: boolean;
  // Fresh findings (new, changed, reopened) and lane hits this run.
  readonly fresh: number;
  // Cases over INVESTIGATE's bar this run (before code-only and roles).
  readonly over_bar: number;
  // Rows in the oddity set over the span huntSpanOf gives.
  readonly oddities: number;
  // A case is closed that HARDEN has not run after (caseClosedSince).
  readonly case_closed: boolean;
  // Fix-now units not yet looked at today, and the looks already made today; absent counts as none.
  readonly vuln_units?: number;
  readonly vuln_done_today?: number;
}

// Why the schedule held HUNT or HARDEN back this run.
export const SCHEDULE_HELD_REASONS = ["no_oddities", "looked_over", "ran_today", "attack_mode"] as const;
export type ScheduleHeldReason = (typeof SCHEDULE_HELD_REASONS)[number];

export interface Schedule {
  readonly jobs: readonly AgentJob[];
  readonly hunt_window: HuntWindow | null;
  readonly held: Readonly<Partial<Record<"hunt" | "harden", ScheduleHeldReason>>>;
  readonly dropped_for_attack: readonly AgentJob[];
  // The vulnerability investigations this run makes, when the input named any units.
  readonly vuln_investigations?: number;
}

export interface HuntSpan {
  readonly window: HuntWindow;
  readonly from_ms: number;
}

const dayStart = (ms: number): number => Math.floor(ms / DAY_MS) * DAY_MS;
const before = (at: number | null, ms: number): boolean => at === null || at < ms;

/**
 * The span HUNT looks over: the day until a step this UTC day has looked over it, else the hour. It starts where the
 * last look over the same window ended, so no span is looked over twice and none is skipped, reaching back two windows
 * at most; with no earlier look, one window. Null when that look already reached this instant.
 */
export function huntSpanOf(nowMs: number, prev: PreviousStep): HuntSpan | null {
  const window: HuntWindow = before(prev.day_hunt_at_ms, dayStart(nowMs)) ? "day" : "hour";
  const looked = window === "day" ? prev.day_hunt_at_ms : prev.hunt_at_ms;
  const length = HUNT_WINDOW_MS[window];
  const from = looked === null ? nowMs - length : Math.max(looked, nowMs - 2 * length);
  return from < nowMs ? { window, from_ms: from } : null;
}

/** The closed cases HARDEN has not run after: closed now and not in the newest record's set. */
export function caseClosedSince(
  cases: readonly { readonly case_id: string; readonly status: string }[],
  prev: PreviousStep,
): string[] {
  const seen = new Set(prev.closed);
  return cases.filter((c) => c.status === "closed" && !seen.has(c.case_id)).map((c) => c.case_id);
}

/** The jobs this step runs, in the order the step runs them. Pure. */
export function scheduleTick(input: ScheduleInput): Schedule {
  const span = huntSpanOf(input.now_ms, input.prev);
  const wanted = new Set<AgentJob>();
  const held: Partial<Record<"hunt" | "harden", ScheduleHeldReason>> = {};
  if (input.fresh > 0) wanted.add("triage");
  // Today's room for vulnerability looks: five, less those made. Attack mode spends none of the step's wall on them.
  const done = input.vuln_done_today ?? 0;
  const vulnRoom = Number.isFinite(done) ? Math.max(0, VULN_INVESTIGATIONS_PER_DAY - Math.max(0, Math.floor(done))) : 0;
  const vulnRuns = input.attack ? 0 : Math.min(vulnRoom, Math.max(0, Math.floor(input.vuln_units ?? 0)));
  if (input.over_bar > 0 || vulnRuns > 0) wanted.add("investigate");
  if (span === null) held.hunt = "looked_over";
  else if (input.oddities > 0) wanted.add("hunt");
  else held.hunt = "no_oddities";
  if (before(input.prev.harden_at_ms, dayStart(input.now_ms)) || input.case_closed) wanted.add("harden");
  else held.harden = "ran_today";
  const dropped: AgentJob[] = [];
  if (input.attack) {
    for (const j of ["hunt", "harden"] as const) {
      if (wanted.delete(j)) {
        dropped.push(j);
        held[j] = "attack_mode";
      }
    }
  }
  // In attack mode the attack is worked first: INVESTIGATE before TRIAGE.
  const order: readonly AgentJob[] = input.attack ? ["investigate", "triage", "hunt", "harden"] : AGENT_JOBS;
  return {
    jobs: order.filter((j) => wanted.has(j)),
    hunt_window: wanted.has("hunt") && span !== null ? span.window : null,
    held,
    dropped_for_attack: dropped,
    ...(input.vuln_units === undefined ? {} : { vuln_investigations: vulnRuns }),
  };
}

export interface ScheduleMark {
  readonly at: string;
  readonly harden: boolean;
  readonly hunt: HuntWindow | null;
  readonly closed: readonly string[];
}

// The closed case ids a record carries, at most. Past it some are dropped, and a dropped one counts as newly closed,
// which runs HARDEN once more rather than never.
export const SCHEDULE_CLOSED_MAX = 256;

/**
 * What a step's record keeps for the next step's schedule: when it started, whether HARDEN ran to its end, the window
 * HUNT looked over whole (null when it did not), and the closed cases HARDEN has run after: this step's when HARDEN ran
 * to its end, else the previous record's, carried.
 */
export function scheduleMarkOf(
  atMs: number,
  prev: PreviousStep,
  finished: { readonly harden: boolean; readonly hunt: HuntWindow | null; readonly closed: readonly string[] },
): ScheduleMark {
  const closed = finished.harden ? finished.closed : prev.closed;
  return {
    at: new Date(atMs).toISOString(),
    harden: finished.harden,
    hunt: finished.hunt,
    closed: [...new Set(closed)].sort().slice(0, SCHEDULE_CLOSED_MAX),
  };
}
