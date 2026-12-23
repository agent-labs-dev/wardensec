import { anchorMinutes, gridPointAtOrBefore, nextGridPoint, intervalWords as wordsFor } from "../model/grid.js";
import { ECS_SCHEDULE_WORDS } from "../model/hosting-words.js";
import { type ReadResult, readFailedBadge } from "./model/read-model.js";
import { readFailures } from "./words/read-failures.js";

// Whether what the console is showing is still what is true. A read the console could not make says
// so; it never becomes "current".

export type Freshness = "current" | "late" | "suspended" | "unknown";

// The cadence, which since the CronJob became a tick is the signed scan.* rows' and not the schedule's
// (src/run/gate.ts).
export interface ScanInterval {
  seconds: number;
  anchor_utc: string;
  source: "signed setting" | "release default";
}

// How the console's read of its own CronJob went, and what cadence it is reading against.
export type ScheduleRead =
  | { kind: "ok"; schedule: string; suspended: boolean; interval: ScanInterval | null }
  | { kind: "absent" }
  // "ecs": Warden runs as ECS tasks, whose schedule is an EventBridge schedule and no CronJob; the console reads neither.
  | {
      kind: "unreadable";
      why: "no-reader" | "read-failed" | "ecs";
      source?: "ledger" | "cronJob";
      cause?: import("./words/read-failures.js").ReadCause;
    };

// The next grid point after `now`, or null when the cadence could not be read.
export function nextRunAt(interval: ScanInterval | null, now: Date): Date | null {
  if (interval === null) return null;
  return new Date(nextGridPoint(now.getTime(), anchorMinutes(interval.anchor_utc), interval.seconds));
}

// The grid point a board finishing at `finished` was answering for, plus one interval: when the next run after it was
// due. Null when the cadence could not be read.
function dueAfter(interval: ScanInterval | null, finishedMs: number): number | null {
  if (interval === null) return null;
  const anchor = anchorMinutes(interval.anchor_utc);
  return gridPointAtOrBefore(finishedMs, anchor, interval.seconds) + interval.seconds * 1000;
}

export interface FreshnessInput {
  schedule: ScheduleRead;
  // The last run as the board records it; null when no run has written a board.
  run: { finished: string; state: string } | null;
  now: Date;
}

export interface FreshnessVerdict {
  verdict: Freshness;
  // The sentences a warning banner carries, in order. Empty when there is nothing to warn a reader about — which is not
  // the same as "current": an unknown schedule warns nobody here, and says so in the status bar and on /setup.
  notices: readonly string[];
}

// The full scan's grace beyond its scheduled cadence.
export const LATE_GRACE_MS = 30 * 60 * 1000;

// The cadence in the words a person uses for it (src/model/grid.ts), taken from a read rather than a bare number so
// every caller here spends the same object.
export function intervalWords(interval: ScanInterval): string {
  return wordsFor(interval.seconds);
}

export function agoWords(ms: number): string {
  const minutes = Math.max(1, Math.round(ms / 60_000));
  if (minutes < 90) return `${minutes} minute${minutes === 1 ? "" : "s"} ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 48) return `${hours} hours ago`;
  return `${Math.round(hours / 24)} days ago`;
}

// What the status bar says where a time cannot be given.
export function nextRunWords(
  read: ScheduleRead,
  nextAt: string | null,
  untilWords: string,
  // a signed pause in force, in the schedule's own words (run/schedule.ts pauseWords), or null.
  paused: string | null = null,
  source?: "signed schedule" | "default schedule",
): string {
  if (paused !== null && !(read.kind === "ok" && read.suspended)) return paused;
  if (read.kind === "unreadable") {
    if (read.why === "read-failed" && read.cause) {
      return read.source === "ledger" ? readFailures.ledgerSchedule(read.cause) : readFailures.cronSchedule(read.cause);
    }
    if (read.why === "read-failed") return readFailures.unavailableSchedule("incomplete");
    if (nextAt !== null) {
      const detail = [untilWords, source].filter((p): p is string => p !== undefined && p !== "").join(", ");
      return detail === "" ? nextAt : `${nextAt} (${detail})`;
    }
    if (read.why === "ecs") return ECS_SCHEDULE_WORDS.next;
    return "unknown (no Kubernetes reader)";
  }
  if (read.kind === "absent") return "unknown (no wardensec CronJob)";
  if (read.suspended) return "suspended";
  // The cadence is the ConfigMap's, not the CronJob's, so it has an ignorance of its own.
  if (read.interval === null) return readFailures.interval("incomplete");
  return nextAt === null ? "unknown (the schedule was not understood)" : `${nextAt} (${untilWords})`;
}

// The same five answers as nextRunWords, said to a reader who has no board at all — where "the next run" is the run
// that will write the first one.
export function firstRunWords(read: ScheduleRead, nextAt: string | null): string {
  if (read.kind === "unreadable") {
    if (read.why === "ecs") {
      return nextAt === null
        ? ECS_SCHEDULE_WORDS.first
        : `${ECS_SCHEDULE_WORDS.first} The next scheduled scan starts at ${nextAt}.`;
    }
    if (read.why === "no-reader" && nextAt !== null) {
      return `The next scheduled scan starts at ${nextAt}.`;
    }
    return read.why === "no-reader"
      ? "This console has no Kubernetes reader, so it cannot say when the next scan starts."
      : readFailures.scheduleStart("incomplete");
  }
  if (read.kind === "absent") {
    return "There is no CronJob named wardensec in the wardensec namespace, so no scan is scheduled to write one.";
  }
  if (read.suspended) {
    return `The scan schedule ${read.schedule} is suspended, so no scan is scheduled to write one.`;
  }
  if (read.interval === null) {
    return readFailures.scanStart("incomplete");
  }
  if (nextAt === null) {
    return `The wardensec CronJob runs on ${read.schedule}, which this console cannot read as a schedule, so it cannot say when the next scan is due.`;
  }
  return `The next scheduled scan starts at ${nextAt}.`;
}

function failureNotice(state: string): string | null {
  const s = state.toUpperCase();
  if (s === "FAILED") return "The last full scan failed, so what is below is only what it saw before it stopped.";
  if (s === "FAILED_POST") {
    return "The last full scan finished but could not reach the push destination this install has: what is below is current, that destination is not.";
  }
  return null;
}

export function freshnessOf(input: FreshnessInput): FreshnessVerdict {
  const notices: string[] = [];
  const run = input.run;
  const finishedMs = run === null ? Number.NaN : Date.parse(run.finished);
  const known = Number.isFinite(finishedMs);
  const finishedAgo = known ? agoWords(input.now.getTime() - finishedMs) : null;
  // A failed run is worth saying whatever the schedule did next, so this sentence comes first and stands alone.
  if (run !== null) {
    const failed = failureNotice(run.state);
    if (failed !== null) notices.push(failed);
  }

  const schedule = input.schedule;
  if (schedule.kind === "ok" && schedule.suspended) {
    notices.push(
      finishedAgo === null
        ? "The scan schedule is suspended, so no new full scan will start."
        : `The scan schedule is suspended, so no new full scan will start. The last full scan finished ${finishedAgo}, and everything below is what it saw.`,
    );
    return { verdict: "suspended", notices };
  }
  // No schedule read, no cadence, no due time, no verdict: the console cannot tell a board that is three minutes old
  // from one that is three months old without knowing when the next run was due.
  if (schedule.kind !== "ok" || !known) return { verdict: "unknown", notices };
  // The grace applies to the grid point, not to the next fire of the CronJob: the CronJob fires every couple of minutes
  // and almost every one of those writes nothing, so "the next time it fires" stopped meaning anything.
  const due = dueAfter(schedule.interval, finishedMs);
  if (due === null) return { verdict: "unknown", notices };

  const overdueBy = input.now.getTime() - due;
  if (overdueBy <= LATE_GRACE_MS) return { verdict: "current", notices };
  notices.push(
    `The last full scan finished ${finishedAgo} and the next one was due ${agoWords(overdueBy)}. Everything below is what that scan saw.`,
  );
  return { verdict: "late", notices };
}

export interface FreshnessReadVerdict extends FreshnessVerdict {
  readonly source: string;
  readonly readAt: string;
  readonly failed: boolean;
}

/** Derive freshness from typed ReadResult inputs; a failed read never resolves to "current". */
export function freshnessFromRead(
  scheduleRead: ReadResult<ScheduleRead>,
  runRead: ReadResult<{ finished: string; state: string }>,
  now: Date,
): FreshnessReadVerdict {
  if (scheduleRead.kind === "failed") {
    return {
      verdict: "unknown",
      notices: [readFailedBadge(scheduleRead)],
      source: scheduleRead.source,
      readAt: scheduleRead.readAt,
      failed: true,
    };
  }
  if (runRead.kind === "failed") {
    return {
      verdict: "unknown",
      notices: [readFailedBadge(runRead)],
      source: runRead.source,
      readAt: runRead.readAt,
      failed: true,
    };
  }
  const schedule: ScheduleRead = scheduleRead.kind === "ok" ? scheduleRead.value : { kind: "absent" };
  const run = runRead.kind === "ok" ? runRead.value : null;
  const verdict = freshnessOf({ schedule, run, now });
  const provenance = runRead.kind === "ok" ? runRead : scheduleRead;
  return {
    ...verdict,
    source: provenance.source,
    readAt: provenance.readAt,
    failed: false,
  };
}
