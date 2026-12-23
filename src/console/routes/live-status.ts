import { nextCronRun } from "../../model/cron.js";
import { isEcsHosting } from "../../model/hosting-words.js";
import { errorInfo } from "../../obs/errors.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { defaultSchedule, pauseWords, type ScanSchedule, scheduleOf } from "../../run/schedule.js";
import { readFirstScan } from "../first-scan.js";
import {
  type FreshnessVerdict,
  freshnessOf,
  nextRunWords,
  type ScanInterval,
  type ScheduleRead,
} from "../freshness.js";
import type { ShellStatus } from "../html.js";
import { type ReadCause, readCauseOf } from "../model/read-model.js";
import { nextScheduledRun } from "../model/scan-counts.js";
import type { SinceCount } from "../pages/findings.js";
import { displayCause } from "../read-context.js";
import type { RequestContext } from "../types.js";
import { runStateWord } from "../words/status.js";
import { clockOrDateTimeWords, dateTimeWords } from "../words/when.js";

export const RUN_IN_PROGRESS = "A run is in progress";

export function nextScanWords(at: number, now: number): string {
  return clockOrDateTimeWords(at, now);
}

export function whenWords(iso: string): string {
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? dateTimeWords(ms) : iso;
}

function untilWords(ms: number): string {
  const minutes = Math.max(1, Math.round(ms / 60_000));
  if (minutes < 60) return `in ${minutes} min`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `in ${hours} h` : `in ${Math.round(hours / 24)} days`;
}

export interface LiveStatus extends ShellStatus {
  currentFindings?: number;
  boardFailed?: true;
  hourlyFailed?: true;
  // The next scheduled run as a time alone, for sentences ("applies at the next run (…)"); null when unknown.
  nextAt: string | null;
  // Epoch ms of the next scheduled full scan when known, so JSON endpoints and pages share the exact timestamp.
  nextFullScanMs?: number | null;
  // How the CronJob read went, for the setup row that has to name the fix.
  schedule: ScheduleRead;
  // The board's own run measured against that schedule: what the banner and the setup row both spend.
  freshness: FreshnessVerdict;
  activeJobs?: readonly { startTime: string | null }[];
  // What the change checks found since the board's full scan, for the rail's Findings badge; absent when not read.
  since?: SinceCount; // Why the scan manifest listing stopped early, when it did; the page says so beside the records it could read.
  manifestWarning?: string;
}

async function readSchedule(
  ctx: Pick<RequestContext, "deps" | "now">,
): Promise<{ readonly schedule: ScanSchedule; readonly readFailed: boolean; readonly cause?: ReadCause }> {
  const a = ctx.deps.authority;
  const profile = ctx.deps.config.config.scan.profile;
  if (a === undefined) return { schedule: defaultSchedule("unread", profile), readFailed: false };
  try {
    const state = await a.fold();
    const cause = displayCause("ledger");
    if (state.degraded === "unread" || cause)
      return { schedule: defaultSchedule("unread", profile), readFailed: true, cause: cause ?? "unavailable" };
    return { schedule: scheduleOf(state, ctx.now.getTime(), { profile }), readFailed: false };
  } catch (error) {
    return { schedule: defaultSchedule("unread", profile), readFailed: true, cause: readCauseOf(error) };
  }
}

// The schedule in force now, from the console's fold of the authority ledger; the release's defaults when it has none.
export async function scheduleNow(ctx: Pick<RequestContext, "deps" | "now">): Promise<ScanSchedule> {
  return (await readSchedule(ctx)).schedule;
}

const intervalOf = (sched: ScanSchedule): ScanInterval => ({
  seconds: sched.interval_seconds,
  anchor_utc: sched.anchor_utc,
  source: sched.source === "ledger" ? "signed setting" : "release default",
});

/** Converts an EventBridge Scheduler rate/cron expression to a 5-field cron expression for next-run evaluation. */
function ecsScheduleToCron(expr: string): string {
  const rate = /^rate\(\s*(\d+)\s+(minute|minutes|hour|hours|day|days)\s*\)$/i.exec(expr.trim());
  if (rate !== null) {
    const n = Number(rate[1]);
    const unit = (rate[2] ?? "").toLowerCase();
    if (n >= 1 && (unit === "minute" || unit === "minutes") && n <= 59) return `*/${n} * * * *`;
    if (n >= 1 && (unit === "hour" || unit === "hours") && n <= 23) return `0 */${n} * * *`;
    if (n === 1 && (unit === "day" || unit === "days")) return "0 0 * * *";
  }
  const cron = /^cron\(\s*([^\s)]+)\s+([^\s)]+)\s+([^\s)]+)\s+([^\s)]+)\s+([^\s)]+)(?:\s+[^\s)]+)?\s*\)$/i.exec(
    expr.trim(),
  );
  if (cron !== null) {
    const dom = cron[3] === "?" ? "*" : cron[3];
    const dow = cron[5] === "?" ? "*" : cron[5];
    return `${cron[1]} ${cron[2]} ${dom} ${cron[4]} ${dow}`;
  }
  return expr;
}

/** When the next full scan starts, computed once via nextScheduledRun; null when suspended, paused, or unreadable. */
export async function nextFullScanAt(ctx: Pick<RequestContext, "deps" | "now">): Promise<number | null> {
  const kube = ctx.deps.kube;
  const { schedule: sched, readFailed } = await readSchedule(ctx);
  if (kube !== undefined) {
    const cron = await kube.cronJob();
    if (cron === null) return null;
    const next = nextScheduledRun(sched, null, ctx.now, {
      suspended: cron.suspend,
      cronSchedule: cron.schedule,
      cronValid: nextCronRun(cron.schedule, ctx.now) !== null,
      scheduleReadFailed: readFailed,
    });
    return next.kind === "scheduled" ? next.atMs : null;
  }
  if (ctx.deps.ecsSchedule !== undefined) {
    const raw = await ctx.deps.ecsSchedule().catch(() => null);
    if (raw === null) return null;
    const schedule = ecsScheduleToCron(raw.schedule);
    const next = nextScheduledRun(sched, null, ctx.now, {
      suspended: raw.suspend,
      cronSchedule: schedule,
      cronValid: nextCronRun(schedule, ctx.now) !== null,
      scheduleReadFailed: readFailed,
    });
    return next.kind === "scheduled" ? next.atMs : null;
  }
  if (!isEcsHosting(ctx.deps.config) && sched.source !== "ledger") return null;
  const next = nextScheduledRun(sched, null, ctx.now, { scheduleReadFailed: readFailed });
  return next.kind === "scheduled" ? next.atMs : null;
}

export async function liveStatus(
  ctx: Pick<RequestContext, "deps" | "now">,
  board: DashboardInput | null,
): Promise<LiveStatus> {
  const lastRun =
    board === null
      ? "no run yet"
      : `${whenWords(board.run.finished)} (${runStateWord(board.run.state) ?? "unknown state"})`;
  const run = board === null ? null : { finished: board.run.finished, state: board.run.state };
  const kube = ctx.deps.kube;
  // The cadence the console reads against: the signed scan.* rows of the authority ledger's fold, as the tick gate
  // reads them (src/run/schedule.ts). A fold the console cannot read is the release's defaults, said so.
  const { schedule: sched, readFailed: schedReadFailed, cause: ledgerCause } = await readSchedule(ctx);
  const scanInterval = intervalOf(sched);
  const ecs = isEcsHosting(ctx.deps.config) || (kube === undefined && ctx.deps.ecsSchedule !== undefined);
  let schedule: ScheduleRead = { kind: "unreadable", why: ecs ? "ecs" : "no-reader" };
  let nextAt: string | null = null;
  let nextFullScanMs: number | null = null;
  let nextShown: string | null = null;
  let untilNext = "";
  let nextSource: "signed schedule" | "default schedule" | undefined;
  let running = "Run status unknown";
  let activeJobs: LiveStatus["activeJobs"];
  if (kube !== undefined) {
    const [cron, jobs] = await Promise.allSettled([kube.cronJob(), kube.activeJobs()]);
    if (cron.status === "rejected") {
      ctx.deps.log.debug("console.read.failed", { read: "cronjob", error: errorInfo(cron.reason) });
      schedule = { kind: "unreadable", why: "read-failed", source: "cronJob", cause: readCauseOf(cron.reason) };
    } else if (cron.value === null) {
      schedule = { kind: "absent" };
    } else {
      // The CronJob is read for two things now: whether it is suspended, and what tick it fires on.
      schedule = { kind: "ok", schedule: cron.value.schedule, suspended: cron.value.suspend, interval: scanInterval };
      const computed = nextScheduledRun(sched, board?.run.finished ?? null, ctx.now, {
        suspended: cron.value.suspend,
        cronSchedule: cron.value.schedule,
        cronValid: nextCronRun(cron.value.schedule, ctx.now) !== null,
      });
      if (computed.kind === "scheduled") {
        nextFullScanMs = computed.atMs;
        nextAt = dateTimeWords(computed.atMs);
        nextShown = nextScanWords(computed.atMs, ctx.now.getTime());
        untilNext = untilWords(computed.atMs - ctx.now.getTime());
        nextSource = computed.source;
      }
    }
    if (jobs.status === "fulfilled") {
      activeJobs = jobs.value;
      const first = activeJobs[0];
      running =
        first === undefined
          ? "No run in progress"
          : `${RUN_IN_PROGRESS}${first.startTime === null ? "" : `, started ${whenWords(first.startTime)}`}`;
    } else {
      ctx.deps.log.debug("console.read.failed", { read: "jobs", error: errorInfo(jobs.reason) });
    }
  } else if (ctx.deps.ecsSchedule !== undefined) {
    try {
      const raw = await ctx.deps.ecsSchedule();
      if (raw !== null) {
        const cron = ecsScheduleToCron(raw.schedule);
        const cronValid = nextCronRun(cron, ctx.now) !== null;
        if (cronValid || raw.suspend)
          schedule = { kind: "ok", schedule: cron, suspended: raw.suspend, interval: scanInterval };
        const next = nextScheduledRun(sched, board?.run.finished ?? null, ctx.now, {
          suspended: raw.suspend,
          cronSchedule: cron,
          cronValid,
          scheduleReadFailed: schedReadFailed,
        });
        if (next.kind === "scheduled") {
          nextFullScanMs = next.atMs;
          nextAt = dateTimeWords(next.atMs);
          nextShown = nextScanWords(next.atMs, ctx.now.getTime());
          untilNext = untilWords(next.atMs - ctx.now.getTime());
          nextSource = next.source;
        }
      }
    } catch (e) {
      ctx.deps.log.debug("console.read.failed", { read: "ecs-schedule", error: errorInfo(e) });
    }
  }
  if (schedReadFailed && !(schedule.kind === "unreadable" && schedule.why === "read-failed")) {
    schedule = { kind: "unreadable", why: "read-failed", source: "ledger", cause: ledgerCause ?? "unavailable" };
    nextShown = null;
    nextAt = null;
    nextFullScanMs = null;
  } else if (kube === undefined && schedule.kind === "unreadable" && (ecs || sched.source === "ledger")) {
    const computed = nextScheduledRun(sched, board?.run.finished ?? null, ctx.now, { scheduleReadFailed: false });
    if (computed.kind === "scheduled") {
      nextFullScanMs = computed.atMs;
      nextAt = dateTimeWords(computed.atMs);
      nextShown = nextScanWords(computed.atMs, ctx.now.getTime());
      untilNext = untilWords(computed.atMs - ctx.now.getTime());
      nextSource = computed.source;
    }
  }
  // The first full scan while the cluster cannot say: its deadline judges, as Runs and Now judge it (first-scan.ts).
  if (running === "Run status unknown" && board === null) {
    const first = await readFirstScan(ctx.deps, ctx.now.getTime());
    if (first !== null) running = `${RUN_IN_PROGRESS}, started ${whenWords(first.running)}`;
  }
  return {
    lastRun,
    nextRun: nextRunWords(
      schedule,
      nextShown,
      untilNext,
      sched.paused === null ? null : pauseWords(sched.paused, ctx.now.getTime()),
      nextSource,
    ),
    running,
    ...(activeJobs === undefined ? {} : { activeJobs }),
    nextAt,
    nextFullScanMs,
    schedule,
    freshness: freshnessOf({ schedule, run, now: ctx.now }),
  };
}
