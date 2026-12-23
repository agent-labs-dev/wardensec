import { RUN_ACTIVE_DEADLINE_MS, SCAN_START_DEADLINE_MS, START_DELAY_DRAW_MAX_S } from "../../model/scan-deadline.js";
import {
  type Evidence,
  type FirstRunEvidence,
  fixOf,
  lastScanMark,
  needsOf,
  nextScanRun,
  nextScanTick,
  type RowDeps,
  rowResult,
  SCAN_INTERVAL_MS,
  SHIPPED_SCAN,
  tryLink,
  wardenMetrics,
} from "../context.js";
import { R13, utcDayTime } from "../copy.js";
import { ECS_R13 } from "../ecs-copy.js";
import type { RunFailure } from "../kube/workloads.js";
import { consolePageUrl } from "../links.js";
import { ecsWorkloadsFinding } from "./r13-ecs.js";
import {
  type CheckResult,
  type InstallCheck,
  type InstallContext,
  RECHECK_LATER_SEC,
  RECHECK_SOON_SEC,
} from "./types.js";
import { readWorkloads } from "./workloads-read.js";

// R13 waits on WardensecRan, the run the dead-man counts: the hub's RanFilter writes it for every full-profile run that
// finished, whether or not anything is pushed, so the row can settle in every estate. It never waits on a post metric
// that counts the sink's answer: the sink walls every digest and sends it nowhere.

// When the next run is near enough that the page should watch for the run again.
export const RUN_IS_CLOSE_MS = 10 * 60_000;

// One turn of the release's cadence (nextScanRun: the grid config.yaml `scan` defines), and how long after a start the
// post can still be on its way — the CronJob may begin up to `startingDeadlineSeconds` late and then run for up to
// `activeDeadlineSeconds` (charts/wardensec/templates/cronjobs.yaml: 900 + 3600), and WardensecRan is written at
// the end of a run, not the start.
export const SCAN_PERIOD_MS = SCAN_INTERVAL_MS;
export const RUN_GRACE_MS = SCAN_START_DEADLINE_MS + RUN_ACTIVE_DEADLINE_MS;
export const START_DELAY_DRAW_MAX_MIN = START_DELAY_DRAW_MAX_S / 60;

// How soon a row waiting for the first run should look again.
export function recheckWhileWaiting(now: Date, next: Date): number {
  if (next.getTime() - now.getTime() <= RUN_IS_CLOSE_MS) return RECHECK_SOON_SEC;
  const sinceStart = now.getTime() - (next.getTime() - SCAN_PERIOD_MS);
  return sinceStart >= 0 && sinceStart <= RUN_GRACE_MS ? RECHECK_SOON_SEC : RECHECK_LATER_SEC;
}

export type { FirstRunEvidence };

// What the first run still lacks, one sentence-part each.
export function firstRunGaps(e: FirstRunEvidence): string[] {
  const gaps: string[] = [];
  if (!e.telemetry) gaps.push("its telemetry object");
  if (!e.counters) gaps.push("its counters file");
  if (e.integrity === null || e.integrity === "unknown") gaps.push("an integrity verdict other than unknown");
  return gaps;
}

export function r13FirstRun(deps: RowDeps): InstallCheck {
  return { id: "R13", needs: needsOf("R13"), phase: 1, run: (ctx) => checkFirstRun(deps, ctx) };
}

// What the install's pods say, ahead of anything the run metric could say: a scanner, preview or lane pod that exited
// non-zero, a lane that is not Ready, a newest scanner Job that failed. Null: nothing wrong was read (or nothing read).
async function workloadsFinding(
  deps: RowDeps,
  ctx: InstallContext,
): Promise<{
  problem: CheckResult | null;
  evidence: Evidence[];
  lastFailure?: (since: Date) => Promise<RunFailure | null>;
}> {
  if (deps.workloads === undefined) return { problem: null, evidence: [] };
  const read = await readWorkloads(deps.workloads, deps, ctx);
  if (!read.read) {
    return { problem: null, evidence: [{ label: R13.workloadsLabel, value: R13.workloadsUnread(read.why) }] };
  }
  const [fault] = read.faults;
  if (fault !== undefined) {
    const fatal =
      fault.fatal === null
        ? null
        : [fault.fatal.code, fault.fatal.msg].filter((x): x is string => x !== null).join(" ") +
          (fault.fatal.exit_code === null ? "" : ` (exit ${fault.fatal.exit_code})`);
    return {
      problem: rowResult(
        ctx,
        "R13",
        "problem",
        R13.podExited(
          fault.workload === "lane" ? "always-on" : fault.workload,
          fault.pod,
          fault.exitCode,
          fault.reason,
          fatal,
          fault.message,
          fault.logRead,
        ),
        [{ label: R13.workloadsLabel, value: `${read.faults.length} pod(s) down` }],
        fixOf(
          R13.podFix,
          undefined,
          fault.exitCode === null ? R13.podDescribeCommand(fault.pod) : R13.podCommand(fault.pod, fault.restarted),
        ),
      ),
      evidence: [],
    };
  }
  if (read.scan === "failed") {
    return {
      problem: rowResult(
        ctx,
        "R13",
        "problem",
        R13.scanFailed,
        [],
        fixOf(R13.podFix, undefined, R13.scanFailedCommand),
      ),
      evidence: [],
    };
  }
  if (read.laneStalled !== null) {
    return {
      problem: rowResult(
        ctx,
        "R13",
        "problem",
        R13.laneStalled(read.laneStalled),
        [],
        fixOf(R13.laneFix, undefined, R13.laneCommand),
      ),
      evidence: [],
    };
  }
  if (read.lane !== "ready") {
    return {
      problem: rowResult(
        ctx,
        "R13",
        "waiting",
        read.lane === "absent" ? R13.laneAbsent : R13.laneNotReady,
        [],
        fixOf(R13.laneFix, undefined, R13.laneCommand),
        RECHECK_SOON_SEC,
      ),
      evidence: [],
    };
  }
  return {
    problem: null,
    evidence: [{ label: R13.workloadsLabel, value: R13.workloadsHealthy }],
    ...(read.lastFailure === undefined ? {} : { lastFailure: read.lastFailure }),
  };
}

async function checkFirstRun(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const s = deps.settings;
  const ecs = deps.hosting === "ecs";
  const found = ecs ? await ecsWorkloadsFinding(deps, ctx) : await workloadsFinding(deps, ctx);
  if (found.problem !== null) return found.problem;
  const metrics = await wardenMetrics(ctx);
  const ran = metrics.ran[0];
  if (ran === undefined) {
    const next = nextScanRun(ctx.now);
    const failed = (await found.lastFailure?.(metrics.since).catch(() => null)) ?? null;
    if (failed !== null) {
      return rowResult(
        ctx,
        "R13",
        "problem",
        R13.noRunFailed(metrics.since, failed.pod, failed.step, failed.code),
        found.evidence,
        fixOf(R13.noRunFailedFix(R13.podCommand(failed.pod)), undefined, R13.podCommand(failed.pod)),
      );
    }
    const tick = nextScanTick(ctx.now);
    return rowResult(
      ctx,
      "R13",
      "waiting",
      R13.noRun({
        since: metrics.since,
        mark: lastScanMark(ctx.now),
        tick,
        inMs: tick.getTime() - ctx.now.getTime(),
        delayMin: START_DELAY_DRAW_MAX_MIN,
        cadence: R13.cadence(SHIPPED_SCAN.interval_seconds, SHIPPED_SCAN.anchor_utc),
      }),
      found.evidence,
      ecs ? fixOf(ECS_R13.waitFix) : fixOf(R13.runNowFix, undefined, R13.runNowCommand),
      // The wait is measured in hours, so the tab is not reloaded every fifteen seconds for all of them; the short
      // interval comes back once the run is close enough that it could finish at any moment — which is both just
      // before a start and for the bounded grace after one.
      recheckWhileWaiting(ctx.now, next),
    );
  }
  const evidence: Evidence[] = [{ label: R13.ranLabel, value: utcDayTime(ran.at) }, ...found.evidence];
  const errors = metrics.errors.filter((p) => p.at.getTime() >= ran.at.getTime()).reduce((sum, p) => sum + p.value, 0);
  if (errors > 0) {
    evidence.push({ label: R13.errorsLabel, value: String(errors) });
    return rowResult(
      ctx,
      "R13",
      "problem",
      R13.ranWithErrors(ran.at, errors),
      evidence,
      fixOf(
        R13.errorsFix,
        tryLink(() => consolePageUrl(s.consoleHostname, "/")),
      ),
    );
  }
  if (deps.firstRun !== undefined) {
    const records = await deps.firstRun(ctx);
    if (records === null) return rowResult(ctx, "R13", "waiting", R13.recordsUnread(ran.at), evidence);
    const gaps = firstRunGaps(records);
    if (gaps.length > 0) return rowResult(ctx, "R13", "waiting", R13.recordsMissing(ran.at, gaps), evidence);
  }
  // An unread lane queue wait in its first hour is not a finished first cycle: wait, never done.
  if ("firstCycle" in found && found.firstCycle === "unread")
    return rowResult(
      ctx,
      "R13",
      "waiting",
      ECS_R13.firstCycleUnread,
      evidence,
      fixOf(ECS_R13.firstCycleFix),
      RECHECK_SOON_SEC,
    );
  return rowResult(ctx, "R13", "done", R13.done(ran.at), evidence);
}
