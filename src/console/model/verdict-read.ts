import { defendOn } from "../../authority/kernel/defend-on.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { entitlementsOf } from "../../authority/kernel/licstate.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { ordersInForce } from "../../verifier/authority.js";
import { deploymentOf, type ObservedDefend } from "../defend-deployment.js";
import { readLive } from "../live-read.js";
import { currentChecks, validHealth } from "../pages/health.js";
import type { RequestContext } from "../types.js";
import { OPERATING_GAP } from "../words/verdict.js";
import { isLaneStalledAlarm, laneStatusOf, liveAudit, readLiveAudit } from "./live-audit.js";
import { settlingAlarms } from "./own-health.js";
import { type ConsoleVerdict, defendCanonicalState, verdictOf } from "./verdict.js";

export interface VerdictReadInputs {
  readonly fold?: FoldState | null;
  readonly board?: DashboardInput | null;
  readonly boardFailed?: boolean;
  readonly deployment?: ObservedDefend | null;
  readonly notWatching?: boolean;
}

// A forwarding or deployment gap can exist without a separate Health row. Keep its
// verdict for the header and rail on this request without a second set of reads.
const pageVerdicts = new WeakMap<RequestContext, ConsoleVerdict>();
export function operatingGap(ctx: RequestContext): typeof OPERATING_GAP | null {
  return pageVerdicts.get(ctx)?.label === OPERATING_GAP ? OPERATING_GAP : null;
}

/** Read canonical console facts and compute the shared verdict across Home, Install, Health, Defend, Cases and /live.json. */
export async function readConsoleVerdict(ctx: RequestContext, pre: VerdictReadInputs = {}): Promise<ConsoleVerdict> {
  return (await readOperatingState(ctx, pre, ordersInForce)).verdict;
}

// The HTML and polling adapters supply the order reader. Both evaluate
// it against the same fold and clock as the rest of the operating state.
export async function readOperatingState(
  ctx: RequestContext,
  pre: VerdictReadInputs,
  activeOrders: typeof ordersInForce,
) {
  const nowMs = ctx.now.getTime();
  const [fold, auditRaw, checks, liveRead] = await Promise.all([
    pre.fold !== undefined
      ? Promise.resolve(pre.fold)
      : (ctx.deps.authority?.fold().catch(() => null) ?? Promise.resolve(null)),
    readLiveAudit(ctx.deps, ctx.now),
    currentChecks(ctx),
    pre.notWatching !== undefined ? Promise.resolve(null) : readLive(ctx).catch(() => null),
  ]);
  const deployment = pre.deployment === undefined ? await deploymentOf(ctx, fold) : pre.deployment;
  const installWindow = checks.installWindow;
  const { alarms, last: lastCycle } = checks;
  const board = pre.board === undefined ? checks.board.board : pre.board;
  const boardFailed = pre.boardFailed === true || checks.board.failed;
  const settling = settlingAlarms(validHealth(checks.read), checks.firstScan, nowMs);
  const laneStalledAlarm = isLaneStalledAlarm(alarms) || checks.panel.rows.some((row) => row.code === "LANE_STALLED");
  const notWatching = pre.notWatching ?? (liveRead?.kind === "ok" && liveRead.snap.now.state === "not_watching");
  const audit = liveAudit(auditRaw, nowMs, fold, board, undefined, laneStalledAlarm, notWatching);
  const firingAlarms = (alarms?.alarms ?? [])
    .filter((a) => a.state === "ALARM" && a.pages && !settling(a) && a.name !== "wardensec-lane-stalled")
    .map((a) => a.name);
  const lane = laneStatusOf({
    audit,
    laneStalled: laneStalledAlarm,
    notWatching,
    lastCycleEnded: lastCycle?.ended ?? null,
  });
  const { state: laneState, lastCycleAt } = lane;
  const hasDefend = fold?.defend != null && defendOn(fold);
  const licensed = fold?.license !== undefined ? entitlementsOf(fold.license).defend : hasDefend;
  const orders =
    fold !== null &&
    fold.status === "folded" &&
    fold.degraded === null &&
    fold.defend !== undefined &&
    Array.isArray(fold.defend_orders) &&
    Array.isArray(fold.standdowns)
      ? activeOrders(fold, { early: nowMs, late: nowMs }).length
      : 0;
  const defendState = defendCanonicalState({
    licensed,
    deployment,
    ordersInForce: orders,
    defendOn: hasDefend,
  });
  const firstScanDone = !checks.firstScan;
  const verdict = verdictOf({
    checkGrade: checks.grade,
    nowMs,
    asOf: lastCycleAt ?? board?.run?.finished ?? installWindow?.readAt ?? deployment?.readAt ?? ctx.now.toISOString(),
    firstScanDone,
    installWindow,
    criticalAlarmFiring: firingAlarms.length > 0,
    alarmNames: firingAlarms,
    storeReadFailed: boardFailed,
    lane: { state: laneState, lastCycleAt, oldestAgeS: audit.oldestAgeS },
    forwarding:
      audit.laneReadFailed && audit.regionalReadFailed
        ? null
        : {
            receiving: audit.regionalSummary.receiving.length,
            covered: audit.regionalSummary.covered,
            total: audit.regionalSummary.total,
          },
    defend: {
      state: defendState,
      readAt: deployment?.readAt ?? (deployment ? new Date(deployment.at).toISOString() : null),
    },
    notWatching,
  });
  pageVerdicts.set(ctx, verdict);
  return {
    verdict,
    checks,
    installWindow,
    deployment,
    lane,
    audit,
    laneStalledAlarm,
    laneResult: auditRaw?.laneResult,
  };
}
