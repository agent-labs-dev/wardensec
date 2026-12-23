import { createHash } from "node:crypto";
import { defendOn } from "../../authority/kernel/defend-on.js";
import { POLICY_DEFAULTS } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { AgentsResult } from "../../model/agents-result.js";
import type { Finding } from "../../model/index.js";
import { stateKeys } from "../../model/index.js";
import type { RunId } from "../../model/primitives.js";
import { RUN_ACTIVE_DEADLINE_MS } from "../../model/scan-deadline.js";
import { changeLateMs } from "../../obs/change-read.js";
import { errorInfo } from "../../obs/errors.js";
import { alarmNameOf } from "../../obs/plane.js";
import { escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { ulidMs } from "../../run/gate.js";
import { listingFailureWords, type RunListing } from "../../state/s3.js";
import { deploymentLine, deploymentNeedsAttention, deploymentOf, type ObservedDefend } from "../defend-deployment.js";
import { firstScanDue, firstScanDueWords, firstScanWait, firstScanWaitWords, readFirstScan } from "../first-scan.js";
import { firstRunWords } from "../freshness.js";
import { messagePage, type NavKey, warnBanner } from "../html.js";
import { html, redirect } from "../http.js";
import { type LiveRead, readLive, snapOf } from "../live-read.js";
import { accountReadsOf } from "../model/account-reads.js";
import { fetchTelling } from "../model/advisory-fetch.js";
import { readAlertDelivery } from "../model/alert-delivery.js";
import { readCaseLane } from "../model/case-freshness.js";
import { investigatingCases, type LiveSnapshot } from "../model/cases.js";
import { nativeGuardDutyFinding } from "../model/guardduty.js";
import { installWindowNeedsClose, installWindowNoticeHtml } from "../model/install-window.js";
import { inertJson } from "../model/live.js";
import { headerLiveAudit } from "../model/live-audit.js";
import { agentsStatusOf, scanFinishedWords } from "../model/live-state.js";
import { stackHealthRows, stillSettling } from "../model/own-health.js";
import { installedInvestigationLanes } from "../model/read-model.js";
import { readRouteGaps } from "../model/scan-read.js";
import type { SinglesTaken } from "../model/singles.js";
import { singlesHeld } from "../model/singles-held.js";
import { operatingGap, readConsoleVerdict } from "../model/verdict-read.js";
import { computeNow, type NowJson, notWatchingAlone, nowJson, type WatchFacts } from "../now.js";
import { agentSettingsHtml, idleRoles } from "../pages/agents.js";
import { caseAlertGap } from "../pages/case-alerts.js";
import { laneCycleWords } from "../pages/case-words.js";
import { chatPanelHtml, recordsOnly } from "../pages/chat.js";
import { contestedActionRows } from "../pages/contested.js";
import { currentChecks, HEALTH_NONE, validHealth } from "../pages/health.js";
import { readFold } from "../pages/ledger.js";
import { noticeFacts } from "../pages/needs.js";
import {
  homeRailQuiet,
  LIVE_PAGES,
  type LivePage,
  type LivePageInput,
  liveHead,
  liveSections,
  PAGE_TITLES,
} from "../pages/now.js";
import { pqReadinessText, remainingRisks } from "../pages/posture.js";
import { effectiveWatchState } from "../pages/quiet-scope.js";
import { adoptedPacks } from "../pages/rules.js";
import { verdictBanner } from "../pages/verdict-banner.js";
import { readAdvisoryStatus } from "../pages/vuln-read.js";
import { INSTALLED_AI_HEADING, installedAiLine } from "../scanner-ai.js";
import type { ConsoleHealthRead, ConsoleResponse, RequestContext, Route } from "../types.js";
import {
  FULL_SCAN_FAILED,
  FULL_SCAN_STOPPED,
  LAST_FULL_SCAN_OF,
  RUN_FAILURE_NEXT,
  runFailureWords,
  type ScanFailure,
} from "../words/run-gaps.js";
import { dateTimeWords } from "../words/when.js";
import { defendHeld, singlesTaken } from "./defend.js";
import {
  dashboardReadWarning,
  displayBoard,
  frame,
  prelude,
  savedFindings,
  scheduleNow,
  skippedBoardRecords,
  sweptBoard,
} from "./read.js";

// The command center's pages (A3.1, A3.2): Now at `/`, and Cases, Posture, Footprint and Agents beside it, all GET, all
// viewer, behind the whole gate like every page. It is the same renderer, so a live update can never draw something the
// first paint would not.

const VERSION_SAFE = /^[A-Za-z0-9._-]{1,64}$/;
const COMPLETE_RUNS = new Set(["COMPLETE", "PARTIAL"]);

/**
 * The last complete read the scheduled run's record shows: the board's run if it completed, else the newest complete
 * run in its history (by when it started, which is never later than when it finished).
 */
function lastCompleteRun(board: DashboardInput | null, unrecorded: ReadonlySet<string> = new Set()): string | null {
  if (board === null) return null;
  if (COMPLETE_RUNS.has(board.run.state) && !unrecorded.has(board.run.run_id)) return board.run.finished;
  const runs = board.history.runs.filter((r) => COMPLETE_RUNS.has(r.state) && !unrecorded.has(r.run_id));
  return runs.at(-1)?.started ?? null;
}

// Include recent unrecorded runs and failures since the last complete read.
async function recentRuns(ctx: RequestContext, since: number, lastRead: string | null) {
  if (!Number.isFinite(since)) return { runs: [], truncated: false };
  try {
    const after = Math.min(since, Date.parse(lastRead ?? "") || Infinity);
    return await ctx.deps.store.state.listRunsSince(after);
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "runs", error: errorInfo(e) });
    return { runs: [], truncated: true };
  }
}

/**
 * The change check as the console's health read judged it, at the instant it judged it, so Now and Install agree.
 * Absent when no change check has run, or Health could not be read.
 */
function hourlyOf(read: ConsoleHealthRead | null): WatchFacts["hourly"] {
  const c = read?.change_read;
  if (read === null || c === undefined) return undefined;
  const at = Date.parse(read.full.as_of);
  return {
    lateMs: changeLateMs(),
    lastAt: c.at,
    ...(Number.isFinite(at) ? { at } : {}),
    ...(c.by === undefined ? {} : { by: c.by }),
    ...(c.started === undefined ? {} : { started: c.started }),
    ...(c.overran === undefined ? {} : { overran: c.overran }),
    ...(c.missed === undefined ? {} : { missed: c.missed }),
  };
}

/** When the run that made the snapshot's read finished, from the board when the board is that run's and it completed. */
function finishedOf(board: DashboardInput | null, runId: string | undefined): string | null {
  if (board === null || runId === undefined || board.run.run_id !== runId) return null;
  return COMPLETE_RUNS.has(board.run.state) ? board.run.finished : null;
}

/**
 * What the console knows about the watch itself (A3.1 Not watching): the tick from config, the last complete read (the
 * live agent's where there is one, else the scheduled run's) and when its run finished, the change check's newest
 * complete read, and the paging alarms in alarm at their newest read, each by name. Only the reads judge the watch; an alarm is named beside it.
 */
export async function watchFacts(
  ctx: RequestContext,
  snapshot: LiveSnapshot | null,
  board: DashboardInput | null,
  boardFailed = false,
): Promise<WatchFacts> {
  const { read: held, alarms, topics, daemonSets, stacks } = await currentChecks(ctx);
  const health = validHealth(held);
  const tickMs = (await scheduleNow(ctx)).interval_seconds * 1000;
  const since = tickMs > 0 ? ctx.now.getTime() - 2 * tickMs - 3600_000 : Number.NaN;
  const { runs: recent, truncated } = await recentRuns(ctx, since, lastCompleteRun(board));
  const unrecorded = new Set(
    recent.filter((r) => r.unrecorded === true && ulidMs(r.run_id) >= since).map((r) => r.run_id),
  );
  // A live snapshot is written before the ledger step, so the run that wrote it may not be recorded: its read is no read.
  const snapRun = snapshot?.version.split(".")[0];
  const fromSnapshot = snapshot !== null && (snapRun === undefined || !unrecorded.has(snapRun));
  const lastCompleteAt = fromSnapshot ? snapshot.now.last_full_read_at : lastCompleteRun(board, unrecorded);
  // The board's own run, when it completed, finished after its read: Health counts a late scan from that finish.
  const lastCompleteFinishedAt = fromSnapshot ? finishedOf(board, snapRun) : lastCompleteAt;
  // Only a watch with no complete read needs to know why: a first scan that has not run, or runs that never completed.
  let runs: number | null = null;
  let firstFullScanDue: number | undefined;
  let listing = recent;
  let runListingWarning = truncated
    ? "The recent run list could not be read in full. The run listing is incomplete. Reload Runs."
    : undefined;
  if (lastCompleteAt === null || board === null) {
    try {
      // The whole listing, or a throw: a listing cut short is never read as "no scan yet".
      listing = await ctx.deps.store.state.listRuns();
      runListingWarning = undefined;
      runs = listing.length;
      if (
        board === null &&
        !boardFailed &&
        !listing.some((r) => r.failed === true || ((r.manifest || r.post) && r.unrecorded !== true))
      ) {
        firstFullScanDue = firstScanDue(ctx.deps.authority);
      }
      // A board is a run's work: a list that says none beside one is not to be believed as "no scan yet".
      if (runs === 0 && board !== null) runs = null;
    } catch (e) {
      ctx.deps.log.debug("console.read.failed", { read: "runs", error: errorInfo(e) });
      // The pages that could be read are still shown, with the one that failed; no first-scan word rests on them.
      const partial = await ctx.deps.store.state.listRunsPartial().catch(() => null);
      if (partial?.failure !== undefined) {
        listing = [...new Map([...partial.runs, ...recent].map((run) => [run.run_id, run])).values()].sort((a, b) =>
          b.run_id.localeCompare(a.run_id),
        );
        runListingWarning = `The run list is incomplete. ${listingFailureWords(partial.failure)}`;
      }
    }
  }
  // No read and no run that finished or failed: the first full scan may be running, which is a start, not a stop.
  const first =
    lastCompleteAt === null && board === null && runs !== null
      ? await readFirstScan(ctx.deps, ctx.now.getTime(), listing)
      : null;
  // A change check can refresh the live snapshot. Only a completed full scan supersedes a full scan failure.
  const lastFullScan = lastCompleteRun(board, unrecorded);
  const failed = runListingWarning
    ? undefined
    : listing.find((r) => {
        const at = ulidMs(r.run_id);
        const missing =
          r.started &&
          !r.manifest &&
          !r.post &&
          (r.died === true || (runListingWarning === undefined && at + RUN_ACTIVE_DEADLINE_MS <= ctx.now.getTime()));
        return (
          (r.failed === true || missing) &&
          (r.run_id === board?.run.run_id || lastFullScan === null || at >= Date.parse(lastFullScan))
        );
      });
  const failure = failed === undefined ? null : await fullScanFailure(ctx, failed);
  const hourly = hourlyOf(health);
  const recorded = (health?.paging ?? []).map((a) => {
    const waiting = stillSettling(a, ctx.now.getTime(), health?.pagingWindow);
    return {
      name: alarmNameOf(a.alarm),
      since: a.since,
      readAt: a.read_at,
      starting: waiting && a.starting,
      ...(!waiting || a.defend_setup === undefined
        ? {}
        : { setup: { kind: a.defend_setup.kind, due: a.defend_setup.due } }),
      ...(!waiting || a.defend_reported === undefined ? {} : { reported: a.defend_reported }),
    };
  });
  const paging =
    alarms?.alarms == null
      ? recorded
      : alarms.alarms
          .filter((a) => a.state === "ALARM" && (a.pages || a.name === alarmNameOf("deadman_log")))
          .map((a) => {
            const previous = recorded.find((r) => r.name === a.name && r.since === a.since);
            return {
              ...previous,
              name: a.name,
              since: a.since,
              readAt: alarms.at,
              starting:
                (previous?.starting === true && previous.since === a.since) ||
                (a.name === alarmNameOf("deadman_full") && lastCompleteAt === null && (first !== null || runs === 0)),
              ...(a.name !== alarmNameOf("deadman_log") || a.condition === null
                ? {}
                : { condition: a.condition.split(". ")[0] ?? a.condition }),
            };
          });
  return {
    at: ctx.now.getTime(),
    tickMs,
    lastCompleteAt,
    lastCompleteFinishedAt,
    ...(hourly === undefined ? {} : { hourly }),
    alarms: paging,
    ...(daemonSets === undefined ? {} : { daemonSets }),
    ...(stacks === undefined ? {} : { stacks }),
    ...(alarms?.alarms === null ? { alarmUnreadAt: alarms.at } : {}),
    ...(topics?.pager?.confirmed === 0 ? { pagerEmptyAt: topics.at } : {}),
    ...(health?.defend_setup === undefined ? {} : { defendSetup: health.defend_setup }),
    ...(ctx.deps.config.installedScanner ? { installedScanner: true } : {}),
    runs: boardFailed && runs === 0 ? null : runs,
    ...(runListingWarning && { runListingWarning }),
    ...(held !== HEALTH_NONE && health === null ? { healthUnread: true as const } : {}),
    ...(boardFailed ? { boardUnread: true as const } : {}),
    ...(firstFullScanDue === undefined ? {} : { firstFullScanDue }),
    ...(truncated || unrecorded.size === 0 ? {} : { unrecorded: unrecorded.size }),
    ...(first === null ? {} : { first }),
    ...(failed === undefined
      ? {}
      : { failure: { runId: failed.run_id, stopped: failed.failed !== true, record: failure } }),
  };
}

async function fullScanFailure(ctx: RequestContext, run: RunListing): Promise<ScanFailure> {
  const state = ctx.deps.store.state;
  try {
    if (run.failed === true) return await state.getRunFailure(run.run_id);
    if (run.died === true) return (await state.getDied(run.run_id)) ?? "no_result";
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "run_failure", error: errorInfo(e) });
  }
  return run.failed === true ? null : "no_result";
}

function railCounts(s: LiveSnapshot | null): Partial<Record<NavKey, number>> {
  if (s === null) return {};
  return {
    cases: investigatingCases(s).length,
  };
}

const NOW_KEY =
  /^[a-z_]{1,16}(\.[0-9]{1,4}){5}(?:\.[a-z]{1,8})?(?:\.[0-9A-HJKMNP-TV-Z]{26}\.[01]\.[01])?(?:\.[a-f0-9]{12})?$/;

function rootOpen(
  page: LivePage,
  s: LiveSnapshot | null,
  nowKey: string | null,
  quiet: boolean | undefined,
  deployment: ObservedDefend | null,
): string {
  const v = s !== null && VERSION_SAFE.test(s.version) ? ` data-version="${s.version}"` : "";
  // The key /api/now answers for this same state: closed words and counts, checked again because it is an attribute.
  const k = nowKey !== null && NOW_KEY.test(nowKey) ? ` data-now="${nowKey}"` : "";
  const q = quiet === undefined ? "" : ` data-home-quiet="${quiet ? "yes" : "no"}"`;
  const d = deployment === null ? "" : ` data-defend-key="${deploymentKey(deployment)}"`;
  return `<div class="now now-${page}" data-live-root data-page="${page}"${v}${k}${q}${d}>`;
}

function deploymentKey(s: ObservedDefend): string {
  const at = s.kind === "read_failed" && s.stacks === undefined ? 0 : s.at;
  return `${s.kind}.${at}.${s.heartbeat ?? 0}`;
}

function nowAnswer(snapshot: LiveSnapshot | null, watch: WatchFacts, unread: boolean): NowJson {
  const answer =
    snapshot === null
      ? nowJson(notWatchingAlone(watch), unread ? "unread" : "off")
      : nowJson(computeNow(snapshot, watch));
  const failure = watch.failure;
  const runKey =
    failure === undefined
      ? ""
      : `.${failure.runId}.${failure.stopped ? 1 : 0}.${failure.record === null || failure.record === "no_result" ? 0 : 1}`;
  const alarms = (watch.alarms ?? []).map(({ name, since, starting, condition }) => ({
    name,
    since,
    starting,
    condition,
  }));
  const daemonSetAttention =
    watch.daemonSets === null ||
    (watch.daemonSets !== undefined && (!watch.daemonSets.complete || watch.daemonSets.faults.length > 0));
  const stackAttention =
    watch.stacks === null ||
    (watch.stacks !== undefined &&
      stackHealthRows(watch.stacks).some((r) => r.status === "attention" || r.status === "unread"));
  const separate = [
    alarms,
    watch.alarmUnreadAt !== undefined,
    watch.pagerEmptyAt !== undefined,
    daemonSetAttention ? watch.daemonSets : undefined,
    stackAttention ? watch.stacks : undefined,
    watch.healthUnread,
  ] as const;
  const alarmKey =
    alarms.length === 0 && !separate[1] && !separate[2] && !daemonSetAttention && !stackAttention && !watch.healthUnread
      ? ""
      : `.${createHash("sha256").update(JSON.stringify(separate)).digest("hex").slice(0, 12)}`;
  return { ...answer, key: `${answer.key}${runKey}${alarmKey}` };
}

/**
 * Whether a full scan's findings hold an open GuardDuty finding. V-019 files one only at GuardDuty's high or critical
 * severity (7 and above), so an open one is the whole test.
 */
export function openHighGuardDuty(findings: readonly Finding[]): boolean {
  return findings.some(
    (f) => f.state !== "RESOLVED" && f.state !== "UNOBSERVED" && nativeGuardDutyFinding(f)?.open === true,
  );
}

export async function renderLive(
  ctx: RequestContext,
  page: LivePage,
  fragment: boolean,
  tail:
    | string
    | ((snapshot: LiveSnapshot | null, singles: SinglesTaken | null, read: LiveRead) => string | Promise<string>) = "",
): Promise<ConsoleResponse> {
  const cycleRead = page === "now" ? ctx.deps.laneLastCycle?.().catch(() => null) : undefined;
  const installed = ctx.deps.config.installedScanner;
  const installedFold = installed ? await readFold(ctx) : null;
  const rulesOnly = installed === true && !installedInvestigationLanes(installedFold);
  const read = await readLive(ctx);
  const snapshot = snapOf(read);
  const unread = read.kind === "unread";
  const pre = await prelude(ctx, page === "now", { live: read });
  const notice = warnBanner(
    pre.hourlyFailure === undefined
      ? pre.status.freshness.notices
      : [...pre.status.freshness.notices, pre.hourlyFailure],
  );
  const watch =
    page === "now" ? await watchFacts(ctx, snapshot, pre.boardFailed ? null : pre.board, pre.boardFailed) : undefined;
  // The companion pages read the first scan's wait as Now's band does: their header says what Now's says, their body
  // that the first full scan fills them.
  const wait =
    page === "now" || snapshot !== null || unread
      ? null
      : await firstScanWait(ctx.deps, ctx.now.getTime(), { board: pre.board, failed: pre.boardFailed });
  const nowWaiting = snapshot === null && watch !== undefined ? notWatchingAlone(watch)?.waiting : undefined;
  const waitingFirst =
    page === "now" ? nowWaiting : wait?.waiting === "due" || wait?.waiting === "running" ? wait.waiting : undefined;
  const singles =
    page === "agents" && (await defendIsOn(ctx)) ? ((await singlesTaken(ctx)) ?? { taken: [], complete: false }) : null;
  const actions = page === "now" || (snapshot !== null && page === "cases") ? await defendHeld(ctx, "singles") : null;
  const held = actions === null ? [] : singlesHeld(actions, ctx.now.getTime());
  const after = typeof tail === "string" ? tail : await tail(snapshot, singles, read);
  // With no record of cases, the agents' state comes from the newest full scan's own agents record.
  const agents =
    !installed && snapshot === null && !unread && (page === "now" || page === "agents")
      ? agentsStatusOf(true, {
          kind: "none",
          codes: pre.board === null ? null : await newestAgentCodes(ctx, pre.board),
        })
      : null;
  const accounts = page === "now" ? await accountReadsOf(ctx, pre.rawBoard) : null;
  // Health as the rail's pill reads it (server.ts pageChrome): no verdict yet is no line, a failed read is Cannot tell.
  const deployment = page === "now" ? await deploymentOf(ctx) : null;
  const installWindow = page === "now" ? (await currentChecks(ctx)).installWindow : null;
  const board = pre.boardFailed ? null : pre.board;
  const saved =
    (page === "now" || page === "footprint") &&
    board?.findings.some((f) => f.rule_id === "V-019" || f.rule_id === "V-002") === true
      ? await savedFindings(ctx, board.run.run_id)
      : null;
  const openSevereGuardDuty = page === "now" && saved != null && openHighGuardDuty(saved);
  const routes = page === "now" ? await readRouteGaps(ctx.deps.regionalAudit, ctx.now.getTime()) : undefined;
  const cycle = await cycleRead;
  const scanUnknown = pre.boardFailed || (watch?.runs === null && watch.lastCompleteAt === null);
  const fold = installedFold ?? (page === "now" || page === "footprint" ? await readFold(ctx) : null);
  const input: LivePageInput = {
    defendAttention: deploymentNeedsAttention(deployment),
    ...(page === "now" ? await noticeFacts(ctx, accounts) : {}),
    ...(cycle === undefined ? {} : { readerCycle: cycle }),
    accountReads: accounts,
    ...(openSevereGuardDuty ? { openSevereGuardDuty } : {}),
    ...(saved === null ? {} : { findings: saved }),
    ...(routes === undefined ? {} : { routes }),
    page,
    ...(installed && page === "agents"
      ? { installedAi: installedAiLine(installedFold, snapshot, "agents") }
      : rulesOnly
        ? { installedAi: "" }
        : {}),
    ...(page === "now" || page === "footprint" ? { adoptedPacks: adoptedPacks(fold) } : {}),
    snapshot,
    board,
    ...(scanUnknown ? { boardUnread: true as const } : {}),
    hourly: pre.hourly ?? null,
    facts: pre.facts,
    ...(page === "posture" && pre.hourly?.board != null ? { changeBoard: pre.hourly.board } : {}),
    ...(pre.hourly?.started === undefined ? {} : { newestCheck: pre.hourly.started }),
    boardNotice: notice,
    setupOpen: board?.setup_open_since != null,
    now: ctx.now,
    unread,
    ...(watch?.firstFullScanDue !== undefined && nowWaiting !== undefined
      ? { schedule: firstScanDueWords(watch.firstFullScanDue) }
      : waitingFirst === "due"
        ? { schedule: firstRunWords(pre.status.schedule, pre.status.nextAt) }
        : {}),
    ...(watch === undefined ? {} : { watch, notWatching: snapshot === null ? notWatchingAlone(watch) : null }),
    ...(page === "now" && actions !== null ? { contested: contestedActionRows(actions.live) } : {}),
    ...(held.length === 0 ? {} : { held }),
    ...(page === "agents" ? { singles } : {}),
    ...(wait === null ? {} : { waitWords: firstScanWaitWords(wait, ctx.now.getTime()) }),
    ...(agents === null ? {} : { agents }),
    ...(page === "now" ? { delivery: await readAlertDelivery(ctx, null, ctx.now.getTime(), pre.status.nextAt) } : {}),
    ...(page === "now" && fetchTelling(await readAdvisoryStatus(ctx), ctx.now.getTime())?.failing === true
      ? { feedFailing: true }
      : {}),
  };
  const failed = watch?.failure;
  const previous = pre.board?.run;
  const kept =
    previous !== undefined && previous.run_id !== failed?.runId && COMPLETE_RUNS.has(previous.state)
      ? ` ${LAST_FULL_SCAN_OF} ${dateTimeWords(Date.parse(previous.started))}.`
      : "";
  const warning =
    failed === undefined
      ? ""
      : `<p class="warn" role="status" data-sect="scan-failure"><a href="/runs/${escHtml(failed.runId)}">${failed.stopped ? FULL_SCAN_STOPPED : FULL_SCAN_FAILED}</a>. ${escHtml(runFailureWords(failed.record))} ${escHtml(RUN_FAILURE_NEXT + kept)}</p>`;
  const lane =
    installed && page === "now" && snapshot !== null ? await readCaseLane(ctx.deps, ctx.now.getTime()) : null;
  const laneNote =
    lane === null || lane.kind === "observed"
      ? ""
      : `<p class="banner" role="status">${escHtml(laneCycleWords(lane))} <a href="/install#health">Check health</a></p>`;
  const notices =
    installed && page === "now" && snapshot !== null
      ? await ctx.deps.caseNotices?.().catch(() => "unread" as const)
      : undefined;
  const gaps =
    notices === undefined
      ? ""
      : (snapshot?.cases ?? [])
          .map((c) => caseAlertGap(notices, c))
          .filter(Boolean)
          .slice(0, 1)
          .join("");
  const computedNow = snapshot === null || watch === undefined ? null : computeNow(snapshot, watch);
  const watchState = computedNow !== null ? computedNow.state : effectiveWatchState(snapshot, ctx.now.getTime());
  const notWatchingNow = watchState === "not_watching";
  const consoleVerdict =
    page === "now"
      ? await readConsoleVerdict(ctx, {
          board,
          boardFailed: pre.boardFailed,
          deployment,
          notWatching: notWatchingNow,
        })
      : null;
  const verdictHtml = consoleVerdict === null ? "" : verdictBanner(consoleVerdict, { compact: true });
  const boardWarning =
    skippedBoardRecords(pre.boardSkipped) +
    (pre.boardFailed ? dashboardReadWarning(ctx, PAGE_PATHS[page].template, pre.board) : "");
  const windowBanner = installWindowNeedsClose(installWindow) ? installWindowNoticeHtml(installWindow) : "";
  const defendAttentionSection =
    deployment !== null && deployment.kind !== "active" && deployment.kind !== "absent"
      ? `<section data-sect="defend-deployment">${deploymentLine(deployment)}</section>`
      : "";
  const attackActive = snapshot?.cases.some((c) => c.status === "active_attack") === true;
  // Keep the attack and its actions first when the only warning is already in the health link.
  const deferVerdict =
    attackActive &&
    consoleVerdict?.gaps.length === 0 &&
    (consoleVerdict.kind === "working" || consoleVerdict.kind === "working_with_gaps");
  const listingNote = watch?.runListingWarning
    ? `<p class="warn" role="status">${escHtml(watch.runListingWarning)}</p>`
    : "";
  const sections =
    (deferVerdict ? "" : verdictHtml) +
    defendAttentionSection +
    boardWarning +
    windowBanner +
    laneNote +
    warning +
    listingNote +
    liveSections(input) +
    (deferVerdict ? verdictHtml : "") +
    gaps;
  const nowKey = watch === undefined ? null : nowAnswer(snapshot, watch, unread).key;
  const railQuiet = page === "now" ? !pre.boardFailed && !pre.hourlyFailed && homeRailQuiet(input) : undefined;
  const root = `${rootOpen(page, snapshot, nowKey, railQuiet, deployment)}${sections}</div>`;
  if (fragment) return html(200, root);
  const at = snapshot === null ? ctx.now.getTime() : Date.parse(snapshot.at);
  const title = installed && page === "agents" ? INSTALLED_AI_HEADING : PAGE_TITLES[page];
  const updates = page === "now" ? '<p class="sr-only" role="status" data-attack-updates></p>' : "";
  const questions =
    page === "now" && installed && snapshot !== null && ctx.role !== "viewer" && recordsOnly(ctx)
      ? chatPanelHtml(ctx, { kind: "dock", snapshot })
      : "";
  const body = { title, body: `${updates}${root}${after}${questions}` };
  const framed = frame(ctx, {
    ...body,
    active: page,
    board: pre.board,
    status: pre.status,
    manifest: pre.manifest,
    headRight: liveHead(
      notWatchingNow && snapshot !== null
        ? { ...snapshot, now: { ...snapshot.now, state: "not_watching" as const } }
        : snapshot,
      Number.isFinite(at) ? at : ctx.now.getTime(),
      unread,
      waitingFirst,
      waitingFirst === undefined ? scanFinishedWords(pre.board) : null,
      await headerLiveAudit(ctx.deps, ctx.now.getTime(), { notWatching: notWatchingNow }),
      input.checkGrade ?? operatingGap(ctx) ?? input.health ?? null,
      input.healthCheck,
      scanUnknown,
      watchState,
    ),
    counts: railCounts(snapshot),
    demoLabel: snapshot?.label ?? null,
    // Now draws the full-width state itself; the companion pages carry the one-line strip every other page does.
    attackStrip: page !== "now",
    // Scripts off, the state still refreshes itself (A3.1 "Live").
    ...(page === "now" ? { refreshSeconds: 30 } : {}),
  });
  return railQuiet === undefined ? framed : { ...framed, hideSetupBanner: true, railQuiet };
}

/** The newest full scan's agents codes (runs/<run_id> agents record), or null when it holds none or cannot be read. */
async function newestAgentCodes(ctx: RequestContext, board: DashboardInput): Promise<readonly string[] | null> {
  const st = ctx.deps.store.state;
  try {
    const got = await st.getJson(AgentsResult, stateKeys.agentRun(st.scope, board.run.run_id as RunId));
    return got?.self_codes ?? null;
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "run_agents", error: errorInfo(e) });
    return null;
  }
}

// Whether Defend is on in the authority's fold. No authority, or a fold that cannot be read, is not on: Now then links
// nothing that only Defend answers.
export async function defendIsOn(ctx: RequestContext): Promise<boolean> {
  const authority = ctx.deps.authority;
  if (authority === undefined) return false;
  try {
    const fold = await authority.fold();
    const deployment = await deploymentOf(ctx, fold);
    return deployment === null ? defendOn(fold) : deployment.kind === "active";
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "authority_fold", error: errorInfo(e) });
    return false;
  }
}

// Now's one Vulnerabilities line: the fix-now count when a model was read, never a zero for one that was not, and the
// match's state in the sentence the Vulnerabilities page prints (vulnStateSentence): why nothing was matched or read,
// and what comes next. The state reader logs its own failed read at warn, so this logs nothing more for it; a console
// wired with the page's reader alone logs that reader's throw.
const PAGE_PATHS: Readonly<Record<LivePage, { pattern: RegExp; template: string }>> = {
  now: { pattern: /^\/$/, template: "/" },
  cases: { pattern: /^\/cases$/, template: "/cases" },
  posture: { pattern: /^\/posture$/, template: "/posture" },
  footprint: { pattern: /^\/footprint$/, template: "/footprint" },
  agents: { pattern: /^\/agents$/, template: "/agents" },
};

// /cases is the Cases list's own route (routes/cases.ts): the dedicated list, its fragments and its client, and
// /footprint is the Footprint's (routes/footprint.ts), which draws this live page with the inventory below it.
const pages: Route[] = LIVE_PAGES.filter((page) => page !== "cases" && page !== "footprint").map((page) => ({
  method: "GET",
  pattern: PAGE_PATHS[page].pattern,
  template: PAGE_PATHS[page].template,
  role: "viewer",
  handle: async (ctx) => (page === "agents" ? agentsPage(ctx) : renderLive(ctx, page, false)),
}));
pages.push({
  method: "GET",
  pattern: /^\/posture\/ranking$/,
  template: "/posture/ranking",
  role: "viewer",
  handle: remainingRisks,
});
pages.push({
  method: "GET",
  pattern: /^\/posture\/readiness\.txt$/,
  template: "/posture/readiness.txt",
  role: "viewer",
  handle: pqReadinessText,
});

// the Agents page draws the agents' settings read only under its live sections, from the console's fold, each with a
// link to its row on Settings for a keeper. A fold the console cannot read draws the release's defaults.
async function agentsPage(ctx: RequestContext): Promise<ConsoleResponse> {
  if (ctx.deps.config.installedScanner) return renderLive(ctx, "agents", false);
  const authority = ctx.deps.authority;
  let policy: Readonly<Record<string, Json>> = POLICY_DEFAULTS;
  let keeper = false;
  let region: string | null = null;
  if (authority !== undefined) {
    try {
      const state = await authority.fold();
      policy = { ...POLICY_DEFAULTS, ...state.policy };
      region = state.genesis?.hub?.home_region ?? null;
      keeper = ctx.role === "keeper" && authority.keeperOf(ctx.identity, state) !== null;
    } catch (e) {
      ctx.deps.log.debug("console.read.failed", { read: "authority_fold", error: errorInfo(e) });
    }
  }
  // A role the live record runs without a model (its model access is not enabled) is named off here too, beside the
  // model it is set to, so this block and the record above it tell one story.
  return renderLive(ctx, "agents", false, async (s, _singles, read) => {
    const board = read.kind === "none" ? await sweptBoard(ctx) : null;
    const codes = board === null ? null : await newestAgentCodes(ctx, board);
    return agentSettingsHtml(
      policy,
      keeper,
      region,
      idleRoles(s?.agents_view?.roles ?? []),
      read.kind === "ok"
        ? { kind: "line", line: read.snap.agent }
        : read.kind === "none"
          ? { kind: "none", codes }
          : read,
    );
  });
}

const fragment: Route = {
  method: "GET",
  pattern: /^\/now\/live$/,
  template: "/now/live",
  role: "viewer",
  handle(ctx) {
    const page = ctx.req.query.get("page") ?? "now";
    if (!(LIVE_PAGES as readonly string[]).includes(page)) {
      return Promise.resolve(messagePage(ctx, 400, "Bad request", "That live section is not recognized."));
    }
    if (ctx.req.headers["sec-fetch-dest"] === "document") {
      return Promise.resolve(redirect(PAGE_PATHS[page as LivePage].template));
    }
    return renderLive(ctx, page as LivePage, true);
  },
};

// GET /api/now (A3.1 "Live"): the state in closed words and counts, polled by the Now page every 15 s; when its key
// moves, the page fetches /now/live and swaps the state block.
const api: Route = {
  method: "GET",
  pattern: /^\/api\/now$/,
  template: "/api/now",
  role: "viewer",
  async handle(ctx) {
    const read = await readLive(ctx);
    const snapshot = snapOf(read);
    const { board, failed } = await displayBoard(ctx, false);
    const watch = await watchFacts(ctx, snapshot, failed ? null : board, failed);
    const deployment = await deploymentOf(ctx);
    return {
      status: 200,
      body: inertJson({
        ...nowAnswer(snapshot, watch, read.kind === "unread"),
        ...(deployment === null ? {} : { defend: deploymentKey(deployment) }),
      }),
      contentType: "application/json",
    };
  },
};

export const NOW_ROUTES: Route[] = [...pages, fragment, api];
