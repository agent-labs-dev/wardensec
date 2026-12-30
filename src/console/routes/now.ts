import { createHash } from "node:crypto";
import { defendOn } from "../../authority/kernel/defend-on.js";
import { POLICY_DEFAULTS } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { AgentsResult } from "../../model/agents-result.js";
import { stateKeys } from "../../model/index.js";
import type { RunId } from "../../model/primitives.js";
import { changeLateMs } from "../../obs/change-read.js";
import { errorInfo } from "../../obs/errors.js";
import { alarmNameOf } from "../../obs/plane.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { escHtml } from "../../render/html-escape.js";
import { ulidMs } from "../../run/gate.js";
import { listingFailureWords, type RunListing } from "../../state/s3.js";
import { deploymentOf, type ObservedDefend } from "../defend-deployment.js";
import { firstScanDue, firstScanDueWords, firstScanWait, firstScanWaitWords, readFirstScan } from "../first-scan.js";
import { firstRunWords } from "../freshness.js";
import { messagePage, type NavKey, warnBanner } from "../html.js";
import { html, redirect } from "../http.js";
import { displayedHistory, type LiveRead, readLive, snapOf } from "../live-read.js";
import { investigatingCases, type LiveSnapshot } from "../model/cases.js";
import { inertJson } from "../model/live.js";
import { agentsStatusOf } from "../model/live-state.js";
import { stillSettling } from "../model/own-health.js";
import { installedInvestigationLanes } from "../model/read-model.js";
import type { SinglesTaken } from "../model/singles.js";
import { singlesHeld } from "../model/singles-held.js";
import type { ConsoleVerdict } from "../model/verdict.js";
import {
  COMPLETE_RUNS,
  lastCompleteRun,
  readNeeds,
  recentRuns,
  stateOrUnknown,
  stoppedFullScan,
} from "../model/verdict-read.js";
import { computeNow, type NowJson, notWatchingAlone, nowJson, type WatchFacts } from "../now.js";
import { agentSettingsHtml, idleRoles } from "../pages/agents.js";
import { caseAlertGap } from "../pages/case-alerts.js";
import { chatPanelHtml, recordsOnly } from "../pages/chat.js";
import { contestedActionRows } from "../pages/contested.js";
import { currentChecks, HEALTH_NONE, validHealth } from "../pages/health.js";
import { readFold } from "../pages/ledger.js";
import { taskRows } from "../pages/needs.js";
import {
  HOME_WORDS,
  headClock,
  LIVE_PAGES,
  type LivePage,
  type LivePageInput,
  liveSections,
  PAGE_TITLES,
  scanFinished,
} from "../pages/now.js";
import { pqReadinessText, remainingRisks } from "../pages/posture.js";
import { adoptedPacks } from "../pages/rules.js";
import { INSTALLED_AI_HEADING, installedAiLine } from "../scanner-ai.js";
import type { ConsoleHealthRead, ConsoleResponse, RequestContext, Route } from "../types.js";
import type { ScanFailure } from "../words/run-gaps.js";
import { defendHeld, singlesTaken } from "./defend.js";
import {
  dashboardReadWarning,
  displayBoard,
  frame,
  newestManifest,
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

/** What Home says of a run list that was not read in full. A page that failed says more than that the list was cut. */
function listingWarning(failedPage: string | undefined, cut: boolean): string | undefined {
  if (failedPage !== undefined) return `The run list is incomplete. ${failedPage}`;
  return cut ? "The recent run list could not be read in full. The run listing is incomplete. Reload Runs." : undefined;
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
  manifestWarning?: string,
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
  let cut = truncated;
  let failedPage: string | undefined;
  if (lastCompleteAt === null || board === null) {
    try {
      // The whole listing, or a throw: a listing cut short is never read as "no scan yet".
      listing = await ctx.deps.store.state.listRuns();
      cut = false;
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
        failedPage = listingFailureWords(partial.failure);
      }
    }
  }
  // No read and no run that finished or failed: the first full scan may be running, which is a start, not a stop.
  const first =
    lastCompleteAt === null && board === null && runs !== null
      ? await readFirstScan(ctx.deps, ctx.now.getTime(), listing)
      : null;
  const failed =
    cut || failedPage !== undefined
      ? undefined
      : stoppedFullScan(listing, board, lastCompleteRun(board, unrecorded), ctx.now.getTime());
  const failure = failed === undefined ? null : await fullScanFailure(ctx, failed);
  const runListingWarning = listingWarning(failedPage ?? manifestWarning, cut);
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
  deployment: ObservedDefend | null,
): string {
  const v = s !== null && VERSION_SAFE.test(s.version) ? ` data-version="${s.version}"` : "";
  // The key /api/now answers for this same state: closed words and counts, checked again because it is an attribute.
  const k = nowKey !== null && NOW_KEY.test(nowKey) ? ` data-now="${nowKey}"` : "";
  const d = deployment === null ? "" : ` data-defend-key="${deploymentKey(deployment)}"`;
  return `<div class="now now-${page}" data-live-root data-page="${page}"${v}${k}${d}>`;
}

function deploymentKey(s: ObservedDefend): string {
  const at = s.kind === "read_failed" && s.stacks === undefined ? 0 : s.at;
  return `${s.kind}.${at}.${s.heartbeat ?? 0}`;
}

/** What waits for a person. A fault here leaves Home with the state and the problems of the scan. */
async function homeNeeds(ctx: RequestContext): Promise<Pick<LivePageInput, "needs" | "tasks">> {
  try {
    return { needs: await readNeeds(ctx), tasks: await taskRows(ctx) };
  } catch (e) {
    ctx.deps.log.error("console.read.failed", { read: "needs", error: errorInfo(e) });
    return {};
  }
}

/** What Home says besides the live record: Warden's state and the number that waits. A new one redraws the page. */
const stateKey = (v: ConsoleVerdict, listingWarning = ""): string =>
  createHash("sha256")
    .update(
      JSON.stringify([v.state, v.summary, v.needsYou ?? 0, v.paused ?? null, v.changesUnread === true, listingWarning]),
    )
    .digest("hex")
    .slice(0, 12);

function nowAnswer(
  snapshot: LiveSnapshot | null,
  watch: WatchFacts,
  unread: boolean,
  verdict: ConsoleVerdict | null,
): NowJson {
  const answer =
    snapshot === null
      ? nowJson(notWatchingAlone(watch), unread ? "unread" : "off")
      : nowJson(computeNow(snapshot, watch));
  return verdict === null ? answer : { ...answer, key: `${answer.key}.${stateKey(verdict, watch.runListingWarning)}` };
}

/** What Home could not read beside the findings of the full scan. It stands in the part that a live update redraws. */
function unreadNotes(verdict: ConsoleVerdict | null, listing: string | undefined): string {
  const changes =
    verdict?.changesUnread === true
      ? `<p class="warn" role="status" data-changes-unread>${escHtml(HOME_WORDS.changes_unread)} <a href="/runs#hourly">Open Runs</a></p>`
      : "";
  const runs = listing === undefined ? "" : `<p class="warn" role="status" data-listing-unread>${escHtml(listing)}</p>`;
  return changes + runs;
}

export async function renderLive(
  ctx: RequestContext,
  page: LivePage,
  fragment: boolean,
  tail:
    | string
    | ((snapshot: LiveSnapshot | null, singles: SinglesTaken | null, read: LiveRead) => string | Promise<string>) = "",
): Promise<ConsoleResponse> {
  const home = page === "now";
  const installed = ctx.deps.config.installedScanner;
  const installedFold = installed ? await readFold(ctx) : null;
  const rulesOnly = installed === true && !installedInvestigationLanes(installedFold);
  const read = await readLive(ctx);
  const snapshot = snapOf(read);
  const unread = read.kind === "unread";
  const pre = await prelude(ctx, home, { live: read });
  const notice = warnBanner(
    pre.hourlyFailure === undefined
      ? pre.status.freshness.notices
      : [...pre.status.freshness.notices, pre.hourlyFailure],
  );
  const { manifestWarning, ...status } = pre.status;
  const watch = home
    ? await watchFacts(ctx, snapshot, pre.boardFailed ? null : pre.board, pre.boardFailed, manifestWarning)
    : undefined;
  // The companion pages read the first scan's wait as Now's band does: their body says the first full scan fills them.
  const wait =
    home || snapshot !== null || unread
      ? null
      : await firstScanWait(ctx.deps, ctx.now.getTime(), { board: pre.board, failed: pre.boardFailed });
  const alone = snapshot === null && watch !== undefined ? notWatchingAlone(watch) : null;
  const waitingFirst = home
    ? alone?.waiting
    : wait?.waiting === "due" || wait?.waiting === "running"
      ? wait.waiting
      : undefined;
  const singles =
    page === "agents" && (await defendIsOn(ctx)) ? ((await singlesTaken(ctx)) ?? { taken: [], complete: false }) : null;
  const actions = home || (snapshot !== null && page === "cases") ? await defendHeld(ctx, "singles") : null;
  const held = actions === null ? [] : singlesHeld(actions, ctx.now.getTime());
  const after = typeof tail === "string" ? tail : await tail(snapshot, singles, read);
  // With no record of cases, the agents' state comes from the newest full scan's own agents record.
  const agents =
    !installed && snapshot === null && !unread && page === "agents"
      ? agentsStatusOf(true, {
          kind: "none",
          codes: pre.board === null ? null : await newestAgentCodes(ctx, pre.board),
        })
      : null;
  const board = pre.boardFailed ? null : pre.board;
  const saved =
    page === "footprint" && board?.findings.some((f) => f.rule_id === "V-019" || f.rule_id === "V-002") === true
      ? await savedFindings(ctx, board.run.run_id)
      : null;
  const scanUnknown = pre.boardFailed || (watch?.runs === null && watch.lastCompleteAt === null);
  const fold = installedFold ?? (home || page === "footprint" ? await readFold(ctx) : null);
  const boardWarning =
    skippedBoardRecords(pre.boardSkipped) +
    (pre.boardFailed ? dashboardReadWarning(ctx, PAGE_PATHS[page].template, pre.board) : "");
  const deployment = home ? await deploymentOf(ctx, fold) : null;
  const verdict = home
    ? await stateOrUnknown(ctx, {
        fold,
        board: pre.board,
        boardFailed: pre.boardFailed,
        deployment,
        hourly: pre.hourly ?? null,
        hourlyFailed: pre.hourlyFailed,
      })
    : null;
  const input: LivePageInput = {
    ...(verdict === null
      ? {}
      : {
          verdict,
          boardWarning: boardWarning + unreadNotes(verdict, watch?.runListingWarning),
          ...(await homeNeeds(ctx)),
        }),
    ...(saved === null ? {} : { findings: saved }),
    page,
    ...(installed && page === "agents"
      ? { installedAi: installedAiLine(installedFold, snapshot, "agents") }
      : rulesOnly
        ? { installedAi: "" }
        : {}),
    ...(page === "footprint" ? { adoptedPacks: adoptedPacks(fold) } : {}),
    snapshot,
    board,
    ...(scanUnknown ? { boardUnread: true as const } : {}),
    hourly: displayedHistory(pre.hourly, read),
    facts: pre.facts,
    ...(page === "posture" && pre.hourly?.board != null ? { changeBoard: pre.hourly.board } : {}),
    boardNotice: notice,
    now: ctx.now,
    unread,
    ...(watch?.firstFullScanDue !== undefined && waitingFirst !== undefined
      ? { schedule: firstScanDueWords(watch.firstFullScanDue) }
      : waitingFirst === "due"
        ? { schedule: firstRunWords(pre.status.schedule, pre.status.nextAt) }
        : {}),
    ...(watch === undefined ? {} : { watch, notWatching: alone }),
    ...(home && actions !== null ? { contested: contestedActionRows(actions.live) } : {}),
    ...(held.length === 0 ? {} : { held }),
    ...(page === "agents" ? { singles } : {}),
    ...(wait === null ? {} : { waitWords: firstScanWaitWords(wait, ctx.now.getTime()) }),
    ...(agents === null ? {} : { agents }),
  };
  const notices =
    installed && home && snapshot !== null ? await ctx.deps.caseNotices?.().catch(() => "unread" as const) : undefined;
  const gaps =
    notices === undefined
      ? ""
      : (snapshot?.cases ?? [])
          .map((c) => caseAlertGap(notices, c))
          .filter(Boolean)
          .slice(0, 1)
          .join("");
  const sections = (home ? "" : boardWarning) + liveSections(input) + gaps;
  const nowKey = watch === undefined ? null : nowAnswer(snapshot, watch, unread, verdict).key;
  const root = `${rootOpen(page, snapshot, nowKey, deployment)}${sections}</div>`;
  if (fragment) return html(200, root);
  const at = snapshot === null ? ctx.now.getTime() : Date.parse(snapshot.at);
  const title = installed && page === "agents" ? INSTALLED_AI_HEADING : PAGE_TITLES[page];
  const updates = home ? '<p class="sr-only" role="status" data-attack-updates></p>' : "";
  const questions =
    home && installed && snapshot !== null && scanFinished(board) && ctx.role !== "viewer" && recordsOnly(ctx)
      ? chatPanelHtml(ctx, { kind: "dock", snapshot })
      : "";
  const body = { title, body: `${updates}${root}${after}${questions}` };
  const framed = frame(ctx, {
    ...body,
    active: page,
    board: pre.board,
    // Home says it in its own part, which a live update redraws.
    status: home ? status : pre.status,
    manifest: pre.manifest,
    headRight: headClock(Number.isFinite(at) ? at : ctx.now.getTime()),
    counts: railCounts(snapshot),
    demoLabel: snapshot?.label ?? null,
    // Now draws the full-width state itself; the companion pages carry the one-line strip every other page does.
    attackStrip: !home,
    // Scripts off, the state still refreshes itself (A3.1 "Live").
    ...(home ? { refreshSeconds: 30 } : {}),
  });
  return home ? { ...framed, hideSetupBanner: true } : framed;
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
    const { warning } = await newestManifest(ctx);
    const watch = await watchFacts(ctx, snapshot, failed ? null : board, failed, warning);
    const fold = await readFold(ctx);
    const deployment = await deploymentOf(ctx, fold);
    const verdict = await stateOrUnknown(ctx, { fold, board, boardFailed: failed, deployment });
    return {
      status: 200,
      body: inertJson({
        ...nowAnswer(snapshot, watch, read.kind === "unread", verdict),
        ...(deployment === null ? {} : { defend: deploymentKey(deployment) }),
      }),
      contentType: "application/json",
    };
  },
};

export const NOW_ROUTES: Route[] = [...pages, fragment, api];
