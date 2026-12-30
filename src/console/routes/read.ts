import { ceilingsFromPolicy } from "../../agent/ceilings.js";
import { POLICY_DEFAULTS } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { installedInvestigationLanes } from "../../authority/scanner-ai.js";
import { inventoryPriceBasis } from "../../footprint/list-prices.js";
import { readLaneCountedHits } from "../../lane/counted-hits.js";
import { AgentsResult } from "../../model/agents-result.js";
import { type AgentCeilings, DEFAULT_AGENT_CEILINGS } from "../../model/config.js";
import { ECS_SCHEDULE_WORDS, isEcsHosting } from "../../model/hosting-words.js";
import type { Eid, EvidenceRecord, Finding } from "../../model/index.js";
import { type SnapshotManifest, stateKeys } from "../../model/manifest.js";
import { RunId } from "../../model/primitives.js";
import { RunDeliveryRecord } from "../../model/run-delivery.js";
import { RUN_REQUEST_MAX_TTL_MS, type RunStart } from "../../model/run-request.js";
import { daysLeft } from "../../notify/license.js";
import { errorInfo } from "../../obs/errors.js";
import { decodeTelemetry, type RunTelemetry } from "../../obs/telemetry.js";
import { FUTURE_SKEW_MS } from "../../policy/run-requests.js";
import type { AgentPromptInput } from "../../render/agent-prompt.js";
import type { DashboardHistory, DashboardInput } from "../../render/dashboard-types.js";
import { escHtml, pageHashPrefix } from "../../render/escape.js";
import { copyFor } from "../../render/templates.js";
import {
  evidenceRefs,
  originalEvidenceRefs,
  projectAccount,
  projectEvidence,
  projectScope,
  scanRecordedFinding,
  trailEvidenceRefs,
  usesListingReceipts,
} from "../../rules/evidence-view.js";
import { MAX_DAY_RECORDS, ulidMs } from "../../run/gate.js";
import { isStateError } from "../../state/errors.js";
import { type DetailFailure, detailReason } from "../../state/optional-details.js";
import { readQuickLooks } from "../../state/quick-looks.js";
import { listingFailureWords, type PostRecord, type RunListing, type UnrecordedRun } from "../../state/s3.js";
import { teachOf } from "../authority/case-forms.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import { pendingRenewalsOn, renewableExceptionsOn, renewedExpiringCount } from "../authority/exceptions.js";
import { errorCard } from "../components.js";
import { readCallersOn, readCallersOnAll } from "../decoy-callers.js";
import { noteDisplayReadFailure, takeDisplayReadFailure } from "../display-reads.js";
import { exportFindingsCsv } from "../export/findings-csv.js";
import { findingRecord, swept } from "../finding-record.js";
import { firstScanDue, firstScanWait, firstScanWaitWords, jobRuns, readFirstScan } from "../first-scan.js";
import { firstRunWords } from "../freshness.js";
import {
  messagePage,
  type NavKey,
  type ShellFooter,
  type ShellStatus,
  shell,
  WATCH_STRIP_LENGTH,
  type WatchState,
  type WatchTick,
  warnBanner,
} from "../html.js";
import { html, json, redirect } from "../http.js";
import { displayedHistory, type LiveRead, readLive, snapOf } from "../live-read.js";
import { accountReadsOf, readManagementOf, ruleSummaryOf } from "../model/account-reads.js";
import { displayBoard, displayRunHistory, displayRunSummary, readRows } from "../model/board-read.js";
import { investigatingCases, sentenceHtml } from "../model/cases.js";
import { GUARD_DUTY_OFF_TITLE, guardDutyBoard } from "../model/guardduty.js";
import { codeOfTitle, readInstallAlarms, wholeBoard } from "../model/own-health.js";
import {
  buildConsoleFacts,
  type ConsoleFacts,
  captureRead,
  readAbsent,
  readCauseOf,
  readFailed,
  readFailureSentence,
  readOk,
  readRulesEventOutcomes,
} from "../model/read-model.js";
import { canonicalOpenFindings, observedFindingsOf, scanCountsOf } from "../model/scan-counts.js";
import { clockOnWords } from "../now.js";
import { type FindingRecheckState, HISTORY_RUNS, type RunState, renderFinding, trailBackOf } from "../pages/finding.js";
import {
  type BoardFinding,
  boardAccounts,
  filteredFindingsForCsv,
  findingPath,
  type HourlyRead,
  openStateWord,
  placeWords,
  renderFindingRows,
  renderFindings,
  severityWord,
  sinceCount,
} from "../pages/findings.js";
import { type LinkSource, linkSourceOf } from "../pages/findings-links.js";
import { currentChecks, HEALTH_NONE, overviewHealthLines, validHealth } from "../pages/health.js";
import { findingStray, readFold } from "../pages/ledger.js";
import { doingSection, headClock } from "../pages/now.js";
import { type LicenceEnd, renderOverview } from "../pages/overview.js";
import { RULE_PATH, renderRulePage } from "../pages/rule.js";
import { loadRuleBook, renderRulesPage, ruleListingWarnings } from "../pages/rules.js";
import { readUpdates, renderUpdates, unadoptedOptionalSets } from "../pages/rules-updates.js";
import { HOURLY_ROWS, type HourlySteps, type RunNowCard, renderRun, renderRuns, runsPage } from "../pages/runs.js";
import { moved } from "../pages/settings/index.js";
import { quietWait } from "../pages/settings/waits.js";
import { targetPaths } from "../review.js";
import { blockedUntil, runRequestState } from "../runstate.js";
import { releaseOfScanner } from "../stocked-releases.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { HOURLY_WORDS } from "../words/hourly.js";
import { EARLIER_BOARD_WORDS, LAST_SCAN_UNKNOWN, readFailures } from "../words/read-failures.js";
import { findingSays } from "../words/row.js";
import { BOOK_WORDS, UPDATE_WORDS } from "../words/rules.js";
import type { DeliveryRead } from "../words/run-delivery.js";
import type { ScanFailure } from "../words/run-gaps.js";
import { RUN_NOW_WORDS } from "../words/run-now.js";
import { RUN_STATE_WORDS, runStateWord } from "../words/status.js";
import { dateTimeWords } from "../words/when.js";
import { containPanel } from "./defend.js";
import { readFootprint } from "./footprint.js";
import { type LiveStatus, liveStatus, RUN_IN_PROGRESS, scheduleNow, whenWords } from "./live-status.js";

const RUN_ID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const PAGE = /^[1-9][0-9]{0,5}$/;
const HISTORY_CONCURRENCY = 6;
const POST_CONCURRENCY = 4;

type Flash = { kind: "ok" | "error"; text: string };

export async function sweptBoard(ctx: RequestContext): Promise<DashboardInput | null> {
  const { board: raw } = await displayBoard(ctx, false);
  return raw === null ? null : swept(raw);
}

// A read a screen can stand without: logged by error name alone, and shown as "could not be read" instead of failing
// the page.
type ConsoleRead =
  | "authority_fold"
  | "decisions"
  | "evidence"
  | "findings"
  | "history"
  | "manifest"
  | "post"
  | "run_delivery"
  | "lane_hits"
  | "runs"
  | "run_input"
  | "run_request"
  | "run_requests"
  | "run_verdict"
  | "run_start"
  | "run_unrecorded"
  | "run_failure"
  | "telemetry"
  | "run_agents"
  | "run_release"
  | "quick_looks";

async function optional<T>(
  ctx: RequestContext,
  what: ConsoleRead,
  read: () => Promise<T>,
): Promise<{ ok: true; value: T } | { ok: false; error: unknown; reason: DetailFailure }> {
  try {
    return { ok: true, value: await read() };
  } catch (e) {
    ctx.deps.log.warn("console.read.failed", { read: what, error: errorInfo(e) });
    return { ok: false, error: e, reason: detailReason(e) };
  }
}

export { type LiveStatus, liveStatus, nextFullScanAt, nextScanWords, scheduleNow } from "./live-status.js";

export function footerOf(board: DashboardInput | null): ShellFooter | undefined {
  if (board === null) return undefined;
  const f = board.footer;
  const shaZero = f.policy_git_sha === "" || /^0+$/.test(f.policy_git_sha);
  const hashZero = f.policy_hash === "" || /^0+$/.test(f.policy_hash);
  const policy = shaZero
    ? hashZero
      ? "none signed yet"
      : pageHashPrefix(f.policy_hash)
    : `${pageHashPrefix(f.policy_hash)}@${f.policy_git_sha.slice(0, 7)}`;
  return {
    image: f.image_digest.length > 19 ? `${f.image_digest.slice(0, 19)}…` : f.image_digest,
    rules: f.rulepack_version,
    policy,
  };
}

export interface Frame {
  title: string;
  body: string;
  active: NavKey | null;
  board: DashboardInput | null;
  status: ShellStatus &
    Pick<LiveStatus, "since" | "currentFindings" | "boardFailed" | "hourlyFailed" | "manifestWarning">;
  manifest: SnapshotManifest | null;
  code?: number;
  flash?: Flash | undefined;
  headRight?: string;
  flush?: boolean;
  crumb?: string;
  // Rail counts beyond the board's open findings (the command center's open cases and what needs a person).
  counts?: Partial<Record<NavKey, number>>;
  // False on Now, which draws the full-width attack state itself (html.ts ATTACK_SLOT).
  attackStrip?: boolean;
  // Scripts off, the page reloads itself this often (html.ts noscript refresh); Now only.
  refreshSeconds?: number;
  // The case this page is about: the attack strip stays hidden while it would name this same case (html.ts).
  attackCaseId?: string;
  demoLabel?: string | null;
}

// The watch strip at the rail's foot (WIRING-AUDIT): the run history the board carries, oldest first, each run's state
// mapped onto the strip's closed list, and a running tick when a run is in progress. A run state outside the list is
// drawn as failed: an unknown ending is never drawn as a good one.
const TICK_OF: Readonly<Record<string, WatchState>> = {
  COMPLETE: "ok",
  PARTIAL: "partial",
  DEGRADED: "partial",
};
export function watchTicks(board: DashboardInput | null, running: boolean): WatchTick[] {
  const runs = board === null ? [] : board.history.runs.slice(-WATCH_STRIP_LENGTH);
  const ticks = runs.map((r): WatchTick => {
    const state = TICK_OF[r.state] ?? "failed";
    const t = Date.parse(r.started);
    return {
      state,
      label: `${Number.isFinite(t) ? whenWords(r.started) : "unknown time"}: ${runStateWord(r.state) ?? "unknown state"}`,
    };
  });
  if (running) ticks.push({ state: "running", label: RUN_STATE_WORDS.RUNNING });
  return ticks.slice(-WATCH_STRIP_LENGTH);
}

export function frame(ctx: RequestContext, f: Frame): ConsoleResponse {
  return html(
    f.code ?? 200,
    shell({
      title: f.title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: f.active,
      body:
        f.body +
        (f.status.manifestWarning
          ? `<p class="warn">Scan manifest listing incomplete. ${escHtml(f.status.manifestWarning)}</p>`
          : ""),
      status: {
        lastRun: f.status.lastRun,
        nextRun: f.status.nextRun,
        running: f.status.running,
        ...(f.status.hourlyFailure === undefined ? {} : { hourlyFailure: f.status.hourlyFailure }),
      },
      footer: footerOf(f.board),
      flash: f.flash,
      // Every page carries the header's clock; a live page puts its state beside it.
      headRight: f.headRight ?? headClock(ctx.now.getTime()),
      ...(f.flush === undefined ? {} : { flush: f.flush }),
      ...(f.crumb === undefined ? {} : { crumb: f.crumb }),
      ...(f.attackStrip === undefined ? {} : { attackStrip: f.attackStrip }),
      ...(f.refreshSeconds === undefined ? {} : { refreshSeconds: f.refreshSeconds }),
      ...(f.attackCaseId === undefined ? {} : { attackCaseId: f.attackCaseId }),
      ...(f.demoLabel === undefined ? {} : { demoLabel: f.demoLabel }),
      watch: watchTicks(f.status.boardFailed ? null : f.board, f.status.running.startsWith(RUN_IN_PROGRESS)),
      // The rail says how much is behind each nav row: the open findings, the number the overview leads with.
      counts: {
        ...(f.board === null || f.status.boardFailed || f.status.hourlyFailed
          ? {}
          : { findings: f.status.currentFindings ?? scanCountsOf(f.board).open }),
        ...(f.counts ?? {}),
      },
      // and beside it what the change checks found since that scan, so the badge moves when one finds something.
      ...(f.status.boardFailed || f.status.hourlyFailed || f.status.since === undefined || f.status.since.n === 0
        ? {}
        : { findingsSince: f.status.since }),
    }),
  );
}

export { displayBoard } from "../model/board-read.js";

export function dashboardReadWarning(ctx: RequestContext, entry: string, board: DashboardInput | null): string {
  const at = dateTimeWords(ctx.now.getTime());
  const previous =
    board?.run.finished == null
      ? "The latest findings are unknown."
      : `Showing the earlier board from the scan that ended at ${dateTimeWords(Date.parse(board.run.finished))}.`;
  const failure = takeDisplayReadFailure("store.dashboard") ?? `The scan results read failed at ${at}.`;
  const summary = board === null ? "" : earlierBoardSummary(board);
  return `<p class="warn" role="status">${escHtml(`${failure} ${previous}`)} <a href="${escHtml(entry)}">Retry this page</a></p>${summary}`;
}

export const EARLIER_BOARD_MAX_ROWS = 20;

export function earlierBoardSummary(board: DashboardInput): string {
  const at = dateTimeWords(Date.parse(board.run.finished));
  const canonical = canonicalOpenFindings(board);
  const counts = canonical.counts ?? scanCountsOf(board);
  const bySeverity = Object.entries(counts.openBy)
    .map(([severity, count]) => `${count} ${severity}`)
    .join(", ");
  const shown = canonical.open.slice(0, EARLIER_BOARD_MAX_ROWS);
  const accounts = boardAccounts(board).length;
  const rows = shown
    .map((finding) => {
      const href = findingPath(finding.fid);
      const says = sentenceHtml(findingSays(finding, accounts));
      const what =
        `${href === null ? says : `<a href="${escHtml(href)}">${says}</a>`}` +
        `<br><span class="muted">${escHtml(finding.title)}</span>`;
      const account = projectAccount(finding);
      const scope = placeWords(finding);
      const where = scope === undefined ? (account.alias ?? account.id) : `${account.alias ?? account.id} · ${scope}`;
      return `<tr><td>${escHtml(severityWord(finding.severity))}</td><td>${what}</td><td>${escHtml(where)}</td><td>${escHtml(openStateWord(finding))}</td></tr>`;
    })
    .join("");
  const head = EARLIER_BOARD_WORDS.columns.map((c) => `<th scope="col">${escHtml(c)}</th>`).join("");
  const table =
    rows === ""
      ? ""
      : `<div class="scroll"><table data-earlier-board><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>`;
  const bounded =
    canonical.open.length > shown.length
      ? `<p class="muted">${escHtml(EARLIER_BOARD_WORDS.bounded(shown.length, canonical.open.length, at))}</p>`
      : "";
  return `<section aria-label="${escHtml(EARLIER_BOARD_WORDS.regionLabel)}"><p>${escHtml(EARLIER_BOARD_WORDS.summary(at, counts.open, bySeverity))}</p>${table}${bounded}</section>`;
}

export function skippedBoardRecords(count: number): string {
  if (count === 0) return "";
  return `<p class="warn" role="status">${count} ${count === 1 ? "record" : "records"} could not be shown.</p>`;
}

/** The manifest of the newest run, and the page of the run list that could not be read on the way to it. */
export async function newestManifest(
  ctx: RequestContext,
): Promise<{ manifest: SnapshotManifest | null; warning?: string }> {
  let warning: string | undefined;
  const read = await optional(ctx, "manifest", () =>
    ctx.deps.store.latestManifest((words) => {
      warning = words;
    }),
  );
  return { manifest: read.ok ? read.value : null, ...(warning === undefined ? {} : { warning }) };
}

export async function prelude(
  ctx: RequestContext,
  display = false,
  opts?: { readonly live?: Awaited<ReturnType<typeof readLive>> },
): Promise<{
  boardFailed: boolean;
  hourlyFailed: boolean;
  hourlyFailure?: string;
  boardSkipped: number;
  rawBoard: DashboardInput | null;
  board: DashboardInput | null;
  facts: ConsoleFacts;
  status: LiveStatus;
  manifest: SnapshotManifest | null;
  // The newest change check, from the store's one cached read of the change checks.
  hourly?: HourlyRead | null;
}> {
  const read = await displayBoard(ctx, display);
  const rawBoard = read.board;
  const board = rawBoard === null ? null : swept(rawBoard);
  const laneKey = ctx.deps.laneReceipts !== undefined ? "laneReceipts" : "laneHealth";
  const laneSource = ctx.deps.laneReceipts ?? ctx.deps.laneHealth;
  const [status, { manifest, warning: manifestWarning }, hourly, laneHealth, alarms] = await Promise.all([
    liveStatus(ctx, board),
    newestManifest(ctx),
    hourlyRead(ctx, board?.run.finished),
    captureRead(laneKey, ctx.now, laneSource),
    readInstallAlarms(ctx.deps),
  ]);
  const laneStalled = alarms?.alarms?.some((a) => a.name === "wardensec-lane-stalled" && a.state === "ALARM") === true;
  const boardResult = read.failed
    ? readFailed<DashboardInput>("store.dashboard", new Error("board read failed"), ctx.now)
    : board === null
      ? readAbsent<DashboardInput>("store.dashboard", ctx.now)
      : readOk("store.dashboard", board, ctx.now);
  const hourlyResult = hourly.failed
    ? readFailed<HourlyRead>("store.hourly", hourly.error, ctx.now)
    : hourly.read === null
      ? readAbsent<HourlyRead>("store.hourly", ctx.now)
      : readOk("store.hourly", hourly.read, ctx.now);
  const liveResult =
    opts?.live === undefined
      ? undefined
      : opts.live.kind === "ok"
        ? readOk("live.snapshot", opts.live.snap, ctx.now)
        : opts.live.kind === "unread"
          ? readFailed<NonNullable<ReturnType<typeof snapOf>>>("live.snapshot", new Error("live unread"), ctx.now)
          : readAbsent<NonNullable<ReturnType<typeof snapOf>>>("live.snapshot", ctx.now);
  const facts = buildConsoleFacts(
    {
      board: boardResult,
      hourly: hourlyResult,
      ...(liveResult === undefined ? {} : { live: liveResult }),
      ...(laneHealth.kind === "absent" ? {} : { laneHealth }),
      ...(laneStalled ? { laneStalled: true } : {}),
    },
    ctx.now,
  );
  const hourlyFailure = facts.hourlyFailure?.sentence;
  const observed = board === null ? null : observedFindingsOf(board, hourly.read);
  const since = board === null || observed === null || hourly.failed ? undefined : sinceCount(board, observed.since);
  return {
    rawBoard,
    board,
    facts,
    boardFailed: read.failed,
    hourlyFailed: facts.hourlyFailed,
    ...(hourlyFailure === undefined ? {} : { hourlyFailure }),
    boardSkipped: read.skipped,
    status: {
      ...status,
      ...(read.failed ? { boardFailed: true as const } : {}),
      ...(read.failed && board === null ? { lastRun: LAST_SCAN_UNKNOWN } : {}),
      ...(facts.hourlyFailed ? { hourlyFailed: true as const } : {}),
      ...(hourlyFailure === undefined ? {} : { hourlyFailure }),
      ...(manifestWarning && { manifestWarning }),
      ...(since === undefined ? {} : { since }),
      ...(observed === null || facts.hourlyFailed ? {} : { currentFindings: facts.openFindings }),
    },
    manifest,
    hourly: hourly.read,
  };
}

// The newest change check, when it started and how it ended, with the board it left (null when it could not be read),
// from the store's one cached read of the change checks.
async function hourlyRead(
  ctx: RequestContext,
  after?: string,
): Promise<{ read: HourlyRead | null; failed: false } | { read: null; failed: true; error: unknown }> {
  const store = ctx.deps.store;
  if (typeof store.hourly !== "function") return { read: null, failed: false };
  const got = await optional(ctx, "history", () => store.hourly());
  if (!got.ok) return { read: null, failed: true, error: got.error };
  const newest = got.value.history?.runs.at(-1);
  const held = got.value.board;
  if (held !== "unreadable") await readCallersOn(ctx.deps, held, true);
  const board = held === null || held === "unreadable" ? null : swept(held);
  const prior =
    after === undefined || newest === undefined
      ? null
      : await optional(ctx, "history", () => store.earlierChangeBoards(after, got.value));
  if (prior?.ok) await readCallersOnAll(ctx.deps, prior.value.boards);
  return {
    failed: false,
    read:
      newest === undefined
        ? null
        : {
            started: newest.started,
            state: newest.state,
            board,
            ...(held === "unreadable" ? { unread: true } : {}),
            ...(prior === null
              ? {}
              : prior.ok
                ? { earlier: prior.value.boards.map(swept), incomplete: prior.value.incomplete }
                : { incomplete: true, earlierFailure: readCauseOf(prior.error) }),
          },
  };
}

// Overview, Findings and Coverage each render one run's board as though it were the estate now.
export function aged<T extends { title: string; body: string }>(status: LiveStatus, page: T): T {
  const banner = warnBanner(status.freshness.notices);
  return banner === "" ? page : { ...page, body: `${banner}${page.body}` };
}

function intent(ctx: RequestContext, formId: string): string {
  return ctx.deps.intents.issue(ctx.identity.key, formId, ctx.now.getTime());
}

/** The agents' ceilings as the Agents page reads them: the signed `agents.budget.*` over the release defaults. */
export async function signedCeilings(ctx: RequestContext): Promise<AgentCeilings> {
  let policy: Readonly<Record<string, Json>> = POLICY_DEFAULTS;
  if (ctx.deps.authority !== undefined) {
    try {
      policy = { ...POLICY_DEFAULTS, ...(await ctx.deps.authority.fold()).policy };
    } catch (e) {
      ctx.deps.log.debug("console.read.failed", { read: "authority_fold", error: errorInfo(e) });
    }
  }
  const cents = (k: string): number | undefined => (typeof policy[k] === "number" ? (policy[k] as number) : undefined);
  const keys = Object.fromEntries(
    ["agents.budget.day_usd", "agents.budget.attack_reserve_usd", "agents.budget.chat_day_usd"].flatMap((k) => {
      const v = cents(k);
      return v === undefined ? [] : [[k, v]];
    }),
  );
  return ceilingsFromPolicy(DEFAULT_AGENT_CEILINGS, keys);
}

// The scheduled run's Overview, as a body: the Now page draws it under the not-running state while no live source is
// wired (production today), and /overview keeps it at an address of its own.
export async function overviewPage(ctx: RequestContext): Promise<{
  page: { title: string; body: string };
  rawBoard: DashboardInput | null;
  board: DashboardInput | null;
  status: LiveStatus;
  manifest: SnapshotManifest | null;
}> {
  const live = await readLive(ctx);
  const [
    { rawBoard, board, boardFailed, boardSkipped, status, manifest, hourly, hourlyFailure, facts },
    { read: health, panel, notes },
    ceilings,
    footprint,
    licence,
  ] = await Promise.all([
    prelude(ctx, true, { live }),
    currentChecks(ctx),
    ctx.deps.config.installedScanner ? null : signedCeilings(ctx),
    readFootprint(ctx),
    licenceEnd(ctx),
  ]);
  const underAttack = snapOf(live)?.cases.some((c) => c.status === "active_attack") ?? false;
  const [accountReads, rules] = await Promise.all([accountReadsOf(ctx, rawBoard), ruleSummaryOf(ctx, rawBoard)]);
  const inventory = footprint.kind === "inventory" ? footprint.inventory : null;
  const first = await firstScanWait(ctx.deps, ctx.now.getTime(), { board, failed: boardFailed });
  const page = renderOverview({
    ...(first?.waiting === "running" ? { firstRunning: first.since, firstDue: firstScanDue(ctx.deps.authority) } : {}),
    ...(first?.waiting === "recorded" || first?.waiting === "unknown"
      ? { boardStatus: firstScanWaitWords(first, ctx.now.getTime()) }
      : {}),
    healthLines: panel.line
      ? []
      : validHealth(health) === null && (health !== HEALTH_NONE || first?.waiting === "running")
        ? []
        : overviewHealthLines(health, board, underAttack),
    hourly: hourly ?? null,
    ...(hourlyFailure === undefined ? {} : { hourlyFailure }),
    liveLag: facts.liveLag,
    checkLine: panel.line,
    ownNotes: [...notes.looks, ...notes.notes],
    criticalCases:
      live.kind === "ok" ? investigatingCases(live.snap).filter((c) => c.severity.word === "critical").length : null,
    reads: { accountReads, rules, unlisted: inventory === null ? null : inventory.unread.length },
    licence: licence ?? null,
    licenceUnread: licence === undefined,
    installCost:
      inventory === null
        ? null
        : { usd: inventory.totals.usd_month_fixed, basis: inventoryPriceBasis(inventory.totals.usd_month_usage_note) },
    board,
    boardFailed,
    ...(boardFailed || boardSkipped > 0
      ? {
          boardWarning:
            skippedBoardRecords(boardSkipped) + (boardFailed ? dashboardReadWarning(ctx, "/overview", board) : ""),
        }
      : {}),
    manifest,
    now: ctx.now,
    nextAt: status.nextAt,
    // Not nextAt alone: the first-board card is the only thing a stranger sees while they wait, and "the console could
    // not read the scan schedule" is wrong three times out of the four ways nextAt comes back null.
    schedule: status.schedule,
    ...(ceilings === null
      ? {
          installedScanner: true as const,
        }
      : {
          spend: {
            run_usd: Math.min(ceilings.normal.run_usd, ceilings.day_usd),
            day_usd: ceilings.day_usd,
            model_enabled: ctx.deps.config.policy.llm.enabled,
            all_usd: ceilings.day_usd + ceilings.normal.chat_day_usd + ceilings.attack_reserve_usd,
          },
        }),
  });
  return { page, rawBoard, board, status, manifest };
}

/** The licence's end and whole days left, from the console's own fold; null when none was read. */
async function licenceEnd(ctx: RequestContext): Promise<LicenceEnd | null | undefined> {
  try {
    const read = await ctx.deps.license?.();
    if (read === undefined || read === null) return null;
    const ends = read.status.license?.expires_at;
    const days = daysLeft(read.status, read.now);
    return ends === undefined || days === null ? null : { ends, days_left: days };
  } catch {
    return undefined;
  }
}

// The home page is Now (routes/now.ts); the scheduled run's Overview lives on here.
const overview: Route = {
  method: "GET",
  pattern: /^\/overview$/,
  template: "/overview",
  role: "viewer",
  async handle(ctx) {
    const { page, board, status, manifest } = await overviewPage(ctx);
    return frame(ctx, { ...aged(status, page), active: "overview", board, status, manifest });
  },
};

// The hourly runs' own history, under their profile prefix: null when there is none, "unreadable" when the read
// failed.
async function hourlyHistory(ctx: RequestContext): Promise<DashboardHistory | null | "unreadable"> {
  const got = await optional(ctx, "history", () => ctx.deps.store.state.withProfile("log").getDashboardHistory());
  return got.ok ? got.value : "unreadable";
}

// Through the store's held read, as Findings and the rail: Runs lists no newer check.
async function heldHourlyHistory(ctx: RequestContext): Promise<DashboardHistory | null | "unreadable"> {
  const store = ctx.deps.store;
  if (typeof store.hourly !== "function") return await hourlyHistory(ctx);
  const got = await optional(ctx, "history", () => store.hourly());
  return got.ok ? got.value.history : "unreadable";
}

const findings: Route = {
  method: "GET",
  pattern: /^\/findings$/,
  template: "/findings",
  role: "viewer",
  async handle(ctx) {
    const live = await readLive(ctx);
    const { board, boardFailed, boardSkipped, status, manifest, hourly, hourlyFailure, facts } = await prelude(
      ctx,
      true,
      { live },
    );
    const now = ctx.now.getTime();
    const [saved, wait] = await Promise.all([
      board?.findings.some(
        (f) =>
          f.rule_id === "V-019" ||
          (f.rule_id === "V-002" &&
            f.title === GUARD_DUTY_OFF_TITLE &&
            (projectScope(f).region === null || projectScope(f).region === "global")),
      ) === true
        ? savedFindings(ctx, board.run.run_id)
        : null,
      firstScanWait(ctx.deps, now, { board, failed: boardFailed }),
    ]);
    const wantRenew =
      ctx.role === "keeper" &&
      ctx.deps.authority !== undefined &&
      board !== null &&
      (ctx.req.query.get("state") === "suppressed" ||
        board.findings.some((f) => f.suppression?.id.startsWith("K-") === true));
    const modelFold = ctx.deps.config.installedScanner ? await readFold(ctx) : null;
    const renewFold = wantRenew ? (modelFold ?? (await readFold(ctx))) : null;
    const renewPending =
      renewFold !== null && renewFold.degraded === null
        ? await pendingRenewalsOn(renewFold, ctx.deps.authority?.body)
        : [];
    const bulkRenew =
      renewFold !== null && renewFold.degraded === null
        ? {
            renewable: renewableExceptionsOn(renewFold, ctx.now, renewPending),
            renewedCount: renewedExpiringCount(renewFold, ctx.now, renewPending),
            intent: intent(ctx, AUTHORITY_DRAFT_FORM),
          }
        : undefined;
    // the drill-down groups by the live source's code-confirmed links; without one it is the list it was.
    const warning =
      skippedBoardRecords(boardSkipped) + (boardFailed ? dashboardReadWarning(ctx, "/findings", board) : "");
    const retry = wait?.waiting === "unknown" ? '<p><a href="/findings">Retry findings</a></p>' : "";
    const noBoard = boardFailed || (board === null && (wait?.waiting === "unknown" || wait?.waiting === "recorded"));
    const page = noBoard
      ? {
          title: "Findings",
          body: `<h1>Findings</h1>${warning}${wait === null ? "" : `<p>${escHtml(firstScanWaitWords(wait, now))}</p>`}${retry}`,
        }
      : renderFindings(
          board,
          ctx.req.query,
          findingLinkSource(live),
          displayedHistory(hourly, live),
          now,
          board === null ? undefined : guardDutyBoard(board, saved, manifest),
          !!ctx.deps.config.installedScanner && !installedInvestigationLanes(modelFold),
          wait?.waiting === "running" ? `It started at ${clockOnWords(Date.parse(wait.since), now)}.` : undefined,
          hourlyFailure,
          facts.liveLag,
          bulkRenew,
          modelFold,
          wait?.waiting === "running",
        );
    const shown = noBoard ? page : { ...page, body: warning + page.body };
    return frame(ctx, { ...aged(status, shown), active: "findings", board, status, manifest });
  },
};

const findingsCsv: Route = {
  method: "GET",
  pattern: /^\/findings\.csv$/,
  template: "/findings.csv",
  role: "viewer",
  async handle(ctx) {
    const { board, boardFailed, manifest, hourly } = await prelude(ctx, true);
    if (boardFailed) {
      return messagePage(
        ctx,
        503,
        "Findings export",
        "The latest scan board could not be read for CSV export. The scan record request failed. Check the latest run before retrying.",
      );
    }
    if (board === null) {
      return messagePage(
        ctx,
        404,
        "No board yet",
        "Warden has not written a board yet, so there are no findings to export.",
      );
    }
    const [live, saved] = await Promise.all([
      readLive(ctx),
      board.findings.some((f) => f.rule_id === "V-019") ? savedFindings(ctx, board.run.run_id) : null,
    ]);
    const rows = filteredFindingsForCsv(
      board,
      ctx.req.query,
      findingLinkSource(live),
      hourly ?? null,
      ctx.now.getTime(),
      guardDutyBoard(board, saved, manifest).native,
    );
    const out = exportFindingsCsv(rows, {
      hostname: ctx.deps.config.config.console.hostname ?? null,
      accounts: boardAccounts(board).length,
      ...(board.findings_truncated === undefined ? {} : { boardTruncated: board.findings_truncated }),
    });
    return {
      status: 200,
      body: out.csv,
      contentType: "text/csv",
      download: "findings.csv",
      ...(out.truncatedNote === null ? {} : { truncatedNote: out.truncatedNote }),
    };
  },
};

function findingLinkSource(read: LiveRead): LinkSource | "unread" | null {
  return read.kind === "ok" ? linkSourceOf(read.snap) : read.kind === "unread" ? "unread" : null;
}

// The rows of one page of the list and nothing else: the shell, the sidebar, the header and the stylesheet are rendered
// once and never re-sent.
const findingRows: Route = {
  method: "GET",
  pattern: /^\/findings\/rows$/,
  template: "/findings/rows",
  role: "viewer",
  async handle(ctx) {
    const board = await sweptBoard(ctx);
    if (board === null) {
      const failure = takeDisplayReadFailure("store.dashboard");
      return failure === undefined ? html(200, "") : html(503, `<p class="warn">${escHtml(failure)}</p>`);
    }
    const [live, saved, hourly] = await Promise.all([
      readLive(ctx),
      board.findings.some((f) => f.rule_id === "V-019") ? savedFindings(ctx, board.run.run_id) : null,
      hourlyRead(ctx, board.run.finished),
    ]);
    return html(
      200,
      renderFindingRows(
        board,
        ctx.req.query,
        findingLinkSource(live),
        ctx.now.getTime(),
        guardDutyBoard(board, saved, null).native,
        hourly.read,
      ),
    );
  },
};

async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = [];
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < items.length) {
      const i = next;
      next += 1;
      out[i] = await fn(items[i] as T);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

// -------------------------------------------------------------------------------------- A run's board input is written
// once and never changes.

const RUN_STATES_KEPT = 40;

class Lru<V> {
  private readonly entries = new Map<string, V>();

  constructor(private readonly max: number) {}

  get(key: string): V | undefined {
    const value = this.entries.get(key);
    if (value !== undefined) {
      this.entries.delete(key);
      this.entries.set(key, value);
    }
    return value;
  }

  set(key: string, value: V): void {
    this.entries.delete(key);
    this.entries.set(key, value);
    for (const oldest of this.entries.keys()) {
      if (this.entries.size <= this.max) break;
      this.entries.delete(oldest);
    }
  }

  // Only the value this caller stored: a newer load under the same key stays.
  forget(key: string, value: V): void {
    if (this.entries.get(key) === value) this.entries.delete(key);
  }

  clear(): void {
    this.entries.clear();
  }
}

type RunStates = ReadonlyMap<string, BoardFinding["state"]> | null;

const RUN_STATES = new Lru<Promise<RunStates>>(RUN_STATES_KEPT);

// One load per key however many views ask at once; forgotten when it fails or when `keep` refuses what it read.
function remembered<V>(
  lru: Lru<Promise<V>>,
  key: string,
  load: () => Promise<V>,
  keep: (value: V) => boolean,
): Promise<V> {
  const hit = lru.get(key);
  if (hit !== undefined) return hit;
  const pending = load();
  lru.set(key, pending);
  pending.then(
    (value) => {
      if (!keep(value)) lru.forget(key, pending);
    },
    () => lru.forget(key, pending),
  );
  return pending;
}

export function forgetRunReads(): void {
  RUN_STATES.clear();
}

// A past run's state per finding id; null when the run left no board input, which it never writes later. An hourly
// run's input is under its own profile prefix.
function runStates(ctx: RequestContext, runId: string, hourly: boolean): Promise<RunStates> {
  return remembered(
    RUN_STATES,
    hourly ? `log/${runId}` : runId,
    async () => {
      const input = hourly
        ? await ctx.deps.store.state.withProfile("log").getDashboardRunInput(runId as RunId)
        : await ctx.deps.store.runInput(runId);
      if (input === null) return null;
      return new Map(input.findings.map((f): [string, BoardFinding["state"]] => [f.fid, f.state]));
    },
    () => true,
  );
}

async function statesAcross(
  ctx: RequestContext,
  board: DashboardInput,
  fid: string,
  hourly = false,
): Promise<RunState[]> {
  const stateIn = async (runId: string): Promise<RunState["state"]> => {
    if (runId === board.run.run_id) return wholeBoard(board).findings.find((f) => f.fid === fid)?.state ?? "absent";
    if (!RUN_ID.test(runId)) return "missing";
    const got = await optional(ctx, "run_input", () => runStates(ctx, runId, hourly));
    if (!got.ok) return "unreadable";
    if (got.value === null) return "missing";
    return got.value.get(fid) ?? "absent";
  };
  const runs = board.history.runs.slice(-HISTORY_RUNS).reverse();
  return await mapLimit(runs, HISTORY_CONCURRENCY, async (r) => ({
    run_id: r.run_id,
    started: r.started,
    state: await stateIn(r.run_id),
  }));
}

export function findingRecheckFormId(id: string): string {
  return `finding:recheck:${id}`;
}

// A display-only receipt, shared by replicas through the redirect. It cannot authorize a form or start a scan.
const RECHECK_DOMAIN = "finding.recheck.v1";

function recheckReceipt(ctx: RequestContext, fid: string, board: DashboardInput): string {
  const finished = String(Date.parse(board.run.finished));
  const mac = ctx.deps.intents.sealMac(RECHECK_DOMAIN, [ctx.identity.key, fid, finished]);
  return `${finished}.${mac.toString("hex")}`;
}

function currentRecheckState(ctx: RequestContext, fid: string, board: DashboardInput): FindingRecheckState | null {
  const receipts = ctx.req.query.getAll("recheck");
  if (ctx.role !== "keeper" || receipts.length !== 1) return null;
  const [finished, mac] = (receipts[0] ?? "").split(".");
  if (
    !finished ||
    !mac ||
    !ctx.deps.intents.verifyMac(RECHECK_DOMAIN, [ctx.identity.key, fid, finished], Buffer.from(mac, "hex"))
  ) {
    return null;
  }
  return Date.parse(board.run.finished) > Number(finished) ? "still_open" : "noted";
}

async function handleFindingDetail(ctx: RequestContext, noteFix = false): Promise<ConsoleResponse> {
  const id = ctx.params.id ?? "";
  const fid = `f/${id}`;
  const { board: full, boardFailed, status, manifest } = await prelude(ctx);
  const download = !noteFix && ctx.req.query.get("format") === "json";
  const record = boardFailed ? "unread" : await findingRecord(ctx.deps, full, fid);
  if (record === "unread") {
    const error = boardFailed
      ? (takeDisplayReadFailure("store.dashboard") ?? readFailures.board())
      : readFailures.findings("incomplete");
    return download ? json(503, { error }) : messagePage(ctx, 503, "Finding details", error);
  }
  if (record === null) {
    if (download) return json(404, { error: "Finding is not on the board." });
    return full === null
      ? messagePage(
          ctx,
          404,
          "No board yet",
          `No run has written a board, so there is nothing here to show for ${fid} — not that it was fixed, and not that it was never found: nothing has looked yet. ${firstRunWords(status.schedule, status.nextAt)}`,
          { href: "/", label: "The Overview" },
        )
      : frame(ctx, {
          ...aged(status, {
            title: "Not on the board",
            body: errorCard({
              status: 404,
              title: "Not on the board",
              cause: `Finding ${fid} is not in the latest scan results. It may have been fixed before that run, or the link may be mistyped.`,
              back: { href: "/findings", label: "Back to the findings" },
            }),
          }),
          active: "findings",
          board: full,
          status,
          manifest,
          code: 404,
        });
  }
  const { board, finding: f, hourly: raised } = record;
  if (noteFix) {
    if (f.state === "RESOLVED") {
      return messagePage(ctx, 422, "Already closed", "This finding is already closed by a scan.");
    }
    return redirect(`/findings/${id}?recheck=${recheckReceipt(ctx, fid, board)}`);
  }
  const saved = (await savedFindings(ctx, board.run.run_id, raised))?.find((row) => row.finding_id === fid) ?? null;
  const current =
    saved === null
      ? { records: [], missing: [] }
      : await citedRecords(ctx, board.run.run_id, evidenceRefs(saved), raised);
  const { records } = current;
  const origin =
    saved === null || scanRecordedFinding(board.run, saved)
      ? undefined
      : await originalEvidence(ctx, board, saved, records, raised);
  let recording = manifest;
  if (
    saved &&
    usesListingReceipts(saved) &&
    scanRecordedFinding(board.run, saved) &&
    recording?.run_id !== board.run.run_id
  ) {
    const state = raised ? ctx.deps.store.state.withProfile("log") : ctx.deps.store.state;
    const got = await optional(ctx, "manifest", () => state.getManifest(board.run.run_id as RunId));
    recording = got.ok ? got.value : null;
  }
  const evidence = projectEvidence(saved, {
    records,
    missing: origin?.missing ?? (saved && scanRecordedFinding(board.run, saved) ? current.missing : []),
    events: saved === null ? [] : await citedTrailEvents(ctx, saved, origin?.scan ?? board.run, raised),
    board: f,
    scan: {
      ...board.run,
      ...(recording?.run_id === board.run.run_id && saved !== null && scanRecordedFinding(recording, saved)
        ? { coverage: recording.coverage }
        : {}),
    },
    ...(origin === undefined ? {} : { origin }),
  });
  if (download)
    return {
      ...json(200, { finding: fid, rule: f.rule_id, run: board.run.run_id, ...evidence }),
      download: "finding-evidence.json",
    };
  const runs = await statesAcross(ctx, board, fid, raised);
  const contain = await containPanel(ctx, f);
  const teach = ctx.role === "viewer" || board !== full || saved === null ? null : teachOf(saved);
  const foldRead = ctx.role !== "viewer" && ctx.deps.authority !== undefined ? await readFold(ctx) : null;
  const foldState = foldRead !== null && foldRead.degraded === null ? foldRead : null;
  const brief: Omit<AgentPromptInput, "evidence"> | undefined =
    saved === null
      ? undefined
      : {
          finding: saved,
          copy: copyFor(saved),
          resources: f.resources,
          resources_total: f.resources_total ?? f.resources.length,
          standing_rules: await standingRules(ctx),
        };
  const page = renderFinding({
    board,
    finding: f,
    runs,
    role: ctx.role,
    // Not a problem and Accept all like this draft kernel records through the authority draft route.
    intent: ctx.role === "viewer" ? null : intent(ctx, AUTHORITY_DRAFT_FORM),
    now: ctx.now,
    contain,
    teach,
    ...(f.rule_id === "V-025" && codeOfTitle(f.title) === "AUTHORITY_STRAY"
      ? {
          stray: findingStray(
            foldRead ?? (await readFold(ctx)),
            evidence.facts.find((fact) => fact.field === "subject")?.value,
          ),
        }
      : {}),
    back: trailBackOf(snapOf(await readLive(ctx)), f),
    ...(brief === undefined ? {} : { brief }),
    ...(saved === null ? {} : { assessment: saved, evidence }),
    hostname: ctx.deps.config.config.console.hostname ?? null,
    nextScanAt: status.nextAt,
    recheck: currentRecheckState(ctx, fid, board),
    foldState,
  });
  // This is the one screen that renders the Decide form, so it is the one screen a stale or suspended board must not
  // reach without saying so: an operator acts here on what a run nine days ago saw.
  return frame(ctx, {
    ...aged(
      status,
      record.older
        ? {
            ...page,
            body: `<p class="muted">${escHtml(HOURLY_WORDS.earlier_finding)} ${escHtml(dateTimeWords(Date.parse(board.run.started)))}</p>${page.body}`,
          }
        : page,
    ),
    active: "findings",
    // The header's breadcrumb carries where this finding sits, so the page body does not repeat it above its h1.
    crumb: `<a href="/findings">Findings</a><span class="sep">›</span>${sentenceHtml(findingSays(f, boardAccounts(board).length))}`,
    board: full,
    status,
    manifest,
  });
}

const finding: Route = {
  method: "GET",
  pattern: /^\/f\/(?<id>[1-9A-HJ-NP-Za-km-z]{10})$/,
  template: "/f/:id",
  role: "viewer",
  handle: (ctx) => handleFindingDetail(ctx, false),
};

const findingCanonical: Route = {
  method: "GET",
  pattern: /^\/findings\/(?<id>[1-9A-HJ-NP-Za-km-z]{10})$/,
  template: "/findings/:id",
  role: "viewer",
  handle: (ctx) => handleFindingDetail(ctx, false),
};

const findingRecheck: Route = {
  method: "POST",
  pattern: /^\/(?:f|findings)\/(?<id>[1-9A-HJ-NP-Za-km-z]{10})\/recheck$/,
  template: "/findings/:id/recheck",
  role: "keeper",
  form: (params) => findingRecheckFormId(params.id ?? ""),
  handle: (ctx) => handleFindingDetail(ctx, true),
};

async function standingRules(ctx: RequestContext): Promise<readonly string[]> {
  const authority = ctx.deps.authority;
  if (authority === undefined) return [];
  const policy = await optional(ctx, "authority_fold", () => authority.fold());
  const rules = policy.ok ? policy.value?.policy["agent.standing_rules"] : undefined;
  return Array.isArray(rules) ? rules.filter((rule): rule is string => typeof rule === "string") : [];
}

async function originalEvidence(
  ctx: RequestContext,
  board: DashboardInput,
  finding: Finding,
  records: readonly EvidenceRecord[],
  hourly: boolean,
) {
  const refs = originalEvidenceRefs(finding, records);
  if (refs.length === 0 && trailEvidenceRefs(finding).length === 0 && !usesListingReceipts(finding)) return undefined;
  const at = Date.parse(finding.last_seen);
  const run = board.history.runs
    .slice(-HISTORY_RUNS)
    .reverse()
    .find((r) => r.run_id !== board.run.run_id && Date.parse(r.started) <= at);
  if (run === undefined || !RunId.safeParse(run.run_id).success) return undefined;
  const state = hourly ? ctx.deps.store.state.withProfile("log") : ctx.deps.store.state;
  const manifest = await optional(ctx, "manifest", () => state.getManifest(run.run_id as RunId));
  const scan = manifest.ok ? manifest.value : null;
  if (scan === null || scan.run_id !== run.run_id || !scanRecordedFinding(scan, finding)) return undefined;
  const earlier = (await savedFindings(ctx, run.run_id, hourly))?.find((row) => row.finding_id === finding.finding_id);
  if (earlier === undefined || Date.parse(earlier.last_seen) !== at) return undefined;
  return { scan, ...(await citedRecords(ctx, run.run_id, refs, hourly)) };
}

async function citedTrailEvents(
  ctx: RequestContext,
  finding: Finding,
  scan: Pick<DashboardInput["run"], "run_id" | "started" | "finished">,
  hourly: boolean,
) {
  const refs = new Set(trailEvidenceRefs(finding));
  const run = RunId.safeParse(scan.run_id);
  if (!run.success || refs.size === 0 || !scanRecordedFinding(scan, finding)) return undefined;
  const state = hourly ? ctx.deps.store.state.withProfile("log") : ctx.deps.store.state;
  const read = await optional(ctx, "evidence", () => state.getSnapshot(run.data));
  if (!read.ok) return undefined;
  const snapshot = read.value;
  if (snapshot === null) return [];
  if (snapshot.run_id !== run.data || snapshot.instance_id !== ctx.deps.config.config.instance_id) return undefined;
  return snapshot.events.filter((event) => refs.delete(event.tid));
}

async function citedRecords(ctx: RequestContext, runId: string, refs: readonly string[], hourly: boolean) {
  const run = RunId.safeParse(runId);
  if (!run.success) return { records: [], missing: [] };
  const state = hourly ? ctx.deps.store.state.withProfile("log") : ctx.deps.store.state;
  const read = await Promise.all(
    refs.map(async (ref) => {
      const got = await optional(ctx, "evidence", () => state.getEvidence(run.data, ref as Eid));
      return { ref, got };
    }),
  );
  return {
    records: read.flatMap(({ got }) => (got.ok && got.value ? [got.value] : [])),
    missing: read.flatMap(({ ref, got }) => (got.ok && got.value === null ? [ref] : [])),
  };
}

export async function savedFindings(ctx: RequestContext, runId: string, hourly = false) {
  const run = RunId.safeParse(runId);
  if (!run.success) return null;
  const state = hourly ? ctx.deps.store.state.withProfile("log") : ctx.deps.store.state;
  const read = await optional(ctx, "findings", () => state.getFindings(run.data));
  return read.ok && read.value?.run_id === run.data ? read.value.findings : null;
}

// "Run a scan now" (src/console/runstate.ts).
function activeRun(status: LiveStatus, started?: string): boolean | null {
  if (started !== undefined && status.activeJobs !== undefined) return jobRuns(status.activeJobs, Date.parse(started));
  return status.running === "Run status unknown" ? null : status.running !== "No run in progress";
}

async function runNowCard(
  ctx: RequestContext,
  status: LiveStatus,
  listed: readonly RunListing[] | null,
): Promise<RunNowCard> {
  const card: RunNowCard = {};
  const signing = ctx.deps.config.config.console.signing_hostname;
  const suspended = status.schedule.kind === "ok" && status.schedule.suspended;
  if (signing === null || signing === undefined) {
    card.refusal =
      "console.signing_hostname is not set, so nothing can be signed and no run can be requested. Set it in the config and redeploy.";
  } else if (suspended) {
    // Accepting a request nothing will pick up is the one thing this button must not do: with no tick the object would
    // sit under console/runs/ until its own window closed, and the operator would read silence as progress.
    card.refusal =
      "The scan schedule is suspended, so no scheduled scan will fire and a request would sit until it expired. " +
      (isEcsHosting(ctx.deps.config) ? ECS_SCHEDULE_WORDS.enable : "Un-suspend the wardensec CronJob first.");
  } else {
    card.intent = intent(ctx, targetPaths({ kind: "run" }).draftForm);
  }

  const requested = ctx.req.query.get("requested") ?? "";
  if (RUN_ID.test(requested)) card.recorded = RUN_NOW_WORDS.recorded;
  const findingParam = (ctx.req.query.get("finding") ?? "").trim();
  const reasonParam = (ctx.req.query.get("reason") ?? "").trim();
  if (/^[A-Za-z0-9._:/-]{1,80}$/.test(findingParam)) {
    card.prefill = RUN_NOW_WORDS.finding_reason(findingParam);
  } else if (/^[\x20-\x7e]{1,200}$/.test(reasonParam)) {
    card.prefill = reasonParam;
  }
  const sched = await scheduleNow(ctx);
  const gap = sched.manual_min_gap_seconds;
  const maxPerDay = sched.manual_max_per_day;
  const minGapMinutes = Math.max(1, Math.round(gap / 60));
  const dayStart = Date.UTC(ctx.now.getUTCFullYear(), ctx.now.getUTCMonth(), ctx.now.getUTCDate());
  const listedRuns = listed ?? [];
  let allowanceUnread = listed === null;
  let todayCount = 0;
  if (!allowanceUnread) {
    const sinceMs = dayStart - (RUN_REQUEST_MAX_TTL_MS + 2 * FUTURE_SKEW_MS);
    const recList = await optional(ctx, "run_verdict", () => ctx.deps.store.state.listRunRequestRecords(sinceMs));
    if (!recList.ok || recList.value.truncated || recList.value.ids.length > MAX_DAY_RECORDS) {
      allowanceUnread = true;
    } else {
      const records = await mapLimit(recList.value.ids, POST_CONCURRENCY, async (rid) => {
        const got = await optional(ctx, "run_verdict", () => ctx.deps.store.state.getRunRequestRecord(rid));
        if (!got.ok) allowanceUnread = true;
        return got.ok ? got.value : null;
      });
      todayCount = records.filter(
        (r) => r?.verdict === "accepted" && r.served_by === undefined && Date.parse(r.decided) >= dayStart,
      ).length;
    }
  }
  const newestRunMs =
    listedRuns
      .filter((r) => r.started || r.manifest || r.failed === true)
      .map((r) => ulidMs(r.run_id))
      .sort((a, b) => b - a)[0] ?? null;
  const untilMs = blockedUntil(newestRunMs, gap);
  const gapBlocked = untilMs !== null && untilMs > ctx.now.getTime();
  const capBlocked = todayCount >= maxPerDay;
  const nextMs = capBlocked ? dayStart + 86_400_000 : gapBlocked ? untilMs : null;
  const nextUtc = nextMs === null ? undefined : `${new Date(nextMs).toISOString().slice(11, 16)} UTC`;
  card.allowance = allowanceUnread
    ? { allowed: false, unread: true, minGapMinutes, todayCount: 0, maxPerDay }
    : {
        allowed: !gapBlocked && !capBlocked,
        ...(nextUtc === undefined ? {} : { nextAt: nextUtc }),
        minGapMinutes,
        todayCount,
        maxPerDay,
      };
  // Without the press's own id, the newest request of the last day: what became of it stays on the page after the
  // press (a request that expired untaken would otherwise never be shown).
  const saved = RUN_ID.test(requested) ? { id: requested } : await newestRunRequest(ctx);
  const { id } = saved;
  if (saved.warning) card.listingWarning = saved.warning;
  if (id === null) return card;
  const [request, verdict] = await Promise.all([
    optional(ctx, "run_request", () => ctx.deps.store.state.getRunRequest(id)),
    optional(ctx, "run_verdict", () => ctx.deps.store.state.getRunRequestRecord(id)),
  ]);
  const record = verdict.ok ? verdict.value : null;
  const runId = record?.run_id ?? null;
  const start = runId === null ? null : await optional(ctx, "run_start", () => ctx.deps.store.state.getRunStart(runId));
  const newest = newestRunMs;
  const view = runRequestState({
    ecs: isEcsHosting(ctx.deps.config),
    request_id: id,
    request: request.ok ? request.value : null,
    verdict: record,
    blocked_until: blockedUntil(newest, gap),
    min_gap_seconds: gap,
    start: start === null || !start.ok ? null : start.value,
    manifest: runId !== null && (listed ?? []).some((r) => r.run_id === runId && r.manifest),
    failed: runId !== null && (listed ?? []).some((r) => r.run_id === runId && r.failed === true),
    // The console reads active Jobs already; "unknown" is never read as "none".
    active: activeRun(status),
    schedule: status.schedule,
    now: ctx.now,
  });
  card.last = { request_id: id, state: view.state, sentence: view.sentence };
  return card;
}

// How far back /runs looks for the last request when the page was not reached from a press: the last hour first, so a
// busy day's keys do not crowd it out, then the day.
const RUN_NOW_LOOKBACK_MS = [3600_000, 24 * 3600_000] as const;

async function newestRunRequest(ctx: RequestContext): Promise<{ id: string | null; warning?: string }> {
  const nowMs = ctx.now.getTime();
  for (const back of RUN_NOW_LOOKBACK_MS) {
    const listed = await optional(ctx, "run_requests", () =>
      ctx.deps.store.state.listRunRequests(nowMs - back, nowMs + FUTURE_SKEW_MS, { maxPages: 2, keepPartial: true }),
    );
    if (!listed.ok)
      return {
        id: null,
        warning: readFailures.runRequests(readCauseOf(listed.error), listed.reason),
      };
    const id = listed.value.ids.at(-1) ?? null;
    if (listed.value.failure)
      return { id: null, warning: `The run request list is incomplete. ${listingFailureWords(listed.value.failure)}` };
    if (listed.value.truncated) return { id: null, warning: "The run request list reached its read limit." };
    if (id !== null) return { id };
  }
  return { id: null };
}

// Runs reads at most HOURLY_ROWS start markers. Its findings use the same boards already read for the summary.
const CHANGE_CHECK_HELD = 256;

interface ChangeCheckHeld {
  readonly starts: Map<string, RunStart["trigger"]>;
  readonly steps: Map<string, HourlySteps>;
  readonly posts: Map<string, PostRecord>;
  readonly deliveries: Map<string, RunDeliveryRecord | null>;
}
const CHANGE_CHECK_CACHE = new WeakMap<object, ChangeCheckHeld>();

export async function readRunDelivery(
  ctx: RequestContext,
  store: RequestContext["deps"]["store"]["state"],
  runId: string,
): Promise<DeliveryRead | undefined> {
  if (!RUN_ID.test(runId)) return undefined;
  if (typeof store.getRunDelivery !== "function" && typeof store.getJson !== "function") return undefined;
  const parsed = RunId.parse(runId);
  const got = await optional(ctx, "run_delivery", () =>
    typeof store.getRunDelivery === "function"
      ? store.getRunDelivery(parsed)
      : store.getJson(RunDeliveryRecord, stateKeys.runDelivery(store.scope, parsed)),
  );
  if (!got.ok) return { reason: got.reason };
  return got.value &&
    (got.value.run_id !== runId || (store.instance_id !== undefined && got.value.instance_id !== store.instance_id))
    ? { reason: "invalid fields" }
    : got.value;
}

function stepsPastWallOf(t: RunTelemetry): HourlySteps {
  const past = (cut: boolean) =>
    t.steps.flatMap((s) =>
      s.outcome === "breached" && s.wall_ms !== null && (s.error !== undefined) === cut
        ? [{ step: s.step, duration_ms: s.duration_ms, wall_ms: s.wall_ms }]
        : [],
    );
  return { overran: past(false), cut: past(true) };
}

function keep<V>(map: Map<string, V>, key: string, value: V): void {
  map.delete(key);
  map.set(key, value);
  if (map.size > CHANGE_CHECK_HELD) map.delete(map.keys().next().value as string);
}

async function changeCheckReads(
  ctx: RequestContext,
  hourly: DashboardHistory | null | "unreadable",
  newest: HourlyRead | null,
): Promise<{
  starts: Map<string, RunStart["trigger"] | null>;
  steps: Map<string, HourlySteps>;
  posts: Map<string, PostRecord>;
  deliveries: Map<string, DeliveryRead>;
  boards: Map<string, DashboardInput>;
}> {
  const held = CHANGE_CHECK_CACHE.get(ctx.deps.store) ?? {
    starts: new Map(),
    steps: new Map(),
    posts: new Map(),
    deliveries: new Map(),
  };
  CHANGE_CHECK_CACHE.set(ctx.deps.store, held);
  const runs = hourly === null || hourly === "unreadable" ? [] : [...hourly.runs].reverse().slice(0, HOURLY_ROWS);
  const ids = runs.map((r) => r.run_id).filter((id) => RUN_ID.test(id));
  const state = ctx.deps.store.state;
  if (ids.length === 0 || typeof state.withProfile !== "function")
    return { starts: new Map(), steps: new Map(), posts: new Map(), deliveries: new Map(), boards: new Map() };
  const log = state.withProfile("log");
  await mapLimit(
    ids.filter((id) => !held.starts.has(id)),
    POST_CONCURRENCY,
    async (id) => {
      const got = await optional(ctx, "run_start", () => log.getRunStart(RunId.parse(id)));
      if (got.ok && got.value !== null) keep(held.starts, id, got.value.trigger);
    },
  );
  // Each check's steps past their wall, from its telemetry, which a run writes once.
  await mapLimit(
    ids.filter((id) => !held.steps.has(id)),
    POST_CONCURRENCY,
    async (id) => {
      const got = await optional(ctx, "telemetry", () => log.getBytes(stateKeys.telemetry(log.scope, RunId.parse(id))));
      const decoded = got.ok && got.value !== null ? decodeTelemetry(got.value) : null;
      if (decoded?.ok === true) keep(held.steps, id, stepsPastWallOf(decoded.record));
    },
  );
  await mapLimit(
    ids.filter((id) => !held.posts.has(id)),
    POST_CONCURRENCY,
    async (id) => {
      const got = await optional(ctx, "post", () => log.getPost(id));
      if (got.ok && got.value !== null && got.value.run_id === id) keep(held.posts, id, got.value);
    },
  );
  const deliveries = new Map<string, DeliveryRead>();
  await mapLimit(ids, POST_CONCURRENCY, async (id) => {
    const cached = held.deliveries.get(id);
    if (cached !== undefined && cached !== null) {
      deliveries.set(id, cached);
      return;
    }
    const got = await readRunDelivery(ctx, log, id);
    if (got !== undefined) {
      if (got && typeof got === "object" && "channels" in got) keep(held.deliveries, id, got);
      deliveries.set(id, got);
    }
  });
  return {
    starts: new Map(ids.map((id) => [id, held.starts.get(id) ?? null])),
    steps: new Map(
      ids.flatMap((id): [string, HourlySteps][] =>
        held.steps.has(id) ? [[id, held.steps.get(id) as HourlySteps]] : [],
      ),
    ),
    posts: held.posts,
    deliveries,
    boards: new Map((newest?.earlier ?? []).map((input) => [input.run.run_id, input])),
  };
}

async function readRunHistory(ctx: RequestContext): Promise<{ history: DashboardHistory | null; skipped: number }> {
  const state = ctx.deps.store.state;
  try {
    return { history: await state.getDashboardHistory(), skipped: 0 };
  } catch (e) {
    if (!isStateError(e, "STATE_OBJECT_INVALID")) throw e;
  }
  const raw = await state.getJson(displayRunHistory, stateKeys.dashboardHistory(state.scope));
  if (raw === null) return { history: null, skipped: 0 };
  const runs = readRows(raw.runs, displayRunSummary);
  return { history: { schema_version: 1, runs }, skipped: raw.runs.length - runs.length };
}

const runsList: Route = {
  method: "GET",
  pattern: /^\/runs$/,
  template: "/runs",
  role: "viewer",
  async handle(ctx) {
    const [{ rawBoard, board, boardFailed, boardSkipped, status, manifest, hourly: hourlyRead }, history, listing] =
      await Promise.all([
        prelude(ctx, true),
        optional(ctx, "history", () => readRunHistory(ctx)),
        optional(ctx, "runs", () => ctx.deps.store.state.listRunsPartial()),
      ]);
    // After the prelude, so the rows are the change checks its newest check came from.
    const hourly = await heldHourlyHistory(ctx);
    const pageText = ctx.req.query.get("page") ?? "";
    const pageNo = PAGE.test(pageText) ? Number(pageText) : 1;
    const runsKnown = history.ok ? history.value.history : boardFailed ? null : (rawBoard?.history ?? null);
    const listed = listing.ok ? listing.value.runs : null;
    const listingFailure = listing.ok ? listing.value.failure : { page: 1, reason: listing.reason };
    // What the run list's readable pages show is listed; what decides a start (run now, first scan) is only a whole list.
    const complete = listingFailure === undefined ? listed : null;
    // The post records of this page's rows alone, and only those the listing says were kept, a few at a time.
    const kept = new Set((listed ?? []).filter((r) => r.post).map((r) => r.run_id));
    const runRows = runsPage(runsKnown, pageNo, listed, listingFailure !== undefined).rows;
    const ids = runRows.map((r) => r.run_id).filter((id) => RUN_ID.test(id));
    const wanted = ids.filter((id) => kept.has(id));
    const posts = await mapLimit(
      wanted,
      POST_CONCURRENCY,
      async (id): Promise<[string, PostRecord | null | "unreadable"]> => {
        const got = await optional(ctx, "post", () => ctx.deps.store.state.getPost(id));
        return [id, got.ok ? got.value : "unreadable"];
      },
    );
    const deliveries = (
      await mapLimit(
        ids,
        POST_CONCURRENCY,
        async (id): Promise<[string, DeliveryRead | undefined]> => [
          id,
          await readRunDelivery(ctx, ctx.deps.store.state, id),
        ],
      )
    ).filter((pair): pair is [string, DeliveryRead] => pair[1] !== undefined);
    const flagged = new Set((listed ?? []).filter((r) => r.unrecorded === true).map((r) => r.run_id));
    const markers = await mapLimit(
      ids.filter((id) => flagged.has(id)),
      POST_CONCURRENCY,
      async (id): Promise<[string, UnrecordedRun | null | "unreadable"]> => {
        const got = await optional(ctx, "run_unrecorded", () => ctx.deps.store.state.getUnrecorded(RunId.parse(id)));
        return [id, got.ok ? got.value : "unreadable"];
      },
    );
    const failed = new Map(
      (listed ?? []).filter((r) => r.failed === true || r.died === true).map((r) => [r.run_id, r]),
    );
    const failures = await mapLimit(
      ids.filter((id) => failed.has(id)),
      POST_CONCURRENCY,
      async (id): Promise<[string, ScanFailure]> => {
        const state = ctx.deps.store.state;
        const runId = RunId.parse(id);
        if (failed.get(id)?.failed === true) {
          const got = await optional(ctx, "run_failure", () => state.getRunFailure(runId));
          return [id, got.ok ? got.value : null];
        }
        const got = await optional(ctx, "run_failure", () => state.getDied(runId));
        return [id, (got.ok ? got.value : null) ?? "no_result"];
      },
    );
    const [checks, quick] = await Promise.all([
      changeCheckReads(ctx, hourly, hourlyRead ?? null),
      pageNo > 1 ? null : optional(ctx, "quick_looks", () => readQuickLooks(ctx.deps.store.state, ctx.now.getTime())),
    ]);
    if (quick !== null && !quick.ok) noteDisplayReadFailure("quickLooks", quick.error);
    const recorded = await readLive(ctx);
    const page = renderRuns({
      ecs: isEcsHosting(ctx.deps.config),
      ...(ctx.deps.config.installedScanner ? { installedScanner: true as const } : {}),
      history: runsKnown,
      historyReadable: history.ok,
      skippedRecords: history.ok ? history.value.skipped : 0,
      listing: listed,
      ...(listingFailure && { listingFailure }),
      posts: new Map(posts),
      deliveries: new Map(deliveries),
      unrecorded: new Map(markers),
      failures: new Map(failures),
      ...(quick === null
        ? {}
        : {
            quickLooks: quick.ok ? quick.value.receipts : null,
            ...(!quick.ok && { quickLookFailure: readFailureSentence("quickLooks", readCauseOf(quick.error)) }),
            ...(quick.ok && quick.value.warning && { quickLookWarning: quick.value.warning }),
          }),
      now: ctx.now,
      page: pageNo,
      active: activeRun(status, runRows[0]?.started),
      hourly,
      hourlyRead: displayedHistory(hourlyRead, recorded),
      hourlyStarts: checks.starts,
      hourlySteps: checks.steps,
      hourlyBoards: checks.boards,
      hourlyPosts: checks.posts,
      hourlyDeliveries: checks.deliveries,
      board: boardFailed ? null : board,
      accountReads: pageNo <= 1 ? await accountReadsOf(ctx, rawBoard) : null,
      rules: pageNo <= 1 ? await ruleSummaryOf(ctx, rawBoard) : null,
      firstRunning: complete !== null && (await readFirstScan(ctx.deps, ctx.now.getTime(), complete)) !== null,
      inProgress: status.running.startsWith(RUN_IN_PROGRESS) ? status.running : null,
      // Operator or above, not operator exactly.
      ...(ctx.role !== "viewer" ? { runNow: await runNowCard(ctx, status, complete) } : {}),
    });
    const live = snapOf(recorded);
    const activity =
      live === null
        ? ""
        : doingSection(
            live,
            boardFailed ? null : board,
            ctx.now.getTime(),
            !!ctx.deps.config.installedScanner && !installedInvestigationLanes(await readFold(ctx)),
          );
    return frame(ctx, {
      ...page,
      body:
        (boardFailed ? dashboardReadWarning(ctx, "/runs", board) : "") +
        skippedBoardRecords(boardSkipped) +
        page.body +
        activity,
      active: "runs",
      board,
      status,
      manifest,
    });
  },
};

const run: Route = {
  method: "GET",
  pattern: /^\/runs\/(?<run_id>[0-9A-HJKMNP-TV-Z]{26})$/,
  template: "/runs/:run_id",
  role: "viewer",
  async handle(ctx) {
    const runId = ctx.params.run_id ?? "";
    // An hourly run's records are under its own profile prefix: its page reads them there.
    const hourly = await hourlyHistory(ctx);
    const isHourly = hourly !== "unreadable" && hourly?.runs.some((r) => r.run_id === runId) === true;
    const st = isHourly ? ctx.deps.store.state.withProfile("log") : ctx.deps.store.state;
    const [{ board, status, manifest }, history, runManifest, post, delivery, input, start, failure, agents] =
      await Promise.all([
        prelude(ctx, true),
        isHourly ? { ok: true as const, value: hourly } : optional(ctx, "history", () => st.getDashboardHistory()),
        optional(ctx, "manifest", () => st.getManifest(runId)),
        optional(ctx, "post", () => st.getPost(runId)),
        readRunDelivery(ctx, st, runId),
        optional(ctx, "run_input", () =>
          isHourly ? st.getDashboardRunInput(runId as RunId) : ctx.deps.store.runInput(runId),
        ),
        // The start marker: all a run that stopped before its manifest leaves, so its page is not a 404.
        optional(ctx, "run_start", () => st.getRunStart(runId)),
        isHourly || typeof st.getRunFailure !== "function"
          ? null
          : optional(ctx, "run_failure", () => st.getRunFailure(runId)),
        // the run's agents record: what its agents step said of itself, such as no model granted.
        optional(ctx, "run_agents", () => st.getJson(AgentsResult, stateKeys.agentRun(st.scope, runId as RunId))),
      ]);
    const stock = ctx.deps.authority?.stocked;
    const recorded = runManifest.ok ? runManifest.value : null;
    // Older runs can predate the first signature. Verify the ledger before calling any scope unsigned.
    const authority = !isHourly && recorded?.watching_since === undefined ? await readFold(ctx) : null;
    const firstSignature = authority?.degraded === null ? authority.install?.genesis_lm : undefined;
    // The scope a full scan used: the installed one before the first signature, the signed one after it, and unknown
    // where neither the run's manifest nor a whole ledger says when that signature came.
    const watchStart = recorded?.watching_since === undefined ? firstSignature : Date.parse(recorded.watching_since);
    const awaiting = authority?.degraded === null && authority.status === "awaiting_genesis";
    const beforeSignature: boolean | null =
      isHourly || (recorded === null && !awaiting)
        ? false
        : awaiting || (watchStart !== undefined && recorded !== null && Date.parse(recorded.started) < watchStart)
          ? true
          : watchStart === undefined
            ? null
            : false;
    const scopeSigned = beforeSignature === false && !isHourly && recorded !== null && watchStart !== undefined;
    const release =
      recorded === null || stock === undefined
        ? null
        : await optional(ctx, "run_release", async () => releaseOfScanner(await stock(null), recorded.image_digest));
    const death =
      runManifest.ok &&
      runManifest.value === null &&
      (failure?.ok !== true || failure.value === null) &&
      typeof st.getDied === "function"
        ? await optional(ctx, "run_failure", () => st.getDied(runId))
        : null;
    const first = !isHourly && recorded === null ? await readFirstScan(ctx.deps, ctx.now.getTime()) : null;
    const fullBaseline = isHourly && post.ok ? post.value?.full_baseline : undefined;
    const fullBaselineInput =
      fullBaseline === undefined || fullBaseline.run_id === board?.run.run_id
        ? null
        : await optional(ctx, "run_input", () => ctx.deps.store.runInput(fullBaseline.run_id));
    if (input.ok) await readCallersOn(ctx.deps, input.value, isHourly);
    if (fullBaselineInput?.ok) await readCallersOn(ctx.deps, fullBaselineInput.value);
    const page = renderRun({
      ecs: isEcsHosting(ctx.deps.config),
      checkLine: (await currentChecks(ctx)).panel.line,
      ...(ctx.deps.config.installedScanner ? { installedScanner: true as const } : {}),
      release: release?.ok === true ? release.value : null,
      beforeSignature,
      scopeSigned,
      runId,
      summary: history.ok ? (history.value?.runs.find((r) => r.run_id === runId) ?? null) : null,
      runs: history.ok ? (history.value?.runs ?? []) : [],
      manifest: runManifest.ok ? runManifest.value : "unreadable",
      post: post.ok ? post.value : "unreadable",
      delivery,
      input: input.ok ? (input.value === null ? null : swept(input.value)) : "unreadable",
      accountReads:
        !isHourly && input.ok && input.value?.run.run_id === runId
          ? await accountReadsOf(ctx, input.value, true)
          : null,
      rules: !isHourly && input.ok && input.value?.run.run_id === runId ? await ruleSummaryOf(ctx, input.value) : null,
      start: start.ok ? start.value : "unreadable",
      failure: failure?.ok === true ? failure.value : null,
      death: death?.ok === true ? death.value : null,
      active: activeRun(status, start.ok ? start.value?.started : undefined),
      now: ctx.now,
      agentCodes: agents.ok ? (agents.value?.self_codes ?? null) : null,
      hourly: isHourly,
      fullBaselineBoard:
        fullBaseline !== undefined && fullBaseline.run_id === board?.run.run_id
          ? board
          : fullBaselineInput?.ok === true && fullBaselineInput.value !== null
            ? swept(fullBaselineInput.value)
            : null,
      firstRunning: first !== null && Date.parse(first.running) === ulidMs(runId),
    });
    if (!page.found) {
      return messagePage(
        ctx,
        404,
        "No such run",
        `Warden has no record of run ${runId}: it is not in the history, and it left no manifest, board input or start marker.`,
        { href: "/runs", label: "Back to the runs" },
      );
    }
    return frame(ctx, { title: page.title, body: page.body, active: "runs", board, status, manifest });
  },
};

// The Coverage and Clusters pages are Settings › Watching now, where their facts are the Seen columns of Accounts,
// Regions and Clusters.
const coverage: Route = {
  method: "GET",
  pattern: /^\/coverage$/,
  template: "/coverage",
  role: "viewer",
  handle: () => Promise.resolve({ status: 301, body: "", location: "/settings#watching" }),
};

const clusters: Route = {
  method: "GET",
  pattern: /^\/clusters$/,
  template: "/clusters",
  role: "viewer",
  handle: () => Promise.resolve({ status: 301, body: "", location: "/settings#w-clusters" }),
};

// The decision ledger is gone: /decisions answers 301 to the Ledger page; the predecessor's settings page, which
// drafted decision-ledger overlays and admin settings, is gone and its address answers 301 to Settings.
const decisions: Route = {
  method: "GET",
  pattern: /^\/decisions$/,
  template: "/decisions",
  role: "viewer",
  handle: () => Promise.resolve(moved("/ledger")),
};

const config: Route = {
  method: "GET",
  pattern: /^\/decisions\/config$/,
  template: "/decisions/config",
  role: "viewer",
  handle: () => Promise.resolve(moved("/settings")),
};

const apiStatus: Route = {
  method: "GET",
  pattern: /^\/api\/status$/,
  template: "/api/status",
  role: "viewer",
  async handle(ctx) {
    const { board, failed } = await displayBoard(ctx, false);
    const [status, hourly] = await Promise.all([liveStatus(ctx, board), hourlyRead(ctx, board?.run.finished)]);
    const hourlyFailure = hourly.failed ? readFailureSentence("store.hourly", readCauseOf(hourly.error)) : undefined;
    return json(200, {
      view: {
        last_run: failed ? LAST_SCAN_UNKNOWN : status.lastRun,
        next_run: status.nextRun,
        running: status.running,
        ...(hourlyFailure === undefined ? {} : { hourly_failure: hourlyFailure }),
      },
    });
  },
};

const rules: Route = {
  method: "GET",
  pattern: /^\/rules$/,
  template: "/rules",
  role: "viewer",
  async handle(ctx) {
    const { board, facts, status, manifest, hourly, hourlyFailure } = await prelude(ctx, true);
    const [book, eventOutcomes] = await Promise.all([
      loadRuleBook(ctx, facts.board ?? board, hourly?.board ?? null, true),
      readRulesEventOutcomes(ctx.deps.store.state, ctx.now, ctx.req.query.get("events_before")),
    ]);
    const page = renderRulesPage(
      book,
      ctx.req.query,
      ctx.role === "keeper",
      hourlyFailure,
      ctx.nonce,
      eventOutcomes,
      (await currentChecks(ctx)).panel.line,
    );
    return frame(ctx, { ...aged(status, page), active: "rules", board, status, manifest });
  },
};

const ruleUpdates: Route = {
  method: "GET",
  pattern: /^\/rules\/updates$/,
  template: "/rules/updates",
  role: "viewer",
  async handle(ctx) {
    const [{ board, status, manifest }, updates, fold] = await Promise.all([
      prelude(ctx),
      readUpdates(ctx.deps),
      readFold(ctx),
    ]);
    const keeper = ctx.role === "keeper";
    const page = renderUpdates(updates, {
      keeper,
      intent: keeper ? intent(ctx, AUTHORITY_DRAFT_FORM) : null,
      now_ms: ctx.now.getTime(),
      optionalSets: unadoptedOptionalSets(fold, quietWait(fold, "rules.packs")),
    });
    return frame(ctx, {
      ...aged(status, page),
      active: "rules",
      board,
      status,
      manifest,
      crumb: `<a href="/rules">${escHtml(BOOK_WORDS.title)}</a><span class="sep">›</span>${escHtml(UPDATE_WORDS.tab)}`,
    });
  },
};

const rule: Route = {
  method: "GET",
  pattern: RULE_PATH,
  template: "/rules/:id",
  role: "viewer",
  async handle(ctx) {
    const { rawBoard, board, facts, status, manifest, hourly } = await prelude(ctx);
    const id = ctx.params.id ?? "";
    const book = await loadRuleBook(ctx, facts.board ?? board, hourly?.board ?? null);
    const row = book.rows.find((r) => r.id === id);
    if (row === undefined) {
      return messagePage(ctx, 404, `Rule ${ctx.params.id} not found`, BOOK_WORDS.not_found, {
        href: "/rules",
        label: BOOK_WORDS.back,
      });
    }
    const keeper = ctx.role === "keeper";
    const fold = await readFold(ctx);
    const hitGaps = new Set<string>();
    const laneHits =
      row.source === "lane"
        ? await optional(ctx, "lane_hits", () =>
            readLaneCountedHits(ctx.deps.store.state, row.id, undefined, (reason, part) => {
              hitGaps.add(
                `${part} could not be read (${reason}). The event count is incomplete. Check the event record in Health.`,
              );
            }),
          )
        : null;
    const page = renderRulePage(book, row, await readLive(ctx), {
      keeper,
      turnOffIntent: keeper ? intent(ctx, AUTHORITY_DRAFT_FORM) : null,
      turnOffWait: quietWait(fold, row.source === "yours" ? "rules.custom" : "rules.status"),
      inputReads: await readManagementOf(ctx, rawBoard),
      ...(laneHits === null
        ? {}
        : {
            laneHits: laneHits.ok && (laneHits.value?.length || !hitGaps.size) ? laneHits.value : null,
            laneReason: laneHits.ok ? [...hitGaps].join(" ") : laneHits.reason,
          }),
    });
    return frame(ctx, {
      ...aged(status, { ...page, body: ruleListingWarnings(book) + page.body }),
      active: "rules",
      board,
      status,
      manifest,
      crumb: `<a href="/rules">${escHtml(BOOK_WORDS.title)}</a><span class="sep">›</span>${escHtml(id)}`,
    });
  },
};

export const FINDING_WRITE_ROUTES: Route[] = [findingRecheck];

export const READ_ROUTES: Route[] = [
  overview,
  findings,
  findingsCsv,
  findingRows,
  findingCanonical,
  findingRecheck,
  rules,
  ruleUpdates,
  rule,
  finding,
  runsList,
  run,
  coverage,
  clusters,
  config,
  decisions,
  apiStatus,
];
