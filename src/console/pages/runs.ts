import { type AccountReads, accountDenials } from "../../model/account-reads.js";
import { NO_MODEL_GRANTED_WORDS } from "../../model/agents-result.js";
import { NOT_PUSHED } from "../../model/ledger.js";
import type { SnapshotManifest } from "../../model/manifest.js";
import type { QuickLook } from "../../model/quick-look.js";
import type { RuleSummaryRule } from "../../model/rule-summary.js";
import type { RunFailure, RunStart } from "../../model/run-request.js";
import { RUN_ACTIVE_DEADLINE_MS } from "../../model/scan-deadline.js";
import { ALERT_DELIVERY_WORDS } from "../../notify/words.js";
import type { StepPastWall } from "../../obs/change-read.js";
import type { DiedRun } from "../../obs/telemetry.js";
import { onlyLateSteps, SCAN_KIND_WORDS, stepsPastWall, stepsStopped } from "../../obs/words.js";
import { accountDenialWords } from "../../render/account-read-words.js";
import { escHtml, statePill } from "../../render/dashboard.js";
import { type DashboardHistory, type DashboardInput, STOPPED_RUN_STATE } from "../../render/dashboard-types.js";
import { untrustedHtml } from "../../render/escape.js";
import { fmtInt, fmtUsd } from "../../render/layouts.js";
import { ulidTime } from "../../state/manifest.js";
import {
  type ListingFailure,
  listingFailureWords,
  type PostRecord,
  type RunListing,
  type UnrecordedRun,
} from "../../state/s3.js";
import { completenessOf, rulesWithUncheckedFindings } from "../model/completeness.js";
import { agentsStatusOf } from "../model/live-state.js";
import { wholeCountsOf } from "../model/scan-counts.js";
import { accountNames, type ScanRead, scanName, scanReadOf, scanReceipts } from "../model/scan-read.js";
import { spanWords } from "../now.js";
import { HOURLY_WORDS } from "../words/hourly.js";
import { readFailures } from "../words/read-failures.js";
import { BOOK_WORDS } from "../words/rules.js";
import type { DeliveryRead } from "../words/run-delivery.js";
import { deliveryReceiptWords, failedDeliveryWords } from "../words/run-delivery.js";
import {
  BASELINE_WORD,
  degradedWords,
  describeReceipts,
  type GapAction,
  gapActionFor,
  plannedSkip,
  QUICK_LOOK_WORDS,
  type ReadGap,
  RUN_FAILURE_NEXT,
  RUN_GAP_WORDS,
  runFailureWords,
  type ScanFailure,
  stepBudgetAction,
} from "../words/run-gaps.js";
import {
  ALERT_CELL_WORDS,
  noticeReceiptWords,
  RUN_AI_HISTORY,
  RUN_BEFORE_SIGNATURE,
  RUN_NOW_WORDS,
  RUN_RUNNING_WORDS,
  RUN_SCOPE_UNREAD,
  RUN_SIGNED_SCOPE,
  scanHostWords,
} from "../words/run-now.js";
import { SCAN_COUNT_WORDS } from "../words/scan-counts.js";
import { SCAN_READ_WORDS } from "../words/scan-read.js";
import { START_WORDS } from "../words/start.js";
import { RUN_STATE_WORDS, runStateWord } from "../words/status.js";
import { UNRECORDED_WORDS } from "../words/unrecorded.js";
import { isoSecondWords } from "../words/when.js";
import {
  foundSince,
  freshSince,
  type HourlyRead,
  plural,
  raisedBySeverity,
  sinceCount,
  utcWords as utc,
} from "./findings.js";
import { completenessHtml } from "./overview.js";

// Runs: every run the board's history remembers, newest first, and one run in detail from its
// manifest, its post record and the board input it left.

export const RUNS_PAGE_SIZE = 50;

const RUN_ID = /^[0-9A-HJKMNP-TV-Z]{26}$/;

type RunSummary = DashboardHistory["runs"][number];
type Unreadable = "unreadable";

// A run the listing names that history.json cannot: by its start marker alone (it started and wrote no manifest), or
// by the marker of a run that wrote its objects and could not write its run record (`unrecorded`).
export interface UnfinishedRun {
  run_id: string;
  started: string;
  unfinished: true;
  summaryMissing?: true;
  unrecorded?: true;
  failed?: true;
}

export type RunsRow = RunSummary | UnfinishedRun;

export function isUnfinished(r: RunsRow): r is UnfinishedRun {
  return "unfinished" in r;
}

// The runs the listing names that history.json cannot: a start marker, no manifest, no post record.
export function unfinishedRuns(
  history: DashboardHistory | null,
  listing: readonly RunListing[] | null | undefined,
  partial = false,
): UnfinishedRun[] {
  const known = new Set((history?.runs ?? []).map((r) => r.run_id));
  return (listing ?? [])
    .filter(
      (r) =>
        (partial || (r.started && !r.manifest && !r.post) || r.unrecorded === true || r.failed === true) &&
        !known.has(r.run_id) &&
        RUN_ID.test(r.run_id),
    )
    .map((r) => ({
      run_id: r.run_id,
      started: ulidTime(r.run_id).toISOString(),
      unfinished: true as const,
      ...(partial && { summaryMissing: true as const }),
      ...(r.failed === true ? { failed: true as const } : {}),
      ...(r.unrecorded === true ? { unrecorded: true as const } : {}),
    }));
}

// Why a run that read is not counted, with the failed steps its marker names.
export function unrecordedNote(m: UnrecordedRun | null | Unreadable | undefined): string {
  return UNRECORDED_WORDS.runNote(m === undefined || m === null || m === "unreadable" ? [] : m.failed);
}

export function runPath(runId: string): string | null {
  return RUN_ID.test(runId) ? `/runs/${runId}` : null;
}

function section(title: string, body: string): string {
  return `<section class="card"><h2>${escHtml(title)}</h2>${body}</section>`;
}

// The run this one compared against, named by when it started where the history holds it, as the runs list names it;
// its id is a support handle, muted beside it.
function baselineWords(manifest: SnapshotManifest, runs: readonly RunSummary[], hourly: boolean): string {
  const id = manifest.baseline_run_id;
  if (id === null) return "<p>No comparison scan was recorded.</p>";
  const of = runs.find((r) => r.run_id === id);
  const path = runPath(id);
  const name =
    of === undefined ? "an earlier run" : `${hourly ? "the change check" : "the full scan"} of ${utc(of.started)}`;
  const named = path === null ? escHtml(name) : `<a href="${escHtml(path)}">${escHtml(name)}</a>`;
  const status = BASELINE_WORD[manifest.baseline_status] ?? BASELINE_WORD.UNVERIFIED;
  return `<p>It compared against ${named}, ${escHtml(status ?? "")}.<br><span class="muted">${escHtml(RUN_GAP_WORDS.run_id)} <code>${escHtml(id)}</code></span></p>`;
}

// A run in a list, named by when it started and linked to its page, as the page itself is titled; the id is a
// support handle, muted under it.
function runCell(runId: string, started: string): string {
  const path = runPath(runId);
  const when = escHtml(utc(started));
  const name = path === null ? when : `<a href="${escHtml(path)}">${when}</a>`;
  return name;
}

/** The listed runs' codes, for support: one closed fold under the list. */
function runIdsFold(
  runs: readonly { readonly run_id: string; readonly started: string }[],
  line: string | null,
): string {
  if (runs.length === 0 && line === null) return "";
  const items = runs.map((r) => `<li>${escHtml(utc(r.started))}: <code>${escHtml(r.run_id)}</code></li>`).join("");
  const wrote =
    line === null || !line.startsWith("coverage:") ? "" : `<pre class="mono" data-coverage>${escHtml(line)}</pre>`;
  const ids = items === "" ? "" : `<ul class="mono">${items}</ul>`;
  return `<details class="fold" id="runs-codes"><summary>${escHtml(RUN_GAP_WORDS.codes_summary)}</summary>${wrote}${ids}</details>`;
}

// A run's Changes and Open cells. The run whose board is read counts as Findings and Now count it, from the one read
// model; another run is said from its summary, which also counts Warden's checks on itself.
function countCells(r: RunSummary, board: DashboardInput | null | undefined): string {
  const k = wholeCountsOf(board, r.run_id);
  const c = r.counts;
  const changes =
    k === null
      ? SCAN_COUNT_WORDS.changes(c.new, c.changed, c.reopened, c.resolved)
      : SCAN_COUNT_WORDS.changes(k.found, k.changed, k.reopened, k.fixed);
  const open =
    k === null
      ? SCAN_COUNT_WORDS.open(c.open_critical, c.open_high)
      : SCAN_COUNT_WORDS.open(k.openBy.critical, k.openBy.high);
  return `<td data-label="Changes">${escHtml(changes)}</td><td data-label="Open">${escHtml(open)}</td>`;
}

function modelCell(r: RunSummary): string {
  const m = r.model;
  if (m.calls === 0 && m.asked === 0) return `<span class="muted">${escHtml(RUN_NOW_WORDS.no_model_calls)}</span>`;
  return `${fmtInt(m.verified)} confirmed, ${fmtInt(m.disputed)} disputed, ${fmtInt(m.unsettled)} undecided<br><span class="muted">${plural(m.calls, "call")}, ${fmtUsd(m.usd)}</span>`;
}

// Under the table: why an older row's counts may be a little higher than Findings' for the same day.
function summaryNote(shown: readonly RunsRow[], board: DashboardInput | null | undefined): string {
  const fromSummary = shown.some(
    (r) => !isUnfinished(r) && r.state !== STOPPED_RUN_STATE && wholeCountsOf(board, r.run_id) === null,
  );
  return fromSummary && shown.length > 1 ? `<p class="muted">${escHtml(SCAN_COUNT_WORDS.summary_rows)}</p>` : "";
}

export interface RunsPageInput {
  installedScanner?: true;
  // null with historyReadable false: history.json could not be read; null alone: there is none yet.
  history: DashboardHistory | null;
  historyReadable: boolean;
  skippedRecords?: number;
  listing: readonly RunListing[] | null;
  listingFailure?: ListingFailure;
  // The post record of every row on this page that the listing says kept one, as read for this page.
  posts: ReadonlyMap<string, PostRecord | null | Unreadable>;
  // The additive Slack and signed webhook delivery receipt of each listed row, by run id.
  deliveries?: ReadonlyMap<string, DeliveryRead>;
  page: number;
  now?: Date;
  failures?: ReadonlyMap<string, ScanFailure>;
  quickLookFailure?: string;
  quickLookWarning?: string;
  quickLooks?: readonly QuickLook[] | null;
  // "Run a scan now" (src/console/runstate.ts). Absent on a page rendered for a viewer, or before the request card
  // has anything to say.
  runNow?: RunNowCard;
  // Whether the cluster reports an active Job of the scan CronJob; null when it could not be read.
  active?: boolean | null;
  // This page's unrecorded markers, by run id.
  unrecorded?: ReadonlyMap<string, UnrecordedRun | null | Unreadable>;
  // The hourly runs' own history (the log profile's board); absent where not read.
  hourly?: DashboardHistory | null | Unreadable;
  // The newest full scan's board: its read is said in the words every page uses for it.
  board?: DashboardInput | null;
  accountReads?: AccountReads | null;
  // What each rule did on that scan: a check that could not run is one of its gaps.
  rules?: readonly RuleSummaryRule[] | null;
  // Warden runs on ECS: a scan is a task there, not a pod.
  ecs?: boolean;
  // The install's first full scan may still be running (first-scan.ts): with a cluster that cannot be read, its row is
  // still a run in progress, as Now says.
  firstRunning?: boolean;
  // The newest change check with the board it left, as Findings reads it: its row counts from that board.
  hourlyRead?: HourlyRead | null;
  // The listed change checks' triggers, by run id; null where unread.
  hourlyStarts?: ReadonlyMap<string, RunStart["trigger"] | null>;
  // The boards of the change checks since the full scan, by run id, beside the newest's.
  hourlyBoards?: ReadonlyMap<string, DashboardInput>;
  // Each change check's steps past their wall, from its telemetry.
  hourlySteps?: ReadonlyMap<string, HourlySteps>;
  hourlyPosts?: ReadonlyMap<string, PostRecord>;
  hourlyDeliveries?: ReadonlyMap<string, DeliveryRead>;
  // The rail's sentence when the cluster reports a run in progress (routes/read.ts liveStatus); null or absent otherwise.
  inProgress?: string | null;
}

// The one operator control on this page, and what became of the last press. The form is rendered only when the button
// can honestly be offered; where it cannot, `refusal` says why in a sentence that names the fix.
export interface RunNowAllowance {
  readonly allowed: boolean;
  readonly unread?: boolean;
  readonly nextAt?: string;
  readonly minGapMinutes: number;
  readonly todayCount: number;
  readonly maxPerDay: number;
}

export interface RunNowCard {
  listingWarning?: string;
  // The form's intent, issued for this viewer by the page that renders it. Absent refuses the button.
  intent?: string;
  refusal?: string;
  // The last request this viewer's console wrote, as the scanner's own objects report it.
  last?: { request_id: string; state: string; sentence: string };
  // The flash after a press, before any tick has looked: the whole of what pressing the button establishes.
  recorded?: string;
  /** Computed allowance from signed min-gap and daily-limit settings. */
  allowance?: RunNowAllowance;
  /** Editable pre-filled reason from the entry point (e.g. a finding page link). */
  prefill?: string;
}

function allowanceHtml(a: RunNowAllowance | undefined): string {
  if (a === undefined) return "";
  const gapLink = `<a href="/settings/change/scan.manual_min_gap_seconds">${escHtml(RUN_NOW_WORDS.allowance_gap(a.minGapMinutes))}</a>`;
  if (a.unread === true) {
    return `<p class="run-allowance" data-run-allowance="unread"><strong>${escHtml(RUN_NOW_WORDS.allowance_unread)}</strong> (${gapLink})</p>`;
  }
  const head = a.allowed
    ? escHtml(RUN_NOW_WORDS.allowance_now)
    : a.nextAt !== undefined
      ? escHtml(RUN_NOW_WORDS.allowance_next(a.nextAt))
      : escHtml(RUN_NOW_WORDS.allowance_cap(a.todayCount, a.maxPerDay));
  const capLink = `<a href="/settings/change/scan.manual_max_per_day">${escHtml(RUN_NOW_WORDS.allowance_cap(a.todayCount, a.maxPerDay))}</a>`;
  return `<p class="run-allowance" data-run-allowance="${a.allowed ? "allowed" : "blocked"}"><strong>${head}</strong> (${gapLink}; ${capLink})</p>`;
}

// The button promises that the request is recorded and signed. It never says the run started, and the state under it is
// read from the scanner's objects rather than assumed from the press.
function runNowSection(card: RunNowCard, running: string | null = null): string {
  const parts: string[] = [];
  if (running !== null) parts.push(`<p>${escHtml(RUN_NOW_WORDS.running(running))}</p>`);
  if (card.recorded !== undefined) {
    parts.push(`<p class="flash ok">${escHtml(card.recorded)}</p>`);
  }
  if (card.last !== undefined) {
    parts.push(
      `<p><span class="st-${escHtml(card.last.state.toUpperCase())}">${escHtml(card.last.state)}</span> — ${escHtml(card.last.sentence)}</p>`,
    );
  }
  const allow = allowanceHtml(card.allowance);
  if (allow !== "") parts.push(allow);
  if (card.listingWarning) parts.push(`<p class="warn">${escHtml(card.listingWarning)}</p>`);
  if (card.intent === undefined) {
    parts.push(`<p class="warn">${escHtml(card.refusal ?? "This console cannot request a run just now.")}</p>`);
  } else {
    const val = card.prefill === undefined || card.prefill === "" ? "" : ` value="${escHtml(card.prefill)}"`;
    parts.push(
      `<form method="post" action="/runs/request"><input type="hidden" name="intent" value="${escHtml(card.intent)}">`,
      `<div class="why-field"><label for="run-why">${escHtml(RUN_NOW_WORDS.why_label)}</label>`,
      `<input type="text" id="run-why" name="note" maxlength="200" required autocomplete="off" placeholder="Check a firewall change" aria-describedby="run-why-note"${val}></div>`,
      `<p class="muted" id="run-why-note">${escHtml(RUN_NOW_WORDS.why_note)}</p>`,
      `<div class="button-row"><button type="submit" class="primary">Run a scan now</button></div></form>`,
      `<p class="muted">${escHtml(RUN_NOW_WORDS.hint)}</p>`,
    );
  }
  return `<section class="card" id="run-now"><h2>Run a scan now</h2>${parts.join("")}</section>`;
}

// One page of the list, newest first: the rows it shows and where it sits. The route reads post records for exactly
// these rows.
export function runsPage(
  history: DashboardHistory | null,
  page: number,
  listing?: readonly RunListing[] | null,
  partial = false,
): { rows: RunsRow[]; total: number; current: number; pages: number; first: number } {
  const unfinished = unfinishedRuns(history, listing, partial);
  const runs: RunsRow[] = [...(history?.runs ?? [])].reverse();
  if (unfinished.length > 0) {
    // ULIDs order by time, so one sort places each unfinished run where it started among the rest.
    runs.push(...unfinished);
    runs.sort((a, b) => (a.run_id < b.run_id ? 1 : a.run_id > b.run_id ? -1 : 0));
  }
  const pages = Math.max(1, Math.ceil(runs.length / RUNS_PAGE_SIZE));
  const current = Math.min(Math.max(1, page), pages);
  const first = (current - 1) * RUNS_PAGE_SIZE;
  return { rows: runs.slice(first, first + RUNS_PAGE_SIZE), total: runs.length, current, pages, first };
}

function postShortNotice(post: PostRecord): { readonly text: string | null; readonly unverified: boolean } {
  const accepted = post.notice_published;
  const held = post.notice_held;
  if (accepted === undefined && held === undefined && post.notice_subscriptions === undefined) {
    return { text: null, unverified: false };
  }
  const unverified = post.notice_subscriptions !== undefined;
  return {
    text: ALERT_CELL_WORDS.short_notice(accepted ?? 0, held, post.notice_subscriptions),
    unverified,
  };
}

// "pushed" only when a destination answered 200.
function postCell(listed: RunListing | undefined, post: PostRecord | null | Unreadable | undefined): string {
  if (listed?.post !== true) {
    return listed?.manifest === true
      ? '<span class="warn">no post record</span>'
      : '<span class="muted">no alert record kept</span>';
  }
  if (post === undefined) return '<span class="muted">unknown</span>';
  if (post === "unreadable")
    return '<span class="warn">post record could not be read. The run result request failed. Reload Runs.</span>';
  if (post === null) return '<span class="warn">no post record</span>';
  const push = postCellWords(post);
  const short = postShortNotice(post);
  if (short.text === null) return push;
  return post.push_status !== NOT_PUSHED ? `${escHtml(short.text)}<br>${push}` : escHtml(short.text);
}

function postCellWords(post: PostRecord): string {
  if (post.push_status === 200) return escHtml(ALERT_CELL_WORDS.sent(post.payloads));
  // The gate's round always records its tally; a run with nothing to itemize writes its notification without one.
  if (post.push_status === NOT_PUSHED) {
    return post.push === undefined
      ? `<span class="muted">${escHtml(ALERT_CELL_WORDS.nothing)}</span>`
      : `<span class="muted">${escHtml(ALERT_CELL_WORDS.notice_unread)}</span>`;
  }
  const why = typeof post.push_status === "number" ? `HTTP ${post.push_status}` : post.push_status;
  return `<span class="warn">Alerts not delivered (${escHtml(why)})</span>`;
}

// One unfinished run. `active` is the cluster's word on the newest one only: true is a run in progress, null is a
// console that cannot see the cluster, and anything else is a run that stopped.
function unfinishedRow(
  r: UnfinishedRun,
  active: boolean | null | undefined,
  marker?: UnrecordedRun | null | Unreadable,
  modelColumn = true,
  ecs = false,
): string {
  const lead = `<td data-label="Started">${runCell(r.run_id, r.started)}</td>`;
  if (r.unrecorded === true) {
    const state = marker !== undefined && marker !== null && marker !== "unreadable" ? marker.state : "DEGRADED";
    return `<tr>${lead}<td data-label="State">${runStatePill(state)}</td><td colspan="${modelColumn ? 3 : 2}" class="warn">${escHtml(unrecordedNote(marker))}</td><td class="muted">no alert record kept</td></tr>`;
  }
  if (active === true) {
    return `<tr>${lead}<td data-label="State">${runStatePill("RUNNING")}</td><td colspan="${modelColumn ? 4 : 3}" class="muted">${escHtml(RUN_RUNNING_WORDS.row)}</td></tr>`;
  }
  if (active === null) {
    return `<tr>${lead}<td data-label="State">${runStatePill("UNFINISHED")}</td><td colspan="${modelColumn ? 3 : 2}" class="muted">${escHtml(scanHostWords(ecs).unseen)}</td><td class="muted">no alert record kept</td></tr>`;
  }
  return `<tr>${lead}<td data-label="State">${runStatePill(STOPPED_RUN_STATE)}</td><td colspan="${modelColumn ? 3 : 2}" class="warn">Stopped before it wrote its run summary: nothing it read was kept, nothing was delivered, and it is not a baseline.</td><td class="muted">The next scan that finishes raises a stopped-run finding.</td></tr>`;
}

export const HOURLY_ROWS = 24;

// The hourly runs, newest first: they keep their own history beside the full scans', never in it.
function hourlyKind(trigger: RunStart["trigger"] | null | undefined): string {
  if (trigger === null || trigger === undefined) return "";
  const words = HOURLY_WORDS.kind[trigger];
  return `<br><span class="muted">${escHtml(words)}</span>`;
}

function scanComparison(board: DashboardInput | null, check: HourlyRead | null): string {
  if (board === null || check?.board == null || !(Date.parse(check.started) > Date.parse(board.run.finished)))
    return "";
  const rows = foundSince(board, check);
  const text = HOURLY_WORDS.since_scan(
    sinceCount(board, rows).n,
    scanName(board),
    utc(check.started),
    raisedBySeverity(board, rows),
  );
  return `<p data-since-scan>${escHtml(text)}</p>`;
}

export function hourlySection(
  hourly: DashboardHistory | null | Unreadable | undefined,
  board: DashboardInput | null = null,
  newest: HourlyRead | null = null,
  starts: ReadonlyMap<string, RunStart["trigger"] | null> = new Map(),
  boards: ReadonlyMap<string, DashboardInput> = new Map(),
  steps: ReadonlyMap<string, HourlySteps> = new Map(),
  posts: ReadonlyMap<string, PostRecord> = new Map(),
  deliveries: ReadonlyMap<string, DeliveryRead> = new Map(),
): string {
  if (hourly === undefined) return "";
  const W = HOURLY_WORDS;
  const open = `<section class="card" id="hourly"><h2>${W.title}</h2>`;
  if (hourly === "unreadable") return `${open}<p class="warn">${W.unreadable}</p></section>`;
  const runs = [...(hourly?.runs ?? [])].reverse().slice(0, HOURLY_ROWS);
  if (runs.length === 0) return `${open}<p class="muted">${W.none}</p></section>`;
  // The change check whose board is read counts from it, as Findings does, another from its summary; above them,
  // Findings' one figure of what the change checks found off the full scan's list.
  const missing =
    newest?.incomplete || (newest?.unread && newest.earlier?.length)
      ? newest.earlierFailure
        ? `<p class="warn">${escHtml(W.earlier_failure(newest.earlierFailure))}</p>`
        : newest.summariesOnly
          ? `<p class="warn">${escHtml(W.recording_summary)} Complete means the check finished.</p>`
          : `<p class="warn">${escHtml(W.some_unread)} Reload Runs to retry the missing records, even for checks marked complete.</p>`
      : "";
  const since = missing + scanComparison(board, newest);
  // A check since the full scan whose board is read counts what Findings counts; any other says its own tally.
  const cells = (r: RunSummary): string => {
    const own = newest?.board?.run.run_id === r.run_id ? newest.board : (boards.get(r.run_id) ?? null);
    const k = wholeCountsOf(own, r.run_id);
    const crit = k?.openBy.critical ?? r.counts.estate?.open_critical ?? r.counts.open_critical;
    const high = k?.openBy.high ?? r.counts.estate?.open_high ?? r.counts.open_high;
    const baseline = posts.get(r.run_id)?.full_baseline;
    const sinceScan =
      board !== null &&
      own !== null &&
      Date.parse(r.started) > Date.parse(board.run.finished) &&
      (baseline === undefined || baseline.run_id === board.run.run_id);
    let changes: string;
    if (sinceScan) {
      const listed = foundSince(board, { started: r.started, state: r.state, board: own });
      const fresh = freshSince(board, listed).length;
      const again = listed.length - fresh;
      changes =
        W.found_since(fmtInt(fresh)) +
        (again === 0 ? "" : W.since_again(fmtInt(again), false, raisedBySeverity(board, listed)));
    } else {
      changes = W.changes_own(
        fmtInt(k?.found ?? r.counts.estate?.new ?? r.counts.new),
        fmtInt(k?.fixed ?? r.counts.estate?.resolved ?? r.counts.resolved),
      );
    }
    return `<td>${escHtml(changes)}</td><td>${W.open(fmtInt(crit), fmtInt(high))}</td>`;
  };
  let anyUnverified = false;
  const alerts = (id: string): string => {
    const post = posts.get(id);
    const channels = failedDeliveryWords(deliveries.get(id));
    if (post == null) return [ALERT_CELL_WORDS.notice_unread, ...channels].map(escHtml).join("<br>");
    const short = postShortNotice(post);
    if (short.unverified) anyUnverified = true;
    return [short.text ?? ALERT_CELL_WORDS.notice_unread, ...channels].map(escHtml).join("<br>");
  };
  // Factor out repeated coverage state text when multiple change checks share it.
  const rowNotes = runs.map((r) => shortReadText(r.coverage_line, board));
  const noteCounts = new Map<string, number>();
  for (const n of rowNotes) {
    if (n !== null) noteCounts.set(n, (noteCounts.get(n) ?? 0) + 1);
  }
  let sharedNote: string | null = null;
  let sharedCount = 1;
  for (const [text, count] of noteCounts) {
    if (count > sharedCount) {
      sharedNote = text;
      sharedCount = count;
    }
  }
  // A check set aside after it stopped says so, as a full scan's row does: nothing accepted its counts.
  const counted = (r: RunSummary): string =>
    r.state === STOPPED_RUN_STATE
      ? `<td colspan="2" class="muted">${UNRECORDED_WORDS.stoppedNote} ${UNRECORDED_WORDS.setAside}</td>`
      : cells(r);
  const rows = runs
    .map((r, i) => {
      const note = rowNotes[i] ?? null;
      const ownRead = note === null || note === sharedNote ? "" : `<br><span class="muted">${escHtml(note)}</span>`;
      return `<tr data-run="${escHtml(r.run_id)}"><td data-label="Started">${runCell(r.run_id, r.started)}${hourlyKind(starts.get(r.run_id))}</td><td data-label="State">${runStatePill(r.state)}${ownRead}${stepsLine(steps.get(r.run_id))}</td>${counted(r)}<td>${alerts(r.run_id)}</td></tr>`;
    })
    .join("");
  const head = W.head.map((h) => `<th>${h}</th>`).join("");
  const sharedHtml = sharedNote === null ? "" : `<p class="muted" data-hourly-shared>${escHtml(sharedNote)}</p>`;
  const footnote = anyUnverified ? `<p class="muted">${escHtml(ALERT_CELL_WORDS.unverified_footnote)}</p>` : "";
  return `${open}${since}${sharedHtml}<div class="scroll"><table><thead><tr>${head}</tr></thead><tbody>${rows}</tbody></table></div>${footnote}</section>`;
}

/** A change check's steps past their wall, from its telemetry: the ones that returned late and the ones it stopped. */
export interface HourlySteps {
  readonly overran: readonly StepPastWall[];
  readonly cut: readonly StepPastWall[];
}

function stepsLine(s: HourlySteps | undefined): string {
  if (s === undefined || (s.overran.length === 0 && s.cut.length === 0)) return "";
  const clauses = [
    ...(s.overran.length === 0 ? [] : [stepsPastWall(s.overran)]),
    ...(s.cut.length === 0 ? [] : [stepsStopped(s.cut)]),
  ];
  return `<br><span class="muted" data-steps>${escHtml(HOURLY_WORDS.steps(clauses.join("; ")))}</span>`;
}

// What a change check's read did not complete, in a full scan row's words, whatever its state.
function shortReadText(line: string, board: DashboardInput | null): string | null {
  const kinds = /\bcollectors (\d+)\/(\d+) OK\b/.exec(line);
  if (kinds === null || Number(kinds[1]) >= Number(kinds[2])) return null;
  return coverageWords(line, "row", { scan: board === null ? null : scanName(board) });
}

function hourlyKindCounts(
  hourly: DashboardHistory | null | Unreadable | undefined,
  starts: ReadonlyMap<string, RunStart["trigger"] | null> | undefined,
): { readonly total: number; readonly scheduled: number; readonly live: number } | null {
  if (hourly === undefined || hourly === "unreadable" || hourly === null) return null;
  let scheduled = 0;
  let live = 0;
  for (const r of hourly.runs) {
    const t = starts?.get(r.run_id);
    if (t === "tick") live += 1;
    else scheduled += 1;
  }
  return { total: hourly.runs.length, scheduled, live };
}

/** The page's subtitle: full scans, scheduled change checks, and live-event checks counted apart. */
const RUN_COUNT_WORDS = {
  line: (
    full: number,
    hourly: DashboardHistory | null | Unreadable | undefined,
    starts?: ReadonlyMap<string, RunStart["trigger"] | null>,
  ): string => {
    const counts = hourlyKindCounts(hourly, starts);
    const scans = plural(full, "full scan");
    if (counts === null) return `${scans}, newest first`;
    if (counts.live > 0) {
      const parts = [
        scans,
        ...(counts.scheduled > 0 ? [plural(counts.scheduled, "scheduled change check")] : []),
        plural(counts.live, "live-event check"),
      ];
      return `${parts.join(" · ")}, newest first`;
    }
    return `${scans} · ${plural(counts.total, "change check")}, newest first`;
  },
};

function quickLookKey(r: QuickLook): string {
  return `${r.outcome}|${r.rules.length}|${r.reasons.join(",")}`;
}

function quickLookDetail(r: QuickLook): string {
  const { late, reason } = QUICK_LOOK_WORDS;
  return [...r.reasons.map((why) => reason[why]), ...(r.late_seconds > 60 ? [late(fmtInt(r.late_seconds))] : [])].join(
    " ",
  );
}

/**
 * The state that the list gives a finished run, the same as its own page gives (renderRun): a run writes its manifest
 * before its summary, so without a manifest in the whole list its record is lost.
 */
function listedState(r: Exclude<RunsRow, UnfinishedRun>, input: RunsPageInput): string {
  if (r.state === "FAILED" || r.state === STOPPED_RUN_STATE) return r.state;
  if (input.listing === null || input.listingFailure !== undefined) return r.state;
  return input.listing.some((l) => l.run_id === r.run_id && l.manifest) ? r.state : "UNRECORDED";
}

function runsSummaryHtml(input: RunsPageInput, shown: readonly RunsRow[]): string {
  const latestFull = shown.find((r): r is Exclude<RunsRow, UnfinishedRun> => !isUnfinished(r));
  const fullState = latestFull === undefined ? "" : listedState(latestFull, input);
  const fullLine =
    latestFull === undefined
      ? "Full scan: none completed yet."
      : `Full scan: ${utc(latestFull.started)}, ${runStateWord(fullState) ?? fullState.toLowerCase()}.`;
  const hourlyRuns =
    input.hourly !== undefined && input.hourly !== null && input.hourly !== "unreadable"
      ? [...input.hourly.runs].reverse()
      : [];
  const latestCheck = hourlyRuns[0];
  const hc = hourlyKindCounts(input.hourly, input.hourlyStarts);
  const checkLine =
    latestCheck === undefined
      ? "Change checks: none completed yet."
      : `Change checks: ${utc(latestCheck.started)}, ${runStateWord(latestCheck.state) ?? latestCheck.state.toLowerCase()}${hc !== null && hc.live > 0 ? ` (${plural(hc.scheduled, "scheduled change check")}, ${plural(hc.live, "live-event check")})` : ""}.`;
  const looks = input.quickLooks ?? [];
  let lookLineHtml: string;
  if (looks.length === 0) {
    lookLineHtml = "Quick looks: none recorded yet.";
  } else {
    const laneFail = (r: QuickLook) => r.reasons.includes("lane_incomplete") || r.reasons.includes("lane_unread");
    let streak = 0;
    while (streak < looks.length && laneFail(looks[streak] as QuickLook)) streak += 1;
    if (streak >= 2) {
      const oldest = looks[streak - 1] as QuickLook;
      lookLineHtml = `${escHtml(`Quick looks: all ${fmtInt(streak)} since ${utc(oldest.started)} missed the live events.`)} <a href="/install/reference/health#lane">Check live-event reader</a>`;
    } else {
      const first = looks[0] as QuickLook;
      const st =
        first.outcome === "ok"
          ? RUN_STATE_WORDS.COMPLETE
          : first.outcome === "partial"
            ? RUN_STATE_WORDS.PARTIAL
            : RUN_STATE_WORDS.FAILED;
      lookLineHtml = escHtml(`Quick looks: latest ${utc(first.started)}, ${st} (${fmtInt(looks.length)} recent).`);
    }
  }
  return `<div class="card runs-summary" data-runs-summary><p>${escHtml(fullLine)}</p><p>${escHtml(checkLine)}</p><p>${lookLineHtml}</p></div>`;
}

function quickLookSection(receipts: RunsPageInput["quickLooks"], failure?: string): string {
  if (receipts === undefined) return "";
  const { heading, unread, empty, no_rules } = QUICK_LOOK_WORDS;
  if (receipts === null) {
    return `<section class="card" id="quick-looks"><h2>${escHtml(heading)}</h2><p class="warn">${escHtml(failure ?? unread)}</p></section>`;
  }
  if (receipts.length === 0) {
    return `<section class="card" id="quick-looks"><h2>${escHtml(heading)}</h2><p>${escHtml(empty)}</p></section>`;
  }
  // Collapse consecutive identical quick-look rows into one expandable row.
  const groups: QuickLook[][] = [];
  for (const r of receipts) {
    const prev = groups.at(-1);
    if (prev !== undefined && quickLookKey(prev[0] as QuickLook) === quickLookKey(r)) {
      prev.push(r);
    } else {
      groups.push([r]);
    }
  }
  const rows = groups
    .map((g) => {
      const first = g[0] as QuickLook;
      const last = g.at(-1) as QuickLook;
      const state = first.outcome === "ok" ? "COMPLETE" : first.outcome === "partial" ? "PARTIAL" : "FAILED";
      const checked = first.rules.length === 0 ? no_rules : plural(first.rules.length, "rule");
      const detail = quickLookDetail(first);
      const detailCell = detail ? `<td>${escHtml(detail)}</td>` : '<td data-label=""></td>';
      if (g.length === 1) {
        return `<tr><td>${escHtml(isoSecondWords(first.started))}</td><td data-label="State">${runStatePill(state)}</td><td>${escHtml(checked)}</td>${detailCell}</tr>`;
      }
      const list = g.map((item) => `<li>${escHtml(isoSecondWords(item.started))}</li>`).join("");
      const span = `${utc(last.started)} – ${utc(first.started)} (× ${fmtInt(g.length)})`;
      return `<tr data-collapsed-count="${g.length}"><td><details><summary>${escHtml(span)}</summary><ul>${list}</ul></details></td><td data-label="State">${runStatePill(state)}</td><td>${escHtml(checked)}</td>${detailCell}</tr>`;
    })
    .join("");
  return `<section class="card" id="quick-looks"><h2>${escHtml(heading)}</h2><p class="muted">${escHtml(QUICK_LOOK_WORDS.about)}</p><div class="scroll"><table><thead><tr><th>Started</th><th>State</th><th>Rules checked</th><th>Details</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
}

export function renderRuns(input: RunsPageInput): { title: string; body: string } {
  const title = "Runs";
  const modelColumn = !input.installedScanner;
  const card = input.runNow === undefined ? "" : runNowSection(input.runNow);
  const quick =
    input.page <= 1
      ? quickLookSection(input.quickLooks, input.quickLookFailure) +
        (input.quickLookWarning ? `<p class="warn">Quick looks incomplete. ${escHtml(input.quickLookWarning)}</p>` : "")
      : "";
  // The cluster's own word on a run in progress, in the sentence the rail says it in, where no row here says it.
  const inProgress =
    input.inProgress === undefined || input.inProgress === null
      ? ""
      : `<p data-run-state>${escHtml(input.inProgress)}</p>`;
  const checkedAt = input.now === undefined ? "" : ` at ${escHtml(isoSecondWords(input.now.toISOString()))}`;
  const retry = '<a href="/runs">Retry runs</a>';
  const prior = input.board?.run.finished;
  const summaryStatus =
    input.history !== null && prior != null
      ? `Showing summaries from the scan that ended at ${escHtml(isoSecondWords(prior))}.`
      : "Summary details are unknown.";
  const readWarnings = [
    input.historyReadable
      ? ""
      : `<p class="warn">The run history read failed${checkedAt}. ${summaryStatus} ${retry}</p>`,
    input.skippedRecords === undefined || input.skippedRecords === 0
      ? ""
      : `<p class="warn">${escHtml(plural(input.skippedRecords, "record"))} could not be shown. ${retry}</p>`,
    input.listing !== null
      ? ""
      : `<p class="warn">The run list read failed${checkedAt}. Newer runs may be missing. ${retry}</p>`,
    input.listingFailure === undefined
      ? ""
      : `<p class="warn">The run list is incomplete. ${escHtml(listingFailureWords(input.listingFailure))} ${retry}</p>`,
  ].join("");
  const {
    rows: shown,
    total,
    current,
    pages,
  } = runsPage(input.history, input.page, input.listing, input.listingFailure !== undefined);
  if (total === 0) {
    return {
      title,
      body: `<h1>Runs</h1>${inProgress}<div class="card">${readWarnings || `<p>${escHtml(START_WORDS.no_scans)}. Runs appear here as the scanner finishes them.</p>`}</div>${card}${hourlySection(input.hourly, input.board ?? null, input.hourlyRead ?? null, input.hourlyStarts, input.hourlyBoards, input.hourlySteps, input.hourlyPosts, input.hourlyDeliveries)}${quick}`,
    };
  }
  const listed = new Map((input.listing ?? []).map((r): [string, RunListing] => [r.run_id, r]));
  const newest = shown[0]?.run_id ?? null;
  // The newest row is a run in progress while the cluster reports a Job active, or while it is the first full scan
  // and the cluster cannot be read.
  const top = current === 1 ? shown[0] : undefined;
  const activeTop =
    input.now !== undefined &&
    top !== undefined &&
    Date.parse(top.started) + RUN_ACTIVE_DEADLINE_MS <= input.now.getTime()
      ? false
      : input.active === null && input.firstRunning === true
        ? true
        : input.active;
  const running =
    top !== undefined &&
    isUnfinished(top) &&
    !top.summaryMissing &&
    top.failed !== true &&
    top.unrecorded !== true &&
    activeTop === true;
  // The coverage sentence once, below the table; a row says its own only where it differs.
  const finished = shown.find((r): r is Exclude<RunsRow, UnfinishedRun> => !isUnfinished(r));
  // A run's coverage sentence names its run; read without that, most runs say the same thing.
  const bare = (line: string): string => line.replace(/ on run \d+(?=\.$)/, "");
  const common = finished === undefined ? null : bare(finished.coverage_line);
  // A row whose reach differs says it in words; the line the run wrote is on its own page. A line the run already
  // wrote in words is said as it is.
  const own = (line: string): string => {
    if (bare(line) === common) return "";
    const words = line.startsWith("coverage:") ? coverageWords(line, "row") : line;
    return words === null ? "" : `<br><span class="muted">${escHtml(words)}</span>`;
  };
  const rows = shown
    .map((r) => {
      const record = listed.get(r.run_id);
      if (record?.failed === true || (isUnfinished(r) && record?.died === true)) {
        const cause = runFailureWords(input.failures?.get(r.run_id) ?? (record.failed === true ? null : "no_result"));
        return `<tr><td data-label="Started">${runCell(r.run_id, r.started)}</td><td data-label="State">${runStatePill(record.failed === true ? "FAILED" : STOPPED_RUN_STATE)}</td><td colspan="${modelColumn ? 4 : 3}" class="warn">${escHtml(cause)} ${escHtml(RUN_FAILURE_NEXT)}</td></tr>`;
      }
      if (isUnfinished(r)) {
        if (r.summaryMissing && !r.unrecorded) {
          const post = record?.post ? postCell(record, input.posts.get(r.run_id)) : "Unknown";
          return `<tr><td data-label="Started">${runCell(r.run_id, r.started)}</td><td colspan="${modelColumn ? 4 : 3}" class="muted">Run summary unavailable because no usable summary was returned. Open the run.</td><td data-label="Alerts">${post}</td></tr>`;
        }
        return unfinishedRow(
          r,
          current === 1 && r.run_id === newest ? activeTop : false,
          input.unrecorded?.get(r.run_id),
          modelColumn,
          input.ecs === true,
        );
      }
      const unrecorded =
        listed.get(r.run_id)?.unrecorded === true ? escHtml(unrecordedNote(input.unrecorded?.get(r.run_id))) : null;
      const postStatus =
        input.listing === null || (input.listingFailure && !record?.post)
          ? '<span class="muted">unknown</span>'
          : postCell(listed.get(r.run_id), input.posts.get(r.run_id));
      const post = [postStatus, ...failedDeliveryWords(input.deliveries?.get(r.run_id)).map(escHtml)].join("<br>");
      // A run set aside after it stopped: its counts are its own manifest's, which nothing accepted, or zeros its
      // successor entered for it.
      if (r.state === STOPPED_RUN_STATE) {
        return `<tr><td data-label="Started">${runCell(r.run_id, r.started)}${own(r.coverage_line)}</td><td data-label="State">${runStatePill(r.state)}</td><td colspan="${modelColumn ? 3 : 2}" class="muted">${unrecorded === null ? UNRECORDED_WORDS.stoppedNote : `<span class="warn">${unrecorded}</span>`} ${UNRECORDED_WORDS.setAside}</td><td data-label="Alerts">${post}</td></tr>`;
      }
      const note = unrecorded === null ? "" : `<br><span class="warn">${unrecorded}</span>`;
      return `<tr><td data-label="Started">${runCell(r.run_id, r.started)}${own(r.coverage_line)}</td><td data-label="State">${runStatePill(listedState(r, input))}${note}</td>${countCells(r, input.board)}${modelColumn ? `<td data-label="AI checks">${modelCell(r)}</td>` : ""}<td data-label="Alerts">${post}</td></tr>`;
    })
    .join("\n");
  const nav =
    pages <= 1
      ? ""
      : `<nav aria-label="Pages"><p>Page ${fmtInt(current)} of ${fmtInt(pages)}${current > 1 ? ` · <a href="/runs?page=${current - 1}" rel="prev">Newer runs</a>` : ""}${current < pages ? ` · <a href="/runs?page=${current + 1}" rel="next">Older runs</a>` : ""}</p></nav>`;
  const coverageNote =
    common === null
      ? ""
      : current === 1 && input.board != null && finished?.run_id === input.board.run.run_id
        ? scanReadListLine(input.board, input.accountReads, input.rules)
        : coverageListLine(common, current === 1 ? "newest" : "page");
  const body = [
    `<div class="page-title"><h1>Runs</h1><p class="sub">${escHtml(RUN_COUNT_WORDS.line(total, input.hourly, input.hourlyStarts))}</p></div>`,
    current === 1 ? runsSummaryHtml(input, shown) : "",
    running ? "" : inProgress,
    readWarnings,
    `<div class="scroll"><table><thead><tr><th>Started</th><th>State</th><th>Changes</th><th>Open</th>${modelColumn ? "<th>AI checks</th>" : ""}<th>Alerts</th></tr></thead><tbody>${rows}</tbody></table></div>`,
    coverageNote,
    summaryNote(shown, input.board),
    runIdsFold(shown, common),
    nav,
    // The history leads; the request is the page's one control, under it.
    input.runNow === undefined
      ? ""
      : runNowSection(input.runNow, running && top !== undefined ? utc(top.started) : null),
    current === 1
      ? hourlySection(
          input.hourly,
          input.board ?? null,
          input.hourlyRead ?? null,
          input.hourlyStarts,
          input.hourlyBoards,
          input.hourlySteps,
          input.hourlyPosts,
          input.hourlyDeliveries,
        )
      : "",
    quick,
  ].join("\n");
  return { title, body };
}

// The Runs list's coverage line: the newest full scan's reach in words, with the line the run wrote kept in a fold. The
// line is the run's own summary ("coverage: accounts 1/1 · regions 16/17 ... · clusters 0/1 watched from AWS · Warden
// runs inside 1/1 · collectors 26/30 OK (...)"); only its counts are read, and a line without them is shown in the fold
// alone. On a later page of the list the line is about the newest full scan on that page.
export function coverageListLine(line: string, subject: "newest" | "page" = "newest"): string {
  // A line already in words (a run that wrote one) is said as it is; the line itself is in the codes fold.
  if (!line.startsWith("coverage:")) return `<p class="muted" data-coverage>${escHtml(line)}</p>`;
  const words = coverageWords(line, subject);
  return words === null ? "" : `<p class="muted">${escHtml(words)}</p>`;
}

function ruleReadNotes(board: DashboardInput): string {
  const rows = rulesWithUncheckedFindings(board);
  return rows.length === 0
    ? ""
    : `<ul>${rows.map((r) => `<li><a href="/rules/${escHtml(r.id)}">${escHtml(r.id)}</a> ${escHtml(BOOK_WORDS.rule_read_counts(r, r.leftOut, r.unchecked, r.earlier))}</li>`).join("")}</ul>`;
}

// The newest full scan's read as every page says it (model/completeness.ts): the one sentence, each thing it did not
// read once with its link, and when the estate was last read in full.
function scanReadListLine(
  board: DashboardInput,
  accountReads?: AccountReads | null,
  rules?: readonly RuleSummaryRule[] | null,
): string {
  return `<details class="fold" data-run-coverage><summary>Scan coverage and rule details</summary><div class="muted read-list">${completenessHtml(completenessOf(board, { accountReads: accountReads ?? null, rules: rules ?? null }))}${ruleReadNotes(board)}</div></details>`;
}

function coverageWords(
  line: string,
  subject: "newest" | "page" | "row",
  check?: { readonly scan: string | null },
): string | null {
  const pair = (name: string, tail = ""): [number, number] | null => {
    const m = new RegExp(`\\b${name} (\\d+)/(\\d+)${tail}`).exec(line);
    return m === null ? null : [Number(m[1]), Number(m[2])];
  };
  const accounts = pair("accounts");
  const regions = pair("regions");
  const kinds = pair("collectors", " OK");
  if (accounts === null || regions === null || kinds === null) return null;
  // A cluster not watched is a gap a person must see on the list, not only in the fold. An install with no cluster
  // says nothing of clusters.
  const clusters = pair("clusters");
  const inside = pair("Warden runs inside");
  const of = (p: readonly [number, number]) => `${fmtInt(p[0])} of ${plural(p[1], "cluster")}`;
  const clusterWords =
    clusters === null || clusters[1] === 0
      ? null
      : check !== undefined
        ? check.scan === null
          ? null
          : RUN_GAP_WORDS.clusters_by_scan(check.scan)
        : /\bclusters \d+\/\d+ watched from AWS/.test(line)
          ? RUN_GAP_WORDS.clusters_from_aws(
              of(clusters),
              inside === null ? null : `${fmtInt(inside[0])} of ${fmtInt(inside[1])}`,
            )
          : RUN_GAP_WORDS.clusters_read(of(clusters));
  return RUN_GAP_WORDS.list_line(
    subject,
    `${fmtInt(accounts[0])} of ${plural(accounts[1], "account")}`,
    `${fmtInt(regions[0])} of ${plural(regions[1], "region")}`,
    clusterWords,
    `${fmtInt(kinds[0])} of ${fmtInt(kinds[1])}`,
    kinds[1] - kinds[0],
  );
}

export interface RunPageInput {
  readonly checkLine?: string;
  fullBaselineBoard?: DashboardInput | null;
  installedScanner?: true;
  readonly release?: string | null;
  runId: string;
  summary: RunSummary | null;
  manifest: SnapshotManifest | null | Unreadable;
  post: PostRecord | null | Unreadable;
  delivery?: DeliveryRead;
  input: DashboardInput | null | Unreadable;
  accountReads?: AccountReads | null;
  rules?: readonly RuleSummaryRule[] | null;
  // The gate's start marker: the one object a run that stopped before its manifest leaves. Absent where not read.
  start?: RunStart | null | Unreadable;
  failure?: RunFailure | null;
  death?: DiedRun | null;
  // Whether the cluster reports an active Job of the scan CronJob (null: could not be read), and when the page is
  // rendered: together they say whether a run with no manifest is still going.
  active?: boolean | null;
  now?: Date;
  // The self codes of this run's agents record; absent or null where none was read.
  agentCodes?: readonly string[] | null;
  // Whether the route found this run in the change checks' own history: a run whose manifest cannot be read is still
  // named for what it was.
  hourly?: boolean;
  // The history this run was found in, so the run it compared against is named by when it started, not by its id.
  runs?: readonly RunSummary[];
  ecs?: boolean;
  // This run is the install's first full scan and may still be running (first-scan.ts).
  firstRunning?: boolean;
  // True: the full scan used the scope approved at installation; null: when the first signature came could not be read.
  beforeSignature?: boolean | null;
  // The full scan ran after the first signature, under the signed watching scope.
  scopeSigned?: boolean;
}

// A run's name for a reader: what kind of run it was and when it started. The id is a support handle, shown under it.
function runName(input: RunPageInput, manifest: SnapshotManifest | null, started: string | undefined): string {
  const kind = input.hourly === true || manifest?.profile === "log" ? SCAN_KIND_WORDS.change : SCAN_KIND_WORDS.full;
  return started === undefined ? "Run with no recorded start" : `${kind} of ${utc(started)}`;
}

// A run with a start marker and no manifest that may still be going: inside the active deadline, and the cluster either
// reports a Job active or cannot be read.
function maybeRunning(input: RunPageInput, start: RunStart | null): boolean {
  if (start === null || input.now === undefined || input.active === false || input.death != null) return false;
  return Date.parse(start.started) + RUN_ACTIVE_DEADLINE_MS > input.now.getTime();
}

// A run with no manifest that is running: the cluster reports a Job active, or it is the first full scan and the cluster
// cannot be read.
function runningNow(input: RunPageInput, start: RunStart | null): boolean {
  return maybeRunning(input, start) && (input.active === true || input.firstRunning === true);
}

function stoppedSection(input: RunPageInput, start: RunStart | null, setAside: boolean): string {
  if (setAside) {
    return `<p class="warn">This scan stopped before it was recorded, so it is ignored as a baseline and raised a stopped-run finding on the next scan.</p>`;
  }
  if (start === null && input.death != null) {
    return `<p class="warn">${escHtml(runFailureWords(input.death))} The scan stopped before it wrote a start record.</p><p>${escHtml(RUN_FAILURE_NEXT)}</p>`;
  }
  const at = start === null ? "" : ` at ${escHtml(utc(start.started))}`;
  const host = scanHostWords(input.ecs === true);
  const pod = start?.pod_name === undefined ? "" : `, ${host.unit} <code>${escHtml(start.pod_name)}</code>`;
  const how = start === null ? "" : ` (${escHtml(start.trigger.replace("_", "-"))}${pod})`;
  if (start !== null && input.now !== undefined && runningNow(input, start)) {
    const span = spanWords(input.now.getTime() - Date.parse(start.started));
    const kind = input.firstRunning === true ? RUN_RUNNING_WORDS.first : start.trigger.replace("_", "-");
    return `<p>${escHtml(RUN_RUNNING_WORDS.page(utc(start.started), ` (${kind})`, span))}</p>`;
  }
  if (maybeRunning(input, start)) {
    return `<p>It started${at}${how}. ${escHtml(input.active === true ? host.active : host.unseen)}</p>`;
  }
  const cause = input.death == null ? "" : ` ${escHtml(runFailureWords(input.death))}`;
  return `<p class="warn">It started${at}${how} and stopped before it wrote its run summary: nothing it read was kept, nothing was delivered, it is not a baseline and the dead-man alarm did not count it.${cause}</p><p>${escHtml(RUN_FAILURE_NEXT)}</p>`;
}

function durationWords(started: string, finished: string): string {
  const startMs = Date.parse(started);
  const endMs = Date.parse(finished);
  if (!Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs < startMs) return "";
  const s = Math.floor(endMs / 1000) - Math.floor(startMs / 1000);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  const parts = [...(h > 0 ? [`${h} h`] : []), ...(m > 0 ? [`${m} min`] : []), ...(r > 0 || s === 0 ? [`${r} s`] : [])];
  return ` (${parts.join(" ")})`;
}

// A run's state in a pill, in words: the pill keeps the state's colour class, never its code.
function runStatePill(state: string): string {
  const word = runStateWord(state);
  return word === undefined ? statePill(state) : `<span class="state st-${escHtml(state)}">${escHtml(word)}</span>`;
}

// Why the run was marked down, in words: "Partly read: 4 of 397 reads did not complete." when its reads were the cause,
// each other note as a clause. The notes themselves sit in the fold under the coverage gaps. A scope the plan left out
// before any call is neither a read that failed nor one it tried, so it is in neither count.
function markedDown(board: DashboardInput, accountReads?: AccountReads | null): string {
  const notes = board.run.degraded_by;
  if (notes.length === 0) return "";
  const { tried, gaps, deniedAccounts, blockedScopes } = scanReadOf(board, accountReads);
  const collectPartial = notes.includes("COLLECT_PARTIAL");
  const rest = notes
    .filter((n) => !(n === "COLLECT_PARTIAL" && (gaps.length > 0 || deniedAccounts > 0)))
    .map(degradedWords);
  const lines = [
    ...(collectPartial && gaps.length > 0 ? [RUN_GAP_WORDS.partly_read(fmtInt(gaps.length), fmtInt(tried))] : []),
    ...(collectPartial && deniedAccounts > 0 ? [`${SCAN_READ_WORDS.blocked(deniedAccounts, blockedScopes)}.`] : []),
    ...(rest.length === 0 ? [] : [RUN_GAP_WORDS.marked_down([...new Set(rest)])]),
  ];
  return `<p${onlyLateSteps(notes) ? "" : ' class="warn"'}>${lines.map(escHtml).join(" ")}</p>`;
}

function actionLineHtml(a: GapAction): string {
  const link =
    a.href !== undefined && a.linkText !== undefined ? ` <a href="${escHtml(a.href)}">${escHtml(a.linkText)}</a>.` : "";
  return `<div class="gap-action muted">${escHtml(a.text)}${link}</div>`;
}

// The coverage lists use the same scan receipts as Settings.
function gapsHtml(
  board: DashboardInput,
  read: ScanRead,
  accountReads: AccountReads | null | undefined,
  hourly: boolean,
): { readonly html: string; readonly codes: readonly string[] } {
  const { gaps } = read;
  const names = accountNames(board);
  const denials = [...accountDenials(accountReads?.rows, board.coverage.receipts)].map(([account, count]) => {
    const name = names(account);
    const where = name === null ? RUN_GAP_WORDS.this_account : (name ?? account);
    return {
      what: "Account access",
      where,
      cluster: null,
      why: accountDenialWords(accountReads?.management_hub === true),
      reason: "AccessDenied",
      codes: `FAILED AccessDenied AssumeRole ${account}/global ×${count}`,
    } satisfies ReadGap;
  });
  const entries = [...denials, ...gaps];
  const notes = board.run.degraded_by;
  const place = (g: ReadGap): string =>
    `${escHtml(g.where)}${g.cluster === null ? "" : `, cluster ${untrustedHtml(g.cluster)}`}`;
  const line = (g: ReadGap): string => {
    const [head, tail] = RUN_GAP_WORDS.gap(g.what, g.where, g.why);
    const act = actionLineHtml(gapActionFor(g.reason, g));
    return `<li>${escHtml(head)}${g.cluster === null ? "" : `, cluster ${untrustedHtml(g.cluster)}`}${escHtml(tail)}${act}</li>`;
  };
  // One visible line per reason; the reads it names sit in a fold under it.
  const byWhy = new Map<string, ReadGap[]>();
  for (const gap of entries) {
    const group = byWhy.get(gap.why) ?? [];
    group.push(gap);
    byWhy.set(gap.why, group);
  }
  const kinds = [...byWhy.values()].map(([first, ...rest]) => {
    if (first === undefined) return "";
    if (rest.length === 0) return line(first);
    const all = [first, ...rest];
    const one = all.every((g) => g.what === first.what);
    const summary = one
      ? RUN_GAP_WORDS.grouped(first.what, first.why, all.length)
      : RUN_GAP_WORDS.grouped_why(first.why, all.length);
    const places = [...new Set(all.map((g) => (one ? place(g) : `${escHtml(g.what)} in ${place(g)}`)))].join(
      one ? ", " : "; ",
    );
    const act = actionLineHtml(gapActionFor(first.reason, first));
    return `<li><details class="fold"><summary>${escHtml(summary)}</summary><p>${places}</p></details>${act}</li>`;
  });
  for (const note of notes) {
    const act = stepBudgetAction(note);
    if (act !== null) {
      kinds.push(`<li>${escHtml(RUN_GAP_WORDS.marked_down([degradedWords(note)]))}${actionLineHtml(act)}</li>`);
    }
  }
  const list = kinds.length === 0 ? "" : `<ul class="gaps">${kinds.join("")}</ul>`;
  const allReceipts = scanReceipts(board);
  const skipped = hourly ? [] : describeReceipts(allReceipts.filter(plannedSkip), names, allReceipts);
  const leftOut =
    read.leftOut === 0
      ? ""
      : hourly
        ? `<p>${escHtml(RUN_GAP_WORDS.left_out)} (${fmtInt(read.leftOut)})</p>`
        : `<details class="fold"><summary>${escHtml(RUN_GAP_WORDS.left_out)} (${fmtInt(skipped.length)})</summary><ul class="gaps">${skipped.map(line).join("")}</ul></details>`;
  const codes = [...notes, ...entries.map((g) => g.codes), ...skipped.map((g) => g.codes)];
  return { html: `${list}${leftOut}`, codes };
}

// What the run found, from its own board through the read model Findings and Now count with; from its summary only
// when its board is not read or kept only its worst rows.
function found(r: RunSummary | null, board: DashboardInput | null, runId: string): string {
  const k = wholeCountsOf(board, runId);
  if (k !== null) {
    const own = k.own === 0 ? "" : ` <span class="muted">${escHtml(SCAN_COUNT_WORDS.own(k.own))}</span>`;
    const foundSentence = SCAN_COUNT_WORDS.found(k.found, k.changed, k.reopened, k.fixed);
    const after = SCAN_COUNT_WORDS.open_after(k.openBy.critical, k.openBy.high, k.unchecked, k.suppressed);
    return `<p><a href="/findings">${escHtml(foundSentence)}</a> ${escHtml(after)}${own}</p>`;
  }
  if (r === null) return '<p class="muted">The board\'s history does not carry this run.</p>';
  const c = { ...r.counts, ...r.counts.estate };
  const foundSentence = SCAN_COUNT_WORDS.found(c.new, c.changed, c.reopened, c.resolved);
  const after = SCAN_COUNT_WORDS.open_after(c.open_critical, c.open_high, c.unobserved, c.suppressed);
  return `<p><a href="/findings">${escHtml(foundSentence)}</a> ${escHtml(after)}</p>`;
}

function coverage(
  input: RunPageInput["input"],
  r: RunSummary | null,
  hourly = false,
  accountReads?: AccountReads | null,
  rules?: readonly RuleSummaryRule[] | null,
): { readonly html: string; readonly codes: readonly string[] } {
  if (input === "unreadable")
    return {
      html: '<p class="warn">This run\'s board input could not be read. The dashboard request failed. Check this scan in Runs.</p>',
      codes: [],
    };
  if (input === null) {
    return {
      html:
        r === null
          ? '<p class="muted">This run left no record of its coverage.</p>'
          : `<p>${escHtml(r.coverage_line)}</p>`,
      codes: [],
    };
  }
  const c = input.coverage;
  const scan = scanReadOf(input, accountReads);
  const { gaps, deniedAccounts, blockedScopes } = scan;
  const bad = gaps.length;
  const clusters =
    c.clusters_from_aws === undefined
      ? `${fmtInt(c.clusters[0])} of ${fmtInt(c.clusters[1])} clusters`
      : `${fmtInt(c.clusters_from_aws[0])} of ${fmtInt(c.clusters_from_aws[1])} clusters watched from AWS (Warden runs inside ${fmtInt(c.clusters[0])} of ${fmtInt(c.clusters[1])})`;
  const g = gapsHtml(input, scan, accountReads, hourly);
  // The link says "the latest run" on purpose: /clusters renders the current board, and this page may be a run from
  // weeks ago.
  // A full scan's read in the one sentence every page says it in; a change check keeps its own line.
  const read = hourly
    ? `${fmtInt(c.accounts[0])} of ${fmtInt(c.accounts[1])} accounts, ${fmtInt(c.regions[0])} of ${fmtInt(c.regions[1])} regions and ${fmtInt(c.collectors[0])} of ${fmtInt(c.collectors[1])} kinds of read; ${bad === 0 ? (deniedAccounts === 0 ? "every read completed" : "every attempted read completed") : `${plural(bad, "read")} did not complete`}.${deniedAccounts === 0 ? "" : ` ${escHtml(SCAN_READ_WORDS.blocked(deniedAccounts, blockedScopes))}.`}${Math.max(c.clusters[1], c.clusters_from_aws?.[1] ?? 0) === 0 ? "" : ` ${escHtml(RUN_GAP_WORDS.clusters_unread_check)}`}`
    : null;
  if (read === null) {
    // A full scan: the one sentence every page says, each thing it did not read once, then the clusters.
    const comp = completenessOf(input, { accountReads: accountReads ?? null, rules: rules ?? null });
    return {
      html: `${completenessHtml(comp, 0, true)}${ruleReadNotes(input)}<p>${escHtml(RUN_GAP_WORDS.clusters_line(clusters))}</p>${g.html}<p><a href="/clusters">Every cluster as the latest run left it</a></p>`,
      codes: g.codes,
    };
  }
  return {
    html: `<p>${read}</p>${g.html}<p><a href="/clusters">Every cluster as the latest run left it</a></p>`,
    codes: g.codes,
  };
}

function dedupeSupportCodes(codes: readonly string[]): string[] {
  const counts = new Map<string, number>();
  for (const c of codes) {
    counts.set(c, (counts.get(c) ?? 0) + 1);
  }
  return [...counts.entries()].map(([line, n]) => (n > 1 ? `${line} ×${n}` : line));
}

function modelNote(input: RunPageInput["input"], codes?: readonly string[] | null): string {
  // The agents' state in the one sentence Now, Agents and Settings say it in (model/live-state.ts), from this run's own
  // codes: never the digest's fine print, which names a narrative step, not the agents.
  const st = agentsStatusOf(true, { kind: "none", codes: codes ?? null });
  return st.kind === "no_model"
    ? `<p class="muted">${escHtml(`${NO_MODEL_GRANTED_WORDS.head}. ${NO_MODEL_GRANTED_WORDS.why} ${NO_MODEL_GRANTED_WORDS.how}`)}</p>`
    : input === null || input === "unreadable"
      ? ""
      : `<p class="muted">${escHtml(`${st.head}. ${st.line}`)}</p>`;
}

function model(r: RunSummary | null, note: string): string {
  if (r === null) return `<p class="muted">No model tally for this run.</p>${note}`;
  const m = r.model;
  return `<p>AI checks: ${fmtInt(m.asked)} asked, ${fmtInt(m.verified)} confirmed, ${fmtInt(m.disputed)} disputed and ${fmtInt(m.unsettled)} undecided, in ${plural(m.calls, "call")} costing ${fmtUsd(m.usd)}.</p>${note}`;
}

// The destinations this run actually had, named, or null when the record names none: the status alone then says what
// the record can say. 204 with the gate's tally is a notification that passed the gate with nothing in config.yaml to
// push it; 204 without one is a run with nothing to itemize, written and never gated; anything else is what refused.
export function destinationWords(p: PostRecord): string | null {
  const named = p.push?.configured ?? [];
  return named.length === 0 ? null : named.join(" and ");
}

const PUSH_WORDS = Object.freeze({
  none: "No record of alerts: the run sent none, or has not finished sending.",
  quiet:
    "This run had nothing to list, so it wrote its notification and sent none. Slack, webhooks and email are channels signed in Settings › Alerts, and what each was sent is in the run records. The run is on this page, on Findings and in the run records either way, and the silence alarm counts the run itself, not a message.",
});

function post(p: RunPageInput["post"], delivery?: RunPageInput["delivery"]): string {
  const notice = p === null || p === "unreadable" ? [] : noticeReceiptWords(p);
  const receipt = notice.map((line) => `<p>${escHtml(line)}</p>`).join("");
  const channels = deliveryReceiptWords(delivery)
    .map((line) => `<p>${escHtml(line)}</p>`)
    .join("");
  return `${receipt}${notice.length > 0 && p !== null && p !== "unreadable" && p.push_status === NOT_PUSHED ? "" : pushDetails(p)}${channels}`;
}

function pushDetails(p: RunPageInput["post"]): string {
  if (p === "unreadable")
    return '<p class="warn">The post record could not be read. The run result request failed. Reload Runs.</p>';
  if (p === null) return `<p>${escHtml(PUSH_WORDS.none)}</p>`;
  const tries = plural(p.attempts, "attempt");
  const named = destinationWords(p);
  if (p.push_status === 200) {
    const to = named === null ? "Sent" : `Sent to ${escHtml(named)}`;
    return `<p class="ok">${to} ${escHtml(utc(p.posted_at))} after ${tries}, in ${plural(p.payloads, "message")}.</p>`;
  }
  if (p.push_status === NOT_PUSHED && p.push === undefined) {
    // A quiet run: nothing to itemize, so the notification was written and no gate ran over it.
    return `<p>${escHtml(PUSH_WORDS.quiet)}</p>`;
  }
  if (p.push_status === NOT_PUSHED) {
    // Not a warning and not a failure. The record measures the run's own notification, not the signed channels the
    // courier sends to, so the sentence says what passed and where the rest is recorded.
    return `<p>${escHtml(ALERT_CELL_WORDS.notice_unread)}</p>`;
  }
  const who = named === null ? "The push destination" : escHtml(named);
  return `<p class="warn">${who} answered ${escHtml(typeof p.push_status === "number" ? `HTTP ${p.push_status}` : p.push_status)} at ${escHtml(utc(p.posted_at))} after ${tries}.</p>`;
}

// The run's manifest when it is not there to read: a run that wrote one says nothing more here.
function manifestNote(m: RunPageInput["manifest"]): string {
  if (m === "unreadable") return section("Run summary", `<p class="warn">${readFailures.manifest("incomplete")}</p>`);
  if (m === null) return section("Run summary", "<p>No run summary: the scan did not finish writing its record.</p>");
  return "";
}

// What the run ran on, in the open: the scanner image it executed in and the rules it applied, so a release that changed
// during a long scan is told apart from the one the scan ended on (Install › Version names the release now running).
function ranOn(m: SnapshotManifest, release: string | null): string {
  const unread = release === null ? `</p><p>${escHtml(RUN_GAP_WORDS.run_release_unread)}` : "";
  const image = m.image_digest.replace(/^sha256:/, "").slice(0, 12);
  return `<p>${escHtml(RUN_GAP_WORDS.ran_on(/^0+$/.test(m.image_digest.replace(/^sha256:/, "")) ? null : image, m.rulepack_version, release))}${unread} <a href="/install#version">${escHtml(RUN_GAP_WORDS.ran_on_link)}</a></p>`;
}

export function renderRun(input: RunPageInput): { title: string; body: string; found: boolean } {
  const { runId, summary } = input;
  const manifest = input.manifest === "unreadable" ? null : input.manifest;
  const board = input.input === "unreadable" ? null : input.input;
  const start = input.start === undefined || input.start === "unreadable" ? null : input.start;
  const failure = input.failure ?? null;
  const exists =
    input.death != null ||
    failure !== null ||
    summary !== null ||
    manifest !== null ||
    board !== null ||
    start !== null ||
    input.manifest === "unreadable" ||
    input.input === "unreadable";
  if (!exists) return { title: `Run ${runId}`, body: "", found: false };
  // Its own objects say COMPLETE when it stopped after its manifest; the run that set it aside said otherwise, and that
  // is the later and the true word. A run with a marker and nothing else never wrote a state at all.
  const setAside = summary?.state === STOPPED_RUN_STATE;
  const markerOnly =
    failure === null &&
    manifest === null &&
    board === null &&
    summary === null &&
    (start !== null || input.death != null);
  const stopped = setAside || markerOnly;
  const running = markerOnly && runningNow(input, start);
  const markerState = running ? "RUNNING" : maybeRunning(input, start) ? "UNFINISHED" : STOPPED_RUN_STATE;
  const state =
    failure !== null
      ? "FAILED"
      : setAside
        ? STOPPED_RUN_STATE
        : (manifest?.state ?? board?.run.state ?? summary?.state ?? (markerOnly ? markerState : "unknown"));
  const started =
    manifest?.started ??
    board?.run.started ??
    summary?.started ??
    start?.started ??
    input.death?.started ??
    (failure === null ? undefined : ulidTime(runId).toISOString());
  const finished = failure?.finished ?? board?.run.finished ?? manifest?.finished;
  const title = runName(input, manifest, started);
  const when =
    started === undefined
      ? ""
      : ` Started ${escHtml(finished === undefined ? utc(started) : isoSecondWords(started))}${finished === undefined ? "" : `, ended ${escHtml(isoSecondWords(finished))}${escHtml(durationWords(started, finished))}`}.`;
  const degraded = board === null ? "" : markedDown(board, input.accountReads);
  const cov = running
    ? { html: "", codes: [] as readonly string[] }
    : coverage(
        input.input,
        summary,
        input.hourly === true || manifest?.profile === "log",
        input.accountReads,
        input.rules,
      );
  const supportLines = dedupeSupportCodes(cov.codes);
  const supportPre = supportLines.length === 0 ? "" : `<pre class="mono">${supportLines.map(escHtml).join("\n")}</pre>`;
  const full = input.hourly === true && input.post !== "unreadable" ? input.post?.full_baseline : undefined;
  const held =
    full === undefined
      ? ""
      : `<p>${escHtml(HOURLY_WORDS.held_from(SCAN_KIND_WORDS.full))} ${runCell(full.run_id, full.started)}.</p>`;
  const baseline =
    held +
    (manifest === null || (full !== undefined && manifest.baseline_run_id === null)
      ? ""
      : baselineWords(manifest, input.runs ?? [], input.hourly === true));
  const fullBoard = input.fullBaselineBoard;
  const checkSummary =
    fullBoard != null && fullBoard.run.run_id === full?.run_id && started !== undefined
      ? scanComparison(fullBoard, { started, state, board })
      : "";
  const body = [
    `<p class="muted"><a href="/runs">Runs</a> / ${escHtml(title)}</p>`,
    `<h1>${escHtml(title)}</h1>`,
    `<p class="lede">${runStatePill(state)}${when}</p>`,
    input.checkLine ? `<p><a href="/install#needs">${escHtml(input.checkLine)}</a></p>` : "",
    input.beforeSignature === true
      ? `<p>${escHtml(RUN_BEFORE_SIGNATURE)}</p>`
      : input.beforeSignature === null
        ? `<p class="warn">${escHtml(RUN_SCOPE_UNREAD)}</p>`
        : input.scopeSigned === true
          ? `<p>${escHtml(RUN_SIGNED_SCOPE)}</p>`
          : "",
    degraded,
    manifest?.pager_subscriptions_lost === undefined
      ? ""
      : `<p class="warn">${escHtml(ALERT_DELIVERY_WORDS.pager_loss(manifest.pager_subscriptions_lost))}</p>`,
    failure !== null
      ? section(
          "What happened",
          `<p class="warn">${escHtml(runFailureWords(failure))} ${escHtml(RUN_FAILURE_NEXT)}</p>`,
        )
      : stopped
        ? section("What happened", stoppedSection(input, start, setAside))
        : "",
    markerOnly || (failure !== null && summary === null && board === null)
      ? ""
      : section("What it found", checkSummary + found(summary, board, runId)),
    // A run in progress has written none of these yet; its own sentence above says when they come.
    running ? "" : section("Coverage", cov.html),
    running || (input.installedScanner && !summary?.model.calls)
      ? ""
      : section(
          input.installedScanner ? RUN_AI_HISTORY : "Model",
          model(summary, input.installedScanner ? "" : modelNote(input.input, input.agentCodes)),
        ),
    running || markerOnly ? "" : section("Alerts", post(input.post, input.delivery)),
    running || failure !== null ? "" : manifestNote(input.manifest),
    manifest === null ? "" : section("Provenance", `${ranOn(manifest, input.release ?? null)}${baseline}`),
    // One support fold for the whole run page: run id, image/rules/policy, and deduplicated gap codes.
    `<details class="fold" id="run-codes"><summary>${escHtml(RUN_GAP_WORDS.codes_summary)}</summary><p class="muted">Run id <code>${escHtml(runId)}</code></p>${
      running && start?.pod_name !== undefined
        ? `<p class="muted">${escHtml(scanHostWords(input.ecs === true).label)} <code>${escHtml(start.pod_name)}</code></p>`
        : ""
    }${input.death == null ? "" : `<p class="muted">Stop cause <code>${escHtml(input.death.cause)}</code></p>`}${
      manifest === null
        ? ""
        : `<p class="muted">Image <code>${escHtml(manifest.image_digest)}</code>, rules ${escHtml(manifest.rulepack_version)}, policy ${/^0+$/.test(manifest.policy_git_sha) ? "not recorded" : `<code>${escHtml(manifest.policy_git_sha.slice(0, 12))}</code>`}.</p>`
    }${supportPre}</details>`,
  ]
    .filter((p) => p !== "")
    .join("\n");
  return { title, body, found: true };
}
