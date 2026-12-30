import { EXPIRING_DAYS as LICENCE_EXPIRING_DAYS } from "../../authority/kernel/licstate.js";
import { unreadSentence } from "../../cluster/view.js";
import type { AccountReads } from "../../model/account-reads.js";
import type { SnapshotManifest } from "../../model/manifest.js";
import { escHtml } from "../../render/dashboard.js";
import type { DashboardHistory, DashboardInput } from "../../render/dashboard-types.js";
import { fmtInt, fmtUsd } from "../../render/layouts.js";
import { projectAccount } from "../../rules/evidence-view.js";
import { SELF_CODES, type SelfCode, selfCodeSpec } from "../../rules/selfcodes/index.js";
import { noticeBox, pageShellHeader, statusPill as renderStatusPill, statTile } from "../components.js";
import { firstScanDueWords, firstScanWaitWords } from "../first-scan.js";
import { firstRunWords, type ScheduleRead } from "../freshness.js";
import { discloseSentences } from "../html.js";
import { type Completeness, type CompletenessReads, lastFullWords } from "../model/completeness.js";
import { estateBoard, type OwnNote, ownCount } from "../model/own-health.js";
import { isPassThrough, providerName } from "../model/provenance.js";
import { type CoverageFact, coverageFactOf, type LiveLagFact, type ReadFailureSummary } from "../model/read-model.js";
import {
  compareWorstFirst,
  type HourlyRead,
  observedFindingsOf,
  type RunOpen,
  runOpenOf,
  type ScanCounts,
  scanCountsOf,
} from "../model/scan-counts.js";
import { conciseScanRead, scanSpanWords } from "../model/scan-read.js";
import { severityBadge } from "../severity.js";
import { COMPLETENESS_WORDS } from "../words/completeness.js";
import { OVERVIEW_WORDS } from "../words/overview.js";
import { PROVENANCE_WORDS } from "../words/provenance.js";
import { CHANGE_CHECK_ROW_WORDS } from "../words/read-failures.js";
import { BOOK_WORDS } from "../words/rules.js";
import { SCAN_COUNT_WORDS } from "../words/scan-counts.js";
import { SCAN_READ_WORDS } from "../words/scan-read.js";
import { START_WORDS } from "../words/start.js";
import { runStateWord } from "../words/status.js";
import { isoDateTimeWords, isoDateWords } from "../words/when.js";
import { accountReadDiagnoses } from "./account-read-diagnoses.js";
import {
  findingsHref,
  freshSince,
  isOpen,
  NO_FILTERS,
  needsWork,
  plural,
  raisedSince,
  regionalProblemKey,
  SEVERITIES,
} from "./findings.js";
import { problemFindingsHref } from "./findings-links.js";

type BoardFinding = DashboardInput["findings"][number];

// The Overview: what is open, what needs a look, whether things are getting better, and how much of
// the estate the last run could see.

// A run's degradation in words, never its code. The commonest has its own sentence; any other known code uses its
// catalogue title; an unknown one says only that a step did not finish.
const DEGRADED_WORDS: Readonly<Record<string, string>> = Object.freeze({
  LLM_UNAVAILABLE: "the agents could not reach Bedrock; rules ran",
  AGENT_BUDGET_REACHED: "the agents' budget for the day was spent; rules ran",
});
export function degradedWords(code: string): string {
  const own = DEGRADED_WORDS[code];
  if (own !== undefined) return own;
  if (Object.hasOwn(SELF_CODES, code)) {
    const t = selfCodeSpec(code as SelfCode).title;
    return `${t.charAt(0).toLowerCase()}${t.slice(1)}`;
  }
  return "a step of the scan did not finish";
}

export const LOOK_ROWS = 10;
export const OVERVIEW_TREND_RUNS = 30;

type RunSummary = DashboardHistory["runs"][number];

export interface OverviewInput {
  installedScanner?: true;
  boardWarning?: string;
  boardFailed?: boolean;
  hourlyFailure?: string | ReadFailureSummary;
  liveLag?: LiveLagFact | null;
  boardStatus?: string;
  board: DashboardInput | null;
  hourly?: HourlyRead | null;
  criticalCases?: number | null;
  ownNotes?: readonly OwnNote[];
  checkLine?: string;
  manifest: SnapshotManifest | null;
  now: Date;
  // The next scheduled run in words, as the status bar computed it; null when the schedule could not be read. Only the
  // first-board screen spends it, and it says which of the two it got.
  nextAt?: string | null;
  firstRunning?: string;
  firstDue?: number | undefined;
  // How the CronJob read went. `nextAt` alone cannot tell a suspended schedule from a missing CronJob from a failed
  // read, and this screen's whole job in that window is to say which it is. Absent, the read is treated as one that
  // failed — the only honest reading of a caller that did not say.
  schedule?: ScheduleRead;
  // The three spend caps from config.yaml, for the card below. Absent = the caller did not say, and the card is not
  // rendered at all rather than shown against caps nobody supplied.
  spend?: SpendCaps;
  // the health headline under "What needs a look".
  licenceUnread?: boolean;
  healthLines?: readonly string[];
  // What the completeness model reads beside the board: the account read, and the places Warden could not list its own
  // resources in.
  reads?: CompletenessReads;
  // The licence's end, when the console's fold read one.
  licence?: LicenceEnd | null;
  // What the install costs a month at list price, from the footprint; null when not read.
  installCost?: { usd: number; basis: string } | null;
}

export interface LicenceEnd {
  readonly ends: string;
  readonly days_left: number;
}

export interface SpendCaps {
  run_usd: number;
  day_usd: number;
  model_enabled: boolean;
  /** The one ceiling Settings › Agents states: the day's work, Chat and the urgent reserve together; absent, not said. */
  all_usd?: number;
}

function section(title: string, body: string, span?: 4 | 6 | 8 | 12): string {
  const cls = span === undefined ? "card" : `card span-${span}`;
  return `<section class="${cls}"><h2>${escHtml(title)}</h2>${body}</section>`;
}

function headline(board: DashboardInput): string {
  const c = scanCountsOf(board);
  if (c.open === 0) return "Nothing is open.";
  if (c.provider === 0)
    return `${plural(c.open, "finding is", "findings are")} open: ${fmtInt(c.openBy.critical)} critical and ${fmtInt(c.openBy.high)} high.`;
  const apart = PROVENANCE_WORDS.provider_alerts(c.provider, c.providerBy.critical, providerName(board.findings));
  return `${plural(c.open - c.provider, "finding is", "findings are")} open: ${fmtInt(c.wardenBy.critical)} critical and ${fmtInt(c.wardenBy.high)} high ${PROVENANCE_WORDS.found_by_warden}. ${apart}`;
}

function stat(href: string, n: number, label: string, cls = ""): string {
  return statTile({
    href,
    valueHtml: fmtInt(n),
    label,
    ...(cls === "" ? {} : { valueClass: cls }),
  });
}

function openCounts(board: DashboardInput): string {
  const estate = estateBoard(board);
  const counted = scanCountsOf(estate);
  // With the provider's alerts on the board, each tile counts Warden's own and opens exactly those rows; the alerts
  // take a tile of their own (console/model/provenance.ts).
  const apart = counted.provider > 0;
  const source = apart ? { source: "warden" as const } : {};
  const by = apart ? counted.wardenBy : counted.openBy;
  const cards = SEVERITIES.map((sev) =>
    stat(
      findingsHref({ ...NO_FILTERS, ...source, state: "open", sev, handled: "no" }),
      by[sev] -
        estate.findings.filter((f) => f.severity === sev && isOpen(f) && !needsWork(f) && (!apart || !isPassThrough(f)))
          .length,
      `open ${sev}`,
      `sev-${sev}`,
    ),
  );
  if (apart)
    cards.push(
      stat(
        findingsHref({ ...NO_FILTERS, source: "provider", state: "open" }),
        counted.provider,
        `${providerName(estate.findings)} alerts to triage`,
      ),
    );
  // Open, and already dealt with: a quarantine inside its watch, an identity kept idle by design.
  const parked = estate.findings.filter((f) => isOpen(f) && !needsWork(f)).length;
  if (parked > 0) {
    cards.push(stat(findingsHref({ ...NO_FILTERS, state: "open", handled: "yes" }), parked, "already handled"));
  }
  // The same count Runs, Findings and the board state: the card's number is the rows its link opens.
  cards.push(
    stat(
      findingsHref({ ...NO_FILTERS, state: "unobserved" }),
      counted.unchecked,
      counted.first ? "undecided" : "not re-checked",
    ),
  );
  cards.push(stat(findingsHref({ ...NO_FILTERS, state: "suppressed" }), counted.suppressed, "suppressed"));
  return `<div class="kpis" aria-label="Open findings by severity">${cards.join("")}</div>`;
}

// One bar, the open findings split by severity, with the count under each segment. The tiles above give the same
// numbers as links; this gives the proportion, which a row of equal-sized tiles cannot. Each segment is filled in its
// severity's colour (css.ts .sevbar), and its width is its share of the open findings.
function severityShare(board: DashboardInput): string {
  const c = scanCountsOf(board);
  // Warden's own findings only: the provider's alerts have their own tile and the lede names them apart.
  const total = c.open - c.provider;
  const counts = SEVERITIES.map((sev) => ({ sev, n: c.wardenBy[sev] }));
  // Drawn as SVG so the segment widths are attributes: the page admits no inline style.
  let at = 0;
  const segs = counts
    .filter((x) => x.n > 0)
    .map((x) => {
      const w = (x.n / total) * 1000;
      const seg = `<rect class="sev-${x.sev}" x="${at.toFixed(1)}" y="0" width="${Math.max(1, w - 4).toFixed(1)}" height="12"><title>${escHtml(`${fmtInt(x.n)} ${x.sev}`)}</title></rect>`;
      at += w;
      return seg;
    })
    .join("");
  const bar =
    total === 0
      ? ""
      : `<svg class="sevbar" role="img" aria-label="${escHtml(counts.map((x) => `${fmtInt(x.n)} ${x.sev}`).join(", "))}" viewBox="0 0 1000 12" preserveAspectRatio="none">${segs}</svg>`;
  const key = `<div class="sevkey">${counts.map((x) => `<div class="sevkey-${x.sev}"><b>${fmtInt(x.n)}</b>${escHtml(x.sev)}</div>`).join("")}</div>`;
  const lead = total === 0 ? "<p>Nothing is open.</p>" : `<p>${plural(total, "open finding")} about your accounts.</p>`;
  return section("Open by severity", `${lead}${bar}${key}`, 4);
}

function statusPill(board: DashboardInput, c: Completeness): string {
  const state = board.run.state;
  // A scan that finished says whether it read everything, in the words every page uses for it.
  if (state === "COMPLETE" || state === "OK") return renderStatusPill(c.word, c.whole ? "ok" : "warn");
  const tone = state === "FAILED" ? "bad" : "warn";
  // The run's state in the one word Runs and the rail use for it; the read detail sits beside it in the lede.
  return renderStatusPill(runStateWord(state) ?? state.toLowerCase(), tone);
}

/** One problem: the open rows that say the same thing (one rule, one title), counted once, worst first. */
export interface Problem {
  readonly rule: string;
  readonly title: string;
  readonly severity: BoardFinding["severity"];
  readonly rows: number;
  readonly regions: number;
  readonly first: BoardFinding;
}

/** The open rows grouped into distinct problems, worst first: ten copies of one cause are one line. */
export function problemsOf(board: DashboardInput): Problem[] {
  const by = new Map<string, { rows: BoardFinding[] }>();
  for (const f of estateBoard(board).findings.filter(needsWork).sort(compareWorstFirst)) {
    const key = regionalProblemKey(f) ?? `${f.rule_id}\u0000${f.title}`;
    const g = by.get(key) ?? { rows: [] };
    g.rows.push(f);
    by.set(key, g);
  }
  return [...by.values()].map(({ rows }) => {
    const first = rows[0] as BoardFinding;
    const regions = new Set(rows.flatMap((f) => (f.region === undefined || f.region === "global" ? [] : [f.region])));
    return {
      rule: first.rule_id,
      title: first.title,
      severity: first.severity,
      rows: rows.length,
      regions: regions.size,
      first,
    };
  });
}

function problemCount(p: Problem): string {
  if (p.rows === 1) return "";
  return p.regions === p.rows
    ? `${plural(p.rows, "region")} · ${plural(p.rows, "finding")}`
    : plural(p.rows, "finding");
}

function problemRow(p: Problem, board: DashboardInput): string {
  const regional = regionalProblemKey(p.first) !== null;
  const acct = regional ? p.first.account.id : null;
  const openForRule = estateBoard(board).findings.filter(
    (f) => isOpen(f) && f.rule_id === p.rule && (acct === null || projectAccount(f).id === acct),
  );
  const exactRuleMatch = openForRule.length === p.rows && openForRule.every((f) => f.title === p.title && needsWork(f));
  const href = problemFindingsHref({ ...p, regional }, exactRuleMatch);
  const count = problemCount(p);
  return `<li class="group-row">${severityBadge(p.severity)}<a href="${escHtml(href)}">${escHtml(p.title)}</a><span class="cnt">${escHtml(count)}</span></li>`;
}

function needsLook(
  board: DashboardInput,
  scan: ScanCounts,
  criticalCases: number,
  healthLines: readonly string[] = [],
  checked: { fresh: number; raised: number } = { fresh: 0, raised: 0 },
): string {
  const counted = scanCountsOf(board);
  const health = healthLines
    .map((l, i) =>
      i === 0
        ? `<p class="health-headline">${escHtml(l)} <a href="/install#needs">${escHtml(OVERVIEW_WORDS.needs_link)}</a></p>`
        : `<p class="health-headline">${escHtml(l)}</p>`,
    )
    .join("");
  // Three different counts, each under its own section heading: cases, the full scan's list, and change checks.
  const W = OVERVIEW_WORDS.count_labels;
  const cases =
    criticalCases > 0
      ? `<h3>${escHtml(W.cases)}</h3><p><a href="/cases">${escHtml(plural(criticalCases, "open critical case"))}</a></p>`
      : "";
  const checks =
    checked.fresh + checked.raised === 0
      ? ""
      : `<h3>${escHtml(W.checks)}</h3><p>${escHtml(W.checks_found(checked.fresh, checked.raised))} <a href="/findings">${escHtml(W.checks_link)}</a></p>`;
  const since = `${cases}<h3>${escHtml(W.scan)}</h3><p>${escHtml(sinceWords(scan))}</p>${checks}`;
  if (counted.open === 0) {
    return section("What needs a look", `${health}${since}<p>${escHtml(OVERVIEW_WORDS.nothing_open)}</p>`);
  }
  const problems = problemsOf(board);
  const rows = problems.slice(0, LOOK_ROWS);
  const more = `<p class="more"><a href="${escHtml(findingsHref({ ...NO_FILTERS, state: "open", handled: "no" }))}">${escHtml(OVERVIEW_WORDS.see_all(counted.open))}</a></p>`;
  const lead = OVERVIEW_WORDS.worst(
    rows.length,
    problems.length,
    problems.reduce((n, p) => n + p.rows, 0),
  );
  return section(
    "What needs a look",
    `${health}${since}<p>${escHtml(lead)}</p><ol class="groups problems" aria-label="The worst open problems">${rows.map((p) => problemRow(p, board)).join("")}</ol>${more}`,
  );
}

/** What changed: on the first full scan every row is new; after it, what is new, changed, back or fixed. */
export function sinceWords(c: ScanCounts): string {
  if (c.first) return OVERVIEW_WORDS.first_run(c.found);
  return OVERVIEW_WORDS.since(c.found, c.changed + c.reopened, c.fixed);
}

// Every decision expires, and when one lapses the finding comes back at full severity on the next run.
export const EXPIRING_DAYS = 30;
const DAY = 24 * 3600 * 1000;

function ownerLocal(owner: string): string {
  const local = owner.split("@")[0] ?? "";
  return local.length > 0 ? local : "unknown";
}

// The board's own list: signed kernel exceptions, renewed under Settings, Exceptions.
function expiringSuppressions(board: DashboardInput): string[] {
  return board.suppressions_expiring
    .filter((s) => !s.id.startsWith("D-"))
    .sort((a, b) => a.days_left - b.days_left)
    .map(
      (s) =>
        `<li><code>${escHtml(s.id)}</code> (${escHtml(s.rule_id)}, signed by ${escHtml(ownerLocal(s.owner))}) — ${fmtInt(s.days_left)} ${s.days_left === 1 ? "day" : "days"} left · <a href="/settings#exceptions">Renew</a></li>`,
    );
}

function expiringSection(
  board: DashboardInput | null,
  span?: 4 | 6 | 8 | 12,
  licence: LicenceEnd | null = null,
  licenceUnread = false,
): string {
  const signed = board === null ? [] : expiringSuppressions(board);
  const lic =
    licence === null || licence.days_left > LICENCE_EXPIRING_DAYS
      ? ""
      : `<p><b>${escHtml(OVERVIEW_WORDS.licence_ends(licence.days_left, isoDateWords(licence.ends)))}</b> <a href="/settings#licence">${escHtml(OVERVIEW_WORDS.licence_link)}</a></p>`;
  if (signed.length === 0 && lic !== "") {
    return section(`Expiring within ${EXPIRING_DAYS} days`, lic, span);
  }
  if (board === null) return "";
  if (signed.length === 0 && licenceUnread) return "";
  if (signed.length === 0) {
    return section(
      `Expiring within ${EXPIRING_DAYS} days`,
      `<p>Nothing expires within ${EXPIRING_DAYS} days.</p>`,
      span,
    );
  }
  const parts: string[] = [lic];
  parts.push(
    `<p>When one of these lapses, the finding it holds comes back at full severity on the next run. Renew it before it does, or let it lapse on purpose.</p>`,
  );
  parts.push(
    `<h3>Suppressions and class passes</h3><ul>${signed.join("")}</ul><p class="muted">A renewal is a new signature, offered 14 days before the end.</p>`,
  );
  return section(`Expiring within ${EXPIRING_DAYS} days`, parts.join(""), span);
}

export const SPEND_WINDOWS = [7, 30] as const;

function withinDays(runs: readonly RunSummary[], days: number, now: Date): RunSummary[] {
  const since = now.getTime() - days * DAY;
  return runs.filter((r) => {
    const t = Date.parse(r.started);
    return Number.isFinite(t) && t >= since;
  });
}

function usd(runs: readonly RunSummary[]): number {
  return runs.reduce((n, r) => n + r.model.usd, 0);
}

// Runs grouped by their UTC date, so a day with two runs is judged against the day cap as one day.
function dearestDay(runs: readonly RunSummary[]): { date: string; usd: number } | null {
  const byDay = new Map<string, number>();
  for (const r of runs) {
    const day = r.started.slice(0, 10);
    byDay.set(day, (byDay.get(day) ?? 0) + r.model.usd);
  }
  let worst: { date: string; usd: number } | null = null;
  for (const [date, total] of byDay) {
    if (worst === null || total > worst.usd) worst = { date, usd: total };
  }
  return worst;
}

function against(n: number, cap: number, label: string): string {
  const over = n > cap;
  return statTile({
    valueHtml: `${escHtml(fmtUsd(n))}<span class="muted"> of ${escHtml(fmtUsd(cap))}</span>`,
    label,
    ...(over ? { valueClass: "sev-high" } : {}),
  });
}

function installCostSection(input: OverviewInput): string {
  const cost = input.installCost;
  if (cost == null) return "";
  return section(
    "Running costs",
    `<p>${escHtml(OVERVIEW_WORDS.install_usd(fmtUsd(cost.usd)))} <a href="/install#footprint">${escHtml(OVERVIEW_WORDS.footprint_link)}</a></p>${discloseSentences(cost.basis, "Pricing assumptions", { className: "muted" })}`,
  );
}

function spendSection(input: OverviewInput, board: DashboardInput): string {
  const caps = input.spend;
  if (caps === undefined) return "";
  const runs = board.history.runs;
  if (runs.length === 0) {
    return section("AI model spend", "<p>No run has recorded a model cost yet.</p>");
  }
  const windows = SPEND_WINDOWS.map((days) => {
    const inWindow = withinDays(runs, days, input.now);
    return statTile({
      valueHtml: escHtml(fmtUsd(usd(inWindow))),
      label: `last ${days} days (${plural(inWindow.length, "run")})`,
    });
  }).join("");
  const month = withinDays(runs, 30, input.now);
  const dearestRun = month.reduce<RunSummary | null>(
    (worst, r) => (worst === null || r.model.usd > worst.model.usd ? r : worst),
    null,
  );
  const day = dearestDay(month);
  const caps_cards = [
    dearestRun === null ? "" : against(dearestRun.model.usd, caps.run_usd, "most expensive run in 30 days"),
    day === null ? "" : against(day.usd, caps.day_usd, `most expensive day in 30 days (${isoDateWords(day.date)})`),
  ].join("");
  const off = caps.model_enabled
    ? ""
    : '<p class="muted">The model layer is off, so every figure above is what the runs cost while it was on.</p>';
  const aws =
    input.installCost == null
      ? ""
      : `<p>${escHtml(OVERVIEW_WORDS.install_usd(fmtUsd(input.installCost.usd)))} <a href="/install#footprint">${escHtml(OVERVIEW_WORDS.footprint_link)}</a></p>${discloseSentences(input.installCost.basis, "Pricing assumptions", { className: "muted" })}`;
  return section(
    "AI model spend",
    `<p class="muted">${escHtml(OVERVIEW_WORDS.spend_what)}</p><div class="kpis" aria-label="AI model spend">${windows}${caps_cards}</div>${off}<p class="muted">${escHtml(OVERVIEW_WORDS.caps(fmtUsd(caps.run_usd), fmtUsd(caps.day_usd), caps.all_usd === undefined ? null : fmtUsd(caps.all_usd)))} <a href="/runs">Every run's cost is on Runs</a>.</p>${aws}`,
  );
}

// The trend: one bar per run, at one fixed height whatever the number of runs (css.ts .trend-chart). The bars are
// drawn in a box that stretches to the card's width; the labels are text beside it, so they never stretch with it.
const PLOT_W = 600;
const PLOT_H = 120;

function chart(runs: readonly RunSummary[], board: DashboardInput): string {
  const open = runs.map((r) => runOpenOf(r, board));
  const max = Math.max(1, ...open.map((o) => o.critical + o.high));
  const slot = PLOT_W / runs.length;
  const bar = Math.min(28, Math.max(2, slot * 0.7));
  const bars = runs
    .map((r, i) => {
      const o = open[i] as RunOpen;
      const x = i * slot + (slot - bar) / 2;
      const crit = (o.critical / max) * PLOT_H;
      const high = (o.high / max) * PLOT_H;
      const label = `${isoDateWords(r.started)}: ${fmtInt(o.critical)} critical and ${fmtInt(o.high)} high open`;
      const highRect =
        high === 0
          ? ""
          : `<rect class="bar-high" x="${x.toFixed(1)}" y="${(PLOT_H - high).toFixed(1)}" width="${bar.toFixed(1)}" height="${high.toFixed(1)}"/>`;
      const critRect =
        crit === 0
          ? ""
          : `<rect class="bar-critical" x="${x.toFixed(1)}" y="${(PLOT_H - high - crit).toFixed(1)}" width="${bar.toFixed(1)}" height="${crit.toFixed(1)}"/>`;
      return `<g><title>${escHtml(label)}</title>${highRect}${critRect}</g>`;
    })
    .join("");
  const first = runs[0];
  const last = runs.at(-1);
  const ends =
    first === undefined || last === undefined
      ? ""
      : `<div class="trend-ends"><span>${escHtml(isoDateWords(first.started))}</span><span>${escHtml(isoDateWords(last.started))}</span></div>`;
  return `<div class="legend"><span class="sev-critical">critical</span><span class="sev-high">high</span><span class="trend-max">${escHtml(OVERVIEW_WORDS.trend_max(max))}</span></div><div class="chart trend-chart"><svg role="img" aria-label="Open critical and high findings, one bar per run, oldest first" viewBox="0 0 ${PLOT_W} ${PLOT_H}" preserveAspectRatio="none"><line class="axis" x1="0" y1="${PLOT_H - 0.5}" x2="${PLOT_W}" y2="${PLOT_H - 0.5}"/>${bars}</svg></div>${ends}`;
}

function trend(board: DashboardInput, input: OverviewInput): string {
  const runs = board.history.runs.slice(-OVERVIEW_TREND_RUNS);
  const first = runs[0];
  const last = runs.at(-1);
  if (first === undefined || last === undefined) return section("Trend", `<p>${OVERVIEW_WORDS.no_runs}</p>`, 8);
  // The runs recorded one total each, the provider's alerts in it: said under the chart, never left to be read as
  // the tiles' Warden-own count.
  const population = `<p class="muted" data-trend-population>${escHtml(OVERVIEW_WORDS.trend_population(providerName(board.findings)))}</p>`;
  if (runs.length === 1) {
    // The first run: no line to draw yet. Its numbers, and when the trend starts.
    const o = runOpenOf(last, board);
    const next = input.nextAt === undefined || input.nextAt === null ? null : input.nextAt;
    return section(
      "Trend",
      `<div class="trend-first"><div><span class="n sev-critical">${fmtInt(o.critical)}</span><span class="l">critical open</span></div><div><span class="n sev-high">${fmtInt(o.high)}</span><span class="l">high open</span></div></div><p>${escHtml(OVERVIEW_WORDS.trend_first(isoDateWords(last.started), next))}</p>${population}<p><a href="/runs">See every run</a></p>`,
      8,
    );
  }
  const a = runOpenOf(first, board);
  const b = runOpenOf(last, board);
  const mixed = runs.some((r) => !runOpenOf(r, board).estate);
  const sentence = OVERVIEW_WORDS.trend(
    a.critical + a.high,
    isoDateWords(first.started),
    b.critical + b.high,
    isoDateWords(last.started),
    runs.length,
  );
  const note = mixed ? `<p class="muted">${escHtml(OVERVIEW_WORDS.trend_mixed)}</p>` : "";
  return section(
    "Trend",
    `<p>${escHtml(sentence)}</p>${chart(runs, board)}${note}${population}<p><a href="/runs">See every run</a></p>`,
    8,
  );
}

function ratio(label: string, [n, m]: readonly [number, number]): string {
  return statTile({
    valueHtml: `${fmtInt(n)}<span class="muted"> of ${fmtInt(m)}</span>`,
    label,
  });
}

function accountsTile(c: Completeness, [n, m]: readonly [number, number]): string {
  if (c.accountsListed) return ratio("accounts", [n, m]);
  return statTile({
    valueHtml: `${fmtInt(n)}<span class="muted"> watched</span>`,
    label: `${n === 1 ? "account" : "accounts"}; ${COMPLETENESS_WORDS.accountsFloor}`,
  });
}

/** The scan's read, as every page says it: one sentence, each gap once with its link, the notes, and the last full read. */
/** `onRunPage`: drawn on the scan's own page, which lists its reads itself, so it links to no run page. */
export function completenessHtml(c: Completeness, unchecked = 0, onRunPage = false, first = false): string {
  const gaps =
    c.extra.length === 0 || (!onRunPage && c.gaps.length > 3)
      ? ""
      : `<ul class="read-gaps">${c.extra.map((g) => `<li>${escHtml(g.what)} <a href="${escHtml(g.href)}">${escHtml(COMPLETENESS_WORDS.link)}</a></li>`).join("")}</ul>`;
  const reads =
    (c.gaps.length === c.extra.length && c.gaps.length <= 3) || onRunPage
      ? ""
      : `<p><a href="/runs/${encodeURIComponent(c.run_id)}">${escHtml(OVERVIEW_WORDS.reads_link)}</a></p>`;
  // A scope AWS does not offer is named by the read sentence itself (scan-read.ts), so the notes are not repeated here.
  const own =
    c.unlisted === null || c.unlisted === 0
      ? ""
      : `<p class="muted">${escHtml(COMPLETENESS_WORDS.unlisted(c.unlisted))} <a href="/install#footprint">${escHtml(OVERVIEW_WORDS.footprint_link)}</a></p>`;
  const stale =
    unchecked === 0
      ? ""
      : `<p class="muted" data-undecided-link><a href="${escHtml(findingsHref({ ...NO_FILTERS, state: "unobserved" }))}">${escHtml(first ? `${BOOK_WORDS.findings_undecided(unchecked)}.` : OVERVIEW_WORDS.unchecked(unchecked))}</a></p>`;
  const summary = c.gaps.length > 3 ? `${c.scan} · ${conciseScanRead(c)}.` : c.sentence;
  const basis = c.tried === 0 ? "" : `<p class="muted" data-read-basis>${escHtml(SCAN_READ_WORDS.basis)}</p>`;
  return `<p>${escHtml(summary)}</p>${gaps}${reads}${stale}<p class="last-full">${escHtml(lastFullWords(c))}</p>${own}${basis}`;
}

function coverage(board: DashboardInput, covFact: CoverageFact, reads: AccountReads | null | undefined): string {
  const c = covFact.completeness;
  // How many clusters Warden does not run inside, said out loud on the first screen, from the ratio the digest
  // computed — never from a second count here.
  const unread = unreadSentence(
    covFact.clusters[1] - covFact.clusters[0],
    covFact.clusters[1],
    covFact.clustersFromAws?.[0],
  );
  const clusters =
    unread === undefined
      ? `<p>Warden runs inside ${fmtInt(covFact.clusters[0])} of ${plural(covFact.clusters[1], "cluster")} it can see. <a href="/clusters">The clusters</a></p>`
      : noticeBox({
          tone: "warn",
          messageHtml: escHtml(unread),
          next: { href: "/clusters", label: covFact.clusters[1] === 0 ? "The clusters screen" : "See which ones" },
          tag: "p",
        });
  const counted = scanCountsOf(board);
  const tiles = [
    ...(covFact.tried > 0 ? [ratio("reads", [covFact.made, covFact.tried])] : []),
    accountsTile(c, covFact.accounts),
    ratio("regions", covFact.regions),
    ...(covFact.clustersFromAws === undefined ? [] : [ratio("clusters watched from AWS", covFact.clustersFromAws)]),
    ratio("clusters with Warden's in-cluster reader", covFact.clusters),
    ratio("data sources", covFact.dataSources),
  ].join("");
  return section(
    "What the scan read",
    `<p class="read-status">${renderStatusPill(covFact.word, covFact.whole ? "ok" : "warn")}</p>${completenessHtml(c, counted.unchecked, false, counted.first)}${accountReadDiagnoses(board, reads)}<div class="kpis" aria-label="Scan coverage" data-coverage-reads="${covFact.made}/${covFact.tried}">${tiles}</div>${clusters}<p><a href="/coverage">See coverage by account and region</a></p>`,
  );
}

function hourlyFailureNotice(failure: string | ReadFailureSummary | undefined): string {
  if (failure === undefined) return "";
  if (typeof failure === "string") {
    return noticeBox({
      tone: "warn",
      heading: CHANGE_CHECK_ROW_WORDS.readFailedHeading,
      messageHtml: escHtml(failure),
      attrs: " data-hourly-failed",
    });
  }
  return noticeBox({
    tone: "warn",
    heading: CHANGE_CHECK_ROW_WORDS.readFailedHeading,
    messageHtml: escHtml(`${failure.sentence} (${failure.cause})`),
    source: failure.label,
    time: isoDateTimeWords(failure.readAt),
    attrs: " data-hourly-failed",
  });
}

function liveLagNotice(lag: LiveLagFact | null | undefined): string {
  if (lag == null || lag.kind === "absent") return "";
  const body = `${lag.statusText}${lag.newestEventText === null ? "" : ` ${lag.newestEventText}.`}`;
  const attrs =
    ` data-live-lag="${escHtml(lag.kind)}"` +
    (lag.lagMinutes === null ? "" : ` data-live-lag-min="${lag.lagMinutes}"`) +
    (lag.asOf === null ? "" : ` data-live-lag-as-of="${escHtml(lag.asOf)}"`);
  if (lag.kind === "failed" || lag.behind) {
    return noticeBox({
      tone: "warn",
      messageHtml: escHtml(body),
      ...(lag.failure === undefined ? {} : { source: lag.failure.label, time: isoDateTimeWords(lag.failure.readAt) }),
      attrs,
    });
  }
  return `<p class="muted"${attrs}>${escHtml(body)}</p>`;
}

/** Warden's checks on itself: never in the counts above, named apart so nothing is hidden. */
function ownChecks(notes: readonly OwnNote[]): string {
  if (notes.length === 0) return "";
  const by = SEVERITIES.flatMap((sev) => {
    const n = notes.filter((row) => row.severity === sev).length;
    return n === 0 ? [] : [`${fmtInt(n)} ${sev}`];
  });
  return `<p class="own-checks">${escHtml(OVERVIEW_WORDS.own(notes.length, by))} <a href="/install#own-checks">${escHtml(OVERVIEW_WORDS.own_link)}</a></p>`;
}

export function renderOverview(input: OverviewInput): { title: string; body: string } {
  // The estate's view: Warden's checks on itself are never in its rows or counts (model/own-health.ts).
  const board = input.boardFailed || input.board === null ? null : estateBoard(input.board);
  if (board === null) {
    const warning = input.boardWarning ?? "";
    const independent = input.boardFailed
      ? (input.healthLines ?? []).map((line) => `<p>${escHtml(line)}</p>`).join("") +
        (input.criticalCases != null
          ? `<p><a href="/cases">${plural(input.criticalCases, "open critical case")}</a></p>`
          : "") +
        installCostSection(input) +
        expiringSection(null, 12, input.licence ?? null)
      : "";
    if (input.firstRunning !== undefined) {
      const running = firstScanWaitWords(
        { waiting: "running", since: input.firstRunning, ...(input.boardFailed ? { boardUnread: true } : {}) },
        input.now.getTime(),
      );
      const due = input.firstDue === undefined ? "" : ` ${firstScanDueWords(input.firstDue)}`;
      const next = input.nextAt == null ? "" : `<p>${escHtml(START_WORDS.next_after(input.nextAt))}</p>`;
      return {
        title: "Overview",
        body: `${pageShellHeader("Overview")}${warning}<div class="card"><p>${escHtml(running + due)}</p>${next}<p><a href="/runs">${escHtml(START_WORDS.see_scan)}</a></p></div>${independent}`,
      };
    }
    const schedule = input.schedule ?? { kind: "unreadable" as const, why: "read-failed" as const };
    const nextAt = input.nextAt ?? null;
    const next = firstRunWords(schedule, nextAt);
    if (input.boardStatus !== undefined || input.boardFailed) {
      return {
        title: "Overview",
        body: `${pageShellHeader("Overview")}${warning}<div class="card">${input.boardStatus === undefined ? "" : `<p>${escHtml(input.boardStatus)} <a href="/runs">Open Runs</a></p>`}<p>${escHtml(next)}</p></div>${independent}`,
      };
    }
    return {
      title: "Overview",
      body: `${pageShellHeader("Overview")}<div class="card"><p>${START_WORDS.noBoard}. The first one fills this page: what is open, what needs a look, and how much of your accounts it could read.</p><p>If you are still working through the install checklist, setup may still be running: continue on <a href="/install">Install</a>. ${escHtml(next)}</p></div>`,
    };
  }
  const degraded =
    board.run.degraded_by.length === 0
      ? ""
      : ` What was missing: ${[...new Set(board.run.degraded_by.map(degradedWords))].join("; ")}.`;
  const current = observedFindingsOf(board, input.hourly ?? null);
  const changeRead = input.hourly?.board?.run.finished;
  const hourlyFailureText =
    input.hourlyFailure === undefined
      ? undefined
      : typeof input.hourlyFailure === "string"
        ? input.hourlyFailure
        : input.hourlyFailure.sentence;
  const countSource =
    hourlyFailureText !== undefined
      ? ` ${hourlyFailureText}`
      : input.hourly?.unread === true
        ? ` ${SCAN_COUNT_WORDS.unread_change_check}`
        : current.since.length === 0 || changeRead === undefined
          ? ""
          : ` ${SCAN_COUNT_WORDS.includes_change_check(isoDateTimeWords(changeRead))}`;
  const covFact = coverageFactOf(board, input.reads ?? {});
  const c = covFact.completeness;
  const state = runStateWord(board.run.state);
  const lead = hourlyFailureText === undefined ? headline(current.board) : `Last full scan: ${headline(current.board)}`;
  const lede =
    `${lead} ${OVERVIEW_WORDS.scan_span(scanSpanWords(board))}${countSource} ${state === undefined || board.run.state === "COMPLETE" ? "" : board.run.state === "PARTIAL" ? OVERVIEW_WORDS.partial : `It is ${state}.`}${degraded}`.trim();
  // What matters first: what is open and the worst of it, then whether the scan read everything, then the trend.
  const body = [
    pageShellHeader("Overview", { pillHtml: statusPill(board, c), subtitle: lede }),
    hourlyFailureNotice(input.hourlyFailure),
    liveLagNotice(input.liveLag),
    openCounts(current.board),
    input.checkLine === undefined
      ? ownChecks(input.ownNotes ?? ownCount(board).notes)
      : input.checkLine
        ? `<p class="own-checks"><a href="/install#needs">${escHtml(OVERVIEW_WORDS.checks_link)}</a></p>`
        : "",
    input.checkLine !== undefined && input.ownNotes?.length
      ? `<details class="fold"><summary>Scan findings by severity</summary>${ownChecks(input.ownNotes)}</details>`
      : "",
    needsLook(current.board, scanCountsOf(board), input.criticalCases ?? 0, input.healthLines, {
      fresh: freshSince(board, current.since).length,
      raised: raisedSince(board, current.since).length,
    }),
    coverage(board, covFact, input.reads?.accountReads),
    `<div class="dash">${trend(board, input)}${severityShare(current.board)}</div>`,
    `<div class="dash">${expiringSection(board, 12, input.licence ?? null, input.licenceUnread)}</div>`,
    input.installedScanner ? installCostSection(input) : spendSection(input, board),
  ]
    .filter((p) => p !== "")
    .join("\n");
  return { title: "Overview", body: (input.boardWarning ?? "") + body };
}
