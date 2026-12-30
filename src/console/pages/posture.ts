import type { DashboardInput } from "../../render/dashboard-types.js";
import { escHtml } from "../../render/html-escape.js";
import { projectAccount, projectScope } from "../../rules/evidence-view.js";
import { renderStoredReadinessText } from "../../rules/posture/readiness.js";
import { agentStateWords } from "../agent-state.js";
import { noticeBox, pageShellHeader } from "../components.js";
import { swept } from "../finding-record.js";
import { messagePage } from "../html.js";
import { redirect } from "../http.js";
import { type LiveRead, readLive, snapOf } from "../live-read.js";
import { displayBoard } from "../model/board-read.js";
import {
  estateHtml,
  type HardenView,
  type LiveSnapshot,
  POSTURE_THEMES,
  type PostureStory,
  type PostureTheme,
  type Sentence,
  sentenceHtml,
  sentenceText,
} from "../model/cases.js";
import { providerName } from "../model/provenance.js";
import type { ConsoleFacts } from "../model/read-model.js";
import { listenerPolicyHref } from "../plan/listener-policy.js";
import { LISTENER_POLICY_ROUTE } from "../route-registry.js";
import type { ConsoleResponse, RequestContext } from "../types.js";
import { risksLinkWords } from "../words/harden.js";
import { HOURLY_WORDS } from "../words/hourly.js";
import {
  CHANGED_LEDE_HEAD,
  NO_RANKED_RISK,
  NO_WHY_TAIL,
  NOTHING_CHANGED,
  PQ_WORDS,
  RANK_WORDS as R,
  rankDetails,
  THEMES_LEDE,
} from "../words/posture.js";
import { CHANGE_CHECK_ROW_WORDS } from "../words/read-failures.js";
import { aboutOf, findingSays, nameOf, rowWhat } from "../words/row.js";
import { isoDateTimeWords, isoDateWords } from "../words/when.js";
import {
  type BoardFinding,
  boardAccounts,
  factsHtml,
  findingPath,
  gapWordsHtml,
  placesOf,
  rowFacts,
  together,
} from "./findings.js";
import { page } from "./ledger.js";
import { confidenceWhy, severityBadge, severityHtml } from "./severity.js";

// (item 4; A3.4): the Risks page, a ranked story and not a flat rule list.

/** The most story cards the page draws. The rest are counted in the themes and listed on Findings. */
export const TOP_STORIES = 5;

export const THEME_WORDS: Readonly<Record<PostureStory["theme"], string>> = {
  identity: "Identity",
  exposure: "Exposure",
  logging: "Logging and visibility",
  clusters: "Clusters",
  data: "Data",
};

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
const RES_HANDLE_RE = /\bres-[0-9a-zA-Z_-]{3,}\b/g;

/** Replace bare internal res- handles in owner-facing Risks text with readable resource wording. */
export function resolveResourceName(text: string, label = "the affected item"): string {
  return text
    .replace(/›\s*\(res-[0-9a-zA-Z_-]{3,}\)/g, "›")
    .replace(RES_HANDLE_RE, () => label)
    .replace(/\s{2,}/g, " ")
    .trim();
}

const S = (s: Sentence | null): string => (s === null ? "" : resolveResourceName(sentenceHtml(s)));
const anchor = (id: string) => id.replace("/", "-");

/** Code's order: the snapshot's rank, then the story id, so the input order never decides. */
export function rankedStories(s: Pick<LiveSnapshot, "posture">): PostureStory[] {
  return [...s.posture].sort(
    (a, b) => a.rank - b.rank || (a.story_id < b.story_id ? -1 : a.story_id > b.story_id ? 1 : 0),
  );
}

// An open attack case names one of the card's findings: the one rank factor a board without a scan ranking records.
function underAttack(s: Pick<LiveSnapshot, "cases">, p: PostureStory): boolean {
  const ids = new Set<string>(p.finding_ids);
  return s.cases.some((c) => c.status === "active_attack" && c.findings.some((id) => ids.has(id)));
}

/** One story card. */
export function storyCard(p: PostureStory, full = false, showWhy = true, attack = false): string {
  // The count is the findings the story names, and its link opens exactly those: a number with nothing behind it is
  // not drawn.
  const n = new Set(p.finding_ids).size;
  const closes = `Fixing it closes ${plural(n, "finding", "findings")}.`;
  const href = full ? `/findings?story=${encodeURIComponent(p.story_id)}` : `/posture#${escHtml(anchor(p.story_id))}`;
  // One count per card: the sentence says how many the fix closes; the link opens them without a second number.
  const drill = n === 0 ? "" : ` <a href="${escHtml(href)}">See them</a>`;
  const more = full
    ? `<p>${showWhy ? S(p.why) : escHtml((attack ? "Linked to an active attack case. " : "") + R.no_exposure)}</p>${n === 0 ? "" : `<p class="muted">${escHtml(closes)}${drill}</p>`}<p class="muted">${confidenceWhy(p.severity.confidence)}</p>`
    : drill === ""
      ? ""
      : `<p class="muted"><a href="${escHtml(href)}">${escHtml(`Fixing it closes ${plural(n, "finding", "findings")}`)}</a></p>`;
  return `<article class="story" id="${escHtml(anchor(p.story_id))}" data-key="${escHtml(p.story_id)}"><p class="story-top"><span class="rank">${p.rank}</span><span class="label">${THEME_WORDS[p.theme]}</span></p><h3 class="story-head">${S(p.sentence)}</h3>${severityHtml(p.severity)}<p class="fix"><span class="label">Fix</span> ${S(p.fix)}</p>${more}</article>`;
}

type RiskIndex = ReadonlyMap<string, BoardFinding>;

/** The findings of one risk on the board of its own scan; nothing when one is missing, for then every count is a guess. */
function riskRows(p: PostureStory, index: RiskIndex | undefined): BoardFinding[] {
  const rows = p.finding_ids.map((id) => index?.get(id)).filter((f): f is BoardFinding => f !== undefined);
  return rows.length === p.closes.findings ? rows : [];
}

/** Where the findings of one risk are. One place by its name, several by their number. */
function riskPlaces(rows: readonly BoardFinding[], accounts: number): string[] {
  const said = (values: readonly string[], many: string): string => {
    const distinct = [...new Set(values)];
    return distinct.length > 1 ? `${distinct.length} ${many}` : (distinct[0] ?? "");
  };
  const owners = rows.map(projectAccount).map(({ id, alias }) => alias ?? `account ${id}`);
  const regions = rows.map((f) => projectScope(f).region).filter((r): r is string => r !== null && r !== "global");
  const clusters = rows.flatMap((f) => placesOf(f).filter((at) => at !== projectScope(f).region));
  return [accounts > 1 ? said(owners, "accounts") : "", said(regions, "Regions"), said(clusters, "clusters")].filter(
    (place) => place !== "",
  );
}

/** The findings of one risk in one sentence. A setting has no name, so in several places the places stand for it. */
function riskSays(rows: readonly BoardFinding[], one: BoardFinding, accounts: number): Sentence {
  const many = riskPlaces(rows, accounts).find((place) => /^\d+ (?:accounts|Regions|clusters)$/.test(place));
  return aboutOf(one).things.length > 0 || many === undefined
    ? findingSays(one, accounts)
    : [`${many}: ${rowWhat(one)}.`];
}

/** What a ranking says on its own, when the board of its scan is not there to name anything. */
function savedFacts(p: PostureStory, saved: ReturnType<typeof rankDetails>): string[] {
  const n = p.closes.findings;
  const name =
    n > 1 || saved.name === undefined || /^res-[\w-]+$|^resource$|^withheld$/.test(saved.name) ? "" : saved.name;
  const known = name === "" ? null : nameOf({ type: "", handle: "", name });
  const reach = saved.resources > 1 ? `${saved.resources} resources` : n > 1 ? `${n} findings` : "";
  return [
    severityBadge(p.severity.word),
    saved.provider === undefined ? "" : escHtml(R.unconfirmed(saved.provider)),
    known === null ? escHtml(reach) : typeof known === "string" ? escHtml(known) : estateHtml(known),
    n > 1 ? "" : escHtml(saved.region ?? ""),
    saved.firstSeen === undefined ? "" : escHtml(R.first_seen(saved.firstSeen)),
  ];
}

/** The small line of one risk. Of several findings it says what they share, and in how many places they are. */
function riskFacts(rows: readonly BoardFinding[], one: BoardFinding, says: Sentence, accounts: number, now: number) {
  if (rows.length === 1) return factsHtml(rowFacts(one, { accounts, now }));
  const shared = { ...one, region: undefined, cluster: undefined, verdict: undefined, parked: undefined };
  const spoken = sentenceText(says).toLowerCase();
  const places = riskPlaces(rows, accounts).filter((place) => !spoken.includes(place.toLowerCase()));
  return factsHtml([
    ...rowFacts({ ...shared, state: "OPEN", first_seen: one.last_seen }, {}),
    ...places.map((text) => ({ text })),
  ]);
}

/** One ranked fix: what is wrong and with what, in one sentence, then where and since when, then the fix. */
export function scanRiskCard(p: PostureStory, index?: RiskIndex, accounts = 1, now = Number.NaN): string {
  const rows = riskRows(p, index);
  const one = rows.length === 0 ? null : together(rows);
  const says = one === null ? p.sentence : riskSays(rows, one, accounts);
  const saved = rankDetails(p.why);
  const small = [
    ...(one === null ? savedFacts(p, saved) : [riskFacts(rows, one, says, accounts, now)]),
    escHtml(saved.factors),
  ].filter((part) => part !== "");
  const n = p.closes.findings;
  const fid = p.finding_ids[0];
  const href = n > 1 ? `/findings?story=${encodeURIComponent(p.story_id)}` : fid === undefined ? null : `/${fid}`;
  const link = (html: string) => (href === null ? html : `<a href="${escHtml(href)}">${html}</a>`);
  const head = link(one === null ? S(says) : sentenceHtml(says));
  const open =
    href === null ? "" : `<p>${link(escHtml(n > 1 ? R.group_findings(p.finding_ids.length, n) : R.finding))}</p>`;
  return `<article class="story" id="${escHtml(anchor(p.story_id))}" data-key="${escHtml(p.story_id)}"><p class="story-top"><span class="rank">${p.rank}</span><span class="label">${THEME_WORDS[p.theme]}</span></p><h3 class="story-head">${head}</h3><p class="muted">${small.join(" · ")}</p><p class="fix"><span class="label">${escHtml(R.fix)}</span> ${S(p.fix)}</p>${open}</article>`;
}

function scanRanking(
  s: LiveSnapshot,
  ranking: NonNullable<LiveSnapshot["risk_ranking"]>,
  board?: DashboardInput | null,
): string {
  const stories = rankedStories(s);
  const index = board?.run.started === ranking.started_at ? new Map(board.findings.map((f) => [f.fid, f])) : undefined;
  const coverage =
    ranking.gaps.length === 0
      ? ""
      : noticeBox({
          tone: "info",
          messageHtml: `${escHtml(R.gaps)}<ul>${ranking.gaps.map((gap) => `<li>${S(gap)}</li>`).join("")}</ul><p><a href="/findings">${escHtml(R.every_finding)}</a></p>`,
          className: "notice",
          exactClass: true,
        });
  const accounts = board == null ? 1 : boardAccounts(board).length;
  const cards = stories.map((st) => scanRiskCard(st, index, accounts, Date.parse(s.at)));
  const results =
    cards.length === 0
      ? `<p class="empty-line">${escHtml(R.empty)}</p>`
      : `<div class="stories">${cards.join("")}</div>`;
  const link = ranking.remaining?.length ? ` <a href="/posture/ranking">${escHtml(R.remaining)}</a>` : "";
  const more =
    ranking.count > cards.length ? `<p class="more">${escHtml(R.shown(cards.length, ranking.count))}${link}</p>` : "";
  const methodFold = `<details class="fold"><summary>Method</summary><p>${escHtml(R.scan(ranking.started_at))} ${escHtml(R.basis)} ${escHtml(R.no_reach)}</p></details>`;
  return `<section class="posture-stories" data-part="stories"><h2>${escHtml(R.head)}</h2>${coverage}${results}${more}${methodFold}</section>`;
}

const RANKS_PER_PAGE = 100;

export async function remainingRisks(ctx: RequestContext) {
  const read: LiveRead = await readLive(ctx);
  const snap = snapOf(read);
  const ranking = snap?.risk_ranking;
  const ids = ranking?.remaining ?? [];
  const title = R.remaining;
  const back = `<p><a href="/posture">${escHtml(R.open)}</a></p>`;
  const backLink = { href: "/posture", label: R.open };
  if (snap === null || ranking === undefined || ids.length === 0) {
    return messagePage(ctx, read.kind === "unread" ? 503 : 404, title, R.remaining_unread, backLink);
  }
  const raw = ctx.req.query.get("page") ?? "1";
  const n = /^[1-9][0-9]{0,3}$/.test(raw) ? Number(raw) : 0;
  const last = Math.ceil(ids.length / RANKS_PER_PAGE);
  if (n > last) return redirect(`/posture/ranking?page=${last}`);
  if (n < 1) return messagePage(ctx, 404, title, R.remaining_unread, backLink);
  const { board: stored } = await displayBoard(ctx);
  if (stored === null) return messagePage(ctx, 503, title, R.remaining_board_unread, backLink);
  const board = swept(stored);
  const index = new Map(board.findings.map((f) => [f.fid as string, f]));
  const opts = { accounts: boardAccounts(board).length, now: ctx.now.getTime() };
  const offset = (n - 1) * RANKS_PER_PAGE;
  const rows = ids.slice(offset, offset + RANKS_PER_PAGE).map((id) => {
    const f = index.get(id);
    const path = findingPath(id);
    if (f === undefined || path === null) return `<li>${escHtml(R.not_on_board)}</li>`;
    return `<li><a href="${path}"><span>${sentenceHtml(findingSays(f, opts.accounts))}</span></a><span class="row-promise">${factsHtml(rowFacts(f, opts))}</span></li>`;
  });
  const next = n < last ? `<a href="/posture/ranking?page=${n + 1}">${escHtml(R.next)}</a>` : "";
  const end = n + 1 < last ? ` <a href="/posture/ranking?page=${last}">${escHtml(R.last)}</a>` : "";
  const capped = snap.posture.length + ids.length < ranking.count ? `<p>${escHtml(R.remaining_capped)}</p>` : "";
  return page(
    ctx,
    200,
    title,
    `${pageShellHeader(title)}<p>${escHtml(R.scan(ranking.started_at))} ${escHtml(R.remaining_lede)}</p><ol start="${snap.posture.length + offset + 1}">${rows.join("")}</ol><p>${next}${end}</p>${capped}${back}`,
    "posture",
  );
}

function storiesBlock(s: LiveSnapshot, installed: boolean, board?: DashboardInput | null): string {
  if (s.risk_ranking !== undefined) return scanRanking(s, s.risk_ranking, board);
  const all = rankedStories(s);
  const top = all.slice(0, TOP_STORIES);
  const reason = installed ? undefined : (agentStateWords("posture", s.agent.state) ?? undefined);
  const head = `<h2>Your biggest risks</h2>`;
  if (top.length === 0) {
    return `<section class="posture-stories" data-part="stories">${head}<p class="empty-line">${NO_RANKED_RISK}</p></section>`;
  }
  const note = reason === undefined ? "" : `<p class="muted-line">No agent why: ${escHtml(reason)}${NO_WHY_TAIL}</p>`;
  const rest =
    all.length > top.length
      ? `<p class="more">${escHtml(plural(all.length - top.length, "more risk is", "more risks are"))} counted in the themes below and listed on <a href="/findings">Findings</a>.</p>`
      : "";
  return `<section class="posture-stories" data-part="stories">${head}<div class="stories">${top.map((p) => storyCard(p, true, !installed && reason === undefined, underAttack(s, p))).join("")}</div>${note}${rest}</section>`;
}

// ---- themes ----

const SEV_ORDER = ["critical", "high", "medium", "low", "info"] as const;

/** The open total on each day as bars from closed classes: no style attribute and no estate text. */
function sparkline(trend: readonly number[], label: string): string {
  const w = 6;
  const max = Math.max(1, ...trend);
  const bars = trend
    .map((v, i) => {
      const h = Math.max(1, Math.round((v / max) * 28));
      return `<rect class="bar-high" x="${i * w}" y="${30 - h}" width="${w - 2}" height="${h}"/>`;
    })
    .join("");
  return `<svg class="chart" viewBox="0 0 ${trend.length * w} 30" width="${trend.length * w}" height="30" role="img" aria-label="${escHtml(label)}">${bars}</svg>`;
}

function trendHtml(t: PostureTheme): string {
  const n = t.trend.length;
  if (n < 2) return `<span class="muted">Trend: not enough days yet (${n})</span>`;
  const first = t.trend[0] ?? 0;
  const last = t.trend[n - 1] ?? 0;
  const dir = last > first ? `up from ${first}` : last < first ? `down from ${first}` : "unchanged";
  const words = `${last} open, ${dir} over ${n} days`;
  return `<figure class="trend">${sparkline(t.trend, `Open findings: ${words}`)}<figcaption>${escHtml(words)}</figcaption></figure>`;
}

function themeRow(t: PostureTheme | undefined, theme: PostureStory["theme"]): string {
  const name = `<span class="label">${THEME_WORDS[theme]}</span>`;
  if (t === undefined)
    return `<li class="theme-row" data-theme="${theme}">${name} <span class="muted">Not tallied in this snapshot</span></li>`;
  const counts = SEV_ORDER.filter((k) => t.open[k] > 0).map((k) => `<b>${t.open[k]}</b> ${severityBadge(k)}`);
  const line = counts.length === 0 ? `<span class="muted">Nothing open</span>` : counts.join(" ");
  return `<li class="theme-row" data-theme="${theme}">${name} <span class="theme-counts">${line}</span> ${trendHtml(t)} <a href="/findings?theme=${theme}">Open the findings</a></li>`;
}

function themesBlock(s: LiveSnapshot): string {
  const v = s.posture_view;
  if (v === undefined) {
    return "";
  }
  const by = new Map(v.themes.map((t) => [t.theme, t] as const));
  return `<section class="posture-themes" data-part="themes"><h2>Themes</h2><p class="lede">${THEMES_LEDE}</p><ul class="theme-list">${POSTURE_THEMES.map((k) => themeRow(by.get(k), k)).join("")}</ul></section>`;
}

// ---- what changed ----

function changedBlock(s: LiveSnapshot): string {
  const v = s.posture_view;
  if (v === undefined) return "";
  const lines = v.themes
    .filter((t) => t.opened > 0 || t.closed > 0)
    .map((t) => `<li>${escHtml(`${THEME_WORDS[t.theme]}: ${t.opened} opened, ${t.closed} closed`)}</li>`);
  const shown = new Set(
    rankedStories(s)
      .slice(0, TOP_STORIES)
      .map((p) => p.story_id),
  );
  const fresh = v.new_stories
    .map((id) => s.posture.find((p) => p.story_id === id))
    .filter((p): p is PostureStory => p !== undefined)
    .map((p) => {
      const text = S(p.sentence);
      return `<li>${shown.has(p.story_id) ? `<a href="#${escHtml(anchor(p.story_id))}">${text}</a>` : text}</li>`;
    });
  const gone =
    v.gone_stories > 0
      ? `<p>${escHtml(plural(v.gone_stories, "risk from last week is", "risks from last week are"))} no longer ranked.</p>`
      : "";
  const nothing = lines.length === 0 && fresh.length === 0 && v.gone_stories === 0;
  const body = nothing
    ? `<p class="muted-line">${NOTHING_CHANGED}</p>`
    : `${lines.length === 0 ? "" : `<ul class="changed-list">${lines.join("")}</ul>`}${fresh.length === 0 ? "" : `<h3>New in your biggest risks</h3><ul class="changed-list">${fresh.join("")}</ul>`}${gone}`;
  return `<section class="posture-changed" data-part="changed"><h2>What changed since last week</h2><p class="lede">${CHANGED_LEDE_HEAD}${escHtml(isoDateWords(v.since))}.</p>${body}</section>`;
}

// the Harden page left the rail; it is one link from here, counted by what each proposal asks of a person.
export function hardenLink(rows: readonly Pick<HardenView, "kind">[]): string {
  return `<p class="muted-line" data-part="harden"><a href="/harden">${escHtml(risksLinkWords(rows.map((r) => r.kind)))}</a></p>`;
}

export type PostureFacts = Pick<
  ConsoleFacts,
  "boardFailed" | "openFindings" | "openBySeverity" | "coverage" | "liveLag" | "hourlyFailure"
> &
  Partial<Pick<ConsoleFacts, "scanCounts" | "board">>;

export function postureFactsBand(facts: PostureFacts | undefined): string {
  if (facts === undefined) return "";
  const parts: string[] = [];
  const coverage = facts.coverage;
  const reads = coverage === null ? "" : ` data-coverage-reads="${coverage.made}/${coverage.tried}"`;
  const gap = coverage === null ? "" : gapWordsHtml(coverage, "page");
  // "0 open" is good news, and only a scan that finished can bring it.
  const scanned = facts.board !== null && (facts.openFindings > 0 || facts.board?.run.state !== "FAILED");
  if (!facts.boardFailed && scanned) {
    const c = facts.scanCounts;
    const apart =
      c == null
        ? ""
        : HOURLY_WORDS.findings_apart(c.provider, c.providerBy.critical, providerName(facts.board?.findings ?? []));
    parts.push(
      `<p class="muted" data-posture-open="${facts.openFindings}"${gap === "" ? reads : ""}>${escHtml(`${facts.openFindings.toLocaleString("en-US")} open · ${(facts.scanCounts?.wardenBy ?? facts.openBySeverity).critical.toLocaleString("en-US")} critical${apart}`)}</p>`,
    );
  }
  if (facts.hourlyFailure !== null) {
    parts.push(
      noticeBox({
        tone: "warn",
        heading: CHANGE_CHECK_ROW_WORDS.readFailedHeading,
        messageHtml: escHtml(`${facts.hourlyFailure.sentence} (${facts.hourlyFailure.cause})`),
        source: facts.hourlyFailure.label,
        time: isoDateTimeWords(facts.hourlyFailure.readAt),
        attrs: " data-hourly-failed",
      }),
    );
  }
  if (gap !== "")
    parts.push(
      noticeBox({ tone: "warn", messageHtml: gap, next: { href: "/coverage", label: "Coverage" }, attrs: reads }),
    );
  const lag = facts.liveLag;
  if (lag.kind !== "absent") {
    const body = `${lag.statusText}${lag.newestEventText === null ? "" : ` ${lag.newestEventText}.`}`;
    const attrs =
      ` data-live-lag="${escHtml(lag.kind)}"` +
      (lag.lagMinutes === null ? "" : ` data-live-lag-min="${lag.lagMinutes}"`) +
      (lag.asOf === null ? "" : ` data-live-lag-as-of="${escHtml(lag.asOf)}"`);
    parts.push(
      lag.kind === "failed" || lag.behind
        ? noticeBox({
            tone: "warn",
            messageHtml: escHtml(body),
            ...(lag.failure === undefined
              ? {}
              : { source: lag.failure.label, time: isoDateTimeWords(lag.failure.readAt) }),
            attrs,
          })
        : `<p class="muted"${attrs}>${escHtml(body)}</p>`,
    );
  }
  return parts.join("");
}

/** The full stored readiness report as plain text, for the panel's download route. */
export async function pqReadinessText(ctx: RequestContext): Promise<ConsoleResponse> {
  const read: LiveRead = await readLive(ctx);
  const snap = snapOf(read);
  const report = snap?.pq_readiness;
  if (snap === null || report === undefined) {
    return {
      status: read.kind === "unread" ? 503 : 404,
      body: `${PQ_WORDS.noReport}\n`,
      contentType: "text/plain",
    };
  }
  if (report.report_unread === true) {
    return { status: 503, body: `${PQ_WORDS.unreadReport}\n`, contentType: "text/plain" };
  }
  if (report.report_state !== undefined) {
    return {
      status: 503,
      body: `${report.report_state === "pending" ? PQ_WORDS.pendingReport : PQ_WORDS.failedReport}\n`,
      contentType: "text/plain",
    };
  }
  return { status: 200, body: renderStoredReadinessText(report), contentType: "text/plain" };
}

// A listener's row opens the policy form with what the report holds. The form itself checks who may sign.
function listenerLink(item: { readonly rule: string; readonly resource: string; readonly algorithm: string }): string {
  const href = item.rule === "pq-listener" ? listenerPolicyHref(item.resource, item.algorithm) : null;
  return href === null ? "" : `<p><a href="${escHtml(href)}">${escHtml(LISTENER_POLICY_ROUTE.name)}</a></p>`;
}

/** The scheduled post-quantum readiness report: the full resource, setting and remedy table, never only a count. */
export function pqReadinessPanel(s: Pick<LiveSnapshot, "pq_readiness">): string {
  const report = s.pq_readiness;
  if (report === undefined) return "";
  if (report.report_unread === true) {
    return `<section class="pq-readiness" data-part="pq-readiness"><h2>${escHtml(PQ_WORDS.head)}</h2><p>${escHtml(PQ_WORDS.unreadReport)}</p></section>`;
  }
  if (report.report_state !== undefined) {
    const words = report.report_state === "pending" ? PQ_WORDS.pendingReport : PQ_WORDS.failedReport;
    return `<section class="pq-readiness" data-part="pq-readiness"><h2>${escHtml(PQ_WORDS.head)}</h2><p>${escHtml(words)}</p></section>`;
  }
  const count = (status: string) => report.items.filter((item) => item.status === status).length;
  // The summary reads the counts taken over the whole report before the preview was cut, so a row past the
  // preview can never vanish from its own status count. Reports recorded before the counts were kept fall
  // back to counting the rows they hold.
  const tallies = report.counts ?? {
    observed: count("observed"),
    providerFixed: count("provider-fixed"),
    offline: count("offline"),
    unavailable: count("unavailable"),
    notCollected: count("not-collected"),
  };
  const counts = PQ_WORDS.counts(
    report.total,
    tallies.observed,
    tallies.providerFixed,
    tallies.offline,
    tallies.unavailable,
    tallies.notCollected,
  );
  const rows = report.items
    .map(
      (item) =>
        `<tr><th scope="row"><code>${escHtml(item.resource)}</code><p>${escHtml(item.rule)}</p></th><td><code>${escHtml(item.algorithm)}</code>${item.detail === undefined ? "" : `<p>${escHtml(item.detail)}</p>`}</td><td>${escHtml(PQ_WORDS.statusWords[item.status])}</td><td>${escHtml(item.remedy)}${listenerLink(item)}</td></tr>`,
    )
    .join("");
  const table =
    report.items.length === 0
      ? `<p class="empty-line">${escHtml(PQ_WORDS.empty)}</p>`
      : `<div class="scroll"><table><caption>${escHtml(PQ_WORDS.caption)}</caption><thead><tr><th scope="col">${escHtml(PQ_WORDS.resource)}</th><th scope="col">${escHtml(PQ_WORDS.setting)}</th><th scope="col">${escHtml(PQ_WORDS.status)}</th><th scope="col">${escHtml(PQ_WORDS.remedy)}</th></tr></thead><tbody>${rows}</tbody></table></div>`;
  // What the download holds, exactly: every saved row, and the count past the saved limit named as counted
  // but not listed. Nothing is promised in a bundle this page cannot serve.
  const saved = report.items.length + (report.overflow?.length ?? 0);
  const omitted = Math.max(0, report.total - saved);
  const beyondPreview = report.overflow?.length ?? 0;
  const more =
    omitted > 0
      ? `<p>${escHtml(PQ_WORDS.savedLine(saved, report.total, omitted))}</p>`
      : beyondPreview > 0
        ? `<p>${escHtml(PQ_WORDS.moreSaved(beyondPreview))}</p>`
        : "";
  const download = `<p><a href="/posture/readiness.txt">${escHtml(PQ_WORDS.fullReport)}</a></p>`;
  const source =
    report.source_at !== undefined && report.source_version !== undefined
      ? `<p>${escHtml(PQ_WORDS.fromScan(isoDateTimeWords(report.source_at)))}</p>`
      : "";
  const unread =
    report.unread.length === 0
      ? ""
      : `<h3>${escHtml(PQ_WORDS.unreadHead)}</h3><ul>${report.unread.map((u) => `<li>${escHtml(u.surface)}: ${escHtml(u.text)}</li>`).join("")}</ul>`;
  if (report.total === 0 && saved === 0) {
    return `<section class="pq-readiness" data-part="pq-readiness"><details class="fold"><summary>${escHtml(PQ_WORDS.head)} · No items recorded</summary>${source}${table}${download}${unread}</details></section>`;
  }
  return `<section class="pq-readiness" data-part="pq-readiness"><h2>${escHtml(PQ_WORDS.head)}</h2><p class="lede">${escHtml(PQ_WORDS.lede)}</p>${source}<p>${escHtml(counts)}</p>${table}${more}${download}${unread}</section>`;
}

/** Every live part of the Risks page, without the board's by-rule list (the Now module draws that below). */
export function postureSection(
  s: LiveSnapshot,
  installedAi?: string,
  facts?: PostureFacts,
  board = facts?.board,
): string {
  const proposals = hardenLink(s.harden ?? []);
  const optional =
    installedAi ?? (s.risk_ranking === undefined && s.posture.length > 0 ? proposals : riskAISection(proposals));
  return `${postureFactsBand(facts)}${storiesBlock(s, installedAi !== undefined, board)}${themesBlock(s)}${changedBlock(s)}${optional}${pqReadinessPanel(s)}`;
}

export function riskAISection(proposals = hardenLink([])): string {
  return `<section data-part="risk-ai"><h2>${escHtml(R.agents)}</h2><p>${escHtml(R.ai_unavailable)}</p>${proposals}</section>`;
}
