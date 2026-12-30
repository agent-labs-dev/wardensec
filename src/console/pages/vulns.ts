import { createHash } from "node:crypto";
import { errorInfo } from "../../obs/errors.js";
import { escHtml, untrustedHtml } from "../../render/escape.js";
import { BANDS, type Band } from "../../vulns/rank.js";
import { noticeBox, pageShellHeader } from "../components.js";
import { toCsv, toJson } from "../export/csv.js";
import { firstScanStage } from "../first-scan.js";
import { agoWords } from "../freshness.js";
import { shell } from "../html.js";
import { html } from "../http.js";
import { type LiveRead, readLive } from "../live-read.js";
import { advisoryStatusHtml, type CanonicalAdvisoryStatus } from "../model/advisory-fetch.js";
import {
  type AcceptedRow,
  type AdvisoryStatus,
  LONG_TAIL_EXPLOITED,
  LONG_TAIL_KINDS,
  type LongTailRow,
  type VulnPageModel,
  type VulnSourceReads,
  type VulnUnitView,
  WHY_ORDER,
} from "../model/vulns.js";
import { clockOnWords } from "../now.js";
import { severityBadge } from "../severity.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { START_WORDS } from "../words/start.js";
import { WHERE_WORDS } from "../words/vuln-detail.js";
import { vulnStateSentence } from "../words/vuln-state.js";
import {
  ACCEPTED_REASON_WORD,
  ACCEPTED_WORDS,
  BAND_NAME,
  CARD_WORDS,
  CONFIDENCE_WORD,
  ECOSYSTEM_WORD,
  EXPLOITED_WORD,
  FILTER_WORDS,
  headlineAround,
  KIND_WORD,
  RUNS_WORDS,
  SECTION_WORDS,
  SOURCE_READ_WORDS,
  SOURCE_WORD,
  VULN_PAGE_WORDS,
  whyWords,
} from "../words/vulns.js";
import { isoDateTimeWords } from "../words/when.js";
import { hardenAnchor } from "./harden.js";
import { rowId } from "./settings/row.js";
import { enableBody } from "./vuln-enable.js";
import { SEARCH_PATH, WHERE_PATH } from "./vuln-inventory.js";
import { advLink, resLink, shortSubject, subjectHtml } from "./vuln-links.js";
import { heldBy, readCanonicalAdvisory, readVulnState } from "./vuln-read.js";
import { vulnRepairTemplates, vulnUnitRepairs } from "./vuln-repairs.js";

export { shortSubject } from "./vuln-links.js";

// The Vulnerabilities page: a strip of linked figures, Fix-now cards, New today, the band tables, the long tail, Accepted,
// then the anchored sections.

export const FIX_NOW_CARDS = 10;
const TABLE_ROWS = 100;
// Lower priority is the last thing to read: ten rows, and the rest behind its fold.
const SIDE_ROWS = 50;
const GROUPING_ROWS = 10;
export const LONG_TAIL_PAGE = 25;

export const BAND_ANCHOR: Readonly<Record<Band, string>> = {
  fix_now: "fix-now",
  this_week: "this-week",
  plan: "plan",
  long_tail: "long-tail",
};

const UNIT_ID = /^[0-9a-f]{8}$/;
const FINDING_ID = /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/;
const SAFE_FILTER = /^[A-Za-z0-9 ._:/@-]{1,64}$/;

export function unitIdOf(key: string): string {
  return createHash("sha256").update(key).digest("hex").slice(0, 8);
}

export interface LongTailFilters {
  readonly band?: Band;
  readonly source?: string;
  readonly account?: string;
  readonly region?: string;
  readonly kind?: (typeof LONG_TAIL_KINDS)[number];
  readonly exploited?: (typeof LONG_TAIL_EXPLOITED)[number];
  readonly internet?: boolean;
  readonly confidence?: LongTailRow["confidence"];
  readonly fix?: boolean;
}

function oneOf<T extends string>(v: string | null, set: readonly T[]): T | undefined {
  return v !== null && (set as readonly string[]).includes(v) ? (v as T) : undefined;
}
function text(v: string | null): string | undefined {
  return v !== null && SAFE_FILTER.test(v) ? v : undefined;
}
function yesNo(v: string | null): boolean | undefined {
  return v === "yes" ? true : v === "no" ? false : undefined;
}

/** The filters a request asks for. Anything outside a closed list or the plain grammar is no filter at all. */
export function readFilters(q: URLSearchParams): LongTailFilters {
  const out: { -readonly [K in keyof LongTailFilters]: LongTailFilters[K] } = {};
  const band = oneOf(q.get("band"), BANDS);
  if (band !== undefined) out.band = band;
  const source = text(q.get("source"));
  if (source !== undefined) out.source = source;
  const account = text(q.get("account"));
  if (account !== undefined) out.account = account;
  const region = text(q.get("region"));
  if (region !== undefined) out.region = region;
  const kind = oneOf(q.get("kind"), LONG_TAIL_KINDS);
  if (kind !== undefined) out.kind = kind;
  const exploited = oneOf(q.get("exploited"), LONG_TAIL_EXPLOITED);
  if (exploited !== undefined) out.exploited = exploited;
  const internet = yesNo(q.get("internet"));
  if (internet !== undefined) out.internet = internet;
  const confidence = oneOf(q.get("confidence"), ["confirmed", "likely", "unconfirmed", "name_only"] as const);
  if (confidence !== undefined) out.confidence = confidence;
  const fix = yesNo(q.get("fix"));
  if (fix !== undefined) out.fix = fix;
  return out;
}

/** The page a request asks for; anything that is not a plain number is the first. */
export function pageOf(v: string | null): number {
  return v !== null && /^[1-9]\d{0,5}$/.test(v) ? Number(v) : 1;
}

export function applyFilters(rows: readonly LongTailRow[], f: LongTailFilters): LongTailRow[] {
  return rows.filter(
    (r) =>
      (f.band === undefined || r.band === f.band) &&
      (f.source === undefined || r.source === f.source) &&
      (f.account === undefined || r.account === f.account) &&
      (f.region === undefined || r.region === f.region) &&
      (f.kind === undefined || r.kind === f.kind) &&
      (f.exploited === undefined || r.exploited === f.exploited) &&
      (f.internet === undefined || r.internet === f.internet) &&
      (f.confidence === undefined || r.confidence === f.confidence) &&
      (f.fix === undefined || r.fix_available === f.fix),
  );
}

export function filterQuery(f: LongTailFilters, extra: Readonly<Record<string, string>> = {}): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(f)) {
    if (v === undefined) continue;
    q.set(k, v === true ? "yes" : v === false ? "no" : String(v));
  }
  for (const [k, v] of Object.entries(extra)) q.set(k, v);
  const s = q.toString();
  return s === "" ? "" : `?${s}`;
}

export const DOWNLOAD_HEADER = [
  "band",
  "advisory",
  "source",
  "account",
  "region",
  "kind",
  "resource",
  "exploited",
  "internet",
  "confidence",
  "fix_available",
] as const;

/** The long tail as rows of cells: the handle by default, the name as written only when `raw`. */
export function downloadRows(rows: readonly LongTailRow[], raw: boolean): (string | boolean)[][] {
  return rows.map((r) => [
    r.band,
    r.advisory,
    r.source,
    r.account,
    r.region,
    r.kind,
    raw ? r.name : r.handle,
    r.exploited,
    r.internet,
    r.confidence,
    r.fix_available,
  ]);
}

export function longTailCsv(rows: readonly LongTailRow[], raw: boolean): string {
  return toCsv(DOWNLOAD_HEADER, downloadRows(rows, raw));
}

export function longTailJson(rows: readonly LongTailRow[], raw: boolean): string {
  return toJson(DOWNLOAD_HEADER, downloadRows(rows, raw));
}

const fmt = (n: number): string => Math.max(0, Math.trunc(n)).toLocaleString("en-US");

function clock(ms: number): string {
  const d = new Date(ms);
  const p = (n: number): string => String(n).padStart(2, "0");
  return `${p(d.getUTCHours())}:${p(d.getUTCMinutes())} UTC`;
}

function sev(s: VulnUnitView["severity"]): string {
  return severityBadge(s);
}

function headline(u: VulnUnitView): string {
  const [before, after] = headlineAround({ ...u, to_version: u.fix.to_version });
  return `${escHtml(before)}${subjectHtml(u.subject)}${escHtml(after)}`;
}

function subjectDetails(u: VulnUnitView): string {
  if (shortSubject(u.subject).name === u.subject) return "";
  return `<details class="fold"><summary>${escHtml(CARD_WORDS.full_name)}</summary><p class="mono">${untrustedHtml(u.subject, { max: 400 })}</p></details>`;
}

function whyList(u: VulnUnitView): string {
  const facts = [...u.why]
    .sort((a, b) => WHY_ORDER.indexOf(a.kind) - WHY_ORDER.indexOf(b.kind))
    .slice(0, 3)
    .map((f) => {
      const [before, handle, after] = whyWords(f);
      return `<li>${escHtml(before)}${handle === null ? "" : untrustedHtml(handle)}${escHtml(after)}</li>`;
    })
    .join("");
  return facts === "" ? "" : `<h4>${escHtml(CARD_WORDS.why)}</h4><ul class="vwhy">${facts}</ul>`;
}

function fixLine(u: VulnUnitView): string {
  const f = u.fix;
  const parts = [f.to_version === null ? CARD_WORDS.fix_unknown : CARD_WORDS.fix_to(f.to_version)];
  if (f.single_source !== null) parts.push(CARD_WORDS.fix_single(f.single_source));
  parts.push(f.age_hours === null ? CARD_WORDS.fix_age_unknown : CARD_WORDS.fix_age(f.age_hours));
  const young = f.age_hours !== null && f.age_hours < 72 ? ` ${CARD_WORDS.fix_young}` : "";
  return `<h4>${escHtml(CARD_WORDS.fix)}</h4><p>${escHtml(`${parts.join("; ")}.${young}`)}</p>`;
}

function expandable<T>(
  rows: readonly T[],
  limit: number,
  render: (rows: readonly T[]) => string,
  open = false,
): string {
  if (rows.length <= limit) return render(rows);
  const rest = rows.slice(limit);
  const summary = `${FILTER_WORDS.shown(limit, rows.length)}. ${FILTER_WORDS.rest(rest.length)}`;
  return (
    render(rows.slice(0, limit)) +
    `<details class="fold"${open ? " open" : ""}><summary>${escHtml(summary)}</summary>${render(rest)}</details>`
  );
}

function matchesList(u: VulnUnitView, keeper: boolean): string {
  const table = expandable(
    u.matches,
    SIDE_ROWS,
    (rows) =>
      `<table class="vtbl"><thead><tr><th>Advisory</th><th>What</th><th>Confidence</th><th>Decision</th></tr></thead><tbody>${rows
        .map((m) => {
          const accept = !keeper
            ? ""
            : m.finding != null && FINDING_ID.test(m.finding)
              ? `<a class="button" href="/${escHtml(m.finding)}#decide">${escHtml(CARD_WORDS.accept)}</a>`
              : `<span class="muted">${escHtml(m.finding === null ? CARD_WORDS.no_finding : m.finding_next_scan ? CARD_WORDS.finding_next_scan : CARD_WORDS.finding_unread)}</span>`;
          return `<tr><td data-label="Advisory">${advLink(m.advisory)}</td><td data-label="What">${resLink(m.handle, subjectHtml(m.name ?? u.subject))}</td><td data-label="Confidence">${escHtml(CONFIDENCE_WORD[m.confidence])}${m.confidence === "name_only" ? ` <span class="muted">${escHtml(CARD_WORDS.name_only_note)}</span>` : ""}</td><td data-label="Decision">${accept}</td></tr>`;
        })
        .join("")}</tbody></table>`,
  );
  const note =
    keeper && u.matches.some((m) => m.finding && FINDING_ID.test(m.finding))
      ? `<p class="muted">${escHtml(CARD_WORDS.accept_note)}</p>`
      : "";
  return `<div class="vmatches"><h4>${escHtml(CARD_WORDS.matches)}</h4>${table}${note}</div>`;
}

/**
 * Each unit's fix proposal on Harden, by unit id: the first proposal row that cites one of the unit's findings. A unit
 * with no such row has no entry, and its card offers no link to Harden.
 */
export function unitProposals(
  units: readonly VulnUnitView[],
  harden: readonly { readonly id: string; readonly findings: readonly string[] }[] | undefined,
): ReadonlyMap<string, string> {
  const out = new Map<string, string>();
  if (harden === undefined) return out;
  for (const u of units) {
    const mine = new Set(u.matches.flatMap((m) => (m.finding && FINDING_ID.test(m.finding) ? [m.finding] : [])));
    const row = harden.find((r) => r.findings.some((f) => mine.has(f)));
    if (row !== undefined) out.set(u.id, row.id);
  }
  return out;
}

function actions(u: VulnUnitView, opened: boolean, proposal: string | undefined): string {
  const open = opened
    ? ""
    : `<a class="button" href="/vulnerabilities?unit=${u.id}#u-${u.id}">${escHtml(CARD_WORDS.open)}</a>`;
  const fix =
    proposal === undefined
      ? ""
      : `<a class="button" href="/harden#${hardenAnchor(proposal)}">${escHtml(CARD_WORDS.propose)}</a>`;
  return `<p class="vactions">${open}${fix}</p>`;
}

function card(u: VulnUnitView, opened: boolean, keeper: boolean, proposal?: string): string {
  const signs = u.signs_of_use === null ? CARD_WORDS.signs_none : u.signs_of_use;
  return `<article class="card vcard band-${u.band}" id="u-${u.id}"><h3>${sev(u.severity)} ${headline(u)}</h3>${whyList(u)}${fixLine(u)}<h4>${escHtml(CARD_WORDS.closes)}</h4><p>${escHtml(CARD_WORDS.closes_line(u.closes.advisories, u.closes.resources))}</p><h4>${escHtml(CARD_WORDS.signs)}</h4><p>${escHtml(signs)}</p>${subjectDetails(u)}${actions(u, opened, proposal)}${opened ? matchesList(u, keeper) + vulnUnitRepairs(u) : ""}</article>`;
}

function unitRow(u: VulnUnitView, opened: boolean, keeper: boolean): string {
  const open = opened ? "" : `<a href="/vulnerabilities?unit=${u.id}#u-${u.id}">${escHtml(CARD_WORDS.open)}</a>`;
  const row = `<tr id="u-${u.id}"><td data-label="Severity">${sev(u.severity)}</td><td data-label="Change">${headline(u)}</td><td data-label="Closes">${escHtml(CARD_WORDS.closes_line(u.closes.advisories, u.closes.resources))}</td><td data-label="Fix">${escHtml(u.fix.to_version === null ? CARD_WORDS.fix_unknown : CARD_WORDS.fix_to(u.fix.to_version))}</td><td data-label="">${open}</td></tr>`;
  return opened ? `${row}<tr><td colspan="5">${matchesList(u, keeper)}${vulnUnitRepairs(u)}</td></tr>` : row;
}

function unitTable(
  title: string,
  anchor: string,
  units: readonly VulnUnitView[],
  opened: string | null,
  keeper: boolean,
): string {
  const body =
    units.length === 0
      ? `<p class="empty-line">${escHtml(SECTION_WORDS.tables_none)}</p>`
      : expandable(
          units,
          TABLE_ROWS,
          (rows) =>
            `<table class="vtbl"><thead><tr><th scope="col">Severity</th><th scope="col">Change</th><th scope="col">Closes</th><th scope="col">Fix</th><th scope="col"><span class="sr-only">Details</span></th></tr></thead><tbody>${rows
              .map((u) => unitRow(u, u.id === opened, keeper))
              .join("")}</tbody></table>`,
          units.slice(TABLE_ROWS).some((u) => u.id === opened),
        );
  return `<section class="card" id="${anchor}"><h2>${escHtml(title)}</h2>${body}</section>`;
}

function strip(
  m: VulnPageModel,
  counts: Readonly<Record<Band, number>>,
  now: number,
  fetch: AdvisoryStatus | null = null,
): string {
  const k = VULN_PAGE_WORDS;
  const knowledge =
    m.knowledge.as_of_ms === null
      ? k.knowledge_never
      : k.knowledge_at(clock(m.knowledge.as_of_ms), agoWords(Math.max(0, now - m.knowledge.as_of_ms)));
  const link = (href: string, label: string): string => `<a href="${href}">${escHtml(label)}</a>`;
  const parts = [
    link(`/settings#${rowId("intel.advisories.fetch")}`, knowledge),
    link(`#${BAND_ANCHOR.fix_now}`, k.band_fix_now(counts.fix_now)),
    link(`#${BAND_ANCHOR.this_week}`, k.band_this_week(counts.this_week)),
    link(`#${BAND_ANCHOR.plan}`, k.band_plan(counts.plan)),
    link(`#${BAND_ANCHOR.long_tail}`, k.band_long_tail(counts.long_tail)),
    link("#runs", k.read_of(m.read.n, m.read.m)),
  ];
  // An out-of-date list, or a fetch that brings no current one, in the words Now, Settings and Install use for it.
  const said = vulnStateSentence({ kind: "model", model: m, fetch }, now);
  const stale =
    m.knowledge.stale || said !== null
      ? noticeBox({ tone: "warn", messageHtml: escHtml(said ?? k.knowledge_stale), tag: "p" })
      : "";
  return `<p class="vstrip">${parts.join(" · ")}</p>${stale}`;
}

function advisorySearch(): string {
  const W = WHERE_WORDS;
  return `<form method="get" action="${SEARCH_PATH}" class="settings-find" role="search"><label for="advisory-q">${escHtml(W.search_label)}</label><input id="advisory-q" type="text" name="q" maxlength="64" autocomplete="off" spellcheck="false" placeholder="CVE-2026-12345"><button type="submit">${escHtml(W.go)}</button></form><p><a href="${WHERE_PATH}">${escHtml(W.title)}</a></p>`;
}

function subnav(): string {
  const items: [string, string][] = [
    ["#fixes", SECTION_WORDS.fixes],
    ["#by-resource", SECTION_WORDS.by_resource],
    ["#by-advisory", SECTION_WORDS.by_advisory],
    ["#runs", SECTION_WORDS.runs],
    ["#enable", SECTION_WORDS.enable],
  ];
  return `<nav class="vsubnav" aria-label="Sections">${items.map(([h, l]) => `<a href="${h}">${escHtml(l)}</a>`).join(" ")}</nav>`;
}

function fixNowSection(
  units: readonly VulnUnitView[],
  opened: string | null,
  keeper: boolean,
  proposals: ReadonlyMap<string, string>,
): string {
  const cards = expandable(
    units,
    FIX_NOW_CARDS,
    (rows) =>
      `<div class="vcards">${rows.map((u) => card(u, u.id === opened, keeper, proposals.get(u.id))).join("")}</div>`,
    units.slice(FIX_NOW_CARDS).some((u) => u.id === opened),
  );
  const body = units.length === 0 ? `<p class="empty-line">${escHtml(VULN_PAGE_WORDS.none_now)}</p>` : cards;
  return `<section id="fix-now"><h2>${escHtml(SECTION_WORDS.fix_now)}</h2><p class="lede">${escHtml(SECTION_WORDS.fix_now_lede)}</p>${body}</section>`;
}

/** Where an advisory is listed on this page: the card of the first change that closes it, or the lower-priority table. */
function listedHtml(m: VulnPageModel, advisory: string): string {
  const u = m.units.find((x) => x.matches.some((y) => y.advisory === advisory || y.group === advisory));
  if (u !== undefined)
    return `<a href="/vulnerabilities?unit=${escHtml(u.id)}#u-${escHtml(u.id)}">${escHtml(BAND_NAME[u.band])}</a>`;
  if (m.long_tail.some((r) => r.advisory === advisory || r.group === advisory))
    return `<a href="#long-tail">${escHtml(BAND_NAME.long_tail)}</a>`;
  return `<span class="muted">${escHtml(SECTION_WORDS.new_today_nowhere)}</span>`;
}

function newTodaySection(m: VulnPageModel): string {
  if (m.new_today.length === 0) return "";
  const rows = m.new_today
    .map(
      (r) =>
        `<tr><td data-label="Advisory">${advLink(r.group)}</td><td data-label="Affected">${fmt(r.counts.affected)}</td><td data-label="${escHtml(SECTION_WORDS.new_today_where)}">${listedHtml(m, r.group)}</td></tr>`,
    )
    .join("");
  return `<section class="card" id="new-today"><h2>${escHtml(SECTION_WORDS.new_today)}</h2><p class="lede">${escHtml(SECTION_WORDS.new_today_lede)}</p><table class="vtbl"><thead><tr><th>Advisory</th><th>Affected</th><th>${escHtml(SECTION_WORDS.new_today_where)}</th></tr></thead><tbody>${rows}</tbody></table></section>`;
}

function select(
  name: string,
  label: string,
  options: readonly (readonly [string, string])[],
  current: string | undefined,
): string {
  const opts = [["", FILTER_WORDS.any] as const, ...options]
    .map(([v, l]) => `<option value="${escHtml(v)}"${v === (current ?? "") ? " selected" : ""}>${escHtml(l)}</option>`)
    .join("");
  return `<label>${escHtml(label)} <select name="${name}"${options.length ? "" : " disabled"}>${opts}</select></label>`;
}

const distinct = (xs: readonly string[]): string[] => [...new Set(xs)].sort();

function yn(f: boolean | undefined): string | undefined {
  return f === undefined ? undefined : f ? "yes" : "no";
}

/** The matches of one resource, in the order the list holds them. */
function byResource(rows: readonly LongTailRow[]): (readonly [LongTailRow, ...LongTailRow[]])[] {
  const groups = new Map<string, [LongTailRow, ...LongTailRow[]]>();
  for (const r of rows) {
    const key = [r.handle, r.account, r.region, r.kind].join("\u0000");
    const had = groups.get(key);
    if (had === undefined) groups.set(key, [r]);
    else had.push(r);
  }
  return [...groups.values()];
}

/** One match: its advisory, then only what differs from the list's usual answer, which the list states once above. */
function matchLine(r: LongTailRow): string {
  const notes: (string | null)[] = [
    r.exploited === "none" ? null : EXPLOITED_WORD[r.exploited],
    r.internet ? FILTER_WORDS.note_internet : null,
    r.confidence === "confirmed" ? null : CONFIDENCE_WORD[r.confidence],
    r.fix_available ? null : FILTER_WORDS.note_no_fix,
  ];
  const said = notes.filter((n) => n !== null);
  return `${advLink(r.advisory)}${said.length === 0 ? "" : ` ${escHtml(said.join(", "))}`}`;
}

function resourceRow(rows: readonly [LongTailRow, ...LongTailRow[]]): string {
  const r = rows[0];
  const matches =
    rows.length === 1
      ? matchLine(r)
      : `<details class="fold"><summary>${escHtml(FILTER_WORDS.advisories(rows.length))}</summary><ul>${rows
          .map((x) => `<li>${matchLine(x)}</li>`)
          .join("")}</ul></details>`;
  return `<tr><td data-label="What">${resLink(r.handle, untrustedHtml(shortSubject(r.name).name))}</td><td data-label="Kind">${escHtml(KIND_WORD[r.kind])}</td><td data-label="Account">${escHtml(r.account_label || r.account || FILTER_WORDS.no_account)}</td><td data-label="Region">${escHtml(r.region === "" ? FILTER_WORDS.no_region : r.region)}</td><td data-label="Advisory">${matches}</td></tr>`;
}

function longTailPager(f: LongTailFilters, page: number, pages: number): string {
  if (pages < 2) return "";
  const link = (n: number, label: string, rel: string): string =>
    `<a class="button" rel="${rel}" href="${escHtml(`/vulnerabilities${filterQuery(f, { page: String(n) })}#long-tail`)}">${escHtml(label)}</a>`;
  return `<nav class="button-row" aria-label="${escHtml(FILTER_WORDS.pages)}" data-pagination>${page > 1 ? link(page - 1, FILTER_WORDS.previous, "prev") : ""}<span class="muted">${escHtml(FILTER_WORDS.page(page, pages))}</span>${page < pages ? link(page + 1, FILTER_WORDS.next, "next") : ""}</nav>`;
}

function longTailSection(m: VulnPageModel, f: LongTailFilters, asked: number): string {
  const all = m.long_tail;
  const shown = applyFilters(all, f);
  const pairs = (xs: readonly string[]): [string, string][] => distinct(xs).map((x) => [x, x]);
  const accounts = new Map<string, string>();
  for (const r of all) if (r.account) accounts.set(r.account, r.account_label ?? r.account);
  const yesNoOpts: [string, string][] = [
    ["yes", FILTER_WORDS.yes],
    ["no", FILTER_WORDS.no],
  ];
  const form = `<form method="get" action="/vulnerabilities#long-tail" class="vfilters"><fieldset><legend>${escHtml(FILTER_WORDS.legend)}</legend>${[
    select(
      "source",
      FILTER_WORDS.source,
      pairs(all.map((r) => r.source)).map(([v]) => [v as string, SOURCE_WORD[v as string] ?? (v as string)]),
      f.source,
    ),
    select(
      "account",
      FILTER_WORDS.account,
      [...accounts].sort((a, b) => a[1].localeCompare(b[1])),
      f.account,
    ),
    // A row whose region was not recorded says so in its cell; a blank choice would sit beside "any" and filter
    // nothing a reader can name.
    select("region", FILTER_WORDS.region, pairs(all.map((r) => r.region).filter((x) => x !== "")), f.region),
    select(
      "kind",
      FILTER_WORDS.kind,
      LONG_TAIL_KINDS.map((k) => [k, KIND_WORD[k]]),
      f.kind,
    ),
    select(
      "exploited",
      FILTER_WORDS.exploited,
      LONG_TAIL_EXPLOITED.map((e) => [e, EXPLOITED_WORD[e]]),
      f.exploited,
    ),
    select("internet", FILTER_WORDS.internet, yesNoOpts, yn(f.internet)),
    select(
      "confidence",
      FILTER_WORDS.confidence,
      (["confirmed", "likely", "unconfirmed", "name_only"] as const).map((c) => [c, CONFIDENCE_WORD[c]]),
      f.confidence,
    ),
    select("fix", FILTER_WORDS.fix, yesNoOpts, yn(f.fix)),
  ].join(
    " ",
  )} <button type="submit">${escHtml(FILTER_WORDS.apply)}</button> <a href="/vulnerabilities#long-tail">${escHtml(FILTER_WORDS.clear)}</a></fieldset></form>`;
  const groups = byResource(shown);
  const pages = Math.max(1, Math.ceil(groups.length / LONG_TAIL_PAGE));
  const page = Math.min(pages, Math.max(1, asked));
  const table =
    groups.length === 0
      ? `<p class="empty-line">${escHtml(SECTION_WORDS.long_tail_none)}</p>`
      : `<p class="muted">${escHtml(FILTER_WORDS.usual)}</p><div class="vscroll"><table class="vtbl vlong"><thead><tr><th>What</th><th>Kind</th><th>Account</th><th>Region</th><th>Advisories</th></tr></thead><tbody>${groups
          .slice((page - 1) * LONG_TAIL_PAGE, page * LONG_TAIL_PAGE)
          .map(resourceRow)
          .join("")}</tbody></table></div>${longTailPager(f, page, pages)}`;
  const csv = `/vulnerabilities/long-tail.csv${filterQuery(f)}`;
  const json = `/vulnerabilities/long-tail.json${filterQuery(f)}`;
  const rawCsv = `/vulnerabilities/long-tail.csv${filterQuery(f, { raw: "1" })}`;
  const rawJson = `/vulnerabilities/long-tail.json${filterQuery(f, { raw: "1" })}`;
  const downloads = `<p class="vdl"><a class="button" href="${escHtml(csv)}">${escHtml(FILTER_WORDS.csv)}</a> <a class="button" href="${escHtml(json)}">${escHtml(FILTER_WORDS.json)}</a></p><p class="muted">${escHtml(FILTER_WORDS.handles_note)} <a href="${escHtml(rawCsv)}">${escHtml(FILTER_WORDS.csv)} with names</a> · <a href="${escHtml(rawJson)}">${escHtml(FILTER_WORDS.json)} with names</a></p>`;
  return `<section class="card" id="long-tail"><h2>${escHtml(SECTION_WORDS.long_tail)}</h2><p class="lede">${escHtml(SECTION_WORDS.long_tail_lede)}</p>${form}<p>${escHtml(FILTER_WORDS.matched(shown.length, all.length, groups.length))}</p>${table}${downloads}</section>`;
}

function acceptedRow(r: AcceptedRow, now: number): string {
  const reason = ACCEPTED_REASON_WORD[r.source === "scanner" ? "scanner" : r.reason] ?? r.reason;
  const left =
    r.ends_ms === null ? ACCEPTED_WORDS.open_ended : ACCEPTED_WORDS.left(Math.ceil((r.ends_ms - now) / 86_400_000));
  const by = r.source === "scanner" || r.signer === null ? ACCEPTED_WORDS.by_scanner : r.signer;
  const adv = r.advisory === null ? "" : ` ${advLink(r.advisory)}`;
  return `<tr><td data-label="${ACCEPTED_WORDS.head_reason}">${escHtml(reason)}</td><td data-label="${ACCEPTED_WORDS.head_what}">${resLink(r.handle, untrustedHtml(r.handle))}${adv}</td><td data-label="${ACCEPTED_WORDS.head_by}">${untrustedHtml(by)}</td><td data-label="${ACCEPTED_WORDS.head_ends}">${escHtml(left)}</td></tr>`;
}

function acceptedSection(m: VulnPageModel, now: number): string {
  if (m.accepted.length === 0 && !m.exceptions_unread) return "";
  const notice = m.exceptions_unread
    ? noticeBox({ tone: "warn", messageHtml: escHtml(ACCEPTED_WORDS.unread), tag: "p" })
    : "";
  const body =
    m.accepted.length === 0
      ? ""
      : expandable(
          m.accepted,
          TABLE_ROWS,
          (rows) =>
            `<table class="vtbl"><thead><tr><th>${ACCEPTED_WORDS.head_reason}</th><th>${ACCEPTED_WORDS.head_what}</th><th>${ACCEPTED_WORDS.head_by}</th><th>${ACCEPTED_WORDS.head_ends}</th></tr></thead><tbody>${rows
              .map((r) => acceptedRow(r, now))
              .join("")}</tbody></table>`,
        );
  return `<section class="card" id="accepted"><h2>${escHtml(SECTION_WORDS.accepted)}</h2><p class="lede">${escHtml(SECTION_WORDS.accepted_lede)}</p>${notice}${body}<p><a href="/settings?tab=waits#exceptions">${escHtml(ACCEPTED_WORDS.verify)}</a></p></section>`;
}

interface Side {
  readonly key: string;
  readonly html: string;
  readonly count: number;
  readonly worst: number;
}

/** By resource and By advisory are the same matches grouped two ways; each distinct pair counts once. */
export function groupings(m: VulnPageModel): { resources: Side[]; advisories: Side[] } {
  const pairs = new Map<string, { band: Band; handle: string; name: string; advisory: string }>();
  const rank = (b: Band): number => BANDS.indexOf(b);
  const add = (band: Band, handle: string, name: string, advisory: string): void => {
    const k = `${handle}\u0000${advisory}`;
    const had = pairs.get(k);
    if (had === undefined || rank(band) < rank(had.band)) pairs.set(k, { band, handle, name, advisory });
  };
  for (const u of m.units) for (const x of u.matches) add(u.band, x.handle, x.name ?? x.handle, x.advisory);
  for (const r of m.long_tail) add(r.band, r.handle, r.name, r.advisory);
  const res = new Map<string, { name: string; n: number; worst: number }>();
  const adv = new Map<string, { n: number; worst: number }>();
  for (const p of pairs.values()) {
    const r = res.get(p.handle) ?? { name: p.name, n: 0, worst: 9 };
    r.n += 1;
    r.worst = Math.min(r.worst, rank(p.band));
    res.set(p.handle, r);
    const a = adv.get(p.advisory) ?? { n: 0, worst: 9 };
    a.n += 1;
    a.worst = Math.min(a.worst, rank(p.band));
    adv.set(p.advisory, a);
  }
  const order = (a: { count: number; worst: number; key: string }, b: typeof a): number =>
    a.worst - b.worst || b.count - a.count || (a.key < b.key ? -1 : 1);
  return {
    resources: [...res]
      .map(([k, v]) => ({ key: k, html: resLink(k, subjectHtml(v.name)), count: v.n, worst: v.worst }))
      .sort(order),
    advisories: [...adv].map(([k, v]) => ({ key: k, html: advLink(k), count: v.n, worst: v.worst })).sort(order),
  };
}

function sideSection(id: string, title: string, lede: string, rows: readonly Side[], head: string): string {
  const body =
    rows.length === 0
      ? `<p class="empty-line">${escHtml(SECTION_WORDS.tables_none)}</p>`
      : expandable(
          rows,
          GROUPING_ROWS,
          (part) =>
            `<table class="vtbl"><thead><tr><th>${escHtml(head)}</th><th>Priority</th><th>Matches</th></tr></thead><tbody>${part
              .map(
                (r) =>
                  `<tr><td data-label="${escHtml(head)}">${r.html}</td><td data-label="Priority">${escHtml(BAND_NAME[BANDS[r.worst] ?? "long_tail"])}</td><td data-label="Matches">${fmt(r.count)}</td></tr>`,
              )
              .join("")}</tbody></table>`,
        );
  return `<section class="card" id="${id}"><h2>${escHtml(title)}</h2><p class="lede">${escHtml(lede)}</p>${body}</section>`;
}

function runsSection(m: VulnPageModel): string {
  const rows = m.runs
    .map((r) => {
      const name = ECOSYSTEM_WORD[r.ecosystem] ?? "other software";
      const src = SOURCE_WORD[r.source] ?? "another source";
      const can = r.authoritative ? RUNS_WORDS.authoritative : RUNS_WORDS.only_reports;
      return `<tr><td data-label="Kind">${escHtml(name)}</td><td data-label="Source">${escHtml(src)}</td><td data-label="Read">${escHtml(RUNS_WORDS.line(r.read, r.total))}</td><td data-label="A clean result means">${escHtml(can)}</td></tr>`;
    })
    .join("");
  const body =
    rows === ""
      ? `<p class="empty-line">${escHtml(RUNS_WORDS.none)}</p>`
      : `<table class="vtbl"><thead><tr><th>Kind</th><th>Source</th><th>Read</th><th>A clean result means</th></tr></thead><tbody>${rows}</tbody></table>`;
  return `<section class="card" id="runs"><h2>${escHtml(SECTION_WORDS.runs)}</h2><p class="lede">${escHtml(SECTION_WORDS.runs_lede)}</p>${body}</section>`;
}

function enableSection(m: VulnPageModel): string {
  const body =
    m.enable.length === 0 ? `<p class="empty-line">${escHtml(SECTION_WORDS.enable_none)}</p>` : enableBody(m.enable);
  return `<section class="card" id="enable"><h2>${escHtml(SECTION_WORDS.enable)}</h2><p class="lede">${escHtml(SECTION_WORDS.enable_lede)}</p>${body}</section>`;
}

// `unread` carries the sentence of the newest full scan's state (words/vuln-state.ts) when there is one: a scan that
// matched nothing, with why and when the next one runs, or a read that failed, since when. Without one the page says the
// data could not be read.
export type VulnPageState =
  | { readonly kind: "model"; readonly model: VulnPageModel; readonly fetch?: AdvisoryStatus | null }
  | { readonly kind: "first_run"; readonly running?: string }
  | {
      readonly kind: "unread";
      readonly sentence?: string;
      readonly waitingForFeed?: boolean;
      readonly source_reads?: VulnSourceReads;
    };

export interface VulnPageOptions {
  readonly now_ms: number;
  readonly filters: LongTailFilters;
  readonly unit: string | null;
  /** The page of the lower-priority list, from 1. */
  readonly page?: number;
  readonly keeper: boolean;
  /** Harden's proposal rows (the live snapshot's `harden`), for each Fix-now card's link to its fix proposal. */
  readonly harden?: readonly { readonly id: string; readonly findings: readonly string[] }[];
  /** Canonical advisory-list status, shared identically with Settings, Install, Health, and Version. */
  readonly advisory?: CanonicalAdvisoryStatus;
}

export function countsOf(m: VulnPageModel): Record<Band, number> {
  const counts: Record<Band, number> = { fix_now: 0, this_week: 0, plan: 0, long_tail: m.long_tail.length };
  for (const u of m.units) if (u.band !== "long_tail") counts[u.band] += 1;
  return counts;
}

function sourcesSection(read: VulnSourceReads | undefined): string {
  if (read === undefined || read.receipts.length === 0) return "";
  const W = SOURCE_READ_WORDS;
  const unread = "No scan result recorded for this source.";
  const states = { ...W.state, not_enabled: "Disabled", unread };
  const accounts = new Set(read.receipts.map((r) => r.scope.account));
  const rows = Object.entries(W.labels)
    .map(([source, label]) => {
      const receipts = read.receipts.filter((r) => r.source === source);
      if (receipts.length === 0) {
        return `<tr><th scope="row">${escHtml(label ?? source)}</th><td data-label="${escHtml(W.result)}">${escHtml(unread)}</td></tr>`;
      }
      if (receipts.length <= 2) {
        const inline = receipts
          .map((r) => {
            const place = "region" in r.scope ? r.scope.region : r.scope.cluster;
            const scope = accounts.size > 1 ? `${place} (${r.scope.account})` : place;
            return r.state === "read" ? W.read(scope, r.resources_seen) : W.answer(states[r.state], scope);
          })
          .join(" · ");
        return `<tr><th scope="row">${escHtml(label ?? source)}</th><td data-label="${escHtml(W.result)}">${escHtml(inline)}</td></tr>`;
      }
      const readReceipts = receipts.filter((r) => r.state === "read");
      const totalResources = readReceipts.reduce((sum, r) => sum + r.resources_seen, 0);
      const otherCounts = new Map<Exclude<(typeof receipts)[number]["state"], "read">, number>();
      const place =
        receipts.every((r) => "region" in r.scope) &&
        new Set(receipts.map((r) => "region" in r.scope && r.scope.region)).size === receipts.length
          ? "region"
          : receipts.every((r) => "cluster" in r.scope)
            ? "cluster"
            : "location";
      for (const r of receipts) {
        if (r.state !== "read") otherCounts.set(r.state, (otherCounts.get(r.state) ?? 0) + 1);
      }
      const otherNote =
        otherCounts.size === 0
          ? ""
          : ` · ${[...otherCounts.entries()]
              .map(([st, n]) => `${states[st]} in ${fmt(n)} ${place}${n === 1 ? "" : "s"}`)
              .join(", ")}`;
      const summaryLine =
        readReceipts.length > 0
          ? W.summary_read(totalResources, readReceipts.length, otherNote)
          : otherNote.replace(/^ · /, "") || unread;
      const ordered = [...receipts].sort((a, b) => b.resources_seen - a.resources_seen);
      const detailRows = ordered
        .map((r) => {
          const place = "region" in r.scope ? r.scope.region : r.scope.cluster;
          const scope = accounts.size > 1 ? `${place} (${r.scope.account})` : place;
          const answer = r.state === "read" ? `${fmt(r.resources_seen)}` : states[r.state];
          return `<tr><td data-label="Scope">${escHtml(scope)}</td><td data-label="Result">${escHtml(answer)}</td></tr>`;
        })
        .join("");
      const fold = `<details class="fold" data-source-regions><summary>${escHtml(W.breakdown(receipts.length))}</summary><table class="vtbl"><thead><tr><th>Scope</th><th>Result</th></tr></thead><tbody>${detailRows}</tbody></table></details>`;
      return `<tr><th scope="row">${escHtml(label ?? source)}</th><td data-label="${escHtml(W.result)}"><p data-source-summary>${escHtml(summaryLine)}</p>${fold}</td></tr>`;
    })
    .join("");
  return `<section class="card" id="source-reads"><h2>${escHtml(W.title)}</h2><p>${escHtml(isoDateTimeWords(read.at))}</p><table class="vtbl"><thead><tr><th>${escHtml(W.source)}</th><th>${escHtml(W.result)}</th></tr></thead><tbody>${rows}</tbody></table></section>`;
}

export function vulnsBody(state: VulnPageState, o: VulnPageOptions): string {
  const W = VULN_PAGE_WORDS;
  const waiting = state.kind === "unread" && state.waitingForFeed;
  const advisoryLine =
    o.advisory === undefined || (waiting && o.advisory.state === "not_loaded" && !o.advisory.failing)
      ? ""
      : advisoryStatusHtml(o.advisory);
  const band = o.filters.band;
  const bandFilter =
    band == null || BAND_NAME[band] === undefined
      ? ""
      : noticeBox({
          tone: "info",
          messageHtml: escHtml(SOURCE_READ_WORDS.applied_band(BAND_NAME[band])),
          next: { href: "/vulnerabilities", label: SOURCE_READ_WORDS.clear_filter },
          attrs: ` data-band-filter="${escHtml(band)}"`,
        });
  const head = `${pageShellHeader(W.title)}<p class="lede">${escHtml(W.lede)}</p>${bandFilter}`;
  if (state.kind === "first_run") {
    const said = state.running === undefined ? W.first_run : W.first_running(state.running);
    return `${head}<section class="card" id="fixes">${advisoryLine}<p class="empty-line">${escHtml(said)} <a href="/runs">${escHtml(START_WORDS.see_scan)}</a></p></section>`;
  }
  if (state.kind === "unread")
    return `${head}<section class="card" id="fixes">${advisoryLine}${noticeBox({
      tone: "warn",
      messageHtml: escHtml(state.sentence ?? W.unread),
      ...(state.sentence === undefined
        ? { next: { href: "/vulnerabilities", label: "Retry vulnerability read" } }
        : {}),
      className: "warn",
      exactClass: true,
      tag: "p",
    })}${state.sentence === undefined ? "" : `<p><a href="/runs">Open Runs</a></p>`}</section>${sourcesSection(state.source_reads)}`;
  const m = state.model;
  const unit = o.unit !== null && UNIT_ID.test(o.unit) ? o.unit : null;
  const byBand = (b: Band): VulnUnitView[] => m.units.filter((u) => u.band === b);
  const nothingRead = m.read.n === 0 && m.units.length === 0 && m.long_tail.length === 0;
  const empty = nothingRead
    ? noticeBox({
        tone: "warn",
        messageHtml: escHtml(W.nothing_enabled),
        className: "warn",
        exactClass: true,
        tag: "p",
      })
    : "";
  const g = groupings(m);
  return [
    head,
    advisoryLine,
    strip(m, countsOf(m), o.now_ms, state.fetch ?? null),
    advisorySearch(),
    empty,
    subnav(),
    `<div id="fixes">${fixNowSection(byBand("fix_now"), unit, o.keeper, unitProposals(m.units, o.harden))}</div>`,
    newTodaySection(m),
    unitTable(SECTION_WORDS.this_week, BAND_ANCHOR.this_week, byBand("this_week"), unit, o.keeper),
    unitTable(SECTION_WORDS.plan, BAND_ANCHOR.plan, byBand("plan"), unit, o.keeper),
    longTailSection(m, o.filters, o.page ?? 1),
    acceptedSection(m, o.now_ms),
    sideSection("by-resource", SECTION_WORDS.by_resource, SECTION_WORDS.by_resource_lede, g.resources, "What"),
    sideSection("by-advisory", SECTION_WORDS.by_advisory, SECTION_WORDS.by_advisory_lede, g.advisories, "Advisory"),
    sourcesSection(m.source_reads),
    runsSection(m),
    enableSection(m),
    vulnRepairTemplates(),
  ].join("");
}

// The newest full scan's match through the one state reader when the console wires it: that reader logs a failed read
// once, at warn, so the page logs nothing of its own. Without it, the page's own reader, whose throw is "not read".
async function readState(ctx: RequestContext, purpose: "summary" | "decisions"): Promise<VulnPageState> {
  const s = await readVulnState(ctx, purpose).catch((e: unknown) => {
    ctx.deps.log.debug("console.read.failed", { read: "vulns", error: errorInfo(e) });
    return "unread" as const;
  });
  if (s === "unread") return { kind: "unread" };
  if (s !== null) {
    if (s.kind === "model") return { kind: "model", model: s.model, fetch: s.fetch ?? null };
    const held = heldBy(s, ctx.now.getTime());
    return held === null || held.kind === "first_run"
      ? { kind: "first_run" }
      : {
          kind: "unread",
          sentence: held.sentence,
          waitingForFeed: s.kind === "unmatched" && s.reason === "feed_not_fetched",
          ...(s.kind === "unmatched" && s.source_reads !== undefined ? { source_reads: s.source_reads } : {}),
        };
  }
  const read = ctx.deps.vulns;
  if (read === undefined) return { kind: "first_run" };
  try {
    const model = await read();
    return model === null ? { kind: "first_run" } : { kind: "model", model, fetch: null };
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "vulns", error: errorInfo(e) });
    return { kind: "unread" };
  }
}

async function isKeeper(ctx: RequestContext): Promise<boolean> {
  const a = ctx.deps.authority;
  if (a === undefined || ctx.role !== "keeper") return false;
  try {
    return a.keeperOf(ctx.identity, await a.fold()) !== null;
  } catch {
    return false;
  }
}

// The rows Harden draws: none while the agents run rules-only (hardenBody), so no card links to a row it would not draw.
function hardenRows(read: LiveRead, installed = false): Pick<VulnPageOptions, "harden"> {
  const rows =
    read.kind === "ok" && (installed || read.snap.agent.state !== "rules_only") ? read.snap.harden : undefined;
  return rows === undefined ? {} : { harden: rows };
}

// Before any software was read: while the install's first full scan runs, the page says that scan reads it.
async function withFirstScan(ctx: RequestContext, state: VulnPageState): Promise<VulnPageState> {
  if (state.kind !== "first_run") return state;
  const now = ctx.now.getTime();
  const first = await firstScanStage(ctx.deps, now);
  if (first.kind === "failed") return { kind: "unread" };
  const at = first.kind === "running" ? Date.parse(first.since) : Number.NaN;
  return Number.isFinite(at) ? { kind: "first_run", running: clockOnWords(at, now) } : state;
}

async function pageRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const [state, advisory, keeper, live] = await Promise.all([
    readState(ctx, "decisions").then((s) => withFirstScan(ctx, s)),
    readCanonicalAdvisory(ctx),
    isKeeper(ctx),
    readLive(ctx),
  ]);
  const body = vulnsBody(state, {
    now_ms: ctx.now.getTime(),
    filters: readFilters(ctx.req.query),
    unit: ctx.req.query.get("unit"),
    page: pageOf(ctx.req.query.get("page")),
    keeper,
    ...hardenRows(live, ctx.deps.config.installedScanner),
    ...(advisory === undefined ? {} : { advisory }),
  });
  return html(
    200,
    shell({
      title: VULN_PAGE_WORDS.title,
      nonce: ctx.nonce,
      instance: ctx.deps.config.config.instance_id,
      role: ctx.role,
      active: "vulns",
      body,
    }),
  );
}

async function downloadRoute(ctx: RequestContext): Promise<ConsoleResponse> {
  const state = await readState(ctx, "summary");
  if (state.kind !== "model") return { status: 404, body: "", contentType: "text/html" };
  const rows = applyFilters(state.model.long_tail, readFilters(ctx.req.query));
  const raw = ctx.req.query.get("raw") === "1";
  return ctx.params.format === "csv"
    ? { status: 200, body: longTailCsv(rows, raw), contentType: "text/csv", download: "vulnerabilities-long-tail.csv" }
    : {
        status: 200,
        body: longTailJson(rows, raw),
        contentType: "application/json",
        download: "vulnerabilities-long-tail.json",
      };
}

export const VULN_ROUTES: Route[] = [
  {
    method: "GET",
    pattern: /^\/vulnerabilities\/long-tail\.(?<format>csv|json)$/,
    template: "/vulnerabilities/long-tail",
    role: "viewer",
    handle: downloadRoute,
  },
  {
    method: "GET",
    pattern: /^\/vulnerabilities$/,
    template: "/vulnerabilities",
    role: "viewer",
    handle: pageRoute,
  },
];
