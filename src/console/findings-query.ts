import type { ExceptionView } from "../authority/kernel/fold.js";
import { escHtml } from "../render/dashboard.js";
import { type DashboardInput, isBoardNodePortAssessment } from "../render/dashboard-types.js";
import { fmtInt } from "../render/layouts.js";
import { projectAccount, projectScope } from "../rules/evidence-view.js";
import { MAX_RENEW_BATCH, renewalMaxDays } from "./authority/exceptions.js";
import { sentenceText } from "./model/cases.js";
import { isPassThrough } from "./model/provenance.js";
import { OPEN_FINDING_STATES } from "./model/scan-counts.js";
import { type Arrange, arrangeParams, DEFAULT_ARRANGE, problemKeyOf } from "./pages/findings-links.js";
import { parseAllowedQuery, type QueryParamSpec } from "./query.js";
import { EXCEPTIONS_SECTION, RENEW_BATCH_WORDS } from "./words/exceptions.js";
import { kindWords, resourceKindWords, SECOND_CHECK_WORDS } from "./words/finding.js";
import { findingSays, rowWhat, showsName } from "./words/row.js";
import { dateWords } from "./words/when.js";

export type BoardFinding = DashboardInput["findings"][number];
export type Severity = BoardFinding["severity"];

export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

export const STATE_FILTERS = {
  open: { label: "open", states: [...OPEN_FINDING_STATES] },
  new: { label: "new", states: ["NEW"] },
  changed: { label: "changed", states: ["CHANGED"] },
  reopened: { label: "reopened", states: ["REOPENED"] },
  persisting: { label: "still open", states: ["PERSISTING", "OPEN"] },
  unobserved: { label: "not checked", states: ["UNOBSERVED"] },
  suppressed: { label: "on hold", states: ["SUPPRESSED"] },
  resolved: { label: "closed", states: ["RESOLVED"] },
  baseline: { label: "found by the first scan", states: ["BASELINE"] },
  learning: { label: "learning", states: ["LEARNING"] },
  shadow: { label: "would have fired", states: ["SHADOW"] },
} as const satisfies Readonly<Record<string, { label: string; states: readonly BoardFinding["state"][] }>>;
export type StateFilter = keyof typeof STATE_FILTERS;

export const VERDICT_FILTERS = {
  verified: "supported",
  disputed: "contradicted",
  unsettled: "unsupported",
  none: null,
} as const;
export type VerdictFilter = keyof typeof VERDICT_FILTERS;

export const SOURCE_FILTERS = ["warden", "provider"] as const;
export type SourceFilter = (typeof SOURCE_FILTERS)[number];

export const AGE_FILTERS = ["24h", "7d", "30d", ">30d"] as const;
export type AgeFilter = (typeof AGE_FILTERS)[number];

export const AGE_LABELS: Readonly<Record<AgeFilter, string>> = Object.freeze({
  "24h": "Last 24 hours",
  "7d": "Last 7 days",
  "30d": "Last 30 days",
  ">30d": "Older than 30 days",
});

export const SOURCE_LABELS: Readonly<Record<SourceFilter, string>> = Object.freeze({
  warden: "Warden",
  provider: "GuardDuty",
});

export interface FindingFilters {
  sev: Severity | null;
  state: StateFilter | null;
  rule: string | null;
  acct: string | null;
  region?: string | null;
  resource_type?: string | null;
  source?: SourceFilter | null;
  age?: AgeFilter | null;
  q?: string | null;
  verdict: VerdictFilter | null;
  decided: "yes" | "no" | null;
  handled: "yes" | "no" | null;
  problem?: string | null;
}

export const NO_FILTERS: Readonly<FindingFilters> = {
  sev: null,
  state: null,
  rule: null,
  acct: null,
  verdict: null,
  decided: null,
  handled: null,
};

export const FILTER_NAMES = [
  "sev",
  "state",
  "rule",
  "acct",
  "region",
  "resource_type",
  "source",
  "age",
  "q",
  "verdict",
  "decided",
  "handled",
  "problem",
] as const;
export type FilterName = (typeof FILTER_NAMES)[number];

export function boardAccounts(board: DashboardInput): { id: string; alias?: string }[] {
  const byId = new Map<string, string | undefined>();
  for (const a of board.accounts) byId.set(a.id, a.alias);
  for (const f of board.findings) {
    const account = projectAccount(f);
    if (!byId.has(account.id)) byId.set(account.id, account.alias);
  }
  return [...byId]
    .filter(([id]) => ACCOUNT_RE.test(id))
    .map(([id, alias]) => (alias === undefined ? { id } : { id, alias }))
    .sort((a, b) => a.id.localeCompare(b.id));
}

export const FILTER_WORD: Readonly<Record<FilterName, string>> = {
  sev: "severity",
  state: "state",
  rule: "rule",
  acct: "account",
  region: "region",
  resource_type: "resource type",
  source: "source",
  age: "age",
  q: "search",
  verdict: "second check",
  decided: "hold",
  handled: "handled",
  problem: "problem",
};

function filterLabel(name: FilterName, value: string, board: DashboardInput): string {
  switch (name) {
    case "sev":
      return `Severity ${value}`;
    case "state":
      return `State ${STATE_FILTERS[value as StateFilter].label}`;
    case "rule":
      return `Rule ${value}`;
    case "acct": {
      const alias = boardAccounts(board).find((a) => a.id === value)?.alias;
      return `Account ${alias === undefined ? value : `${alias} (${value})`}`;
    }
    case "region":
      return `Region ${value}`;
    case "resource_type":
      return `Resource type ${resourceKindWords(value)}`;
    case "source":
      return `From ${SOURCE_LABELS[value as SourceFilter]}`;
    case "age":
      return `Age ${AGE_LABELS[value as AgeFilter]}`;
    case "q":
      return `Search “${value}”`;
    case "verdict":
      return VERDICT_FILTERS[value as VerdictFilter] === null
        ? "No second check"
        : SECOND_CHECK_WORDS[VERDICT_FILTERS[value as VerdictFilter] ?? "supported"];
    case "decided":
      return value === "yes" ? "On hold" : "Not on hold";
    case "handled":
      return value === "yes" ? "Already handled" : "Not yet handled";
    case "problem": {
      const one = board.findings.find((f) => problemKeyOf(f.rule_id, f.title) === value);
      return one === undefined ? "One problem" : `Only: ${rowWhat(one)}`;
    }
  }
}

export function filterBar(
  filters: FindingFilters,
  board: DashboardInput,
  arrange: Arrange,
  linkedLabel: string | null,
): string {
  const active = FILTER_NAMES.filter((name) => name !== "sev" && filters[name] != null);
  if (active.length === 0 && arrange.link === null) return "";
  const chip = (label: string, href: string) =>
    `<a class="control" href="${escHtml(href)}" aria-label="Remove the filter ${escHtml(label)}">${escHtml(label)} ×</a>`;
  const linkChip = linkedLabel === null ? "" : chip(linkedLabel, findingsHref(filters, 1, { ...arrange, link: null }));
  const chips = active
    .map((name) =>
      chip(filterLabel(name, filters[name] as string, board), findingsHref({ ...filters, [name]: null }, 1, arrange)),
    )
    .join("");
  const clear = findingsHref({ ...NO_FILTERS, sev: filters.sev }, 1, { ...arrange, link: null });
  return `<div class="filterbar">${linkChip}${chips}<a class="control" href="${escHtml(clear)}">Clear filters</a></div>`;
}

/** The 9 user-facing filter facets exposed by the Findings filter bar and CSV export. */
export const FILTER_BAR_FACETS = [
  "severity",
  "account",
  "region",
  "rule",
  "resource_type",
  "source",
  "state",
  "age",
  "q",
] as const;

const RULE_RE = /^(?:V-[0-9]{3}[a-z]?|LR-[0-9]{2}[a-z]?|CR-[0-9]{3})$/;
const ACCOUNT_RE = /^[0-9]{12}$/;
const REGION_RE = /^(?:global|[a-z]{2}(?:-[a-z]+)+-\d)$/;
const RESOURCE_TYPE_RE = /^[A-Za-z0-9_.:/-]{1,64}$/;
const PROBLEM_KEY_RE = /^[0-9a-f]{12}$/;
const PAGE_RE = /^[1-9][0-9]{0,5}$/;
const HELD_ID_RE = /^(?:S-[0-9]{4,}|D-[0-9A-HJKMNP-TV-Z]{26}|K-[1-9][0-9]*)$/;
// biome-ignore lint/suspicious/noControlCharactersInRegex: reject control chars in search query
const QUERY_CTRL_RE = /[\u0000-\u001f\u007f]/;
const MAX_Q_LEN = 200;
const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

const STATE_KEYS = Object.keys(STATE_FILTERS) as StateFilter[];
const VERDICT_KEYS = Object.keys(VERDICT_FILTERS) as VerdictFilter[];

type FindingsQueryKey = FilterName | "severity" | "account";

const FINDINGS_QUERY_SPECS: readonly QueryParamSpec<FindingsQueryKey>[] = Object.freeze([
  { name: "sev", label: "Severity", accepted: SEVERITIES },
  { name: "severity", label: "Severity", accepted: SEVERITIES },
  { name: "state", label: "State", accepted: STATE_KEYS },
  {
    name: "rule",
    label: "Rule",
    accepted: [],
    accept: (v) => RULE_RE.test(v),
    acceptedLabel: "a rule id (e.g. V-001)",
  },
  {
    name: "acct",
    label: "Account",
    accepted: [],
    accept: (v) => ACCOUNT_RE.test(v),
    acceptedLabel: "12-digit AWS account",
  },
  {
    name: "account",
    label: "Account",
    accepted: [],
    accept: (v) => ACCOUNT_RE.test(v),
    acceptedLabel: "12-digit AWS account",
  },
  {
    name: "region",
    label: "Region",
    accepted: [],
    accept: (v) => REGION_RE.test(v),
    acceptedLabel: "AWS Region or global",
  },
  {
    name: "resource_type",
    label: "Resource type",
    accepted: [],
    accept: (v) => RESOURCE_TYPE_RE.test(v),
    acceptedLabel: "a resource type",
  },
  { name: "source", label: "Source", accepted: SOURCE_FILTERS },
  { name: "age", label: "Age", accepted: AGE_FILTERS },
  {
    name: "q",
    label: "Search",
    accepted: [],
    accept: (v) => v.length > 0 && v.length <= MAX_Q_LEN && !QUERY_CTRL_RE.test(v),
    acceptedLabel: "text up to 200 characters",
  },
  { name: "verdict", label: "Verdict", accepted: VERDICT_KEYS },
  { name: "decided", label: "Suppression", accepted: ["yes", "no"] },
  { name: "handled", label: "Handled", accepted: ["yes", "no"] },
  {
    name: "problem",
    label: "Problem",
    accepted: [],
    accept: (v) => PROBLEM_KEY_RE.test(v),
    acceptedLabel: "12-hex problem key",
  },
]);

const KNOWN_QUERY_KEYS = new Set<string>(FINDINGS_QUERY_SPECS.map((s) => s.name));

function canonicalFilterName(key: FindingsQueryKey): FilterName {
  if (key === "severity") return "sev";
  if (key === "account") return "acct";
  return key;
}

export interface FindingsQuery {
  filters: FindingFilters;
  page: number;
  ignored: FilterName[];
}

export function parseFindingsQuery(query: URLSearchParams): FindingsQuery {
  const ignoredSet = new Set<FilterName>();
  const cleaned = new URLSearchParams();
  for (const spec of FINDINGS_QUERY_SPECS) {
    const rawValues = query
      .getAll(spec.name)
      .map((v) => v.trim())
      .filter((v) => v !== "");
    if (rawValues.length === 0) continue;
    if (rawValues.length > 1) {
      ignoredSet.add(canonicalFilterName(spec.name));
      continue;
    }
    cleaned.set(spec.name, rawValues[0] as string);
  }
  const parsed = parseAllowedQuery(cleaned, FINDINGS_QUERY_SPECS, "/findings");
  for (const item of parsed.ignored) {
    if (KNOWN_QUERY_KEYS.has(item.name)) {
      ignoredSet.add(canonicalFilterName(item.name as FindingsQueryKey));
    }
  }
  const v = parsed.values;
  const sev = (v.sev ?? v.severity ?? null) as Severity | null;
  const acct = (v.acct ?? v.account ?? null) as string | null;
  const problem = v.problem ?? null;
  const filters: FindingFilters = {
    sev,
    state: (v.state ?? null) as StateFilter | null,
    rule: v.rule ?? null,
    acct,
    verdict: (v.verdict ?? null) as VerdictFilter | null,
    decided: (v.decided ?? null) as "yes" | "no" | null,
    handled: (v.handled ?? null) as "yes" | "no" | null,
    ...(v.region === undefined ? {} : { region: v.region }),
    ...(v.resource_type === undefined ? {} : { resource_type: v.resource_type }),
    ...(v.source === undefined ? {} : { source: v.source as SourceFilter }),
    ...(v.age === undefined ? {} : { age: v.age as AgeFilter }),
    ...(v.q === undefined ? {} : { q: v.q }),
    ...(problem === null ? {} : { problem }),
  };
  const pageText = (query.get("page") ?? "").trim();
  return { filters, page: PAGE_RE.test(pageText) ? Number(pageText) : 1, ignored: [...ignoredSet] };
}

// The provider's alerts are the rows every headline counts apart (console/model/provenance.ts): GuardDuty's own grade
// passed through. A Warden check about GuardDuty (an archive by hand, a cross-check) is Warden's.
export function findingSourceKind(f: Pick<BoardFinding, "rule_id" | "title">): SourceFilter {
  return isPassThrough(f) ? "provider" : "warden";
}

export function findingRegionOf(f: BoardFinding): string {
  return projectScope(f).region ?? "global";
}

export function findingAgeMs(f: BoardFinding, nowMs?: number): number {
  const first = Date.parse(f.first_seen);
  if (nowMs !== undefined && Number.isFinite(first)) {
    return Math.max(0, nowMs - first);
  }
  if (f.age_days > 0) return f.age_days * DAY_MS;
  const last = Date.parse(f.last_seen);
  if (Number.isFinite(first) && Number.isFinite(last)) {
    return Math.max(0, last - first);
  }
  return 0;
}

export function matchesAgeFilter(f: BoardFinding, age: AgeFilter, nowMs?: number): boolean {
  const ms = findingAgeMs(f, nowMs);
  switch (age) {
    case "24h":
      return ms <= 24 * HOUR_MS;
    case "7d":
      return ms <= 7 * DAY_MS;
    case "30d":
      return ms <= 30 * DAY_MS;
    case ">30d":
      return ms > 30 * DAY_MS;
  }
}

// A copied row holds the marks around its names, which only a screen reader is told.
const searchText = (text: string): string => text.replace(/[‹›]/g, "").trim().toLowerCase();

/** By the row's own sentence, by every name the finding holds and a page shows, and by where it is. */
export function matchesSearchQuery(f: BoardFinding, q: string): boolean {
  const needle = searchText(q);
  if (needle === "") return true;
  const has = (text: string): boolean => searchText(text).includes(needle);
  const account = projectAccount(f);
  const scope = projectScope(f);
  return (
    [
      f.title,
      f.rule_id,
      f.fid,
      account.id,
      account.alias ?? "",
      scope.region ?? "global",
      scope.cluster ?? "",
      sentenceText(findingSays(f)),
    ].some(has) || f.resources.some((r) => has(r.type) || (r.name !== undefined && has(r.name) && showsName(r)))
  );
}

/** Several types are one kind to a person: a user is a user in IAM and in the credential report. */
const sameKind = (a: string, b: string): boolean => kindWords(a)[0] === kindWords(b)[0];

export function isHeldFinding(f: BoardFinding): boolean {
  return f.suppression !== undefined && HELD_ID_RE.test(f.suppression.id);
}

export function matchesFindingFilters(f: BoardFinding, filters: FindingFilters, nowMs?: number): boolean {
  if (filters.sev !== null && f.severity !== filters.sev) return false;
  if (filters.state === "unobserved" && isBoardNodePortAssessment(f)) return false;
  if (filters.state !== null && !(STATE_FILTERS[filters.state].states as readonly string[]).includes(f.state)) {
    return false;
  }
  if (filters.rule !== null && f.rule_id !== filters.rule) return false;
  if (filters.acct !== null && projectScope(f).account !== filters.acct) return false;
  if (filters.region != null && findingRegionOf(f) !== filters.region) return false;
  const type = filters.resource_type;
  if (type != null && !f.resources.some((r) => sameKind(r.type, type))) return false;
  if (filters.source != null && findingSourceKind(f) !== filters.source) return false;
  if (filters.age != null && !matchesAgeFilter(f, filters.age, nowMs)) return false;
  if (filters.q != null && !matchesSearchQuery(f, filters.q)) return false;
  if (filters.verdict !== null && (f.verdict?.verdict ?? null) !== VERDICT_FILTERS[filters.verdict]) return false;
  if (filters.decided !== null && isHeldFinding(f) !== (filters.decided === "yes")) return false;
  if (filters.handled !== null && (f.parked !== undefined) !== (filters.handled === "yes")) return false;
  if (filters.problem != null && problemKeyOf(f.rule_id, f.title) !== filters.problem) return false;
  return true;
}

export function filterFindings(rows: readonly BoardFinding[], filters: FindingFilters, nowMs?: number): BoardFinding[] {
  return rows.filter((f) => matchesFindingFilters(f, filters, nowMs));
}

export function serializeFindingsParams(
  filters: FindingFilters,
  page = 1,
  arrange: Arrange = DEFAULT_ARRANGE,
): URLSearchParams {
  const q = new URLSearchParams();
  for (const name of FILTER_NAMES) {
    const val = filters[name];
    if (val != null && val !== "") q.set(name, val);
  }
  for (const [k, val] of arrangeParams(arrange)) q.set(k, val);
  if (page > 1) q.set("page", String(page));
  return q;
}

export function findingsHref(filters: FindingFilters, page = 1, arrange: Arrange = DEFAULT_ARRANGE): string {
  const s = serializeFindingsParams(filters, page, arrange).toString();
  return s === "" ? "/findings" : `/findings?${s}`;
}

export function findingsCsvHref(filters: FindingFilters, arrange: Arrange = DEFAULT_ARRANGE): string {
  const s = serializeFindingsParams(filters, 1, arrange).toString();
  return s === "" ? "/findings.csv" : `/findings.csv?${s}`;
}

function selectControl(
  name: string,
  label: string,
  current: string | null | undefined,
  options: readonly { readonly value: string; readonly label: string }[],
): string {
  const hasSelected = current != null && current !== "" && options.some((o) => o.value === current);
  const all =
    hasSelected || current == null || current === "" ? options : [{ value: current, label: current }, ...options];
  const opts = [
    `<option value="">All</option>`,
    ...all.map(
      (o) =>
        `<option value="${escHtml(o.value)}"${o.value === (current ?? "") ? " selected" : ""}>${escHtml(o.label)}</option>`,
    ),
  ].join("");
  return `<label class="filter-field"><span>${escHtml(label)}</span><select name="${escHtml(name)}" aria-label="${escHtml(label)}">${opts}</select></label>`;
}

export function renderFindingsFilterForm(
  filters: FindingFilters,
  board: DashboardInput,
  arrange: Arrange,
  totalMatching: number,
  accounts: readonly { readonly id: string; readonly alias?: string }[],
  changeCount = 0,
): string {
  const regions = [...new Set(board.findings.map((f) => findingRegionOf(f)))].sort();
  const rules = [...new Set(board.findings.map((f) => f.rule_id))].sort();
  // One entry per kind, as the filter reads it. The kind a link asks for keeps the link's own type.
  const kinds = new Map(
    filters.resource_type == null ? [] : [[resourceKindWords(filters.resource_type), filters.resource_type]],
  );
  for (const { type } of board.findings.flatMap((f) => f.resources)) {
    const kind = resourceKindWords(type);
    if (type !== "" && !kinds.has(kind)) kinds.set(kind, type);
  }

  const hidden: string[] = [];
  for (const [k, v] of arrangeParams(arrange)) {
    hidden.push(`<input type="hidden" name="${escHtml(k)}" value="${escHtml(v)}">`);
  }
  for (const extra of ["verdict", "decided", "handled", "problem"] as const) {
    const val = filters[extra];
    if (val != null) hidden.push(`<input type="hidden" name="${extra}" value="${escHtml(val)}">`);
  }

  const sevOptions = SEVERITIES.map((s) => ({ value: s, label: s.charAt(0).toUpperCase() + s.slice(1) }));
  const acctOptions = accounts.map((a) => ({
    value: a.id,
    label: a.alias === undefined ? a.id : `${a.alias} (${a.id})`,
  }));
  const regionOptions = regions.map((r) => ({ value: r, label: r === "global" ? "Global" : r }));
  const ruleOptions = rules.map((r) => ({ value: r, label: r }));
  const typeOptions = [...kinds]
    .map(([label, value]) => ({ value, label }))
    .sort((a, b) => a.label.localeCompare(b.label));
  const sourceOptions = SOURCE_FILTERS.map((s) => ({ value: s, label: SOURCE_LABELS[s] }));
  const stateOptions = STATE_KEYS.map((s) => {
    const { label } = STATE_FILTERS[s];
    return { value: s, label: `${label.charAt(0).toUpperCase()}${label.slice(1)}` };
  });
  const ageOptions = AGE_FILTERS.map((a) => ({ value: a, label: AGE_LABELS[a] }));

  const csvHref = findingsCsvHref(filters, arrange);
  const csvLabel = `Export CSV of this view (${fmtInt(totalMatching)} ${totalMatching === 1 ? "row" : "rows"})`;
  const included =
    changeCount === 0
      ? ""
      : `<span class="muted">Includes ${fmtInt(changeCount)} ${changeCount === 1 ? "finding" : "findings"} shown under newer change checks.</span>`;
  const hasActive = FILTER_NAMES.some((n) => filters[n] != null);
  const facetValues = [
    filters.sev,
    filters.acct,
    filters.region,
    filters.rule,
    filters.resource_type,
    filters.source,
    filters.state,
    filters.age,
  ];
  const activeFacetCount = facetValues.filter((v) => v != null).length;
  const facetsSummary = activeFacetCount > 0 ? `Filters (${activeFacetCount})` : "Filters";

  return (
    `<form method="get" action="/findings" class="filterbar findings-filter" data-findings-filter role="search" aria-label="Filter findings">` +
    hidden.join("") +
    `<label class="filter-field filter-search"><span class="sr-only">Search findings</span>` +
    `<input type="search" name="q" class="search" value="${escHtml(filters.q ?? "")}" placeholder="Search by name, problem, rule or account" aria-label="Search all findings" maxlength="${MAX_Q_LEN}"></label>` +
    `<button type="submit" class="control">Apply</button>` +
    (hasActive ? `<a class="control" href="/findings">Clear</a>` : "") +
    `<a class="control" href="${escHtml(csvHref)}" data-export-csv>${escHtml(csvLabel)}</a>${included}` +
    `<details class="fold" data-filter-facets${activeFacetCount > 0 ? " open" : ""}>` +
    `<summary>${escHtml(facetsSummary)}</summary>` +
    `<div class="filter-facets">` +
    selectControl("severity", "Severity", filters.sev, sevOptions) +
    selectControl("account", "Account", filters.acct, acctOptions) +
    selectControl("region", "Region", filters.region, regionOptions) +
    selectControl("rule", "Rule", filters.rule, ruleOptions) +
    selectControl("resource_type", "Resource type", filters.resource_type, typeOptions) +
    selectControl("source", "From", filters.source, sourceOptions) +
    selectControl("state", "State", filters.state, stateOptions) +
    selectControl("age", "Age", filters.age, ageOptions) +
    `<button type="submit" class="control">Apply filters</button>` +
    `</div></details>` +
    `</form>`
  );
}

/** One consistent pagination control across all Findings views: "Showing start–end of total" + page links. */
export function renderFindingsPagination(
  filters: FindingFilters,
  arrange: Arrange,
  current: number,
  pages: number,
  total: number,
  size: number,
  changeCount = 0,
): string {
  if (total === 0) return "";
  const start = (current - 1) * size + 1;
  const end = Math.min(total, current * size);
  const summary = `${changeCount > 0 ? "Remaining list · " : ""}Showing ${fmtInt(start)}\u2013${fmtInt(end)} of ${fmtInt(total)} ${total === 1 ? "row" : "rows"}${changeCount === 0 ? "" : ` · ${fmtInt(changeCount)} ${changeCount === 1 ? "finding" : "findings"} already shown above from newer change checks`}`;
  const context = arrange.view === "all" ? "" : arrange.view === "rule" ? "By rule · " : "Grouped list · ";
  if (pages < 2) {
    return `<nav class="pagination" aria-label="Findings pages" data-pagination><p class="muted">${context}${escHtml(summary)}</p></nav>`;
  }
  const nums = new Set<number>([1, pages]);
  for (let n = Math.max(1, current - 2); n <= Math.min(pages, current + 2); n++) nums.add(n);
  const ordered = [...nums].sort((a, b) => a - b);
  const links: string[] = [];
  if (current > 1) {
    links.push(`<a href="${escHtml(findingsHref(filters, current - 1, arrange))}" rel="prev">Previous</a>`);
  }
  let prev = 0;
  for (const n of ordered) {
    if (prev > 0 && n - prev > 1) links.push('<span class="muted">…</span>');
    links.push(
      `<a href="${escHtml(findingsHref(filters, n, arrange))}"${n === current ? ' aria-current="page"' : ""}>Page ${fmtInt(n)}</a>`,
    );
    prev = n;
  }
  if (current < pages) {
    links.push(`<a href="${escHtml(findingsHref(filters, current + 1, arrange))}" rel="next">Next</a>`);
  }
  return `<nav class="pagination" aria-label="Findings pages" data-pagination><p><span class="muted">${context}${escHtml(summary)}</span> · ${links.join(" · ")}</p></nav>`;
}

/** Multi-select bulk renewal workflow for expiring exceptions on Findings (one signed record per selected exception). */
export function renderBulkRenewSection(
  renewable: readonly ExceptionView[],
  renewIntent: string | null,
  nowMs: number,
  renewedCount = 0,
  installationWide = false,
): string {
  if (renewable.length === 0 || renewIntent === null) return "";
  const eligible = renewable.map((x) => ({ x, cap: renewalMaxDays(x) })).filter(({ cap }) => cap > 0);
  if (eligible.length === 0) return "";
  const max = Math.min(...eligible.map(({ cap }) => cap));
  const items = eligible
    .map(({ x, cap }) => {
      const daysLeft = Math.max(0, Math.ceil((x.expires_ms - nowMs) / DAY_MS));
      const what =
        x.target !== undefined
          ? EXCEPTIONS_SECTION.quiets_one(x.target.rule_id, `f/${x.target.finding_id}`)
          : EXCEPTIONS_SECTION.quiets_class(x.accept?.rule_id ?? "");
      return (
        `<li><label><input type="checkbox" name="renew_seq" value="${x.seq}" data-max-days="${cap}"> ` +
        `${escHtml(what)} · ${escHtml(EXCEPTIONS_SECTION.expires(dateWords(x.expires_ms)))} ` +
        `· up to ${cap} ${cap === 1 ? "day" : "days"} <span class="pill warn">${escHtml(EXCEPTIONS_SECTION.renew_soon(daysLeft))}</span></label></li>`
      );
    })
    .join("");
  const lead =
    renewedCount > 0
      ? `<p data-renew-continue>${escHtml(RENEW_BATCH_WORDS.continue_remaining(renewedCount, eligible.length))}</p>`
      : `<p class="muted">${escHtml(RENEW_BATCH_WORDS.select_intro)}</p>`;
  return (
    `<section class="card" data-bulk-renew aria-label="Renew expiring exceptions">` +
    `<h2>Renew expiring exceptions</h2>` +
    `<p>${installationWide ? "Across this installation. " : ""}Select up to ${MAX_RENEW_BATCH} exceptions. The shortest limit applies to the selection.</p>` +
    lead +
    `<form method="post" action="/authority/exceptions/renew-selected" class="policy-form" data-selection-limit="${MAX_RENEW_BATCH}">` +
    `<input type="hidden" name="intent" value="${escHtml(renewIntent)}">` +
    `<ul>${items}</ul>` +
    `<label for="bulk-renew-note">${escHtml(EXCEPTIONS_SECTION.why)}</label>` +
    `<input type="text" id="bulk-renew-note" name="note" maxlength="200" required>` +
    `<label for="bulk-renew-days">${escHtml(EXCEPTIONS_SECTION.days)}</label>` +
    `<input type="number" id="bulk-renew-days" name="days" min="1" max="${max}" step="1" value="${Math.min(30, max)}" required>` +
    `<p><button type="submit" class="primary">Renew selected</button></p>` +
    `</form></section>`
  );
}
