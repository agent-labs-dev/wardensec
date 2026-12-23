import type { ExceptionView } from "../../authority/kernel/fold.js";
import { markerReason } from "../../fieldpolicy/finding-value.js";
import { countOpenFindings } from "../../model/finding-counts.js";
import { escHtml, SEV_ORDER, STATE_WORD } from "../../render/dashboard.js";
import { type DashboardInput, isBoardNodePortAssessment } from "../../render/dashboard-types.js";
import { untrustedHtml } from "../../render/escape.js";
import { fmtInt } from "../../render/layouts.js";
import { loadCatalog } from "../../rules/catalog.js";
import {
  isWithheldText,
  projectAccount,
  projectRefs,
  projectScope,
  projectSessions,
  resourceNameText,
  safeEvidenceText,
} from "../../rules/evidence-view.js";
import { agentStateWords, NO_LIVE_AGENT_STATE } from "../agent-state.js";
import { findingAwsConsoleLink } from "../aws-links.js";
import { emptyState, noticeBox, pageShellHeader, viewTabs } from "../components.js";
import {
  type AgeFilter,
  type BoardFinding,
  boardAccounts,
  FILTER_NAMES,
  FILTER_WORD,
  type FilterName,
  type FindingFilters,
  type FindingsQuery,
  filterBar,
  findingsCsvHref,
  findingsHref,
  isHeldFinding,
  matchesFindingFilters,
  NO_FILTERS,
  parseFindingsQuery,
  renderBulkRenewSection,
  renderFindingsFilterForm,
  renderFindingsPagination,
  SEVERITIES,
  type Severity,
  type SourceFilter,
  STATE_FILTERS,
  type StateFilter,
  VERDICT_FILTERS,
  type VerdictFilter,
} from "../findings-query.js";
import { sentenceHtml, sentenceText } from "../model/cases.js";
import type { GuardDutyBoard } from "../model/guardduty.js";
import { estateBoard } from "../model/own-health.js";
import { basisOf, isPassThrough, providerName, providerTypeOf } from "../model/provenance.js";
import { coverageFactOf, type LiveLagFact, type ReadFailureSummary } from "../model/read-model.js";
import {
  changeCheckPriorSeverities,
  changeCheckTimes,
  compareWorstFirst,
  type FindingStanding,
  type HourlyRead,
  OPEN_FINDING_STATES,
  observedFindingsOf,
  riskRankOf,
  standingOfFinding,
} from "../model/scan-counts.js";
import { BASIS_WORDS } from "../words/provenance.js";
import { readFailures } from "../words/read-failures.js";
import { basisTag } from "./provenance-html.js";

export { type HourlyRead, newerHourly } from "../model/scan-counts.js";

import { scanName } from "../model/scan-read.js";
import { installedAiLine } from "../scanner-ai.js";
import { licenceFor, severityBadge, severityHtml } from "../severity.js";
import {
  EMPTY_REGION_EXCEPTIONS_LINK,
  FINDING_NAME_UNREAD,
  FINDINGS_LANE_WORDS,
  GD_FEATURE_OFF_TITLE,
  KMS_PENDING_DELETION_TITLE,
  REGIONAL_PROBLEM_CHECKS,
  resourceKindWords,
} from "../words/finding.js";
import { glossaryLegendHtml } from "../words/glossary.js";
import { HOURLY_WORDS } from "../words/hourly.js";
import { CHANGE_CHECK_ROW_WORDS } from "../words/read-failures.js";
import { BOOK_WORDS, ruleScreenTitle } from "../words/rules.js";
import { BUILD_LIMIT_WORD } from "../words/status.js";
import { isoDateTimeWords, isoDateWords } from "../words/when.js";
import { caseLicence, statusWord } from "./case-words.js";
import {
  type Arrange,
  type ArrangeName,
  DEFAULT_ARRANGE,
  type FindingLinks,
  foldOf,
  inLink,
  type LinkSource,
  linksOf,
  type OpenLink,
  parseArrange,
  triageShown,
  triageWords,
} from "./findings-links.js";
import { guardDutyPanel } from "./guardduty.js";

export { isoDateTimeWords as utcWords } from "../words/when.js";

// The Findings screen: the board's findings as a grid of 36px single-line rows, worst
// first, grouped by severity, 50 a page.

export {
  type AgeFilter,
  type BoardFinding,
  boardAccounts,
  FILTER_NAMES,
  type FilterName,
  type FindingFilters,
  type FindingsQuery,
  findingsCsvHref,
  findingsHref,
  NO_FILTERS,
  parseFindingsQuery,
  SEVERITIES,
  type Severity,
  type SourceFilter,
  STATE_FILTERS,
  type StateFilter,
  VERDICT_FILTERS,
  type VerdictFilter,
};

// Fifty rows at roughly 420 bytes each is ~21 KB of row markup against the 136 KB that 200 rows measured, and 50 rows
// of a severity group is more than anyone reads before they act.
export const PAGE_SIZE = 50;
const EVERY_ROW_PAGE_SIZE = 500;
const pageSize = (arrange: Arrange): number => (arrange.view === "all" ? EVERY_ROW_PAGE_SIZE : PAGE_SIZE);

// Open exactly as the canonical read model counts it (OPEN_FINDING_STATES), so every page agrees on one run.
export function isOpen(f: BoardFinding): boolean {
  return OPEN_FINDING_STATES.has(f.state);
}

// Open and asking for something: not one the owner has already handled (the board's `parked`).
export function needsWork(f: BoardFinding): boolean {
  return isOpen(f) && f.parked === undefined;
}

const FINDING_ID = /^f\/[1-9A-HJ-NP-Za-km-z]{10}$/;

export function isHeld(f: BoardFinding): boolean {
  return isHeldFinding(f);
}

export function matchesFilters(f: BoardFinding, filters: FindingFilters, nowMs?: number): boolean {
  return matchesFindingFilters(f, filters, nowMs);
}

export type Standing = FindingStanding;

export function standingOf(f: BoardFinding): Standing {
  return standingOfFinding(f);
}

const STANDING_WORD: Readonly<Record<Exclude<Standing, "open" | "build">, string>> = {
  parked: "Already handled",
  unread: "Not re-checked",
  assessed: "Network path assessment",
  learning: "Learning",
  shadow: "Would have fired (shadow)",
  suppressed: "Suppressed",
  fixed: "Fixed",
};
export const BUILD_GROUP = "build";

// The list's group of a finding: the severity for an open one, the standing and the severity for the rest, and one
// group for everything this build does not measure.
export function groupKey(f: BoardFinding): string {
  const standing = standingOf(f);
  if (standing === "open") return f.severity;
  return standing === "build" ? BUILD_GROUP : `${standing}-${f.severity}`;
}

const GROUP_KEY = /^[a-z]{1,12}(-[a-z]{1,12})?$/;

/**
 * A finding's kind of risk as a rank: 0 the account's owner (root, sign-ins), 1 another way in, 2 reachable from
 * outside, 3 a blind spot, 4 anything else.
 */
export function riskRank(f: Pick<BoardFinding, "rule_id">): number {
  return riskRankOf(f);
}

/** Worst first comparator, delegated to the canonical comparator in model/scan-counts.ts. */
export function worstFirst(a: BoardFinding, b: BoardFinding): number {
  return compareWorstFirst(a, b);
}

export function findingPath(fid: string): string | null {
  return FINDING_ID.test(fid) ? `/${fid}` : null;
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${fmtInt(n)} ${n === 1 ? one : many}`;
}

// The four states a reader has to look at.
const LOOK_WORD: Readonly<Record<string, { word: string; look: string }>> = {
  NEW: { word: "New", look: "new" },
  CHANGED: { word: "Changed", look: "changed" },
  REOPENED: { word: "Reopened", look: "back" },
  UNOBSERVED: { word: "Not read", look: "unread" },
};

const SEV_WORD: Readonly<Record<Severity, string>> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  info: "Info",
};

export function severityWord(sev: Severity): string {
  return SEV_WORD[sev];
}

export function sevTag(sev: Severity): string {
  return `<span class="pill sev-${sev}">${escHtml(SEV_WORD[sev])}</span>`;
}

// An EKS access entry's ARN ends in the principal's name and a random suffix: access-entry/<cluster>/<type>/<account>/
// <name>/<suffix>. The name is what a person recognises; the suffix is noise.
const WITHHELD_LABEL = "Value withheld";
const WITHHELD_TITLE = "The secret check withheld a credential-shaped value in this resource's name.";
const WITHHELD_TYPE_TITLE = "The secret check withheld a credential-shaped value in the provider's finding type.";
const ACCESS_ENTRY = /:access-entry\/[^/]+\/[^/]+\/[0-9]{12}\/([^/]+)\/[^/]+$/;

// A name the secret check withholds (a marker stored at admission, or a credential-shaped value read at display): the
// cell shows the resource's kind and one small badge, never the sentence; an AWS identifier is never one of them.
function withheldName(r: BoardFinding["resources"][number]): boolean {
  const name = r.name?.trim() ?? "";
  // A board written before the identifier shapes stored the withheld sentence itself; the read sweep writes a mark.
  return (
    name !== "" &&
    (markerReason(name) !== undefined ||
      isWithheldText(name) ||
      name.startsWith("[redacted ") ||
      resourceNameText(name, r.type) === undefined)
  );
}

export function withheldBadge(type: string): string {
  return `${escHtml(resourceKindWords(type))} ${withheldPill()}`;
}

function withheldPill(title = WITHHELD_TITLE): string {
  return `<span class="pill" data-withheld="secret" title="${escHtml(title)}">withheld</span>`;
}

function shortResource(r: BoardFinding["resources"][number]): string {
  if (r.name === undefined || r.name.trim().length === 0) return `${resourceKindWords(r.type)} ${FINDING_NAME_UNREAD}`;
  if (withheldName(r)) return `${resourceKindWords(r.type)} (${WITHHELD_LABEL.toLowerCase()})`;
  const name = r.name;
  const entry = ACCESS_ENTRY.exec(name)?.[1];
  if (entry !== undefined && entry.length > 0) return entry;
  // The handle's last segment: an ARN's tail is the part a person recognises, and the full string is in the panel and
  // on the finding's own page, both selectable.
  const tail =
    name
      .split(/[/:]/)
      .filter((p) => p.length > 0)
      .at(-1) ?? name;
  return tail;
}

// The shell decorates the already escaped and isolated estate name.
function resourceHtml(r: BoardFinding["resources"][number], event?: string): string {
  const named = r.name !== undefined && r.name.trim().length > 0;
  const label =
    named && withheldName(r)
      ? withheldBadge(r.type)
      : named
        ? untrustedHtml(shortResource(r))
        : escHtml(shortResource(r));
  return event === undefined ? label : `${label} · <code>${escHtml(event)}</code>`;
}

/** The finding's region and cluster. */
export function placeWords(f: BoardFinding): string | undefined {
  const { region, cluster } = projectScope(f);
  const scope = [region, cluster].filter((s): s is string => s !== null && s.length > 0).join(" / ");
  return scope === "" ? undefined : scope;
}

/** These posture checks file once per region. The console can show the account's problem once. */
export function regionalProblemKey(f: BoardFinding): string | null {
  if (f.region === undefined || f.region === "global") return null;
  const check = `${f.rule_id}::${f.title}`;
  if (!REGIONAL_PROBLEM_CHECKS.has(check)) return null;
  return `${f.account.id}:${check}`;
}

const IMDS_SET = "Weak-IMDS instance set";
const IMDS_HOP = "EC2 instance metadata hop limit above 1";

function resourceProblemKey(f: BoardFinding): string | null {
  const resource = f.resources.length === 1 && (f.resources_total ?? 1) === 1 ? f.resources[0] : undefined;
  if (resource === undefined || standingOf(f) !== "open" || f.rule_id === "V-019") return null;
  const { account, region, cluster } = projectScope(f);
  return JSON.stringify([
    account,
    region,
    cluster,
    resource.type,
    resource.handle,
    f.rule_id,
    f.severity,
    f.title,
    f.fix,
    f.runbook,
  ]);
}

/** One resource's records grouped as one problem (one grade, one fix): counted as the records they are, never as one. */
function resourceProblem(members: readonly BoardFinding[]): boolean {
  const key = members[0] === undefined ? null : resourceProblemKey(members[0]);
  return members.length > 1 && key !== null && members.every((f) => resourceProblemKey(f) === key);
}

/** A problem can own several records. Keep the worst record first for the queue's severity. */
export function findingProblems(rows: readonly BoardFinding[], native?: GuardDutyBoard["native"]): BoardFinding[][] {
  const byKey = new Map<string, BoardFinding[]>();
  const sorted = [...rows].sort(worstFirst);
  const imds = new Map<string, BoardFinding[]>();
  const scope = (f: BoardFinding) => {
    const { account, region } = projectScope(f);
    return JSON.stringify([account, region, standingOf(f)]);
  };
  for (const f of sorted) {
    if (f.rule_id !== "V-013a" || f.title !== IMDS_HOP || f.resources.length !== 1) continue;
    const key = scope(f);
    const members = imds.get(key) ?? [];
    members.push(f);
    imds.set(key, members);
  }
  const imdsKey = new Map<string, string>();
  for (const f of sorted) {
    if (
      f.rule_id !== "V-013a" ||
      f.title !== IMDS_SET ||
      (f.resources_total ?? f.resources.length) !== f.resources.length
    )
      continue;
    const members = imds.get(scope(f));
    if (members === undefined || members.length !== f.resources.length || members.length < 2) continue;
    const handles = new Set(members.map((member) => member.resources[0]?.handle));
    if (handles.size !== f.resources.length || !f.resources.every((resource) => handles.has(resource.handle))) continue;
    for (const member of [f, ...members]) imdsKey.set(member.fid, `imds:${f.fid}`);
  }
  // Records of one open resource that one rule files at one grade under one title and one fix are one problem. Only
  // records the scan read (posture), never activity: an activity record belongs to its own case.
  const resourceKeys = new Map<string, string>();
  for (const f of sorted) {
    const key = resourceProblemKey(f);
    const refs = projectRefs(f);
    if (key !== null && refs.length > 0 && refs.every((ref) => ref.startsWith("e/")))
      resourceKeys.set(f.fid, `resource:${key}`);
  }
  for (const f of sorted) {
    const provider = native?.get(f.fid);
    // Another service's alerts fold to one problem per provider type: the rows differ only by the provider's own id.
    // The type comes from the row's own title; a withheld or unrecorded type names none, so the provider's own grouping
    // stands and no two rows are folded on a guess (console/model/provenance.ts).
    const type = standingOf(f) === "open" ? providerTypeOf(f) : null;
    const key =
      type !== null && provider?.open !== false
        ? `native-type:${type}`
        : provider?.open === true && provider.group !== undefined && standingOf(f) === "open"
          ? `native:${provider.group}`
          : (imdsKey.get(f.fid) ?? resourceKeys.get(f.fid) ?? `row:${f.fid}`);
    const members = byKey.get(key);
    if (members === undefined) byKey.set(key, [f]);
    else members.push(f);
  }
  return [...byKey.values()];
}

function problemRecordLinks(members: readonly BoardFinding[] | undefined): string {
  if (members === undefined || members.length < 2) return "";
  const links = members.map((f) => {
    const href = findingPath(f.fid);
    const label = escHtml(`${f.title} · ${resourceLabel(f) || whereWords(f)} · ${f.fid}`);
    return `<li>${href === null ? label : `<a href="${escHtml(href)}">${label}</a>`}</li>`;
  });
  return `<details class="row-fold record-fold"><summary>${plural(members.length, "record")}</summary><ul>${links.join("")}</ul></details>`;
}

function scopeWords(f: BoardFinding): string | undefined {
  return placeWords(f);
}

function whereWords(f: BoardFinding, omitAccount = false): string {
  const account = projectAccount(f);
  const scope = placeWords(f);
  if (omitAccount) return scope ?? "global";
  return scope === undefined ? (account.alias ?? account.id) : `${account.alias ?? account.id} · ${scope}`;
}

// The verifier disproved the model's claim, so the marker sits ahead of the title: it changes what the title means.
function verdictMark(f: BoardFinding): string {
  const v = f.verdict?.verdict;
  if (v === "contradicted") return `<span class="mark-contradicted" title="the verifier disproved this">✗</span>`;
  if (v === "unsupported") return `<span class="mark-unsupported" title="the verifier could not support this">–</span>`;
  return "";
}

export function findingSentence(f: BoardFinding): string {
  const what = f.what === undefined || f.what.trim() === "" ? null : f.what.trim();
  const observed = namedAsCase(safeEvidenceText(f.observed));
  return what === null ? observed : `${what} ${observed}`;
}

// A principal named as the case names it: a role session as "role session ‹role/session›", a role or user by its name,
// never with the side table's handle; a bare handle stays.
const STS_SESSION = /‹arn:aws[a-z-]*:sts::\d{12}:assumed-role\/([^›]+)›/g;
const IAM_NAME = /‹arn:aws[a-z-]*:iam::\d{12}:(?:role|user)\/([^›]+)›/g;
const NAME_HANDLE = /›\([a-z]{2,8}-\d+\)/g;
export function namedAsCase(text: string): string {
  return text.replace(NAME_HANDLE, "›").replace(STS_SESSION, "role session ‹$1›").replace(IAM_NAME, "‹$1›");
}

// Where the finding came from, in the words a reader can go and check: the rule that made it and the records it cites.
/**
 * An id as a reader reads it: never an internal prefix. `t/` is an AWS event, `e/` a record Warden
 * kept, `f/` a finding, `k/` a case; the ids themselves stay whole where a person copies them.
 */
export function refWords(ref: string): string {
  const m = /^([tefk])\/(.+)$/.exec(ref);
  if (m === null) return ref;
  const id = m[2] ?? "";
  switch (m[1]) {
    case "t":
      return `event ${id.slice(0, 8)}`;
    case "e":
      return `record ${id}`;
    case "f":
      return `finding ${id}`;
    default:
      return `case ${id.slice(0, 8)}`;
  }
}

export const caseShort = (caseId: string): string => caseId.slice(0, 8);

export function findingSource(f: BoardFinding): string {
  const all = projectRefs(f);
  const refs = all.slice(0, 3).map(refWords).join(", ");
  const more = (f.evidence_cited ?? all.length) - Math.min(3, all.length);
  const cited = refs === "" ? "no record cited" : `${refs}${more > 0 ? ` +${fmtInt(more)}` : ""}`;
  return `${f.rule_id} · ${refWords(f.fid)} · ${cited}`;
}

export function observedTail(f: BoardFinding, max = 80): string {
  // A cited resource prints as ‹name›(handle), or as the bare handle when it has no name; neither is what the
  // measurement adds. A region (us-east-2) is not a handle: a handle never follows a hyphen.
  const plain = safeEvidenceText(f.observed)
    .replace(/‹[^›]*›(\([a-z]{2,8}-\d+\))?/g, " ")
    .replace(/(?<![\w-])[a-z]{2,8}-\d+(?![\w-])/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  // The line leads with the title, sometimes cut short of it: the sweep drops a trailing "*" from "on Resource *", and
  // a row that answered with the rest of the title said the heading again under the heading.
  const rest = plain.startsWith(f.title) ? plain.slice(f.title.length) : f.title.startsWith(plain) ? "" : plain;
  // A tail that only says where ("in eu-north-1.", "in global.") is said as a place, never as a sentence fragment.
  const tail = rest.replace(/^[\s(:,-]+|[\s).]+$/g, "");
  const where = /^in (?:region )?(global|[a-z]{2}(?:-[a-z]+)+-\d)$/.exec(tail);
  if (where !== null) return where[1] === "global" ? "Account-wide" : `Region ${where[1]}`;
  return tail.slice(0, max);
}

function resourceLabel(f: BoardFinding): string {
  const first = f.resources[0];
  if (first === undefined) return "";
  if (withheldName(first)) return WITHHELD_LABEL;
  const label = shortResource(first);
  return label.startsWith("[redacted") ? "" : label;
}

function scopeLabel(f: BoardFinding): string {
  const scope = scopeWords(f);
  if (scope !== undefined && scope !== "global") return scope;
  return /\borganization\b/i.test(f.title) ? "Organization-wide" : "Account-wide";
}

// One label per row of a rule's group, keyed by finding id. The evidence link keeps the stable reference.
export function groupLabels(rows: readonly BoardFinding[]): Map<string, string> {
  const count = (of: readonly string[]) => {
    const n = new Map<string, number>();
    for (const s of of) n.set(s, (n.get(s) ?? 0) + 1);
    return n;
  };
  const res = rows.map(resourceLabel);
  const tails = rows.map((f) => (rows.length === 1 && f.resources.length === 0 ? "" : observedTail(f)));
  const resN = count(res);
  const tailN = count(tails);
  const out = new Map<string, string>();
  rows.forEach((f, i) => {
    const r = res[i] ?? "";
    const t = tails[i] ?? "";
    if (r !== "" && resN.get(r) === 1) return;
    const scope = scopeWords(f);
    if (t !== "" && tailN.get(t) === 1) out.set(f.fid, t);
    else if (t !== "" && t !== scope && t !== r) out.set(f.fid, scope === undefined ? t : `${t} · ${scope}`);
    // The where column names the account and the region beside this cell, so the cell never says it again: it names
    // what tells the rows apart, the region or cluster alone (a region-wide setting), else the row's own resource.
    else if (scope !== undefined || r === "") out.set(f.fid, scopeLabel(f));
  });
  const display = (f: BoardFinding) => out.get(f.fid) ?? resourceLabel(f);
  const labels = count(rows.map(display));
  const seen = new Map<string, number>();
  for (const f of rows) {
    const label = display(f);
    const total = labels.get(label) ?? 0;
    if (total <= 1) continue;
    const index = (seen.get(label) ?? 0) + 1;
    seen.set(label, index);
    // A repeated estate name still goes through resourceHtml, never through a plain-text label.
    const target = out.get(f.fid) ?? (label === WITHHELD_LABEL ? label : scopeLabel(f));
    out.set(f.fid, `${target} · ${fmtInt(index)} of ${fmtInt(total)}`);
  }
  return out;
}

export interface RowOptions {
  // The row's index in the whole rendered list: exactly one row carries tabindex="0" so Tab moves between landmarks
  // rather than through 50 rows (roving tabindex).
  cursor?: boolean;
  // The rule is already a heading above this row, so the row shows its resource where the title would be: what differs
  // between the rows under one heading is which resource, and that is what the eye should land on.
  titled?: boolean;
  // What the title cell says instead of the first resource, when the resource does not tell this row from its
  // neighbours (groupLabels).
  label?: string;
  // the row's chips (its case, its triage words), already HTML, placed after the title.
  extra?: string;
  // The read's time, epoch ms: a row's age is counted from its first sighting to it.
  now?: number;
  // Omit the constant account id prefix from Where when every finding on the board belongs to one account.
  omitAccount?: boolean;
  // Whether this list's header includes a visible State column; false hides the empty cell from the ARIA grid.
  hasState?: boolean;
}

/**
 * A finding's age from its first sighting to the read, in days, or hours on its first day, on the page's one clock;
 * with no read time, the run's own.
 */
function ageWords(f: BoardFinding, now?: number): string {
  if (now !== undefined) {
    const first = Date.parse(f.first_seen);
    if (Number.isFinite(first)) {
      const h = Math.max(0, Math.floor((now - first) / 3_600_000));
      return h >= 24 ? `${fmtInt(Math.floor(h / 24))}d` : h < 1 ? "<1h" : `${fmtInt(h)}h`;
    }
  }
  if (f.age_days > 0) return `${fmtInt(f.age_days)}d`;
  const h = Math.floor((Date.parse(f.last_seen) - Date.parse(f.first_seen)) / 3_600_000);
  if (!Number.isFinite(h)) return "0d";
  return h < 1 ? "<1h" : `${fmtInt(h)}h`;
}

export function findingRow(f: BoardFinding, opts: RowOptions = {}): string {
  const path = findingPath(f.fid);
  const titled = opts.titled === true ? " data-titled" : "";
  const unread = f.state === "UNOBSERVED";
  const assessed = isBoardNodePortAssessment(f);
  const buildLimited = standingOf(f) === "build";
  const look = assessed
    ? { word: "Assessed", look: "unread" }
    : buildLimited
      ? { word: "Not checked", look: "unread" }
      : LOOK_WORD[f.state];
  const basis = assessed ? "" : basisTag(f);
  const stateLabel = look === undefined ? "" : escHtml(look.word);
  const stateText = opts.titled ? [stateLabel, basis].filter(Boolean).join(" ") : stateLabel;
  const stateSlot =
    opts.hasState === false && !opts.titled
      ? '<span class="c-state" aria-hidden="true"></span>'
      : `<span class="c-state"${look === undefined ? "" : ` data-look="${look.look}"`} role="gridcell">${stateText}</span>`;
  const first = f.resources[0];
  const events = new Map(projectSessions(f).map(({ resource, event }) => [resource, event]));
  const rest = (f.resources_total ?? f.resources.length) - 1;
  const res =
    first === undefined
      ? ""
      : `${resourceHtml(first, events.get(first.handle))}${rest > 0 ? `<span class="more"> +${fmtInt(rest)}</span>` : ""}`;
  // Under a rule heading the title cell carries the resource (in mono, as the resource column does) and the resource
  // column the next one, so a row says something its neighbours do not.
  // The next resource the finding names, when it is not the first one again (a Deployment and its pods share a name).
  const second = [f.resources[1]].find(
    (r) =>
      r !== undefined &&
      first !== undefined &&
      r.name !== undefined &&
      r.name.trim() !== "" &&
      shortResource(r) !== shortResource(first),
  );
  // A finding of no one resource says what it is about instead: its regions, or the account or organization as a whole.
  const nameless = `<span class="more">${escHtml(scopeLabel(f))}</span>`;
  const own = opts.label !== undefined ? escHtml(opts.label) : res === "" ? nameless : res;
  // Every row names how sure Warden is, with the reason on hover and in the row's spoken label.
  const titleCell =
    opts.titled === true
      ? `<span class="title t-res" role="gridcell">${verdictMark(f)}<span data-resource>${own}</span>${opts.extra ?? ""}</span>`
      : `<span class="title" role="gridcell">${verdictMark(f)}${escHtml(f.title)} ${basis}${opts.extra ?? ""}</span>`;
  const resCell =
    opts.titled !== true && opts.label !== undefined
      ? escHtml(opts.label)
      : opts.titled !== true
        ? res || nameless
        : opts.label !== undefined
          ? res
          : second === undefined
            ? ""
            : resourceHtml(second, events.get(second.handle));
  // An unread finding has no age to state: it was not measured this run, and a number here would read as one that was.
  // The dash fits the narrow age column; the row's state tag says why it is blank.
  const age = unread ? "—" : ageWords(f, opts.now);
  const held = isHeld(f) ? "•" : "";
  const whereFull = whereWords(f, false);
  const whereShown = whereWords(f, opts.omitAccount === true);
  // What the row says to a screen reader, including the columns a narrow window drops.
  const label = assessed
    ? `Network path assessment. ${f.title}. ${whereShown}.`
    : `${SEV_WORD[f.severity]}. ${buildLimited ? BUILD_LIMIT_WORD : (STATE_WORD[f.state] ?? f.state)}. ${f.title}. ${BASIS_WORDS[basisOf(f)].label}. ${whereShown}. ${unread ? "outside this run's coverage" : `${age} old`}.`;
  // A finding whose id is not a finding id has nowhere to go, and is rendered as a row that says so by not being a
  // link.
  const open = path === null ? `<div` : `<a href="${escHtml(path)}"`;
  const close = path === null ? "</div>" : "</a>";
  const firstSeen = isoDateWords(f.first_seen);
  const whyAttr = f.why === undefined || f.why.trim() === "" ? "" : ` data-why="${escHtml(f.why.trim())}"`;
  const fixAttr = f.fix === undefined || f.fix.trim() === "" ? "" : ` data-fix="${escHtml(f.fix.trim())}"`;
  const awsAttr = ` data-aws-url="${escHtml(findingAwsConsoleLink(f))}" data-basis="${basisOf(f)}"`;
  return (
    `<div class="finding-entry">${open} class="row sev-${f.severity}"${titled} role="row" id="${escHtml(rowAnchor(f))}" tabindex="${opts.cursor ? "0" : "-1"}"` +
    ` aria-selected="${opts.cursor === true ? "true" : "false"}" aria-label="${escHtml(label)}" data-title="${escHtml(f.title)}"` +
    ` data-sev="${f.severity}" data-state="${escHtml(f.state)}" data-first-seen="${escHtml(firstSeen)}"${whyAttr}${fixAttr}${awsAttr}${unread ? " data-unread" : ""}>` +
    `<span class="rail" aria-hidden="true"></span>` +
    (opts.titled === true
      ? `<span class="sev" aria-hidden="true">${assessed ? "—" : escHtml(SEV_WORD[f.severity])}</span>`
      : `<span class="sev" role="gridcell">${assessed ? "—" : escHtml(SEV_WORD[f.severity])}</span>`) +
    (opts.titled ? titleCell + stateSlot : stateSlot + titleCell) +
    `<span title="${escHtml(whereFull)}" class="c-where" role="gridcell">${escHtml(whereShown)}</span>` +
    `<span class="c-res" role="gridcell">${resCell}</span>` +
    `<span class="c-age" role="gridcell">${escHtml(age)}</span>` +
    `<span class="c-held" role="gridcell" title="${isHeld(f) ? "held by a decision or a suppression" : ""}">${held}</span>` +
    close +
    // The no-JS floor for the detail panel: only the row a deep link landed on opens this, so the sentence is carried
    // once per row and shown once per page rather than 50 times.
    `<div class="peek">${escHtml(findingSentence(f))}<span class="src">${escHtml(findingSource(f))}</span></div>` +
    `<button type="button" class="finding-preview secondary" data-preview-row="${escHtml(rowAnchor(f))}" aria-controls="panel" aria-label="Preview ${escHtml(f.title)}" hidden>Preview</button></div>`
  );
}

export function rowAnchor(f: BoardFinding): string {
  return `r-${f.fid.replace("f/", "")}`;
}

const COLUMNS =
  `<div class="list-head" role="row"><span aria-hidden="true"></span><span role="columnheader">Severity</span>` +
  `<span role="columnheader">State</span><span role="columnheader">Finding</span>` +
  `<span class="c-where" role="columnheader">Where</span><span class="c-res" role="columnheader">Resource</span>` +
  `<span class="c-age" role="columnheader">Age</span><span class="c-held" role="columnheader" title="Held by a decision">Held</span></div>`;

// The headings over a list under rule headings, where a row's first cell is its resource: drawn once above the groups,
// in the place of each column, and not sticky, so it never sits over a group's own sticky header.
const TITLED_COLUMNS =
  `<div class="list-head" data-titled data-static role="row"><span aria-hidden="true"></span><span role="columnheader">Resource</span>` +
  `<span role="columnheader">State</span><span class="c-where" role="columnheader">Where</span><span class="c-res" role="columnheader">Also names</span>` +
  `<span class="c-age" role="columnheader">Age</span><span class="c-held" role="columnheader" title="Held by a decision">Held</span></div>`;

const STATIC_COLUMNS = COLUMNS.replace(
  '<div class="list-head" role="row">',
  '<div class="list-head" data-static role="row">',
);
function hasVisibleState(rows: readonly BoardFinding[]): boolean {
  return rows.some(
    (f) => LOOK_WORD[f.state] !== undefined || standingOf(f) === "build" || isBoardNodePortAssessment(f),
  );
}
function stateColumn(columns: string, hasState: boolean): string {
  return hasState
    ? columns
    : columns.replace('<span role="columnheader">State</span>', '<span aria-hidden="true"></span>');
}

export interface ListOptions {
  grouped?: boolean;
  /** A severity entirely represented by themes, cases or regional problems still has a way into its individual rows. */
  groupedLinks?: ReadonlyMap<string, string>;
  cursorFirst?: boolean;
  // How many findings of each severity the whole filtered set holds, when that is more than this page renders.
  totals?: Readonly<Record<string, number>>;
  extra?: (f: BoardFinding) => string;
  records?: (f: BoardFinding) => string;
  columns?: boolean;
  /** One column layout across pages and collapsed coverage notes in the same grid. */
  hasState?: boolean;
  /** The read's time, epoch ms, that each row's age is counted to. */
  now?: number;
  /** Omit constant account id from Where when only one account is present. */
  omitAccount?: boolean;
  // Rows of a group that sit in a linked group above the list instead (a case, a lineage, a theme), so a severity's
  // header and its chip give one count.
  folded?: Readonly<Record<string, { readonly n: number; readonly where: string }>>;
}

export function groupTotals(rows: readonly BoardFinding[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const f of rows) out[groupKey(f)] = (out[groupKey(f)] ?? 0) + 1;
  return out;
}

// Presentation only: keep the filtered page, severity and existing title order intact.
function deletionGroup(rows: readonly BoardFinding[], body: string): string | null {
  const head = rows[0];
  if (
    head === undefined ||
    rows.length < 2 ||
    !rows.every(
      (f) =>
        f.rule_id === "V-051" &&
        f.title === KMS_PENDING_DELETION_TITLE &&
        f.severity === head.severity &&
        groupKey(f) === groupKey(head),
    )
  )
    return null;
  const count = `${fmtInt(rows.length)} findings on this page`;
  const label = `${SEV_WORD[head.severity]}. ${head.title}. ${count}.`;
  return (
    `<details class="row-fold" data-kms-deletion><summary class="rule" aria-label="${escHtml(label)}">` +
    `<span class="title rule-t">${escHtml(head.title)}</span><span class="count">${escHtml(count)}</span></summary>` +
    `<div class="rule-rows">${body}</div></details>`
  );
}

export function findingsList(rows: readonly BoardFinding[], opts: ListOptions = {}): string {
  return withCoverageNotes(rows, opts, findingGroups);
}

// Keep diagnostic rows inside the keyboard grid. Its native row folds already handle focus, previews and deep links.
function withCoverageNotes(
  rows: readonly BoardFinding[],
  opts: ListOptions,
  draw: (rows: readonly BoardFinding[], opts: ListOptions) => string,
): string {
  const notes = rows.filter((f) => standingOf(f) === "build");
  if (notes.length === 0) return draw(rows, opts);
  const readings = rows.filter((f) => standingOf(f) !== "build");
  const main = readings.length === 0 && !opts.groupedLinks?.size ? "" : draw(readings, { ...opts, hasState: true });
  const summary = `Coverage notes: ${plural(notes.length, "check")} not observed in this release`;
  const details = findingGroups(notes, {
    ...opts,
    groupedLinks: new Map(),
    grouped: draw !== ruleList && opts.grouped !== false,
    cursorFirst: false,
    columns: main === "" && opts.columns !== false,
  });
  return `${main}<details class="row-fold" data-coverage-notes><summary>${escHtml(summary)}</summary>${details}</details>`;
}

function findingGroups(rows: readonly BoardFinding[], opts: ListOptions): string {
  const hasState = opts.hasState ?? hasVisibleState(rows);
  const extra = (f: BoardFinding) => ({
    ...(opts.extra === undefined ? {} : { extra: opts.extra(f) }),
    ...(opts.now === undefined ? {} : { now: opts.now }),
    ...(opts.omitAccount === true ? { omitAccount: true } : {}),
    hasState,
  });
  if (opts.grouped === false) {
    const byTitle = new Map<string, BoardFinding[]>();
    for (const f of rows) {
      const group = byTitle.get(f.title) ?? [];
      group.push(f);
      byTitle.set(f.title, group);
    }
    const labels = new Map([...byTitle.values()].flatMap((group) => (group.length > 1 ? [...groupLabels(group)] : [])));
    const body = rows
      .map((f, i) => {
        const label = labels.get(f.fid);
        return findingRow(f, {
          cursor: opts.cursorFirst !== false && i === 0,
          ...(label === undefined ? {} : { label }),
          ...extra(f),
        });
      })
      .join("");
    return `${opts.columns === false ? "" : stateColumn(COLUMNS, hasState)}<div class="rows">${body}</div>`;
  }
  let index = 0;
  const present = new Set(rows.map(groupKey));
  const open = SEVERITIES.filter((sev) => present.has(sev) || opts.groupedLinks?.has(sev));
  const keys = [...open, ...[...present].filter((key) => !open.some((sev) => sev === key))];
  const groups = keys.flatMap((key) => {
    const of_ = rows.filter((f) => groupKey(f) === key);
    const head = of_[0];
    if (head === undefined) return [opts.groupedLinks?.get(key) ?? ""];
    const sev = head.severity;
    const standing = standingOf(head);
    // Within a severity, findings of the same rule are sub-grouped under one heading that carries the count.
    const byTitle = new Map<string, BoardFinding[]>();
    for (const f of of_) {
      const have = byTitle.get(f.title);
      if (have === undefined) byTitle.set(f.title, [f]);
      else have.push(f);
    }
    const runs = [...byTitle].map(([title, of]) => ({ title, of }));
    // Every title is a heading with its count, one row or many, so a lone finding lines up with its neighbours: its
    // resource sits in the column every other row's resource sits in.
    const body = runs
      .map((run) => {
        const labels = groupLabels(run.of);
        const rows = run.of
          .map((f) => {
            const cursor = opts.cursorFirst !== false && index === 0;
            index += 1;
            const label = labels.get(f.fid);
            return (
              findingRow(f, { cursor, titled: true, ...(label === undefined ? {} : { label }), ...extra(f) }) +
              (opts.records?.(f) ?? "")
            );
          })
          .join("");
        const deletion = deletionGroup(run.of, rows);
        if (deletion !== null) return deletion;
        return (
          `<div class="rule"><span class="rule-t" title="${escHtml(run.title)}">${escHtml(run.title)}</span><span class="count">${fmtInt(run.of.length)}</span></div>` +
          `<div class="rule-rows">${rows}</div>`
        );
      })
      .join("");
    if (standing === "build") return [`<div class="rows">${body}</div>`];
    const total = opts.totals?.[key];
    const away = opts.folded?.[key];
    const count =
      (total === undefined || total <= of_.length ? fmtInt(of_.length) : `${fmtInt(of_.length)} of ${fmtInt(total)}`) +
      (away === undefined || away.n === 0
        ? ""
        : `<span class="more"> and ${fmtInt(away.n)} in ${escHtml(away.where)}</span>`);
    // Only an open group wears its severity's colour: a suppressed or unmeasured group in red is the alarm the
    // section exists to take away.
    const label =
      standing === "open"
        ? `<span class="sev sev-${sev}">${escHtml(SEV_WORD[sev])}</span>`
        : `<span class="sev">${escHtml(`${STANDING_WORD[standing]} · ${SEV_WORD[sev]}`)}</span>`;
    return [
      `<button type="button" class="group" aria-expanded="true" data-group="${key}"${total === undefined ? "" : ` data-total="${fmtInt(total)}"`}>` +
        `<span class="chev" aria-hidden="true">▾</span>${label}` +
        `<span class="count">${count}</span></button><div class="rows">${body}</div>`,
    ];
  });
  return (opts.columns === true && rows.length > 0 ? TITLED_COLUMNS : "") + groups.join("");
}

// ----: grouped by rule, and the groups code confirmed -------------------------------------------------------

// Rows grouped by rule, the rules in the order of each one's worst finding. The rows arrive sorted that way (prepare).
let publishedRuleTitles: ReadonlyMap<string, string> | undefined;

function publishedRuleTitle(id: string): string | undefined {
  publishedRuleTitles ??= new Map(loadCatalog().rules.map(({ id, title }) => [id, ruleScreenTitle(title)]));
  return publishedRuleTitles.get(id);
}

function ruleList(rows: readonly BoardFinding[], opts: ListOptions): string {
  let index = 0;
  const hasState = opts.hasState ?? hasVisibleState(rows);
  const runs: { rule: string; of: BoardFinding[] }[] = [];
  for (const f of rows) {
    const last = runs.at(-1);
    if (last !== undefined && last.rule === f.rule_id) last.of.push(f);
    else runs.push({ rule: f.rule_id, of: [f] });
  }
  const columns = opts.columns === true ? stateColumn(STATIC_COLUMNS, hasState) : "";
  return (
    columns +
    runs
      .map((run) => {
        const label = publishedRuleTitle(run.rule) ?? BOOK_WORDS.lane_titles[run.rule];
        const body = run.of
          .map((f) => {
            const cursor = opts.cursorFirst !== false && index === 0;
            index += 1;
            return (
              findingRow(f, {
                cursor,
                ...(opts.extra === undefined ? {} : { extra: opts.extra(f) }),
                ...(opts.now === undefined ? {} : { now: opts.now }),
                ...(opts.omitAccount === true ? { omitAccount: true } : {}),
                hasState,
              }) + (opts.records?.(f) ?? "")
            );
          })
          .join("");
        const total = opts.totals?.[ruleKey(run.rule)];
        const count =
          total === undefined || total <= run.of.length
            ? fmtInt(run.of.length)
            : `${fmtInt(run.of.length)} of ${fmtInt(total)}`;
        const rest =
          total === undefined || total <= run.of.length
            ? ""
            : `<p class="more"><a href="${escHtml(`/findings?rule=${encodeURIComponent(run.rule)}`)}">${escHtml(`All ${fmtInt(total)} findings of ${run.rule}`)}</a></p>`;
        return (
          `<button type="button" class="group" aria-expanded="true" data-group="${escHtml(ruleKey(run.rule))}">` +
          `<span class="chev" aria-hidden="true">▾</span><span class="sev">${escHtml(run.rule)}${label === undefined ? "" : ` · ${escHtml(label)}`}</span>` +
          `<span class="count">${count}</span></button><div class="rows">${body}${rest}</div>`
        );
      })
      .join("")
  );
}

const ruleKey = (rule: string) => `r-${rule}`;

const THEME_WORD: Readonly<Record<string, string>> = {
  identity: "Identity",
  exposure: "Exposure",
  logging: "Logging and visibility",
  clusters: "Clusters",
  data: "Data",
};

function linkLabel(link: OpenLink, src: LinkSource | null = null): string {
  if (link.kind === "case") {
    const c = src?.cases.find((x) => x.case_id === link.key);
    return c === undefined ? "One case" : `Case “${sentenceText(c.headline)}”`;
  }
  if (link.kind === "theme") return `Risk theme ${THEME_WORD[link.key] ?? link.key}`;
  if (link.kind === "story") {
    const rank = src?.posture.find((p) => p.story_id === link.key)?.rank;
    return rank === undefined ? "One risk" : `Risk ${rank}`;
  }
  return `Lineage ${link.key.slice(0, link.key.indexOf(":") + 9)}`;
}

/** A row's chips: the case it is part of (A3.2 item 6), and its triage words when the agents triage (A3.4). */
function rowExtra(lk: (fid: string) => FindingLinks, triage: boolean): (f: BoardFinding) => string {
  return (f) => {
    const l = lk(f.fid);
    const chip =
      l.case === null
        ? ""
        : `<span class="lchip" data-kind="case">part of the case “${escHtml(sentenceText(l.case.headline))}”</span>`;
    const t = triage ? triageWords(f, l) : null;
    return t === null ? chip : `${chip}<span class="tri" title="${escHtml(t.full)}">${escHtml(t.short)}</span>`;
  };
}

const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

/** "19 more medium findings", or "3 more findings: 2 medium, 1 low" when the rows differ. */
function leftoverWords(rows: readonly BoardFinding[]): string {
  const n = rows.length;
  const first = rows[0]?.severity;
  if (first !== undefined && rows.every((r) => r.severity === first)) {
    return `${fmtInt(n)} more ${SEV_WORD[first].toLowerCase()} ${n === 1 ? "finding" : "findings"}`;
  }
  const by = SEVERITY_ORDER.flatMap((s) => {
    const k = rows.filter((r) => r.severity === s).length;
    return k === 0 ? [] : [`${fmtInt(k)} ${SEV_WORD[s].toLowerCase()}`];
  });
  return `${fmtInt(n)} more findings: ${by.join(", ")}`;
}

interface Folded {
  readonly link: OpenLink;
  readonly rows: BoardFinding[];
}

// One line per group, in the order a reader should take them: cases worst status first, then lineages, then themes,
// each by its worst row.
function linkedSection(
  groups: readonly Folded[],
  src: LinkSource,
  filters: FindingFilters,
  view: Arrange["view"],
  sinceIn: (g: Folded) => number = () => 0,
): string {
  if (groups.length === 0) return "";
  const lines = groups.map((g) => {
    const href = findingsHref(filters, 1, { view, link: g.link });
    // A case counts the rows a change check found in it since the scan too: an attack's newest moves are those rows.
    const k = g.link.kind === "case" ? sinceIn(g) : 0;
    const n = `<span class="count">${escHtml(plural(g.rows.length + k, "finding"))}${k === 0 ? "" : `<span class="more"> · ${escHtml(HOURLY_WORDS.since_group(fmtInt(k)))}</span>`}</span>`;
    const worst = g.rows[0]?.severity ?? "info";
    const open = `<a class="lgroup" href="${escHtml(href)}" data-kind="${g.link.kind}"`;
    if (g.link.kind === "case") {
      const c = src.cases.find((x) => x.case_id === g.link.key);
      if (c === undefined) return "";
      const licence = licenceFor({ case_status: c.status, blinded: c.phase === "blind" && c.status !== "closed" });
      return (
        `${open}${caseLicence(c)}><span class="lg-kind">Case</span>` +
        `<span class="lg-what">${escHtml(statusWord(c))} · ${sentenceHtml(c.headline)}</span>` +
        `${severityHtml(c.severity, { inline: true, noConfidence: true, licence, inLink: true })}${n}</a>`
      );
    }
    // A theme line holds what is left of the theme once its critical and high rows stand alone: it counts those rows
    // by their own severities, so the line never reads as the theme's worst.
    if (g.link.kind === "theme") {
      return `${open}><span class="lg-what">${escHtml(`${THEME_WORD[g.link.key] ?? ""}: ${leftoverWords(g.rows)}`)}</span></a>`;
    }
    const what = g.link.key.startsWith("session_")
      ? "One session's lineage, linked by code"
      : "One credential's lineage, linked by code";
    return `${open}><span class="lg-kind">Lineage</span><span class="lg-what">${what}</span>${severityBadge(worst)}${n}</a>`;
  });
  return (
    `<section class="linked" aria-label="Linked by code">${lines.filter((_, i) => groups[i]?.link.kind !== "theme").join("")}<details class="triage-detail"><summary>More finding groups and grouping details</summary>${lines.filter((_, i) => groups[i]?.link.kind === "theme").join("")}` +
    `<p class="lg-note">Groups link findings from the same case, chain of keys or risk.</p></details></section>`
  );
}

interface Prepared {
  readonly rows: BoardFinding[];
  readonly raw: BoardFinding[];
  readonly pool: BoardFinding[];
  readonly groups: Folded[];
  readonly regional: readonly BoardFinding[][];
  readonly records: ReadonlyMap<string, BoardFinding[]>;
  readonly links: ((fid: string) => FindingLinks) | null;
  // By rule, unfiltered: one row per rule, and each rule's whole count.
  readonly ruleTotals?: Record<string, number>;
}

function problemRows(
  prepared: Prepared,
  source: LinkSource | null,
  native?: GuardDutyBoard["native"],
  now?: number,
): ListOptions {
  const linked = prepared.links === null ? null : rowExtra(prepared.links, triageShown(source?.agent ?? null));
  return {
    extra: (f) => {
      const provider = native?.get(f.fid);
      const count = prepared.records.get(f.fid)?.length ?? 1;
      const record =
        f.title === IMDS_SET && count > 1
          ? f.resources
              .slice(1)
              .map((r) => resourceHtml(r))
              .join(" · ")
          : provider?.type === undefined
            ? ""
            : isWithheldText(provider.type)
              ? `${withheldPill(WITHHELD_TYPE_TITLE)} · ${escHtml(plural(count, "record"))}`
              : escHtml(`${provider.type} · ${plural(count, "record")}`);
      return `${record === "" ? "" : `<span class="more"> · ${record}</span>`}${linked?.(f) ?? ""}`;
    },
    hasState: hasVisibleState(prepared.rows),
    records: (f) => problemRecordLinks(prepared.records.get(f.fid)),
    ...(now === undefined ? {} : { now }),
  };
}

const LINK_ORDER: Readonly<Record<OpenLink["kind"], number>> = { case: 0, lineage: 1, theme: 2, story: 3 };

function prepare(
  board: DashboardInput,
  filters: FindingFilters,
  arrange: Arrange,
  src: LinkSource | null,
  native?: GuardDutyBoard["native"],
  now?: number,
): Prepared {
  const rules = new Map(board.findings.map((f) => [f.fid, f.rule_id] as const));
  const lk = src === null ? null : linksOf(src, (fid) => rules.get(fid));
  const groupedFilters = arrange.view === "all" ? filters : { ...filters, sev: null };
  const matched = board.findings.filter((f) => matchesFilters(f, groupedFilters, now));
  const link = arrange.link;
  const pool = link === null ? matched : lk === null ? [] : matched.filter((f) => inLink(lk(f.fid), link));
  const records = new Map<string, BoardFinding[]>();
  if (arrange.view === "all") {
    pool.sort(worstFirst);
    return { rows: pool, raw: pool, pool, groups: [], regional: [], links: lk, records };
  }
  const individual: BoardFinding[] = [];
  const regions = new Map<string, BoardFinding[]>();
  // A severity filter picks the rows before they group, so a group's row is one of the rows the filter counts.
  const inSeverity = filters.sev === null ? pool : pool.filter((f) => f.severity === filters.sev);
  const problems = findingProblems(inSeverity, native).flatMap(([first, ...rest]) => {
    if (first === undefined) return [];
    const representative =
      rest.find((f) => f.title === IMDS_SET && f.severity === first.severity && f.state === first.state) ?? first;
    individual.push(representative);
    if (rest.length > 0) records.set(representative.fid, [first, ...rest]);
    const key = link === null && standingOf(first) !== "build" ? regionalProblemKey(first) : null;
    if (key !== null) {
      const members = regions.get(key) ?? [];
      members.push(first);
      regions.set(key, members);
    }
    // The counts read the pool: a same-resource group adds each of its records, so grouping never changes a count.
    return resourceProblem([first, ...rest]) ? [first, ...rest] : [first];
  });
  const regional = [...regions.values()].filter((rows) => rows.length > 1);
  const regionalIds = new Set(regional.flatMap((rows) => rows.map((f) => f.fid)));
  const visible = individual.filter((f) => !regionalIds.has(f.fid) && standingOf(f) !== "build");
  const raw = [...inSeverity].sort(worstFirst);
  const grouped = { raw, pool: problems, regional, links: lk, records };
  if (link !== null) return { ...grouped, rows: visible, groups: [] };
  if (arrange.view === "rule") {
    const rank = new Map<string, number>();
    visible.forEach((f, i) => {
      if (!rank.has(f.rule_id)) rank.set(f.rule_id, i);
    });
    const rows = [...visible].sort(
      (a, b) => (rank.get(a.rule_id) ?? 0) - (rank.get(b.rule_id) ?? 0) || worstFirst(a, b),
    );
    if (filters.rule !== null) return { ...grouped, rows, groups: [] };
    // One row per rule, the rule's worst: no one rule fills the page, and the rule's own list holds the rest.
    const firsts = rows.filter((f, i) => rows[i - 1]?.rule_id !== f.rule_id);
    return {
      ...grouped,
      rows: firsts,
      groups: [],
      ruleTotals: ruleTotals(raw),
    };
  }
  if (lk === null) return { ...grouped, rows: visible, groups: [] };
  const byKey = new Map<string, Folded>();
  for (const f of visible) {
    if (records.has(f.fid)) continue;
    const g = foldOf(f, lk(f.fid), standingOf(f) === "open");
    if (g === null) continue;
    const key = `${g.kind}:${g.key}`;
    const have = byKey.get(key);
    if (have === undefined) byKey.set(key, { link: g, rows: [f] });
    else have.rows.push(f);
  }
  // A lineage or a theme line over a single row is two lines where one would do; a case keeps even one, because the
  // case is what the reader has to see.
  const caseRank = new Map(src?.cases.map((c) => [c.case_id, CASE_RANK[c.status]]) ?? []);
  const groups = [...byKey.values()]
    .filter((g) => g.link.kind === "case" || g.rows.length > 1)
    .sort(
      (a, b) =>
        LINK_ORDER[a.link.kind] - LINK_ORDER[b.link.kind] ||
        (caseRank.get(a.link.key) ?? 0) - (caseRank.get(b.link.key) ?? 0) ||
        worstFirst(a.rows[0] as BoardFinding, b.rows[0] as BoardFinding),
    );
  const folded = new Set(groups.flatMap((g) => g.rows.map((f) => f.fid)));
  return { ...grouped, rows: visible.filter((f) => !folded.has(f.fid)), groups };
}

function regionalSection(groups: Prepared["regional"]): string {
  if (groups.length === 0) return "";
  const findings = groups.reduce((n, rows) => n + rows.length, 0);
  const body = groups.map(([first, ...rest]) => {
    if (first === undefined) return "";
    const rows = [first, ...rest];
    const regions = new Set(rows.map((f) => f.region));
    const scope = projectAccount(first).alias ?? projectScope(first).account;
    const links = rows.map((f) => {
      const href = findingPath(f.fid);
      const region = escHtml(projectScope(f).region ?? "");
      const plans =
        f.title === GD_FEATURE_OFF_TITLE && f.observed.startsWith(f.title)
          ? f.observed.slice(f.title.length).trim()
          : "";
      return `<li>${href === null ? region : `<a href="${escHtml(href)}">${region}</a>`} · ${escHtml(f.severity)} · ${escHtml(STATE_WORD[f.state] ?? f.state)}${plans === "" ? "" : ` · ${escHtml(safeEvidenceText(plans))}`}</li>`;
    });
    const exception =
      first.title === GD_FEATURE_OFF_TITLE && rows.some((f) => f.severity === "low")
        ? `<p><a href="/settings/change/guardduty.empty_region_exceptions">${escHtml(EMPTY_REGION_EXCEPTIONS_LINK)}</a></p>`
        : "";
    // The summary carries the worst member's grade, so folding regions never hides a High behind a Low.
    const worst = rows.reduce((w, f) => (SEV_ORDER[f.severity] < SEV_ORDER[w.severity] ? f : w), first);
    return `<details><summary data-title="${escHtml(first.title)}">${escHtml(first.title)} · ${escHtml(scope)} · ${plural(regions.size, "region")} · ${plural(rows.length, "finding")} · up to ${escHtml(worst.severity)}</summary><ul>${links.join("")}</ul>${exception}</details>`;
  });
  return `<section class="card"><h2>Problems across regions</h2><p>${plural(findings, "finding")} across ${plural(groups.length, "problem")}.</p>${body.join("")}</section>`;
}

const CASE_RANK: Readonly<Record<string, number>> = { active_attack: 0, suspected: 1, contained: 2, closed: 3 };

// What the agents' state does to the triage words, said rather than left as an empty column (A3.4), and the live read
// that failed, said rather than shown as an ungrouped list that reads as nothing linked.
function triageLine(src: LinkSource | "unread" | null, pool: readonly BoardFinding[], lk: Prepared["links"]): string {
  // The words are the table's (src/console/agent-state.ts) and one count: closed text, nothing from the estate.
  const gap = (words: string): string =>
    noticeBox({ tone: "info", messageHtml: words, className: "coverage-gap", exactClass: true, tag: "p" });
  if (src === null) return gap(NO_LIVE_AGENT_STATE);
  if (src === "unread") {
    return gap(readFailures.grouping("incomplete"));
  }
  if (src.agent === null || src.agent === "on") return "";
  // Only the day's budget needs a count: the open findings no triage call reached.
  const deferred =
    src.agent === "budget_reached" && lk !== null
      ? pool.filter((f) => standingOf(f) === "open" && lk(f.fid).triage === null).length
      : 0;
  const words = agentStateWords("findings", src.agent, { deferred });
  return words === null ? "" : gap(words);
}

// The arrangement controls. "Show every row" is always drawn, on every view and under every filter: grouping is a
// convenience a reader can always step out of, and no model decides what it hides.
function viewControls(filters: FindingFilters, arrange: Arrange): string {
  return viewTabs("Arrange the rows", [
    {
      href: findingsHref(filters, 1, { view: "linked", link: arrange.link }),
      label: "Grouped",
      active: arrange.view === "linked",
    },
    {
      href: findingsHref(filters, 1, { view: "rule", link: arrange.link }),
      label: "By rule",
      active: arrange.view === "rule",
    },
    {
      href: findingsHref(filters, 1, { ...arrange, view: "all" }),
      label: "Show every row",
      active: arrange.view === "all",
    },
  ]);
}

export function severityChips(
  board: DashboardInput,
  filters: FindingFilters,
  since: readonly BoardFinding[] = [],
  raised: readonly BoardFinding[] = [],
  arrange: Arrange = DEFAULT_ARRANGE,
  native?: GuardDutyBoard["native"],
  source: LinkSource | null = null,
  now?: number,
): string {
  // Always count from canonical uncollapsed rows (`raw`), never collapsed groups, so every view
  // (Grouped, By rule, Show every row) shows identical severity chip counts.
  const { raw } = prepare(board, { ...filters, sev: null }, arrange, source, native, now);
  // Each chip counts the rows its link opens, by the link's own filters: with no state filter, the open rows not yet
  // handled; with no source filter and the provider's alerts present, Warden's own, the alerts on a chip of their own.
  const apart = filters.source == null && raw.some((f) => isPassThrough(f));
  const scoped: FindingFilters = {
    ...filters,
    ...(filters.state === null ? { state: "open" as const, handled: filters.handled ?? "no" } : {}),
    ...(apart ? { source: "warden" as const } : {}),
  };
  const counted = (f: BoardFinding, scope: FindingFilters) => matchesFindingFilters(f, scope, now);
  const chips = SEVERITIES.map((sev) => {
    const n = raw.filter((f) => f.severity === sev && counted(f, { ...scoped, sev })).length;
    // The rows a change check found since the full scan, or raised to this severity, by the same filters as the link:
    // "Critical 18 (7 new)" never counts a row the link leaves out.
    const k = since.filter((f) => f.severity === sev && counted(f, { ...scoped, sev })).length;
    const r = raised.filter((f) => f.severity === sev && counted(f, { ...scoped, sev })).length;
    if (n === 0 && k === 0 && r === 0) return "";
    const on = filters.sev === sev;
    // Inside the count, on its line: a flex item of its own would take the list's "more" spacing and sit low.
    const more =
      k === 0
        ? ""
        : `<span class="since" title="${escHtml(HOURLY_WORDS.since_chip(fmtInt(k)))}"><span class="sr-only">, including ${escHtml(HOURLY_WORDS.since_chip(fmtInt(k)))}</span><span aria-hidden="true"> (${fmtInt(k)} new)</span></span>`;
    const up =
      r === 0
        ? ""
        : `<span class="since" title="${escHtml(HOURLY_WORDS.raised_chip(fmtInt(r), sev))}"><span class="sr-only">, including ${escHtml(HOURLY_WORDS.raised_chip(fmtInt(r), sev))}</span><span aria-hidden="true"> ↑${fmtInt(r)}</span></span>`;
    const href = findingsHref(on ? { ...scoped, sev: null } : { ...scoped, sev }, 1, arrange);
    return (
      `<a class="chip sev-${sev}" role="button" aria-pressed="${on}" data-sev="${sev}" href="${escHtml(href)}">` +
      `<span class="rail" aria-hidden="true"></span><span>${escHtml(SEV_WORD[sev])}</span>` +
      `<span class="count">${fmtInt(n)}${more}${up}</span></a>`
    );
  }).join("");
  const alerts: FindingFilters = { ...scoped, source: "provider" };
  const passed = apart ? raw.filter((f) => counted(f, alerts)).length : 0;
  const provider =
    passed === 0
      ? ""
      : `<a class="chip" role="button" aria-pressed="false" data-source="provider" href="${escHtml(findingsHref(alerts, 1, arrange))}"><span>${escHtml(`${providerName(raw.filter(isPassThrough))} alerts`)}</span><span class="count">${fmtInt(passed)}</span></a>`;
  return chips === "" && provider === ""
    ? ""
    : `<span class="chips" role="group" aria-label="Severity">${chips}${provider}</span>`;
}

// What the list could not see at all is a band above the list and never a row inside it: a findings list must not
// silently omit what was never read, and its coverage denominator comes from read-model.ts.
export function coverageGap(board: DashboardInput): string {
  const cov = coverageFactOf(board);
  if (cov.chipText === "") return "";
  return noticeBox({
    tone: "warn",
    messageHtml: escHtml(cov.chipText),
    next: { href: "/coverage", label: "Coverage" },
    className: "coverage-gap",
    exactClass: true,
    tag: "p",
    attrs: ` data-coverage-reads="${cov.made}/${cov.tried}"`,
  });
}

/**
 * The link to the next page of rows, with how many it brings, or nothing when every row is drawn. A fetched page ends
 * with its own, so the link the client shows always says what the next click loads.
 */
function moreRows(filters: FindingFilters, arrange: Arrange, next: number, left: number): string {
  if (left <= 0) return "";
  return `<a class="more-rows" href="${escHtml(findingsHref(filters, next, arrange))}" rel="next" data-more="${next}">Load ${fmtInt(Math.min(pageSize(arrange), left))} more</a>`;
}

function currentQueue(
  board: DashboardInput,
  hourly: HourlyRead | null,
  filters: FindingFilters,
  arrange: Arrange,
  live: LinkSource | null,
  native?: GuardDutyBoard["native"],
  now?: number,
) {
  const observed = observedFindingsOf(board, hourly);
  const prep = prepare(observed.board, filters, arrange, live, native, now);
  const link = arrange.link;
  const anySev = observed.since
    .filter(
      (f) =>
        matchesFilters(f, { ...filters, sev: null }, now) &&
        (link === null || (prep.links !== null && inLink(prep.links(f.fid), link))),
    )
    .sort(worstFirst);
  const since = anySev.filter((f) => filters.sev === null || f.severity === filters.sev);
  // Surface change-check findings inline in every view (Grouped, By rule, and Show every row), deduplicated once.
  const drawSince = since.length > 0;
  const shown = new Set(drawSince ? since.slice(0, PAGE_SIZE).map((f) => f.fid) : []);
  const dedupRegional =
    shown.size === 0
      ? prep.regional
      : prep.regional.map((group) => group.filter((f) => !shown.has(f.fid))).filter((group) => group.length > 1);
  return {
    observed,
    prep: {
      ...prep,
      // Keep the same page boundaries for the full page and the rows endpoint. A coverage note can never
      // displace a reading, even when both belong to the same rule.
      rows: [
        ...prep.rows.filter((f) => !shown.has(f.fid) && standingOf(f) !== "build"),
        ...prep.raw.filter((f) => !shown.has(f.fid) && standingOf(f) === "build"),
      ],
      regional: dedupRegional,
    },
    since,
    changeCount: shown.size,
    anySev,
    drawSince,
  };
}

/** Exact same filtered canonical findings array as GET /findings, for 1:1 CSV export parity across all pages. */
export function filteredFindingsForCsv(
  board: DashboardInput,
  query: URLSearchParams,
  src: LinkSource | "unread" | null = null,
  hourly: HourlyRead | null = null,
  now?: number,
  native?: GuardDutyBoard["native"],
): BoardFinding[] {
  const { filters } = parseFindingsQuery(query);
  const arrange = parseArrange(query);
  const live = src === "unread" ? null : src;
  const { prep } = currentQueue(board, hourly, filters, arrange, live, native, now);
  return prep.raw;
}

export function renderFindingRows(
  board: DashboardInput,
  query: URLSearchParams,
  src: LinkSource | "unread" | null = null,
  now?: number,
  native?: GuardDutyBoard["native"],
  hourly: HourlyRead | null = null,
): string {
  const { filters, page } = parseFindingsQuery(query);
  const arrange = parseArrange(query);
  const live = src === "unread" ? null : src;
  const { prep } = currentQueue(board, hourly, filters, arrange, live, native, now);
  const size = pageSize(arrange);
  const first = (page - 1) * size;
  const rows = prep.rows.slice(first, first + size);
  if (rows.length === 0) return "";
  const more = moreRows(filters, arrange, page + 1, prep.rows.length - first - rows.length);
  const extra = problemRows(prep, live, arrange.view === "all" ? undefined : native, now);
  if (arrange.view === "all")
    return findingsList(rows, { grouped: false, cursorFirst: false, columns: false, ...extra }) + more;
  const fromText = query.get("from") ?? "";
  const first_ = rows[0];
  if (arrange.view === "rule") {
    const html = withCoverageNotes(
      rows,
      { cursorFirst: false, totals: prep.ruleTotals ?? ruleTotals(prep.rows), ...extra },
      ruleList,
    );
    if (first_ === undefined || fromText !== ruleKey(first_.rule_id)) return html + more;
    return html.replace(/^<button type="button" class="group"[\s\S]*?<\/button>/, "") + more;
  }
  const from = GROUP_KEY.test(fromText) ? fromText : null;
  const html = findingsList(rows, { cursorFirst: false, totals: groupTotals(prep.rows), ...extra });
  if (from === null || first_ === undefined || groupKey(first_) !== from) return html + more;
  return html.replace(/^<button type="button" class="group"[\s\S]*?<\/button>/, "") + more;
}

// Per severity group, how many of its rows the linked groups above hold, and where: one case by its short id, else the
// groups above.
function foldedTotals(groups: readonly Folded[]): Record<string, { n: number; where: string }> {
  const out: Record<string, { n: number; links: Set<string>; first: OpenLink }> = {};
  for (const g of groups) {
    for (const f of g.rows) {
      const key = groupKey(f);
      const have = out[key];
      if (have === undefined) out[key] = { n: 1, links: new Set([`${g.link.kind}:${g.link.key}`]), first: g.link };
      else {
        have.n += 1;
        have.links.add(`${g.link.kind}:${g.link.key}`);
      }
    }
  }
  return Object.fromEntries(
    Object.entries(out).map(([k, v]) => [
      k,
      {
        n: v.n,
        where: v.links.size === 1 && v.first.kind === "case" ? "the case above" : "the groups above",
      },
    ]),
  );
}

function ruleTotals(rows: readonly BoardFinding[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const f of rows) {
    if (standingOf(f) !== "build") out[ruleKey(f.rule_id)] = (out[ruleKey(f.rule_id)] ?? 0) + 1;
  }
  return out;
}

export interface FindingsPage {
  title: string;
  body: string;
  headRight?: string;
  // The list is full-bleed: it takes main's padding off so a row's severity rail sits on the window's own left edge.
  flush?: true;
}

// The newest hourly read and its board: what it found that this full scan's list does not hold open is listed
// beside it, each row opening its own finding.
/**
 * What the newest change check found that this full scan's list does not hold open, worst first, under the view's
 * filter and its linked group: none when no change check started after the full scan finished. The header, the chips,
 * the rail's badge and a case's group count these beside the full scan's rows, so the first counts a person reads move
 * when a change check finds something.
 */
export function foundSince(
  board: DashboardInput,
  hourly: HourlyRead | null,
  filters: FindingFilters = NO_FILTERS,
  inView: (f: BoardFinding) => boolean = () => true,
): BoardFinding[] {
  return observedFindingsOf(board, hourly)
    .since.filter((f) => matchesFilters(f, filters) && inView(f))
    .sort(worstFirst);
}

/**
 * The rows found since whose finding the full scan does not hold open. A row for a finding the scan already counts open
 * (a later burst of it) is listed with the rows found since but counted once, in the scan's count: so the header, the
 * chips, the rail's badge and a case's line count the same findings.
 */
export function freshSince(board: DashboardInput, rows: readonly BoardFinding[]): BoardFinding[] {
  const held = new Set(board.findings.filter(isOpen).map((f) => f.fid));
  return rows.filter((f) => !held.has(f.fid));
}

/** How many findings a change check found since the full scan, and how many of them are critical. */
export interface SinceCount {
  readonly n: number;
  readonly critical: number;
}

export function sinceCount(board: DashboardInput, rows: readonly BoardFinding[]): SinceCount {
  const fresh = freshSince(board, rows);
  return { n: fresh.length, critical: fresh.filter((f) => f.severity === "critical").length };
}

/** The rows found since whose finding the scan holds open at a lower severity: a change check raised it. */
export function raisedSince(board: DashboardInput, rows: readonly BoardFinding[]): BoardFinding[] {
  const held = new Map(board.findings.filter(isOpen).map((f) => [f.fid, f.severity]));
  return rows.filter((f) => {
    const was = held.get(f.fid);
    return was !== undefined && SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(was);
  });
}

export function raisedBySeverity(board: DashboardInput, rows: readonly BoardFinding[]) {
  const raised = raisedSince(board, rows);
  return SEVERITIES.flatMap((sev) => {
    const n = raised.filter((f) => f.severity === sev).length;
    return n === 0 ? [] : [{ n, sev }];
  });
}

// Info rows of one rule, title and account, together; any other row alone.
function foldAlike(rows: readonly BoardFinding[]): BoardFinding[][] {
  const runs: BoardFinding[][] = [];
  const at = new Map<string, BoardFinding[]>();
  for (const f of rows) {
    const key = f.severity === "info" ? `${f.rule_id}|${f.title}|${f.account.id}` : null;
    const run = key === null ? undefined : at.get(key);
    if (run !== undefined) run.push(f);
    else {
      const fresh = [f];
      runs.push(fresh);
      if (key !== null) at.set(key, fresh);
    }
  }
  return runs;
}

function clockTimeOf(iso: string): string {
  const words = isoDateTimeWords(iso);
  return words.split(", ").at(-1) ?? words;
}

function sinceRows(
  run: readonly BoardFinding[],
  current: ReadonlySet<string>,
  prior: ReadonlyMap<string, Severity>,
  times: ReadonlyMap<string, string>,
  fallbackAt: string,
  cursor: boolean,
  now?: number,
  hasState = true,
): string {
  const row = (f: BoardFinding) => {
    const previous = prior.get(f.fid);
    const at = clockTimeOf(times.get(f.fid) ?? fallbackAt);
    const source = current.has(f.fid) ? CHANGE_CHECK_ROW_WORDS.source : HOURLY_WORDS.earlier_result;
    const labels =
      previous !== undefined
        ? [
            ...(current.has(f.fid) ? [] : [HOURLY_WORDS.earlier_result]),
            CHANGE_CHECK_ROW_WORDS.raisedAt(severityWord(previous), severityWord(f.severity), at),
          ]
        : [CHANGE_CHECK_ROW_WORDS.addedAt(source, at)];
    return findingRow(f, {
      ...(now === undefined ? {} : { now }),
      hasState,
      cursor: cursor && run.length === 1,
      extra: labels.map((label) => ` <span class="muted">${escHtml(label)}</span>`).join(""),
    });
  };
  const head = run[0] as BoardFinding;
  if (run.length === 1) return row(head);
  const n = HOURLY_WORDS.alike(fmtInt(run.length));
  const where = run.every((f) => whereWords(f) === whereWords(head))
    ? whereWords(head)
    : (projectAccount(head).alias ?? projectScope(head).account);
  const summary =
    `<summary class="row sev-${head.severity}" tabindex="${cursor ? "0" : "-1"}" aria-label="${escHtml(`${SEV_WORD[head.severity]}. ${n}: ${head.title}. ${where}.`)}">` +
    `<span class="rail" aria-hidden="true"></span><span class="sev">${escHtml(SEV_WORD[head.severity])}</span>` +
    `<span class="c-state"></span><span class="title"><b>${escHtml(n)}:</b> ${escHtml(head.title)}</span>` +
    `<span class="c-where" title="${escHtml(where)}">${escHtml(where)}</span><span class="c-res"></span>` +
    `<span class="c-age"></span><span class="c-held"></span></summary>`;
  return `<details class="row-fold">${summary}<div class="rows">${run.map(row).join("")}</div></details>`;
}

function hourlyFound(
  board: DashboardInput,
  hourly: HourlyRead | null,
  found: readonly BoardFinding[],
  now?: number,
  drawRows = true,
): string {
  if (hourly === null || !(Date.parse(hourly.started) > Date.parse(board.run.finished))) return "";
  // The lead line opens the card it introduces, so it never sits loose against the rail. With nothing to list it says
  // what the change check found, or that its board was not read: never a promise of a list that is not there.
  // When it read and how it ended on one line, what that means for this list on the next: never one sentence of both.
  const source = `<p class="muted">${escHtml(HOURLY_WORDS.latest(isoDateTimeWords(hourly.started), hourly.state))}</p>`;
  const lead = (words: string) => `<p data-hourly>${escHtml(words)}</p>`;
  if (hourly.board === null && (hourly.earlier?.length ?? 0) === 0) {
    const words = hourly.unread === true ? HOURLY_WORDS.unread : HOURLY_WORDS.left_none;
    return `<section class="card" data-hourly-found>${source}${lead(words)}</section>`;
  }
  if (found.length === 0) {
    // The figure Findings' header and Runs state: what the change checks found that the scan's list does not hold.
    const fresh = sinceCount(board, foundSince(board, hourly)).n;
    const words = fresh === 0 ? HOURLY_WORDS.nothing_new : HOURLY_WORDS.none_in_view(fresh);
    return `<section class="card" data-hourly-found>${source}${lead(words)}</section>`;
  }
  const fresh = freshSince(board, found).length;
  const raised = HOURLY_WORDS.findings_raised(raisedBySeverity(board, found));
  const line = `${lead(HOURLY_WORDS.listed(fresh, found.length - fresh))}${raised === "" ? "" : `<p>${escHtml(raised)}</p>`}`;
  if (!drawRows) return `<section class="card" data-hourly-found>${source}${line}</section>`;
  const current = new Set(hourly.board?.findings.filter((f) => f.state !== "UNOBSERVED").map((f) => f.fid));
  const prior = changeCheckPriorSeverities(board, found);
  const times = changeCheckTimes(board, hourly);
  const shown = found.slice(0, PAGE_SIZE);
  const hasState = hasVisibleState(shown);
  const rows = foldAlike(shown)
    .map((run, index) => sinceRows(run, current, prior, times, hourly.started, index === 0, now, hasState))
    .join("");
  const more =
    found.length > PAGE_SIZE
      ? `<p class="muted">${escHtml(HOURLY_WORDS.more(fmtInt(found.length - PAGE_SIZE)))}</p>`
      : "";
  return `<section class="card" data-hourly-found><h2>${HOURLY_WORDS.found}</h2>${source}${line}<div class="list" role="grid" aria-label="${HOURLY_WORDS.found}">${stateColumn(COLUMNS, hasState)}<div class="rows">${rows}</div></div>${more}</section>`;
}

function hourlyFailureNotice(
  hourlyFailure: string | ReadFailureSummary | undefined,
  checksUnread: boolean,
  history?: HourlyRead | null,
): string {
  if (hourlyFailure !== undefined) {
    if (typeof hourlyFailure === "string") {
      return noticeBox({
        tone: "warn",
        heading: CHANGE_CHECK_ROW_WORDS.readFailedHeading,
        messageHtml: escHtml(hourlyFailure),
        className: "coverage-gap",
        exactClass: true,
        tag: "p",
        attrs: " data-hourly-failed",
      });
    }
    return noticeBox({
      tone: "warn",
      heading: CHANGE_CHECK_ROW_WORDS.readFailedHeading,
      messageHtml: escHtml(`${hourlyFailure.sentence} (${hourlyFailure.cause})`),
      source: hourlyFailure.label,
      time: isoDateTimeWords(hourlyFailure.readAt),
      className: "coverage-gap",
      exactClass: true,
      tag: "p",
      attrs: " data-hourly-failed",
    });
  }
  if (checksUnread) {
    return noticeBox({
      tone: "warn",
      messageHtml: escHtml(
        history?.earlierFailure
          ? HOURLY_WORDS.earlier_failure(history.earlierFailure)
          : history?.summariesOnly
            ? HOURLY_WORDS.recording_summary
            : HOURLY_WORDS.some_unread,
      ),
      next: { href: "/runs#hourly", label: "Check Runs" },
      className: "coverage-gap",
      exactClass: true,
      tag: "p",
    });
  }
  return "";
}

function findingsLiveLagNotice(lag: LiveLagFact | null | undefined): string {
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
      className: "coverage-gap",
      exactClass: true,
      tag: "p",
      attrs,
    });
  }
  return `<p class="muted"${attrs}>${escHtml(body)}</p>`;
}

export interface FindingsBulkRenew {
  readonly renewable: readonly ExceptionView[];
  readonly renewedCount?: number;
  readonly intent: string | null;
}

export function renderFindings(
  board: DashboardInput | null,
  query: URLSearchParams,
  src: LinkSource | "unread" | null = null,
  hourly: HourlyRead | null = null,
  now?: number,
  guardDuty?: GuardDutyBoard,
  installed = false,
  waitWords?: string,
  hourlyFailure?: string | ReadFailureSummary,
  liveLag?: LiveLagFact | null,
  bulkRenew?: FindingsBulkRenew,
  modelFold?: import("../../authority/kernel/fold.js").FoldState | null,
  firstScanRunning = false,
): FindingsPage {
  const title = "Findings";
  if (board === null) {
    return {
      title,
      body: `${pageShellHeader(title)}${emptyState({ heading: firstScanRunning ? "First scan in progress" : "Waiting for scan results", what: waitWords ?? "Findings will appear here when the first full scan finishes." })}`,
    };
  }
  const { filters, page, ignored: badFilters } = parseFindingsQuery(query);
  const { ignored: badArrange, ...arrange } = parseArrange(query);
  const ignored: (FilterName | ArrangeName)[] = [...badFilters, ...badArrange];
  const live = src === "unread" ? null : src;
  const { observed, prep, since, changeCount, anySev, drawSince } = currentQueue(
    board,
    hourly,
    filters,
    arrange,
    live,
    guardDuty?.native,
    now,
  );
  const all = observed.board.findings;
  const matched = prep.pool;
  const shown = prep.rows;
  const size = pageSize(arrange);
  const pages = Math.max(1, Math.ceil(shown.length / size));
  const current = Math.min(page, pages);
  const first = (current - 1) * size;
  const rows = shown.slice(first, first + size);
  const singleAcctList = boardAccounts(observed.board);
  const omitAccount = singleAcctList.length === 1;
  const singleAccountNote =
    omitAccount && singleAcctList[0] !== undefined
      ? ` · Account ${singleAcctList[0].alias ? `${singleAcctList[0].alias} (${singleAcctList[0].id})` : singleAcctList[0].id}`
      : "";
  const extra = {
    ...problemRows(prep, live, arrange.view === "all" ? undefined : guardDuty?.native, now),
    omitAccount,
  };

  // One canonical open count across every Findings view (Grouped, By rule, Show every row), matching Overview, Home,
  // Risks, Runs, Rules, /live.json, and /api/status: always counted on uncollapsed `prep.raw`.
  const open = countOpenFindings(prep.raw, (f) => f.severity).open;
  const scope = arrange.link === null ? "" : ` in ${linkLabel(arrange.link, live)}`;
  // What a change check found since the full scan, under this view's filters and linked group. A link is read over the
  // change check's rows too, so a case's rows found since are counted with the case.
  const sinceAnySev = freshSince(board, anySev);
  const raisedAnySev = raisedSince(board, anySev);
  const sinceFresh = freshSince(board, since);
  // The filtered queue and Critical chip use the canonical uncollapsed rows at current severity.
  const openRows = prep.raw.filter((f) => filters.state !== null || standingOf(f) === "open");
  const openCritical = openRows.filter((f) => f.severity === "critical" && !isPassThrough(f)).length;
  // The provider's alerts apart, counted on the same open rows as the open total (countOpenFindings above).
  const providerOpen = prep.raw.filter((f) => isOpen(f) && isPassThrough(f));
  const apart = HOURLY_WORDS.findings_apart(
    providerOpen.length,
    providerOpen.filter((f) => f.severity === "critical").length,
    providerName(providerOpen),
  );
  const fullScan =
    observed.since.length === 0 ? prep : prepare(estateBoard(board), filters, arrange, live, guardDuty?.native, now);
  const groupedCount = prep.pool.length;
  const isGroupedDifferent = arrange.view !== "all" && groupedCount !== prep.raw.length;
  const scopeLead = isGroupedDifferent
    ? `${plural(groupedCount, "group")} (${plural(open, "open finding")})`
    : plural(fullScan.raw.length, "finding");
  const raisedCount = raisedSince(board, since).length;
  const updated = raisedCount === 0 ? "" : ` · ${fmtInt(raisedCount)} raised`;
  const meta =
    hourlyFailure !== undefined
      ? `${fmtInt(open)} open at last full scan · ${fmtInt(openCritical)} critical${apart}${updated}`
      : HOURLY_WORDS.findings_header(fmtInt(open), fmtInt(openCritical), fmtInt(sinceFresh.length), updated) + apart;
  const notOpen = isGroupedDifferent || filters.state !== null ? 0 : fullScan.raw.filter((row) => !isOpen(row)).length;
  const total = prep.raw.length;
  const scan =
    since.length > 0 && !isGroupedDifferent
      ? `${scopeLead}${scope} · full scan of ${scanName(board)} · Now ${fmtInt(open)} open + ${fmtInt(total - open)} not open = ${plural(total, "record")}`
      : HOURLY_WORDS.findings_scope(scopeLead, scope, scanName(board), notOpen);
  const notice =
    ignored.length === 0
      ? ""
      : noticeBox({
          tone: "info",
          messageHtml: escHtml(
            `Ignored the ${ignored.map((n) => (n in FILTER_WORD ? FILTER_WORD[n as FilterName] : n)).join(", ")} ${ignored.length === 1 ? "filter" : "filters"}: that is not a value this screen accepts.`,
          ),
          className: "coverage-gap",
          exactClass: true,
          tag: "p",
        });
  const checksUnread = hourly?.incomplete === true || (hourly?.unread === true && (hourly.earlier?.length ?? 0) > 0);
  const hourlyGap = hourlyFailureNotice(hourlyFailure, checksUnread, hourly);
  const hourlySection = hourlyFound(board, hourly, since, now, drawSince);
  const urgent = since.some((f) => f.severity === "critical" || f.severity === "high");
  const newerTop =
    since.length === 0
      ? ""
      : urgent
        ? hourlySection
        : `<details class="change-summary"><summary>${plural(since.length, "finding")} from change checks since this scan</summary>${hourlySection}</details>`;
  const newerBottom = since.length === 0 ? hourlySection : "";
  const truncated =
    board.findings_truncated === undefined || board.findings_truncated === 0
      ? ""
      : noticeBox({
          tone: "info",
          messageHtml: escHtml(
            `${plural(board.findings_truncated, "more finding is", "more findings are")} in the run bundle only: the board's input keeps the worst 5,000.`,
          ),
          className: "coverage-gap",
          exactClass: true,
          tag: "p",
        });

  const lane = filters.rule?.startsWith("LR-") === true ? filters.rule : null;
  const laneLink =
    lane === null ? "" : `<p><a href="/rules/${encodeURIComponent(lane)}">${escHtml(FINDINGS_LANE_WORDS.link)}</a></p>`;
  const groupedLinks = new Map<string, string>();
  if (
    arrange.view === "linked" &&
    filters.sev === null &&
    current === 1 &&
    (prep.groups.length || prep.regional.length)
  ) {
    const grouped = [...prep.groups.flatMap((group) => group.rows), ...prep.regional.flat()];
    for (const sev of SEVERITIES) {
      if (shown.some((row) => groupKey(row) === sev) || !grouped.some((row) => groupKey(row) === sev)) continue;
      const count = prep.raw.filter((row) => groupKey(row) === sev).length;
      const href = findingsHref({ ...filters, sev, state: "open", handled: "no" }, 1, { ...arrange, view: "all" });
      groupedLinks.set(
        sev,
        `<div class="grouped-severity" role="row"><span role="gridcell"><a href="${escHtml(href)}"><span class="sev sev-${sev}">${SEV_WORD[sev]}</span> (${fmtInt(count)}) <span>Show individual findings</span></a></span></div>`,
      );
    }
  }
  let list: string;
  if (lane !== null && matched.length === 0) {
    list = `<div class="empty filtered"><p>${escHtml(FINDINGS_LANE_WORDS.empty)}</p>${laneLink}</div>`;
  } else if (all.length === 0) {
    // Empty because nothing is wrong: a headline and one sentence that says what was measured.
    list = `<div class="empty"><h2>Nothing is open</h2><p>The board is empty: the full scan of ${escHtml(scanName(board))} found nothing open, and nothing was fixed that day.</p></div>`;
  } else if (drawSince && since.length > 0 && !shown.length && !prep.groups.length) {
    list = "";
  } else if (matched.length === 0) {
    // Empty because the filter excludes everything. Never the sentence above: one means you are safe, the other means
    // you are looking at the wrong slice.
    list = `<div class="empty filtered"><p>No finding matches this filter. <a href="/findings">Clear the filters</a> to see all ${escHtml(plural(all.length, "finding"))}.</p></div>`;
  } else {
    const drawn =
      rows.length === 0 && groupedLinks.size === 0
        ? `<div class="empty filtered"><p>Every finding here is grouped. <a href="${escHtml(findingsHref(filters, 1, { ...arrange, view: "all" }))}">Show every row</a> to read them one by one.</p></div>`
        : arrange.view === "all"
          ? findingsList(rows, { grouped: false, ...extra })
          : arrange.view === "rule"
            ? withCoverageNotes(
                rows,
                { totals: prep.ruleTotals ?? ruleTotals(shown), columns: true, ...extra },
                ruleList,
              )
            : findingsList(rows, {
                totals: groupTotals(shown),
                folded: foldedTotals(prep.groups),
                groupedLinks,
                columns: true,
                ...extra,
              });
    list = `<div class="list" role="grid" aria-label="Findings" tabindex="-1" data-total="${fmtInt(shown.length)}">${drawn}</div>`;
  }

  const pageLinks =
    shown.length === 0
      ? ""
      : pages === 1 && arrange.view === "linked" && (prep.groups.length || prep.regional.length)
        ? `<nav class="pagination" aria-label="Findings pages" data-pagination><p class="muted">Grouped by related findings. <a href="${escHtml(findingsHref(filters, 1, { ...arrange, view: "all" }))}">Show all ${plural(total, "record")} individually</a></p></nav>`
        : renderFindingsPagination(filters, arrange, current, pages, shown.length, size, changeCount);
  const chips = severityChips(
    observed.board,
    filters,
    sinceAnySev,
    raisedAnySev,
    arrange,
    guardDuty?.native,
    live,
    now,
  );
  const controls = `<div class="findings-controls" data-findings-controls>${viewControls(filters, arrange)}${chips === "" ? "" : `<div class="findings-chips" data-findings-chips>${chips}</div>`}</div>`;
  const filterForm = renderFindingsFilterForm(
    filters,
    observed.board,
    arrange,
    prep.raw.length,
    singleAcctList,
    changeCount,
  );
  const installationWide =
    filters.state === "suppressed" &&
    arrange.link === null &&
    FILTER_NAMES.every((name) => name === "state" || filters[name] == null);
  const renewIds = new Set(
    prep.raw.flatMap((f) => (f.suppression?.id.startsWith("K-") === true ? [Number(f.suppression.id.slice(2))] : [])),
  );
  const renewList =
    bulkRenew === undefined
      ? []
      : installationWide
        ? bulkRenew.renewable
        : bulkRenew.renewable.filter((x) => renewIds.has(x.seq));
  const bulkRenewHtml =
    bulkRenew === undefined
      ? ""
      : renderBulkRenewSection(
          renewList,
          bulkRenew.intent,
          now ?? Date.parse(board.run.finished),
          installationWide ? bulkRenew.renewedCount : 0,
          installationWide,
        );
  const lagAlert = liveLag != null && (liveLag.kind === "failed" || liveLag.behind);
  const lagHtml = findingsLiveLagNotice(liveLag);
  const body = [
    pageShellHeader(title, { subtitle: meta + singleAccountNote }),
    `<p class="muted" data-full-scan>${escHtml(scan)}</p>`,
    controls,
    `<div class="flush">`,
    filterForm,
    filterBar(filters, observed.board, arrange, arrange.link === null ? null : linkLabel(arrange.link, live)),
    coverageGap(board),
    hourlyGap,
    lagAlert ? lagHtml : "",
    notice,
    truncated,
    newerTop,
    bulkRenewHtml,
    live === null ? "" : linkedSection(prep.groups, live, filters, arrange.view),
    // The panel is the list's sibling so it can be a grid column at wide widths and a fixed overlay below 1440px, which
    // is what keeps the list's own columns when the panel opens.
    `<div class="withpanel"${matched.length === 0 ? ' role="region" aria-label="Finding results" tabindex="-1"' : ""}>`,
    list,
    `<aside class="panel" id="panel" aria-label="Finding detail" hidden></aside>`,
    `</div>`,
    pageLinks,
    lagAlert ? "" : lagHtml,
    newerBottom,
    regionalSection(prep.regional),
    guardDuty === undefined || (filters.rule !== null && filters.rule !== "V-019")
      ? ""
      : guardDutyPanel(guardDuty, prep.raw, board.accounts, false),
    `<details class="triage-detail"><summary>AI and triage status</summary>${installed ? installedAiLine(modelFold) : triageLine(src, matched, prep.links)}</details>`,
    glossaryLegendHtml(),
    `</div>`,
  ]
    .filter((p) => p !== "")
    .join("");
  return {
    title,
    body,
  };
}
