import { exceptionFloor } from "../../authority/kernel/classes.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { isNeverQuiet, policyRow } from "../../authority/kernel/policykeys.js";
import type { Finding } from "../../model/finding.js";
import { sevRank } from "../../model/primitives.js";
import { displayNameOf } from "../../normalise/handles.js";
import { type AgentPromptInput, buildAgentPrompt } from "../../render/agent-prompt.js";
import { accountCell, escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { isBoardNodePortAssessment } from "../../render/dashboard-types.js";
import { displayName, untrustedHtml } from "../../render/escape.js";
import { fmtInt } from "../../render/layouts.js";
import {
  type CitedRecord,
  type EvidenceView,
  pinnedGrade,
  projectAccount,
  projectEvidence,
  projectedScalars,
  projectRefs,
  projectScope,
} from "../../rules/evidence-view.js";
import { ADMIN_KEY_MFA_TITLE } from "../../rules/iam/key-posture-terms.js";
import { passThroughOf } from "../../rules/pass-through.js";
import { runbookHref } from "../../rules/selfcodes/index.js";
import type { Teach } from "../authority/case-forms.js";
import { authorityDraftForm } from "../authority/draft-form.js";
import { CLASS_MAX_DAYS, quietEffectiveTiming, SUPPRESS_NARROW_DAYS } from "../authority/exceptions.js";
import { type AwsPage, findingAwsPage, thingAwsPage } from "../aws-links.js";
import { dataTable, noticeBox } from "../components.js";
import { takeDisplayReadFailure } from "../display-reads.js";
import { findingPermalink } from "../export/findings-csv.js";
import {
  type Estate,
  type LiveSnapshot,
  type Sentence,
  sentenceHtml,
  sentenceText,
  type TimelineEntry,
  TRAIL_STOP_CALLS,
} from "../model/cases.js";
import { clockOnWords, clockWords } from "../now.js";
import type { ConsoleRole } from "../types.js";
import { FINDING_EXCEPTION_WORDS } from "../words/exceptions.js";
import {
  COVERAGE_LINK,
  dayWords,
  FINDING_BRIEF_WORDS,
  FINDING_DO_WORDS,
  FINDING_RECORD_RUN,
  FINDING_RECORD_WORDS,
  FINDING_REMEDY_WORDS,
  FINDING_SEVERITY_WORDS,
  FINDING_THING_WORDS,
  FINDING_TRAIL_BACK,
  kindWords,
  NOT_CHECKED_BECAUSE,
  resourceKindWords,
  SECOND_CHECK_SAYS,
} from "../words/finding.js";
import { REMNANT_EXEMPT } from "../words/plain.js";
import { PROVENANCE_WORDS } from "../words/provenance.js";
import { readFailures } from "../words/read-failures.js";
import { findingSays, hiddenThingWords, isAlertRecord, isSetting, nameOf, reasonOf } from "../words/row.js";
import { findingRunbook } from "../words/runbook.js";
import { isoDateWords } from "../words/when.js";
import { burstWhen } from "./burst-when.js";
import { teachFormHtml } from "./case-decide.js";
import {
  type BoardFinding,
  boardAccounts,
  findingPath,
  isOpen,
  observedTail,
  placeWords,
  type RowOptions,
  refWords,
  rowFacts,
  STATE_FILTERS,
  severityWord,
  standingOf,
  stateWords,
} from "./findings.js";
import { guardDutyDetail } from "./guardduty.js";

// The finding page: who and what in one sentence, what to do, what Warden saw, how it moved across the last 30 runs,
// and for an approver the forms that quiet it.

type Thing = BoardFinding["resources"][number];

/** The longest name AWS gives is an ARN. This page is where a person copies it from, so it is never cut here. */
export const NAME_SHOWN = 512;

// A thing's whole name as AWS shows it. A hidden one is said as hidden, with the reason, never as an empty place.
function thingHtml(r: Thing): string {
  const name = nameOf(r);
  if (name === null) return `<span class="muted">${escHtml(hiddenThingWords(r) ?? "")}</span>`;
  if (typeof name === "string") return escHtml(name);
  return `<span class="name">${untrustedHtml(name.estate, { max: NAME_SHOWN })}</span>`;
}

// "Bucket press-kit", but "Access key ending in 4F7Q" and "Region eu-west-1", which say their kind.
function thingLine(r: Thing): string {
  const name = nameOf(r);
  if (typeof name === "string") return thingHtml(r);
  return `${escHtml(resourceKindWords(r.type))}${name === null ? "." : ""} ${thingHtml(r)}`;
}

export const HISTORY_RUNS = 30;

// One run's view of this finding: its state that run; "absent" when that run's board did not carry it; "missing" when
// the run left no board input (it predates the console, or failed before writing one); "unreadable" when the read
// failed.
export interface RunState {
  run_id: string;
  started: string;
  state: BoardFinding["state"] | "absent" | "missing" | "unreadable";
}

export interface StateSpan {
  from: string;
  to: string;
  state: RunState["state"];
  runs: number;
}

// Consecutive runs in one state collapse into one line; `runs` arrives newest first and so do the spans.
export function stateSpans(runs: readonly RunState[]): StateSpan[] {
  const spans: StateSpan[] = [];
  for (const r of runs) {
    const last = spans.at(-1);
    if (last !== undefined && last.state === r.state) {
      last.from = r.started;
      last.runs += 1;
    } else {
      spans.push({ from: r.started, to: r.started, state: r.state, runs: 1 });
    }
  }
  return spans;
}

export type FindingRecheckState = "noted" | "still_open";

export interface FindingPageInput {
  board: DashboardInput;
  finding: BoardFinding;
  // Newest first, at most HISTORY_RUNS.
  runs: readonly RunState[];
  role: ConsoleRole;
  // The intent for the exception drafts (POST /authority/suppress/draft, /authority/accept_class/draft, issued for
  // authority/draft.ts AUTHORITY_DRAFT_FORM); null for a viewer.
  intent: string | null;
  now: Date;
  // the Contain panel (routes/defend.ts containPanel), already rendered; "" or absent when none is offered.
  contain?: string;
  stray?: string;
  // the one value a baseline finding could teach (authority/case-forms.ts teachOf); null or absent for any other.
  teach?: Teach | null;
  back?: TrailBack | null;
  evidence?: EvidenceView;
  brief?: Omit<AgentPromptInput, "evidence">;
  // The stored finding the board row was drawn from: its grade's range and modifiers, and the facts a scoped setting
  // keys on. Read only when it is this row's own record at this row's grade.
  assessment?: Pick<Finding, "finding_id" | "rule_id" | "severity" | "facts" | "account" | "region">;
  /** Console hostname for rendering the canonical self-permalink (`https://<host>/findings/<id>`). */
  hostname?: string | null;
  /** Next scheduled scan time in plain words for reflection timing and re-check confirmation. */
  nextScanAt?: string | null;
  /** Current re-check status for this finding, if a fix was reported. */
  recheck?: FindingRecheckState | null;
  /** Authority fold state for computing exact effective delay / solo-lock waits on quieting forms. */
  foldState?: FoldState | null;
}

export interface TrailBack {
  readonly from: string;
  readonly to: string;
  readonly stopped_by: Estate | null;
  readonly started: Sentence;
  /** When its source went dark again after the start; null while it logs. */
  readonly off_again: string | null;
}

/** From the stops it cites to the start steps citing each, on an open case not dark there since; else null. */
export function trailBackOf(s: LiveSnapshot | null, f: BoardFinding): TrailBack | null {
  const cited = new Set(
    projectRefs(f)
      .filter((r) => r.startsWith("t/"))
      .map((r) => r.slice(2)),
  );
  let out: TrailBack | null = null;
  // Each trail source dark now on an open case, from its earliest window: a stop's source dark since the stop or before
  // never came back; one dark since after is off again.
  const darkSince = new Map<string, number>();
  for (const c of s?.cases ?? [])
    for (const d of c.status === "closed" ? [] : (c.dark ?? []))
      darkSince.set(
        d.name.estate,
        Math.min(darkSince.get(d.name.estate) ?? Number.POSITIVE_INFINITY, Date.parse(d.from)),
      );
  for (const c of s?.cases ?? []) {
    if (c.status === "closed") continue;
    const stops = c.evidence.filter(
      (e) => e.event_id !== null && cited.has(e.event_id) && TRAIL_STOP_CALLS.has(e.name),
    );
    const backs = stops.map((stop) => {
      if ((darkSince.get(sourceOf(stop)) ?? Number.POSITIVE_INFINITY) <= Date.parse(stop.at)) return undefined;
      return c.timeline
        .filter(
          (t) => t.id.startsWith("t/back-") && t.cites.includes(stop.id) && Date.parse(t.at) > Date.parse(stop.at),
        )
        .sort((a, b) => Date.parse(a.at) - Date.parse(b.at))[0];
    });
    if (stops.length === 0 || backs.some((b) => b === undefined)) continue;
    const first = [...stops].sort((a, b) => Date.parse(a.at) - Date.parse(b.at))[0] as (typeof stops)[number];
    const last = [...(backs as TimelineEntry[])].sort(
      (a, b) => Date.parse(b.at) - Date.parse(a.at),
    )[0] as TimelineEntry;
    const again = Math.min(...stops.map((x) => darkSince.get(sourceOf(x)) ?? Number.POSITIVE_INFINITY));
    if (out === null || Date.parse(last.at) < Date.parse(out.to)) {
      out = {
        from: first.at,
        to: last.at,
        stopped_by: stopperOf(c, first.actor_ids),
        started: last.sentence,
        off_again: Number.isFinite(again) ? new Date(again).toISOString() : null,
      };
    }
  }
  return out;
}

const sourceOf = (e: { account: string | null; region: string | null }) => `trail:${e.account}:${e.region}`;

const STOPPER_KINDS = ["session", "access_key", "principal"] as const;
function stopperOf(c: LiveSnapshot["cases"][number], ids: readonly string[]): Estate | null {
  const made = c.actors.filter((a) => ids.includes(a.actor_id));
  for (const kind of STOPPER_KINDS) {
    const a = made.find((x) => x.kind === kind);
    if (a !== undefined) return a.value;
  }
  return null;
}

function trailBack(b: TrailBack | null | undefined, nowMs: number): string {
  if (b == null) return "";
  const exact = b.from.slice(0, 16) === b.to.slice(0, 16);
  const today = (iso: string) => Math.floor(Date.parse(iso) / 86_400_000) === Math.floor(nowMs / 86_400_000);
  const second = (iso: string) => `${today(iso) ? "" : `${isoDateWords(iso)}, `}${clockWords(Date.parse(iso), true)}`;
  const at = (iso: string) => (exact ? second(iso) : clockOnWords(Date.parse(iso), nowMs));
  if (b.off_again !== null) {
    const words = FINDING_TRAIL_BACK.again(at(b.from), at(b.to), clockOnWords(Date.parse(b.off_again), nowMs));
    return `<div class="card"><p>${escHtml(words)}</p></div>`;
  }
  const off = escHtml(FINDING_TRAIL_BACK.off(at(b.from), at(b.to)));
  const who = b.stopped_by === null ? "" : ` ${sentenceHtml([b.stopped_by, FINDING_TRAIL_BACK.stopped_by])}`;
  return `<div class="card"><p>${off}${who} ${sentenceHtml(b.started)}</p><p>${escHtml(FINDING_TRAIL_BACK.stays)}</p></div>`;
}

function para(label: string, text: string | undefined): string {
  if (text === undefined || text.trim() === "") return "";
  return `<p>${label === "" ? "" : `<b>${escHtml(label)}</b> `}${escHtml(text.trim())}</p>`;
}

function spanState(state: RunState["state"]): string {
  switch (state) {
    case "absent":
      return '<span class="muted">not in that scan</span>';
    case "missing":
      return '<span class="muted">not recorded for that scan</span>';
    case "unreadable":
      return `<span class="warn">${readFailures.evidence("incomplete")}</span>`;
    default: {
      const said = Object.entries(STATE_FILTERS).find(
        ([key, { states }]) => key !== "open" && (states as readonly string[]).includes(state),
      );
      return stateHtml(state, said?.[1].label ?? state);
    }
  }
}

const stateHtml = (state: string, words: string): string =>
  `<span class="state st-${escHtml(state)}">${escHtml(words)}</span>`;

function section(title: string, body: string, id?: string): string {
  return `<section class="card"${id === undefined ? "" : ` id="${id}"`}><h2>${escHtml(title)}</h2>${body}</section>`;
}

const recordId = (ref: string): string => `evidence-${ref}`;

function recordLink(ref: string): string {
  return `<a href="#${encodeURIComponent(recordId(ref))}"><code>${escHtml(ref)}</code></a>`;
}

function recordHtml(r: CitedRecord): string {
  const where = r.cluster === null ? r.region : `${r.region}, cluster ${r.cluster}`;
  const at =
    r.observed_at === null ? null : `${isoDateWords(r.observed_at)}, ${clockWords(Date.parse(r.observed_at), true)}`;
  const when =
    at === null
      ? `in ${where}, cited read time unavailable. The citation returned no timestamp. Open the run to inspect its evidence.`
      : r.ref.startsWith("t/")
        ? `in ${where}, event at ${at}`
        : FINDING_RECORD_WORDS.at(where, at);
  const values = r.values
    .map((v) => `<span class="kv"><code>${escHtml(v.field)}</code> ${escHtml(v.value)}</span>`)
    .join("");
  const run =
    r.run === null ? "" : ` · <a href="/runs/${encodeURIComponent(r.run)}">${escHtml(FINDING_RECORD_RUN(r.run))}</a>`;
  return `<li class="record" id="${escHtml(recordId(r.ref))}"><div><code>${escHtml(r.api)}</code> <span class="muted">${escHtml(when)} · account ${escHtml(r.account)}${run}</span></div><div class="values">${values}</div>${r.note === null ? "" : `<p>${escHtml(r.note)}</p>`}</li>`;
}

function evidenceHtml(view: EvidenceView, linkedFromResources: ReadonlySet<string>): string {
  const facts = view.facts
    .map(
      (v) =>
        `<li><code>${escHtml(v.field)}</code> ${escHtml(v.value)}${v.meaning === undefined ? "" : ` · ${escHtml(v.meaning)}`}</li>`,
    )
    .join("");
  const records = view.records.map(recordHtml).join("");
  const links = view.records
    .filter(({ ref }) => !linkedFromResources.has(ref))
    .map(({ ref }) => recordLink(ref))
    .join(" · ");
  const factList = facts === "" ? "" : `<ul>${facts}</ul>`;
  return [
    view.deciding_read === undefined ? "" : `<p>${escHtml(view.deciding_read)}</p>`,
    view.records_label === undefined ? factList : "",
    records === ""
      ? ""
      : `<p class="muted">${escHtml(view.records_label ?? FINDING_RECORD_WORDS.lead)}</p>${links === "" ? "" : `<p>${links}</p>`}<ul class="records">${records}</ul>`,
    view.records_label === undefined ? "" : factList,
    ...view.notes.map((note) => `<p class="muted">${escHtml(note)}</p>`),
  ].join("");
}

/** GuardDuty's record says where a finding comes from, and most settings have no name but Warden's own label. */
const isNamed = (r: Thing): boolean => !isAlertRecord(r) && (!isSetting(r) || r.type.endsWith("::Detector"));

/** Every thing the finding names: what its sentence is about first, then how it got there, few before many. */
function thingsOf(f: BoardFinding): Thing[] {
  const things = f.resources.filter(isNamed);
  const kind = (r: Thing | undefined) => kindWords(r?.type ?? "")[0];
  const lead = kind(things[0]);
  const rank = (r: Thing) => (kind(r) === lead ? 0 : things.filter((other) => kind(other) === kind(r)).length);
  return things.sort((a, b) => rank(a) - rank(b));
}

/** Several things, one a line, each with its own page in AWS. One alone stands with the facts, and a button opens it. */
function thingsHtml(f: BoardFinding, things: readonly Thing[], events: ReadonlyMap<string, string>): string {
  const { region } = projectScope(f);
  const lines = things.map((r) => {
    const event = events.get(r.handle);
    const page = thingAwsPage(r, region);
    const open = page === null ? "" : ` · ${awsLink(page, { words: FINDING_THING_WORDS.open })}`;
    return `<li>${thingLine(r)}${event === undefined ? "" : ` · ${recordLink(event)}`}${open}</li>`;
  });
  const beyond = (f.resources_total ?? 0) - f.resources.length;
  const more = beyond > 0 ? FINDING_THING_WORDS.more(beyond, f.resources.length) : undefined;
  return `<ul>${[...new Set(lines)].join("")}</ul>${para("", more)}`;
}

const awsLink = (page: AwsPage, o: { words?: string; attrs?: string } = {}): string =>
  `<a${o.attrs ?? ""} href="${escHtml(page.href)}" target="_blank" rel="noopener noreferrer"${o.words === undefined ? "" : ` aria-label="${escHtml(`${o.words}. ${page.label}`)}"`}>${escHtml(o.words ?? page.label)}</a>`;

function observed(f: BoardFinding, evidence: EvidenceView, folds: string): string {
  const things = thingsOf(f);
  const events = eventsOf(f, evidence);
  // One thing stands with the facts. An account or a Region is a fact already, so here it is a line of its own.
  const only = things.length === 1 && (f.resources_total ?? 0) <= f.resources.length ? things[0] : undefined;
  const alone = only !== undefined && /^(?:account|Region)$/.test(kindWords(only.type)[0]) ? undefined : only;
  const event = alone === undefined ? undefined : events.get(alone.handle);
  const tail = f.rule_id === "V-010" && f.title === ADMIN_KEY_MFA_TITLE ? observedTail(f, 1600) : undefined;
  const unnamed = things.length === 0 && passThroughOf(f) !== undefined ? FINDING_THING_WORDS.alert_unnamed : undefined;
  return section(
    "What Warden saw",
    para("", f.what) +
      para("", tail) +
      para("", unnamed) +
      (alone === undefined && things.length > 0 ? thingsHtml(f, things, events) : "") +
      facts(f, evidence, alone, event) +
      `<div class="more">${folds}</div>`,
    "evidence",
  );
}

/** The cited event of each role session a finding names. */
function eventsOf(f: BoardFinding, evidence: EvidenceView): ReadonlyMap<string, string> {
  const read = new Set(evidence.records.map(({ ref }) => ref));
  const sessions = new Set(f.resources.filter((r) => r.type === "AWS::STS::Session").map((r) => r.handle));
  return new Map(
    evidence.sessions
      .filter(({ resource, event }) => read.has(event) && sessions.has(resource))
      .map(({ resource, event }) => [resource, event]),
  );
}

function technicalRecord(f: BoardFinding, evidence: EvidenceView): string {
  const path = findingPath(f.fid);
  const download = path === null ? "" : `<p><a href="${escHtml(path)}?format=json">Download evidence (JSON)</a></p>`;
  const linked = new Set(eventsOf(f, evidence).values());
  const runbook = findingRunbook(f.rule_id, f.runbook);
  const href = runbookHref(runbook);
  const rule = [
    fact("Rule", `<code>${escHtml(f.rule_id)}</code>`),
    href === null ? "" : fact("Runbook", `<a href="${escHtml(href)}"><code>${escHtml(runbook ?? "")}</code></a>`),
  ].join("");
  return `<details class="fold" data-technical-record><summary>Technical record</summary><h3>Evidence</h3>${evidenceHtml(evidence, linked)}<dl class="facts">${rule}</dl>${download}</details>`;
}

const fact = (label: string, value: string): string => `<div><dt>${escHtml(label)}</dt><dd>${value}</dd></div>`;

export function findingFix(f: BoardFinding, back: TrailBack | null | undefined) {
  if (back != null && back.off_again === null) return FINDING_TRAIL_BACK.fix;
  return f.rule_id === "V-051" && /instance has a public address/i.test(f.title)
    ? FINDING_REMEDY_WORDS.public_address
    : f.fix;
}

// The stored finding behind the board row, used only when it is this row's own record at this row's grade.
type Assessment = NonNullable<FindingPageInput["assessment"]>;
function matchingAssessment(f: BoardFinding, stored?: Assessment): Assessment | undefined {
  return stored?.finding_id === f.fid && stored.rule_id === f.rule_id && stored.severity.assigned === f.severity
    ? stored
    : undefined;
}

// A grade copied from another service's score names that score and the bands Warden maps it by, never a range.
function providerGradeWords(f: BoardFinding, assessment: Assessment): string | null {
  const entry = passThroughOf(f);
  if (entry === undefined) return null;
  const facts = projectedScalars(assessment);
  const score = facts[entry.score];
  if (typeof score !== "number") return null;
  const last = facts[entry.activity];
  const bands = entry.bands.map((b, i) => ({
    from: b.from,
    to: entry.bands[i + 1]?.from ?? null,
    grade: severityWord(b.grade),
  }));
  return PROVENANCE_WORDS.provider_grade(
    severityWord(assessment.severity.assigned),
    entry.provider,
    String(score),
    PROVENANCE_WORDS.provider_bands(bands),
    typeof last === "string" && Number.isFinite(Date.parse(last)) ? isoDateWords(last) : null,
  );
}

export function severityExplanation(f: BoardFinding, stored?: Assessment): string {
  const assessment = matchingAssessment(f, stored);
  if (assessment === undefined) return "";
  const { floor, ceiling, assigned, reasons } = assessment.severity;
  const W = FINDING_SEVERITY_WORDS;
  const pinned = pinnedGrade(assessment);
  // A grade moves only inside the rule's range, one step per modifier (calibrate/severity.ts): the words say that only
  // when the stored grade is exactly what those steps give, and list no modifier where nothing could move.
  const steps = reasons.reduce((n, token) => n + (token.endsWith(":-1") ? -1 : 1), 0);
  const reached = Math.min(Math.max(sevRank(floor) + steps, sevRank(floor)), sevRank(ceiling));
  const hasModifiers = reasons.length > 0;
  const explained = reached === sevRank(assigned);
  const provider = pinned === null ? providerGradeWords(f, assessment) : null;
  const lead =
    pinned !== null
      ? W.pinned[pinned]
      : provider !== null
        ? provider
        : floor === ceiling
          ? W.fixed(severityWord(floor))
          : explained
            ? W.range(severityWord(floor), severityWord(ceiling), steps, severityWord(assigned), hasModifiers)
            : W.range_set(severityWord(floor), severityWord(ceiling), severityWord(assigned), hasModifiers);
  const listed = pinned === null && provider === null && floor !== ceiling;
  const modifiers = !listed
    ? ""
    : hasModifiers
      ? `<ul>${reasons.map((reason) => `<li><code>${escHtml(reason)}</code> ${escHtml(W.modifier[reason] ?? "")}</li>`).join("")}</ul>`
      : explained
        ? `<p>${escHtml(W.none)}</p>`
        : "";
  const by = projectedScalars(assessment).lowered_by;
  const lowered = typeof by === "string" ? PROVENANCE_WORDS.lowered_by[by] : undefined;
  const context =
    lowered === undefined
      ? ""
      : `<p data-lowered-by="${escHtml(String(by))}">${escHtml(`${PROVENANCE_WORDS.lowered} ${lowered}`)}</p>`;
  return `<details class="fold"><summary>${escHtml(W.summary)}</summary><p>${escHtml(lead)}</p>${context}${modifiers}<p><a href="#evidence">${escHtml(W.inputs)}</a>.</p></details>`;
}

function settingRemedy(f: BoardFinding, stored?: Assessment): string {
  const W = FINDING_REMEDY_WORDS;
  if (f.rule_id === "V-051" && /instance has a public address/i.test(f.title)) {
    const instance = f.resources.find((r) => /^i-(?:[a-f0-9]{8}|[a-f0-9]{17})$/.test(r.name ?? ""))?.name;
    if (instance !== undefined)
      return `<p><a href="/settings/change/assets.public_by_design?instance=${instance}">${escHtml(W.public_by_design)}</a></p>`;
  }
  if (f.rule_id === "V-014" || f.rule_id === "V-014b") {
    // These rules cite the exposed resource first, then any supporting security groups.
    const ref = f.resources[0]?.name;
    if (ref && policyRow("assets.public_by_design")?.check(ref)) {
      return `<p><a href="/settings/change/assets.public_by_design?resource=${encodeURIComponent(ref)}">Record this resource as public on purpose</a></p>`;
    }
  }
  if (f.rule_id === "V-002" && /GuardDuty protection feature disabled/i.test(f.title)) {
    // The one exception the policy offers for this finding is keyed by account and Region, and only for a scope the
    // scan read as holding nothing the optional plans would cover (rules/core/V-002.ts).
    const assessment = matchingAssessment(f, stored);
    const facts = assessment === undefined ? {} : projectedScalars(assessment);
    const scope = assessment === undefined ? null : projectScope(assessment);
    if (isOpen(f) && facts.check === "gd_feature_off" && facts.optional_workloads === "none" && scope?.region != null) {
      const subject = `${scope.account}:${scope.region}`;
      return `<p>${escHtml(W.empty_scope(severityWord(f.severity), subject))} <a href="/settings/change/guardduty.empty_region_exceptions">${escHtml(W.empty_scope_link)}</a>.</p>`;
    }
    return `<p>${escHtml(W.guardduty)} <a href="/settings/change/guardduty.optional_protections">${escHtml(W.optional_protections)}</a>.</p>`;
  }
  return "";
}

function conditionSinceOf(evidence: EvidenceView): string | null {
  const keys = new Set(["condition_since", "created_at", "created", "since", "password_last_used", "key_created"]);
  for (const item of evidence.facts) {
    if (!keys.has(item.field.toLowerCase())) continue;
    const ms = Date.parse(item.value);
    if (Number.isFinite(ms)) return isoDateWords(new Date(ms).toISOString());
  }
  return null;
}

// Why it matters. For a check that was not made, first why it was not.
function findingLead(f: BoardFinding): string {
  const cause = isBoardNodePortAssessment(f) ? undefined : f.cause;
  const where = cause === "config" || cause === "policy" ? ` <a href="/coverage">${escHtml(COVERAGE_LINK)}</a>.` : "";
  const unread = cause === undefined ? "" : `<p>${escHtml(NOT_CHECKED_BECAUSE[cause])}${where}</p>`;
  const why = reasonOf(f);
  return `${unread}${why === "" ? "" : `<p data-finding-lead>${escHtml(why)}</p>`}`;
}

/** Users and roles belong to no Region, which AWS calls "global": the account beside it says where they are. */
function regionAndCluster(f: BoardFinding): string | undefined {
  const at = placeWords(f);
  return at === "global" ? undefined : at;
}

// The facts a reader wants at a glance, one label and one value each: where it is, since when, and who disagrees.
function facts(f: BoardFinding, evidence: EvidenceView, thing: Thing | undefined, event: string | undefined): string {
  const condSince = conditionSinceOf(evidence);
  const place = regionAndCluster(f);
  const out = [
    ...(thing === undefined
      ? []
      : [
          fact(
            resourceKindWords(thing.type),
            `${thingHtml(thing)}${event === undefined ? "" : ` · ${recordLink(event)}`}`,
          ),
        ]),
    fact("Account", accountCell(projectAccount(f))),
    ...(place === undefined ? [] : [fact("Where", escHtml(place))]),
    ...(condSince === null ? [] : [fact("Condition since", escHtml(condSince))]),
    fact("First seen by Warden", escHtml(isoDateWords(f.first_seen))),
    fact("Last seen by Warden", escHtml(isoDateWords(f.last_seen))),
  ];
  if (f.verdict !== undefined) {
    const ref = f.verdict.ev;
    const source = evidence.records.some((record) => record.ref === ref)
      ? recordLink(ref)
      : /^[et]\//.test(ref)
        ? ""
        : escHtml(refWords(ref));
    const says = `${SECOND_CHECK_SAYS[f.verdict.verdict]}: ${f.verdict.reason}`;
    out.push(fact("Second check", `${escHtml(says)}${source === "" ? "" : ` <span class="muted">(${source})</span>`}`));
  }
  if (f.suppression !== undefined) {
    const local = f.suppression.owner.split("@")[0] ?? "";
    const owner = local === "" ? "" : `, by ${escHtml(local)}`;
    const note = f.suppression.note === undefined ? "" : `: “${escHtml(f.suppression.note)}”`;
    out.push(
      fact(
        "On hold",
        `until ${escHtml(isoDateWords(f.suppression.expires))}${owner}${note} <code>${escHtml(f.suppression.id)}</code>`,
      ),
    );
  }
  return `<dl class="facts">${out.join("")}</dl>`;
}

// A brief longer than this many lines opens folded: its first lines show, the rest one click away.
export const BRIEF_OPEN_LINES = 14;

function agent(brief: string | undefined): string {
  if (brief === undefined || brief.trim() === "") return "";
  const lines = brief.split("\n").length;
  const folded = lines > BRIEF_OPEN_LINES;
  const first = brief.split("\n").slice(0, 3).join("\n");
  // The brief is text on the page, read before it is copied; Copy takes the whole of it from the element it names.
  const body = folded
    ? `<pre class="prompt prompt-head" aria-hidden="true">${escHtml(first)}</pre><details class="brief"><summary>${escHtml(FINDING_BRIEF_WORDS.show(lines))}</summary><pre class="prompt" id="agent-prompt" tabindex="0">${escHtml(brief)}</pre></details>`
    : `<pre class="prompt" id="agent-prompt" tabindex="0">${escHtml(brief)}</pre>`;
  return section(
    "Fix it with an agent",
    `<p class="muted">A brief for a coding agent on your own machine: what was measured, how this kind of finding goes wrong, and the rules it works under. ${escHtml(REMNANT_EXEMPT.coding_agent_brief)}</p>${body}<p class="copyrow"><button type="button" class="secondary" data-copy="agent-prompt" data-copy-from="agent-prompt">${escHtml(FINDING_BRIEF_WORDS.copy)}</button></p>`,
  );
}

function history(runs: readonly RunState[]): string {
  // One run says nothing that the top of the page does not.
  if (runs.length < 2) return "";
  return section(
    `Across the last ${fmtInt(runs.length)} runs`,
    dataTable({
      columns: [{ label: "From" }, { label: "To" }, { label: "Runs", numeric: true }, { label: "State" }],
      rows: stateSpans(runs).map((s) => ({
        cells: [escHtml(isoDateWords(s.from)), escHtml(isoDateWords(s.to)), fmtInt(s.runs), spanState(s.state)],
      })),
    }),
  );
}

export interface TicketOptions extends RowOptions {
  readonly permalink: string;
  readonly back?: TrailBack | null | undefined;
}

/** A name as AWS writes it, whole, in the marks of a copied name: it can never format, link or mention in a ticket. */
const ticketName = (r: Thing): string =>
  typeof nameOf(r) === "string"
    ? `${nameOf(r)}`
    : displayName(displayNameOf(r.name ?? "", NAME_SHOWN), { max: NAME_SHOWN });

/** The things of a finding by kind, one line each, whole names. A hidden one says where a person can find it. */
function ticketThings(f: BoardFinding): [string, string][] {
  const { region } = projectScope(f);
  const where = `account ending ${projectAccount(f).id.slice(-4)}${region === null || region === "global" ? "" : `, Region ${region}`}`;
  const kinds = new Map<string, { shown: string[]; hidden: string[] }>();
  for (const r of f.resources.filter(isNamed)) {
    const [one] = kindWords(r.type);
    const of = kinds.get(one) ?? { shown: [], hidden: [] };
    kinds.set(one, of);
    const hidden = hiddenThingWords(r);
    if (hidden === null) of.shown.push(ticketName(r));
    else of.hidden.push(hidden);
  }
  const beyond = (f.resources_total ?? 0) - f.resources.length;
  return [
    ...[...kinds].map(([one, { shown, hidden }]): [string, string] => [
      `${one.charAt(0).toUpperCase()}${one.slice(1)}`,
      [
        shown.join(", "),
        hidden.length === 0
          ? ""
          : `${hidden.length === 1 && shown.length === 0 ? "" : `${fmtInt(hidden.length)} with hidden names. `}${hidden[0]} Look in ${where}.`,
      ]
        .filter((part) => part !== "")
        .join(". "),
    ]),
    ...(beyond > 0 ? [["Not listed", `${fmtInt(beyond)} more`] as [string, string]] : []),
  ];
}

/** A finding as a ticket: the page's sentence first, then what to do, what it is about and where. */
export function buildFindingTicket(f: BoardFinding, opts: TicketOptions): string {
  const account = projectAccount(f);
  const alert = passThroughOf(f);
  const lines: [string, string | undefined][] = [
    ["Severity", severityWord(f.severity)],
    ["State", stateWords(f, opts)],
    ["What to do", f.state === "RESOLVED" ? undefined : findingFix(f, opts.back)],
    ["Why", reasonOf(f)],
    ["From", alert === undefined ? undefined : `${alert.provider}, not confirmed by Warden`],
    ["Account", account.alias === undefined ? account.id : `${account.alias} (${account.id})`],
    ["Where", regionAndCluster(f)],
    ...ticketThings(f),
    ["In AWS", findingAwsPage(f)?.href],
    ["In Warden", opts.permalink],
    ["Check", `${f.title} (${f.rule_id}, ${f.fid})`],
  ];
  const list = lines
    .filter(([, text]) => (text?.trim() ?? "") !== "")
    .map(([label, text]) => `- ${label}: ${text?.trim()}`);
  return [sentenceText(findingSays(f, opts.accounts)), "", ...list].join("\n");
}

/** The one card that says what to do: the fix, the page to do it on, when Warden looks again, and it all as a ticket. */
function whatToDo(input: FindingPageInput, now: number, opts: RowOptions): string {
  const f = input.finding;
  const W = FINDING_DO_WORDS;
  const day = dayWords(input.board.run.finished, now);
  if (f.state === "RESOLVED")
    return section(
      W.heading,
      `<p data-recheck-closed>${escHtml(W.closed(day))}</p>${ticketFold(input, opts)}`,
      "finding-fix",
    );

  const next = input.nextScanAt?.trim() || null;
  const notice =
    input.recheck === "noted"
      ? noticeBox({
          tone: "info",
          messageHtml: `${escHtml(`${W.noted} ${W.again(next)}`)} <a href="/runs">Open Runs</a>.`,
          attrs: ' data-recheck-queued="true"',
        })
      : input.recheck === "still_open"
        ? noticeBox({ tone: "warn", messageHtml: escHtml(W.still_open(day)), attrs: ' data-recheck-open="true"' })
        : "";

  // What this release cannot check, another scan cannot close.
  const checked = standingOf(f) !== "build" && findingPath(f.fid) !== null;
  const canCheck = checked && input.role !== "viewer";
  const page = findingAwsPage(f);
  const buttons = [
    page === null ? "" : awsLink(page, { attrs: ' class="button primary" data-aws-console-link' }),
    canCheck ? `<a class="button" href="/runs?finding=${escHtml(f.fid)}" data-check-now>${escHtml(W.check)}</a>` : "",
    copyButton("finding-ticket", W.ticket),
  ].join("");
  const closes = passThroughOf(f) === undefined ? W.closes : W.alert_closes;
  const timing = f.state === "UNOBSERVED" ? W.again(next) : W.look(next, canCheck, closes);
  return section(
    W.heading,
    (para(W.fix, findingFix(f, input.back)) + settingRemedy(f, input.assessment) ||
      `<p class="muted">${escHtml(W.no_fix)}</p>`) +
      notice +
      (checked ? `<p class="muted" data-reflection-timing>${escHtml(timing)}</p>` : "") +
      `<div class="button-row" data-finding-actions>${buttons}</div>` +
      ticketFold(input, opts),
    "finding-fix",
  );
}

const copyButton = (from: string, words: string): string =>
  `<button type="button" class="secondary" data-copy="${from}" data-copy-from="${from}">${escHtml(words)}</button>`;

function ticketFold(input: FindingPageInput, opts: RowOptions): string {
  const f = input.finding;
  const permalink = findingPermalink(f.fid, input.hostname);
  const ticket = buildFindingTicket(f, { ...opts, permalink, back: input.back });
  return (
    `<div class="more"><details class="fold" data-ticket-block><summary>Ticket and link</summary>` +
    `<pre class="prompt" id="finding-ticket" tabindex="0">${escHtml(ticket)}</pre>` +
    `<p><a href="${escHtml(permalink)}" id="finding-permalink" data-finding-permalink>${escHtml(permalink)}</a></p>` +
    `<div class="button-row">${copyButton("finding-ticket", FINDING_DO_WORDS.ticket)}${copyButton("finding-permalink", "Copy link")}</div></details></div>`
  );
}

// The finding page's two ways to quiet a finding, each a kernel record a keeper signs.
function exceptionForms(f: BoardFinding, intent: string, foldState: FoldState | null, now: Date): string {
  const W = FINDING_EXCEPTION_WORDS;
  if (f.state === "RESOLVED") return section(W.heading, `<p>${escHtml(W.resolved)}</p>`, "decide");
  if (isNeverQuiet(f.rule_id)) return `<p class="muted" id="decide">${escHtml(W.never)}</p>`;
  // a vulnerability finding is accepted for one of the kernel's closed reasons, and V-047 is held tighter than the
  // general caps (30 days; one day for a malicious package; 90 for a private package) and never as a class.
  const vuln = f.rule_id === "V-046" || f.rule_id === "V-047";
  const floored = exceptionFloor(f.rule_id) !== null;
  const maxOne = floored ? 30 : f.severity === "critical" ? CLASS_MAX_DAYS : SUPPRESS_NARROW_DAYS;
  const reasons = vuln
    ? `<label for="suppress-reason-code">${escHtml(W.kind)}</label><select id="suppress-reason-code" name="reason_code" required>${Object.entries(
        W.kinds,
      )
        .map(([k, label]) => `<option value="${escHtml(k)}">${escHtml(label)}</option>`)
        .join("")}</select><p class="muted">${escHtml(floored ? W.vuln_cap_exploited : W.vuln_cap(maxOne))}</p>`
    : "";
  const dayCap = floored ? 90 : maxOne;
  const delay = (kind: "suppress" | "accept_class") =>
    `<p class="muted" data-effective-delay="${escHtml(kind)}">${escHtml(quietEffectiveTiming(foldState, kind, f.severity, now).sentence)}</p>`;
  const form = (kind: "suppress" | "accept_class", label: string, help: string, max: number) =>
    authorityDraftForm(
      kind,
      `
<input type="hidden" name="intent" value="${escHtml(intent)}">
<input type="hidden" name="finding" value="${escHtml(f.fid)}">
<h3>${escHtml(label)}</h3><p class="muted">${escHtml(help)}</p>${delay(kind)}${kind === "suppress" ? reasons : ""}
<label for="${kind}-note">${escHtml(f.rule_id === "V-018" ? W.reader_purpose : W.reason)}</label>
<input type="text" id="${kind}-note" name="note" maxlength="200" required>
<label for="${kind}-days">${escHtml(W.days)}</label>
<input type="number" id="${kind}-days" name="days" min="1" max="${max}" step="1" value="${Math.min(30, max)}" required>
<p><button type="submit">${escHtml(W.review)}</button></p>
`,
    );
  return section(
    W.heading,
    `<p>${escHtml(W.intro)}</p>${f.rule_id === "V-018" ? '<p><a href="/settings#secret-sync">Check how Warden verifies routine secret sync</a>.</p>' : ""}${form("suppress", W.one, W.one_help(maxOne), dayCap)}${
      floored ? "" : form("accept_class", W.all, W.all_help(f.rule_id), CLASS_MAX_DAYS)
    }`,
    "decide",
  );
}

export function renderFinding(input: FindingPageInput): { title: string; body: string } {
  const f = input.finding;
  const path = findingPath(f.fid);
  const evidence = input.evidence ?? projectEvidence(null, { records: [], board: input.finding });
  const now = input.now.getTime();
  const activity = evidence.facts.find((fact) => fact.field === "native_last_activity")?.value;
  const opts: RowOptions = {
    accounts: boardAccounts(input.board).length,
    now,
    closed: input.board.run.finished,
    activity,
    check: true,
  };
  const says = findingSays(f, opts.accounts);
  const state = stateWords(f, opts);
  const small = rowFacts(f, opts).map(({ text, mark }) =>
    text === state
      ? stateHtml(f.state, text)
      : mark === undefined
        ? escHtml(text)
        : `<span class="${mark}">${escHtml(text)}</span>`,
  );
  const brief =
    input.brief === undefined
      ? undefined
      : [
          sentenceText(says),
          ...(says.some((part) => typeof part !== "string") ? [FINDING_BRIEF_WORDS.names] : []),
          "",
          buildAgentPrompt({ ...input.brief, evidence }),
        ].join("\n");
  const record = input.evidence ?? {
    ...evidence,
    notes: evidence.notes.map(
      (note) =>
        takeDisplayReadFailure("state.getFindings", (cause) => readFailures.findingNote(cause, note)) ??
        readFailures.findingSource("incomplete", note),
    ),
  };
  const parts = [
    `<div class="page-title"><div><h1>${sentenceHtml(says)}</h1><div class="row-promise">${small.join(" · ")}</div></div></div>`,
    trailBack(input.back, now),
    findingLead(f),
    whatToDo(input, now, opts),
    input.contain ?? "",
    observed(f, evidence, severityExplanation(f, input.assessment) + technicalRecord(f, record)),
    input.stray ?? "",
    f.rule_id === "V-019" ? guardDutyDetail(evidence, f.state === "UNOBSERVED" || f.state === "RESOLVED") : "",
    burstWhen(evidence, f.first_seen, input.board.run.run_id),
    agent(brief),
    history(input.runs),
    !isBoardNodePortAssessment(f) && input.role !== "viewer" && input.intent !== null && path !== null
      ? exceptionForms(f, input.intent, input.foldState ?? null, input.now)
      : "",
    input.role !== "viewer" && input.intent !== null && path !== null && input.teach != null && f.state !== "RESOLVED"
      ? teachFormHtml(f.fid, input.teach, input.intent)
      : "",
  ];
  return { title: sentenceText(says), body: parts.filter((p) => p !== "").join("\n") };
}
