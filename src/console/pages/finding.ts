import { exceptionFloor } from "../../authority/kernel/classes.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { isNeverQuiet, policyRow } from "../../authority/kernel/policykeys.js";
import { markerReason } from "../../fieldpolicy/finding-value.js";
import type { Finding } from "../../model/finding.js";
import { sevRank } from "../../model/primitives.js";
import { DISPLAY_MAX_POINTS } from "../../normalise/handles.js";
import { type AgentPromptInput, buildAgentPrompt } from "../../render/agent-prompt.js";
import { accountCell, CAUSE_LINE, escHtml, statePill, verdictCell, whereCell } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { isBoardNodePortAssessment } from "../../render/dashboard-types.js";
import { untrustedHtml } from "../../render/escape.js";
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
  safeResourceName,
} from "../../rules/evidence-view.js";
import { ADMIN_KEY_MFA_TITLE } from "../../rules/iam/key-posture-terms.js";
import { passThroughOf } from "../../rules/pass-through.js";
import { runbookHref } from "../../rules/selfcodes/index.js";
import type { Teach } from "../authority/case-forms.js";
import { authorityDraftForm } from "../authority/draft-form.js";
import { CLASS_MAX_DAYS, quietEffectiveTiming, SUPPRESS_NARROW_DAYS } from "../authority/exceptions.js";
import { findingAwsConsoleLink } from "../aws-links.js";
import { dataTable, noticeBox } from "../components.js";
import { takeDisplayReadFailure } from "../display-reads.js";
import { findingPermalink } from "../export/findings-csv.js";
import {
  type Estate,
  type LiveSnapshot,
  type Sentence,
  sentenceHtml,
  type TimelineEntry,
  TRAIL_STOP_CALLS,
} from "../model/cases.js";
import { clockOnWords, clockWords } from "../now.js";
import type { ConsoleRole } from "../types.js";
import { FINDING_EXCEPTION_WORDS } from "../words/exceptions.js";
import {
  FINDING_BRIEF_WORDS,
  FINDING_NAMELESS,
  FINDING_RECORD_RUN,
  FINDING_RECORD_WORDS,
  FINDING_REMEDY_WORDS,
  FINDING_SEVERITY_WORDS,
  FINDING_TRAIL_BACK,
  resourceKindWords,
  resourceNameWords,
} from "../words/finding.js";
import { REMNANT_EXEMPT } from "../words/plain.js";
import { PROVENANCE_WORDS } from "../words/provenance.js";
import { readFailures } from "../words/read-failures.js";
import { findingRunbook, RUNBOOK_WORDS } from "../words/runbook.js";
import { BUILD_LIMIT_WORD } from "../words/status.js";
import { isoDateWords } from "../words/when.js";
import { burstWhen } from "./burst-when.js";
import { teachFormHtml } from "./case-decide.js";
import {
  type BoardFinding,
  findingPath,
  isOpen,
  observedTail,
  plural,
  refWords,
  severityWord,
  sevTag,
  standingOf,
} from "./findings.js";
import { guardDutyDetail } from "./guardduty.js";
import { basisLine } from "./provenance-html.js";

// The finding page: what the board knows about one finding, how its state moved across the last 30
// runs, and for an operator the form that starts a decision.

// A resource on the finding's own page: its name through untrustedHtml at the display name's whole bound, with
// Warden's handle beside it; a resource with no name shows its type and handle.
function resourceHtml(r: BoardFinding["resources"][number]): string {
  const name = r.name === undefined || r.name.trim().length === 0 ? undefined : r.name;
  // A handle is the run's random label, new on every run: never shown as a name.
  return name === undefined
    ? `<span class="muted">${escHtml(FINDING_NAMELESS)}</span>`
    : `<span class="name">${untrustedHtml(resourceNameWords(safeResourceName(name, r.type)), { max: DISPLAY_MAX_POINTS })}</span>`;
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
  /** CSRF intent token for POST /findings/<id>/recheck; null/absent omits the re-check form. */
  recheckIntent?: string | null;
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
  return text === undefined || text.trim() === "" ? "" : `<p><b>${escHtml(label)}</b> ${escHtml(text)}</p>`;
}

function spanState(state: RunState["state"]): string {
  switch (state) {
    case "absent":
      return '<span class="muted">not in that scan</span>';
    case "missing":
      return '<span class="muted">not recorded for that scan</span>';
    case "unreadable":
      return `<span class="warn">${readFailures.evidence("incomplete")}</span>`;
    default:
      return statePill(state);
  }
}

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

function observed(f: BoardFinding, evidence: EvidenceView): string {
  const linked = new Set(evidence.records.map(({ ref }) => ref));
  const events = new Map(
    evidence.sessions.filter(({ event }) => linked.has(event)).map(({ resource, event }) => [resource, event]),
  );
  const linkedFromResources = new Set<string>();
  const resources =
    f.resources.length === 0
      ? '<p class="muted">No resource is named on this finding.</p>'
      : `<ul>${[
          ...new Set(
            f.resources.map((r) => {
              const event = r.type === "AWS::STS::Session" ? events.get(r.handle) : undefined;
              if (event !== undefined) linkedFromResources.add(event);
              return `<li>${escHtml(resourceKindWords(r.type))} ${resourceHtml(r)}${event === undefined ? "" : ` · ${recordLink(event)}`}</li>`;
            }),
          ),
        ].join("")}</ul>`;
  const path = findingPath(f.fid);
  const download = path === null ? "" : `<p><a href="${escHtml(path)}?format=json">Download evidence (JSON)</a></p>`;
  const tail = f.rule_id === "V-010" && f.title === ADMIN_KEY_MFA_TITLE ? observedTail(f, 1600) : "";
  const measured = tail === "" ? "" : `<p>${escHtml(tail)}</p>`;
  return section(
    "What Warden saw",
    `${measured}<h3>Resources</h3>${resources}<details class="fold" data-technical-record><summary>Technical record</summary><h3>Evidence</h3>${evidenceHtml(evidence, linkedFromResources)}</details>${download}`,
    "evidence",
  );
}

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

function guidance(f: BoardFinding, back: TrailBack | null | undefined, stored?: Assessment): string {
  const fix = findingFix(f, back);
  return section(
    "Guidance",
    para("How to fix it.", fix) + settingRemedy(f, stored) || '<p class="muted">This rule has no written fix yet.</p>',
    "finding-fix",
  );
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

function findingLead(f: BoardFinding, evidence: EvidenceView): string {
  const resource = f.resources[0];
  const scope = evidence.scope ?? projectScope(f);
  const parts: string[] = [];
  if (resource !== undefined) parts.push(resourceHtml(resource));
  const where = whereCell(scope);
  if (where !== "") parts.push(where);
  const lead = parts.length === 0 ? "" : `<p data-finding-lead>${parts.join(" · ")}</p>`;
  const why = f.why === undefined || f.why.trim() === "" ? "" : `<p>${escHtml(f.why.trim())}</p>`;
  return `${lead}${why}`;
}

// The facts a reader wants at a glance, one label and one value each: the verdict and what holds the finding beside
// where it is and when it was seen.
function facts(f: BoardFinding, evidence: EvidenceView): string {
  const scope = evidence.scope ?? projectScope(f);
  const account = projectAccount(f);
  const fact = (label: string, value: string) => `<div><dt>${escHtml(label)}</dt><dd>${value}</dd></div>`;
  const condSince = conditionSinceOf(evidence);
  const out = [
    fact("Rule", `<code>${escHtml(f.rule_id)}</code>`),
    fact("Account", accountCell(account.id === scope.account ? account : { id: scope.account })),
    fact("Where", whereCell(scope)),
    ...(condSince === null ? [] : [fact("Condition since", escHtml(condSince))]),
    fact("First seen by Warden", escHtml(isoDateWords(f.first_seen))),
    fact(
      "Last seen",
      `${escHtml(isoDateWords(f.last_seen))}${isOpen(f) ? ` <span class="muted">· ${f.age_days === 0 ? "opened today" : `open for ${plural(f.age_days, "day")}`}</span>` : ""}`,
    ),
  ];
  if (f.verdict !== undefined) {
    const ref = f.verdict.ev;
    const source = evidence.records.some((record) => record.ref === ref)
      ? recordLink(ref)
      : /^[et]\//.test(ref)
        ? ""
        : escHtml(refWords(ref));
    out.push(
      fact(
        "Verdict",
        `${verdictCell(f)} · ${escHtml(f.verdict.reason)}${source === "" ? "" : ` <span class="muted">(${source})</span>`}`,
      ),
    );
  }
  if (f.cause !== undefined && !isBoardNodePortAssessment(f))
    out.push(fact("Not re-checked because", escHtml(CAUSE_LINE[f.cause])));
  if (f.suppression !== undefined) {
    const local = f.suppression.owner.split("@")[0] ?? "";
    const owner = local === "" ? "" : `, owner ${escHtml(local)}`;
    const note = f.suppression.note === undefined ? "" : `: “${escHtml(f.suppression.note)}”`;
    out.push(
      fact(
        "Suppressed by",
        `<code>${escHtml(f.suppression.id)}</code> until ${escHtml(isoDateWords(f.suppression.expires))}${owner}${note}`,
      ),
    );
  }
  const runbook = findingRunbook(f.rule_id, f.runbook);
  const href = runbookHref(runbook);
  out.push(
    fact(
      "Runbook",
      href === null
        ? escHtml(RUNBOOK_WORDS.no_finding_runbook)
        : `<a href="${escHtml(href)}"><code>${escHtml(runbook ?? "")}</code></a>`,
    ),
  );
  return `<section class="card"><dl class="facts">${out.join("")}</dl></section>`;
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
  const spans = stateSpans(runs);
  const title = runs.length === 1 ? "In the last run" : `Across the last ${fmtInt(runs.length)} runs`;
  if (spans.length === 0) return section("Across the last runs", '<p class="muted">No run history yet.</p>');
  return section(
    title,
    dataTable({
      columns: [{ label: "From" }, { label: "To" }, { label: "Runs", numeric: true }, { label: "State" }],
      rows: spans.map((s) => ({
        cells: [escHtml(isoDateWords(s.from)), escHtml(isoDateWords(s.to)), fmtInt(s.runs), spanState(s.state)],
      })),
    }),
  );
}

/** Plain-text/Markdown ticket summary for Copy as ticket. */
export function buildFindingTicket(
  f: BoardFinding,
  permalink: string,
  awsUrl: string,
  back?: TrailBack | null,
): string {
  const account = projectAccount(f);
  const scope = projectScope(f);
  const acct = account.alias === undefined ? account.id : `${account.alias} (${account.id})`;
  const region = scope.region ?? "global";
  const resources =
    f.resources.length === 0
      ? "Account-wide"
      : f.resources
          .map((r) => {
            const raw = r.name?.trim() ?? "";
            if (raw === "") return `${resourceKindWords(r.type)} (unnamed)`;
            if (markerReason(raw) !== undefined) return `${resourceKindWords(r.type)} (Value withheld)`;
            return `${resourceKindWords(r.type)}: ${safeResourceName(raw, r.type)}`;
          })
          .join(", ");
  const fix = findingFix(f, back) ?? "Review the cited resource in AWS.";
  const lines = [
    `## [${severityWord(f.severity)}] ${f.title}`,
    `- Rule: ${f.rule_id}`,
    `- Finding: ${f.fid}`,
    `- Account: ${acct}`,
    `- Region: ${region}`,
    `- Resource: ${resources}`,
    ...(f.why === undefined || f.why.trim() === "" ? [] : [`- Why it matters: ${f.why.trim()}`]),
    `- How to fix: ${fix}`,
    `- Console permalink: ${permalink}`,
    `- AWS Console: ${awsUrl}`,
  ];
  return lines.join("\n");
}

function findingWorkflowCard(input: FindingPageInput): { readonly actions: string; readonly ticketFold: string } {
  const f = input.finding;
  const tail = f.fid.startsWith("f/") ? f.fid.slice(2) : f.fid;
  const permalink = findingPermalink(f.fid, input.hostname);
  const awsUrl = findingAwsConsoleLink(f);
  const ticket = buildFindingTicket(f, permalink, awsUrl, input.back);

  let statusNotice = "";
  if (f.state === "RESOLVED") {
    statusNotice = noticeBox({
      tone: "info",
      messageHtml: escHtml(`Closed by run ${input.board.run.run_id}.`),
      attrs: ' data-recheck-closed="true"',
    });
  } else if (input.recheck === "noted") {
    const timing = input.nextScanAt ? ` (${escHtml(input.nextScanAt)})` : "";
    statusNotice = noticeBox({
      tone: "info",
      messageHtml: `Fix noted on this page. Warden will re-check this finding on the next scheduled full scan${timing}. See <a href="/runs">Runs</a> for scan status.`,
      attrs: ' data-recheck-queued="true"',
    });
  } else if (input.recheck === "still_open") {
    statusNotice = noticeBox({
      tone: "warn",
      messageHtml: escHtml(
        `Still open — the latest scan (${input.board.run.run_id}) still observed this finding on the resource.`,
      ),
      attrs: ' data-recheck-open="true"',
    });
  }

  const timingLine =
    f.state === "RESOLVED"
      ? ""
      : `<p class="muted" data-reflection-timing>${escHtml(
          input.nextScanAt != null && input.nextScanAt !== ""
            ? `Closes when the next full scan no longer sees it; next full scan ${input.nextScanAt}.`
            : "Closes when the next full scan no longer sees it.",
        )}</p>`;

  const recheckForm =
    f.state !== "RESOLVED" && input.recheckIntent != null && findingPath(f.fid) !== null
      ? `<form method="post" action="/findings/${escHtml(tail)}/recheck" data-recheck-form>` +
        `<input type="hidden" name="intent" value="${escHtml(input.recheckIntent)}">` +
        `<button type="submit" class="primary">I fixed this</button></form>`
      : "";

  const permalinkRow =
    `<p class="copyrow"><b>Permalink</b> ` +
    `<a href="${escHtml(permalink)}" id="finding-permalink" data-finding-permalink>${escHtml(permalink)}</a> ` +
    `<button type="button" class="secondary" data-copy="finding-permalink" data-copy-from="finding-permalink">Copy link</button></p>`;

  const actionRow =
    `<div class="button-row" data-finding-actions>` +
    `<a class="button secondary" href="${escHtml(awsUrl)}" target="_blank" rel="noopener noreferrer" data-aws-console-link>Open in the provider console</a>` +
    `<button type="button" class="secondary" data-copy="finding-ticket" data-copy-from="finding-ticket">Copy as ticket</button>` +
    recheckForm +
    `</div>`;

  const ticketFold =
    `<details class="fold" data-ticket-block><summary>Ticket summary</summary>` +
    `<pre class="prompt" id="finding-ticket" tabindex="0">${escHtml(ticket)}</pre>` +
    `<p class="copyrow"><button type="button" class="secondary" data-copy="finding-ticket" data-copy-from="finding-ticket">Copy as ticket</button></p>` +
    `</details>`;

  return {
    actions: section("Take action", `${statusNotice}${timingLine}${actionRow}${permalinkRow}`, "finding-actions"),
    ticketFold,
  };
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
  const form = (kind: "suppress" | "accept_class", label: string, help: string, max: number) =>
    authorityDraftForm(
      kind,
      `
<input type="hidden" name="intent" value="${escHtml(intent)}">
<input type="hidden" name="finding" value="${escHtml(f.fid)}">
<h3>${escHtml(label)}</h3><p class="muted">${escHtml(help)}</p>${kind === "suppress" ? reasons : ""}
<label for="${kind}-note">${escHtml(f.rule_id === "V-018" ? W.reader_purpose : W.reason)}</label>
<input type="text" id="${kind}-note" name="note" maxlength="200" required>
<label for="${kind}-days">${escHtml(W.days)}</label>
<input type="number" id="${kind}-days" name="days" min="1" max="${max}" step="1" value="${Math.min(30, max)}" required>
<p><button type="submit">${escHtml(W.review)}</button></p>
`,
    );
  const delay = (kind: "suppress" | "accept_class") =>
    `<p class="muted" data-effective-delay="${escHtml(kind)}">${escHtml(quietEffectiveTiming(foldState, kind, f.severity, now).sentence)}</p>`;
  return section(
    W.heading,
    `<p>${escHtml(W.intro)}</p>${f.rule_id === "V-018" ? '<p><a href="/settings#secret-sync">Check how Warden verifies routine secret sync</a>.</p>' : ""}${delay("suppress")}${form("suppress", W.one, W.one_help(maxOne), dayCap)}${
      floored ? "" : `${delay("accept_class")}${form("accept_class", W.all, W.all_help(f.rule_id), CLASS_MAX_DAYS)}`
    }`,
    "decide",
  );
}

export function renderFinding(input: FindingPageInput): { title: string; body: string } {
  const f = input.finding;
  const path = findingPath(f.fid);
  const evidence = input.evidence ?? projectEvidence(null, { records: [], board: input.finding });
  const assessment = isBoardNodePortAssessment(f);
  const verdict = assessment
    ? '<span class="state">Assessed</span>'
    : standingOf(f) === "build"
      ? `${sevTag(f.severity)}<span class="state">${escHtml(BUILD_LIMIT_WORD)}</span>`
      : `${sevTag(f.severity)}${statePill(f.state)}`;
  const workflow = findingWorkflowCard(input);
  const parts = [
    `<div class="page-title"><h1>${escHtml(f.title)}</h1>${verdict}</div>${basisLine(f)}`,
    trailBack(input.back, input.now.getTime()),
    findingLead(f, evidence),
    guidance(f, input.back, input.assessment),
    workflow.actions,
    input.contain ?? "",
    severityExplanation(f, input.assessment),
    facts(f, evidence),
    observed(
      f,
      input.evidence ?? {
        ...evidence,
        notes: evidence.notes.map(
          (note) =>
            takeDisplayReadFailure("state.getFindings", (cause) => readFailures.findingNote(cause, note)) ??
            readFailures.findingSource("incomplete", note),
        ),
      },
    ),
    input.stray ?? "",
    f.rule_id === "V-019" ? guardDutyDetail(evidence, f.state === "UNOBSERVED" || f.state === "RESOLVED") : "",
    burstWhen(evidence, f.first_seen, input.board.run.run_id),
    workflow.ticketFold,
    f.what === undefined && f.why === undefined
      ? ""
      : `<details class="fold"><summary>About this finding</summary>${para("What this is.", f.what)}${para("Why it matters.", f.why)}</details>`,
    agent(input.brief === undefined ? undefined : buildAgentPrompt({ ...input.brief, evidence })),
    history(input.runs),
    !assessment && input.role !== "viewer" && input.intent !== null && path !== null
      ? exceptionForms(f, input.intent, input.foldState ?? null, input.now)
      : "",
    input.role !== "viewer" && input.intent !== null && path !== null && input.teach != null && f.state !== "RESOLVED"
      ? teachFormHtml(f.fid, input.teach, input.intent)
      : "",
  ];
  return { title: f.title, body: parts.filter((p) => p !== "").join("\n") };
}
