import { displayWords } from "../../defend/display-words.js";
import { markerReason } from "../../fieldpolicy/finding-value.js";
import { escHtml } from "../../render/dashboard.js";
import { findingText } from "../../rules/evidence-view.js";
import { agentFacts, agentStateWords, CASE_NOTHING_DONE_OFF, NARRATIVE_NONE_WORDS } from "../agent-state.js";
import { button, pageHeader } from "../html.js";
import {
  ACTOR_KINDS,
  type Actor,
  type AgentsView,
  type Case,
  type Evidence,
  type LiveSnapshot,
  sentenceHtml,
  type TimelineEntry,
} from "../model/cases.js";
import { missingRecordState, recordSentence, recordWord } from "../model/live-state.js";
import { reachNotComputed, reachTest } from "../model/reach-test.js";
import { endWords, type SingleHeld, type SinglePast, undoWords } from "../model/singles-held.js";
import { leftForYou, notReadLines } from "../now.js";
import { severityBadge } from "../severity.js";
import { AGENT_PREVIEW_WORDS, previewTag } from "../words/agents.js";
import { BLOCKS_WORDS, blockEnds, blockEndsOf, clockDayWords } from "../words/blocks.js";
import { CASE_AUDIT_WORDS } from "../words/case-audit.js";
import { CASE_CHANGE_WORDS as CW, caseChangeWords, CASE_HISTORY_WORDS as HW } from "../words/case-history.js";
import { CASE_PAGE_WORDS as PW } from "../words/case-response.js";
import { type ContainState, caseHeadline, durationWords, STRIP_WORDS, stripOf } from "../words/contain.js";
import { SINGLE_HELD_WORDS as SW } from "../words/defend-page.js";
import { REACH_WORDS, type ReachKind, reachSplit } from "../words/reach.js";
import { caseTimeWords } from "../words/response-summary.js";
import { START_WORDS } from "../words/start.js";
import { CASE_STATUS_WORDS } from "../words/status.js";
import { isoSecondWords } from "../words/when.js";
import { responseSection } from "./case-response.js";
import {
  agoHtml,
  agoWords,
  attackAgeHtml,
  attackSince,
  becauseHtml,
  CONTAINED_STATES,
  caseContained,
  caseLicence,
  caseName,
  caseRef,
  caseTitle,
  clockWords,
  confidenceWhy,
  containedOfWords,
  lineageActors,
  liveClockHtml,
  severityHtml,
  statusClass,
  statusWord,
  twinLineHtml,
  whoWords,
} from "./case-words.js";
import { actionName } from "./defend-review.js";
import { findingPath } from "./findings.js";
import { actorAnchor, drawnLineage, lineageList, swarmSvg } from "./swarm-svg.js";
import { whyText } from "./why.js";

/** Where a cite marker points: the evidence row's anchor, from the validated `ev/<id>`. */
export function evidenceAnchor(id: string): string {
  return `ev-${id.replace(/^ev\//, "").replace(/[^A-Za-z0-9_-]/g, "")}`;
}

function citeMarkers(cites: readonly string[], index: ReadonlyMap<string, number>): string {
  return cites
    .map((id) => {
      const n = index.get(id);
      if (n === undefined) return "";
      return `<a class="cite" href="#${evidenceAnchor(id)}" title="${escHtml(id)}">${n}</a>`;
    })
    .join("");
}

function partOf(name: string, body: string, extra = ""): string {
  return `<div data-part="${name}"${extra}>${body}</div>`;
}

function section(id: string, title: string, body: string, cls = ""): string {
  return `<section class="card cc-section${cls}" id="${id}"><h2>${escHtml(title)}</h2>${body}</section>`;
}

// when the simulator could not answer for every actor, the reach on this page is an estimate from privilege
// tiers, and the bar says so where nobody can miss it. The bar names the basis whichever it is, so a reader always
// knows how the reach figure was worked out.
const TIER_ONLY_WORDS = "Reach estimated from privilege tiers: AWS's policy simulator did not answer for every actor";
const BAR_BASIS_WORDS: Readonly<Record<Case["blast_radius"]["basis"], string>> = Object.freeze({
  graph: "Reach worked out from the access graph",
  simulator: "Reach checked with AWS's policy simulator",
  tier_only: TIER_ONLY_WORDS,
});

/** Lineage workloads a contained case still has running: each is named, never folded into "contained". */
function runningWorkloads(c: Case): Actor[] {
  if (c.status !== "contained") return [];
  return c.actors.filter((a) => a.entry === "lineage" && a.kind === "workload" && !CONTAINED_STATES.has(a.state));
}

/**
 * The bar's companions: the reach's basis, Still exposed with what could not be checked, when the holds
 * expire, and every workload a contained case left running. Always present, so containment never reads as done while
 * something stands.
 */
function barCompanions(s: LiveSnapshot, c: Case, singles: readonly SingleHeld[] = []): string {
  const basis = `<a class="case-bar-basis quiet-link" href="#reach" data-basis="${c.blast_radius.basis}">${escHtml(BAR_BASIS_WORDS[c.blast_radius.basis])}</a>`;
  const n = c.exposed_count ?? c.still_exposed.length;
  const exposedWords =
    n === 0 ? "Rotation: nothing found" : `Rotation: ${n} ${n === 1 ? "item" : "items"} to rotate outside AWS`;
  const reads = c.object_reads_checked ? "" : `; ${PW.bar_reads_unchecked}`;
  const exposed = `<a class="case-bar-exposed" href="#exposed">${escHtml(exposedWords)}</a>${escHtml(reads)}`;
  const jewels = c.blast_radius.jewels;
  const allowed = jewels.filter((j) => j.certainty === "allowed").length;
  const shownReads = jewels.filter((j) => j.class === "secret" && j.certainty === "seen").length;
  const readsRecorded = REACH_WORDS.observed(c.blast_radius.observed_count, shownReads);
  const access = `<a class="case-bar-basis quiet-link" href="#reach">Access evidence: ${allowed} shown as allowed by policy or access paths · ${escHtml(readsRecorded)}</a>`;
  // A response plan's blocks, else the single actions in force that were planned from this case's findings, with the
  // soonest undo signed for one of them.
  const nowMs = Date.parse(s.at);
  const plan = blockEnds(s, c);
  const lifts = plan ?? blockEndsOf(singles.map((x) => x.ends_ms));
  const undos = plan === null ? singles.flatMap((x) => (x.undo?.at_ms != null ? [x.undo.at_ms] : [])) : [];
  const undo = undos.length === 0 ? "" : SW.bar_undo(clockDayWords(Math.min(...undos), nowMs));
  const holds = lifts === null ? "No blocks in place" : `${BLOCKS_WORDS.bar(lifts, nowMs)}${undo}`;
  const running = runningWorkloads(c)
    .map((a) => `<span class="case-bar-running">${sentenceHtml([a.value])} running, not isolated</span>`)
    .join("");
  return `<div class="case-bar-more">${basis}${access}<span class="case-bar-exposure">${exposed}</span><span class="case-bar-holds">${escHtml(holds)}</span>${running}</div>`;
}

/** "3 of 8 confirmed by CloudTrail" while a signed contain plan runs: a step counts once its CloudTrail record is in. */
function stepsCounter(s: LiveSnapshot, c: Case): string {
  if (c.status === "contained" || c.status === "closed") return "";
  const plan = containPlanOf(s, c);
  const steps = plan?.execution.steps ?? [];
  if (plan === null || plan.execution.signed_at === null || steps.length === 0) return "";
  const confirmed = steps.filter((x) => x.status === "done" && x.evidence.length > 0).length;
  return `<span class="case-bar-steps" data-steps="${confirmed}/${steps.length}">${escHtml(PW.steps_confirmed(confirmed, steps.length))}</span>`;
}

/**
 * The contained moment, in the banner: how long after the signature, how many of the attacker's calls got through since,
 * and what is left for the reader in place of the severity. Null while the times are not known, so the plain status
 * word stands instead.
 */
function containedMain(s: LiveSnapshot, c: Case, records: ContainState): string | null {
  if (c.status !== "contained") return null;
  const t = clockTimes(s, c, records);
  if (t === null) return null;
  const after = Math.max(0, (Date.parse(t.contained) - Date.parse(t.signed)) / 1000);
  const left = `<a class="case-bar-left" href="#exposed">${escHtml(PW.left_for_you(leftForYou(s, [c])))}</a>`;
  return `<div class="case-bar-main"><span class="case-status">${escHtml(PW.contained_after(durationWords(after)))}</span>${left}</div><p class="case-bar-since">${escHtml(PW.succeeded_since(succeededSince(c, t.contained)))}</p>`;
}

function attackAge(c: Case, nowMs: number): string {
  if (c.status !== "active_attack") return "";
  const since = attackSince(c);
  if (since === null) return `<span class="case-bar-age">${escHtml(caseTimeWords(c.opened_at, false))}</span>`;
  return `<span class="case-bar-age">${attackAgeHtml(c, nowMs)}</span>`;
}

function stateBar(s: LiveSnapshot, c: Case, records: ContainState, singles: readonly SingleHeld[] = []): string {
  const nowMs = Date.parse(s.at);
  const main =
    containedMain(s, c, records) ??
    `<div class="case-bar-main"><span class="case-status">${escHtml(statusWord(c))}</span>${attackAge(c, nowMs)}${
      c.status === "contained"
        ? `<a class="case-bar-left" href="#exposed">${escHtml(PW.left_for_you(leftForYou(s, [c])))}</a>`
        : severityHtml(c.severity, { inline: true })
    }${stepsCounter(s, c)}</div>`;
  return `<div class="case-bar ${statusClass(c)}" role="status">${main}${barCompanions(s, c, singles)}<div class="case-bar-live">${liveClockHtml(s)}<span>Last event <span data-live-ago data-at="${escHtml(s.now.last_event_at ?? "")}">${escHtml(agoWords(s.now.last_event_at, nowMs))}</span></span></div></div>`;
}

/** The page's containment counts, all from the one snapshot it draws: every count on the page reads from here. */
export interface ContainCounts {
  readonly total: number;
  readonly held: number;
  readonly origins: number;
  /** Whether the one starting point is an access key: "the key and the 7 it created". */
  readonly originKey: boolean;
  readonly children: number;
  /** Held lineage actors no step of the signed plan names: the follow clause caught them after the signature. */
  readonly follow: number;
}

function containPlanOf(s: LiveSnapshot, c: Case): LiveSnapshot["plans"][number] | null {
  return s.plans.find((p) => p.plan_id === c.response.contain_plan_id) ?? null;
}

export function containCounts(s: LiveSnapshot, c: Case): ContainCounts {
  const lin = lineageActors(c);
  const held = lin.filter((a) => CONTAINED_STATES.has(a.state));
  const originList = lin.filter((a) => a.role_in_case === "origin");
  const origins = originList.length;
  const plan = containPlanOf(s, c);
  const named = new Set<string>(plan?.plan.steps.flatMap((x) => x.actor_ids) ?? []);
  const follow =
    plan === null || plan.execution.signed_at === null ? 0 : held.filter((a) => !named.has(a.actor_id)).length;
  const originKey = originList.every((a) => a.kind === "access_key");
  return { total: lin.length, held: held.length, origins, originKey, children: lin.length - origins, follow };
}

/** "8 of 8 contained (1 caught by the follow clause after you signed)"; "" while none is caught. */
function containedWhy(k: ContainCounts): string {
  return k.follow > 0 ? PW.caught_by_follow(k.follow) : "";
}

const CREATED_KINDS: readonly {
  readonly test: (a: Case["actors"][number]) => boolean;
  one: string;
  many: string;
  /** The same kind as a count: "1 user", "2 users". */
  unit: readonly [string, string];
}[] = [
  {
    test: (a) => a.kind === "principal" && /user/i.test(a.what),
    one: "a user",
    many: "users",
    unit: ["user", "users"],
  },
  {
    test: (a) => a.kind === "principal" && /role/i.test(a.what),
    one: "a role",
    many: "roles",
    unit: ["role", "roles"],
  },
  {
    test: (a) => a.kind === "principal",
    one: "a principal",
    many: "principals",
    unit: ["principal", "principals"],
  },
  { test: (a) => a.kind === "access_key", one: "a key", many: "keys", unit: ["key", "keys"] },
  {
    test: (a) => a.kind === "workload" && /lambda|function/i.test(a.what),
    one: "a function",
    many: "functions",
    unit: ["function", "functions"],
  },
  {
    test: (a) => a.kind === "workload" && /ec2|instance|machine/i.test(a.what),
    one: "a machine",
    many: "machines",
    unit: ["machine", "machines"],
  },
  { test: (a) => a.kind === "workload", one: "a workload", many: "workloads", unit: ["workload", "workloads"] },
  { test: (a) => a.kind === "session", one: "a session", many: "sessions", unit: ["session", "sessions"] },
  { test: () => true, one: "one more", many: "more", unit: ["other", "others"] },
];

function createdGroups(c: Case): { n: number; groups: { kind: (typeof CREATED_KINDS)[number]; count: number }[] } {
  const made = lineageActors(c).filter((a) => a.role_in_case !== "origin");
  const left = [...made];
  const groups: { kind: (typeof CREATED_KINDS)[number]; count: number }[] = [];
  for (const k of CREATED_KINDS) {
    const these = left.filter(k.test);
    if (these.length === 0) continue;
    for (const a of these) left.splice(left.indexOf(a), 1);
    groups.push({ kind: k, count: these.length });
  }
  return { n: made.length, groups };
}

export function createdWords(c: Case): { n: number; what: string } {
  const { n, groups } = createdGroups(c);
  const parts = groups.map((g) => (g.count === 1 ? g.kind.one : `${g.count} ${g.kind.many}`));
  const what = parts.length <= 1 ? (parts[0] ?? "") : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
  return { n, what };
}

/** What the attacker made, as counts: "2 users", "1 function". */
export function createdParts(c: Case): string[] {
  return createdGroups(c).groups.map((g) => `${g.count} ${g.count === 1 ? g.kind.unit[0] : g.kind.unit[1]}`);
}

/** Each target the single actions in force from this case contain, once, soonest end first. */
function singleTargets(singles: readonly SingleHeld[]): SingleHeld[] {
  const out = new Map<string, SingleHeld>();
  for (const x of [...singles].sort((a, b) => a.ends_ms - b.ends_ms))
    if (!out.has(x.origin.target_key)) out.set(x.origin.target_key, x);
  return [...out.values()];
}

/** The tile's line under "Contained" for the single actions in force: the first target and when it is released. */
export function singlesTile(singles: readonly SingleHeld[], nowMs: number): string {
  const [first, ...more] = singleTargets(singles);
  return first === undefined ? "" : SW.tile(first.origin.target, clockDayWords(first.ends_ms, nowMs), more.length);
}

/** Three numbers a busy reader needs: how much is contained, what they can reach, what is still exposed. */
function figures(s: LiveSnapshot, c: Case, singles: readonly SingleHeld[] = []): string {
  const k = containCounts(s, c);
  const held = caseContained(c, singles);
  const sub = [containedWhy(k), singlesTile(singles, Date.parse(s.at))].filter((x) => x !== "").join("; ");
  const jewels = c.blast_radius.jewels;
  const tile = (n: string, l: string, href: string, sub = "") =>
    `<a class="stat" href="${href}">${sub === "" ? "" : `<span class="sub">${escHtml(sub)}</span>`}<span class="l">${escHtml(l)}</span><span class="n">${n}</span></a>`;
  const button = c.response.contain_plan_id === null ? "" : ' <a class="button" href="#response">See the steps</a>';
  return `<div class="grid cc-figures">${[
    tile(`${held.held}<span class="muted"> of ${held.total}</span>`, CASE_STATUS_WORDS.contained, "#actors", sub),
    tile(
      reachFigure(jewels, c.blast_radius.observed_count),
      "Sensitive things in reach",
      "#reach",
      REACH_WORDS.tests_short(reachTest(c.blast_radius)),
    ),
    tile(`${c.exposed_count ?? c.still_exposed.length}`, "Items to rotate outside AWS", "#exposed"),
    tile(`${activeActors(c, held.blocked)}`, PW.still_active, "#actors"),
  ].join("")}</div>${responseRow(s, c, button)}`;
}

function headDetails(s: LiveSnapshot, c: Case): string {
  const { waves, count } = drawnLineage(c);
  const nowMs = Date.parse(s.at);
  const lin = lineageActors(c);
  const seen = c.blast_radius.jewels.filter((j) => j.certainty === "seen").length;
  const displayed = new Set(c.evidence.map((e) => e.id));
  const cited = new Set(c.timeline.flatMap((row) => row.cites.filter((id) => displayed.has(id))));
  const records = `Timeline entries: ${c.timeline.length}. Distinct records they cite here: ${cited.size} of ${c.evidence.length} records shown. Related scan findings: ${c.findings.length}.`;
  const reach =
    !c.blast_radius.complete && c.blast_radius.jewels.length === 0
      ? REACH_WORDS.empty_partial
      : reachWords(seen, c.blast_radius.jewels);
  const merged =
    c.merged_from.length > 0
      ? ` Merged from ${c.merged_from.length} ${c.merged_from.length === 1 ? "case" : "cases"}.`
      : "";
  const rows: [string, string][] = [
    [
      "Case",
      `<span class="mono">${escHtml(caseRef(c.case_id))}</span>, opened ${agoHtml(c.opened_at, nowMs)}, updated ${agoHtml(c.updated_at, nowMs)}.${merged}`,
    ],
    ["Who", `${escHtml(whoWords(c))}.`],
    ["Corroboration", confidenceWhy(c.confidence)],
    [
      "Impact",
      `${becauseHtml(c.severity)}. ${lin.filter((a) => a.role_in_case === "origin").length} observed starting points. ${escHtml(reach)}`,
    ],
    [
      "How it spread",
      `${count} ${count === 1 ? "thing" : "things"} over ${waves} ${waves === 1 ? "wave" : "waves"}: each wave was created by the one before.${settled(c).swarm?.still_growing === true ? " Still growing." : ""}`,
    ],
    [
      "Records",
      `${records}${c.evidence_review !== undefined && c.evidence_review.count > c.evidence.length ? ` The full evidence set has ${c.evidence_review.count} records.` : ""}`,
    ],
  ];
  return `<dl class="facts" id="more-head">${rows
    .map(([k, v]) => `<div><dt>${escHtml(k)}</dt><dd>${v}</dd></div>`)
    .join("")}</dl>`;
}

function createdLine(c: Case): string {
  const parts = createdParts(c);
  const row = parts.length === 0 ? "" : `${PW.created_row(parts)} `;
  return `<p class="cc-created">${escHtml(`${row}${PW.not_counted}`)}</p>`;
}

const FENCE_ACTS: ReadonlySet<string> = new Set(["aws.iam.user.fence", "aws.iam.role.fence"]);

/**
 * The steps beyond one per thing, named: a session cut-off is the usual extra, because it acts on a thing another step
 * already contains. Steps that contain a thing are taken first, so the extra is the cut-off, not the step it adds to.
 */
export function extraSteps(
  c: Case,
  steps: readonly { n: number; act: string; actor_ids: readonly string[] }[],
): string[] {
  const origins = new Set(
    lineageActors(c)
      .filter((a) => a.role_in_case === "origin")
      .map((a) => a.actor_id),
  );
  const order = [...steps.filter((x) => !FENCE_ACTS.has(x.act)), ...steps.filter((x) => FENCE_ACTS.has(x.act))];
  const seen = new Set<string>();
  const extras: { n: number; words: string }[] = [];
  for (const x of order) {
    if (x.actor_ids.length > 0 && x.actor_ids.some((id) => !seen.has(id))) {
      for (const id of x.actor_ids) seen.add(id);
      continue;
    }
    const origin = x.actor_ids.some((id) => origins.has(id));
    const words =
      x.act === "aws.iam.user.fence"
        ? PW.extra_user_fence(origin)
        : x.act === "aws.iam.role.fence"
          ? PW.extra_role_fence(origin)
          : PW.extra_step(x.n);
    extras.push({ n: x.n, words });
  }
  return extras.sort((a, b) => a.n - b.n).map((e) => e.words);
}

/**
 * The response row: its state, then "7 to contain · 8 steps", so the two counts never seem to disagree. What an extra
 * step is, and what the follow clause or a later arrival added, is in the case background.
 */
function responseRow(s: LiveSnapshot, c: Case, button: string): string {
  const plan = containPlanOf(s, c);
  const k = containCounts(s, c);
  const counted = plan !== null && plan.plan.steps.length > 0 && k.total > 0;
  if (!counted) return button === "" ? "" : `<p class="cc-response-line">${button}</p>`;
  const named = new Set<string>(plan.plan.steps.flatMap((x) => x.actor_ids));
  const newer = lineageActors(c).filter((a) => !named.has(a.actor_id)).length - k.follow;
  const why = PW.count_why(extraSteps(c, plan.plan.steps), k.follow, Math.max(0, newer));
  const note = why === "" ? "" : `<p class="cc-note">${escHtml(why)}</p>`;
  return `<p class="cc-response-line">${escHtml(PW.count_row(k.total, plan.plan.steps.length))}${button}</p>${note}`;
}

const CASE_ASK = "Ask about this case";

function headline(c: Case, singles: readonly SingleHeld[], ask: boolean, nowMs: number): string {
  const held = caseContained(c, singles);
  const status =
    c.status === "active_attack"
      ? // The bar right under it says since when, how severe and what to rotate.
        `${statusWord(c)} · ${held.held} of ${held.total} contained`
      : [
          statusWord(c),
          c.status === "suspected" ? attackAgeHtml(c, nowMs) : `Updated ${agoHtml(c.updated_at, nowMs)}`,
          // A contained case shows its status and when it last changed, never the attack's severity word.
          ...(c.status === "contained" ? [] : [severityBadge(c.severity.word)]),
        ].join(" · ");
  const confidence = c.status === "suspected" ? `<p class="cc-note">${confidenceWhy(c.confidence)}</p>` : "";
  const askLink =
    ask && (c.status === "active_attack" || c.status === "suspected")
      ? button(`/chat?case=${c.case_id}`, CASE_ASK, "quiet")
      : "";
  return `<div class="cc-headline${c.status === "active_attack" ? " case-attack" : ""}"><p class="cc-status">${status}</p>${pageHeader(sentenceHtml(caseHeadline(c)), askLink)}${confidence}</div>`;
}

function narrative(s: LiveSnapshot, c: Case, index: ReadonlyMap<string, number>): string {
  // A3.4: a missing narrative names the state that explains it; the case's own reason follows when the agent wrote one.
  const state = agentStateWords("case", s.agent.state, agentFacts(s));
  const note =
    state === null
      ? ""
      : `<p class="muted-line agent-state" data-agent-state="${escHtml(s.agent.state)}">${escHtml(state)}</p>`;
  if (c.narrative.length === 0) {
    // With the agents off the state line says it all: the case's own reason speaks of agents that will not run.
    if (s.agent.state === "rules_only") return note;
    const own = c.narrative_off === null ? "" : ` Narrative off: ${sentenceHtml(c.narrative_off)}`;
    const base = state === null && c.narrative_off === null ? NARRATIVE_NONE_WORDS : "";
    return `${note}<p class="muted-line">${base}${own} The timeline below is from AWS records alone.</p>`;
  }
  const lines = c.narrative.map((n) => `${sentenceHtml(n.sentence)}${citeMarkers(n.cites, index)}`).join(" ");
  return `${note}<p class="cc-narrative">${lines}</p><p class="cc-note">Written by the agent, then checked by code against the cited AWS records.${s.label ? " Preview, not in this release." : ""}</p>`;
}

const BY_WORDS: Readonly<Record<Case["timeline"][number]["proposed_by"], string>> = Object.freeze({
  code: "from AWS records",
  agent: "agent, checked by code",
  follow_up_read: "found on a second look",
  defend: "Warden acted",
});

function estateLabel(a: Actor): string {
  return sentenceHtml([a.value]);
}

function caseHistory(c: Case, index: ReadonlyMap<string, number>): string {
  const eventLink = (ref: string) => citeMarkers([`ev/t-${ref.slice(2)}`], index) || sentenceHtml([{ estate: ref }]);
  const field = (label: string, value: string) => sentenceHtml([label, " ", { estate: value }]);
  const episodes = (["onset", "reopened"] as const)
    .map((kind) => {
      const record = c.episodes?.[kind];
      if (record === undefined) return "";
      return `<p>${sentenceHtml([HW.recorded(HW[kind], isoSecondWords(record.at))])} ${eventLink(record.event)}</p>`;
    })
    .join("");
  const changes = [...(c.history?.changes ?? [])].reverse().map((change) => {
    const facts = [
      ...(change.case_id === c.case_id ? [] : [field(CW.case, change.case_id)]),
      ...(change.kind === "status" && change.event_at !== undefined
        ? [sentenceHtml([CW.event, " ", isoSecondWords(change.event_at)])]
        : []),
      ...("event" in change && change.event !== undefined ? [eventLink(change.event)] : []),
      ...("finding" in change && change.finding !== undefined ? [field(CW.finding, change.finding)] : []),
      ...(change.kind === "phase" && change.source !== undefined ? [field(CW.source, change.source)] : []),
      ...(change.kind === "merge"
        ? [
            field(CW.merged, change.absorbed),
            ...(change.overlap === undefined ? [] : [field(CW.shared, change.overlap)]),
          ]
        : []),
      ...(change.kind === "status" && change.disposition !== undefined
        ? [
            sentenceHtml([CW.through, " ", isoSecondWords(change.disposition.through)]),
            field(CW.record, change.disposition.case_sha256),
          ]
        : []),
    ];
    return `<li>${sentenceHtml([isoSecondWords(change.at), " · ", caseChangeWords(change)])} ${facts.join(" · ")}</li>`;
  });
  const trimmed = c.history?.trimmed ? `<p class="muted-line">${sentenceHtml([HW.trimmed])}</p>` : "";
  return changes.length === 0 && episodes === "" && trimmed === ""
    ? ""
    : `${episodes}${changes.length === 0 ? "" : `<ul>${changes.join("")}</ul>`}${trimmed}`;
}

const REPEATABLE_CALLS = /^(?:Get|List|Describe|Lookup)[A-Z][A-Za-z0-9]+$/;
const DECISIVE_CALLS = /^(?:Create|Attach|Stop|Delete|Put|Update|Remove|Disable)[A-Z]/;

function trailCall(t: TimelineEntry, evidence: ReadonlyMap<string, Evidence>): Evidence | undefined {
  if (t.proposed_by !== "code" || t.cites.length !== 1) return undefined;
  const record = evidence.get(t.cites[0] ?? "");
  return record?.source === "cloudtrail" || record?.source === "cloudtrail_data" ? record : undefined;
}

function repeatKey(t: TimelineEntry, evidence: ReadonlyMap<string, Evidence>): string | null {
  const call = trailCall(t, evidence);
  if (call === undefined || call.event_id === null || t.actor_ids.length === 0 || !REPEATABLE_CALLS.test(call.name))
    return null;
  return JSON.stringify([call.name, call.account, call.region, call.source, call.fields, [...t.actor_ids].sort()]);
}

function timeline(c: Case, index: ReadonlyMap<string, number>, nowMs: number): string {
  const changes = caseHistory(c, index);
  if (c.timeline.length === 0) return changes || `<p class="muted-line">${HW.empty}</p>`;
  const evidence = new Map(c.evidence.map((record) => [record.id, record]));
  const sorted = [...c.timeline].sort((a, b) => Date.parse(b.at) - Date.parse(a.at) || b.id.localeCompare(a.id));
  const render = (t: TimelineEntry) => {
    const words =
      t.proposed_by === "defend"
        ? t.sentence.map((part) => (typeof part === "string" ? displayWords(part) : part))
        : t.sentence;
    return `<li class="tl tl-${t.proposed_by}" data-k="${escHtml(t.id)}"><div class="tl-when"><time class="mono" datetime="${escHtml(t.at)}">${escHtml(clockWords(t.at).replace(" UTC", ""))}</time>${agoHtml(t.at, nowMs)}</div><div class="tl-body"><p>${sentenceHtml(words)}${citeMarkers(t.cites, index)} <span class="tl-by">${BY_WORDS[t.proposed_by]}</span></p></div></li>`;
  };
  const pinned: string[] = [];
  const items: string[] = [];
  for (let i = 0; i < sorted.length; ) {
    const first = sorted[i] as TimelineEntry;
    const key = repeatKey(first, evidence);
    const group = [first];
    const ids = new Set(first.cites);
    i += 1;
    while (key !== null && i < sorted.length) {
      const next = sorted[i] as TimelineEntry;
      const cite = next.cites[0] ?? "";
      if (ids.has(cite) || Date.parse(first.at) - Date.parse(next.at) > 60_000 || repeatKey(next, evidence) !== key)
        break;
      group.push(next);
      ids.add(cite);
      i += 1;
    }
    if (group.length === 1) {
      const call = trailCall(first, evidence);
      const rows = call !== undefined && DECISIVE_CALLS.test(call.name) ? pinned : items;
      rows.push(render(first));
      continue;
    }
    const call = trailCall(first, evidence) as Evidence;
    const actor = c.actors.find((candidate) => first.actor_ids.includes(candidate.actor_id));
    items.push(
      `<li class="tl tl-repeat" data-k="repeat-${escHtml(first.id)}"><details class="fold"><summary>${escHtml(HW.repeated(group.length, call.name))}${actor === undefined ? "" : ` · ${estateLabel(actor)}`} · ${HW.show_all}</summary><ol class="timeline">${group.map(render).join("")}</ol></details></li>`,
    );
  }
  const history = changes === "" ? "" : `<details class="fold"><summary>${HW.history}</summary>${changes}</details>`;
  const writes = pinned.length === 0 ? "" : `<h3>${HW.decisive}</h3><ol class="timeline">${pinned.join("")}</ol>`;
  const others =
    items.length === 0
      ? ""
      : `${pinned.length === 0 ? "" : `<h3>${HW.other_events}</h3>`}<ol class="timeline">${items.join("")}</ol>`;
  return `${writes}${others}${history}`;
}

function recordedNarrative(c: Case, index: ReadonlyMap<string, number>): string {
  const evidence = new Map(c.evidence.map((record) => [record.id, record]));
  const events = c.timeline
    .filter((entry) => trailCall(entry, evidence) !== undefined)
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at) || b.id.localeCompare(a.id));
  const entry = events.find((event) => DECISIVE_CALLS.test(trailCall(event, evidence)?.name ?? "")) ?? events[0];
  return entry === undefined
    ? `<p>${HW.no_call}</p>`
    : `<p>${sentenceHtml(entry.sentence)}${citeMarkers(entry.cites, index)}</p>`;
}

const KIND_TITLES: Readonly<Record<Actor["kind"], string>> = Object.freeze({
  principal: "Users and roles",
  session: "Sessions",
  access_key: "Access keys",
  workload: "Workloads",
  source_ip: "Networks",
  asn: "Network owners",
  user_agent: "Tool fingerprints",
});

const ROLE_WORDS: Readonly<Record<Actor["role_in_case"], string>> = Object.freeze({
  origin: "starting point",
  child: "created in this case",
  member: "member",
  infrastructure: "used in this case",
});

const STATE_WORDS: Readonly<Record<Actor["state"], string>> = Object.freeze({
  active: "Active",
  quiet: "Quiet",
  held: "Blocked",
  isolated: "Isolated",
  disabled: "Disabled",
  contained: CASE_STATUS_WORDS.contained,
});

// Each cell carries its column's name, so under 600 px a row stacks as a card with its labels (css-case.ts).
const ACTOR_COLS = ["State", "Name", "What", "Role", "Wave", "First seen", "Last seen", "Records"] as const;
const ACTOR_HEAD = `<thead><tr>${ACTOR_COLS.map((h) => `<th scope="col">${h}</th>`).join("")}</tr></thead>`;
const EVIDENCE_COLS = ["#", "When", "Source", "What the record says", "Where"] as const;

function deletionOf(c: Case, a: Actor) {
  if (a.kind !== "access_key") return undefined;
  return c.evidence.find(
    (e) =>
      e.name === "DeleteAccessKey" &&
      e.source === "cloudtrail" &&
      e.account === a.account &&
      a.evidence.includes(e.id) &&
      e.fields.some((f) => f.field === "outcome" && f.value.estate === "succeeded"),
  );
}

function activeActors(c: Case, blocked: ReadonlySet<string>): number {
  return lineageActors(c).filter(
    (a) => a.state === "active" && !blocked.has(a.actor_id) && deletionOf(c, a) === undefined,
  ).length;
}

function actorRow(actor: Actor, nowMs: number, blocked = false, deletion?: Evidence): string {
  // A single action that blocks it holds it, though the live record still reads it as it was.
  const a: Actor = blocked ? { ...actor, state: "contained" } : actor;
  const isHeld = deletion === undefined && CONTAINED_STATES.has(a.state);
  const first = deletion?.id ?? a.evidence[0];
  const ev =
    first === undefined ? `${a.evidence.length}` : `<a href="#${evidenceAnchor(first)}">${a.evidence.length}</a>`;
  const [state, name, what, role, wave, first_seen, last_seen, records] = ACTOR_COLS;
  return `<tr id="${actorAnchor(a.actor_id)}" class="actor ${isHeld ? "actor-held" : `actor-${a.state}`}" data-k="${escHtml(a.actor_id)}" data-s="${a.state}"><td data-label="${state}"><span class="mark ${isHeld ? "mark-held" : a.state === "active" ? "mark-active" : "mark-quiet"}">${deletion === undefined ? STATE_WORDS[a.state] : `${escHtml(PW.key_deleted)} ${agoHtml(deletion.at, nowMs)}`}</span></td><td class="environment" data-label="${name}">${estateLabel(a)}</td><td data-label="${what}">${escHtml(a.what)}</td><td data-label="${role}">${ROLE_WORDS[a.role_in_case]}</td><td class="num" data-label="${wave}">${a.generation === null ? "" : a.generation}</td><td data-label="${first_seen}">${agoHtml(a.first_seen, nowMs)}</td><td data-label="${last_seen}">${agoHtml(a.last_seen, nowMs)}</td><td class="num" data-label="${records}">${ev}</td></tr>`;
}

const LINKED_TITLE = "Linked by behavior, not included in the response";

/**
 * actors joined only by behavior (same tooling, lockstep, overlapping sessions, the same network owner) are
 * drawn apart from the lineage, in the open: they are never in the response unless a keeper adds one when signing.
 */
function linkedPart(linked: readonly Actor[], nowMs: number): string {
  if (linked.length === 0) return "";
  return `<h3 class="linked-head">${escHtml(LINKED_TITLE)} <span class="count">${linked.length}</span></h3><p class="cc-note">Joined to this case only by how they behaved, not by AWS records of who created or used what. Warden blocks none of these unless you add one when you sign.</p><div class="scroll"><table class="actors actors-linked">${ACTOR_HEAD}<tbody>${linked
    .map((a) => actorRow(a, nowMs))
    .join("")}</tbody></table></div>`;
}

function actorsPart(s: LiveSnapshot, c: Case, nowMs: number, singles: readonly SingleHeld[] = []): string {
  const inLineage = c.actors.filter((a) => a.entry === "lineage");
  const linked = c.actors.filter((a) => a.entry === "linked");
  const groups = ACTOR_KINDS.map((kind) => ({ kind, list: inLineage.filter((a) => a.kind === kind) })).filter(
    (g) => g.list.length > 0,
  );
  if (groups.length === 0 && linked.length === 0) return `<p class="muted-line">No actor is named yet.</p>`;
  const k = containCounts(s, c);
  const all = caseContained(c, singles);
  const why = k.follow > 0 ? containedWhy(k) : containedOfWords(all);
  const active = activeActors(c, all.blocked);
  const summary = `<p class="cc-actors-line"><b>${all.held} of ${all.total}</b> contained${why === "" ? "" : ` (${escHtml(why)})`}${active > 0 ? `; ${active} still active` : ""}.</p>`;
  const own = singleTargets(singles)
    .map(
      (x) =>
        `<p class="cc-actors-line" data-single="${escHtml(x.act12)}">${escHtml(SW.involved(x.origin.target, clockDayWords(x.ends_ms, nowMs)))}</p>`,
    )
    .join("");
  const tables = groups
    .map((g) => {
      const held = g.list.filter((a) => CONTAINED_STATES.has(a.state) || all.blocked.has(a.actor_id)).length;
      const rows = g.list.map((a) => actorRow(a, nowMs, all.blocked.has(a.actor_id), deletionOf(c, a))).join("");
      return `<h3>${KIND_TITLES[g.kind]} <span class="count">${g.list.length}${held > 0 ? `, ${held} contained` : ""}</span></h3><div class="scroll"><table class="actors">${ACTOR_HEAD}<tbody>${rows}</tbody></table></div>`;
    })
    .join("");
  const note = `<p class="cc-note">Wave is how many steps from the leaked starting point. Contained means Warden blocked, isolated or turned it off.</p>`;
  const lineageFold =
    groups.length === 0
      ? ""
      : `<details class="fold" id="more-actors"><summary>Details: every account, key, machine and network</summary>${note}${tables}</details>`;
  return `${summary}${own}${lineageFold}${linkedPart(linked, nowMs)}`;
}

/** A contained case reads as stopped: anything its lineage still makes is held by the follow clause as it appears. */
function settled(c: Case): Case {
  if (c.swarm === null || !c.swarm.still_growing) return c;
  return c.status === "contained" || c.status === "closed" ? { ...c, swarm: { ...c.swarm, still_growing: false } } : c;
}

function lineagePart(c: Case): string {
  const svg = swarmSvg(c);
  if (svg === "") return "";
  const coord =
    c.swarm === null || c.swarm.coordination.length === 0
      ? ""
      : `<details class="fold" id="more-lineage"><summary>Details</summary><ul class="coord">${c.swarm.coordination.map((s) => `<li>${sentenceHtml(s)}</li>`).join("")}</ul><p class="cc-note">${escHtml(PW.lineage_waves)}</p></details>`;
  // Both drawings are sent; the stylesheet shows the tree from 640 px and the list under it.
  return section(
    "lineage",
    "How it spread",
    `${whyText(PW.lineage_note)}<div class="lineage-wrap">${svg}</div>${lineageList(c)}${coord}`,
  );
}

const JEWEL_WORDS: Readonly<Record<Case["blast_radius"]["jewels"][number]["class"], string>> = Object.freeze({
  data: "data",
  signing_key: "signing key",
  audit_log: "audit log",
  admin_principal: "admin principal",
  funds: "funds",
  secret: "secret",
});

/** How sure the reach is, with when it was checked: "Can read; no read seen yet (checked 5 min ago)". */
function certaintyHtml(j: Case["blast_radius"]["jewels"][number], readsChecked: boolean, nowMs: number): string {
  if (j.certainty === "seen") return `Happened, ${agoHtml(j.since, nowMs)}`;
  if (j.certainty === "possible") return escHtml(REACH_WORDS.path_estimated(hhmm(j.since)));
  const when = escHtml(REACH_WORDS.checked_at(hhmm(j.since)));
  // A permission result says nothing about whether object-read records were collected.
  if (j.class === "data" && !readsChecked) return `${escHtml(PW.can_read_unchecked)} (${when})`;
  const reads = j.class === "data" || j.class === "secret" || j.class === "audit_log";
  return `${escHtml(reads ? PW.can_read_unseen : PW.can_use_unseen)} (${when})`;
}

const hhmm = (iso: string): string => clockWords(iso).replace(/:\d\d UTC$/, " UTC");

/** The tile's figure: the confirmed count, and beside it what is only an estimate. */
function reachFigure(rows: Case["blast_radius"]["jewels"], observed: number | undefined): string {
  const { confirmed, estimated } = reachSplit(rows);
  const count = Math.max(observed ?? confirmed.length, confirmed.length);
  if (estimated === 0) return count > 0 ? String(count) : escHtml(REACH_WORDS.not_counted);
  const alone = count === 0;
  return `${alone ? estimated : count}<span class="muted"> ${escHtml(REACH_WORDS.by_estimate(estimated, alone))}</span>`;
}

/** One line per kind of estimated thing, opening to its names when the rows carry names a person can tell apart. */
function estimateLines(kinds: readonly ReachKind[]): string {
  if (kinds.length === 0) return "";
  const lines = kinds.map((k) => {
    const line = escHtml(REACH_WORDS.kind_line(k));
    const how =
      k.named.length === 0
        ? line
        : `<details class="fold"><summary>${line}</summary><ul>${k.named.map((r) => `<li>${sentenceHtml([r.jewel])}</li>`).join("")}</ul></details>`;
    const at = k.rows.reduce((a, r) => (r.since > a ? r.since : a), k.rows[0]?.since ?? "");
    return `<li class="reach-possible"><span class="reach-cls">${JEWEL_WORDS[k.kind]}</span><span class="reach-how">${how}</span><span class="reach-cert">${escHtml(REACH_WORDS.estimated_at(hhmm(at)))}</span></li>`;
  });
  return `<p class="cc-note">${escHtml(REACH_WORDS.estimate_note)}</p><ul class="reach">${lines.join("")}</ul>`;
}

const BASIS_WORDS: Readonly<Record<Case["blast_radius"]["basis"], string>> = Object.freeze({
  graph: "Worked out from the access graph",
  simulator: "Checked with AWS's policy simulator",
  tier_only: "Estimated from privilege tiers only, without AWS's policy simulator",
});

function reachPart(s: LiveSnapshot, c: Case, index: ReadonlyMap<string, number>, nowMs: number): string {
  const b = c.blast_radius;
  const split = reachSplit(b.jewels);
  const confirmed =
    split.confirmed.length === 0
      ? ""
      : `<ul class="reach">${split.confirmed
          .map(
            (j) =>
              `<li class="reach-${j.certainty}"><span class="reach-cls">${JEWEL_WORDS[j.class]}</span><span class="reach-how">${sentenceHtml(j.how)}${citeMarkers(j.evidence, index)}</span><span class="reach-cert">${certaintyHtml(j, c.object_reads_checked, nowMs)}</span></li>`,
          )
          .join("")}</ul>`;
  const jewels =
    b.jewels.length === 0
      ? `<p class="muted-line">${b.complete ? "Nothing sensitive is in reach." : escHtml(REACH_WORDS.empty_partial)}</p>`
      : `${confirmed}${estimateLines(split.kinds)}`;
  const count = b.principals_reachable;
  const principals =
    count === 0 && b.missing.some((gap) => gap[0] === reachNotComputed)
      ? REACH_WORDS.principals_unknown
      : `${BASIS_WORDS[b.basis]}. ${REACH_WORDS.principals(count)}`;
  const meta = `<p class="cc-note">${escHtml(principals)}${b.complete ? "" : " Not complete:"}</p>`;
  const missing =
    b.missing.length === 0
      ? ""
      : `<ul class="gaps">${b.missing.map((m) => `<li>${sentenceHtml(m)}</li>`).join("")}</ul>`;
  const more = `<details class="fold" id="more-reach"><summary>${b.complete ? "Details" : escHtml(PW.reach_details_partial)}</summary>${meta}${missing}</details>`;
  const tests = `<p class="cc-note reach-tests">${escHtml(REACH_WORDS.tests(reachTest(b)))}</p>`;
  const reach = section("reach", "What they can reach", `${jewels}${tests}${more}`);
  // always present, so the state bar's link lands, and an empty list still says what could not be checked.
  const items =
    c.still_exposed.length === 0
      ? `<p class="muted-line">${escHtml(PW.nothing_exposed)}</p>`
      : `<p class="cc-note">Containment does not fix these. Each needs you.</p><ul class="exposed">${c.still_exposed
          .map(
            (e) =>
              `<li><p><span class="rotate">Rotate outside AWS</span> ${sentenceHtml(e.what)}</p><p class="do">${sentenceHtml(e.do)}</p></li>`,
          )
          .join("")}</ul>`;
  const reads = c.object_reads_checked ? "" : `<p class="cc-note">${escHtml(PW.reads_unchecked)}</p>`;
  const lifts = blockEnds(s, c);
  const holds =
    lifts === null ? "" : `<p class="cc-note">${escHtml(BLOCKS_WORDS.sentence(lifts, Date.parse(s.at)))}</p>`;
  const exposed = section("exposed", "What to rotate outside AWS", `${items}${reads}${holds}`);
  return `${reach}${exposed}`;
}

// "Fixed rules" is fixed code; no model chose it. Never "automatic": nothing on this page acts without a signature.
const JOB_WORDS: Readonly<Record<string, string>> = Object.freeze({
  code: "Fixed rules",
  triage: "Triage",
  investigate: "Investigating",
  hunt: "Hunting",
  harden: "Hardening",
  chat: "Chat",
  defend: "Response",
});

/** A single action in force from this case: what it contains, who signed, when it took effect and ends, any undo. */
function singleFeed(x: SingleHeld, nowMs: number): string {
  const o = x.origin;
  const at = (ms: number) => clockDayWords(ms, nowMs);
  const who = o.signers.length === 0 ? "an approver" : o.signers.join(" and ");
  const when = SW.did_when(who, at(o.signed_ms), x.applied_ms === null ? null : at(x.applied_ms), at(x.ends_ms));
  const from =
    o.finding === null ? "" : ` From finding <a href="/${escHtml(o.finding.id)}">${escHtml(o.finding.title)}</a>.`;
  const undo = x.undo === null ? "" : ` ${escHtml(undoWords(x.undo, nowMs))}`;
  return `<li data-k="single-${escHtml(x.act12)}"><p class="feed-what"><span class="job job-defend">${JOB_WORDS.defend}</span><a href="/defend/a/${escHtml(x.act12)}">${escHtml(actionName(x.action))}</a> <code>${escHtml(o.target)}</code>: ${escHtml(SW.did)}.</p><p class="feed-why">${escHtml(when)}${from}${undo}</p></li>`;
}

/** A single action from this case that has ended: what it was, who signed, when it took effect, and how it ended. */
function pastFeed(x: SinglePast, nowMs: number): string {
  const o = x.origin;
  const at = (ms: number) => clockDayWords(ms, nowMs);
  const who = o.signers.length === 0 ? "an approver" : o.signers.join(" and ");
  const when = SW.did_past(who, at(o.signed_ms), at(x.applied_ms), endWords(x.end, nowMs));
  const from =
    o.finding === null ? "" : ` From finding <a href="/${escHtml(o.finding.id)}">${escHtml(o.finding.title)}</a>.`;
  return `<li data-k="single-${escHtml(x.act12)}" data-ended="${escHtml(x.end.how)}"><p class="feed-what"><span class="job job-defend">${JOB_WORDS.defend}</span><a href="/defend/a/${escHtml(x.act12)}">${escHtml(actionName(x.action))}</a> <code>${escHtml(o.target)}</code>: ${escHtml(SW.did)}.</p><p class="feed-why">${escHtml(when)}${from}</p></li>`;
}

/** The newest entries of what Warden did, in sight; the rest open under them. */
const ACTIVITY_SHOWN = 5;

function activityPart(
  s: LiveSnapshot,
  c: Case,
  index: ReadonlyMap<string, number>,
  nowMs: number,
  singles: readonly SingleHeld[] = [],
  past: readonly SinglePast[] = [],
  installed = false,
): string {
  const acts = s.activity.filter((a) => a.case_id === c.case_id);
  const held = [...singles.map((x) => singleFeed(x, nowMs)), ...past.map((x) => pastFeed(x, nowMs))];
  if (acts.length === 0 && held.length === 0) {
    if (installed) return "";
    const none =
      s.agent.state === "rules_only" ? CASE_NOTHING_DONE_OFF : "The agent has done nothing on this case yet.";
    return `<p class="muted-line">${escHtml(none)}</p>`;
  }
  const agent = (a: (typeof acts)[number]): boolean => !!s.label && a.job !== "code" && a.job !== "defend";
  const rows = [
    ...held,
    ...acts.map(
      (a) =>
        `<li data-k="${escHtml(a.id)}"><p class="feed-what"><span class="job job-${a.job}"${a.job === "code" ? ` title="${escHtml(PW.by_code_title)}"` : ""}>${JOB_WORDS[a.job] ?? "Agent"}${previewTag(agent(a))}</span>${sentenceHtml(a.what)}${citeMarkers(a.evidence, index)}</p><p class="feed-why">${sentenceHtml(a.why)} · ${agoHtml(a.at, nowMs)}</p></li>`,
    ),
  ];
  const notice = acts.some(agent) ? `<p class="cc-note">${escHtml(AGENT_PREVIEW_WORDS.notice)}</p>` : "";
  const older = rows.slice(ACTIVITY_SHOWN);
  const more =
    older.length === 0
      ? ""
      : `<details class="fold" id="more-activity"><summary>${escHtml(HW.show_all)} ${rows.length}</summary><ol class="feed">${older.join("")}</ol></details>`;
  return `${notice}<ol class="feed">${rows.slice(0, ACTIVITY_SHOWN).join("")}</ol>${more}`;
}

function gapsPart(c: Case): string {
  const gaps = [...c.could_not_check, ...notReadLines(c).map((l) => l.sentence)];
  if (gaps.length === 0) return `<p class="muted-line">Everything behind the headline was checked.</p>`;
  return `<ul class="gaps">${gaps.map((g) => `<li>${sentenceHtml(g)}</li>`).join("")}</ul>`;
}

const SOURCE_WORDS: Readonly<Record<string, string>> = Object.freeze({
  cloudtrail: "CloudTrail",
  cloudtrail_data: "CloudTrail data events",
  event_lane: "live-event reader",
  simulator: "IAM policy simulator",
  inventory: "inventory read",
  flow_logs: "VPC flow logs",
  k8s_audit: "Kubernetes audit log",
  finding: "finding",
  defend_ledger: "Defend ledger",
});

export function evidenceFieldsHtml(e: Evidence): string {
  const fields = e.fields
    .map(({ field, value }) => {
      const audit = e.source === "k8s_audit";
      const labels: Readonly<Record<string, string>> = CASE_AUDIT_WORDS.fields;
      const label = audit && Object.hasOwn(labels, field) ? (labels[field] ?? field) : field;
      const text = audit && markerReason(value.estate) !== undefined ? findingText(value.estate) : value;
      return `<dt>${escHtml(label)}</dt><dd>${sentenceHtml([text])}</dd>`;
    })
    .join("");
  const facts = fields === "" ? "" : `<dl class="ev-fields">${fields}</dl>`;
  return `${sentenceHtml(e.says)}${facts}`;
}

function evidencePart(c: Case, index: ReadonlyMap<string, number>): string {
  if (c.evidence.length === 0) return "";
  const rows = c.evidence
    .map((e) => {
      const [num, when, source, says, where] = EVIDENCE_COLS;
      return `<tr id="${evidenceAnchor(e.id)}" data-k="${escHtml(e.id)}"><td class="num" data-label="${num}">${index.get(e.id) ?? ""}</td><td class="mono" data-label="${when}">${escHtml(clockWords(e.at))}</td><td data-label="${source}">${escHtml(SOURCE_WORDS[e.source] ?? e.source)}<br><span class="mono">${escHtml(e.name)}</span></td><td data-label="${says}">${evidenceFieldsHtml(e)}</td><td class="mono" data-label="${where}">${escHtml(e.account ?? "")}${e.region === null ? "" : `<br>${escHtml(e.region)}`}${e.event_id === null ? "" : `<br><span class="ev-id">${escHtml(e.event_id)}</span>`}</td></tr>`;
    })
    .join("");
  // Attacker-written text is spelled out by the quarantine; the first time it shows, one line says why.
  const spelled = rows.includes("⟦U+") ? `<p class="cc-note ev-spelled">${escHtml(PW.spelled_out)}</p>` : "";
  return `<details class="fold ev-fold" id="evidence"><summary>Details: the ${c.evidence.length} ${c.evidence.length === 1 ? "record" : "records"} behind this case, line by line</summary>${spelled}<div class="scroll"><table class="evidence"><thead><tr>${EVIDENCE_COLS.map((h) => `<th scope="col">${h}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table></div></details>`;
}

function findingsPart(c: Case): string {
  if (c.findings.length === 0)
    return `<p class="muted-line">No finding from a scheduled scan is part of this case.</p>`;
  return `<p>${c.findings.length} ${c.findings.length === 1 ? "finding" : "findings"} from scheduled scans belong to this case.</p><ul class="case-findings">${c.findings
    .map((id) => {
      const href = findingPath(id);
      return href === null ? "" : `<li><a class="mono" href="${href}">${escHtml(id)}</a></li>`;
    })
    .join("")}</ul>`;
}

const MODEL_ROLE_WORDS: Readonly<Record<string, string>> = Object.freeze({
  lead: "Lead",
  triage: "Triage",
  hunt: "Hunt",
  refuter: PW.second_opinion,
});

function modelOf(line: string): { role: string; model: string } {
  const m = /^([a-z_]+):\s*(.*)$/.exec(line);
  if (m === null) return { role: "", model: line };
  return { role: m[1] ?? "", model: m[2] ?? "" };
}

/** Why no second opinion is named: none is set up, one is set up and was not used here, or the settings are unread. */
function noSecondOpinion(roles: AgentsView["roles"] | undefined): string {
  if (roles === undefined) return PW.second_opinion_unknown;
  const set = roles.some((r) => r.role === "refuter" && r.model !== null);
  return set ? PW.second_opinion_unused : PW.second_opinion_none;
}

function workedPart(c: Case, roles?: AgentsView["roles"], demo = false): string {
  const a = c.agent;
  if (!a.investigated)
    return `<p class="muted-line">The agent has not investigated this case; everything here is from code alone.</p>`;
  const dropped = Object.entries(a.dropped)
    .map(([k, n]) => `${n} ${k.replace(/_/g, " ")}`)
    .join(", ");
  const models = a.models.map(modelOf);
  const second = models.find((m) => m.role === "refuter");
  const others = models
    .filter((m) => m.role !== "refuter")
    .map((m) => (m.role === "" ? m.model : `${MODEL_ROLE_WORDS[m.role] ?? m.role}: ${m.model}`))
    .join("; ");
  const lead = [
    PW.worked_facts(c.confidence.basis.statements_confirmed),
    second === undefined ? noSecondOpinion(roles) : PW.worked_refuted_none,
    PW.worked_dropped(a.dropped.unproven ?? 0),
  ].join(" ");
  const opinion =
    second === undefined
      ? escHtml(noSecondOpinion(roles))
      : `<span class="mono">${escHtml(second.model)}</span>. ${escHtml(PW.second_opinion_what)}${demo ? " Preview, not in this release." : ""}`;
  const technical = `<div class="worked-tech" id="more-worked"><h3>${escHtml(PW.worked_technical)}</h3><dl class="facts"><div class="worked-opinion"><dt>${escHtml(PW.second_opinion)}</dt><dd>${opinion}</dd></div><div class="worked-dropped"><dt>${escHtml(PW.claims_dropped)}</dt><dd>${escHtml(dropped === "" ? "none" : dropped)} (${escHtml(PW.claims_dropped_why)})</dd></div><div><dt>${escHtml(PW.agent_turns)}</dt><dd>${a.turns}</dd></div><div><dt>${escHtml(PW.models)}</dt><dd>${escHtml(others || "none")}${demo && others ? " (preview, not in this release)" : ""}</dd></div></dl></div>`;
  return `<p class="worked-lead">${escHtml(lead)}${demo ? " Preview, not in this release." : ""}</p><dl class="facts"><div><dt>Confidence</dt><dd>${confidenceWhy(c.confidence)}</dd></div></dl>${technical}`;
}

function evidenceIndex(c: Case): Map<string, number> {
  return new Map(c.evidence.map((e, i) => [e.id, i + 1]));
}

// Under the state bar: how long the case took to contain, counted from the first call Warden saw, in the words of
// the contain timeline (words/contain.ts).

const sentence = (clauses: readonly { text: string; link: string | null }[]): string => {
  const parts = clauses.map((c, i) => {
    const text = i === 0 ? c.text.charAt(0).toUpperCase() + c.text.slice(1) : c.text;
    return c.link === null ? escHtml(text) : `<a href="#${escHtml(c.link)}">${escHtml(text)}</a>`;
  });
  return parts.length === 0
    ? ""
    : `${parts.join("; ")}${/[.]$/.test(clauses[clauses.length - 1]?.text ?? "") ? "" : "."}`;
};

export function containStrip(state: ContainState, c: Pick<Case, "case_id" | "response">): string {
  if (state.kind === "none") return "";
  if (state.kind === "unread") {
    return !state.warning && c.response.contain_plan_id === null && c.response.secure_plan_id === null
      ? ""
      : `<section class="card cc-strip" id="contain" data-contain="unread"><p class="warn">${escHtml(state.warning ?? STRIP_WORDS.unread)}</p></section>`;
  }
  const note = state.warning ? `<p class="warn">${escHtml(state.warning)}</p>` : "";
  const mine = state.records.filter((r) => r.case_id === c.case_id);
  const real = mine.filter((r) => !r.drill);
  const r = state.warning
    ? real.find((row) => row.plan_id === c.response.contain_plan_id || row.plan_id === c.response.secure_plan_id)
    : (real.length > 0 ? real : mine)[0];
  if (r === undefined) return note;
  const strip = stripOf(r);
  const body = sentence(strip.clauses);
  return `<section class="card cc-strip" id="contain" data-contain="${r.contained.state}"><p class="strip-head"><strong>${escHtml(strip.headline)}</strong></p>${
    body === "" ? "" : `<p>${body}</p>`
  }${note}${strip.drill ? `<p class="muted">${escHtml(STRIP_WORDS.drill)}</p>` : ""}</section>`;
}

// On a contained case, one line from the first call to contained: the payoff, added up. The times come from the contain
// record Defend wrote for the plan when there is one (the verifier's marks, from times AWS recorded), and otherwise from
// the case's own timeline, the signed plan's record and when each lineage actor was contained. Never a fixed time.

const MS = (ms: number | null): string | null => (ms === null ? null : new Date(ms).toISOString());
const DENIED = /^(?:AccessDenied|AccessDeniedException|UnauthorizedOperation|Client\.UnauthorizedOperation)$/;

interface ClockTimes {
  readonly first: string | null;
  readonly opened: string | null;
  readonly plan: string | null;
  readonly signed: string;
  readonly contained: string;
  readonly from: "records" | "case";
}

function latest(xs: readonly (string | null)[]): string | null {
  if (xs.length === 0 || xs.some((x) => x === null)) return null;
  return (xs as string[]).reduce((a, b) => (Date.parse(b) > Date.parse(a) ? b : a));
}

function clockTimes(s: LiveSnapshot, c: Case, records: ContainState): ClockTimes | null {
  const plan = containPlanOf(s, c);
  if (records.kind === "ok") {
    const mine = records.records.filter(
      (r) => r.case_id === c.case_id && !r.drill && r.contained.state === "contained",
    );
    const exact = mine.find((x) => x.plan_id === plan?.plan_id);
    const r = exact ?? (records.warning ? undefined : mine[0]);
    const signed = MS(r?.marks.t6 ?? null);
    const contained = MS(r?.marks.t8 ?? null);
    if (r !== undefined && signed !== null && contained !== null) {
      return {
        first: MS(r.marks.t0),
        opened: MS(r.marks.t3),
        plan: MS(r.marks.t4),
        signed,
        contained,
        from: "records",
      };
    }
  }
  const signed = plan?.execution.signed_at ?? null;
  if (plan === null || signed === null) return null;
  const lin = new Set(lineageActors(c).map((a) => a.actor_id));
  const swarmLineage = (c.swarm?.nodes ?? []).filter((n) => lin.has(n.actor_id));
  const steps = plan.execution.steps;
  const contained =
    swarmLineage.length > 0
      ? latest(swarmLineage.map((n) => n.contained_at))
      : steps.length > 0 && steps.every((x) => x.status === "done")
        ? latest(steps.map((x) => x.finished_at))
        : null;
  if (contained === null) return null;
  const calls = c.evidence
    .filter((e) => e.source === "cloudtrail" && e.actor_ids.some((id) => lin.has(id)))
    .map((e) => e.at)
    .sort((a, b) => Date.parse(a) - Date.parse(b));
  const first = calls[0] ?? [...c.timeline].sort((a, b) => Date.parse(a.at) - Date.parse(b.at))[0]?.at ?? null;
  return { first, opened: c.opened_at, plan: plan.plan.created, signed, contained, from: "case" };
}

/** The attacker's calls refused since the signature: CloudTrail records of a lineage actor denied after it. */
function blockedSince(c: Case, signed: string): number {
  const lin = new Set(lineageActors(c).map((a) => a.actor_id));
  const from = Date.parse(signed);
  return c.evidence.filter(
    (e) =>
      e.source === "cloudtrail" &&
      Date.parse(e.at) >= from &&
      e.actor_ids.some((id) => lin.has(id)) &&
      e.fields.some((f) => f.field === "errorCode" && DENIED.test(f.value.estate)),
  ).length;
}

/** The attacker's calls that went through after `from`: CloudTrail records of a lineage actor with no error code. */
function succeededSince(c: Case, from: string): number {
  const lin = new Set(lineageActors(c).map((a) => a.actor_id));
  const at = Date.parse(from);
  return c.evidence.filter(
    (e) =>
      e.source === "cloudtrail" &&
      Date.parse(e.at) >= at &&
      e.actor_ids.some((id) => lin.has(id)) &&
      !e.fields.some((f) => f.field === "errorCode"),
  ).length;
}

/** The case clock, under the banner of a contained case: four steps, first call, case opened, signed, contained. */
export function caseClock(s: LiveSnapshot, c: Case, records: ContainState = { kind: "none" }): string {
  if (c.status !== "contained") return "";
  const t = clockTimes(s, c, records);
  if (t === null) return "";
  const hm = (iso: string) => escHtml(clockWords(iso).replace(" UTC", ""));
  const step = (word: string, iso: string | null, cls: string) =>
    iso === null
      ? ""
      : `<li class="clock-step ${cls}"><span class="clock-what">${escHtml(word)}</span> <time datetime="${escHtml(iso)}">${hm(iso)}</time></li>`;
  const after = Math.max(0, (Date.parse(t.contained) - Date.parse(t.signed)) / 1000);
  const steps = [
    step(PW.clock_first, t.first, "clock-first"),
    step(PW.clock_case, t.opened, "clock-case"),
    step(PW.clock_signed, t.signed, "clock-signed"),
    step(PW.clock_contained, t.contained, "clock-contained"),
  ].join("");
  const blocked = blockedSince(c, t.signed);
  const tail = `UTC; ${PW.clock_after_sign(durationWords(after))}.${blocked > 0 ? ` ${PW.clock_blocked(blocked)}` : ""}`;
  const source = t.from === "records" ? PW.clock_source_records : PW.clock_source_case;
  return `<section class="card cc-clock" id="case-clock" data-tour="result" data-clock-from="${t.from}" aria-label="${escHtml(PW.clock_label)}"><ol class="clock-steps">${steps}</ol><p class="cc-note">${escHtml(tail)} ${escHtml(source)}</p></section>`;
}

export function caseParts(
  s: LiveSnapshot,
  c: Case,
  response?: string,
  contain = "",
  records: ContainState = { kind: "none" },
  singles: readonly SingleHeld[] = [],
  past: readonly SinglePast[] = [],
  installed = false,
  ask = false,
): string {
  const nowMs = Date.parse(s.at);
  const index = evidenceIndex(c);
  // Every part of an active_attack or Blinded case carries that licence for the attack words; a suspected, contained or
  // closed case carries none, so nothing on its page can call it an attack.
  const lic = caseLicence(c);
  if (c.origin === "model-found") {
    return [
      partOf("headline", pageHeader(sentenceHtml(c.headline))),
      partOf("timeline", section("timeline", HW.events, timeline(c, index, nowMs))),
      partOf(
        "evidence",
        `${evidencePart(c, index)}<p><a href="/c/${c.case_id}?format=json">Download case (JSON)</a></p>`,
      ),
    ].join("");
  }
  const rulesOnly = installed && !s.agent.lanes?.length;
  const activity = activityPart(s, c, index, nowMs, singles, past, rulesOnly);
  const part = (name: string, body: string, extra = ""): string => partOf(name, body, `${lic}${extra}`);
  const firstFinding = c.findings.map(findingPath).find((href) => href !== null);
  const next =
    c.response.state !== "nothing_to_suggest" || c.status !== "suspected"
      ? ""
      : firstFinding === undefined
        ? '<p class="cc-note">Open the <a href="#timeline">case timeline</a> and compare the cited calls with CloudTrail in the affected account.</p>'
        : `<p class="cc-note"><a href="${firstFinding}">Open the related finding</a> to review its evidence and fix instructions.</p>`;
  const story = part(
    "narrative",
    section(
      "narrative",
      HW.what_happened,
      installed ? recordedNarrative(c, index) + (rulesOnly ? "" : narrative(s, c, index)) : narrative(s, c, index),
    ),
  );
  return [
    part("headline", headline(c, singles, ask, nowMs) + next),
    // What happened and what is still running, exposed and held comes first, in sight on a phone, never in a fold.
    part("bar", stateBar(s, c, records, singles)),
    // Always present so the live swap can fill it as soon as the case is contained.
    part("clock", caseClock(s, c, records)),
    part("contain", contain),
    installed ? story : "",
    part(
      "response",
      response === undefined
        ? section("response", "Response", responseSection(s, c, nowMs), " cc-response")
        : `<div class="card cc-section cc-response">${response}</div>`,
      ' data-tour="result"',
    ),
    part("lineage", lineagePart(settled(c))),
    `<div class="cc-grid"><div class="cc-col cc-main">${part("timeline", section("timeline", HW.events, timeline(c, index, nowMs)))}${part("gaps", section("gaps", "What we cannot see", gapsPart(c)))}</div><div class="cc-col cc-side">${[
      part("reach", reachPart(s, c, index, nowMs)),
      activity === "" ? "" : part("activity", section("activity", "What Warden did", activity)),
    ].join("")}</div></div>`,
    `<details class="fold" id="case-details"><summary>Case counts and background</summary>${part("details", `${twinLineHtml(s, c)}${createdLine(c)}${figures(s, c, singles)}${headDetails(s, c)}`)}</details>`,
    part("actors", section("actors", "Everything involved", actorsPart(s, c, nowMs, singles))),
    `<div class="cc-proof" data-tour="proof">${rulesOnly ? "" : `<details class="fold" id="case-reasoning"><summary>How this case was worked out</summary>${installed ? "" : story}${part("worked", section("worked", PW.worked_heading, workedPart(c, s.agents_view?.roles, !!s.label)))}</details>`}${part("evidence", evidencePart(c, index))}</div>`,
    `<details class="fold cc-foot-fold" id="more-foot"><summary>Details: related findings</summary>${part("findings", section("findings", "Related findings", findingsPart(c)))}</details>`,
  ].join("");
}

export { caseName, caseTitle };

export function caseBody(
  s: LiveSnapshot,
  c: Case,
  response?: string,
  contain = "",
  records: ContainState = { kind: "none" },
  singles: readonly SingleHeld[] = [],
  past: readonly SinglePast[] = [],
  installed = false,
  ask = false,
): string {
  return `<div class="cc cc-case" data-live-parts="/c/${c.case_id}/parts" data-version="${escHtml(s.version)}" data-now="${escHtml(s.at)}">${caseParts(s, c, response, contain, records, singles, past, installed, ask)}</div>`;
}

/** The case's short id: the first 8 hex, said in muted text after its name. */
export function caseCrumbRef(caseId: string): string {
  return caseId.slice(0, 8);
}

/** The breadcrumb: "Cases › A leaked CI key of ci-deploy-bot is being used to break in cbfca6f4", the id muted. */
export function caseCrumb(c: Case | null, caseId: string): string {
  const ref = `<span class="muted mono">${escHtml(caseCrumbRef(caseId))}</span>`;
  const name = c === null ? "" : `<span data-case-crumb-name>${sentenceHtml(caseHeadline(c))}</span> `;
  return `<a href="/cases">Cases</a><span class="sep">›</span>${name}${ref}`;
}

/**
 * The Cases page with no record of cases to read: before the first full scan has run, `waitWords` says so; after one has
 * finished, the record state says the scan's record has not arrived (live-state.ts); a failed read says that it failed.
 */
export function notRunningBody(
  unavailable: import("../words/failure-copy.js").FailureCopy | null,
  waitWords: string | null = null,
  finished: string | null = null,
): string {
  if (unavailable === null && waitWords !== null)
    return `<div class="card empty"><h2>${escHtml(START_WORDS.no_cases)}</h2><p>${escHtml(waitWords)}</p><p><a href="/runs">${escHtml(START_WORDS.see_scan)}</a></p></div>`;
  const state = missingRecordState(unavailable !== null, finished);
  const head = recordWord(state);
  return `<div class="card empty"><h2>${escHtml(head)}</h2><p>${escHtml(unavailable ?? recordSentence(state) ?? "")}</p><p><a href="/findings">Open Findings</a></p></div>`;
}

/** How much of what is in reach was touched: "1 thing in reach; not touched yet, only allowed." */
function reachWords(seen: number, rows: Case["blast_radius"]["jewels"]): string {
  const { confirmed, estimated } = reachSplit(rows);
  if (confirmed.length === 0 && estimated > 0) return REACH_WORDS.details_all(estimated);
  const more = estimated > 0 ? ` ${REACH_WORDS.details_more(estimated)}` : "";
  return `${confirmedWords(seen, confirmed.length)}${more}`;
}

function confirmedWords(seen: number, reach: number): string {
  if (reach === 0) return "Nothing sensitive is in reach.";
  const things = `${reach} ${reach === 1 ? "thing" : "things"} in reach`;
  if (seen === 0) return `${things}; not touched yet, only allowed.`;
  if (seen === reach) return `${things}; all actually touched.`;
  return `${things}; ${seen} actually touched, the rest only allowed so far.`;
}
