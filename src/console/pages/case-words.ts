import { escHtml } from "../../render/dashboard.js";
import { CASE_RECORD_AGE_MS, type LaneCycle } from "../model/case-freshness.js";
import { type CaseResponseFacts, caseResponseIn } from "../model/case-response.js";
import { type Case, type LiveSnapshot, type PlanView, sentenceText } from "../model/cases.js";
import { laneCycleOf, recordReadAt } from "../model/record-time.js";
import type { SingleHeld } from "../model/singles-held.js";
import { clockOnWords, spanWords } from "../now.js";
import { CASE_PAGE_WORDS as PW } from "../words/case-response.js";
import { caseHeadline, NOW_ATTACK_WORDS } from "../words/contain.js";
import { readFailures } from "../words/read-failures.js";
import { responseSummary } from "../words/response-summary.js";
import { CASE_READ_WORDS, CASE_STATUS_WORDS } from "../words/status.js";
import { dateTimeWords } from "../words/when.js";

// The words the Cases list and the case page share (A3.3): a case's status word, a severity with its reason and
// confidence, the response state in a sentence, and times.

export { type LiveRead, readLive, UNREAD_WORDS } from "../live-read.js";

import { attackLicence } from "../words/plain.js";

/** The status word for a case, with Blinded over it when a source that covered its actors went dark (A3.1). */
export function statusWord(c: Pick<Case, "status" | "phase">): string {
  if (c.phase === "blind" && c.status !== "closed") return CASE_STATUS_WORDS.blind;
  return CASE_STATUS_WORDS[c.status];
}

/**
 * The attack-word licence a case gives what draws it: an active_attack case, or a Blinded one (a source that covered
 * its actors went dark), as an attribute; nothing for any other case.
 */
export function caseLicence(c: Pick<Case, "status" | "phase">): string {
  if (c.status === "active_attack") return attackLicence("active_attack");
  if (c.phase === "blind" && c.status !== "closed") return attackLicence("blinded");
  return "";
}

/** The class a status gives its bar: closed list, so nothing a case carries becomes a class name. */
export function statusClass(c: Pick<Case, "status" | "phase">): string {
  if (c.phase === "blind" && c.status !== "closed") return "case-blind";
  return {
    active_attack: "case-attack",
    suspected: "case-suspected",
    contained: "case-contained",
    closed: "case-closed",
  }[c.status];
}

/**
 * The severity and confidence blocks are the one component in severity.ts (A3.3): the word, a short reason, and
 * High/Medium/Low at the top; the precise confidence and its basis in the Details (confidenceWhy).
 */
export { becauseHtml, confidenceHtml, confidenceWhy, severityHtml } from "./severity.js";

/**
 * "3 done, 1 undone, 2 stopped" for a signed plan with nothing left to run that a stop or an undo cut short; null while
 * a step is pending or running, or when every step simply finished.
 */
export function haltedWords(p: PlanView): string | null {
  const st = p.execution.steps;
  if (p.execution.signed_at === null || st.length === 0) return null;
  if (st.some((x) => x.status === "pending" || x.status === "running")) return null;
  const n = (k: string) => st.filter((x) => x.status === k).length;
  const undone = n("undone");
  const stopped = n("stopped");
  if (undone === 0 && stopped === 0) return null;
  return [`${n("done")} done`, undone > 0 ? `${undone} undone` : "", stopped > 0 ? `${stopped} stopped` : ""]
    .filter((x) => x !== "")
    .join(", ");
}

export function responseWords(s: LiveSnapshot, c: Case, facts: CaseResponseFacts = caseResponseIn(s, c)): string {
  if (facts.mode !== "defend" || facts.state !== "recorded") return responseSummary(facts);
  const plan = s.plans.find((p) => p.plan_id === c.response.contain_plan_id) ?? null;
  const running = (p: typeof plan) => {
    if (p === null) return "";
    const n = p.execution.steps.length;
    const done = p.execution.steps.filter((x) => x.status === "done").length;
    return `step ${Math.min(done + 1, n)} of ${n}`;
  };
  switch (c.response.state) {
    case "running": {
      const halt = plan === null ? null : haltedWords(plan);
      return halt === null ? `Signed: ${running(plan)} running` : `Signed; ${halt}: not everything is blocked`;
    }
    case "contained":
      return "Contained";
    case "secure_ready":
      return "Contained";
    case "secured":
      return "Contained and fixed";
    case "failed":
      return "A step failed: see the steps";
    default:
      return responseSummary(facts);
  }
}

/** 14:02:45 UTC */
export function clockWords(iso: string): string {
  const d = new Date(iso);
  if (!Number.isFinite(d.getTime())) return "an unknown time";
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} UTC`;
}

/** "12 s ago", "4 min ago", "3 h ago", "2 days ago", against the snapshot's own clock. */
export function agoWords(iso: string | null, nowMs: number): string {
  if (iso === null) return "never";
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return "an unknown time ago";
  const s = Math.max(0, Math.round((nowMs - t) / 1000));
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86_400) return `${Math.floor(s / 3600)} h ago`;
  const d = Math.floor(s / 86_400);
  return `${d} ${d === 1 ? "day" : "days"} ago`;
}

/** A time the client keeps current: the absolute time in the title, the relative words as text. */
export function agoHtml(iso: string | null, nowMs: number): string {
  if (iso === null) return "<span>never</span>";
  return `<time datetime="${escHtml(iso)}" data-ago title="${escHtml(clockWords(iso))}">${escHtml(agoWords(iso, nowMs))}</time>`;
}

/** The short case reference the pages print: k/ and the first 12 hex of its id. */
export function caseRef(caseId: string): string {
  return `k/${caseId.slice(0, 12)}`;
}

export const CASE_ID = /^[0-9a-f]{64}$/;

/** The case that absorbed `id` in a merge, or null. Only a validated case id ever reaches a Location. */
export function mergedInto(s: LiveSnapshot, id: string): string | null {
  if (!CASE_ID.test(id)) return null;
  const keeper = s.cases.find((c) => c.merged_from.includes(id));
  return keeper === undefined || !CASE_ID.test(keeper.case_id) ? null : keeper.case_id;
}

export function casePath(caseId: string): string {
  return CASE_ID.test(caseId) ? `/c/${caseId}` : "/cases";
}

/** Actors held by Defend. */
export const CONTAINED_STATES: ReadonlySet<string> = new Set(["held", "isolated", "disabled", "contained"]);

/** The lineage identity and workload actors: what the swarm and the "who" line count. */
export function lineageActors(c: Case): Case["actors"] {
  return c.actors.filter((a) => a.entry === "lineage" && a.role_in_case !== "infrastructure");
}

/**
 * Whether a single action's target is this actor: a role or user it blocks, with its sessions and keys, matched by
 * account and name, the only names a case shows.
 */
function blocksActor(x: SingleHeld, a: Case["actors"][number]): boolean {
  const m = /^(role|user)\/(?:.*\/)?([^/]+)$/.exec(x.origin.target);
  if (m === null || (a.kind !== "principal" && a.kind !== "session" && a.kind !== "access_key")) return false;
  if (x.origin.account !== null && a.account !== null && x.origin.account !== a.account) return false;
  const name = a.value.estate;
  return name === m[2] || (m[1] === "role" && name.startsWith(`${m[2]}/`));
}

/** A case's containment with the single actions in force planned from its findings. */
export interface CaseContained {
  readonly held: number;
  readonly total: number;
  readonly origins: number;
  readonly originKey: boolean;
  readonly children: number;
  readonly made: number;
  readonly tied: number;
  /** The lineage actors a single action blocks while the live record still has them active. */
  readonly blocked: ReadonlySet<string>;
  /** Each target a single action contains that is none of the case's actors, once per target, soonest end first. */
  readonly own: readonly SingleHeld[];
}

/**
 * How much of a case is contained: its lineage actors held, those a single action from its findings blocks, and each
 * other target it contains, counted as one more thing.
 */
export function caseContained(c: Case, singles: readonly SingleHeld[]): CaseContained {
  const lin = lineageActors(c);
  const blocked = new Set<string>();
  const own = new Map<string, SingleHeld>();
  for (const x of [...singles].sort((a, b) => a.ends_ms - b.ends_ms)) {
    const hit = lin.filter((a) => blocksActor(x, a));
    for (const a of hit) if (!CONTAINED_STATES.has(a.state)) blocked.add(a.actor_id);
    if (hit.length === 0 && !own.has(x.origin.target_key)) own.set(x.origin.target_key, x);
  }
  const held = lin.filter((a) => CONTAINED_STATES.has(a.state)).length + blocked.size + own.size;
  const origins = lin.filter((a) => a.role_in_case === "origin");
  return {
    held,
    total: lin.length + own.size,
    origins: origins.length,
    originKey: origins.every((a) => a.kind === "access_key"),
    children: lin.length - origins.length,
    made: lin.filter((a) => a.role_in_case === "child").length,
    tied: lin.filter((a) => a.role_in_case !== "origin" && a.role_in_case !== "child").length,
    blocked,
    own: [...own.values()],
  };
}

/** What a contained count is made of, in parts that add up to its total. */
export function containedOfWords(k: CaseContained): string {
  if (k.origins === 0) return PW.controls(k.total);
  return PW.contained_of(k.origins, k.originKey, k.made, k.tied, k.own.length);
}

/** "1 starting point, 7 things it created, 2 networks, 1 tool fingerprint" (A3.1 "who"; the case page's Details). */
export function whoWords(c: Case): string {
  const lin = lineageActors(c);
  const origin = lin.filter((a) => a.role_in_case === "origin").length;
  const children = lin.filter((a) => a.role_in_case !== "origin").length;
  const nets = c.actors.filter((a) => a.kind === "source_ip").length;
  const tools = c.actors.filter((a) => a.kind === "user_agent").length;
  const linked = c.actors.filter((a) => a.entry === "linked").length;
  const made = lin.filter((a) => a.role_in_case === "child").length;
  const parts = [
    `${origin} ${origin === 1 ? "starting point" : "starting points"}`,
    made > 0 ? `${made} ${origin === 1 ? "it" : "they"} made` : null,
    children > made ? `${children - made} more AWS's records tie to ${origin === 1 ? "it" : "them"}` : null,
    nets > 0 ? `${nets} ${nets === 1 ? "network" : "networks"}` : null,
    tools > 0 ? `${tools} ${tools === 1 ? "tool fingerprint" : "tool fingerprints"}` : null,
    linked > 0 ? `${linked} linked by behavior` : null,
  ];
  return parts.filter((p) => p !== null).join(", ");
}

/** The browser tab and breadcrumb use the visible headline's text. */
export function caseTitle(c: Pick<Case, "headline" | "status" | "actors"> & Partial<Pick<Case, "evidence">>): string {
  return sentenceText(caseHeadline(c)).trim();
}

const CRUMB_MAX = 56;

/** The short case name accepted by record lookup. */
export function caseName(c: Pick<Case, "headline" | "status" | "actors"> & Partial<Pick<Case, "evidence">>): string {
  const t = sentenceText(caseHeadline(c)).replace(/\s+/g, " ").trim().split(/;\s/)[0] ?? "";
  if (t.length <= CRUMB_MAX) return t.replace(/[\s,.;:…]+$/, "");
  const cut = t.slice(0, CRUMB_MAX);
  const space = cut.lastIndexOf(" ");
  return `${(space > CRUMB_MAX / 2 ? cut.slice(0, space) : cut).replace(/[\s,.;:]+$/, "")}…`;
}

export function attackSince(c: Pick<Case, "status" | "active_since">): string | null {
  return c.status === "active_attack" && c.active_since !== undefined ? c.active_since : null;
}

/** "since 12:20 UTC, for 49 min (the case was opened 10:27 UTC as suspected)"; else the case's own age. */
export function attackAgeHtml(
  c: Pick<Case, "status" | "active_since" | "opened_at">,
  nowMs: number,
  span: (iso: string, nowMs: number) => string = (iso, n) => escHtml(spanWords(n - Date.parse(iso))),
): string {
  const at0 = attackSince(c);
  // A start past the page's clock is no start the record vouches for.
  const since = at0 === null || Date.parse(at0) > nowMs ? null : at0;
  if (since === null) return `${escHtml(NOW_ATTACK_WORDS.open_for)} ${span(c.opened_at, nowMs)}`;
  const at = (iso: string) => clockOnWords(Date.parse(iso), nowMs);
  const before =
    Date.parse(since) - Date.parse(c.opened_at) >= 60_000
      ? ` ${escHtml(NOW_ATTACK_WORDS.opened_suspected(at(c.opened_at)))}`
      : "";
  return `${escHtml(NOW_ATTACK_WORDS.since(at(since)))} ${span(since, nowMs)}${before}`;
}

/** When a case last changed: its newest timeline record, or its opening. A check that only reads it moves neither. */
export function lastChanged(c: Pick<Case, "opened_at" | "timeline">): string {
  return c.timeline.reduce((m, t) => (Date.parse(t.at) > Date.parse(m) ? t.at : m), c.opened_at);
}

/**
 * The live line's clock and dot: "Live <now>", or, for a record older than the change checks' interval, the clock with
 * no live dot and when the record was read beside it.
 */
export function laneCycleWords(cycle: LaneCycle): string {
  const W = CASE_READ_WORDS;
  switch (cycle.kind) {
    case "unread":
      return cycle.warning ? `${readFailures.eventStatus()} ${cycle.warning}` : readFailures.eventStatus();
    case "stalled":
      return W.stalled(clockWords(cycle.at));
    case "behind":
      return W.behind(clockWords(cycle.at));
    case "observed":
      return W.live;
  }
}

/** A recent lane cycle can establish that the reader ran, independently of the age of the case record. */
function caseRecordStale(s: LiveSnapshot): boolean {
  const age = Date.parse(s.at) - Date.parse(recordReadAt(s));
  return !(age >= 0 && age < CASE_RECORD_AGE_MS);
}

export function caseFreshnessBanner(s: LiveSnapshot): string {
  const at = recordReadAt(s);
  const now = Date.parse(s.at);
  if (!caseRecordStale(s)) return "";
  return `<p class="banner" role="status"><strong>${CASE_READ_WORDS.stale}</strong> · Case record read ${escHtml(clockWords(at))} (${escHtml(agoWords(at, now))}). <a href="/install#health">Check health</a></p>`;
}

export function liveClockHtml(s: LiveSnapshot, includeRecordRead = true): string {
  const lane = laneCycleOf(s);
  const read = recordReadAt(s);
  // Hours and minutes, as in the header: a clock that counts seconds takes the eye from the case.
  const clock = `<span class="live-clock" data-live-clock>${escHtml(clockWords(s.at).replace(/:\d\d UTC$/, " UTC"))}</span>`;
  if (lane !== undefined && lane.kind !== "observed") {
    const rec = includeRecordRead
      ? `<span class="sep" aria-hidden="true"> · </span><span class="record-read">Case record from ${escHtml(clockWords(read))} (${escHtml(agoWords(read, Date.parse(s.at)))}).</span>`
      : "";
    return `${clock}<span class="sep" aria-hidden="true"> · </span><span>${escHtml(laneCycleWords(lane))}</span>${rec}`;
  }
  const observed =
    lane?.kind === "observed"
      ? `<span class="sep" aria-hidden="true"> · </span><span>Last cycle ${escHtml(dateTimeWords(Date.parse(lane.at)))}</span>`
      : "";
  if (!caseRecordStale(s)) {
    return `<span class="live-dot" aria-hidden="true"></span><span>${CASE_READ_WORDS.live}</span> ${clock}${observed}`;
  }
  if (!includeRecordRead) return `${clock}${observed}`;
  return `${clock}<span class="sep" aria-hidden="true"> · </span><span class="record-read">record read ${escHtml(clockWords(read).replace(/:\d\d UTC$/, " UTC"))}, ${escHtml(agoWords(read, Date.parse(s.at)))}</span>${observed}`;
}

/**
 * The line that tells a case from another listed case with the same title: when it opened and its short id, both the
 * record's own, so the line never changes as the list around it does. Null when no other listed case shares its title;
 * the title itself is never changed.
 */
export function twinLine(s: Pick<LiveSnapshot, "cases">, c: Case): string | null {
  const title = sentenceText(caseHeadline(c));
  if (!s.cases.some((x) => x.case_id !== c.case_id && sentenceText(caseHeadline(x)) === title)) return null;
  const lineage = lineageActors(c);
  const origin =
    lineage.find((a) => a.role_in_case === "origin" && a.kind === "principal") ??
    lineage.find((a) => a.role_in_case === "origin");
  const actor =
    origin === undefined
      ? "Starting identity unknown"
      : `${origin.what} ${sentenceText([origin.value])}${origin.account === null ? "" : ` in account ${origin.account}`}`;
  return `Opened ${dateTimeWords(Date.parse(c.opened_at))} · ${actor} · case ${c.case_id.slice(0, 8)}`;
}

/** The twin line as markup, or "" for a case with a title of its own. */
export function twinLineHtml(s: Pick<LiveSnapshot, "cases">, c: Case): string {
  const line = twinLine(s, c);
  return line === null ? "" : `<p class="case-twin muted">${escHtml(line)}</p>`;
}
