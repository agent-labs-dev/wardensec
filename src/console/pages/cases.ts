import { escHtml } from "../../render/dashboard.js";
import { fmtInt } from "../../render/layouts.js";
import { agentFacts, agentStateWords } from "../agent-state.js";
import type { ObservedDefend } from "../defend-deployment.js";
import { type Case, investigatingCases, type LiveSnapshot, sentenceHtml } from "../model/cases.js";
import type { LiveAudit } from "../model/live-audit.js";
import { NO_CASE_WORDS } from "../model/live-state.js";
import { type SinglesTaken, singlesWeek as singlesWeekOf } from "../model/singles.js";
import { type SingleHeld, singlesFrom } from "../model/singles-held.js";
import { caseOrder, leftForYou } from "../now.js";
import { CASE_PAGE_WORDS as PW } from "../words/case-response.js";
import { caseHeadline } from "../words/contain.js";
import { DEFEND_PAGE_WORDS, SINGLE_HELD_WORDS } from "../words/defend-page.js";
import { auditStatusHtml } from "../words/live-audit.js";
import { attackLicence } from "../words/plain.js";
import { REACH_WORDS, reachSplit } from "../words/reach.js";
import { notRunningBody } from "./case.js";
import {
  agoHtml,
  agoWords,
  attackAgeHtml,
  attackSince,
  becauseHtml,
  caseContained,
  caseFreshnessBanner,
  casePath,
  containedOfWords,
  lastChanged,
  liveClockHtml,
  responseWords,
  severityHtml,
  statusClass,
  statusWord,
  twinLineHtml,
  whoWords,
} from "./case-words.js";

const WEEK_MS = 7 * 86_400_000;

export interface CaseGroups {
  active: Case[];
  suspected: Case[];
  contained: Case[];
  earlierContained: Case[];
  closed: Case[];
}

export function groupCases(s: LiveSnapshot): CaseGroups {
  const nowMs = Date.parse(s.at);
  const investigating = investigatingCases(s);
  const contained: Case[] = [];
  const earlierContained: Case[] = [];
  const of = (st: Case["status"], cases = s.cases) => cases.filter((c) => c.status === st).sort(caseOrder);
  for (const c of of("contained")) {
    const group = nowMs - Date.parse(c.updated_at) <= WEEK_MS ? contained : earlierContained;
    group.push(c);
  }
  return {
    active: of("active_attack", investigating),
    suspected: of("suspected", investigating),
    contained,
    earlierContained,
    closed: of("closed"),
  };
}

/**
 * a contained case says what is left for a person until a keeper closes it, counted as Now and the case count
 * it: "Contained, 3 things left for you".
 */
function rowStatus(s: LiveSnapshot, c: Case): string {
  const n = c.status === "contained" ? leftForYou(s, [c]) : 0;
  if (n === 0) return statusWord(c);
  return `${statusWord(c)}, ${n} ${n === 1 ? "thing" : "things"} left for you`;
}

function row(s: LiveSnapshot, c: Case, singles: readonly SingleHeld[], deployment: ObservedDefend | null): string {
  const nowMs = Date.parse(s.at);
  // Counted as the case page counts it: its actors held, and what a single action from its findings contains.
  const k = caseContained(c, singlesFrom(singles, c.findings));
  const split = reachSplit(c.blast_radius.jewels);
  const top = split.confirmed[0];
  const more = REACH_WORDS.more(Math.max(0, split.confirmed.length - 1), top === undefined ? 0 : split.estimated);
  const reach =
    c.blast_radius.jewels.length === 0
      ? `<span class="muted">${c.blast_radius.complete ? "Nothing sensitive" : escHtml(REACH_WORDS.not_checked)}</span>`
      : `${top === undefined ? escHtml(REACH_WORDS.short(split.kinds)) : sentenceHtml(top.how).replace(/\.$/, "")}${more === "" ? "" : ` <span class="muted">${escHtml(more)}</span>`}`;
  const growing = c.swarm?.still_growing === true ? ` · <span class="growing">still growing</span>` : "";
  const of = `: ${escHtml(containedOfWords(k))}`;
  const since = attackSince(c);
  const age = since === null ? "" : `<span class="case-age">${attackAgeHtml(c, nowMs)}</span>`;
  const linked = c.severity.finding !== undefined;
  const why = linked ? `<p class="case-sev-why">${becauseHtml(c.severity)}</p>` : "";
  const noResponse = c.response.contain_plan_id === null && c.response.secure_plan_id === null;
  const response =
    deployment !== null && deployment.kind !== "active" && noResponse && c.status !== "closed"
      ? deployment.words
      : responseWords(s, c);
  // The row is one link to the case page, where the case reference, who in counts and the confidence's basis are.
  return `<li class="case-row ${statusClass(c)}" data-k="${c.case_id}" data-s="${escHtml(lastChanged(c))}"><a class="case-link" href="${casePath(c.case_id)}"><div class="case-row-top"><span class="case-status">${escHtml(rowStatus(s, c))}</span>${age}${severityHtml(c.severity, { inline: true, noReason: linked })}<span class="case-ref">updated ${agoHtml(lastChanged(c), nowMs)}</span></div><p class="case-headline">${sentenceHtml(caseHeadline(c))}</p>${twinLineHtml(s, c)}<dl class="case-facts"><div><dt>Who</dt><dd>${escHtml(whoWords(c))}</dd></div><div><dt>Contained</dt><dd>${k.held} of ${k.total}${of}${growing}. <span class="muted">${escHtml(PW.not_counted)}</span></dd></div><div><dt>Can reach</dt><dd>${reach}</dd></div><div><dt>Response</dt><dd>${escHtml(response)}</dd></div></dl></a>${why}</li>`;
}

function group(
  s: LiveSnapshot,
  title: string,
  list: readonly Case[],
  empty: string,
  licence: string,
  singles: readonly SingleHeld[],
  deployment: ObservedDefend | null,
): string {
  const body =
    list.length === 0
      ? `<p class="muted-line">${escHtml(empty)}</p>`
      : `<ol class="case-list">${list.map((c) => row(s, c, singles, deployment)).join("")}</ol>`;
  return `<section class="case-group"${licence}><h2>${escHtml(title)} <span class="count">${list.length}</span></h2>${body}</section>`;
}

/** The counts line under the title: code counts, never "safe". The attack word only when an attack is in progress. */
function countsLine(g: CaseGroups, singles: SinglesWeek): string {
  const n = (k: number, one: string, many: string) => `${k} ${k === 1 ? one : many}`;
  const parts = [
    g.active.length === 0 ? "nothing in progress" : n(g.active.length, "attack in progress", "attacks in progress"),
    n(g.suspected.length, "suspected", "suspected"),
    // A single action contains one target and no case: counted beside the cases, never as one, and the cases' count
    // says it counts cases while it stands beside it.
    took(singles) ? SINGLE_HELD_WORDS.cases_counted(g.contained.length) : `${g.contained.length} contained this week`,
    ...(took(singles) ? [DEFEND_PAGE_WORDS.cases_singles(singles.n, singles.complete)] : []),
  ];
  return parts.join(" · ");
}

/** The single actions that took effect in the last 7 days, or null when Defend's record was not read. */
type SinglesWeek = { readonly n: number; readonly complete: boolean } | null;

const took = (x: SinglesWeek): x is NonNullable<SinglesWeek> => x !== null && x.n > 0;

/** The week's single actions from Defend's read, on the same window as the contained cases. */
export function singlesWeek(x: SinglesTaken | null, nowMs: number): SinglesWeek {
  return x === null ? null : singlesWeekOf(x, nowMs);
}

/**
 * Every live part of the Cases list. `singles`: the week's single actions that took effect; `held`: those in force now,
 * which each case's Contained counts as its page does.
 */
export function casesParts(
  s: LiveSnapshot,
  singles: SinglesWeek = null,
  held: readonly SingleHeld[] = [],
  installed = false,
  audit?: LiveAudit,
  deployment: ObservedDefend | null = null,
  candidates = 0,
): string {
  const g = groupCases(s);
  const nowMs = Date.parse(s.at);
  // The attack words stand only beside an active_attack case: the counts line and the first group carry them, licensed,
  // only while one is in progress.
  const licence = g.active.length > 0 ? attackLicence("active_attack") : "";
  const staleBanner = caseFreshnessBanner(s);
  const sep = '<span class="sep" aria-hidden="true"> · </span>';
  const liveClock = liveClockHtml(s, staleBanner === "");
  const clock =
    audit === undefined
      ? `<p class="cases-live">${liveClock}${sep}<span>last event <span data-live-ago data-at="${escHtml(s.now.last_event_at ?? "")}">${escHtml(agoWords(s.now.last_event_at, nowMs))}</span></span></p>`
      : `<p class="cases-live">${liveClock}${sep}<span>${auditStatusHtml(audit)}</span></p>`;
  const header = `<div class="cases-head">${clock}<p class="lede" data-part-text="counts"${licence}>${escHtml(countsLine(g, singles))}</p></div>`;
  const none = s.cases.length === 0 && !s.advisory_cases?.length;
  const groups = none
    ? noCaseHtml(singles, candidates)
    : [
        g.active.length > 0
          ? group(s, "Attacks in progress", g.active, "", licence, held, deployment)
          : group(s, "In progress", g.active, "Nothing in progress.", "", held, deployment),
        group(s, "Suspected", g.suspected, "No suspected case.", "", held, deployment),
        group(
          s,
          "Contained this week",
          g.contained,
          took(singles)
            ? SINGLE_HELD_WORDS.cases_none(singles.n, singles.complete)
            : "Nothing was contained this week.",
          "",
          held,
          deployment,
        ),
        g.earlierContained.length === 0
          ? ""
          : group(s, "Earlier contained", g.earlierContained, "", "", held, deployment),
        group(s, "Closed", g.closed, "No closed case.", "", held, deployment),
      ].join("");
  const advisory = (s.advisory_cases ?? [])
    .map(
      (c) =>
        `<li class="case-row"><a class="case-link" href="${casePath(c.case_id)}"><span class="case-ref">${c.case_id.slice(0, 8)}</span><p class="case-headline">${sentenceHtml(c.headline)}</p></a></li>`,
    )
    .join("");
  const advisoryGroup = advisory === "" ? "" : `<section><h2>Model-found cases</h2><ul>${advisory}</ul></section>`;
  const head = none ? (clock === "" ? "" : `<div class="cases-head">${clock}</div>`) : header;
  // A3.4: every page carries the agent state line; a degraded state says what the list lacks and why.
  const state = agentStateWords("cases", s.agent.state, agentFacts(s));
  const note =
    (installed && !s.agent.lanes?.length) || state === null
      ? ""
      : `<p class="muted-line agent-state" data-agent-state="${escHtml(s.agent.state)}">${escHtml(state)}</p>`;
  return `<div data-part="head">${staleBanner}<div class="page-title"><h1>Cases</h1></div>${head}${note}</div><div data-part="list">${groups}${advisoryGroup}</div>`;
}

/** A record of cases that holds none: one designed state, not four empty groups. */
function noCaseHtml(singles: SinglesWeek, candidates = 0): string {
  const W = NO_CASE_WORDS;
  const single = took(singles) ? `<p>${escHtml(SINGLE_HELD_WORDS.cases_none(singles.n, singles.complete))}</p>` : "";
  const cand =
    candidates > 0 ? `<p data-case-candidates>${escHtml(W.candidates(fmtInt(candidates), candidates === 1))}</p>` : "";
  return `<section class="card empty cases-empty"><h2>${escHtml(W.head)}</h2>${cand}<p>${escHtml(W.what)}</p>${single}<p>${escHtml(W.meanwhile)}</p><p class="button-row"><a class="control primary" href="/findings">Open Findings</a></p><p class="muted">${escHtml(W.mail)}</p></section>`;
}

export function casesBody(
  s: LiveSnapshot,
  singles: SinglesWeek = null,
  held: readonly SingleHeld[] = [],
  installed = false,
  audit?: LiveAudit,
  deployment: ObservedDefend | null = null,
  candidates = 0,
): string {
  // The scenario label is drawn once, in the page head, by the shell.
  return `<div class="cc cc-cases" data-live-parts="/cases/parts" data-version="${escHtml(s.version)}" data-now="${escHtml(s.at)}">${casesParts(s, singles, held, installed, audit, deployment, candidates)}</div>`;
}

export { notRunningBody };
