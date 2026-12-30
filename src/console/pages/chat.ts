import { sha256Hex } from "../../model/primitives.js";
import { errorInfo } from "../../obs/errors.js";
import { escHtml } from "../../render/dashboard.js";
import { planLabel } from "../../verifier/plan/challenge.js";
import { chatSignControlHtml, proposalsHtml } from "../chat-plan.js";
import { displayReadOwner } from "../display-reads.js";
import { readLive, UNREAD_WORDS } from "../live-read.js";
import {
  type Case,
  CHAT_INTENTS,
  type ChatAnswer,
  ChatAnswer as ChatAnswerSchema,
  type ChatIntent,
  type ChatTurn,
  type LiveSnapshot,
  PLAN_STEP_STATUSES,
  type PlanStepStatus,
  type PlanView,
  sentenceHtml,
} from "../model/cases.js";
import { CHAT_STATE_WORDS } from "../model/live-state.js";
import { readCauseOf } from "../model/read-model.js";
import { type AliasOf, planBlocks, type StepBlock } from "../plan/words.js";
import type { ConsoleRole, RequestContext } from "../types.js";
import { CHAT_PLAN_WORDS } from "../words/chat-plan.js";
import {
  CODE_CHAT_DESCRIPTION,
  CODE_CHAT_PROMPTS,
  CODE_CHAT_UNAVAILABLE,
  caseQuestion,
  EXAMPLES,
  ID_QUESTIONS,
  LOOKUP_WORDS,
  W as RECORD_WORDS,
} from "../words/code-chat.js";
import { DETECT_TO_PLAN_PROMISE_S } from "../words/contain.js";
import { PLAN_CHECK_WORDS } from "../words/plan-check.js";
import { readFailures } from "../words/read-failures.js";
import { START_WORDS } from "../words/start.js";
import { advisoryChatAnswer, advisoryChatUnavailable, advisoryQuestionId } from "./vuln-advisory.js";

// The chat: a panel docked on Now and the full /chat page, where a keeper asks in plain words and, when the answer is
// an intercept or a patch, signs the plan the case already has from the same place.

export const CHAT_FORM = "chat";
/** A question is at most this long (ChatTurn.question). */
export const MAX_QUESTION = 1000;
/** The chat's intent token lives this long, and each answer renews it: a panel left open through a meeting still asks. */
export const CHAT_INTENT_TTL_MS = 4 * 3600 * 1000;
/** Per signed-in person: at most this many questions in any rolling minute. */
export const CHAT_RATE = { perMinute: 10, windowMs: 60_000 } as const;
/** Per signed-in person: the turns this console holds, newest last. Memory only: a restart forgets the conversation. */
export const CHAT_HISTORY = 20;
export const CHAT_TIMEOUT_MS = 20_000;
const MAX_SESSIONS = 500;

/** The starter questions while a case is open: what is happening, and what to stop or close. */
export const SUGGESTED_PROMPTS = [
  "What is happening?",
  "Block them",
  "Patch the hole",
  "What changed in the last hour?",
] as const;

/** The starter questions with no open case: nothing to stop, so nothing offers to. */
export const CALM_PROMPTS = ["What should I fix first?", "What changed today?"] as const;

/** The starter questions while a case is open and Defend is not on: no plan can be signed, so nothing offers to stop. */
export const CASE_PROMPTS = ["What is happening?", "What changed in the last hour?"] as const;

const openCases = (s: LiveSnapshot | null): Case[] =>
  (s?.cases ?? []).filter((c) => c.status === "active_attack" || c.status === "suspected");

/** What the chat offers: to stop something only while a case is open and Defend is on to sign the plan. */
type ChatOffer = "calm" | "case" | "stop";

function offerOf(s: LiveSnapshot | null, defendOn: boolean | undefined): ChatOffer {
  if (openCases(s).length === 0) return "calm";
  return defendOn === true ? "stop" : "case";
}

/** An open case has a response plan drafted: the chat can show it ready to sign (Defend drafts plans only when on). */
function planOffered(s: LiveSnapshot | null): boolean {
  const ids = new Set(openCases(s).flatMap((c) => [c.response.contain_plan_id, c.response.secure_plan_id]));
  return (s?.plans ?? []).some((p) => ids.has(p.plan_id) && p.execution.state === "drafted");
}

export const CHAT_PLACEHOLDER = "Ask Warden, or tell it what to stop";
/** The input's hint with no open case, when there is nothing to stop. */
export const CALM_PLACEHOLDER = "Ask Warden about your accounts";
/** The input's hint while a case is open and Defend is not on to sign a plan that stops it. */
export const CASE_PLACEHOLDER = "Ask Warden what is happening";

const PROMPTS: Record<ChatOffer, readonly string[]> = {
  calm: CALM_PROMPTS,
  case: CASE_PROMPTS,
  stop: SUGGESTED_PROMPTS,
};
const PLACEHOLDERS: Record<ChatOffer, string> = {
  calm: CALM_PLACEHOLDER,
  case: CASE_PLACEHOLDER,
  stop: CHAT_PLACEHOLDER,
};
const LEDES: Record<ChatOffer, string> = {
  calm: CHAT_PLAN_WORDS.lede_calm,
  case: CHAT_PLAN_WORDS.lede_case,
  stop: CHAT_PLAN_WORDS.lede_stop,
};

/** Installed chat answers record questions independently of the scanner's signed model roles. */
export const RECORDS_TITLE = "Record questions";

/** The page's name where it is read: Chat where an agent can answer, the record questions an installed scanner asks. */
export function chatTitle(ctx: Pick<RequestContext, "deps">): string {
  return ctx.deps.config.installedScanner ? RECORDS_TITLE : "Chat";
}

export const CHAT_NOT_RUNNING = "This console has no chat service, so it cannot answer or draft anything.";

/** The dock of an install whose first scan has not run, and of one whose live record is missing while scans run. */
export const CHAT_DOCK_FIRST_SCAN = "Chat opens once the first scan has finished.";
export const CHAT_DOCK_OFF = CHAT_STATE_WORDS.no_record;

export const CHAT_VIEWER_WORDS =
  "You can read what the agent answered here. Only an approver can ask it, or sign its plans.";

interface Said {
  turn: ChatTurn;
  status: string;
}
function keep<T>(map: Map<string, T>, key: string, value: T) {
  if (!map.has(key) && map.size >= MAX_SESSIONS) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, value);
}

export class ChatSessions {
  private readonly history = new Map<string, Said[]>();
  private readonly asked = new Map<string, number[]>();

  turns(key: string): readonly ChatTurn[] {
    return this.said(key).map((t) => t.turn);
  }
  said(key: string): readonly Said[] {
    return this.history.get(key) ?? [];
  }

  admit(key: string, nowMs: number): boolean {
    const times = (this.asked.get(key) ?? []).filter((t) => nowMs - t < CHAT_RATE.windowMs);
    if (times.length >= CHAT_RATE.perMinute) return false;
    keep(this.asked, key, [...times, nowMs]);
    return true;
  }
  record(key: string, turn: ChatTurn, status: string): void {
    keep(this.history, key, [...this.said(key), { turn, status }].slice(-CHAT_HISTORY));
  }
}

const SESSIONS = new WeakMap<object, ChatSessions>();

export function chatSessions(deps: object): ChatSessions {
  const owner = displayReadOwner(deps);
  let s = SESSIONS.get(owner);
  if (s === undefined) {
    s = new ChatSessions();
    SESSIONS.set(owner, s);
  }
  return s;
}

export { readLive };

const STATUS_RANK: Readonly<Record<Case["status"], number>> = {
  active_attack: 0,
  suspected: 1,
  contained: 2,
  closed: 3,
};

export function caseFor(s: LiveSnapshot, asked: string | null): Case | null {
  if (asked !== null) {
    const found = s.cases.find((c) => c.case_id === asked);
    if (found !== undefined) return found;
  }
  return [...s.cases].sort((a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status])[0] ?? null;
}

const INTENT_WORDS: Readonly<Record<ChatIntent, string>> = {
  explain: "explain what is happening",
  intercept: "stop the attacker (intercept)",
  patch: "close the hole (patch)",
  status: "report where things stand",
};

export const PLAN_STATE_WORDS: Readonly<Record<PlanView["execution"]["state"], string>> = {
  drafted: "Ready to sign",
  signed: "Signed, starting",
  running: "Running",
  done: "Done",
  partly_failed: "Partly failed",
  // stop: the keeper stopped the steps that had not started.
  stopped: "Stopped",
  expired: "Expired",
  superseded: "Replaced by a newer draft",
};

export const STEP_STATUS_WORDS: Readonly<Record<PlanStepStatus, string>> = {
  pending: "waiting",
  running: "running",
  done: "done",
  failed: "failed",
  undone: "undone",
  stopped: "stopped",
};

const STAGE_WORDS: Readonly<Record<PlanView["stage"], string>> = {
  contain: "Plan to stop the attack",
  secure: "Fix for how they got in",
};

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
const clock = (iso: string) => `${iso.slice(11, 19)} UTC`;

/** The status line: what the console handed the responder and what came back, counted by code. */
export function statusLine(input: {
  snapshot: LiveSnapshot;
  caseOf: Case | null;
  answer: ChatAnswer;
  plan: PlanView | null;
  ms: number;
}): string {
  const { snapshot: s, caseOf: c, answer, plan, ms } = input;
  const actors = c === null ? 0 : c.actors.filter((a) => a.role_in_case !== "infrastructure").length;
  const read =
    c === null
      ? `Read the live record at ${clock(s.at)}: no open case, ${plural(s.posture.length, "posture story", "posture stories")}`
      : `Read the live record at ${clock(s.at)}: 1 case, ${plural(actors, "actor", "actors")}, ${plural(c.timeline.length, "event", "events")}, ${plural(s.plans.filter((p) => p.case_id === c.case_id && p.execution.state !== "superseded").length, "plan", "plans")}`;
  const parts = [read, `took your words as: ${INTENT_WORDS[answer.intent]}`];
  if (plan !== null) {
    parts.push(
      `found the case's ${STAGE_WORDS[plan.stage].toLowerCase()}, ${plural(plan.plan.steps.length, "step", "steps")}, ${PLAN_STATE_WORDS[plan.execution.state].toLowerCase()}`,
    );
  } else if (answer.intent === "intercept" || answer.intent === "patch") {
    parts.push("drafted nothing");
  }
  parts.push(`cited ${plural(answer.cited.length, "record", "records")}`);
  if (answer.could_not_check.length > 0) parts.push(`${answer.could_not_check.length} could not be checked`);
  parts.push(`answered in ${ms} ms`);
  return `${parts.join(" · ")}.`;
}

/** The case page's anchor for one cited record (the case page anchors `ev/<id>` as `#ev-<id>`). */
export function evidenceHref(caseId: string, evidenceId: string): string | null {
  if (!/^[0-9a-f]{64}$/.test(caseId)) return null;
  const m = /^ev\/([A-Za-z0-9_-]{1,64})$/.exec(evidenceId);
  return m === null ? null : `/c/${caseId}#ev-${m[1]}`;
}

function citesHtml(s: LiveSnapshot | null, turnCase: string | null, cited: readonly string[]): string {
  if (cited.length === 0) return "";
  const links = [...new Set(cited)].map((id) => {
    const owner = s?.cases.find((c) => c.evidence.some((e) => e.id === id))?.case_id ?? turnCase;
    const href = owner === null ? null : evidenceHref(owner, id);
    return href === null
      ? `<code>${escHtml(id)}</code>`
      : `<a class="cite" href="${escHtml(href)}"><code>${escHtml(id)}</code></a>`;
  });
  return `<p class="chat-cites"><span class="label">Records it read</span> ${links.join(" ")}</p>`;
}

const NO_ALIAS: AliasOf = () => undefined;

/**
 * One step as the chat draws it: the plan page's reading layer (plan/words.ts planBlocks), so the chat, the plan page,
 * the case and the signer name the same step the same way. The signed words stay on the plan page.
 */
function stepWords(b: StepBlock | undefined, n: number): { verb: string; target: string; subs: string[] } {
  if (b === undefined) return { verb: `Step ${n}`, target: "", subs: [] };
  return { verb: b.verb, target: b.target, subs: [b.does, ...b.notes, `For ${b.box}, then it ends by itself.`] };
}

/**
 * The sign control as the chat draws it (chat-plan.ts): the one primary link to the plan's own page, the same link and
 * the same six seal words of the same plan_hash as the case page's Response section. Only for an operator, only while
 * the plan is an unexpired draft.
 */
export function signControlHtml(ctx: Pick<RequestContext, "now" | "role">, p: PlanView): string {
  return chatSignControlHtml(ctx.role, p, ctx.now.getTime());
}

function stepClass(status: string): string {
  return (PLAN_STEP_STATUSES as readonly string[]).includes(status) ? `step step-${status}` : "step";
}

export function planBlockHtml(
  ctx: Pick<RequestContext, "deps" | "identity" | "now" | "role" | "narrativeOff">,
  p: PlanView,
  note: string | null = null,
  aliasOf: AliasOf = NO_ALIAS,
): string {
  const runs = new Map(p.execution.steps.map((r) => [r.n, r]));
  const blocks = planBlocks(p.plan, aliasOf);
  const byN = new Map(blocks.steps.map((b) => [b.n, b]));
  const steps = p.plan.steps
    .map((step) => {
      const run = runs.get(step.n);
      const status: PlanStepStatus = run?.status ?? "pending";
      const w = stepWords(byN.get(step.n), step.n);
      const held =
        step.tranche === "held" ? `<span class="step-held">${escHtml(PLAN_CHECK_WORDS.held_tag)}</span>` : "";
      const result = run?.result === null || run?.result === undefined ? "" : sentenceHtml(run.result);
      const subs =
        w.subs.length === 0
          ? ""
          : `<details class="step-more"><summary>What this step does</summary><ul>${w.subs.map((x) => `<li>${escHtml(x)}</li>`).join("")}</ul></details>`;
      return `<li class="${stepClass(status)}" data-step="${step.n}" data-status="${status}"><span class="step-n">${step.n}</span><span class="step-body"><span class="step-words"><b>${escHtml(w.verb)}</b>${w.target === "" ? "" : ` <span class="step-target">${escHtml(w.target)}</span>`}</span>${held}${subs}<span class="step-result">${result}</span></span><span class="step-status">${STEP_STATUS_WORDS[status]}</span></li>`;
    })
    .join("");
  const f = p.plan.follow;
  const follow = f === null || blocks.follow === null ? "" : `<p class="plan-follow">${escHtml(blocks.follow)}</p>`;
  const tasks =
    blocks.tasks.length === 0
      ? ""
      : `<div class="plan-tasks"><span class="label">You do these yourself</span><ul>${blocks.tasks.map((t) => `<li>${escHtml(t)}</li>`).join("")}</ul></div>`;
  const state = p.execution.state;
  const signed =
    p.execution.signed_at === null
      ? ""
      : `Signed by ${escHtml(p.execution.signed_by ?? "an approver")} at ${escHtml(clock(p.execution.signed_at))}.`;
  const sign = state === "drafted" ? signControlHtml(ctx, p) : "";
  const done = p.execution.steps.filter((x) => x.status === "done").length;
  const progress = `<span class="plan-progress" data-plan-progress>${done} of ${p.plan.steps.length} done</span>`;
  return `<section class="chat-plan" data-plan="${escHtml(p.plan_id)}" data-plan-case="${escHtml(p.case_id)}" data-plan-stage="${escHtml(p.stage)}" aria-live="polite"><header class="plan-head"><span class="label">${STAGE_WORDS[p.stage]}</span><span class="plan-state plan-${escHtml(state)}" data-plan-state>${PLAN_STATE_WORDS[state]}</span>${progress}${state === "drafted" ? `<span class="plan-expires">sign by ${escHtml(clock(p.plan.expires_at))}</span>` : ""}</header>${note === null ? "" : `<p class="plan-redraft">${escHtml(note)}</p>`}<p class="plan-title">${sentenceHtml(p.title)}</p><ol class="plan-steps">${steps}</ol>${follow}${tasks}<p class="plan-signed" data-plan-signed>${signed}</p>${sign}<p class="plan-note">Each step re-checks its target live before acting and can be undone. <a href="/c/${escHtml(p.case_id)}#response">See every step on the case</a></p><details class="chat-more"><summary>Details</summary><p class="plan-note">Every step was checked against its live target and is time-boxed. Plans come from the case, not from this chat: your words chose the plan, they did not write it. Plan <code>${escHtml(planLabel(p.plan_sha256))}</code>.</p></details></section>`;
}

export function turnHtml(
  ctx: Pick<RequestContext, "deps" | "identity" | "now" | "role" | "narrativeOff">,
  turn: ChatTurn,
  view: {
    snapshot: LiveSnapshot | null;
    status: string | null;
    plan: PlanView | null;
    fresh?: boolean;
    aliasOf?: AliasOf;
  },
): string {
  const a = turn.answer;
  const answer = a.answer
    .map((s, i) => {
      const links = (a.records?.[i] ?? [])
        .map((href) => ` <a class="cite" href="${escHtml(href)}">Source</a>`)
        .join("");
      return `<p>${sentenceHtml(s)}${links}</p>`;
    })
    .join("");
  const gaps =
    a.could_not_check.length === 0
      ? ""
      : `<div class="chat-gaps"><span class="label">Could not check</span>${a.could_not_check.map((s) => `<p>${sentenceHtml(s)}</p>`).join("")}</div>`;
  const status = view.status === null ? "" : `<p class="chat-status">${escHtml(view.status)}</p>`;
  const cites = citesHtml(view.snapshot, turn.case_id, a.cited);
  // How it was answered (what the console read, the records cited, what could not be checked) is detail; the summary
  // still says when something could not be checked, so a caveat is never out of sight.
  const n = a.could_not_check.length;
  const more =
    status === "" && gaps === "" && cites === ""
      ? ""
      : `<details class="chat-more"><summary>${n === 0 ? "Details" : `Details: ${n} ${n === 1 ? "thing" : "things"} it could not check`}</summary>${status}${gaps}${cites}</details>`;
  const plan =
    view.plan !== null
      ? planBlockHtml(ctx, view.plan, null, view.aliasOf)
      : a.intent === "intercept" && a.plan_id === null
        ? pendingPlanHtml(view.snapshot, turn.case_id)
        : "";
  // A patch drafts HARDEN rows from the case's own findings; they are shown read-only, signed on Harden.
  const rows =
    a.intent === "patch" && turn.case_id !== null && view.snapshot !== null
      ? proposalsHtml(view.snapshot, turn.case_id)
      : "";
  const intent = (CHAT_INTENTS as readonly string[]).includes(a.intent) ? a.intent : "explain";
  const id = turn.id.replace(/[^A-Za-z0-9_-]/g, "-");
  return `<article class="chat-turn chat-${intent}${view.fresh === true ? " fresh" : ""}" id="${escHtml(id)}"><p class="chat-q"><span class="label">You</span><span class="chat-q-text">${escHtml(turn.question)}</span><time datetime="${escHtml(turn.at)}">${escHtml(clock(turn.at))}</time></p><div class="chat-a"><span class="label">Warden</span><div class="chat-words">${answer}</div>${more}${plan}${rows}</div></article>`;
}

/**
 * A turn that asked to stop the attack before its case has a plan: how long until the plan is ready, counted
 * down on the page, and the link to where it will be. Nothing here drafts or signs anything.
 */
export function pendingPlanHtml(s: LiveSnapshot | null, caseId: string | null): string {
  if (s === null) return "";
  const c =
    caseId === null
      ? (s.cases.find((x) => x.status === "active_attack") ?? null)
      : s.cases.find((x) => x.case_id === caseId);
  // Only a response being prepared gets a countdown: "nothing to suggest" never becomes a plan.
  if (c === undefined || c === null || c.response.contain_plan_id !== null || c.response.state !== "preparing")
    return "";
  const due = Date.parse(c.opened_at) + DETECT_TO_PLAN_PROMISE_S * 1000;
  const eta = Math.max(0, Math.round((due - Date.parse(s.at)) / 1000));
  const W = CHAT_PLAN_WORDS;
  return `<section class="chat-plan chat-plan-pending" data-plan-pending="${escHtml(c.case_id)}" aria-live="polite"><p class="plan-pending-line">${escHtml(W.pending_head)} <span data-plan-eta="${eta}" data-eta-words="${escHtml(W.pending_eta_template)}" data-eta-now="${escHtml(W.pending_eta(0))}">${escHtml(W.pending_eta(eta))}</span></p><p class="plan-note">${escHtml(W.pending_note)} <a href="/c/${escHtml(c.case_id)}#response">${escHtml(W.pending_link)}</a></p></section>`;
}

/** The plan a turn shows: the one the answer named, read from the live record, if it is the turn's case's own. */
export function planForTurn(s: LiveSnapshot | null, turn: ChatTurn): PlanView | null {
  if (s === null || turn.answer.plan_id === null) return null;
  const p = s.plans.find((x) => x.plan_id === turn.answer.plan_id) ?? null;
  if (p === null || (turn.case_id !== null && p.case_id !== turn.case_id)) return null;
  if (p.execution.state === "superseded") {
    // The case redrafted its plan since this turn (a new actor joined): show the newer draft of the same stage.
    const c = s.cases.find((x) => x.case_id === p.case_id);
    const id = p.stage === "contain" ? c?.response.contain_plan_id : c?.response.secure_plan_id;
    return s.plans.find((x) => x.plan_id === id) ?? null;
  }
  return p;
}

export interface ChatPanel {
  kind: "dock" | "page";
  snapshot: LiveSnapshot | null;
  /** A source is wired but could not be read: the panel says so, never that the agent is not running. */
  unread?: boolean;
  caseId?: string | null;
  aliasOf?: AliasOf;
  /** No scan has run on this install: the dock says chat opens after the first one. Otherwise it claims no history. */
  firstScan?: boolean;
  /** Defend is on in the authority's fold: only then does the chat offer to stop an attack or promise a plan to sign. */
  defendOn?: boolean;
  /** Before the first full scan has run: the dock links nothing, since chat is not open. */
  waiting?: boolean;
  /** The chat page before the first full scan has run: what it says in place of the box (firstScanWaitWords). */
  waitWords?: string;
}

function suggestionsHtml(enabled: boolean, prompts: readonly string[]): string {
  return `<div class="chat-suggest" role="group" aria-label="Suggested questions">${prompts.map((q) => `<button type="button" class="chip" data-ask${enabled ? "" : " disabled"}>${escHtml(q)}</button>`).join("")}</div>`;
}

export function recordsOnly(ctx: Pick<RequestContext, "deps" | "narrativeOff">): boolean {
  return (
    ctx.deps.recordsChat !== undefined &&
    (ctx.deps.config.installedScanner || ctx.narrativeOff === true || ctx.deps.chat === undefined)
  );
}

export function chatRunning(ctx: Pick<RequestContext, "deps">): boolean {
  return !ctx.deps.config.installedScanner && ctx.deps.chat !== undefined && ctx.deps.live !== undefined;
}

const canAsk = (role: ConsoleRole) => role !== "viewer";

/**
 * The chat panel: the transcript so far, the input line and the suggested prompts; or, with no responder, the plain
 * sentence that the agent is not running yet and an input that cannot be used.
 */
export function chatPanelHtml(
  ctx: Pick<RequestContext, "deps" | "identity" | "now" | "role" | "narrativeOff">,
  panel: ChatPanel,
): string {
  if (ctx.deps.config.installedScanner) {
    if (!recordsOnly(ctx)) return `<p role="status">${escHtml(CODE_CHAT_UNAVAILABLE)}</p>`;
    if (!canAsk(ctx.role)) return "<p>Only an approver can ask record questions.</p>";
    const token = ctx.deps.intents.issue(ctx.identity.key, CHAT_FORM, ctx.now.getTime(), CHAT_INTENT_TTL_MS);
    const prompts = panel.kind === "dock" ? [EXAMPLES.events] : CODE_CHAT_PROMPTS;
    const option = (q: string, label = q) =>
      `<button type="submit" name="q" value="${escHtml(q)}">${escHtml(label)}</button>`;
    const selected = panel.caseId ? option(caseQuestion(panel.caseId), caseQuestion(panel.caseId.slice(0, 8))) : "";
    const buttons = selected + prompts.map((q) => option(q)).join("");
    const more = panel.kind === "dock" ? '<a href="/chat">All record questions</a>' : "";
    const intent = `<input type="hidden" name="intent" value="${escHtml(token)}">`;
    const lookup =
      panel.kind === "dock"
        ? ""
        : `<details class="fold"><summary>${LOOKUP_WORDS.heading}</summary>${Object.entries(ID_QUESTIONS)
            .map(
              ([key, spec]) =>
                `<form class="policy-form" method="post" action="/chat">${intent}<label>${spec.label} <input type="search" name="${key}" pattern="${escHtml(spec.pattern.source)}" maxlength="66" autocomplete="off" required></label> <button type="submit">${LOOKUP_WORDS.submit}</button></form>`,
            )
            .join("")}</details>`;
    const notice = panel.kind === "dock" ? "" : `<p class="muted">${escHtml(RECORD_WORDS.recorded_only)}</p>`;
    if (panel.kind === "page") {
      return `<section class="card"><h2>Ask about this install</h2><form class="grid" method="post" action="/chat">${intent}${buttons}</form>${notice}</section><section class="card">${lookup}</section>`;
    }
    return `${notice}<form class="chat-suggest" method="post" action="/chat">${intent}${buttons}${more}</form>${lookup}`;
  }
  const running = recordsOnly(ctx) || (chatRunning(ctx) && panel.snapshot !== null);
  const offer = offerOf(panel.snapshot, panel.defendOn);
  const readOnly = recordsOnly(ctx);
  const hint = readOnly ? CALM_PLACEHOLDER : PLACEHOLDERS[offer];
  const ask = running && canAsk(ctx.role);
  const all = readOnly ? [] : chatSessions(ctx.deps).said(ctx.identity.key);
  const shown = panel.kind === "dock" ? all.slice(-2) : all;
  const log = shown
    .map((t) =>
      turnHtml(ctx, t.turn, {
        snapshot: panel.snapshot,
        status: t.status,
        plan: planForTurn(panel.snapshot, t.turn),
        ...(panel.aliasOf === undefined ? {} : { aliasOf: panel.aliasOf }),
      }),
    )
    .join("");
  const heading =
    panel.kind === "dock" ? `<header class="chat-head"><h2>Ask Warden</h2><a href="/chat">Full chat</a></header>` : "";
  const empty =
    shown.length === 0 && running && !readOnly
      ? `<p class="chat-empty">${escHtml(offer === "stop" && planOffered(panel.snapshot) ? CHAT_PLAN_WORDS.empty_plan : CHAT_PLAN_WORDS.empty)}</p>`
      : "";
  // Before the first scan the dock is one muted line, not a card with a form that cannot be used.
  if (
    !running &&
    panel.kind === "dock" &&
    panel.firstScan === true &&
    ctx.deps.chat !== undefined &&
    panel.unread !== true
  ) {
    const link = panel.waiting === true ? "" : ` <a href="/chat">Full chat</a>`;
    return `<section class="chat chat-dock chat-off chat-wait" aria-label="Chat"><p class="chat-off-words" role="status">${escHtml(CHAT_DOCK_FIRST_SCAN)}${link}</p></section>`;
  }
  // The chat page before the first full scan has run: one line saying when it opens, and no box that cannot be used.
  const waiting =
    panel.kind === "page" && panel.waitWords !== undefined && panel.snapshot === null && panel.unread !== true
      ? `<p class="chat-off-words" role="status">${escHtml(panel.waitWords)} <a href="/runs">${escHtml(START_WORDS.see_scan)}</a></p>`
      : "";
  if (waiting !== "" && !readOnly) {
    return `<section class="chat chat-page chat-off chat-wait" aria-label="Chat">${heading}${waiting}</section>`;
  }
  // A chat that cannot answer is one line that says what it answers, what it needs and where to go meanwhile: never a
  // box that cannot be used.
  const what = readOnly ? CODE_CHAT_DESCRIPTION : CHAT_STATE_WORDS.what;
  const offLine = (head: string, words: string): string =>
    panel.kind === "page"
      ? `<section class="chat chat-page chat-off chat-wait" aria-label="Chat"><div class="card empty">${heading}<h2>${escHtml(head)}</h2><p>${escHtml(what)}</p><p role="status">${escHtml(words)} <a href="/findings">${escHtml(CHAT_STATE_WORDS.link)}</a></p></div></section>`
      : `<section class="chat chat-dock chat-off chat-wait" aria-label="Chat">${heading}<p class="chat-off-words" role="status">${escHtml(`${what} ${words}`)} <a href="/findings">${escHtml(CHAT_STATE_WORDS.link)}</a></p></section>`;
  if (!running) {
    if (ctx.deps.chat === undefined) {
      return offLine(CHAT_STATE_WORDS.no_service_head, CHAT_NOT_RUNNING);
    }
    return panel.unread === true
      ? offLine(CHAT_STATE_WORDS.no_record_head, UNREAD_WORDS)
      : offLine(CHAT_STATE_WORDS.no_record_head, CHAT_STATE_WORDS.no_record);
  }
  if (!readOnly && offer === "calm" && all.length === 0)
    return offLine(CHAT_STATE_WORDS.no_case_head, CHAT_STATE_WORDS.no_case);
  if (!ask) {
    return `<section class="chat chat-${panel.kind}" aria-label="Chat">${heading}${waiting}<div class="chat-log">${log}</div><p class="chat-off-words">${escHtml(readOnly ? "Only an approver can ask Chat." : CHAT_VIEWER_WORDS)}</p></section>`;
  }
  const token = ctx.deps.intents.issue(ctx.identity.key, CHAT_FORM, ctx.now.getTime(), CHAT_INTENT_TTL_MS);
  const caseField =
    panel.caseId === undefined || panel.caseId === null || !/^[0-9a-f]{64}$/.test(panel.caseId)
      ? ""
      : `<input type="hidden" name="case" value="${escHtml(panel.caseId)}">`;
  return `<section class="chat chat-${panel.kind}" aria-label="Chat" data-chat="${panel.kind}">${heading}${waiting}<div class="chat-log" aria-live="polite">${empty}${log}</div><form class="chat-form" method="post" action="/chat"><input type="hidden" name="intent" value="${escHtml(token)}">${caseField}<input type="text" name="q" maxlength="${MAX_QUESTION}" required autocomplete="off" placeholder="${escHtml(hint)}" aria-label="${escHtml(hint)}"${panel.kind === "page" ? " autofocus" : ""}><button type="submit">Ask</button></form>${suggestionsHtml(true, readOnly ? CODE_CHAT_PROMPTS : PROMPTS[offer])}</section>`;
}

export function chatPageBody(
  ctx: Pick<RequestContext, "deps" | "identity" | "now" | "role" | "narrativeOff">,
  s: LiveSnapshot | null,
  unread = false,
  aliasOf?: AliasOf,
  defendOn = false,
  waitWords: string | null = null,
  caseId: string | null = null,
): string {
  const panel: ChatPanel = {
    kind: "page",
    caseId,
    snapshot: s,
    unread,
    defendOn,
    ...(aliasOf === undefined ? {} : { aliasOf }),
    ...(waitWords === null ? {} : { waitWords }),
  };
  const body = chatPanelHtml(ctx, panel);
  // Before the first full scan the page says only that chat is not open yet: no lede that invites a question.
  const waiting = waitWords !== null && s === null && !unread;
  // A chat that has a case to answer about says so under its title, and how it answers while the AI agents are off.
  const open = chatRunning(ctx) && s !== null && offerOf(s, defendOn) !== "calm";
  const how = open && s.agent.state !== "on" ? ` ${CHAT_STATE_WORDS.rules_only}` : "";
  const readOnly = recordsOnly(ctx);
  const intro = readOnly ? CODE_CHAT_DESCRIPTION : open ? `${LEDES[offerOf(s, defendOn)]}${how}` : "";
  const lede = (waiting && !readOnly) || intro === "" ? "" : `<p class="lede">${escHtml(intro)}</p>`;
  const missing =
    readOnly && !ctx.deps.config.installedScanner && s === null && !waiting
      ? `<p>${escHtml(unread ? UNREAD_WORDS : CHAT_STATE_WORDS.record_questions)}</p>`
      : "";
  return `<div class="chat-page"><h1>${escHtml(chatTitle(ctx))}</h1>${lede}${missing}${body}</div>`;
}

export type AskResult =
  | { ok: true; turn: ChatTurn; status: string | null; plan: PlanView | null; snapshot: LiveSnapshot | null }
  | { ok: false; status: 413 | 429 | 503 | 502 | 400; words: string };

let turnSeq = 0;
function turnId(now: Date): string {
  turnSeq = (turnSeq + 1) % 1_000_000;
  return `chat/${now.getTime().toString(36)}-${turnSeq.toString(36)}`;
}

function timeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const t = setTimeout(
      () => reject(Object.assign(new Error("chat responder timed out"), { name: "TimeoutError" })),
      ms,
    );
    p.then(
      (v) => {
        clearTimeout(t);
        resolve(v);
      },
      (e: unknown) => {
        clearTimeout(t);
        reject(e instanceof Error ? e : new Error("chat responder failed"));
      },
    );
  });
}

async function advisoryAnswer(ctx: Pick<RequestContext, "deps">, id: string | null): Promise<ChatAnswer | null> {
  const reader = ctx.deps.vulnDetail;
  if (reader === undefined || id === null) return null;
  try {
    const model = await reader.advisory(id);
    const out = model === null ? advisoryChatUnavailable(id, "not_found") : advisoryChatAnswer(model);
    return ChatAnswerSchema.parse(out);
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "chat_advisory", error: errorInfo(e) });
    return advisoryChatUnavailable(id, "unread");
  }
}

export async function ask(
  ctx: Pick<RequestContext, "deps" | "identity" | "now" | "role" | "narrativeOff">,
  question: string,
  askedCase: string | null,
): Promise<AskResult> {
  const q = question.trim();
  if (q.length === 0) return { ok: false, status: 400, words: "Type a question first." };
  if ([...q].length > MAX_QUESTION) {
    return { ok: false, status: 413, words: `That is longer than ${MAX_QUESTION} characters. Ask it in fewer words.` };
  }
  // "are we affected by <id>?" with a validated advisory id is answered by code from the advisory page's own model,
  // with no model asked and no responder needed.
  const recordAnswer = recordsOnly(ctx) ? ctx.deps.recordsChat : undefined;
  const advisoryId = recordAnswer !== undefined || ctx.deps.vulnDetail === undefined ? null : advisoryQuestionId(q);
  const responder = ctx.deps.config.installedScanner ? undefined : ctx.deps.chat;
  if (ctx.deps.config.installedScanner && recordAnswer === undefined) {
    return { ok: false, status: 503, words: CODE_CHAT_UNAVAILABLE };
  }
  if (recordAnswer === undefined && ((responder === undefined && advisoryId === null) || ctx.deps.live === undefined)) {
    return { ok: false, status: 503, words: CHAT_NOT_RUNNING };
  }
  const sessions = chatSessions(ctx.deps);
  // Wall time, not deps.clock: the limit is on how fast requests arrive, and the local harness freezes deps.clock.
  if (!sessions.admit(ctx.identity.key, Date.now())) {
    return {
      ok: false,
      status: 429,
      words:
        recordAnswer !== undefined
          ? RECORD_WORDS.rateLimited(CHAT_RATE.perMinute)
          : `That is more than ${CHAT_RATE.perMinute} questions in a minute. Wait a few seconds and ask again; plans already shown can still be signed.`,
    };
  }
  if (recordAnswer !== undefined) {
    try {
      const answer = ChatAnswerSchema.parse(await timeout(recordAnswer(q, ctx.now), CHAT_TIMEOUT_MS));
      if (answer.records === undefined) throw new Error("missing sources");
      const turn = { id: turnId(ctx.now), at: ctx.now.toISOString(), question: q, answer, case_id: null };
      return { ok: true, turn, status: null, plan: null, snapshot: null };
    } catch (e) {
      ctx.deps.log.warn("console.read.failed", { read: "chat_answer", error: errorInfo(e) });
      return { ok: false, status: 502, words: readFailures.chatVerification(readCauseOf(e)) };
    }
  }
  const read = await readLive(ctx);
  if (read.kind !== "ok")
    return { ok: false, status: 503, words: read.kind === "unread" ? UNREAD_WORDS : CHAT_STATE_WORDS.no_record };
  const snapshot = read.snap;
  const c = caseFor(snapshot, askedCase);
  // The live record's own clock is the turn's now: "the last hour" is the record's hour.
  const at = Number.isNaN(Date.parse(snapshot.at)) ? ctx.now : new Date(snapshot.at);
  const started = Date.now();
  const direct = await advisoryAnswer(ctx, advisoryId);
  let answer: ChatAnswer;
  if (direct !== null) answer = direct;
  else
    try {
      if (responder === undefined) throw new Error("no responder");
      const raw = await timeout(
        responder.ask(q, {
          snapshot,
          case_id: c?.case_id ?? null,
          history: sessions.turns(ctx.identity.key).slice(-8),
          now: at,
          keeper: `k:${sha256Hex(ctx.identity.key).slice(0, 32)}`,
        }),
        CHAT_TIMEOUT_MS,
      );
      const read = ChatAnswerSchema.safeParse(raw);
      if (!read.success || read.data.records !== undefined) {
        ctx.deps.log.warn("console.read.failed", { read: "chat_answer_refused" });
        return {
          ok: false,
          status: 502,
          words: "The agent's answer did not pass the console's checks, so it is not shown. Nothing was drafted.",
        };
      }
      answer = read.data;
    } catch (e) {
      ctx.deps.log.warn("console.read.failed", { read: "chat_answer", error: errorInfo(e) });
      return {
        ok: false,
        status: 502,
        words: readFailures.chat(readCauseOf(e)),
      };
    }
  const ms = Date.now() - started;
  // The plan is looked up by code: it must be the turn's case's own, or it is not shown and the answer says so.
  let plan: PlanView | null = null;
  if (answer.plan_id !== null) {
    const named = snapshot.plans.find((p) => p.plan_id === answer.plan_id) ?? null;
    if (named !== null && (c === null || named.case_id === c.case_id)) {
      plan = named;
    } else {
      answer = {
        ...answer,
        plan_id: null,
        could_not_check: [
          ...answer.could_not_check.slice(0, 7),
          ["The plan the agent named is not one this case has, so none is shown."],
        ],
      };
    }
  }
  const turn: ChatTurn = {
    id: turnId(at),
    at: at.toISOString(),
    question: q,
    answer,
    case_id: c?.case_id ?? null,
  };
  const status = statusLine({ snapshot, caseOf: c, answer, plan, ms });
  sessions.record(ctx.identity.key, turn, status);
  return { ok: true, turn, status, plan, snapshot };
}
