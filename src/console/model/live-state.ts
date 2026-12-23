import { NO_MODEL_GRANTED_WORDS } from "../../model/agents-result.js";
import { failureCopy } from "../words/failure-copy.js";
import { readFailures } from "../words/read-failures.js";
import { START_WORDS } from "../words/start.js";
import { isoDateTimeWords } from "../words/when.js";
import type { AgentLine } from "./cases.js";

// The two states every page states the same way, each in one sentence from one function: whether Warden's record of
// cases has reached this console (the live record each scan writes), and what the AI agents are doing. Now, Cases,
// Agents, Chat, Findings, Settings and the header all take their words from here, so no two pages can disagree.

/** What "AI agents" means, said where a page first names them. */
export const AI_AGENTS_DEFINITION =
  "AI agents use an AI model to sort new findings and write case summaries. They never change your accounts.";

/** What a case is, said where a page first names one. */
export const CASE_DEFINITION =
  "A case groups the activity of one actor that looks like misuse, such as a leaked key being used, with its timeline and what it can reach.";

// ---- the record of cases ----

/** Where Warden's record of cases stands for this console. */
export type RecordState =
  // the record a scan wrote has been read.
  | { readonly kind: "published" }
  // a record is there, but the console could not read it just now.
  | { readonly kind: "unread" }
  // no scan has finished yet (the first-scan words say when it does).
  | { readonly kind: "before_first_scan" }
  // a full scan finished, and no record of cases has reached this console.
  | { readonly kind: "not_published"; readonly finished: string | null }
  // a scan started and stopped before any full scan finished: there is no record to wait for.
  | { readonly kind: "no_scan" };

/** The record state of a page with no record of cases to read, from the board's finished scan. */
export function missingRecordState(unread: boolean, finished: string | null): RecordState {
  if (unread) return { kind: "unread" };
  return finished === null ? { kind: "no_scan" } : { kind: "not_published", finished };
}

/** The few words a heading or the header gives the same state. */
export function recordWord(state: RecordState): string {
  return state.kind === "unread"
    ? RECORD_WORDS.unread_word
    : state.kind === "no_scan"
      ? RECORD_WORDS.no_scan_word
      : RECORD_WORDS.not_published_word;
}

export const RECORD_WORDS = Object.freeze({
  /** The header and band word while a finished scan's record of cases has not arrived. */
  not_published_word: "Cases not known yet",
  not_published: (finished: string | null): string =>
    `The full scan${finished === null ? "" : ` that finished ${finished}`} did not publish its record of cases, so Warden cannot yet say whether it opened a case. Every finding it made is on Findings. The next scan tries again.`,
  no_scan_word: `${START_WORDS.noFullScan} yet`,
  no_scan: `${START_WORDS.noFullScan} on this install, so there is no record of cases yet. Runs shows whether the last scan stopped, and why.`,
  unread_word: "Case status unknown",
  get unread() {
    return readFailures.caseStatus();
  },
});

/**
 * When the board's full scan finished, as the record sentence names it ("19 Nov 2026, 13:23 UTC"); null without one,
 * and null for a scan that failed, which finished nothing.
 */
export function scanFinishedWords(
  board: { readonly run: { readonly finished?: string | null; readonly state?: string } } | null,
): string | null {
  const at = board?.run.finished;
  if (board?.run.state === "FAILED") return null;
  return at === undefined || at === null || !Number.isFinite(Date.parse(at)) ? null : isoDateTimeWords(at);
}

/** The one sentence a page with no record of cases shows, for the state it is in. */
export function recordSentence(state: RecordState, waitWords: string | null = null): string | null {
  switch (state.kind) {
    case "published":
      return null;
    case "unread":
      return RECORD_WORDS.unread;
    case "before_first_scan":
      return waitWords;
    case "not_published":
      return RECORD_WORDS.not_published(state.finished);
    case "no_scan":
      return RECORD_WORDS.no_scan;
  }
}

/** Cases with a record that holds none: what a case is, what opens one, and what to do meanwhile. */
export const NO_CASE_WORDS = Object.freeze({
  head: "No case opened yet",
  candidates: (n: string, one: boolean) =>
    `${n} ${one ? "candidate" : "candidates"} in the last hour; none met the bar to open a case.`,
  what: "A case opens when a scan sees activity in your accounts that looks like misuse, such as a leaked key being used. It gathers that activity, its timeline and what it can reach in one place.",
  meanwhile: "Until then, Findings lists the settings worth fixing, worst first.",
  mail: "Case emails go to your Notice recipients. Settings › Alerts shows what the mail service recorded; recipients check their own inboxes.",
  link: "Open Findings",
});

/** What the chat can answer now, and what it needs: it reads the record of cases, never the findings. */
export const CHAT_STATE_WORDS = Object.freeze({
  what: "Chat answers questions about open cases: what happened, what is at risk and how to stop it.",
  record_questions: "Case questions need a case record. Approvers can ask about coverage and costs now.",
  no_record: failureCopy`Case questions need a case record. No case record is available to this console yet. Open Runs to check the scan.`,
  no_case: "No case is open, so there is nothing to ask it about yet. Findings lists what to fix first.",
  rules_only: "With the AI agents off, it answers in fixed sentences from the record of cases.",
  no_case_head: "Nothing to ask about yet",
  no_record_head: "Chat is waiting for the record of cases",
  no_service_head: "Chat is not available",
  link: "Open Findings",
});

// ---- the AI agents ----

/** What a page knows of the agents: the record's agent line, or, with no record, the newest full scan's agents codes. */
export type AgentsKnown =
  | { readonly kind: "line"; readonly line: AgentLine }
  | { readonly kind: "unread" }
  | { readonly kind: "none"; readonly codes?: readonly string[] | null };

export type AgentsStatusKind =
  | "off"
  | "no_model"
  | "rules_only"
  | "not_run_yet"
  | "unknown"
  | "on"
  | "budget_reached"
  | "tripped"
  | "refuter_unavailable";

export interface AgentsStatus {
  readonly kind: AgentsStatusKind;
  /** A few words, as a heading or a link: "AI agents: allowed, no model access". */
  readonly head: string;
  /** One sentence of what it means for the person, and what they can do. */
  readonly line: string;
}

export const AGENTS_STATUS_WORDS = Object.freeze({
  off: {
    head: "AI agents: off",
    line: "Approvers have not allowed them, so Warden's fixed rules decide every finding and case.",
  },
  no_model: { head: NO_MODEL_GRANTED_WORDS.head, line: `${NO_MODEL_GRANTED_WORDS.why} ${NO_MODEL_GRANTED_WORDS.how}` },
  rules_only: {
    head: "AI agents: off, fixed rules only",
    line: "Warden's fixed rules decide every finding and case.",
  },

  not_run_yet: {
    head: "AI agents: allowed, no record yet",
    line: "No scan has recorded them working yet. Until one does, Warden's fixed rules decide every finding and case.",
  },
  unknown: {
    head: "AI agents: state not known",
    line: "The console could not read the latest scan's record of them, so it cannot say whether they ran. The latest scan returned no usable findings. Review Runs.",
  },
  on: { head: "AI agents: on", line: "They sort new findings and write case summaries, within the budget below." },
  budget_reached: { head: "AI agents: paused for today", line: "" },
  tripped: { head: "AI agents: stopped", line: "" },
  refuter_unavailable: { head: "AI agents: on, unchecked", line: "" },
});

/**
 * The agents' state, from the policy and what the newest record says. `allowed` is the signed policy's `llm.enabled`.
 * The run's own sentence is kept for the states only it can explain (a trip, a spent budget, a missing second model).
 */
export function agentsStatusOf(allowed: boolean, known: AgentsKnown): AgentsStatus {
  const W = AGENTS_STATUS_WORDS;
  const of = (kind: AgentsStatusKind, line?: string): AgentsStatus => ({
    kind,
    head: W[kind].head,
    line: line !== undefined && line !== "" ? line : W[kind].line,
  });
  if (!allowed) return of("off");
  if (known.kind === "unread") return of("unknown");
  if (known.kind === "none") {
    return known.codes?.includes("AGENT_NO_MODEL_GRANTED") === true ? of("no_model") : of("not_run_yet");
  }
  const a = known.line;
  if (a.off === "no_model_granted") return of("no_model");
  switch (a.state) {
    case "on":
      return of("on");
    case "rules_only":
      return of("rules_only", a.why);
    default:
      return of(a.state, a.why);
  }
}
