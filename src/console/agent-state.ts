import { AGENT_STATES, type AgentLine } from "./model/cases.js";
import { type ReadCause, type ReadResult, readFailedBadge } from "./model/read-model.js";
import { isoDateTimeWords } from "./words/when.js";

// What each page says when the agent is not fully on. One table, so the five states and the pages that show them cannot
// drift apart: a page asks for its words by surface and state, and a missing piece is never just absent.

export type AgentState = AgentLine["state"];
export type DegradedState = Exclude<AgentState, "on">;
export const DEGRADED_STATES: readonly DegradedState[] = AGENT_STATES.filter((s): s is DegradedState => s !== "on");

export const SURFACES = ["now", "cases", "case", "posture", "harden", "findings"] as const;
export type Surface = (typeof SURFACES)[number];

/** Facts a sentence may carry, read from the snapshot by code. */
export interface NoteFacts {
  // When a tripped agent stays stopped (an ISO time), when the last agents step recorded it.
  readonly tripped_until?: string | null;
  // Open findings the day's budget left without a triage call.
  readonly deferred?: number;
}

type Words = string | ((f: NoteFacts) => string);
type Table = Readonly<Record<Surface, Readonly<Partial<Record<DegradedState, Words>>>>>;

/** The date a trip ends, as words ("until 21 Oct 2026, 06:00 UTC"); "" when it is not known. */
export function untilWords(iso: string | null | undefined): string {
  if (iso === null || iso === undefined || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(iso)) return "";
  return ` until ${isoDateTimeWords(iso)}`;
}

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

export const AGENT_STATE_WORDS: Table = Object.freeze({
  // The Now page's agent line: the state in a few words.
  now: {
    rules_only: "on fixed rules only, no AI",
    budget_reached: "paused: today's budget is spent",
    tripped: "stopped by its safety switch",
    refuter_unavailable: "on, but its second-opinion check is down",
  },
  cases: {
    rules_only:
      "AI agents are off, so no case has a written summary. Status, actors and what each case can reach come from Warden's fixed rules.",
    budget_reached:
      "Today's agent budget is spent, so narratives stop where they were. Status, actors, swarms and the blast radius are from code and unchanged.",
    tripped: (f) =>
      `The agents are stopped${untilWords(f.tripped_until)} after a self-check tripped. Status, actors and the blast radius are from code; no new narrative is written.`,
    refuter_unavailable:
      "The second model that checks the agents is unavailable, so no narrative is written and a lead needs the code bar alone. The second check returned no verdict. Check model access in Settings.",
  },
  case: {
    rules_only: "AI agents are off, so this case has no written summary. Its timeline is from AWS records alone.",
    budget_reached:
      "Today's agent budget is spent, so the narrative stops where it was. The timeline is from AWS records alone.",
    tripped: (f) =>
      `The agents are stopped${untilWords(f.tripped_until)} after a self-check tripped (a decoy was touched). There is no new narrative, and the timeline is from AWS records alone.`,
    refuter_unavailable:
      "No narrative: the second model that checks it is unavailable. Leads here use the code bar alone, and the timeline is from AWS records. The second check returned no verdict. Check model access in Settings.",
  },
  posture: {
    rules_only: "the agents are off (rules-only)",
    tripped: "the agents are stopped after a self-check tripped",
    refuter_unavailable: "the second model could not check it",
  },
  harden: {
    rules_only:
      "The agents are off (rules-only), so there are no proposals. Fixes come from templates on the Risks page.",
    budget_reached: "Today's agent budget is spent. Proposals already made remain.",
    tripped: (f) =>
      f.tripped_until === undefined || f.tripped_until === null
        ? "The agents are stopped after a self-check tripped. No new proposals; the ones below were made before."
        : `The agents are stopped${untilWords(f.tripped_until)} after a self-check tripped. No new proposals; the ones below were made before.`,
    refuter_unavailable:
      "The second model is unavailable, so proposals are marked not cross-checked. The second check returned no verdict. Check model access in Settings.",
  },
  findings: {
    rules_only: "No triage: the agents are rules-only.",
    budget_reached: (f) =>
      f.deferred === undefined || f.deferred === 0
        ? ""
        : `Triage deferred: the day's model budget was reached; ${plural(f.deferred, "open finding is", "open findings are")} not triaged yet.`,
    tripped: "No triage: the agents stopped when a decoy was touched.",
    refuter_unavailable:
      "Triage is shown, but suppressions are not cross-checked: the second model is unavailable right now. The second check returned no verdict. Check model access in Settings.",
  },
});

/** The words for a surface and state, or null when the agent is on or the surface has nothing to add for the state. */
export function agentStateWords(surface: Surface, state: AgentState, facts: NoteFacts = {}): string | null {
  if (state === "on") return null;
  const w = AGENT_STATE_WORDS[surface][state];
  if (w === undefined) return null;
  const text = typeof w === "function" ? w(facts) : w;
  return text === "" ? null : text;
}

/** The line under a case with no narrative when neither the agent state nor the case itself says why (A3.4). */
export const NARRATIVE_NONE_WORDS = "Narrative off: the agents wrote none for this case.";

/** A case's "What Warden did" with nothing in it while the agents are off: no agent will act, so nothing is awaited. */
export const CASE_NOTHING_DONE_OFF =
  "Nothing was done on this case: the agents are off, and no action an approver signed touches it.";

/** Said when there is no live source at all, so no page can tell what the agents are doing. */
export const NO_LIVE_AGENT_STATE =
  "Not grouped by case: the last full scan did not publish its record of cases. Fixed rules decided every finding below.";

/** The narrative slot of a case whose narrative is empty: why, from the state and from the case's own reason. */
export function narrativeOffWords(state: AgentState, facts: NoteFacts = {}): string {
  return agentStateWords("case", state, facts) ?? "Narrative off: the agents wrote none for this case.";
}

/** The facts a snapshot carries for the sentences: when a trip ends. */
export function agentFacts(s: {
  readonly agents_view?: { readonly trip?: { readonly kind: string; readonly until?: string } };
}): NoteFacts {
  const trip = s.agents_view?.trip;
  return trip?.kind === "tripped" && trip.until !== undefined ? { tripped_until: trip.until } : {};
}

export interface AgentStateBadge {
  readonly text: string | null;
  readonly source: string;
  readonly readAt: string;
  readonly failed: boolean;
  readonly cause?: ReadCause;
}

/** Derive an agent status badge from a typed ReadResult so a failed read never defaults to "on" or empty. */
export function agentStateFromRead(
  surface: Surface,
  read: ReadResult<{ readonly state: AgentState; readonly facts?: NoteFacts }>,
): AgentStateBadge {
  if (read.kind === "failed") {
    return {
      text: readFailedBadge(read),
      source: read.source,
      readAt: read.readAt,
      failed: true,
      cause: read.cause,
    };
  }
  if (read.kind === "absent") {
    return {
      text: NO_LIVE_AGENT_STATE,
      source: read.source,
      readAt: read.readAt,
      failed: false,
    };
  }
  return {
    text: agentStateWords(surface, read.value.state, read.value.facts),
    source: read.source,
    readAt: read.readAt,
    failed: false,
  };
}
