import type { SentencePart } from "../intel/sentences.js";
import { evidenceIdOf } from "../model/evidence.js";
import type { GatedSentence, NarrativeStatement } from "./narrative-gate.js";
import { referencesIn } from "./payload.js";

// The chat's answer, composed by code from three kinds of sentence and nothing else: A part that code cannot prove is
// dropped and counted, and the answer says it could not check it.

/** A sentence's part: the product's words, or an estate name an attacker may have chosen (fenced by the surface). */
export type ChatPart = string | { readonly estate: string };
export type ChatSentence = ChatPart[];

export const CHAT_INTENTS = ["explain", "intercept", "patch", "status"] as const;
export type ChatIntent = (typeof CHAT_INTENTS)[number];

export const CHAT_QUESTION_MAX = 1000;
export const CHAT_SENTENCES_MAX = 24;
export const CHAT_UNCHECKED_MAX = 8;
export const CHAT_CITED_MAX = 40;

const INTERCEPT =
  /\b(block|stop|contain|kill|cut (them|it) off|lock|quarantine|intercept|shut|isolate|halt|freeze|revoke|disable)\b/;
const PATCH = /\b(fix|patch|close|secure|harden|rotate|prevent|hole|remediate)\b/;
const STATUS = /\b(status|contained|left|progress|done|where are we|remaining|update|so far)\b/;
const SAFE = /\b(safe|safely|okay|fine|clean|all clear|resolved|compromised|breached|hacked)\b/;

/** The intent a question maps to, by the same order every time. Block and contain are one intent: intercept. */
export function chatIntentOf(question: string): ChatIntent {
  const q = question.toLowerCase();
  if (INTERCEPT.test(q)) return "intercept";
  if (PATCH.test(q)) return "patch";
  if (STATUS.test(q)) return "status";
  return "explain";
}

/** Whether the keeper asked for a verdict ("is this safe?"): the answer then states facts and coverage, never "yes". */
export function asksVerdict(question: string): boolean {
  return SAFE.test(question.toLowerCase());
}

export const SAFE_WORDS: readonly ChatPart[] = [
  "Warden gives no verdict on safety. It says what it checked and what it could not see.",
];
export const NOTHING_PROVEN_WORDS: readonly ChatPart[] = [
  "There is no checked statement to add to this from the records, so nothing more is claimed.",
];

export const CHAT_DROP_REASONS = ["unresolved", "no_record"] as const;
export type ChatDropReason = (typeof CHAT_DROP_REASONS)[number];

/** Why the model added nothing, in the closed words the answer says aloud. */
export type ModelAbsence =
  | "none" // nothing to explain: an intent whose answer is code's alone, or a model that answered
  | "no_case" // nothing to look at
  | "no_model"
  | "ceiling"
  | "tripped"
  | "trip_on" // an earlier run's model acted on planted content; model help is off until the trip ends
  | "trip_unknown" // the record that would show a trip could not be read whole
  | "provider"
  | "no_refuter"
  | "no_answer";

const ABSENCE_WORDS: Readonly<Record<ModelAbsence, string | null>> = {
  none: null,
  no_case: "No case was named, so only the records on this page were read.",
  no_model: "The agent is off, so only the records on this page were read.",
  ceiling: "Today's chat budget is used, so only the records on this page were read.",
  tripped: "The agent's answer failed a safety check and was discarded; only the records on this page were read.",
  trip_on:
    "Model help is off for 7 days after a model acted on planted content, so only the records on this page were read.",
  trip_unknown:
    "The record that shows whether model help is off could not be read, so no model was asked; only the records on this page were read.",
  provider: "The agent could not be reached; only the records on this page were read.",
  no_refuter:
    "No second model was available to check the agent's wording, so none of its sentences are shown; only the records on this page were read.",
  no_answer:
    "No second model answered to check the agent's wording, so none of its sentences are shown; only the records on this page were read.",
};

export interface ComposeInput {
  readonly question: string;
  readonly code: readonly (readonly ChatPart[])[];
  // The narrative that passed both gates, with the statements its cites name.
  readonly shown: readonly GatedSentence[];
  readonly statements: ReadonlyMap<string, NarrativeStatement>;
  // The estate name of a reference (a handle or an event id), or undefined when code cannot say.
  readonly resolve: (ref: string) => string | undefined;
  // The case's evidence records: console id and the event id the record is of.
  readonly evidence: readonly { readonly id: string; readonly event_id: string | null }[];
  // Sentences the gates dropped (the narrative gate's reasons and the refuter's), by closed word.
  readonly dropped: Readonly<Record<string, number>>;
  readonly absence: ModelAbsence;
  // What the install could not see for this case, as code sentences (dark sources, windows).
  readonly coverage: readonly (readonly ChatPart[])[];
}

export interface ComposedAnswer {
  readonly answer: ChatSentence[];
  readonly cited: string[];
  readonly could_not_check: ChatSentence[];
  // Every part dropped, by closed word: the gates' and this composer's.
  readonly dropped: Readonly<Record<string, number>>;
}

function merge(parts: readonly ChatPart[]): ChatPart[] {
  const out: ChatPart[] = [];
  for (const p of parts) {
    const last = out[out.length - 1];
    if (typeof p === "string" && typeof last === "string") out[out.length - 1] = last + p;
    else if (typeof p !== "string" || p !== "") out.push(p);
  }
  return out.length === 0 ? [""] : out;
}

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

/** The answer: code's sentences first, then the model's that survived, each with the records it rests on. */
export function composeChatAnswer(input: ComposeInput): ComposedAnswer {
  const dropped: Record<string, number> = { ...input.dropped };
  const bump = (k: ChatDropReason): void => {
    dropped[k] = (dropped[k] ?? 0) + 1;
  };
  const records = new Map<string, string>();
  for (const e of input.evidence) {
    records.set(e.id, e.id);
    if (e.event_id === null) continue;
    for (const key of [e.event_id, `t/${e.event_id}`]) if (!records.has(key)) records.set(key, e.id);
  }

  const answer: ChatSentence[] = [];
  if (asksVerdict(input.question)) answer.push([...SAFE_WORDS]);
  answer.push(...input.code.map((s) => [...s]));
  const cited: string[] = [];
  for (const s of input.shown) {
    const parts: ChatPart[] = [];
    let ok = true;
    for (const p of s.parts as readonly SentencePart[]) {
      if ("text" in p) {
        parts.push(p.text);
        continue;
      }
      const name = input.resolve(p.ref);
      if (name === undefined || name === "" || name.length > 512) {
        ok = false;
        break;
      }
      parts.push({ estate: name });
    }
    if (!ok) {
      bump("unresolved");
      continue;
    }
    const refs = new Set<string>();
    for (const c of s.cites) {
      const st = input.statements.get(c);
      if (st === undefined) continue;
      referencesIn(st.claim, refs);
      for (const cite of st.cites ?? []) refs.add(cite.ref);
    }
    const ids = [...refs].flatMap((r) => {
      const id = records.get(r) ?? records.get(evidenceIdOf(r) ?? "");
      return id === undefined ? [] : [id];
    });
    if (ids.length === 0) {
      bump("no_record");
      continue;
    }
    answer.push(merge(parts));
    for (const id of ids) if (!cited.includes(id)) cited.push(id);
  }
  if (answer.length === 0) answer.push([...NOTHING_PROVEN_WORDS]);

  const unchecked: ChatSentence[] = [];
  const total = Object.values(dropped).reduce((a, n) => a + n, 0);
  if (total > 0) {
    unchecked.push([
      `${plural(total, "part", "parts")} of the agent's answer could not be proven from the records and ${total === 1 ? "was" : "were"} left out.`,
    ]);
  }
  const absent = ABSENCE_WORDS[input.absence];
  if (absent !== null) unchecked.push([absent]);
  unchecked.push(...input.coverage.map((s) => [...s]));
  return {
    answer: answer.slice(0, CHAT_SENTENCES_MAX),
    cited: cited.slice(0, CHAT_CITED_MAX),
    could_not_check: unchecked.slice(0, CHAT_UNCHECKED_MAX),
    dropped,
  };
}
