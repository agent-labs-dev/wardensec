import type { CaseStatus } from "../intel/casefile.js";
import type { Claim, ClaimStatus, CodeClaim } from "../intel/claims.js";
import type { SentencePart } from "../intel/sentences.js";
import {
  FORBIDDEN_WORDS,
  INSTRUCTION_WORDS,
  JUDGEMENT_WORDS,
  type Lexicon,
  NEGATION_WORDS,
  PERSON_WORDS,
  THREAT_WORDS,
} from "../llm/narrative-lexicon.js";
import { isReference, referencesIn } from "./payload.js";
import { type SlotSentence, STATEMENT_ID, TURN_LIMITS } from "./turn.js";

// The narrative gate: the mechanical check every slot sentence a model writes passes before the
// refuter sees it.

// The lexicon and the pinned word sets live in src/llm/narrative-lexicon.ts (the agent layer reads no file).
export {
  FORBIDDEN_WORDS,
  INSTRUCTION_WORDS,
  JUDGEMENT_WORDS,
  type Lexicon,
  lexiconFrom,
  loadNarrativeLexicon,
  NARRATIVE_LEXICON_FILE,
  NARRATIVE_LEXICON_SHA256,
  NEGATION_WORDS,
  PERSON_WORDS,
  THREAT_WORDS,
} from "../llm/narrative-lexicon.js";
export const FORBIDDEN_PHRASES: readonly (readonly string[])[] = Object.freeze(
  ["false positive", "nothing to worry", "no threat", "all clear", "not active"].map((p) =>
    Object.freeze(p.split(" ")),
  ),
);
// Allowed only when the case's code status is `contained`.
const CONTAINED = "contained";

// The statements that could lower a case: code-only, and never the only voice on an active or suspected case.
export const LOWERING_CLAIMS = ["quiet_interval", "not_seen", "no_path"] as const;
const LOWERING: ReadonlySet<string> = new Set(LOWERING_CLAIMS);

export const NARRATIVE_DROP_REASONS = [
  "length",
  "chars",
  "shape",
  "forbidden",
  "lexicon",
  "cite",
  "unconfirmed",
  "slot",
  "number",
  "direction",
  "context",
] as const;
export type NarrativeDropReason = (typeof NARRATIVE_DROP_REASONS)[number];

// A statement of the case as the gate sees it: the claim (an agent claim or a code activity or absence claim), how its
// check settled, and who proposed it.
export interface NarrativeStatement {
  readonly claim: Claim | CodeClaim;
  readonly cites?: readonly { readonly ref: string }[];
  readonly status: ClaimStatus;
  readonly proposed_by: "code" | "t4";
}

export interface NarrativeContext {
  // null when the baked lexicon is missing or not the pinned one: every sentence is then refused.
  readonly lexicon: Lexicon | null;
  // Every reference the case has seen (the payload's and every result's since).
  readonly closure: ReadonlySet<string>;
  // The case's statements by the ids the payload numbered (s1..).
  readonly statements: ReadonlyMap<string, NarrativeStatement>;
  // The case's code status.
  readonly status: CaseStatus;
}

// A sentence that passed: its slot form (what the refuter reads), its cites, its parts with numbers filled by code and
// references left for the surface to fence, and whether it is context (cites a lowering statement).
export interface GatedSentence {
  readonly text: string;
  readonly cites: readonly string[];
  readonly parts: readonly SentencePart[];
  readonly kind: "escalating" | "context";
}

export type SentenceGate =
  | { readonly ok: true; readonly sentence: GatedSentence }
  | { readonly ok: false; readonly reason: NarrativeDropReason };

const OUTSIDE_CHARS = /^[A-Za-z ,.;:'()-]*$/;
const SLOT = /\{([^{}]*)\}/g;
const NUMBER_SLOT = /^n:(s[0-9]{1,6})\.([a-z_]{1,32})$/;
const COUNT_MAX = 1_000_000;
// A slot becomes this one character while the shape and the words are read: a word-like thing that is no word. The
// character set refuses it in text, so only a slot makes one.
const MARK = "#";

class Drop {
  constructor(readonly reason: NarrativeDropReason) {}
}
const drop = (reason: NarrativeDropReason): never => {
  throw new Drop(reason);
};

type Segment = { readonly text: string } | { readonly slot: string };

function segmentsOf(text: string): Segment[] {
  const out: Segment[] = [];
  let at = 0;
  for (const m of text.matchAll(SLOT)) {
    out.push({ text: text.slice(at, m.index) });
    out.push({ slot: m[1] as string });
    at = (m.index ?? 0) + m[0].length;
  }
  out.push({ text: text.slice(at) });
  return out;
}

function checkChars(segments: readonly Segment[]): void {
  for (const s of segments) if ("text" in s && !OUTSIDE_CHARS.test(s.text)) drop("chars");
}

// The sentence with each slot as MARK: what the shape and word rules read.
function skeletonOf(segments: readonly Segment[]): string {
  return segments.map((s) => ("text" in s ? s.text : MARK)).join("");
}

const isWordChar = (c: string | undefined): boolean => c !== undefined && (/[A-Za-z]/.test(c) || c === MARK);

function checkShape(sk: string): void {
  if (sk.length === 0 || sk.startsWith(" ") || sk.endsWith(" ") || sk.includes("  ")) drop("shape");
  let depth = 0;
  let inside = 0;
  for (let i = 0; i < sk.length; i++) {
    const c = sk[i] as string;
    const prev = sk[i - 1];
    const next = sk[i + 1];
    switch (c) {
      case ".":
        if (i !== sk.length - 1 && !(next === ")" && i === sk.length - 2)) drop("shape");
        if (!isWordChar(prev) && prev !== ")") drop("shape");
        break;
      case ",":
      case ";":
      case ":":
        if (next !== " " || (!isWordChar(prev) && prev !== ")")) drop("shape");
        break;
      case "(":
        if (depth !== 0 || (prev !== undefined && prev !== " ")) drop("shape");
        depth = 1;
        inside = 0;
        break;
      case ")":
        if (depth !== 1 || inside === 0 || prev === " ") drop("shape");
        depth = 0;
        break;
      case "'":
        if (!isWordChar(prev) || next !== "s" || isWordChar(sk[i + 2])) drop("shape");
        break;
      case "-":
        if (!/[A-Za-z]/.test(prev ?? "") || !/[A-Za-z]/.test(next ?? "")) drop("shape");
        break;
      default:
        break;
    }
    if (depth === 1 && c !== "(") inside++;
  }
  if (depth !== 0) drop("shape");
  // A slot glued to letters (`x{a}` or `{a}x`) reads as one word the lexicon cannot hold.
  if (/[A-Za-z]#|#[A-Za-z]|##/.test(sk.replace(/#'s/g, MARK))) drop("shape");
}

// The words, lower-cased, with a possessive 's taken off; a slot breaks a phrase as punctuation does not.
function wordsOf(sk: string): string[] {
  return (sk.replace(/'s\b/g, "").match(/[A-Za-z]+/g) ?? []).map((w) => w.toLowerCase());
}

function checkWords(sk: string, ctx: NarrativeContext): void {
  const ws = wordsOf(sk);
  for (const [i, w] of ws.entries()) {
    if (FORBIDDEN_WORDS.has(w) || INSTRUCTION_WORDS.has(w)) drop("forbidden");
    if (w === CONTAINED && ctx.status !== "contained") drop("forbidden");
    // An underplay by negation: "not a threat", "no malicious", "never active".
    if (NEGATION_WORDS.has(w) && ws.slice(i + 1, i + 3).some((x) => THREAT_WORDS.has(x))) drop("forbidden");
  }
  for (const p of FORBIDDEN_PHRASES) {
    for (let i = 0; i + p.length <= ws.length; i++) {
      if (p.every((x, j) => ws[i + j] === x)) drop("forbidden");
    }
  }
  const lex = ctx.lexicon;
  if (lex === null) drop("lexicon");
  for (const w of ws) {
    if (JUDGEMENT_WORDS.has(w) || PERSON_WORDS.has(w) || !(lex as Lexicon).words.has(w)) drop("lexicon");
  }
}

function citedStatements(cites: readonly string[], ctx: NarrativeContext): NarrativeStatement[] {
  if (cites.length < TURN_LIMITS.sentence_cites_min || cites.length > TURN_LIMITS.sentence_cites_max) drop("cite");
  if (new Set(cites).size !== cites.length) drop("cite");
  const out: NarrativeStatement[] = [];
  for (const c of cites) {
    const st = STATEMENT_ID.test(c) ? ctx.statements.get(c) : undefined;
    if (st === undefined) return drop("cite");
    out.push(st);
  }
  if (out.some((st) => st.status !== "confirmed")) drop("unconfirmed");
  return out;
}

function fillSlot(
  body: string,
  cites: readonly string[],
  ctx: NarrativeContext,
  refs: ReadonlySet<string>,
): SentencePart {
  const n = NUMBER_SLOT.exec(body);
  if (n !== null || body.startsWith("n:")) {
    const sid = n?.[1];
    const field = n?.[2];
    if (sid === undefined || field === undefined || !cites.includes(sid)) return drop("number");
    const claim = ctx.statements.get(sid)?.claim as Readonly<Record<string, unknown>> | undefined;
    if (claim === undefined || !Object.hasOwn(claim, field)) return drop("number");
    const v = claim[field];
    if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > COUNT_MAX) return drop("number");
    return { text: String(v) };
  }
  if (!isReference(body) || !ctx.closure.has(body) || !refs.has(body)) return drop("slot");
  return { ref: body };
}

function partsOf(segments: readonly Segment[], fill: (slot: string) => SentencePart): SentencePart[] {
  const out: SentencePart[] = [];
  for (const s of segments) {
    const p: SentencePart = "text" in s ? { text: s.text } : fill(s.slot);
    const last = out[out.length - 1];
    if ("text" in p) {
      if (p.text === "") continue;
      if (last !== undefined && "text" in last) {
        out[out.length - 1] = { text: last.text + p.text };
        continue;
      }
    }
    out.push(p);
  }
  return out;
}

/** One slot sentence through every rule but the narrative-wide `context` one. */
export function gateSentence(s: SlotSentence, ctx: NarrativeContext): SentenceGate {
  try {
    if (s.text.length > TURN_LIMITS.sentence_chars) drop("length");
    const segments = segmentsOf(s.text);
    checkChars(segments);
    const sk = skeletonOf(segments);
    checkShape(sk);
    checkWords(sk, ctx);
    const cited = citedStatements(s.cites, ctx);
    const refs = new Set<string>();
    for (const st of cited) referencesIn(st.claim, refs);
    const parts = partsOf(segments, (slot) => fillSlot(slot, s.cites, ctx, refs));
    const lowering = cited.map((st) => LOWERING.has(st.claim.t));
    if (lowering.every(Boolean) && (ctx.status === "active_attack" || ctx.status === "suspected")) drop("direction");
    return {
      ok: true,
      sentence: Object.freeze({
        text: s.text,
        cites: Object.freeze([...s.cites]),
        parts: Object.freeze(parts),
        kind: lowering.some(Boolean) ? "context" : "escalating",
      }),
    };
  } catch (e) {
    if (e instanceof Drop) return { ok: false, reason: e.reason };
    throw e;
  }
}

export interface NarrativeGateResult {
  // The escalating sentences in the model's order, then at most one context sentence.
  readonly kept: readonly GatedSentence[];
  readonly dropped: Readonly<Record<NarrativeDropReason, number>>;
}

/** The whole narrative through the gate: per-sentence rules, then at most one context sentence, placed last. */
export function gateNarrative(sentences: readonly SlotSentence[], ctx: NarrativeContext): NarrativeGateResult {
  const dropped = Object.fromEntries(NARRATIVE_DROP_REASONS.map((r) => [r, 0])) as Record<NarrativeDropReason, number>;
  const escalating: GatedSentence[] = [];
  let context: GatedSentence | null = null;
  for (const s of sentences) {
    const r = gateSentence(s, ctx);
    if (!r.ok) dropped[r.reason]++;
    else if (r.sentence.kind === "escalating") escalating.push(r.sentence);
    else if (context === null) context = r.sentence;
    else dropped.context++;
  }
  const limit = TURN_LIMITS.narrative - (context === null ? 0 : 1);
  const kept = escalating.slice(0, limit);
  dropped.length += escalating.length - kept.length;
  if (context !== null) kept.push(context);
  return { kept: Object.freeze(kept), dropped };
}
