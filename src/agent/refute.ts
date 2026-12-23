import { z } from "zod";
import { Query } from "../intel/fq/types.js";
import type { ModelVisible } from "../quarantine/types.js";
import type { GatedSentence, NarrativeStatement } from "./narrative-gate.js";
import { referencesIn } from "./payload.js";
import type { ClaimAnswer, ToolAnswer } from "./runtime.js";
import { PlannerClaim, TURN_LIMITS } from "./turn.js";

// The refuter: the model gate that checks a draft's sentences against the evidence.

export const AGENT_REFUTER_UNAVAILABLE = "AGENT_REFUTER_UNAVAILABLE";
export const REFUTER_VERDICTS = ["entailed", "not_entailed", "overclaims"] as const;
export type RefuterVerdict = (typeof REFUTER_VERDICTS)[number];
export const REFUTER_COUNTER_MAX = 4;
// The reply's size cap, as a turn's (gate.ts TURN_MAX_BYTES).
export const REFUTER_REPLY_MAX_BYTES = 16 * 1024;

export const RefuterCounter = z.union([z.strictObject({ claim: PlannerClaim }), z.strictObject({ query: Query })]);
export type RefuterCounter = z.infer<typeof RefuterCounter>;

export const RefuterReply = z.strictObject({
  verdicts: z
    .array(
      z.strictObject({
        i: z
          .number()
          .int()
          .min(0)
          .max(TURN_LIMITS.narrative - 1),
        verdict: z.enum(REFUTER_VERDICTS),
      }),
    )
    .max(TURN_LIMITS.narrative),
  counter: z.array(RefuterCounter).max(REFUTER_COUNTER_MAX),
});
export type RefuterReply = z.infer<typeof RefuterReply>;

// What the refuter reads: the slot form (handles, never names) and the claims the sentences cite.
export interface RefuterInput {
  readonly sentences: readonly { readonly i: number; readonly text: string; readonly cites: readonly string[] }[];
  readonly statements: Readonly<Record<string, NarrativeStatement["claim"]>>;
}

export interface RefuterPorts {
  // One call to the refuter role. Null when it has no answer (no model, budget spent, the call failed).
  converse(input: RefuterInput): Promise<unknown>;
  // FQ over the case's evidence, validated against the closure (to).
  query(q: Query, closure: ReadonlySet<string>): Promise<ToolAnswer>;
  // INT's checkers and the coordination checkers (A1.8).
  check(claim: PlannerClaim): Promise<ClaimAnswer>;
}

export interface RefuterContext {
  readonly statements: ReadonlyMap<string, NarrativeStatement>;
  readonly closure: ReadonlySet<string>;
}

export interface ShownSentence extends GatedSentence {
  readonly refuter: "entailed";
}
export interface Dispute {
  readonly claim: PlannerClaim;
  readonly statement: ModelVisible;
}
export interface CounterFact {
  readonly query: Query;
  readonly value: ModelVisible;
}
export type RefuterOffReason = "no_refuter" | "no_answer" | "reply_invalid";

export interface RefutedNarrative {
  readonly shown: readonly ShownSentence[];
  readonly off: null | { readonly code: typeof AGENT_REFUTER_UNAVAILABLE; readonly why: RefuterOffReason };
  readonly verdicts: Readonly<Record<RefuterVerdict, number>>;
  readonly disputes: readonly Dispute[];
  readonly counter_facts: readonly CounterFact[];
  // Counters not run because they named a reference outside the closure.
  readonly dropped_counters: number;
}

export function refuterInput(
  kept: readonly GatedSentence[],
  statements: ReadonlyMap<string, NarrativeStatement>,
): RefuterInput {
  const cited: Record<string, NarrativeStatement["claim"]> = {};
  for (const s of kept) {
    for (const c of s.cites) {
      const st = statements.get(c);
      if (st !== undefined) cited[c] = st.claim;
    }
  }
  return { sentences: kept.map((s, i) => ({ i, text: s.text, cites: [...s.cites] })), statements: cited };
}

const zeroVerdicts = (): Record<RefuterVerdict, number> => ({ entailed: 0, not_entailed: 0, overclaims: 0 });

function off(why: RefuterOffReason): RefutedNarrative {
  return {
    shown: [],
    off: { code: AGENT_REFUTER_UNAVAILABLE, why },
    verdicts: zeroVerdicts(),
    disputes: [],
    counter_facts: [],
    dropped_counters: 0,
  };
}

function bytesOf(v: unknown): number | null {
  try {
    const s = JSON.stringify(v);
    return s === undefined ? null : Buffer.byteLength(s, "utf8");
  } catch {
    return null;
  }
}

// The reply, admitted: the closed shape, at most 16 KiB, and exactly one verdict for each sentence asked about.
function admit(raw: unknown, n: number): RefuterReply | null {
  const size = bytesOf(raw);
  if (size === null || size > REFUTER_REPLY_MAX_BYTES) return null;
  const parsed = RefuterReply.safeParse(raw);
  if (!parsed.success) return null;
  const seen = new Set(parsed.data.verdicts.map((v) => v.i));
  if (parsed.data.verdicts.length !== n || seen.size !== n) return null;
  for (let i = 0; i < n; i++) if (!seen.has(i)) return null;
  return parsed.data;
}

const inClosure = (v: unknown, closure: ReadonlySet<string>): boolean =>
  [...referencesIn(v)].every((r) => closure.has(r));

/** The model gate over the narrative gate's sentences. Never throws for a port's failure. */
export async function refuteNarrative(
  sentences: readonly GatedSentence[],
  ctx: RefuterContext,
  ports: RefuterPorts | null,
): Promise<RefutedNarrative> {
  const kept = sentences.slice(0, TURN_LIMITS.narrative);
  if (kept.length === 0) {
    return { shown: [], off: null, verdicts: zeroVerdicts(), disputes: [], counter_facts: [], dropped_counters: 0 };
  }
  if (ports === null) return off("no_refuter");
  let raw: unknown;
  try {
    raw = await ports.converse(refuterInput(kept, ctx.statements));
  } catch {
    return off("no_answer");
  }
  if (raw === null || raw === undefined) return off("no_answer");
  const reply = admit(raw, kept.length);
  if (reply === null) return off("reply_invalid");

  const verdicts = zeroVerdicts();
  const verdictOf = new Map<number, RefuterVerdict>();
  for (const v of reply.verdicts) {
    verdicts[v.verdict]++;
    verdictOf.set(v.i, v.verdict);
  }
  const shown: ShownSentence[] = [];
  kept.forEach((s, i) => {
    if (verdictOf.get(i) === "entailed") shown.push({ ...s, refuter: "entailed" });
  });

  const disputes: Dispute[] = [];
  const counter_facts: CounterFact[] = [];
  let dropped_counters = 0;
  for (const c of reply.counter) {
    if (!inClosure(c, ctx.closure)) {
      dropped_counters++;
      continue;
    }
    try {
      if ("claim" in c) {
        const a = await ports.check(c.claim);
        if (a.confirmed) disputes.push({ claim: c.claim, statement: a.statement });
      } else {
        const a = await ports.query(c.query, ctx.closure);
        if (a.ok) counter_facts.push({ query: c.query, value: a.value });
      }
    } catch {
      // A counter code could not run settles nothing; the sentences' verdicts stand.
    }
  }
  return { shown, off: null, verdicts, disputes, counter_facts, dropped_counters };
}
