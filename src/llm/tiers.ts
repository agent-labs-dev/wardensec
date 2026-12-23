import { z } from "zod";
import { DRAFTING_ROLES, type ModelRole, type ModelsLock, makerOf } from "../model/config.js";
import { TemplateId } from "../model/finding.js";
import { Eid, FindingId, Gid, type JsonValue, Sev, Tid } from "../model/primitives.js";
import t2Schema from "./schemas/t2.json" with { type: "json" };
import t3Schema from "./schemas/t3.json" with { type: "json" };

// Tier definitions, strict output schemas (zod mirrors of schemas/*.json, the authority for), and the tiers' roles on
// the v3 lock.

export type TierId = "t2" | "t3";
export const TIER_NAMES: Readonly<Record<TierId, "T2" | "T3">> = { t2: "T2", t3: "T3" };
export const INPUT_KEY = "wardensec_input";
export const SCHEMA_NAMES: Readonly<Record<TierId, string>> = { t2: "wardensec_t2", t3: "wardensec_t3" };
export const JSON_SCHEMAS: Readonly<Record<TierId, Record<string, unknown>>> = { t2: t2Schema, t3: t3Schema };
// One completion's bound, per tier: a verifier call with reasoning on (gpt-5.1: 27k in, 4–5k out) runs 40–90 s, and the
// run whose three rungs each hit the shared 60 s posted no verdicts at all.
export const COMPLETION_TIMEOUT_MS: Readonly<Record<TierId, number>> = { t2: 90_000, t3: 120_000 };
export const GENERATION_FETCH_MS = 15_000;
export const SINK_OVERHEAD_MS = 10_000;
export function completionWaitMs(tier: TierId): number {
  return COMPLETION_TIMEOUT_MS[tier] + GENERATION_FETCH_MS + SINK_OVERHEAD_MS;
}
// What an id with no price row is priced at, $/M tokens: the dearest list price a pinned drafting model has.
export const MAX_PRICE = { prompt: 5, completion: 25 } as const;

const EvRef = z.union([Eid, Tid]);

export const Hypothesis = z.enum([
  "credential_theft_chain",
  "persistence_setup",
  "logging_evasion",
  "exfil_staging",
  "recon",
  "privilege_escalation",
  "signing_abuse",
  "benign_deploy_pattern",
  "unknown",
]);
export type Hypothesis = z.infer<typeof Hypothesis>;

export const T2Ranking = z.strictObject({
  fid: FindingId,
  rank: z.number().int().min(1),
  why: z.string().max(200),
  ev: z.array(EvRef),
});
export const T2Correlation = z.strictObject({
  gid: Gid,
  hypothesis: Hypothesis,
  claim: z.string().min(1).max(240),
  ev: z.array(EvRef).min(1).max(6),
  confidence: z.number().min(0).max(1),
});
export const T2SeverityAdjust = z.strictObject({ fid: FindingId, to: Sev, reason: z.string().max(120) });

export const T2Output = z.strictObject({
  ranking: z.array(T2Ranking),
  correlations: z.array(T2Correlation),
  candidate_links: z.array(z.strictObject({ fids: z.tuple([FindingId, FindingId]) })),
  severity_adjust: z.array(T2SeverityAdjust),
  summary: z.string().max(400),
  first_action: TemplateId,
});
export type T2Output = z.infer<typeof T2Output>;

export const Verdict = z.enum(["supported", "unsupported", "contradicted"]);
export type Verdict = z.infer<typeof Verdict>;
export const ClaimId = z.string().regex(/^c-[0-9]{2,}$/, "expected c-<nn>");
export type ClaimId = z.infer<typeof ClaimId>;

export const T3Output = z.strictObject({
  verdicts: z.array(
    z.strictObject({
      claim_id: ClaimId,
      verdict: Verdict,
      deciding_evidence_id: EvRef,
      reason: z.string().max(120),
    }),
  ),
});
export type T3Output = z.infer<typeof T3Output>;

export const OUTPUT_SCHEMAS: Readonly<Record<TierId, z.ZodType>> = { t2: T2Output, t3: T3Output };

// The two-model stage's tiers on the v3 lock: T2 writes, so it is the `lead` role; T3 checks what T2 wrote, so it is
// the `refuter`, a model of another maker.
export const ROLE_OF_TIER: Readonly<Record<TierId, ModelRole>> = { t2: "lead", t3: "refuter" };

export function roleIds(lock: ModelsLock, tier: TierId): { primary: string; fallback: string } {
  const allow = lock.roles[ROLE_OF_TIER[tier]].allow;
  const primary = allow[0] ?? "";
  return { primary, fallback: allow[1] ?? primary };
}

// Why a lock may not ship, as sentences; empty when it may. The schema already refuses a refuter of a drafting maker;
// this adds the price rule: every allowed id needs a dated list price, or its calls cannot be counted against the caps
// (src/llm/spend.ts).
export function lockProblems(lock: ModelsLock, prices: { models: Readonly<Record<string, unknown>> }): string[] {
  const out: string[] = [];
  const drafters = new Set(DRAFTING_ROLES.flatMap((r) => lock.roles[r].allow.map(makerOf)));
  for (const [role, spec] of Object.entries(lock.roles)) {
    for (const id of spec.allow) {
      if (prices.models[id] === undefined) out.push(`${role}: ${id} has no price row in data/model-prices.json`);
      if (role === "refuter" && drafters.has(makerOf(id))) out.push(`refuter: ${id} has a drafting role's maker`);
    }
  }
  return out;
}

// Characters a token, for the size guards.
export const CHARS_PER_TOKEN = 2;

// Rough token estimate for the size guards; the router's usage is the ledger's truth.
export function estimateTokens(payload: JsonValue): number {
  return Math.ceil(JSON.stringify(payload).length / CHARS_PER_TOKEN);
}

// What an answer costs in output tokens.
export const MAX_CANDIDATE_LINKS = 20;
export const MAX_RANKING_EV = 4;
// One entry at its cap, at CHARS_PER_TOKEN: ranking `why` <= 200 chars + fid + rank + MAX_RANKING_EV refs; correlation
// `claim` <= 240 + gid + hypothesis + <= 6 refs + confidence; severity_adjust `reason` <= 120; verdict `reason` <= 120
// + a claim id + a deciding ref; the tail is `summary` <= 400 + first_action + keys.
const T2_RANKING_TOKENS = 210;
const T2_CORRELATION_TOKENS = 285;
const T2_LINK_TOKENS = 30;
const T2_SEVERITY_TOKENS = 95;
const T2_TAIL_TOKENS = 260;
const T3_VERDICT_TOKENS = 120;
const T3_TAIL_TOKENS = 20;

export function predictT2Output(deltaFindings: number, groups: number): number {
  return (
    deltaFindings * (T2_RANKING_TOKENS + T2_SEVERITY_TOKENS) +
    groups * T2_CORRELATION_TOKENS +
    MAX_CANDIDATE_LINKS * T2_LINK_TOKENS +
    T2_TAIL_TOKENS
  );
}

export function predictT3Output(claims: number): number {
  return claims * T3_VERDICT_TOKENS + T3_TAIL_TOKENS;
}

// How much of the tier's output ceiling a predicted answer may claim. `tokens_out` is not `content`: measured
// rungs were billed 4,000 completion tokens each for 2,760 characters of content, so a prediction that exactly filled
// `max_out` would still be cut.
export const OUTPUT_HEADROOM = 0.7;

export function outputBudget(lock: ModelsLock, tier: TierId): number {
  return Math.floor(lock.roles[ROLE_OF_TIER[tier]].max_out * OUTPUT_HEADROOM);
}

// The most one rung can cost: the payload's own input estimate at the id's list price (data/model-prices.json), plus
// the role's whole output ceiling at its output price.
export function rungCostUsd(
  lock: ModelsLock,
  tier: TierId,
  fallback: boolean,
  payload: JsonValue,
  prices: { models: Readonly<Record<string, { input: number; output: number }>> } | null = null,
): number {
  const ids = roleIds(lock, tier);
  const row = prices?.models[fallback ? ids.fallback : ids.primary];
  const price = row === undefined ? MAX_PRICE : { prompt: row.input, completion: row.output };
  return (
    (estimateTokens(payload) * price.prompt + lock.roles[ROLE_OF_TIER[tier]].max_out * price.completion) / 1_000_000
  );
}

export interface TierBudget {
  max_in: number;
  max_out: number;
}

export function tierBudget(lock: ModelsLock, tier: TierId): TierBudget {
  const r = lock.roles[ROLE_OF_TIER[tier]];
  return { max_in: r.max_in, max_out: r.max_out };
}
