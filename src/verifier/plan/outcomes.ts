import type { Json } from "../../authority/kernel/strictjson.js";
import type { DefendEntry } from "../ledger.js";
import {
  PLAN_CHURN_WHAT,
  PLAN_STEP_OUTCOMES,
  type PlanChurnWhat,
  type PlanStepOutcome,
  type PlanStepWhy,
} from "../parse.js";
import type { ResponsePlan } from "./records.js";

type Obj = { readonly [key: string]: Json };

/** The outcomes that count a step as contained. */
export const CONTAINED: readonly PlanStepOutcome[] = Object.freeze(["applied", "already", "target_gone"]);

/** The outcomes that do not count a step's actors as contained, so a paired `target_gone` does not count either. */
export const UNCONTAINED: readonly PlanStepOutcome[] = Object.freeze([
  "failed",
  "not_confirmed",
  "target_changed",
  "class_rose",
  "protected_now",
  "not_started",
  "expired",
]);

/**
 * The steps of the plan that count as contained, from each step's latest outcome: `applied` and `already`, and
 * `target_gone` only when no step serving one of its actors ended uncontained.
 */
export function containedSteps(plan: ResponsePlan, last: ReadonlyMap<number, PlanStepOutcome>): Set<number> {
  const bad = new Set<string>();
  for (const s of plan.steps) {
    const o = last.get(s.n);
    if (o !== undefined && UNCONTAINED.includes(o)) for (const a of s.actor_ids) bad.add(a);
  }
  const out = new Set<number>();
  for (const s of plan.steps) {
    const o = last.get(s.n);
    if (o === "applied" || o === "already") out.add(s.n);
    else if (o === "target_gone" && !s.actor_ids.some((a) => bad.has(a))) out.add(s.n);
  }
  return out;
}

/** Each step's final outcome, why and code; a step with none once the plan expired and no tranche is open is expired. */
export interface StepEnd {
  readonly seq: number;
  outcome: PlanStepOutcome;
  why?: PlanStepWhy;
  code?: string;
  churn?: readonly PlanChurnWhat[];
}

export function stepEnds(entries: readonly DefendEntry[], plan_hash: string): Map<number, StepEnd> {
  const ends = new Map<number, StepEnd>();
  for (const e of entries) {
    if (e.kind !== "plan_step_outcome" || e.act_hash !== plan_hash) continue;
    const s = e.step as Obj | undefined;
    if (typeof s?.n !== "number" || !(PLAN_STEP_OUTCOMES as readonly unknown[]).includes(s.outcome)) continue;
    ends.set(s.n as number, {
      seq: e.seq,
      outcome: s.outcome as PlanStepOutcome,
      ...(typeof s.why === "string" ? { why: s.why as PlanStepWhy } : {}),
      ...(typeof s.code === "string" ? { code: s.code } : {}),
      ...(Array.isArray(s.churn)
        ? { churn: s.churn.filter((c): c is PlanChurnWhat => (PLAN_CHURN_WHAT as readonly Json[]).includes(c)) }
        : {}),
    });
  }
  return ends;
}

export const outcomesOf = (ends: ReadonlyMap<number, StepEnd>) =>
  new Map([...ends].map(([n, step]) => [n, step.outcome] as const));

export const lastOutcomes = (entries: readonly DefendEntry[], plan_hash: string) =>
  outcomesOf(stepEnds(entries, plan_hash));
