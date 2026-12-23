// What a keeper reads when a plan tranche ends ("Never silent"). A step that ended without effect says so: the
// words never imply a partial step was left half in place (every step is all or back).

import type { PlanState, PlanStepOutcome, PlanStepWhy } from "../verifier/parse.js";
import type { PlanActionId } from "../verifier/plan/records.js";
import { displayWords } from "./display-words.js";
import { actionWords } from "./plan-words.js";

export interface StepEnd {
  readonly n: number;
  readonly act: PlanActionId;
  readonly outcome: PlanStepOutcome;
  readonly why?: PlanStepWhy;
  readonly code?: string;
}

const CONTAINED: ReadonlySet<PlanStepOutcome> = new Set(["applied", "already", "target_gone"]);
const AWS_CODE = /^[A-Za-z][A-Za-z0-9.]{0,63}$/;

const HEADING: Readonly<Record<PlanState, string>> = {
  complete: "Warden confirmed every step in this batch.",
  partial: "Some steps were confirmed in place. The remaining steps are listed below.",
  failed: "No step of this batch was confirmed in place.",
  expired_unexecuted: "This batch expired before any step started; sign a new plan to act.",
};

const OUTCOME: Readonly<Record<Exclude<PlanStepOutcome, "applied" | "already" | "target_gone">, string>> = {
  not_confirmed: "Warden could not confirm this step was in place",
  target_changed: "the target is no longer the one you signed for, so nothing was done to it",
  class_rose: "its class rose after you signed, so it waits for a second confirmation and nothing was done yet",
  protected_now: "the target became protected after you signed, so nothing was done to it",
  held_cap: "it waits for room under Defend's live caps and will be tried again until the plan expires",
  failed: "it failed and was rolled back, so nothing of it is left in place",
  not_started: "it was not started because Defend stopped this plan",
  expired: "the plan expired before it started",
};

/** The lines for one tranche's end: the heading, then each step not contained, in step order. */
export function planOutcomeWords(state: PlanState, steps: readonly StepEnd[]): string[] {
  const lines = [HEADING[state]];
  const contained = steps.filter((s) => CONTAINED.has(s.outcome)).length;
  if (state === "partial" || state === "failed") lines.push(`${contained} of ${steps.length} steps are in place.`);
  for (const s of [...steps].sort((a, b) => a.n - b.n)) {
    if (CONTAINED.has(s.outcome)) continue;
    const words = OUTCOME[s.outcome as keyof typeof OUTCOME];
    const code = s.code !== undefined && AWS_CODE.test(s.code) ? ` AWS answered ${s.code}.` : "";
    lines.push(`(${s.n}) ${displayWords(actionWords(s.act).name)}: ${words}.${code}`);
  }
  return lines;
}
