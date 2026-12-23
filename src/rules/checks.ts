import type { Finding } from "../model/index.js";
import { checkCoverage } from "./engine.js";
import type { CheckDecl, Rule, RuleCtx, RuleNeed } from "./types.js";

// Declaring a rule's checks.

// The newest full run's state an hourly check may read: a day and two hours.
export const HELD_MAX_AGE_HOURS = 26;

export function eventNeeds(needs: readonly RuleNeed[]): RuleNeed[] {
  return needs.filter((n) => n.startsWith("ev:"));
}

// Checks judged on the rule's whole need list.
export function wholeChecks(ids: readonly string[], mode: CheckDecl["mode"], needs: readonly RuleNeed[]): CheckDecl[] {
  return ids.map((id) => ({ id, mode, needs: [...needs] }));
}

// The checks this run can evaluate: every need has a usable receipt, and an hourly run's held state is fresh enough.
export function liveChecks(rule: Rule, ctx: Pick<RuleCtx, "coverage" | "held">): ReadonlySet<string> {
  return new Set(checkCoverage(rule, ctx.coverage, ctx.held).flatMap((c) => (c.evaluable ? [c.check] : [])));
}

// A rule's own guard: only findings of checks this run can evaluate leave the rule. A check that cannot be evaluated is
// UNOBSERVED by the engine's coverage, never a finding computed from what was not read.
export function gateChecks(rule: Rule, ctx: Pick<RuleCtx, "coverage" | "held">, findings: Finding[]): Finding[] {
  const live = liveChecks(rule, ctx);
  const declared = new Set((rule.checks ?? []).map((c) => c.id));
  const fact = rule.checkFact ?? "check";
  return findings.filter((f) => {
    const id = f.facts[fact];
    return typeof id !== "string" || !declared.has(id) || live.has(id);
  });
}
