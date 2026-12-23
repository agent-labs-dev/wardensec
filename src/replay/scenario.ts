// The replay harness (DESIGN): an attack told as steps, each the technique the adversary used and the rule that must
// catch it, run through the whole detection pipeline over a synthetic estate.
import type { Finding } from "../model/index.js";
import type { RuleCtxInput as RuleCtxInputType } from "../rules/ctx.js";
import { RULES, RuleCtxInput, runDetection } from "../rules/index.js";

// A step is detected by a rule and title; declared a gap, naming the rule and the title that would close it, so the
// build fails the day they appear and the step is moved to an expectation; or must stay silent: no finding of the rule
// citing the evidence record the step names (its eid) — the benign vocabulary is held to as tightly.
export type StepExpectation =
  | { rule: string; title: string }
  | { gap: string; rule: string; title: string }
  | { silent: string; rule: string };

export interface ReplayStep {
  id: string;
  // ATT&CK technique ids, as the rules cite them.
  attck: readonly string[];
  // What the adversary did, in the words a buyer reads on the board.
  what: string;
  expect: StepExpectation;
}

export interface ReplayScenario {
  id: string;
  name: string;
  steps: readonly ReplayStep[];
  input: () => RuleCtxInputType;
}

export interface StepResult {
  id: string;
  what: string;
  expected: StepExpectation;
  detected: boolean;
  // The finding ids that detected it, for the record.
  findings: string[];
  // True when the step's expectation held: a detected expectation, a gap that stayed a gap, or a silence kept.
  held: boolean;
}

export interface ReplayResult {
  scenario: string;
  steps: StepResult[];
  detected: number;
  expected: number;
  total: number;
  gaps: string[];
  // Rules the engine could not run over this estate, with the error: a scenario must not hide one.
  errors: { rule_id: string; error: string }[];
}

export function replay(scenario: ReplayScenario): ReplayResult {
  const out = runDetection({ ctx: RuleCtxInput.parse(scenario.input()), rules: RULES });
  const live: Finding[] = out.findings.filter((f) => f.state !== "UNOBSERVED");
  const steps: StepResult[] = scenario.steps.map((step) => {
    if ("gap" in step.expect) {
      const { rule, title } = step.expect;
      const closed = live.filter((f) => f.rule_id === rule && f.title === title);
      return {
        id: step.id,
        what: step.what,
        expected: step.expect,
        detected: closed.length > 0,
        findings: closed.map((f) => f.finding_id),
        held: closed.length === 0,
      };
    }
    if ("silent" in step.expect) {
      const rule = step.expect.rule;
      const eid = step.expect.silent;
      const noise = live.filter((f) => f.rule_id === rule && f.evidence.some((c) => c.ref === eid));
      return {
        id: step.id,
        what: step.what,
        expected: step.expect,
        detected: noise.length > 0,
        findings: noise.map((f) => f.finding_id),
        held: noise.length === 0,
      };
    }
    const { rule, title } = step.expect;
    const hits = live.filter((f) => f.rule_id === rule && f.title === title);
    return {
      id: step.id,
      what: step.what,
      expected: step.expect,
      detected: hits.length > 0,
      findings: hits.map((f) => f.finding_id),
      held: hits.length > 0,
    };
  });
  const isExpectation = (s: StepResult): boolean => "title" in s.expected && !("gap" in s.expected);
  const expected = steps.filter(isExpectation).length;
  return {
    scenario: scenario.id,
    steps,
    detected: steps.filter((s) => isExpectation(s) && s.detected).length,
    expected,
    total: steps.length,
    gaps: steps.filter((s) => "gap" in s.expected).map((s) => s.id),
    errors: out.engine.errors.map((e) => ({ rule_id: e.rule_id, error: e.error })),
  };
}

// What the board says of a build: the steps of the replayed attack this build detects, out of every step it knows, and
// the ones it declares it cannot yet see.
export interface ReplayCoverage {
  scenario: string;
  detected: number;
  total: number;
  gaps: readonly string[];
}
