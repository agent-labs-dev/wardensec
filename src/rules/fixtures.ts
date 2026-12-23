import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { z } from "zod";
import { calibrateAll } from "../calibrate/severity.js";
import { parseUnknown } from "../json/parse.js";
import type { Finding } from "../model/index.js";
import { FactValue, NonNegInt, RuleId, Sev, Token } from "../model/index.js";
import { buildRuleCtx, RuleCtxInput } from "./ctx.js";
import { type EngineResult, runEngine } from "./engine.js";
import { isMetaRule, type Rule } from "./types.js";

// fixtures/rules/<id>/{pos,neg,empty}/*.json: a serialised RuleCtxInput plus expectations. The rule fixture test runs
// every registered rule's fixtures through the engine; an empty fixture must come back UNOBSERVED (I9), never as zero
// findings on a clean scope.
export const FixtureKind = z.enum(["positive", "negative", "empty"]);
export type FixtureKind = z.infer<typeof FixtureKind>;

const FactKey = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/);

export const FixtureExpect = z.strictObject({
  findings: NonNegInt.optional(),
  min_findings: NonNegInt.optional(),
  // Set equality on facts.code (meta rules).
  codes: z.array(Token).optional(),
  // The engine skipped the rule or reported an unobserved need.
  unobserved: z.boolean().default(false),
  skipped: z.boolean().optional(),
  // Keyed by facts.code, by "<fact>=<value>", or "*" for every finding.
  severities: z.record(z.string().regex(/^(\*|[A-Za-z0-9_.:/*+=-]{1,160})$/), Sev).optional(),
  // Each entry must be a subset of at least one finding's facts.
  facts: z.array(z.record(FactKey, FactValue)).optional(),
  titles: z.array(z.string()).optional(),
  errors: NonNegInt.optional(),
  rejected: NonNegInt.optional(),
});
export type FixtureExpect = z.infer<typeof FixtureExpect>;

export const RuleFixture = z.strictObject({
  name: z.string().min(1).max(120),
  rule_id: RuleId,
  kind: FixtureKind,
  input: RuleCtxInput,
  expect: FixtureExpect,
});
export type RuleFixture = z.infer<typeof RuleFixture>;

export function repoRoot(): string {
  return fileURLToPath(new URL("../../", import.meta.url));
}

export function loadRuleFixture(relPath: string, root: string = repoRoot()): RuleFixture {
  const text = readFileSync(resolve(root, relPath), "utf8");
  return RuleFixture.parse(parseUnknown(text));
}

export interface FixtureResult {
  findings: Finding[];
  engine: EngineResult;
  failures: string[];
}

function subset(expected: Record<string, unknown>, actual: Record<string, unknown>): boolean {
  return Object.entries(expected).every(([k, v]) => actual[k] === v);
}

// "*" = every finding; "<fact>=<value>" = findings whose fact equals value; anything else = facts.code.
function selectFindings(findings: readonly Finding[], selector: string): Finding[] {
  if (selector === "*") return [...findings];
  const eq = selector.indexOf("=");
  if (eq > 0) {
    const key = selector.slice(0, eq);
    const value = selector.slice(eq + 1);
    return findings.filter((f) => String(f.facts[key]) === value);
  }
  return findings.filter((f) => String(f.facts.code) === selector);
}

export function runFixture(rule: Rule, fixture: RuleFixture): FixtureResult {
  const failures: string[] = [];
  if (fixture.rule_id !== rule.id) failures.push(`fixture names ${fixture.rule_id}, ran ${rule.id}`);
  const ctx = buildRuleCtx(fixture.input);
  const engine = runEngine([rule], ctx, isMetaRule(rule) ? "meta" : "detect");
  const findings = calibrateAll(engine.findings, new Map(), ctx.run.packs).findings;
  const e = fixture.expect;

  const skipped = engine.skipped.some((s) => s.rule_id === rule.id);
  // A rule that cannot decide a clause on an OK receipt holds it as an UNOBSERVED finding of its own (a record that
  // never answered the question, V-041's RoleLastUsedRead): that is the rule asserting the gap (I9) as surely as a
  // non-OK receipt is.
  const unobserved =
    skipped ||
    engine.unobserved.some((u) => u.rule_id === rule.id) ||
    engine.findings.some((f) => f.rule_id === rule.id && f.state === "UNOBSERVED");
  if (e.unobserved && !unobserved) failures.push("expected UNOBSERVED, rule was fully observed");
  if (!e.unobserved && skipped) failures.push("rule was skipped for missing needs");
  if (e.skipped !== undefined && e.skipped !== skipped) failures.push(`skipped=${String(skipped)}`);
  if (fixture.kind === "empty" && !unobserved && !isMetaRule(rule))
    failures.push("empty fixture must assert UNOBSERVED");
  if (fixture.kind === "empty" && isMetaRule(rule) && findings.length === 0)
    failures.push("empty input must not read as clean");
  if (fixture.kind === "negative" && findings.length !== 0)
    failures.push(`negative fixture produced ${findings.length}`);
  if (fixture.kind === "positive" && findings.length === 0) failures.push("positive fixture produced no finding");
  if (e.findings !== undefined && findings.length !== e.findings)
    failures.push(`findings ${findings.length} != ${e.findings}`);
  if (e.min_findings !== undefined && findings.length < e.min_findings)
    failures.push(`findings ${findings.length} < ${e.min_findings}`);
  if (e.errors !== undefined && engine.errors.length !== e.errors)
    failures.push(`errors ${engine.errors.length} != ${e.errors}`);
  if (e.rejected !== undefined && engine.rejected.length !== e.rejected)
    failures.push(`rejected ${engine.rejected.length} != ${e.rejected}`);
  if (e.codes !== undefined) {
    const actual = new Set(findings.map((f) => String(f.facts.code)));
    const expected = new Set(e.codes);
    if (actual.size !== expected.size || [...expected].some((c) => !actual.has(c))) {
      failures.push(`codes ${[...actual].sort().join(",")} != ${[...expected].sort().join(",")}`);
    }
  }
  if (e.severities !== undefined) {
    for (const [selector, sev] of Object.entries(e.severities)) {
      const matching = selectFindings(findings, selector);
      if (matching.length === 0) failures.push(`no finding for severity check ${selector}`);
      for (const f of matching) {
        if (f.severity.assigned !== sev) failures.push(`${selector}: ${f.severity.assigned} != ${sev}`);
      }
    }
  }
  if (e.facts !== undefined) {
    for (const expected of e.facts) {
      if (!findings.some((f) => subset(expected, f.facts)))
        failures.push(`no finding carries facts ${JSON.stringify(expected)}`);
    }
  }
  if (e.titles !== undefined) {
    for (const t of e.titles) if (!findings.some((f) => f.title === t)) failures.push(`no finding titled ${t}`);
  }
  return { findings, engine, failures };
}
