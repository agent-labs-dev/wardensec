import { expect, it } from "vitest";
import { gradeCases } from "../__fixtures__/grade-cases.js";
import { buildRuleCtx, RuleCtxInput } from "../ctx.js";
import { runEngine } from "../engine.js";
import { isMetaRule } from "../types.js";
import { unknown } from "./types.js";

const flags = [
  ["internet", "internet"],
  ["external_principal", "externalPrincipal"],
] as const;

it.each(flags)("every graded rule clears %s when its fact is unresolved", (flag, input) => {
  const exercised = new Set<string>();
  for (const row of gradeCases) {
    const ctx = buildRuleCtx(RuleCtxInput.parse(row.input()));
    const grade = ctx.facts.grade;
    let withheld = false;
    ctx.facts.grade = (spec) => {
      const fact = spec[input];
      if (fact === undefined || fact.status !== "verified" || !fact.value) return grade(spec);
      withheld = true;
      return grade({ ...spec, [input]: unknown(fact.dimension, fact.fact, "test_unresolved", fact.provenance) });
    };
    const result = runEngine([row.rule], ctx, isMetaRule(row.rule) ? "meta" : "detect");
    expect(result.errors, row.name).toEqual([]);
    expect(result.rejected, row.name).toEqual([]);
    if (withheld) exercised.add(row.rule.id);
    expect(
      result.findings.some((f) => f.exposure[flag]),
      `${row.rule.id} ${row.name}`,
    ).toBe(false);
  }
  expect([...exercised].sort()).toMatchSnapshot();
});
