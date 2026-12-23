import { expect, it } from "vitest";
import { gradeCases } from "../src/rules/__fixtures__/grade-cases.js";
import { buildRuleCtx, RuleCtxInput } from "../src/rules/ctx.js";
import { runEngine } from "../src/rules/engine.js";
import { compareGrade, type Exception, exceptions } from "./grade-comparison.js";

function witness(row: Exception) {
  const fixture = gradeCases.find((f) => f.rule.id === row.rule && f.name === row.fixture);
  if (!fixture) throw Error(row.fixture);
  const data = fixture.input();
  const after = runEngine([fixture.rule], buildRuleCtx(RuleCtxInput.parse(data)), "detect").findings.find(
    (f) => (f.facts.code ?? f.facts.check) === row.check,
  );
  if (!after) throw Error(row.check);
  const before = structuredClone(after);
  before.severity.assigned = row.from;
  before.severity.floor = row.rule === "V-037" ? "high" : "critical";
  return { before, after, data };
}

it("covers the four historical grade corrections and the three NotPrincipal forms AWS may still deny", () => {
  expect(exceptions).toHaveLength(7);
  expect(exceptions.filter((row) => row.ruling.includes("reference_policies_elements_notprincipal"))).toHaveLength(3);
});

it.each(exceptions)("requires the enumerated row for $fixture", (row) => {
  const { data, before, after } = witness(row);
  expect(compareGrade(row.rule, row.fixture, data, before, [after], new Set())).toBe(row);
  expect(
    compareGrade(
      row.rule,
      row.fixture,
      data,
      before,
      [after],
      new Set(),
      exceptions.filter((e) => e !== row),
    ),
  ).toBeUndefined();
  expect(compareGrade(row.rule, row.fixture, data, before, [], new Set())).toBeUndefined();
});

it("rejects another lowering even if it has the same evidence", () => {
  const row = exceptions[0];
  const { data, before, after } = witness(row);
  expect(compareGrade(row.rule, "another enumeration", data, before, [after], new Set())).toBeUndefined();
});

it.each(exceptions)("checks the cited input for $fixture", (row) => {
  const { data, before, after } = witness(row);
  if (row.rule === "V-037") {
    const bucket = data.evidence?.find((r) => r.eid === row.ref);
    if (!bucket) throw Error(row.ref);
    delete bucket.material.Policy;
  } else {
    const event = data.events?.find((e) => e.tid === row.ref);
    if (!event) throw Error(row.ref);
    delete event.error_code;
  }
  expect(compareGrade(row.rule, row.fixture, data, before, [after], new Set())).toBeUndefined();
});
