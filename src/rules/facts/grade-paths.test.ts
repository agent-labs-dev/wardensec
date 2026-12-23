import { describe, expect, it } from "vitest";
import { gradeCases } from "../__fixtures__/grade-cases.js";
import { gradeObservations } from "../__fixtures__/grade-observations.js";

const table = gradeCases.map(({ rule, name, input }) => {
  let result: ReturnType<typeof gradeObservations> | undefined;
  return { id: rule.id, name, inspect: () => (result ??= gradeObservations(rule, input())) };
});

describe("grade floors and the verified facts that select each branch", () => {
  it.each(table)("$id $name", ({ inspect }) => {
    const result = inspect();
    expect(result.floors.length).toBeGreaterThan(0);
    expect(result.paths).toMatchSnapshot();
  });
  it("takes every declared escalation and lowering step", () => {
    const results = table.map((row) => row.inspect());
    const declared = new Set(results.flatMap((r) => r.declared));
    const taken = new Set(results.flatMap((r) => r.taken));
    expect([...declared].filter((branch) => !taken.has(branch)).sort()).toEqual([]);
  });
});
