import { readFileSync } from "node:fs";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { z } from "zod";

const root = new URL("../", import.meta.url);
const nonempty = z.string().min(1);
const Inventory = z
  .array(
    z.strictObject({
      surface: nonempty,
      watch: nonempty,
      defend: nonempty,
      missing: nonempty,
      native: nonempty,
      supported: nonempty,
      verification: nonempty,
      health: nonempty,
      rollback: nonempty,
      remaining: nonempty,
      verdict: z.enum(["covered", "offline_proven", "pending", "blocked"]),
      test: z.strictObject({ file: nonempty, name: nonempty }).optional(),
    }),
  )
  .nonempty();

const rows = Inventory.parse(JSON.parse(readFileSync(new URL("data/host-protection.json", root), "utf8")));

function testNames(file: string): Set<string> {
  expect(file).toMatch(/^(?:src|tools)\/(?:[\w-]+\/)*[\w.-]+\.test\.ts$/);
  const body = readFileSync(new URL(file, root), "utf8");
  const source = ts.createSourceFile(file, body, ts.ScriptTarget.Latest, true);
  const names = new Set<string>();
  function visit(node: ts.Node): void {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "it") {
      const name = node.arguments[0];
      if (name !== undefined && ts.isStringLiteral(name)) names.add(name.text);
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  return names;
}

describe("native host protection inventory", () => {
  it("names distinct surfaces and exactly one selected response", () => {
    expect(new Set(rows.map((row) => row.surface)).size).toBe(rows.length);
    expect(rows.filter((row) => row.verdict === "offline_proven")).toHaveLength(1);
  });

  it.each(rows)("$surface has evidence for its verdict", ({ verdict, test }) => {
    if (verdict === "pending") {
      expect(test).toBeUndefined();
      return;
    }
    expect(test, "a covered, offline_proven, or blocked surface needs repository evidence").toBeDefined();
    if (test === undefined) return;
    expect(testNames(test.file)).toContain(test.name);
  });
});
