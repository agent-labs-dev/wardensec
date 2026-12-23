import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const ROOT = process.cwd();

function collectFiles(relDirs: readonly string[], relFiles: readonly string[]): string[] {
  const out = new Set<string>();
  for (const f of relFiles) out.add(join(ROOT, f));
  for (const dir of relDirs) {
    const abs = join(ROOT, dir);
    for (const entry of readdirSync(abs, { withFileTypes: true })) {
      if (!entry.isFile() || !entry.name.endsWith(".ts") || entry.name.endsWith(".test.ts")) continue;
      out.add(join(abs, entry.name));
    }
  }
  return [...out].sort();
}

function stringLiterals(filePath: string): Array<{ readonly text: string; readonly line: number }> {
  const src = readFileSync(filePath, "utf8");
  const sf = ts.createSourceFile(filePath, src, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const found: Array<{ text: string; line: number }> = [];
  const visit = (node: ts.Node): void => {
    if (
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    ) {
      // Skip import/export specifiers and object property keys.
      const parent = node.parent;
      const isModulePath =
        (ts.isImportDeclaration(parent) || ts.isExportDeclaration(parent)) && parent.moduleSpecifier === node;
      const isPropKey = ts.isPropertyAssignment(parent) && parent.name === node;
      if (!isModulePath && !isPropKey) {
        const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf));
        found.push({ text: node.text, line: line + 1 });
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

describe("console vocabulary guard over Rules, Settings, Health, and Cases", () => {
  it("forbids retired rule-pack, receipt, and seed-budget synonyms in user-facing copy", () => {
    const files = collectFiles(
      ["src/console/pages/settings"],
      [
        "src/console/words/rules.ts",
        "src/console/words/rule-input-coverage.ts",
        "src/console/words/settings.ts",
        "src/console/pages/rules.ts",
        "src/console/pages/rule.ts",
        "src/console/pages/rules-updates.ts",
        "src/console/pages/rule-wizard.ts",
        "src/console/pages/health.ts",
        "src/console/pages/cases.ts",
      ],
    );
    const bannedGlobal: ReadonlyArray<{ readonly label: string; readonly pattern: RegExp }> = [
      { label: "check pack", pattern: /\bcheck packs?\b/i },
      { label: "detector pack", pattern: /\bdetector packs?\b/i },
      { label: "rule pack", pattern: /\brule packs?\b/i },
      { label: "scoped exercise receipt", pattern: /\bscoped exercise receipt\b/i },
      { label: "Cases seeded", pattern: /\bCases seeded\b/ },
      { label: "Past the seed budget", pattern: /\bPast the seed budget\b/ },
    ];
    const violations: string[] = [];
    for (const file of files) {
      const rel = file.slice(ROOT.length + 1);
      for (const { text, line } of stringLiterals(file)) {
        for (const { label, pattern } of bannedGlobal) {
          if (pattern.test(text)) violations.push(`${rel}:${line} [${label}]: ${JSON.stringify(text)}`);
        }
        if (rel === "src/console/words/rules.ts" && /\bpacks?\b/i.test(text)) {
          violations.push(`${rel}:${line} [bare pack]: ${JSON.stringify(text)}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });
});
