import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { layerOf } from "./layers.js";

// JSON.parse only in src/json/parse.ts. JSON.parse returns `any`, and an `any` reaches a branded or decision type
// without a cast. In layers L0 to L2 every parse goes through parseUnknown, which returns `unknown`. Any reference
// counts, a call or a reference kept for later, by dot or by bracket.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const posix = (p: string): string => p.split(sep).join("/");
const OWNER = "src/json/parse.ts";

function parseSites(file: string, text: string): number[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.ES2022, true);
  const lines: number[] = [];
  const visit = (n: ts.Node): void => {
    const hit =
      (ts.isPropertyAccessExpression(n) && n.name.text === "parse" && n.expression.getText(sf) === "JSON") ||
      (ts.isElementAccessExpression(n) &&
        ts.isStringLiteralLike(n.argumentExpression) &&
        n.argumentExpression.text === "parse" &&
        n.expression.getText(sf) === "JSON");
    if (hit) lines.push(sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1);
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return lines;
}

function productFiles(dir = join(ROOT, "src")): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name !== "__fixtures__") out.push(...productFiles(p));
    } else if (name.endsWith(".ts") && !/\.(test|typecheck)\.ts$/.test(name)) out.push(posix(relative(ROOT, p)));
  }
  return out;
}

describe("JSON.parse sites", () => {
  it("finds a call, a kept reference and a bracket access; not a string or another object's parse", () => {
    expect(parseSites("a.ts", "const x = JSON.parse(s);")).toEqual([1]);
    expect(parseSites("a.ts", "const p = JSON.parse;\nconst q = JSON['parse'];")).toEqual([1, 2]);
    expect(parseSites("a.ts", 'const s = "JSON.parse(x)"; const v = Schema.parse(x);')).toEqual([]);
  });

  it("are only in src/json/parse.ts across layers L0 to L2", () => {
    const found: string[] = [];
    for (const file of productFiles()) {
      const layer = layerOf(file);
      if (file === OWNER || layer === null || layer === "L3") continue;
      for (const line of parseSites(file, readFileSync(join(ROOT, file), "utf8"))) found.push(`${file}:${line}`);
    }
    expect(found).toEqual([]);
    expect(layerOf(OWNER)).toBe("L0");
    expect(parseSites(OWNER, readFileSync(join(ROOT, OWNER), "utf8"))).toHaveLength(1);
  });
});
