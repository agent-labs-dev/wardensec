import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

// The install plan's step codes (A02, A11, A06c) are the setup tool's names. A console page says what the step does.
const CONSOLE = new URL("../", import.meta.url).pathname;
const ROOT = new URL("../../../", import.meta.url).pathname;
const SCANNED = ["src/console/words", "src/console/pages", "src/footprint", "src/install/kube/prerequisites.ts"];
const STEP_CODE = /\bA\d{2}[a-z]?\b/;

function files(path: string): string[] {
  const at = join(ROOT, path);
  if (path.endsWith(".ts")) return [at];
  return readdirSync(at, { recursive: true, encoding: "utf8" })
    .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && !f.includes("__fixtures__"))
    .map((f) => join(at, f));
}

function literals(file: string): string[] {
  const src = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
  const out: string[] = [];
  const walk = (n: ts.Node): void => {
    if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateLiteralToken(n)) {
      out.push(n.text);
    }
    // An object key is a name in code, never a word on a page.
    if (ts.isPropertyAssignment(n)) {
      walk(n.initializer);
      return;
    }
    ts.forEachChild(n, walk);
  };
  walk(src);
  return out;
}

describe("console words name no install step by its code", () => {
  it("holds no step code in a words file, a page, the footprint tables or the cluster prerequisites Install shows", () => {
    const hits = SCANNED.flatMap(files).flatMap((f) =>
      literals(f)
        .filter((s) => STEP_CODE.test(s))
        .map((s) => `${relative(CONSOLE, f)}: ${s.slice(0, 80)}`),
    );
    expect(hits).toEqual([]);
  });
});
