import { readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

// Where the model step's result may go (Principle 1). The run holds it as `c.model` (a StageResult from
// src/llm/stage.ts). It is handed only to presentation and to the record of the run: the render and persist steps read
// it; render/*, notify/* and state/persist.ts may take it. No rule, diff, policy, state decision or other step reads
// it, so no model output can change a finding, a decision or what is marked safe. Found with the type checker: a
// property read of `model` on the Composition type, and any module that names src/llm/stage.ts.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const posix = (p: string): string => p.split(sep).join("/");
const rel = (abs: string): string => posix(relative(ROOT, abs));

// The writers and the two readers of `c.model`. The router model step is not in analyse.ts, so nothing writes
// `c.model` today; the change that wires the new model step names its one writer here.
const WRITERS = new Set<string>();
// telemetry-record.ts is the record of the run that persist_post.ts writes: it states only whether the model step ran,
// off or on, and changes nothing.
const READERS = new Set(["src/run/steps/render.ts", "src/run/steps/persist_post.ts", "src/run/telemetry-record.ts"]);
// Modules that may name the StageResult type or its module.
const CONSUMERS = [
  "src/llm/",
  "src/render/",
  "src/notify/",
  "src/state/persist.ts",
  "src/run/composition.ts",
  "src/run/analyse.ts",
  "src/run/digest.ts",
  ...READERS,
];
const STAGE = "src/llm/stage.ts";

function productFiles(dir = join(ROOT, "src")): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name !== "__fixtures__" && name !== "setup") out.push(...productFiles(p));
    } else if (name.endsWith(".ts") && !/\.(test|typecheck)\.ts$/.test(name)) out.push(p);
  }
  return out;
}

const allowed = (file: string): boolean => CONSUMERS.some((c) => (c.endsWith("/") ? file.startsWith(c) : file === c));

describe("model consumers", () => {
  it("reads c.model only in the render and persist steps, and names the stage only in presentation", () => {
    const options = ts.getParsedCommandLineOfConfigFile(
      join(ROOT, "tsconfig.json"),
      {},
      { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => undefined },
    )?.options;
    const files = productFiles();
    const program = ts.createProgram({ rootNames: files, options: { ...options, noEmit: true } });
    const checker = program.getTypeChecker();
    const reads: string[] = [];
    const writes: string[] = [];
    const namers: string[] = [];
    for (const sf of program.getSourceFiles()) {
      const file = rel(sf.fileName);
      if (!file.startsWith("src/") || sf.isDeclarationFile) continue;
      const visit = (n: ts.Node): void => {
        if (ts.isPropertyAccessExpression(n) && n.name.text === "model") {
          const owner = checker.getTypeAtLocation(n.expression).getNonNullableType();
          const decl = owner.getProperty("model")?.valueDeclaration;
          const composition = decl !== undefined && rel(decl.getSourceFile().fileName) === "src/run/composition.ts";
          if (composition) {
            const assigned =
              ts.isBinaryExpression(n.parent) &&
              n.parent.left === n &&
              n.parent.operatorToken.kind === ts.SyntaxKind.EqualsToken;
            (assigned ? writes : reads).push(file);
          }
        }
        const spec =
          (ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) &&
          n.moduleSpecifier !== undefined &&
          ts.isStringLiteral(n.moduleSpecifier)
            ? n.moduleSpecifier.text
            : ts.isImportTypeNode(n) && ts.isLiteralTypeNode(n.argument) && ts.isStringLiteral(n.argument.literal)
              ? n.argument.literal.text
              : null;
        if (spec?.startsWith(".")) {
          const target = posix(join(posix(file).split("/").slice(0, -1).join("/"), spec)).replace(/\.js$/, ".ts");
          if (target === STAGE && file !== STAGE) namers.push(file);
        }
        ts.forEachChild(n, visit);
      };
      visit(sf);
    }
    expect([...new Set(writes)]).toEqual([...WRITERS]);
    expect([...new Set(reads)].filter((f) => !READERS.has(f))).toEqual([]);
    expect(reads.length).toBeGreaterThan(0);
    expect([...new Set(namers)].filter((f) => !allowed(f))).toEqual([]);
    expect(namers.length).toBeGreaterThan(0);
  }, 180_000);
});
