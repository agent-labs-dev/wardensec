import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

// The apply path and the
// retire path are separate trees. Nothing under src/gate/apply/** or the hands (src/gate/kube/**, and the hands' client
// src/install/kube/client.ts) can reach src/gate/retire/**, so a bug in the apply path cannot delete; nothing under
// src/gate/retire/** can reach the apply path or the hands' client, so a bug in the retire path cannot create. No gate
// module reaches model code or the intelligence tree, and the retire tree reaches no package at all. The packages the
// rest of the gate still reaches are pinned below as debt for slice (tools/gate-bundle.test.ts), which builds the zip
// that may hold none. Only run-time imports count: a whole `import type` is erased.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const rel = (abs: string) => relative(ROOT, abs).split("\\").join("/");

function sources(dir: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(join(ROOT, dir), { withFileTypes: true })) {
    const p = `${dir}/${e.name}`;
    if (e.isDirectory()) {
      if (e.name !== "__fixtures__") out.push(...sources(p));
    } else if (e.name.endsWith(".ts") && !e.name.endsWith(".test.ts")) out.push(p);
  }
  return out;
}

/**
 * Every specifier a module imports or re-exports at run time. A whole `import type` or `export type` declaration is
 * erased by the compiler; `import { type X }` is not (verbatimModuleSyntax keeps it as an import), so it counts.
 */
function specifiers(file: string): string[] {
  const sf = ts.createSourceFile(file, readFileSync(join(ROOT, file), "utf8"), ts.ScriptTarget.Latest, true);
  const out: string[] = [];
  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) && ts.isStringLiteral(n.moduleSpecifier)) {
      if (n.importClause?.isTypeOnly !== true) out.push(n.moduleSpecifier.text);
    } else if (ts.isExportDeclaration(n) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) {
      if (!n.isTypeOnly) out.push(n.moduleSpecifier.text);
    } else if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const a = n.arguments[0];
      out.push(a !== undefined && ts.isStringLiteral(a) ? a.text : "<computed>");
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

/** The closure from `entries`: repository files, and packages by name. */
function closure(entries: readonly string[]): { files: Set<string>; packages: Set<string> } {
  const files = new Set<string>();
  const packages = new Set<string>();
  const queue = [...entries];
  while (queue.length > 0) {
    const f = queue.shift() as string;
    if (files.has(f)) continue;
    files.add(f);
    if (!f.endsWith(".ts")) continue;
    for (const s of specifiers(f)) {
      if (s.startsWith("./") || s.startsWith("../")) {
        const base = resolve(ROOT, dirname(f), s);
        const ts_ = base.replace(/\.js$/, ".ts");
        const target = existsSync(ts_) ? ts_ : base;
        expect(existsSync(target), `${f} imports ${s}`).toBe(true);
        queue.push(rel(target));
      } else if (!s.startsWith("node:")) {
        packages.add(s.startsWith("@") ? s.split("/").slice(0, 2).join("/") : (s.split("/")[0] as string));
      }
    }
  }
  return { files, packages };
}

const APPLY = [...sources("src/gate/apply"), ...sources("src/gate/kube"), "src/install/kube/client.ts"];
const RETIRE = sources("src/gate/retire");
const GATE = [...sources("src/gate"), "src/install/kube/client.ts"];
const under = (files: Set<string>, prefix: string) => [...files].filter((f) => f.startsWith(prefix));

describe("the gate's import graph", () => {
  it("has both trees", () => {
    expect(APPLY).toContain("src/gate/kube/apply.ts");
    expect(RETIRE).toContain("src/gate/retire/index.ts");
    expect(RETIRE).toContain("src/gate/retire/kube.ts");
  });

  it("the apply path and the hands cannot reach the retire tree", () => {
    expect(under(closure(APPLY).files, "src/gate/retire/")).toEqual([]);
  });

  it("the apply path and the hands cannot reach a failed create's removals, and those reach neither tree", () => {
    expect(under(closure(APPLY).files, "src/gate/recover/")).toEqual([]);
    const { files, packages } = closure(sources("src/gate/recover"));
    for (const prefix of ["src/gate/apply/", "src/gate/kube/", "src/gate/retire/"]) {
      expect(under(files, prefix), prefix).toEqual([]);
    }
    expect([...packages]).toEqual([]);
  });

  it("the retire tree cannot reach the apply path, the hands or their client", () => {
    const { files, packages } = closure(RETIRE);
    expect(under(files, "src/gate/apply/")).toEqual([]);
    expect(under(files, "src/gate/kube/")).toEqual([]);
    expect([...files].filter((f) => f === "src/install/kube/client.ts" || f === "src/gate/main.ts")).toEqual([]);
    expect([...packages]).toEqual([]);
  });

  it("no gate module reaches model code or the intelligence tree", () => {
    const { files } = closure(GATE);
    for (const prefix of ["src/llm/", "src/intel/", "node_modules/"]) expect(under(files, prefix), prefix).toEqual([]);
  });

  // Known debt, pinned so it can only shrink: the release deriver (src/gate/apply/derive.ts through src/release/derive)
  // reaches these packages. The value sources and the chart renderer the gate adopts with do not (render-lite.ts,
  // edge-values.ts). The gate zip may hold none of them; tools/gate-bundle.test.ts owns emptying this
  // list.
  it("reaches no package beyond the pinned debt", () => {
    const { packages } = closure(GATE);
    const DEBT = ["canonicalize", "yaml", "zod"];
    expect([...packages].filter((p) => !DEBT.includes(p))).toEqual([]);
  });
});
