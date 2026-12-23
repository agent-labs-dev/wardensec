import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { ROOT } from "./policy-docs.js";

// Exit 70 means one thing: a COMPLETE, PARTIAL or DEGRADED run that ended carrying an unsuppressed SELF_DRIFT. Only the
// exit model (src/model/exit.ts) may produce it, so no other code that runs names ExitCode.SELF_DRIFT or exits with a
// literal 70. A stalled process exits 1 (src/obs/drained.ts).

const EXIT_MODEL = "src/model/exit.ts";
const SKIP = new Set(["node_modules", "dist", "setup-dist", "coverage", "__fixtures__", "__snapshots__", "testing"]);

function shipped(dir: string): string[] {
  const out: string[] = [];
  for (const e of readdirSync(join(ROOT, dir), { withFileTypes: true })) {
    if (SKIP.has(e.name)) continue;
    const rel = join(dir, e.name);
    if (e.isDirectory()) out.push(...shipped(rel));
    else if (/\.(ts|mts|js|mjs)$/.test(e.name) && !/\.test\.ts$|\.d\.ts$/.test(e.name)) out.push(rel);
  }
  return out;
}

// The file as code, comments removed, so a sentence about exit 70 is not a producer of one.
function code(text: string, file: string): string {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false, ts.ScriptKind.TS);
  return ts.createPrinter({ removeComments: true }).printFile(sf);
}

const PRODUCERS: readonly RegExp[] = [
  /ExitCode\s*\.\s*SELF_DRIFT\b/,
  /\b\w*[eE]xit\w*\s*\(\s*70\s*[,)]/,
  /\bexit_?[cC]ode\s*[:=]\s*70\b/,
  /\breturn\s+70\s*;/,
];

function seventyProducers(text: string, file: string): string[] {
  const c = code(text, file);
  return PRODUCERS.filter((re) => re.test(c)).map((re) => re.source);
}

describe("exit 70 is the exit model's alone", () => {
  it.each(["src", "tools"])(
    "finds no other exit 70 producer in %s",
    (root) => {
      const files = shipped(root).filter((file) => relative(ROOT, join(ROOT, file)) !== EXIT_MODEL);
      const hits = files.flatMap((file) =>
        seventyProducers(readFileSync(join(ROOT, file), "utf8"), file).map((pattern) => `${file}: ${pattern}`),
      );
      expect(hits).toEqual([]);
      // Under load the combined scan took 28.3 s. Each root needs its own walk and TypeScript parse.
    },
    85_000,
  );

  it("is produced by the exit model", () => {
    expect(seventyProducers(readFileSync(join(ROOT, EXIT_MODEL), "utf8"), EXIT_MODEL)).not.toEqual([]);
  });

  it("catches each producer shape and passes a comment or an unrelated 70", () => {
    for (const bad of [
      "flushAndExit(70);",
      "process.exit(70);",
      "process.exitCode = 70;",
      "const r = { exit_code: 70 };",
      "function f() { return 70; }",
      "const c = ExitCode.SELF_DRIFT;",
    ])
      expect(seventyProducers(bad, "x.ts"), bad).not.toEqual([]);
    for (const ok of ["// exits 70 on drift", "const width = 70;", "pad(70, s);", "flushAndExit(ExitCode.FAILED);"])
      expect(seventyProducers(ok, "x.ts"), ok).toEqual([]);
  });

  it("has the entry wire the drained-loop guard, which exits 1", () => {
    const main = code(readFileSync(join(ROOT, "src/main.ts"), "utf8"), "src/main.ts");
    expect(main).toMatch(/process\.on\("beforeExit", drained\.onBeforeExit\)/);
    const guard = code(readFileSync(join(ROOT, "src/obs/drained.ts"), "utf8"), "src/obs/drained.ts");
    expect(guard).toMatch(/deps\.exit\(ExitCode\.FAILED\)/);
  });
});
