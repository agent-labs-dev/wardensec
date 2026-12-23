import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, normalize, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { DEPLOYED_ENTRY, SETUP_ENTRY, SETUP_TREE } from "../src/cli/mode.js";
import { ENV_REFUSAL_EXIT, type EnvRefusal, refusalLine } from "../src/obs/env-guard.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";

// What runs first in an entry module (isolation and boot order rules).
//
// The order is: intrinsics, then src/obs/boot.ts, then the license boot.
//   1. src/authority/kernel/intrinsics.ts is the first import of every entry module. It captures the kernel's crypto
//      and buffer references before any third-party module can run and replace them.
//   2. src/obs/boot.ts is the second import: the environment and stdout guards. It imports nothing from
//      node_modules. filled the slot, and this test also proves what the guards have done by the time it
//      finishes: under a debug variable the process has stopped, with nothing from node_modules evaluated; otherwise
//      a write to process.stdout or process.stderr that is not a log record comes out as a `stdout.foreign` record.
//   3. The license boot (src/license/boot.ts) is not an import. It runs at command start, called from
//      src/cli/dispatch.ts and src/setup/dispatch.ts, so it always runs after the first two.
//
// Two checks hold it. The static one reads each entry module and checks its first imports name the filled slots, in
// order. The dynamic one loads each entry under a module hook (tools/__fixtures__/entry-order-hook.mjs) and records
// the order in which modules evaluate: the filled slots finish, in order, before any module from node_modules
// starts, and nothing at all evaluates before intrinsics.ts. The hook is proved against a small entry in a scratch
// directory below, so a broken hook cannot pass by seeing nothing.
//
// An entry module is any source file Node can be started on: one named main.ts, or one that starts with a node
// shebang. Every script path the image starts (the deployed and setup entries in src/cli/mode.ts, and every
// /app/dist or /opt/wardensec script named in the Dockerfile or the deploy templates) must be one of them.
//
// This file spawns Node, which the linter forbids elsewhere. biome.json carries one narrow
// override for it, as it does for tools/setup-isolation.test.ts: evaluation order is a claim about Node, so it is
// proven by running Node.

const ROOT = realpathSync(fileURLToPath(new URL("..", import.meta.url)));
const HOOK = join(ROOT, "tools/__fixtures__/entry-order-hook.mjs");

interface Slot {
  readonly file: string;
  readonly owner: string;
  readonly job: string;
}

// The import slots, in order. A slot is filled when its file exists, and the slots fill from the front.
const SLOTS: readonly Slot[] = [
  {
    file: "src/authority/kernel/intrinsics.ts",
    owner: "AL-03",
    job: "captures crypto and buffer references before third-party code runs",
  },
  {
    file: "src/obs/boot.ts",
    owner: "OB-04",
    job: "environment and stdout guards",
  },
];

const filledSlots = (exists: (file: string) => boolean = (f) => existsSync(join(ROOT, f))): readonly Slot[] => {
  const filled: Slot[] = [];
  for (const slot of SLOTS) {
    if (!exists(slot.file)) break;
    filled.push(slot);
  }
  return filled;
};

// --- Entry modules ---------------------------------------------------------------------------------------------

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(join(ROOT, dir))) {
    const rel = `${dir}/${name}`;
    if (name === "__fixtures__") continue;
    if (statSync(join(ROOT, rel)).isDirectory()) out.push(...sourceFiles(rel));
    else if (name.endsWith(".ts") && !name.endsWith(".test.ts")) out.push(rel);
  }
  return out.sort();
}

function isEntryModule(file: string, source: string): boolean {
  return file.endsWith("/main.ts") || /^#!.*\bnode\b/.test(source);
}

const ENTRIES = sourceFiles("src").filter((f) => isEntryModule(f, readFileSync(join(ROOT, f), "utf8")));

// The source file a script path in the image is built from. dist/ is tsconfig.json's output and setup-dist/ is
// tsconfig.setup.json's, both with rootDir src; the Dockerfile copies them to /app/dist and /opt/wardensec.
function sourceOfImagePath(path: string): string | null {
  const strip = (rest: string): string => `src/${rest.replace(/\.js$/, ".ts")}`;
  if (path.startsWith("/app/dist/")) return strip(path.slice("/app/dist/".length));
  if (path.startsWith(`${SETUP_TREE}/`)) return strip(path.slice(SETUP_TREE.length + 1));
  return null;
}

function imageScriptPaths(): string[] {
  const texts = [readFileSync(join(ROOT, "Dockerfile"), "utf8")];
  const walk = (dir: string): void => {
    if (!existsSync(join(ROOT, dir))) return;
    for (const name of readdirSync(join(ROOT, dir))) {
      const rel = `${dir}/${name}`;
      if (statSync(join(ROOT, rel)).isDirectory()) walk(rel);
      else if (/\.(ya?ml|tpl|json)$/.test(name)) texts.push(readFileSync(join(ROOT, rel), "utf8"));
    }
  };
  walk("deploy");
  walk("charts");
  const found = new Set<string>();
  for (const text of texts) {
    for (const m of text.matchAll(/\/(?:app\/dist|opt\/wardensec)\/[A-Za-z0-9_./-]+\.js\b/g)) found.add(m[0]);
  }
  return [...found].sort();
}

// --- Static order ----------------------------------------------------------------------------------------------

// The entry's run-time module requests in source order: import declarations (side-effect imports included) and
// re-exports, minus `import type` and `export type`, which compilation erases.
function runtimeImports(file: string, source: string): string[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  const out: string[] = [];
  for (const stmt of sf.statements) {
    if (ts.isImportDeclaration(stmt) && stmt.importClause?.isTypeOnly !== true) {
      if (ts.isStringLiteral(stmt.moduleSpecifier)) out.push(stmt.moduleSpecifier.text);
    } else if (ts.isExportDeclaration(stmt) && !stmt.isTypeOnly && stmt.moduleSpecifier !== undefined) {
      if (ts.isStringLiteral(stmt.moduleSpecifier)) out.push(stmt.moduleSpecifier.text);
    }
  }
  return out;
}

// The repository file a relative specifier names, with the repository's ".js" spelling of ".ts" sources.
function resolveSpecifier(from: string, spec: string): string {
  if (!spec.startsWith("./") && !spec.startsWith("../")) return spec;
  const target = normalize(join(dirname(from), spec))
    .split("\\")
    .join("/");
  return target.endsWith(".js") ? `${target.slice(0, -3)}.ts` : target;
}

function staticOrderProblems(file: string, source: string, slots: readonly Slot[]): string[] {
  const first = runtimeImports(file, source)
    .slice(0, slots.length)
    .map((s) => resolveSpecifier(file, s));
  return slots.flatMap((slot, i) =>
    first[i] === slot.file
      ? []
      : [`${file}: import ${i + 1} is ${first[i] ?? "missing"}; it must be ${slot.file} (${slot.owner}: ${slot.job})`],
  );
}

// --- Evaluation order ------------------------------------------------------------------------------------------

interface Mark {
  readonly url: string;
  readonly at: "start" | "end";
}

interface Run {
  readonly marks: readonly Mark[];
  readonly status: number | null;
  readonly stderr: string;
}

function scratch(prefix: string): string {
  return realpathSync(makeTempDir(prefix));
}

// Loads one entry under the hook and returns the evaluation record. The child gets no inherited environment beyond
// PATH, so nothing at load time can find a credential or a configuration; `extra` adds the variables a case names.
function evaluationOrder(
  entryAbs: string,
  imports: readonly string[],
  slotAbs: readonly string[],
  extra: Readonly<Record<string, string>> = {},
): Run & { readonly stdout: string } {
  const dir = scratch("wardensec-entry-order-");
  const out = join(dir, "order.json");
  const result = spawnSync(
    process.execPath,
    ["--disable-warning=ExperimentalWarning", "--import", pathToFileURL(HOOK).href, entryAbs],
    {
      cwd: dir,
      env: {
        PATH: process.env.PATH ?? "",
        HOME: dir,
        TMPDIR: dir,
        AWS_EC2_METADATA_DISABLED: "true",
        WARDEN_ENTRY_ORDER_ENTRY: pathToFileURL(entryAbs).href,
        WARDEN_ENTRY_ORDER_IMPORTS: JSON.stringify(imports),
        WARDEN_ENTRY_ORDER_SLOTS: JSON.stringify(slotAbs.map((f) => pathToFileURL(f).href)),
        WARDEN_ENTRY_ORDER_OUT: out,
        ...extra,
      },
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 120_000,
    },
  );
  const marks = existsSync(out) ? (JSON.parse(readFileSync(out, "utf8")) as Mark[]) : [];
  return {
    marks,
    status: result.status,
    stderr: `${result.stderr ?? ""}${result.error?.message ?? ""}`,
    stdout: result.stdout ?? "",
  };
}

const isPackage = (url: string): boolean => url.includes("/node_modules/");

// What the record must show: something evaluated; the first module to start is the first slot; each slot finishes,
// in slot order; and no package module starts before the last slot has finished.
function evaluationProblems(marks: readonly Mark[], slotUrls: readonly string[]): string[] {
  const name = (url: string): string => (url.startsWith("file:") ? relative(ROOT, fileURLToPath(url)) : url);
  if (marks.length === 0) return ["nothing was recorded; the hook saw no module evaluate"];
  const problems: string[] = [];
  const first = marks[0] as Mark;
  if (slotUrls.length > 0 && first.url !== slotUrls[0]) {
    problems.push(
      `${name(first.url)} evaluated first; the first module to evaluate must be ${name(slotUrls[0] ?? "")}`,
    );
  }
  const ends = slotUrls.map((u) => marks.findIndex((m) => m.url === u && m.at === "end"));
  ends.forEach((at, i) => {
    if (at === -1) problems.push(`${name(slotUrls[i] ?? "")} never finished evaluating`);
    else if (i > 0 && at < (ends[i - 1] ?? -1))
      problems.push(`${name(slotUrls[i] ?? "")} finished before the slot ahead of it`);
  });
  // A slot that never finished leaves the whole record before it unproven, so every package in it is refused.
  const until = ends.includes(-1) ? marks.length : Math.max(0, ...ends);
  marks.slice(0, until).forEach((m) => {
    if (isPackage(m.url)) problems.push(`${name(m.url)} evaluated before the entry's first imports finished`);
  });
  return problems;
}

// --- The tree --------------------------------------------------------------------------------------------------

describe("every entry module is found", () => {
  it("finds the deployed and setup entries", () => {
    expect(ENTRIES).toContain("src/main.ts");
    expect(ENTRIES).toContain("src/setup/main.ts");
  });

  it("maps every script the image starts to an entry module this test checks", () => {
    const paths = [DEPLOYED_ENTRY, SETUP_ENTRY, ...imageScriptPaths()];
    // The walk is real: it read the deployed CMD.
    expect(imageScriptPaths()).toContain(DEPLOYED_ENTRY);
    const unmapped = paths.filter((p) => {
      const src = sourceOfImagePath(p);
      return src === null || !ENTRIES.includes(src);
    });
    expect(unmapped).toEqual([]);
  });

  it("knows a shebang file and a main.ts as entries, and an ordinary module as not one", () => {
    expect(isEntryModule("src/x/main.ts", "export {};")).toBe(true);
    expect(isEntryModule("src/x/run.ts", "#!/usr/bin/env node\nimport './a.js';")).toBe(true);
    expect(isEntryModule("src/x/run.ts", "import './a.js';")).toBe(false);
    expect(sourceOfImagePath("/app/dist/main.js")).toBe("src/main.ts");
    expect(sourceOfImagePath(`${SETUP_TREE}/setup/main.js`)).toBe("src/setup/main.ts");
  });
});

describe("the slots", () => {
  it("fill from the front: intrinsics is filled, and a later slot is never filled before an earlier one", () => {
    expect(filledSlots()[0]?.file).toBe("src/authority/kernel/intrinsics.ts");
    // filled the second slot, so both are checked from here on.
    expect(filledSlots().map((s) => s.file)).toEqual(["src/authority/kernel/intrinsics.ts", "src/obs/boot.ts"]);
    expect(filledSlots((f) => f === "src/obs/boot.ts").length).toBe(0);
    expect(filledSlots(() => true).map((s) => s.file)).toEqual(SLOTS.map((s) => s.file));
  });
});

describe("static order: the first imports of every entry module are the filled slots", () => {
  const slots = filledSlots();
  for (const entry of ENTRIES) {
    it(entry, () => {
      expect(staticOrderProblems(entry, readFileSync(join(ROOT, entry), "utf8"), slots)).toEqual([]);
    });
  }

  it("refuses an entry whose first import is anything else, and checks the reserved slot once it is filled", () => {
    const two = SLOTS.slice(0, 2);
    const one = SLOTS.slice(0, 1);
    expect(
      staticOrderProblems("src/main.ts", `import "./authority/kernel/intrinsics.js";\nimport pino from "pino";`, one),
    ).toEqual([]);
    expect(
      staticOrderProblems("src/main.ts", `import pino from "pino";\nimport "./authority/kernel/intrinsics.js";`, one),
    ).toHaveLength(1);
    expect(staticOrderProblems("src/main.ts", `import { dispatch } from "./cli/dispatch.js";`, one)).toHaveLength(1);
    expect(staticOrderProblems("src/main.ts", `export {};`, one)).toHaveLength(1);
    // A type-only import is erased, so it cannot hold the slot.
    expect(
      staticOrderProblems(
        "src/main.ts",
        `import type { Intrinsics } from "./authority/kernel/intrinsics.js";\nimport "./log.js";`,
        one,
      ),
    ).toHaveLength(1);
    // A re-export is a module request too, and counts in order.
    expect(
      staticOrderProblems("src/main.ts", `export * from "./log.js";\nimport "./authority/kernel/intrinsics.js";`, one),
    ).toHaveLength(1);
    // Once src/obs/boot.ts exists, it must be second.
    const filled = `import "./authority/kernel/intrinsics.js";\nimport "./obs/boot.js";\nimport "./log.js";`;
    expect(staticOrderProblems("src/main.ts", filled, two)).toEqual([]);
    expect(
      staticOrderProblems("src/main.ts", `import "./authority/kernel/intrinsics.js";\nimport "./log.js";`, two),
    ).toHaveLength(1);
    expect(
      staticOrderProblems(
        "src/setup/main.ts",
        `import "../obs/boot.js";\nimport "../authority/kernel/intrinsics.js";`,
        two,
      ),
    ).toHaveLength(2);
  });
});

// Entries whose whole graph is package-free by design: the zip of each holds no package
// (tools/verifier-imports.test.ts; the install gate is built package-free too).
const PACKAGE_FREE_ENTRIES: readonly string[] = ["src/verifier/main.ts", "src/gate/main.ts"];

describe("evaluation order: nothing from node_modules evaluates before the filled slots", () => {
  const slots = filledSlots();
  const slotAbs = slots.map((s) => join(ROOT, s.file));
  const slotUrls = slotAbs.map((f) => pathToFileURL(f).href);

  for (const entry of ENTRIES) {
    it(entry, () => {
      const abs = join(ROOT, entry);
      const run = evaluationOrder(abs, runtimeImports(entry, readFileSync(abs, "utf8")), slotAbs);
      // A load failure names itself in the message; a warning on stderr is not a failure.
      expect(run.status, run.stderr).toBe(0);
      expect(evaluationProblems(run.marks, slotUrls)).toEqual([]);
      // The run loaded the entry's real graph, packages included, so the check above had something to refuse. A
      // package-free entry (the Defend verifier, a closed graph) must load no package at all, and the hook must still
      // have seen its own graph.
      const packages = run.marks.filter((m) => isPackage(m.url)).length;
      if (PACKAGE_FREE_ENTRIES.includes(entry)) {
        expect(packages).toBe(0);
        expect(run.marks.length).toBeGreaterThan(5);
      } else {
        expect(packages).toBeGreaterThan(10);
      }
    }, 120_000);
  }
});

describe("what the second slot has done by the time it finishes", () => {
  const slots = filledSlots();
  const slotAbs = slots.map((s) => join(ROOT, s.file));
  const slotUrls = slotAbs.map((f) => pathToFileURL(f).href);
  const bootUrl = pathToFileURL(join(ROOT, "src/obs/boot.ts")).href;

  // One value per refusal reason. Each is harmless to Node itself: NODE_DEBUG names no real section and the
  // NODE_OPTIONS value is a flag Node admits there.
  const DEBUG_CASES: readonly { readonly name: string; readonly value: string; readonly reason: EnvRefusal }[] = [
    { name: "NODE_DEBUG", value: "wardensec_none", reason: "NODE_DEBUG" },
    { name: "AWS_SDK_JS_LOG", value: "1", reason: "AWS_SDK_JS_LOG" },
    { name: "DEBUG", value: "*", reason: "DEBUG" },
    { name: "NODE_OPTIONS", value: "--max-old-space-size=512", reason: "NODE_OPTIONS" },
  ];

  it("is the second slot", () => {
    expect(slotUrls[1]).toBe(bootUrl);
  });

  for (const entry of ENTRIES) {
    for (const c of DEBUG_CASES) {
      it(`${entry} stops in the second slot under ${c.name}, before any package evaluates`, () => {
        const abs = join(ROOT, entry);
        const run = evaluationOrder(abs, runtimeImports(entry, readFileSync(abs, "utf8")), slotAbs, {
          [c.name]: c.value,
        });
        expect(run.status, run.stderr).toBe(ENV_REFUSAL_EXIT);
        expect(run.stderr).toContain(refusalLine(c.reason));
        // Intrinsics finished; boot started and never finished; nothing from node_modules ran at all.
        expect(run.marks.some((m) => m.url === slotUrls[0] && m.at === "end")).toBe(true);
        expect(run.marks.some((m) => m.url === bootUrl && m.at === "start")).toBe(true);
        expect(run.marks.some((m) => m.url === bootUrl && m.at === "end")).toBe(false);
        expect(run.marks.filter((m) => isPackage(m.url))).toEqual([]);
        expect(run.stdout).toBe("");
      }, 60_000);
    }
  }

  // Our own records reach stdout the way pino writes them, on file descriptor 1 directly. A record-shaped line on the
  // stream path can only be a forgery (a library echoing attacker-chosen text), so it is foreign like any other.
  it("replaces every foreign write after it, on stdout and stderr, record-shaped ones too; our records go by fd 1", () => {
    // A probe imported after the two slots, as any module of an entry is: it writes as a dependency would.
    const dir = scratch("wardensec-entry-order-guard-");
    const own = JSON.stringify({
      level: "info",
      time: "2026-10-05T10:00:00.000Z",
      service: "wardensec",
      msg: "run.summary",
    });
    writeFileSync(
      join(dir, "probe.ts"),
      [
        `process.stdout.write("foreign stdout words\\n");`,
        `console.log("console words %s", "formatted");`,
        `process.stderr.write("foreign stderr words\\n");`,
        `console.error("console error words");`,
        `process.stdout.write(${JSON.stringify(`${own}\n`)});`,
        `import("node:fs").then((fs) => fs.writeSync(1, ${JSON.stringify(`${own}\n`)}));`,
        "",
      ].join("\n"),
    );
    const entry = join(dir, "entry.ts");
    const imports = [...slotUrls, pathToFileURL(join(dir, "probe.ts")).href];
    writeFileSync(entry, `${imports.map((s) => `import "${s}";`).join("\n")}\n`);
    const run = evaluationOrder(entry, imports, slotAbs);
    expect(run.status, run.stderr).toBe(0);
    expect(evaluationProblems(run.marks, slotUrls)).toEqual([]);

    const records = (text: string) =>
      text
        .split("\n")
        .filter((l) => l !== "")
        .map((l) => JSON.parse(l) as { msg: string; stream?: string; line?: { h: string; len: number } });
    const out = records(run.stdout);
    for (const words of ["foreign stdout words", "console words", "formatted"]) expect(run.stdout).not.toContain(words);
    // The direct write is not ordered against the stream's, so the records are compared as a set.
    expect(out.map((r) => r.msg).sort()).toEqual(["run.summary", "stdout.foreign", "stdout.foreign", "stdout.foreign"]);
    expect(out.filter((r) => r.msg === "stdout.foreign").map((r) => r.line?.len)).toContain(own.length);
    expect(run.stdout.split(`${own}\n`)).toHaveLength(2);
    const first = out.find((r) => r.msg === "stdout.foreign" && r.line?.len === "foreign stdout words".length);
    expect(first?.stream).toBe("stdout");
    expect(first?.line?.h).toMatch(/^[0-9a-f]{16}$/);
    expect(run.stdout).toContain(`${own}\n`);

    expect(run.stderr).not.toContain("foreign stderr words");
    expect(run.stderr).not.toContain("console error words");
    const err = records(run.stderr);
    expect(err.map((r) => [r.msg, r.stream])).toEqual([
      ["stdout.foreign", "stderr"],
      ["stdout.foreign", "stderr"],
    ]);
  }, 60_000);
});

describe("the hook and the check refuse what they name (a scratch repository)", () => {
  // A scratch tree with one CommonJS package (with a "use strict" directive and a licence comment), one ES module
  // package, a stand-in for intrinsics.ts and a source file that imports a package.
  const dir = scratch("wardensec-entry-order-proof-");
  mkdirSync(join(dir, "node_modules/legacy"), { recursive: true });
  mkdirSync(join(dir, "node_modules/modern"), { recursive: true });
  writeFileSync(join(dir, "node_modules/legacy/package.json"), JSON.stringify({ name: "legacy", main: "index.js" }));
  writeFileSync(
    join(dir, "node_modules/legacy/index.js"),
    `/*! licence */\n"use strict";\nlet strict = false;\ntry { undeclared = 1; } catch { strict = true; }\nexports.strict = strict;\n`,
  );
  writeFileSync(
    join(dir, "node_modules/modern/package.json"),
    JSON.stringify({ name: "modern", type: "module", exports: "./index.js" }),
  );
  writeFileSync(join(dir, "node_modules/modern/index.js"), `export const modern = true;\n`);
  writeFileSync(join(dir, "package.json"), JSON.stringify({ type: "module" }));
  writeFileSync(
    join(dir, "intrinsics.ts"),
    `const captured: string = "yes";\nexport const INTRINSICS = { captured };\n`,
  );
  writeFileSync(
    join(dir, "uses-package.ts"),
    `import { modern } from "modern";\nexport const used: boolean = modern;\n`,
  );
  writeFileSync(join(dir, "plain.ts"), `export const plain: number = 1;\n`);
  writeFileSync(
    join(dir, "probe.ts"),
    `import legacy from "legacy";\nif (legacy.strict !== true) throw new Error("the hook broke a use strict directive");\n`,
  );

  const slotAbs = [join(dir, "intrinsics.ts")];
  const slotUrls = slotAbs.map((f) => pathToFileURL(f).href);
  let entries = 0;
  const run = (imports: readonly string[]): Run => {
    entries += 1;
    const entry = join(dir, `entry-${entries}.ts`);
    writeFileSync(entry, `${imports.map((s) => `import "${s}";`).join("\n")}\nthrow new Error("the body ran");\n`);
    return evaluationOrder(entry, imports, slotAbs);
  };

  it("passes an entry that imports the slot first", () => {
    const r = run(["./intrinsics.js", "legacy", "./uses-package.js", "./probe.js"]);
    expect(r.status, r.stderr).toBe(0);
    expect(evaluationProblems(r.marks, slotUrls)).toEqual([]);
    // Both kinds of package were seen, and the CommonJS one kept its "use strict" (probe.ts throws otherwise).
    expect(r.marks.some((m) => m.url.endsWith("/node_modules/legacy/index.js"))).toBe(true);
    expect(r.marks.some((m) => m.url.endsWith("/node_modules/modern/index.js"))).toBe(true);
  }, 60_000);

  it("refuses a CommonJS package ahead of the slot", () => {
    const r = run(["legacy", "./intrinsics.js"]);
    expect(r.status, r.stderr).toBe(0);
    expect(evaluationProblems(r.marks, slotUrls).length).toBeGreaterThan(0);
  }, 60_000);

  it("refuses an ES module package reached through a source file ahead of the slot", () => {
    const r = run(["./uses-package.js", "./intrinsics.js"]);
    expect(r.status, r.stderr).toBe(0);
    const problems = evaluationProblems(r.marks, slotUrls);
    expect(problems.some((p) => p.includes("node_modules/modern/index.js evaluated before"))).toBe(true);
  }, 60_000);

  it("refuses a source module ahead of the first slot, even one that loads no package", () => {
    const r = run(["./plain.js", "./intrinsics.js"]);
    expect(evaluationProblems(r.marks, slotUrls)).toHaveLength(1);
  }, 60_000);

  it("refuses an empty record, and a slot that never finished", () => {
    expect(evaluationProblems([], slotUrls)).toHaveLength(1);
    const startOnly: Mark[] = [{ url: slotUrls[0] ?? "", at: "start" }];
    expect(evaluationProblems(startOnly, slotUrls)).toEqual([
      `${relative(ROOT, slotAbs[0] ?? "")} never finished evaluating`,
    ]);
    const packageThenNothing: Mark[] = [...startOnly, { url: "file:///x/node_modules/p/index.js", at: "start" }];
    expect(evaluationProblems(packageThenNothing, slotUrls)).toHaveLength(2);
  });

  it("never runs the entry's own body", () => {
    const r = run(["./plain.js"]);
    expect(r.status, r.stderr).toBe(0);
  }, 60_000);
});
