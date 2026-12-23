import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { OBS_CODES } from "../src/rules/selfcodes/obs.js";
import { SELF_CODE_AREA_NAMES, SELF_CODE_AREAS, SELF_CODE_LIST, selfCodeArea } from "../src/rules/selfcodes.js";
import { ACT_SPECS } from "./acts.js";
import { CAPABILITY_AREAS } from "./capabilities.js";

// Three files were edited by nearly every design: the self codes, the capability rows and the act specs. Two lanes
// editing one table is a merge by hand, and a merge by hand is where a code, a grant or an act sentence goes missing
// without a test noticing. So each became one file per area, and this test holds the shape:
//
//   1. the old paths still exist, because commands, the Dockerfile and many imports name them, but they hold no
//      entry: only re-exports and, for the two tools, the command line;
//   2. each directory holds exactly the area files the plan names, and its index registers each one once;
//   3. no area file imports another area file, so an edit to one area never needs a change in a second;
//   4. an area registers only its own entries. The obs area is the one the plan names: it registers only obs codes,
//      and the obs and relay capability areas grant only to obs and relay.

const ROOT = fileURLToPath(new URL("..", import.meta.url));

function source(rel: string): ts.SourceFile {
  return ts.createSourceFile(rel, readFileSync(join(ROOT, rel), "utf8"), ts.ScriptTarget.ES2022, true);
}

// A module by its path from the repository root. Vite cannot follow a variable import that names a .js file that is
// really .ts, so the file is named as it is on disk.
async function load(rel: string): Promise<Record<string, unknown>> {
  return (await import(/* @vite-ignore */ pathToFileURL(join(ROOT, rel)).href)) as Record<string, unknown>;
}

function moduleFiles(dir: string): string[] {
  return readdirSync(join(ROOT, dir))
    .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"))
    .map((f) => f.replace(/\.ts$/, ""))
    .sort();
}

interface ImportSeen {
  from: string;
  typeOnly: boolean;
}

function importsOf(file: ts.SourceFile): ImportSeen[] {
  const out: ImportSeen[] = [];
  for (const statement of file.statements) {
    if (ts.isImportDeclaration(statement) && ts.isStringLiteral(statement.moduleSpecifier)) {
      out.push({ from: statement.moduleSpecifier.text, typeOnly: statement.importClause?.isTypeOnly === true });
    }
    if (
      ts.isExportDeclaration(statement) &&
      statement.moduleSpecifier &&
      ts.isStringLiteral(statement.moduleSpecifier)
    ) {
      out.push({ from: statement.moduleSpecifier.text, typeOnly: statement.isTypeOnly });
    }
  }
  return out;
}

// The statements a legacy path may hold. A re-export, an import, and for the two tools the command line they always
// were: its usage text, its argument shape, its parser, its main and the guard that runs it.
const CLI_NAMES = new Set(["USAGE", "Args", "parseArgs", "main"]);

function legacyIssues(rel: string, allowCli: boolean): string[] {
  return legacyIssuesOf(source(rel), allowCli);
}

function legacyIssuesOf(file: ts.SourceFile, allowCli: boolean): string[] {
  const rel = file.fileName;
  const issues: string[] = [];
  for (const statement of file.statements) {
    if (ts.isExportDeclaration(statement) && statement.moduleSpecifier !== undefined) continue;
    if (allowCli && ts.isImportDeclaration(statement)) continue;
    if (allowCli && ts.isIfStatement(statement)) continue;
    if (allowCli && ts.isFunctionDeclaration(statement) && CLI_NAMES.has(statement.name?.text ?? "")) continue;
    if (allowCli && ts.isInterfaceDeclaration(statement) && CLI_NAMES.has(statement.name.text)) continue;
    if (allowCli && ts.isVariableStatement(statement)) {
      const names = statement.declarationList.declarations.map((d) => (ts.isIdentifier(d.name) ? d.name.text : ""));
      if (names.every((n) => CLI_NAMES.has(n))) continue;
    }
    issues.push(`${rel}: ${statement.getText().split("\n")[0]}`);
  }
  return issues;
}

const SELF_CODE_FILES = [
  "authority",
  "core",
  "defend",
  "index",
  "install",
  "intel",
  // the event lane worker's own codes.
  "lane",
  "license",
  "obs",
  "release",
  "witness",
] as const;

const CAPABILITY_FILES = [
  "authority",
  "broker",
  // the checks function's area.
  "checks",
  "console",
  "defend",
  "gate",
  "index",
  "obs",
  "relay",
  "scanner",
  "witness",
] as const;

// Beside one file per act, the acts directory holds the index, the types every act is written against, and the
// sentences two acts share because they submit the same template.
// and the hub parameter list the acts that submit the hub template share.
const ACT_SUPPORT = ["defaulted", "hub", "index", "pricing", "spec"] as const;

describe("the legacy paths hold no entries", () => {
  it("src/rules/selfcodes.ts only re-exports the index", () => {
    expect(legacyIssues("src/rules/selfcodes.ts", false)).toEqual([]);
    expect(importsOf(source("src/rules/selfcodes.ts")).map((i) => i.from)).toEqual(["./selfcodes/index.js"]);
  });

  it("tools/capabilities.ts and tools/acts.ts are the command line and a re-export of the index", () => {
    expect(legacyIssues("tools/capabilities.ts", true)).toEqual([]);
    expect(legacyIssues("tools/acts.ts", true)).toEqual([]);
    for (const [rel, dir] of [
      ["tools/capabilities.ts", "./capabilities/"],
      ["tools/acts.ts", "./acts/"],
    ] as const) {
      const local = importsOf(source(rel)).filter((i) => i.from.startsWith(dir));
      expect([...new Set(local.map((i) => i.from))], rel).toEqual([`${dir}index.js`]);
    }
  });

  it("catches an entry written into a legacy path", () => {
    const parse = (text: string): ts.SourceFile =>
      ts.createSourceFile("tools/capabilities.ts", text, ts.ScriptTarget.ES2022, true);
    expect(legacyIssuesOf(parse('export * from "./capabilities/index.js";\n'), true)).toEqual([]);
    expect(legacyIssuesOf(parse("export const ROWS = [1];\n"), true)).toEqual([
      "tools/capabilities.ts: export const ROWS = [1];",
    ]);
    expect(legacyIssuesOf(parse("function rowsOf(): number[] { return []; }\n"), true)).toHaveLength(1);
    // The self-code path has no command line, so even a usage line is an entry there.
    expect(legacyIssuesOf(parse('const USAGE = "x";\n'), false)).toHaveLength(1);
  });
});

describe("one file per area, each registered once", () => {
  it("holds exactly the self-code area files, and the index registers each one in the plan's order", () => {
    expect(moduleFiles("src/rules/selfcodes")).toEqual([...SELF_CODE_FILES]);
    expect([...SELF_CODE_AREA_NAMES].sort()).toEqual(SELF_CODE_FILES.filter((f) => f !== "index"));
  });

  it("holds exactly the capability area files, and the index registers each one once", () => {
    expect(moduleFiles("tools/capabilities")).toEqual([...CAPABILITY_FILES]);
    const names = CAPABILITY_AREAS.map((a) => a.area);
    expect(new Set(names).size).toBe(names.length);
    expect([...names].sort()).toEqual(CAPABILITY_FILES.filter((f) => f !== "index"));
  });

  it("holds one file per act, named by its id, and nothing else but the index, the types and the shared sentences", () => {
    const acts = ACT_SPECS.map((a) => a.id.toLowerCase());
    expect(moduleFiles("tools/acts")).toEqual([...acts, ...ACT_SUPPORT].sort());
  });

  it("registers each area in its index on one line of its own", () => {
    const index = readFileSync(join(ROOT, "src/rules/selfcodes/index.ts"), "utf8");
    for (const area of SELF_CODE_AREA_NAMES) {
      const table = `${area.toUpperCase()}_CODES`;
      expect(index.match(new RegExp(`^  ${area}: ${table},$`, "gm"))?.length, area).toBe(1);
    }
    const capabilities = readFileSync(join(ROOT, "tools/capabilities/index.ts"), "utf8");
    for (const { area } of CAPABILITY_AREAS) {
      expect(capabilities.match(new RegExp(`^  ${area.toUpperCase()}_AREA,$`, "gm"))?.length, area).toBe(1);
    }
    const acts = readFileSync(join(ROOT, "tools/acts/index.ts"), "utf8");
    for (const { id } of ACT_SPECS) expect(acts.match(new RegExp(`^  ${id},$`, "gm"))?.length, id).toBe(1);
  });
});

describe("no area file reaches into another", () => {
  // An area file may import types from its own index (erased at run time, so no cycle) and anything outside its
  // directory. It may never import a sibling area: that is the coupling the split exists to remove.
  const cases: { dir: string; areas: readonly string[]; shared: readonly string[] }[] = [
    { dir: "src/rules/selfcodes", areas: SELF_CODE_FILES.filter((f) => f !== "index"), shared: [] },
    { dir: "tools/capabilities", areas: CAPABILITY_FILES.filter((f) => f !== "index"), shared: [] },
    { dir: "tools/acts", areas: ACT_SPECS.map((a) => a.id.toLowerCase()), shared: ["spec", "defaulted", "hub"] },
  ];
  for (const { dir, areas, shared } of cases) {
    it(`${dir}: imports only types from the index, and no sibling area`, () => {
      const issues: string[] = [];
      for (const area of areas) {
        for (const i of importsOf(source(`${dir}/${area}.ts`))) {
          if (!i.from.startsWith("./")) continue;
          const target = i.from.slice(2).replace(/\.js$/, "");
          if (target === "index" && i.typeOnly) continue;
          if (shared.includes(target)) continue;
          issues.push(`${dir}/${area}.ts imports ${i.from}${i.typeOnly ? " (types)" : ""}`);
        }
      }
      expect(issues).toEqual([]);
    });
  }
});

describe("an area registers only its own entries", () => {
  it("the obs area registers only obs codes, written in obs.ts itself", () => {
    const obs = Object.keys(OBS_CODES).sort();
    const attributed = SELF_CODE_LIST.filter((code) => selfCodeArea(code) === "obs").sort();
    expect(attributed).toEqual(obs);
    expect(SELF_CODE_AREAS.obs).toBe(OBS_CODES);
    // No spread: an obs code is a line in obs.ts, never another table pulled in.
    const text = readFileSync(join(ROOT, "src/rules/selfcodes/obs.ts"), "utf8");
    expect(text).not.toMatch(/\.\.\.[A-Z_]+/);
  });

  it("each self-code area's table is the one its own file exports", async () => {
    for (const area of SELF_CODE_AREA_NAMES) {
      const mod = await load(`src/rules/selfcodes/${area}.ts`);
      expect(mod[`${area.toUpperCase()}_CODES`], area).toBe(SELF_CODE_AREAS[area]);
    }
  });

  it("each capability area's object is the one its own file exports", async () => {
    for (const area of CAPABILITY_AREAS) {
      const mod = await load(`tools/capabilities/${area.area}.ts`);
      expect(mod[`${area.area.toUpperCase()}_AREA`], area.area).toBe(area);
    }
  });

  it("the obs and relay capability areas grant only to obs and relay, and own no shared list", () => {
    const obs = CAPABILITY_AREAS.find((a) => a.area === "obs");
    const relay = CAPABILITY_AREAS.find((a) => a.area === "relay");
    expect(obs?.who).toEqual(["obs"]);
    expect(relay?.who).toEqual(["relay"]);
    expect(obs?.dial).toEqual([]);
    expect(relay?.dial).toEqual([]);
  });

  it("each act's spec is the one its own file exports", async () => {
    for (const spec of ACT_SPECS) {
      const mod = await load(`tools/acts/${spec.id.toLowerCase()}.ts`);
      expect(mod[spec.id], spec.id).toBe(spec);
    }
  });
});
