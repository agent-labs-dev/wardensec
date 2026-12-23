import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { SELF_CODE_LIST, type SelfCode } from "./selfcodes.js";

// A self code with no emitter is a promise the build cannot keep, and it fails in the one direction nobody notices: the
// board is silent, the operator reads silence as health, and the pager they were told exists was never checked. Every
// code therefore sits on exactly one side of a line this test draws and the runbook must repeat: raised by this build,
// or named in runbooks/R-01.md's "Not raised by this release" list as a check that is theirs to make by hand. Neither list may
// drift from the code again without this failing.
//
// An emitter is a quoted string literal of the code in a non-test module under src/, outside the two modules that
// declare the codes. Quoted, deliberately: a code named inside a backtick template or a comment is report text or
// prose — src/selfcheck/preflight.ts names codes it does not raise itself, which is the truth, not an emitter — while
// every signal, boot error and router verdict in this build reaches its code through a double- or single-quoted
// literal. If that ever stops being true, widen this function rather than the tables.

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
// The modules that declare the codes: the old path, every area file under src/rules/selfcodes/ (split the one table
// into areas, and the index lists the legacy codes by name), and the install contract the edge codes come from. The
// observability contract (src/obs/contract.ts and each src/<subsystem>/obs.contract.ts) names codes to declare their
// runbook and channel, or to freeze them as undeclared. The threshold table (src/obs/thresholds.ts) names codes to give
// them their numbers and their owning channel, and lists NOTICE_CODES. A declaration is not an emitter.
const DECLARATIONS: readonly string[] = [
  "src/rules/selfcodes.ts",
  "src/rules/finding-checks.ts",
  "src/install/contract.ts",
  "src/obs/contract.ts",
  "src/obs/thresholds.ts",
];
const DECLARATION_DIRS: readonly string[] = ["src/rules/selfcodes/"];
const isDeclaration = (rel: string): boolean =>
  DECLARATIONS.includes(rel) || DECLARATION_DIRS.some((d) => rel.startsWith(d)) || rel.endsWith("/obs.contract.ts");

function sources(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(join(ROOT, dir))) {
    const rel = `${dir}/${entry}`;
    if (statSync(join(ROOT, rel)).isDirectory()) sources(rel, out);
    else if (entry.endsWith(".ts") && !entry.endsWith(".test.ts") && !isDeclaration(rel))
      out.push(readFileSync(join(ROOT, rel), "utf8"));
  }
  return out;
}

// A constant that only names a code is a declaration too: `export const X = "CODE" as const` satisfies the literal
// test while nothing raises it. Such a line is cut out of the text, and the code counts as raised only where the
// constant is then used, outside a comment, an import, a re-export and a `typeof`.
const CONST_DECL = /(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(["'])([A-Z][A-Z0-9_]*)\2(?:\s+as\s+const)?\s*;?/g;
const COMMENT = /\/\*[\s\S]*?\*\/|(^|\s)\/\/.*$/gm;
const MODULE_LINK =
  /(?:import|export)\s+(?:type\s+)?(?:\{[^}]*\}|\*(?:\s+as\s+[\w$]+)?|[\w$]+)\s+from\s*["'][^"']+["']\s*;?/g;

function emitterIndex(texts: readonly string[]): (code: string) => boolean {
  const constants = new Map<string, Set<string>>();
  const bodies = texts.map((t) =>
    t
      .replace(CONST_DECL, (_m, name: string, _q: string, code: string) => {
        const names = constants.get(code) ?? new Set<string>();
        names.add(name);
        constants.set(code, names);
        return "";
      })
      .replace(MODULE_LINK, ""),
  );
  const codeOnly = bodies.map((b) => b.replace(COMMENT, "$1"));
  const usedName = (name: string): boolean => {
    const use = new RegExp(`(?<![\\w$.]|typeof\\s+)${name.replace(/\$/g, "\\$")}(?![\\w$])`);
    return codeOnly.some((b) => use.test(b));
  };
  return (code) =>
    bodies.some((b) => b.includes(`"${code}"`) || b.includes(`'${code}'`)) ||
    [...(constants.get(code) ?? [])].some(usedName);
}

const emits: (code: SelfCode) => boolean = emitterIndex(sources("src"));

const RAISED = SELF_CODE_LIST.filter((c) => emits(c));
const SILENT = SELF_CODE_LIST.filter((c) => !emits(c));

function doc(path: string): string {
  return readFileSync(join(ROOT, path), "utf8");
}

// The codes named in a run of markdown: `BACKTICKED` tokens that are self codes, plus `PREFIX_*` globs expanded over
// the code list, so a table may say `DEADMAN_*` once and still be checked per code.
function codesIn(markdown: string): SelfCode[] {
  const out = new Set<SelfCode>();
  for (const m of markdown.matchAll(/`([A-Z][A-Z0-9_]*)(\*?)`/g)) {
    const name = m[1] ?? "";
    const glob = m[2] === "*";
    for (const code of SELF_CODE_LIST) {
      if (glob ? code.startsWith(name) : code === name) out.add(code);
    }
  }
  return [...out];
}

// One run of a document: from a heading or lead-in to the next landmark, both matched verbatim.
function section(markdown: string, from: string, to: string): string {
  const start = markdown.indexOf(from);
  expect(start, `${from} is no longer in the document`).toBeGreaterThanOrEqual(0);
  const rest = markdown.slice(start + from.length);
  const end = rest.indexOf(to);
  expect(end, `${to} is no longer in the document`).toBeGreaterThanOrEqual(0);
  return rest.slice(0, end);
}

const RUNBOOK = doc("runbooks/R-01.md");
const NOT_RAISED = "Not raised by this release.";
const EXPECTED = codesIn(section(RUNBOOK, "Raised by this release:", NOT_RAISED));
const PLANNED = codesIn(section(RUNBOOK, NOT_RAISED, "## Read first"));

describe("self codes: what this build can raise (K3)", () => {
  it("names at least one raised and one unraised code, so a broken parse cannot pass quietly", () => {
    expect(EXPECTED.length).toBeGreaterThan(0);
    expect(PLANNED.length).toBeGreaterThan(0);
    expect(RAISED.length).toBeGreaterThan(0);
  });

  it("does not take a constant that only names a code for an emitter", () => {
    const declared = 'export const SOME_CODE = "SOME_CODE" as const;\nexport type C = typeof SOME_CODE;\n';
    const imported = 'import { SOME_CODE } from "./codes.js";\nexport { SOME_CODE } from "./codes.js";\n';
    expect(emitterIndex([declared, imported])("SOME_CODE")).toBe(false);
    expect(emitterIndex([declared, "const s = { code: SOME_CODE };\n"])("SOME_CODE")).toBe(true);
    expect(emitterIndex(["const s = { code: OTHER.SOME_CODE };\n", declared])("SOME_CODE")).toBe(false);
    expect(emitterIndex([`// SOME_CODE, raised elsewhere\n${declared}`])("SOME_CODE")).toBe(false);
    expect(emitterIndex(['signal("SOME_CODE");\n'])("SOME_CODE")).toBe(true);
  });

  it("every code the runbook says is raised has an emitter in src/", () => {
    expect(EXPECTED.filter((c) => !emits(c))).toEqual([]);
  });

  it("no code the runbook says is not raised has an emitter", () => {
    expect(PLANNED.filter((c) => emits(c))).toEqual([]);
  });

  it("every code with no emitter is listed as not raised — silence is never left unexplained", () => {
    expect(SILENT.filter((c) => !PLANNED.includes(c))).toEqual([]);
  });

  it("the same code is never on both sides of the runbook", () => {
    expect(EXPECTED.filter((c) => PLANNED.includes(c))).toEqual([]);
  });

  it("preflight names no code this release does not raise", () => {
    const preflight = readFileSync(join(ROOT, "src/selfcheck/preflight.ts"), "utf8");
    const offenders: string[] = [];
    for (const line of preflight.split("\n")) {
      if (line.trimStart().startsWith("//")) continue;
      for (const code of SILENT) {
        if (line.includes(code)) offenders.push(`${code}: ${line.trim()}`);
      }
    }
    expect(offenders).toEqual([]);
  });
});
