import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, extname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { readDurations } from "./vitest-sequencer.js";
import { wallTimeFiles } from "./vitest-wall-time-files.js";

// The affected-test selection replaces the full run's test shards on a PR update (ci.yml, `affected`).
// Only the full tier reports `ci-full`. The affected selection takes the union of
// the following sources to cover the dependencies visible in the tree.
//
// A test is selected when any of these holds (a union, so each source only ever adds tests):
//  1. Vitest's module graph for either test config reaches a changed file from the test;
//  2. a TypeScript static-import walk (each module's runtime imports, resolved as NodeNext resolves them) reaches a
//     changed file from the test: a second, independent reading of the same imports, so a gap in one graph is covered
//     by the other;
//  3. the test's text names a changed file (its repository path, or its file name), or, for a file no module imports
//     (data, documents, fixtures, charts), names its directory: 516 test files read files through fs, which no
//     import graph sees;
//  4. a module the test reaches by import names a changed file the same way (a module that reads a data file for its
//     importers).
// A change to anything every test depends on (the toolchain, the vitest configuration and its global setup, the
// lockfiles, the Dockerfile, this workflow) selects every test, as does any failure to read either graph.
//
// Files under data/, docs/ and __fixtures__/ are read by directory as well as by name, so they select every test
// unless they are mapped below (MAPPED_INPUTS, and fixture modules that something imports). A mapped file selects
// each test that imports it, names it, builds a path above it, or can list a directory at all, directly or through
// a module or script it runs. A mapped file with no such reader, or without a reader the map pins, selects every test.

export const ROOT = fileURLToPath(new URL("..", import.meta.url));

// Every test depends on these: a change to one selects the whole suite.
export const SELECT_ALL =
  /^(?:tools\/|\.github\/|fixtures\/|src\/testing\/|launcher\/(?:fixture|setup-world)\.ts$|vitest(?:\.wall-time)?\.config\.ts$|Dockerfile$|\.dockerignore$|biome\.json$)|(?:^|\/)(?:package(?:-lock)?\.json|tsconfig[^/]*\.json|\.npmrc)$|(?:^|\/)(?:__fixtures__|fixtures)\//;

// These trees contain inputs read by directory, including the release policy discovery in infra/org/.
const ENUMERATED_INPUTS =
  /^(?:infra|data|charts|policies|deploy|docs|runbooks|assets|src\/rules)\/|(?:^|\/)(?:assets|data|templates|__fixtures__|fixtures)\//;

// vitest.config.ts names it as the global setup.
const GLOBAL_SETUP = "src/testing/__fixtures__/temp-run.ts";

const SITE_FACTS = "tools/site-facts.test.ts";
const REPO_SHAPE = "tools/repo-shape.test.ts";

// The reviewed inputs that select their readers, each with tests known to read it. The pins are a floor and not the
// selection: the readers are found in the tree on every run, and a pin that is not among them selects every test.
export const MAPPED_INPUTS: Readonly<Record<string, readonly string[]>> = {
  "data/claims.json": ["tools/claims-check.test.ts", "tools/open-core-export.test.ts"],
  "data/iam/documents.json": ["tools/gen-boundary.test.ts", "tools/policy-docs.test.ts"],
  "data/journey-budget.json": ["tools/journeys.test.ts"],
  "data/setup-refusals.tsv": ["src/setup/model-refusal.test.ts", "src/setup/stop-screen.test.ts", SITE_FACTS],
  "data/site/agents.json": [SITE_FACTS],
  "data/site/authority.json": ["tools/printed-commands.test.ts", SITE_FACTS],
  "data/site/commands.json": ["launcher/retry.test.ts", "tools/cmd-catalogue.test.ts", SITE_FACTS],
  "data/site/costs.json": ["tools/release/rehearsal.test.ts", SITE_FACTS],
  "data/site/install-inventory.json": ["src/setup/uninstall/survivors.test.ts", "tools/inventory-parity.test.ts"],
  "data/site/install-manifest.json": ["tools/shell-portability.test.ts", SITE_FACTS],
  "data/site/install-steps.json": ["src/install/copy.test.ts"],
  "data/site/licensing.json": ["tools/printed-commands.test.ts", SITE_FACTS],
  "data/site/product-facts.json": ["tools/product-facts.test.ts", "tools/release/rehearsal.test.ts", SITE_FACTS],
  "data/site/release-truth.json": ["tools/demo-guard.test.ts", SITE_FACTS],
  "data/site/setup-acts.json": ["tools/acts.test.ts", SITE_FACTS],
  "data/site/vendor.json": ["tools/vendor-statements.test.ts", SITE_FACTS],
  "data/vendor-statements.json": ["tools/open-core.test.ts", "tools/vendor-statements.test.ts"],
  "docs/DECOYS.md": ["tools/docs-links.test.ts", REPO_SHAPE],
  "docs/INDEX.md": ["tools/docs-links.test.ts", "tools/gen-index.test.ts", REPO_SHAPE],
  "docs/architecture.md": ["src/verifier/judge/limits.test.ts", "tools/footprint-why.test.ts", REPO_SHAPE],
  "docs/bad-release.md": ["tools/docs-links.test.ts", REPO_SHAPE],
  "docs/development.md": ["tools/open-core-export.test.ts", REPO_SHAPE],
  "docs/operations.md": [
    "src/install/links.test.ts",
    "src/notify/destination.test.ts",
    "tools/install-doc.test.ts",
    REPO_SHAPE,
  ],
  "docs/reference/CATALOG.md": ["src/rules/catalog.test.ts", "tools/gen-catalog.test.ts"],
  "docs/release-ceremony.md": ["tools/install-doc.test.ts", "tools/runbooks.test.ts", REPO_SHAPE],
  "docs/security-model.md": ["tools/provider-disclosures.test.ts", "tools/vendor-statements.test.ts", REPO_SHAPE],
  "src/obs/__fixtures__/telemetry.golden.json": ["src/obs/telemetry.test.ts"],
  "tools/__fixtures__/capabilities.defend.golden.json": ["src/gate/derive.test.ts", "src/release/derive.test.ts"],
  "tools/__fixtures__/capabilities.golden.json": ["src/gate/derive.test.ts", "src/release/derive.test.ts"],
};

// A fixture written as a module is in the import graphs like any source module. src/testing/ is every test's setup and
// src/rules/ is read pack by pack, so their fixtures still select every test.
const FIXTURE_MODULE = /^src\/(?!testing\/|rules\/)(?:[^/]+\/)*__fixtures__\/(?:[^/]+\/)*[^/]+(?<!\.test)\.ts$/;

const isMappedInput = (path: string): boolean => Object.hasOwn(MAPPED_INPUTS, path) || FIXTURE_MODULE.test(path);

// Code that can list a directory, copy a tree or read the index of the repository: what it opens is in no text.
const LISTS_FILES =
  /\b(?:readdir(?:Sync)?|opendir(?:Sync)?|globSync|cpSync)\b|\bls-(?:files|tree)\b|\bgit (?:grep|archive)\b|["'](?:grep|archive)["'],|(?:exec|spawn)\w*\(\s*["'](?:tar|find|grep|rsync|cp|rg)["']/;

// The files the policy and manifests parts read by path, and the scripts they run (whose import closure counts too).
export const POLICY_PATHS =
  /^((policies|infra|charts|data|deploy)\/|(deps\.allowlist|package(-lock)?\.json|setup\/package-lock\.json)$)/;
const POLICY_SCRIPTS = ["tools/check-iam-size.ts", "tools/check-manifests.ts"];

// The hosted job that opens the console in Chrome (ci.yml, `console-layout`) is no test shard, so the selection above
// never starts it. It runs when a change reaches what it opens: these paths, or anything its programs load or read.
export const LAYOUT_PATHS =
  /^(?:(?:src\/(?:console|signer)|runbooks)\/|tools\/(?:look|console-(?:layout|local|fresh))[^/]*$|\.github\/workflows\/ci\.yml$|package(?:-lock)?\.json$)/;
const LAYOUT_PROGRAMS = [
  "tools/console-layout.test.ts",
  "tools/console-local.ts",
  "tools/look-check.mjs",
  "tools/look.test.ts",
];

// A test path the affected job may pass to vitest on a command line: no whitespace, quote, glob or shell character.
const SAFE_PATH = /^[A-Za-z0-9._@+/-]+$/;

// The roots vitest.config.ts collects tests from, and the trees whose modules can import or read a changed file.
const TEST_ROOTS = ["src", "test", "tools", "launcher", "infra"];
const MODULE_ROOTS = ["src", "test", "tools", "launcher", "infra", "setup", "fixtures"];
const MODULE_EXT = new Set([".ts", ".mts", ".cts", ".js", ".mjs", ".cjs", ".tsx"]);
// The walk starts at the source roots, never at the repository root, so the build and run outputs (dist, out, coverage)
// are never under it; a source directory may share their names (src/rules/coverage holds tests). Dependencies are
// skipped at any depth.
const SKIP_DIRS = new Set(["node_modules", ".git"]);

export type Change = { status: string; path: string; oldPath?: string; binary?: boolean };
export type Selection = {
  all: boolean;
  why: string;
  tests: string[];
  sources: Record<string, number>;
  // Whether the policy and manifests parts (ci.yml `policy-part`) must run on a PR update: a changed policy, chart or data
  // file, or a change the policy checks reach by import.
  policy: boolean;
};
export type GraphReader = (root: string, changedAbs: string[]) => Promise<Set<string> | "all">;

// The NUL-delimited form from `git diff --name-status -z -M` preserves whitespace and non-ASCII paths.
export function parseNameStatus(text: string): Change[] {
  if (text === "") return [];
  const fields = text.split("\0");
  if (fields.pop() !== "") throw new Error("unterminated name-status output");
  const out: Change[] = [];
  for (let i = 0; i < fields.length; ) {
    const status = fields[i++]?.[0];
    const path = fields[i++];
    if (!status || !path) throw new Error("incomplete name-status record");
    if (status === "R" || status === "C") {
      const to = fields[i++];
      if (!to) throw new Error("incomplete name-status rename or copy");
      out.push({ status, path: to, oldPath: path });
    } else {
      out.push({ status, path });
    }
  }
  return out;
}

function walk(root: string, rel: string, into: string[]): void {
  const abs = join(root, rel);
  if (!existsSync(abs)) return;
  for (const entry of readdirSync(abs, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) walk(root, join(rel, entry.name), into);
    } else if (entry.isFile()) into.push(join(rel, entry.name).split(sep).join("/"));
  }
}

export function listFiles(root: string, roots: string[]): string[] {
  const out: string[] = [];
  for (const r of roots) walk(root, r, out);
  return out.sort();
}

export const isTestFile = (rel: string): boolean =>
  rel.endsWith(".test.ts") && TEST_ROOTS.some((r) => rel.startsWith(`${r}/`));

const isModule = (rel: string): boolean => MODULE_EXT.has(extname(rel));
const isScript = (rel: string): boolean => /\.(?:sh|bash|py)$/.test(rel) || rel === "launcher/warden";

// What a file's text must contain to name a changed path. Every changed file: its repository path (a test that reads
// a source or a document by path). A file no module imports (data, documents, fixtures, charts, templates, scripts)
// also by its file name when it has an extension (an extensionless name like `warden` is a word, not a reference),
// and by its directory written as a path in one string ("docs", "tools/release") or as join() segments
// ("tools", "release"), for the suites that list a directory and read what is in it. A directory is never matched as
// a bare prefix or a lone inner segment: "tools/" is in every import of a tools module and "release" is a word.
export function needlesFor(path: string, imported: boolean): string[] {
  const out = new Set<string>([path]);
  if (!imported) {
    const name = basename(path);
    if (extname(name)) out.add(name);
    // A module no module imports any more (a deleted or renamed one): its importers name it with a .js extension.
    if (isModule(path)) out.add(`${basename(path, extname(path))}.js`);
    const dir = dirname(path);
    if (dir && dir !== ".") {
      const segs = dir.split("/");
      for (const q of ['"', "'", "`"]) {
        out.add(`${q}${dir}${q}`);
        out.add(`${q}${dir}/${q}`);
        if (segs.length > 1) out.add(segs.map((x) => `${q}${x}${q}`).join(", "));
      }
    }
  }
  return [...out].filter((n) => n.length >= 5);
}

// A comment opens and runs nothing, and comments name files all over the tree. A line is a comment by how it starts; a
// trailing one counts only when no quote follows it, so the end of a string is never cut.
const COMMENTS = /^[ \t]*(?:\/\/|\/\*|\*(?=[ \t/]|$)|#(?!!)).*$|[ \t]\/\/ [^"'`\n]*$/gm;
export const codeOf = (text: string): string => text.replace(COMMENTS, "");

// Whether a module's or script's code can open a mapped input: it holds the file's name, or a path that leads to it. A
// path counts up to its first substitution, so `data/site/${name}.json` leads to every file of data/site; a constant
// of the same module is put in its place first. A directory's bare name counts at the end of a path or in a call that
// builds one, since "data" is also a word.
export function readsInput(path: string, reader: string, text: string): boolean {
  if (text.includes(basename(path))) return true;
  if (isModule(path) && text.includes(`${basename(path, extname(path))}.js`)) return true;
  const top = path.includes("__fixtures__/") ? "__fixtures__" : (path.split("/")[0] ?? "");
  if (!text.includes(top)) return false;
  // A script writes paths without quotes: the name beside a slash, or after a command that takes a path.
  if (isScript(reader)) {
    return new RegExp(
      `/${top}\\b|\\b${top}/|\\b(?:cd|ls|cp|mv|cat|tar|find|grep|rsync|for|open|Path)\\b[^\\n]*(?<![\\w-])${top}(?![\\w-])`,
    ).test(text);
  }
  const inside = top === "__fixtures__" ? path.slice(path.lastIndexOf("__fixtures__/")) : path;
  for (const m of text.matchAll(new RegExp(`(?<![\\w-])${top}(?:/[\\w./@{}$-]*)?`, "g"))) {
    if (m[0] !== top) {
      const named = m[0].replace(/\$\{(\w+)\}/g, (whole, id: string) => {
        const value = new RegExp(`\\bconst ${id}\\s*(?::[^=]*)?=\\s*["'\`]([^"'\`$]+)["'\`]`).exec(text);
        return value?.[1] ?? whole;
      });
      if (inside.startsWith(named.split("${")[0] ?? "")) return true;
      continue;
    }
    if (!/["'`]/.test(text[m.index + top.length] ?? "")) continue;
    const before = text[m.index - 1] ?? "";
    if (before === "/" || before === "}") return true;
    const lead = text.slice(Math.max(0, m.index - 200), m.index);
    if (/["'`]/.test(before) && /\b(?:join|resolve|URL|(?:walk|list|read)\w*)\((?:[^();]|\([^()]*\))*$/i.test(lead))
      return true;
  }
  return false;
}

// What runs what, backwards: each file's importers, and the files whose code names it as a module or script to run.
function dependents(graph: Map<string, Set<string>>, texts: Map<string, string>): Map<string, Set<string>> {
  const out = new Map<string, Set<string>>();
  const add = (file: string, by: string) => {
    const known = out.get(file);
    if (known) known.add(by);
    else out.set(file, new Set([by]));
  };
  for (const [file, deps] of graph) for (const d of deps) add(d, file);
  const named = new Map<string, string[]>();
  for (const file of texts.keys()) named.set(basename(file), [...(named.get(basename(file)) ?? []), file]);
  for (const [file, text] of texts) {
    for (const [token] of text.matchAll(/[\w@./-]*[\w-]\.(?:[mc]?ts|[mc]js|sh|bash|py)\b|\blauncher\/warden\b/g)) {
      const tail = token.replace(/^(?:\.{0,2}\/)+/, "");
      for (const hit of named.get(basename(token)) ?? []) {
        if (hit !== file && (hit === tail || hit.endsWith(`/${tail}`))) add(hit, file);
      }
    }
  }
  return out;
}

function reaching(back: Map<string, Set<string>>, from: Iterable<string>): Set<string> {
  const seen = new Set(from);
  const stack = [...seen];
  while (stack.length) {
    for (const by of back.get(stack.pop() as string) ?? []) {
      if (seen.has(by)) continue;
      seen.add(by);
      stack.push(by);
    }
  }
  return seen;
}

// The TypeScript static-import graph of what runs: for each module, the repository modules it loads (import and
// export ... from, side-effect imports, import x = require, import() and require() with a literal), resolved the way
// tsconfig.json resolves them (NodeNext). Type-only imports are left out: they are erased before a test runs, and a
// type a change breaks is the static part's (typecheck) to report.
function runtimeSpecifiers(file: string, text: string): string[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false);
  const out: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const c = node.importClause;
      const typeOnly =
        c !== undefined &&
        (c.isTypeOnly ||
          (!c.name &&
            c.namedBindings !== undefined &&
            ts.isNamedImports(c.namedBindings) &&
            c.namedBindings.elements.length > 0 &&
            c.namedBindings.elements.every((e) => e.isTypeOnly)));
      if (!typeOnly) out.push(node.moduleSpecifier.text);
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      const typeOnly =
        node.isTypeOnly ||
        (node.exportClause !== undefined &&
          ts.isNamedExports(node.exportClause) &&
          node.exportClause.elements.length > 0 &&
          node.exportClause.elements.every((e) => e.isTypeOnly));
      if (!typeOnly) out.push(node.moduleSpecifier.text);
    } else if (
      ts.isImportEqualsDeclaration(node) &&
      !node.isTypeOnly &&
      ts.isExternalModuleReference(node.moduleReference) &&
      ts.isStringLiteral(node.moduleReference.expression)
    ) {
      out.push(node.moduleReference.expression.text);
    } else if (ts.isCallExpression(node) && node.arguments.length >= 1) {
      const arg = node.arguments[0];
      const callee = node.expression;
      const loads =
        callee.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(callee) && callee.text === "require") ||
        // vi.mock / vi.doMock / vi.importActual name a module the test loads in place of, or through, the real one.
        (ts.isPropertyAccessExpression(callee) &&
          ts.isIdentifier(callee.expression) &&
          callee.expression.text === "vi" &&
          ["mock", "doMock", "importActual", "importMock"].includes(callee.name.text));
      if (loads && arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) out.push(arg.text);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

export function staticImports(root: string, files: string[]): Map<string, Set<string>> {
  const options: ts.CompilerOptions = {
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    resolveJsonModule: true,
    allowJs: true,
  };
  const host = ts.createCompilerHost(options);
  const cache = ts.createModuleResolutionCache(root, (f) => f, options);
  const graph = new Map<string, Set<string>>();
  for (const rel of files) {
    const abs = join(root, rel);
    const deps = new Set<string>();
    for (const spec of runtimeSpecifiers(abs, readFileSync(abs, "utf8"))) {
      if (!spec.startsWith(".") && !spec.startsWith("/")) continue;
      const r = ts.resolveModuleName(spec, abs, options, host, cache).resolvedModule;
      if (!r || r.resolvedFileName.includes(`${sep}node_modules${sep}`)) continue;
      const to = relative(root, r.resolvedFileName).split(sep).join("/");
      if (!to.startsWith("..")) deps.add(to);
    }
    graph.set(rel, deps);
  }
  return graph;
}

function closure(graph: Map<string, Set<string>>, from: string, memo: Map<string, Set<string>>): Set<string> {
  const seen = new Set<string>();
  const stack = [from];
  while (stack.length) {
    const cur = stack.pop() as string;
    for (const d of graph.get(cur) ?? []) {
      if (seen.has(d)) continue;
      seen.add(d);
      const known = memo.get(d);
      if (known) for (const k of known) seen.add(k);
      else stack.push(d);
    }
  }
  memo.set(from, seen);
  return seen;
}

// Query the module graph for each test config. Small fixture trees can provide only a general config.
export const vitestRelated: GraphReader = async (root, changedAbs) => {
  const { createVitest } = await import("vitest/node");
  const configs: (string | undefined)[] = [undefined];
  const isolated = join(root, "vitest.wall-time.config.ts");
  if (existsSync(isolated)) configs.push(isolated);
  const tests = new Set<string>();
  for (const config of configs) {
    const vitest = await createVitest("test", { root, config, watch: false, related: changedAbs, reporters: [] });
    try {
      for (const spec of await vitest.getRelevantTestSpecifications()) {
        tests.add(relative(root, spec.moduleId).split(sep).join("/"));
      }
    } finally {
      await vitest.close();
    }
  }
  return tests;
};

export async function selectAffected(
  root: string,
  changes: Change[],
  options: { graph?: GraphReader; tests?: string[]; modules?: string[]; staticGraph?: Map<string, Set<string>> } = {},
): Promise<Selection> {
  const tests = options.tests ?? listFiles(root, TEST_ROOTS).filter(isTestFile);
  const paths = [...new Set(changes.flatMap((c) => (c.oldPath ? [c.oldPath, c.path] : [c.path])))].sort();
  const directPolicy = paths.some((p) => POLICY_PATHS.test(p) || POLICY_SCRIPTS.includes(p));
  const all = (why: string): Selection => ({ all: true, why, tests, sources: {}, policy: directPolicy });
  if (paths.length === 0) return { all: false, why: "no file changed", tests: [], sources: {}, policy: false };
  const unsupported = changes.find((c) => (c.status !== "A" && c.status !== "M") || c.binary);
  if (unsupported) {
    return { ...all(`unsupported change record at ${JSON.stringify(unsupported.path)}`), policy: true };
  }
  const enumerated = paths.find((p) => ENUMERATED_INPUTS.test(p) && !isMappedInput(p));
  if (enumerated) return all(`${enumerated} belongs to a filesystem-enumerated input directory`);
  for (const p of paths) if (/\s/.test(p)) return all(`a changed path holds whitespace: ${JSON.stringify(p)}`);
  const trigger = paths.find((p) => SELECT_ALL.test(p) && !isMappedInput(p));
  if (trigger) return all(`${trigger} changed: every test depends on it`);

  const files = options.modules ?? listFiles(root, MODULE_ROOTS);
  const modules = files.filter(isModule);
  const sources: Record<string, number> = {};
  const picked = new Set<string>();
  const add = (source: string, files: Iterable<string>) => {
    let n = 0;
    for (const f of files) {
      if (!tests.includes(f)) continue;
      if (!picked.has(f)) n++;
      picked.add(f);
    }
    sources[source] = (sources[source] ?? 0) + n;
  };

  // A changed test is itself selected (when it still exists).
  add(
    "changed tests",
    paths.filter((p) => existsSync(join(root, p))),
  );

  // The static graph, read for every module once; it also says which changed files any module imports.
  let graph: Map<string, Set<string>>;
  try {
    graph = options.staticGraph ?? staticImports(root, modules);
  } catch (e) {
    return all(`the static import graph could not be read: ${e instanceof Error ? e.message : String(e)}`);
  }
  const imported = new Set<string>();
  for (const deps of graph.values()) for (const d of deps) imported.add(d);
  // Vitest runs the shared setup before every test, and no test imports it.
  const memo = new Map<string, Set<string>>();
  const setup = new Set([GLOBAL_SETUP, ...closure(graph, GLOBAL_SETUP, memo)]);
  const shared = paths.find((p) => setup.has(p));
  if (shared) return all(`${shared} is part of the shared test setup`);

  // Text references: tests that name a changed path, and modules that do (whose importers are then selected).
  const texts = new Map<string, string>();
  const text = (rel: string) => {
    let t = texts.get(rel);
    if (t === undefined) {
      t = readFileSync(join(root, rel), "utf8");
      texts.set(rel, t);
    }
    return t;
  };
  const namedByPath = new Map<string, string[]>();
  const naming = new Set<string>();
  // The readers of the mapped inputs, and the code that lists directories, which may read any of them.
  const inputTests = new Map<string, Set<string>>();
  const listers: string[] = [];
  try {
    const inputs = paths.filter(isMappedInput);
    if (inputs.length > 0) {
      for (const f of files) if (isModule(f) || isScript(f)) text(f);
      const code = new Map([...texts].map(([f, t]) => [f, codeOf(t)]));
      const back = dependents(graph, code);
      for (const [f, t] of code) if (LISTS_FILES.test(t)) listers.push(f);
      const listing = [...reaching(back, listers)].filter((f) => tests.includes(f));
      for (const path of inputs) {
        if (!Object.hasOwn(MAPPED_INPUTS, path) && !imported.has(path)) return all(`no module imports ${path}`);
        const direct = [...code].filter(([f, t]) => f !== path && readsInput(path, f, t)).map(([f]) => f);
        if (direct.some((f) => setup.has(f))) return all(`the shared test setup reads ${path}`);
        const own = [...reaching(back, [path, ...direct])].filter((f) => tests.includes(f));
        const missing = (MAPPED_INPUTS[path] ?? []).find((pin) => !own.includes(pin));
        if (missing) return all(`${path} is mapped to ${missing}, which does not read it`);
        if (own.length === 0) return all(`no mapped tests for ${path}`);
        for (const f of direct) naming.add(f);
        inputTests.set(path, new Set([...own, ...listing]));
      }
    }
    for (const path of paths) {
      if (inputTests.has(path)) continue;
      const needles = needlesFor(path, imported.has(path) || (isModule(path) && graph.has(path)));
      const readers: string[] = [];
      for (const module of modules) {
        if (module !== path && needles.some((needle) => text(module).includes(needle))) {
          readers.push(module);
          naming.add(module);
        }
      }
      namedByPath.set(path, readers);
    }
  } catch (error) {
    return all(`a source file could not be read: ${String(error)}`);
  }

  // Each changed path needs its own test evidence. A union could hide one unmapped file beside a well-tested one.
  const mapped = new Set<string>();
  const relatedTests: string[] = [];
  for (const test of tests) {
    const reach = closure(graph, test, memo);
    let related = false;
    for (const [path, readers] of namedByPath) {
      if (
        (test === path && existsSync(join(root, path))) ||
        reach.has(path) ||
        readers.some((module) => module === test || reach.has(module))
      ) {
        mapped.add(path);
        related = true;
      }
    }
    for (const [path, readers] of inputTests) {
      if (readers.has(test)) {
        mapped.add(path);
        related = true;
      }
    }
    if (related) relatedTests.push(test);
  }
  const reachedByChecks = new Set(POLICY_SCRIPTS.flatMap((s) => [s, ...closure(graph, s, memo)]));
  const policy =
    directPolicy || paths.some((p) => reachedByChecks.has(p)) || [...naming].some((p) => reachedByChecks.has(p));
  const unmapped = paths.find((path) => !mapped.has(path));
  if (unmapped) return { ...all(`no mapped tests for ${unmapped}`), policy };
  add("static imports and file readers", relatedTests);
  const targets = new Set([...paths, ...naming, ...listers]);

  // vitest's graph over the same targets (the existing ones: a deleted file is in no graph, only in text).
  const reader = options.graph ?? vitestRelated;
  try {
    const related = await reader(
      root,
      [...targets]
        .filter((p) => existsSync(join(root, p)) && statSync(join(root, p)).isFile())
        .map((p) => resolve(root, p)),
    );
    if (related === "all") return all("vitest's graph selected every test");
    add("vitest related", related);
  } catch (e) {
    return all(`vitest's module graph could not be read: ${e instanceof Error ? e.message : String(e)}`);
  }

  const selected = tests.filter((t) => picked.has(t));
  const unsafe = selected.find((t) => !SAFE_PATH.test(t));
  if (unsafe) return all(`a selected test path is not a plain path: ${JSON.stringify(unsafe)}`);
  return {
    all: false,
    why: `${selected.length} of ${tests.length} tests reach or name a changed file`,
    tests: selected,
    sources,
    policy,
  };
}

/** Every module the console layout job loads, found from its own programs, so only those files are parsed. */
export function consoleLayoutModules(root: string): Set<string> {
  const loaded = new Set<string>();
  let next = LAYOUT_PROGRAMS.filter((p) => existsSync(join(root, p)));
  while (next.length > 0) {
    for (const f of next) loaded.add(f);
    const deps = [...staticImports(root, next).values()].flatMap((d) => [...d]);
    next = [...new Set(deps)].filter((d) => !loaded.has(d) && isModule(d));
    for (const d of deps) if (!isModule(d)) loaded.add(d);
  }
  return loaded;
}

/** Whether a change can alter what the console layout job sees. A change it cannot follow counts as one that can. */
export function reachesConsoleLayout(root: string, changes: Change[], modules?: Set<string>): boolean {
  if (changes.some((c) => (c.status !== "A" && c.status !== "M") || c.binary)) return true;
  const paths = changes.map((c) => c.path);
  if (paths.some((p) => LAYOUT_PATHS.test(p))) return true;
  if (paths.length === 0) return false;
  const loaded = modules ?? consoleLayoutModules(root);
  if (paths.some((p) => loaded.has(p))) return true;
  const inputs = paths.filter((p) => !isModule(p) && extname(p) !== "");
  if (inputs.length === 0) return false;
  return [...loaded].filter(isModule).some((f) => {
    const code = codeOf(readFileSync(join(root, f), "utf8"));
    return inputs.some((p) => readsInput(p, f, code));
  });
}

// The longest list the affected job passes on: it travels as one build argument (an environment string inside the
// build, which Linux caps at 128 KiB) and then on one vitest command line. A longer list runs every test instead.
export const MAX_LIST_BYTES = 100_000;

// Git reports binary inputs as "-<TAB>-<TAB>path" in NUL-delimited numstat with rename detection disabled.
export function binaryPaths(text: string): Set<string> {
  const records = text.split("\0");
  if (records.pop() !== "") throw new Error("unterminated numstat output");
  const binaries = new Set<string>();
  for (const record of records) {
    const match = /^(\d+\t\d+|-\t-)\t(.+)$/s.exec(record);
    if (!match?.[2]) throw new Error("invalid numstat record");
    if (match[1] === "-\t-") binaries.add(match[2]);
  }
  return binaries;
}

// The full run's own split (ci.yml, `full_parts`).
const FULL_PARTS = 5;

// What each general part of a full run carries is one unit of load; this is how many units the files are, by the
// measured file times the shards split on.
export function loadOf(files: string[], durations = readDurations()): number {
  const sum = (list: Iterable<string>) => {
    let ms = 0;
    for (const file of list) if (!wallTimeFiles.includes(file)) ms += durations.get(file) ?? 0;
    return ms;
  };
  const full = sum(durations.keys());
  return full > 0 ? (FULL_PARTS * sum(files)) / full : 0;
}

// Parts for the affected job's matrix: about 350 files a part and no more load than a part of the full run carries,
// at most as many as the full run has.
export function partsFor(count: number, load = 0): string[] {
  const n = Math.min(FULL_PARTS, Math.max(1, Math.ceil(count / 350), Math.ceil(load)));
  return Array.from({ length: n }, (_, i) => `${i + 1}/${n}`);
}

export function partitionAffectedTests(selection: Pick<Selection, "all" | "tests">) {
  const wallTime = selection.all || selection.tests.some((file) => wallTimeFiles.includes(file));
  const general = selection.tests.filter((file) => !wallTimeFiles.includes(file));
  return { wallTime, general };
}

async function main(argv: string[]): Promise<number> {
  const at = (flag: string) => {
    const i = argv.indexOf(flag);
    return i >= 0 ? argv[i + 1] : undefined;
  };
  const changesFile = at("--changes");
  const numstatFile = at("--numstat");
  const fallback = at("--all");
  const outFile = at("--out");
  if (!outFile || (!fallback && !(changesFile && numstatFile))) {
    process.stderr.write(
      "usage: tsx tools/ci-affected.ts (--changes <file> --numstat <file> | --all <reason>) --out <file>\n",
    );
    return 2;
  }
  let s: Selection;
  let layout = true;
  try {
    if (fallback || !changesFile || !numstatFile) throw new Error(fallback);
    const binaries = binaryPaths(readFileSync(numstatFile, "utf8"));
    const changes = parseNameStatus(readFileSync(changesFile, "utf8"));
    const marked = changes.map((change) => ({ ...change, binary: binaries.has(change.path) }));
    layout = reachesConsoleLayout(ROOT, marked);
    s = await selectAffected(ROOT, marked);
  } catch (error) {
    s = {
      all: true,
      why: `selection unavailable: ${String(error)}`,
      // Discovery itself may have failed. The Docker test stage can still enumerate its own tests.
      tests: [],
      sources: {},
      policy: true,
    };
  }
  if (!s.all && s.tests.join(" ").length > MAX_LIST_BYTES) {
    s = {
      ...s,
      all: true,
      why: `${s.tests.length} tests: a list past ${MAX_LIST_BYTES} bytes runs every test`,
    };
  }
  const { wallTime, general } = partitionAffectedTests(s);
  const list = s.all ? [] : general;
  writeFileSync(outFile, list.length ? `${list.join("\n")}\n` : "");
  const count = s.all ? s.tests.length : list.length;
  process.stdout.write(
    `affected: ${s.all ? "every test" : `${count} tests`} (${s.why}); policy parts: ${s.policy}; console layout: ${layout}\n`,
  );
  for (const [k, v] of Object.entries(s.sources)) process.stdout.write(`  ${k}: +${v}\n`);
  for (const t of list) process.stdout.write(`  ${t}\n`);
  const gh = process.env.GITHUB_OUTPUT;
  if (gh) {
    // The list goes to the affected job as one space-separated output (repository test paths hold no whitespace,
    // checked above); an empty list with affected_all=true means the whole suite, and run=false means no test at all.
    const lines = [
      `run=${s.all || count > 0}`,
      // Affected runs use this flag. The full tier always runs the policy matrix.
      `policy=${s.policy}`,
      `wall_time=${wallTime}`,
      `console_layout=${layout}`,
      `affected_all=${s.all}`,
      `affected_count=${count}`,
      `affected_parts=${JSON.stringify(partsFor(s.all ? FULL_PARTS * 350 : count, loadOf(list)))}`,
      `affected_files=${list.join(" ")}`,
    ];
    writeFileSync(gh, `${lines.join("\n")}\n`, { flag: "a" });
  }
  return 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e) => {
      process.stderr.write(`ci-affected: ${e instanceof Error ? (e.stack ?? e.message) : String(e)}\n`);
      process.exit(1);
    },
  );
}
