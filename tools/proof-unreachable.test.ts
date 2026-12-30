import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { notInReleaseOf } from "../src/cli/authority.js";
import { DRAFT_ROUTE_KINDS } from "../src/console/authority/routes.js";
import { RAIL } from "../src/console/html.js";

// The old Proof run (attack agents, footholds, the module stack) is out of the product. Its code stays,
// compiling and tested, and nothing a customer can reach calls into it: this test holds that. The internal code is
// src/proof/**, the command's own files in src/cli (kept because tools/release/proof.ts proofGaps reads what they still
// owe), and tools/release/proof.ts itself.
//
// Alpha.4 brings back the narrow Proof, the signed result of a stolen-key test run (the owner, 11-26). Exactly one part
// of it is reachable so far: the signing path. The console drafts the run's four signed records (proof.order,
// proof.seal, proof.publish, proof.withdraw) through its one draft route, from src/console/authority/proof-forms.ts
// with its refusal words in src/console/words/proof.ts. The draft route is not the only way in: `authority submit` and
// offline signing (src/cli/authority.ts) take the same four kinds, refuse a record the form would not draft with the
// same shared check, and refuse proof.end as the draft route does. Those two modules are the files' only importers.

/** The signing path's files and their permitted importers. */
const SIGNING_PATH: Readonly<Record<string, readonly string[]>> = {
  "src/proof/wdp2/note": [
    "src/console/authority/routes.ts",
    "src/console/authority/proof-forms.ts",
    "src/signer/page.ts",
  ],
  "src/console/authority/proof-forms": ["src/console/authority/routes.ts", "src/cli/authority.ts"],
  "src/console/words/proof": [
    "src/console/authority/routes.ts",
    "src/console/authority/proof-forms.ts",
    "src/cli/authority.ts",
  ],
};

// The release decision permits only the operator’s signed-file publication and withdrawal path to reach WDP2.
const PUBLICATION_PATH = [
  "src/cli/authority.ts -> src/cli/publication",
  "src/cli/authority.ts -> src/cli/publication-reader",
  "src/cli/publication.ts -> src/cli/publication-service",
  "src/cli/publication.ts -> src/cli/publication-approval",
  "src/cli/publication.ts -> src/console/authority/proof-forms",
  "src/cli/publication.ts -> src/proof/wdp2/wdproof-verify.mjs",
  "src/cli/publication-approval.ts -> src/console/authority/proof-forms",
  "src/cli/publication-approval.ts -> src/console/words/proof",
  "src/cli/publication-approval.ts -> src/proof/wdp2/note",
  "src/cli/publication-approval.ts -> src/proof/wdp2/wdproof-verify.mjs",
  "src/cli/publication-service.ts -> src/proof/wdp2/wdproof-verify.mjs",
] as const;

const ROOT = new URL("../", import.meta.url).pathname;

function walk(dir: string, out: string[] = []): string[] {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    if (name === "node_modules" || name === "__fixtures__") continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p, out);
    else if (/\.(?:[cm]?[jt]s|[jt]sx)$/.test(name) && !/\.(?:test|d)\.(?:[cm]?[jt]s|[jt]sx)$/.test(name))
      out.push(relative(ROOT, p));
  }
  return out;
}

function moduleUses(filename: string, source: string) {
  const parsed = ts.createSourceFile(filename, source, ts.ScriptTarget.Latest);
  const literal: string[] = [];
  const computed: string[] = [];
  const reexports: string[] = [];
  const capabilities: string[] = [];
  const builtins: string[] = [];
  const protectedBindings = new Map<string, string>();
  const location = (node: ts.Node) => {
    const { line } = parsed.getLineAndCharacterOfPosition(node.getStart(parsed));
    return `${filename}: ${source.split("\n")[line]?.trim()}`;
  };
  const add = (value: ts.Node | undefined, within: ts.Node) => {
    if (value && ts.isStringLiteralLike(value)) {
      literal.push(value.text);
      if (MODULE_BUILTIN.test(value.text)) builtins.push(source.slice(within.getStart(parsed), within.end));
    } else if (value) computed.push(location(value));
  };
  for (const node of parsed.statements) {
    if (
      !ts.isImportDeclaration(node) ||
      !ts.isStringLiteralLike(node.moduleSpecifier) ||
      !protectedPath(resolved(filename, node.moduleSpecifier.text))
    )
      continue;
    const clause = node.importClause;
    if (clause?.name) protectedBindings.set(clause.name.text, node.moduleSpecifier.text);
    const bindings = clause?.namedBindings;
    if (bindings && ts.isNamespaceImport(bindings))
      protectedBindings.set(bindings.name.text, node.moduleSpecifier.text);
    if (bindings && ts.isNamedImports(bindings))
      for (const element of bindings.elements) protectedBindings.set(element.name.text, node.moduleSpecifier.text);
  }
  const visit = (node: ts.Node) => {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) add(node.moduleSpecifier, node);
    if (ts.isExportDeclaration(node)) {
      if (node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier))
        reexports.push(node.moduleSpecifier.text);
      else if (node.exportClause && ts.isNamedExports(node.exportClause)) {
        for (const item of node.exportClause.elements) {
          const from = protectedBindings.get((item.propertyName ?? item.name).text);
          if (from) reexports.push(from);
        }
      }
    }
    if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference))
      add(node.moduleReference.expression, node);
    if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument)) add(node.argument.literal, node);
    if (
      ts.isPropertyAccessExpression(node) ||
      (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression))
    ) {
      const member = ts.isPropertyAccessExpression(node)
        ? node.name.text
        : ts.isStringLiteralLike(node.argumentExpression)
          ? node.argumentExpression.text
          : "";
      if (
        member === "createRequire" ||
        member === "_load" ||
        member === "registerHooks" ||
        member === "getBuiltinModule"
      )
        capabilities.push(location(node));
    }
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const common =
        ts.isIdentifier(callee) &&
        (callee.text === "require" || (filename === "src/version.ts" && callee.text === "req"));
      const member = ts.isPropertyAccessExpression(callee)
        ? callee.name.text
        : ts.isElementAccessExpression(callee) && ts.isStringLiteralLike(callee.argumentExpression)
          ? callee.argumentExpression.text
          : null;
      if (
        callee.kind === ts.SyntaxKind.ImportKeyword ||
        common ||
        (member === "require" &&
          (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) &&
          ts.isIdentifier(callee.expression) &&
          callee.expression.text === "module")
      )
        add(node.arguments[0], node);
    }
    ts.forEachChild(node, visit);
  };
  visit(parsed);
  return { literal, computed, reexports, capabilities, builtins };
}

const moduleCache = new Map<string, ReturnType<typeof moduleUses>>();

function uses(file: string) {
  const cached = moduleCache.get(file);
  if (cached) return cached;
  const source = readFileSync(join(ROOT, file), "utf8");
  // Calls need the AST so a concatenation cannot look like its first literal. The compiler's
  // module scanner is sufficient for declarations and makes the whole-tree check cheaper.
  const literal = ts.preProcessFile(source, true, true).importedFiles.map((entry) => entry.fileName);
  const mayCallModule =
    /\b(?:import|require|createRequire|getBuiltinModule|registerHooks|_load)\b/.test(source) &&
    (/\b(?:import|require)(?:\s|\/\*[\s\S]*?\*\/|\/\/[^\r\n]*)*(?:\?\.\s*)?\(/.test(source) ||
      /\b(?:require|createRequire|getBuiltinModule|registerHooks|_load)\b/.test(source));
  const parsed =
    mayCallModule ||
    literal.some((name) => protectedPath(resolved(file, name))) ||
    source.includes("\\u") ||
    source.includes("\\x")
      ? moduleUses(file, source)
      : { literal, computed: [], reexports: [], capabilities: [], builtins: [] };
  moduleCache.set(file, parsed);
  return parsed;
}

const imports = (file: string) => uses(file).literal;

// These three lazy AWS SDK loaders serve the install's fixed SDK package table or its one credentials provider.
const SDK_LOADS = [
  "src/install/aws-call.ts: return import(pkg);",
  "src/setup/credentials.ts: const loader = deps.loader ?? ((pkg: string) => import(pkg));",
  "src/setup/gate-client.ts: export function setupCredentialSource(loader: SdkLoader = (pkg) => import(pkg)): () => Promise<Credentials> {",
].sort();

function staticText(file: string) {
  return readFileSync(join(ROOT, file), "utf8");
}

/** Where an import written in `file` points, as a repository-relative path without its extension. */
const resolved = (file: string, spec: string): string | null => {
  if (!spec.startsWith(".")) return null;
  const parts = [...file.split("/").slice(0, -1)];
  for (const seg of spec.split("/")) {
    if (seg === "..") parts.pop();
    else if (seg !== ".") parts.push(seg);
  }
  return parts.join("/").replace(/\.js$/, "");
};

function protectedPath(path: string | null): boolean {
  return (
    path !== null &&
    (path.startsWith("src/proof/") ||
      /^src\/cli\/(?:proof[-.]?|publication(?:$|[-.]))/.test(path) ||
      /^src\/console\/(?:pages|words|authority)\/proof/.test(path))
  );
}

const MODULE_BUILTIN = /^(?:node:)?(?:module|vm|worker_threads)$/;
const STANDALONE = "src/proof/wdp2/wdproof-verify.mjs";
const VERSION_SOURCE = "src/version.ts";
const STANDALONE_V1 = "src/proof/standalone.ts";
const STANDALONE_V1_IMPORT = 'import { createRequire } from "node:module";';

function loaderViolations(file: string, parsed: ReturnType<typeof moduleUses>): string[] {
  const denials = parsed.literal.filter(
    (name) =>
      /^(?:file:|data:|\/)/.test(name) ||
      (MODULE_BUILTIN.test(name) && file !== VERSION_SOURCE && !(file === STANDALONE_V1 && name === "node:module")),
  );
  for (const path of parsed.reexports) {
    const target = resolved(file, path);
    if (
      protectedPath(target) &&
      (!INTERNAL(file) ||
        target?.startsWith("src/proof/wdp2/") ||
        /^src\/cli\/publication(?:$|[-.])/.test(target ?? ""))
    )
      denials.push(path);
  }
  // One lookup, by one static import of one name: a second import of any kind could load a module.
  if (file === STANDALONE_V1 && (parsed.builtins.length !== 1 || parsed.builtins[0] !== STANDALONE_V1_IMPORT))
    denials.push("the version 1 checker's module import changed");
  const standaloneLines = [
    'if (proc?.versions?.node !== undefined && typeof proc.getBuiltinModule === "function" && proc.argv?.[1]) {',
    'const fs = proc.getBuiltinModule("node:fs");',
    'const url = proc.getBuiltinModule("node:url");',
    'const path = proc.getBuiltinModule("node:path");',
    'const loader = proc.getBuiltinModule("node:module");',
  ].map((line) => `${STANDALONE}: ${line}`);
  for (const capability of parsed.capabilities)
    if (file !== STANDALONE || !standaloneLines.includes(capability)) denials.push(capability);
  if (file === STANDALONE && parsed.capabilities.length !== standaloneLines.length)
    denials.push("the standalone reader's built-in lookups changed");
  return denials;
}

const INTERNAL = (f: string): boolean =>
  f.startsWith("src/proof/") ||
  /^src\/cli\/proof[-.]/.test(f) ||
  /^tools\/(?:proof-|comment-proof|release\/proof)/.test(f) ||
  f === "tools/build-lambda.ts";

describe("retired Proof code stays unreachable from the product", () => {
  const shipped = [...walk(join(ROOT, "src")), ...walk(join(ROOT, "launcher"))];
  const product = shipped.filter((f) => !INTERNAL(f));

  it("admits exactly the signed-file operator path and existing exceptions", () => {
    const bad: string[] = [];
    const observed: string[] = [];
    const allowed = new Set<string>(PUBLICATION_PATH);
    for (const f of product) {
      for (const spec of imports(f)) {
        const to = resolved(f, spec);
        if (to === null) continue;
        const internal = protectedPath(to);
        // principal-match is a glob matcher Defend's containment shares with the Proof referee.
        if (f === "src/defend/contain.ts" && to === "src/proof/principal-match") continue;
        // The signing path, from the one module each file names.
        if (SIGNING_PATH[to]?.includes(f) === true) continue;
        const edge = `${f} -> ${to}`;
        if (allowed.has(edge)) observed.push(edge);
        else if (internal) bad.push(edge);
      }
    }
    expect(bad).toEqual([]);
    expect(observed.sort()).toEqual([...PUBLICATION_PATH].sort());
  });

  it("restricts Node loader capabilities and re-exports on shipped sources", () => {
    expect(
      shipped.flatMap((file) => loaderViolations(file, uses(file)).map((finding) => `${file}: ${finding}`)),
    ).toEqual([]);
    const version = staticText(VERSION_SOURCE);
    expect(version).toMatch(
      /^import \{ createRequire \} from "node:module";\n+const req = createRequire\(import\.meta\.url\);\nconst pkg = req\("\.\.\/package\.json"\)/,
    );
    expect(version.match(/\b(?:req|createRequire)\b/g)).toHaveLength(4);
    expect(uses(VERSION_SOURCE).literal.filter((name) => MODULE_BUILTIN.test(name))).toEqual(["node:module"]);
    expect(uses(VERSION_SOURCE).literal).toContain("../package.json");
    // Each stand-alone checker takes createRequire once and only resolves the typed name with it; it loads nothing.
    for (const [file, taken] of [
      [STANDALONE_V1, STANDALONE_V1_IMPORT],
      [STANDALONE, "{ createRequire }) {"],
    ] as const) {
      const text = staticText(file);
      expect(text, file).toContain(taken);
      expect(text, file).toContain("program = createRequire(import.meta.url).resolve(file);");
      expect(text.match(/\bcreateRequire\b/g), file).toHaveLength(2);
    }
    expect(staticText(STANDALONE).match(/\bloader\b/g)).toHaveLength(2);
  });

  // Covered loaders: static imports, dynamic imports, re-exports, CommonJS require/module.require,
  // createRequire, Node module internals and hooks, VM/worker loaders, getBuiltinModule and file/data URLs.
  it.each([
    ["static import", "import '../proof/wdp2/wdproof-verify.mjs'"],
    ["dynamic import", "import('../proof/' + path)"],
    ["re-export", "export * from '../proof/wdp2/wdproof-verify.mjs'"],
    ["re-export through a binding", "import { report as f } from '../proof/wdp2/wdproof-verify.mjs'; export {f}"],
    ["require", "require(path)"],
    ["module.require", "module['require'](path)"],
    [
      "createRequire",
      "import {createRequire as make} from 'node:module'; const req = make(import.meta.url); req(path)",
    ],
    ["Node module internals", "Module._load(path)"],
    ["Node loader hooks", "Module.registerHooks(hooks)"],
    ["VM", "import 'node:vm'"],
    ["worker loader", "import 'node:worker_threads'"],
    ["getBuiltinModule", "const load = process.getBuiltinModule; const mod = load('node:module')"],
    ["file URL", "import('file:///app/dist/proof/wdp2/wdproof-verify.mjs')"],
    ["data URL", "import('data:text/javascript,export default 1')"],
  ])("rejects the %s fixture", (_mechanism, code) => {
    const file = "src/cli/probe.mjs";
    const parsed = moduleUses(file, code);
    expect(
      [
        ...loaderViolations(file, parsed),
        ...parsed.computed,
        ...parsed.literal.filter((name) => protectedPath(resolved(file, name))),
      ].length,
    ).toBeGreaterThan(0);
  });

  it("allows the version 1 checker exactly one import of node:module, of createRequire alone", () => {
    const found = (code: string) => loaderViolations(STANDALONE_V1, moduleUses(STANDALONE_V1, code));
    expect(found(STANDALONE_V1_IMPORT)).toEqual([]);
    expect(uses(STANDALONE_V1).builtins).toEqual([STANDALONE_V1_IMPORT]);
    for (const code of [
      "",
      'import { createRequire, registerHooks } from "node:module";',
      'import { createRequire as make } from "node:module";',
      'import * as loader from "node:module";',
      'import loader from "node:module";',
      'await import("node:module");',
      ...[
        'import { registerHooks } from "node:module";',
        STANDALONE_V1_IMPORT,
        'import "node:module";',
        'import type { Module } from "node:module";',
        'const loader = await import("node:module");',
        "const loader = await import(`node:module`);",
        'const loader = require("node:module");',
        'import loader = require("node:module");',
        'export { registerHooks } from "node:module";',
        'import { registerHooks } from "module";',
        'const loader = process.getBuiltinModule("node:module");',
      ].map((extra) => `${STANDALONE_V1_IMPORT}\n${extra}`),
    ])
      expect(found(code), code).not.toEqual([]);
  });

  it("rejects computed module paths except the three fixed AWS SDK loaders", () => {
    expect(shipped.flatMap((file) => uses(file).computed).sort()).toEqual(SDK_LOADS);
    const clients = staticText("src/install/aws-call.ts");
    const parsed = ts.createSourceFile("sdk.ts", clients, ts.ScriptTarget.Latest);
    const packages: string[] = [];
    parsed.forEachChild((node) => {
      if (!ts.isVariableStatement(node)) return;
      for (const decl of node.declarationList.declarations) {
        if (!ts.isIdentifier(decl.name) || decl.name.text !== "AWS_SDK_CLIENTS") continue;
        let value = decl.initializer;
        while (value && (ts.isAsExpression(value) || ts.isSatisfiesExpression(value))) value = value.expression;
        if (!value || !ts.isObjectLiteralExpression(value)) throw new Error("expected the fixed SDK package table");
        for (const property of value.properties) {
          if (!ts.isPropertyAssignment(property) || !ts.isObjectLiteralExpression(property.initializer))
            throw new Error("an SDK package entry must be literal");
          const pkg = property.initializer.properties.find((field) => field.name?.getText(parsed) === "pkg");
          if (!pkg || !ts.isPropertyAssignment(pkg) || !ts.isStringLiteral(pkg.initializer))
            throw new Error("an SDK package name must be literal");
          packages.push(pkg.initializer.text);
        }
      }
    });
    expect(packages.length).toBeGreaterThan(0);
    expect(packages.every((pkg) => /^@aws-sdk\/client-[a-z0-9-]+$/.test(pkg))).toBe(true);
    expect(clients).toMatch(/const spec = AWS_SDK_CLIENTS\[service\]/);
    expect(clients).toContain("const loader = opts.loader ?? runtimeLoader;");
    expect(clients).toContain("loaded = await loader(spec.pkg);");
    const credentials = staticText("src/setup/credentials.ts");
    expect(credentials).toContain('export const CREDENTIALS_PKG = "@aws-sdk/credential-provider-node";');
    expect(credentials).toContain("await loader(CREDENTIALS_PKG)");
    const gate = staticText("src/setup/gate-client.ts");
    expect(gate).toContain('import { CREDENTIALS_PKG } from "./credentials.js";');
    expect(gate).toContain("await loader(CREDENTIALS_PKG)");
  });

  it("recognizes static edges in JavaScript, including re-exports, single quotes and lazy imports", () => {
    const operator = "./publication.js";
    expect(
      moduleUses(
        "other.mjs",
        [
          `import '${operator}'`,
          `export {runPublication} from '${operator}'`,
          `import('${operator}')`,
          `require('${operator}')`,
          `// import('./ignored.js')`,
        ].join("\n"),
      ).literal,
    ).toEqual([operator, operator, operator, operator]);
    expect(moduleUses("other.js", `const path = './public' + 'ation.js'; import(path);`).computed).toHaveLength(1);
  });

  it("shares only the record note with the Proof directory", () => {
    const note = "src/proof/wdp2/note.ts";
    expect(imports(note)).toEqual([]);
    expect(readFileSync(join(ROOT, note), "utf8").trim()).toBe('export const PROOF_RECORD_NOTE = "Warden test run";');
  });

  it("is imported by no module of the release build", () => {
    const bad: string[] = [];
    for (const f of walk(join(ROOT, "tools/release")).filter((x) => !INTERNAL(x))) {
      for (const spec of imports(f)) {
        const to = resolved(f, spec);
        if (
          to !== null &&
          (to === "tools/release/proof" ||
            to.startsWith("src/proof/") ||
            /^src\/cli\/(?:proof|publication(?:$|[-.]))/.test(to))
        )
          bad.push(`${f} -> ${to}`);
      }
    }
    expect(bad).toEqual([]);
  });

  it("reaches the signing path through the draft route by exactly four kinds, each by its own form", () => {
    for (const f of Object.keys(SIGNING_PATH)) expect(existsSync(join(ROOT, `${f}.ts`)), f).toBe(true);
    const reachable = Object.entries(DRAFT_ROUTE_KINDS)
      .filter(([k, r]) => k.startsWith("proof.") && r.route !== "not_in_release")
      .map(([k, r]) => [k, r.route === "form" ? r.marker : r.route]);
    expect(reachable).toEqual([
      ["proof.order", "proof_form"],
      ["proof.seal", "proof_form"],
      ["proof.publish", "proof_form"],
      ["proof.withdraw", "proof_form"],
    ]);
    expect(DRAFT_ROUTE_KINDS["proof.end"].route).toBe("not_in_release");
  });

  it("refuses exactly proof.end in submit and offline signing, the not-in-release check they share", () => {
    const proofKinds = Object.keys(DRAFT_ROUTE_KINDS).filter((k) => k.startsWith("proof."));
    expect(proofKinds).toHaveLength(5);
    expect(proofKinds.filter((k) => notInReleaseOf(k, "{}") !== null)).toEqual(["proof.end"]);
  });

  it("has no console page, navigation entry or command table entry, and the launcher names no proof command", () => {
    expect(existsSync(join(ROOT, "src/console/pages/proof.ts")), "a console page").toBe(false);
    expect(RAIL.map((r) => `${r.href} ${r.label}`).join("\n")).not.toMatch(/proof|test run/i);
    expect(existsSync(join(ROOT, ".claude/skills/warden-proof")), "the proof skill").toBe(false);
    expect(readFileSync(join(ROOT, "launcher/warden"), "utf8")).not.toMatch(/\bproof\b/i);
    expect(readFileSync(join(ROOT, "src/cli/commands.ts"), "utf8")).not.toMatch(/proof/i);
  });
});
