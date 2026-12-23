import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";

// The kernel purity rules, read from the source.
//
// The kernel is the whole trusted base for authority. Its answers must depend on its arguments and its compiled-in
// data and on nothing else: not the clock, not the environment, not the network, not the host's locale, not chance,
// and not a crypto function some other module replaced. These rules make that checkable by reading the source:
//
//   imports only node:crypto, sibling kernel files and JSON under kernel/data/. Only intrinsics.ts may import
//              node:crypto, and it imports nothing else. No dynamic import, no require, no import-equals. Type-only
//              imports are held to the same rule.
//   intrinsics every use of crypto, Buffer, X509Certificate, TextEncoder and TextDecoder goes through intrinsics.ts.
//   ambient no process, fetch, require, globalThis, eval, Function, timers, performance or Intl, and no
//              import.meta. These are the ways to reach the environment, the network, code from text or time.
//   time no Date in any value position: not Date.now, not new Date(x), not Date.UTC. The Date global is not
//              captured, so code loaded later can replace it and move what a signed time means; the kernel's one
//              calendar is clock.ts civilUtcMs. A function that depends on time takes `now: Now`: a parameter
//              named now is typed Now, a parameter typed Now is named now, and nothing else in the kernel is named
//              now. An exported function that judges at one instant without a Now takes that instant as an
//              AwsInstant (an S3 LastModified or a Now's early reading), never as a plain number.
//   chance no Math.random.
//   parsing no JSON.parse outside strictjson.ts.
//   locale no localeCompare and no toLocale* method: the fold must give the same answer on every host.
//   state no top-level let or var. A module-level variable would let one call's answer depend on an earlier
//              call.
//
// Only Math.<name> other than random, JSON.stringify and (in strictjson.ts) JSON.parse may name Math or JSON at all,
// and nothing may name Date, so an alias such as `const D = Date` is refused rather than followed.
//
// Test files are outside the rules: a test may use the clock, vitest and the real crypto as an oracle. The checker is
// proved against small in-memory sources below.

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const KERNEL = "src/authority/kernel/";
const DATA = `${KERNEL}data/`;
const INTRINSICS_FILE = `${KERNEL}intrinsics.ts`;
const STRICTJSON_FILE = `${KERNEL}strictjson.ts`;

// Globals no kernel file may name, with the reason given in a failure.
const AMBIENT: ReadonlyMap<string, string> = new Map([
  ["process", "reads the environment"],
  ["require", "loads a module by name"],
  ["module", "reaches the module system"],
  ["exports", "reaches the module system"],
  ["__dirname", "reads the file system layout"],
  ["__filename", "reads the file system layout"],
  ["fetch", "reaches the network"],
  ["XMLHttpRequest", "reaches the network"],
  ["WebSocket", "reaches the network"],
  ["globalThis", "reaches every global, including the ones above"],
  ["global", "reaches every global, including the ones above"],
  ["eval", "runs text as code"],
  ["Function", "runs text as code"],
  ["WebAssembly", "runs code the source does not show"],
  ["performance", "reads the clock"],
  ["setTimeout", "depends on time"],
  ["setInterval", "depends on time"],
  ["setImmediate", "depends on time"],
  ["queueMicrotask", "depends on scheduling"],
  ["Intl", "depends on the host's locale"],
]);

// Globals only intrinsics.ts may name: it captures them before any third-party module can replace them.
const CAPTURED: ReadonlySet<string> = new Set([
  "crypto",
  "Buffer",
  "X509Certificate",
  "TextEncoder",
  "TextDecoder",
  "SubtleCrypto",
  "CryptoKey",
]);

// Methods whose answer depends on the host's locale.
const LOCALE_METHODS: ReadonlySet<string> = new Set([
  "localeCompare",
  "toLocaleString",
  "toLocaleLowerCase",
  "toLocaleUpperCase",
  "toLocaleDateString",
  "toLocaleTimeString",
]);

const NOW_TYPE = "Now";
const INSTANT_TYPE = "AwsInstant";

// Parameter names that say "the instant this is judged at". In an exported function with no `now: Now`, a parameter
// named so must be typed AwsInstant: a plain number would let a caller pass a node clock (attack IN-A3).
const INSTANT_NAME = /^(at|atMs|instant|instantMs|when|whenMs|lastModified|lastModifiedMs|last_modified_ms)$/;

// Every module reference in a source file, in source order.
interface ModuleReference {
  readonly specifier: string | null;
  readonly how: "import" | "export" | "import-equals" | "import-type" | "dynamic-import";
  readonly line: number;
}

// require is refused as a name (AMBIENT), wherever it appears, so it needs no case here.
function moduleReferences(sf: ts.SourceFile): ModuleReference[] {
  const out: ModuleReference[] = [];
  const lineOf = (node: ts.Node): number => sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1;
  const literal = (node: ts.Node | undefined): string | null =>
    node !== undefined && ts.isStringLiteralLike(node) ? node.text : null;
  const visit = (node: ts.Node): void => {
    if (ts.isImportDeclaration(node)) {
      out.push({ specifier: literal(node.moduleSpecifier), how: "import", line: lineOf(node) });
    } else if (ts.isExportDeclaration(node) && node.moduleSpecifier !== undefined) {
      out.push({ specifier: literal(node.moduleSpecifier), how: "export", line: lineOf(node) });
    } else if (ts.isImportEqualsDeclaration(node)) {
      out.push({ specifier: null, how: "import-equals", line: lineOf(node) });
    } else if (ts.isImportTypeNode(node)) {
      const arg = node.argument;
      out.push({
        specifier: ts.isLiteralTypeNode(arg) ? literal(arg.literal) : null,
        how: "import-type",
        line: lineOf(node),
      });
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      out.push({ specifier: literal(node.arguments[0]), how: "dynamic-import", line: lineOf(node) });
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return out;
}

function importProblem(file: string, ref: ModuleReference): string | null {
  if (ref.how === "dynamic-import") return "a dynamic import loads a module at run time";
  if (ref.how === "import-equals") return "import-equals is require by another name";
  const spec = ref.specifier;
  if (spec === null) return "a module named by something other than a string literal";
  if (file === INTRINSICS_FILE) {
    return spec === "node:crypto" ? null : `${spec}: intrinsics.ts imports node:crypto and nothing else`;
  }
  if (spec === "node:crypto") return "node:crypto is reached only through intrinsics.ts";
  if (spec.startsWith("./") || spec.startsWith("../")) {
    const target = normalize(join(dirname(file), spec))
      .split("\\")
      .join("/");
    if (!target.startsWith(KERNEL)) return `${spec} resolves outside the kernel`;
    if (target.endsWith(".json") && !target.startsWith(DATA)) return `${spec}: kernel JSON lives under kernel/data/`;
    return null;
  }
  return `${spec} is outside the kernel (the kernel imports node:crypto, its own files and its data only)`;
}

// True when the identifier is a name in a type, which is erased and reaches nothing at run time.
function inTypePosition(node: ts.Node): boolean {
  for (let p: ts.Node | undefined = node.parent; p !== undefined; p = p.parent) {
    // `class A extends B` names B as a value; `implements` and an interface's `extends` name types.
    if (ts.isExpressionWithTypeArguments(p) && ts.isHeritageClause(p.parent)) {
      return p.parent.token === ts.SyntaxKind.ImplementsKeyword || ts.isInterfaceDeclaration(p.parent.parent);
    }
    if (ts.isTypeNode(p) || ts.isTypeAliasDeclaration(p) || ts.isInterfaceDeclaration(p)) return true;
    if (ts.isStatement(p) || ts.isSourceFile(p)) return false;
  }
  return false;
}

// True when the identifier is a member name rather than a reference to a binding or a global.
function isMemberName(node: ts.Identifier): boolean {
  const p = node.parent;
  return (
    (ts.isPropertyAccessExpression(p) && p.name === node) ||
    (ts.isPropertyAssignment(p) && p.name === node) ||
    (ts.isPropertyDeclaration(p) && p.name === node) ||
    (ts.isMethodDeclaration(p) && p.name === node) ||
    (ts.isGetAccessorDeclaration(p) && p.name === node) ||
    (ts.isSetAccessorDeclaration(p) && p.name === node) ||
    (ts.isPropertySignature(p) && p.name === node) ||
    (ts.isMethodSignature(p) && p.name === node) ||
    (ts.isEnumMember(p) && p.name === node) ||
    (ts.isBindingElement(p) && p.propertyName === node) ||
    (ts.isImportSpecifier(p) && p.propertyName === node) ||
    (ts.isExportSpecifier(p) && p.propertyName === node) ||
    (ts.isLabeledStatement(p) && p.label === node) ||
    ((ts.isBreakStatement(p) || ts.isContinueStatement(p)) && p.label === node)
  );
}

function memberNameOf(node: ts.Identifier): string | null {
  const p = node.parent;
  if (ts.isPropertyAccessExpression(p) && p.expression === node) return p.name.text;
  return null;
}

function isTypedNow(param: ts.ParameterDeclaration): boolean {
  return isTypedAs(param, NOW_TYPE);
}

function isTypedAs(param: ts.ParameterDeclaration, name: string): boolean {
  const t = param.type;
  return t !== undefined && ts.isTypeReferenceNode(t) && ts.isIdentifier(t.typeName) && t.typeName.text === name;
}

function isExported(node: ts.Node): boolean {
  const own = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined;
  if (own?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword)) return true;
  // `export const f = (...) => ...`: the modifier sits on the variable statement.
  const decl = node.parent;
  if (decl !== undefined && ts.isVariableDeclaration(decl)) {
    const stmt = decl.parent?.parent;
    if (stmt !== undefined && ts.isVariableStatement(stmt)) {
      return ts.getModifiers(stmt)?.some((m) => m.kind === ts.SyntaxKind.ExportKeyword) ?? false;
    }
  }
  return false;
}

// An exported function that takes the instant it judges at as a plain number, with no Now beside it.
function plainInstantParameter(fn: ts.SignatureDeclarationBase): ts.ParameterDeclaration | null {
  if (fn.parameters.some(isTypedNow)) return null;
  for (const p of fn.parameters) {
    if (ts.isIdentifier(p.name) && INSTANT_NAME.test(p.name.text) && !isTypedAs(p, INSTANT_TYPE)) return p;
  }
  return null;
}

// Every purity problem in one kernel source file, each as "<file>:<line>: <why>".
function purityProblems(file: string, source: string): string[] {
  const sf = ts.createSourceFile(file, source, ts.ScriptTarget.ES2022, true, ts.ScriptKind.TS);
  const out: string[] = [];
  const at = (node: ts.Node, why: string): void => {
    out.push(`${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}: ${why}`);
  };
  for (const ref of moduleReferences(sf)) {
    const why = importProblem(file, ref);
    if (why !== null) out.push(`${file}:${ref.line}: ${why}`);
  }
  for (const stmt of sf.statements) {
    if (ts.isVariableStatement(stmt) && (stmt.declarationList.flags & ts.NodeFlags.Const) === 0) {
      at(stmt, "a top-level let or var keeps state between calls");
    }
  }
  const visit = (node: ts.Node): void => {
    if (ts.isMetaProperty(node) && node.keywordToken === ts.SyntaxKind.ImportKeyword) {
      at(node, "import.meta reads where the module was loaded from");
    } else if (ts.isElementAccessExpression(node)) {
      const arg = node.argumentExpression;
      if (ts.isStringLiteralLike(arg) && LOCALE_METHODS.has(arg.text))
        at(node, `${arg.text} depends on the host's locale`);
    } else if (ts.isPropertyAccessExpression(node) && LOCALE_METHODS.has(node.name.text)) {
      at(node, `${node.name.text} depends on the host's locale`);
    } else if (
      (ts.isFunctionDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
      isExported(node)
    ) {
      const p = plainInstantParameter(node);
      if (p !== null) at(p, "an exported function takes the instant it judges at as Now or AwsInstant, never a number");
    } else if (ts.isParameter(node) && ts.isIdentifier(node.name)) {
      if (node.name.text === "now" && !isTypedNow(node)) at(node, "a parameter named now is typed Now");
      if (node.name.text !== "now" && isTypedNow(node)) at(node, "a parameter typed Now is named now");
    } else if (
      (ts.isVariableDeclaration(node) ||
        ts.isFunctionDeclaration(node) ||
        ts.isClassDeclaration(node) ||
        ts.isBindingElement(node) ||
        ts.isImportSpecifier(node) ||
        ts.isImportClause(node) ||
        ts.isNamespaceImport(node)) &&
      node.name !== undefined &&
      ts.isIdentifier(node.name) &&
      node.name.text === "now"
    ) {
      at(node, "only a parameter typed Now may be named now; time is an argument, never a local");
    }
    if (ts.isIdentifier(node) && !isMemberName(node) && !inTypePosition(node)) {
      const why = identifierProblem(node);
      if (why !== null) at(node, why);
    }
    ts.forEachChild(node, visit);
  };
  // Why a name in a value position breaks a rule, or null when it is allowed.
  const identifierProblem = (node: ts.Identifier): string | null => {
    const name = node.text;
    const why = AMBIENT.get(name);
    if (why !== undefined) return `${name} ${why}`;
    if (CAPTURED.has(name) && file !== INTRINSICS_FILE) return `${name} is reached only through intrinsics.ts`;
    const member = memberNameOf(node);
    if (name === "Date") {
      const p = node.parent;
      if (ts.isNewExpression(p) && p.expression === node && (p.arguments?.length ?? 0) === 0) {
        return "new Date() with no argument reads the clock";
      }
      if (member === "now") return "Date.now reads the clock";
      return "Date is a global other code can replace; the kernel's calendar is clock.ts civilUtcMs";
    }
    if (name === "Math") {
      if (member === "random") return "Math.random is chance";
      return member === null ? "Math is used only as Math.<name>" : null;
    }
    if (name === "JSON") {
      if (member === "stringify") return null;
      if (member === "parse") return file === STRICTJSON_FILE ? null : "JSON.parse is used only in strictjson.ts";
      return "JSON is used only as JSON.stringify (and JSON.parse in strictjson.ts)";
    }
    return null;
  };
  visit(sf);
  return out;
}

function kernelSources(dir: string = KERNEL): string[] {
  const out: string[] = [];
  for (const name of readdirSync(join(ROOT, dir))) {
    const rel = `${dir}${name}`;
    if (statSync(join(ROOT, rel)).isDirectory()) out.push(...kernelSources(`${rel}/`));
    else if (/\.[cm]?[jt]s$/.test(name) && !/\.test\.[cm]?[jt]s$/.test(name)) out.push(rel);
  }
  return out.sort();
}

describe("the kernel source keeps the purity rules", () => {
  const files = kernelSources();

  it("walks every kernel source file, at least canon, strict JSON and intrinsics", () => {
    for (const f of [`${KERNEL}canon.ts`, STRICTJSON_FILE, INTRINSICS_FILE]) expect(files).toContain(f);
  });

  for (const file of files) {
    it(file, () => {
      expect(purityProblems(file, readFileSync(join(ROOT, file), "utf8"))).toEqual([]);
    });
  }

  it("intrinsics.ts imports exactly node:crypto, so its own evaluation runs no other module", () => {
    const sf = ts.createSourceFile(
      INTRINSICS_FILE,
      readFileSync(join(ROOT, INTRINSICS_FILE), "utf8"),
      ts.ScriptTarget.ES2022,
      true,
      ts.ScriptKind.TS,
    );
    expect([...new Set(moduleReferences(sf).map((r) => r.specifier))]).toEqual(["node:crypto"]);
  });

  it("only intrinsics.ts names node:crypto", () => {
    const naming = files.filter((f) => readFileSync(join(ROOT, f), "utf8").includes('"node:crypto"'));
    expect(naming).toEqual([INTRINSICS_FILE]);
  });
});

describe("the checker refuses each shape it names", () => {
  const file = `${KERNEL}fold.ts`;
  const problems = (src: string, as: string = file): string[] => purityProblems(as, src);
  const refused = (src: string, as?: string): void => {
    expect(problems(src, as), src).not.toEqual([]);
  };
  const allowed = (src: string, as?: string): void => {
    expect(problems(src, as), src).toEqual([]);
  };

  it("allows the kernel's own shapes", () => {
    allowed(`import { canon } from "./canon.js";\nexport { parseStrict } from "./strictjson.js";`);
    allowed(`import type { Json } from "./strictjson.js";`);
    allowed(`import { describeKind } from "./kinds/index.js";`, `${KERNEL}fold.ts`);
    allowed(`import { canon } from "../canon.js";`, `${KERNEL}kinds/keeper.ts`);
    allowed(`import roots from "./data/hardware-roots.json" with { type: "json" };`);
    allowed(`import { INTRINSICS, sha256 } from "./intrinsics.js";\nconst d = sha256(new Uint8Array(0));`);
    allowed(`const m = Math.max(1, 2);\nconst s = JSON.stringify({ a: 1 });`);
    allowed(`const d: Date | null = null;\ntype B = typeof Buffer;\ninterface I { now: number }`);
    allowed(`export function window(now: Now, x: number): boolean { return now.early < x; }`);
    allowed(`const o = { process: 1, crypto: 2, now: 3 };\nconst v = o.process + o.crypto + o.now;`);
    allowed(`const f = (now: Now): Now => now;`);
    allowed(`const r = JSON.parse(text);`, STRICTJSON_FILE);
    allowed(`import * as nodeCrypto from "node:crypto";\nconst b = Buffer;\nconst e = TextEncoder;`, INTRINSICS_FILE);
  });

  it("refuses a package, another builtin and a path out of the kernel", () => {
    refused(`import { z } from "zod";`);
    refused(`import type { ZodType } from "zod";`);
    refused(`import { readFileSync } from "node:fs";`);
    refused(`import { createHash } from "crypto";`);
    refused(`import { obsLine } from "../../obs/line.js";`);
    refused(`import { llm } from "../../llm/provider.js";`);
    refused(`export * from "../read.js";`);
    refused(`type T = import("../../llm/provider.js").Provider;`);
    refused(`import x from "./other.json" with { type: "json" };`);
  });

  it("refuses node:crypto outside intrinsics, and anything but node:crypto inside it", () => {
    refused(`import { verify } from "node:crypto";`);
    refused(`import type { KeyObject } from "node:crypto";`);
    refused(`import { canon } from "./canon.js";`, INTRINSICS_FILE);
    refused(`import { readFileSync } from "node:fs";`, INTRINSICS_FILE);
  });

  it("refuses loading by name at run time", () => {
    refused(`const m = await import("./canon.js");`);
    refused(`const m = require("./canon.js");`);
    refused(`import x = require("./canon.js");`);
    refused(`const u = import.meta.url;`);
  });

  it("refuses crypto, Buffer, X509Certificate, TextEncoder and TextDecoder outside intrinsics", () => {
    refused(`const b = Buffer.from("x");`);
    refused(`const v = crypto.getRandomValues(new Uint8Array(1));`);
    refused(`const c = new X509Certificate(der);`);
    refused(`const e = new TextEncoder().encode("x");`);
    refused(`const s = new TextDecoder().decode(b);`);
    refused(`const k = crypto.subtle;`);
  });

  it("refuses the environment, the network, code from text and scheduling", () => {
    refused(`const e = process.env.HOME;`);
    refused(`const r = await fetch("https://example.invalid");`);
    refused(`const g = globalThis.process;`);
    refused(`const g = global;`);
    refused(`const v = eval("1");`);
    refused(`const f = new Function("return 1");`);
    refused(`setTimeout(() => undefined, 1);`);
    refused(`queueMicrotask(() => undefined);`);
    refused(`const t = performance.now();`);
    refused(`const f = new Intl.NumberFormat();`);
    refused(`const dir = __dirname;`);
  });

  it("refuses every way of reading the clock it names", () => {
    refused(`const t = Date.now();`);
    refused(`const d = new Date();`);
    refused(`const d = new Date;`);
    refused(`const s = Date();`);
    refused(`const p = Date.parse("2026-01-01");`);
    refused(`const D = Date;\nconst t = D.now();`);
    refused(`const t = Date["now"]();`);
  });

  // A signed time read through Date can be moved by any code that replaces the global after the kernel loaded.
  it("refuses Date in every value position, Date.UTC and new Date(x) included", () => {
    refused(`const t = new Date(x).getTime();`);
    refused(`const u = Date.UTC(2026, 0, 1);`);
    refused(`const ok = v instanceof Date;`);
    allowed(`import { civilUtcMs } from "./clock.js";\nconst u = civilUtcMs(2026, 1, 1, 0, 0, 0);`);
    // A type position names no run-time value.
    allowed(`const d: Date | null = null;`);
  });

  it("holds an exported function's judging instant to Now or AwsInstant", () => {
    refused(`export function verify(text: string, atMs: number): boolean { return atMs > 0; }`);
    refused(`export function gate(lastModifiedMs: number): boolean { return lastModifiedMs > 0; }`);
    refused(`export const gate = (at: number): boolean => at > 0;`);
    allowed(`export function verify(text: string, atMs: AwsInstant): boolean { return atMs > 0; }`);
    allowed(`export function gate(lastModified: AwsInstant): boolean { return lastModified > 0; }`);
    // With a Now, other times are the times being judged, not the instant of judgement.
    allowed(`export function hasPassed(now: Now, q: string, atMs: number): boolean { return now.early >= atMs; }`);
    // Inside the kernel a helper may carry the instant as a number once an exported entry point has typed it.
    allowed(`function judge(atMs: number): boolean { return atMs > 0; }`);
  });

  it("refuses chance and JSON.parse outside strictjson", () => {
    refused(`const r = Math.random();`);
    refused(`const r = Math["random"]();`);
    refused(`const M = Math;`);
    refused(`const v = JSON.parse(text);`);
    refused(`const p = JSON["parse"];`);
    refused(`const J = JSON;`);
  });

  it("refuses locale-dependent methods", () => {
    refused(`keys.sort((a, b) => a.localeCompare(b));`);
    refused(`const s = n.toLocaleString();`);
    refused(`const s = t.toLocaleUpperCase();`);
    refused(`const s = t["toLocaleLowerCase"]();`);
  });

  it("refuses module-level state", () => {
    refused(`let count = 0;`);
    refused(`var seen = new Set();`);
    refused(`export let last = null;`);
    allowed(`export const LIMIT = 16;\nfunction f(): number { let i = 0; i += 1; return i; }`);
  });

  it("holds time to a parameter named now and typed Now", () => {
    refused(`export function expired(at: number, now: number): boolean { return at < now; }`);
    refused(`export function expired(at: number, clock: Now): boolean { return at < clock.early; }`);
    refused(`export function expired(at: number): boolean { const now = 5; return at < now; }`);
    refused(`function now(): number { return 0; }`);
    refused(`const { now } = ctx;`);
    refused(`import { now } from "./clock.js";`);
  });

  it("refuses shadowing an ambient name with a local binding, and extending a captured class", () => {
    refused(`const process = { env: {} };`);
    refused(`class Bytes extends Buffer {}`);
    allowed(`interface Bytes extends Base {}\nclass Thing implements Shape {}`);
    refused(`function f(Buffer: unknown): unknown { return Buffer; }`);
  });
});
