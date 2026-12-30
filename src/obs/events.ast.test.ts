// Every log call goes through the catalogue.
//
// The product's TypeScript program is walked with its type checker, so a call is known by where its method is
// declared, never by what its receiver is called. A renamed variable, an optional chain or a logger passed through
// three interfaces cannot hide one.
//
// What it holds:
//  - Pods log through obsLog only. No file but src/log.ts imports pino or calls a pino method, and no file reaches
//    the raw pino logger or obsLog's own target.
//  - Nothing writes through `console`.
//  - Every obsLog and obsLine call has exactly two arguments: a catalogue member written as a literal, and an object
//    literal of fields. No field is named `err` at any depth, no field is typed `Error`, `unknown`, `any` or `object`,
//    no field is a record with open keys or an object that names no field, and no cast appears inside the arguments
//    or where a field's value was declared, so nothing reaches the runtime fence that the type fence did not see.
//  - A log method is only ever called where it is named: never aliased, destructured, reached by a computed name or
//    called through a cast receiver, so no call escapes the rules above.
//  - obsLine, the dependency-free writer, is used only in the four independent bundles (the notary, the gate, the
//    verifier, the Witness functions and their updater) and the two release Lambdas (the launch helper and the setup
//    responder), and none of them reaches obsLog or pino.
//  - Nothing writes to the process's stdout or stderr outside a frozen list of sites: obsLine's writer and the CLI
//    and setup tools' output streams.
//
// The checker is proved against small in-memory programs below: each rule refuses the shape it names.

import { readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import { LAMBDA_ENTRIES } from "../install/contract.js";
import { createLogger } from "../log.js";
import { isLogEvent } from "./events.js";
import { type ObsLog, obsLog } from "./log.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));

// The five independent bundles. The Witness updater lives under src/witness.
const BUNDLE_ROOTS = Object.freeze([
  "src/notary/",
  "src/gate/",
  "src/applier/",
  "src/verifier/",
  "src/witness/",
] as const);

// The release's two Lambda functions (src/install/contract.ts LAMBDA_ENTRIES): the launch helper's tree and the setup
// responder's entry. They are bundled with their dependencies, so they are not standalone bundles, but like them they hold
// no fingerprint key: they log through obsLine, codes and counts only, and never through obsLog or pino.
const LAMBDA_ROOTS = Object.freeze(["src/launch/", "src/install/handler.ts"] as const);

// Every place the product writes to its own stdout or stderr, frozen. obsLine's default writer, the CLI commands'
// output streams (each a default for an injected writer), the setup tool's terminal, and the stdout guard
// (src/obs/stdio-guard.ts), which holds both streams and hands out their own writes to the dispatchers and to setup, the
// Proof executor task's entry (its result line and its one-line failure, through the guard's own writes, which ECS
// ships to the task's log group) and the stand-alone Proof verifier's verdict. A new site is a new way for text to leave the process without the log fence, so it fails here until it is reviewed and
// listed.
const STREAM_SITES: Readonly<Record<string, number>> = Object.freeze({
  "src/cli/cluster.ts": 1,
  "src/cli/show.ts": 1,
  "src/cli/verify-defend.ts": 1,
  "src/cli/verify.ts": 1,
  "src/obs/line.ts": 1,
  "src/obs/stdio-guard.ts": 4,
  "src/proof/runner/main.ts": 2,
  "src/proof/standalone.ts": 1,
  "src/selfcheck/preflight.ts": 1,
  // main.ts also hands process.stdout and process.stderr to exitWhenWritten, which waits for them to be written
  // before the process exits; the two references write nothing of their own. Its fourth reads process.stdout.isTTY,
  // so setup words are drawn only when standard output is a terminal; it writes nothing. Its fifth and sixth read
  // process.stdout.columns and .rows, so the run's progress line and `setup go --full`'s pager fit the terminal; they
  // write nothing.
  "src/setup/main.ts": 6,
  // Local trial host CLI entry point: stdout and stderr defaults for the injected Io writer. Its third reads
  // process.stdout.isTTY and writes nothing. Its fourth is the injected Io's terminal, present only when standard output
  // is one: the progress line and the close question write to it.
  "src/trial/host-entry.ts": 4,
});

// The one module that owns pino, and the two that own the wrappers.
const PINO_OWNER = "src/log.ts";
const OBS_LOG = "src/obs/log.ts";
const OBS_LINE = "src/obs/line.ts";

const LEVELS = new Set(["trace", "debug", "info", "warn", "error", "fatal"]);
// A receiver that reads as a logger: its last name ends in "log" (log, clog, ctx.log, deps.log?) or is "logger".
const LOGGER_NAME = /(?:^|\.)(?:[a-z]*log|logger)\??$/i;
// What src/log.ts may hand a product file: the closed process logger, the exit helper and the redaction helpers.
// The raw pino logger and its factory stay inside src/log.ts and the tests.
const RAW_LOG_EXPORTS = new Set(["log", "createLogger"]);

const posix = (p: string): string => p.replace(/\\/g, "/");

function inBundle(rel: string): boolean {
  return BUNDLE_ROOTS.some((r) => rel.startsWith(r));
}

function inLambda(rel: string): boolean {
  return LAMBDA_ROOTS.some((r) => (r.endsWith("/") ? rel.startsWith(r) : rel === r));
}

// Where obsLine may be used, and where obsLog and pino may not.
// The verifier world is the in-process stand-in for the verifier bundle's wiring, so it builds the bundle's logger.
const VERIFIER_WORLD = "src/testing/verifier-world.ts";

function linesOnly(rel: string): boolean {
  return inBundle(rel) || inLambda(rel) || rel === VERIFIER_WORLD;
}

function isTestFile(rel: string): boolean {
  return /\.test\.ts$/.test(rel) || rel.includes("/__fixtures__/") || rel.includes("/__tests__/");
}

// ---------------------------------------------------------------------------------------------------------------
// The program

function compilerOptions(): ts.CompilerOptions {
  const host = { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => undefined };
  const options = ts.getParsedCommandLineOfConfigFile(join(ROOT, "tsconfig.json"), {}, host)?.options ?? {};
  return { ...options, noEmit: true };
}

// The deployed tree and the setup tree, as the two build configurations name them.
function productRoots(): string[] {
  const host = { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => undefined };
  const roots = new Set<string>();
  for (const cfg of ["tsconfig.json", "tsconfig.setup.json"]) {
    const parsed = ts.getParsedCommandLineOfConfigFile(join(ROOT, cfg), {}, host);
    for (const f of parsed?.fileNames ?? []) roots.add(f);
  }
  return [...roots];
}

// A program over in-memory files laid over the repository, for proving the checker. Paths are relative to ROOT.
function overlayProgram(files: Readonly<Record<string, string>>): ts.Program {
  const options = compilerOptions();
  const virtual = new Map(Object.entries(files).map(([p, text]) => [posix(join(ROOT, p)), text]));
  const host = ts.createCompilerHost(options, true);
  const fileExists = host.fileExists.bind(host);
  const readFile = host.readFile.bind(host);
  const getSourceFile = host.getSourceFile.bind(host);
  host.fileExists = (f) => virtual.has(posix(f)) || fileExists(f);
  host.readFile = (f) => virtual.get(posix(f)) ?? readFile(f);
  host.getSourceFile = (f, lang, onError, create) => {
    const text = virtual.get(posix(f));
    return text === undefined ? getSourceFile(f, lang, onError, create) : ts.createSourceFile(f, text, lang, true);
  };
  return ts.createProgram({ rootNames: [...virtual.keys()], options, host });
}

// ---------------------------------------------------------------------------------------------------------------
// The checker

interface CallCount {
  obsLog: number;
  obsLine: number;
}

interface Walk {
  program: ts.Program;
  checker: ts.TypeChecker;
  problems: string[];
  counts: CallCount;
  events: Set<string>;
  // References to process.stdout and process.stderr, by file.
  streams: Map<string, number>;
}

function relOf(sf: ts.SourceFile): string {
  return posix(relative(ROOT, sf.fileName));
}

function where(sf: ts.SourceFile, node: ts.Node): string {
  return `${relOf(sf)}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}`;
}

function declFile(decl: ts.Declaration): string {
  return posix(relative(ROOT, decl.getSourceFile().fileName));
}

function isPinoDecl(decl: ts.Declaration): boolean {
  return posix(decl.getSourceFile().fileName).includes("/node_modules/pino/");
}

// The interface a member is declared in, when it is one.
function ownerInterface(decl: ts.Declaration): string | null {
  let n: ts.Node | undefined = decl.parent;
  while (n !== undefined) {
    if (ts.isInterfaceDeclaration(n) || ts.isTypeAliasDeclaration(n)) return n.name.text;
    if (ts.isSourceFile(n)) return null;
    n = n.parent;
  }
  return null;
}

type Kind = "obsLog" | "obsLine" | "logTarget" | "pino" | "other";

// What a method call is, by where its method is declared.
function kindOf(w: Walk, name: ts.MemberName): Kind {
  return kindOfSymbol(w.checker.getSymbolAtLocation(name));
}

function kindOfSymbol(symbol: ts.Symbol | undefined): Kind {
  const decls = symbol?.declarations ?? [];
  for (const d of decls) {
    if (isPinoDecl(d)) return "pino";
    const file = declFile(d);
    const owner = ownerInterface(d);
    if (file === OBS_LOG && owner === "ObsLog") return "obsLog";
    if (file === OBS_LOG && owner === "LogTarget") return "logTarget";
    if (file === OBS_LINE && owner === "ObsLine") return "obsLine";
  }
  return "other";
}

// An event argument: a string literal from the catalogue, or a choice between two of them.
function checkEvent(w: Walk, sf: ts.SourceFile, arg: ts.Expression | undefined): void {
  if (arg === undefined) {
    w.problems.push(`${where(sf, sf)} a log call with no event`);
    return;
  }
  const inner = ts.isParenthesizedExpression(arg) ? arg.expression : arg;
  if (ts.isConditionalExpression(inner)) {
    checkEvent(w, sf, inner.whenTrue);
    checkEvent(w, sf, inner.whenFalse);
    return;
  }
  if (ts.isStringLiteral(inner) || ts.isNoSubstitutionTemplateLiteral(inner)) {
    if (isLogEvent(inner.text)) w.events.add(inner.text);
    else w.problems.push(`${where(sf, inner)} event ${JSON.stringify(inner.text)} is not in the catalog`);
    return;
  }
  w.problems.push(`${where(sf, inner)} the event is not a literal catalog member`);
}

function isCast(n: ts.Node): n is ts.AsExpression | ts.TypeAssertion {
  if (!ts.isAsExpression(n) && !ts.isTypeAssertionExpression(n)) return false;
  const t = n.type;
  // `as const` only narrows.
  return !(ts.isTypeReferenceNode(t) && ts.isIdentifier(t.typeName) && t.typeName.text === "const");
}

// A cast inside a log call's arguments is how a value gets past the type fence.
function checkNoCasts(w: Walk, sf: ts.SourceFile, node: ts.Node): void {
  const visit = (n: ts.Node): void => {
    if (isCast(n)) w.problems.push(`${where(sf, n)} a cast inside a log call`);
    ts.forEachChild(n, visit);
  };
  visit(node);
}

// True when a type is or holds a string: a literal, a template, a branded string, or a union with one of those.
function isStringish(t: ts.Type): boolean {
  if (t.flags & ts.TypeFlags.StringLike) return true;
  if (t.isUnionOrIntersection()) return t.types.some(isStringish);
  return false;
}

// The same cast one step away: a field whose value is a name, declared with a cast to a string type. That turns an
// estate string into a "closed member" the runtime fence would write in clear. Function bodies inside the declaration
// are not followed; what they return is typed by their own signature.
function checkDeclaredCast(w: Walk, sf: ts.SourceFile, at: ts.Node, symbol: ts.Symbol | undefined): void {
  const decl = symbol?.valueDeclaration;
  if (decl === undefined || !ts.isVariableDeclaration(decl) || decl.initializer === undefined) return;
  const visit = (n: ts.Node): void => {
    if (ts.isFunctionLike(n)) return;
    if (isCast(n) && isStringish(w.checker.getTypeFromTypeNode(n.type))) {
      w.problems.push(
        `${where(sf, at)} a field's value is cast to a string type where it is declared (${where(decl.getSourceFile(), n)})`,
      );
    }
    ts.forEachChild(n, visit);
  };
  visit(decl.initializer);
}

// Strips parentheses, casts and non-null marks from an expression.
function stripped(e: ts.Expression): ts.Expression {
  let cur = e;
  while (
    ts.isParenthesizedExpression(cur) ||
    ts.isAsExpression(cur) ||
    ts.isTypeAssertionExpression(cur) ||
    ts.isNonNullExpression(cur) ||
    ts.isSatisfiesExpression(cur)
  ) {
    cur = cur.expression;
  }
  return cur;
}

function hasCast(e: ts.Expression): boolean {
  let cur: ts.Expression = e;
  for (;;) {
    if (isCast(cur)) return true;
    if (
      ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isTypeAssertionExpression(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isSatisfiesExpression(cur)
    ) {
      cur = cur.expression;
    } else {
      return false;
    }
  }
}

// What a member of a value's type is, by where that member is declared.
function memberKind(w: Walk, value: ts.Node, name: string): Kind {
  return kindOfSymbol(w.checker.getTypeAtLocation(value).getProperty(name));
}

const LOGGERS: ReadonlySet<Kind> = new Set(["obsLog", "obsLine", "logTarget", "pino"]);
const LOG_METHODS: ReadonlySet<string> = new Set([...LEVELS, "child"]);

function isErrorLike(checker: ts.TypeChecker, t: ts.Type): boolean {
  const props = new Set(checker.getPropertiesOfType(t).map((p) => p.getName()));
  return props.has("message") && props.has("name");
}

const PRIMITIVE =
  ts.TypeFlags.StringLike |
  ts.TypeFlags.NumberLike |
  ts.TypeFlags.BooleanLike |
  ts.TypeFlags.BigIntLike |
  ts.TypeFlags.ESSymbolLike |
  ts.TypeFlags.Null |
  ts.TypeFlags.Undefined |
  ts.TypeFlags.Void |
  ts.TypeFlags.Never;

// Walk a field type: no `err`, no Error, no unknown, no any, at any depth the fence keeps.
function checkFieldType(w: Walk, sf: ts.SourceFile, at: ts.Node, t: ts.Type, path: string, depth: number): void {
  if (depth > 6) return;
  if (t.flags & ts.TypeFlags.Any) {
    w.problems.push(`${where(sf, at)} field ${path} is typed any`);
    return;
  }
  if (t.flags & ts.TypeFlags.Unknown) {
    w.problems.push(`${where(sf, at)} field ${path} is typed unknown`);
    return;
  }
  if (t.isUnion()) {
    for (const m of t.types) checkFieldType(w, sf, at, m, path, depth);
    return;
  }
  // A branded id is a string with a type-only mark: a primitive.
  if (t.isIntersection() && t.types.some((m) => m.flags & PRIMITIVE)) return;
  if (t.flags & PRIMITIVE) return;
  if (t.getCallSignatures().length > 0) return;
  if (isErrorLike(w.checker, t)) {
    w.problems.push(`${where(sf, at)} field ${path} is an Error`);
    return;
  }
  if (w.checker.isArrayType(t) || w.checker.isTupleType(t)) {
    for (const el of w.checker.getTypeArguments(t as ts.TypeReference))
      checkFieldType(w, sf, at, el, `${path}[]`, depth + 1);
    return;
  }
  // The object keyword, an open-keyed record, or an object that names no field: the fence cannot see what it holds.
  if (t.flags & ts.TypeFlags.NonPrimitive) {
    w.problems.push(`${where(sf, at)} field ${path} is typed object`);
    return;
  }
  if (w.checker.getIndexInfosOfType(t).length > 0) {
    w.problems.push(`${where(sf, at)} field ${path} has open keys`);
    return;
  }
  const props = w.checker.getPropertiesOfType(t);
  if (props.length === 0 && depth > 0) {
    w.problems.push(`${where(sf, at)} field ${path} names no field`);
    return;
  }
  for (const p of props) {
    const name = p.getName();
    if (name.startsWith("__@")) continue;
    if (name === "err") w.problems.push(`${where(sf, at)} field ${path}.err is refused`);
    checkFieldType(w, sf, at, w.checker.getTypeOfSymbol(p), `${path}.${name}`, depth + 1);
  }
}

// The fields argument: an object literal, nothing named `err` in it, and every value's type held to the fence.
function checkFields(w: Walk, sf: ts.SourceFile, arg: ts.Expression | undefined): void {
  if (arg === undefined) {
    w.problems.push(`${where(sf, sf)} a log call with no fields`);
    return;
  }
  if (!ts.isObjectLiteralExpression(arg)) {
    w.problems.push(`${where(sf, arg)} the fields are not an object literal`);
    return;
  }
  const visit = (n: ts.Node): void => {
    if (ts.isPropertyAssignment(n) || ts.isShorthandPropertyAssignment(n)) {
      const name = n.name.getText(sf).replace(/^["']|["']$/g, "");
      if (name === "err") w.problems.push(`${where(sf, n)} a field named err`);
    }
    if (ts.isShorthandPropertyAssignment(n)) {
      checkDeclaredCast(w, sf, n, w.checker.getShorthandAssignmentValueSymbol(n));
    } else if (ts.isPropertyAssignment(n)) {
      const value = stripped(n.initializer);
      if (ts.isIdentifier(value)) checkDeclaredCast(w, sf, n, w.checker.getSymbolAtLocation(value));
    }
    ts.forEachChild(n, visit);
  };
  visit(arg);
  checkFieldType(w, sf, arg, w.checker.getTypeAtLocation(arg), "fields", 0);
}

function checkCall(w: Walk, sf: ts.SourceFile, call: ts.CallExpression, method: string): void {
  if (method === "child") {
    if (call.arguments.length !== 1) w.problems.push(`${where(sf, call)} child takes one argument`);
    checkFields(w, sf, call.arguments[0]);
    checkNoCasts(w, sf, call);
    return;
  }
  if (call.arguments.length !== 2) w.problems.push(`${where(sf, call)} a log call takes exactly two arguments`);
  checkEvent(w, sf, call.arguments[0]);
  checkFields(w, sf, call.arguments[1]);
  for (const a of call.arguments) checkNoCasts(w, sf, a);
}

function moduleFile(w: Walk, sf: ts.SourceFile, spec: ts.StringLiteral): string | null {
  const resolved = ts.resolveModuleName(spec.text, sf.fileName, w.program.getCompilerOptions(), ts.sys);
  const f = resolved.resolvedModule?.resolvedFileName;
  return f === undefined ? null : posix(relative(ROOT, f));
}

function checkImport(w: Walk, sf: ts.SourceFile, node: ts.ImportDeclaration): void {
  const rel = relOf(sf);
  if (!ts.isStringLiteral(node.moduleSpecifier)) return;
  const spec = node.moduleSpecifier.text;
  if (spec === "pino" || spec.startsWith("pino/")) {
    if (rel !== PINO_OWNER) w.problems.push(`${where(sf, node)} imports pino: log through obsLog`);
    return;
  }
  const target = moduleFile(w, sf, node.moduleSpecifier);
  if (target === null) return;
  const typeOnly = node.importClause?.isTypeOnly === true;
  const names: { name: string; typeOnly: boolean }[] = [];
  const bindings = node.importClause?.namedBindings;
  if (bindings !== undefined && ts.isNamedImports(bindings)) {
    for (const el of bindings.elements)
      names.push({ name: (el.propertyName ?? el.name).text, typeOnly: typeOnly || el.isTypeOnly });
  }
  if (target === PINO_OWNER && rel !== PINO_OWNER) {
    for (const n of names)
      if (!n.typeOnly && RAW_LOG_EXPORTS.has(n.name))
        w.problems.push(`${where(sf, node)} imports the raw logger ${n.name} from src/log.ts: use obs`);
    if (inBundle(rel)) w.problems.push(`${where(sf, node)} a bundle imports src/log.ts: bundles log through obsLine`);
  }
  if (target === PINO_OWNER && inLambda(rel))
    w.problems.push(`${where(sf, node)} a Lambda imports src/log.ts: the Lambdas log through obsLine`);
  if (target === OBS_LOG && inBundle(rel))
    w.problems.push(`${where(sf, node)} a bundle imports obsLog: bundles log through obsLine`);
  if (target === OBS_LOG && inLambda(rel))
    w.problems.push(`${where(sf, node)} a Lambda imports obsLog: the Lambdas log through obsLine`);
  if (target === OBS_LINE && !linesOnly(rel) && !rel.startsWith("src/obs/"))
    w.problems.push(
      `${where(sf, node)} imports obsLine outside the four independent bundles and the Lambdas: pods log through obsLog`,
    );
}

// A log method named anywhere but the callee of its own call: aliased, destructured, reached by a computed name, or
// passed as a value. A call through such a name is never seen by the rules above. src/obs builds the methods and
// src/log.ts owns pino, so both are left to their own tests.
function checkMethodReferences(w: Walk, sf: ts.SourceFile, node: ts.Node, rel: string): void {
  if (rel.startsWith("src/obs/") || rel === PINO_OWNER) return;
  if (ts.isPropertyAccessExpression(node) && LOG_METHODS.has(node.name.text)) {
    const called = ts.isCallExpression(node.parent) && node.parent.expression === node;
    if (!called && LOGGERS.has(kindOf(w, node.name))) {
      w.problems.push(`${where(sf, node)} a log method used as a value: call it where it is named`);
    }
  }
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) {
    const name = node.argumentExpression.text;
    if (LOG_METHODS.has(name) && LOGGERS.has(memberKind(w, node.expression, name))) {
      w.problems.push(`${where(sf, node)} a log method reached by a computed name: call it as .${name}(...)`);
    }
  }
  if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) {
    const key = node.propertyName ?? node.name;
    const name = ts.isIdentifier(key) || ts.isStringLiteralLike(key) ? key.text : null;
    if (name !== null && LOG_METHODS.has(name) && LOGGERS.has(memberKind(w, node.parent, name))) {
      w.problems.push(`${where(sf, node)} a log method destructured: call it where it is named`);
    }
  }
}

function checkLogCalls(program: ts.Program): {
  problems: string[];
  counts: CallCount;
  events: Set<string>;
  streams: Map<string, number>;
} {
  const w: Walk = {
    program,
    checker: program.getTypeChecker(),
    problems: [],
    counts: { obsLog: 0, obsLine: 0 },
    events: new Set(),
    streams: new Map(),
  };
  for (const sf of program.getSourceFiles()) {
    if (sf.isDeclarationFile) continue;
    const rel = relOf(sf);
    if (!rel.startsWith("src/") || isTestFile(rel)) continue;
    const visit = (node: ts.Node): void => {
      if (ts.isImportDeclaration(node)) checkImport(w, sf, node);
      checkMethodReferences(w, sf, node, rel);
      if (
        ts.isPropertyAccessExpression(node) &&
        ts.isIdentifier(node.expression) &&
        node.expression.text === "process" &&
        (node.name.text === "stdout" || node.name.text === "stderr")
      ) {
        w.streams.set(rel, (w.streams.get(rel) ?? 0) + 1);
      }
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const access = node.expression;
        const method = access.name.text;
        const receiver = stripped(access.expression).getText(sf).replace(/\s+/g, "");
        if (
          LOG_METHODS.has(method) &&
          hasCast(access.expression) &&
          LOGGERS.has(memberKind(w, stripped(access.expression), method))
        ) {
          w.problems.push(`${where(sf, node)} a cast on a log call's receiver: call the logger as it is typed`);
        }
        if (receiver === "console") {
          w.problems.push(`${where(sf, node)} writes through console: log through obsLog`);
        } else {
          const kind = LEVELS.has(method) || method === "child" ? kindOf(w, access.name) : "other";
          if (kind === "pino" && rel !== PINO_OWNER) {
            w.problems.push(`${where(sf, node)} calls pino directly: log through obsLog`);
          } else if (kind === "logTarget" && !rel.startsWith("src/obs/")) {
            w.problems.push(`${where(sf, node)} calls obsLog's target directly: log through obsLog`);
          } else if (kind === "obsLog") {
            w.counts.obsLog += 1;
            if (inBundle(rel)) w.problems.push(`${where(sf, node)} a bundle logs through obsLog: use obsLine`);
            if (inLambda(rel)) w.problems.push(`${where(sf, node)} a Lambda logs through obsLog: use obsLine`);
            checkCall(w, sf, node, method);
          } else if (kind === "obsLine") {
            w.counts.obsLine += 1;
            if (!linesOnly(rel))
              w.problems.push(
                `${where(sf, node)} obsLine outside the four independent bundles and the Lambdas: use obsLog`,
              );
            checkCall(w, sf, node, method);
          } else if (kind === "other" && LEVELS.has(method) && LOGGER_NAME.test(receiver)) {
            w.problems.push(`${where(sf, node)} a logger outside the catalog (${receiver}.${method})`);
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return { problems: w.problems, counts: w.counts, events: w.events, streams: w.streams };
}

// ---------------------------------------------------------------------------------------------------------------
// The product

describe("every log call in the product goes through the catalog", () => {
  it("finds no direct pino call, no console write, and no call that breaks a rule", { timeout: 180_000 }, () => {
    const program = ts.createProgram({ rootNames: productRoots(), options: compilerOptions() });
    const { problems, counts, events, streams } = checkLogCalls(program);
    expect(problems).toEqual([]);
    // The walk saw the product's logging, not an empty tree.
    expect(counts.obsLog).toBeGreaterThan(150);
    expect(counts.obsLine).toBeGreaterThan(8);
    expect(events.size).toBeGreaterThan(120);
    // Every stdout and stderr site is one of the frozen list, and every listed site still exists.
    expect(Object.fromEntries([...streams].sort(([a], [b]) => a.localeCompare(b)))).toEqual(STREAM_SITES);
  });

  it("names the bundles that exist as directories the design names", () => {
    for (const r of BUNDLE_ROOTS) expect(r).toMatch(/^src\/[a-z]+\/$/);
    // The design's list: notary, gate, applier, verifier, Witness (whose updater is a folder of it).
    expect(BUNDLE_ROOTS.map((r) => r.split("/")[1])).toEqual(["notary", "gate", "applier", "verifier", "witness"]);
    // The Lambda roots are the release's two function entries, and nothing else.
    expect(Object.values(LAMBDA_ENTRIES).map((e) => e.entry)).toEqual([
      "src/launch/handler.ts",
      "src/install/handler.ts",
    ]);
    for (const e of Object.values(LAMBDA_ENTRIES)) expect(inLambda(e.entry), e.entry).toBe(true);
    expect(LAMBDA_ROOTS).toEqual(["src/launch/", "src/install/handler.ts"]);
  });

  it("keeps the pino owner the one place the raw logger is built", () => {
    const text = readFileSync(join(ROOT, PINO_OWNER), "utf8");
    expect(text).toMatch(/from "pino"/);
    expect(text).toMatch(/export const obs: ObsLog = obsLog\(log\)/);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The checker refuses what it must

const POD = "src/zz_ast_fixture/pod.ts";
const BUNDLE = "src/witness/zz_ast_fixture.ts";

function problemsOf(files: Readonly<Record<string, string>>): string[] {
  return checkLogCalls(overlayProgram(files)).problems;
}

const OBS_IMPORTS = [
  'import { obs } from "../log.js";',
  'import { type ObsLog, obsLog } from "../obs/log.js";',
  'import { logId } from "../obs/fields.js";',
  'import { errorInfo } from "../obs/errors.js";',
  'import { untrusted } from "../obs/untrusted.js";',
].join("\n");

const pod = (body: string): Record<string, string> => ({
  [POD]: `${OBS_IMPORTS}\nexport function f(log: ObsLog, e: unknown, s: string): void {\n${body}\n}\nvoid obs; void obsLog; void logId; void errorInfo; void untrusted;\n`,
});

describe("the checker", () => {
  it("admits a well-formed obsLog call, a child, and a choice of two members", () => {
    const out = checkLogCalls(
      overlayProgram(
        pod(
          [
            'log.info("run.summary", { steps: 12, ok: true, run_id: logId("run_id", s), state: "COMPLETE" as const });',
            'log.child({ step: "collect_aws" }).warn("run.step.failed", { error: errorInfo(e), host: untrusted(s) });',
            'log.warn(s.length > 0 ? "selfcheck.egress.open" : "selfcheck.egress.closed", {});',
            'obs.error("process.unhandled", {});',
          ].join("\n"),
        ),
      ),
    );
    expect(out.problems).toEqual([]);
    expect(out.counts.obsLog).toBe(5);
  });

  it("refuses an event that is not a literal member", () => {
    const problems = problemsOf(
      pod(['const ev = "run.summary" as const;', "log.info(ev, {});", 'log.info("bucket %s", {} );'].join("\n")),
    );
    expect(problems.join("\n")).toMatch(/not a literal catalog member/);
    expect(problems.join("\n")).toMatch(/"bucket %s" is not in the catalog/);
  });

  it("refuses fields that are not an object literal, a field named err, and a value typed Error, unknown or any", () => {
    const problems = problemsOf(
      pod(
        [
          "const fields = { n: 1 };",
          'log.info("run.summary", fields);',
          '// @ts-expect-error the type fence refuses err; the walk refuses it again\nlog.info("run.summary", { err: errorInfo(e) });',
          '// @ts-expect-error unknown\nlog.info("run.summary", { cause: e });',
          '// @ts-expect-error an Error\nlog.info("run.summary", { cause: new Error("x") });',
          '// @ts-expect-error any\nlog.info("run.summary", { cause: JSON.parse(s) });',
          '// @ts-expect-error nested err\nlog.info("run.summary", { inner: { err: 1 } });',
        ].join("\n"),
      ),
    ).join("\n");
    expect(problems).toMatch(/the fields are not an object literal/);
    expect(problems).toMatch(/a field named err/);
    expect(problems).toMatch(/field fields\.cause is typed unknown/);
    expect(problems).toMatch(/field fields\.cause is an Error/);
    expect(problems).toMatch(/field fields\.cause is typed any/);
    expect(problems).toMatch(/fields\.inner\.err is refused/);
  });

  it("refuses a cast inside the arguments, and a third argument", () => {
    const problems = problemsOf(
      pod(
        [
          'log.info("run.summary", { host: s as never });',
          '// @ts-expect-error three arguments\nlog.info("run.summary", {}, s);',
        ].join("\n"),
      ),
    ).join("\n");
    expect(problems).toMatch(/a cast inside a log call/);
    expect(problems).toMatch(/exactly two arguments/);
  });

  it("refuses pino: its import, its methods, and the raw logger from src/log.ts", () => {
    const problems = problemsOf({
      [POD]: [
        'import type { Logger } from "pino";',
        'import { log } from "../log.js";',
        'export function f(l: Logger): void { l.info({ n: 1 }, "run.summary"); log.child({}).warn("x"); }',
      ].join("\n"),
    }).join("\n");
    expect(problems).toMatch(/imports pino/);
    expect(problems).toMatch(/imports the raw logger log from src\/log\.ts/);
    expect(problems).toMatch(/calls pino directly/);
  });

  it("refuses console writes and a home-made logger", () => {
    const problems = problemsOf({
      [POD]: [
        "interface MyLog { warn(fields: object, msg: string): void }",
        'export function f(deps: { log: MyLog }): void { console.log("x"); deps.log.warn({}, "bucket gone"); }',
      ].join("\n"),
    }).join("\n");
    expect(problems).toMatch(/writes through console/);
    expect(problems).toMatch(/a logger outside the catalog \(deps\.log\.warn\)/);
  });

  it("refuses a direct call on obsLog's target outside src/obs", () => {
    const problems = problemsOf({
      [POD]: [
        'import type { LogTarget } from "../obs/log.js";',
        'export function f(t: LogTarget): void { t.info({}, "run.summary"); }',
      ].join("\n"),
    }).join("\n");
    expect(problems).toMatch(/calls obsLog's target directly/);
  });

  it("admits obsLine in a bundle and refuses it in a pod", () => {
    const line = (file: string) => ({
      [file]: [
        'import { obsLine } from "../obs/line.js";',
        'const l = obsLine({ component: "witness" });',
        'export function f(): void { l.info("authority.record.landed", { n: 1 }); }',
      ].join("\n"),
    });
    const inBundleOut = checkLogCalls(overlayProgram(line(BUNDLE)));
    expect(inBundleOut.problems).toEqual([]);
    expect(inBundleOut.counts.obsLine).toBe(1);
    const inPod = problemsOf(line(POD)).join("\n");
    expect(inPod).toMatch(/imports obsLine outside the four independent bundles and the Lambdas/);
    expect(inPod).toMatch(/obsLine outside the four independent bundles and the Lambdas: use obsLog/);
  });

  it("admits obsLine in the two Lambdas, and refuses obsLog and src/log.ts there", () => {
    const helper = "src/launch/zz_ast_fixture.ts";
    const ok = checkLogCalls(
      overlayProgram({
        [helper]: [
          'import { obsLine } from "../obs/line.js";',
          'const l = obsLine({ component: "helper" });',
          'export function f(): void { l.info("launch.edge.polled", { attempt: 1 }); }',
        ].join("\n"),
      }),
    );
    expect(ok.problems).toEqual([]);
    expect(ok.counts.obsLine).toBe(1);
    const problems = problemsOf({
      [helper]: [
        'import { obs } from "../log.js";',
        'import type { ObsLog } from "../obs/log.js";',
        'export function f(l: ObsLog): void { obs.info("run.summary", {}); l.info("run.summary", {}); }',
      ].join("\n"),
    }).join("\n");
    expect(problems).toMatch(/a Lambda imports src\/log\.ts/);
    expect(problems).toMatch(/a Lambda imports obsLog/);
    expect(problems).toMatch(/a Lambda logs through obsLog: use obsLine/);
  });

  it("refuses a field typed object, a record with open keys, and an object that names no field", () => {
    const problems = problemsOf(
      pod(
        [
          "const opaque: object = { bucket: 1 };",
          "const byUser: Record<string, number> = { alice: 1 };",
          // biome-ignore lint/suspicious/noTemplateCurlyInString: the fixture is TypeScript source text
          "const byPrefix: Record<`user_${string}`, number> = { user_a: 1 };",
          "interface Nothing { readonly [k: number]: never }",
          "const none: Nothing = {};",
          '// @ts-expect-error object\nlog.info("run.summary", { opaque });',
          '// @ts-expect-error open keys\nlog.info("run.summary", { byUser });',
          '// @ts-expect-error open template keys\nlog.info("run.summary", { byPrefix });',
          '// @ts-expect-error open number keys\nlog.info("run.summary", { none });',
          "const empty: {} = {};",
          '// @ts-expect-error the empty type\nlog.info("run.summary", { empty });',
          'log.info("run.summary", { closed: { a: 1, b: 2 } });',
        ].join("\n"),
      ),
    ).join("\n");
    expect(problems).toMatch(/field fields\.empty names no field/);
    expect(problems).toMatch(/field fields\.opaque is typed object/);
    expect(problems).toMatch(/field fields\.byUser has open keys/);
    expect(problems).toMatch(/field fields\.byPrefix has open keys/);
    expect(problems).toMatch(/field fields\.none has open keys/);
    expect(problems).not.toMatch(/fields\.closed/);
  });

  it("refuses a field's value cast to a string type where it is declared", () => {
    const problems = problemsOf(
      pod(
        [
          'const reason = s as "ok";',
          'log.warn("push.notify.undelivered", { reason });',
          'const wrapped = (s.length > 0 ? s : "x") as "ok" | "failed";',
          'log.warn("push.notify.undelivered", { reason: wrapped });',
          'const fine = "ok" as const;',
          "const n = Number(s) as number;",
          'log.warn("push.notify.undelivered", { reason: fine, n });',
        ].join("\n"),
      ),
    );
    expect(problems.filter((p) => /cast to a string type where it is declared/.test(p))).toHaveLength(2);
  });

  it("refuses a log method aliased, destructured, reached by a computed name, or called through a cast", () => {
    const problems = problemsOf(
      pod(
        [
          "const w = log.warn;",
          'w("run.summary", {});',
          "const { info } = log;",
          'info("run.summary", {});',
          'log["error"]("run.summary", {});',
          "[1].forEach(log.debug as never);",
          // biome-ignore lint/suspicious/noTemplateCurlyInString: the fixture is TypeScript source text
          "(log as unknown as { warn(m: string): void }).warn(`raw ${s}`);",
          'log.info("run.summary", {});',
        ].join("\n"),
      ),
    ).join("\n");
    expect(problems).toMatch(/pod\.ts:7 a log method used as a value/);
    expect(problems).toMatch(/pod\.ts:9 a log method destructured/);
    expect(problems).toMatch(/pod\.ts:11 a log method reached by a computed name/);
    expect(problems).toMatch(/pod\.ts:12 a log method used as a value/);
    expect(problems).toMatch(/pod\.ts:13 a cast on a log call's receiver/);
    expect(problems).not.toMatch(/pod\.ts:14/);
  });

  it("counts every reference to the process's stdout and stderr, however it is written to", () => {
    const out = checkLogCalls(
      overlayProgram({
        [POD]: [
          "export function f(x: string): void {",
          // biome-ignore lint/suspicious/noTemplateCurlyInString: the fixture is TypeScript source text
          "  process.stderr.write(`push failed ${x}\\n`);",
          "  const reporter = { warn: (m: string) => process.stdout.write(m) };",
          "  reporter.warn(x);",
          "}",
        ].join("\n"),
      }),
    );
    expect(out.streams.get(POD)).toBe(2);
    expect(STREAM_SITES[POD]).toBeUndefined();
  });

  it("refuses obsLog and src/log.ts in a bundle", () => {
    const problems = problemsOf({
      [BUNDLE]: [
        'import { obs } from "../log.js";',
        'import type { ObsLog } from "../obs/log.js";',
        'export function f(l: ObsLog): void { obs.info("run.summary", {}); l.info("run.summary", {}); }',
      ].join("\n"),
    }).join("\n");
    expect(problems).toMatch(/a bundle imports src\/log\.ts/);
    expect(problems).toMatch(/a bundle imports obsLog/);
    expect(problems).toMatch(/a bundle logs through obsLog: use obsLine/);
  });

  it("knows a part of ObsLog handed through another interface as obsLog", () => {
    const out = checkLogCalls(
      overlayProgram({
        [POD]: [
          'import type { ObsLog } from "../obs/log.js";',
          'type StageLog = Pick<ObsLog, "warn" | "info">;',
          'export function f(deps: { log?: StageLog }): void { deps.log?.warn("model.cache.stale", { attempt: 1 }); }',
        ].join("\n"),
      }),
    );
    expect(out.problems).toEqual([]);
    expect(out.counts.obsLog).toBe(1);
  });

  it("refuses a raw pino logger where an ObsLog is asked for, at the type level", () => {
    const raw = createLogger({ level: "silent" });
    // @ts-expect-error a pino logger takes (event, fields) too, so ObsLog carries a mark only obsLog() gives
    const unmarked: ObsLog = raw;
    const marked: ObsLog = obsLog(raw);
    expect(typeof unmarked.info).toBe("function");
    expect(Object.isFrozen(marked)).toBe(true);
  });

  it("does not hold tests and fixtures to the product's rules", () => {
    expect(isTestFile("src/run/lifecycle.test.ts")).toBe(true);
    expect(isTestFile("src/state/__fixtures__/fakes.ts")).toBe(true);
    expect(isTestFile("src/run/lifecycle.ts")).toBe(false);
  });
});
