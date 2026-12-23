import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { submitCaptures } from "./__fixtures__/observe-update.js";

function files(root: string): string[] {
  return readdirSync(root, { withFileTypes: true }).flatMap((entry) => {
    if (entry.name === "__fixtures__") return [];
    const path = join(root, entry.name);
    return entry.isDirectory() ? files(path) : path.endsWith(".ts") ? [path] : [];
  });
}

function calls(source: ts.Node): ts.CallExpression[] {
  const out: ts.CallExpression[] = [];
  const visit = (node: ts.Node) => {
    if (ts.isCallExpression(node)) out.push(node);
    ts.forEachChild(node, visit);
  };
  visit(source);
  return out;
}

type CallArguments = (parameter: ts.ParameterDeclaration) => readonly (ts.Expression | undefined)[];

function declarationSymbol(node: ts.Node, checker: ts.TypeChecker): ts.Symbol | undefined {
  const symbol = checker.getSymbolAtLocation(node);
  return symbol && (symbol.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(symbol) : symbol;
}

// Resolving a call's symbol type-checks its receiver, which across every call in src is most of this file's time. A
// property-access or identifier call can resolve to a declaration only through the declaration's own name, a renamed
// import or export, a default import, or a local variable alias, so those calls are indexed by name and resolved only
// for a matching parameter owner; every other callee form is always resolved. Each call is resolved at most once.
function callArguments(
  checker: ts.TypeChecker,
  allCalls: readonly ts.CallExpression[],
  sources: readonly ts.SourceFile[],
): CallArguments {
  let index:
    | {
        named: Map<string, ts.CallExpression[]>;
        other: ts.CallExpression[];
        aliases: Map<string, Set<string>>;
        defaults: Set<string>;
        order: Map<ts.CallExpression, number>;
      }
    | undefined;
  const resolved = new Map<ts.CallExpression, ts.Symbol | undefined>();
  const symbolOf = (request: ts.CallExpression) => {
    if (!resolved.has(request)) resolved.set(request, declarationSymbol(request.expression, checker));
    return resolved.get(request);
  };
  const addAlias = (aliases: Map<string, Set<string>>, from: string, to: string) => {
    let list = aliases.get(from);
    if (!list) {
      list = new Set();
      aliases.set(from, list);
    }
    list.add(to);
  };
  const build = () => {
    const named = new Map<string, ts.CallExpression[]>();
    const other: ts.CallExpression[] = [];
    const order = new Map<ts.CallExpression, number>();
    for (let i = 0; i < allCalls.length; i++) {
      const request = allCalls[i] as ts.CallExpression;
      order.set(request, i);
      const callee = request.expression;
      const key = ts.isPropertyAccessExpression(callee)
        ? callee.name.text
        : ts.isIdentifier(callee)
          ? callee.text
          : undefined;
      if (key === undefined) {
        other.push(request);
        continue;
      }
      const uses = named.get(key);
      if (uses) uses.push(request);
      else named.set(key, [request]);
    }
    const aliases = new Map<string, Set<string>>();
    const defaults = new Set<string>(["default"]);
    const recordAliases = (node: ts.Node) => {
      if (ts.isExportDeclaration(node) && node.exportClause && ts.isNamedExports(node.exportClause)) {
        for (const element of node.exportClause.elements)
          if (element.propertyName) addAlias(aliases, element.propertyName.text, element.name.text);
      } else if (ts.isImportDeclaration(node) && node.importClause) {
        if (node.importClause.name) defaults.add(node.importClause.name.text);
        const bindings = node.importClause.namedBindings;
        if (bindings && ts.isNamedImports(bindings)) {
          for (const element of bindings.elements)
            if (element.propertyName) addAlias(aliases, element.propertyName.text, element.name.text);
        }
      } else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
        if (ts.isIdentifier(node.initializer)) addAlias(aliases, node.initializer.text, node.name.text);
        else if (ts.isPropertyAccessExpression(node.initializer))
          addAlias(aliases, node.initializer.name.text, node.name.text);
      }
      ts.forEachChild(node, recordAliases);
    };
    for (const source of sources) recordAliases(source);
    return { named, other, aliases, defaults, order };
  };
  return (parameter) => {
    const owner = parameter.parent;
    if (!ts.isFunctionLike(owner)) return [];
    const name = owner.name ?? (ts.isVariableDeclaration(owner.parent) ? owner.parent.name : undefined);
    const target = name ? declarationSymbol(name, checker) : undefined;
    const position = owner.parameters.indexOf(parameter);
    if (!name || !target || position < 0) return [];
    index ??= build();
    const keys = new Set([name.getText(), target.getName(), ...index.defaults]);
    const queue = [...keys];
    for (let i = 0; i < queue.length; i++) {
      for (const next of index.aliases.get(queue[i] as string) ?? []) {
        if (!keys.has(next)) {
          keys.add(next);
          queue.push(next);
        }
      }
    }
    const candidates = [...index.other, ...[...keys].flatMap((key) => index?.named.get(key) ?? [])];
    return candidates
      .filter((request) => symbolOf(request) === target)
      .sort((a, b) => (index?.order.get(a) ?? 0) - (index?.order.get(b) ?? 0))
      .map((request) => request.arguments[position] ?? parameter.initializer);
  };
}

function literalStrings(
  expression: ts.Expression | undefined,
  checker: ts.TypeChecker,
  argumentsFor: CallArguments,
  seen = new Set<ts.Symbol>(),
): string[] {
  if (!expression) return [];
  if (ts.isStringLiteralLike(expression)) return [expression.text];
  const type = checker.getTypeAtLocation(expression);
  const cases = type.isUnion() ? type.types : [type];
  const strings = cases.flatMap((item) => (item.isStringLiteral() ? [item.value] : []));
  if (strings.length) return strings;
  const symbol = declarationSymbol(expression, checker);
  if (!symbol || seen.has(symbol)) return [];
  seen.add(symbol);
  const declaration = symbol.valueDeclaration;
  if (declaration && ts.isParameter(declaration)) {
    return argumentsFor(declaration).flatMap((value) => literalStrings(value, checker, argumentsFor, new Set(seen)));
  }
  if (
    declaration &&
    ts.isVariableDeclaration(declaration) &&
    ts.isVariableDeclarationList(declaration.parent) &&
    declaration.parent.flags & ts.NodeFlags.Const
  )
    return literalStrings(declaration.initializer, checker, argumentsFor, seen);
  return [];
}

const submitActions = new Set(["CreateChangeSet", "UpdateStack"]);
function updateSite(call: ts.CallExpression, checker: ts.TypeChecker, argumentsFor: CallArguments): string | null {
  const expr = call.expression;
  const method = ts.isPropertyAccessExpression(expr)
    ? expr.name.text
    : ts.isElementAccessExpression(expr)
      ? literalStrings(expr.argumentExpression, checker, argumentsFor).at(0)
      : undefined;
  const [first, second, third] = call.arguments;
  let input: ts.Expression | undefined;
  if (method === "createChangeSet" || method === "updateStack") input = first;
  else if (method === "call") {
    const services = literalStrings(first, checker, argumentsFor);
    if (services.some((name) => submitActions.has(name))) input = second;
    else if (
      services.includes("cloudformation") &&
      literalStrings(second, checker, argumentsFor).some((name) => submitActions.has(name))
    )
      input = third;
  }
  if (!input || !method) return null;
  if (
    ts.isObjectLiteralExpression(input) &&
    input.properties.some(
      (property) =>
        ts.isPropertyAssignment(property) &&
        property.name.getText() === "ChangeSetType" &&
        ts.isStringLiteral(property.initializer) &&
        property.initializer.text === "CREATE",
    )
  )
    return null;
  return method;
}

function submitInventory(paths: readonly string[], inserted = new Map<string, string>()) {
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    noLib: true,
    noResolve: true,
    types: [],
  };
  const roots = [...paths, ...inserted.keys()];
  const host = ts.createCompilerHost(options, true);
  host.jsDocParsingMode = ts.JSDocParsingMode.ParseNone;
  const virtual = new Map([...inserted].map(([file, source]) => [resolve(file), source]));
  const exists = host.fileExists;
  const readFile = host.readFile;
  const read = host.getSourceFile;
  host.fileExists = (file) => virtual.has(resolve(file)) || exists(file);
  host.readFile = (file) => virtual.get(resolve(file)) ?? readFile(file);
  host.getSourceFile = (file, ...args) => {
    const temporary = virtual.get(resolve(file));
    return temporary === undefined ? read(file, ...args) : ts.createSourceFile(file, temporary, args[0], true);
  };
  const program = ts.createProgram(roots, options, host);
  const checker = program.getTypeChecker();
  const submissions = roots.map((file) => {
    const source = program.getSourceFile(file);
    if (!source) throw new Error("Could not read stack submission sites in " + file);
    return [file, calls(source), source] as const;
  });
  const argumentsFor = callArguments(
    checker,
    submissions.flatMap(([, callsInFile]) => callsInFile),
    submissions.map(([, , source]) => source),
  );
  return submissions.flatMap(([file, callsInFile]) =>
    callsInFile.flatMap((call) => {
      const method = updateSite(call, checker, argumentsFor);
      if (method === null) return [];
      const line = call.getSourceFile().getLineAndCharacterOfPosition(call.getStart()).line + 1;
      return [{ key: file + " " + method, location: file + ":" + line }];
    }),
  );
}

function submitSites(paths: readonly string[], inserted?: Map<string, string>): string[] {
  return submitInventory(paths, inserted).map((site) => site.key);
}

const sites = [
  ["src/applier/cfn-writer.ts createChangeSet", "Signed upgrade"],
  ["src/applier/vacant-proposal.ts createChangeSet", "Signed vacant-stack creation"],
  ["src/applier/stack.ts createChangeSet", "Signed rollback"],
  ["src/awslite/svc/cloudformation.ts call", "Signed adoption"],
  ["src/gate/apply/cfn-plan.ts createChangeSet", "Signed upgrade"],
  ["src/proof/drill/run.ts createChangeSet", "Proof drill outside installation"],
  ["src/setup/a06c.ts createChangeSet", "Gate hub update"],
  ["src/setup/a06c.ts createChangeSet", "Bootstrap close"],
  ["src/setup/bootstrap/base-update.ts call", "Administrator base repair"],
  ["src/setup/bootstrap/deployment.ts call", "Saved CREATE replay"],
  ["src/setup/bootstrap/deployment.ts call", "Existing stack retry"],
  ["src/setup/bootstrap/deployment.ts call", "Initial CREATE retry"],
  // The administrator door's collision-safe submit carries the applier activation and release seal requests unchanged.
  ["src/setup/bootstrap/door.ts call", "Applier activation"],
  ["src/setup/bootstrap/gate-code.ts call", "Administrator installation service update"],
  ["src/setup/bootstrap/index.ts call", "Administrator bootstrap creation"],
  ["src/setup/bootstrap/index.ts call", "Applier activation"],
  ["src/setup/bootstrap/index.ts call", "Release seal"],
  ["src/setup/doors.ts call", "Load balancer protection"],
  ["src/setup/edge-door.ts call", "Edge protection"],
  ["src/setup/execute.ts createChangeSet", "Workload enablement"],
  ["src/setup/org/admin-door.ts call", "Organization administrator access"],
  ["src/setup/uninstall/retire-release-store.ts call", "Retiring and stopped uninstall"],
] as const;

const bothHostings = [
  "Administrator base repair",
  "Administrator installation service update",
  "Applier activation",
  "Bootstrap close",
  "Gate hub update",
  "Load balancer protection",
  "Release seal",
  "Retiring and stopped uninstall",
  "Signed rollback",
  "Signed upgrade",
];
const observations = [
  ...bothHostings.flatMap((operation) => [operation + ":ecs", operation + ":eks"]),
  "Edge protection:shared",
  "Existing stack retry:shared",
  "Organization administrator access:shared",
  "Signed adoption:ecs",
  "Workload enablement:ecs",
].sort();

// Build the source-tree inventory once before timing its assertions.
const sourceFiles = files("src");
const inventory = submitInventory(sourceFiles.filter((file) => !file.endsWith(".test.ts")));

it("maps every CloudFormation submit site to a captured request", () => {
  expect(inventory.map(({ key }) => key).sort()).toEqual(sites.map(([site]) => site).sort());
  const captures = submitCaptures();
  const declarations = sites.slice();
  const mapped = inventory.map(({ key, location }) => {
    // Where both calls share a source key, the declarations follow their source order.
    const index = declarations.findIndex(([site]) => site === key);
    const label = declarations.splice(index, 1).at(0)?.[1];
    const rows = captures.filter((capture) => capture.operation === label);
    expect(rows.length, location + " " + label + " has no captured request").toBeGreaterThan(0);
    const createOnly =
      label === "Proof drill outside installation" ||
      label === "Initial CREATE retry" ||
      label === "Saved CREATE replay" ||
      label === "Administrator bootstrap creation" ||
      label === "Signed vacant-stack creation";
    for (const row of rows) {
      const description = location + " " + label + " → " + row.source + " (" + row.hosting + ", " + row.transport + ")";
      expect(row.changeSetType, description).toBe(createOnly ? "CREATE" : "UPDATE");
      expect(row.keys, description).toContain("ChangeSetType");
      if (!createOnly) expect(row.keys, description).not.toContain("Tags");
    }
    return { location, label, captures: rows };
  });
  expect(mapped).toHaveLength(inventory.length);
  expect(declarations).toEqual([]);
  const report = process.env.WD_STACK_SUBMIT_REPORT;
  if (report) writeFileSync(report, JSON.stringify(mapped, null, 2), "utf8");
});

it("detects an unexercised typed submit whose service and action are bound through constants", () => {
  const source = new Map([
    ["src/setup/update-tag-site-operation.ts", 'export const CHANGE: string = "CreateChangeSet";'],
    [
      "src/setup/update-tag-site-control.ts",
      [
        'import { CHANGE } from "./update-tag-site-operation.js";',
        "declare const aws: { call(service: string, action: string, input: object): void };",
        'const service = "cloudformation";',
        'const action: string = "CreateChangeSet";',
        'aws.call(service, action, { ChangeSetType: "UPDATE" });',
        'aws.call(service, CHANGE, { ChangeSetType: "UPDATE" });',
      ].join("\n"),
    ],
  ]);
  const added = submitSites([], source);
  expect(added).toEqual(["src/setup/update-tag-site-control.ts call", "src/setup/update-tag-site-control.ts call"]);
  expect(sites.map(([site]) => site)).not.toContain(added[0]);
});

it("detects an uncovered action forwarded through a widened function parameter", () => {
  const file = "src/setup/update-tag-site-forwarded.ts";
  const source = [
    "declare const aws: { call(service: string, action: string, input: object): void };",
    "function submit(action: string) {",
    '  aws.call("cloudformation", action, { ChangeSetType: "UPDATE" });',
    "}",
    "function forward(action: string) { submit(action); }",
    'forward("CreateChangeSet");',
  ].join("\n");
  const discovered = submitSites([], new Map([[file, source]]));
  expect(discovered).toEqual([file + " call"]);
  expect(sites.map(([site]) => site)).not.toContain(discovered[0]);
});

it("follows a forwarded action through a renamed re-export reached by a namespace import", () => {
  const submit = "src/setup/update-tag-site-renamed.ts";
  const discovered = submitSites(
    [],
    new Map([
      [
        submit,
        [
          "declare const aws: { call(service: string, action: string, input: object): void };",
          "export function submit(action: string) {",
          '  aws.call("cloudformation", action, { ChangeSetType: "UPDATE" });',
          "}",
        ].join("\n"),
      ],
      ["src/setup/update-tag-site-reexport.ts", 'export { submit as send } from "./update-tag-site-renamed.js";'],
      [
        "src/setup/update-tag-site-namespace.ts",
        'import * as api from "./update-tag-site-reexport.js";\napi.send("CreateChangeSet");',
      ],
    ]),
  );
  expect(discovered).toEqual([submit + " call"]);
});

it("follows a forwarded action through a renamed import and a default import", () => {
  const submit = "src/setup/update-tag-site-direct.ts";
  const discovered = submitSites(
    [],
    new Map([
      [
        submit,
        [
          "declare const aws: { call(service: string, action: string, input: object): void };",
          "export default function submit(action: string) {",
          '  aws.call("cloudformation", action, { ChangeSetType: "UPDATE" });',
          "}",
          "export function send(action: string) {",
          '  aws.call("cloudformation", action, { ChangeSetType: "UPDATE" });',
          "}",
        ].join("\n"),
      ],
      [
        "src/setup/update-tag-site-caller.ts",
        [
          'import runDefault, { send as renamed } from "./update-tag-site-direct.js";',
          'runDefault("CreateChangeSet");',
          'renamed("UpdateStack");',
        ].join("\n"),
      ],
    ]),
  );
  expect(discovered).toEqual([`${submit} call`, `${submit} call`]);
});

function discoveredSites(entries: Record<string, string>): { dir: string; found: string[] } {
  const dir = makeTempDir("wd-update-tags-");
  try {
    for (const [name, content] of Object.entries(entries)) {
      const target = join(dir, name);
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, content, "utf8");
    }
    return { dir, found: submitSites(files(dir)) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

it("discovers an uncovered submit forwarded through an intermediate module on disk", () => {
  const { dir, found } = discoveredSites({
    "submit.ts": [
      "declare const aws: { call(service: string, action: string, input: object): void };",
      "export function submit(action: string) {",
      '  aws.call("cloudformation", action, { ChangeSetType: "UPDATE" });',
      "}",
    ].join("\n"),
    "forward.ts": [
      'import { submit } from "./submit.js";',
      "export function forward(action: string) {",
      "  submit(action);",
      "}",
    ].join("\n"),
    "caller.ts": ['import { forward } from "./forward.js";', 'forward("CreateChangeSet");'].join("\n"),
  });
  expect(found).toEqual([`${join(dir, "submit.ts")} call`]);
});

it("discovers an uncovered submit whose widened service parameter is passed from another module on disk", () => {
  const { dir, found } = discoveredSites({
    "submit.ts": [
      "declare const aws: { call(service: string, action: string, input: object): void };",
      "export function submit(svc: string) {",
      '  aws.call(svc, "CreateChangeSet", { ChangeSetType: "UPDATE" });',
      "}",
    ].join("\n"),
    "caller.ts": ['import { submit } from "./submit.js";', 'submit("cloudformation");'].join("\n"),
  });
  expect(found).toEqual([`${join(dir, "submit.ts")} call`]);
});

it("discovers an uncovered submit whose cloudformation service constant is exported from another module on disk", () => {
  const { dir, found } = discoveredSites({
    "service.ts": 'export const SERVICE: string = "cloudformation";',
    "submit.ts": [
      'import { SERVICE } from "./service.js";',
      "declare const aws: { call(service: string, action: string, input: object): void };",
      'aws.call(SERVICE, "CreateChangeSet", { ChangeSetType: "UPDATE" });',
    ].join("\n"),
  });
  expect(found).toEqual([`${join(dir, "submit.ts")} call`]);
});

it("discovers an uncovered submit whose action constant is multi-line or re-exported on disk", () => {
  const submitSource = [
    "declare const aws: { call(service: string, action: string, input: object): void };",
    "export function submit(action: string) {",
    '  aws.call("cloudformation", action, { ChangeSetType: "UPDATE" });',
    "}",
  ].join("\n");
  const multiline = discoveredSites({
    "actions.ts": ["export const MULTILINE: string =", '  "CreateChangeSet";'].join("\n"),
    "submit.ts": submitSource,
    "caller.ts": [
      'import { MULTILINE } from "./actions.js";',
      'import { submit } from "./submit.js";',
      "submit(MULTILINE);",
    ].join("\n"),
  });
  expect(multiline.found).toEqual([`${join(multiline.dir, "submit.ts")} call`]);

  const namedExport = discoveredSites({
    "actions.ts": ['const CHANGE: string = "UpdateStack";', "export { CHANGE };"].join("\n"),
    "submit.ts": submitSource,
    "caller.ts": [
      'import { CHANGE } from "./actions.js";',
      'import { submit } from "./submit.js";',
      "submit(CHANGE);",
    ].join("\n"),
  });
  expect(namedExport.found).toEqual([`${join(namedExport.dir, "submit.ts")} call`]);
});

it("discovers an uncovered submit re-exported through a namespace barrel on disk", () => {
  const { dir, found } = discoveredSites({
    "submit.ts": [
      "declare const aws: { call(service: string, action: string, input: object): void };",
      "export function submit(action: string) {",
      '  aws.call("cloudformation", action, { ChangeSetType: "UPDATE" });',
      "}",
    ].join("\n"),
    "barrel.ts": 'export * as api from "./submit.js";',
    "caller.ts": ['import { api } from "./barrel.js";', 'api.submit("CreateChangeSet");'].join("\n"),
  });
  expect(found).toEqual([`${join(dir, "submit.ts")} call`]);
});

it("ties the captured matrix to request assertions in the named tests", () => {
  const found = new Set<string>();
  for (const file of sourceFiles.filter((file) => file.endsWith(".test.ts"))) {
    // Parse tests that call an observer directly or import one through a fixture.
    const text = readFileSync(file, "utf8");
    if (!text.includes("observeUpdate(") && !text.includes("observeCreate(") && !text.includes("./__fixtures__/")) {
      continue;
    }
    const test = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
    const sources: ts.Node[] = [test];
    const called = new Set(
      calls(test).flatMap(({ expression }) => (ts.isIdentifier(expression) ? [expression.text] : [])),
    );
    for (const statement of test.statements) {
      if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
      const specifier = statement.moduleSpecifier.text;
      if (!specifier.startsWith("./__fixtures__/") || !specifier.endsWith(".js")) continue;
      const bindings = statement.importClause?.namedBindings;
      if (!bindings || !ts.isNamedImports(bindings)) continue;
      const invoked = new Set(
        bindings.elements
          .filter(({ name }) => called.has(name.text))
          .map(({ name, propertyName }) => (propertyName ?? name).text),
      );
      if (invoked.size === 0) continue;
      const path = join(dirname(file), specifier.replace(/\.js$/, ".ts"));
      if (!existsSync(path)) continue;
      const fixture = readFileSync(path, "utf8");
      if (!fixture.includes("observeUpdate(") && !fixture.includes("observeCreate(")) continue;
      const parsed = ts.createSourceFile(path, fixture, ts.ScriptTarget.Latest, true);
      for (const declaration of parsed.statements) {
        if (ts.isFunctionDeclaration(declaration) && declaration.name && invoked.has(declaration.name.text)) {
          sources.push(declaration);
        }
      }
    }
    for (const source of sources) {
      for (const call of calls(source)) {
        if (!ts.isIdentifier(call.expression)) continue;
        const create = call.expression.text === "observeCreate";
        if (!create && call.expression.text !== "observeUpdate") continue;
        const [operation, second, third] = call.arguments;
        if (!operation || !ts.isStringLiteral(operation) || !second || (!create && !third))
          throw new Error("A stack submit test needs an operation and a captured request.");
        const hostings = create ? ["shared"] : ts.isStringLiteral(second) ? [second.text] : ["ecs", "eks"];
        if (!create && !ts.isStringLiteral(second)) {
          expect(second.getText()).toBe("hosting");
          expect(source.getText()).toContain('it.each(["ecs", "eks"] as const)');
        }
        for (const hosting of hostings)
          found.add([operation.text, hosting, file, create ? "CREATE" : "UPDATE"].join(":"));
      }
    }
  }
  const rows = submitCaptures();
  expect(new Set(rows.map((row) => [row.operation, row.hosting, row.source, row.changeSetType].join(":")))).toEqual(
    found,
  );
  expect(
    [
      ...new Set(rows.filter((row) => row.changeSetType === "UPDATE").map((row) => row.operation + ":" + row.hosting)),
    ].sort(),
  ).toEqual(observations);
});
