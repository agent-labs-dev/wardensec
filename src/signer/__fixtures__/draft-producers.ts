import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { relative, resolve } from "node:path";
import ts from "typescript";
import { SIGNER_V2_JS_TEMPLATE } from "../page.js";

interface Producer {
  readonly path: string;
  readonly line: number;
  readonly scope: string;
  readonly expression: string;
  readonly key: string;
  readonly formKinds?: readonly string[];
}

function walk(node: ts.Node, visit: (node: ts.Node) => void): void {
  visit(node);
  node.forEachChild((child) => walk(child, visit));
}

function scopeOf(node: ts.Node): string {
  for (let parent = node.parent; parent; parent = parent.parent) {
    if (ts.isFunctionDeclaration(parent) || ts.isMethodDeclaration(parent))
      return parent.name?.getText() ?? "(function)";
    if (ts.isVariableDeclaration(parent) && parent.initializer && ts.isArrowFunction(parent.initializer))
      return parent.name.getText();
  }
  return "(module)";
}

/** Trace the data passed into the body's actual serializers. Resolve calls and aliases through their declarations. */
export function draftProducers(fixtures: Readonly<Record<string, string>> = {}): Producer[] {
  const browserPath = resolve("src/signer/signer-browser.js");
  const browserSource = readFileSync("src/signer/page.ts", "utf8");
  const browserOffset =
    browserSource.slice(0, browserSource.indexOf("export const SIGNER_V2_JS_TEMPLATE")).split("\n").length - 1;
  const roots = ["src/authority", "src/console", "src/cli", "src/gate", "src/setup", "src/signer"].flatMap((dir) =>
    readdirSync(dir, { recursive: true, encoding: "utf8" }).flatMap((entry) =>
      entry.endsWith(".ts") && !/(?:^|\/)__|\.test\.ts$/.test(entry) ? [resolve(dir, entry)] : [],
    ),
  );
  roots.push(...Object.keys(fixtures).map((path) => resolve(path)));
  const overrides = new Map(Object.entries(fixtures).map(([path, text]) => [resolve(path), text]));
  const options = { allowJs: true, noLib: true, types: [], module: ts.ModuleKind.NodeNext };
  const host = ts.createCompilerHost(options);
  const load = host.getSourceFile.bind(host);
  host.getSourceFile = (name, ...args) => {
    const override = name === browserPath ? SIGNER_V2_JS_TEMPLATE : overrides.get(name);
    return override === undefined
      ? load(name, ...args)
      : ts.createSourceFile(name, override, ts.ScriptTarget.Latest, true);
  };
  const program = ts.createProgram([...roots, browserPath], options, host);
  const checker = program.getTypeChecker();
  const calls = new Map<ts.SignatureDeclaration, ts.CallExpression[]>();
  const assignments = new Map<ts.Symbol, ts.Expression[]>();
  const writes = new Map<ts.Symbol, ts.BinaryExpression[]>();
  function symbol(node: ts.Node) {
    const result = checker.getSymbolAtLocation(node);
    return result && result.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(result) : result;
  }
  function declaration(call: ts.CallExpression) {
    return checker.getResolvedSignature(call)?.getDeclaration();
  }
  const source = (name: string) => program.getSourceFile(resolve(name));
  const rootsSet = new Set([...roots, browserPath]);
  for (const file of program.getSourceFiles()) {
    if (!rootsSet.has(file.fileName)) continue;
    walk(file, (node) => {
      if (ts.isCallExpression(node)) {
        const target = declaration(node);
        if (target) calls.set(target, [...(calls.get(target) ?? []), node]);
      }
      if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
        const target = symbol(node.left);
        if (target) assignments.set(target, [...(assignments.get(target) ?? []), node.right]);
        if (ts.isPropertyAccessExpression(node.left) || ts.isElementAccessExpression(node.left)) {
          const owner = symbol(node.left.expression);
          if (owner) writes.set(owner, [...(writes.get(owner) ?? []), node]);
        }
      }
    });
  }
  const found = new Map<ts.Node, Producer>();
  const seen = new Map<ts.Node, Set<string>>();
  function add(node: ts.Node, formKinds?: readonly string[]): void {
    const file = node.getSourceFile();
    if (!rootsSet.has(file.fileName)) return;
    const path = file.fileName === browserPath ? "src/signer/page.ts" : relative(process.cwd(), file.fileName);
    const line = file.getLineAndCharacterOfPosition(node.getStart()).line + 1;
    const expression = node.getText().replace(/\s+/g, " ");
    const digest = createHash("sha256").update(expression).digest("hex").slice(0, 12);
    const fingerprint = `${digest.slice(0, 6)}-${digest.slice(6)}`;
    found.set(node, {
      path,
      line: file.fileName === browserPath ? line + browserOffset : line,
      scope: scopeOf(node),
      expression: expression.slice(0, 125),
      key: `${path}#${scopeOf(node)}#${fingerprint}`,
      ...(formKinds === undefined ? {} : { formKinds }),
    });
  }
  function trace(node: ts.Expression | undefined, member = ""): void {
    if (!node || !rootsSet.has(node.getSourceFile().fileName)) return;
    const prior = seen.get(node) ?? new Set<string>();
    if (prior.has(member)) return;
    prior.add(member);
    seen.set(node, prior);
    if (ts.isIdentifier(node)) {
      const target = symbol(node);
      if (!target) return;
      for (const assigned of assignments.get(target) ?? []) trace(assigned, member);
      for (const write of writes.get(target) ?? []) {
        if (member) continue;
        add(write);
        trace(write.right);
      }
      for (const binding of target.declarations ?? []) {
        if (ts.isVariableDeclaration(binding)) trace(binding.initializer, member);
        if (
          ts.isBindingElement(binding) &&
          ts.isObjectBindingPattern(binding.parent) &&
          ts.isVariableDeclaration(binding.parent.parent)
        ) {
          const key = (binding.propertyName ?? binding.name).getText();
          trace(binding.parent.parent.initializer, member ? `${key}.${member}` : key);
        }
        if (ts.isParameter(binding)) {
          trace(binding.initializer, member);
          const parent = binding.parent;
          if (!ts.isFunctionLike(parent)) continue;
          const index = parent.parameters.indexOf(binding);
          for (const call of calls.get(parent) ?? []) trace(call.arguments[index], member);
        }
      }
    } else if (ts.isPropertyAccessExpression(node)) {
      // Only carry the requested property across a return or a drafted argument.
      trace(node.expression, member ? `${node.name.text}.${member}` : node.name.text);
    } else if (ts.isObjectLiteralExpression(node)) {
      if (member === "") {
        if (node.properties.length > 0) add(node);
        for (const property of node.properties) if (ts.isSpreadAssignment(property)) trace(property.expression);
        return;
      }
      const [key, ...rest] = member.split(".");
      for (const property of node.properties) {
        if (ts.isSpreadAssignment(property)) trace(property.expression, member);
        else if (property.name?.getText() === key && ts.isPropertyAssignment(property))
          trace(property.initializer, rest.join("."));
        else if (property.name?.getText() === key && ts.isShorthandPropertyAssignment(property)) {
          const binding = checker.getShorthandAssignmentValueSymbol(property)?.valueDeclaration;
          if (binding && ts.isVariableDeclaration(binding)) {
            trace(binding.initializer, rest.join("."));
            for (const assigned of assignments.get(symbol(binding.name) as ts.Symbol) ?? [])
              trace(assigned, rest.join("."));
          }
        }
      }
    } else if (ts.isCallExpression(node)) {
      if (
        node.expression.getText() === "JSON.stringify" ||
        node.expression.getText() === "JSON.parse" ||
        node.expression.getText() === "Promise.resolve" ||
        node.expression.getText() === "Object.freeze"
      ) {
        trace(node.arguments[0], member);
        return;
      }
      const target = declaration(node);
      if (!target) return;
      const file = target.getSourceFile();
      if (file.fileName === resolve("src/authority/kernel/canon.ts")) {
        trace(node.arguments[0], member);
        return;
      }
      if (!rootsSet.has(file.fileName) || file.fileName.includes("/kernel/")) return;
      if (ts.isArrowFunction(target) && !ts.isBlock(target.body)) {
        const result = ts.isParenthesizedExpression(target.body) ? target.body.expression : target.body;
        if (ts.isObjectLiteralExpression(result)) trace(result, member);
        return;
      }
      if (!ts.isFunctionLike(target) || !("body" in target) || !target.body || !ts.isBlock(target.body as ts.Node))
        return;
      add(node);
      walk(target.body as ts.Node, (statement) => {
        if (!ts.isReturnStatement(statement) || scopeOf(statement) !== scopeOf(target.body as ts.Node)) return;
        const first = member.split(".")[0];
        if (first && statement.expression) {
          const type = checker.getTypeAtLocation(statement.expression);
          const options = type.isUnion() ? type.types : [type];
          if (
            !options.some(
              (option) =>
                option.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown) ||
                option.getProperty(first) ||
                option.getProperty("then"),
            )
          )
            return;
        }
        trace(statement.expression, member);
      });
    } else if (ts.isConditionalExpression(node)) {
      trace(node.whenTrue, member);
      trace(node.whenFalse, member);
    } else if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken) {
      trace(node.left, member);
      trace(node.right, member);
    } else if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isAwaitExpression(node)) {
      trace(node.expression, member);
    }
  }
  function entry(file: string, name: string) {
    const statement = source(file)?.statements.find(
      (node) => ts.isFunctionDeclaration(node) && node.name?.text === name,
    );
    if (!statement || !ts.isFunctionDeclaration(statement)) throw new Error(`Missing authority sink ${file}:${name}`);
    return statement;
  }
  const draftAuthority = entry("src/console/authority/draft.ts", "draftAuthority");
  // The terminal dispatcher calls are exercised in the live install. Their paired compiler
  // and terminal reader are ordinary sinks here, independent of the install transport.
  walk(draftAuthority, (node) => {
    if (
      ts.isCallExpression(node) &&
      declaration(node)?.getSourceFile().fileName === resolve("src/authority/kernel/canon.ts")
    ) {
      trace(node.arguments[0]);
    }
  });
  for (const call of calls.get(draftAuthority) ?? []) {
    add(call);
    trace(call.arguments[1], "fields");
  }
  for (const call of calls.get(entry("src/console/authority/effect-draft.ts", "draftPolicyChange")) ?? []) {
    add(call);
    trace(call.arguments[1]);
    trace(call.arguments[3]);
  }
  for (const [path, name] of [
    ["src/console/authority/genesis.ts", "draftGenesis"],
    ["src/authority/genesis-pairing.ts", "reviewPairing"],
  ] as const) {
    const sink = entry(path, name);
    for (const call of calls.get(sink) ?? []) {
      add(call);
      trace(call.arguments[0]);
    }
    walk(sink, (node) => {
      if (
        ts.isCallExpression(node) &&
        declaration(node)?.getSourceFile().fileName === resolve("src/authority/kernel/canon.ts")
      )
        trace(node.arguments[0]);
    });
  }
  // The shared HTML builder is a second entry to the inventory. Its dynamic callers supply the kind
  // through a parameter, so follow that binding back to the specific page controls.
  function registerForm(call: ts.CallExpression, kind: ts.Expression | undefined, expected?: ts.Type): void {
    if (!kind) throw new Error("A shared draft form has no kind");
    const declared = checker.getTypeAtLocation(kind);
    const type = declared.flags & ts.TypeFlags.Any ? (expected ?? declared) : declared;
    const parameter = ts.isIdentifier(kind) ? symbol(kind)?.valueDeclaration : undefined;
    if (parameter && ts.isParameter(parameter) && ts.isFunctionLike(parameter.parent)) {
      const index = parameter.parent.parameters.indexOf(parameter);
      const upstream = calls.get(parameter.parent) ?? [];
      if (upstream.length > 0) {
        add(call);
        for (const caller of upstream) registerForm(caller, caller.arguments[index], type);
        return;
      }
    }
    const types = type.isUnion() ? type.types : [type];
    const kinds = types.flatMap((item) => (item.isStringLiteral() ? [item.value] : []));
    if (kinds.length !== types.length)
      throw new Error(
        `Unresolved draft form kind: ${call.getSourceFile().fileName}:${call.getSourceFile().getLineAndCharacterOfPosition(call.getStart()).line + 1}`,
      );
    add(call, kinds);
  }
  for (const call of calls.get(entry("src/console/authority/draft-form.ts", "authorityDraftForm")) ?? []) {
    registerForm(call, call.arguments[0]);
  }
  // A literal form bypasses the typed builder. Resolve a dynamic action to its
  // declared literal type so an action constant or a renamed import cannot hide it.
  const draftAction = /^\/(?:authority\/[^/"]+|genesis|settings\/accounts)\/draft$/;
  for (const file of program.getSourceFiles()) {
    if (!relative(process.cwd(), file.fileName).startsWith("src/console/pages/")) continue;
    walk(file, (node) => {
      if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
        const action = /<form\b[^>]*\baction="([^"]+)"/.exec(node.text)?.[1];
        if (action !== undefined && draftAction.test(action)) add(node);
      }
      if (!ts.isTemplateExpression(node)) return;
      let prefix = node.head.text;
      for (const span of node.templateSpans) {
        if (/<form\b[^>]*\baction="$/.test(prefix)) {
          const type = checker.getTypeAtLocation(span.expression);
          const options = type.isUnion() ? type.types : [type];
          if (options.some((item) => item.isStringLiteral() && draftAction.test(item.value))) add(node);
        }
        prefix += span.literal.text;
      }
    });
  }
  const gate = source("src/gate/head-wiring.ts");
  if (!gate) throw new Error("Missing Gate draft sink");
  walk(gate, (node) => {
    if (
      !ts.isCallExpression(node) ||
      declaration(node)?.getSourceFile().fileName !== resolve("src/authority/kernel/canon.ts")
    )
      return;
    const body = node.arguments[0];
    if (
      body &&
      ts.isObjectLiteralExpression(body) &&
      body.properties.some((property) => property.name?.getText() === "defend_deployment")
    )
      trace(body);
  });
  const browser = program.getSourceFile(browserPath);
  if (!browser) throw new Error("Missing browser draft sink");
  walk(browser, (node) => {
    if (!ts.isCallExpression(node) || declaration(node)?.name?.getText() !== "canonical") return;
    if (node.arguments[0]?.getText() === "full") {
      add(node);
      trace(node.arguments[0]);
    }
  });
  return [...found.values()].sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line);
}
