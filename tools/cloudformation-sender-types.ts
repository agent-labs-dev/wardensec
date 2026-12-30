import { existsSync } from "node:fs";
import { relative, resolve } from "node:path";
import ts from "typescript";
import { CFN_SEND_WRAPPERS } from "../src/install/cfn-reconciliation-table.js";

export interface SenderDiagnostic {
  readonly file: string;
  readonly line: number;
  readonly reason: string;
}

interface SenderOptions {
  readonly mutationActions: ReadonlySet<string>;
  readonly clientMethods: ReadonlyMap<string, readonly string[]>;
  readonly objects?: Readonly<Record<string, readonly string[]>>;
  readonly wrappers?: Readonly<Record<string, readonly string[]>>;
  readonly handoffs?: Readonly<Record<string, readonly string[]>>;
  readonly relays?: Readonly<Record<string, readonly string[]>>;
  readonly inspectPaths?: readonly string[];
}

type Receiver = "aws" | "cloudformation";
const AWS = "src/install/aws-call.ts";
const CLOUDFORMATION = "src/awslite/svc/cloudformation.ts";
const pathOf = (node: ts.Node) => relative(process.cwd(), node.getSourceFile().fileName);

/** Builds the program over `paths`. It takes every source file `previous` parsed from there, with a checker of its own. */
export function senderProgram(
  paths: readonly string[],
  fixtures = new Map<string, string>(),
  previous?: ts.Program,
): ts.Program {
  const cfg = ts.readConfigFile(resolve("tsconfig.json"), ts.sys.readFile);
  const options = {
    ...ts.parseJsonConfigFileContent(cfg.config, ts.sys, process.cwd()).options,
    noEmit: true,
  };
  const virtual = new Map([...fixtures].map(([file, text]) => [resolve(file), text]));
  // The host lives as long as its program, so it holds the parsed files and never `previous`, whose checker must go.
  const parsed = new Map(previous?.getSourceFiles().map((source) => [resolve(source.fileName), source]));
  const host = ts.createCompilerHost(options, true);
  const read = host.readFile;
  host.readFile = (file) => virtual.get(resolve(file)) ?? read(file);
  host.fileExists = (file) => virtual.has(resolve(file)) || existsSync(file);
  const load = host.getSourceFile;
  host.getSourceFile = (file, languageVersion, onError, fresh) => {
    const text = virtual.get(resolve(file));
    if (text !== undefined) return ts.createSourceFile(file, text, languageVersion, true);
    return (fresh ? undefined : parsed.get(resolve(file))) ?? load(file, languageVersion, onError, fresh);
  };
  return ts.createProgram({
    rootNames: [...paths.map((file) => resolve(file)), ...virtual.keys()],
    options,
    host,
    ...(previous && { oldProgram: previous }),
  });
}

function unwrap(expression: ts.Expression): ts.Expression {
  let node = expression;
  while (
    ts.isParenthesizedExpression(node) ||
    ts.isAsExpression(node) ||
    ts.isTypeAssertionExpression(node) ||
    ts.isNonNullExpression(node) ||
    ts.isSatisfiesExpression(node) ||
    ts.isSpreadElement(node)
  )
    node = node.expression;
  return node;
}

function owner(node: ts.Node): string {
  for (let current = node.parent; current; current = current.parent) {
    if (ts.isFunctionLike(current) && current.name) return current.name.getText();
    if (ts.isVariableDeclaration(current) && ts.isIdentifier(current.name)) return current.name.text;
  }
  return "<module>";
}

type Sender = (operation: string, node: ts.CallExpression, wrapper?: string) => void;

/** Inspect resolved clients and their transfers. An external library's signature alone cannot establish its body. */
export function inspectSenderTypes(
  program: ts.Program,
  paths: readonly string[],
  options: SenderOptions,
  send: Sender = () => undefined,
): SenderDiagnostic[] {
  const checker = program.getTypeChecker();
  const sources = new Set(paths.map((path) => resolve(path)));
  const known = new Map<ts.Type, Receiver | null>();
  const diagnostics: SenderDiagnostic[] = [];
  const sdkWrappers = new Map<string, string>(Object.entries(CFN_SEND_WRAPPERS));

  function origin(symbol: ts.Symbol | undefined): Receiver | null {
    for (const declaration of symbol?.declarations ?? []) {
      if (!declaration.getSourceFile()) continue;
      const file = pathOf(declaration);
      if (
        file === AWS &&
        (symbol?.name === "AwsCaller" ||
          (declaration.parent &&
            ts.isInterfaceDeclaration(declaration.parent) &&
            declaration.parent.name.text === "AwsCaller"))
      )
        return "aws";
      if (
        file === CLOUDFORMATION &&
        (symbol?.name === "CloudFormationClient" ||
          (declaration.parent &&
            ts.isInterfaceDeclaration(declaration.parent) &&
            declaration.parent.name.text === "CloudFormationClient"))
      )
        return "cloudformation";
    }
    return null;
  }

  function interfaceType(file: string, name: string): ts.Type | undefined {
    const declaration = program
      .getSourceFile(resolve(file))
      ?.statements.find(
        (node): node is ts.InterfaceDeclaration => ts.isInterfaceDeclaration(node) && node.name.text === name,
      );
    return declaration && checker.getTypeAtLocation(declaration.name);
  }

  const awsType = interfaceType(AWS, "AwsCaller");
  const cloudFormationType = interfaceType(CLOUDFORMATION, "CloudFormationClient");
  function structuralReceiver(type: ts.Type): Receiver | null {
    if (type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) return null;
    const call = checker.getPropertyOfType(type, "call");
    const declaration = call?.valueDeclaration;
    if (
      awsType &&
      call &&
      declaration &&
      !program.isSourceFileDefaultLibrary(declaration.getSourceFile()) &&
      checker
        .getTypeOfSymbolAtLocation(call, declaration)
        .getCallSignatures()
        .some((signature) => signature.parameters.length >= 4 && (signature.typeParameters?.length ?? 0) > 0) &&
      checker.isTypeAssignableTo(type, awsType)
    )
      return "aws";
    if (
      cloudFormationType &&
      checker.getPropertyOfType(type, "describeStackOperations") &&
      checker.isTypeAssignableTo(type, cloudFormationType)
    )
      return "cloudformation";
    return null;
  }

  const PRIMITIVE =
    ts.TypeFlags.StringLike |
    ts.TypeFlags.NumberLike |
    ts.TypeFlags.BigIntLike |
    ts.TypeFlags.BooleanLike |
    ts.TypeFlags.ESSymbolLike |
    ts.TypeFlags.Void |
    ts.TypeFlags.Undefined |
    ts.TypeFlags.Null |
    ts.TypeFlags.Never |
    ts.TypeFlags.Any |
    ts.TypeFlags.Unknown;

  function receiver(type: ts.Type): Receiver | null {
    if ((type.flags & PRIMITIVE) !== 0) return null;
    const cached = known.get(type);
    if (cached !== undefined) return cached;
    known.set(type, null);
    let value: Receiver | null = origin(type.aliasSymbol) ?? origin(type.getSymbol());
    if (value === null) {
      if (type.isUnionOrIntersection()) {
        for (const member of type.types) {
          value = receiver(member);
          if (value !== null) break;
        }
      } else {
        for (const prop of checker.getPropertiesOfType(type)) {
          value = origin(prop);
          if (value !== null) break;
        }
        if (value === null) value = structuralReceiver(type);
      }
    }
    known.set(type, value);
    return value;
  }

  function symbolOf(node: ts.Node): ts.Symbol | undefined {
    const symbol = checker.getSymbolAtLocation(node);
    return symbol && (symbol.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(symbol) : symbol;
  }

  function literal(expression: ts.Expression | undefined, seen = new Set<ts.Symbol>()): string | undefined {
    if (!expression) return undefined;
    const node = unwrap(expression);
    if (ts.isStringLiteralLike(node)) return node.text;
    const type = checker.getTypeAtLocation(node);
    if (type.isStringLiteral()) return type.value;
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      const constant = checker.getConstantValue(node);
      if (typeof constant === "string") return constant;
    }
    const symbol = symbolOf(node);
    if (!symbol || seen.has(symbol)) return undefined;
    seen.add(symbol);
    const declaration = symbol.valueDeclaration;
    if (
      declaration &&
      ts.isVariableDeclaration(declaration) &&
      ts.isVariableDeclarationList(declaration.parent) &&
      declaration.parent.flags & ts.NodeFlags.Const
    )
      return literal(declaration.initializer, seen);
    return undefined;
  }

  function analysedTarget(call: ts.CallExpression | ts.NewExpression): boolean {
    const signature = checker.getResolvedSignature(call);
    const symbol = symbolOf(ts.isPropertyAccessExpression(call.expression) ? call.expression.name : call.expression);
    const matches = [...(symbol?.declarations ?? []), signature?.declaration];
    return matches.some(
      (declaration) =>
        declaration &&
        ts.isFunctionLike(declaration) &&
        "body" in declaration &&
        declaration.body !== undefined &&
        sources.has(resolve(declaration.getSourceFile().fileName)),
    );
  }

  function immediateCallbackTarget(call: ts.CallExpression): boolean {
    const declaration = checker.getResolvedSignature(call)?.declaration;
    if (
      !declaration ||
      !program.isSourceFileDefaultLibrary(declaration.getSourceFile()) ||
      !("name" in declaration) ||
      !declaration.name ||
      !ts.isIdentifier(declaration.name) ||
      !declaration.parent ||
      !ts.isInterfaceDeclaration(declaration.parent)
    )
      return false;
    const noun = declaration.parent.name.text;
    const method = declaration.name.text;
    return (
      ((noun === "Array" || noun === "ReadonlyArray") &&
        /^(?:map|flatMap|forEach|filter|every|some|sort|reduce|reduceRight|find|findIndex)$/.test(method)) ||
      ((noun === "Promise" || noun === "PromiseLike") && /^(?:then|catch|finally)$/.test(method))
    );
  }

  function enclosingFunction(node: ts.Node): ts.SignatureDeclaration | undefined {
    for (let parent = node.parent; parent; parent = parent.parent) if (ts.isFunctionLike(parent)) return parent;
    return undefined;
  }

  const captured = new Map<ts.Node, boolean>();
  function captures(
    fn: ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration | ts.MethodDeclaration,
  ): boolean {
    const cached = captured.get(fn);
    if (cached !== undefined) return cached;
    captured.set(fn, false);
    let found = false;
    const visit = (node: ts.Node): void => {
      if (found) return;
      if (ts.isIdentifier(node) && receiver(checker.getTypeAtLocation(node))) {
        const declaration = symbolOf(node)?.valueDeclaration;
        if (
          declaration &&
          enclosingFunction(declaration) !== fn &&
          (declaration.getSourceFile() !== fn.getSourceFile() || declaration.pos < fn.pos || declaration.end > fn.end)
        ) {
          found = true;
          return;
        }
      }
      node.forEachChild(visit);
    };
    fn.body?.forEachChild(visit);
    captured.set(fn, found);
    return found;
  }

  function carries(expression: ts.Expression, seen = new Set<ts.Node>()): boolean {
    const node = unwrap(expression);
    if (seen.has(node)) return false;
    seen.add(node);
    if (receiver(checker.getTypeAtLocation(node))) return true;
    if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) return captures(node);
    if (ts.isArrayLiteralExpression(node)) return node.elements.some((item) => carries(item, seen));
    if (ts.isConditionalExpression(node)) return carries(node.whenTrue, seen) || carries(node.whenFalse, seen);
    if (ts.isObjectLiteralExpression(node))
      return node.properties.some((property) => {
        if (ts.isShorthandPropertyAssignment(property)) return carries(property.name, seen);
        if (ts.isPropertyAssignment(property)) return carries(property.initializer, seen);
        if (ts.isSpreadAssignment(property)) return carries(property.expression, seen);
        return ts.isMethodDeclaration(property) && captures(property);
      });
    if (ts.isIdentifier(node)) {
      const declaration = symbolOf(node)?.valueDeclaration;
      if (declaration && ts.isFunctionDeclaration(declaration)) return captures(declaration);
      return (
        declaration !== undefined &&
        ts.isVariableDeclaration(declaration) &&
        declaration.initializer !== undefined &&
        carries(declaration.initializer, seen)
      );
    }
    return false;
  }

  const identifiers = new Map<ts.SourceFile, Map<string, ts.Identifier[]>>();
  function usesOf(name: ts.Identifier): readonly ts.Identifier[] {
    const source = name.getSourceFile();
    let byName = identifiers.get(source);
    if (!byName) {
      byName = new Map();
      const index = byName;
      const collect = (node: ts.Node) => {
        if (ts.isIdentifier(node)) {
          const sites = index.get(node.text) ?? [];
          sites.push(node);
          index.set(node.text, sites);
        }
        node.forEachChild(collect);
      };
      source.forEachChild(collect);
      identifiers.set(source, byName);
    }
    const symbol = symbolOf(name);
    return (byName.get(name.text) ?? []).filter(
      (use) =>
        use !== name &&
        (symbolOf(use) === symbol ||
          (ts.isExportSpecifier(use.parent) && checker.getExportSpecifierLocalTargetSymbol(use.parent) === symbol)),
    );
  }

  function localObject(constant: ts.VariableDeclaration, name: ts.Identifier): boolean {
    const declaration = constant.parent.parent;
    if (
      ts.isVariableStatement(declaration) &&
      declaration.modifiers?.some(({ kind }) => kind === ts.SyntaxKind.ExportKeyword)
    )
      return false;
    const uses = usesOf(name);
    if (uses.some(({ parent }) => ts.isExportSpecifier(parent) || ts.isExportAssignment(parent))) return false;
    if (options.objects?.[pathOf(constant)]?.includes(name.text) === true) return true;
    return uses.every((use) => {
      const next = use.parent;
      if (
        (ts.isPropertyAccessExpression(next) ||
          (ts.isElementAccessExpression(next) && literal(next.argumentExpression) !== undefined)) &&
        next.expression === use
      )
        return (
          !ts.isBinaryExpression(next.parent) ||
          next.parent.left !== next ||
          next.parent.operatorToken.kind < ts.SyntaxKind.FirstAssignment ||
          next.parent.operatorToken.kind > ts.SyntaxKind.LastAssignment
        );
      return (
        ts.isVariableDeclaration(next) &&
        next.initializer === use &&
        ts.isObjectBindingPattern(next.name) &&
        ts.isVariableStatement(next.parent.parent) &&
        next.parent.parent.modifiers?.some(({ kind }) => kind === ts.SyntaxKind.ExportKeyword) !== true
      );
    });
  }

  function trackedObject(node: ts.Node): boolean {
    const object = node.parent;
    if (!ts.isObjectLiteralExpression(object)) return false;
    const container = object.parent;
    // Aggregate literals remain visible to carries() at a return, argument, or property assignment.
    if (ts.isReturnStatement(container) || ts.isPropertyAssignment(container) || ts.isBinaryExpression(container))
      return true;
    if (
      ts.isVariableDeclaration(container) &&
      ts.isIdentifier(container.name) &&
      ts.isVariableDeclarationList(container.parent) &&
      container.parent.flags & ts.NodeFlags.Const
    )
      return localObject(container, container.name);
    return (
      (ts.isCallExpression(container) || ts.isNewExpression(container)) &&
      container.arguments?.some((argument) => argument === object) === true
    );
  }

  for (const file of options.inspectPaths ?? paths) {
    const source = program.getSourceFile(resolve(file));
    if (!source) throw new Error(`Missing product source ${file}`);
    const name = relative(process.cwd(), source.fileName);
    const report = (node: ts.Node, reason: string) =>
      diagnostics.push({
        file: name,
        line: source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1,
        reason: `${reason} (${owner(node)})`,
      });
    const registered = (node: ts.Node) => options.wrappers?.[name]?.includes(owner(node)) === true;

    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const callee = unwrap(node.expression);
        if (ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) {
          const type = checker.getTypeAtLocation(callee.expression);
          const kind = receiver(type);
          const method = ts.isPropertyAccessExpression(callee) ? callee.name.text : literal(callee.argumentExpression);
          const service = literal(node.arguments[0]);
          const action = literal(node.arguments[1]);
          if (kind && method === undefined) report(node, "computed client member");
          if (kind === "aws" && method === "call") {
            if (
              (service === undefined || action === undefined) &&
              options.relays?.[name]?.includes(owner(node)) !== true
            )
              report(node, "nonliteral AWS service or action");
            if (service === "cloudformation" && action && options.mutationActions.has(action)) send(action, node);
          }
          if (kind === "cloudformation" && method) {
            for (const action of options.clientMethods.get(`CloudFormationClient.${method}`) ?? [])
              send(action.slice("cloudformation:".length), node);
          }
          if (
            (type.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) !== 0 &&
            method === "call" &&
            (options.mutationActions.has(action ?? "") || options.mutationActions.has(service ?? ""))
          )
            report(node, "CloudFormation mutation on an erased caller");
        }

        const target = symbolOf(ts.isPropertyAccessExpression(callee) ? callee.name : callee);
        const wrapper = target && target.name in CFN_SEND_WRAPPERS ? sdkWrappers.get(target.name) : undefined;
        if (wrapper && ts.isIdentifier(callee)) send(wrapper, node, callee.text);

        if (
          options.handoffs?.[name]?.includes(`${owner(node)}:${callee.getText(source)}`) !== true &&
          !analysedTarget(node) &&
          node.arguments.some(
            (argument) =>
              carries(argument) &&
              !(immediateCallbackTarget(node) && checker.getTypeAtLocation(argument).getCallSignatures().length > 0),
          )
        )
          report(node, "client or captured sender passed to an unanalysed function");
      } else if (
        ts.isNewExpression(node) &&
        !analysedTarget(node) &&
        options.handoffs?.[name]?.includes(`${owner(node)}:${node.expression.getText(source)}`) !== true &&
        node.arguments?.some((argument) => carries(argument))
      ) {
        report(node, "client or captured sender passed to an unanalysed constructor");
      } else if (ts.isArrowFunction(node) && !ts.isBlock(node.body) && !registered(node) && carries(node.body)) {
        report(node, "client or captured sender returned by an unregistered function");
      } else if (ts.isReturnStatement(node) && node.expression && !registered(node) && carries(node.expression)) {
        report(node, "client or captured sender returned by an unregistered function");
      } else if (
        (ts.isPropertyAssignment(node) || ts.isShorthandPropertyAssignment(node) || ts.isSpreadAssignment(node)) &&
        !registered(node) &&
        carries(
          ts.isPropertyAssignment(node)
            ? node.initializer
            : ts.isShorthandPropertyAssignment(node)
              ? node.name
              : node.expression,
        ) &&
        !trackedObject(node)
      ) {
        report(node, "client stored in an unregistered property");
      } else if (
        ts.isBinaryExpression(node) &&
        node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        (ts.isPropertyAccessExpression(node.left) || ts.isElementAccessExpression(node.left)) &&
        !registered(node) &&
        carries(node.right)
      ) {
        report(node, "client assigned to an unregistered property");
      }
      node.forEachChild(visit);
    };
    source.forEachChild(visit);
  }
  return diagnostics;
}
