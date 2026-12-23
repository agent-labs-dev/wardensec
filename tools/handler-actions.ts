import { readFileSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { CUSTOM_RESOURCE_TYPES } from "../src/install/custom-resources.js";
import { ROOT } from "./policy-docs.js";

// What each Lambda's handler can ask AWS for, read from the handler's own code instead of from a list somebody keeps up
// to date.

// The install's two AWS caller interfaces. A call on anything else is not a call to AWS.
export const SEAM_TYPES: ReadonlySet<string> = new Set(["AwsCaller", "ReadOnlyAws"]);

// The install's paging helpers (src/install/aws-call.ts) take the pair as literals at their callers and make the call
// themselves, so the pair is read at the helper's call site and the helper's own forwarding call is not a hole.
const PAGING_HELPERS: ReadonlySet<string> = new Set(["callAllPages", "callAllListed"]);
const isPagingHelperFile = (rel: string): boolean => rel === "src/install/aws-call.ts";

// The second seam: the hand-written client (src/awslite/svc/*.ts) the verifier, gate, notary and Witness call AWS
// through.
export const AWSLITE_SVC_DIR = "src/awslite/svc/";
const SIGNING_TO_IAM: Readonly<Record<string, string>> = Object.freeze({ monitoring: "cloudwatch" });
const OPERATION = /^[A-Z][A-Za-z0-9]{1,127}$/;

export interface SeamCall {
  file: string;
  line: number;
  service: string;
  action: string;
}

export interface ActionSet {
  actions: string[];
  issues: string[];
}

interface Decl {
  id: string;
  name: string;
  file: string;
  node: ts.Node;
}

export interface Seam {
  // Every (service, action) pair any seam call site in src/ names, whether or not a Lambda can reach it.
  readonly calls: readonly SeamCall[];
  // Call sites this file could not read. A tools suite that ignores these is back to trusting a hand-kept list.
  readonly issues: readonly string[];
  // The actions reachable from an entry module's dispatch for the named custom resource types; with no types, from
  // the entry's exported handler.
  actionsForEntry(entry: string, resourceTypes: readonly string[]): ActionSet;
  // Each awslite client method, as "<Interface>.<method>", and the IAM actions it makes, read from src/awslite/svc.
  readonly awsliteActions: ReadonlyMap<string, readonly string[]>;
}

// ROOT is a directory URL and so ends in a separator; every path here is compared as forward-slashed and unterminated.
const slash = (p: string): string => p.replaceAll("\\", "/").replace(/\/+$/, "");

function compilerOptions(root: string): { options: ts.CompilerOptions; fileNames: string[] } {
  const path = join(root, "tsconfig.json");
  const parsed = ts.parseConfigFileTextToJson(path, readFileSync(path, "utf8"));
  const config = ts.parseJsonConfigFileContent(parsed.config, ts.sys, root);
  return { options: { ...config.options, noEmit: true }, fileNames: config.fileNames };
}

/** SDK reads made on the installer session, including the IAM distinction between current and pinned S3 objects. */
export function installerReaderActions(file: string, reader: string): string[] {
  const source = ts.createSourceFile(file, readFileSync(join(ROOT, file), "utf8"), ts.ScriptTarget.Latest, true);
  const functions = new Map(
    source.statements.filter(ts.isFunctionDeclaration).flatMap((fn) => (fn.name ? [[fn.name.text, fn] as const] : [])),
  );
  const actions = new Set<string>();
  const visited = new Set<string>();
  function visit(name: string): void {
    if (visited.has(name)) return;
    const fn = functions.get(name);
    if (!fn?.body) throw new Error(`unresolved installer reader ${name} in ${file}`);
    visited.add(name);
    const session = fn.parameters[0]?.name.getText(source);
    const walk = (n: ts.Node): void => {
      if (ts.isCallExpression(n)) {
        const e = n.expression;
        const args =
          ts.isIdentifier(e) && PAGING_HELPERS.has(e.text)
            ? n.arguments.slice(1)
            : ts.isPropertyAccessExpression(e) && e.name.text === "call" && e.expression.getText(source) === session
              ? n.arguments
              : null;
        if (args === null && ts.isIdentifier(e) && n.arguments[0]?.getText(source) === session) {
          visit(e.text);
        }
        if (args) {
          const [service, operation, input] = args;
          if (!service || !operation || !ts.isStringLiteral(service) || !ts.isStringLiteral(operation))
            throw new Error(`unresolved AWS call in ${reader}`);
          let action = operation.text;
          if (service.text === "s3" && action === "ListObjectVersions") action = "ListBucketVersions";
          if (
            service.text === "s3" &&
            action === "GetObject" &&
            input &&
            ts.isObjectLiteralExpression(input) &&
            input.properties.some((p) => p.name?.getText(source) === "VersionId")
          )
            action = "GetObjectVersion";
          actions.add(`${service.text}:${action}`);
        }
      }
      ts.forEachChild(n, walk);
    };
    walk(fn.body);
  }
  visit(reader);
  return [...actions].sort();
}

export function analyseSeam(root = ROOT): Seam {
  const { options, fileNames } = compilerOptions(root);
  const program = ts.createProgram(fileNames, options);
  const checker = program.getTypeChecker();
  const sources = program
    .getSourceFiles()
    .filter((f) => !f.isDeclarationFile && slash(f.fileName).startsWith(`${slash(root)}/src/`));

  const byId = new Map<string, Decl>();
  const byNode = new Map<ts.Node, Decl>();
  const register = (file: ts.SourceFile, name: string, node: ts.Node): void => {
    const decl: Decl = { id: `${slash(relative(root, file.fileName))}#${name}`, name, file: file.fileName, node };
    byId.set(decl.id, decl);
    byNode.set(node, decl);
  };
  for (const file of sources) {
    for (const statement of file.statements) {
      if (ts.isFunctionDeclaration(statement) && statement.name !== undefined) {
        register(file, statement.name.text, statement);
      } else if (ts.isClassDeclaration(statement) && statement.name !== undefined) {
        register(file, statement.name.text, statement);
      } else if (ts.isVariableStatement(statement)) {
        for (const d of statement.declarationList.declarations) {
          if (ts.isIdentifier(d.name)) register(file, d.name.text, d);
        }
      }
    }
  }

  const owner = (node: ts.Node): Decl | undefined => {
    for (let n: ts.Node | undefined = node; n !== undefined; n = n.parent) {
      const found = byNode.get(n);
      if (found !== undefined) return found;
    }
    return undefined;
  };
  // The top-level declaration a name stands for, following imports to the declaration itself. A local or a parameter
  // resolves to nothing, not to the function it sits in: a case clause that mentions `ctx` must not make the whole
  // dispatch a root.
  const declOfSymbol = (symbol: ts.Symbol | undefined): Decl | undefined => {
    let resolved = symbol;
    for (let hop = 0; resolved !== undefined && resolved.flags & ts.SymbolFlags.Alias && hop < 8; hop++) {
      resolved = checker.getAliasedSymbol(resolved);
    }
    for (const d of resolved?.declarations ?? []) {
      const found = byNode.get(d);
      if (found !== undefined) return found;
    }
    return undefined;
  };
  // A decorator that returns a caller (memoizedAws) forwards the pair its own caller passed: its call site names no
  // action of its own, and is the only shape in which a non-literal pair is not a hole in this check.
  const forwards = (decl: Decl | undefined): boolean =>
    decl !== undefined &&
    checker
      .getTypeAtLocation(decl.node)
      .getCallSignatures()
      .some((sig) => SEAM_TYPES.has(checker.getReturnTypeOfSignature(sig).getSymbol()?.getName() ?? ""));

  const edges = new Map<string, Set<string>>();
  const actionsOf = new Map<string, Set<string>>();
  const calls: SeamCall[] = [];
  const issues: string[] = [];
  const awslite = awsliteTable(
    program.getSourceFiles().filter((f) => slash(f.fileName).includes(`/${AWSLITE_SVC_DIR}`)),
  );
  const awsliteInterfaces = new Set([...awslite.table.keys()].map((k) => k.split(".")[0] as string));

  for (const file of sources) {
    const rel = slash(relative(root, file.fileName));
    const walk = (node: ts.Node): void => {
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        node.expression.name.text === "call"
      ) {
        const receiver = node.expression.expression;
        const type = checker.getTypeAtLocation(receiver);
        const line = file.getLineAndCharacterOfPosition(node.getStart()).line + 1;
        const where = `${rel}:${line}`;
        if (type.flags & ts.TypeFlags.Any) {
          issues.push(`${where}: .call() on a value of type any, so it cannot be told from a call to AWS`);
        } else if (SEAM_TYPES.has(type.getSymbol()?.getName() ?? "")) {
          const [service, action] = node.arguments;
          const here = owner(node);
          if (
            service !== undefined &&
            action !== undefined &&
            ts.isStringLiteral(service) &&
            ts.isStringLiteral(action)
          ) {
            if (here === undefined) {
              issues.push(`${where}: an AWS call outside a top-level declaration cannot be attributed to a handler`);
            } else {
              calls.push({ file: rel, line, service: service.text, action: action.text });
              const set = actionsOf.get(here.id) ?? new Set<string>();
              set.add(`${service.text}:${action.text}`);
              actionsOf.set(here.id, set);
            }
          } else if (!forwards(here) && !isPagingHelperFile(rel)) {
            issues.push(`${where}: an AWS call whose (service, action) is not two string literals`);
          }
        }
      }
      // A paged read through the install's helpers names its pair as the helper's second and third arguments:
      // callAllListed(aws, "service", "Action", ...) is a call to that action by the declaration it sits in.
      if (
        ts.isCallExpression(node) &&
        ts.isIdentifier(node.expression) &&
        PAGING_HELPERS.has(node.expression.text) &&
        !isPagingHelperFile(rel)
      ) {
        const [, service, action] = node.arguments;
        const line = file.getLineAndCharacterOfPosition(node.getStart()).line + 1;
        const here = owner(node);
        if (
          service === undefined ||
          action === undefined ||
          !ts.isStringLiteral(service) ||
          !ts.isStringLiteral(action)
        ) {
          issues.push(`${rel}:${line}: ${node.expression.text} whose (service, action) is not two string literals`);
        } else if (here === undefined) {
          issues.push(`${rel}:${line}: an AWS call outside a top-level declaration cannot be attributed to a handler`);
        } else {
          calls.push({ file: rel, line, service: service.text, action: action.text });
          const set = actionsOf.get(here.id) ?? new Set<string>();
          set.add(`${service.text}:${action.text}`);
          actionsOf.set(here.id, set);
        }
      }
      if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        !slash(file.fileName).includes(`/${AWSLITE_SVC_DIR}`)
      ) {
        // An awslite client is known by where its interface is declared, not by its name: the AWS SDK has classes
        // of the same names.
        const symbol = checker.getTypeAtLocation(node.expression.expression).getSymbol();
        const name = symbol?.getName() ?? "";
        const declaredInSvc = (symbol?.declarations ?? []).some((d) =>
          slash(d.getSourceFile().fileName).includes(`/${AWSLITE_SVC_DIR}`),
        );
        if (declaredInSvc && awsliteInterfaces.has(name)) {
          const line = file.getLineAndCharacterOfPosition(node.getStart()).line + 1;
          const method = checker.getSymbolAtLocation(node.expression.name);
          const declaration = method?.declarations?.find(
            (d) =>
              ts.isInterfaceDeclaration(d.parent) && slash(d.getSourceFile().fileName).includes(`/${AWSLITE_SVC_DIR}`),
          );
          const declaringInterface = declaration?.parent;
          const ownerName =
            declaringInterface !== undefined && ts.isInterfaceDeclaration(declaringInterface)
              ? declaringInterface.name.text
              : name;
          const key = `${ownerName}.${node.expression.name.text}`;
          const actions = awslite.table.get(key);
          const here = owner(node);
          const missing = awslite.unreadable.get(key);
          if (missing !== undefined) issues.push(`${rel}:${line}: ${key} ${missing}`);
          else if (actions === undefined) issues.push(`${rel}:${line}: ${key} is not a method this file could read`);
          else if (here === undefined) {
            issues.push(
              `${rel}:${line}: an AWS call outside a top-level declaration cannot be attributed to a handler`,
            );
          } else {
            const set = actionsOf.get(here.id) ?? new Set<string>();
            for (const a of actions) {
              set.add(a);
              const [service, action] = a.split(":") as [string, string];
              calls.push({ file: rel, line, service, action });
            }
            actionsOf.set(here.id, set);
          }
        }
      }
      if (ts.isIdentifier(node)) {
        const from = owner(node);
        const parent = node.parent;
        const isMemberName = ts.isPropertyAccessExpression(parent) && parent.name === node;
        if (from !== undefined && !isMemberName) {
          const to = declOfSymbol(checker.getSymbolAtLocation(node));
          if (to !== undefined && to.id !== from.id) {
            const set = edges.get(from.id) ?? new Set<string>();
            set.add(to.id);
            edges.set(from.id, set);
          }
        }
      }
      ts.forEachChild(node, walk);
    };
    walk(file);
  }

  const actionsFrom = (roots: readonly string[]): string[] => {
    const seen = new Set<string>();
    const stack = [...roots];
    const out = new Set<string>();
    while (stack.length > 0) {
      const id = stack.pop() as string;
      if (seen.has(id)) continue;
      seen.add(id);
      for (const a of actionsOf.get(id) ?? []) out.add(a);
      for (const next of edges.get(id) ?? []) stack.push(next);
    }
    return [...out].sort();
  };

  const sourceOf = (entry: string): ts.SourceFile | undefined =>
    sources.find((f) => slash(relative(root, f.fileName)) === slash(entry));

  // The declarations the entry's switch dispatches into for one Custom::Wardensec...
  const rootsForType = (file: ts.SourceFile, type: string): string[] => {
    const keys = Object.entries(CUSTOM_RESOURCE_TYPES)
      .filter(([, value]) => value === type)
      .map(([key]) => key);
    const roots = new Set<string>();
    const walk = (node: ts.Node): void => {
      if (
        ts.isCaseClause(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        ts.isIdentifier(node.expression.expression) &&
        node.expression.expression.text === "CUSTOM_RESOURCE_TYPES" &&
        keys.includes(node.expression.name.text)
      ) {
        const collect = (n: ts.Node): void => {
          if (ts.isIdentifier(n)) {
            const parent = n.parent;
            const isMemberName = ts.isPropertyAccessExpression(parent) && parent.name === n;
            const to = isMemberName ? undefined : declOfSymbol(checker.getSymbolAtLocation(n));
            if (to !== undefined) roots.add(to.id);
          }
          ts.forEachChild(n, collect);
        };
        for (const s of node.statements) collect(s);
      }
      ts.forEachChild(node, walk);
    };
    walk(file);
    return [...roots];
  };

  return {
    calls,
    issues,
    awsliteActions: awslite.table,
    actionsForEntry(entry, resourceTypes): ActionSet {
      const file = sourceOf(entry);
      if (file === undefined) return { actions: [], issues: [`${entry}: not a source file of this program`] };
      if (resourceTypes.length === 0) {
        const handler = byId.get(`${slash(entry)}#handler`);
        if (handler === undefined) return { actions: [], issues: [`${entry}: exports no handler to read`] };
        return { actions: actionsFrom([handler.id]), issues: [] };
      }
      const roots: string[] = [];
      const found: string[] = [];
      for (const type of resourceTypes) {
        const forType = rootsForType(file, type);
        if (forType.length === 0) found.push(`${entry}: its dispatch names nothing for ${type}`);
        roots.push(...forType);
      }
      return { actions: actionsFrom(roots), issues: found };
    },
  };
}

// The awslite method table: for each service file, the factory that returns a client interface, and for each method of
// the object it returns, the operations named as the first argument of any call in the method or in a function of the
// factory the method calls.
export function awsliteTable(
  files: readonly ts.SourceFile[],
  // Where a service file has no SERVICE constant, the prefix its factory names, if the caller can read one.
  fallbackPrefix: (file: ts.SourceFile) => string | null = () => null,
): {
  table: Map<string, readonly string[]>;
  unreadable: Map<string, string>;
} {
  const table = new Map<string, readonly string[]>();
  const unreadable = new Map<string, string>();
  for (const file of files) {
    let signing: string | null = null;
    for (const st of file.statements) {
      if (!ts.isVariableStatement(st)) continue;
      for (const d of st.declarationList.declarations) {
        if (
          ts.isIdentifier(d.name) &&
          d.name.text === "SERVICE" &&
          d.initializer &&
          ts.isStringLiteral(d.initializer)
        ) {
          signing = d.initializer.text;
        }
      }
    }
    const named = signing ?? fallbackPrefix(file);
    const prefix = named === null ? null : (SIGNING_TO_IAM[named] ?? named);
    for (const st of file.statements) {
      if (!ts.isFunctionDeclaration(st) || st.body === undefined || st.type === undefined) continue;
      const returnTypes = ts.isIntersectionTypeNode(st.type) ? st.type.types : [st.type];
      const interfaces = returnTypes.flatMap((t) =>
        ts.isTypeReferenceNode(t) && ts.isIdentifier(t.typeName) ? [t.typeName.text] : [],
      );
      if (interfaces.length !== returnTypes.length) continue;
      const locals = new Map<string, ts.Node>();
      for (const inner of st.body.statements) {
        if (ts.isFunctionDeclaration(inner) && inner.name !== undefined) locals.set(inner.name.text, inner);
      }
      const returned = st.body.statements.find(
        (x): x is ts.ReturnStatement =>
          ts.isReturnStatement(x) && x.expression !== undefined && ts.isObjectLiteralExpression(x.expression),
      );
      if (returned === undefined) continue;
      const operations = (root: ts.Node): Set<string> => {
        const out = new Set<string>();
        const seen = new Set<ts.Node>();
        const visit = (n: ts.Node): void => {
          if (ts.isCallExpression(n)) {
            const first = n.arguments[0];
            if (first !== undefined && ts.isStringLiteral(first) && OPERATION.test(first.text)) out.add(first.text);
            if (ts.isIdentifier(n.expression)) {
              const local = locals.get(n.expression.text);
              if (local !== undefined && !seen.has(local)) {
                seen.add(local);
                visit(local);
              }
            }
          }
          ts.forEachChild(n, visit);
        };
        visit(root);
        return out;
      };
      for (const prop of (returned.expression as ts.ObjectLiteralExpression).properties) {
        if (prop.name === undefined || !ts.isIdentifier(prop.name)) continue;
        const method = prop.name.text;
        for (const iface of interfaces) {
          if (
            interfaces.length > 1 &&
            !file.statements.some(
              (decl) =>
                ts.isInterfaceDeclaration(decl) &&
                decl.name.text === iface &&
                decl.members.some((m) => m.name?.getText(file) === method),
            )
          )
            continue;
          const key = `${iface}.${method}`;
          const ops = [...operations(prop)].sort();
          if (prefix === null)
            unreadable.set(key, "is in a service file with no SERVICE, so its IAM prefix cannot be read");
          else if (ops.length === 0) unreadable.set(key, "names no operation this file could read");
          else
            table.set(
              key,
              ops.map((o) => `${prefix}:${o}`),
            );
        }
      }
    }
  }
  return { table, unreadable };
}

let cached: Seam | undefined;
let cachedRoot: string | undefined;

// One program per process: building it is the expensive part and every caller asks the same question of it.
export function seam(root = ROOT): Seam {
  if (cached === undefined || cachedRoot !== root) {
    cached = analyseSeam(root);
    cachedRoot = root;
  }
  return cached;
}
