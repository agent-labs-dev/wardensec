import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import ts from "typescript";
import { ROOT } from "./policy-docs.js";

// Every call in src/** to an AWS operation that answers a part of what it lists, read from the code itself, so a call
// that reads the first page and stops is found without anyone keeping a list of callers. Three shapes are read:
//
//   1. a call through the install's door: `aws.call("service", "Operation", input, schema)` (src/install/aws-call.ts),
//      whose paged operations are PAGED_OPERATIONS, the table beside `callAllPages`;
//   2. a call to a typed awslite client method that answers a Page (`{ items, next }`), named by the interfaces in
//      src/awslite/svc/*.ts, whose last argument is the page token;
//   3. the awslite S3 client's listObjects and listObjectVersions, whose options carry the continuation.
//
// A call of the first kind is paged when it is `callAllPages(...)`, or when the declaration it sits in reads the
// operation's continuation field in a loop. A call of the second kind is paged when its token is not the literal `null`
// (a variable token is a loop's, and the declaration must read `.next`). A call of the third is paged when its options
// name the continuation. Anything else is a read of the first page: it stays only with an entry in
// tools/paging-calls.allow.ts that says why the first page is the whole answer, and what bounds it.

/** One call this reader found. */
export interface PagingCall {
  readonly file: string;
  readonly line: number;
  /** `<service>:<Operation>` for the door, `client:<method>` for a typed client, `s3:<method>` for the S3 client. */
  readonly op: string;
  readonly kind: "door" | "typed" | "s3";
  /** How the call is paged, or null when it reads a first page only. */
  readonly paged: "helper" | "loop" | "token" | "continuation" | "forwarded" | null;
  /** The property names of the input object literal; null when the input is not a literal object. */
  readonly inputs: readonly string[] | null;
}

export interface PagingCalls {
  readonly calls: PagingCall[];
  /** Calls this reader could not turn into an operation, never silently skipped. */
  readonly issues: string[];
  /** Operations called through the door, by `<service>:<Operation>`, whether paged or not. */
  readonly doorOperations: ReadonlyMap<string, string[]>;
  /** Files that call the door with a computed service or operation (the door itself and its pass-throughs). */
  readonly dynamic: string[];
}

const SERVICES = new Set([
  "accessanalyzer",
  "acm",
  "cloudformation",
  "cloudtrail",
  "cloudwatch",
  "cognito-idp",
  "ec2",
  "ecr",
  "eks",
  "elasticloadbalancing",
  "iam",
  "organizations",
  "route53",
  "route53domains",
  "s3",
  "secretsmanager",
  "signer",
  "sns",
  "sts",
  "wafv2",
]);

const slash = (p: string): string => p.replaceAll("\\", "/");

function sourceFiles(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const name of readdirSync(dir)) {
      if (name === "node_modules" || name === "__fixtures__" || name === "testing") continue;
      const path = join(dir, name);
      if (statSync(path).isDirectory()) walk(path);
      else if (name.endsWith(".ts") && !name.endsWith(".test.ts") && !name.endsWith(".d.ts")) out.push(path);
    }
  };
  walk(join(root, "src"));
  return out.map((f) => slash(relative(root, f)));
}

/**
 * The typed clients' methods that answer a Page, from the interfaces in src/awslite/svc: each method name with the
 * clients (`IamClient`) that declare it, so a call counts only in a file that names one of them.
 */
export function pagedClientMethods(root = ROOT): ReadonlyMap<string, ReadonlySet<string>> {
  const names = new Map<string, Set<string>>();
  for (const file of sourceFiles(root).filter((f) => f.startsWith("src/awslite/svc/"))) {
    const sf = ts.createSourceFile(file, readFileSync(join(root, file), "utf8"), ts.ScriptTarget.ES2022, true);
    const visit = (n: ts.Node): void => {
      if (
        ts.isMethodSignature(n) &&
        n.type !== undefined &&
        /^Promise<\s*\w*Page\b/.test(n.type.getText()) &&
        ts.isInterfaceDeclaration(n.parent)
      ) {
        const held = names.get(n.name.getText()) ?? new Set<string>();
        held.add(n.parent.name.text);
        names.set(n.name.getText(), held);
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
  }
  return names;
}

/** `IamClient` is named in a file as the type, or made there by its factory `iamClient(`. */
const namesClient = (text: string, client: string): boolean =>
  new RegExp(`\\b${client}\\b|\\b${client[0]?.toLowerCase()}${client.slice(1)}\\(`).test(text);

/** Whether `expr` reads a parameter of a function that encloses `node`: the token comes from the caller's paging. */
function threaded(node: ts.Node, expr: ts.Node): boolean {
  const names = new Set<string>();
  for (let cur: ts.Node | undefined = node; cur !== undefined; cur = cur.parent) {
    if (ts.isFunctionLike(cur)) for (const p of cur.parameters) if (ts.isIdentifier(p.name)) names.add(p.name.text);
  }
  const reads = (n: ts.Node): boolean =>
    (ts.isIdentifier(n) && names.has(n.text)) || ts.forEachChild(n, (c) => (reads(c) ? true : undefined)) === true;
  return reads(expr);
}

/** A literal dispatch arm returning its caller's entire page with its original input, schema and options. */
function forwardsPage(call: ts.CallExpression, operation: string): boolean {
  const returned = ts.isAwaitExpression(call.parent) ? call.parent.parent : call.parent;
  if (!ts.isReturnStatement(returned) || !ts.isCaseClause(returned.parent)) return false;
  const arm = returned.parent;
  if (arm.statements.length !== 1 || !ts.isStringLiteral(arm.expression) || arm.expression.text !== operation)
    return false;
  const method = ts.findAncestor(arm, ts.isFunctionLike);
  if (!method || !ts.isMethodDeclaration(method) || method.name.getText() !== "call" || !method.body) return false;
  const parameters = method.parameters.map((p) => p.name.getText());
  if (parameters.length !== 5 || call.arguments.length !== 5) return false;
  const dispatch = arm.parent.parent;
  if (!ts.isSwitchStatement(dispatch)) return false;
  const selector = dispatch.expression;
  if (
    !ts.isTemplateExpression(selector) ||
    selector.head.text !== "" ||
    selector.templateSpans.length !== 2 ||
    !selector.templateSpans.every(
      (span, i) =>
        ts.isIdentifier(span.expression) &&
        span.expression.text === parameters[i] &&
        span.literal.text === (i === 0 ? ":" : ""),
    )
  )
    return false;
  // Any use before dispatch could have replaced an argument or altered the continuation.
  const before = (node: ts.Node): boolean =>
    node.getStart() < dispatch.getStart() &&
    ((ts.isIdentifier(node) && parameters.includes(node.text)) ||
      ts.forEachChild(node, (c) => before(c) || undefined) === true);
  return (
    !before(method.body) &&
    call.arguments.slice(2).every((arg, i) => ts.isIdentifier(arg) && arg.text === parameters[i + 2])
  );
}

/** The AWS operations that answer in parts, by `<service>:<Operation>`, and the response fields that continue each. */
export interface PagedTable {
  readonly [key: string]: { readonly continuation: readonly (readonly [string, string])[]; readonly capped?: number };
}

const LISTING_METHODS = new Set(["listObjects", "listObjectVersions"]);
const CONTINUATION_OPTIONS = new Set(["continuationToken", "keyMarker"]);

export function readPagingCalls(table: PagedTable, root = ROOT): PagingCalls {
  const methods = pagedClientMethods(root);
  const calls: PagingCall[] = [];
  const issues: string[] = [];
  const doorOperations = new Map<string, string[]>();
  const dynamic = new Set<string>();

  for (const file of sourceFiles(root)) {
    if (file.startsWith("src/awslite/")) continue;
    const text = readFileSync(join(root, file), "utf8");
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.ES2022, true);
    const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart()).line + 1;
    const topLevel = (n: ts.Node): ts.Node => {
      let cur: ts.Node = n;
      while (cur.parent !== undefined && cur.parent !== sf) cur = cur.parent;
      return cur;
    };
    const keysOf = (arg: ts.Expression | undefined): string[] | null => {
      if (arg === undefined || !ts.isObjectLiteralExpression(arg)) return null;
      const keys: string[] = [];
      for (const p of arg.properties) {
        if (ts.isSpreadAssignment(p)) return null;
        if (p.name === undefined) continue;
        const key = p.name.getText().replace(/^["']|["']$/g, "");
        keys.push(key);
        // A literal value is named too (`MaxKeys=10`), so an entry can say which call of an operation it is for.
        if (ts.isPropertyAssignment(p) && (ts.isNumericLiteral(p.initializer) || ts.isStringLiteral(p.initializer))) {
          keys.push(`${key}=${p.initializer.text}`);
        }
      }
      return keys;
    };

    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const callee = node.expression;
        const args = node.arguments;

        // 1a. callAllPages(aws, "service", "Operation", input, schema); the helper's own file passes its arguments on
        if (ts.isIdentifier(callee) && callee.text === "callAllPages" && file !== "src/install/aws-call.ts") {
          const [, service, action, input] = args;
          if (
            service !== undefined &&
            action !== undefined &&
            ts.isStringLiteral(service) &&
            ts.isStringLiteral(action)
          ) {
            const key = `${service.text}:${action.text}`;
            calls.push({ file, line: lineOf(node), op: key, kind: "door", paged: "helper", inputs: keysOf(input) });
            doorOperations.set(key, [...(doorOperations.get(key) ?? []), `${file}:${lineOf(node)}`]);
          } else issues.push(`${file}:${lineOf(node)}: callAllPages with a service or operation that is not a literal`);
        }

        if (ts.isPropertyAccessExpression(callee)) {
          const name = callee.name.text;

          // 1b. aws.call("service", "Operation", input, schema)
          if (name === "call" && args.length >= 3) {
            const [service, action, input] = args;
            if (service !== undefined && action !== undefined) {
              if (ts.isStringLiteral(service) && SERVICES.has(service.text) && ts.isStringLiteral(action)) {
                const key = `${service.text}:${action.text}`;
                doorOperations.set(key, [...(doorOperations.get(key) ?? []), `${file}:${lineOf(node)}`]);
                const op = table[key];
                if (op !== undefined) {
                  const fields = op.continuation.map(([, response]) => response);
                  const decl = topLevel(node).getText();
                  const loops = /\b(for|while|do)\b/.test(decl);
                  const reads = fields.length > 0 && fields.every((f) => new RegExp(`\\b${f}\\b`).test(decl));
                  calls.push({
                    file,
                    line: lineOf(node),
                    op: key,
                    kind: "door",
                    paged: forwardsPage(node, key)
                      ? "forwarded"
                      : loops && reads && op.capped === undefined
                        ? "loop"
                        : null,
                    inputs: keysOf(input),
                  });
                }
              } else if (ts.isIdentifier(service) && service.text === "service") {
                // a computed service and operation: the door itself and its pass-throughs, listed by the test
                dynamic.add(file);
              } else if (ts.isStringLiteral(service) && SERVICES.has(service.text)) {
                issues.push(`${file}:${lineOf(node)}: a call to ${service.text} whose operation is not a literal`);
              }
            }
          }

          // 2. a typed client method that answers a Page, in a file that names the client that declares it
          const owners = methods.get(name);
          if (owners !== undefined && [...owners].some((o) => namesClient(text, o))) {
            const last = args[args.length - 1];
            const literalNull = last !== undefined && last.kind === ts.SyntaxKind.NullKeyword;
            const decl = topLevel(node).getText();
            const readsNext = /\.next\b|\bnext\b|collectPages|PageLimitError/.test(decl);
            // A token the caller's own paging hands down, or a loop that reads `.next`; a literal null, or no token at
            // all, is a first page.
            const token = last !== undefined && !literalNull && (threaded(node, last) || readsNext);
            // What names the item asked for: the keys of a first-argument object, or `arg0` for a first argument that is
            // not null (a stack's name, an id list).
            const first = args[0];
            const named =
              first === undefined || first.kind === ts.SyntaxKind.NullKeyword ? [] : (keysOf(first) ?? ["arg0"]);
            calls.push({
              file,
              line: lineOf(node),
              op: `client:${name}`,
              kind: "typed",
              paged: token ? "token" : null,
              inputs: named,
            });
          }

          // 3. the S3 client's listings
          if (LISTING_METHODS.has(name)) {
            // A call that hands its arguments on (`(...a) => s3.listObjectVersions(...a)`) leaves the continuation to its caller.
            const options = args.some(ts.isSpreadElement) ? undefined : args[1];
            const keys = keysOf(options);
            const names = options !== undefined && ts.isObjectLiteralExpression(options) ? keys : null;
            calls.push({
              file,
              line: lineOf(node),
              op: `s3:${name}`,
              kind: "s3",
              paged: args.some(ts.isSpreadElement)
                ? "continuation"
                : names === null
                  ? options === undefined
                    ? null
                    : "continuation"
                  : names.some((k) => CONTINUATION_OPTIONS.has(k))
                    ? "continuation"
                    : null,
              inputs: names,
            });
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
  }
  return { calls, issues: [...new Set(issues)].sort(), doorOperations, dynamic: [...dynamic].sort() };
}
