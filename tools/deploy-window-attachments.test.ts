import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";

function productionFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory() && !entry.name.startsWith("__") && entry.name !== "testing") return productionFiles(path);
    return entry.isFile() && entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts") ? [path] : [];
  });
}

function visit(node: ts.Node, collect: (node: ts.Node) => void) {
  collect(node);
  node.forEachChild((child) => visit(child, collect));
}

type Paths = readonly string[];
const property = (paths: Paths, key: string): Paths =>
  paths.filter((path) => path.startsWith(`/${key}/`) || path === `/${key}`).map((path) => path.slice(key.length + 1));
const nest = (paths: Paths, key: string): Paths => paths.map((path) => `/${key}${path}`);
const callName = (fn: ts.Expression) =>
  ts.isPropertyAccessExpression(fn) ? fn.name.text : ts.isIdentifier(fn) ? fn.text : undefined;

function rawUses(program: ts.Program): (source: ts.SourceFile) => ts.Node[] {
  const checker = program.getTypeChecker();
  const bindings = new Map<ts.Symbol | ts.Node, Set<string>>();
  const symbol = (node: ts.Identifier) => checker.getSymbolAtLocation(node);
  const callable = (node: ts.Expression) => {
    const target = checker.getSymbolAtLocation(node);
    if (!target) return undefined;
    const declaration = (target.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(target) : target)
      .valueDeclaration;
    return declaration && ts.isVariableDeclaration(declaration) ? declaration.initializer : declaration;
  };
  const paths = (key: ts.Symbol | ts.Node | undefined): Paths => (key ? [...(bindings.get(key) ?? [])] : []);
  const removesFuse = (call: ts.CallExpression): boolean => {
    const fn = call.expression;
    if (!ts.isIdentifier(fn)) return false;
    const declaration = symbol(fn)?.declarations?.[0];
    if (!declaration || !ts.isImportSpecifier(declaration)) return false;
    if ((declaration.propertyName ?? declaration.name).text !== "nonFuseAttachments") return false;
    const imported = declaration.parent.parent.parent;
    if (!ts.isImportDeclaration(imported) || !ts.isStringLiteral(imported.moduleSpecifier)) return false;
    const path = relative(
      process.cwd(),
      resolve(dirname(call.getSourceFile().fileName), imported.moduleSpecifier.text),
    );
    return ["src/install/deploy-window.js", "src/install/deploy-window-fuse.js"].includes(path);
  };
  let changed = false;
  const add = (key: ts.Symbol | ts.Node | undefined, incoming: Paths) => {
    if (!key || !incoming.length) return;
    const known = bindings.get(key) ?? new Set<string>();
    for (const path of incoming)
      if (!known.has(path)) {
        known.add(path);
        changed = true;
      }
    bindings.set(key, known);
  };

  function values(node: ts.Expression | undefined): Paths {
    if (!node) return [];
    if (ts.isIdentifier(node)) return paths(symbol(node));
    if (
      ts.isAwaitExpression(node) ||
      ts.isParenthesizedExpression(node) ||
      ts.isAsExpression(node) ||
      ts.isSatisfiesExpression(node) ||
      ts.isNonNullExpression(node)
    )
      return values(node.expression);
    if (ts.isPropertyAccessExpression(node)) return property(values(node.expression), node.name.text);
    if (ts.isElementAccessExpression(node) && ts.isLiteralExpression(node.argumentExpression))
      return property(values(node.expression), node.argumentExpression.text);
    if (ts.isArrayLiteralExpression(node))
      return node.elements.flatMap((element, index) => nest(values(element), String(index)));
    if (ts.isObjectLiteralExpression(node))
      return node.properties.flatMap((entry) => {
        if (ts.isSpreadAssignment(entry)) return values(entry.expression);
        if (ts.isShorthandPropertyAssignment(entry))
          return nest(paths(checker.getShorthandAssignmentValueSymbol(entry)), entry.name.text);
        if (ts.isPropertyAssignment(entry) && (ts.isIdentifier(entry.name) || ts.isLiteralExpression(entry.name)))
          return nest(values(entry.initializer), entry.name.text);
        return [];
      });
    if (ts.isConditionalExpression(node)) return [...values(node.whenTrue), ...values(node.whenFalse)];
    if (ts.isBinaryExpression(node)) return [...values(node.left), ...values(node.right)];
    if (ts.isNewExpression(node) && callName(node.expression) === "Set") return values(node.arguments?.[0]);
    if (!ts.isCallExpression(node)) return [];
    const name = callName(node.expression);
    if (name === "attachedPolicies" && node.arguments.length === 0) return [""];
    if (removesFuse(node)) return [];
    if (name === "all") return values(node.arguments[0]);
    if (name === "allSettled")
      return values(node.arguments[0]).map((path) => path.replace(/^\/\d+/, (index) => `${index}/value`));
    if (
      ts.isPropertyAccessExpression(node.expression) &&
      (name === "catch" || name === "filter" || name === "map" || name === "slice")
    )
      return values(node.expression.expression);
    const fn = callable(node.expression);
    if (fn && ts.isFunctionLike(fn)) return paths(fn);
    return [];
  }

  function assign(name: ts.BindingName | ts.Expression, incoming: Paths) {
    if (ts.isIdentifier(name)) add(symbol(name), incoming);
    if (ts.isPropertyAccessExpression(name)) assign(name.expression, nest(incoming, name.name.text));
    if (ts.isObjectBindingPattern(name))
      for (const entry of name.elements) {
        const key = entry.propertyName ?? entry.name;
        if (ts.isIdentifier(key) || ts.isLiteralExpression(key)) assign(entry.name, property(incoming, key.text));
      }
    if (ts.isArrayBindingPattern(name))
      name.elements.forEach((entry, index) => {
        if (ts.isBindingElement(entry)) assign(entry.name, property(incoming, String(index)));
      });
    if (ts.isArrayLiteralExpression(name))
      name.elements.forEach((entry, index) => {
        assign(entry, property(incoming, String(index)));
      });
  }

  // Follow bindings by symbol so nested callbacks retain the origin and shadowed names do not inherit it.
  let rounds = 0;
  do {
    if (++rounds > 100) throw new Error("Attachment inventory analysis did not converge");
    changed = false;
    for (const source of program.getSourceFiles()) {
      if (source.isDeclarationFile || source.fileName.includes("node_modules/")) continue;
      visit(source, (node) => {
        if (ts.isVariableDeclaration(node)) assign(node.name, values(node.initializer));
        if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken)
          assign(node.left, values(node.right));
        if (ts.isArrowFunction(node) && ts.isExpression(node.body)) add(node, values(node.body));
        if (ts.isReturnStatement(node))
          for (let parent: ts.Node = node.parent; parent; parent = parent.parent) {
            if (ts.isFunctionLike(parent)) {
              add(parent, values(node.expression));
              break;
            }
          }
      });
    }
  } while (changed);

  return (source) => {
    const findings: ts.Node[] = [];
    function insideSearch(node: ts.Node) {
      for (let parent: ts.Node = node.parent; parent && !ts.isVariableStatement(parent); parent = parent.parent) {
        if (
          ts.isCallExpression(parent) &&
          ["some", "every", "filter", "find", "findIndex"].includes(callName(parent.expression) ?? "")
        )
          return parent;
      }
      return undefined;
    }
    visit(source, (node) => {
      if (
        ts.isPropertyAccessExpression(node) &&
        node.name.text === "attachedPolicies" &&
        (!ts.isCallExpression(node.parent) || node.parent.expression !== node)
      )
        findings.push(node);
      if (
        ts.isPropertyAccessExpression(node) &&
        values(node.expression).includes("") &&
        ["length", "size"].includes(node.name.text)
      )
        findings.push(node);
      if (ts.isCallExpression(node)) {
        const name = callName(node.expression);
        if (ts.isPropertyAccessExpression(node.expression) && values(node.expression.expression).includes("")) {
          if (name === "includes" || name === "has") {
            const search = insideSearch(node);
            findings.push(search ?? node);
          } else if (name !== "catch") findings.push(node);
        }
        if (
          !removesFuse(node) &&
          name !== "all" &&
          name !== "allSettled" &&
          node.arguments.some((arg) => values(arg).length > 0)
        )
          findings.push(node);
      }
      if (ts.isPropertyAssignment(node) && ts.isComputedPropertyName(node.name) && values(node.initializer).length)
        findings.push(node);
      if (
        ts.isElementAccessExpression(node) &&
        !ts.isLiteralExpression(node.argumentExpression) &&
        values(node.expression).length
      )
        findings.push(node);
      if (
        ts.isPrefixUnaryExpression(node) &&
        node.operator === ts.SyntaxKind.ExclamationToken &&
        values(node.operand).includes("")
      )
        findings.push(node);
      if (ts.isForOfStatement(node) && values(node.expression).length) findings.push(node.expression);
      if (
        (ts.isIfStatement(node) || ts.isWhileStatement(node) || ts.isConditionalExpression(node)) &&
        values(ts.isConditionalExpression(node) ? node.condition : node.expression).includes("")
      )
        findings.push(ts.isConditionalExpression(node) ? node.condition : node.expression);
    });
    return [...new Set(findings)];
  };
}

const options = {
  noLib: true,
  types: [],
  target: ts.ScriptTarget.Latest,
  moduleResolution: ts.ModuleResolutionKind.Node10,
};

// These expressions use the full inventory deliberately. Match each exact use once, so a new
// use, even in an existing inventory reader, requires classifying its purpose.
const exactInventoryUses: Readonly<Record<string, readonly string[]>> = {
  "src/install/deploy-window-fuse.ts": [
    // Legacy repair checks whether the optional inventory method exists before using it.
    "port.attachedPolicies",
    // Legacy repair requires all deploy policies (including the fuse) to be detached. Serial repair uses its reservation.
    "attached.some((a) => isFusePolicy(a) || windowArns.includes(a))",
    // Compare the hosting's known grants to its fuse, which has its own missing-attachment signal.
    "grantArns.some((a) => attachedNow.has(a))",
    // Pre-fuse-detach assertion intentionally checks all managed policies except the known fuse family.
    "attached.filter((arn) => !knownFuses.has(arn))",
    "otherManaged.length",
    // Exact policy membership is needed for fuse readback and avoiding duplicate attaches.
    "attachedNow.has(fuseArn)",
    "attached.includes(fuseArn)",
    "held.has(fuseArn)",
    "held.has(fuseArn)",
    "held.has(arn)",
  ],
  "src/install/deploy-window.ts": [
    // The opener and dispatch prove the exact expected set including the fuse.
    "[fuseArn, ...grants].filter((a) => !held.has(a))",
    "attached.some((arn) => !record.includes(arn))",
    "record.filter((arn) => !attached.includes(arn))",
    "record.every((arn) => after.includes(arn))",
    "grants.length",
    "lease.policies.every((arn) => grants.includes(arn))",
    "recorded.every((arn) => attached.includes(arn))",
    // finishClose's legacy-only path below its explicit serial refusal detaches the fuse too.
    "known.some((arn) => !scope.includes(arn) && attachedNow.has(arn))",
    "scope.filter((arn) => attachedNow.has(arn))",
    "detachOrder.filter((arn) => recorded.includes(arn) || attachedNow.has(arn))",
    "ours.some((arn) => attachedNow.has(arn))",
    "still?.some((arn) => knownGrants.includes(arn) && !scope.includes(arn))",
    "known.some((arn) => after.includes(arn))",
    "known.some((arn) => after.includes(arn))",
    "after.filter((arn) => !known.includes(arn)).length",
    "after.filter((arn) => !known.includes(arn))",
    "known.some((arn) => !scope.includes(arn) && after.includes(arn))",
    // A successor must have the complete hosting policy set, including the fuse.
    "managed.length",
    "scope.every((arn) => managed.includes(arn))",
    // The legacy orphan sweep reconciles an exact policy and its pending tag.
    "attached.has(arn)",
    "attached.has(arn)",
  ],
  "src/install/journal-window-port.ts": [
    // Exact grant proof compares the full set. Detach iterates it and skips the exact known fuse.
    "new Set(attached).size",
    "policies.every((arn) => attached.includes(arn))",
    "await raw.attachedPolicies()",
    // Each write reconciles the exact policy named by its reservation.
    "(await port.attachedPolicies()).includes(arn)",
    "(await raw.attachedPolicies()).includes(payload.arn)",
    // Recovery attaches the hosting's missing fuse. Another hosting's fuse is an unrecognized grant and was refused above.
    "attached.some(isFusePolicy)",
  ],
  "src/install/deploy-window-caller.ts": [
    // Removal must distinguish the attached fuse from an already completed fuse detach.
    "managed.includes(fuse)",
  ],
  "src/install/window-close-writer.ts": [
    // A complete empty read must still confirm the exact retained hosting fuse.
    "managed.filter((arn) => arn === expected)",
    "managed.filter((arn) => arn === expected).length",
  ],
  "src/setup/window-status.ts": [
    // Display the actual attachment count and names when a held role is reported.
    "attached.length",
    'attached.join(", ")',
  ],
};

it("checks emptiness through nonFuseAttachments wherever production code reads a complete attachment list", {
  // Under load this took 46.8 s. It resolves attachment-list flows through the whole production program.
  timeout: 150_000,
}, () => {
  const files = productionFiles("src");
  expect(files.length).toBeGreaterThan(5);
  const program = ts.createProgram(files, options);
  const analyze = rawUses(program);
  const findings = files.flatMap((file) => {
    const source = program.getSourceFile(file);
    if (!source) throw new Error(`Could not read ${file}`);
    const fullUses = [...(exactInventoryUses[file] ?? [])];
    const unknown = analyze(source).flatMap((node) => {
      const expression = node.getText(source).replace(/\s+/g, " ");
      const allowed = fullUses.indexOf(expression);
      if (allowed !== -1) {
        fullUses.splice(allowed, 1);
        return [];
      }
      const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
      return [`${file}:${line + 1} ${expression}`];
    });
    return [...unknown, ...fullUses.map((expression) => `${file}: unused full-inventory use ${expression}`)];
  });
  expect(findings).toEqual([]);
});

it.each([
  "const attached = await role.attachedPolicies(); const grants = attached; if (grants.length >= 1) stop();",
  "let lists; lists = await Promise.all([tags(), role.attachedPolicies()]); const [, policies] = lists; verify(policies);",
  "const read = () => Promise.allSettled([tags(), role.attachedPolicies()]); const [, p] = await read(); if (p.value.length) stop();",
  "const policies = await role.attachedPolicies(); if (known.every((arn) => { return policies.includes(arn); })) stop();",
  "const policies = await role.attachedPolicies(); if (policies.some(isGrant)) stop();",
  "const policies = await role.attachedPolicies(); return policies.filter(isGrant).length;",
  "const snapshot = { policies: await role.attachedPolicies() }; if (snapshot.policies.length === 0) stop();",
  "const snapshot = {}; snapshot.policies = await role.attachedPolicies(); verify(snapshot.policies);",
  "const nonFuseAttachments = (p: string[]) => p; return nonFuseAttachments(await role.attachedPolicies()).length;",
  "const listed = await role.attachedPolicies(); for (const arn of known) if (listed.includes(arn)) found.push(arn);",
  "const listed = new Set(await role.attachedPolicies()); for (const arn of known) if (listed.has(arn)) found.push(arn);",
  "import { listAttached } from './attachment-wrapper.js'; async function inspect() { return (await listAttached(role)).length; }",
])("finds a raw attachment predicate or escape: %s", (text) => {
  const file = "/attachment-probe.ts";
  const wrapper = "/attachment-wrapper.ts";
  const bodies = new Map([
    [file, text.startsWith("import ") ? text : `async function inspect() { ${text} }`],
    [wrapper, "export const listAttached = (port) => port.attachedPolicies();"],
  ]);
  const host = ts.createCompilerHost(options);
  host.fileExists = (name) => bodies.has(name);
  host.readFile = (name) => bodies.get(name);
  host.getSourceFile = (name) => {
    const body = bodies.get(name);
    return body === undefined ? undefined : ts.createSourceFile(name, body, ts.ScriptTarget.Latest, true);
  };
  const program = ts.createProgram([file, wrapper], options, host);
  const source = program.getSourceFile(file);
  if (!source) throw new Error("Attachment probe source is missing");
  expect(rawUses(program)(source).length).toBeGreaterThan(0);
});

it("passes fuse removal authority only from the role-deleting removal", () => {
  const callers = productionFiles("src").filter((file) =>
    /\.detachFuseForRemoval(?:\?\.)?\(/.test(readFileSync(file, "utf8")),
  );
  expect(callers).toEqual(["src/setup/uninstall/window-freeze.ts"]);
});
