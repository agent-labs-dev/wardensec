import ts from "typescript";

export const measuredSetupFiles = [
  "tools/bench/contain.test.ts",
  "tools/comment-proof.test.ts",
  "tools/finding-producers.test.ts",
  "tools/finding-readers.test.ts",
];

/** Reads the timeout declarations that can be resolved from a test file's own source. */
export function testBudgetSettings(file: string, text: string) {
  const source = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, false);
  const bindings = new Map<string, ts.Expression>();
  const calls: ts.CallExpression[] = [];
  function collect(node: ts.Node) {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      bindings.set(node.name.text, node.initializer);
    }
    if (ts.isCallExpression(node)) calls.push(node);
    ts.forEachChild(node, collect);
  }
  collect(source);

  function number(node: ts.Expression | undefined, seen = new Set<ts.Expression>()): number | undefined {
    if (!node || seen.has(node)) return undefined;
    seen.add(node);
    if (ts.isNumericLiteral(node)) return Number(node.text);
    if (ts.isIdentifier(node)) return number(bindings.get(node.text), seen);
    if (ts.isParenthesizedExpression(node)) return number(node.expression, seen);
    if (!ts.isBinaryExpression(node)) return undefined;
    const left = number(node.left, new Set(seen));
    const right = number(node.right, new Set(seen));
    if (left === undefined || right === undefined) return undefined;
    switch (node.operatorToken.kind) {
      case ts.SyntaxKind.AsteriskToken:
        return left * right;
      case ts.SyntaxKind.PlusToken:
        return left + right;
      case ts.SyntaxKind.MinusToken:
        return left - right;
      case ts.SyntaxKind.SlashToken:
        return left / right;
      default:
        return undefined;
    }
  }

  function setting(
    arg: ts.Expression | undefined,
    key: string,
    seen = new Set<ts.Expression>(),
  ): ts.Expression | undefined {
    if (!arg || seen.has(arg)) return undefined;
    seen.add(arg);
    if (ts.isIdentifier(arg)) return setting(bindings.get(arg.text), key, seen);
    if (!arg || !ts.isObjectLiteralExpression(arg)) return undefined;
    for (const property of arg.properties) {
      if (
        ts.isPropertyAssignment(property) &&
        (ts.isIdentifier(property.name) || ts.isStringLiteral(property.name)) &&
        property.name.text === key
      )
        return property.initializer;
    }
    return undefined;
  }

  const test: number[] = [];
  const setup: number[] = [];
  const add = (group: number[], expression: ts.Expression | undefined) => {
    const value = number(expression);
    if (value !== undefined && Number.isFinite(value) && value > 0) group.push(value);
  };
  for (const call of calls) {
    const callee = call.expression;
    if (
      ts.isPropertyAccessExpression(callee) &&
      callee.name.text === "setConfig" &&
      callee.getText(source) === "vi.setConfig"
    ) {
      add(test, setting(call.arguments[0], "testTimeout"));
      continue;
    }
    let target = callee;
    while (ts.isCallExpression(target) || ts.isPropertyAccessExpression(target)) target = target.expression;
    if (!ts.isIdentifier(target)) continue;
    if (target.text === "beforeAllMeasured") {
      add(setup, call.arguments[1]);
    } else if (/^(?:it|test|describe|suite)$/.test(target.text)) {
      for (const arg of call.arguments.slice(1)) add(test, setting(arg, "timeout"));
      if (call.arguments.length >= 3) {
        add(test, call.arguments[1]);
        add(test, call.arguments[2]);
      }
    }
  }
  return { test, setup };
}
