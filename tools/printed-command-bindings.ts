import ts from "typescript";

type Expression = ts.Expression;

/** File-local bindings, with symbols supplied by TypeScript so nested scopes can shadow names. */
export function commandBindings(
  source: ts.SourceFile,
): (expression: Expression, appended?: boolean) => readonly Expression[] {
  const options = { allowJs: true, noEmit: true, noLib: true, noResolve: true };
  const host = ts.createCompilerHost(options);
  host.getSourceFile = (name) => (name === source.fileName ? source : undefined);
  const checker = ts.createProgram([source.fileName], options, host).getTypeChecker();
  const writes = new Map<ts.Symbol, Expression[]>();
  const appends = new Map<ts.Symbol, Expression[]>();
  function walk(node: ts.Node): void {
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(node.left)
    ) {
      const symbol = checker.getSymbolAtLocation(node.left);
      if (symbol !== undefined) writes.set(symbol, [...(writes.get(symbol) ?? []), node.right]);
    }
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === "push" &&
      ts.isIdentifier(node.expression.expression)
    ) {
      const symbol = checker.getSymbolAtLocation(node.expression.expression);
      if (symbol !== undefined) appends.set(symbol, [...(appends.get(symbol) ?? []), ...node.arguments]);
    }
    ts.forEachChild(node, walk);
  }
  walk(source);
  return (expression, appended) => {
    if (!ts.isIdentifier(expression)) return [];
    const symbol = checker.getSymbolAtLocation(expression);
    if (symbol === undefined) return [];
    if (appended) return (appends.get(symbol) ?? []).filter((node) => node.pos < expression.pos);
    const declaration = symbol.valueDeclaration;
    const initializer = declaration && ts.isVariableDeclaration(declaration) ? declaration.initializer : undefined;
    return [...(initializer ? [initializer] : []), ...(writes.get(symbol) ?? [])];
  };
}
