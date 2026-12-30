import { readdirSync } from "node:fs";
import { resolve } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";

// Check the expression that leaves a failure path. A command returning a
// success string on another branch cannot make this one a diagnosis.
function auditFailureTypes(examples: readonly string[] = []) {
  const files = readdirSync("src/console", { recursive: true, encoding: "utf8" })
    .filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && !f.includes("__fixtures__/"))
    .map((f) => resolve("src/console", f));
  const options: ts.CompilerOptions = {
    strict: true,
    skipLibCheck: true,
    noEmit: true,
    noResolve: true,
    types: [],
    target: ts.ScriptTarget.ES2023,
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
  };
  const host = ts.createCompilerHost(options, true);
  const get = host.getSourceFile;
  // Use real TypeScript imports, including for negative fixtures. The
  // in-memory source files never enter the checkout or a test directory.
  const virtual = new Map(examples.map((code, i) => [resolve("src/console/words", `guard-${i}.ts`), code]));
  virtual.set(resolve("src/console/words/guard-import.ts"), 'export const bare=()=>"No result."');
  const exists = host.fileExists;
  host.fileExists = (name) => virtual.has(name) || exists(name);
  host.getSourceFile = (name, ...args) => {
    const code = virtual.get(name);
    return code === undefined ? get(name, ...args) : ts.createSourceFile(name, code, ts.ScriptTarget.Latest, true);
  };
  files.push(...virtual.keys());
  const program = ts.createProgram(files, options, host);
  const types = program.getTypeChecker();
  const failures = new Set<string>();
  const declared = new Map<ts.Symbol, ts.Node>();
  const linked = new Set<ts.Symbol>();
  // Recover the origin of a failed nullable result even if it is renamed
  // before the rendering branch or handled through a named catch callback.
  function catchesNull(node: ts.Node | undefined, seen = new Set<ts.Node>()): boolean {
    if (!node || seen.has(node)) return false;
    seen.add(node);
    if (ts.isIdentifier(node)) return catchesNull(types.getSymbolAtLocation(node)?.valueDeclaration, seen);
    if (ts.isVariableDeclaration(node)) return catchesNull(node.initializer, seen);
    if (ts.isAwaitExpression(node) || ts.isParenthesizedExpression(node) || ts.isAsExpression(node))
      return catchesNull(node.expression, seen);
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === "catch"
    ) {
      const fn = node.arguments[0];
      if (!fn) return false;
      const handler = ts.isIdentifier(fn) ? types.getSymbolAtLocation(fn)?.valueDeclaration : fn;
      if (!handler) return false;
      const hasNull = (n: ts.Node): boolean => n.kind === ts.SyntaxKind.NullKeyword || !!ts.forEachChild(n, hasNull);
      return hasNull(handler);
    }
    return false;
  }
  const typed = (node: ts.Node) =>
    types.getNonNullableType(types.getTypeAtLocation(node)).getProperty("__failureCopy") !== undefined;
  const report = (node: ts.Node) => {
    const file = node.getSourceFile();
    failures.add(
      file.fileName.split("src/console/")[1] +
        ":" +
        (1 + file.getLineAndCharacterOfPosition(node.getStart()).line) +
        " " +
        node.getText().replace(/\s+/g, " ").slice(0, 74),
    );
  };
  function carriesCopy(node: ts.Node): boolean {
    if (typed(node)) return true;
    if (ts.isObjectLiteralExpression(node))
      return node.properties.some((p) => ts.isPropertyAssignment(p) && carriesCopy(p.initializer));
    if (ts.isConditionalExpression(node)) {
      const markup = (side: ts.Expression) => ts.isStringLiteralLike(side) && !side.text;
      return (
        (markup(node.whenTrue) || carriesCopy(node.whenTrue)) && (markup(node.whenFalse) || carriesCopy(node.whenFalse))
      );
    }
    if (ts.isCallExpression(node)) return carriesCopy(node.expression) || node.arguments.some(carriesCopy);
    if (ts.isPropertyAccessExpression(node)) return carriesCopy(node.expression);
    if (ts.isBinaryExpression(node))
      return node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken && carriesCopy(node.right);
    return ts.isTemplateExpression(node) && node.templateSpans.some((s) => carriesCopy(s.expression));
  }
  const messageField = /^(?:warning|body|text|words|message|html|messageHtml|detail|line|failure)$/;
  function output(node: ts.Node, message = false) {
    if (typed(node)) return;
    if (ts.isConditionalExpression(node)) {
      output(node.whenTrue, message);
      output(node.whenFalse, message);
      return;
    }
    if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node)) {
      output(node.expression, message);
      return;
    }
    if (ts.isTemplateExpression(node)) {
      if (carriesCopy(node)) return;
    }
    if (ts.isArrayLiteralExpression(node)) {
      // Chat answers carry text in a line and link arguments alongside it.
      for (const item of node.elements) {
        output(item);
        if (ts.isCallExpression(item) && item.arguments[0]) output(item.arguments[0], true);
      }
      return;
    }
    if (ts.isObjectLiteralExpression(node)) {
      for (const prop of node.properties) {
        if (ts.isShorthandPropertyAssignment(prop) && messageField.test(prop.name.text)) output(prop.name, true);
        if (!ts.isPropertyAssignment(prop)) continue;
        const key = propertyKey(prop.name);
        if (key && messageField.test(key)) output(prop.initializer, true);
      }
      return;
    }
    if (ts.isCallExpression(node)) {
      const args = node.arguments;
      if (["messagePage", "message", "page", "livePage"].includes(node.expression.getText()) && args[3]) {
        output(args[3], true);
        return;
      }
      if (["escHtml", "escape", "esc", "html", "noticeBox"].includes(node.expression.getText())) {
        for (const arg of args) output(arg, message);
        return;
      }
    }
    if (carriesCopy(node)) return;
    const t = types.getTypeAtLocation(node);
    if (t.isStringLiteral() && (!t.value.trim() || (!message && /^[-_a-z]+$/.test(t.value)))) return;
    if ((t.flags & ts.TypeFlags.StringLike) !== 0 || ts.isTemplateExpression(node) || ts.isStringLiteralLike(node))
      report(node);
  }
  function returns(node: ts.Node, assignments = false) {
    if (
      assignments &&
      ts.isExpressionStatement(node) &&
      ts.isBinaryExpression(node.expression) &&
      node.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken
    ) {
      const target = node.expression.left;
      if (ts.isIdentifier(target) || (ts.isPropertyAccessExpression(target) && messageField.test(target.name.text)))
        output(node.expression.right);
      return;
    }
    if (ts.isReturnStatement(node) && node.expression) {
      output(node.expression);
      return;
    }
    if (ts.isFunctionLike(node)) return;
    ts.forEachChild(node, (child) => returns(child, assignments));
  }
  function checkClause(n: ts.Node) {
    if (ts.isStringLiteralLike(n) || ts.isTemplateLiteralToken(n)) {
      const tokens = new Intl.Segmenter("en", { granularity: "word" }).segment(n.text);
      if (Array.from(tokens).some((t) => t.segment.toLowerCase() === "because")) report(n);
    }
    ts.forEachChild(n, checkClause);
  }
  const suffix = /(?:failed|failed_read|unread|not_read|unavailable)$/;
  function propertyKey(name: ts.PropertyName) {
    if (ts.isComputedPropertyName(name)) {
      const key = types.getTypeAtLocation(name.expression);
      return key.isStringLiteral() ? key.value : undefined;
    }
    return ts.isIdentifier(name) || ts.isStringLiteralLike(name) ? name.text : undefined;
  }
  const failureName = (name: ts.PropertyName) => suffix.test(propertyKey(name) ?? "");
  function checkProperty(value: ts.Expression) {
    checkClause(value);
    // Shared status labels must compile to literals without a runtime import.
    // Only a fixed, audited literal can supply the brand by assertion.
    if (ts.isAsExpression(value) && ts.isStringLiteralLike(value.expression) && typed(value)) return;
    if (ts.isAsExpression(value) || ts.isParenthesizedExpression(value) || ts.isSatisfiesExpression(value)) {
      checkProperty(value.expression);
      return;
    }
    if (typed(value)) return;
    if (ts.isArrowFunction(value) || ts.isFunctionExpression(value)) {
      if (ts.isBlock(value.body)) {
        const inspect = (n: ts.Node) => {
          if (ts.isReturnStatement(n) && n.expression) checkProperty(n.expression);
          else if (!ts.isFunctionLike(n)) ts.forEachChild(n, inspect);
        };
        inspect(value.body);
      } else checkProperty(value.body);
    } else if (ts.isConditionalExpression(value)) {
      checkProperty(value.whenTrue);
      checkProperty(value.whenFalse);
    } else if (ts.isArrayLiteralExpression(value)) {
      for (const slot of value.elements) checkProperty(slot);
    } else if (ts.isCallExpression(value) && types.getTypeAtLocation(value).getProperty("lead")) {
      // A line about the state of Warden is a lead, a rest and a button (words/verdict.ts). Its lead is the notice.
      const lead = value.arguments[0];
      if (!lead || !typed(lead)) report(value);
    } else if (
      !types
        .getTypeAtLocation(value)
        .getCallSignatures()
        .some((s) => types.getReturnTypeOfSignature(s).getProperty("__failureCopy"))
    )
      report(value);
  }
  function strip(expr: ts.Expression): ts.Expression {
    if (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr) || ts.isNonNullExpression(expr))
      return strip(expr.expression);
    return expr;
  }
  function kindOf(expr: ts.Expression) {
    if (ts.isPropertyAccessExpression(expr) && expr.name.text === "kind") return expr.expression;
    if (ts.isElementAccessExpression(expr)) {
      const key = types.getTypeAtLocation(expr.argumentExpression);
      if (key.isStringLiteral() && key.value === "kind") return expr.expression;
    }
    if (ts.isIdentifier(expr)) {
      const decl = types.getSymbolAtLocation(expr)?.valueDeclaration;
      if (decl && ts.isVariableDeclaration(decl) && decl.initializer && !ts.isIdentifier(strip(decl.initializer)))
        return kindOf(strip(decl.initializer));
      if (
        decl &&
        ts.isBindingElement(decl) &&
        (decl.propertyName ?? decl.name).getText() === "kind" &&
        ts.isVariableDeclaration(decl.parent.parent)
      )
        return decl.parent.parent.initializer;
    }
    return undefined;
  }
  function successTest(expr: ts.Expression): boolean | undefined {
    const test = strip(expr);
    if (ts.isPrefixUnaryExpression(test) && test.operator === ts.SyntaxKind.ExclamationToken) {
      const inner = successTest(test.operand);
      return inner === undefined ? undefined : !inner;
    }
    if (ts.isIdentifier(test)) {
      const decl = types.getSymbolAtLocation(test)?.valueDeclaration;
      if (decl && ts.isVariableDeclaration(decl) && decl.initializer && ts.isBinaryExpression(decl.initializer))
        return successTest(decl.initializer);
    }
    if (!ts.isBinaryExpression(test)) return;
    const op = test.operatorToken.kind;
    if (op === ts.SyntaxKind.BarBarToken && (successTest(test.left) === false || successTest(test.right) === false))
      return false;
    if (
      op === ts.SyntaxKind.AmpersandAmpersandToken &&
      (successTest(test.left) === true || successTest(test.right) === true)
    )
      return true;
    const equal = op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken;
    if (!equal && op !== ts.SyntaxKind.ExclamationEqualsEqualsToken && op !== ts.SyntaxKind.ExclamationEqualsToken)
      return;
    for (const [a, b] of [
      [test.left, test.right],
      [test.right, test.left],
    ] as const) {
      const tag = strip(a);
      const receiver = kindOf(tag);
      if (!receiver && !(ts.isIdentifier(tag) && tag.text === "kind")) continue;
      const value = types.getTypeAtLocation(strip(b));
      if (!value.isStringLiteral()) continue;
      if (value.value === "ok" || value.value === "success") return equal;
      // A result can have a domain-specific success tag. Derive it from
      // the union when the other alternatives carry a read failure.
      const result = receiver && types.getTypeAtLocation(receiver);
      if (!result?.isUnion()) continue;
      const others = result.types.filter((member) => {
        const key = member.getProperty("kind");
        if (!key) return true;
        const discriminant = types.getTypeOfSymbolAtLocation(key, tag);
        return !discriminant.isStringLiteral() || discriminant.value !== value.value;
      });
      if (
        others.length &&
        others.length < result.types.length &&
        others.every((member) => {
          if (member.getProperty("error") || member.getProperty("cause")) return true;
          const key = member.getProperty("kind");
          const other = key && types.getTypeOfSymbolAtLocation(key, tag);
          return other?.isStringLiteral() && suffix.test(other.value);
        })
      )
        return equal;
    }
    return;
  }
  function walk(node: ts.Node) {
    if (
      ts.isVariableDeclaration(node) &&
      node.name.getText() === "readFailures" &&
      node.getSourceFile().fileName.endsWith("/words/read-failures.ts")
    ) {
      for (const slot of types.getTypeAtLocation(node.name).getProperties())
        declared.set(slot, slot.valueDeclaration ?? node);
    }
    // A named notice can reach many properties through a shared constant.
    if (ts.isTaggedTemplateExpression(node) && typed(node)) checkClause(node.template);
    if (ts.isAsExpression(node) && typed(node)) checkClause(node.expression);
    if (ts.isPropertyAccessExpression(node) && !node.getSourceFile().fileName.includes("guard-")) {
      const slot = types.getSymbolAtLocation(node.name);
      if (slot) linked.add(slot);
    }
    if (ts.isCallExpression(node)) {
      const name = node.expression.getText();
      const subject =
        name === "failureMessage" ? node.arguments[0] : name === "sourceFailure" ? node.arguments[1] : undefined;
      if (subject) {
        // A subject is an observation, never a causal clause. Only the
        // reason slot may explain the failure. Inspect literal template
        // segments, including both arms of interpolated expressions.
        checkClause(subject);
      }
      const signature = types.getResolvedSignature(node);
      if (ts.isPropertyAccessExpression(node.expression)) {
        const ref = types.getSymbolAtLocation(node.expression.expression);
        const decl = ref && (ref.flags & ts.SymbolFlags.Alias ? types.getAliasedSymbol(ref) : ref).valueDeclaration;
        if (
          decl &&
          ts.isVariableDeclaration(decl) &&
          decl.name.getText() === "readFailures" &&
          decl.getSourceFile().fileName.endsWith("/words/read-failures.ts")
        ) {
          if (!typed(node) || !signature || node.arguments.length > signature.parameters.length) report(node);
        }
      }
    }
    // The formatter is the only place that can turn an observation into
    // a diagnostic. Adding prose before or after one erases its provenance.
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.PlusToken &&
      (typed(node.right) || typed(node.left))
    )
      report(node);
    if (ts.isCatchClause(node)) {
      const effects: string[] = [];
      function operations(n: ts.Node) {
        if (ts.isAwaitExpression(n) && ts.isCallExpression(n.expression)) {
          const call = n.expression.expression;
          effects.push(ts.isPropertyAccessExpression(call) ? call.name.text : call.getText());
        }
        ts.forEachChild(n, operations);
      }
      if (ts.isTryStatement(node.parent)) operations(node.parent.tryBlock);
      if (!effects.length || !effects.every((op) => op.startsWith("put"))) returns(node);
    }
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === "catch"
    ) {
      const a = node.arguments[0];
      if (a && (ts.isArrowFunction(a) || ts.isFunctionExpression(a))) {
        if (ts.isBlock(a.body)) returns(a.body);
        else output(a.body);
      }
    }
    if (ts.isIfStatement(node) || ts.isConditionalExpression(node)) {
      const test = ts.isIfStatement(node) ? node.expression : node.condition;
      const truth = ts.isIfStatement(node) ? node.thenStatement : node.whenTrue;
      const alt = ts.isIfStatement(node) ? node.elseStatement : node.whenFalse;
      const branch = (n: ts.Node | undefined) => {
        if (n) {
          if (ts.isStatement(n)) returns(n, true);
          else output(n);
        }
      };
      const success = successTest(test);
      if (success === false) branch(truth);
      if (success === true) {
        if (alt) branch(alt);
        else if (ts.isIfStatement(node) && ts.isBlock(node.parent)) {
          const last = ts.isBlock(truth) ? truth.statements.at(-1) : truth;
          if (last && ts.isReturnStatement(last)) {
            const siblings = node.parent.statements;
            for (const next of siblings.slice(siblings.indexOf(node) + 1)) {
              if (ts.isReturnStatement(next)) {
                returns(next);
                break;
              }
              if (!ts.isVariableStatement(next)) break;
            }
          }
        }
      }
      const fallible = (access: ts.PropertyAccessExpression) => {
        const value = access.expression;
        const t = types.getTypeAtLocation(value);
        if (t.isUnion() && t.types.some((part) => part.getProperty("error") || part.getProperty("cause"))) return true;
        const decl = types.getSymbolAtLocation(value)?.valueDeclaration;
        if (ts.isCallExpression(value)) return false;
        if (decl && ts.isParameter(decl) && decl.type && ts.isTypeReferenceNode(decl.type) && !t.isUnion())
          return false;
        if (!decl || !ts.isVariableDeclaration(decl) || !decl.initializer)
          return !ts.isPropertyAccessExpression(value) && (t.isUnion() || !!(t.flags & ts.TypeFlags.Any));
        if (!ts.isAwaitExpression(decl.initializer)) return false;
        return !(t.isUnion() && t.types.some((part) => part.getProperty("refusal") || part.getProperty("status")));
      };
      if (ts.isPropertyAccessExpression(test) && test.name.text === "ok" && fallible(test)) branch(alt);
      if (
        ts.isPrefixUnaryExpression(test) &&
        test.operator === ts.SyntaxKind.ExclamationToken &&
        ts.isPropertyAccessExpression(test.operand) &&
        test.operand.name.text === "ok" &&
        fallible(test.operand)
      )
        branch(truth);
      if (ts.isBinaryExpression(test)) {
        const { left, right } = test;
        const decl = types.getSymbolAtLocation(left)?.valueDeclaration;
        if (
          (ts.isStringLiteral(right) &&
            ["failed", "read_failed"].includes(right.text) &&
            (!ts.isPropertyAccessExpression(left) || left.name.text === "kind")) ||
          (right.kind === ts.SyntaxKind.NullKeyword && catchesNull(decl))
        )
          branch(test.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken ? alt : truth);
      }
    }
    if (
      ts.isCaseClause(node) &&
      ts.isStringLiteral(node.expression) &&
      ["failed", "read_failed", "unread"].includes(node.expression.text) &&
      ts.isSwitchStatement(node.parent.parent) &&
      (ts.isIdentifier(node.parent.parent.expression)
        ? node.parent.parent.expression.text === "kind"
        : ts.isPropertyAccessExpression(node.parent.parent.expression) &&
          ["kind", "refused"].includes(node.parent.parent.expression.name.text))
    )
      returns(node);
    const words = node.getSourceFile().fileName.includes("/console/words/");
    if (ts.isPropertyAssignment(node) && (words || ts.isComputedPropertyName(node.name)) && failureName(node.name)) {
      checkProperty(node.initializer);
    }
    if (words && ts.isShorthandPropertyAssignment(node) && failureName(node.name)) checkProperty(node.name);
    if (words && ts.isMethodDeclaration(node) && node.body && failureName(node.name)) {
      checkClause(node.body);
      returns(node.body);
    }
    if (
      ts.isGetAccessor(node) &&
      node.body &&
      (node.getSourceFile().fileName.includes("/console/words/") ||
        /(?:unread|failed|failed_read|not_read|unavailable)$/.test(node.name.getText()))
    ) {
      if (words) checkClause(node.body);
      returns(node.body);
    }
    ts.forEachChild(node, walk);
  }
  for (const name of files) {
    const root = program.getSourceFile(name);
    if (!root) throw new Error("Missing " + name);
    walk(root);
  }
  // A presentation path cannot silently bypass its named diagnostic by
  // replacing it with a local sentence, including one imported from elsewhere.
  if (!declared.size) throw new Error("Failure catalog was not loaded");
  for (const [slot, site] of declared) if (!linked.has(slot)) report(site);
  return [...failures];
}
it("checks typed failure output across the full console program", () => {
  const samples: string[] = [];
  for (const value of [
    `"A reply never arrived."`,
    `["The record", "did not arrive."].join(" ")`,
    `"Inventory "+"lost."`,
    `"Failed."`,
    `"Cannot be read. Retry."`,
    `"Look in Help."`,
  ]) {
    for (const code of [
      `try{await source.readSomething()} catch(e){return ${value}}`,
      `const words=${value};if (input.kind === "failed")return words;`,
      `const words={["failed_read"]:${value}};`,
      `const x=reader().catch(()=>${value});`,
      `const x = result.kind === "failed" ? ${value} : "Known";`,
      `if(!r.ok)return ${value};`,
      `const a=await query().catch((err)=>{return null});const b=a;if(b===null)return ${value};`,
      `const r=await dashboard().catch(()=>null);if(r===null)return ${value};`,
      `switch(kind){case "failed":return ${value};}`,
      `const w={get source_unread(){return ${value}}};`,
      `const w={get read_failed(){return ${value}}};`,
      `try{await preview()}catch{return messagePage(ctx,503,"Unavailable",${value})}`,
    ])
      samples.push(`export async function render(){${code}}`);
  }
  samples.push('import {bare} from "./guard-import.js"; export function view(){if(!r.ok)return bare()}');
  samples.push('import {bare} from "./guard-import.js"; export const words={get source_unread(){return bare()}}');
  samples.push('failureMessage("Inventory unread because the source vanished.", cause);');
  samples.push('sourceFailure("ledger", `Unknown ${count} because the reader stopped.`, "ledger");');
  samples.push(
    'import {readFailures} from "./read-failures.js"; export const invented=readFailures.stacks()+" since the stack was removed";',
  );
  for (const success of ["ok", "success", "read", "loaded", "found", "ready"]) {
    for (const op of ["===", "!=="]) {
      for (const operands of [`result.kind ${op} "${success}"`, `"${success}" ${op} result["kind"]`]) {
        const bad = '"A record vanished. Retry."';
        const yes = op === "===" ? '"Done"' : bad;
        const no = op === "===" ? bad : '"Done"';
        for (const body of [
          `if(${operands})return {words:${yes}};else return {words:${no}};`,
          `return [line(${operands}?${yes}:${no},url)];`,
          `if(!(${operands}))return ${no};else return ${yes};`,
          `if(${operands})return ${yes};return ${no};`,
        ])
          samples.push(
            `export function render(result:{kind:"${success}",value:string}|{kind:"failed",error:Error}){${body}}`,
          );
      }
    }
  }
  for (const code of [
    'if(r.kind==="ok"&&ready) return "Ready";else return "Gone."',
    'if(r.kind!=="ok"||closed)return "Gone."',
    'if(r.kind!=="ok")return {"words":"offline"};',
    'const words="Gone.";if(r.kind!=="ok")return {words};',
    'const state=r.kind;if(state!=="ok")return "Gone.";',
    'const {kind:state}=r;if(state!=="ok")return "Gone."',
    'const k="kind";if(r[k]!=="ok")return "Gone."',
    'const ok=r.kind==="ok";if(!ok)return "Gone."',
    'if(r.kind==="ok")return "Ready";const label="Gone.";return label;',
    'let body="";if(r.kind==="ok")body="Ready";else body="Gone.";return body;',
  ])
    samples.push(`export function render(r:{kind:"ok"}|{kind:"unread"}){${code}}`);
  for (const ending of ["failed", "failed_read", "unread", "not_read", "unavailable"]) {
    for (const name of [`data_${ending}`, `"data_${ending}"`, `["data_${ending}"]`]) {
      for (const value of ['"Vanished."', "(count:number)=>`Lost ${count} records.`", '()=>{return "Gone."}'])
        samples.push(`export const words={${name}:${value}};`);
    }
  }
  samples.push(
    'import {failureCopy} from "./failure-copy.js";const w={list_failed:failureCopy`No status because it stopped.`}',
  );
  samples.push(
    'import {failureCopy} from "./failure-copy.js";const w={list_unread:()=>failureCopy`No status ${true?"because it stopped.":""}`}',
  );
  samples.push(
    'import {bare} from "./guard-import.js";export function f(r:{kind:"ok"}|{kind:"failed"}){if(r.kind!=="ok") return [line(bare(),url)]}',
  );
  samples.push(
    'import {failureCopy} from "./failure-copy.js";const notice=failureCopy`No status because it stopped.`;export const w={list_not_read:notice}',
    'import type {FailureCopy} from "./failure-copy.js";declare function notice(s:string):FailureCopy;const w={row_unread:notice("Gone BECAUSE it stopped.")}',
    'const row_failed="Gone."; export const w={row_failed}',
    'export const w={row_failed(){return "Gone."}}',
    'export const w={row_unavailable:["Gone."]}',
    'const key="row_unread";export const w={[key]:"Gone."}',
    'export function view(r:{kind:"loaded",value:string}|{kind:"unread"}){return r.kind==="loaded"?"ok":"Gone."}',
  );
  samples.push(
    'import type {FailureCopy} from "./failure-copy.js";export const w={state_failed:"No data because it stopped." as FailureCopy}',
    'import type {FailureCopy} from "./failure-copy.js";const text="No data because it stopped." as FailureCopy;export const w={state_unread:text}',
    'import type {FailureCopy} from "./failure-copy.js";declare const text:string;export const w={state_unread:text as FailureCopy}',
  );
  const line = "type Line={lead:string;rest:string};declare function line(lead:string,rest:string):Line;";
  samples.push(
    `${line}export const w={state_unread:()=>line("Gone.","Retry.")}`,
    `import {failureCopy} from "./failure-copy.js";${line}export const w={state_unread:()=>line("Gone.",failureCopy\`Retry.\`)}`,
    `import {failureCopy} from "./failure-copy.js";${line}export const w={state_failed:()=>line(failureCopy\`Gone.\`,"Lost because it stopped.")}`,
  );
  // A success branch may still return ordinary page text.
  const positive = samples.length;
  samples.push(
    `import {failureCopy} from "./failure-copy.js";${line}export const w={state_unread:()=>line(failureCopy\`Gone.\`,"Retry.")}`,
  );
  samples.push(
    'import type {FailureCopy} from "./failure-copy.js";export const w={state_unread:"No data." as FailureCopy}',
  );
  samples.push(
    'import {failureCopy} from "./failure-copy.js";export function view(r:{kind:"ok"}|{kind:"failed"}){return r.kind==="ok"?"Ready now.":failureCopy`Try again.`}',
  );
  samples.push(
    'import {failureCopy} from "./failure-copy.js";export function view(r:{kind:"ok"}|{kind:"failed"}){if(r.kind!=="ok")return failureCopy`Try again.`;return "Ready now."}',
  );
  const errors = auditFailureTypes(samples);
  for (const [i, code] of samples.entries())
    expect(
      errors.some((e) => e.startsWith(`words/guard-${i}.ts:`)),
      code,
    ).toBe(i < positive);
  expect(errors.filter((e) => !e.startsWith("words/guard-"))).toEqual([]);
});
