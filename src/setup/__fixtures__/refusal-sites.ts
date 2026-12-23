import { resolve } from "node:path";
import ts from "typescript";
import { shellCode } from "../../../tools/release/bash32.js";

export interface RefusalSite {
  readonly at: string;
  readonly codes: readonly string[] | null;
  readonly note: string;
  readonly stages?: readonly string[] | null;
  readonly routed: boolean;
  readonly variable: boolean;
}

const codeWord = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/;
const word = /^(?:"(?:\\.|[^"\\])*"|'[^']*'|[^\s;|&()"'<>])+/;
const unquote = (value: string) => value.replace(/^(['"])([\s\S]*)\1$/, "$2");
const unique = (codes: string[]) => [...new Set(codes)].sort();

export function shellRefusalSites(source: string, file: string): RefusalSite[] {
  const shell = shellCode(source);
  const lines = source.split("\n");
  const functions = [...shell.text.matchAll(/^([a-z][a-z0-9_]*)\(\)\s*(?:\{|\()/gm)];
  const owner = (at: number): number => {
    for (let i = functions.length - 1; i >= 0; i -= 1) {
      const fn = functions[i];
      if (fn && fn.index <= at) return i;
    }
    return -1;
  };
  const body = (index: number) => {
    const from = functions[index]?.index ?? 0;
    const to = functions[index + 1]?.index ?? shell.text.length;
    return { from, text: shell.text.slice(from, to) };
  };
  const commands = [...shell.text.matchAll(/\b(wd_[a-z0-9_]+)(?=[ \t])/g)];
  const argsAt = (call: RegExpMatchArray, count: number): string[] => {
    let rest = source.slice(shell.sourceAt((call.index ?? 0) + call[0].length)).replace(/\\\n/g, "");
    const args: string[] = [];
    for (let i = 0; i < count; i += 1) {
      const value = word.exec(rest.trimStart())?.[0];
      if (!value) break;
      args.push(value);
      rest = rest.trimStart().slice(value.length);
    }
    return args;
  };
  const wrappers = new Map([["wd_die", 1]]);
  for (let before = 0; before !== wrappers.size; ) {
    before = wrappers.size;
    for (const call of commands) {
      const argument = wrappers.get(call[0]);
      const fn = functions[owner(call.index ?? 0)]?.[1];
      if (!argument || !fn) continue;
      const position = /^\$(\d+)$/.exec(unquote(argsAt(call, argument)[argument - 1] ?? ""))?.[1];
      if (position) wrappers.set(fn, Number(position));
    }
  }
  const raises = commands.flatMap((call) => {
    const arg = wrappers.get(call[0]);
    if (arg === undefined) return [];
    const offset = call.index ?? 0;
    return [
      { call, code: unquote(argsAt(call, arg)[arg - 1] ?? ""), scope: owner(offset), line: shell.lineAt(offset) },
    ];
  });
  const possible = (raise: (typeof raises)[number], visited = new Set<number>()): string[] | null => {
    const { call, code, scope } = raise;
    if (/^[A-Z][A-Z0-9_]+$/.test(code)) return [code];
    if (visited.has(call.index ?? 0)) return null;
    const position = /^\$(\d+)$/.exec(code)?.[1];
    const scoped = body(scope);
    if (position) {
      const name = functions[scope]?.[1];
      if (!name || /(?:^|[;\n|&])\s*shift\b/.test(scoped.text)) return null;
      for (const set of scoped.text.matchAll(/\bset\s+--(?=\s)/g)) {
        const original = source.slice(shell.sourceAt(scoped.from + set.index + set[0].length));
        let remaining = original;
        for (let n = 1; n <= Number(position); n += 1) {
          const value = word.exec(remaining.trimStart())?.[0];
          if (!value || (n === Number(position) && unquote(value) !== code)) return null;
          remaining = remaining.trimStart().slice(value.length);
        }
      }
      const callers = raises.filter(({ call: parent }) => parent[0] === name);
      const sets = callers.map((parent) => possible(parent, new Set([...visited, call.index ?? 0])));
      return sets.length && sets.every((set) => set !== null) ? unique(sets.flatMap((set) => set ?? [])) : null;
    }
    const variable = /^\$(?:([a-z_]\w*)|\{([a-z_]\w*)(%% \*)?\})$/.exec(code);
    const name = variable?.[1] ?? variable?.[2];
    if (!name || new RegExp(`\\$\\{${name}:?=|\\b(?:read|unset)\\b[^;\\n]*\\b${name}\\b`).test(scoped.text))
      return null;
    const assignments = [...scoped.text.matchAll(new RegExp(`(?<![\\w$])${name}(\\+?=)`, "g"))];
    const values = assignments.map((match) => {
      if (match[1] !== "=") return "";
      const right = source.slice(shell.sourceAt(scoped.from + match.index + match[0].length));
      const value = unquote(word.exec(right)?.[0] ?? "");
      if (/[$`\\]/.test(value)) return "";
      return variable?.[3] ? (value.split(/\s/)[0] ?? "") : value;
    });
    return values.length && values.every((value) => /^[A-Z][A-Z0-9_]+$/.test(value)) ? unique(values) : null;
  };

  return raises.map((raise) => {
    const line = raise.line;
    const current = lines[line - 1] ?? "";
    const previous = lines[line - 2]?.trimStart() ?? "";
    const inline = /\s# @refusal .*$/.exec(current)?.[0];
    const local = inline ?? (previous.startsWith("# @refusal ") ? previous : "");
    const sameLine = raises.filter((other) => other.line === line);
    const notes = local.match(/@refusal [A-Z][A-Z0-9_]+ [A-Z,]+/g) ?? [];
    const note =
      sameLine.length > 1 && sameLine.every((other) => /^[A-Z][A-Z0-9_]+$/.test(other.code))
        ? (notes[sameLine.indexOf(raise)] ?? "")
        : local;
    return {
      at: `${file}:${line}`,
      codes: possible(raise),
      note,
      routed: true,
      variable: !/^[A-Z][A-Z0-9_]+$/.test(raise.code),
    };
  });
}

const ONE_HELPER = new Set(["raiseSetupRefusal", "formatSetupRefusal", "acceptSetupRefusals"]);
const directHelpers = /^(?:refuse\w*|refused|stop|stopped|mismatch|invalid|fail|fault|refusal)$/i;
const terminalFormats =
  /^(?:(?:warden: stopped|A\d+[a-z]? (?:refused|stopped|cannot run)|A00 Preflight: refused|the deploy window did not open) \(([A-Z][A-Z0-9_]+)\):?\s|([A-Z][A-Z0-9_]+): )/;

const expressionCodes = (checker: ts.TypeChecker, expression: ts.Expression): string[] | null => {
  const type = checker.getTypeAtLocation(expression);
  const members = type.isUnion() ? type.types : [type];
  return members.every((value) => value.isStringLiteral())
    ? unique(members.map((value) => (value as ts.StringLiteralType).value))
    : null;
};

const expressionStages = (expression: ts.Expression): string[] | null => {
  if (ts.isStringLiteralLike(expression)) return [expression.text];
  if (ts.isArrayLiteralExpression(expression)) {
    const out: string[] = [];
    for (const el of expression.elements) {
      if (!ts.isStringLiteralLike(el)) return null;
      out.push(el.text);
    }
    return out.length > 0 ? unique(out) : null;
  }
  return null;
};

const isOneHelperCall = (node: ts.Node, source: ts.SourceFile): node is ts.CallExpression =>
  ts.isCallExpression(node) && ONE_HELPER.has(node.expression.getText(source).split(".").at(-1) ?? "");

export function tsRefusalSites(files: readonly { file: string; source: string }[]): RefusalSite[] {
  if (files.length === 0) return [];
  const inputs = new Map(files.map(({ file, source }) => [resolve(file), source]));
  const options: ts.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.NodeNext,
    skipLibCheck: true,
    types: [],
  };
  const host = ts.createCompilerHost(options);
  const read = host.getSourceFile;
  host.getSourceFile = (file, version, ...rest) => {
    const source = inputs.get(resolve(file));
    return source === undefined ? read(file, version, ...rest) : ts.createSourceFile(file, source, version, true);
  };
  const program = ts.createProgram([...inputs.keys()], options, host);
  const checker = program.getTypeChecker();
  const forwarded = (expression: ts.Expression) =>
    ts.isPropertyAccessExpression(expression) && ["code", "refusal"].includes(expression.name.text);
  const isForwardedOrRoutedBinding = (expression: ts.Identifier): boolean => {
    const sym = checker.getSymbolAtLocation(expression);
    const resolved = sym && (sym.flags & ts.SymbolFlags.Alias) !== 0 ? checker.getAliasedSymbol(sym) : sym;
    return (
      resolved?.declarations?.some(
        (declaration) =>
          ts.isParameter(declaration) ||
          ts.isBindingElement(declaration) ||
          (ts.isVariableDeclaration(declaration) &&
            declaration.initializer !== undefined &&
            (forwarded(declaration.initializer) ||
              (ts.isCallExpression(declaration.initializer) &&
                ONE_HELPER.has(declaration.initializer.expression.getText().split(".").at(-1) ?? "")))),
      ) === true
    );
  };
  const isNonRefusalBranch = (expression: ts.Expression): boolean =>
    expression.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(expression) && expression.text === "undefined");
  const isRoutedExpr = (expression: ts.Expression, source: ts.SourceFile): boolean => {
    const inner = ts.isAsExpression(expression) ? expression.expression : expression;
    if (isOneHelperCall(inner, source)) return true;
    if (ts.isIdentifier(inner) && isForwardedOrRoutedBinding(inner)) return true;
    if (ts.isConditionalExpression(inner)) {
      const t = isRoutedExpr(inner.whenTrue, source) || isNonRefusalBranch(inner.whenTrue);
      const f = isRoutedExpr(inner.whenFalse, source) || isNonRefusalBranch(inner.whenFalse);
      return t && f && !(isNonRefusalBranch(inner.whenTrue) && isNonRefusalBranch(inner.whenFalse));
    }
    return false;
  };

  const sites: RefusalSite[] = [];
  for (const { file } of files) {
    if (file === "src/setup/refusal.ts") continue;
    const source = program.getSourceFile(resolve(file));
    if (!source) throw new Error(`Cannot parse ${file}`);
    const at = (node: ts.Node) => {
      const pos = source.getLineAndCharacterOfPosition(node.getStart(source));
      return `${file}:${pos.line + 1}:${pos.character + 1}`;
    };
    const emit = (
      node: ts.Expression,
      routed: boolean,
      codes = expressionCodes(checker, node),
      stages?: readonly string[] | null,
    ) => {
      sites.push({
        at: at(node),
        codes,
        note: "",
        ...(stages === undefined ? {} : { stages }),
        routed,
        variable: !ts.isStringLiteralLike(node) && !ts.isTemplateExpression(node),
      });
    };
    const visit = (node: ts.Node) => {
      if (isOneHelperCall(node, source)) {
        const helperName = node.expression.getText(source).split(".").at(-1) ?? "";
        const [codeArg, stageArg, ...rest] = node.arguments;
        if (codeArg && stageArg) {
          const stages = expressionStages(stageArg);
          if (helperName === "acceptSetupRefusals" && ts.isArrayLiteralExpression(codeArg)) {
            const codes: string[] = [];
            let ok = codeArg.elements.length > 0;
            for (const el of codeArg.elements) {
              if (!ts.isStringLiteralLike(el)) ok = false;
              else codes.push(el.text);
            }
            emit(codeArg, true, ok ? unique(codes) : null, stages);
          } else {
            emit(codeArg, true, expressionCodes(checker, codeArg), stages);
          }
        } else {
          emit(node, false, null, null);
        }
        // Still inspect detail/value arguments for accidental nested unrouted refusals,
        // except when raiseSetupRefusal directly wraps a CloudFormation refusal error constructor.
        for (const extra of rest) {
          if (
            ts.isNewExpression(extra) &&
            /^(?:CloudFormationOutcomeUnknown|CloudFormationProposalApprovalMismatch)$/.test(
              extra.expression.getText(source),
            )
          ) {
            continue;
          }
          visit(extra);
        }
        return;
      }
      if (ts.isPropertyAssignment(node) && node.name.getText(source) === "code") {
        const expression = ts.isAsExpression(node.initializer) ? node.initializer.expression : node.initializer;
        if (!forwarded(expression) && !isRoutedExpr(expression, source)) {
          const codes = expressionCodes(checker, expression);
          if (codes?.some((code) => codeWord.test(code))) emit(expression, false, codes);
        }
      }
      if (
        ts.isPropertyAssignment(node) &&
        node.name.getText(source) === "id" &&
        ts.isObjectLiteralExpression(node.parent) &&
        node.parent.properties.some(
          (p) =>
            ts.isPropertyAssignment(p) &&
            p.name.getText(source) === "status" &&
            ts.isStringLiteralLike(p.initializer) &&
            p.initializer.text === "refuse",
        )
      ) {
        const expression = ts.isAsExpression(node.initializer) ? node.initializer.expression : node.initializer;
        if (!forwarded(expression) && !isRoutedExpr(expression, source)) {
          const codes = expressionCodes(checker, expression);
          if (codes?.some((code) => codeWord.test(code))) emit(expression, false, codes);
        }
      }
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const name = node.expression.getText(source).split(".").at(-1) ?? "";
        if (
          directHelpers.test(name) ||
          [
            "Stop",
            "NetworkStackServiceRole",
            "CloudFormationOutcomeUnknown",
            "CloudFormationProposalApprovalMismatch",
          ].includes(name)
        ) {
          if (name === "CloudFormationOutcomeUnknown" || name === "CloudFormationProposalApprovalMismatch") {
            emit(node, false, [
              name === "CloudFormationOutcomeUnknown" ? "CFN_OUTCOME_UNKNOWN" : "BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH",
            ]);
          } else {
            const signature = checker.getResolvedSignature(node);
            for (const [index, argument] of (node.arguments ?? []).entries()) {
              if (forwarded(argument) || isRoutedExpr(argument, source)) continue;
              const values = expressionCodes(checker, argument);
              const codeParameter =
                signature?.parameters[index]?.getName() === "code" &&
                !(ts.isPropertyAccessExpression(argument) && argument.expression.getText(source) === "ExitCode");
              if (codeParameter || values?.some((value) => codeWord.test(value))) emit(argument, false, values);
            }
          }
        }
      }
      if (ts.isStringLiteralLike(node) || ts.isTemplateExpression(node)) {
        const prefix = ts.isTemplateExpression(node) ? node.head.text : node.text;
        const literal = terminalFormats.exec(prefix);
        const ctor =
          ts.isNewExpression(node.parent) && /(?:Error|Refusal)$/.test(node.parent.expression.getText(source));
        const display = literal?.[1] ?? literal?.[2];
        const id =
          (display && codeWord.test(display) ? display : undefined) ??
          (ctor && codeWord.test(prefix) ? prefix : undefined);
        if (id) emit(node, false, [id]);
        if (ts.isTemplateExpression(node) && /^\s*(?:warden: stopped \(|A00 Preflight: refused \(|)$/.test(prefix)) {
          const first = node.templateSpans[0];
          if (
            first &&
            /^[):]/.test(first.literal.text) &&
            ts.isIdentifier(first.expression) &&
            !isForwardedOrRoutedBinding(first.expression) &&
            (prefix !== "" || first.expression.text === "code") &&
            /^(?:code|id|refusal)$/i.test(first.expression.text)
          ) {
            emit(first.expression, false, expressionCodes(checker, first.expression));
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return sites;
}
