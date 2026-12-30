import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, posix } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { isScalar, LineCounter, parseDocument, visit } from "yaml";
import { CONFIRM_COMMAND } from "../src/checks/words.js";
import { LAUNCHER_HELP, LAUNCHER_SETUP_VERBS, launcherHelpForm } from "../src/cli/catalogue.js";
import { READER_COMMAND_HELP } from "../src/cli/words.js";
import { UPGRADE_RESUME } from "../src/gate/upgrade-words.js";
import {
  latestBaseUpdateCommand,
  recordedReleaseCommand,
  recordedSetupResumeCommand,
  releaseCommand,
  shortCommand,
} from "../src/release/command.js";
import { eksAccessHint, goHint, setupHint, withSourceProfile } from "../src/setup/command-lines.js";
import { LAUNCHER_COMMANDS, type SetupDeps } from "../src/setup/dispatch-surface.js";
import { removalCommand } from "../src/setup/uninstall/read-report.js";
import { ORG_ADMIN_DOOR_COMMAND } from "../src/setup/window.js";
import { commandBindings } from "./printed-command-bindings.js";

export interface Site {
  file: string;
  line: number;
  command: string;
  entry: "launcher" | "deployed" | "setup";
  unresolved?: true;
}

const TOOL = "(?:warden|aws|kubectl|git)";
const MAY_HAVE_COMMAND = new RegExp(String.raw`\b${TOOL}\s`);
const START = new RegExp(String.raw`\b${TOOL}\s+(?=[a-z0-9<$-])`, "g");
const PROSE =
  /^(?:again|after|and|as|at|before|can|checks|does|asks|first|for|from|in|instead|is|it|lists|needs|on|or|prints|reads|so|then|there|to|when|with|without|works)$/;
const TOOL_FRAGMENT = new RegExp(String.raw`\b${TOOL}(?:\s|["'\x60])`);
const COMMAND_SLOT =
  /(?:\b(?:run|rerun|retry|resume|with|use)\s+`?\$\{|\x60\$\{[^{}]*(?:command|cmd|cli|aws|again|newPlan))/i;
const PART = /<[^<>\n]+>|\$\{[^{}\n]+\}/g;
const COMMAND_REFERENCES = new Set([
  "warden authority sign-offline",
  "warden authority submit",
  "warden edge",
  "warden show",
]);

function commands(text: string): string[] {
  // Leave shell continuation bodies to the generator's array reader, which has the next line.
  if (!MAY_HAVE_COMMAND.test(text)) return [];
  const joined = text.replace(/\\\n[ \t]*/g, " ");
  const found: string[] = [];
  for (const line of joined.split(/\r?\n/)) {
    const conditional = /\brelease with \[ "\$\((aws .*?)\)" = \S+ \] && (aws .+)$/i.exec(line);
    if (conditional?.[1] && conditional[2]) {
      found.push(conditional[1], conditional[2]);
      continue;
    }
    const inline = new RegExp(String.raw`\x60(${TOOL}\s+[^\x60]+)\x60|<code>(${TOOL}\s+[^<]+)</code>`, "g");
    const prose = line
      .replace(/\$\(date \+%s\)/g, "1735689600")
      .replace(
        /`(aws .*?) \| jq -c '\[\.Versions\[\]\?, \.DeleteMarkers\[\]\?\] \| \.\[\] \| \{Key, VersionId\}' \| while IFS= read -r item; do (aws .*?) \|\| break; done`/g,
        (_, list: string, remove: string) => {
          found.push(list, remove.replace('"$item"', `'${JSON.stringify({ Key: "sample", VersionId: "sample" })}'`));
          return " ";
        },
      )
      .replace(/`[^`]+? \| ((?:aws|kubectl|git) [^`]+)`/g, (_, stage: string) => {
        found.push(stage);
        return " ";
      })
      .replace(inline, (_, backticked: string | undefined, html: string | undefined) => {
        const command = backticked ?? html ?? "";
        found.push(command);
        return " ";
      });
    for (const match of prose.matchAll(START)) {
      const start = match.index ?? 0;
      const before = prose.slice(0, start);
      const rest = prose.slice(start + match[0].length);
      if (before !== "" && /[\w./-]$/.test(before)) continue;
      const standalone = /^\s*$/.test(before);
      const explicit = /\b(?:command|run|runs|rerun|type|with|use|next|resume|retry|approve|renew)(?::|\s)+$/i.test(
        before,
      );
      const hasOptions = / (?:--?[a-z]|<[^>]+>)/.test(rest);
      if (!standalone && !explicit && !hasOptions) continue;
      if (/^[a-z-]+(?: [a-z-]+){0,2}:(?: |$)/.test(rest)) continue;
      if (/^(?:aws|git) /.test(match[0]) && !explicit && !hasOptions) {
        if (!/^(?:sso login|configure export-credentials|sts get-caller-identity|git)/.test(rest)) continue;
      }
      if (/^(?:as|call|code|command|for|is|launcher|man|mode|uid|with)\b/.test(rest)) continue;
      if (/^(?:show|door reissue) (?:\(|the |with |and )/.test(rest)) continue;
      if (/^setup stopped(?: |$)/.test(rest)) continue;
      const parts: string[] = [];
      const masked = rest.replace(PART, (p) => `@PART${parts.push(p) - 1}@`);
      let words = masked;
      if (!standalone || /[—;:,]| \/ /.test(words) || /^(?:warden|aws) /.test(match[0])) {
        const end = words.search(/\s+[—–(]|[;:](?=\s)|,(?=\s)|\.(?=\s+[A-Z])|\)(?=$|[. ,])|\s+\|\s|\s+\/\s/);
        if (end >= 0) words = words.slice(0, end);
        const tokens = words.trimEnd().split(/\s+/);
        const proseIndex = tokens.findIndex(
          (token, i) =>
            i > 0 &&
            !(i === 1 && token.replace(/[.!]$/, "") === "on" && tokens[0] === "defend") &&
            PROSE.test(token.replace(/[.!]$/, "")),
        );
        if (proseIndex >= 0) words = tokens.slice(0, proseIndex).join(" ");
      }
      if (!standalone && !/\b(?:next|command):\s*$/i.test(before)) words = words.replace(/\.$/, "");
      const command = match[0] + words.trimEnd().replace(/@PART(\d+)@/g, (_, n: string) => parts[Number(n)] ?? "");
      if (COMMAND_REFERENCES.has(command) && (!standalone || words !== masked.trim())) continue;
      if (/^[^ ]+ --(?:root-sha256|profile)=[^ ]*$/.test(command)) continue;
      if (command === "warden setup do" && /\bwith +$/i.test(before) && masked.startsWith("setup do,")) continue;
      found.push(command);
    }
  }
  return found;
}

function isSource(name: string): boolean {
  return /\.(?:[cm]?[jt]sx?)$/.test(name) && !/\.(?:test|spec|d)\.[jt]sx?$/.test(name);
}

function files(root: string, dir: string, include = isSource): string[] {
  return readdirSync(join(root, dir), { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      return /^(?:__fixtures__|__tests__|node_modules|testing|dist)$/.test(entry.name)
        ? []
        : files(root, path, include);
    }
    return include(entry.name) ? [path] : [];
  });
}

type Bindings = ReturnType<typeof commandBindings>;
const COMMAND_RENDERERS = new Map([
  ["releaseCommand", releaseCommand],
  ["recordedReleaseCommand", recordedReleaseCommand],
  ["shortCommand", shortCommand],
]);

type CommandImport =
  | "CONFIRM_COMMAND"
  | "UPGRADE_RESUME"
  | "setupHint"
  | "goHint"
  | "eksAccessHint"
  | "withSourceProfile";

const REPO_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
function directCommandImport(module: string, name: string): CommandImport | undefined {
  if (module === "src/checks/words.js" && name === "CONFIRM_COMMAND") return name;
  if (module === "src/gate/upgrade-words.js" && name === "UPGRADE_RESUME") return name;
  if (
    module === "src/setup/command-lines.js" &&
    (name === "setupHint" || name === "goHint" || name === "eksAccessHint" || name === "withSourceProfile")
  ) {
    return name;
  }
  return undefined;
}

type ExportStep = { kind: "star"; module: string } | { kind: "named"; exported: string; module: string; name: string };

interface ModuleExports {
  named: ReadonlyMap<string, { module: string; name: string }>;
  ordered: readonly ExportStep[];
  hasStar: boolean;
}

// An export statement opens with `export` and then `{`, `*` or `type` before either. A source whose every `export` opens
// a declaration has none, so its exports need no parse. An `export` in a comment or a string only costs a parse.
const MAY_RE_EXPORT =
  /\bexport\b(?!\s+(?:(?:const|let|var|function|class|abstract|async|interface|enum|default)\b|type\s+[A-Za-z_$]))/;
const NO_RE_EXPORTS: ModuleExports = { named: new Map(), ordered: [], hasStar: false };

// A module that may re-export is read twice, for its exports and for its own commands: the first reading leaves its tree
// for the second, which takes it. The text is compared, so a source supplied by a test never stands in for the file.
const moduleTrees = new Map<string, ts.SourceFile>();
function parseModule(file: string, contents: string): ts.SourceFile {
  const kept = moduleTrees.get(file);
  if (kept?.text === contents) {
    moduleTrees.delete(file);
    return kept;
  }
  const tree = ts.createSourceFile(file, contents, ts.ScriptTarget.Latest, true);
  if (MAY_RE_EXPORT.test(contents)) moduleTrees.set(file, tree);
  return tree;
}

const parsedModuleExports = new Map<string, ModuleExports | null>();
const resolvedCommandImports = new Map<string, CommandImport | undefined>();

function readModuleExports(root: string, module: string): ModuleExports | null {
  if (!module.endsWith(".js")) return null;
  const tsFile = `${module.slice(0, -3)}.ts`;
  const fullPath = join(root, tsFile);
  if (parsedModuleExports.has(fullPath)) return parsedModuleExports.get(fullPath) ?? null;
  if (!existsSync(fullPath)) {
    parsedModuleExports.set(fullPath, null);
    return null;
  }
  const contents = readFileSync(fullPath, "utf8");
  if (!MAY_RE_EXPORT.test(contents)) {
    parsedModuleExports.set(fullPath, NO_RE_EXPORTS);
    return NO_RE_EXPORTS;
  }
  const target = parseModule(tsFile, contents);
  const localImports = new Map<string, { module: string; name: string }>();
  const named = new Map<string, { module: string; name: string }>();
  const ordered: ExportStep[] = [];
  let hasStar = false;
  for (const statement of target.statements) {
    if (ts.isImportDeclaration(statement) && ts.isStringLiteral(statement.moduleSpecifier)) {
      const bindings = statement.importClause?.namedBindings;
      if (bindings !== undefined && ts.isNamedImports(bindings)) {
        const nextModule = posix.join(posix.dirname(target.fileName), statement.moduleSpecifier.text);
        for (const binding of bindings.elements) {
          localImports.set(binding.name.text, {
            module: nextModule,
            name: (binding.propertyName ?? binding.name).text,
          });
        }
      }
      continue;
    }
    if (!ts.isExportDeclaration(statement)) continue;
    const spec = statement.moduleSpecifier;
    const nextModule =
      spec !== undefined && ts.isStringLiteral(spec)
        ? posix.join(posix.dirname(target.fileName), spec.text)
        : undefined;
    if (statement.exportClause === undefined && nextModule !== undefined) {
      hasStar = true;
      ordered.push({ kind: "star", module: nextModule });
      continue;
    }
    if (statement.exportClause !== undefined && ts.isNamedExports(statement.exportClause)) {
      for (const element of statement.exportClause.elements) {
        const original = (element.propertyName ?? element.name).text;
        const targetRef =
          nextModule !== undefined ? { module: nextModule, name: original } : localImports.get(original);
        if (targetRef !== undefined) {
          if (!named.has(element.name.text)) named.set(element.name.text, targetRef);
          ordered.push({ kind: "named", exported: element.name.text, ...targetRef });
        }
      }
    }
  }
  const summary: ModuleExports = { named, ordered, hasStar };
  parsedModuleExports.set(fullPath, summary);
  return summary;
}

function resolveCommandImport(
  module: string,
  name: string,
  root: string,
  seen: ReadonlySet<string> = new Set(),
): CommandImport | undefined {
  const direct = directCommandImport(module, name);
  if (direct !== undefined) return direct;
  const cacheKey = `${root}\0${module}#${name}`;
  if (seen.size === 0 && resolvedCommandImports.has(cacheKey)) return resolvedCommandImports.get(cacheKey);
  const key = `${module}#${name}`;
  if (seen.has(key)) return undefined;
  const exports = readModuleExports(root, module);
  if (exports === null) {
    if (seen.size === 0) resolvedCommandImports.set(cacheKey, undefined);
    return undefined;
  }
  const nextSeen = new Set([...seen, key]);
  let result: CommandImport | undefined;
  if (!exports.hasStar) {
    const directExport = exports.named.get(name);
    if (directExport !== undefined) {
      result = resolveCommandImport(directExport.module, directExport.name, root, nextSeen);
    }
  } else {
    for (const step of exports.ordered) {
      const hit =
        step.kind === "star"
          ? resolveCommandImport(step.module, name, root, nextSeen)
          : step.exported === name
            ? resolveCommandImport(step.module, step.name, root, nextSeen)
            : undefined;
      if (hit !== undefined) {
        result = hit;
        break;
      }
    }
  }
  if (seen.size === 0) resolvedCommandImports.set(cacheKey, result);
  return result;
}

function commandImports(source: ts.SourceFile, root: string): ReadonlyMap<string, CommandImport> {
  const imports = new Map<string, CommandImport>();
  for (const statement of source.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier)) continue;
    const bindings = statement.importClause?.namedBindings;
    if (bindings === undefined || !ts.isNamedImports(bindings)) continue;
    const module = posix.join(posix.dirname(source.fileName), statement.moduleSpecifier.text);
    for (const binding of bindings.elements) {
      const name = (binding.propertyName ?? binding.name).text;
      const resolved = resolveCommandImport(module, name, root);
      if (resolved !== undefined) imports.set(binding.name.text, resolved);
    }
  }
  return imports;
}

const offlineSetup: SetupDeps = {
  env: {},
  stdout: () => undefined,
  stderr: () => undefined,
  exists: () => false,
  isTTY: false,
};
const trustedSetup: SetupDeps = {
  ...offlineSetup,
  launcherTrust: { kind: "verified", root: { serial: 1, sha256: "0".repeat(64) }, posture: null },
};

function hasCommandSlot(text: string): boolean {
  return COMMAND_SLOT.test(text.replaceAll("\\`", "`"));
}

function joinCall(node: ts.Node): node is ts.CallExpression & { expression: ts.PropertyAccessExpression } {
  return (
    ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "join"
  );
}

function expressionTexts(
  expression: ts.Expression,
  source: ts.SourceFile,
  bindings: Bindings,
  imports: ReadonlyMap<string, CommandImport>,
  resolving: ReadonlySet<ts.Expression> = new Set(),
): string[] {
  if (resolving.has(expression)) return [];
  const seen = new Set([...resolving, expression]);
  const texts = (part: ts.Expression) => expressionTexts(part, source, bindings, imports, seen);
  if (ts.isStringLiteralLike(expression)) return [expression.text];
  if (
    ts.isParenthesizedExpression(expression) ||
    ts.isAsExpression(expression) ||
    ts.isSatisfiesExpression(expression) ||
    ts.isNonNullExpression(expression)
  )
    return texts(expression.expression);
  if (ts.isConditionalExpression(expression)) {
    return [...texts(expression.whenTrue), ...texts(expression.whenFalse)];
  }
  if (ts.isTemplateExpression(expression)) {
    return expression.templateSpans.reduce(
      (prefixes, span) =>
        prefixes.flatMap((prefix) => texts(span.expression).map((part) => prefix + part + span.literal.text)),
      [expression.head.text],
    );
  }
  if (ts.isBinaryExpression(expression) && expression.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    return texts(expression.left).flatMap((left) => texts(expression.right).map((right) => left + right));
  }
  if (ts.isCallExpression(expression) && ts.isIdentifier(expression.expression)) {
    const name = expression.expression.text;
    const imported = imports.get(name);
    if (imported === "withSourceProfile" && expression.arguments[0]) {
      return texts(expression.arguments[0]).flatMap((line) => [line, withSourceProfile(line, "operator")]);
    }
    if (imported === "setupHint") {
      const subverb = expression.arguments[1];
      const variants = subverb === undefined || subverb.getText(source) === "undefined" ? [undefined] : texts(subverb);
      return variants.flatMap((verb) => [setupHint(offlineSetup, verb), setupHint(trustedSetup, verb)]);
    }
    if (imported === "goHint") {
      return [
        goHint(offlineSetup),
        goHint(trustedSetup),
        goHint(trustedSetup, undefined, {
          check: () => false,
          installerMfaWindow: 15,
          bootstrapDeadline: 0,
          resume: shortCommand("setup", "go", ["--plan-sha", "0".repeat(64)]),
        }),
      ];
    }
    if (imported === "eksAccessHint") return [eksAccessHint(offlineSetup), eksAccessHint(trustedSetup)];
    if (name === "latestBaseUpdateCommand") return [latestBaseUpdateCommand("<root-sha256>")];
    if (name === "recordedSetupResumeCommand") return [recordedSetupResumeCommand()];
    const [verb, subverb, args] = expression.arguments;
    if (source.fileName === "src/setup/adoption.ts" && name === "upgradeCommand") {
      const opts = subverb && ts.isArrayLiteralExpression(subverb) ? subverb.elements.flatMap(texts) : [];
      return [releaseCommand("upgrade", undefined, opts)];
    }
    if (source.fileName.startsWith("src/setup/uninstall/") && name === "removalCommand") {
      if (verb === undefined) return [removalCommand()];
      if (verb.getText(source) === "{ afterUninstall: true }") return [removalCommand({ afterUninstall: true })];
    }
    const renderer = COMMAND_RENDERERS.get(name);
    if (renderer !== undefined && verb && (args === undefined || ts.isArrayLiteralExpression(args))) {
      const argumentsInOrder = args === undefined ? [] : args.elements.map((arg) => texts(arg)[0] ?? "<value>");
      const subverbs = subverb === undefined || subverb.getText(source) === "undefined" ? [undefined] : texts(subverb);
      const rendered = texts(verb).flatMap((value) => subverbs.map((sub) => renderer(value, sub, argumentsInOrder)));
      if (rendered.length > 0) return rendered;
    }
  }
  const expressionText = expression.getText(source);
  if (ts.isIdentifier(expression)) {
    if (imports.get(expression.text) === "CONFIRM_COMMAND") return [CONFIRM_COMMAND];
    if (imports.get(expression.text) === "UPGRADE_RESUME") return [UPGRADE_RESUME];
  }
  if (source.fileName === "src/footprint/uninstall-words.ts" && expressionText === 'objects.join(" ")') {
    // uninstall-plan supplies the present role, binding, or both, never an empty list.
    return ["role/retire", "rolebinding/retire", "role/retire rolebinding/retire"];
  }
  if (
    expressionText === "arn" &&
    source.fileName === "src/setup/bootstrap/index.ts" &&
    expression.parent.parent.getText(source).includes("delete-change-set --change-set-name")
  ) {
    return ["<change-set-arn>"];
  }
  if (expressionText === "aws" && source.fileName === "src/setup/uninstall/window-stop.ts")
    return ["aws --region <region>"];
  if (expressionText === "ORG_ADMIN_DOOR_COMMAND" && source.fileName === "src/setup/edge-door.ts")
    return [ORG_ADMIN_DOOR_COMMAND];
  if (
    expressionText === "action" &&
    source.fileName === "src/cli/words.ts" &&
    ts.isCallExpression(expression.parent) &&
    expression.parent.expression.getText(source) === "shortCommand" &&
    expression.parent.arguments[0]?.getText(source) === '"authority"'
  )
    return ["submit", "sign-offline"];
  if (/^setupReleaseOption\(/.test(expressionText)) return ["", " --to <release>"];
  if (
    expressionText === "BUILT_IN_ROOT_SHA256" ||
    (expressionText === "root" && source.fileName === "src/release/command.ts")
  )
    return ["<root-sha256>"];
  if (expressionText === "kind" && source.fileName === "src/cli/defend-undo-print.ts") return [`\${kind}`];
  if (expressionText === "flag" && source.fileName === "src/cli/defend-undo-print.ts") return [`\${flag}`];
  if (expressionText === "entity" && source.fileName === "src/footprint/uninstall-words.ts") return ["<entity>"];
  if (/^(?:move|req\.move)$/.test(expressionText)) return ["upgrade", "rollback"];
  if (expressionText === "helpCommandOf(argv)") return ["setup", ...LAUNCHER_COMMANDS];
  if (expressionText === "verb" && source.fileName === "src/setup/edge-door.ts") return ["start", "stop"];

  if (source.fileName === "src/setup/upgrade.ts" && expressionText.startsWith("moveCommand(req.move,")) {
    return ["warden refresh", releaseCommand("upgrade"), releaseCommand("rollback")];
  }
  if (expressionText === "release" && source.fileName === "src/setup/approve.ts") {
    return ["", " --to <release>"];
  }
  if (/^flagFor\(["']whereDnsLives["']\)$/.test(expressionText)) return ["--where-dns-lives"];
  if (expressionText.startsWith("missing.map((key) =>")) {
    return Object.values(LAUNCHER_SETUP_VERBS.answers)
      .filter((flag) => !["--expert", "--to", "--set"].includes(flag))
      .map((flag) => `${flag} <value>`);
  }
  if (joinCall(expression)) {
    const receiver = expression.expression.expression;
    const separator = expression.arguments[0];
    function arrayParts(value: ts.Expression, pending: ReadonlySet<ts.Expression>): ts.Expression[][] {
      if (pending.has(value)) return [];
      const next = new Set([...pending, value]);
      if (ts.isParenthesizedExpression(value) || ts.isAsExpression(value) || ts.isSatisfiesExpression(value)) {
        return arrayParts(value.expression, next);
      }
      if (ts.isIdentifier(value)) {
        const assigned = bindings(value).flatMap((definition) => arrayParts(definition, next));
        const appended = bindings(value, true);
        return assigned.map((parts) => [...parts, ...appended]);
      }
      if (!ts.isArrayLiteralExpression(value)) return [];
      return value.elements.reduce<ts.Expression[][]>(
        (prefixes, item) => {
          const parts = ts.isSpreadElement(item) ? arrayParts(item.expression, next) : [[item]];
          return prefixes.flatMap((prefix) => parts.map((part) => [...prefix, ...part]));
        },
        [[]],
      );
    }
    const delimiter = separator === undefined ? "," : ts.isStringLiteralLike(separator) ? separator.text : undefined;
    const forms =
      delimiter === undefined
        ? []
        : arrayParts(receiver, seen).flatMap((items) =>
            items.reduce<string[]>(
              (prefixes, item, i) =>
                prefixes.flatMap((prefix) => texts(item).map((part) => prefix + (i === 0 ? "" : delimiter) + part)),
              [""],
            ),
          );
    if (forms.length > 0) return forms;
  }
  const resolved = ts.isIdentifier(expression) && seen.size < 12 ? bindings(expression).flatMap(texts) : [];
  if (resolved.length > 0) return resolved;
  if (expressionText === "undefined" || expressionText === "null") return [];
  const label = expressionText.replace(/\s+/g, " ").replace(/[^a-zA-Z0-9_.$()[\], -]/g, "_");
  return [`\${${label}}`];
}

export function sourceSites(file: string, contents: string, root = REPO_ROOT): Site[] {
  const out: Site[] = [];
  if (
    !TOOL_FRAGMENT.test(contents) &&
    !hasCommandSlot(contents) &&
    !/\b(?:command|cmd|CONFIRM_COMMAND|UPGRADE_RESUME|setupHint|goHint|eksAccessHint)\b/.test(contents)
  )
    return out;
  const source = parseModule(file, contents);
  const imports = commandImports(source, root);
  let local: Bindings | undefined;
  const bindings: Bindings = (expression, appended) => {
    local ??= commandBindings(source);
    return local(expression, appended);
  };
  function record(node: ts.Node, forms: string[]): boolean {
    const line = source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
    const found = new Set(forms.flatMap(commands));
    const opaque = new Set(
      forms.flatMap((form) =>
        [...form.matchAll(/`(\$\{[^{}]+\}[^`\n]*)`/g)]
          .filter(
            (match) =>
              /command|\$\{(?:aws|cli|again|cmd|newPlan)(?:[.(}]|$)/i.test(match[1] ?? "") ||
              /\b(?:run|rerun|retry|resume with)\s*$/i.test(form.slice(0, match.index)),
          )
          .map((match) => match[1] ?? ""),
      ),
    );
    for (const command of opaque) out.push({ file, line, command, entry: "launcher", unresolved: true });
    for (const command of found) {
      if (command === `warden \${VERSION}`) continue;
      const kinds =
        file === "src/footprint/uninstall-words.ts" && command.includes("detach-")
          ? ["role", "user", "group"]
          : ["role", "user"];
      const variants = command.includes(`\${kind}`)
        ? kinds.map((kind) => command.replaceAll(`\${kind}`, kind).replaceAll(`\${flag}`, `--${kind}-name <name>`))
        : command.includes(`\${flag}`) && command.startsWith("aws iam update-access-key ")
          ? [command.replace(`\${flag}`, "--user-name <name>")]
          : [command];
      for (const variant of variants) out.push({ file, line, command: variant, entry: "launcher" });
    }
    return found.size > 0;
  }
  function walk(node: ts.Node, parentCovered = false): void {
    let covered = parentCovered;
    if (ts.isArrayLiteralExpression(node)) {
      const entries = node.elements;
      for (let i = 0; i < entries.length; i++) {
        const item = entries[i];
        if (item === undefined || !ts.isStringLiteralLike(item) || !item.text.endsWith(" \\")) continue;
        const terms = [item.text];
        let continuation = item.text;
        while (continuation.endsWith(" \\")) {
          const sibling = entries[i + 1];
          if (sibling === undefined || (!ts.isStringLiteralLike(sibling) && !ts.isTemplateExpression(sibling))) break;
          continuation = expressionTexts(sibling, source, bindings, imports)[0] ?? "";
          terms.push(continuation);
          i++;
        }
        record(item, [terms.join("\n")]);
      }
    }
    const inPredicate =
      node.parent !== undefined &&
      ts.isCallExpression(node.parent) &&
      ts.isPropertyAccessExpression(node.parent.expression) &&
      ["includes", "startsWith", "endsWith", "match", "matchAll", "test"].includes(node.parent.expression.name.text);
    const literal =
      ts.isStringLiteralLike(node) ||
      ts.isTemplateExpression(node) ||
      joinCall(node) ||
      (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken);
    const mayAssemble =
      ts.isTemplateExpression(node) &&
      (TOOL_FRAGMENT.test(node.getText(source)) ||
        hasCommandSlot(node.getText(source)) ||
        node.head.text.trim() === "" ||
        node.templateSpans.some(({ expression }) => {
          const target = ts.isCallExpression(expression) ? expression.expression : expression;
          return ts.isIdentifier(target) && imports.has(target.text);
        }));
    if (literal && !inPredicate && !covered && (!ts.isTemplateExpression(node) || mayAssemble)) {
      const forms = expressionTexts(node, source, bindings, imports).filter((form) => !form.endsWith(" \\"));
      covered = record(node, forms);
    }
    if (
      ts.isCallExpression(node) &&
      /(?:^|\.)(?:out|say|write|print|warn|error|stdout|stderr)(?:\.write)?$/.test(node.expression.getText(source))
    ) {
      for (const argument of node.arguments) {
        const importedCall =
          ts.isCallExpression(argument) &&
          ts.isIdentifier(argument.expression) &&
          imports.has(argument.expression.text);
        if (
          !ts.isIdentifier(argument) &&
          !ts.isPropertyAccessExpression(argument) &&
          !joinCall(argument) &&
          !importedCall
        )
          continue;
        const forms = expressionTexts(argument, source, bindings, imports);
        if (!record(argument, forms) && /\b(?:cmd|command)(?:\b|[A-Z_])/.test(argument.getText(source))) {
          for (const command of forms.filter((form) => form.startsWith(`\${`))) {
            out.push({
              file,
              line: source.getLineAndCharacterOfPosition(argument.getStart(source)).line + 1,
              command,
              entry: "launcher",
              unresolved: true,
            });
          }
        }
      }
    }
    if (covered && ts.isStringLiteralLike(node)) return;
    ts.forEachChild(node, (child) => {
      // A function body inside an interpolation can itself print a different command.
      walk(child, covered && !ts.isFunctionLike(child));
    });
  }
  walk(source);
  return out;
}

export function allSourceSites(root: string): Site[] {
  const read = (file: string) => readFileSync(join(root, file), "utf8");
  const support = new Set([
    "launcher/printed-commands-journey.ts",
    "tools/printed-command-sources.ts",
    "tools/printed-commands.ts",
    "tools/ux-measure.ts",
  ]);
  const typescript = ["src", "tools", "infra", "launcher", "setup"].flatMap((dir) =>
    files(root, dir)
      .filter((file) => !support.has(file))
      .flatMap((file) => sourceSites(file, read(file), root)),
  );
  const templates = readdirSync(join(root, "infra/cloudformation"))
    .filter((name) => name.endsWith(".yaml"))
    .map((name) => join("infra/cloudformation", name));
  const yaml = [...templates, "src/rules/templates/remediation.yaml"].flatMap((file) => yamlSites(file, read(file)));
  const shell = files(root, "launcher", (name) => !name.includes(".") || name.endsWith(".sh")).flatMap((file) =>
    launcherSites(file, read(file)),
  );
  return [...typescript, ...yaml, ...shell];
}

/** Syntax diagrams use square brackets for optional groups and pipes for choices. */
export function usageForms(usage: string): string[] {
  const protectedWords: string[] = [];
  const optionChoices = usage.replace(/(--[\w-]+) ([\w-]+(?:\|[\w-]+)+)/g, (_, flag: string, items: string) =>
    items
      .split("|")
      .map((item) => `${flag} ${item}`)
      .join(" | "),
  );
  const shielded = optionChoices.replace(/(?:<[^<>]+>|"[^"]*"|[\w./=:-])+/g, (word) => {
    if (!/[<>"]/.test(word)) return word;
    return `@FORM${protectedWords.push(word) - 1}@`;
  });
  const tokens = shielded.match(/[^\s[\]|]+|[[\]|]/g) ?? [];
  function group(start: number): [string[], number] {
    let sequences = [""];
    const choices: string[] = [];
    let i = start;
    while (i < tokens.length) {
      const token = tokens[i] ?? "";
      if (token === "]") break;
      if (token === "|") {
        choices.push(...sequences);
        sequences = [""];
        i++;
        continue;
      }
      if (token === "[") {
        const [optional, end] = group(i + 1);
        sequences = sequences.flatMap((base) => [base, ...optional.map((p) => `${base} ${p}`)]);
        i = end + 1;
      } else {
        sequences = sequences.map((base) => `${base} ${token}`);
        i++;
      }
    }
    return [[...choices, ...sequences].map((x) => x.trim()), i];
  }
  const [forms, end] = group(0);
  if (end !== tokens.length) throw new Error(`unexpected closing bracket in ${usage}`);
  const head = tokens[0] ?? "";
  return forms.map((form) =>
    (form.split(" ")[0] === head ? form : `${head} ${form}`).replace(
      /@FORM(\d+)@/g,
      (_, n: string) => protectedWords[Number(n)] ?? "",
    ),
  );
}

export function usageRows(file: string, entry: Site["entry"], usages: readonly string[]): Site[] {
  return usages.flatMap((usage) => {
    const forms =
      usage === "help [<command>]"
        ? ["help", ...new Set(LAUNCHER_HELP.map(([form]) => `help ${form.split(" ")[0] ?? ""}`))]
        : usage === "authority <verb>"
          ? READER_COMMAND_HELP.authority.flatMap(usageForms)
          : usageForms(usage.replace(/^warden /, "").replace(/ \.\.\./g, ""));
    return forms.map((form) => ({ file, line: 1, command: ["warden", form].join(" "), entry }));
  });
}

export function entryHelp(text: string, file: string, entry: "deployed" | "setup"): Site[] {
  const [, body = ""] = text.split("\ncommands\n", 2);
  const section = body.split(/^\S/m)[0] ?? "";
  const forms = section.split("\n").flatMap((line) => {
    const form = /^ {2}(\S.*?)(?: {2,}|$)/
      .exec(line)?.[1]
      ?.replace(" [the answers options below]", "")
      .replace(/\bRELEASE\b/g, "<release>")
      .replace(/\bSHA\b/g, "<plan-sha256>");
    if (form === undefined || form === "(none)") return [];
    if (entry === "deployed" && form === "live-event reader") return ["lane"];
    return form === "edge stop | start" ? ["edge stop", "edge start"] : form.trimEnd().split(/, (?=--?)/);
  });
  return usageRows(file, entry, entry === "setup" ? forms.map((form) => `setup ${form}`) : forms);
}

function yamlSites(file: string, text: string): Site[] {
  const lineCounter = new LineCounter();
  const doc = parseDocument(text, { lineCounter });
  const sites: Site[] = [];
  visit(doc, (_, node) => {
    if (!isScalar(node) || typeof node.value !== "string") return;
    const line = lineCounter.linePos(node.range?.[0] ?? 0).line;
    for (const command of commands(node.value)) sites.push({ file, line, command, entry: "launcher" });
  });
  return sites;
}

export function launcherSites(file: string, text: string): Site[] {
  const sites: Site[] = [];
  const lines = text.split("\n");
  const variables = new Map<string, Set<string>>();
  for (const match of text.matchAll(/^\s*([a-zA-Z_][a-zA-Z_0-9]*)=(?:"([^"\n]*)"|'([^'\n]*)')/gm)) {
    const [, name = "", double, single] = match;
    const choices = variables.get(name) ?? new Set();
    choices.add(double ?? single ?? "");
    variables.set(name, choices);
  }
  lines.forEach((first, i) => {
    let line = first;
    let next = i + 1;
    while (line.endsWith("\\") && next < lines.length) line = line.slice(0, -1) + (lines[next++] ?? "");
    if (/^\s*#/.test(line)) return;
    const expanded = line.replace(/" \$1 "/g, "<release>");
    for (const literal of expanded.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)) {
      const value = (literal[1] ?? literal[2] ?? "")
        .replaceAll("\\`", "`")
        .replaceAll("\\140", "`")
        .replace(/\$wd_hash\$\{wd_to:\+ --to \$wd_to\}/g, "<hash> --to <release>")
        .replace(/\s*`\.['"]?$/, "`.");
      const variable = /^\$\{?([a-zA-Z_][a-zA-Z_0-9]*)\}?$/.exec(value)?.[1];
      const bound = variable === undefined || literal[1] === undefined ? undefined : variables.get(variable);
      const candidates = bound === undefined ? [] : [...bound];
      const formats = shellFormats(expanded, literal[0], value);
      if (formats === undefined) {
        sites.push({ file, line: i + 1, command: value, entry: "launcher", unresolved: true });
        continue;
      }
      for (const command of new Set([...formats, ...candidates].flatMap(commands))) {
        const labels = /^warden \$wd_cmd --help$/.test(command)
          ? [...new Set(LAUNCHER_HELP.map(([form]) => form.split(" ")[0] ?? ""))]
          : /^warden \$wd_move(?: |$)/.test(command)
            ? ["upgrade", "rollback"]
            : [""];
        for (const label of labels) {
          sites.push({
            file,
            line: i + 1,
            command: label === "" ? command : command.replace(/\$wd_(?:cmd|move)/, label),
            entry: "launcher",
          });
        }
      }
    }
  });
  return sites;
}

function shellFormats(line: string, quoted: string, value: string): string[] | undefined {
  if (!/\bprintf\s/.test(line) || !MAY_HAVE_COMMAND.test(value) || !/%[qs]/.test(value)) return [value];
  const operands: string[] = line.slice(line.indexOf(quoted) + quoted.length).match(/"[^"]*"|'[^']*'/g) ?? [];
  if (quoted === '"%s.\\n  warden %s\\n"' && line.includes('($5 != "" ? $5 : $4), $6;')) {
    return LAUNCHER_HELP.flatMap(([usage, , forms]) =>
      usageRows("launcher/warden", "launcher", [usage, ...(forms ?? [])].map(launcherHelpForm)).map(
        (site) => site.command,
      ),
    );
  }
  const format = value.replaceAll("\\n", "\n");
  if (operands.length !== [...format.matchAll(/%[qs]/g)].length) return undefined;
  const isEntityKind = (operand: string) => operand === "$kind_lower" || operand === `\${kind,,}`;
  const kinds = operands.some((operand) => isEntityKind(operand.slice(1, -1)))
    ? value.startsWith("Release with [")
      ? ["role", "user"]
      : ["role", "user", "group"]
    : [""];
  return kinds.map((kind) => {
    let i = 0;
    return format.replace(/%[qs]/g, () => {
      const operand = (operands[i++] ?? "").slice(1, -1);
      return isEntityKind(operand) ? kind : `<${operand.replace(/[^\w.]+/g, "")}>`;
    });
  });
}
