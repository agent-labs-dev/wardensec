import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse } from "yaml";

const root = fileURLToPath(new URL("..", import.meta.url));
export const inlinePolicies = [
  "admission-guard",
  "admission-images",
  "admission-namespace",
  "admission-shared",
  "defend",
] as const;
interface Rule {
  expression: string;
  message: string;
  messageExpression?: string;
  reason?: string;
}
interface Source {
  bindings: { name: string; expression: string }[];
  validations: Rule[];
}
export function admissionSource(name: string): Source {
  return parse(readFileSync(join(root, "tools/admission", name + ".yaml"), "utf8")) as Source;
}

// A singleton comprehension binds an ordinary CEL local to a known input. Bind only inputs safe to
// evaluate for this rule. Other expressions stay at their use sites to preserve short-circuiting.
const locals = new Set([
  "generations",
  "consoleTargetPrefix",
  "prefix",
  "selection",
  "current",
  "leaving",
  "scanner",
  "obj",
  "prev",
  "requestNs",
  "podNs",
  "before",
  "after",
  "keys",
  "oldManagers",
  "newManagers",
  "owners",
  "live",
  "was",
]);
const localName = (key: string) => "wd" + key[0]?.toUpperCase() + key.slice(1);
export function inlineRule(source: Source, expression: string, bindLocals = true): string {
  const bindings = new Map(source.bindings.map((b) => [b.name, b.expression]));
  const used = new Set<string>();
  // A validation covering several GVKs has no common typed spec. As with policy
  // variables, resolve those fields on the admitted GVK. Preserve static types
  // on the single-kind Namespace policy.
  const heterogeneous = bindings.has("obj") || bindings.has("spec");
  // Skip quoted CEL literals and Helm actions. A string value such as 'object' must
  // survive exactly as written when compiling a heterogeneous rule.
  const token = /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|{{[\s\S]*?}}|(?<![.\w])(?:variables\.(\w+)|(oldObject|object)\b)/g;
  const expand = (text: string): string =>
    text.replace(token, (original: string, key?: string, object?: string) => {
      if (!key) return heterogeneous && object ? "dyn(" + object + ")" : original;
      const value = bindings.get(key);
      if (value === undefined) throw new Error("Unknown CEL alias " + key);
      if (bindLocals && locals.has(key)) {
        used.add(key);
        return localName(key);
      }
      return "(" + expand(value) + ")";
    });
  let result = expand(expression);
  const literal = new Set(["generations", "consoleTargetPrefix", "prefix"]);
  const ordered = [
    ...source.bindings.filter((b) => literal.has(b.name)),
    ...source.bindings.filter((b) => !literal.has(b.name)),
  ];
  for (const { name, expression: value } of ordered.reverse()) {
    if (used.has(name)) result = `[${expand(value)}].all(${localName(name)},\n${result})`;
  }
  return result;
}
export function generatedPolicy(name: string): string {
  const source = admissionSource(name);
  const path = join(root, "charts/wardensec/templates", name + ".yaml");
  const body = [
    "  # BEGIN inline CEL",
    "  # Generated from tools/admission. Edit its rules, then run tsx tools/inline-admission.ts --write.",
    "  validations:",
  ];
  for (const rule of source.validations) {
    body.push(
      "  - expression: >-",
      ...inlineRule(source, rule.expression)
        .split("\n")
        .map((l) => "      " + l),
    );
    if (rule.reason) body.push("    reason: " + rule.reason);
    body.push("    message: " + JSON.stringify(rule.message));
    if (rule.messageExpression)
      body.push(
        "    messageExpression: >-",
        ...inlineRule(source, rule.messageExpression, false)
          .split("\n")
          .map((line) => "      " + line),
      );
  }
  body.push("  # END inline CEL");
  const template = readFileSync(path, "utf8");
  const section = /^ {2}# BEGIN inline CEL\n[\s\S]*?^ {2}# END inline CEL/m;
  if (!section.test(template)) throw new Error("Missing CEL section in " + name);
  return template.replace(section, () => body.join("\n"));
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  for (const name of inlinePolicies) {
    const path = join(root, "charts/wardensec/templates", name + ".yaml");
    const output = generatedPolicy(name);
    if (process.argv.includes("--write")) writeFileSync(path, output);
    else if (output !== readFileSync(path, "utf8")) throw new Error("Stale CEL in " + name);
  }
}
