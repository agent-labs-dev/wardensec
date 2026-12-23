import { readdirSync, writeFileSync } from "node:fs";
import { join, posix, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { emitClosure, importsOf, TrustPathError } from "./zip.js";

// The authority kernel as one file, `authority-kernel.js` (the Witness updater). A kernel module that imports anything
// but a sibling or `node:crypto`, or names a host global the record does not supply, is refused at link time.

export const KERNEL_DIR = "src/authority/kernel";
export const KERNEL_FILE = "authority-kernel.js";
/** What the host record supplies. */
export const HOST_MODULES: readonly string[] = ["node:crypto"];
export const HOST_GLOBALS: readonly string[] = ["Buffer", "TextEncoder", "TextDecoder"];
/** Evaluated first, as every entry module does (tools/entry-order.test.ts). */
export const FIRST_MODULE = "authority/kernel/intrinsics.js";

// Names a Node process has and a bare context does not. A kernel module that reads one would work in-process and fail
// in the Witness updater's sandbox, so the linker refuses it.
const NODE_ONLY = new Set([
  "process",
  "require",
  "module",
  "exports",
  "__dirname",
  "__filename",
  "global",
  "globalThis",
  "setTimeout",
  "setInterval",
  "setImmediate",
  "queueMicrotask",
  "console",
  "fetch",
  "URL",
  "URLSearchParams",
  "structuredClone",
  "atob",
  "btoa",
  "crypto",
  "performance",
]);

const ROOT = fileURLToPath(new URL("../..", import.meta.url));

/** Every kernel source a release ships: the closed set the purity test reads, without tests or fixtures. */
export function kernelSources(root = ROOT): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const e of readdirSync(join(root, dir), { withFileTypes: true })) {
      const rel = `${dir}/${e.name}`;
      if (e.isDirectory()) {
        if (!/^__\w+__$/.test(e.name)) walk(rel);
      } else if (e.name.endsWith(".ts") && !/\.(test|prop\.test|typecheck|d)\.ts$/.test(e.name)) {
        out.push(rel);
      }
    }
  };
  walk(KERNEL_DIR);
  return out.sort();
}

/** The identifiers a module reads that only a Node process has. */
export function nodeOnlyReads(name: string, text: string): string[] {
  const sf = ts.createSourceFile(name, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const declared = new Set<string>();
  const read = new Set<string>();
  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node) && NODE_ONLY.has(node.text)) {
      const p = node.parent;
      const isName =
        (ts.isPropertyAccessExpression(p) && p.name === node) ||
        ((ts.isPropertyAssignment(p) ||
          ts.isMethodDeclaration(p) ||
          ts.isPropertyDeclaration(p) ||
          ts.isGetAccessorDeclaration(p) ||
          ts.isSetAccessorDeclaration(p)) &&
          p.name === node);
      const isBinding =
        ((ts.isVariableDeclaration(p) ||
          ts.isParameter(p) ||
          ts.isFunctionDeclaration(p) ||
          ts.isClassDeclaration(p) ||
          ts.isBindingElement(p)) &&
          p.name === node) ||
        ts.isImportSpecifier(p) ||
        ts.isImportClause(p) ||
        ts.isNamespaceImport(p);
      if (isBinding) declared.add(node.text);
      else if (!isName) read.add(node.text);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return [...read].filter((n) => !declared.has(n)).sort();
}

function toCommonJs(name: string, text: string): string {
  const out = ts.transpileModule(text, {
    fileName: name,
    reportDiagnostics: false,
    compilerOptions: {
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
      esModuleInterop: true,
      allowJs: true,
      sourceMap: false,
      removeComments: true,
    },
  });
  return out.outputText.replace(/\n+$/, "");
}

export interface LinkedKernel {
  text: string;
  /** The emitted names of the modules it holds, sorted. */
  modules: string[];
  /** The kernel sources behind them, repository-relative. */
  inputs: string[];
}

/** Link the kernel into one script. Deterministic: one tree gives one text. */
export function linkKernel(root = ROOT): LinkedKernel {
  const sources = kernelSources(root);
  const emit = emitClosure(sources, root);
  const names = new Set(emit.files.map((f) => f.name));
  const prefix = `${KERNEL_DIR.replace(/^src\//, "")}/`;
  if (!names.has(FIRST_MODULE)) throw new TrustPathError(`the kernel has no ${FIRST_MODULE}`);
  const defs: string[] = [];
  const links: Record<string, Record<string, string>> = {};
  for (const file of emit.files) {
    if (!file.name.startsWith(prefix)) throw new TrustPathError(`the kernel reaches ${file.name}, outside the kernel`);
    const text = file.data.toString("utf8");
    let body: string;
    if (file.name.endsWith(".json")) {
      // Parsed from a string, never written as an object literal: a "__proto__" key stays a key.
      body = `module.exports = JSON.parse(${JSON.stringify(text)});`;
    } else {
      const reads = nodeOnlyReads(file.name, text).filter((n) => !HOST_GLOBALS.includes(n));
      if (reads.length > 0)
        throw new TrustPathError(`${file.name} reads ${reads.join(", ")}, which a bare context lacks`);
      const table: Record<string, string> = {};
      for (const spec of importsOf(file.name, text)) {
        if (HOST_MODULES.includes(spec)) continue;
        if (!spec.startsWith("./") && !spec.startsWith("../")) {
          throw new TrustPathError(
            `${file.name} imports ${JSON.stringify(spec)}: the kernel imports siblings and node:crypto`,
          );
        }
        const target = posix.normalize(posix.join(posix.dirname(file.name), spec));
        if (!names.has(target)) throw new TrustPathError(`${file.name} imports ${spec}, which is not linked`);
        table[spec] = target;
      }
      links[file.name] = table;
      body = toCommonJs(file.name, text);
    }
    defs.push(`${JSON.stringify(file.name)}: function (exports, require, module) {\n${body}\n}`);
  }
  const text = [
    "(function (host) {",
    '"use strict";',
    ...HOST_GLOBALS.map((g) => `const ${g} = host.${g};`),
    `const HOST_MODULES = ${JSON.stringify(HOST_MODULES)};`,
    `const LINKS = ${JSON.stringify(links)};`,
    `const DEFS = {\n${defs.join(",\n")}\n};`,
    "const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);",
    "const cache = {};",
    "function load(name) {",
    "  if (has(cache, name)) return cache[name].exports;",
    '  if (!has(DEFS, name)) throw new Error("authority-kernel: no module " + name);',
    "  const module = { exports: {} };",
    "  cache[name] = module;",
    "  const table = has(LINKS, name) ? LINKS[name] : {};",
    "  const require = (spec) => {",
    "    if (HOST_MODULES.includes(spec)) {",
    '      if (!has(host.modules, spec)) throw new Error("authority-kernel: the host supplies no " + spec);',
    "      return host.modules[spec];",
    "    }",
    '    if (!has(table, spec)) throw new Error("authority-kernel: " + name + " has no link for " + spec);',
    "    return load(table[spec]);",
    "  };",
    "  DEFS[name].call(undefined, module.exports, require, module);",
    "  return module.exports;",
    "}",
    "const out = {};",
    `out[${JSON.stringify(FIRST_MODULE)}] = load(${JSON.stringify(FIRST_MODULE)});`,
    "for (const name of Object.keys(DEFS).sort()) out[name] = load(name);",
    "return Object.freeze(out);",
    "})",
    "",
  ].join("\n");
  return { text, modules: [...names].sort(), inputs: emit.inputs };
}

export function main(argv: readonly string[], stdout: (s: string) => void): number {
  const at = argv.indexOf("--out");
  const out = at >= 0 ? argv[at + 1] : undefined;
  if (out === undefined || argv.length !== 2) throw new TrustPathError("usage: link --out <dir>/authority-kernel.js");
  const linked = linkKernel(ROOT);
  writeFileSync(resolve(out), linked.text, "utf8");
  stdout(`${KERNEL_FILE}: ${Buffer.byteLength(linked.text)} bytes, ${linked.modules.length} modules\n`);
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
  } catch (e) {
    process.stderr.write(`link: ${e instanceof Error ? e.message : String(e)}\n`);
    process.exitCode = 1;
  }
}
