import { existsSync, readFileSync } from "node:fs";
import { dirname, join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";

// The layer placements of tools/layers.json, shared by tools/layers.test.ts and tools/json-parse-sites.test.ts.

const ROOT = fileURLToPath(new URL("..", import.meta.url));

export type Layer = "L0" | "L1" | "L2" | "L3";
export interface Exception {
  rule: "layer" | "network" | "global";
  from: string;
  to: string;
  why: string;
}
/** A module held to a narrower import set than its layer gives it (tools/layers.json "fences"). */
export interface Fence {
  module: string;
  why: string;
  // Layers, or path prefixes / exact files, it may import.
  may_import: string[];
  // Prefixes it may never import, even where a layer above would allow them.
  never: string[];
  // The only bare (package) specifiers it may import; node: builtins included.
  packages: string[];
}
export interface LayersFile {
  layers: Record<Layer, string[]>;
  may_import: Record<Layer, Layer[]>;
  network_modules: string[];
  network_packages: string[];
  network_tree: string;
  excepted: string[];
  never_excepted: string[];
  banned_globals: string[];
  exceptions: Exception[];
  fences: Fence[];
}
export interface Finding {
  rule: Exception["rule"];
  from: string;
  to: string;
}

export const CONFIG = JSON.parse(readFileSync(join(ROOT, "tools/layers.json"), "utf8")) as LayersFile;

export const under = (file: string, prefix: string): boolean =>
  prefix.endsWith("/") ? file.startsWith(prefix) : file === prefix;

export function layerOf(file: string, cfg: LayersFile = CONFIG): Layer | null {
  let best: { layer: Layer; len: number } | null = null;
  for (const [layer, prefixes] of Object.entries(cfg.layers) as [Layer, string[]][])
    for (const p of prefixes)
      if (under(file, p) && (best === null || p.length > best.len)) best = { layer, len: p.length };
  return best?.layer ?? null;
}

const posix = (p: string): string => p.split(sep).join("/");

/**
 * Every module specifier a source file names: imports, re-exports, import types and import() calls. `each` sees every
 * node of the same walk.
 */
export function specifiers(sf: ts.SourceFile, each?: (node: ts.Node) => void): string[] {
  const out: string[] = [];
  const visit = (n: ts.Node): void => {
    each?.(n);
    if (
      (ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) &&
      n.moduleSpecifier &&
      ts.isStringLiteral(n.moduleSpecifier)
    )
      out.push(n.moduleSpecifier.text);
    else if (
      ts.isImportEqualsDeclaration(n) &&
      ts.isExternalModuleReference(n.moduleReference) &&
      ts.isStringLiteral(n.moduleReference.expression)
    )
      out.push(n.moduleReference.expression.text);
    else if (ts.isImportTypeNode(n) && ts.isLiteralTypeNode(n.argument) && ts.isStringLiteral(n.argument.literal))
      out.push(n.argument.literal.text);
    else if (ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const a = n.arguments[0];
      out.push(a !== undefined && ts.isStringLiteralLike(a) ? a.text : "<dynamic>");
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return out;
}

/** A relative specifier as the repository path it names; a bare one unchanged. */
export function resolveSpecifier(from: string, spec: string): string {
  if (!spec.startsWith(".")) return spec;
  const target = posix(normalize(join(dirname(from), spec)));
  if (target.endsWith(".js")) return `${target.slice(0, -3)}.ts`;
  if (target.endsWith(".json")) return target;
  return existsSync(join(ROOT, `${target}.ts`)) ? `${target}.ts` : `${target}/index.ts`;
}

/** Every import a fenced module makes outside its fence, as "fence" findings. */
export function fenceFindings(
  files: ReadonlyMap<string, string>,
  cfg: LayersFile = CONFIG,
): { from: string; to: string; fence: string }[] {
  const out: { from: string; to: string; fence: string }[] = [];
  for (const [file, text] of files) {
    for (const fence of cfg.fences ?? []) {
      if (!under(file, fence.module)) continue;
      const sf = ts.createSourceFile(file, text, ts.ScriptTarget.ES2022, true);
      for (const spec of new Set(specifiers(sf))) {
        const to = resolveSpecifier(file, spec);
        const allowed = to.startsWith("src/")
          ? !fence.never.some((p) => under(to, p)) &&
            fence.may_import.some((m) => (/^L[0-3]$/.test(m) ? layerOf(to, cfg) === m : under(to, m) || to === m))
          : fence.packages.includes(to);
        if (!allowed) out.push({ from: file, to, fence: fence.module });
      }
    }
  }
  return out;
}
