import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import { z } from "zod";

// every angle-bracket token in deploy/, infra/ and policy/ is rendered from values at install; nothing shipped carries
// an origin value.

export const PLACEHOLDER_RE = /<([A-Za-z][A-Za-z0-9_]*)>/g;

const PLACEHOLDER_NAME = z.string().regex(/^[A-Za-z][A-Za-z0-9_]*$/, "expected a placeholder name");

export const PlaceholderValues = z.record(PLACEHOLDER_NAME, z.union([z.string(), z.array(z.string())]));
export type PlaceholderValues = z.infer<typeof PlaceholderValues>;

// A values file (one per estate, kept with the estate): a placeholder is null while the estate cannot supply it yet; a
// template naming a null placeholder does not render.
export const PlaceholderValuesFile = z.record(
  PLACEHOLDER_NAME,
  z.union([z.string(), z.array(z.string()), z.null()], {
    error: "expected a string, a list of strings or null (quote numeric-looking values)",
  }),
);
export type PlaceholderValuesFile = z.infer<typeof PlaceholderValuesFile>;

export function parseValuesText(text: string, label: string): PlaceholderValuesFile {
  const parsed = PlaceholderValuesFile.safeParse(parseYaml(text) ?? {});
  if (!parsed.success) {
    const detail = parsed.error.issues.map((i) => `${i.path.join(".") || "<root>"}: ${i.message}`).join("; ");
    throw new RenderError(`${label}: ${detail}`);
  }
  return parsed.data;
}

export function loadValuesFile(path: string): PlaceholderValuesFile {
  return parseValuesText(readFileSync(path, "utf8"), path);
}

export function definedValues(file: PlaceholderValuesFile): PlaceholderValues {
  const out: PlaceholderValues = {};
  for (const k of Object.keys(file).sort()) {
    const v = file[k];
    if (v !== null && v !== undefined) out[k] = v;
  }
  return out;
}

export function nullPlaceholders(file: PlaceholderValuesFile): string[] {
  return Object.keys(file)
    .filter((k) => file[k] === null)
    .sort();
}

export class RenderError extends Error {
  readonly missing: readonly string[];
  constructor(message: string, missing: readonly string[] = []) {
    super(message);
    this.name = "RenderError";
    this.missing = missing;
  }
}

export function listPlaceholders(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(PLACEHOLDER_RE)) if (m[1] !== undefined) out.add(m[1]);
  return [...out].sort();
}

export interface RenderedPlaceholderHit {
  readonly kind: string;
  readonly match: string;
  readonly snippet: string;
}

const RENDERED_DEFECT_PATTERNS: readonly { readonly kind: string; readonly re: RegExp }[] = [
  { kind: "undefined", re: /\bundefined\b/g },
  { kind: "nan", re: /\bNaN\b/g },
  { kind: "object-object", re: /\[object Object\]/g },
  { kind: "mustache-slot", re: /\{\{[^}]*\}\}/g },
  { kind: "dunder-token", re: /\b__[A-Z][A-Z0-9_]+__\b/g },
  { kind: "cut-marker", re: /\[cut at \d+ characters\]/g },
  { kind: "empty-nothing-slot", re: /:\s*nothing:/g },
];

const BARE_NULL_RE = /(?:^|[\s:>(\u2014-])null(?=$|[\s.,;<)\u2014-])/g;

function decodeBasicEntities(text: string): string {
  return text
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");
}

function snippetAround(text: string, index: number, len: number): string {
  const start = Math.max(0, index - 35);
  const end = Math.min(text.length, index + len + 35);
  return text.slice(start, end).replace(/\s+/g, " ").trim();
}

/**
 * Inspects rendered HTML or plain text for leaked fallback tokens ("undefined", "NaN", "[object Object]",
 * bare "null"), raw template slots ({{...}}, __TOKEN__), cut markers ([cut at N characters]), and empty slots.
 */
export function findRenderedPlaceholders(html: string): RenderedPlaceholderHit[] {
  const hits: RenderedPlaceholderHit[] = [];
  const cleaned = html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ");

  const scanText = (source: string, checkBareNull: boolean): void => {
    for (const { kind, re } of RENDERED_DEFECT_PATTERNS) {
      re.lastIndex = 0;
      for (const m of source.matchAll(re)) {
        const idx = m.index ?? 0;
        hits.push({ kind, match: m[0], snippet: snippetAround(source, idx, m[0].length) });
      }
    }
    if (checkBareNull) {
      BARE_NULL_RE.lastIndex = 0;
      for (const m of source.matchAll(BARE_NULL_RE)) {
        const idx = m.index ?? 0;
        // Ignore legitimate JSON field literals like "endpoint_sha256":null inside exact-JSON disclosures.
        const before = source.slice(Math.max(0, idx - 4), idx + 1);
        if (/"\s*:\s*$/.test(before)) continue;
        hits.push({ kind: "bare-null", match: "null", snippet: snippetAround(source, idx, m[0].length) });
      }
    }
  };

  // Check user-facing HTML attributes (title, aria-label, placeholder, alt, visible input value).
  for (const m of cleaned.matchAll(/\b(title|aria-label|placeholder|alt)="([^"]*)"/gi)) {
    const val = decodeBasicEntities(m[2] ?? "");
    scanText(val, true);
  }
  for (const m of cleaned.matchAll(/<input\b([^>]*)>/gi)) {
    const attrs = m[1] ?? "";
    if (/\btype="(?:hidden|checkbox|radio)"/i.test(attrs)) continue;
    const val = /\bvalue="([^"]*)"/i.exec(attrs)?.[1];
    if (val !== undefined) scanText(decodeBasicEntities(val), true);
  }

  // Strip raw JSON disclosures inside textareas/details before scanning visible body text for bare null.
  const withoutJsonDisclosures = cleaned
    .replace(/<textarea\b[^>]*>[\s\S]*?<\/textarea>/gi, " ")
    .replace(/<pre\b[^>]*>[\s\S]*?<\/pre>/gi, (block) => {
      // Keep agent briefs and plan previews scanned for undefined/NaN/slots/cut-markers, only skip JSON null noise.
      const text = decodeBasicEntities(block.replace(/<[^>]+>/g, " "));
      scanText(text, false);
      return " ";
    });
  const visibleText = decodeBasicEntities(withoutJsonDisclosures.replace(/<[^>]+>/g, " "));
  scanText(visibleText, true);
  return hits;
}

function substituteScalars(text: string, values: PlaceholderValues, missing: Set<string>): string {
  return text.replace(PLACEHOLDER_RE, (whole, name: string) => {
    const v = values[name];
    if (v === undefined) {
      missing.add(name);
      return whole;
    }
    if (Array.isArray(v)) throw new RenderError(`<${name}> is list-valued and cannot be substituted inline: ${text}`);
    return v;
  });
}

function arrayPlaceholdersIn(text: string, values: PlaceholderValues): string[] {
  return listPlaceholders(text).filter((n) => Array.isArray(values[n]));
}

// Text mode: a line naming one list-valued placeholder repeats once per element; two on one line is an error.
export function renderText(text: string, values: PlaceholderValues, opts: { strict?: boolean } = {}): string {
  const missing = new Set<string>();
  const out: string[] = [];
  for (const line of text.split("\n")) {
    const lists = arrayPlaceholdersIn(line, values);
    if (lists.length > 1) throw new RenderError(`two list-valued placeholders on one line: ${line}`);
    const name = lists[0];
    if (name === undefined) {
      out.push(substituteScalars(line, values, missing));
      continue;
    }
    const elements = values[name] as readonly string[];
    for (const el of elements) {
      out.push(substituteScalars(line.replaceAll(`<${name}>`, el), values, missing));
    }
  }
  if (opts.strict !== false && missing.size > 0) {
    throw new RenderError(`unrendered placeholders: ${[...missing].sort().join(", ")}`, [...missing].sort());
  }
  return out.join("\n");
}

type Json = string | number | boolean | null | Json[] | { [k: string]: Json };

function renderJsonNode(node: Json, values: PlaceholderValues, missing: Set<string>, inArray: boolean): Json | Json[] {
  if (typeof node === "string") {
    const lists = arrayPlaceholdersIn(node, values);
    if (lists.length === 0) return substituteScalars(node, values, missing);
    if (lists.length > 1) throw new RenderError(`two list-valued placeholders in one string: ${node}`);
    if (!inArray) throw new RenderError(`list-valued <${lists[0]}> used outside an array: ${node}`);
    const name = lists[0] as string;
    return (values[name] as readonly string[]).map((el) =>
      substituteScalars(node.replaceAll(`<${name}>`, el), values, missing),
    );
  }
  if (Array.isArray(node)) {
    const out: Json[] = [];
    for (const el of node) {
      const r = renderJsonNode(el, values, missing, true);
      if (Array.isArray(r) && typeof el === "string") out.push(...r);
      else out.push(r as Json);
    }
    return out;
  }
  if (node !== null && typeof node === "object") {
    const out: { [k: string]: Json } = {};
    for (const [k, v] of Object.entries(node)) {
      out[substituteScalars(k, values, missing)] = renderJsonNode(v, values, missing, false) as Json;
    }
    return out;
  }
  return node;
}

// JSON mode: structural render; list-valued placeholders splice into their array (with any prefix/suffix applied per
// element, e.g. "<NAT_EIP>/32").
export function renderJson<T = unknown>(doc: unknown, values: PlaceholderValues, opts: { strict?: boolean } = {}): T {
  const missing = new Set<string>();
  const out = renderJsonNode(doc as Json, values, missing, false);
  if (opts.strict !== false && missing.size > 0) {
    throw new RenderError(`unrendered placeholders: ${[...missing].sort().join(", ")}`, [...missing].sort());
  }
  return out as T;
}

export function renderFileText(path: string, values: PlaceholderValues, opts: { strict?: boolean } = {}): string {
  const text = readFileSync(path, "utf8");
  if (path.endsWith(".json")) return `${JSON.stringify(renderJson(JSON.parse(text), values, opts), null, 2)}\n`;
  return renderText(text, values, opts);
}

interface CliArgs {
  values: string;
  out?: string;
  root: string;
  files: string[];
  lenient: boolean;
}

function parseArgs(argv: readonly string[]): CliArgs {
  const args: CliArgs = { values: "", root: process.cwd(), files: [], lenient: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (a === "--values") args.values = argv[++i] ?? "";
    else if (a === "--out") args.out = argv[++i];
    else if (a === "--root") args.root = argv[++i] ?? args.root;
    else if (a === "--lenient") args.lenient = true;
    else args.files.push(a);
  }
  if (args.values === "" || args.files.length === 0) {
    throw new RenderError(
      "usage: render-placeholders --values <values.json> [--out <dir>] [--root <dir>] [--lenient] <file>...",
    );
  }
  return args;
}

export function main(argv: readonly string[], stdout: (s: string) => void): number {
  const args = parseArgs(argv);
  // JSON is YAML: the CI fixture stays JSON, and a YAML values file works too (nulls are refused here: this CLI renders
  // whole files).
  const values = PlaceholderValues.parse(parseYaml(readFileSync(args.values, "utf8")));
  for (const file of args.files) {
    const rendered = renderFileText(file, values, { strict: !args.lenient });
    if (args.out === undefined) {
      stdout(rendered);
      continue;
    }
    const target = join(args.out, relative(resolve(args.root), resolve(file)));
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, rendered);
  }
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
