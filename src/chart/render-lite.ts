import { ChartRenderError, configSha16 } from "./sha16.js";

// The chart's template subset and a renderer for exactly that subset, so the gate
// renders the chart without a Go binary.

// This module imports no package: the install gate's zip may hold only relative modules and node: builtins and the gate
// renders a release's chart when it adopts one.

export { ChartRenderError, configSha16 } from "./sha16.js";

type Pipe = "none" | "quote" | "toJson";
type Ref =
  | { kind: "values"; path: string[] }
  | { kind: "var"; name: string; field?: string }
  | { kind: "chartVersion" }
  | { kind: "releaseNamespace" };
type Node =
  | { t: "text"; text: string }
  | { t: "print"; ref: Ref; pipe: Pipe; src: string }
  | { t: "if"; path: string[]; eq?: string; yes: Node[]; no: Node[]; src: string }
  | { t: "range"; name: string; path: string[]; body: Node[]; src: string };

type Token = { t: "text"; text: string } | { t: "action"; body: string; src: string };

const WS = /[ \t\r\n]/;
const SEG = "[A-Za-z_][A-Za-z0-9_-]*";
const PATH = `${SEG}(?:\\.${SEG})*`;
const VAR = "\\$[a-z][A-Za-z0-9]*";
const RE_VALUES = new RegExp(`^\\.Values\\.(${PATH})(?: \\| (quote|toJson))?$`);
const RE_VAR = new RegExp(`^(${VAR})$`);
const RE_VAR_FIELD = new RegExp(`^(${VAR})\\.(${SEG}) \\| quote$`);
const RE_IF = new RegExp(`^if \\.Values\\.(${PATH})$`);
const RE_IF_EQ = new RegExp(`^if eq \\.Values\\.(${PATH}) "([a-z0-9][a-z0-9-]*)"$`);
const RE_RANGE = new RegExp(`^range (${VAR}) := \\.Values\\.(${PATH})$`);

/** Split a template into text and actions, applying Go's trim markers to the neighbouring text. */
export function tokenize(text: string, file: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  let trimNext = false;
  while (i < text.length) {
    const open = text.indexOf("{{", i);
    let chunk = open === -1 ? text.slice(i) : text.slice(i, open);
    if (trimNext) chunk = chunk.replace(/^[ \t\r\n]+/, "");
    if (open === -1) {
      out.push({ t: "text", text: chunk });
      break;
    }
    const close = text.indexOf("}}", open + 2);
    if (close === -1) throw new ChartRenderError(`${file}: unclosed action`);
    let inner = text.slice(open + 2, close);
    const src = `{{${inner}}}`;
    if (inner.includes("{{")) throw new ChartRenderError(`${file}: nested action in ${src}`);
    let trimPrev = false;
    trimNext = false;
    if (inner.startsWith("-") && WS.test(inner[1] ?? "")) {
      trimPrev = true;
      inner = inner.slice(1);
    }
    if (inner.endsWith("-") && WS.test(inner[inner.length - 2] ?? "")) {
      trimNext = true;
      inner = inner.slice(0, -1);
    }
    if (trimPrev) chunk = chunk.replace(/[ \t\r\n]+$/, "");
    out.push({ t: "text", text: chunk });
    // One space on each side, single spaces inside: the subset has one spelling per action.
    if (!/^ \S(?:.*\S)? $/.test(inner) || / {2}/.test(inner))
      throw new ChartRenderError(`${file}: action not in the subset: ${src}`);
    out.push({ t: "action", body: inner.slice(1, -1), src });
    i = close + 2;
  }
  return out.filter((t) => t.t !== "text" || t.text !== "");
}

/** Parse a template into the subset's tree; any action outside the subset is a refusal. */
export function parseTemplate(text: string, file: string): Node[] {
  const tokens = tokenize(text, file);
  let pos = 0;
  const scope: string[] = [];
  function block(ends: string[]): { nodes: Node[]; end: string } {
    const nodes: Node[] = [];
    while (pos < tokens.length) {
      const tok = tokens[pos++] as Token;
      if (tok.t === "text") {
        nodes.push({ t: "text", text: tok.text });
        continue;
      }
      const b = tok.body;
      if (b === "end" || b === "else") {
        if (!ends.includes(b)) throw new ChartRenderError(`${file}: unexpected ${tok.src}`);
        return { nodes, end: b };
      }
      let m = RE_IF.exec(b) ?? RE_IF_EQ.exec(b);
      if (m !== null) {
        const then = block(["else", "end"]);
        const els = then.end === "else" ? block(["end"]).nodes : [];
        const eq = m[2] === undefined ? {} : { eq: m[2] };
        nodes.push({ t: "if", path: (m[1] as string).split("."), ...eq, yes: then.nodes, no: els, src: tok.src });
        continue;
      }
      m = RE_RANGE.exec(b);
      if (m !== null) {
        const name = m[1] as string;
        if (scope.includes(name)) throw new ChartRenderError(`${file}: ${name} shadows an outer range in ${tok.src}`);
        scope.push(name);
        const body = block(["end"]);
        scope.pop();
        nodes.push({ t: "range", name, path: (m[2] as string).split("."), body: body.nodes, src: tok.src });
        continue;
      }
      nodes.push({ t: "print", ...printRef(b, tok.src), src: tok.src });
    }
    if (ends.length > 0) throw new ChartRenderError(`${file}: missing {{- end }}`);
    return { nodes, end: "" };
  }
  function printRef(b: string, src: string): { ref: Ref; pipe: Pipe } {
    if (b === ".Chart.Version") return { ref: { kind: "chartVersion" }, pipe: "none" };
    if (b === ".Release.Namespace") return { ref: { kind: "releaseNamespace" }, pipe: "none" };
    let m = RE_VALUES.exec(b);
    if (m !== null)
      return { ref: { kind: "values", path: (m[1] as string).split(".") }, pipe: (m[2] as Pipe | undefined) ?? "none" };
    m = RE_VAR.exec(b) ?? RE_VAR_FIELD.exec(b);
    if (m !== null) {
      const name = m[1] as string;
      if (!scope.includes(name)) throw new ChartRenderError(`${file}: ${name} used outside its range in ${src}`);
      return m[2] === undefined
        ? { ref: { kind: "var", name }, pipe: "none" }
        : { ref: { kind: "var", name, field: m[2] }, pipe: "quote" };
    }
    throw new ChartRenderError(`${file}: action not in the subset: ${src}`);
  }
  return block([]).nodes;
}

// ---- values ----

export type Schema = Record<string, unknown>;
const SCHEMA_KEYWORDS = new Set([
  "$schema",
  "$id",
  "title",
  "description",
  "type",
  "properties",
  "required",
  "additionalProperties",
  "patternProperties",
  "propertyNames",
  "pattern",
  "enum",
  "items",
  "minItems",
  "x-wardensec-source",
]);
const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/**
 * Check values against the chart's schema. Only the keywords the schema uses are understood, and a schema using any
 * other keyword is refused rather than half-checked. Returns paths and the rule broken, never the value.
 */
export function valuesIssues(schema: Schema, values: unknown): string[] {
  const out: string[] = [];
  const walk = (s: Schema, v: unknown, at: string): void => {
    for (const k of Object.keys(s)) if (!SCHEMA_KEYWORDS.has(k)) out.push(`${at}: schema keyword ${k} not understood`);
    const t = s.type;
    const ok =
      (t === "object" && isObject(v)) ||
      (t === "array" && Array.isArray(v)) ||
      (t === "string" && typeof v === "string") ||
      (t === "boolean" && typeof v === "boolean");
    if (!ok) {
      out.push(`${at}: not ${String(t)}`);
      return;
    }
    if (typeof v === "string") {
      if (typeof s.pattern === "string" && !new RegExp(s.pattern, "u").test(v)) out.push(`${at}: pattern`);
      if (Array.isArray(s.enum) && !s.enum.includes(v)) out.push(`${at}: enum`);
      // The accepted-gaps shape stays RE2-sized in the schema, so its per-item and item-count bounds live here:
      // at most 64 items, each at most 64 characters, 4159 characters in all, as the schema's first spelling held.
      if (at === "values.genesis.acceptedGaps" && v !== "") {
        const items = v.split(",");
        if (items.length > 64) out.push(`${at}: more than 64`);
        if (items.some((item) => item.length > 64)) out.push(`${at}: an item longer than 64`);
        if (v.length > 4159) out.push(`${at}: longer than 4159`);
      }
    } else if (Array.isArray(v)) {
      if (typeof s.minItems === "number" && v.length < s.minItems) out.push(`${at}: fewer than ${s.minItems}`);
      for (const [i, x] of v.entries()) walk(s.items as Schema, x, `${at}[${i}]`);
    } else if (isObject(v)) {
      const props = (s.properties ?? {}) as Record<string, Schema>;
      const pats = Object.entries((s.patternProperties ?? {}) as Record<string, Schema>);
      const names = (s.propertyNames as Schema | undefined)?.pattern;
      for (const r of (s.required ?? []) as string[]) if (!Object.hasOwn(v, r)) out.push(`${at}.${r}: missing`);
      for (const [k, x] of Object.entries(v)) {
        if (typeof names === "string" && !new RegExp(names, "u").test(k)) out.push(`${at}: a key fails propertyNames`);
        const p = Object.hasOwn(props, k) ? props[k] : pats.find(([re]) => new RegExp(re, "u").test(k))?.[1];
        if (p !== undefined) walk(p, x, `${at}.${k}`);
        else if (s.additionalProperties !== false) out.push(`${at}: additionalProperties must be false`);
        else out.push(`${at}.${/^[A-Za-z0-9_-]{1,64}$/.test(k) ? k : "<key>"}: not allowed`);
      }
    }
  };
  walk(schema, values, "values");
  return out;
}

/** Every `{sha16, data}` pair in the values must carry the digest of its own data. */
export function contentAddressIssues(values: unknown, at = "values"): string[] {
  if (!isObject(values)) return [];
  const keys = Object.keys(values).sort();
  if (keys.join(",") === "data,sha16" && isObject(values.data)) {
    let want: string | null = null;
    try {
      want = configSha16(values.data as Record<string, string>);
    } catch {
      // A data map that is not all strings fails the schema too; its address is refused rather than computed.
    }
    return want !== null && values.sha16 === want ? [] : [`${at}.sha16: not the digest of ${at}.data`];
  }
  return Object.entries(values).flatMap(([k, v]) => contentAddressIssues(v, `${at}.${k}`));
}

// ---- rendering ----

export type RenderContext = { values: unknown; chartVersion: string; namespace: string };

function lookup(values: unknown, path: string[], src: string, file: string): unknown {
  let v: unknown = values;
  for (const seg of path) {
    if (!isObject(v) || !Object.hasOwn(v, seg))
      throw new ChartRenderError(`${file}: not read: .Values.${path.join(".")}`);
    v = v[seg];
  }
  if (v === null || v === undefined)
    throw new ChartRenderError(`${file}: not read: .Values.${path.join(".")} in ${src}`);
  return v;
}

/** Go's truthiness: false, zero, the empty string and empty collections are false. */
function truthy(v: unknown): boolean {
  if (typeof v === "boolean") return v;
  if (typeof v === "number") return v !== 0;
  if (typeof v === "string") return v !== "";
  if (Array.isArray(v)) return v.length > 0;
  if (isObject(v)) return Object.keys(v).length > 0;
  return false;
}

/** A scalar as Go's fmt prints it; only strings and booleans, so the two renderers cannot disagree on a number. */
function scalar(v: unknown, what: string, file: string): string {
  if (typeof v === "string") return v;
  if (typeof v === "boolean") return v ? "true" : "false";
  throw new ChartRenderError(`${file}: ${what} is not a string or boolean`);
}

/** Helm's `quote` (Go `%q`) for printable ASCII; anything else is refused rather than escaped differently. */
export function goQuote(s: string): string {
  if (!/^[\x20-\x7e]*$/.test(s)) throw new ChartRenderError("quote: only printable ASCII is quoted");
  return `"${s.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;
}

/** Helm's `toJson` (Go `json.Marshal`): keys sorted, `<`, `>`, `&`, U+2028 and U+2029 escaped. */
export function goJson(v: unknown): string {
  const norm = (x: unknown): unknown => {
    if (x === null || typeof x === "string" || typeof x === "boolean") return x;
    if (typeof x === "number") {
      if (!Number.isSafeInteger(x)) throw new ChartRenderError("toJson: only safe integers");
      return x;
    }
    if (Array.isArray(x)) return x.map(norm);
    if (isObject(x)) {
      const o: Record<string, unknown> = {};
      for (const k of Object.keys(x).sort()) o[k] = norm(x[k]);
      return o;
    }
    throw new ChartRenderError("toJson: unsupported value");
  };
  return JSON.stringify(norm(v))
    .replaceAll("<", "\\u003c")
    .replaceAll(">", "\\u003e")
    .replaceAll("&", "\\u0026")
    .replaceAll(" ", "\\u2028")
    .replaceAll(" ", "\\u2029")
    .replaceAll("\\b", "\\u0008")
    .replaceAll("\\f", "\\u000c");
}

/** Render one parsed template. */
export function renderNodes(nodes: Node[], ctx: RenderContext, file: string): string {
  const vars = new Map<string, unknown>();
  const run = (ns: Node[]): string => {
    let out = "";
    for (const n of ns) {
      if (n.t === "text") out += n.text;
      else if (n.t === "if") out += run(test(n) ? n.yes : n.no);
      else if (n.t === "range") {
        const list = lookup(ctx.values, n.path, n.src, file);
        if (!Array.isArray(list)) throw new ChartRenderError(`${file}: .Values.${n.path.join(".")} is not a list`);
        for (const item of list) {
          vars.set(n.name, item);
          out += run(n.body);
        }
        vars.delete(n.name);
      } else out += print(n);
    }
    return out;
  };
  const test = (n: Extract<Node, { t: "if" }>): boolean => {
    const v = lookup(ctx.values, n.path, n.src, file);
    if (n.eq === undefined) return truthy(v);
    if (typeof v !== "string")
      throw new ChartRenderError(`${file}: .Values.${n.path.join(".")} is not a string in ${n.src}`);
    return v === n.eq;
  };
  const print = (n: Extract<Node, { t: "print" }>): string => {
    const r = n.ref;
    if (r.kind === "chartVersion") return ctx.chartVersion;
    if (r.kind === "releaseNamespace") return ctx.namespace;
    if (r.kind === "var") {
      let v = vars.get(r.name);
      if (r.field !== undefined) {
        if (!isObject(v) || !Object.hasOwn(v, r.field) || v[r.field] === null)
          throw new ChartRenderError(`${file}: not read: ${r.name}.${r.field}`);
        v = v[r.field];
        return goQuote(scalar(v, `${r.name}.${r.field}`, file));
      }
      return scalar(v, r.name, file);
    }
    const v = lookup(ctx.values, r.path, n.src, file);
    const name = `.Values.${r.path.join(".")}`;
    if (n.pipe === "toJson") return goJson(v);
    if (n.pipe === "quote") return goQuote(scalar(v, name, file));
    return scalar(v, name, file);
  };
  return run(nodes);
}

export type ChartFiles = { chartYaml: string; valuesYaml: string; schemaJson: string; templates: Map<string, string> };

export type Rendered = {
  /** Each manifest template's output, by file name (NOTES.txt excluded). */
  files: Map<string, string>;
  notes: string;
  /** Every non-empty document of every manifest, in file order. */
  objects: Record<string, unknown>[];
};

// ---- the YAML the templates render to ----

// A reader for the YAML subset the chart's templates render to, giving what the `yaml` package gives with its defaults
// (YAML 1.2, the core schema, unique keys) for that subset: block mappings and sequences (a sequence may sit at its
// key's indentation), flow mappings and sequences over any number of lines, plain, single- and double-quoted scalars,
// literal and folded block scalars with a chomping indicator, comments and `---` between documents.

const MAX_KEY_CHARS = 1024;

class YamlRefused extends Error {}

const refuse = (line: number, why: string): never => {
  throw new YamlRefused(`line ${line + 1}: ${why}`);
};

/** A plain scalar by the core schema, as the `yaml` package resolves it. */
function plainValue(s: string): unknown {
  if (/^(?:~|[Nn]ull|NULL)?$/.test(s)) return null;
  if (/^(?:[Tt]rue|TRUE)$/.test(s)) return true;
  if (/^(?:[Ff]alse|FALSE)$/.test(s)) return false;
  if (/^0o[0-7]+$/.test(s)) return Number.parseInt(s.slice(2), 8);
  if (/^[-+]?[0-9]+$/.test(s)) return Number.parseInt(s, 10);
  if (/^0x[0-9a-fA-F]+$/.test(s)) return Number.parseInt(s.slice(2), 16);
  if (/^[-+]?\.(?:inf|Inf|INF)$/.test(s))
    return s.startsWith("-") ? Number.NEGATIVE_INFINITY : Number.POSITIVE_INFINITY;
  if (/^\.(?:nan|NaN|NAN)$/.test(s)) return Number.NaN;
  if (/^[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)[eE][-+]?[0-9]+$/.test(s)) return Number.parseFloat(s);
  if (/^[-+]?(?:\.[0-9]+|[0-9]+\.[0-9]*)$/.test(s)) return Number.parseFloat(s);
  return s;
}

const DQ_ESCAPES: Readonly<Record<string, string>> = {
  "0": "\0",
  a: "\x07",
  b: "\b",
  t: "\t",
  "\t": "\t",
  n: "\n",
  v: "\v",
  f: "\f",
  r: "\r",
  e: "\x1b",
  " ": " ",
  '"': '"',
  "/": "/",
  "\\": "\\",
  N: "\x85",
  _: "\xa0",
  L: " ",
  P: " ",
};
const HEX_ESCAPES: Readonly<Record<string, number>> = { x: 2, u: 4, U: 8 };

class YamlDoc {
  private readonly starts: number[] = [];
  /** The line the block reader is on, and the column a `- ` item's content starts at on that line, if any. */
  private i = 0;
  private virtualCol: number | null = null;

  constructor(
    private readonly text: string,
    private readonly lineBase: number,
  ) {
    let at = 0;
    for (;;) {
      this.starts.push(at);
      const nl = text.indexOf("\n", at);
      if (nl === -1) break;
      at = nl + 1;
    }
  }

  private get lines(): number {
    return this.starts.length;
  }
  private lineEnd(i: number): number {
    const next = this.starts[i + 1];
    return next === undefined ? this.text.length : next - 1;
  }
  private lineOf(off: number): number {
    let lo = 0;
    let hi = this.lines - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if ((this.starts[mid] as number) <= off) lo = mid;
      else hi = mid - 1;
    }
    return lo;
  }
  private fail(i: number, why: string): never {
    return refuse(this.lineBase + i, why);
  }
  /** The column the line's content starts at; tabs may not indent. */
  private indent(i: number): number {
    if (i === this.i && this.virtualCol !== null) return this.virtualCol;
    const s = this.starts[i] as number;
    let c = 0;
    while (this.text[s + c] === " ") c++;
    if (this.text[s + c] === "\t" && this.restBlank(s + c, i) === false) this.fail(i, "a tab indents a line");
    return c;
  }
  private contentAt(i: number): number {
    return (this.starts[i] as number) + this.indent(i);
  }
  /** True when nothing but white space and a comment follows `off` on line i. */
  private restBlank(off: number, i: number): boolean {
    const end = this.lineEnd(i);
    let p = off;
    while (p < end && (this.text[p] === " " || this.text[p] === "\t")) p++;
    if (p === end) return true;
    return this.text[p] === "#" && (p === this.starts[i] || /[ \t]/.test(this.text[p - 1] as string));
  }
  private blank(i: number): boolean {
    if (i === this.i && this.virtualCol !== null) return this.restBlank(this.contentAt(i), i);
    return this.restBlank(this.starts[i] as number, i);
  }
  private advance(): void {
    this.i++;
    this.virtualCol = null;
  }
  private skipBlank(): void {
    while (this.i < this.lines && this.blank(this.i)) this.advance();
  }
  private dashAt(off: number): boolean {
    return this.text[off] === "-" && (off + 1 >= this.text.length || /[ \t\n]/.test(this.text[off + 1] as string));
  }

  /** The whole document: its one node (null when it holds only comments), and nothing after it. */
  root(): unknown {
    const v = this.node(0);
    this.skipBlank();
    if (this.i < this.lines) this.fail(this.i, "content after the document's node");
    return v;
  }

  /** The block node on the next content line, if it is indented at least `min`; else null (an empty node). */
  private node(min: number): unknown {
    this.skipBlank();
    if (this.i >= this.lines || this.indent(this.i) < min) return null;
    const n = this.indent(this.i);
    const at = this.contentAt(this.i);
    if (this.dashAt(at)) return this.sequence(n);
    if (this.mapKeyAt(at, this.i) !== null) return this.mapping(n);
    return this.inline(at, min - 1);
  }

  private sequence(n: number): unknown[] {
    const out: unknown[] = [];
    for (;;) {
      this.skipBlank();
      if (this.i >= this.lines || this.indent(this.i) < n) break;
      if (this.indent(this.i) > n) this.fail(this.i, "a line is indented more than its sequence");
      const at = this.contentAt(this.i);
      if (!this.dashAt(at)) break;
      let p = at + 1;
      while (this.text[p] === " ") p++;
      if (this.text[p] === "\t") this.fail(this.i, "a tab follows a sequence indicator");
      if (this.restBlank(p, this.i)) {
        this.advance();
        out.push(this.node(n + 1));
      } else {
        this.virtualCol = p - (this.starts[this.i] as number);
        out.push(this.node(n + 1));
      }
    }
    return out;
  }

  /** The key of a block mapping entry at `off`, and where its value starts; null when the line is no entry. */
  private mapKeyAt(off: number, i: number): { key: string; after: number } | null {
    const end = this.lineEnd(i);
    const c = this.text[off] as string;
    if (c === "?") this.fail(i, "a complex key");
    let key: string;
    let p: number;
    if (c === '"' || c === "'") {
      const q = c === '"' ? this.doubleQuoted(off, -1, true) : this.singleQuoted(off, -1, true);
      if (q === null) return null;
      p = q.end;
      while (p < end && this.text[p] === " ") p++;
      if (this.text[p] !== ":" || (p + 1 < end && !/[ \t]/.test(this.text[p + 1] as string))) return null;
      key = q.value;
    } else {
      if (c === "[" || c === "{" || /[,\]}#&*!|>%@`]/.test(c)) return null;
      p = off;
      for (;;) {
        if (p >= end) return null;
        const ch = this.text[p] as string;
        if (ch === "#" && /[ \t]/.test(this.text[p - 1] as string)) return null;
        if (ch === ":" && (p + 1 >= end || /[ \t]/.test(this.text[p + 1] as string))) break;
        p++;
      }
      const raw = this.text.slice(off, p).replace(/[ \t]+$/, "");
      const v = plainValue(raw);
      if (v === null) this.fail(i, "a null key");
      key = String(v);
    }
    if (p - off > MAX_KEY_CHARS) this.fail(i, "an implicit key over 1024 characters");
    return { key, after: p + 1 };
  }

  private mapping(n: number): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (;;) {
      this.skipBlank();
      if (this.i >= this.lines || this.indent(this.i) < n) break;
      if (this.indent(this.i) > n) this.fail(this.i, "a line is indented more than its mapping");
      const at = this.contentAt(this.i);
      if (this.dashAt(at)) break;
      const entry = this.mapKeyAt(at, this.i);
      if (entry === null) this.fail(this.i, "a line in a mapping is not a key and value");
      const { key, after } = entry as { key: string; after: number };
      if (Object.hasOwn(out, key)) this.fail(this.i, "a duplicate key");
      if (key === "__proto__") this.fail(this.i, "a reserved key");
      let p = after;
      while (this.text[p] === " " || this.text[p] === "\t") p++;
      let value: unknown;
      if (this.restBlank(after, this.i)) {
        this.advance();
        this.skipBlank();
        const compact = this.i < this.lines && this.indent(this.i) === n && this.dashAt(this.contentAt(this.i));
        value = compact ? this.sequence(n) : this.node(n + 1);
      } else value = this.inline(p, n);
      out[key] = value;
    }
    return out;
  }

  /** A node that starts at `off` on the current line; `parent` is the indentation its lines must exceed. */
  private inline(off: number, parent: number): unknown {
    const c = this.text[off] as string;
    if (c === "|" || c === ">") return this.blockScalar(off, parent);
    if (/[&*!%@`]/.test(c)) this.fail(this.i, "an anchor, alias, tag or reserved indicator");
    let value: unknown;
    let end: number;
    if (c === "[" || c === "{") [value, end] = this.flow(off, parent);
    else if (c === '"' || c === "'") {
      const q = (c === '"' ? this.doubleQuoted(off, parent, false) : this.singleQuoted(off, parent, false)) as {
        value: string;
        end: number;
      };
      value = q.value;
      end = q.end;
    } else {
      if (/[,\]}#|>?:-]/.test(c) && !(/[?:-]/.test(c) && !/[ \t\n]/.test(this.text[off + 1] ?? "\n")))
        this.fail(this.i, "a plain scalar starts with an indicator");
      const lineEnd = this.lineEnd(this.i);
      let p = off;
      while (p < lineEnd) {
        const ch = this.text[p] as string;
        if (ch === "#" && /[ \t]/.test(this.text[p - 1] as string)) break;
        if (ch === ":" && (p + 1 >= lineEnd || /[ \t]/.test(this.text[p + 1] as string)))
          this.fail(this.i, "a mapping inside a scalar's line");
        p++;
      }
      value = plainValue(this.text.slice(off, p).replace(/[ \t]+$/, ""));
      end = p;
    }
    const line = this.lineOf(end);
    if (!this.restBlank(end, line)) this.fail(line, "text after a node");
    this.i = line;
    this.advance();
    return value;
  }

  private blockScalar(off: number, parent: number): string {
    const headLine = this.i;
    const head = /^([|>])([-+]?)(?=[ \t]|$)/.exec(this.text.slice(off, this.lineEnd(headLine)));
    if (head === null) this.fail(headLine, "a block scalar header outside the subset");
    const [, style, chomp] = head as RegExpExecArray;
    if (!this.restBlank(off + (head as RegExpExecArray)[0].length, headLine))
      this.fail(headLine, "text after a header");
    this.advance();
    // Content lines: every line indented at least the first content line's indentation, and blank lines between.
    const lines: string[] = [];
    let indent = -1;
    let leading = 0;
    while (this.i < this.lines) {
      const s = this.starts[this.i] as number;
      const raw = this.text.slice(s, this.lineEnd(this.i));
      let sp = 0;
      while (raw[sp] === " ") sp++;
      if (sp === raw.length) {
        if (indent !== -1 && sp > indent) lines.push(raw.slice(indent));
        else lines.push("");
        if (indent === -1) leading = Math.max(leading, sp);
        this.advance();
        continue;
      }
      if (indent === -1) {
        if (sp <= parent) break;
        if (raw[sp] === "\t") this.fail(this.i, "a tab indents a line");
        if (leading > sp) this.fail(this.i, "a leading blank line is indented more than the text");
        indent = sp;
      }
      if (sp < indent) break;
      lines.push(raw.slice(indent));
      this.advance();
    }
    // Trailing blank lines belong to the chomping, not the text.
    let last = lines.length;
    while (last > 0 && lines[last - 1] === "") last--;
    const trailing = lines.length - last;
    let out = "";
    let seen = false;
    let empties = 0;
    let moreIndented = false;
    for (const l of lines.slice(0, last)) {
      if (l === "") {
        empties++;
        continue;
      }
      if (style === "|") out += "\n".repeat(seen ? 1 + empties : empties);
      else if (l[0] === " " || l[0] === "\t") {
        moreIndented = true;
        out += "\n".repeat(seen ? 1 + empties : empties);
      } else if (moreIndented) {
        moreIndented = false;
        out += "\n".repeat(empties + 1);
      } else if (empties === 0) {
        if (seen) out += " ";
      } else out += "\n".repeat(empties);
      out += l;
      seen = true;
      empties = 0;
    }
    if (chomp === "+") out += "\n".repeat(seen ? 1 + empties + trailing : empties + trailing);
    else if (chomp === "" && seen) out += "\n";
    return out;
  }

  /** Skip white space, line breaks and comments inside a flow collection; continuation lines must exceed `parent`. */
  private flowSpace(off: number, parent: number): number {
    let p = off;
    for (;;) {
      const ch = this.text[p];
      if (ch === " " || ch === "\t") p++;
      else if (ch === "#" && (p === 0 || /[ \t\n]/.test(this.text[p - 1] as string))) {
        while (p < this.text.length && this.text[p] !== "\n") p++;
      } else if (ch === "\n") {
        p++;
        let sp = 0;
        while (this.text[p + sp] === " ") sp++;
        const line = this.lineOf(p);
        if (!this.restBlank(p, line) && sp <= parent)
          this.fail(line, "a flow collection's line is not indented enough");
      } else return p;
      if (p >= this.text.length) this.fail(this.lineOf(this.text.length), "an unclosed flow collection");
    }
  }

  private flow(off: number, parent: number): [unknown, number] {
    const open = this.text[off];
    const close = open === "[" ? "]" : "}";
    const seq: unknown[] = [];
    const map: Record<string, unknown> = {};
    let p = off + 1;
    for (;;) {
      p = this.flowSpace(p, parent);
      if (this.text[p] === close) return [open === "[" ? seq : map, p + 1];
      if (open === "[") {
        const [v, e] = this.flowNode(p, parent);
        seq.push(v);
        p = this.flowSpace(e, parent);
        if (this.text[p] === ":") this.fail(this.lineOf(p), "a pair inside a flow sequence");
      } else {
        const c = this.text[p] as string;
        let key: string;
        if (c === '"' || c === "'") {
          const q = c === '"' ? this.doubleQuoted(p, parent, false) : this.singleQuoted(p, parent, false);
          key = (q as { value: string }).value;
          p = this.flowSpace((q as { end: number }).end, parent);
        } else {
          if (/[[{,\]}#&*!|>%@`'"]/.test(c)) this.fail(this.lineOf(p), "a flow key outside the subset");
          const [raw, e] = this.flowPlain(p);
          const v = plainValue(raw);
          if (v === null) this.fail(this.lineOf(p), "a null key");
          key = String(v);
          p = this.flowSpace(e, parent);
        }
        if (this.text[p] !== ":") this.fail(this.lineOf(p), "a flow mapping entry without a value");
        if (Object.hasOwn(map, key)) this.fail(this.lineOf(p), "a duplicate key");
        if (key === "__proto__") this.fail(this.lineOf(p), "a reserved key");
        p = this.flowSpace(p + 1, parent);
        if (this.text[p] === "," || this.text[p] === "}") map[key] = null;
        else {
          const [v, e] = this.flowNode(p, parent);
          map[key] = v;
          p = this.flowSpace(e, parent);
        }
      }
      if (this.text[p] === ",") p++;
      else if (this.text[p] !== close) this.fail(this.lineOf(p), "a flow collection's entries are not separated");
    }
  }

  private flowNode(off: number, parent: number): [unknown, number] {
    const c = this.text[off] as string;
    if (c === "[" || c === "{") return this.flow(off, parent);
    if (c === '"' || c === "'") {
      const q = (c === '"' ? this.doubleQuoted(off, parent, false) : this.singleQuoted(off, parent, false)) as {
        value: string;
        end: number;
      };
      return [q.value, q.end];
    }
    if (/[,\]}#&*!|>%@`]/.test(c) || (/[?:-]/.test(c) && /[ \t\n,[\]{}]/.test(this.text[off + 1] ?? "\n")))
      this.fail(this.lineOf(off), "a flow scalar outside the subset");
    const [raw, e] = this.flowPlain(off);
    return [plainValue(raw), e];
  }

  /** A plain scalar inside a flow collection, on one line. */
  private flowPlain(off: number): [string, number] {
    let p = off;
    while (p < this.text.length) {
      const ch = this.text[p] as string;
      if (ch === "\n" || /[,[\]{}]/.test(ch)) break;
      if (ch === "#" && /[ \t]/.test(this.text[p - 1] as string)) break;
      if (ch === ":" && /[ \t\n,[\]{}]/.test(this.text[p + 1] ?? "\n")) break;
      p++;
    }
    const raw = this.text.slice(off, p).replace(/[ \t]+$/, "");
    if (raw === "") this.fail(this.lineOf(off), "an empty flow scalar");
    const q = this.flowSpace(p, -1);
    if (this.text[p] === "\n" && !/[,\]}:]/.test(this.text[q] ?? ""))
      this.fail(this.lineOf(q), "a plain scalar over lines");
    return [raw, p];
  }

  /** Fold a quoted scalar's line break at `p` (the `\n`): a space, or one newline per blank line that follows. */
  private fold(p: number, parent: number): { add: string; next: number } {
    let q = p + 1;
    let blanks = 0;
    for (;;) {
      const s = q;
      while (this.text[q] === " " || this.text[q] === "\t") q++;
      if (this.text[q] === "\n") {
        blanks++;
        q++;
        continue;
      }
      if (q >= this.text.length) this.fail(this.lineOf(q), "an unclosed quoted scalar");
      let sp = 0;
      while (this.text[s + sp] === " ") sp++;
      if (sp <= parent) this.fail(this.lineOf(q), "a quoted scalar's line is not indented enough");
      return { add: blanks === 0 ? " " : "\n".repeat(blanks), next: q };
    }
  }

  private doubleQuoted(off: number, parent: number, oneLine: boolean): { value: string; end: number } | null {
    let out = "";
    let p = off + 1;
    for (;;) {
      if (p >= this.text.length) this.fail(this.lineOf(off), "an unclosed quoted scalar");
      const ch = this.text[p] as string;
      if (ch === '"') return { value: out, end: p + 1 };
      if (ch === "\\") {
        const e = this.text[p + 1] as string;
        if (e === "\n") {
          if (oneLine) return null;
          p += 2;
          while (this.text[p] === " " || this.text[p] === "\t") p++;
          continue;
        }
        const simple = DQ_ESCAPES[e];
        if (simple !== undefined) {
          out += simple;
          p += 2;
          continue;
        }
        const width = HEX_ESCAPES[e];
        const hex = width === undefined ? "" : this.text.slice(p + 2, p + 2 + width);
        if (width === undefined || !new RegExp(`^[0-9a-fA-F]{${width}}$`).test(hex))
          this.fail(this.lineOf(p), "an escape outside YAML's set");
        const cp = Number.parseInt(hex, 16);
        if (cp > 0x10ffff) this.fail(this.lineOf(p), "an escape outside YAML's set");
        out += String.fromCodePoint(cp);
        p += 2 + (width as number);
        continue;
      }
      if (ch === "\n") {
        if (oneLine) return null;
        out = out.replace(/[ \t]+$/, "");
        const f = this.fold(p, parent);
        out += f.add;
        p = f.next;
        continue;
      }
      out += ch;
      p++;
    }
  }

  private singleQuoted(off: number, parent: number, oneLine: boolean): { value: string; end: number } | null {
    let out = "";
    let p = off + 1;
    for (;;) {
      if (p >= this.text.length) this.fail(this.lineOf(off), "an unclosed quoted scalar");
      const ch = this.text[p] as string;
      if (ch === "'") {
        if (this.text[p + 1] === "'") {
          out += "'";
          p += 2;
          continue;
        }
        return { value: out, end: p + 1 };
      }
      if (ch === "\n") {
        if (oneLine) return null;
        out = out.replace(/[ \t]+$/, "");
        const f = this.fold(p, parent);
        out += f.add;
        p = f.next;
        continue;
      }
      out += ch;
      p++;
    }
  }
}

/**
 * Every document of a YAML stream as plain data, empty documents as null, in order; documents are separated by a `---`
 * line. Refuses (ChartRenderError naming the line) anything outside the subset described above.
 */
export function yamlDocuments(text: string, file: string): unknown[] {
  try {
    if (/[\r﻿]/.test(text)) refuse(0, "a carriage return or byte order mark");
    const out: unknown[] = [];
    const lines = text.split("\n");
    let start = 0;
    const flush = (end: number) => {
      out.push(new YamlDoc(lines.slice(start, end).join("\n"), start).root());
    };
    for (const [i, l] of lines.entries()) {
      if (/^(?:%|\.\.\.(?:[ \t]|$))/.test(l)) refuse(i, "a directive or document end marker");
      if (/^---(?:[ \t]|$)/.test(l)) {
        if (!/^---[ \t]*(?:#.*)?$/.test(l)) refuse(i, "content on a document marker");
        if (i > start || out.length > 0) flush(i);
        start = i + 1;
      }
    }
    flush(text.endsWith("\n") ? lines.length - 1 : lines.length);
    return out;
  } catch (e) {
    if (e instanceof YamlRefused)
      throw new ChartRenderError(`${file}: rendered YAML outside the subset (${e.message})`);
    throw e;
  }
}

/** Chart.yaml's version. */
export function chartVersionOf(chartYaml: string): string {
  const [meta] = yamlDocuments(chartYaml, "Chart.yaml");
  if (!isObject(meta) || typeof meta.version !== "string") throw new ChartRenderError("Chart.yaml: no version");
  return meta.version;
}

/**
 * Render the chart with `values`, as render.ts `renderChart` does, without a package: the gate's complete values (no
 * merge with values.yaml), refused when they fail the schema or a content address.
 */
export function renderChartLite(chart: ChartFiles, values: unknown, namespace = "wardensec"): Rendered {
  const schema = JSON.parse(chart.schemaJson) as Schema;
  const issues = [...valuesIssues(schema, values), ...contentAddressIssues(values)];
  if (issues.length > 0) throw new ChartRenderError(`values refused: ${issues.join("; ")}`);
  const ctx: RenderContext = { values, chartVersion: chartVersionOf(chart.chartYaml), namespace };
  const files = new Map<string, string>();
  let notes = "";
  const objects: Record<string, unknown>[] = [];
  for (const [name, text] of chart.templates) {
    const out = renderNodes(parseTemplate(text, name), ctx, name);
    if (name === "NOTES.txt") {
      notes = out;
      continue;
    }
    files.set(name, out);
    for (const js of yamlDocuments(out, name)) {
      if (js === null) continue;
      if (!isObject(js)) throw new ChartRenderError(`${name}: a rendered document is not a mapping`);
      objects.push(js);
    }
  }
  return { files, notes, objects };
}
