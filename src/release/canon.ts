// The canonical form of a release template: the template parsed by a strict YAML subset and re-serialised as RFC 8785
// JSON.

export type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

export class CanonError extends Error {
  constructor(
    readonly code: "CANON_YAML" | "CANON_AMBIGUOUS" | "CANON_DUPLICATE_KEY" | "CANON_REFUSED_CONSTRUCT" | "CANON_TAG",
    readonly line: number,
  ) {
    // The message carries the code and a line number only; never template text.
    super(`${code} at line ${line}`);
    this.name = "CanonError";
  }
}

export const MAX_TEMPLATE_BYTES = 1024 * 1024;
const MAX_DEPTH = 64;

const FN_TAGS = new Set([
  "And",
  "Base64",
  "Cidr",
  "Equals",
  "FindInMap",
  "GetAZs",
  "If",
  "ImportValue",
  "Join",
  "Length",
  "Not",
  "Or",
  "Select",
  "Split",
  "Sub",
  "ToJsonString",
  "Transform",
]);

const isAmbiguous = (s: string): boolean =>
  /^(y|n|yes|no|on|off)$/i.test(s) ||
  s === "=" ||
  s === "<<" ||
  /^[-+]?0[0-9_]+$/.test(s) ||
  /^[-+]?0[obx]/i.test(s) ||
  (/^[-+]?[0-9][0-9_]*(\.[0-9_]*)?([eE][-+]?[0-9]+)?$/.test(s) && s.includes("_")) ||
  /^[-+]?[0-9][0-9_]*(:[0-5]?[0-9])+(\.[0-9_]*)?$/.test(s) ||
  /^[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}/.test(s) ||
  /^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)[eE][-+]?[0-9]+$/.test(s) ||
  /^[-+]?\.(inf|nan)$/i.test(s) ||
  /^[-+]?[0-9]+\.$/.test(s) ||
  /^[-+]?\.[0-9]+$/.test(s);

/** A plain scalar resolved by the YAML 1.2 core schema, after refusing every 1.1/1.2 ambiguity. */
function resolvePlain(s: string, ambiguous: () => never): Json {
  if (isAmbiguous(s)) ambiguous();
  if (s === "" || s === "~" || /^(null|Null|NULL)$/.test(s)) return null;
  if (/^(true|True|TRUE)$/.test(s)) return true;
  if (/^(false|False|FALSE)$/.test(s)) return false;
  if (/^[-+]?(0|[1-9][0-9]*)$/.test(s) || /^[-+]?(0|[1-9][0-9]*)\.[0-9]+$/.test(s)) {
    const n = Number(s);
    if (!Number.isFinite(n) || (Number.isInteger(n) && !Number.isSafeInteger(n))) {
      ambiguous();
    }
    return n;
  }
  return s;
}

class Parser {
  private pos = 0;
  private depth = 0;
  constructor(private readonly src: string) {}

  // Count collections and intrinsic tags together, including transitions between block and flow syntax.
  private nested(read: () => Json): Json {
    if (this.depth >= MAX_DEPTH) this.fail();
    this.depth++;
    try {
      return read();
    } finally {
      this.depth--;
    }
  }

  // Key lookahead can backtrack. Keep the last line start so diagnostics do not rescan each template prefix.
  private lineStart = 0;
  private line = 1;
  private lineNo(at: number): number {
    if (at < this.lineStart) {
      this.lineStart = 0;
      this.line = 1;
    }
    for (let nl = this.src.indexOf("\n", this.lineStart); nl >= 0 && nl < at; nl = this.src.indexOf("\n", nl + 1)) {
      this.lineStart = nl + 1;
      this.line++;
    }
    return this.line;
  }
  private fail(code: CanonError["code"] = "CANON_YAML", at = this.pos): never {
    throw new CanonError(code, this.lineNo(at));
  }
  private char(at = this.pos): string {
    return this.src[at] ?? "";
  }
  private col(at = this.pos): number {
    return at - (this.src.lastIndexOf("\n", at - 1) + 1);
  }
  private eol(at = this.pos): boolean {
    return at >= this.src.length || this.src[at] === "\n";
  }
  private skipSpaces(): void {
    while (this.char() === " ") this.pos++;
  }
  /** After a value on a line: spaces, an optional comment, then the end of the line (not consumed). */
  private endOfLine(): void {
    this.skipSpaces();
    if (this.char() === "#") {
      if (this.col() !== 0 && this.src[this.pos - 1] !== " ") this.fail();
      while (!this.eol()) this.pos++;
    }
    if (!this.eol()) this.fail();
  }
  /** Moves to the first character of the next line holding content; returns its indent, or -1 at the end. */
  private nextContentLine(): number {
    while (this.pos < this.src.length) {
      if (this.char() === "\n") this.pos++;
      const start = this.pos;
      while (this.char() === " ") this.pos++;
      if (this.char() === "\t") this.fail();
      if (this.eol() || this.char() === "#") {
        while (!this.eol()) this.pos++;
        if (this.pos >= this.src.length) return -1;
        continue;
      }
      return this.pos - start;
    }
    return -1;
  }
  /** The indent of the next content line, without moving. */
  private peekIndent(): number {
    const save = this.pos;
    if (!this.eol()) {
      while (!this.eol()) this.pos++;
    }
    const n = this.nextContentLine();
    this.pos = save;
    return n;
  }

  document(): Json {
    const n = this.nextContentLine();
    if (n !== 0) this.fail();
    if (this.src.startsWith("---", this.pos) || this.char() === "%") this.fail("CANON_REFUSED_CONSTRUCT");
    const out = this.node(0, -1);
    if (this.nextContentLine() !== -1) this.fail();
    return out;
  }

  private isSeqStart(at = this.pos): boolean {
    return this.src[at] === "-" && (this.eol(at + 1) || this.src[at + 1] === " ");
  }

  /** Is the text at the cursor a `key:` on this line? */
  private isKey(): boolean {
    const save = this.pos;
    try {
      this.keyRaw();
      return this.char() === ":" && (this.eol(this.pos + 1) || this.src[this.pos + 1] === " ");
    } catch {
      return false;
    } finally {
      this.pos = save;
    }
  }

  private node(c: number, parent: number): Json {
    if (this.isSeqStart()) return this.nested(() => this.seq(c));
    if (this.char() === "?") this.fail("CANON_REFUSED_CONSTRUCT");
    if (this.isKey()) return this.nested(() => this.map(c));
    return this.inline(parent);
  }

  private seq(n: number): Json[] {
    const out: Json[] = [];
    for (;;) {
      if (!this.isSeqStart()) this.fail();
      this.pos++;
      this.skipSpaces();
      if (this.eol() || this.char() === "#") {
        out.push(this.blockAfter(n, false));
      } else {
        out.push(this.node(this.col(), n));
      }
      const next = this.peekIndent();
      if (next < n) return out;
      if (next > n) this.fail();
      const save = this.pos;
      this.nextContentLine();
      if (!this.isSeqStart()) {
        this.pos = save;
        return out;
      }
    }
  }

  private map(n: number): { [k: string]: Json } {
    const out: { [k: string]: Json } = Object.create(null);
    for (;;) {
      const at = this.pos;
      const k = this.key();
      if (this.char() !== ":") this.fail();
      this.pos++;
      if (k === "<<") this.fail("CANON_REFUSED_CONSTRUCT", at);
      if (Object.hasOwn(out, k)) this.fail("CANON_DUPLICATE_KEY", at);
      out[k] = this.valueAfterIndicator(n);
      const next = this.peekIndent();
      if (next < n) return out;
      if (next > n) this.fail();
      const save = this.pos;
      this.nextContentLine();
      if (this.isSeqStart()) {
        this.pos = save;
        return out;
      }
    }
  }

  /** A mapping key on one line: plain or quoted, resolved to its JSON key string. */
  private key(): string {
    const start = this.pos;
    const k = this.keyRaw();
    if (k.quoted) return k.text;
    if (k.text === "<<") this.fail("CANON_REFUSED_CONSTRUCT", start);
    const v = resolvePlain(k.text, () => this.fail("CANON_AMBIGUOUS", start));
    return v === null ? "null" : String(v);
  }

  /** The key's text, read by syntax alone, so a key line is recognised before its value is judged. */
  private keyRaw(): { text: string; quoted: boolean } {
    const c = this.char();
    if (c === "&" || c === "*" || c === "!" || c === "?") this.fail("CANON_REFUSED_CONSTRUCT");
    if (c === '"' || c === "'") {
      const s = this.quoted();
      this.skipSpaces();
      return { text: s, quoted: true };
    }
    const start = this.pos;
    while (!this.eol()) {
      if (this.char() === ":" && (this.eol(this.pos + 1) || this.src[this.pos + 1] === " ")) break;
      if (this.char() === "#" && this.src[this.pos - 1] === " ") this.fail();
      this.pos++;
    }
    const raw = this.src.slice(start, this.pos).trimEnd();
    if (raw === "" || /^[-?:,[\]{}#&*!|>'"%@`]/.test(raw)) {
      if (raw === "<<") return { text: raw, quoted: false };
      this.fail();
    }
    return { text: raw, quoted: false };
  }

  /** After `key:` or `- `: an inline value, a block scalar, or a block node on the lines below. */
  private valueAfterIndicator(n: number): Json {
    this.skipSpaces();
    if (this.eol() || this.char() === "#") return this.blockAfter(n, true);
    return this.inline(n);
  }

  /** The node on the lines below a line that ended after an indicator, or null when there is none. */
  private blockAfter(n: number, mapValue: boolean): Json {
    this.endOfLine();
    const m = this.peekIndent();
    if (m > n) {
      this.nextContentLine();
      return this.node(m, n);
    }
    if (mapValue && m === n) {
      const save = this.pos;
      this.nextContentLine();
      if (this.isSeqStart()) return this.nested(() => this.seq(n));
      this.pos = save;
    }
    return null;
  }

  private inline(parent: number): Json {
    const c = this.char();
    if (c === "&" || c === "*") this.fail("CANON_REFUSED_CONSTRUCT");
    if (c === "!") {
      const tag = this.tag();
      this.skipSpaces();
      const inner = this.nested(() =>
        this.eol() || this.char() === "#" ? this.blockAfter(parent, true) : this.inline(parent),
      );
      return longForm(tag, inner, () => this.fail("CANON_TAG"));
    }
    if (c === "|" || c === ">") return this.blockScalar(parent);
    if (c === "[" || c === "{") {
      const v = this.nested(() => this.flow(parent));
      this.endOfLine();
      return v;
    }
    if (c === '"' || c === "'") {
      const s = this.quoted();
      this.endOfLine();
      return s;
    }
    return this.plainBlock(parent);
  }

  private tag(): string {
    const start = this.pos;
    this.pos++;
    while (/[A-Za-z0-9:]/.test(this.char())) this.pos++;
    const name = this.src.slice(start + 1, this.pos);
    if (this.char() !== " " && !this.eol()) this.fail("CANON_TAG", start);
    if (name !== "Ref" && name !== "Condition" && name !== "GetAtt" && !FN_TAGS.has(name))
      this.fail("CANON_TAG", start);
    return name;
  }

  private plainBlock(parent: number): Json {
    const start = this.pos;
    const first = this.plainLine(false);
    if (/^[-?:,[\]{}#&*!|>'"%@`]/.test(first) && !/^[-?:][^ ]/.test(first)) this.fail();
    let text = first;
    let breaks = 0;
    // Continuation lines, indented past the parent, fold into one scalar.
    for (;;) {
      const save = this.pos;
      if (this.eol() && this.pos < this.src.length) this.pos++;
      else break;
      const lineStart = this.pos;
      while (this.char() === " ") this.pos++;
      if (this.eol()) {
        breaks++;
        continue;
      }
      if (this.pos - lineStart <= parent || this.char() === "#" || this.isSeqStart() || this.isKey()) {
        this.pos = save;
        break;
      }
      const more = this.plainLine(false);
      text += breaks === 0 ? ` ${more}` : "\n".repeat(breaks) + more;
      breaks = 0;
    }
    if (text !== first) {
      // A folded plain scalar is always a string; refuse it if it would resolve to anything else.
      return text;
    }
    return resolvePlain(first, () => this.fail("CANON_AMBIGUOUS", start));
  }

  /** One line of a plain scalar: up to ` #`, `: ` or the line end; trailing spaces trimmed. */
  private plainLine(flow: boolean): string {
    const start = this.pos;
    while (!this.eol()) {
      const c = this.char();
      if (c === "#" && this.src[this.pos - 1] === " ") break;
      if (c === ":" && (this.eol(this.pos + 1) || this.src[this.pos + 1] === " ")) {
        if (flow) break;
        this.fail();
      }
      if (flow && (c === "," || c === "[" || c === "]" || c === "{" || c === "}")) break;
      if (c === "\t") this.fail();
      this.pos++;
    }
    const s = this.src.slice(start, this.pos).trimEnd();
    if (!flow) this.endOfLine();
    return s;
  }

  private quoted(): string {
    const q = this.char();
    const start = this.pos;
    this.pos++;
    let out = "";
    for (;;) {
      if (this.eol()) this.fail("CANON_REFUSED_CONSTRUCT", start);
      const c = this.char();
      if (q === "'") {
        if (c === "'") {
          if (this.char(this.pos + 1) === "'") {
            out += "'";
            this.pos += 2;
            continue;
          }
          this.pos++;
          return out;
        }
        out += c;
        this.pos++;
        continue;
      }
      if (c === '"') {
        this.pos++;
        return out;
      }
      if (c !== "\\") {
        out += c;
        this.pos++;
        continue;
      }
      const e = this.char(this.pos + 1);
      const simple: Record<string, string> = {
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
        N: "\u0085",
        _: " ",
        L: " ",
        P: " ",
      };
      const s = simple[e];
      if (s !== undefined) {
        out += s;
        this.pos += 2;
        continue;
      }
      const width = e === "x" ? 2 : e === "u" ? 4 : e === "U" ? 8 : 0;
      const hex = this.src.slice(this.pos + 2, this.pos + 2 + width);
      if (width === 0 || !new RegExp(`^[0-9a-fA-F]{${width}}$`).test(hex)) this.fail();
      const cp = Number.parseInt(hex, 16);
      if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) this.fail();
      out += String.fromCodePoint(cp);
      this.pos += 2 + width;
    }
  }

  private blockScalar(parent: number): string {
    const folded = this.char() === ">";
    this.pos++;
    let chomp: "clip" | "strip" | "keep" = "clip";
    let explicit = 0;
    for (let k = 0; k < 2; k++) {
      const c = this.char();
      if ((c === "-" || c === "+") && chomp === "clip") {
        chomp = c === "-" ? "strip" : "keep";
        this.pos++;
      } else if (/[1-9]/.test(c) && explicit === 0) {
        explicit = Number(c);
        this.pos++;
      }
    }
    this.endOfLine();
    const base = parent < 0 ? 0 : parent;
    let indent = explicit > 0 ? base + explicit : 0;
    const lines: string[] = [];
    let end = this.pos;
    let cursor = this.pos;
    while (cursor < this.src.length) {
      const lineStart = cursor + 1;
      let nl = this.src.indexOf("\n", lineStart);
      if (nl < 0) nl = this.src.length;
      const line = this.src.slice(lineStart, nl);
      const spaces = line.length - line.trimStart().length;
      if (line.trim() === "") {
        lines.push(line);
        cursor = nl;
        continue;
      }
      if (line[spaces] === "\t" && spaces < indent) this.fail();
      if (indent === 0) {
        if (spaces <= parent) break;
        indent = spaces;
      }
      if (spaces < indent) break;
      lines.push(line);
      cursor = nl;
      end = nl;
    }
    // Trailing empty lines belong to the scalar's chomping, not to whatever follows.
    let content = lines;
    let trailing = 0;
    while (content.length > 0 && (content[content.length - 1] as string).trim() === "") {
      content = content.slice(0, -1);
      trailing++;
    }
    for (const l of content) {
      if (l.trim() === "" && l.length > indent && indent > 0) this.fail();
    }
    this.pos = end;
    let out = "";
    let empty = 0;
    let didRead = false;
    let moreIndented = false;
    for (const raw of content) {
      if (raw.trim() === "") {
        empty++;
        continue;
      }
      const line = raw.slice(indent);
      if (folded) {
        if (line.startsWith(" ") || line.startsWith("\t")) {
          moreIndented = true;
          out += "\n".repeat(didRead ? 1 + empty : empty);
        } else if (moreIndented) {
          moreIndented = false;
          out += "\n".repeat(empty + 1);
        } else if (empty === 0) {
          if (didRead) out += " ";
        } else {
          out += "\n".repeat(empty);
        }
      } else {
        out += "\n".repeat(didRead ? 1 + empty : empty);
      }
      out += line;
      didRead = true;
      empty = 0;
    }
    if (chomp === "keep") out += "\n".repeat(didRead ? 1 + trailing : trailing);
    else if (chomp === "clip" && didRead) out += "\n";
    return out;
  }

  /** Skips spaces, line breaks and comments inside a flow collection. */
  private flowSpace(): void {
    for (;;) {
      const c = this.char();
      if (c === " " || c === "\n") this.pos++;
      else if (c === "\t") this.fail();
      else if (c === "#" && /[ \n]/.test(this.src[this.pos - 1] ?? "\n")) {
        while (!this.eol()) this.pos++;
      } else return;
    }
  }

  private flow(parent: number): Json {
    const open = this.char();
    const close = open === "[" ? "]" : "}";
    this.pos++;
    const items: Json[] = [];
    const obj: { [k: string]: Json } = Object.create(null);
    for (;;) {
      this.flowSpace();
      if (this.char() === close) {
        this.pos++;
        return open === "[" ? items : obj;
      }
      if (open === "[") {
        items.push(this.flowNode(parent));
      } else {
        const at = this.pos;
        const k = this.flowKey(parent);
        this.flowSpace();
        if (this.char() !== ":") this.fail();
        this.pos++;
        if (k === "<<") this.fail("CANON_REFUSED_CONSTRUCT", at);
        if (Object.hasOwn(obj, k)) this.fail("CANON_DUPLICATE_KEY", at);
        this.flowSpace();
        obj[k] = this.flowNode(parent);
      }
      this.flowSpace();
      if (this.char() === ",") {
        this.pos++;
        continue;
      }
      if (this.char() !== close) this.fail();
    }
  }

  private flowKey(parent: number): string {
    const c = this.char();
    if (c === '"' || c === "'") return this.quoted();
    if (this.src.startsWith("<<", this.pos)) this.fail("CANON_REFUSED_CONSTRUCT");
    const v = this.flowPlain(parent);
    if (typeof v !== "string" && typeof v !== "number" && typeof v !== "boolean" && v !== null) this.fail();
    return v === null ? "null" : String(v);
  }

  private flowNode(parent: number): Json {
    const c = this.char();
    if (this.pos > 0 && this.col() <= parent && c !== "]" && c !== "}") this.fail();
    if (c === "&" || c === "*" || c === "?") this.fail("CANON_REFUSED_CONSTRUCT");
    if (c === "!") {
      const tag = this.tag();
      this.flowSpace();
      return longForm(
        tag,
        this.nested(() => this.flowNode(parent)),
        () => this.fail("CANON_TAG"),
      );
    }
    if (c === "[" || c === "{") return this.nested(() => this.flow(parent));
    if (c === '"' || c === "'") return this.quoted();
    if (c === "|" || c === ">" || c === "," || c === "]" || c === "}" || c === "#") this.fail();
    return this.flowPlain(parent);
  }

  private flowPlain(parent: number): Json {
    const start = this.pos;
    let text = this.plainLine(true);
    // A plain scalar in a flow collection may continue onto the next line.
    for (;;) {
      if (!this.eol() || this.pos >= this.src.length) break;
      const save = this.pos;
      this.pos++;
      this.skipSpaces();
      const c = this.char();
      if (this.eol() || c === "," || c === "]" || c === "}" || c === "#" || c === ":" || this.col() <= parent) {
        this.pos = save;
        break;
      }
      text += ` ${this.plainLine(true)}`;
    }
    if (text === "") this.fail();
    if (text.includes(" ") && this.src.slice(start, this.pos).includes("\n")) return text;
    return resolvePlain(text, () => this.fail("CANON_AMBIGUOUS", start));
  }
}

function longForm(tag: string, value: Json, bad: () => never): Json {
  if (tag === "Ref" || tag === "Condition") {
    if (typeof value !== "string") bad();
    return { [tag]: value };
  }
  if (tag === "GetAtt") {
    if (typeof value === "string") {
      const dot = value.indexOf(".");
      if (dot <= 0 || dot === value.length - 1) bad();
      return { "Fn::GetAtt": [value.slice(0, dot), value.slice(dot + 1)] };
    }
    return { "Fn::GetAtt": value };
  }
  return { [`Fn::${tag}`]: value };
}

/** RFC 8785: keys sorted by UTF-16 code units, no whitespace, ECMAScript number and string serialisation. */
export function canonicalJson(value: Json): string {
  return encode(value, 0);
}

function encode(value: Json, depth: number): string {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && !Number.isFinite(value)) throw new CanonError("CANON_AMBIGUOUS", 0);
    return JSON.stringify(value);
  }
  if (depth >= MAX_DEPTH) throw new CanonError("CANON_YAML", 0);
  const child = (v: Json) => encode(v, depth + 1);
  if (Array.isArray(value)) return `[${value.map(child).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${child(value[k] as Json)}`).join(",")}}`;
}

/** Parses a template by the strict subset. Throws CanonError naming a code and a line, never template text. */
export function parseTemplateStrict(bytes: Uint8Array): Json {
  if (bytes.length > MAX_TEMPLATE_BYTES) throw new CanonError("CANON_YAML", 0);
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    throw new CanonError("CANON_YAML", 0);
  }
  if (text.startsWith("﻿") || text.includes("\r")) throw new CanonError("CANON_YAML", 0);
  return new Parser(text).document();
}

/** The RFC 8785 bytes of a template's canonical form. */
export function canonTemplate(bytes: Uint8Array): Buffer {
  return Buffer.from(canonicalJson(parseTemplateStrict(bytes)), "utf8");
}
