// Strict JSON: the authority kernel's only parser.
//
// It reads the RFC 8259 grammar and refuses what JSON.parse lets through or cannot see:
//   - a byte order mark at the start ("bom");
//   - a key that appears twice in one object, however it is escaped ("duplicate_key");
//   - anything but whitespace after the value ("trailing_data");
//   - more than MAX_DEPTH nested arrays and objects ("too_deep");
//   - a lone surrogate, escaped or raw, which no UTF-8 text can carry ("lone_surrogate");
//   - a number too large to hold, which JSON.parse turns into Infinity ("number_range").
// Everything else outside the grammar is "syntax". Whatever this parser takes, JSON.parse takes too and reads the
// same way; the tests hold that.
//
// The input is attacker-controlled. A refusal names the fault and the offset where it was found, never the text.
// Objects come back with no prototype, so a "__proto__" key is an ordinary key; every object and array is frozen.
// Depth is checked before descending, so a deep input cannot exhaust the stack.
//
// This file imports nothing: the kernel's purity rules allow sibling files and node:crypto only.

export const MAX_DEPTH = 16;

export type Json = null | boolean | number | string | readonly Json[] | { readonly [key: string]: Json };

export type StrictJsonFault =
  | "bom"
  | "syntax"
  | "duplicate_key"
  | "trailing_data"
  | "too_deep"
  | "lone_surrogate"
  | "number_range";

export type StrictJsonResult =
  | { readonly ok: true; readonly value: Json }
  | { readonly ok: false; readonly fault: StrictJsonFault; readonly at: number };

// Thrown inside the parser and caught in parseStrict; never leaves this file.
class Refusal {
  constructor(
    readonly fault: StrictJsonFault,
    readonly at: number,
  ) {}
}

const NUMBER = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/;

function isWhitespace(c: number): boolean {
  return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;
}

// Letters, digits and the characters a number can hold. A value that starts a number or a literal runs over all of
// them, so "01", "0x10" and "truex" are one malformed token rather than a value followed by trailing data.
function isWordChar(c: number): boolean {
  return (
    (c >= 0x30 && c <= 0x39) ||
    (c >= 0x41 && c <= 0x5a) ||
    (c >= 0x61 && c <= 0x7a) ||
    c === 0x2b ||
    c === 0x2d ||
    c === 0x2e
  );
}

function hexValue(c: number): number {
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10;
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10;
  return -1;
}

const SHORT_ESCAPES: Readonly<Record<number, string>> = {
  34: '"',
  92: "\\",
  47: "/",
  98: "\b",
  102: "\f",
  110: "\n",
  114: "\r",
  116: "\t",
};

// True when every high surrogate is followed by a low one and no low surrogate stands alone.
export function isWellFormedUtf16(s: string): boolean {
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c < 0xd800 || c > 0xdfff) continue;
    if (c >= 0xdc00) return false;
    const next = s.charCodeAt(i + 1);
    if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
    i += 1;
  }
  return true;
}

class Parser {
  private pos = 0;

  constructor(private readonly text: string) {}

  parse(): Json {
    if (this.text.charCodeAt(0) === 0xfeff) throw new Refusal("bom", 0);
    this.skipWhitespace();
    const value = this.value(0);
    this.skipWhitespace();
    if (this.pos < this.text.length) throw new Refusal("trailing_data", this.pos);
    return value;
  }

  private skipWhitespace(): void {
    while (this.pos < this.text.length && isWhitespace(this.text.charCodeAt(this.pos))) this.pos += 1;
  }

  // `depth` is the number of arrays and objects around this value.
  private value(depth: number): Json {
    const c = this.text.charCodeAt(this.pos);
    if (c === 0x7b) return this.object(depth + 1);
    if (c === 0x5b) return this.array(depth + 1);
    if (c === 0x22) return this.string();
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return this.number();
    if ((c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a)) return this.literal();
    throw new Refusal("syntax", this.pos);
  }

  private object(depth: number): Json {
    if (depth > MAX_DEPTH) throw new Refusal("too_deep", this.pos);
    this.pos += 1;
    // No prototype: assigning a "__proto__" key creates an own property, and no key is inherited.
    const out = Object.create(null) as Record<string, Json>;
    this.skipWhitespace();
    if (this.text.charCodeAt(this.pos) === 0x7d) {
      this.pos += 1;
      return Object.freeze(out);
    }
    for (;;) {
      const keyAt = this.pos;
      if (this.text.charCodeAt(this.pos) !== 0x22) throw new Refusal("syntax", this.pos);
      const key = this.string();
      if (Object.hasOwn(out, key)) throw new Refusal("duplicate_key", keyAt);
      this.skipWhitespace();
      if (this.text.charCodeAt(this.pos) !== 0x3a) throw new Refusal("syntax", this.pos);
      this.pos += 1;
      this.skipWhitespace();
      out[key] = this.value(depth);
      this.skipWhitespace();
      const c = this.text.charCodeAt(this.pos);
      this.pos += 1;
      if (c === 0x7d) return Object.freeze(out);
      if (c !== 0x2c) throw new Refusal("syntax", this.pos - 1);
      this.skipWhitespace();
    }
  }

  private array(depth: number): Json {
    if (depth > MAX_DEPTH) throw new Refusal("too_deep", this.pos);
    this.pos += 1;
    const out: Json[] = [];
    this.skipWhitespace();
    if (this.text.charCodeAt(this.pos) === 0x5d) {
      this.pos += 1;
      return Object.freeze(out);
    }
    for (;;) {
      out.push(this.value(depth));
      this.skipWhitespace();
      const c = this.text.charCodeAt(this.pos);
      this.pos += 1;
      if (c === 0x5d) return Object.freeze(out);
      if (c !== 0x2c) throw new Refusal("syntax", this.pos - 1);
      this.skipWhitespace();
    }
  }

  private string(): string {
    const start = this.pos;
    this.pos += 1;
    let out = "";
    let runStart = this.pos;
    for (;;) {
      if (this.pos >= this.text.length) throw new Refusal("syntax", start);
      const c = this.text.charCodeAt(this.pos);
      if (c === 0x22) {
        out += this.text.slice(runStart, this.pos);
        this.pos += 1;
        break;
      }
      if (c < 0x20) throw new Refusal("syntax", this.pos);
      if (c !== 0x5c) {
        this.pos += 1;
        continue;
      }
      out += this.text.slice(runStart, this.pos);
      const e = this.text.charCodeAt(this.pos + 1);
      const short = SHORT_ESCAPES[e];
      if (short !== undefined) {
        out += short;
        this.pos += 2;
      } else if (e === 0x75) {
        let code = 0;
        for (let i = 2; i < 6; i += 1) {
          const h = hexValue(this.text.charCodeAt(this.pos + i));
          if (h < 0) throw new Refusal("syntax", this.pos);
          code = code * 16 + h;
        }
        out += String.fromCharCode(code);
        this.pos += 6;
      } else {
        throw new Refusal("syntax", this.pos);
      }
      runStart = this.pos;
    }
    if (!isWellFormedUtf16(out)) throw new Refusal("lone_surrogate", start);
    return out;
  }

  private word(): string {
    const start = this.pos;
    while (this.pos < this.text.length && isWordChar(this.text.charCodeAt(this.pos))) this.pos += 1;
    return this.text.slice(start, this.pos);
  }

  private number(): number {
    const start = this.pos;
    const token = this.word();
    if (!NUMBER.test(token)) throw new Refusal("syntax", start);
    const n = Number(token);
    if (!Number.isFinite(n)) throw new Refusal("number_range", start);
    return n;
  }

  private literal(): Json {
    const start = this.pos;
    const token = this.word();
    if (token === "true") return true;
    if (token === "false") return false;
    if (token === "null") return null;
    throw new Refusal("syntax", start);
  }
}

// Parses `text` strictly. Never throws for any input string.
export function parseStrict(text: string): StrictJsonResult {
  try {
    return { ok: true, value: new Parser(text).parse() };
  } catch (e) {
    if (e instanceof Refusal) return { ok: false, fault: e.fault, at: e.at };
    throw e;
  }
}
