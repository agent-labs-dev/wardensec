// The canonical subset and its canonical form.
//
// Authority bodies hold only objects, arrays, strings, true, false, null and integers with |n| <= 2^53 - 1. No
// floats, no -0, no exponents, no lone surrogates, and no more than MAX_DEPTH nested containers, so whatever canon()
// writes, parseStrict() reads back. canon() writes RFC 8785 (JSON Canonicalization Scheme) for that subset: no
// whitespace, object keys sorted by UTF-16 code units, integers in plain decimal, and strings with only the escapes
// JSON requires. A differential test holds it equal to the `canonicalize` package on 20,000 generated bodies.
//
// A record stores the exact signed text as `body_c14n`. parseCanonical() is how the kernel reads it: parse strictly,
// write it again, and refuse unless the two are identical. So a signature counts for exactly one text and one value.
//
// Faults are names only. Nothing here puts a key or a value into an error, because the input may be an attacker's.

import { type Json, MAX_DEPTH, parseStrict, type StrictJsonFault } from "./strictjson.js";

export type CanonFault =
  | "not_integer"
  | "negative_zero"
  | "unsafe_integer"
  | "lone_surrogate"
  | "bad_type"
  | "not_plain_object"
  | "sparse_array"
  | "symbol_key"
  | "too_deep";

export class CanonError extends Error {
  constructor(readonly fault: CanonFault) {
    super(`value is outside the canonical subset: ${fault}`);
    this.name = "CanonError";
  }
}

const SHORT_ESCAPES: Readonly<Record<number, string>> = {
  8: "\\b",
  9: "\\t",
  10: "\\n",
  12: "\\f",
  13: "\\r",
  34: '\\"',
  92: "\\\\",
};

// A string as RFC 8785 writes it: the quote, the backslash and U+0000 to U+001F escaped (short forms where JSON has
// them, otherwise \u00xx in lower case); every other character as itself. A lone surrogate is refused.
function quote(s: string): string {
  let out = '"';
  let runStart = 0;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdfff) {
      const next = s.charCodeAt(i + 1);
      if (c >= 0xdc00 || !(next >= 0xdc00 && next <= 0xdfff)) throw new CanonError("lone_surrogate");
      i += 1;
      continue;
    }
    if (c >= 0x20 && c !== 0x22 && c !== 0x5c) continue;
    out += s.slice(runStart, i);
    out += SHORT_ESCAPES[c] ?? `\\u00${c.toString(16).padStart(2, "0")}`;
    runStart = i + 1;
  }
  return `${out}${s.slice(runStart)}"`;
}

function integer(n: number): string {
  if (!Number.isInteger(n)) throw new CanonError("not_integer");
  if (Object.is(n, -0)) throw new CanonError("negative_zero");
  if (!Number.isSafeInteger(n)) throw new CanonError("unsafe_integer");
  // A safe integer always prints in plain decimal, with no exponent and no point.
  return String(n);
}

// Code unit order, which is what RFC 8785 asks for. It differs from code point order for characters above U+FFFF.
function byCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// `depth` is the number of arrays and objects around `v`. A cycle is refused as too deep.
function write(v: unknown, depth: number): string {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean":
      return v ? "true" : "false";
    case "number":
      return integer(v);
    case "string":
      return quote(v);
    case "object":
      break;
    default:
      throw new CanonError("bad_type");
  }
  if (depth + 1 > MAX_DEPTH) throw new CanonError("too_deep");
  if (Array.isArray(v)) {
    if (Object.getPrototypeOf(v) !== Array.prototype) throw new CanonError("not_plain_object");
    const items: string[] = [];
    for (let i = 0; i < v.length; i += 1) {
      if (!Object.hasOwn(v, i)) throw new CanonError("sparse_array");
      items.push(write(v[i], depth + 1));
    }
    return `[${items.join(",")}]`;
  }
  const proto: unknown = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null) throw new CanonError("not_plain_object");
  if (Object.getOwnPropertySymbols(v).length > 0) throw new CanonError("symbol_key");
  const record = v as Record<string, unknown>;
  const members: string[] = [];
  for (const key of Object.keys(record).sort(byCodeUnits)) {
    members.push(`${quote(key)}:${write(record[key], depth + 1)}`);
  }
  return `{${members.join(",")}}`;
}

// The canonical text of a value in the subset. Throws CanonError for anything outside it.
export function canon(value: unknown): string {
  return write(value, 0);
}

export type CanonResult =
  | { readonly ok: true; readonly text: string }
  | { readonly ok: false; readonly fault: CanonFault };

// canon() that reports the fault instead of throwing.
export function tryCanon(value: unknown): CanonResult {
  try {
    return { ok: true, text: canon(value) };
  } catch (e) {
    if (e instanceof CanonError) return { ok: false, fault: e.fault };
    throw e;
  }
}

export type ParseCanonicalFault = StrictJsonFault | CanonFault | "not_canonical";

export type ParseCanonicalResult =
  | { readonly ok: true; readonly value: Json }
  | { readonly ok: false; readonly fault: ParseCanonicalFault };

// Reads stored canonical text. It must parse strictly, lie inside the subset, and be exactly the text canon() writes
// for the value it holds: any other spelling of the same value is "not_canonical".
export function parseCanonical(text: string): ParseCanonicalResult {
  const parsed = parseStrict(text);
  if (!parsed.ok) return { ok: false, fault: parsed.fault };
  const again = tryCanon(parsed.value);
  if (!again.ok) return { ok: false, fault: again.fault };
  if (again.text !== text) return { ok: false, fault: "not_canonical" };
  return { ok: true, value: parsed.value };
}

// The free-text rule for `note`, `display` and `reason`: true when the text holds a control character (Cc), a format
// character (Cf, which covers zero-width characters, the bidi controls and the byte order mark) or a lone surrogate
// (Cs). This is the signer's HIDDEN class, moved into the kernel: any of these would make what a person reads differ
// from what is signed. Identifier fields are not free text; their schemas hold them to ASCII by regex.
const HIDDEN = /[\p{Cc}\p{Cf}\p{Cs}]/u;

export function hasHiddenChar(text: string): boolean {
  return HIDDEN.test(text);
}
