// CPE product versions and NVD applicability ranges.

import {
  byteCompare,
  comparatorOf,
  compareDigits,
  isAlphaCode,
  isDigitCode,
  type Ordering,
  sign,
  withinCaps,
} from "./common.js";

type Tok = { readonly n: string } | { readonly w: string };

export interface CpeVersion {
  // The validated text in lower case: the canonical print.
  readonly text: string;
  readonly tokens: readonly Tok[];
}

const PRE: Readonly<Record<string, number>> = { dev: 0, alpha: 1, beta: 2, pre: 3, preview: 3, rc: 4 };
const END = 5;
const WORD = 6;
const NUMBER = 7;

function isSep(c: number): boolean {
  return c === 0x2e || c === 0x2d || c === 0x5f || c === 0x2b;
}

function lower(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    out += c >= 0x41 && c <= 0x5a ? String.fromCharCode(c + 0x20) : s[i];
  }
  return out;
}

function parse(raw: string): CpeVersion | null {
  if (!isDigitCode(raw.charCodeAt(0))) return null;
  const text = lower(raw);
  const tokens: Tok[] = [];
  let i = 0;
  while (i < text.length) {
    const c = text.charCodeAt(i);
    if (isSep(c)) {
      // No empty segment and no trailing separator.
      if (i + 1 >= text.length || isSep(text.charCodeAt(i + 1))) return null;
      i++;
      continue;
    }
    let e = i;
    if (isDigitCode(c)) {
      while (e < text.length && isDigitCode(text.charCodeAt(e))) e++;
      tokens.push({ n: text.slice(i, e) });
    } else if (isAlphaCode(c)) {
      while (e < text.length && isAlphaCode(text.charCodeAt(e))) e++;
      tokens.push({ w: text.slice(i, e) });
    } else return null;
    i = e;
  }
  return { text, tokens: canonical(tokens) };
}

const isZero = (t: Tok): boolean => "n" in t && compareDigits(t.n, "0") === 0;

// Drop every run of zero numbers that ends at a word or at the end.
function canonical(tokens: Tok[]): Tok[] {
  const out: Tok[] = [];
  let k = 0;
  while (k < tokens.length) {
    if (isZero(tokens[k] as Tok)) {
      let e = k;
      while (e < tokens.length && isZero(tokens[e] as Tok)) e++;
      const next = tokens[e];
      if (next === undefined || "w" in next) {
        k = e;
        continue;
      }
      for (let z = k; z < e; z++) out.push(tokens[z] as Tok);
      k = e;
      continue;
    }
    out.push(tokens[k] as Tok);
    k++;
  }
  return out;
}

function rank(t: Tok | undefined): number {
  if (t === undefined) return END;
  if ("n" in t) return NUMBER;
  return (Object.hasOwn(PRE, t.w) ? PRE[t.w] : undefined) ?? WORD;
}

function compareParsed(a: CpeVersion, b: CpeVersion): Ordering {
  const len = Math.max(a.tokens.length, b.tokens.length);
  for (let k = 0; k < len; k++) {
    const x = a.tokens[k];
    const y = b.tokens[k];
    const rx = rank(x);
    const ry = rank(y);
    if (rx !== ry) return sign(rx - ry);
    if (x === undefined || y === undefined) continue;
    const c = "n" in x && "n" in y ? compareDigits(x.n, y.n) : byteCompare("w" in x ? x.w : "", "w" in y ? y.w : "");
    if (c !== 0) return c;
  }
  return 0;
}

export const cpeVersion = comparatorOf(parse, (v: CpeVersion) => v.text, compareParsed);

// An NVD cpeMatch's version constraint: an exact version, or start and end bounds (each including or excluding).
export interface CpeRange {
  version?: string | undefined;
  start_including?: string | undefined;
  start_excluding?: string | undefined;
  end_including?: string | undefined;
  end_excluding?: string | undefined;
}

// Whether `version` is inside the range: true, false, or "unknown" when the version or a bound does not parse, or the
// range itself is contradictory or empty.
export function inCpeRange(version: string, range: CpeRange): boolean | "unknown" {
  const v = cpeVersion.parse(version);
  if (v === null) return "unknown";
  const hasBounds =
    range.start_including !== undefined ||
    range.start_excluding !== undefined ||
    range.end_including !== undefined ||
    range.end_excluding !== undefined;
  if (range.version === "-") return "unknown";
  if (range.version !== undefined && range.version !== "*") {
    if (hasBounds) return "unknown";
    const exact = cpeVersion.parse(range.version);
    return exact === null ? "unknown" : compareParsed(v, exact) === 0;
  }
  if (!hasBounds) return range.version === "*" ? true : "unknown";
  if (range.start_including !== undefined && range.start_excluding !== undefined) return "unknown";
  if (range.end_including !== undefined && range.end_excluding !== undefined) return "unknown";
  const bound = (s: string | undefined): CpeVersion | null | undefined =>
    s === undefined ? undefined : cpeVersion.parse(s);
  const si = bound(range.start_including);
  const se = bound(range.start_excluding);
  const ei = bound(range.end_including);
  const ee = bound(range.end_excluding);
  if (si === null || se === null || ei === null || ee === null) return "unknown";
  if (si !== undefined && compareParsed(v, si) < 0) return false;
  if (se !== undefined && compareParsed(v, se) <= 0) return false;
  if (ei !== undefined && compareParsed(v, ei) > 0) return false;
  if (ee !== undefined && compareParsed(v, ee) >= 0) return false;
  return true;
}

export interface CpeProduct {
  part: "a" | "o" | "h";
  vendor: string;
  product: string;
  // "*", "-" or a version that parses.
  version: string;
}

function isCpeToken(s: string): boolean {
  if (s.length === 0 || s.length > 64) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 0x61 && c <= 0x7a) || isDigitCode(c) || c === 0x2e || c === 0x5f || c === 0x2d)) return false;
  }
  return true;
}

// The product a CPE 2.3 formatted string names. Escaped characters and anything outside the token alphabet are refused:
// a CPE is a key, never free text.
export function parseCpeProduct(cpe: string): CpeProduct | null {
  if (cpe.length === 0 || cpe.length > 512) return null;
  const parts = cpe.split(":");
  if (parts.length !== 13 || parts[0] !== "cpe" || parts[1] !== "2.3") return null;
  const part = parts[2];
  if (part !== "a" && part !== "o" && part !== "h") return null;
  const vendor = parts[3] as string;
  const product = parts[4] as string;
  const version = parts[5] as string;
  if (!isCpeToken(vendor) || !isCpeToken(product)) return null;
  if (version !== "*" && version !== "-" && (!withinCaps(version) || cpeVersion.parse(version) === null)) return null;
  return { part, vendor, product, version };
}
