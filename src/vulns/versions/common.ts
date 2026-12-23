// Shared pieces of the version comparators.

export const VERSION_MAX = 128;
export const COMPONENT_MAX = 32;

export type Ordering = -1 | 0 | 1;
export type Comparison = Ordering | "unknown";

export interface VersionComparator<P> {
  // The parsed version, or null when the string is not a version of this ecosystem.
  parse(s: string): P | null;
  // The canonical form: the only way a version is ever printed (in a page, a fix template, a report).
  print(p: P): string;
  compareParsed(a: P, b: P): Ordering;
  compare(a: string, b: string): Comparison;
}

export function isDigitCode(c: number): boolean {
  return c >= 0x30 && c <= 0x39;
}

export function isLowerCode(c: number): boolean {
  return c >= 0x61 && c <= 0x7a;
}

export function isAlphaCode(c: number): boolean {
  return (c >= 0x41 && c <= 0x5a) || isLowerCode(c);
}

export function isAlnumCode(c: number): boolean {
  return isDigitCode(c) || isAlphaCode(c);
}

export function sign(n: number): Ordering {
  return n < 0 ? -1 : n > 0 ? 1 : 0;
}

// Two runs of ASCII digits compared as unbounded non-negative integers: leading zeros stripped, then length, then
// lexicographic. No Number conversion, so a 100-digit run cannot overflow or lose precision.
export function compareDigits(a: string, b: string): Ordering {
  let i = 0;
  while (i < a.length - 1 && a.charCodeAt(i) === 0x30) i++;
  let j = 0;
  while (j < b.length - 1 && b.charCodeAt(j) === 0x30) j++;
  const la = a.length - i;
  const lb = b.length - j;
  if (la !== lb) return la < lb ? -1 : 1;
  for (let k = 0; k < la; k++) {
    const d = a.charCodeAt(i + k) - b.charCodeAt(j + k);
    if (d !== 0) return sign(d);
  }
  return 0;
}

export function byteCompare(a: string, b: string): Ordering {
  return a < b ? -1 : a > b ? 1 : 0;
}

// The numeric components (runs of digits) in a string; used for the component cap.
export function digitRuns(s: string): number {
  let n = 0;
  let inRun = false;
  for (let i = 0; i < s.length; i++) {
    const d = isDigitCode(s.charCodeAt(i));
    if (d && !inRun) n++;
    inRun = d;
  }
  return n;
}

// Every comparator's first gate: a string, non-empty, within the length cap and with no more than 32 numeric
// components.
export function withinCaps(s: unknown): s is string {
  return typeof s === "string" && s.length > 0 && s.length <= VERSION_MAX && digitRuns(s) <= COMPONENT_MAX;
}

export function comparatorOf<P>(
  parse: (s: string) => P | null,
  print: (p: P) => string,
  compareParsed: (a: P, b: P) => Ordering,
): VersionComparator<P> {
  return {
    parse: (s) => (withinCaps(s) ? parse(s) : null),
    print,
    compareParsed,
    compare(a, b) {
      const pa = withinCaps(a) ? parse(a) : null;
      const pb = withinCaps(b) ? parse(b) : null;
      return pa === null || pb === null ? "unknown" : compareParsed(pa, pb);
    },
  };
}

export function allDigits(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) if (!isDigitCode(s.charCodeAt(i))) return false;
  return true;
}

// A run of digits without its leading zeros ("000" is "0"); the form versions are printed in.
export function stripZeros(s: string): string {
  let i = 0;
  while (i < s.length - 1 && s.charCodeAt(i) === 0x30) i++;
  return s.slice(i);
}

// [0-9A-Za-z-]: the characters a SemVer identifier may use.
export function isIdentCode(c: number): boolean {
  return isAlnumCode(c) || c === 0x2d;
}

export function digitsEnd(s: string, i: number): number {
  let e = i;
  while (e < s.length && isDigitCode(s.charCodeAt(e))) e++;
  return e;
}

// Dot-separated pre-release identifiers, compared as SemVer 2 section 11 says: a release (no identifiers) sorts after
// any pre-release; numeric identifiers compare as integers and sort before alphanumeric ones, which compare by byte; a
// shorter list sorts before a longer one it prefixes.
export function comparePre(a: readonly string[], b: readonly string[]): Ordering {
  if (a.length === 0 || b.length === 0) return a.length === b.length ? 0 : a.length === 0 ? 1 : -1;
  const n = Math.min(a.length, b.length);
  for (let k = 0; k < n; k++) {
    const x = a[k] as string;
    const y = b[k] as string;
    const xn = allDigits(x);
    const yn = allDigits(y);
    let c: Ordering;
    if (xn && yn) c = compareDigits(x, y);
    else if (xn) c = -1;
    else if (yn) c = 1;
    else c = byteCompare(x, y);
    if (c !== 0) return c;
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}
