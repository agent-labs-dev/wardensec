// RubyGems versions: Gem::Version.

import {
  byteCompare,
  comparatorOf,
  compareDigits,
  isAlnumCode,
  isAlphaCode,
  isDigitCode,
  type Ordering,
  stripZeros,
} from "./common.js";

export interface GemVersion {
  // Numbers as digit strings without leading zeros, letters as words.
  readonly segments: readonly string[];
  // The segments without trailing zeros: what the order reads.
  readonly canonical: readonly string[];
}

function parse(s: string): GemVersion | null {
  if (!isDigitCode(s.charCodeAt(0))) return null;
  const segments: string[] = [];
  let i = 0;
  let prevSep = true;
  while (i < s.length) {
    const c = s.charCodeAt(i);
    if (c === 0x2e || c === 0x2d) {
      if (prevSep || i === s.length - 1) return null;
      if (c === 0x2d) segments.push("pre");
      prevSep = true;
      i++;
      continue;
    }
    if (!isAlnumCode(c)) return null;
    const digit = isDigitCode(c);
    let e = i;
    while (e < s.length && (digit ? isDigitCode(s.charCodeAt(e)) : isAlphaCode(s.charCodeAt(e)))) e++;
    const run = s.slice(i, e);
    segments.push(digit ? stripZeros(run) : run);
    i = e;
    prevSep = false;
  }
  const firstWord = segments.findIndex((x) => !isDigitCode(x.charCodeAt(0)));
  const head = firstWord < 0 ? segments : segments.slice(0, firstWord);
  const tail = firstWord < 0 ? [] : segments.slice(firstWord);
  return { segments, canonical: [...trim(head), ...trim(tail)] };
}

function trim(a: readonly string[]): string[] {
  let e = a.length;
  while (e > 0 && a[e - 1] === "0") e--;
  return a.slice(0, e);
}

function compareParsed(a: GemVersion, b: GemVersion): Ordering {
  const n = Math.max(a.canonical.length, b.canonical.length);
  for (let k = 0; k < n; k++) {
    const x = a.canonical[k] ?? "0";
    const y = b.canonical[k] ?? "0";
    const xn = isDigitCode(x.charCodeAt(0));
    const yn = isDigitCode(y.charCodeAt(0));
    if (xn && yn) {
      const c = compareDigits(x, y);
      if (c !== 0) return c;
    } else if (xn !== yn) return xn ? 1 : -1;
    else {
      const c = byteCompare(x, y);
      if (c !== 0) return c;
    }
  }
  return 0;
}

export const rubygems = comparatorOf(parse, (v: GemVersion) => v.segments.join("."), compareParsed);
