// The apk comparator (apk-tools' version order, Gentoo-style): number{.number}[letter]{_suffix[number]}[-rN].

import { byteCompare, comparatorOf, compareDigits, isDigitCode, isLowerCode, type Ordering } from "./common.js";

const SUFFIXES = ["alpha", "beta", "pre", "rc", "cvs", "svn", "git", "hg", "p"] as const;
type Suffix = (typeof SUFFIXES)[number];
// Rank relative to "no suffix" (4): below it for the pre-release suffixes, above it for the post-release ones.
const RANK: Readonly<Record<Suffix, number>> = {
  alpha: 0,
  beta: 1,
  pre: 2,
  rc: 3,
  cvs: 5,
  svn: 6,
  git: 7,
  hg: 8,
  p: 9,
};
const NONE = 4;

export interface ApkVersion {
  readonly numbers: readonly string[];
  readonly letter: string;
  readonly suffixes: readonly { readonly kind: Suffix; readonly num: string }[];
  // "" when absent (r0).
  readonly revision: string;
}

function digitsAt(s: string, i: number): number {
  let e = i;
  while (e < s.length && isDigitCode(s.charCodeAt(e))) e++;
  return e;
}

function parse(s: string): ApkVersion | null {
  const numbers: string[] = [];
  let i = 0;
  for (;;) {
    const e = digitsAt(s, i);
    if (e === i) return null;
    numbers.push(s.slice(i, e));
    i = e;
    if (s.charCodeAt(i) === 0x2e) {
      i++;
      continue;
    }
    break;
  }
  let letter = "";
  if (i < s.length && isLowerCode(s.charCodeAt(i))) {
    letter = s[i] as string;
    i++;
  }
  const suffixes: { kind: Suffix; num: string }[] = [];
  while (s.charCodeAt(i) === 0x5f) {
    i++;
    let e = i;
    while (e < s.length && isLowerCode(s.charCodeAt(e))) e++;
    const word = s.slice(i, e);
    const kind = SUFFIXES.find((k) => k === word);
    if (kind === undefined) return null;
    i = e;
    const d = digitsAt(s, i);
    suffixes.push({ kind, num: s.slice(i, d) });
    i = d;
  }
  let revision = "";
  if (i < s.length) {
    if (s.charCodeAt(i) !== 0x2d || s.charCodeAt(i + 1) !== 0x72) return null;
    const d = digitsAt(s, i + 2);
    if (d === i + 2 || d !== s.length) return null;
    revision = s.slice(i + 2, d);
    i = d;
  }
  return i === s.length ? { numbers, letter, suffixes, revision } : null;
}

function stripTrailingZeros(s: string): string {
  let e = s.length;
  while (e > 0 && s.charCodeAt(e - 1) === 0x30) e--;
  return s.slice(0, e);
}

function compareNumbers(a: readonly string[], b: readonly string[]): Ordering {
  const n = Math.min(a.length, b.length);
  for (let k = 0; k < n; k++) {
    const x = a[k] as string;
    const y = b[k] as string;
    let c: Ordering;
    if (k > 0 && (x.charCodeAt(0) === 0x30 || y.charCodeAt(0) === 0x30)) {
      c = byteCompare(stripTrailingZeros(x), stripTrailingZeros(y));
    } else c = compareDigits(x, y);
    if (c !== 0) return c;
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

function compareParsed(a: ApkVersion, b: ApkVersion): Ordering {
  const n = compareNumbers(a.numbers, b.numbers);
  if (n !== 0) return n;
  const l = byteCompare(a.letter, b.letter);
  if (l !== 0) return l;
  const len = Math.max(a.suffixes.length, b.suffixes.length);
  for (let k = 0; k < len; k++) {
    const x = a.suffixes[k];
    const y = b.suffixes[k];
    const rx = x === undefined ? NONE : RANK[x.kind];
    const ry = y === undefined ? NONE : RANK[y.kind];
    if (rx !== ry) return rx < ry ? -1 : 1;
    if (x !== undefined && y !== undefined) {
      const c = compareDigits(x.num === "" ? "0" : x.num, y.num === "" ? "0" : y.num);
      if (c !== 0) return c;
    }
  }
  return compareDigits(a.revision === "" ? "0" : a.revision, b.revision === "" ? "0" : b.revision);
}

function print(v: ApkVersion): string {
  const sfx = v.suffixes.map((x) => `_${x.kind}${x.num}`).join("");
  const rev = v.revision === "" || compareDigits(v.revision, "0") === 0 ? "" : `-r${v.revision}`;
  return `${v.numbers.join(".")}${v.letter}${sfx}${rev}`;
}

export const apk = comparatorOf(parse, print, compareParsed);
