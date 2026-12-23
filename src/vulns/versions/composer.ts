// Composer (Packagist) versions: Composer's own normalisation followed by PHP's version_compare.

import {
  comparatorOf,
  compareDigits,
  digitsEnd,
  isAlnumCode,
  isDigitCode,
  type Ordering,
  stripZeros,
} from "./common.js";

const WORDS = ["dev", "alpha", "beta", "RC", "", "patch"] as const;
const STABLE = 4;

export interface ComposerVersion {
  readonly nums: readonly [string, string, string, string];
  // Index into WORDS; 0 is a bare "-dev".
  readonly rank: number;
  readonly stabNums: readonly string[];
  readonly dev: boolean;
}

const STABILITY: Readonly<Record<string, number>> = {
  stable: STABLE,
  beta: 2,
  b: 2,
  rc: 3,
  alpha: 1,
  a: 1,
  patch: 5,
  pl: 5,
  p: 5,
};

// The longest keyword that starts at p (Composer's pattern has no boundary between "RC" and "dev").
const KEYWORDS = ["stable", "alpha", "patch", "beta", "dev", "rc", "pl", "a", "b", "p"];
function wordAt(s: string, p: number): string | null {
  for (const k of KEYWORDS) if (s.startsWith(k, p)) return k;
  return null;
}

function parse(input: string): ComposerVersion | null {
  let s = "";
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c >= 0x41 && c <= 0x5a) s += String.fromCharCode(c + 32);
    else if (isAlnumCode(c) || c === 0x2e || c === 0x2d || c === 0x5f || c === 0x2b) s += input[i];
    else return null;
  }
  const plus = s.indexOf("+");
  if (plus >= 0) {
    if (plus === s.length - 1 || s.indexOf("+", plus + 1) >= 0) return null;
    s = s.slice(0, plus);
  }
  let i = s.charCodeAt(0) === 0x76 ? 1 : 0;
  const nums: string[] = [];
  for (;;) {
    const e = digitsEnd(s, i);
    if (e === i) return null;
    nums.push(stripZeros(s.slice(i, e)));
    i = e;
    if (nums.length < 4 && s.charCodeAt(i) === 0x2e && isDigitCode(s.charCodeAt(i + 1))) {
      i++;
      continue;
    }
    break;
  }
  while (nums.length < 4) nums.push("0");
  let rank = STABLE;
  let stabNums: string[] = [];
  let dev = false;
  let haveStab = false;
  while (i < s.length) {
    let p = i;
    const c = s.charCodeAt(p);
    if (c === 0x2e || c === 0x2d || c === 0x5f) p++;
    const word = wordAt(s, p);
    if (word === null) return null;
    const w = p + word.length;
    if (word === "dev" && s.charCodeAt(i) !== 0x5f) {
      dev = true;
      i = w;
      if (i !== s.length) return null;
      break;
    }
    const r = Object.hasOwn(STABILITY, word) ? STABILITY[word] : undefined;
    if (r === undefined || haveStab) return null;
    haveStab = true;
    rank = r;
    i = w;
    // Numbers: ("." or "-")? digits, repeated.
    const found: string[] = [];
    for (;;) {
      let q = i;
      const d = s.charCodeAt(q);
      if (d === 0x2e || d === 0x2d) q++;
      const e = digitsEnd(s, q);
      if (e === q) break;
      found.push(stripZeros(s.slice(q, e)));
      i = e;
    }
    // "stable" carries no numbers or dev flag in Composer's normaliser: they are read and dropped.
    if (r !== STABLE) stabNums = found;
  }
  if (rank === STABLE && haveStab) dev = false;
  if (dev && !haveStab) rank = 0;
  return { nums: nums as unknown as ComposerVersion["nums"], rank, stabNums, dev };
}

function compareParsed(a: ComposerVersion, b: ComposerVersion): Ordering {
  for (let k = 0; k < 4; k++) {
    const c = compareDigits(a.nums[k] as string, b.nums[k] as string);
    if (c !== 0) return c;
  }
  if (a.rank !== b.rank) return a.rank < b.rank ? -1 : 1;
  const n = Math.min(a.stabNums.length, b.stabNums.length);
  for (let k = 0; k < n; k++) {
    const c = compareDigits(a.stabNums[k] as string, b.stabNums[k] as string);
    if (c !== 0) return c;
  }
  if (a.stabNums.length !== b.stabNums.length) return a.stabNums.length < b.stabNums.length ? -1 : 1;
  return a.dev === b.dev ? 0 : a.dev ? -1 : 1;
}

function print(v: ComposerVersion): string {
  let out = v.nums.join(".");
  if (v.rank !== 0 && v.rank !== STABLE) out += `-${WORDS[v.rank]}${v.stabNums.join(".")}`;
  if (v.dev) out += "-dev";
  return out;
}

export const composer = comparatorOf(parse, print, compareParsed);
