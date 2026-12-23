// PEP 440: [N!]N(.N)*[{a|b|rc}N][.postN][.devN][+local], read in the normalising form the PEP defines:
// case-insensitive, an optional leading "v", "." "-" "_" as separators, alpha/beta/c/pre/preview for the pre-release
// letters, rev/r for post, an implicit zero after a letter, and "-N" as an implicit post-release.

import {
  allDigits,
  byteCompare,
  comparatorOf,
  compareDigits,
  digitsEnd,
  isAlnumCode,
  isDigitCode,
  type Ordering,
  stripZeros,
} from "./common.js";

export interface Pep440 {
  readonly epoch: string;
  readonly release: readonly string[];
  // 0 alpha, 1 beta, 2 release candidate.
  readonly pre: { readonly kind: 0 | 1 | 2; readonly n: string } | null;
  readonly post: string | null;
  readonly dev: string | null;
  readonly local: readonly string[];
}

const PRE_WORDS: Readonly<Record<string, 0 | 1 | 2>> = {
  a: 0,
  alpha: 0,
  b: 1,
  beta: 1,
  c: 2,
  rc: 2,
  pre: 2,
  preview: 2,
};
const POST_WORDS = new Set(["post", "rev", "r"]);
const PRE_LABEL = ["a", "b", "rc"] as const;

function isSep(c: number): boolean {
  return c === 0x2e || c === 0x2d || c === 0x5f;
}

// The longest keyword that starts at p: the PEP's grammar has no separator requirement between a number-less keyword
// and the next ("1.0alphapost"), so the keywords are read as prefixes.
const KEYWORDS = ["preview", "alpha", "post", "beta", "pre", "dev", "rev", "rc", "a", "b", "c", "r"];
function wordAt(s: string, p: number): string | null {
  for (const k of KEYWORDS) if (s.startsWith(k, p)) return k;
  return null;
}

function lower(s: string): string | null {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0x41 && c <= 0x5a) out += String.fromCharCode(c + 32);
    else if (isAlnumCode(c) || isSep(c) || c === 0x21 || c === 0x2b) out += s[i];
    else return null;
  }
  return out;
}

function parse(input: string): Pep440 | null {
  const s = lower(input);
  if (s === null) return null;
  let i = s.charCodeAt(0) === 0x76 ? 1 : 0;
  let e = digitsEnd(s, i);
  if (e === i) return null;
  let epoch = "0";
  if (s.charCodeAt(e) === 0x21) {
    epoch = stripZeros(s.slice(i, e));
    i = e + 1;
    e = digitsEnd(s, i);
    if (e === i) return null;
  }
  const release: string[] = [stripZeros(s.slice(i, e))];
  i = e;
  while (s.charCodeAt(i) === 0x2e && isDigitCode(s.charCodeAt(i + 1))) {
    e = digitsEnd(s, i + 1);
    release.push(stripZeros(s.slice(i + 1, e)));
    i = e;
  }
  let pre: Pep440["pre"] = null;
  let post: string | null = null;
  let dev: string | null = null;
  while (i < s.length && s.charCodeAt(i) !== 0x2b) {
    let p = i;
    let sep = "";
    if (isSep(s.charCodeAt(p))) {
      sep = s[p] as string;
      p++;
    }
    if (isDigitCode(s.charCodeAt(p))) {
      // "1.0-1": the implicit post-release.
      if (sep !== "-" || post !== null || dev !== null) return null;
      e = digitsEnd(s, p);
      post = stripZeros(s.slice(p, e));
      i = e;
      continue;
    }
    const word = wordAt(s, p);
    if (word === null) return null;
    const w = p + word.length;
    let q = w;
    if (isSep(s.charCodeAt(q)) && isDigitCode(s.charCodeAt(q + 1))) q++;
    e = digitsEnd(s, q);
    const n = e === q ? "0" : stripZeros(s.slice(q, e));
    const kind = Object.hasOwn(PRE_WORDS, word) ? PRE_WORDS[word] : undefined;
    if (kind !== undefined) {
      if (pre !== null || post !== null || dev !== null) return null;
      pre = { kind, n };
    } else if (POST_WORDS.has(word)) {
      if (post !== null || dev !== null) return null;
      post = n;
    } else if (word === "dev") {
      if (dev !== null) return null;
      dev = n;
    } else return null;
    i = e;
  }
  const local: string[] = [];
  if (i < s.length) {
    // s[i] is "+": alphanumeric segments separated by one of ". - _".
    let k = i + 1;
    for (;;) {
      let t = k;
      while (t < s.length && isAlnumCode(s.charCodeAt(t))) t++;
      if (t === k) return null;
      const seg = s.slice(k, t);
      local.push(allDigits(seg) ? stripZeros(seg) : seg);
      if (t === s.length) break;
      if (!isSep(s.charCodeAt(t))) return null;
      k = t + 1;
    }
  }
  return { epoch, release, pre, post, dev, local };
}

type Key = readonly [number, string];

function cmpKey(a: Key, b: Key): Ordering {
  return a[0] !== b[0] ? (a[0] < b[0] ? -1 : 1) : compareDigits(a[1], b[1]);
}

function preKey(v: Pep440): Key {
  if (v.pre === null) return v.post === null && v.dev !== null ? [-1, "0"] : [3, "0"];
  return [v.pre.kind, v.pre.n];
}

function compareLocal(a: readonly string[], b: readonly string[]): Ordering {
  if (a.length === 0 || b.length === 0) return a.length === b.length ? 0 : a.length === 0 ? -1 : 1;
  const n = Math.min(a.length, b.length);
  for (let k = 0; k < n; k++) {
    const x = a[k] as string;
    const y = b[k] as string;
    const xn = allDigits(x);
    const yn = allDigits(y);
    const c: Ordering = xn && yn ? compareDigits(x, y) : xn ? 1 : yn ? -1 : byteCompare(x, y);
    if (c !== 0) return c;
  }
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}

function compareParsed(a: Pep440, b: Pep440): Ordering {
  let c: Ordering = compareDigits(a.epoch, b.epoch);
  if (c !== 0) return c;
  const n = Math.max(a.release.length, b.release.length);
  for (let k = 0; k < n; k++) {
    c = compareDigits(a.release[k] ?? "0", b.release[k] ?? "0");
    if (c !== 0) return c;
  }
  c = cmpKey(preKey(a), preKey(b));
  if (c !== 0) return c;
  c = cmpKey(a.post === null ? [-1, "0"] : [0, a.post], b.post === null ? [-1, "0"] : [0, b.post]);
  if (c !== 0) return c;
  c = cmpKey(a.dev === null ? [1, "0"] : [0, a.dev], b.dev === null ? [1, "0"] : [0, b.dev]);
  if (c !== 0) return c;
  return compareLocal(a.local, b.local);
}

function print(v: Pep440): string {
  let out = v.epoch === "0" ? "" : `${v.epoch}!`;
  out += v.release.join(".");
  if (v.pre !== null) out += `${PRE_LABEL[v.pre.kind]}${v.pre.n}`;
  if (v.post !== null) out += `.post${v.post}`;
  if (v.dev !== null) out += `.dev${v.dev}`;
  if (v.local.length > 0) out += `+${v.local.join(".")}`;
  return out;
}

export const pep440 = comparatorOf(parse, print, compareParsed);
