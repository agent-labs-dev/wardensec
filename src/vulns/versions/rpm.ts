// The rpm comparator (rpm's rpmvercmp and EVR order, rpm 4.15+): [epoch:]version[-release], compared epoch
// (numerically), then version, then release.

import { comparatorOf, compareDigits, isAlnumCode, isAlphaCode, isDigitCode, type Ordering, sign } from "./common.js";

export interface RpmVersion {
  readonly epoch: string;
  readonly version: string;
  // "" when absent.
  readonly release: string;
}

// rpm allows alphanumerics and . _ + ~ ^ in version and release ("-" separates them, ":" ends the epoch).
function validPart(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!(isAlnumCode(c) || c === 0x2e || c === 0x5f || c === 0x2b || c === 0x7e || c === 0x5e)) return false;
  }
  return true;
}

function parse(s: string): RpmVersion | null {
  let rest = s;
  let epoch = "0";
  const colon = s.indexOf(":");
  if (colon !== -1) {
    const e = s.slice(0, colon);
    if (e.length === 0) return null;
    for (let i = 0; i < e.length; i++) if (!isDigitCode(e.charCodeAt(i))) return null;
    let z = 0;
    while (z < e.length - 1 && e.charCodeAt(z) === 0x30) z++;
    epoch = e.slice(z);
    rest = s.slice(colon + 1);
  }
  const dash = rest.indexOf("-");
  if (dash === -1) return validPart(rest) ? { epoch, version: rest, release: "" } : null;
  const version = rest.slice(0, dash);
  const release = rest.slice(dash + 1);
  return validPart(version) && validPart(release) ? { epoch, version, release } : null;
}

const TILDE = 0x7e;
const CARET = 0x5e;

export function rpmvercmp(a: string, b: string): Ordering {
  if (a === b) return 0;
  let i = 0;
  let j = 0;
  const at = (s: string, k: number): number => (k < s.length ? s.charCodeAt(k) : 0);
  while (i < a.length || j < b.length) {
    while (i < a.length && !isAlnumCode(at(a, i)) && at(a, i) !== TILDE && at(a, i) !== CARET) i++;
    while (j < b.length && !isAlnumCode(at(b, j)) && at(b, j) !== TILDE && at(b, j) !== CARET) j++;
    const ca = at(a, i);
    const cb = at(b, j);
    if (ca === TILDE || cb === TILDE) {
      if (ca !== TILDE) return 1;
      if (cb !== TILDE) return -1;
      i++;
      j++;
      continue;
    }
    if (ca === CARET || cb === CARET) {
      if (i >= a.length) return -1;
      if (j >= b.length) return 1;
      if (ca !== CARET) return 1;
      if (cb !== CARET) return -1;
      i++;
      j++;
      continue;
    }
    if (i >= a.length || j >= b.length) break;
    const numeric = isDigitCode(ca);
    const same = numeric ? isDigitCode : isAlphaCode;
    let ei = i;
    while (ei < a.length && same(at(a, ei))) ei++;
    let ej = j;
    while (ej < b.length && same(at(b, ej))) ej++;
    // The two segments are of different types: a numeric segment is newer.
    if (ej === j) return numeric ? 1 : -1;
    const sa = a.slice(i, ei);
    const sb = b.slice(j, ej);
    const c = numeric ? compareDigits(sa, sb) : sa < sb ? -1 : sa > sb ? 1 : 0;
    if (c !== 0) return c;
    i = ei;
    j = ej;
  }
  if (i >= a.length && j >= b.length) return 0;
  return i >= a.length ? -1 : 1;
}

function compareParsed(a: RpmVersion, b: RpmVersion): Ordering {
  return sign(compareDigits(a.epoch, b.epoch) || rpmvercmp(a.version, b.version) || rpmvercmp(a.release, b.release));
}

function print(v: RpmVersion): string {
  const head = v.epoch === "0" ? "" : `${v.epoch}:`;
  return `${head}${v.version}${v.release === "" ? "" : `-${v.release}`}`;
}

export const rpm = comparatorOf(parse, print, compareParsed);
