// The dpkg comparator (Debian Policy 5.6.12): [epoch:]upstream_version[-debian_revision], compared epoch first
// (numerically), then upstream and revision by dpkg's verrevcmp: alternating non-digit and digit runs, where in
// non-digit runs "~" sorts before everything (even the end of the string) and letters before the other punctuation, and
// digit runs compare as integers.

import { comparatorOf, compareDigits, isAlnumCode, isAlphaCode, isDigitCode, type Ordering, sign } from "./common.js";

export interface DpkgVersion {
  // Digits with leading zeros removed ("0" when absent).
  readonly epoch: string;
  readonly upstream: string;
  // "" when absent.
  readonly revision: string;
}

function allDigits(s: string): boolean {
  if (s.length === 0) return false;
  for (let i = 0; i < s.length; i++) if (!isDigitCode(s.charCodeAt(i))) return false;
  return true;
}

function stripZeros(d: string): string {
  let i = 0;
  while (i < d.length - 1 && d.charCodeAt(i) === 0x30) i++;
  return d.slice(i);
}

// Policy: upstream is alphanumerics and . + - ~ and starts with a digit; the revision is alphanumerics and . + ~.
function validPart(s: string, hyphen: boolean): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (isAlnumCode(c) || c === 0x2e || c === 0x2b || c === 0x7e) continue;
    if (hyphen && c === 0x2d) continue;
    return false;
  }
  return true;
}

function parse(s: string): DpkgVersion | null {
  let rest = s;
  let epoch = "0";
  const colon = s.indexOf(":");
  if (colon !== -1) {
    const e = s.slice(0, colon);
    if (!allDigits(e)) return null;
    epoch = stripZeros(e);
    rest = s.slice(colon + 1);
  }
  let upstream = rest;
  let revision = "";
  const dash = rest.lastIndexOf("-");
  if (dash !== -1) {
    upstream = rest.slice(0, dash);
    revision = rest.slice(dash + 1);
    if (revision.length === 0 || !validPart(revision, false)) return null;
  }
  if (upstream.length === 0 || !isDigitCode(upstream.charCodeAt(0)) || !validPart(upstream, true)) return null;
  return { epoch, upstream, revision };
}

// dpkg's lexical weight of one character of a non-digit run; the end of the string weighs 0.
function weight(s: string, i: number): number {
  if (i >= s.length) return 0;
  const c = s.charCodeAt(i);
  if (isDigitCode(c)) return 0;
  if (isAlphaCode(c)) return c;
  if (c === 0x7e) return -1;
  return c + 256;
}

export function verrevcmp(a: string, b: string): Ordering {
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    while ((i < a.length && !isDigitCode(a.charCodeAt(i))) || (j < b.length && !isDigitCode(b.charCodeAt(j)))) {
      const d = weight(a, i) - weight(b, j);
      if (d !== 0) return sign(d);
      i++;
      j++;
    }
    let ei = i;
    while (ei < a.length && isDigitCode(a.charCodeAt(ei))) ei++;
    let ej = j;
    while (ej < b.length && isDigitCode(b.charCodeAt(ej))) ej++;
    const c = compareDigits(ei > i ? a.slice(i, ei) : "0", ej > j ? b.slice(j, ej) : "0");
    if (c !== 0) return c;
    i = ei;
    j = ej;
  }
  return 0;
}

function compareParsed(a: DpkgVersion, b: DpkgVersion): Ordering {
  return compareDigits(a.epoch, b.epoch) || verrevcmp(a.upstream, b.upstream) || verrevcmp(a.revision, b.revision);
}

function print(v: DpkgVersion): string {
  const head = v.epoch === "0" ? "" : `${v.epoch}:`;
  return `${head}${v.upstream}${v.revision === "" ? "" : `-${v.revision}`}`;
}

export const dpkg = comparatorOf(parse, print, compareParsed);
