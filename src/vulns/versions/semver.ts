// SemVer 2.0.0 with pre-release: npm, Cargo, Kubernetes and most CPE products. major.minor.patch[-pre][+build].

import { allDigits, comparatorOf, compareDigits, comparePre, digitsEnd, isIdentCode, type Ordering } from "./common.js";

export interface SemVer {
  readonly major: string;
  readonly minor: string;
  readonly patch: string;
  readonly pre: readonly string[];
}

export interface SemVerOptions {
  // 0: no prefix, 1: an optional "v", 2: a required "v".
  readonly v: 0 | 1 | 2;
  // Go's shorthand: "v1" and "v1.2" when nothing follows.
  readonly short: boolean;
}

function noLeadingZero(d: string): boolean {
  return d.length === 1 || d.charCodeAt(0) !== 0x30;
}

function identifiers(s: string, numericNoZeros: boolean): string[] | null {
  if (s.length === 0) return null;
  const ids = s.split(".");
  for (const id of ids) {
    if (id.length === 0) return null;
    for (let i = 0; i < id.length; i++) if (!isIdentCode(id.charCodeAt(i))) return null;
    if (numericNoZeros && allDigits(id) && !noLeadingZero(id)) return null;
  }
  return ids;
}

export function parseSemVer(s: string, opts: SemVerOptions): SemVer | null {
  let i = 0;
  const hasV = s.charCodeAt(0) === 0x76;
  if (opts.v === 0 && hasV) return null;
  if (opts.v === 2 && !hasV) return null;
  if (hasV) i = 1;
  const nums: string[] = [];
  for (let k = 0; k < 3; k++) {
    if (k > 0) {
      if (i === s.length && opts.short) {
        nums.push("0");
        continue;
      }
      if (s.charCodeAt(i) !== 0x2e) return null;
      i++;
    }
    const e = digitsEnd(s, i);
    if (e === i) return null;
    const d = s.slice(i, e);
    if (!noLeadingZero(d)) return null;
    nums.push(d);
    i = e;
  }
  let pre: string[] = [];
  if (s.charCodeAt(i) === 0x2d) {
    let e = s.indexOf("+", i);
    if (e < 0) e = s.length;
    const ids = identifiers(s.slice(i + 1, e), true);
    if (ids === null) return null;
    pre = ids;
    i = e;
  }
  if (s.charCodeAt(i) === 0x2b) {
    if (identifiers(s.slice(i + 1), false) === null) return null;
    i = s.length;
  }
  if (i !== s.length) return null;
  return { major: nums[0] as string, minor: nums[1] as string, patch: nums[2] as string, pre };
}

export function compareSemVer(a: SemVer, b: SemVer): Ordering {
  const m = compareDigits(a.major, b.major);
  if (m !== 0) return m;
  const n = compareDigits(a.minor, b.minor);
  if (n !== 0) return n;
  const p = compareDigits(a.patch, b.patch);
  if (p !== 0) return p;
  return comparePre(a.pre, b.pre);
}

export function printSemVer(v: SemVer): string {
  return `${v.major}.${v.minor}.${v.patch}${v.pre.length === 0 ? "" : `-${v.pre.join(".")}`}`;
}

export const semver = comparatorOf((s) => parseSemVer(s, { v: 1, short: false }), printSemVer, compareSemVer);
export const semverStrict = comparatorOf((s) => parseSemVer(s, { v: 0, short: false }), printSemVer, compareSemVer);
