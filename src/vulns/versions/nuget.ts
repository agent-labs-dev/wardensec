// NuGet versions: SemVer 2 widened the way NuGet.Versioning reads it.

import {
  allDigits,
  comparatorOf,
  compareDigits,
  comparePre,
  digitsEnd,
  isIdentCode,
  type Ordering,
  stripZeros,
} from "./common.js";

export interface NuGetVersion {
  readonly nums: readonly [string, string, string, string];
  readonly pre: readonly string[];
}

function labels(s: string): string[] | null {
  if (s.length === 0) return null;
  const ids = s.split(".");
  for (const id of ids) {
    if (id.length === 0) return null;
    for (let i = 0; i < id.length; i++) if (!isIdentCode(id.charCodeAt(i))) return null;
  }
  return ids;
}

function parse(s: string): NuGetVersion | null {
  let i = 0;
  const nums: string[] = [];
  for (;;) {
    const e = digitsEnd(s, i);
    if (e === i) return null;
    nums.push(stripZeros(s.slice(i, e)));
    i = e;
    if (nums.length < 4 && s.charCodeAt(i) === 0x2e) {
      i++;
      continue;
    }
    break;
  }
  while (nums.length < 4) nums.push("0");
  let pre: string[] = [];
  if (s.charCodeAt(i) === 0x2d) {
    let e = s.indexOf("+", i);
    if (e < 0) e = s.length;
    const ids = labels(s.slice(i + 1, e));
    if (ids === null) return null;
    pre = ids.map((x) => (allDigits(x) ? stripZeros(x) : x.toLowerCase()));
    i = e;
  }
  if (s.charCodeAt(i) === 0x2b) {
    if (labels(s.slice(i + 1)) === null) return null;
    i = s.length;
  }
  return i === s.length ? { nums: nums as unknown as NuGetVersion["nums"], pre } : null;
}

function compareParsed(a: NuGetVersion, b: NuGetVersion): Ordering {
  for (let k = 0; k < 4; k++) {
    const c = compareDigits(a.nums[k] as string, b.nums[k] as string);
    if (c !== 0) return c;
  }
  return comparePre(a.pre, b.pre);
}

function print(v: NuGetVersion): string {
  const core = v.nums[3] === "0" ? v.nums.slice(0, 3) : v.nums;
  return `${core.join(".")}${v.pre.length === 0 ? "" : `-${v.pre.join(".")}`}`;
}

export const nuget = comparatorOf(parse, print, compareParsed);
