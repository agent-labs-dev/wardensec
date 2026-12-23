// Maven version ordering: the ComparableVersion algorithm of Maven 3, reimplemented as a loop over code units.

import { byteCompare, comparatorOf, compareDigits, isAlnumCode, isDigitCode, type Ordering, sign } from "./common.js";

type Item =
  | { readonly t: "int"; readonly v: string }
  | { readonly t: "str"; readonly v: string }
  | { readonly t: "list"; readonly items: Item[] };

export interface MavenVersion {
  readonly text: string;
  readonly root: Item & { readonly t: "list" };
}

const QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
const RELEASE_INDEX = "5";

function strItem(raw: string, followedByDigit: boolean): Item {
  let v = raw;
  if (followedByDigit && v.length === 1) {
    if (v === "a") v = "alpha";
    else if (v === "b") v = "beta";
    else if (v === "m") v = "milestone";
  }
  if (v === "ga" || v === "final" || v === "release") v = "";
  else if (v === "cr") v = "rc";
  return { t: "str", v };
}

function isNull(it: Item): boolean {
  if (it.t === "int") return compareDigits(it.v, "0") === 0;
  if (it.t === "str") return it.v === "";
  return it.items.length === 0;
}

function normalise(list: Item & { t: "list" }): void {
  for (const it of list.items) if (it.t === "list") normalise(it);
  for (let i = list.items.length - 1; i >= 0; i--) {
    const last = list.items[i] as Item;
    if (isNull(last)) list.items.splice(i, 1);
    else if (last.t !== "list") break;
  }
}

function parse(input: string): MavenVersion | null {
  let s = "";
  let anyDigit = false;
  for (let i = 0; i < input.length; i++) {
    const c = input.charCodeAt(i);
    if (c >= 0x41 && c <= 0x5a) s += String.fromCharCode(c + 32);
    else if (isAlnumCode(c) || c === 0x2e || c === 0x2d || c === 0x5f) s += input[i];
    else return null;
    if (isDigitCode(c)) anyDigit = true;
  }
  if (!anyDigit) return null;
  const root: Item & { t: "list" } = { t: "list", items: [] };
  let list = root;
  const open = (): void => {
    const next: Item & { t: "list" } = { t: "list", items: [] };
    list.items.push(next);
    list = next;
  };
  const word = (digit: boolean, text: string): Item => (digit ? { t: "int", v: text } : strItem(text, false));
  let isDigit = false;
  let start = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x2e) {
      list.items.push(i === start ? { t: "int", v: "0" } : word(isDigit, s.slice(start, i)));
      start = i + 1;
    } else if (c === 0x2d) {
      list.items.push(i === start ? { t: "int", v: "0" } : word(isDigit, s.slice(start, i)));
      start = i + 1;
      open();
    } else if (isDigitCode(c)) {
      if (!isDigit && i > start) {
        list.items.push(strItem(s.slice(start, i), true));
        start = i;
        open();
      }
      isDigit = true;
    } else {
      if (isDigit && i > start) {
        list.items.push({ t: "int", v: s.slice(start, i) });
        start = i;
        open();
      }
      isDigit = false;
    }
  }
  if (s.length > start) list.items.push(word(isDigit, s.slice(start)));
  normalise(root);
  return { text: s, root };
}

function qualifier(v: string): string {
  const i = QUALIFIERS.indexOf(v);
  return i < 0 ? `${QUALIFIERS.length}-${v}` : String(i);
}

// Item.compareTo(other), where `other` is null at the end of the shorter list.
function cmp(a: Item, b: Item | null): Ordering {
  if (a.t === "int") {
    if (b === null) return isNull(a) ? 0 : 1;
    if (b.t === "int") return compareDigits(a.v, b.v);
    return 1;
  }
  if (a.t === "str") {
    if (b === null) return byteCompare(qualifier(a.v), RELEASE_INDEX);
    if (b.t === "str") return byteCompare(qualifier(a.v), qualifier(b.v));
    return -1;
  }
  if (b === null) {
    const first = a.items[0];
    return first === undefined ? 0 : cmp(first, null);
  }
  if (b.t === "int") return -1;
  if (b.t === "str") return 1;
  const n = Math.max(a.items.length, b.items.length);
  for (let k = 0; k < n; k++) {
    const l = a.items[k];
    const r = b.items[k];
    let c: Ordering;
    if (l === undefined) c = r === undefined ? 0 : sign(-cmp(r, null));
    else c = cmp(l, r ?? null);
    if (c !== 0) return c;
  }
  return 0;
}

export const maven = comparatorOf(
  parse,
  (v: MavenVersion) => v.text,
  (a, b) => cmp(a.root, b.root),
);
