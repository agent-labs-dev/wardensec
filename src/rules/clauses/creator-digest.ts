import { createHash } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import { isObject } from "../../authority/kernel/kinds/read.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";

/** Principals one day's digest keeps; past it the day is incomplete. */
export const MAX_PRINCIPALS = 5_000;
const H32 = /^[0-9a-f]{32}$/;
export const DIGEST_INDEX_SUFFIX = /^\d{2}\/\d{2}-\d{2}\.json$/;

interface Principal {
  c: number | null;
  l: number | null;
  n: Record<string, number>;
  m: Record<string, number>;
  t: number[];
}

export interface DayDigest {
  readonly day: string;
  readonly verified?: boolean;
  complete: boolean;
  /** The index objects folded, as their key below the day (`HH/MM-SS.json`). */
  readonly folded: Set<string>;
  readonly p: Map<string, Principal>;
}

export const h32 = (s: string): string => createHash("sha256").update(s, "utf8").digest("hex").slice(0, 32);
const ms = (v: Json | undefined): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

export function serialiseDigest(d: DayDigest): string {
  const p: Record<string, Json> = {};
  for (const [k, v] of d.p) p[k] = { c: v.c, l: v.l, n: v.n, m: v.m, t: v.t };
  return canon({ v: d.verified === true ? 2 : 1, day: d.day, complete: d.complete, folded: [...d.folded].sort(), p });
}

/** A digest read back: null for anything that is not exactly what serialiseDigest writes. */
export function parseDigest(text: string, day: string): DayDigest | null {
  const r = parseStrict(text);
  if (!r.ok || !isObject(r.value)) return null;
  const { v, day: d, complete, folded, p } = r.value;
  if ((v !== 1 && v !== 2) || d !== day || typeof complete !== "boolean" || !Array.isArray(folded) || !isObject(p))
    return null;
  if (!folded.every((k) => typeof k === "string" && DIGEST_INDEX_SUFFIX.test(k))) return null;
  const out: DayDigest = { day, verified: v === 2, complete, folded: new Set(folded as string[]), p: new Map() };
  for (const [k, e] of Object.entries(p)) {
    if (!H32.test(k) || !isObject(e) || !isObject(e.n) || !isObject(e.m) || !Array.isArray(e.t)) return null;
    if (!(e.c === null || ms(e.c)) || !(e.l === null || ms(e.l)) || (e.c === null) !== (e.l === null)) return null;
    if (typeof e.c === "number" && typeof e.l === "number" && e.l < e.c) return null;
    const n: Record<string, number> = {};
    for (const [nk, nv] of Object.entries(e.n)) {
      if (!H32.test(nk) || !ms(nv)) return null;
      n[nk] = nv;
    }
    const m: Record<string, number> = {};
    for (const [nk, nv] of Object.entries(e.m)) {
      const first = n[nk];
      if (!H32.test(nk) || !ms(nv) || first === undefined || nv < first) return null;
      m[nk] = nv;
    }
    if (Object.keys(m).length !== Object.keys(n).length) return null;
    if (!e.t.every(ms)) return null;
    out.p.set(k, {
      c: e.c as number | null,
      l: e.l as number | null,
      n,
      m,
      t: [...(e.t as number[])],
    });
  }
  return out.p.size > MAX_PRINCIPALS ? null : out;
}
