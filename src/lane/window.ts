// The lane's carried window (steps 1 and 3). One object per cycle, `lane/window/<cycle>.outputs.json`, written once
// (If-None-Match: *) and read back by the next cycle by its exact key (INT 3.9's trusted-state rule: the previous
// receipt names the cycle, never "the latest").

import { type Json, parseStrict } from "../authority/kernel/strictjson.js";
import { SeenIds } from "./drain.js";

export const WINDOW_SPAN_MS = 60 * 60_000;
export const WINDOW_CAPS = Object.freeze({
  links: 50_000,
  buckets: 50_000,
  members: 512,
  totalMembers: 200_000,
  marks: 50_000,
});
const MAX_LINEAGE_DEPTH = 64;
const KEY = /^[\x21-\x7e]{1,800}$/;
const CYCLE_ID = /^\d{8}T\d{6}Z-[0-9a-f]{8}$/;

export function windowKey(cycle: string): string {
  if (!CYCLE_ID.test(cycle)) throw new Error("not a cycle id");
  return `lane/window/${cycle}.outputs.json`;
}

interface Member {
  readonly at: number;
  readonly n: number;
}

// Drops the oldest entries past `max`; answers how many went.
function capped<V>(m: Map<string, V>, max: number): number {
  let n = 0;
  while (m.size > max) {
    const oldest = m.keys().next().value;
    if (oldest === undefined) break;
    m.delete(oldest);
    n++;
  }
  return n;
}

/** The largest total weight of members inside any span-long interval that contains `t` (two pointers, n log n). */
function burstOf(members: Iterable<Member>, t: number, span: number): number {
  const near = [...members].filter((m) => m.at >= t - span && m.at <= t + span).sort((a, b) => a.at - b.at);
  let best = 0;
  let sum = 0;
  let j = 0;
  for (let i = 0; i < near.length; i++) {
    const start = (near[i] as Member).at;
    if (start > t) break;
    while (j < near.length && (near[j] as Member).at <= start + span) {
      sum += (near[j] as Member).n;
      j++;
    }
    if (start + span >= t) best = Math.max(best, sum);
    sum -= (near[i] as Member).n;
  }
  return best;
}

export class LaneWindow {
  readonly seen: SeenIds;
  private readonly links = new Map<string, { readonly p: string; readonly at: number }>();
  private readonly series = new Map<string, Map<string, Member>>();
  private readonly marks = new Map<string, number>();
  private total = 0;
  // Entries dropped by a ceiling (never by age) since the last takeEvicted (eviction is loud).
  private evicted = 0;

  constructor(seen: SeenIds = new SeenIds()) {
    this.seen = seen;
  }

  /** The root of `key`'s lineage: follow creator links up, bounded and cycle-safe. */
  rootOf(key: string): string {
    let cur = key;
    const visited = new Set<string>([cur]);
    for (let i = 0; i < MAX_LINEAGE_DEPTH; i++) {
      const up = this.links.get(cur);
      if (up === undefined || visited.has(up.p)) return cur;
      visited.add(up.p);
      cur = up.p;
    }
    return cur;
  }

  /** Whether `key` has a creator link (it was created or minted inside the window). */
  linked(key: string): boolean {
    return this.links.has(key);
  }

  /**
   * Record that `parent` created or minted `child`. The first creator stands (a later link cannot re-parent a child out
   * of its lineage), and a link that would close a loop is not recorded.
   */
  link(child: string, parent: string, at: number): void {
    if (!KEY.test(child) || !KEY.test(parent) || child === parent || this.links.has(child)) return;
    let cur = parent;
    for (let i = 0; i < MAX_LINEAGE_DEPTH; i++) {
      const up = this.links.get(cur);
      if (up === undefined) break;
      if (up.p === child) return;
      cur = up.p;
    }
    this.links.set(child, { p: parent, at });
    this.evicted += capped(this.links, WINDOW_CAPS.links);
  }

  /** Add (or refresh) a timed member of a series. */
  add(bucket: string, member: string, at: number, n = 1): void {
    if (!KEY.test(bucket) || !KEY.test(member) || !Number.isFinite(at)) return;
    let s = this.series.get(bucket);
    if (s === undefined) {
      s = new Map();
    } else {
      this.series.delete(bucket);
    }
    this.series.set(bucket, s);
    const prev = s.get(member);
    s.delete(member);
    s.set(member, { at: prev === undefined ? at : Math.max(prev.at, at), n: Math.max(1, Math.floor(n)) });
    const before = s.size;
    this.evicted += capped(s, WINDOW_CAPS.members);
    this.total += (prev === undefined ? 1 : 0) - (before - s.size);
    // Oldest buckets go first when there are too many, or too many members in all.
    while (this.series.size > WINDOW_CAPS.buckets || this.total > WINDOW_CAPS.totalMembers) {
      const oldest = this.series.keys().next().value;
      if (oldest === undefined || oldest === bucket) break;
      const gone = this.series.get(oldest)?.size ?? 0;
      this.total -= gone;
      this.evicted += gone;
      this.series.delete(oldest);
    }
  }

  /** The most members' weight of `bucket` in any `span`-long interval containing `t` (arrival order does not matter). */
  burst(bucket: string, t: number, span: number): number {
    const s = this.series.get(bucket);
    return s === undefined ? 0 : burstOf(s.values(), t, span);
  }

  /** A single selected value, carried and pruned like other timed members. A late older event cannot replace it. */
  select(bucket: string, value: string, at: number): void {
    if (!KEY.test(bucket) || !KEY.test(value) || !Number.isFinite(at)) return;
    const prior = this.series.get(bucket);
    if (prior !== undefined) {
      for (const m of prior.values()) if (m.at > at) return;
      this.total -= prior.size;
      this.series.delete(bucket);
    }
    this.add(bucket, value, at);
  }

  selected(bucket: string): string | undefined {
    return this.series.get(bucket)?.keys().next().value;
  }

  /** Mark `key` at `at`; true when it was not already marked. */
  mark(key: string, at: number): boolean {
    if (!KEY.test(key)) return false;
    const prev = this.marks.get(key);
    this.marks.delete(key);
    this.marks.set(key, prev === undefined ? at : Math.max(prev, at));
    this.evicted += capped(this.marks, WINDOW_CAPS.marks);
    return prev === undefined;
  }

  marked(key: string): boolean {
    return this.marks.has(key);
  }

  /** How many entries a ceiling dropped since the last call, the id set's included; resets the count. */
  takeEvicted(): number {
    const n = this.evicted + this.seen.takeEvicted();
    this.evicted = 0;
    return n;
  }

  /** Drop everything older than the 60-minute span before `now`, and ids past their 24 hours. */
  prune(now: number): void {
    const floor = now - WINDOW_SPAN_MS;
    for (const [k, v] of this.links) if (v.at < floor) this.links.delete(k);
    for (const [b, s] of this.series) {
      for (const [m, v] of s) if (v.at < floor) s.delete(m);
      if (s.size === 0) this.series.delete(b);
    }
    this.recount();
    for (const [k, at] of this.marks) if (at < floor) this.marks.delete(k);
    this.seen.prune(now);
  }

  private recount(): void {
    let n = 0;
    for (const s of this.series.values()) n += s.size;
    this.total = n;
  }

  get sizes(): { readonly links: number; readonly buckets: number; readonly members: number; readonly marks: number } {
    let members = 0;
    for (const s of this.series.values()) members += s.size;
    return { links: this.links.size, buckets: this.series.size, members, marks: this.marks.size };
  }

  /** The window's object for `cycle`, pruned at `now`. Deterministic: the same window writes the same bytes. */
  serialise(cycle: string, now: number): string {
    if (!CYCLE_ID.test(cycle)) throw new Error("not a cycle id");
    this.prune(now);
    return JSON.stringify({
      v: 1,
      cycle,
      written_at: now,
      seen: this.seen.entries(),
      links: [...this.links].map(([c, v]) => [c, v.p, v.at]),
      series: [...this.series].map(([b, s]) => [b, [...s].map(([m, v]) => [m, v.at, v.n])]),
      marks: [...this.marks],
    });
  }

  /** A window object read back, or null when it is not one exactly (never throws). Pruned at `now`. */
  static parse(text: string, cycle: string, now: number): LaneWindow | null {
    if (typeof text !== "string") return null;
    const r = parseStrict(text);
    if (!r.ok) return null;
    const o = r.value;
    if (!isObj(o)) return null;
    const keys = Object.keys(o).sort().join(",");
    if (keys !== "cycle,links,marks,seen,series,v,written_at") return null;
    if (o.v !== 1 || o.cycle !== cycle || !isTime(o.written_at)) return null;
    const seen = o.seen;
    const links = o.links;
    const series = o.series;
    const marks = o.marks;
    if (!Array.isArray(seen) || !Array.isArray(links) || !Array.isArray(series) || !Array.isArray(marks)) return null;
    if (links.length > WINDOW_CAPS.links || series.length > WINDOW_CAPS.buckets || marks.length > WINDOW_CAPS.marks) {
      return null;
    }
    const seenEntries: [string, number][] = [];
    for (const e of seen) {
      if (!pair(e)) return null;
      seenEntries.push([e[0], e[1]]);
    }
    const w = new LaneWindow(SeenIds.restore(seenEntries, now));
    for (const e of links) {
      if (!Array.isArray(e) || e.length !== 3) return null;
      const [c, p, at] = e;
      if (typeof c !== "string" || typeof p !== "string" || !KEY.test(c) || !KEY.test(p) || !isTime(at)) return null;
      w.links.set(c, { p, at });
    }
    for (const e of series) {
      if (!Array.isArray(e) || e.length !== 2) return null;
      const [b, ms] = e;
      if (typeof b !== "string" || !KEY.test(b) || !Array.isArray(ms) || ms.length > WINDOW_CAPS.members) return null;
      const s = new Map<string, Member>();
      for (const m of ms) {
        if (!Array.isArray(m) || m.length !== 3) return null;
        const [k, at, n] = m;
        if (typeof k !== "string" || !KEY.test(k) || !isTime(at) || !Number.isInteger(n) || (n as number) < 1) {
          return null;
        }
        s.set(k, { at: at as number, n: n as number });
      }
      w.series.set(b, s);
      w.total += s.size;
      if (w.total > WINDOW_CAPS.totalMembers) return null;
    }
    for (const e of marks) {
      if (!pair(e)) return null;
      w.marks.set(e[0], e[1]);
    }
    w.prune(now);
    return w;
  }
}

function isObj(v: Json | undefined): v is { readonly [k: string]: Json } {
  return v !== undefined && v !== null && typeof v === "object" && !Array.isArray(v);
}

function isTime(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

function pair(e: Json): e is readonly [string, number] {
  return Array.isArray(e) && e.length === 2 && typeof e[0] === "string" && KEY.test(e[0]) && isTime(e[1]);
}
