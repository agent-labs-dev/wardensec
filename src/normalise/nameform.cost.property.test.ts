import { describe, expect, it } from "vitest";
import { loadPinnedPsl } from "../model/psl.js";
import {
  boundedDistance,
  classifyNames,
  editBudget,
  NAMEFORM_INSERT_COMPARISONS,
  NAMEFORM_OPS_PER_RUN,
  NAMEFORM_QUERY_COMPARISONS,
  type NameEntry,
  skeleton,
} from "./nameform.js";

// Cost of name forms (closes O7 part 2 and I14): every comparison is counted, the count is linear in the input whatever
// the input looks like, the run budget is never exceeded, and below the caps the BK-tree finds exactly the mimics a
// brute-force scan finds.

const psl = loadPinnedPsl();

function rng(seed: number): () => number {
  let x = seed >>> 0 || 1;
  return () => {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    return (x >>> 0) / 0x1_0000_0000;
  };
}

const ALPHA = "abcdefghijklmnopqrstuvwxyz0123456789-";

function word(r: () => number, min: number, max: number): string {
  const n = min + Math.floor(r() * (max - min + 1));
  let s = "";
  for (let i = 0; i < n; i++) s += ALPHA[Math.floor(r() * ALPHA.length)];
  return s;
}

function mutate(r: () => number, s: string): string {
  const i = Math.floor(r() * s.length);
  const c = ALPHA[Math.floor(r() * ALPHA.length)] ?? "x";
  const op = Math.floor(r() * 3);
  return op === 0
    ? s.slice(0, i) + c + s.slice(i + 1)
    : op === 1
      ? s.slice(0, i) + c + s.slice(i)
      : s.slice(0, i) + s.slice(i + 1);
}

// An estate of existing names plus new names, a share of them one edit away from an existing name.
function estate(seed: number, existing: number, fresh: number): NameEntry[] {
  const r = rng(seed);
  const olds = Array.from({ length: existing }, () => word(r, 4, 24));
  const out: NameEntry[] = olds.map((name) => ({ name, new: false }));
  for (let i = 0; i < fresh; i++) {
    const base = olds[Math.floor(r() * olds.length)] ?? "x";
    out.push({ name: r() < 0.4 ? mutate(r, base) : word(r, 4, 24), new: true, creator: `p/${i % 7}` });
  }
  return out;
}

// The linear bound the design asks for: one comparison per name against the reserved prefixes, at most
// NAMEFORM_INSERT_COMPARISONS per existing name to build the tree and NAMEFORM_QUERY_COMPARISONS per new name to search.
function linearBound(entries: readonly NameEntry[]): number {
  const fresh = entries.filter((e) => e.new).length;
  return entries.length + (entries.length - fresh) * NAMEFORM_INSERT_COMPARISONS + fresh * NAMEFORM_QUERY_COMPARISONS;
}

function bruteMimics(entries: readonly NameEntry[]): boolean[] {
  const existing = entries.filter((e) => !e.new);
  return entries.map((e) => {
    if (!e.new) return false;
    const s = skeleton(e.name);
    const k = editBudget([...s].length);
    return existing.some((o) => o.name !== e.name && boundedDistance(s, skeleton(o.name), k) <= k);
  });
}

describe("name-form cost", () => {
  it("counts operations within a linear bound of the input, for random estates of growing size", () => {
    for (const [seed, existing, fresh] of [
      [1, 50, 10],
      [2, 500, 100],
      [3, 2_000, 400],
      [4, 6_000, 1_000],
    ] as const) {
      const entries = estate(seed, existing, fresh);
      const run = classifyNames(entries, { psl });
      expect(run.ops, `${existing}+${fresh}`).toBeLessThanOrEqual(linearBound(entries));
      expect(run.ops).toBeLessThanOrEqual(NAMEFORM_OPS_PER_RUN);
    }
  });

  it("stays linear on the shapes built to defeat a metric tree", () => {
    const shapes: NameEntry[][] = [
      // A graph bomb: a thousand identical roles collapse to one tree node.
      Array.from({ length: 1_000 }, () => ({ name: "bomb-role", new: false })),
      // A thousand near-identical names of one length: a narrow, deep tree.
      Array.from({ length: 1_000 }, (_, i) => ({ name: `role-${String(i).padStart(4, "0")}`, new: false })),
      // Every new name a near miss of the dense bucket above.
      [
        ...Array.from({ length: 1_000 }, (_, i) => ({ name: `role-${String(i).padStart(4, "0")}`, new: false })),
        ...Array.from({ length: 500 }, (_, i) => ({
          name: `rolf-${String(i).padStart(4, "0")}`,
          new: true,
          creator: "p/x",
        })),
      ],
      // Maximum-length names.
      Array.from({ length: 300 }, (_, i) => ({
        name: `${"a".repeat(120)}${String(i).padStart(8, "0")}`,
        new: i % 2 === 0,
      })),
    ];
    for (const entries of shapes) {
      const run = classifyNames(entries, { psl });
      expect(run.ops).toBeLessThanOrEqual(linearBound(entries));
      expect(run.forms).toHaveLength(entries.length);
    }
  });

  it("never exceeds the run budget, at any budget", () => {
    const entries = estate(9, 800, 400);
    for (const budget of [0, 1, 7, 100, 1_000, 5_000]) {
      const run = classifyNames(entries, { psl, opsBudget: budget });
      expect(run.ops).toBeLessThanOrEqual(budget);
      expect(run.partial).toBe(run.forms.some((f) => f.partial === true));
      for (const f of run.forms) if (f.partial === true) expect(f.form).toBe("plain");
      if (run.partial) expect(run.bounded_creators.length).toBeGreaterThan(0);
    }
  });

  it("finds exactly the mimics a brute-force scan finds when no cap is reached (differential)", () => {
    for (let seed = 11; seed < 31; seed++) {
      const entries = estate(seed, 120, 60);
      const run = classifyNames(entries, { psl });
      expect(run.partial).toBe(false);
      const brute = bruteMimics(entries);
      const got = run.forms.map((f) => f.form === "mimics_existing");
      // A name may carry a higher-precedence form; it must then not be a missed mimic.
      run.forms.forEach((f, i) => {
        if (f.form === "reserved_lookalike") got[i] = brute[i] ?? false;
      });
      expect(got, `seed ${seed}`).toEqual(brute);
    }
  });

  it("agrees with the full edit distance at every bound (differential)", () => {
    const r = rng(77);
    const full = (a: string, b: string): number => {
      const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array<number>(b.length).fill(0)]);
      for (let j = 1; j <= b.length; j++) (d[0] as number[])[j] = j;
      for (let i = 1; i <= a.length; i++) {
        for (let j = 1; j <= b.length; j++) {
          const row = d[i] as number[];
          const prev = d[i - 1] as number[];
          row[j] = Math.min(
            (prev[j] ?? 0) + 1,
            (row[j - 1] ?? 0) + 1,
            (prev[j - 1] ?? 0) + (a[i - 1] === b[j - 1] ? 0 : 1),
          );
        }
      }
      return (d[a.length] as number[])[b.length] ?? 0;
    };
    for (let n = 0; n < 2_000; n++) {
      const a = word(r, 0, 12);
      const b = r() < 0.5 ? mutate(r, mutate(r, a || "q")) : word(r, 0, 12);
      const k = Math.floor(r() * 4);
      const d = full(a, b);
      expect(boundedDistance(a, b, k), `${a} ${b} ${k}`).toBe(Math.min(d, k + 1));
    }
  });
});
