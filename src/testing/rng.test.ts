import { describe, expect, it } from "vitest";
import { tidFor } from "../model/index.js";
import { seededRng as fromFixture } from "../normalise/__fixtures__/ctx.js";
import { caseSeedOf, property, Rand, seededRng } from "./rng.js";

// moved mulberry32 here. Every recorded handle number in older tests depends on its exact sequence.

describe("seededRng", () => {
  it("keeps the mulberry32 sequence the older tests were recorded with", () => {
    const r = seededRng(1);
    expect([r(), r(), r()].map((x) => x * 4294967296)).toEqual([2693262067, 11749833, 2265367787]);
    const d = seededRng();
    expect(d() * 4294967296).toBe(2693262067);
  });

  it("is the same function the normalise fixture re-exports", () => {
    expect(fromFixture).toBe(seededRng);
  });
});

describe("Rand", () => {
  it("draws integers inside the bounds, both ends included, for narrow and wide ranges", () => {
    const rand = new Rand(3);
    const seen = new Set<number>();
    for (let i = 0; i < 2_000; i += 1) {
      const n = rand.int(-2, 2);
      expect(n).toBeGreaterThanOrEqual(-2);
      expect(n).toBeLessThanOrEqual(2);
      seen.add(n);
      const w = rand.int(-Number.MAX_SAFE_INTEGER, Number.MAX_SAFE_INTEGER);
      expect(Number.isSafeInteger(w)).toBe(true);
    }
    expect([...seen].sort()).toEqual([-1, -2, 0, 1, 2]);
  });

  it("refuses a range it cannot draw from", () => {
    const rand = new Rand(1);
    expect(() => rand.int(2, 1)).toThrow(RangeError);
    expect(() => rand.int(0, 2 ** 53)).toThrow(RangeError);
    expect(() => rand.pick([])).toThrow(RangeError);
  });

  it("repeats exactly for one seed", () => {
    const a = new Rand(42);
    const b = new Rand(42);
    for (let i = 0; i < 100; i += 1) expect(a.int(0, 1_000_000)).toBe(b.int(0, 1_000_000));
  });
});

describe("property", () => {
  it("names the seed and the case when a case fails, and the case reruns alone", () => {
    let drawn = -1;
    const run = () =>
      property({ seed: 7, runs: 50 }, (rand, i) => {
        const n = rand.int(0, 1_000_000);
        if (i === 31) {
          drawn = n;
          throw new Error("boom");
        }
      });
    expect(run).toThrow(`property failed at seed 7, case 31 (case seed ${caseSeedOf(7, 31)}): boom`);
    expect(new Rand(caseSeedOf(7, 31)).int(0, 1_000_000)).toBe(drawn);
  });
});

describe("Rand.shuffle and Rand.uuid", () => {
  it("shuffles a copy, keeping every element, in an order the seed fixes", () => {
    const items = Array.from({ length: 20 }, (_, i) => i);
    const a = new Rand(5).shuffle(items);
    expect([...a].sort((x, y) => x - y)).toEqual(items);
    expect(a).not.toEqual(items);
    expect(new Rand(5).shuffle(items)).toEqual(a);
    expect(items[0]).toBe(0);
  });

  it("draws UUIDs a trail record's eventID accepts, distinct and reproducible", () => {
    const r = new Rand(9);
    const ids = Array.from({ length: 500 }, () => r.uuid());
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(() => tidFor(id)).not.toThrow();
    const again = new Rand(9);
    expect(again.uuid()).toBe(ids[0]);
  });
});
