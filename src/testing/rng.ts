// Seeded randomness for tests. Every property and differential test draws from mulberry32 with a fixed seed, so a
// failure reproduces exactly.

// mulberry32: a deterministic source of numbers in [0, 1).
export function seededRng(seed = 1): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// A small helper over seededRng for building generated inputs.
export class Rand {
  private readonly next: () => number;

  constructor(readonly seed: number) {
    this.next = seededRng(seed);
  }

  // A number in [0, 1).
  float(): number {
    return this.next();
  }

  // An integer in [lo, hi], both ends included. Both ends must be safe integers.
  int(lo: number, hi: number): number {
    if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || hi < lo) {
      throw new RangeError("Rand.int needs safe integers with lo <= hi");
    }
    // Two draws give 64 bits, more than the 53 a safe range can need.
    const span = hi - lo + 1;
    if (span <= 4294967296) return lo + Math.floor(this.next() * span);
    const wide = Math.floor(this.next() * 2097152) * 4294967296 + Math.floor(this.next() * 4294967296);
    return lo + (wide % span);
  }

  // True with probability p.
  chance(p: number): boolean {
    return this.next() < p;
  }

  // One element of a non-empty list.
  pick<T>(items: readonly T[]): T {
    if (items.length === 0) throw new RangeError("Rand.pick needs a non-empty list");
    return items[this.int(0, items.length - 1)] as T;
  }

  // A copy of the list in a seeded order (Fisher-Yates).
  shuffle<T>(items: readonly T[]): T[] {
    const out = [...items];
    for (let i = out.length - 1; i > 0; i -= 1) {
      const j = this.int(0, i);
      [out[i], out[j]] = [out[j] as T, out[i] as T];
    }
    return out;
  }

  // A version-4-shaped UUID drawn from the seed: the eventID of a synthetic trail record (model/event.ts tidFor accepts
  // it), so a self-play variant's tids are its own and replay exactly.
  uuid(): string {
    const hex = (n: number): string =>
      Array.from({ length: n }, () => Math.floor(this.next() * 16).toString(16)).join("");
    const variant = "89ab"[Math.floor(this.next() * 4)] as string;
    return `${hex(8)}-${hex(4)}-4${hex(3)}-${variant}${hex(3)}-${hex(12)}`;
  }
}

export interface PropertyOptions {
  seed: number;
  runs: number;
}

// Runs `check` once per case with a fresh Rand per case, seeded from the base seed and the case number.
export function property(options: PropertyOptions, check: (rand: Rand, index: number) => void): void {
  for (let i = 0; i < options.runs; i += 1) {
    const caseSeed = caseSeedOf(options.seed, i);
    try {
      check(new Rand(caseSeed), i);
    } catch (cause) {
      const detail = cause instanceof Error ? cause.message : String(cause);
      throw new Error(`property failed at seed ${options.seed}, case ${i} (case seed ${caseSeed}): ${detail}`, {
        cause,
      });
    }
  }
}

// The seed of one case: a fixed mix of the base seed and the case number, so cases are independent and each can be
// rerun alone.
export function caseSeedOf(seed: number, index: number): number {
  return (Math.imul(seed >>> 0, 0x9e3779b1) ^ Math.imul(index + 1, 0x85ebca6b)) >>> 0;
}
