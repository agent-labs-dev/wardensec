// The few value schemas the template parameters need, without a package. The install gate's zip is a trust-path build
// that may hold only relative modules and node: builtins, and the gate derives template parameters through
// param-sources.ts, so those sources cannot be zod schemas.

export type Parsed<T> = { readonly success: true; readonly data: T } | { readonly success: false };

/** What a value source parses its raw value with: a zod schema satisfies it, and so does every schema here. */
export interface Schema<T = unknown> {
  safeParse(value: unknown): Parsed<T>;
}

const no = { success: false } as const;

export class StringSchema implements Schema<string> {
  constructor(
    private readonly patterns: readonly RegExp[] = [],
    private readonly checks: readonly ((value: string) => boolean)[] = [],
  ) {}
  regex(pattern: RegExp): StringSchema {
    return new StringSchema([...this.patterns, pattern], this.checks);
  }
  refine(check: (value: string) => boolean): StringSchema {
    return new StringSchema(this.patterns, [...this.checks, check]);
  }
  safeParse(value: unknown): Parsed<string> {
    if (typeof value !== "string") return no;
    for (const p of this.patterns) {
      p.lastIndex = 0;
      if (!p.test(value)) return no;
    }
    for (const check of this.checks) {
      if (!check(value)) return no;
    }
    return { success: true, data: value };
  }
}

export class EnumSchema<T extends string> implements Schema<T> {
  constructor(private readonly values: readonly T[]) {}
  safeParse(value: unknown): Parsed<T> {
    return typeof value === "string" && (this.values as readonly string[]).includes(value)
      ? { success: true, data: value as T }
      : no;
  }
}

export class ArraySchema<T> implements Schema<T[]> {
  constructor(
    private readonly item: Schema<T>,
    private readonly bounds: { readonly min?: number; readonly max?: number } = {},
  ) {}
  min(n: number): ArraySchema<T> {
    return new ArraySchema(this.item, { ...this.bounds, min: n });
  }
  max(n: number): ArraySchema<T> {
    return new ArraySchema(this.item, { ...this.bounds, max: n });
  }
  safeParse(value: unknown): Parsed<T[]> {
    if (!Array.isArray(value)) return no;
    if (this.bounds.min !== undefined && value.length < this.bounds.min) return no;
    if (this.bounds.max !== undefined && value.length > this.bounds.max) return no;
    const out: T[] = [];
    for (const v of value) {
      const p = this.item.safeParse(v);
      if (!p.success) return no;
      out.push(p.data);
    }
    return { success: true, data: out };
  }
}

export class BooleanSchema implements Schema<boolean> {
  safeParse(value: unknown): Parsed<boolean> {
    return typeof value === "boolean" ? { success: true, data: value } : no;
  }
}

/** A plain object whose every own key passes one schema and every value another; the answer is a fresh object. */
export class RecordSchema<V> implements Schema<Record<string, V>> {
  constructor(
    private readonly key: Schema<string>,
    private readonly value: Schema<V>,
  ) {}
  safeParse(value: unknown): Parsed<Record<string, V>> {
    if (value === null || typeof value !== "object" || Array.isArray(value)) return no;
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return no;
    const out: Record<string, V> = {};
    for (const [k, v] of Object.entries(value)) {
      if (!this.key.safeParse(k).success) return no;
      const p = this.value.safeParse(v);
      if (!p.success) return no;
      Object.defineProperty(out, k, { value: p.data, enumerable: true, writable: true, configurable: true });
    }
    return { success: true, data: out };
  }
}

/** The builders, spelled as zod spells them so a source reads the same either way. */
export const s = Object.freeze({
  string: () => new StringSchema(),
  enum: <const T extends string>(values: readonly T[]) => new EnumSchema<T>(values),
  array: <T>(item: Schema<T>) => new ArraySchema<T>(item),
  boolean: () => new BooleanSchema(),
  record: <V>(key: Schema<string>, value: Schema<V>) => new RecordSchema<V>(key, value),
});
