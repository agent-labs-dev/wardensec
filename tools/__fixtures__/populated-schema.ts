import { z } from "zod";

// Scalar examples for domain constraints. Objects, arrays and optional keys always come from the schema.
const examples: unknown[] = [
  "example",
  "123456789012",
  "us-east-1",
  "2026-01-01T00:00:00Z",
  "2026-01-01",
  "x-01",
  "a".repeat(64),
  "a".repeat(43),
  "a".repeat(32),
  "0".repeat(26),
  "f/2222222222",
  "LR-13",
  "V-009",
  "ev/one",
  "a/one",
  "t/one",
  "n/one",
  "act/one",
  "h/one",
  "p/one",
  "rule:V-009|account",
  "abcdefgh",
  "v1.0.0",
  "chart",
  "wardensec-hub",
  "cluster/group",
  "192.0.2.1/32",
  "sim/0123456789abcdef",
  "a***@b***",
  "/cases",
  "arn:aws:acm:us-east-1:123456789012:certificate/01234567-89ab-cdef-0123-456789abcdef",
  "t/00000000-0000-4000-8000-000000000001",
  "trail:one",
  true,
  1,
  0,
  60,
];

type Choices = ReadonlyMap<string, number>;
type Coverage = Map<string, boolean>;

function members(schema: z.ZodType, path: string, parents: Choices): Map<string, number>[] {
  const below = (s: unknown, k: string) => members(s as z.ZodType, `${path}.${k}`, parents);
  if (schema instanceof z.ZodDiscriminatedUnion) {
    return schema.options.flatMap((s, i) => {
      const choice = new Map(parents).set(path, i);
      return [choice, ...members(s as z.ZodType, `${path}.${i}`, choice)];
    });
  }
  if (schema instanceof z.ZodUnion)
    return schema.options.flatMap((s, i) => members(s as z.ZodType, `${path}.${i}`, new Map(parents).set(path, i)));
  if (schema instanceof z.ZodOptional || schema instanceof z.ZodNullable) return below(schema.unwrap(), "value");
  if (schema instanceof z.ZodObject) return Object.entries(schema.shape).flatMap(([k, s]) => below(s, k));
  if (schema instanceof z.ZodArray) return below(schema.element, "item");
  if (schema instanceof z.ZodRecord) return below(schema.valueType, "entry");
  if (schema instanceof z.ZodTuple) return schema.def.items.flatMap((s, i) => below(s, String(i)));
  return [];
}

export function unionChoices(schema: z.ZodType): Choices[] {
  return members(schema, "record", new Map());
}

export function assertUnionCoverage(coverage: Coverage): void {
  for (const [member, seen] of coverage) if (!seen) throw new Error(`Missing union member: ${member}`);
}

function walk(
  schema: z.ZodType,
  seed: unknown,
  path: string,
  verify: boolean,
  choices: Choices,
  coverage?: Coverage,
): unknown {
  if (verify && seed === undefined) throw new Error(`Missing populated field: ${path}`);
  const child = (s: z.ZodType, value: unknown, key: string) =>
    walk(s, value, `${path}.${key}`, verify, choices, coverage);
  if (schema instanceof z.ZodOptional || schema instanceof z.ZodNullable) {
    if (schema instanceof z.ZodNullable && seed === null) {
      const inner = schema.unwrap();
      if (!(inner instanceof z.ZodArray || inner instanceof z.ZodObject || inner instanceof z.ZodDiscriminatedUnion))
        return null;
      // A nullable estate name can be absent in a refined proposal. Containers with optional fields or arrays are populated.
      if (inner instanceof z.ZodObject && Object.values(inner.shape).every((s) => s instanceof z.ZodString))
        return null;
      if (verify) throw new Error(`Missing populated container: ${path}`);
    }
    return child(schema.unwrap() as z.ZodType, seed, "value");
  }
  if (schema instanceof z.ZodObject) {
    const source = (seed ?? {}) as Record<string, unknown>;
    return Object.fromEntries(Object.entries(schema.shape).map(([k, s]) => [k, child(s as z.ZodType, source[k], k)]));
  }
  if (schema instanceof z.ZodArray) {
    const items = Array.isArray(seed) ? seed : [];
    if (verify && !items.length) throw new Error(`Empty populated array: ${path}`);
    return (verify ? items : [items[0]]).map((v) => child(schema.element as z.ZodType, v, "item"));
  }
  if (schema instanceof z.ZodTuple) {
    return schema.def.items.map((s, i) => child(s as z.ZodType, Array.isArray(seed) ? seed[i] : undefined, String(i)));
  }
  if (schema instanceof z.ZodUnion) {
    const options = schema.options as readonly z.ZodType[];
    const matching = options.findIndex((s) => s.safeParse(seed).success);
    const i = choices.get(path) ?? Math.max(0, matching);
    const option = options[i];
    if (option) {
      if (coverage && schema instanceof z.ZodDiscriminatedUnion) {
        for (const [n] of options.entries()) {
          const member = `${path}.${n}`;
          coverage.set(member, coverage.get(member) === true || n === matching);
        }
      }
      return child(option, i === matching ? seed : undefined, String(i));
    }
  }
  if (schema instanceof z.ZodRecord) {
    const entries = Object.entries(seed ?? {});
    if (!entries.length) {
      const key = child(schema.keyType as z.ZodType, undefined, "key");
      entries.push([String(key), undefined]);
    }
    return Object.fromEntries(entries.map(([k, v]) => [k, child(schema.valueType as z.ZodType, v, "entry")]));
  }
  if (seed !== undefined && schema.safeParse(seed).success) return seed;
  const candidates =
    schema instanceof z.ZodEnum ? schema.options : schema instanceof z.ZodLiteral ? [...schema.values] : examples;
  for (const v of candidates) if (schema.safeParse(v).success) return v;
  throw new Error(`Missing domain example for ${path} (${schema.type})`);
}

export function populated<S extends z.ZodType>(schema: S, seed?: unknown, choices: Choices = new Map()): z.output<S> {
  return schema.parse(walk(schema, seed, "record", false, choices));
}

export function assertPopulated(schema: z.ZodType, stored: unknown, coverage?: Coverage): void {
  schema.parse(stored);
  walk(schema, stored, "record", true, new Map(), coverage);
}
