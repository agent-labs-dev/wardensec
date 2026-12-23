import canonicalize from "canonicalize";
import {
  type FieldPath,
  FieldPath as FieldPathSchema,
  type JsonValue,
  type Sha256Hex,
  sha256Hex,
} from "../model/index.js";

// RFC 8785 canonical JSON.
export function canonicalJson(value: JsonValue): string {
  const out = canonicalize(value);
  if (out === undefined) throw new TypeError("value is not JSON-serializable");
  return out;
}

export function canonicalHash(value: JsonValue): Sha256Hex {
  return sha256Hex(canonicalJson(value));
}

// Hash of a path that is absent on one side of a diff. Distinct from sha256(canonical(null)) so "removed" and
// "set to null" never collide.
export const ABSENT_HASH: Sha256Hex = sha256Hex("");

// ahash = sha256(canonical(material ∪ fingerprints)). The union is keyed so a fingerprint can never collide with a
// material field of the same name; a swapped inline credential moves the ahash.
export function ahashFor(material: Record<string, JsonValue>, fingerprints: Record<string, JsonValue>): Sha256Hex {
  return canonicalHash({ fingerprints, material });
}

// vhash = sha256(canonical(volatile)); never drives CHANGED or suppressions.
export function vhashFor(volatile: Record<string, JsonValue>): Sha256Hex {
  return canonicalHash(volatile);
}

function isRecord(v: JsonValue): v is { [key: string]: JsonValue } {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// Every leaf of a JSON tree keyed by its dotted path ("material.MetadataOptions.HttpTokens",
// "material.Statement[0].Action[2]"). Empty objects and arrays are leaves.
export function leafPaths(
  value: JsonValue,
  prefix: string,
  out = new Map<string, JsonValue>(),
): Map<string, JsonValue> {
  if (Array.isArray(value)) {
    if (value.length === 0) out.set(prefix, []);
    for (let i = 0; i < value.length; i++) leafPaths(value[i] as JsonValue, `${prefix}[${i}]`, out);
    return out;
  }
  if (isRecord(value)) {
    const keys = Object.keys(value).sort();
    if (keys.length === 0) out.set(prefix, {});
    for (const k of keys) {
      const v = value[k];
      if (v !== undefined) leafPaths(v, `${prefix}.${k}`, out);
    }
    return out;
  }
  out.set(prefix, value);
  return out;
}

// True when every leaf path of the tree is a valid FieldPath: a normaliser bug that lets an untrusted key into a
// material path is caught here rather than in the differ.
export function invalidLeafPaths(value: JsonValue, prefix: string): FieldPath[] {
  const bad: FieldPath[] = [];
  for (const p of leafPaths(value, prefix).keys()) if (!FieldPathSchema.safeParse(p).success) bad.push(p);
  return bad;
}
