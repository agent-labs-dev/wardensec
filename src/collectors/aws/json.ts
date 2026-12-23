import canonicalize from "canonicalize";
import type { JsonValue } from "../../model/primitives.js";
import { type Sha256Hex, sha256Hex } from "../../model/primitives.js";

// SDK responses carry Dates, byte arrays and undefined; a page must be plain JSON before it is hashed, measured or
// handed to the normaliser (stage 3 canonicalises what it receives).
export function jsonReady(value: unknown): JsonValue {
  if (value === null || value === undefined) return null;
  if (typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value === "bigint") return value.toString();
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value.toISOString();
  if (value instanceof Uint8Array) return Buffer.from(value).toString("base64");
  if (Array.isArray(value)) return value.map((v) => jsonReady(v));
  if (typeof value === "object") {
    const out: Record<string, JsonValue> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v === undefined || typeof v === "function" || typeof v === "symbol") continue;
      out[k] = jsonReady(v);
    }
    return out;
  }
  return null;
}

// Drops the SDK envelope; everything else in the response is the page.
export function withoutMetadata(out: object): Record<string, unknown> {
  const { $metadata: _ignored, ...rest } = out as Record<string, unknown>;
  return rest;
}

export function pageDigest(body: JsonValue): Sha256Hex {
  return sha256Hex(canonicalize(body) ?? "null");
}

export function pageBytes(body: JsonValue): number {
  return Buffer.byteLength(JSON.stringify(body), "utf8");
}
