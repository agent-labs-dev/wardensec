import { createHmac } from "node:crypto";
import type { KeyedHash } from "../../model/index.js";
import type { KeyedHasher } from "../handles.js";

// Deterministic [0,1) source so handle numbering is reproducible in tests (mulberry32). It lives in
// src/testing/rng.ts now; this re-export keeps every older import working.
export { seededRng } from "../../testing/rng.js";

// HMAC-SHA256(key, value)[0:32] — the keyed hash, computed locally so tests never depend on fieldpolicy/.
export function keyedHasher(key: string | Uint8Array = "test-fingerprint-key"): KeyedHasher {
  return (value: string): KeyedHash => createHmac("sha256", key).update(value).digest("hex").slice(0, 32);
}
