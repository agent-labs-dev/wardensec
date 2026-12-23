import type { JsonValue } from "../../model/index.js";
import { canonicalJson } from "../../normalise/canonical.js";

// Set-valued object lists (features, grants, permissions, associated policies) are sorted by their canonical JSON
// before normalisation, so an API answering in another order never moves the material hash.
export function canonicalOrder<T extends JsonValue>(list: readonly T[]): T[] {
  return [...list].sort((a, b) => {
    const sa = canonicalJson(a);
    const sb = canonicalJson(b);
    return sa < sb ? -1 : sa > sb ? 1 : 0;
  });
}
