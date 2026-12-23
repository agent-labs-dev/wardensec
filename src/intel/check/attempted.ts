import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { findCall } from "./did.js";

// `attempted`: a failed event with that principal and name in that hour. See did.ts.
export function checkAttempted(c: ClaimOf<"attempted">, store: EvidenceStore): CheckResult {
  return findCall(c, true, store);
}
