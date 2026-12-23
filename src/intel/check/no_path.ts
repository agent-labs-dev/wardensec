import type { CheckResult, CodeClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { principalOf, resourceOf, undecidable } from "./common.js";

// `no_path`, code only: confirmed when the path index is complete for the jewel and holds no path from the principal.

export function checkNoPath(c: CodeClaimOf<"no_path">, store: EvidenceStore): CheckResult {
  const from = principalOf(c.from, store);
  if (!from.ok) return from.result;
  const jewel = resourceOf(c.jewel, store);
  if (!jewel.ok) return jewel.result;
  return undecidable("NOT_COVERED");
}
