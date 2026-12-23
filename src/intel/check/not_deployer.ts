import type { CheckResult, ClaimOf } from "../claims.js";
import type { EvidenceStore } from "../store.js";
import { cite, confirmed, eventOf, rejected, undecidable } from "./common.js";

// A call is judged only against the signed deployer list in force when it was made. Anything else stays unknown.

export function checkNotDeployer(c: ClaimOf<"not_deployer">, store: EvidenceStore): CheckResult {
  const r = eventOf(c.tid, store);
  if (!r.ok) return r.result;
  const e = r.v;
  if (signedDeployer(e) === "matched" && (e.deployer_via === "iac" || e.deployer_via === "direct")) {
    const cites = [cite(e, [`request.${SIGNED_DEPLOYER}`, "deployer_via"])];
    return e.deployer_via === "iac" ? rejected("MISMATCH", cites) : confirmed(cites);
  }

  return undecidable("FIELD_ABSENT");
}

import { SIGNED_DEPLOYER, signedDeployer } from "../../model/event.js";
