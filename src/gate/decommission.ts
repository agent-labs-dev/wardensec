import { evidenceLine, evidenceOf } from "../authority/evidence.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { removalInProgress, removalStarted } from "../verifier/removal.js";
import type { GateIssue } from "./api.js";

/** Earlier invocations and submitted AWS operations can finish after this fold. Retirement checks quiescence separately. */
export function installationHold(state: FoldState): GateIssue | null {
  const gaps = evidenceOf(state);
  if (gaps.length) return { code: "GATE_FOLD_DEGRADED", detail: gaps.map(evidenceLine).join(" ") };
  // The one in-force test, the verifier's: the same fold reads the same removal in force for Defend and for the gate.
  const started = removalStarted(state);
  if (!started) return null;
  const at = started.from_ms ?? started.effective_at_ms;
  return {
    code: "GATE_DECOMMISSION_IN_FORCE",
    detail: removalInProgress(at === null ? "an unrecorded date" : new Date(at).toISOString()),
  };
}
