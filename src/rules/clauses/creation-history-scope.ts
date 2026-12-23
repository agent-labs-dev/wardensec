import type { FoldState } from "../../authority/kernel/fold.js";
import type { DefendConfig } from "../../authority/kernel/kinds/defend.js";

/** A lower bound on continuous effective scope. Watch scope also gates the intake. */
export function historyScopeSince(state: FoldState, cfg: DefendConfig, now: number): number | null {
  let since = cfg.since_ms;
  // A readback without the founding ledger time cannot establish continuous scope.
  if (since === null) return null;
  const watch = state.policy_by["scope.accounts"] ?? [];
  for (const decision of state.decisions) {
    if (decision.status !== "applied") continue;
    if (watch.includes(decision.body_sha256)) {
      since = Math.max(since, decision.effective_at ?? decision.lm);
      if (decision.expires_ms !== undefined && decision.expires_ms <= now) since = Math.max(since, decision.expires_ms);
    } else if (["revoke", "keeper.remove", "regenesis"].includes(decision.kind)) {
      // The fold drops revoked policy objects from policy_by. Bound any such removal by the decision that applied it.
      since = Math.max(since, decision.effective_at ?? decision.lm);
    }
  }
  return since;
}
