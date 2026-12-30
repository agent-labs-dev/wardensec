import type { FoldInput, FoldState } from "../authority/kernel/fold.js";
import { signedScopeBody } from "../install/approval-scopes.js";
import { WindowJournalHold } from "../install/deploy-window.js";
import { serialRunId } from "../install/serial-window-authority.js";
import { removalStarted } from "../verifier/removal.js";

/** The signed history one invocation verified, read again for every window check. */
interface VerifiedLedger {
  readonly input: FoldInput;
  folded(): FoldState;
}

/**
 * Who may write the deploy window's journal for the approval `id`: a window that approval opened, or the sealed close
 * of the preparation it activates. An activation is sent as soon as it is signed, and may find the preparation's
 * window sealed but not yet closed. The approval in force names that preparation, so it can finish that close and no
 * other.
 */
export function windowApproval(id: string, verify: () => Promise<VerifiedLedger | null>) {
  return async (binding: { run: string; plan: string; sealed: boolean }) => {
    const ledger =
      binding.run === serialRunId(binding.plan) && (binding.plan === id || binding.sealed) ? await verify() : null;
    if (!ledger) throw new Error("The applier deployment approval changed.");
    const state = ledger.folded();
    if (state.status !== "folded" || state.degraded !== null || removalStarted(state))
      throw new Error("The applier deployment approval can no longer be verified.");
    if (binding.plan !== id) {
      const stage = signedScopeBody(state, ledger.input, id).defend_deployment;
      const parent =
        stage && typeof stage === "object" && "preparation_sha256" in stage ? stage.preparation_sha256 : null;
      if (parent !== binding.plan) throw new WindowJournalHold("A different approval sealed the deploy window.");
    }
    const decision = state.decisions.find(({ body_sha256 }) => body_sha256 === binding.plan);
    // `verify` proved `id` over this ledger: a signed decision, or a rollback or genesis, which are never decisions. It
    // says nothing of the preparation `id` names, so one that is not a decision here may not finish a close.
    if (decision === undefined && binding.plan !== id)
      throw new WindowJournalHold("The preparation that sealed the deploy window is not in the verified ledger.");
    // Only a Defend deployment decision carries a window of its own.
    const expires =
      decision?.defend_activation_expires_ms ?? decision?.defend_preparation_expires_ms ?? Number.MAX_SAFE_INTEGER;
    return { id: binding.plan, expires };
  };
}
