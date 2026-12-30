import type { Now } from "../authority/kernel/clock.js";
import { type FoldInput, type FoldState, fold } from "../authority/kernel/fold.js";
import { type ReturnReads, returnHold } from "../gate/release-return.js";
import { STACK_NAMES } from "../install/contract.js";
import { readDeploymentIntent } from "../install/deployment-intent.js";
import { deploymentRequest } from "../install/deployment-request.js";
import { type ApplierPorts, applySignedDeployment } from "./apply.js";
import { deploymentApproval } from "./approval.js";

export interface ApplierRequestPorts extends Omit<ApplierPorts, "approvedIntents"> {
  readonly readLedger: () => Promise<{
    readonly input: FoldInput;
    readonly now: Now;
    /** This read's fold, made once. */
    readonly folded?: () => FoldState;
  }>;
  /** What a return to an older release is judged from before that release takes over the install service. */
  readonly returns: Omit<ReturnReads, "early">;
}

/** Only an independently read authority ledger supplies approvals for a request. */
export function applyDeploymentRequest(ports: ApplierRequestPorts, request: unknown) {
  const invalid = { ok: false, code: "APPLIER_REQUEST_INVALID" } as const;
  const parsed = deploymentRequest(request);
  if (parsed === null) return Promise.resolve(invalid);
  const { intent, approval_sha256, intent_hashes } = parsed;
  const deployment = readDeploymentIntent(intent);
  if (deployment === null) return Promise.resolve({ ok: false, code: "APPLIER_INTENT_INVALID" } as const);
  return applySignedDeployment(
    {
      ...ports,
      async approvedIntents(hash) {
        const { input, now, folded = () => fold(input, now) } = await ports.readLedger();
        const approval = deploymentApproval(
          input,
          now,
          hash,
          intent_hashes,
          deployment,
          parsed.channel_openings,
          parsed.scope_openings ?? [],
        );
        // The older install service decides alone once it is installed, so the update that installs it is authorized only
        // while that release can carry on from this ledger. Afterwards nothing is left to hold.
        if (approval?.releaseDeployment && deployment.target.name === STACK_NAMES.gate) {
          const held = await returnHold(folded(), hash, { ...ports.returns, early: () => now.early });
          if (held !== null && (await ports.returns.installed()) !== deployment.parameters.GateZipSha256) return null;
        }
        // The fold checks the bucket generation against the signed genesis. Keep it with this exact approval.
        return approval && { ...approval, authorityGeneration: input.bucket.generation };
      },
    },
    intent,
    approval_sha256,
  );
}
