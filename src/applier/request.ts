import type { Now } from "../authority/kernel/clock.js";
import type { FoldInput } from "../authority/kernel/fold.js";
import { readDeploymentIntent } from "../install/deployment-intent.js";
import { deploymentRequest } from "../install/deployment-request.js";
import { type ApplierPorts, applySignedDeployment } from "./apply.js";
import { deploymentApproval } from "./approval.js";

export interface ApplierRequestPorts extends Omit<ApplierPorts, "approvedIntents"> {
  readonly readLedger: () => Promise<{ readonly input: FoldInput; readonly now: Now }>;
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
        const { input, now } = await ports.readLedger();
        const approval = deploymentApproval(
          input,
          now,
          hash,
          intent_hashes,
          deployment,
          parsed.channel_openings,
          parsed.scope_openings ?? [],
        );
        // The fold checks the bucket generation against the signed genesis. Keep it with this exact approval.
        return approval && { ...approval, authorityGeneration: input.bucket.generation };
      },
    },
    intent,
    approval_sha256,
  );
}
