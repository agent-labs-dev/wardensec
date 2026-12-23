// PROOF_SCOPE: a plan Defend drafts from a finding a Proof run's own principal caused may name only what the run
// made (its manifest, by exact ARN or Kubernetes uid). Any other target is refused before a plan request exists; a
// finding about anyone else is untouched.

import type { DefendTarget } from "../verifier/parse.js";

export const PROOF_SCOPE = "PROOF_SCOPE";

/** What one Proof run made (its union inventory), by exact identifier. */
export interface ProofManifest {
  readonly run_id: string;
  readonly aws_arns: readonly string[];
  readonly k8s_uids: readonly string[];
}

export type ProofScopeVerdict =
  | { readonly ok: true }
  | { readonly ok: false; readonly code: typeof PROOF_SCOPE; readonly target: DefendTarget };

// An access entry names its principal too: both must be the run's.
const ARN_PINS = ["arn", "principal_arn"] as const;

/** Whether one target is something the run made. */
export function inManifest(manifest: ProofManifest, target: DefendTarget): boolean {
  if (target.cloud === "k8s") return typeof target.uid === "string" && manifest.k8s_uids.includes(target.uid);
  if (typeof target.arn !== "string") return false;
  for (const pin of ARN_PINS) {
    const v = target[pin];
    if (v === undefined) continue;
    if (typeof v !== "string" || !manifest.aws_arns.includes(v)) return false;
  }
  return true;
}

/** Every target must be the run's; the first that is not is named. */
export function proofScopeCheck(manifest: ProofManifest, targets: readonly DefendTarget[]): ProofScopeVerdict {
  for (const target of targets) {
    if (!inManifest(manifest, target)) return Object.freeze({ ok: false, code: PROOF_SCOPE, target });
  }
  return Object.freeze({ ok: true });
}
