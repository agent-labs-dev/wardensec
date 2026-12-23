import { checkRun, flagPrefix, ProofRenderError, RUN_TAG } from "../names.js";

// The cluster pack's in-cluster names (frozen wire names until the rename pass).

export const PROOF_NS = "wardensec-proof";
export const CANARY_NS = "wardensec-proof-canary";
/** The group the run session's EKS access entry maps to: the in-cluster proof operator. */
export const OPERATOR_GROUP = "wardensec-proof-operator";
export const OPERATOR_ROLE = "wardensec-proof-operator";
export const RUN_LABEL = RUN_TAG;

export const NOT_TESTED_NETWORK = "not tested: cluster does not enforce network policy";
export const NOT_TESTED_GATE = "not tested: the cluster gate did not finish";

export const footholdSaName = (run: string): string => `foothold-${checkRun(run)}-f1`;
export const footholdSaUser = (run: string): string => `system:serviceaccount:${PROOF_NS}:${footholdSaName(run)}`;
/** The install-level pod execution role R9 (module/pod-exec.ts) every proof Fargate profile names. */
export const POD_EXEC_ROLE = "Proof-PodExec";
/**
 * A run's own pod execution roles, `Proof-PodExec-<run>-<k>`: no arena makes one any more (cluster/stack.ts names R9),
 * but the stop and the lister still treat one as the run's, so a role left by an older arena is fenced and listed.
 */
export const podExecRolePrefix = (run: string): string => `Proof-PodExec-${checkRun(run)}-`;
export const FOOTHOLD_USER_PREFIX = `system:serviceaccount:${PROOF_NS}:foothold-`;

/** A name the run owns in a cluster, behind the flag prefix. */
export function runName(run: string, rest: string): string {
  const n = `${flagPrefix(run)}${rest}`;
  if (!/^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/.test(n) || n.length > 63)
    throw new ProofRenderError(`"${n}" is not a Kubernetes name`);
  return n;
}
