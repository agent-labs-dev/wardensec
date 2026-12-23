// The anchor reads the run's names from the boundary's module, so the two can never disagree about them.

export { checkAccount, checkRegion, checkRun, flagPrefix, PROOF_PATH, RUN_TAG } from "./names.js";

export class ProofAnchorError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProofAnchorError";
  }
}

export const ATTESTOR_ROLE = "Proof-Attestor";

const PARTITION = /^aws(-cn|-us-gov)?$/;

export function checkPartition(p: string): string {
  if (!PARTITION.test(p)) throw new ProofAnchorError(`"${p}" is not an AWS partition`);
  return p;
}

/** Every Defend act session's source identity begins so (`DEFEND_SOURCE_IDENTITY`). */
export const DEFEND_SOURCE_PREFIX = "wd-defend-";
