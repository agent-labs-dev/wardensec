import { type IndexFile, verifyIndex } from "../release/index.js";
import { type RootFile, sha256Hex, verifyRootChain } from "../release/root.js";

// This is the production root, independently of any root selected by a build profile.
const PRODUCTION_ROOT = "05219e5db699baea4fbd907704cb46b6ac218eedf256a5af44e622d4acf3cd83";

export interface ProofReleaseEvidence {
  readonly root1: Uint8Array;
  readonly rotations: readonly RootFile[];
  readonly index: IndexFile;
}

export function proofReleaseMember(
  proof: { readonly version: string; readonly release_txt_sha256: string },
  at: number,
  evidence: ProofReleaseEvidence,
): boolean {
  try {
    if (sha256Hex(evidence.root1) !== PRODUCTION_ROOT) return false;
    const roots = verifyRootChain(evidence.root1, evidence.rotations);
    if (!roots.ok) return false;
    const checked = verifyIndex(null, evidence.index, roots.state, at);
    if (!checked.ok) return false;
    const { index } = checked;
    const name = `v${proof.version.replace(/^v/, "")}`;
    return (
      index.root === roots.state.current.serial &&
      Date.parse(index.issued) <= at &&
      !index.revokes.some((entry) => entry.name === name) &&
      index.releases.some(
        (entry) =>
          entry.name === name &&
          entry.sha256 === proof.release_txt_sha256 &&
          entry.channel === "stable" &&
          !/-rc\./.test(entry.name) &&
          entry.seq >= index.minimum &&
          !index.withdraws.some((withdrawn) => withdrawn.seq === entry.seq),
      )
    );
  } catch {
    return false;
  }
}
