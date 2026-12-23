import {
  keyLines,
  pendingLines,
  type ReleaseTrust,
  releaseTrustOf,
  rootLine,
  signerLines,
} from "../release/posture.js";

// the setup card A01's release-trust block.

export { releaseTrustOf };

/** The card A01 block: who signed, the root's posture, every key's class and custody, and what is pending. */
export function trustCardLines(t: ReleaseTrust): string[] {
  return [...signerLines(t), rootLine(t), ...keyLines(t).map((l) => `  ${l}`), ...pendingLines(t)];
}
