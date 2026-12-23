// The one test of a signed removal in force, read by the verifier's Defend reading (authority.ts defendOf), the gate's
// installation hold (gate/decommission.ts) and the uninstall. A file of its own, importing only the fold's types, so
// the gate's trust path reads it without the verifier's parser and action table.

import type { DecommissionView, FoldState } from "../authority/kernel/fold.js";

/**
 * The signed removal (`install.decommission`) in force for the release this install runs, as the fold read it, or
 * undefined. While it is, Defend takes no new action and no standing order fires, so nothing new is held when the removal deletes
 * Defend's stacks; undo and the renewal of what is already held go on, as under any pause. The removal itself starts
 * only once Defend holds nothing (the uninstall plan's first step). It runs out with the decommission.
 */
export function removalInForce(state: FoldState): DecommissionView | undefined {
  const release = state.trust?.adopted?.release_sha256;
  return state.install_records.decommissions.find((d) => d.status === "in_force" && d.release_sha256 === release);
}

/** A later release adoption cannot reopen an installation once signed removal has started. */
export function removalStarted(state: FoldState): DecommissionView | undefined {
  return state.install_records.decommissions.find(
    (d) => d.status === "in_force" || (d.status === "ended" && (d.from_ms ?? Infinity) < (d.until_ms ?? -Infinity)),
  );
}

export const removalInProgress = (since: string) =>
  `Removal in progress since ${since}, so resume with warden uninstall or use manual administrator removal.`;
