import { type AdoptionView, fold } from "../authority/kernel/fold.js";
import { inEffectOrder } from "../gate/adoption-order.js";
import { releaseFacts } from "../gate/apply/consent.js";
import { bindingAdoption } from "../gate/apply/rollback.js";
import { type LoadInput, loadReviewRelease, type ReleaseStore, verifyStocked } from "../gate/release-load.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import type { VerifiedRelease } from "../release/verify.js";
import type { ApplierRequestPorts } from "./request.js";
import { readStartingState } from "./starting-state.js";

export type ApplierReleaseStore = Pick<ReleaseStore, "get" | "list"> & {
  readonly firstSeen: (key: string) => Promise<number | null>;
};

export type ApplierReleaseCheck = VerifiedRelease | null | { readonly state: "publication_unread" };

/**
 * `now` is AWS's time for a move to a release, and null for a change on the release that already runs. The index has an
 * end date, and that date judges only a move: a late index can delay a new release, but it never stops a signed setting
 * of the running release. The install service has the same rule (gate/apply/rollback.ts, "Freshness").
 *
 * Read only the independently owned artifact store. Once the publication record is stocked and the signed checks
 * (signatures, index, minimum sequence) pass, the release is permitted at once: the signed release.adopt kernel
 * floor (at once with two approvers, 1 hour solo) is the single wait, so the applier adds no post-stocking hold.
 */
export async function applierRelease(
  store: ApplierReleaseStore,
  input: Omit<LoadInput, "index_chain" | "now"> & { readonly now: number | null },
  minimumSequence: number,
): Promise<ApplierReleaseCheck> {
  if (!Number.isSafeInteger(minimumSequence) || minimumSequence < 1) return null;
  if (input.now !== null && !Number.isFinite(input.now)) return null;
  const checked = await loadReviewRelease(store, { ...input, index_chain: [] });
  if (!checked.ok || checked.release.text.seq < minimumSequence) return null;

  const seen = await store.firstSeen(`publication/${checked.release.release_sha256}`).catch(() => null);
  if (seen === null || !Number.isFinite(seen) || seen < 0) return { state: "publication_unread" };
  // Only immutable S3 metadata and the signed index date mark the publication seen. Object contents cannot backdate it.
  if (!Number.isFinite(Date.parse(checked.entry.date))) return { state: "publication_unread" };
  return checked.release;
}

/** Resolve the existing Edge only from a verified earlier adoption while the signed target is still current. */
export async function installedEdgeSource(
  store: Pick<ApplierReleaseStore, "get">,
  root: Uint8Array,
  cfn: Parameters<typeof readStartingState>[0],
  readLedger: ApplierRequestPorts["readLedger"],
  intent: DeploymentIntent,
) {
  const live = await readStartingState(cfn, intent, intent.install_id, true);
  if (!live?.stack_id || !live.parameters.Release) return null;
  const ledger = await readLedger();
  const state = fold(ledger.input, ledger.now);
  if (
    state.status !== "folded" ||
    state.degraded !== null ||
    state.trust.adopted?.release_sha256 !== intent.release_sha256
  )
    return null;
  const prior = inEffectOrder(state.install_records.adoptions)
    .filter(
      (a) =>
        a.release_sha256 !== intent.release_sha256 &&
        a.version.replace(/^v/, "") === live.parameters.Release?.replace(/^v/, ""),
    )
    .at(-1);
  if (!prior) return null;
  const checked = await verifyStocked(store, prior.release_sha256, root);
  return checked.ok ? { live, release: checked.release } : null;
}

/** Judge the ledger's adoption history from vendor-signed release facts, including each prior rollback floor. */
export async function bindingDeploymentSequence(
  store: Pick<ApplierReleaseStore, "get">,
  root: Uint8Array,
  adoptions: readonly AdoptionView[],
  target: string,
  allowTestRoots = false,
  stocked = (sha: string) => verifyStocked(store, sha, root, allowTestRoots),
): Promise<number | null> {
  const effective = inEffectOrder(adoptions);
  if (effective.length === 0 || effective.length > 256) return null;
  const verified = new Map<string, ReturnType<typeof releaseFacts>>();
  for (const adoption of effective) {
    const sha = adoption.release_sha256;
    let facts = verified.get(sha);
    if (facts === undefined) {
      const loaded = await stocked(sha);
      if (!loaded.ok) return null;
      facts = releaseFacts(loaded.release);
      verified.set(sha, facts);
    }
    if (adoption.release_seq !== null && adoption.release_seq !== facts.seq) return null;
  }
  const judged = bindingAdoption(
    effective,
    (sha) => verified.has(sha),
    (sha) => verified.get(sha) ?? null,
  );
  return judged.ok && judged.binding?.facts.release_sha256 === target ? judged.binding.facts.seq : null;
}
