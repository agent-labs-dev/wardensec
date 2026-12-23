// The genesis and recovery words the setup CLI and the console both show.

import type { FoldState } from "./kernel/fold.js";

// ---- the genesis choices ----

export const GENESIS_PATHS = Object.freeze([
  {
    id: "browser",
    default: true,
    words:
      "In the browser (the default). Type your setup words (shown once at install) on this page and create a passkey; your password manager keeps it.",
  },
  {
    id: "bench",
    default: false,
    words:
      "In a terminal (optional, stricter). The words never touch a web page and the key's model and fingerprint are compared by the terminal tool itself, not by eye.",
  },
] as const);
export type GenesisPath = (typeof GENESIS_PATHS)[number]["id"];

export const MIN_GENESIS_CREDENTIALS = 1;
export const MAX_GENESIS_CREDENTIALS = 3;

/** What the genesis page offers after `made` passkeys have been created. */
export type CredentialStep =
  | { readonly step: "create"; readonly words: string }
  | { readonly step: "offer_spare"; readonly words: string; readonly skip: string }
  | { readonly step: "another_or_done"; readonly words: string }
  | { readonly step: "done"; readonly words: string };

export function credentialStep(made: number): CredentialStep {
  if (!Number.isSafeInteger(made) || made < 0 || made > MAX_GENESIS_CREDENTIALS) {
    throw new RangeError(`a first signature carries ${MIN_GENESIS_CREDENTIALS} to ${MAX_GENESIS_CREDENTIALS} passkeys`);
  }
  if (made === 0) return { step: "create", words: "Create your passkey. One is enough to finish." };
  if (made === 1) {
    return {
      step: "offer_spare",
      words:
        "Add a spare passkey on another device, such as your phone's keychain. If you lose the first, the spare revokes it in a minute instead of a recovery. It must live somewhere other than the password manager that holds the first.",
      skip: "Skip",
    };
  }
  if (made === 2) return { step: "another_or_done", words: "You may add one more passkey, or finish." };
  return { step: "done", words: "Three passkeys is the most your first signature carries." };
}

// ---- recovery at launch ----

export { ADD_SPARE_PASSKEY, ALL_KEEPER_KEYS_LOST } from "../model/recovery-words.js";

export type Carry =
  | { readonly ok: true; readonly carry: { readonly generation: number; readonly head_sha256: string } }
  | { readonly ok: false; readonly why: string };

/**
 * What the new genesis carries: the old generation's effective policy, named by its head. Only a fold that verified can
 * be carried; from any other the new genesis starts from the defaults, and the page says so.
 */
export function carryOf(state: FoldState): Carry {
  if (state.degraded !== null) {
    return {
      ok: false,
      why: `The old ledger did not verify (${state.degraded}), so its settings cannot be carried. The new first signature starts from the defaults.`,
    };
  }
  if (state.status !== "folded" || state.install === null || state.head === null) {
    return { ok: false, why: "The old generation was never founded, so there is nothing to carry." };
  }
  return { ok: true, carry: { generation: state.install.generation, head_sha256: state.head.hash } };
}
