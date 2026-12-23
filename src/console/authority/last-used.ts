import type { FoldInput, FoldState } from "../../authority/kernel/fold.js";

// (principle 7): when each passkey last signed, from the fold's verified signatures only (FoldState.signed_at), never
// from a credential id an envelope claims. "never" needs a complete, undegraded read; otherwise "not measured".

export interface LastUsedRead {
  readonly at: ReadonlyMap<string, string>;
  readonly complete: boolean;
  readonly firstRegistration?: ReadonlyMap<string, string>;
}

export function lastUsedOf(
  input: FoldInput,
  state: Pick<FoldState, "degraded" | "signed_at"> & Partial<Pick<FoldState, "install" | "roster">>,
): LastUsedRead {
  const unread = (input.mailbox ?? []).some((m) => m.bytes === null);
  const complete =
    state.degraded === null && input.capped !== true && input.hub !== null && input.mailbox !== null && !unread;
  const firstRegistration = new Map<string, string>();
  const genesisAt = state.install?.genesis_lm;
  if (genesisAt !== undefined && state.degraded === null) {
    const at = new Date(genesisAt).toISOString();
    for (const k of state.roster?.keepers ?? []) {
      for (const c of k.credentials) {
        if (c.enrolled_seq === 0) firstRegistration.set(c.credential_id, at);
      }
    }
  }
  return { at: new Map(state.signed_at), complete, firstRegistration };
}
