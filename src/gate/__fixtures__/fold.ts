import type { FoldState } from "../../authority/kernel/fold.js";
import type { Json } from "../../authority/kernel/strictjson.js";

export const GENESIS_SHA = "a".repeat(64);
export const ADOPTION_SHA = "b".repeat(64);

export interface Signed {
  readonly key: string;
  readonly value: Json;
  /** The policy.change's body hash; null for a value genesis carried. */
  readonly by: string | null;
  readonly expires_ms?: number;
}

/** The parts of a fold the bell reads: a clean fold with genesis, one effective adoption, and these signed values. */
export function foldWith(signed: readonly Signed[] = [], over: Partial<FoldState> = {}): FoldState {
  const policy: Record<string, Json> = {};
  const changes: Record<string, unknown[]> = {};
  const by: Record<string, (string | null)[]> = {};
  for (const s of signed) {
    policy[s.key] = s.value;
    // The change itself (the "ever included" union reads it), and its expiry when it has one.
    const change = { key: s.key, op: "set", value: s.value };
    changes[s.key] = [
      ...(changes[s.key] ?? []),
      s.expires_ms === undefined ? { change } : { change, expires_ms: s.expires_ms },
    ];
    by[s.key] = [...(by[s.key] ?? []), s.by];
  }
  return {
    status: "folded",
    degraded: null,
    install: { hub_account_id: "111122223333" },
    policy,
    policy_changes: changes,
    policy_by: by,
    decisions: [{ kind: "genesis", body_sha256: GENESIS_SHA }],
    install_records: {
      params: [],
      decommissions: [],
      adoptions: [
        { body_sha256: null, lane: "effective", below_floor: false },
        { body_sha256: ADOPTION_SHA, lane: "effective", below_floor: false },
      ],
    },
    ...over,
  } as unknown as FoldState;
}
