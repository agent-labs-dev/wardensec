import type { FoldState } from "../authority/kernel/fold.js";
import type { KeyClass } from "../authority/kernel/webauthn.js";
import type { StoredCredential } from "./webauthn.js";

// Who may sign once the ledger exists: confirmed keepers' live, unfrozen roster keys (genesis's among them). The
// scanner takes any of them whatever `actor` says: the roster binds key to keeper; it holds no people key.

export interface KeeperKey {
  readonly keeper_id: string;
  readonly credential: StoredCredential;
  readonly label: string | null;
  readonly key_class: KeyClass;
  readonly enrolled_seq: number;
}

/** Every key that may sign now, or none when the fold is not a clean, folded one: a degraded roster signs nothing. */
export function keeperSigningKeys(state: FoldState): readonly KeeperKey[] {
  if (state.status !== "folded" || (state.degraded ?? null) !== null) return [];
  const frozen = new Set(state.freezes.filter((f) => f.in_force).map((f) => f.credential_id));
  const out: KeeperKey[] = [];
  for (const k of state.roster.keepers) {
    if (k.state !== "confirmed") continue;
    for (const c of k.credentials) {
      if (c.state !== "live" || frozen.has(c.credential_id)) continue;
      out.push({
        keeper_id: k.keeper_id,
        // the roster keeps unpadded base64url; the verifier takes base64.
        credential: {
          id: c.credential_id,
          alg: c.alg,
          public_key: Buffer.from(c.spki, "base64url").toString("base64"),
          sign_count: c.mark?.last_counter ?? 0,
          ...(c.key_class === undefined ? {} : { key_class: c.key_class }),
          ...(c.backup_eligible === undefined ? {} : { backup_eligible: c.backup_eligible }),
        },
        label: c.label,
        key_class: c.key_class,
        enrolled_seq: c.enrolled_seq,
      });
    }
  }
  return out;
}
