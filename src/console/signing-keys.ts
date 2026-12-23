import type { OperatorCredential } from "../model/config.js";
import { errorInfo } from "../obs/errors.js";
import { credentialsOf } from "../policy/enrolments.js";
import { type KeeperKey, keeperSigningKeys } from "../policy/keeper-keys.js";
import type { StoredCredential } from "../policy/webauthn.js";
import type { RequestContext } from "./types.js";

// The passkeys this person can sign with, as the signer, the scanner and Defend check them: their keeper's keys in the
// authority roster (genesis puts the founder's there and nowhere else), then any the older operator store lists.

export interface SigningKeys {
  /** Every key, roster first, for the signer's allow list and the console's own verification. */
  readonly all: readonly StoredCredential[];
  readonly roster: readonly KeeperKey[];
  readonly listed: readonly OperatorCredential[];
  /** The older operators file lists this person: only then can its register and remove flows succeed. */
  readonly operator: boolean;
  /** The ledger could not be read, so `roster` is empty for that reason and not because none is held. */
  readonly unread: boolean;
}

async function rosterKeysOf(ctx: RequestContext): Promise<readonly KeeperKey[] | null> {
  const authority = ctx.deps.authority;
  if (authority === undefined) return [];
  try {
    const state = await authority.fold();
    // Matched by the people key's HMAC of the signed-in address, the door's own match; null when it is unread.
    const keeper = authority.keeperOf(ctx.identity, state);
    return keeper === null ? [] : keeperSigningKeys(state).filter((k) => k.keeper_id === keeper);
  } catch (e) {
    ctx.deps.log.warn("console.read.failed", { read: "authority_fold", error: errorInfo(e) });
    return null;
  }
}

export async function signingKeysOf(ctx: RequestContext): Promise<SigningKeys> {
  const [read, operators] = await Promise.all([rosterKeysOf(ctx), ctx.deps.store.operators()]);
  const roster = read ?? [];
  const held = new Set(roster.map((k) => k.credential.id));
  const listed = credentialsOf(ctx.identity.email, operators).filter((c) => !held.has(c.id));
  return {
    all: [...roster.map((k) => k.credential), ...listed],
    roster,
    listed,
    operator: operators.operators.some((o) => o.email === ctx.identity.email),
    unread: read === null,
  };
}
