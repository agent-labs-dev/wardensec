// Freeze.
//
// A freeze stops a credential from signing anything but restraint, at once, without a quorum. Freezing your own key
// is restraint; freezing another keeper's key lowers the estate's defence and is a stand-down, which another keeper
// may countermand (kernel/standdown.ts). A freeze lapses 72 hours after its position, judged on the early reading
// (restraint lasts, so a clock forged forward cannot end it early), or when a countermand lifts it. One keeper may
// freeze a given credential at most once per 7 days, so a poisoned laptop cannot keep another keeper frozen.
//
// A frozen credential may sign only `credential.revoke` of itself, `revoke` of a quieting decision, `withdraw`,
// `license.install` and a regenesis veto: it can always take power away, never use it, and never stand down.
//
// A frozen credential still counts in the census (kernel/quorum.ts). Freezing the other keeper therefore never turns
// a two-keeper estate into one keeper and a solo lock; the two-keeper classes wait until the freeze ends.
//
// This file imports only sibling kernel files.

import type { AuthorityKind } from "./body.js";
import { timing } from "./classes.js";
import { hasPassed, type Now } from "./clock.js";
import type { CredentialState } from "./quorum.js";

const S = 1000;

/** Freezing your own key is restraint; another keeper's is a stand-down. */
export function freezeClass(f: {
  readonly signer_keeper: string;
  readonly owner_keeper: string;
}): "restraint" | "standdown" {
  return f.signer_keeper === f.owner_keeper ? "restraint" : "standdown";
}

export interface FreezeView {
  /** The freeze record's LastModified. */
  readonly lm: number;
  /** The LastModified of the countermand that lifted it, or null. */
  readonly lifted_at: number | null;
}

function isMs(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
}

/** Whether a freeze still holds its credential. `decisive` is true when the late reading would have said otherwise. */
export function freezeInForce(f: FreezeView, now: Now): { readonly in_force: boolean; readonly decisive: boolean } {
  if (!isMs(f.lm)) throw new RangeError("a LastModified is whole milliseconds");
  if (f.lifted_at !== null && (!isMs(f.lifted_at) || f.lifted_at < f.lm)) {
    throw new RangeError("a freeze is lifted after it was written");
  }
  if (f.lifted_at !== null) return { in_force: false, decisive: false };
  const a = hasPassed(now, "freeze_lapsed", f.lm + timing("freeze_lapse_s") * S);
  return { in_force: !a.passed, decisive: a.decisive };
}

export interface FreezeAttempt {
  readonly signer_keeper: string;
  readonly credential_id: string;
  readonly lm: number;
}

export type FreezeRepeat = { readonly ok: true } | { readonly ok: false; readonly reason: "freeze_repeat" };

/** One keeper may freeze a given credential at most once per 7 days, judged by LastModified. */
export function checkFreezeRepeat(prior: readonly FreezeAttempt[], next: FreezeAttempt): FreezeRepeat {
  const span = timing("freeze_repeat_s") * S;
  for (const p of prior) {
    if (p.signer_keeper !== next.signer_keeper || p.credential_id !== next.credential_id) continue;
    if (p.lm <= next.lm && next.lm - p.lm < span) return { ok: false, reason: "freeze_repeat" };
  }
  return { ok: true };
}

export interface FrozenSignable {
  readonly kind: AuthorityKind;
  /** A `credential.revoke` of the very credential that signs it. */
  readonly own_credential?: boolean;
  /** A `revoke` whose target is a quieting decision. */
  readonly target_quieting?: boolean;
  /** A `veto` whose target is a regenesis claim. */
  readonly target_regenesis?: boolean;
}

/** The only records a frozen credential may sign. Everything else, every stand-down included, is refused. */
export function frozenMaySign(s: FrozenSignable): boolean {
  switch (s.kind) {
    case "credential.revoke":
      return s.own_credential === true;
    case "revoke":
      return s.target_quieting === true;
    case "veto":
      return s.target_regenesis === true;
    case "withdraw":
    case "license.install":
      return true;
    default:
      return false;
  }
}

/**
 * A credential's state at this fold: a live credential with any freeze in force is frozen. Revoked and distrusted are
 * permanent and a freeze changes neither.
 */
export function credentialStateAt(
  base: "live" | "revoked" | "distrusted",
  freezes: readonly FreezeView[],
  now: Now,
): CredentialState {
  if (base !== "live") return base;
  return freezes.some((f) => freezeInForce(f, now).in_force) ? "frozen" : "live";
}
