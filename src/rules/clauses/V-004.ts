// V-004's order clause (`REWITNESS`, row `V-004::Access key minted on another user`): a successful IAM CreateAccessKey
// whose key belongs to someone other than the caller.

import type { Inventory, TrailView } from "./trail-view.js";

export const V004_RULE_ID = "V-004";
export const V004_CROSS_USER_TITLE = "Access key minted on another user";

/** self: the caller owns the key; other: someone else does; unknown: the inventory cannot say whose it is. */
export type MintRelation = "self" | "other" | "unknown";

/** Whether this view is a successful IAM CreateAccessKey (the events the rule's mint checks read). */
export function isMint(view: TrailView): boolean {
  return view.event_source === "iam.amazonaws.com" && view.event_name === "CreateAccessKey" && view.error_code === null;
}

/** Whose key a mint made, as the inventory resolves the owner. Null when the view is not a mint. */
export function mintRelation(view: TrailView, inv: Inventory): MintRelation | null {
  if (!isMint(view)) return null;
  const owner = inv.keyOwner(view);
  if (owner === null) return "unknown";
  return owner.arn !== null && owner.arn === view.caller.arn ? "self" : "other";
}

export type MintVerdict =
  | { readonly holds: true }
  | { readonly holds: false; readonly why: "not_a_mint" | "own_key" | "owner_unknown" };

/**
 * The clause a standing order fires on: a successful CreateAccessKey whose key's user differs from the caller, or whose
 * caller is not an IAM user (a role, a federated session or root minting a user's key is always another's).
 */
export function mintedOnAnother(view: TrailView, inv: Inventory): MintVerdict {
  const relation = mintRelation(view, inv);
  if (relation === null) return { holds: false, why: "not_a_mint" };
  if (view.caller.type !== "IAMUser") return { holds: true };
  if (relation === "other") return { holds: true };
  return { holds: false, why: relation === "self" ? "own_key" : "owner_unknown" };
}
