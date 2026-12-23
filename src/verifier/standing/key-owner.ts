// A CreateAccessKey's owner from AWS's own response (V-004's key owner), and the inventory night watch reads: only
// that owner. Kept apart from inventory.ts so night watch's path carries no address classification.

import { own } from "../../rules/clauses/event-fields.js";
import type { Inventory, KeyOwner } from "../../rules/clauses/trail-view.js";

/** A CreateAccessKey's owner from AWS's own response: the caller when AWS says the key is the caller's user's. */
export function keyOwnerOf(raw: unknown): KeyOwner | null {
  if (own(raw, "eventName") !== "CreateAccessKey") return null;
  const userName = own(own(own(raw, "responseElements"), "accessKey"), "userName");
  if (typeof userName !== "string" || userName === "") return null;
  const identity = own(raw, "userIdentity");
  const arn = own(identity, "arn");
  if (
    own(identity, "type") === "IAMUser" &&
    own(identity, "accountId") === own(raw, "recipientAccountId") &&
    own(identity, "userName") === userName &&
    typeof arn === "string"
  ) {
    return { arn };
  }
  // Another user's key: an id that is never an ARN, so it never equals a caller.
  return { arn: `user-name:${userName}` };
}

/**
 * The inventory night watch reads (V-004's key owner, from AWS's own response). Night watch classifies no address:
 * every address class is `unavailable` by design, so no clause that needs one holds on it.
 */
export function keyOwnerInventory(raw: unknown): Inventory {
  const id = own(raw, "eventID");
  const owner = keyOwnerOf(raw);
  return {
    ipClass: () => "unavailable",
    keyOwner: (view) => (typeof id === "string" && view.event_id === `t/${id.toLowerCase()}` ? owner : null),
    tor_list_fresh: false,
  };
}
