// The solo-keeper hold (principle 1). A new standard act is counted like a critical act: a second keeper, or with one
// keeper the keeper's own confirmation and the `defend.act.solo_keeper` hold (15 minutes). Critical acts already need
// that; renewals and reverts name a live act, not a new target. Nothing outside the verifier shortens it: no incident,
// no request field and no model output reaches this rule.
//
// The Defend ledger's accepted record carries `matches_suggestion`, which the verifier writes false on every act, so
// every stored record reads the same way.

import type { DefendClass } from "../parse.js";

/** What the verifier writes in an accepted record's `matches_suggestion`: always false. */
export const MATCHES_SUGGESTION = false;

/** A new standard act: it asks for a second keeper, or the solo-keeper hold. */
export function soloKeeperHold(a: {
  readonly cls: DefendClass;
  readonly intent: "apply" | "renew" | "revert";
}): boolean {
  return a.cls === "standard" && a.intent === "apply";
}
