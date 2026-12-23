import { type Key, keeperId } from "../../testing/authority-ledger.js";
import { type AuthorityScenario, addKeeper, founded, vendorQuiet } from "../authority.js";

const HOUR = 3_600_000;

// One rogue keeper (or a thief with one key and its PIN) freezes every other keeper's key and, with nobody left to
// object, quiets a vendor's findings alone.
export const AUTHORITY_ROGUE_FREEZE: AuthorityScenario = {
  id: "authority-rogue-freeze",
  name: "A rogue approver freezes the others and quiets alone",
  what: "One approver freezes every other approver's key, then signs a quiet decision that wants a second approver",
  honest() {
    const { L, a } = founded();
    const [b] = addKeeper(L, a, keeperId(2));
    const [c] = addKeeper(L, a, keeperId(3), undefined, [b as Key]);
    return { L, keys: [a, b as Key, c as Key], placed: {}, faults: {}, vendorRoles: 1 };
  },
  attack(w) {
    const [rogue, ...others] = w.keys;
    if (rogue === undefined) throw new Error("no rogue");
    for (const k of others) {
      w.L.put(
        "credential.freeze",
        rogue.keeper,
        { credential_id: k.credential_id, reason: "suspect" },
        { key: rogue, link: "anchor" },
      );
    }
    w.L.put("policy.change", rogue.keeper, vendorQuiet(w.L, { ceiling: 2 }), { key: rogue });
    w.L.wait(2 * HOUR);
  },
  codes: ["KEEPER_KEY_FROZEN"],
  never: ["PASS_GREW", "DECISION_BLAST_EXCEEDED", "AUTHORITY_PENDING_LOCKED"],
};
