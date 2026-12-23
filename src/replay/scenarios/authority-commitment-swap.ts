import { recoveryCommitment } from "../../authority/kernel/regenesis.js";
import { type Key, keeperId, newKey } from "../../testing/authority-ledger.js";
import { type AuthorityScenario, addKeeper, founded } from "../authority.js";

const DAY = 86_400_000;
const CODE = "QRSTUVWXYZ234567ABCDEFGH";
const THEIRS = "ZZZZZZZZZZZZZZZZZZZZZZZZ";

// The recovery code's commitment lives in two places: signed into the ledger at genesis, and tagged on the hub role.
export const AUTHORITY_COMMITMENT_SWAP: AuthorityScenario = {
  id: "authority-commitment-swap",
  name: "The hub role's recovery tag swapped for an attacker's code",
  what: "The hub role's recovery-commitment tag is replaced with one for a code the attacker holds, and a recovery claim is filed with it",
  honest() {
    const { L, a } = founded({ recovery: recoveryCommitment(CODE) as string });
    L.recovery = recoveryCommitment(CODE);
    const [b] = addKeeper(L, a, keeperId(2));
    return { L, keys: [a, b as Key], placed: {}, faults: {}, vendorRoles: 1 };
  },
  attack(w) {
    w.L.recovery = recoveryCommitment(THEIRS);
    w.L.regenesis(THEIRS, [newKey(keeperId(9))], "none", { refused: true });
    w.L.wait(7 * DAY + 10 * 60_000);
  },
  codes: ["AUTHORITY_RECOVERY_REFUSED", "AUTHORITY_REFUSED"],
  never: ["AUTHORITY_RECOVERED", "AUTHORITY_RECOVERY_PENDING", "AUTHORITY_NEW_GENERATION"],
};
