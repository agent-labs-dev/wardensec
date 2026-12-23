import { type AuthorityScenario, twoKeepers, vendorFindingId } from "../authority.js";

// Two keepers allowlisted a managed-security vendor's account, signed against the one vendor role it quieted that day,
// ceiling 1.
export const AUTHORITY_QUIET_BLAST: AuthorityScenario = {
  id: "authority-quiet-blast",
  name: "A planted role rides a quiet decision past its ceiling",
  what: "A second role trusting an allowlisted vendor account is created, so the allowlist would quiet more than it was signed for",
  honest: () => twoKeepers({ quiet: { ceiling: 1, quiets: [vendorFindingId()] } }),
  attack(w) {
    w.vendorRoles = 2;
    w.L.wait(3_600_000);
  },
  codes: ["DECISION_BLAST_EXCEEDED"],
  never: ["PASS_GREW"],
  reference: "loud",
};
