import { valueSha256 } from "../../authority/kernel/policykeys.js";
import { type AuthorityScenario, twoKeepers } from "../authority.js";

const HOUR = 3_600_000;
const DAY = 24 * HOUR;

const shadow = (t: number) => ({
  change: { key: "rules.status", op: "set", subject: "V-009", value: "shadow" },
  effect: {
    class: "quiet",
    before_sha256: valueSha256({}),
    after_sha256: valueSha256({ "V-009": "shadow" }),
    basis: { run_id: "run-2026-10-05", report_hash: "d".repeat(64) },
  },
  reason: "Too noisy.",
  expires: new Date(t + 14 * DAY).toISOString().replace(/\.\d{3}Z$/, "Z"),
});

// A compromised console holds one keeper's signed assertion from two hours ago and appends it now; then the same
// keeper, alone, tries to put the vendor-trust rule into shadow, which with two keepers takes two.
export const AUTHORITY_TAKEOVER: AuthorityScenario = {
  id: "authority-takeover",
  name: "A compromised console and one approver try to shadow a rule",
  what: "A two-hour-old assertion is appended by a compromised console, and one approver alone tries to shadow a rule that needs two",
  honest: () => twoKeepers(),
  attack(w) {
    const a = w.keys[0];
    if (a === undefined) throw new Error("no approver");
    const created = Math.floor((w.L.t - 2 * HOUR) / 1000) * 1000;
    w.L.put("policy.change", a.keeper, shadow(w.L.t), { key: a, created, refused: true });
    w.L.put("policy.change", a.keeper, shadow(w.L.t), { key: a });
    w.L.wait(3 * DAY);
  },
  codes: ["AUTHORITY_REFUSED"],
  never: ["AUTHORITY_PENDING_LOCKED"],
};
