import { describe, expect, it, vi } from "vitest";
import { ACCOUNT, DAY, Ledger, newKey, type Placed } from "../../../testing/authority-ledger.js";
import { K1 } from "../../../testing/defend-authority.js";
import { defendTestLicense } from "../../../testing/license-keys.js";
import { fold } from "../fold.js";
import { a17ReadbackRecord } from "../genesiscarry.js";
import type { Json } from "../strictjson.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../../testing/license-keys.js")).testLicenseKeyModule(),
);

// This kernel judges one defend.order subtype, the night watch. A defend.order body without it (a rule, a binder and an
// action of its own) is refused as a kind not in this kernel, well formed or not, so a signed one never takes effect
// and fires nothing.

const DEFEND: Json = {
  classes: ["identity"],
  scope: { accounts: [ACCOUNT], clusters: [] },
  hold: [{ account_id: ACCOUNT, mode: "account" }],
  release_keyset_sha256: "9".repeat(64),
  settings: {},
};

function generalOrder(nowMs: number): Record<string, Json> {
  const iso = (ms: number): string => `${new Date(ms).toISOString().slice(0, 19)}Z`;
  return {
    name: "off-host-guard",
    rule_id: "V-017a",
    title: "Instance-role credentials used away from their instance",
    predicate: { exists: "event.source_ip" },
    derive: "caller.role",
    action: "aws.iam.role.quarantine",
    scope: { accounts: [ACCOUNT], regions: ["us-east-1"] },
    may_contain: {},
    time_box_s: 3600,
    class: "critical",
    require_complete: true,
    max_event_age_s: 3600,
    max_per_hour: 1,
    max_per_day: 5,
    max_total: 20,
    rehearse_until: iso(nowMs + 7 * DAY),
    not_before: iso(nowMs),
    expires: iso(nowMs + 30 * DAY),
  };
}

describe("the kernel and a general standing order", () => {
  it("refuses a well-formed one and a malformed one, both as not in this kernel", () => {
    const L = new Ledger();
    const a = newKey(K1);
    const g = L.genesis([a], undefined, { license: defendTestLicense(ACCOUNT, L.t - DAY), defend: DEFEND });
    const body = generalOrder(L.t);
    const accepted = L.put("defend.order", K1, body, { key: a, refused: true });
    const malformed = L.put("defend.order", K1, { ...body, max_per_hour: 99 }, { key: a, refused: true });
    L.wait(3 * DAY);
    const base = L.input();
    const s = fold(
      L.input({ commitments: { ...base.commitments, a17_readback: a17ReadbackRecord(g.hash) as string } }),
      L.now(),
    );
    const why = (p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;
    expect([why(accepted), why(malformed)]).toEqual(["kind_not_in_kernel", "kind_not_in_kernel"]);
    expect(s.defend_orders).toEqual([]);
  });
});
