import { describe, expect, it, vi } from "vitest";
import { DAY, HOUR, iso, keeperId, Ledger, MIN, newKey, type Placed } from "../../testing/authority-ledger.js";
import { TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../../testing/authority-run.js";
import { type FoldState, fold } from "./fold.js";
import { valueSha256 } from "./policykeys.js";

// A quiet allowlist change needs a license the kernel verifies: a test key stands in for the shipped list and the
// release's trust file, as src/run/e2e.authority.test.ts does, so a real signature is still verified.
vi.mock("./licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("./trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const K1 = keeperId(1);
const HUB = "111122223333";
const run = (L: Ledger): FoldState => fold(L.input(), L.now());
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);

// A longer signed `assurance.solo_locks` is the stricter, opt-in control, and it ends
// the first-week window. Before it, a solo quiet with a clean basis run waits the baseline's hour; after it, the same
// record waits the signed lock, and the fold shows the window closed.
describe("the first-week baseline and a longer signed solo lock", () => {
  const RUN = "01JA0000000000000000000000";
  const KNOWN = "allowlists.known_external_accounts";
  function world(longer: boolean) {
    const L = new Ledger(HUB);
    const a = newKey(K1);
    L.genesis([a], undefined, {
      license: testLicense({ hub: HUB, issued: L.t - DAY, expires: L.t + 300 * DAY, features: ["watch"] }),
    });
    if (longer) {
      const lock = L.put(
        "policy.change",
        K1,
        {
          change: { key: "assurance.solo_locks", op: "set", subject: "quiet", value: 7_200 },
          effect: { class: "restraint", before_sha256: valueSha256({}), after_sha256: valueSha256({ quiet: 7_200 }) },
          reason: "Harden against a stolen passkey.",
        },
        { key: a, link: "anchor" },
      );
      L.wait(MIN);
      const s0 = run(L);
      expect(s0.refused.filter((r) => r.body_sha256 === lock.body_sha256).map((r) => r.reason)).toEqual([]);
      expect(decisionOf(s0, lock)?.status).toBe("applied");
    }
    const entry = { id: "999999999999", reason: "Vendor audit account.", expires: iso(L.t + 20 * DAY) };
    const q = L.put(
      "policy.change",
      K1,
      {
        change: { key: KNOWN, op: "add", value: entry },
        effect: {
          class: "quiet",
          before_sha256: valueSha256([]),
          after_sha256: valueSha256([entry]),
          basis: { run_id: RUN, report_hash: "d".repeat(64) },
          quiets: ["7Hx2abcdEF"],
          quiets_total: 1,
          ceiling: 1,
        },
        reason: "The vendor reviews our accounts.",
        expires: iso(L.t + 14 * DAY),
      },
      { key: a },
    );
    const facts = { first_complete_ms: q.lm - DAY, runs: [{ run_id: RUN, at_ms: q.lm - HOUR, critical: false }] };
    return { L, q, facts };
  }

  it("without it, a solo quiet in the window waits the baseline's hour and the window reads open", () => {
    const { L, q, facts } = world(false);
    L.wait(2 * HOUR);
    const s = fold(L.input({ run_facts: facts }), L.now());
    expect(s.refused.filter((r) => r.body_sha256 === q.body_sha256).map((r) => r.reason)).toEqual([]);
    expect(decisionOf(s, q)?.cls).toBe("quiet");
    expect(decisionOf(s, q)?.status).toBe("applied");
    expect(s.baseline?.open).toBe(true);
  });

  it("with it, the same record waits the signed lock, not the baseline's, and the window reads closed", () => {
    const { L, q, facts } = world(true);
    L.wait(2 * HOUR);
    const early = fold(L.input({ run_facts: facts }), L.now());
    expect(decisionOf(early, q)?.cls).toBe("quiet");
    expect(decisionOf(early, q)?.status).not.toBe("applied");
    expect(early.baseline?.open).toBe(false);
    L.wait(23 * HOUR);
    expect(decisionOf(fold(L.input({ run_facts: facts }), L.now()), q)?.status).toBe("applied");
  });
});
