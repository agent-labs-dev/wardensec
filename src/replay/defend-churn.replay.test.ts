import { describe, expect, it, vi } from "vitest";
import { DEFEND_CHURN } from "./scenarios/defend-churn.js";

// (item 2): the four moves an attacker makes between the signature and the write, each replayed through the real plan
// builder, judge, apply-time check and executor. Each ends contained with PLAN_ATTACKER_CHURN; the same change by a
// principal outside the case still raises the class or refuses, and a live reading never protects.

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

describe("defend churn replay", () => {
  it("each move ends contained, the step done as signed, with the finding and the page's sentence", async () => {
    const r = await DEFEND_CHURN.run();
    for (const [name, m] of Object.entries(r.moves)) {
      expect(m.state, name).toBe("complete");
      expect(m.outcome, name).toBe("applied");
      expect(m.in_place, name).toBe(true);
      expect(m.findings, name).toEqual([m.step]);
      expect(m.page, name).toMatch(
        /^PLAN_ATTACKER_CHURN \(high\): plan [0-9a-f]{12} step \d+ changed after the attack began/,
      );
      expect(m.words.join("\n"), name).toContain("This changed after the attack began; it was done as you signed");
    }
    expect(r.moves.passrole.churn).toEqual(["deploy_assumer_unsigned"]);
    expect(r.moves.autoscaling.churn).toEqual(["node_may_be_reclaimed"]);
    expect(r.moves.offspring.churn).toEqual(["name_looks_ours"]);
    expect(r.moves.recreated.churn).toEqual(["identity_recreated"]);
  });

  it("a planted iam:PassRole on the deploy role's ARN would protect by the live reading; only the signed set decides", async () => {
    const r = await DEFEND_CHURN.run();
    expect(r.passrole.live_reading_protects).toBe(true);
    expect(r.passrole.signed_protects).toBe(false);
    expect(r.passrole.page).toContain("lets it use the deploy role");
  });

  it("an offspring named wardensec-cache-* is contained, though the squat check refuses it were it not offspring", async () => {
    const r = await DEFEND_CHURN.run();
    expect(r.offspring.name).toMatch(/^wardensec-cache-/);
    expect(r.offspring.squat_if_not_offspring).toBe("squatted_name");
  });

  it("the same changes by a principal outside the case still count: the class rises, a recreation refuses", async () => {
    const r = await DEFEND_CHURN.run();
    expect(r.outside.autoscaling).toBe("class_rose");
    expect(r.outside.recreated).toBe("target_changed");
    expect(r.outside.findings).toEqual([]);
  });
});
