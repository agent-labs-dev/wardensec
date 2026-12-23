import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { testLicense } from "../../testing/license-keys.js";
import { carryOf, DEFAULT_CHOICES, type OnboardingFacts } from "./onboarding.js";

// A release whose license key list is empty cannot verify any license: a pasted one is refused, never carried.
vi.mock("../../authority/kernel/data/license-keys.json", () => ({ default: [] }));

const ACCOUNT = "111122223333";
const FACTS: OnboardingFacts = {
  hubAccountId: ACCOUNT,
  generation: 1,
  emailHmac: (e) => createHash("sha256").update(`people:${e}`).digest("hex"),
  newKeeperId: () => `k_01J${"0".repeat(23)}`,
  nowMs: Date.UTC(2026, 9, 5, 12),
};

describe("a license on a release with no usable keys", () => {
  it("is refused on Watch only, not carried into the signed body", () => {
    const lic = testLicense({ hub: ACCOUNT, issued: Date.UTC(2026, 9, 1), expires: Date.UTC(2027, 9, 1) });
    const r = carryOf({ ...DEFAULT_CHOICES, display: "AB", license: lic }, FACTS);
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.reason).toBe("licence_invalid");
      expect(r.screen).toBe("defend");
    }
  });
  it("leaves no license as no license", () => {
    expect(carryOf({ ...DEFAULT_CHOICES, display: "AB", license: null }, FACTS).ok).toBe(true);
  });
});
