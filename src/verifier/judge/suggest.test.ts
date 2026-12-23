import { describe, expect, it } from "vitest";
import { MATCHES_SUGGESTION, soloKeeperHold } from "./suggest.js";

// The solo-keeper hold is a fixed rule: every new standard act takes it, and nothing the request carries changes that.

describe("the solo-keeper hold", () => {
  it("applies to every new standard act and to nothing else", () => {
    expect(soloKeeperHold({ cls: "standard", intent: "apply" })).toBe(true);
    expect(soloKeeperHold({ cls: "standard", intent: "renew" })).toBe(false);
    expect(soloKeeperHold({ cls: "standard", intent: "revert" })).toBe(false);
    expect(soloKeeperHold({ cls: "critical", intent: "apply" })).toBe(false);
  });

  it("ignores anything the request claims", () => {
    const claimed = { cls: "standard", intent: "apply", matches_suggestion: true } as const;
    expect(soloKeeperHold(claimed)).toBe(true);
  });

  it("records false in every accepted act's matches_suggestion", () => {
    expect(MATCHES_SUGGESTION).toBe(false);
  });
});
