import { describe, expect, it } from "vitest";
import { planOutcomeWords } from "./plan-outcome-words.js";

describe("planOutcomeWords", () => {
  it("names a step by its plain title, not the signed one", () => {
    const lines = planOutcomeWords("partial", [
      { n: 1, act: "aws.iam.user.fence", outcome: "failed" },
      { n: 2, act: "aws.iam.role.fence", outcome: "target_changed" },
    ]).join("\n");
    expect(lines).toContain("(1) Cut off user sessions:");
    expect(lines).toContain("(2) Cut off role sessions:");
    expect(lines).not.toMatch(/\bFence\b/);
  });
});
