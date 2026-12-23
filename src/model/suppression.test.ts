import { describe, expect, it } from "vitest";
import { suppression } from "./__fixtures__/samples.js";
import {
  approvalHeld,
  SUPPRESSION_REASONS,
  Suppression,
  SuppressionReason,
  SuppressionsFile,
  suppressionActive,
} from "./suppression.js";

describe("Suppression", () => {
  // the git entry's approved_pr and approved_sha are retired; a CRITICAL is a signed kernel record (`K-<seq>`).
  it("parses a valid entry and a signed CRITICAL record", () => {
    expect(Suppression.parse(suppression())).toEqual(suppression());
    const critical = { ...suppression(), id: "K-42", max_severity: "critical" };
    expect(Suppression.safeParse(critical).success).toBe(true);
  });

  it("refuses a CRITICAL entry that no signed record or console decision approved, and the retired PR fields", () => {
    expect(Suppression.safeParse({ ...suppression(), max_severity: "critical" }).success).toBe(false);
    const pr = { ...suppression(), id: "K-42", approved_pr: 42, approved_sha: "c0ffee1234567" };
    expect(Suppression.safeParse(pr).success).toBe(false);
  });

  it("takes a console CRITICAL with one approver or more, each once, and holds it to a quorum through approvalHeld", () => {
    const decision = {
      ...suppression(),
      id: "D-01J9Q7AAAAAAAAAAAAAAAAAAAA",
      owner: "console",
      max_severity: "critical",
    };
    const solo = Suppression.parse({ ...decision, approved_by: ["alice@example.com"] });
    expect(approvalHeld(solo, 1)).toBe(true);
    expect(approvalHeld(solo, 2)).toBe(false);
    const pair = Suppression.parse({ ...decision, approved_by: ["alice@example.com", "bob@example.com"] });
    expect(approvalHeld(pair, 2)).toBe(true);
    expect(approvalHeld(pair, 3)).toBe(false);
    expect(Suppression.safeParse(decision).success).toBe(false);
    expect(Suppression.safeParse({ ...decision, approved_by: [] }).success).toBe(false);
    const twice = Suppression.safeParse({ ...decision, approved_by: ["alice@example.com", "alice@example.com"] });
    expect(twice.error?.issues.map((i) => i.message)).toContain(
      "approved_by lists an operator twice: an operator counts once",
    );
    // A kernel record carries the quorum the fold counted whatever the console's, and nothing below CRITICAL needs one.
    const signed = Suppression.parse({ ...suppression(), id: "K-42", max_severity: "critical" });
    expect(approvalHeld(signed, 4)).toBe(true);
    expect(approvalHeld(suppression(), 4)).toBe(true);
  });

  it("bounds expiry to 90 days after creation", () => {
    expect(Suppression.safeParse({ ...suppression(), expires: "2026-12-15T00:00:00Z" }).success).toBe(false);
    expect(Suppression.safeParse({ ...suppression(), expires: "2026-08-15T00:00:00Z" }).success).toBe(false);
    expect(Suppression.safeParse({ ...suppression(), expires: "2026-11-30T00:00:00Z" }).success).toBe(true);
  });

  it("never binds by pattern", () => {
    expect(Suppression.safeParse({ ...suppression(), fingerprint: "V-013a/*" }).success).toBe(false);
    expect(Suppression.safeParse({ ...suppression(), rule_id: "*" }).success).toBe(false);
  });

  it("rejects duplicate ids in a file and reports activity", () => {
    expect(SuppressionsFile.safeParse({ suppressions: [suppression(), suppression()] }).success).toBe(false);
    expect(SuppressionsFile.parse({})).toEqual({ suppressions: [] });
    expect(suppressionActive(suppression(), new Date("2026-10-01T00:00:00Z"))).toBe(true);
    expect(suppressionActive(suppression(), new Date("2026-11-02T00:00:00Z"))).toBe(false);
  });
});

// four reasons beside the original three.
describe("SuppressionReason", () => {
  it("holds the three originals and the four vulnerability reasons, and nothing else", () => {
    expect([...SUPPRESSION_REASONS].sort()).toEqual(
      [
        "accepted_risk",
        "compensating_control",
        "documented_exception",
        "false_positive",
        "not_affected",
        "private_package",
        "withdrawn_by_source",
      ].sort(),
    );
    for (const r of SUPPRESSION_REASONS) {
      expect(SuppressionReason.safeParse(r).success).toBe(true);
      expect(Suppression.safeParse({ ...suppression(), reason: r }).success).toBe(true);
    }
    expect(SuppressionReason.safeParse("because").success).toBe(false);
  });
});
