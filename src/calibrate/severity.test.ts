import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { finding } from "../model/__fixtures__/samples.js";
import type { Finding } from "../model/index.js";
import {
  assignedWithFloor,
  assignedWithout,
  calibrate,
  calibrateAll,
  isModifierToken,
  MODIFIER_TOKENS,
} from "./severity.js";

const NONE = { deployer: false, public_by_design: false, packs: ["core"] as const };

function base(overrides: Partial<Finding> = {}): Finding {
  const f = finding();
  return {
    ...f,
    severity: { floor: "medium", ceiling: "critical", assigned: "medium", reasons: [] },
    facts: { keys_created: 3 },
    resources: [{ handle: "user-7", type: "AWS::IAM::User", asset_class: "identity" }],
    exposure: { internet: false, external_principal: false },
    ...overrides,
  };
}

describe("severity calibration", () => {
  it("starts at the floor with no modifiers", () => {
    const out = calibrate(base(), NONE);
    expect(out.severity).toEqual({ floor: "medium", ceiling: "critical", assigned: "medium", reasons: [] });
  });

  it("adds one for internet or external principal, never two", () => {
    expect(calibrate(base({ exposure: { internet: true, external_principal: true } }), NONE).severity).toMatchObject({
      assigned: "high",
      reasons: ["internet"],
    });
    expect(calibrate(base({ exposure: { internet: false, external_principal: true } }), NONE).severity.reasons).toEqual(
      ["external_principal"],
    );
  });

  it("adds one for audit_log/secret_store assets; signing_key only with the pack", () => {
    const audit = base({ resources: [{ handle: "res-1", type: "AWS::CloudTrail::Trail", asset_class: "audit_log" }] });
    expect(calibrate(audit, NONE).severity).toMatchObject({ assigned: "high", reasons: ["asset_class:audit_log"] });
    const signing = base({ resources: [{ handle: "res-1", type: "AWS::KMS::Key", asset_class: "signing_key" }] });
    expect(calibrate(signing, NONE).severity.assigned).toBe("medium");
    expect(calibrate(signing, { ...NONE, packs: ["core", "crypto-signing"] }).severity).toMatchObject({
      assigned: "high",
      reasons: ["asset_class:signing_key"],
    });
  });

  it("adds one for freshness only when the rule marked the finding freshness-sensitive, or on REOPENED", () => {
    expect(calibrate(base({ facts: { freshness_sensitive: true } }), NONE).severity).toMatchObject({
      assigned: "high",
      reasons: ["freshness"],
    });
    expect(calibrate(base({ facts: { freshness_sensitive: false } }), NONE).severity.assigned).toBe("medium");
    expect(calibrate(base({ state: "REOPENED" }), NONE).severity).toMatchObject({
      assigned: "high",
      reasons: ["reopened"],
    });
  });

  it("lowers by one for a deployer (I7) and for public_by_design, never below the floor", () => {
    const f = base({ exposure: { internet: true, external_principal: false } });
    expect(calibrate(f, { ...NONE, deployer: true }).severity).toMatchObject({
      assigned: "medium",
      reasons: ["internet", "deployer:-1"],
    });
    expect(calibrate(base(), { ...NONE, deployer: true, public_by_design: true }).severity.assigned).toBe("medium");
  });

  it("clamps at the ceiling", () => {
    const f = base({
      exposure: { internet: true, external_principal: false },
      facts: { freshness_sensitive: true },
      resources: [{ handle: "res-1", type: "AWS::SecretsManager::Secret", asset_class: "secret_store" }],
      severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
    });
    expect(calibrate(f, NONE).severity.assigned).toBe("critical");
  });

  it("renders a recorded console key rotation HIGH, not CRITICAL", () => {
    const rotation = base({
      rule_id: "V-004",
      severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
      facts: { rotation_shaped: true, keys_active: 2 },
    });
    expect(calibrate(rotation, NONE).severity.assigned).toBe("high");
  });

  it("recovers the severity a modifier demoted from", () => {
    const lowered = calibrate(base({ exposure: { internet: true, external_principal: false } }), {
      ...NONE,
      deployer: true,
    });
    expect(assignedWithout(lowered, "deployer:-1")).toBe("high");
    expect(assignedWithout(lowered, "internet")).toBe("medium");
  });

  it("replays the modifiers from another floor: what an allowlist that lowers a floor inside a rule demoted from", () => {
    const kept = base({ severity: { floor: "medium", ceiling: "critical", assigned: "high", reasons: ["freshness"] } });
    expect(assignedWithFloor(kept, "high")).toBe("critical");
    expect(assignedWithFloor(kept, "medium")).toBe("high");
    const capped = base({ severity: { floor: "medium", ceiling: "high", assigned: "high", reasons: ["freshness"] } });
    expect(assignedWithFloor(capped, "high")).toBe("high");
    const lowered = base({
      severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: ["freshness", "deployer:-1"] },
    });
    expect(assignedWithFloor(lowered, "critical")).toBe("critical");
    expect(assignedWithFloor(base(), "low")).toBe("low");
  });

  it("calibrates a batch by finding id and reports public_by_design once", () => {
    const a = base();
    const decisions = new Map([[a.finding_id, { deployer: false, public_by_design: true }]]);
    const report = calibrateAll([a], decisions, ["core"]);
    expect(report.public_by_design_applied).toEqual([a.finding_id]);
    expect(report.findings[0]?.severity.reasons).toEqual(["public_by_design:-1"]);
    expect(MODIFIER_TOKENS.every(isModifierToken)).toBe(true);
    expect(isModifierToken("name_looks_bad")).toBe(false);
  });

  it("reads no name, label, tag, description or user agent", () => {
    const source = readFileSync(new URL("./severity.ts", import.meta.url), "utf8");
    expect(source).not.toMatch(
      /untrusted|STR#|\.title|label|\btags?\b|ua_class|handle|description|user_agent|session/i,
    );
  });
});
