import { describe, expect, it } from "vitest";
import { PolicyFile } from "./config.js";
import { FindingState } from "./finding.js";
import { LedgerCounts } from "./ledger.js";
import { RuleStatusRecord } from "./manifest.js";

describe("shadow mode in the model", () => {
  it("SHADOW is a finding state", () => {
    expect(FindingState.options).toContain("SHADOW");
  });

  it("a manifest rule-status record carries status, since, why, and the precision tally", () => {
    const r = RuleStatusRecord.parse({
      status: "shadow",
      since: "2026-09-24T06:00:00.000Z",
      because: "introduced",
      fired: 26,
      reviewed: 2,
      marked_false: 1,
      precision: 0.5,
    });
    expect(r.precision).toBe(0.5);
    expect(() => RuleStatusRecord.parse({ ...r, because: "guess" })).toThrow();
    expect(() => RuleStatusRecord.parse({ ...r, precision: 1.5 })).toThrow();
  });

  it("ledger counts written before the shadow count still parse, with zero", () => {
    const c = LedgerCounts.parse({
      new: 0,
      changed: 0,
      resolved: 0,
      reopened: 0,
      persisting: 0,
      unobserved: 0,
      suppressed: 0,
      learning: 0,
      open_critical: 0,
      open_high: 0,
      by_severity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
    });
    expect(c.shadow).toBe(0);
  });

  it("policy.yaml rules.* carries the shadow knobs with their defaults, and pins a rule either way", () => {
    const p = PolicyFile.parse({});
    expect(p.rules).toMatchObject({ packs: ["core"], shadow_days: 7, precision_bar: 0.95, min_reviews: 3, status: {} });
    const pinned = PolicyFile.parse({ rules: { status: { "V-017a": "shadow" }, shadow_days: 14 } });
    expect(pinned.rules.status).toEqual({ "V-017a": "shadow" });
    expect(pinned.rules.shadow_days).toBe(14);
    expect(() => PolicyFile.parse({ rules: { status: { "V-017a": "off" } } })).toThrow();
    expect(() => PolicyFile.parse({ rules: { shadow_days: 0 } })).toThrow();
  });
});
