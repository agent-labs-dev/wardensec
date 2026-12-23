import { describe, expect, it } from "vitest";
import { EID, EID2, FINDING_ID, FINGERPRINT, finding, SHA_A, SHA_B, T1 } from "./__fixtures__/samples.js";
import {
  Finding,
  findingIdFor,
  fingerprintFor,
  RuleId,
  ruleMajor,
  SourceRef,
  TemplateId,
  VendorRuleId,
} from "./finding.js";

describe("Finding", () => {
  it("parses a valid finding", () => {
    expect(Finding.parse(finding())).toEqual(finding());
    expect(TemplateId.options).toHaveLength(29);
  });

  it("derives finding ids from fingerprints, order-independent", () => {
    expect(fingerprintFor("V-004", 1, [EID2, EID])).toBe(fingerprintFor("V-004", 1, [EID, EID2]));
    expect(fingerprintFor("V-004", 1, [EID])).toBe(FINGERPRINT);
    expect(fingerprintFor("V-004", 2, [EID])).not.toBe(FINGERPRINT);
    expect(findingIdFor(FINGERPRINT)).toBe(FINDING_ID);
    expect(ruleMajor("1.2")).toBe(1);
  });

  it("rejects a finding_id that does not derive from its fingerprint", () => {
    expect(Finding.safeParse({ ...finding(), finding_id: "f/6Yt3Bn9Kq2" }).success).toBe(false);
  });

  it("keeps assigned severity inside the band", () => {
    const outside = { ...finding(), severity: { floor: "high", ceiling: "critical", assigned: "medium", reasons: [] } };
    expect(Finding.safeParse(outside).success).toBe(false);
    const inverted = { ...finding(), severity: { floor: "critical", ceiling: "high", assigned: "high", reasons: [] } };
    expect(Finding.safeParse(inverted).success).toBe(false);
  });

  it("ties change, resolved_at and suppression to their states", () => {
    expect(Finding.safeParse({ ...finding(), state: "CHANGED" }).success).toBe(false);
    const changed = {
      ...finding(),
      state: "CHANGED",
      change: [{ path: "material.MetadataOptions.HttpTokens", from_hash: SHA_A, to_hash: SHA_B }],
    };
    expect(Finding.safeParse(changed).success).toBe(true);
    expect(Finding.safeParse({ ...changed, change_elided: 3 }).success).toBe(true);
    expect(Finding.safeParse({ ...finding(), change_elided: 3 }).success).toBe(false);
    expect(Finding.safeParse({ ...finding(), change: [] }).success).toBe(false);
    expect(Finding.safeParse({ ...finding(), state: "RESOLVED" }).success).toBe(false);
    expect(Finding.safeParse({ ...finding(), state: "RESOLVED", resolved_at: T1 }).success).toBe(true);
    expect(Finding.safeParse({ ...finding(), state: "SUPPRESSED" }).success).toBe(false);
  });

  it("requires evidence outside meta mode and rejects markup in titles", () => {
    expect(Finding.safeParse({ ...finding(), evidence: [] }).success).toBe(false);
    expect(Finding.safeParse({ ...finding(), mode: "meta", evidence: [] }).success).toBe(true);
    expect(Finding.safeParse({ ...finding(), title: "<@here> look" }).success).toBe(false);
    expect(Finding.safeParse({ ...finding(), facts: { note: "free text here" } }).success).toBe(false);
    expect(Finding.safeParse({ ...finding(), facts: { freshness_sensitive: 1 } }).success).toBe(false);
  });

  it("accepts catalog source references only", () => {
    for (const ok of ["aws ID-05", "aws K8-13", "CIS 2.1.4", "attck T1562.008", "H4", "G2"]) {
      expect(SourceRef.safeParse(ok).success).toBe(true);
    }
    expect(SourceRef.safeParse("INC-21").success).toBe(false);
    expect(SourceRef.safeParse("see runbook").success).toBe(false);
  });
});

// (wiring audit 2, A3): a customer rule's findings carry its CR- id, so the board and the store admit them. This
// test's subject changed: a vendor pack rule's P-nnn is a rule id too.
describe("RuleId admits customer rules and vendor pack rules", () => {
  it("admits V-nnn, V-nnna, CR-nnn and P-nnn, and nothing else", () => {
    for (const ok of ["V-001", "V-017a", "CR-001", "CR-999", "P-001"])
      expect(RuleId.safeParse(ok).success, ok).toBe(true);
    for (const bad of ["CR-1", "CR-0001", "CR-001a", "P-1", "P-0001", "P-001a", "LR-01", "cr-001", "X-001"]) {
      expect(RuleId.safeParse(bad).success, bad).toBe(false);
    }
  });

  it("keeps what an agent may name to vendor rules: VendorRuleId refuses a CR- id", () => {
    expect(VendorRuleId.safeParse("V-001").success).toBe(true);
    expect(VendorRuleId.safeParse("CR-001").success).toBe(false);
  });
});
