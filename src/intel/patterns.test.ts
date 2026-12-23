import { describe, expect, it } from "vitest";
import type { Claim } from "./claims.js";
import { classify, PATTERN_IDS, PATTERNS, type Statement } from "./patterns.js";

// A pattern names an incident's shape from code statements only. A planner statement, a claim that did not confirm, and
// a claim that never feeds a pattern (`same_source`) move nothing.

const t = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;

const C: Record<string, Claim> = {
  minted: { t: "minted", parent: "user-7", child: t(2) },
  first_use: { t: "first_use", principal: "user-7", dimension: "network", value: t(1) },
  from_outside: { t: "from_outside", tid: t(1) },
  escalates: { t: "escalates", principal: "user-8", via: t(3) },
  tamper: { t: "followed_by_tamper", anchor: t(1), within_minutes: 60 },
  revoked: { t: "revoked_then_used", principal: "user-8" },
  probe: { t: "denied_then_allowed", principal: "user-7", family: "identity" },
  same_source: { t: "same_source", a: t(1), b: t(2) },
  did: { t: "did", actor: "user-7", action: "CreateAccessKey", at: "2026-09-08T06" },
};

const code = (c: Claim): Statement => ({ claim: c, status: "confirmed", proposed_by: "code" });

describe("classify", () => {
  it("names the first pattern, in precedence order, whose every requirement a code statement meets", () => {
    expect(classify([code(C.did as Claim), code(C.minted as Claim), code(C.first_use as Claim)])).toEqual({
      pattern: "credential_theft_chain",
      basis: [1, 2],
    });
    expect(classify([code(C.escalates as Claim), code(C.revoked as Claim)])).toEqual({
      pattern: "revoked_key_reuse",
      basis: [1],
    });
    expect(classify([code(C.escalates as Claim)]).pattern).toBe("privilege_escalation");
    expect(classify([code(C.tamper as Claim)]).pattern).toBe("cover_tracks");
    expect(classify([code(C.probe as Claim)]).pattern).toBe("probe_then_access");
    expect(classify([code(C.first_use as Claim), code(C.from_outside as Claim)]).pattern).toBe("outside_first_use");
  });

  it("is unclassified when no pattern's requirements are all met", () => {
    expect(classify([])).toEqual({ pattern: "unclassified", basis: [] });
    expect(classify([code(C.minted as Claim), code(C.did as Claim)])).toEqual({ pattern: "unclassified", basis: [] });
  });

  it("reads code statements only: never a planner's, never a rejected or undecidable one", () => {
    const planner: Statement = { claim: C.first_use as Claim, status: "confirmed", proposed_by: "t4" };
    expect(classify([code(C.minted as Claim), planner]).pattern).toBe("unclassified");
    for (const status of ["rejected", "undecidable"] as const) {
      expect(
        classify([code(C.minted as Claim), { claim: C.first_use as Claim, status, proposed_by: "code" }]).pattern,
      ).toBe("unclassified");
    }
    // Every pattern, met only by planner statements, stays unclassified.
    const all = Object.values(C).map((c): Statement => ({ claim: c, status: "confirmed", proposed_by: "t4" }));
    expect(classify(all).pattern).toBe("unclassified");
  });

  it("never lets a same_source statement feed a pattern", () => {
    for (const p of PATTERNS) for (const any of p.requires) expect(any).not.toContain("same_source");
    expect(classify([code(C.same_source as Claim), code(C.minted as Claim)]).pattern).toBe("unclassified");
  });

  it("declares every pattern once, each with at least one requirement", () => {
    expect(PATTERNS.map((p) => p.id)).toEqual([...PATTERN_IDS]);
    for (const p of PATTERNS) {
      expect(p.requires.length).toBeGreaterThan(0);
      for (const any of p.requires) expect(any.length).toBeGreaterThan(0);
    }
  });

  it("is deterministic and leaves its input alone", () => {
    const input = Object.freeze([code(C.probe as Claim), code(C.tamper as Claim)]);
    expect(classify(input)).toEqual(classify(input));
    expect(classify(input).pattern).toBe("cover_tracks");
  });
});
