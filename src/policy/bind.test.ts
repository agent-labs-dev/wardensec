import { describe, expect, it } from "vitest";
import { rec } from "../diff/__fixtures__/records.js";
import { finding } from "../model/__fixtures__/samples.js";
import {
  type ClassAcceptance,
  type EvidenceRecord,
  type Finding,
  Finding as FindingSchema,
  type JsonValue,
  Suppression,
  type Suppression as SuppressionT,
} from "../model/index.js";
import {
  applyClassAcceptances,
  applySuppressions,
  CLASS_ACCEPTANCE_REFUSED,
  classAcceptable,
  materialAhashOf,
} from "./bind.js";

const NOW = "2026-09-08T06:00:00Z";

function f(overrides: Partial<Finding> = {}): Finding {
  return {
    ...finding(),
    severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
    ...overrides,
  };
}

function s(target: Finding, overrides: Partial<SuppressionT> = {}): SuppressionT {
  return Suppression.parse({
    id: "S-0001",
    rule_id: target.rule_id,
    fingerprint: target.fingerprint,
    ahash_at_suppression: materialAhashOf(target),
    reason: "documented_exception",
    note: "reviewed",
    owner: "platform",
    created: "2026-09-01T00:00:00Z",
    expires: "2026-10-01T00:00:00Z",
    max_severity: "high",
    ...overrides,
  });
}

describe("I8 suppression binding", () => {
  it("binds on fingerprint AND the material hash of the cited fields", () => {
    const target = f();
    const report = applySuppressions([target], [s(target)], NOW);
    expect(report.applied).toBe(1);
    expect(report.findings[0]).toMatchObject({ state: "SUPPRESSED", suppression: { id: "S-0001" } });
    expect(report.orphans).toEqual([]);
  });

  it("hashes cited fields order-independently and ignores volatile ticks", () => {
    const a = f();
    const b = f({
      evidence: [
        { ...a.evidence[0], fields: [...(a.evidence[0]?.fields ?? [])].reverse() } as Finding["evidence"][number],
      ],
    });
    expect(materialAhashOf(a)).toBe(materialAhashOf(b));
    const moved = f({
      evidence: [{ ...(a.evidence[0] as Finding["evidence"][number]), ahash_at_eval: "1".repeat(64) }],
    });
    expect(materialAhashOf(moved)).not.toBe(materialAhashOf(a));
  });

  it("leaves a derived leaf out of the cited-field hash: the build that starts deriving one lapses nothing", () => {
    const TRUST = "material.AssumeRolePolicyDocument";
    const principal = { h: "a".repeat(32), kind: "oidc", host_h: "b".repeat(32) };
    const role = (federated: Record<string, JsonValue>): EvidenceRecord =>
      rec("iam.role", "R", {
        AssumeRolePolicyDocument: { Statement: [{ Effect: "Allow", Principal: { Federated: [federated] } }] },
      });
    const hashOf = (r: EvidenceRecord) =>
      materialAhashOf(f({ evidence: [{ ref: r.eid, fields: [TRUST], ahash_at_eval: r.ahash }] }), {
        byEid: (eid) => (eid === r.eid ? r : undefined),
      });
    const before = hashOf(role(principal));
    expect(hashOf(role({ ...principal, host_kind: "eks" }))).toBe(before);
    expect(hashOf(role({ ...principal, host_h: "c".repeat(32), host_kind: "eks" }))).not.toBe(before);
  });

  it("does not apply on a material change: the finding stays in its lifecycle state", () => {
    const target = f({
      state: "CHANGED",
      change: [{ path: "event_name", from_hash: "a".repeat(64), to_hash: "b".repeat(64) }],
    });
    const stale = s(target, { ahash_at_suppression: "c".repeat(64) });
    const report = applySuppressions([target], [stale], NOW);
    expect(report.findings[0]?.state).toBe("CHANGED");
    expect(report.decisions[0]?.outcome).toBe("ahash_mismatch");
    expect(report.orphans).toEqual([]);
  });

  it("leaves the changes behind when it silences a CHANGED finding, so the board can be stored", () => {
    const [from_hash, to_hash] = ["a".repeat(64), "b".repeat(64)];
    const cited = { path: "event_name", from_hash, to_hash };
    const rise = { path: "severity.assigned", from: "medium", to: "high", from_hash, to_hash };
    for (const target of [
      f({ state: "CHANGED", change: [cited], change_elided: 3 }),
      f({ state: "CHANGED", change: [rise] }),
    ]) {
      expect(FindingSchema.safeParse(target).success).toBe(true);
      const cls: ClassAcceptance = {
        id: "K-1",
        rule_id: target.rule_id,
        facts: target.facts,
        max_severity: "high",
        expires: "2026-10-01T00:00:00Z",
      };
      const single = applySuppressions([target], [s(target)], NOW).findings[0];
      const byClass = applyClassAcceptances([target], [cls], NOW).findings[0];
      for (const silenced of [single, byClass]) {
        expect(silenced?.state).toBe("SUPPRESSED");
        expect(FindingSchema.safeParse(silenced).error).toBeUndefined();
      }
    }
  });

  it("ignores an expired entry (NEW on expiry) and reports those expiring within 7 d", () => {
    const target = f();
    const expired = s(target, { created: "2026-06-01T00:00:00Z", expires: "2026-08-01T00:00:00Z" });
    const soon = s(target, { id: "S-0002", created: "2026-07-01T00:00:00Z", expires: "2026-09-12T00:00:00Z" });
    const report = applySuppressions([target], [expired, soon], NOW);
    expect(report.decisions.map((d) => d.outcome)).toEqual(["expired", "applied"]);
    expect(report.expiring).toEqual([{ id: "S-0002", expires: "2026-09-12T00:00:00Z", days_left: 4 }]);
  });

  it("refuses when the assigned severity exceeds max_severity or the rule differs", () => {
    const critical = f({
      severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: ["freshness"] },
    });
    expect(applySuppressions([critical], [s(critical)], NOW).decisions[0]?.outcome).toBe("severity_exceeds");
    const other = s(critical, { rule_id: "V-003" });
    expect(applySuppressions([critical], [other], NOW).decisions[0]?.outcome).toBe("rule_mismatch");
  });

  describe("a silenced finding that rose above its cap", () => {
    const band = (assigned: Finding["severity"]["assigned"]): Finding["severity"] => ({
      floor: "medium",
      ceiling: "critical",
      assigned,
      reasons: [],
    });
    const risen = f({ state: "PERSISTING", severity: band("critical") });
    const suppression = s(risen, { max_severity: "medium" });
    const back = (before: Partial<Finding>): Finding => {
      const was = f({ severity: band("medium"), ...before });
      const [out] = applySuppressions([risen], [suppression], NOW, {
        baseline: new Map([[risen.fingerprint, was]]),
      }).findings;
      expect(FindingSchema.safeParse(out).success).toBe(true);
      return out as Finding;
    };
    const held = { id: suppression.id, expires: suppression.expires };

    it("comes back as CHANGED, naming the rise", () => {
      for (const state of ["SUPPRESSED", "UNOBSERVED"] as const) {
        const out = back({ state, suppression: held });
        expect(out).toMatchObject({
          state: "CHANGED",
          change: [{ path: "severity.assigned", from: "medium", to: "critical" }],
        });
        expect(out.suppression).toBeUndefined();
      }
    });

    it("is told once: a row already back on the board is left in its state", () => {
      expect(back({ state: "CHANGED", severity: band("critical") }).state).toBe("PERSISTING");
      expect(back({ state: "PERSISTING" }).state).toBe("PERSISTING");
    });
  });

  it("never silences a coverage finding or a RESOLVED one", () => {
    const meta = f({ mode: "meta", rule_id: "V-025", evidence: [] });
    expect(applySuppressions([meta], [s(meta)], NOW).decisions[0]?.outcome).toBe("state_not_suppressible");
    const resolved = f({ state: "RESOLVED", resolved_at: NOW });
    expect(applySuppressions([resolved], [s(resolved)], NOW).findings[0]?.state).toBe("RESOLVED");
  });

  it("reports an unexpired suppression that matches no finding as an orphan (V-025 line)", () => {
    const target = f();
    const orphan = s(target, { id: "S-0009", fingerprint: "d".repeat(64) });
    expect(applySuppressions([target], [orphan], NOW).orphans).toEqual(["S-0009"]);
  });

  // the git entry and its approved_pr are retired. A CRITICAL suppression is a kernel record (`K-<seq>`, whose quorum
  // the kernel counted) or an older console decision with its verified approvers.
  it("refuses a CRITICAL entry that is neither a kernel record nor an approved console decision", () => {
    const target = f();
    expect(() => s(target, { max_severity: "critical" })).toThrow();
    expect(() => s(target, { id: "K-12", max_severity: "critical" })).not.toThrow();
  });
});

describe("applyClassAcceptances", () => {
  const cls = (over: Partial<ClassAcceptance> = {}): ClassAcceptance => ({
    id: "D-01J9Q7ZZZZZZZZZZZZZZZZZZZZ",
    rule_id: "V-004",
    facts: { ...finding().facts },
    max_severity: "high",
    expires: "2026-10-01T00:00:00Z",
    ...over,
  });

  it("suppresses a finding whose rule and whole facts map equal the class, under the class id", () => {
    const out = applyClassAcceptances([f({ state: "PERSISTING" })], [cls()], NOW);
    expect(out.applied).toBe(1);
    expect(out.findings[0]).toMatchObject({
      state: "SUPPRESSED",
      suppression: { id: "D-01J9Q7ZZZZZZZZZZZZZZZZZZZZ", expires: "2026-10-01T00:00:00Z" },
    });
  });

  // A class pass quiets only the findings it names: one that matched a finding it does not name is applied with its
  // named list, and the unnamed match stays loud.
  it("quiets only the findings a class names when it carries its named list", () => {
    const a = f({
      state: "PERSISTING",
      finding_id: "f/aaaaaaaaaa" as Finding["finding_id"],
      fingerprint: "a".repeat(64),
    });
    const b = f({
      state: "PERSISTING",
      finding_id: "f/bbbbbbbbbb" as Finding["finding_id"],
      fingerprint: "b".repeat(64),
    });
    const out = applyClassAcceptances([a, b], [cls({ only: ["aaaaaaaaaa"] })], NOW);
    expect(out.applied).toBe(1);
    expect(out.findings.map((x) => [x.finding_id, x.state])).toEqual([
      ["f/aaaaaaaaaa", "SUPPRESSED"],
      ["f/bbbbbbbbbb", "PERSISTING"],
    ]);
    expect(applyClassAcceptances([a, b], [cls()], NOW).applied).toBe(2);
  });

  it("leaves a finding whose facts moved, carry one more fact, or sit above the cap", () => {
    const moved = f({ state: "PERSISTING", facts: { ...finding().facts, users: 4 } });
    const extra = f({ state: "PERSISTING", facts: { ...finding().facts, new_fact: true } });
    const critical = f({
      state: "PERSISTING",
      severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: [] },
    });
    const out = applyClassAcceptances([moved, extra, critical], [cls()], NOW);
    expect(out.applied).toBe(0);
    expect(out.findings.map((x) => x.state)).toEqual(["PERSISTING", "PERSISTING", "PERSISTING"]);
  });

  it("returns a finding that left the class it was silenced under as CHANGED, naming what moved", () => {
    const suppression = { id: cls().id, expires: cls().expires };
    const was = f({ state: "SUPPRESSED", suppression });
    const back = (over: Partial<Finding>, classes = [cls()], before = was): Finding => {
      const now = f({ state: "PERSISTING", ...over });
      const [out] = applyClassAcceptances([now], classes, NOW, new Map([[now.fingerprint, before]])).findings;
      expect(FindingSchema.safeParse(out).success).toBe(true);
      return out as Finding;
    };
    const users = finding().facts.users as number;
    expect(back({ facts: { ...finding().facts, users: users + 1 } })).toMatchObject({
      state: "CHANGED",
      change: [{ path: "facts.users", from: users, to: users + 1 }],
    });
    expect(back({ severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: [] } })).toMatchObject(
      { state: "CHANGED", change: [{ path: "severity.assigned", from: "high", to: "critical" }] },
    );
    // A text fact is told by its hashes alone.
    const [text] = back({ facts: { ...finding().facts, feature: "other" } }).change ?? [];
    expect(Object.keys(text ?? {}).sort()).toEqual(["from_hash", "path", "to_hash"]);
    // Still in the class, silenced under another decision, or already back on the board.
    expect(back({}).state).toBe("SUPPRESSED");
    const moved = { facts: { ...finding().facts, users: users + 1 } };
    expect(back(moved, [cls({ id: "D-01J9Q7YYYYYYYYYYYYYYYYYYYY" })]).state).toBe("PERSISTING");
    expect(back(moved, [cls()], f({ state: "CHANGED" })).state).toBe("PERSISTING");
  });

  it("does nothing once expired, for another rule, for a meta finding, or for one a suppression already holds", () => {
    const held = f({ state: "SUPPRESSED", suppression: { id: "S-0001", expires: "2026-10-01T00:00:00Z" } });
    const meta = f({ state: "PERSISTING", mode: "meta" });
    expect(applyClassAcceptances([f({ state: "PERSISTING" })], [cls({ expires: NOW })], NOW).applied).toBe(0);
    expect(applyClassAcceptances([f({ state: "PERSISTING" })], [cls({ rule_id: "V-002" })], NOW).applied).toBe(0);
    const out = applyClassAcceptances([held, meta], [cls()], NOW);
    expect(out.applied).toBe(0);
    expect(out.findings[0]?.suppression?.id).toBe("S-0001");
  });

  it("refuses V-041's outside trusts, missing providers, live keys, quarantines and by-design use as a class", () => {
    const refused = f({ rule_id: "V-041", state: "PERSISTING", facts: { check: "user_access_key_idle" } });
    const allowed = f({ rule_id: "V-041", state: "PERSISTING", facts: { check: "instance_profile_empty" } });
    const out = applyClassAcceptances(
      [refused, allowed],
      [
        cls({ rule_id: "V-041", facts: { check: "user_access_key_idle" } }),
        cls({ id: "D-01J9Q7YYYYYYYYYYYYYYYYYYYY", rule_id: "V-041", facts: { check: "instance_profile_empty" } }),
      ],
      NOW,
    );
    expect(out.findings.map((x) => x.state)).toEqual(["PERSISTING", "SUPPRESSED"]);
    expect(classAcceptable(refused)).toBe(false);
    expect(classAcceptable(allowed)).toBe(true);
    expect([...(CLASS_ACCEPTANCE_REFUSED["V-041"] ?? [])].sort()).toEqual([
      "dormant_by_design_used",
      "quarantined_role_assumed",
      "role_external_trust_idle",
      "role_trusts_missing_provider",
      "user_access_key_idle",
    ]);
  });
});
