import { describe, expect, it } from "vitest";
import type { ExceptionView } from "../authority/kernel/fold.js";
import {
  componentSha256,
  type ExceptionSubject,
  maxDaysFor,
  partitionAccepted,
  planClassAcceptance,
  planSuppressions,
} from "./exceptions.js";

const H = (c: string) => c.repeat(64);
const DAY = 86_400_000;
const NOW = Date.UTC(2026, 9, 23);

function subject(over: Partial<ExceptionSubject> = {}): ExceptionSubject {
  return {
    finding_id: "f1",
    rule_id: "V-047",
    fingerprint: H("1"),
    ahash: H("2"),
    severity: "high",
    check: "EXPLOITED_EXPOSED",
    unit: "image\u0000sha256:aa",
    group: "g1",
    resource: "r1",
    component_sha256: H("c"),
    facts: { check: "EXPLOITED_EXPOSED" },
    ...over,
  };
}

describe("planSuppressions: scopes", () => {
  const ask = (subjects: ExceptionSubject[], over = {}) => ({
    scope: "unit" as const,
    subjects,
    reason_code: "compensating_control",
    reason: "A WAF rule group fronts it",
    days: 10,
    ...over,
  });

  it("one match is one suppress, bound to the finding", () => {
    const p = planSuppressions(ask([subject()], { scope: "match" }));
    expect(p.ok && p.specs).toHaveLength(1);
    if (p.ok) {
      expect(p.specs[0]?.target).toMatchObject({ rule_id: "V-047", fingerprint: H("1"), check: "EXPLOITED_EXPOSED" });
      expect(p.specs[0]?.reason_code).toBe("compensating_control");
      expect(p.specs[0]?.target.component_sha256).toBeUndefined();
    }
  });

  it("one unit is one suppress per finding with the same end, and refuses findings of another unit", () => {
    const a = subject({ finding_id: "a", fingerprint: H("3") });
    const b = subject({ finding_id: "b", fingerprint: H("4") });
    const ok = planSuppressions(ask([a, b]));
    expect(ok.ok && ok.specs.map((s) => s.span_ms)).toEqual([10 * DAY, 10 * DAY]);
    expect(planSuppressions(ask([a, subject({ finding_id: "c", unit: "other" })]))).toEqual({
      ok: false,
      refusal: "scope_mismatch",
    });
  });

  it("one advisory group on one resource refuses a second resource or group, and a match scope with two findings", () => {
    const a = subject({ finding_id: "a", fingerprint: H("3") });
    const same = subject({ finding_id: "b", fingerprint: H("4") });
    expect(planSuppressions(ask([a, same], { scope: "advisory_group" })).ok).toBe(true);
    expect(planSuppressions(ask([a, { ...same, resource: "r2" }], { scope: "advisory_group" }))).toMatchObject({
      refusal: "scope_mismatch",
    });
    expect(planSuppressions(ask([a, { ...same, group: "g2" }], { scope: "advisory_group" }))).toMatchObject({
      refusal: "scope_mismatch",
    });
    expect(planSuppressions(ask([a, same], { scope: "match" }))).toMatchObject({ refusal: "scope_mismatch" });
  });

  it("refuses an empty scope, an unknown reason, a blank or over-long text, and a non-whole day count", () => {
    expect(planSuppressions(ask([]))).toEqual({ ok: false, refusal: "empty_scope" });
    expect(planSuppressions(ask([subject()], { reason_code: "because" }))).toMatchObject({ refusal: "unknown_reason" });
    expect(planSuppressions(ask([subject()], { reason: "  " }))).toMatchObject({ refusal: "reason_text" });
    expect(planSuppressions(ask([subject()], { reason: "x".repeat(501) }))).toMatchObject({ refusal: "reason_text" });
    expect(planSuppressions(ask([subject()], { days: 1.5 }))).toMatchObject({ refusal: "bad_days" });
    expect(planSuppressions(ask([subject()], { days: 0 }))).toMatchObject({ refusal: "bad_days" });
  });
});

describe("planSuppressions: the kernel's caps", () => {
  const ask = (s: ExceptionSubject, days: number, reason_code = "accepted_risk") => ({
    scope: "match" as const,
    subjects: [s],
    reason_code,
    reason: "Reviewed",
    days,
  });

  it("V-047 is 30 days at any severity: 31 is refused naming 30, 30 is taken", () => {
    expect(planSuppressions(ask(subject(), 31))).toEqual({ ok: false, refusal: "too_long", max_days: 30 });
    expect(planSuppressions(ask(subject({ severity: "critical" }), 31))).toMatchObject({ max_days: 30 });
    expect(planSuppressions(ask(subject(), 30)).ok).toBe(true);
  });

  it("MALICIOUS_PACKAGE is 24 hours: one day is the most, two are refused", () => {
    const m = subject({ check: "MALICIOUS_PACKAGE", severity: "critical" });
    expect(planSuppressions(ask(m, 1)).ok).toBe(true);
    expect(planSuppressions(ask(m, 2))).toEqual({ ok: false, refusal: "too_long", max_days: 1 });
    expect(maxDaysFor([m], "false_positive")).toBe(1);
    expect(maxDaysFor([m], "private_package")).toBe(90);
  });

  it("private_package is bound to the hash and may run the kernel's 90 days at critical", () => {
    const m = subject({ check: "MALICIOUS_PACKAGE", severity: "critical" });
    const p = planSuppressions(ask(m, 90, "private_package"));
    expect(p.ok && p.specs[0]?.target.component_sha256).toBe(H("c"));
    expect(planSuppressions(ask(m, 91, "private_package"))).toMatchObject({ refusal: "too_long", max_days: 90 });
    expect(planSuppressions(ask({ ...m, component_sha256: null }, 10, "private_package"))).toMatchObject({
      refusal: "private_package_unbound",
    });
  });

  it("another rule keeps the kernel's own 30 days below critical and 90 at critical", () => {
    const v46 = subject({ rule_id: "V-046", check: "KNOWN_VULN" });
    expect(planSuppressions(ask(v46, 31))).toMatchObject({ refusal: "too_long", max_days: 30 });
    expect(planSuppressions(ask({ ...v46, severity: "critical" }, 90)).ok).toBe(true);
  });

  it("a false_positive is always a reason a keeper may give", () => {
    expect(planSuppressions(ask(subject(), 5, "false_positive")).ok).toBe(true);
  });
});

describe("planClassAcceptance", () => {
  it("refuses V-047 as the kernel does and takes another rule up to 90 days", () => {
    expect(planClassAcceptance(subject(), "All", 10)).toEqual({ ok: false, refusal: "class_refused" });
    const long = subject({ rule_id: "V-046", check: "KNOWN_VULN", severity: "low", facts: { running: "stopped" } });
    const ok = planClassAcceptance(long, "Stopped hosts", 90);
    expect(ok.ok && ok.spec.facts).toEqual({ running: "stopped" });
    expect(planClassAcceptance(long, "Stopped hosts", 91)).toEqual({ ok: false, refusal: "too_long", max_days: 90 });
  });
});

describe("partitionAccepted: nothing hidden", () => {
  const view = (over: Partial<ExceptionView> = {}): ExceptionView =>
    ({
      seq: 7,
      kind: "suppress",
      body_sha256: H("b"),
      cls: "quiet.narrow",
      author: "k1",
      signers: ["k1"],
      effective_at: NOW - DAY,
      expires_ms: NOW + 3 * DAY,
      target: { rule_id: "V-047", fingerprint: H("1"), ahash: H("2"), max_severity: "high", finding_id: "f1" },
      ceiling: 1,
      quiets: ["f1"],
      basis_run_id: "r",
      ...over,
    }) as ExceptionView;
  const items = [
    { fingerprint: H("1"), component_sha256: H("c") },
    { fingerprint: H("9"), component_sha256: H("c") },
  ];

  it("keeps an accepted item in the list with its countdown and reason", () => {
    const p = partitionAccepted(items, [view({ reason_code: "not_affected" })], NOW);
    expect(p.open).toHaveLength(1);
    expect(p.accepted).toHaveLength(1);
    expect(p.open.length + p.accepted.length).toBe(items.length);
    expect(p.accepted[0]).toMatchObject({ seq: 7, reason_code: "not_affected", remaining_ms: 3 * DAY });
  });

  it("returns an item to the open list when its exception ended", () => {
    const p = partitionAccepted(items, [view({ expires_ms: NOW - 1 })], NOW);
    expect(p.accepted).toEqual([]);
    expect(p.open).toHaveLength(2);
  });

  it("voids a private_package exception when the component's hash changes", () => {
    const bound = view({
      reason_code: "private_package",
      target: {
        rule_id: "V-047",
        fingerprint: H("1"),
        ahash: H("2"),
        max_severity: "critical",
        finding_id: "f1",
        component_sha256: H("c"),
      },
    });
    expect(partitionAccepted(items, [bound], NOW).accepted).toHaveLength(1);
    const changed = [{ fingerprint: H("1"), component_sha256: H("d") }];
    const p = partitionAccepted(changed, [bound], NOW);
    expect(p.accepted).toEqual([]);
    expect(p.open).toEqual(changed);
  });
});

describe("componentSha256", () => {
  it("changes with the installed version or the image digest, and is a sha256", () => {
    const a = componentSha256({ identity: "pkg:npm/left-pad", installed: "1.0.0" });
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(componentSha256({ identity: "pkg:npm/left-pad", installed: "1.0.1" })).not.toBe(a);
    expect(componentSha256({ identity: "pkg:npm/left-pad", installed: "1.0.0", digest: "sha256:aa" })).not.toBe(a);
    expect(componentSha256({ identity: "pkg:npm/left-pad", installed: "1.0.0" })).toBe(a);
  });
});
