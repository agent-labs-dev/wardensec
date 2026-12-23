import { describe, expect, it } from "vitest";
import { fixtureScopeErrors } from "./__fixtures__/event-scope.js";
import { type FixtureKind, loadRuleFixture, runFixture } from "./fixtures.js";
import { RULES } from "./index.js";
import type { Rule } from "./types.js";

const KINDS: readonly { key: keyof Rule["fixtures"]; kind: FixtureKind }[] = [
  { key: "positive", kind: "positive" },
  { key: "negative", kind: "negative" },
  { key: "empty", kind: "empty" },
];

// every rule ships >=1 positive, >=1 negative and >=1 empty fixture; empty => UNOBSERVED asserted.
describe.each(RULES.map((r) => [r.id, r] as const))("%s fixtures", (_id, rule) => {
  for (const { key, kind } of KINDS) {
    it(`ships at least one ${kind} fixture`, () => {
      expect(rule.fixtures[key].length).toBeGreaterThanOrEqual(1);
    });
    for (const path of rule.fixtures[key]) {
      it(`${kind}: ${path}`, () => {
        const fixture = loadRuleFixture(path);
        expect(fixture.kind).toBe(kind);
        expect(fixture.rule_id).toBe(rule.id);
        if (!/cross[- ]account/i.test(fixture.name)) expect(fixtureScopeErrors(fixture.input)).toEqual([]);
        const result = runFixture(rule, fixture);
        expect(result.failures).toEqual([]);
      });
    }
  }
});

// The first run under a build that adds a material field moves the `ahash` of every record of that kind, so the
// differ files those records CHANGED once — V-041 adds RoleLastUsedRead and RoleClass to every role, the read
// marker to every access key, and the ARN and metadata digest to every provider. That churn stops at the evidence:
// a *finding* is CHANGED only where a cited field moved (model/change.ts `citedFieldsChanged`) and a suppression
// lapses on the same test (policy/bind.ts), so the new fields must be cited by V-041 alone — its own
// findings are NEW that day in any case. Cited by anything else, the build that ships would post every V-009 and
// V-010 finding on a role CHANGED and lapse its suppression, on a day nothing in the estate moved.
const V041_FIELDS: readonly string[] = [
  "material.RoleLastUsedRead",
  "material.RoleClass",
  "material.AccessKeyLastUsedRead",
  "material.AccessKeyLastUsed.State",
  "material.SAMLMetadataDocumentSha256_h",
  "material.SAMLMetadataDocumentBytes",
  // Dropped by this branch in favour of the digest above: a cited field that disappears is a changed path too.
  "material.SAMLMetadataDocument_h",
];

describe("the IAM material V-041 added", () => {
  it("is cited by V-041 alone, so the run that first fills it turns no other rule's finding CHANGED", () => {
    const citers = new Map<string, Set<string>>();
    for (const rule of RULES) {
      for (const { key } of KINDS) {
        for (const path of rule.fixtures[key]) {
          for (const finding of runFixture(rule, loadRuleFixture(path)).findings) {
            for (const cite of finding.evidence) {
              for (const field of cite.fields) {
                if (!V041_FIELDS.includes(field)) continue;
                citers.set(field, (citers.get(field) ?? new Set()).add(rule.id));
              }
            }
          }
        }
      }
    }
    const foreign = [...citers.entries()]
      .flatMap(([field, ids]) => [...ids].map((id) => `${id} cites ${field}`))
      .filter((line) => !line.startsWith("V-041 "))
      .sort();
    expect(foreign).toEqual([]);
    // The marker V-041 stands its non-use claims on is cited: a list that matched nothing would prove nothing.
    expect(citers.get("material.RoleLastUsedRead")).toEqual(new Set(["V-041"]));
  });
});

describe("fixture runner", () => {
  it("fails a fixture whose expectations do not hold", () => {
    const rule = RULES.find((r) => r.id === "V-001") as Rule;
    const fixture = loadRuleFixture(rule.fixtures.negative[0] as string);
    const wrong = { ...fixture, expect: { ...fixture.expect, findings: 3, codes: ["NOPE"], unobserved: true } };
    const result = runFixture(rule, wrong);
    expect(result.failures.length).toBeGreaterThanOrEqual(3);
  });
});
