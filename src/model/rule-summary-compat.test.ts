import { describe, expect, it } from "vitest";
import { RULES } from "../rules/index.js";
import { ruleSummary } from "../run/rule-summary.js";
import * as Alpha4 from "./__fixtures__/rule-summary-alpha4.js";
import { RuleSummary } from "./rule-summary.js";

// A run summary is read by the release that wrote it and by the one a rollback returns to: alpha.4's strict decoder
// must read every summary this tree writes, and this tree must read every summary alpha.4 wrote.

const RUN = "01J0000000000000000000000A";

// What this tree writes for a run that skipped every check: each skipped check names the inputs it was missing.
function written() {
  const skipped = RULES.flatMap((rule) =>
    rule.checks === undefined
      ? [{ rule_id: rule.id, missing: rule.needs.slice(-1) }]
      : rule.checks.map((c) => ({ rule_id: rule.id, check: c.id, missing: c.needs.slice(-1) })),
  );
  return ruleSummary({
    run_id: RUN,
    vulnKnowledgeMissing: true,
    rules: RULES,
    engine: { needs: [], skipped, unobserved: [], evaluated: [], errors: [] },
    findings: [],
    ms: new Map(),
  });
}

describe("the run rule summary across the alpha.4 rollback window", () => {
  it("is read by alpha.4's exact strict decoder, every check and its missing inputs included", () => {
    const out = written();
    const checks = out.rules.flatMap((r) => r.checks);
    expect(checks.filter((c) => (c.missing_inputs ?? []).length > 0).length).toBeGreaterThan(RULES.length / 2);
    const old = Alpha4.RuleSummary.safeParse(out);
    expect(old.success ? [] : old.error.issues.map((i) => [i.code, i.path.join(".")])).toEqual([]);
    expect(old.data).toEqual(out);
    expect(out.schema_version).toBe(Alpha4.RULE_SUMMARY_SCHEMA_VERSION);
  });

  it("reads what alpha.4 wrote, unchanged", () => {
    // Alpha.4 recorded missing inputs only for V-046.
    const old: Alpha4.RuleSummary = {
      schema_version: 1,
      run_id: RUN,
      rules: [
        {
          rule: "V-046",
          version: "1.0",
          source: "warden",
          ms: null,
          checks: [
            {
              id: "V-046",
              outcome: "skipped",
              unobserved_scopes: 0,
              missing_inputs: ["advisory knowledge"],
              findings_new: 0,
              findings_open: 0,
            },
          ],
        },
        {
          rule: "V-015",
          version: "1.2",
          source: "warden",
          ms: 4,
          checks: [{ id: "V-015", outcome: "ran", unobserved_scopes: 0, findings_new: 1, findings_open: 2 }],
        },
      ],
    };
    expect(Alpha4.RuleSummary.parse(old)).toEqual(old);
    expect(RuleSummary.parse(old)).toEqual(old);
  });

  it("keeps the shape alpha.4 decodes: no key in a check that alpha.4 does not know", () => {
    const known = Object.keys(Alpha4.RuleSummaryCheck.shape).sort();
    for (const c of written().rules.flatMap((r) => r.checks)) {
      for (const key of Object.keys(c)) expect(known, key).toContain(key);
    }
  });
});
