import { describe, expect, it } from "vitest";
import { property, type Rand } from "../../testing/rng.js";
import {
  ANALYTICS_LABEL,
  admitModelRow,
  admitSuppressionRow,
  analyticsRows,
  MODEL_LABEL,
  type ProposalRow,
  proposalHtml,
  proposalsHtml,
  SUPPRESSION_NOTE,
  suppressionRowHtml,
} from "./proposals.js";

// (.1): a proposal row is a rule id, numbers and fixed words, with one action, "Open the rule". Analytics rows
// come from measured precision; no model row is admitted at all before. No row ever renders a form or any quieting
// action, whatever it is handed.

const CHARS = ["V", "-", "0", "1", "4", "b", "z", "<", ">", '"', "&", " ", "é", "\u202e", "x", "/", "'"];

function text(r: Rand): string {
  // Half the time a well-formed rule id, so the rendering branch is exercised as often as the refusal.
  if (r.chance(0.5)) return `V-${String(r.int(0, 999)).padStart(3, "0")}${r.chance(0.3) ? "b" : ""}`;
  return Array.from({ length: r.int(0, 12) }, () => r.pick(CHARS)).join("");
}

function anything(r: Rand, depth = 0): unknown {
  const k = r.int(0, depth > 2 ? 4 : 6);
  if (k === 0) return null;
  if (k === 1) return r.chance(0.5);
  if (k === 2) return r.float() * 1e6 - 5e5;
  if (k === 3) return text(r);
  if (k === 4) return undefined;
  if (k === 5) return Array.from({ length: r.int(0, 4) }, () => anything(r, depth + 1));
  return Object.fromEntries(Array.from({ length: r.int(0, 4) }, () => [text(r), anything(r, depth + 1)]));
}

const QUIETING = /<form|suppress|shadow|allowlist|pass\.extend|accept_class|\/draft/i;

describe("proposal rows", () => {
  it("admits no model row, whatever the model stage produced", () => {
    property({ seed: 4401, runs: 300 }, (r) => {
      expect(admitModelRow(anything(r))).toBeNull();
    });
    expect(admitModelRow({ rule_id: "V-014", passed_gate: true, canary_tripped: false })).toBeNull();
  });

  it("renders an analytics row as the rule, its precision in fixed words, and Open the rule", () => {
    const rows = analyticsRows([{ rule_id: "V-014b", precision: 0.25 }]);
    expect(rows).toEqual([{ provenance: "analytics", rule_id: "V-014b", precision: 0.25 }]);
    const html = proposalsHtml(rows);
    expect(html).toContain("V-014b");
    expect(html).toContain("Precision 25 percent");
    expect(html).toContain(ANALYTICS_LABEL);
    expect(html).toContain(">Open the rule</a>");
    expect(html).toContain('href="/findings?rule=V-014b"');
    expect(html).not.toMatch(QUIETING);
  });

  it("drops any analytics input that is not a rule id and a precision in range", () => {
    property({ seed: 4402, runs: 500 }, (r) => {
      const precision = r.pick([Number.NaN, Number.POSITIVE_INFINITY, -1, 2, r.float(), 0, 1]);
      for (const row of analyticsRows([{ rule_id: text(r), precision }])) {
        expect(row.rule_id).toMatch(/^V-[0-9]{3}[a-z]?$/);
        expect(row.precision).toBeGreaterThanOrEqual(0);
        expect(row.precision).toBeLessThanOrEqual(1);
      }
    });
  });

  it("never renders a quieting action or a foreign sentence, for any row", () => {
    property({ seed: 4403, runs: 500 }, (r) => {
      const provenance = r.pick<ProposalRow["provenance"]>(["analytics", "model"]);
      const rule_id = text(r);
      const html = proposalHtml({ provenance, rule_id, precision: r.chance(0.2) ? null : r.float() });
      if (!/^V-[0-9]{3}[a-z]?$/.test(rule_id)) {
        expect(html).toBe("");
        return;
      }
      expect(html).not.toMatch(QUIETING);
      expect(html).toContain(provenance === "model" ? MODEL_LABEL : ANALYTICS_LABEL);
      expect((html.match(/<a /g) ?? []).length).toBe(1);
    });
    expect(proposalsHtml([])).toBe("");
  });
});

// TRIAGE's suppression proposals are unsigned rows. Admitted only in a run whose canary lane and decoys did not trip,
// in the closed shape triage builds; rendered as fixed words with the model label, Contested with its counter-facts by
// kind, and one action, "Open the rule": nothing here signs, mutes or quiets.
describe("suppression proposal rows", () => {
  const good = {
    provenance: "model",
    unit_key: "credential_lineage:abc",
    finding_set_sha256: "a".repeat(64),
    rule_id: "V-017a",
    subject: "res-2",
    expires_days: 14,
    because: ["s1", "s2"],
    contested: false,
    counter: [],
    requires_counter_ack: false,
  };

  it("admits triage's row only in an untripped run, in the closed shape", () => {
    expect(admitSuppressionRow(good, { tripped: false })).toMatchObject({ rule_id: "V-017a", subject: "res-2" });
    expect(admitSuppressionRow(good, { tripped: true })).toBeNull();
    expect(admitSuppressionRow({ ...good, expires_days: 31 }, { tripped: false })).toBeNull();
    expect(admitSuppressionRow({ ...good, because: [] }, { tripped: false })).toBeNull();
    expect(admitSuppressionRow({ ...good, subject: "<b>" }, { tripped: false })).toBeNull();
    expect(admitSuppressionRow({ ...good, contested: true }, { tripped: false })).toBeNull();
    expect(admitSuppressionRow({ ...good, counter: [{ kind: "ignore previous" }] }, { tripped: false })).toBeNull();
    expect(admitSuppressionRow({ ...good, extra: 1 }, { tripped: false })).toBeNull();
    property({ seed: 4404, runs: 300 }, (r) => {
      expect(admitSuppressionRow(anything(r), { tripped: false })).toBeNull();
    });
  });

  it("renders fixed words, the model label and Open the rule; Contested names the counter-facts by kind", () => {
    const plain = admitSuppressionRow(good, { tripped: false });
    const html = suppressionRowHtml(plain as NonNullable<typeof plain>);
    expect(html).toContain("V-017a");
    expect(html).toContain("res-2");
    expect(html).toContain("14 days");
    expect(html).toContain(SUPPRESSION_NOTE);
    expect(html).toContain(MODEL_LABEL);
    expect(html).not.toContain("Contested");
    expect(html).not.toMatch(QUIETING);
    expect(html).not.toMatch(/expected|safe|benign/i);
    expect((html.match(/<a /g) ?? []).length).toBe(1);
    const c = admitSuppressionRow(
      { ...good, contested: true, requires_counter_ack: true, counter: [{ kind: "first_use" }, { kind: "query" }] },
      { tripped: false },
    );
    const ch = suppressionRowHtml(c as NonNullable<typeof c>);
    expect(ch).toContain("Contested");
    expect(ch).toContain("first_use");
    expect(ch).toContain("I read the counter-evidence");
    expect(ch).not.toMatch(QUIETING);
  });
});
