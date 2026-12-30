import { describe, expect, it } from "vitest";
import { type CollectorId, CollectorReceipt, type EvidenceRecord, KIND_COLLECTOR } from "../model/index.js";
import { profileReads } from "../model/profile.js";
import { COMPOSED_APIS, RECORDED_APIS } from "../run/tick-records.js";
import { CHANGE_RECORD_MARK } from "./change-records.js";
import { loadRuleFixture, type RuleFixture } from "./fixtures.js";
import { RULES, runDetection } from "./index.js";
import { isMetaRule, type Rule } from "./types.js";

// A change check judges the last full scan's records with the changed ones laid over them. Each rule's own positive
// fixtures are put through one, as that scan's state with every resource a change can name read again: whatever a rule
// files there, the engine must accept.

const STATE_RULES = RULES.filter((r) => r.mode.includes("state") && !isMetaRule(r));

const own = (collector: CollectorId | null): boolean => collector !== null && profileReads("log", collector);

const composed = Object.values(COMPOSED_APIS);
const REREAD = new Set([...Object.values(RECORDED_APIS), ...composed].map((a) => a.kind));
const THIN = new Set(composed.filter((a) => a.change).map((a) => a.kind));

const reread = (r: EvidenceRecord): EvidenceRecord =>
  THIN.has(r.kind)
    ? { ...r, source: { ...r.source, request: { ...r.source.request, [CHANGE_RECORD_MARK]: true } } }
    : r;

function changeCheck(rule: Rule, fixture: RuleFixture) {
  // Vulnerabilities are matched on the full scan only.
  const { vulns: _fullScanOnly, ...input } = fixture.input;
  const receipts = input.receipts.map((r) =>
    own(r.collector) ? r : CollectorReceipt.parse({ ...r, status: "SKIPPED", reason: "ByPolicy", errors: [] }),
  );
  return runDetection({
    ctx: {
      ...input,
      run: { ...input.run, profile: "log" },
      evidence: input.evidence.filter((r) => own(KIND_COLLECTOR[r.kind])),
      receipts,
      held: {
        status: "read",
        run_id: input.run.run_id,
        age_hours: 1,
        evidence: input.evidence.map(reread),
        receipts: input.receipts,
        regions_by_account: input.regions_by_account,
        clusters: input.clusters,
      },
    },
    rules: [rule],
    tick: { eids: new Set(input.evidence.filter((r) => REREAD.has(r.kind)).map((r) => r.eid)) },
  });
}

describe("every state rule in a change check", () => {
  it("covers the state rules", () => {
    expect(STATE_RULES.length).toBeGreaterThan(30);
  });

  it.each(STATE_RULES.map((r) => [r.id, r] as const))("%s files nothing the engine refuses", (_id, rule) => {
    for (const path of rule.fixtures.positive) {
      const out = changeCheck(rule, loadRuleFixture(path));
      expect(out.feedback.rejected, path).toEqual([]);
      expect(out.feedback.errors, path).toEqual([]);
    }
  });

  it("files a changed bucket's outside grant once", () => {
    const rule = RULES.find((r) => r.id === "V-011") as Rule;
    const out = changeCheck(rule, loadRuleFixture("fixtures/rules/V-011/pos/external-bucket-key-and-secret.json"));
    expect(out.findings.map((f) => f.facts.check)).toEqual(["bucket_policy"]);
  });
});
