import { describe, expect, it } from "vitest";
import type { EvidenceStore } from "../intel/store.js";
import type { HardenRecord } from "../model/agents-result.js";
import type { Finding } from "../model/finding.js";
import { copyFor } from "../render/templates.js";
import { hardenViewOf } from "./live-snapshot.js";

// a posture fix row in the console's snapshot carries its template's own words (why it matters, what to do), not empty
// slots. The words are the remediation template's (render/templates.ts), chosen by code from the findings the row
// fixes; a row whose findings the store does not hold says nothing.

const FINDING = "f/aaaaaaaaaa" as Finding["finding_id"];
const finding = {
  finding_id: FINDING,
  rule_id: "V-013",
  title: "IMDSv1 allowed",
  remediation_template: "R-12",
  resources: [],
} as unknown as Finding;
const store = (findings: Finding[]) =>
  ({ findings: new Map(findings.map((f) => [f.finding_id, f])) }) as unknown as EvidenceStore;
const handles = { expand: () => undefined } as never;
const row = (over: Partial<HardenRecord>): HardenRecord => ({
  id: "a".repeat(64),
  kind: "posture.fix",
  provenance: "model",
  findings: [FINDING],
  rank: { jewels: 0, internet: false, external_principal: false, exploit: false, oldest: "" },
  template: "imdsv2_required",
  ...over,
});

describe("a posture fix row in the snapshot", () => {
  it("carries the remediation template's why and fix words", () => {
    const copy = copyFor(finding);
    const view = hardenViewOf(row({}), store([finding]), handles);
    expect(view?.why).toEqual([[copy.why]]);
    expect(view?.fix).toEqual([copy.fix]);
    expect(copy.why.length).toBeGreaterThan(0);
  });

  it("says nothing when the store holds none of the row's findings", () => {
    const view = hardenViewOf(row({}), store([]), handles);
    expect(view).toMatchObject({ why: [], fix: null });
  });

  it("leaves a rule proposal's words empty: it has no template", () => {
    const view = hardenViewOf(
      row({ kind: "rule.tighten", setting: "x.y", value: 3, replay_count: 1, rule: "V-013" }),
      store([finding]),
      handles,
    );
    expect(view).toMatchObject({ why: [], fix: null });
  });
});
