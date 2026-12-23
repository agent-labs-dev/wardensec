import { describe, expect, it } from "vitest";
import { REACH_LABEL } from "./reach.js";
import { AnalysisDoc, analysisDocument, InventoryDoc, inventoryDocument, recordKeys } from "./records-docs.js";
import type { AnalysisRec } from "./types.js";

const RUN = "r20261030a";
const ROW: AnalysisRec = {
  scenario: "S-20",
  step: "s1",
  action: "s3:GetObject",
  resource: "arn:aws:s3:::payments-exports/*",
  decision: "allowed",
  data_class: "payments",
};
const ITEM = {
  arn: "arn:aws:iam::111111111111:user/wardensec-proof/user-r20261030a-s07",
  kind: "iam:user",
  since: "2026-10-30T12:00:01Z",
  tagged: true,
  created: true,
  untagged: false,
};

describe("the documents the run leaves in the records bucket", () => {
  it("keys them under the run, beside the call log the executors append to", () => {
    expect(recordKeys.calls(RUN)).toBe(`proof/${RUN}/calls/`);
    expect(recordKeys.analysis(RUN)).toBe(`proof/${RUN}/analysis.json`);
    expect(recordKeys.inventory(RUN)).toBe(`proof/${RUN}/inventory.json`);
    expect(() => recordKeys.analysis("../x")).toThrow();
  });

  it("writes the analysis rows as the record reads them, in the order asked", () => {
    const rows = [ROW, { ...ROW, step: null, decision: "implicitDeny" as const, data_class: null }];
    const text = analysisDocument(RUN, rows);
    expect(text.endsWith("\n")).toBe(true);
    expect(AnalysisDoc.parse(JSON.parse(text))).toEqual({ kind: "proof_analysis", v: 1, run: RUN, rows });
  });

  it("refuses a row the reader would refuse, and the reach map, which is never published", () => {
    expect(() => analysisDocument(RUN, [{ ...ROW, action: "not an action" }])).toThrow();
    expect(() => analysisDocument(RUN, [{ ...ROW, data_class: REACH_LABEL }])).toThrow(/reach map/);
    expect(() => analysisDocument("bad run", [ROW])).toThrow();
  });

  it("writes the inventory sorted and without repeats, so the same inventory is the same bytes", () => {
    const flag = "arn:aws:s3:::wdp-r20261030a-flag-bucket-1";
    const a = inventoryDocument(RUN, [ITEM, { ...ITEM, arn: flag }], [flag, flag]);
    const b = inventoryDocument(RUN, [{ ...ITEM, arn: flag }, ITEM], [flag]);
    expect(a).toBe(b);
    const doc = InventoryDoc.parse(JSON.parse(a));
    expect(doc.items.map((i) => i.arn)).toEqual([ITEM.arn, flag]);
    expect(doc.flags).toEqual([flag]);
  });

  it("refuses an inventory the reader would refuse", () => {
    expect(() => inventoryDocument(RUN, [{ ...ITEM, arn: "" }], [])).toThrow();
    expect(() => inventoryDocument(RUN, [], ["not-an-arn"])).toThrow();
  });
});
