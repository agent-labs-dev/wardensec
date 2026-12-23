import { describe, expect, it } from "vitest";
import { ControlResult } from "../model/control.js";
import { ACCOUNT, HOME_REGION } from "./aws/__fixtures__/context.js";
import { type C6Input, evalC6 } from "./controls-c6.js";

const base: C6Input = { account: ACCOUNT, region: HOME_REGION, detectors: 1, statistics_total: 3, findings_listed: 3 };

describe("C6: GetFindingsStatistics against ListFindings", () => {
  it("passes when the list carries what the counter saw, and when both are zero", () => {
    const r = evalC6(base);
    expect(ControlResult.parse(r)).toEqual(r);
    expect(r).toEqual({
      control_id: "C6",
      scope: { account: ACCOUNT, region: HOME_REGION },
      status: "PASS",
      observed: { detectors: 1, statistics_total: 3, findings_listed: 3 },
      expected: { findings_listed_min: 1 },
    });
    expect(evalC6({ ...base, statistics_total: 0, findings_listed: 0 })).toMatchObject({
      status: "PASS",
      expected: { findings_listed_min: 0 },
    });
    // A capped list is a lower bound: anything above zero agrees with the counter.
    expect(evalC6({ ...base, statistics_total: 120, findings_listed: 50 }).status).toBe("PASS");
  });

  it("fails on the silent zero: the counter saw findings the list did not return", () => {
    expect(evalC6({ ...base, statistics_total: 2, findings_listed: 0 })).toMatchObject({
      status: "FAIL",
      observed: { statistics_total: 2, findings_listed: 0 },
      expected: { findings_listed_min: 1 },
    });
  });

  it("is NA without a detector, and whenever either read did not answer", () => {
    expect(evalC6({ ...base, detectors: 0, statistics_total: null, findings_listed: null })).toMatchObject({
      status: "NA",
      observed: { detectors: 0, reason: "no_detector" },
    });
    expect(evalC6({ ...base, detectors: null, statistics_total: null, findings_listed: null })).toMatchObject({
      status: "NA",
      observed: { reason: "source_incomplete" },
    });
    expect(evalC6({ ...base, statistics_total: null })).toMatchObject({
      status: "NA",
      observed: { statistics_total: null, findings_listed: 3, reason: "source_incomplete" },
    });
    expect(evalC6({ ...base, findings_listed: null })).toMatchObject({
      status: "NA",
      observed: { reason: "source_incomplete" },
    });
    for (const r of [evalC6({ ...base, detectors: 0 }), evalC6({ ...base, findings_listed: null })]) {
      expect(ControlResult.parse(r)).toEqual(r);
    }
  });
});
