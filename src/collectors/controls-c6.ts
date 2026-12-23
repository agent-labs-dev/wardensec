import type { ControlResult } from "../model/control.js";
import type { AccountId, JsonValue, Region } from "../model/primitives.js";

// (account × region): GetFindingsStatistics > 0 while ListFindings = 0 ⇒ `guardduty` SUSPECT_ZERO [aws LG-08].

export interface C6Input {
  account: AccountId;
  region: Region;
  // Detectors ListDetectors returned; null when it did not answer.
  detectors: number | null;
  // Findings the statistics counted under the criteria, summed over detectors; null when any read failed.
  statistics_total: number | null;
  // Ids ListFindings returned under the same criteria, summed over detectors; null when any read failed.
  findings_listed: number | null;
  // The open severe pass is kept separate from the recent probes and archive reads for board reconciliation.
  open_severe?: {
    open_severe_counted: number | null;
    open_severe_listed: number | null;
    open_severe_fetched: number | null;
  };
}

export function evalC6(input: C6Input): ControlResult {
  const scope = { account: input.account, region: input.region };
  const observed: Record<string, JsonValue> = {
    detectors: input.detectors,
    statistics_total: input.statistics_total,
    findings_listed: input.findings_listed,
    ...input.open_severe,
  };
  const expected = {
    findings_listed_min: input.statistics_total !== null && input.statistics_total > 0 ? 1 : 0,
  };
  const na = (reason: string): ControlResult => ({
    control_id: "C6",
    scope,
    status: "NA",
    observed: { ...observed, reason },
    expected,
  });
  if (input.detectors === null) return na("source_incomplete");
  // No detector: nothing to list, nothing to count; V-002 reads the absence off the OK receipt.
  if (input.detectors === 0) return na("no_detector");
  if (input.statistics_total === null || input.findings_listed === null) return na("source_incomplete");
  const status = input.statistics_total > 0 && input.findings_listed === 0 ? "FAIL" : "PASS";
  return { control_id: "C6", scope, status, observed, expected };
}
