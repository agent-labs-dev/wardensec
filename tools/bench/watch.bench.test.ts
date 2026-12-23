import { beforeAll, describe, expect, it } from "vitest";
import { T0 } from "../../src/lane/rules/__fixtures__/lane.js";
import { finding } from "../../src/model/__fixtures__/samples.js";
import { Finding, findingIdFor } from "../../src/model/index.js";
import { stateKeys } from "../../src/model/manifest.js";
import { laneHitFingerprint } from "../../src/rules/custom/lane-findings.js";
import { boardFor, INSTANCE, RUN_A } from "../../src/state/__fixtures__/fakes.js";
import { type BoardObservation, measureWatch } from "./watch.js";
import { replayWatch } from "./watch-replay.js";

let report: Awaited<ReturnType<typeof replayWatch>>;

beforeAll(async () => {
  report = await replayWatch();
});

function trialRow(n: number) {
  const row = report.rows.find((r) => r.session === `session-${n}` && r.expect_detection);
  if (row === undefined) throw new Error("Missing replay trial");
  return row;
}

describe("Watch qualification through the durable lane and board", () => {
  it("runs 11 overlapping distinct sessions and deduplicates the same event inside a cycle and across cycles", () => {
    expect(new Set(report.rows.map((r) => r.session)).size).toBe(11);
    expect(report.rows.filter((r) => !r.expect_detection).every((r) => r.outcome === "control_clear")).toBe(true);
    expect(report.cycles.map((c) => [c.received, c.persisted, c.deleted])).toEqual([
      [20, 19, 20],
      [2, 1, 1],
      [1, 1, 1],
    ]);
    expect(report.cycles.every((c) => c.vendor_hits === 0 && c.plan_requests === 0)).toBe(true);
    const row = trialRow(1);
    expect(row.receipts).toHaveLength(1);
    expect(row.receipts[0]).toMatchObject({
      event_id: row.event.event_id,
      request_id: row.event.request_id,
      account: row.event.account,
      service: "iam.amazonaws.com",
      action: "ListRoles",
      eventbridge_source: "aws.iam",
      region: row.event.region,
      source_region: row.event.source_region,
      queue: "lane",
      message_id: "m-2",
      eventbridge_id: "00000000-0000-4000-8000-0000000007d2",
      sent_ms: T0,
    });
    expect(row.decisions).toHaveLength(2);
    expect(row.marks.td?.earliest_ms).toBe(row.decisions[0]?.last_modified?.at_ms);
    expect(row.marks.ti?.earliest_ms).toBeGreaterThan(T0);
  });

  it("retains misses and raw negative or overlapping clock bounds alongside valid and late latencies", () => {
    expect(report.summary).toMatchObject({
      expected_detections: 11,
      on_time: 5,
      misses: 6,
      controls: 11,
      ordered_detection_samples: 6,
      outcomes: {
        on_time: 5,
        late: 1,
        clock_uncertain: 1,
        clock_inverted: 1,
        missing_detection: 1,
        incomplete_coverage: 1,
        missing_receipt: 1,
        control_clear: 11,
      },
    });
    expect(trialRow(2).spans.receipt_to_decision?.min_ms).toBeGreaterThan(0);
    expect(trialRow(3).spans.source_to_receipt?.min_ms).toBeLessThan(0);
    expect(trialRow(3).spans.source_to_receipt?.max_ms).toBeGreaterThan(0);
    expect(trialRow(4).spans.source_to_receipt?.max_ms).toBeLessThan(0);
    expect(trialRow(9)).toMatchObject({ outcome: "missing_detection", marks: { td: null }, decisions: [] });
    expect(trialRow(9).marks.ti).not.toBeNull();
    expect(report.cycles[1]?.custom_hits_written).toBe(false);
    expect(trialRow(11).marks).toMatchObject({ ti: null, td: null });
  });

  it("keeps an observed receipt on partial coverage and leaves the event family partial even after a complete object read", () => {
    expect(report.sweeps[0]).toMatchObject({ lane_objects_complete: true, event_family_status: "PARTIAL" });
    expect(report.sweeps[2]).toMatchObject({
      lane_objects_complete: false,
      event_family_status: "PARTIAL",
      findings: 0,
    });
    const row = trialRow(10);
    expect(row.outcome).toBe("incomplete_coverage");
    expect(row.marks.ti).not.toBeNull();
    expect(row.marks.td).toBeNull();
  });
});

describe("Watch qualification evidence checks", () => {
  function evidence() {
    const trial = trialRow(1);
    const arrival = trial.receipts[0];
    if (arrival?.citation_hash == null || arrival.object.last_modified === null) throw new Error("Missing receipt");
    const ref = `t/${trial.event.event_id}` as const;
    const detector = report.detector;
    const fingerprint = laneHitFingerprint(detector.rule_id, detector.version, ref, trial.event.account);
    const f = Finding.parse({
      ...finding(),
      fingerprint,
      finding_id: findingIdFor(fingerprint),
      account: trial.event.account,
      rule_id: detector.rule_id,
      state: "NEW",
      evidence: [{ ref, fields: [], ahash_at_eval: arrival.citation_hash }],
      facts: { source: "lane", custom_rule_version: detector.version, custom_enabled_by: detector.enabled_by },
    });
    const decision = {
      key: stateKeys.findings(INSTANCE, RUN_A),
      board: boardFor(RUN_A, [f]),
      last_modified: { ...arrival.object.last_modified, at_ms: trial.deadline_ms },
    } satisfies BoardObservation;
    return { trial, arrival, detector, decision, f };
  }

  it("keeps a confirmed control finding visible and refuses to clear an ambiguous receipt", () => {
    const { trial, arrival, detector, decision } = evidence();
    const control = { ...trial, expect_detection: false };
    const result = measureWatch(
      [{ ...control, gaps: ["incomplete board listing"] }],
      [arrival],
      [{ ...decision, last_modified: null }],
      detector,
      trial.deadline_ms,
    );
    expect(result.rows[0]?.outcome).toBe("unexpected_detection");
    expect(result.rows[0]?.marks.td).toBeNull();
    const ambiguous = measureWatch([control], [{ ...arrival, citation_hash: null }], [], detector, trial.deadline_ms);
    expect(ambiguous.rows[0]?.outcome).toBe("ambiguous_receipt");
  });

  it("requires a matching durable receipt and a finding with the correct account, rule provenance and citation", () => {
    const { trial, arrival, detector, decision, f } = evidence();
    const outcome = (arrivals: readonly (typeof arrival)[], ...decisions: BoardObservation[]) =>
      measureWatch([trial], arrivals, decisions, detector, trial.deadline_ms).rows[0]?.outcome;
    expect(outcome([arrival], decision)).toBe("on_time");
    expect(outcome([arrival])).toBe("missing_detection");
    expect(outcome([], decision)).toBe("missing_receipt");
    expect(outcome([{ ...arrival, region: "eu-west-1" }], decision)).toBe("missing_receipt");
    expect(outcome([{ ...arrival, source_region: "eu-west-1" }], decision)).toBe("missing_receipt");
    expect(outcome([{ ...arrival, event_id: trialRow(2).event.event_id }], decision)).toBe("missing_receipt");
    expect(outcome([{ ...arrival, account: trialRow(2).event.account }], decision)).toBe("missing_receipt");
    for (const other of [
      { ...f, state: "SHADOW" as const },
      { ...f, facts: { ...f.facts, custom_enabled_by: "b".repeat(64) } },
      Finding.parse({ ...f, evidence: f.evidence.map((c) => ({ ...c, ahash_at_eval: "0".repeat(64) })) }),
    ]) {
      expect(outcome([arrival], { ...decision, board: boardFor(RUN_A, [other]) })).toBe("missing_detection");
    }
  });

  it("does not certify a decision at an uncertain deadline, without metadata, or before the observation window closes", () => {
    const { trial, arrival, detector, decision } = evidence();
    const outcome = (observedThroughMs: number, last_modified: BoardObservation["last_modified"]) =>
      measureWatch([trial], [arrival], [{ ...decision, last_modified }], detector, observedThroughMs).rows[0]?.outcome;
    expect(outcome(trial.deadline_ms, { ...decision.last_modified, uncertainty_ms: 25 })).toBe("clock_uncertain");
    expect(outcome(trial.deadline_ms, null)).toBe("missing_clock");
    expect(outcome(trial.deadline_ms - 1, null)).toBe("window_open");
    expect(outcome(trial.deadline_ms, { ...decision.last_modified, at_ms: T0 })).toBe("clock_inverted");
  });
});
