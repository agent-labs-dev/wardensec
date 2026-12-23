import { describe, expect, it } from "vitest";
import { metricDef } from "../obs/catalog.js";
import { LABEL_DOMAINS } from "../obs/labels.js";
import { LANE_CODES } from "../rules/selfcodes/lane.js";
import type { LaneFindingCode } from "./drain.js";
import {
  CallToPlanRecord,
  ContainTimelineRecord,
  callToPlanSegments,
  LANE_SEGMENTS,
  latencyKey,
  parseCallToPlan,
} from "./latency.js";
import { LANE_METRICS, LANE_OUTCOMES, laneCounts, lanePoints } from "./obs.js";
import { ReceiptTally } from "./receipt.js";
import { LANE_RULE_IDS } from "./rules/lr-shared.js";

// (WIRING-AUDIT W16): the lane's closed-label metrics and its call-to-plan record. Every label is a member of its
// catalogue domain, the faults ride on the events counter, and the segments come from AWS's times.

const T = Date.parse("2026-10-22T12:00:00Z");

function receipt(id: string, faults = { receive: 1, persist: 0, delete: 2, fetch: 0 }) {
  const t = new ReceiptTally(id, T);
  t.received(5, 1_500);
  t.persisted(4);
  t.rejected(1);
  t.deleted(5);
  t.hit("LR-01");
  t.hit("LR-03");
  t.hit("LR-03");
  return t.finish(T + 270_000, faults);
}

const REC: CallToPlanRecord = {
  v: 1,
  case_id: "b".repeat(64),
  cycle_id: "20261022T120000Z-00000001",
  event: {
    account: "111122223333",
    event_id: "00000000-0000-4000-8000-000000000009",
    event_time: "2026-10-22T11:58:00Z",
  },
  sent_ms: Date.parse("2026-10-22T11:59:00Z"),
  events_key: null,
  request_key: "wardensec/wardensec/proposals/defend/2026102212/01JAAAAAAAAAAAAAAAAAAAAAAA.json",
};

describe("the lane's metrics", () => {
  it("label every point from its closed domain, and the domains are the lane's own lists", () => {
    expect(LABEL_DOMAINS.lane_outcome).toEqual([...LANE_OUTCOMES]);
    expect(LABEL_DOMAINS.lane_rule).toEqual([...LANE_RULE_IDS]);
    expect(LABEL_DOMAINS.lane_segment).toEqual([...LANE_SEGMENTS]);
    for (const otel of Object.values(LANE_METRICS)) expect(metricDef(otel), otel).toBeDefined();
  });

  it("carry the cycle's faults on the events counter, and count each receipt once", () => {
    const r = receipt("20261022T120000Z-00000001");
    const c = laneCounts([r, r, receipt("20261022T120500Z-00000002")]);
    expect(c.events).toMatchObject({ received: 10, persisted: 8, rejected: 2, fault_receive: 2, fault_delete: 4 });
    expect(c.hits["LR-03"]).toBe(4);
    expect(c.hits["LR-01"]).toBe(2);
  });

  it("serve one point per closed member, the age of the newest cycle, and a histogram per segment", () => {
    const points = lanePoints([receipt("20261022T120000Z-00000001")], [{ record: REC, request_written_ms: T }]);
    expect(points.filter((p) => p.otel === LANE_METRICS.events)).toHaveLength(LANE_OUTCOMES.length);
    expect(points.filter((p) => p.otel === LANE_METRICS.hits)).toHaveLength(LANE_RULE_IDS.length);
    expect(points.find((p) => p.otel === LANE_METRICS.event_age)).toMatchObject({ value: 1 });
    const h = points.find((p) => p.otel === LANE_METRICS.call_to_plan && p.lane_segment === "call_to_request");
    expect(h).toMatchObject({ histogram: { count: 1, sum: 120 } });
  });

  it("figure the call-to-plan segments from AWS's times only, and an absent mark as absent", () => {
    expect(callToPlanSegments(REC, T)).toEqual({ aws_delivery: 60, queue_to_request: 60, call_to_request: 120 });
    expect(callToPlanSegments({ ...REC, sent_ms: null }, null)).toEqual({
      aws_delivery: null,
      queue_to_request: null,
      call_to_request: null,
    });
    expect(parseCallToPlan(JSON.stringify({ ...REC, extra: 1 }))).toBeNull();
    expect(latencyKey(REC.cycle_id, REC.case_id)).toBe(
      `lane/latency/2026/10/22/12/${REC.cycle_id}-${"b".repeat(16)}.json`,
    );
  });

  it("register every code the drain raises in the lane's self-code area (W16)", () => {
    const raised: readonly LaneFindingCode[] = [
      "LANE_REJECT_HIGH_SIGNAL",
      "LANE_PARTIAL_HIGH_SIGNAL",
      "LANE_RULE_FAULT",
    ];
    for (const code of raised) expect(Object.keys(LANE_CODES)).toContain(code);
    expect(LANE_CODES.LANE_WINDOW_EVICTED.band).toEqual(["high", "high"]);
  });
});

// the verifier's contain timeline extends this record; its bundle restates the shape, held equal here.
describe("the contain timeline record", () => {
  it("is what the verifier assembles, extending the lane's record, and refuses a record off its shape", async () => {
    const { containTimeline } = await import("../verifier/plan/timeline.js");
    const { makePlan, hashOf } = await import("../verifier/testing/plan-world.js");
    const plan = makePlan([{}]);
    const h = hashOf(plan);
    const t = containTimeline(plan, h, [], {
      detected_by: "lane",
      cited_calls: [REC.event.event_time],
      call_to_plan: REC,
      written: { events: null, case: null, plan: null, notice: null, signature: null, confirmation: null },
      entryWritten: () => null,
    });
    expect(ContainTimelineRecord.parse(t)).toEqual(t);
    expect(CallToPlanRecord.parse(t.call)).toEqual(REC);
    expect(ContainTimelineRecord.safeParse({ ...t, marks: { ...t.marks, t10: 1 } }).success).toBe(false);
  });
});
