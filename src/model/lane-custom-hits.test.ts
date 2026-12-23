import { describe, expect, it } from "vitest";
import type { CustomHit } from "../lane/custom.js";
import {
  CUSTOM_LANE_HITS_PER_RULE,
  customHitEventKey,
  LaneCustomHitsRecord,
  laneCustomHits,
  parseLaneCustomHits,
  serialiseLaneCustomHits,
} from "./lane-custom-hits.js";

const CYCLE = "20261023T050000Z-0000abcd";
const hit = (n: number, rule = "CR-007"): CustomHit => ({
  rule_id: rule,
  rule_version: 1,
  severity: "medium",
  enabled_by: "a".repeat(64),
  eventId: `${String(n).padStart(8, "0")}-0000-4000-8000-${String(n).padStart(12, "0")}`,
  account: "123456789012",
  region: "us-east-1",
});

describe("the lane's customer hits object", () => {
  it("round-trips, under the cycle's hour", () => {
    const rec = laneCustomHits(CYCLE, [hit(1), hit(2, "CR-008")]);
    const text = serialiseLaneCustomHits(rec);
    expect(parseLaneCustomHits(text)).toEqual(rec);
    expect(LaneCustomHitsRecord.safeParse(JSON.parse(text)).success).toBe(true);
    expect(customHitEventKey(CYCLE, hit(1).account, hit(1).eventId, rec)).toMatch(
      /^lane\/custom\/2026\/10\/23\/05\/20261023T050000Z-/,
    );
  });

  it("keeps at most the cap per rule and counts the rest", () => {
    const hits = Array.from({ length: CUSTOM_LANE_HITS_PER_RULE + 4 }, (_, i) => hit(i + 1));
    const rec = laneCustomHits(CYCLE, hits);
    expect(rec.hits).toHaveLength(CUSTOM_LANE_HITS_PER_RULE);
    expect(rec.noisy).toEqual({ "CR-007": 4 });
  });

  it("reads nothing that is not exactly a hits object", () => {
    const good = JSON.parse(serialiseLaneCustomHits(laneCustomHits(CYCLE, [hit(1)])));
    expect(parseLaneCustomHits(JSON.stringify({ ...good, extra: 1 }))).toBeNull();
    expect(
      parseLaneCustomHits(JSON.stringify({ ...good, hits: [{ ...good.hits[0], event_id: "not-a-uuid" }] })),
    ).toBeNull();
    expect(parseLaneCustomHits(JSON.stringify({ ...good, hits: [{ ...good.hits[0], rule_id: "V-001" }] }))).toBeNull();
    expect(parseLaneCustomHits("{")).toBeNull();
  });
});
