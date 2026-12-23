import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  CONTAIN_NOW_LIMIT_MS,
  CONTAIN_PIPELINE_P95_S,
  CONTAIN_PIPELINE_WINDOW_MS,
  containPipelineSlow,
  containSlow,
  type InFlightPlan,
  type PipelineSample,
} from "../../defend/contain-slow.js";
import type { AccountId } from "../../model/index.js";
import { DEFEND_CODES } from "./defend.js";
import { SELF_CODE_AREAS, selfCodeSpec } from "./index.js";

// The two codes that hold Defend to its time-to-contain promise. Each fires on its evidence and clears when the
// evidence stops saying it; neither is raised for a drill, and AWS's own delivery time never counts.

const HUB = "111122223333" as AccountId;
const NOW = Date.parse("2026-10-23T12:00:00Z");
const HOUR = 3_600_000;

const sample = (detect_to_plan_s: number | null, ageMs: number, drill = false): PipelineSample => ({
  drill,
  planned_ms: NOW - ageMs,
  detect_to_plan_s,
});

describe("CONTAIN_PIPELINE_SLOW (medium)", () => {
  const steady = (n: number, s: number) => Array.from({ length: n }, (_, i) => sample(s, (i + 1) * 10 * 60_000));

  it("fires when the 95th percentile of the last 24 hours is over 90 seconds, and says the figure", () => {
    const slow = [...steady(10, 40), ...steady(10, 120)];
    const signal = containPipelineSlow(slow, NOW, HUB);
    expect(signal).toEqual({
      code: "CONTAIN_PIPELINE_SLOW",
      account: HUB,
      subject: "contain.pipeline",
      facts: { p95_s: 120, plans: 20, promise_s: CONTAIN_PIPELINE_P95_S },
    });
  });

  it("clears when the figure is back at or under 90 seconds", () => {
    expect(containPipelineSlow(steady(20, 90), NOW, HUB)).toBeNull();
    expect(containPipelineSlow(steady(20, 91), NOW, HUB)?.code).toBe("CONTAIN_PIPELINE_SLOW");
    expect(containPipelineSlow(steady(20, 30), NOW, HUB)).toBeNull();
  });

  it("is the 95th percentile, not the worst: one slow plan in twenty does not fire, one in nineteen does", () => {
    expect(containPipelineSlow([...steady(19, 30), sample(400, HOUR)], NOW, HUB)).toBeNull();
    expect(containPipelineSlow([...steady(18, 30), sample(400, HOUR)], NOW, HUB)?.facts?.p95_s).toBe(400);
  });

  it("leaves out plans older than 24 hours, drills, and plans with no T1", () => {
    const old = sample(500, CONTAIN_PIPELINE_WINDOW_MS + 1);
    expect(containPipelineSlow([old, ...steady(10, 30)], NOW, HUB)).toBeNull();
    expect(containPipelineSlow([sample(500, HOUR, true), ...steady(10, 30)], NOW, HUB)).toBeNull();
    expect(containPipelineSlow([sample(null, HOUR), sample(null, 2 * HOUR)], NOW, HUB)).toBeNull();
    expect(containPipelineSlow([], NOW, HUB)).toBeNull();
  });
});

describe("CONTAIN_SLOW (high)", () => {
  const plan = (over: Partial<InFlightPlan> = {}): InFlightPlan => ({
    plan12: "0123456789ab",
    signed_ms: NOW - CONTAIN_NOW_LIMIT_MS - 1_000,
    now_in_effect_ms: null,
    drill: false,
    step: { n: 3, why: "throttled" },
    throttle_ms: 41_000,
    ...over,
  });

  it("fires when a signed plan's now tranche is not in effect after five minutes, naming the step and why", () => {
    expect(containSlow([plan()], NOW, HUB)).toEqual([
      {
        code: "CONTAIN_SLOW",
        account: HUB,
        subject: "plan.0123456789ab",
        facts: { waited_s: 301, step: 3, why: "throttled", throttle_s: 41 },
      },
    ]);
  });

  it("does not fire at exactly five minutes, and clears the moment the now tranche is in effect", () => {
    expect(containSlow([plan({ signed_ms: NOW - CONTAIN_NOW_LIMIT_MS })], NOW, HUB)).toEqual([]);
    expect(containSlow([plan({ now_in_effect_ms: NOW - 1_000 })], NOW, HUB)).toEqual([]);
  });

  it("never fires for a drill, and says running when no step is named", () => {
    expect(containSlow([plan({ drill: true })], NOW, HUB)).toEqual([]);
    expect(containSlow([plan({ step: null })], NOW, HUB)[0]?.facts).toMatchObject({ step: 0, why: "running" });
  });

  it("raises one signal per slow plan and refuses a plan id that is not twelve hex", () => {
    const two = containSlow([plan(), plan({ plan12: "ba9876543210" })], NOW, HUB);
    expect(two.map((s) => s.subject)).toEqual(["plan.0123456789ab", "plan.ba9876543210"]);
    expect(containSlow([plan({ plan12: "not-hex" })], NOW, HUB)).toEqual([]);
  });
});

describe("the codes' registration", () => {
  it("are declared with their band, a runbook that exists and the channel the design names", () => {
    expect(DEFEND_CODES.CONTAIN_PIPELINE_SLOW).toMatchObject({ band: ["medium", "medium"], channel: "notice" });
    expect(DEFEND_CODES.CONTAIN_SLOW).toMatchObject({ band: ["high", "high"], channel: "page" });
    for (const code of ["CONTAIN_PIPELINE_SLOW", "CONTAIN_SLOW"] as const) {
      expect(Object.keys(SELF_CODE_AREAS.defend)).toContain(code);
      const spec = selfCodeSpec(code);
      expect(existsSync(join(import.meta.dirname, "../../../runbooks", `${spec.runbook}.md`)), code).toBe(true);
    }
  });
});
