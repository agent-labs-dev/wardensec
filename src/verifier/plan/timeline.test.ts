import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ContainTimelineRecord } from "../../lane/latency.js";
import { LABEL_DOMAINS } from "../../obs/labels.js";
import type { DefendEntry } from "../ledger.js";
import { hashOf, makePlan, PlanWorld } from "../testing/plan-world.js";
import { executeTranche, planTerminal } from "./execute.js";
import type { ResponsePlan } from "./records.js";
import {
  type ContainTimeline,
  containTimeline,
  type LaneCallRecord,
  TIMELINE_METRICS,
  type TimelineSources,
  timelineKey,
  timelineObservations,
} from "./timeline.js";

// The lane's call-to-plan record, extended into the per-plan contain timeline. Every mark is a time AWS recorded (CloudTrail
// eventTime, SQS SentTimestamp, an object's LastModified); a mark a path does not have is absent; T8 counts every step,
// now and held, and every follow firing; a failed step means not contained; drills are kept apart; throttle wait is
// shown apart and left out of the promise.

const S = 1_000;
const CALL = Date.UTC(2026, 9, 21, 12, 0, 0); // T0: the first call the case cites, as CloudTrail recorded it

function call(sentMs: number | null): LaneCallRecord {
  return {
    v: 1,
    case_id: "c".repeat(64),
    cycle_id: "20261021T120000Z-0000beef",
    event: {
      account: "444455556666",
      event_id: "00000000-0000-4000-8000-000000000001",
      event_time: "2026-10-21T12:01:30Z",
    },
    sent_ms: sentMs,
    events_key: null,
    request_key: "wardensec/wardensec/proposals/defend/2026102112/01JAAAAAAAAAAAAAAAAAAAAAAA.json",
  };
}

// A plan's ledger as the verifier writes it: one plan_step_outcome per step, each object written at `at(seq)`.
function ledger(plan: ResponsePlan, outcomes: readonly string[]): DefendEntry[] {
  const plan_hash = hashOf(plan);
  return outcomes.map(
    (outcome, i) =>
      ({
        v: 1,
        seq: i + 1,
        prev_hash: "0",
        kind: "plan_step_outcome",
        act_hash: plan_hash,
        hash: "h",
        step: { n: i + 1, outcome },
      }) as unknown as DefendEntry,
  );
}

function sources(over: Partial<TimelineSources> = {}): TimelineSources {
  return {
    detected_by: "lane",
    cited_calls: ["2026-10-21T12:00:00Z", "2026-10-21T12:01:30Z"],
    call_to_plan: call(CALL + 100 * S), // T1: AWS took 100 s to deliver
    written: {
      events: CALL + 102 * S, // T2
      case: CALL + 105 * S, // T3
      plan: CALL + 141 * S, // T4: a plan 41 s after the lane had the call
      notice: CALL + 150 * S, // T5
      signature: CALL + 332 * S, // T6: signed 3 min 2 s later
      confirmation: CALL + 500 * S, // T9
    },
    entryWritten: (seq) => CALL + (340 + 10 * seq) * S, // step n in effect at 340 + 10 n s
    ...over,
  };
}

const build = (plan: ResponsePlan, outcomes: readonly string[], over: Partial<TimelineSources> = {}): ContainTimeline =>
  containTimeline(plan, hashOf(plan), ledger(plan, outcomes), sources(over));

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the contain timeline", () => {
  it("a complete plan: every mark from AWS's times, contained, and the figures of 5.1", () => {
    const plan = makePlan([{}, {}, {}]);
    const t = build(plan, ["applied", "applied", "already"]);
    expect(t.marks).toEqual({
      t0: CALL,
      t1: CALL + 100 * S,
      t2: CALL + 102 * S,
      t3: CALL + 105 * S,
      t4: CALL + 141 * S,
      t5: CALL + 150 * S,
      t6: CALL + 332 * S,
      t7: CALL + 350 * S,
      t8a: CALL + 370 * S,
      t8: CALL + 370 * S,
      t9: CALL + 500 * S,
    });
    expect(t.figures_s).toEqual({
      aws_delivery: 100,
      detect_to_plan: 41,
      detection_lag: null,
      plan_to_sign: 182,
      sign_to_now_tranche: 38,
      first_effect: 350,
      time_to_contain: 370,
      confirmation_lag: 130,
    });
    expect(t.contained).toEqual({
      state: "contained",
      actors_contained: 1,
      actors: 1,
      steps_contained: 3,
      steps_not_confirmed: 0,
      steps: 3,
      failed: null,
    });
    expect(timelineKey(hashOf(plan))).toBe(`defend/timeline/${hashOf(plan).slice(0, 12)}.json`);
  });

  it("partly contained: a held step not yet in effect leaves no T8 and says how many actors are contained", () => {
    const plan = makePlan([{ target: "a" }, { target: "b" }]);
    const held: ResponsePlan = {
      ...plan,
      steps: plan.steps.map((s) => (s.n === 2 ? ({ ...s, tranche: "held", actor_ids: ["a/x2"] } as typeof s) : s)),
    };
    const t = containTimeline(held, hashOf(held), ledger(held, ["applied"]), sources());
    expect(t.marks.t8a).toBe(CALL + 350 * S);
    expect(t.marks.t8).toBeNull();
    expect(t.figures_s.time_to_contain).toBeNull();
    expect(t.contained).toMatchObject({ state: "partly", actors_contained: 1, actors: 2 });
    expect(t.marks.t9).toBeNull();
  });

  it("a failed step: not contained, with the outcome, and no number that flatters", () => {
    const plan = makePlan([{}, {}]);
    const t = build(plan, ["applied", "failed"]);
    expect(t.contained).toMatchObject({ state: "not_contained", failed: "failed", steps_contained: 1 });
    expect(t.marks.t8).toBeNull();
    expect(t.marks.t8a).toBeNull();
    expect(t.figures_s.time_to_contain).toBeNull();
    expect(t.figures_s.sign_to_now_tranche).toBeNull();
    // First effect is still shown: the applied step held.
    expect(t.figures_s.first_effect).toBe(350);
  });

  it("target_gone counts only when no step on the same actor failed", () => {
    const plan = makePlan([{}, {}]);
    expect(build(plan, ["target_gone", "applied"]).contained.state).toBe("contained");
    expect(build(plan, ["target_gone", "failed"]).contained.steps_contained).toBe(0);
  });

  it("T8 waits for every follow firing so far to succeed", () => {
    const plan = makePlan([{}]);
    const firing = { seq: 9, ok: false };
    expect(build(plan, ["applied"], { follow_firings: [firing] }).marks.t8).toBeNull();
    expect(build(plan, ["applied"], { follow_firings: [{ ...firing, ok: true }] }).marks.t8).toBe(CALL + 430 * S);
  });

  it("a tick-detected case has no T1 or T2: absent, never estimated, and its lag is from T0 to the case", () => {
    const plan = makePlan([{}]);
    const t = build(plan, ["applied"], { detected_by: "tick", call_to_plan: null });
    expect([t.marks.t1, t.marks.t2]).toEqual([null, null]);
    expect(t.figures_s.aws_delivery).toBeNull();
    expect(t.figures_s.detect_to_plan).toBeNull();
    expect(t.figures_s.detection_lag).toBe(105);
    expect(t.detected_by).toBe("tick");
  });

  it("a late triggering event does not inflate detect-to-plan, which runs from its SentTimestamp", () => {
    const plan = makePlan([{}]);
    // The call happened an hour before AWS delivered it; the lane had a plan 41 s after delivery all the same.
    const late = build(plan, ["applied"], {
      cited_calls: ["2026-10-21T11:00:00Z"],
      call_to_plan: call(CALL + 100 * S),
    });
    expect(late.figures_s.detect_to_plan).toBe(41);
    expect(late.figures_s.aws_delivery).toBe(3_700);
  });

  it("shows throttle wait per step, apart, and leaves it out of sign-to-now-tranche", () => {
    const plan = makePlan([{}, {}, {}]);
    const t = build(plan, ["applied", "applied", "applied"], { throttle_ms: { 2: 4_000 } });
    expect(t.throttle).toEqual([
      { n: 1, wait_ms: null },
      { n: 2, wait_ms: 4_000 },
      { n: 3, wait_ms: null },
    ]);
    expect(t.figures_s.sign_to_now_tranche).toBe(34);
  });

  it("keeps drills apart: labeled drill, never with real plans", () => {
    const real = timelineObservations(build(makePlan([{}]), ["applied"]));
    const drill = timelineObservations(build(makePlan([{}], { drill: true }), ["applied"]));
    expect(real.map((o) => o.act_source)).toEqual(["manual", "manual", "manual"]);
    expect(drill.map((o) => o.act_source)).toEqual(["drill", "drill", "drill"]);
    expect(real.map((o) => o.otel)).toEqual([
      TIMELINE_METRICS.detect_to_plan,
      TIMELINE_METRICS.sign_to_now_tranche,
      TIMELINE_METRICS.time_to_contain,
    ]);
  });

  it("labels every observation from its closed domain", () => {
    for (const o of timelineObservations(build(makePlan([{}]), ["applied"]))) {
      expect(LABEL_DOMAINS.act_source).toContain(o.act_source);
    }
  });

  it("reads no clock: the same AWS marks give the same timeline whatever time it is", () => {
    const plan = makePlan([{}]);
    const before = build(plan, ["applied"]);
    vi.spyOn(Date, "now").mockImplementation(() => {
      throw new Error("a pod clock was read");
    });
    vi.spyOn(performance, "now").mockImplementation(() => {
      throw new Error("a pod clock was read");
    });
    expect(build(plan, ["applied"])).toEqual(before);
    const text = readFileSync(new URL("./timeline.ts", import.meta.url), "utf8");
    expect(text).not.toMatch(/Date\.now|performance\.now|new Date\(\)|process\.hrtime/);
  });

  it("is assembled at the plan's terminal state by execution itself, from the ledger it wrote", async () => {
    const plan = makePlan([{}, {}]);
    const plan_hash = hashOf(plan);
    const w = new PlanWorld(plan);
    const ledgerObj = await w.ledger();
    const ctx = w.context(ledgerObj, () => true);
    const seen: { hash: string; terminal: boolean; timeline: ContainTimeline }[] = [];
    const ports = {
      ...ctx.ports,
      terminal: (p: ResponsePlan, h: string, entries: readonly DefendEntry[]) => {
        seen.push({
          hash: h,
          terminal: planTerminal(p, h, entries),
          timeline: containTimeline(p, h, entries, sources()),
        });
        return Promise.resolve();
      },
    };
    const r = await executeTranche(
      { ...ctx, ports },
      { plan, plan_hash, tranche: "now", steps: [1, 2], apply_ms: w.t },
      w.entries(),
    );
    expect(r?.state).toBe("complete");
    expect(seen).toHaveLength(1);
    expect(seen[0]?.hash).toBe(plan_hash);
    expect(seen[0]?.terminal).toBe(true);
    expect(seen[0]?.timeline.contained.state).toBe("contained");
  });
});

it("distinguishes an unread effect from a refusal and reads older strict timelines", () => {
  const current = build(makePlan([{}, {}, {}]), ["failed", "not_confirmed", "applied"]);
  expect(current.contained).toMatchObject({ steps_contained: 1, steps_not_confirmed: 1 });
  const { steps_not_confirmed: _count, ...older } = current.contained;
  expect(ContainTimelineRecord.parse({ ...current, contained: older }).contained.steps_not_confirmed).toBe(0);
  expect(ContainTimelineRecord.safeParse({ ...current, contained: { ...older, unexpected: 1 } }).success).toBe(false);
});
