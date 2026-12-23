import { describe, expect, it } from "vitest";
import { ACTION_WORDS } from "../../defend/words.js";
import {
  BLOCKS_WORDS,
  type BlockEnds,
  BOX_WHY,
  blockEnds,
  blockEndsOf,
  boxWhy,
  clockDayWords,
  liftTogether,
} from "./blocks.js";

// One end time for the blocks, from the contain record: each step holds for its own time box from when it took
// effect, so Now, the case and Defend name the first to lift, how many lift then, and the last.

const T0 = Date.UTC(2026, 8, 12, 10, 1, 13);
const H = 3_600_000;
const iso = (ms: number) => new Date(ms).toISOString();

function snapshot(boxes: readonly number[], signed: string | null = iso(T0 - 60_000)) {
  return {
    plans: [
      {
        plan_id: "P",
        plan: { steps: boxes.map((b, i) => ({ n: i + 1, time_box_s: b })) },
        execution: {
          signed_at: signed,
          steps: boxes.map((_, i) => ({
            n: i + 1,
            status: i === boxes.length - 1 ? "running" : "done",
            started_at: iso(T0 - 2_000),
            finished_at: i === boxes.length - 1 ? null : iso(T0),
          })),
        },
      },
    ],
  } as never;
}
function ends(boxes: readonly number[]): BlockEnds {
  const e = blockEnds(snapshot(boxes), kase());
  if (e === null) throw new Error("no ends");
  return e;
}
const kase = (fallback: string | null = null) =>
  ({ response: { contain_plan_id: "P" }, holds_expire_at: fallback }) as never;

describe("why each time limit is what it is", () => {
  it("gives every action one reason, and never offers a renewal the console cannot draft for a plan", () => {
    for (const act of Object.keys(ACTION_WORDS)) {
      const why = boxWhy(act);
      expect(why, act).not.toBe(BOX_WHY.other);
      expect(why).toMatch(/^[a-z]/);
      expect(why).not.toMatch(/renew/i);
    }
    expect(boxWhy("aws.ec2.instance.isolate")).toBe("so a mistaken isolation cannot break production for long");
    expect(boxWhy("no.such.action")).toBe(BOX_WHY.other);
  });

  it("never says unless renewed: a plan's blocks have no renew control", () => {
    const e = ends([3600, 3600, 129_600]);
    for (const w of [BLOCKS_WORDS.sentence(e, T0), BLOCKS_WORDS.bar(e, T0)]) expect(w).not.toContain("renew");
  });
});

describe("when the blocks lift", () => {
  it("reads each step's end from when it took effect plus its time box", () => {
    const e = blockEnds(snapshot([3600, 3600, 14_400, 86_400, 129_600]), kase());
    expect(e).not.toBeNull();
    expect(e?.total).toBe(5);
    expect(e?.first).toBe(2);
    expect(e?.first_ms).toBe(T0 + H);
    // The last is the running step's: started, not yet finished.
    expect(e?.last_ms).toBe(T0 - 2_000 + 36 * H);
    expect(e !== null && liftTogether(e)).toBe(false);
  });

  it("says the first blocks, how many, and the last, in UTC, with the day only when it is not today", () => {
    const e = ends([3600, 3600, 129_600]);
    const now = T0 + 60_000;
    expect(BLOCKS_WORDS.sentence(e, now)).toBe(
      "The first blocks (2 of 3) lift by themselves at 11:01 UTC; the last holds until 22:01 UTC tomorrow. The plan gives each time limit's reason.",
    );
    expect(BLOCKS_WORDS.bar(e, now)).toBe(
      "First blocks (2 of 3) lift by themselves at 11:01 UTC; the last at 22:01 UTC tomorrow",
    );
    expect(BLOCKS_WORDS.lead(e)).toBe("the first blocks (2 of 3) lift");
    expect(BLOCKS_WORDS.tail(e, now)).toBe(", at 11:01 UTC; the last holds until 22:01 UTC tomorrow");
    expect(BLOCKS_WORDS.steps_end(e, "59 minutes", now)).toBe(
      "The first 2 steps end by themselves in 59 minutes, at 11:01 UTC; the last at 22:01 UTC tomorrow",
    );
    for (const w of [BLOCKS_WORDS.sentence(e, now), BLOCKS_WORDS.bar(e, now)]) {
      expect(w).not.toMatch(/\d{4}-\d{2}-\d{2}/);
      expect(w).not.toMatch(/\d{2}:\d{2}:\d{2}/);
    }
  });

  it("says one time when every block lifts together", () => {
    const e = ends([3600, 3600]);
    expect(BLOCKS_WORDS.sentence(e, T0)).toBe(
      "The blocks lift by themselves at 11:01 UTC. The plan gives each time limit's reason.",
    );
    expect(BLOCKS_WORDS.steps_end(e, "59 minutes", T0)).toBe("Ends by itself in 59 minutes, at 11:01 UTC");
  });

  it("falls back to the case's own hold end only when no signed step is in force", () => {
    expect(blockEnds(snapshot([3600], null), kase(iso(T0 + H)))).toEqual({
      first_ms: T0 + H,
      first: 0,
      last_ms: T0 + H,
      total: 0,
    });
    expect(blockEnds(snapshot([3600], null), kase())).toBeNull();
    expect(blockEndsOf([])).toBeNull();
  });

  it("names a day beyond tomorrow by its date", () => {
    expect(clockDayWords(T0 + 3 * 24 * H, T0)).toBe("15 Sep 2026, 10:01 UTC");
  });
});
