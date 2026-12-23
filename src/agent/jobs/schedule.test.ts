import { describe, expect, it } from "vitest";
import {
  caseClosedSince,
  HUNT_WINDOW_MS,
  type HuntWindow,
  huntSpanOf,
  NO_PREVIOUS_STEP,
  type PreviousStep,
  SCHEDULE_CLOSED_MAX,
  type Schedule,
  scheduleMarkOf,
  scheduleTick,
} from "./schedule.js";

const HOUR = HUNT_WINDOW_MS.hour;
const DAY = HUNT_WINDOW_MS.day;
const D0 = Date.parse("2026-10-20T00:00:00.000Z");
const base = { attack: false, fresh: 0, over_bar: 0, oddities: 0, case_closed: false };

interface Step {
  readonly at: number;
  readonly schedule: Schedule;
  readonly hunt_from: number | null;
}

// Folds a step's mark into what the next step reads, the way the record reader does (newest first).
function after(prev: PreviousStep, at: number, done: { harden: boolean; hunt: HuntWindow | null }): PreviousStep {
  return {
    harden_at_ms: done.harden ? at : prev.harden_at_ms,
    hunt_at_ms: done.hunt !== null ? at : prev.hunt_at_ms,
    day_hunt_at_ms: done.hunt === "day" ? at : prev.day_hunt_at_ms,
    closed: prev.closed,
  };
}

// Runs the schedule at each start, every wanted job running to its end unless `cut` names the step.
function walk(starts: readonly number[], over: Partial<typeof base> = {}, cut: ReadonlySet<number> = new Set()) {
  let prev = NO_PREVIOUS_STEP;
  return starts.map((at, i): Step => {
    const schedule = scheduleTick({ ...base, ...over, now_ms: at, prev });
    const span = huntSpanOf(at, prev);
    const ran = !cut.has(i);
    const hunt = schedule.jobs.includes("hunt") ? ran : schedule.held.hunt === "no_oddities";
    prev = after(prev, at, {
      harden: ran && schedule.jobs.includes("harden"),
      hunt: hunt && span !== null ? span.window : null,
    });
    return { at, schedule, hunt_from: schedule.hunt_window === null ? null : (span?.from_ms ?? null) };
  });
}

describe("a default daily full scan", () => {
  // 06:00 UTC each day plus a scan that takes between 4 and 55 minutes.
  const starts = Array.from({ length: 14 }, (_, d) => D0 + d * DAY + 6 * HOUR + ((d * 17) % 52) * 60_000 + 4 * 60_000);

  it("wants HARDEN every day and HUNT every day there are oddities, wherever the scan's length puts the step", () => {
    for (const s of walk(starts, { oddities: 3 })) {
      expect(s.schedule.jobs).toEqual(["hunt", "harden"]);
      expect(s.schedule.hunt_window).toBe("day");
    }
  });

  it("hunts each day from where the day before's look ended: no span twice, none skipped", () => {
    const steps = walk(starts, { oddities: 1 });
    for (let i = 1; i < steps.length; i++) expect(steps[i]?.hunt_from).toBe(steps[i - 1]?.at);
    // A missed day: the next look reaches back over it, two days at most.
    const gap = walk([D0 + 6 * HOUR, D0 + 2 * DAY + 6 * HOUR + 10 * 60_000], { oddities: 1 });
    expect(gap[1]?.hunt_from).toBe(D0 + 6 * HOUR + 10 * 60_000);
    const first = walk([D0 + 6 * HOUR], { oddities: 1 });
    expect(first[0]?.hunt_from).toBe(D0 + 6 * HOUR - DAY);
  });

  it("does not repeat the daily jobs on a second or retried full scan the same UTC day", () => {
    const [first, retry, manual] = walk([D0 + 6 * HOUR + 18 * 60_000, D0 + 6 * HOUR + 50 * 60_000, D0 + 15 * HOUR], {
      oddities: 2,
    });
    expect(first?.schedule.jobs).toEqual(["hunt", "harden"]);
    // The retry hunts only the 32 minutes since the first step, over the hour window, and holds HARDEN back.
    expect(retry?.schedule).toMatchObject({ jobs: ["hunt"], hunt_window: "hour", held: { harden: "ran_today" } });
    expect(retry?.hunt_from).toBe(first?.at);
    expect(manual?.hunt_from).toBe(D0 + 13 * HOUR);
  });

  it("runs a job a trip, the wall or a ceiling cut short again on the next full scan that day", () => {
    const [cut, retry, third] = walk(
      [D0 + 6 * HOUR, D0 + 6 * HOUR + 40 * 60_000, D0 + 9 * HOUR],
      { oddities: 2 },
      new Set([0]),
    );
    expect(cut?.schedule.jobs).toEqual(["hunt", "harden"]);
    expect(retry?.schedule).toMatchObject({ jobs: ["hunt", "harden"], hunt_window: "day" });
    expect(retry?.hunt_from).toBe(D0 + 6 * HOUR + 40 * 60_000 - DAY);
    expect(third?.schedule).toMatchObject({ jobs: ["hunt"], hunt_window: "hour", held: { harden: "ran_today" } });
  });

  it("treats an install with no previous record as a first day", () => {
    const s = scheduleTick({ ...base, now_ms: D0 + 6 * HOUR + 18 * 60_000, prev: NO_PREVIOUS_STEP, oddities: 1 });
    expect(s).toMatchObject({ jobs: ["hunt", "harden"], hunt_window: "day", held: {} });
  });
});

describe("a one-hour full scan", () => {
  // Two days of hourly steps, each a few minutes past the hour.
  const starts = Array.from({ length: 48 }, (_, h) => D0 + h * HOUR + ((h * 7) % 13) * 60_000 + 60_000);

  it("hunts hourly over the hour and once a day over the day, with HARDEN once a day", () => {
    const steps = walk(starts, { oddities: 1 });
    expect(steps.filter((s) => s.schedule.hunt_window === "day").map((s) => s.at)).toEqual([starts[0], starts[24]]);
    expect(steps.filter((s) => s.schedule.hunt_window === "hour")).toHaveLength(46);
    expect(steps.filter((s) => s.schedule.jobs.includes("harden")).map((s) => s.at)).toEqual([starts[0], starts[24]]);
    // Each look starts where the last look over the same window ended.
    for (let i = 1; i < steps.length; i++) {
      const s = steps[i] as Step;
      if (s.schedule.hunt_window === "hour") expect(s.hunt_from).toBe(steps[i - 1]?.at);
    }
    expect(steps[24]?.hunt_from).toBe(starts[0]);
  });

  it("runs HARDEN after a closed case as well", () => {
    const prev = {
      ...NO_PREVIOUS_STEP,
      harden_at_ms: D0 + HOUR,
      hunt_at_ms: D0 + 10 * HOUR,
      day_hunt_at_ms: D0 + HOUR,
    };
    const s = scheduleTick({ ...base, now_ms: D0 + 11 * HOUR, prev, case_closed: true, oddities: 1 });
    expect(s).toMatchObject({ jobs: ["hunt", "harden"], hunt_window: "hour" });
  });
});

describe("the span HUNT looks over", () => {
  const today = { ...NO_PREVIOUS_STEP, harden_at_ms: D0 + 6 * HOUR, day_hunt_at_ms: D0 + 6 * HOUR };

  it("is held back when the last look reached this instant, or a clock that reads earlier", () => {
    const prev = { ...today, hunt_at_ms: D0 + 6 * HOUR };
    expect(huntSpanOf(D0 + 6 * HOUR, prev)).toBeNull();
    expect(scheduleTick({ ...base, now_ms: D0 + 6 * HOUR, prev, oddities: 4 }).held.hunt).toBe("looked_over");
    expect(scheduleTick({ ...base, now_ms: D0 + 5 * HOUR, prev, oddities: 4 }).jobs).toEqual([]);
    expect(scheduleTick({ ...base, now_ms: D0 + 7 * HOUR, prev }).held).toEqual({
      hunt: "no_oddities",
      harden: "ran_today",
    });
  });

  it("reaches back two hours at most, and one with no earlier look over the hour", () => {
    expect(huntSpanOf(D0 + 9 * HOUR, { ...today, hunt_at_ms: D0 + 2 * HOUR })).toEqual({
      window: "hour",
      from_ms: D0 + 7 * HOUR,
    });
    expect(huntSpanOf(D0 + 9 * HOUR, { ...today, hunt_at_ms: null })).toEqual({
      window: "hour",
      from_ms: D0 + 8 * HOUR,
    });
  });

  it("counts the UTC day from midnight: a look at 23:59 leaves 00:01 the next day's first", () => {
    const prev = { ...NO_PREVIOUS_STEP, harden_at_ms: D0 + DAY - 60_000, hunt_at_ms: D0 + DAY - 60_000 };
    const s = scheduleTick({ ...base, now_ms: D0 + DAY + 60_000, prev: { ...prev, day_hunt_at_ms: D0 + 6 * HOUR } });
    expect(s).toMatchObject({ jobs: ["harden"], held: { hunt: "no_oddities" } });
    expect(huntSpanOf(D0 + DAY + 60_000, { ...prev, day_hunt_at_ms: D0 + 6 * HOUR })).toEqual({
      window: "day",
      from_ms: D0 + 6 * HOUR,
    });
    // At midnight exactly, a look a millisecond earlier belongs to the day before.
    const edge = (at: number) => ({ ...NO_PREVIOUS_STEP, harden_at_ms: at, hunt_at_ms: at, day_hunt_at_ms: at });
    expect(scheduleTick({ ...base, now_ms: D0 + DAY, prev: edge(D0 + DAY - 1) }).jobs).toEqual(["harden"]);
    expect(scheduleTick({ ...base, now_ms: D0 + DAY, prev: edge(D0 + DAY) }).jobs).toEqual([]);
  });
});

describe("attack mode and the per-run jobs", () => {
  it("drops HUNT and HARDEN in attack mode, says so, and works the attack first", () => {
    const s = scheduleTick({
      ...base,
      now_ms: D0 + 6 * HOUR,
      prev: NO_PREVIOUS_STEP,
      attack: true,
      fresh: 1,
      over_bar: 2,
      oddities: 4,
    });
    expect(s.jobs).toEqual(["investigate", "triage"]);
    expect(s.dropped_for_attack).toEqual(["hunt", "harden"]);
    expect(s.held).toEqual({ hunt: "attack_mode", harden: "attack_mode" });
    expect(s.hunt_window).toBeNull();
  });

  it("keeps TRIAGE and INVESTIGATE on every step with work, whatever earlier steps finished", () => {
    const prev = { ...NO_PREVIOUS_STEP, harden_at_ms: D0 + 6 * HOUR, hunt_at_ms: D0 + 6 * HOUR };
    const now = D0 + 6 * HOUR + 60_000;
    expect(scheduleTick({ ...base, now_ms: now, prev, fresh: 3, over_bar: 1 }).jobs).toEqual(["triage", "investigate"]);
    expect(scheduleTick({ ...base, now_ms: now, prev: { ...prev, day_hunt_at_ms: D0 + 6 * HOUR } }).jobs).toEqual([]);
  });
});

describe("a case closed that HARDEN has not run after", () => {
  const A = "a".repeat(64);
  const B = "b".repeat(64);
  const prev = { ...NO_PREVIOUS_STEP, closed: [A] };

  it("is a closed case the newest record does not name, whatever its evidence times", () => {
    expect(
      caseClosedSince(
        [
          { case_id: A, status: "closed" },
          { case_id: B, status: "closed" },
        ],
        prev,
      ),
    ).toEqual([B]);
  });

  it("is not one HARDEN already ran after, nor an open case", () => {
    expect(caseClosedSince([{ case_id: A, status: "closed" }], prev)).toEqual([]);
    expect(caseClosedSince([{ case_id: B, status: "suspected" }], prev)).toEqual([]);
  });

  it("is every closed case on an install with no record", () => {
    expect(caseClosedSince([{ case_id: A, status: "closed" }], NO_PREVIOUS_STEP)).toEqual([A]);
  });
});

describe("what a step leaves the next one", () => {
  const A = "a".repeat(64);
  const B = "b".repeat(64);
  const prev = { ...NO_PREVIOUS_STEP, closed: [A] };

  it("is its start, what ran to its end, and the closed cases once HARDEN ran after them", () => {
    expect(scheduleMarkOf(D0 + 6 * HOUR, prev, { harden: true, hunt: "day", closed: [B, A, B] })).toEqual({
      at: "2026-10-20T06:00:00.000Z",
      harden: true,
      hunt: "day",
      closed: [A, B],
    });
  });

  it("carries the previous closed cases when HARDEN did not run to its end, so a close is never lost", () => {
    expect(scheduleMarkOf(D0 + 6 * HOUR, prev, { harden: false, hunt: null, closed: [A, B] })).toEqual({
      at: "2026-10-20T06:00:00.000Z",
      harden: false,
      hunt: null,
      closed: [A],
    });
  });

  it("keeps at most the record's bound of closed cases", () => {
    const many = Array.from({ length: SCHEDULE_CLOSED_MAX + 10 }, (_, i) => i.toString(16).padStart(64, "0"));
    expect(scheduleMarkOf(D0, prev, { harden: true, hunt: null, closed: many }).closed).toHaveLength(
      SCHEDULE_CLOSED_MAX,
    );
  });
});
