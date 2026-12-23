import { describe, expect, it } from "vitest";
import { VirtualClock } from "./__fixtures__/virtual-clock.js";
import { triggerGapOpen } from "./schedule.js";
import {
  type CadenceDeps,
  type CadenceState,
  cadenceSelfSignal,
  carriedOverrun,
  type DueItem,
  dueList,
  markAtOrBefore,
  memoryCadenceStore,
  OVERRUN_HIGH_STREAK,
  parseCadenceState,
  runCadence,
  SKIPPED_REPORT_CAP,
  serialiseCadenceState,
  TICK_LATE_LIMIT_MS,
  TICK_PERIOD_MS,
  TICK_WALL,
  type TickCall,
  type TickRecord,
  TRIGGER_POD_WINDOW_MS,
  TRIGGERED_RUNS_PER_POD,
  type TriggerCall,
} from "./tick.js";

const MIN = 60_000;
const T0 = Date.parse("2026-10-20T10:00:00Z");
const iso = (ms: number) => new Date(ms).toISOString();

interface Script {
  start?: number;
  items?: readonly DueItem[];
  // How long each non-tick item works, and what it answers.
  work?: Partial<Record<Exclude<DueItem, "tick">, { ms: number; outcome?: "ran" | "not_due" | "failed" }>>;
  // How long the n-th tick works (default 1 minute), or a throw.
  tickMs?: (n: number) => number | "throw";
  state?: CadenceState | null;
  sweepPeriodMs?: number;
  // The period the sweep's gate answered under (read from the fold).
  answerPeriodMs?: number;
  // The sweep holds the event loop for `for_ms` once it has worked `after_ms`.
  block?: { after_ms: number; for_ms: number };
}

async function play(s: Script) {
  const clock = new VirtualClock(s.start ?? T0);
  const ticks: (TickCall & { at: number })[] = [];
  const recorded: TickRecord[] = [];
  const ran: { item: string; at: number; end: number }[] = [];
  const store = memoryCadenceStore(s.state ?? null);
  let n = 0;
  const deps: CadenceDeps = {
    clock,
    items: s.items ?? ["tick", "full"],
    store,
    sweep_period_ms: s.sweepPeriodMs,
    recordTick: (tick) => {
      recorded.push(tick);
      return Promise.resolve();
    },
    tick: async (call) => {
      ticks.push({ ...call, at: clock.now() });
      const ms = s.tickMs?.(n++) ?? MIN;
      if (ms === "throw") throw new Error("live-event reader unreadable");
      await clock.sleep(ms);
      return "ok";
    },
    run: async (item) => {
      const w = s.work?.[item] ?? { ms: 0, outcome: "not_due" as const };
      const at = clock.now();
      if (item === "full" && s.block !== undefined) {
        await clock.sleep(s.block.after_ms);
        clock.block(s.block.for_ms);
        await clock.sleep(Math.max(0, w.ms - s.block.after_ms - s.block.for_ms));
      } else {
        await clock.sleep(w.ms);
      }
      ran.push({ item, at, end: clock.now() });
      return {
        outcome: w.outcome ?? "ran",
        due_ms: at,
        ...(s.answerPeriodMs === undefined ? {} : { period_ms: s.answerPeriodMs }),
      };
    },
  };
  const result = await clock.drive(runCadence(deps));
  return { result, ticks, recorded, ran, clock, store };
}

describe("the due list (B2.3: one CronJob, the due profile)", () => {
  it("starts with the scheduled scan, always asks whether a sweep is due, and adds the log profile only when it is on", () => {
    expect(dueList({ mark: T0, log_profile: false })).toEqual(["tick", "full"]);
    expect(dueList({ mark: T0, log_profile: true })).toEqual(["tick", "full", "log"]);
    // The same list on every mark of the week: nothing else is ever due.
    const sunday = Date.parse("2026-10-25T05:00:00Z");
    expect(dueList({ mark: sunday, log_profile: true })).toEqual(["tick", "full", "log"]);
  });

  it("marks are the 5-minute grid", () => {
    expect(TICK_PERIOD_MS).toBe(5 * MIN);
    expect(markAtOrBefore(T0 + 4 * MIN + 59_000)).toBe(T0);
    expect(markAtOrBefore(T0 + 5 * MIN)).toBe(T0 + 5 * MIN);
  });

  it("a late start and the hard wall fit inside one period, so a tick never runs into the next mark", () => {
    expect(TICK_LATE_LIMIT_MS + TICK_WALL.hard_ms).toBeLessThanOrEqual(TICK_PERIOD_MS);
  });
});

describe("runCadence", () => {
  it("offers startup grace only on the first mark of a new cadence", async () => {
    const fresh = await play({ work: { full: { ms: 10 * MIN } } });
    expect(fresh.ticks.map((t) => t.firstTick === true)).toEqual([true, false, false]);
    const restart = await play({ state: { v: 1, last_tick_mark: T0 - TICK_PERIOD_MS, overrun_streak: 0 } });
    expect(restart.ticks[0]?.firstTick).not.toBe(true);
  });

  it("a quiet mark: one scan on time, the sweep not due, no signal, and nothing left waiting", async () => {
    const { result, ticks, clock, store } = await play({});
    expect(ticks.map((t) => [iso(t.mark), t.in_process])).toEqual([["2026-10-20T10:00:00.000Z", false]]);
    expect(ticks[0]?.window).toEqual({ from: T0 - TICK_PERIOD_MS, to: T0 });
    expect(result.signals).toEqual([]);
    expect(result.items).toEqual([expect.objectContaining({ item: "full", outcome: "not_due" })]);
    expect(store.current()).toEqual({ v: 1, last_tick_mark: T0, overrun_streak: 0 });
    expect(clock.pending).toBe(0);
  });

  it("runs the scheduled scan first, then the sweep, and the next scan in-process at their marks while the sweep works", async () => {
    const { result, ticks, ran } = await play({ work: { full: { ms: 40 * MIN } } });
    const marks = [0, 5, 10, 15, 20, 25, 30, 35, 40];
    expect(ticks.map((t) => [(t.mark - T0) / MIN, (t.at - t.mark) / MIN, t.in_process])).toEqual(
      marks.map((m) => [m, 0, m > 0]),
    );
    // The sweep starts after the first tick and is not stopped by the ticks inside it.
    expect(ran).toEqual([{ item: "full", at: T0 + MIN, end: T0 + 41 * MIN }]);
    expect(result.signals).toEqual([]);
    // Each tick's window starts where the one before it ended: no event falls between two ticks.
    expect(ticks.map((t) => [(t.window.from - T0) / MIN, (t.window.to - T0) / MIN])).toEqual(
      marks.map((m) => [m - 5, m]),
    );
  });

  it("a sweep past its next start raises SWEEP_OVERRUN (medium), and the scheduled scans inside it still keep their marks", async () => {
    const { result, ticks } = await play({ work: { full: { ms: 70 * MIN } } });
    expect(ticks.map((t) => (t.mark - T0) / MIN)).toEqual([0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 65, 70]);
    expect(result.signals).toEqual([
      { code: "SWEEP_OVERRUN", severity: "medium", due_at: iso(T0 + MIN), over_seconds: 600, streak: 1 },
    ]);
    expect(result.state.overrun_streak).toBe(1);
  });

  it("measures the overrun against the period the sweep's gate read from the fold, not the cadence's own", async () => {
    const signed = await play({
      work: { full: { ms: 70 * MIN } },
      sweepPeriodMs: 86_400_000,
      answerPeriodMs: 60 * MIN,
    });
    expect(signed.result.signals).toEqual([expect.objectContaining({ code: "SWEEP_OVERRUN", over_seconds: 600 })]);
  });

  it(`raises SWEEP_OVERRUN high from the ${OVERRUN_HIGH_STREAK}rd overrun in a row, and an on-time sweep resets the streak`, async () => {
    const late = await play({
      work: { full: { ms: 65 * MIN } },
      state: { v: 1, last_tick_mark: T0 - TICK_PERIOD_MS, overrun_streak: OVERRUN_HIGH_STREAK - 1 },
    });
    expect(late.result.signals).toEqual([
      expect.objectContaining({ code: "SWEEP_OVERRUN", severity: "high", streak: 3 }),
    ]);
    const onTime = await play({
      work: { full: { ms: 20 * MIN } },
      state: { v: 1, last_tick_mark: T0 - TICK_PERIOD_MS, overrun_streak: 5 },
    });
    expect(onTime.result.state.overrun_streak).toBe(0);
    const notDue = await play({ state: { v: 1, last_tick_mark: T0 - TICK_PERIOD_MS, overrun_streak: 2 } });
    expect(notDue.result.state.overrun_streak).toBe(2);
  });

  it("measures the overrun against the period it is given (the signed interval)", async () => {
    const { result } = await play({ work: { full: { ms: 70 * MIN } }, sweepPeriodMs: 2 * 3_600_000 });
    expect(result.signals).toEqual([]);
  });

  it("a pod that starts more than 2 minutes after its mark raises TICK_SKIPPED, and its scheduled scan still reads the window", async () => {
    const start = T0 + TICK_LATE_LIMIT_MS + 1000;
    const { result, ticks, recorded } = await play({ start });
    expect(recorded).toEqual([
      expect.objectContaining({
        mark: T0,
        started: start,
        ended: start + MIN,
        late_ms: 121_000,
        outcome: "ok",
      }),
    ]);
    expect(result.signals).toEqual([
      { code: "TICK_SKIPPED", severity: "medium", mark: iso(T0), late_seconds: 121, reason: "late_start" },
    ]);
    expect(ticks).toHaveLength(1);
    expect(ticks[0]?.window).toEqual({ from: T0 - TICK_PERIOD_MS, to: T0 });
  });

  it("a stored last mark in the future answers nothing: the pod scheduled scans at its own mark, says so, and overwrites it", async () => {
    const future = T0 + 96 * TICK_PERIOD_MS;
    const { result, ticks } = await play({ state: { v: 1, last_tick_mark: future, overrun_streak: 0 } });
    expect(ticks.map((t) => t.mark)[0]).toBe(T0);
    expect(ticks[0]?.window).toEqual({ from: T0 - TICK_PERIOD_MS, to: T0 });
    expect(result.signals).toContainEqual({
      code: "TICK_SKIPPED",
      severity: "medium",
      mark: iso(future),
      late_seconds: 0,
      reason: "future_mark",
    });
    expect(result.state.last_tick_mark).not.toBe(future);
    expect(result.state.last_tick_mark).toBeLessThanOrEqual(T0 + 4 * TICK_PERIOD_MS);
  });

  it("a pod 2 minutes late to the second is on time", async () => {
    const { result } = await play({ start: T0 + TICK_LATE_LIMIT_MS });
    expect(result.signals).toEqual([]);
  });

  it("a mark the pod reaches more than 2 minutes late (the loop held by the sweep) raises TICK_SKIPPED and still scheduled scans", async () => {
    const { result, ticks } = await play({
      work: { full: { ms: 30 * MIN } },
      block: { after_ms: 13 * MIN, for_ms: 4 * MIN },
    });
    expect(ticks.map((t) => [(t.mark - T0) / MIN, (t.at - T0) / MIN])).toEqual([
      [0, 0],
      [5, 5],
      [10, 10],
      [15, 18],
      [20, 20],
      [25, 25],
      [30, 30],
    ]);
    expect(result.signals).toEqual([
      { code: "TICK_SKIPPED", severity: "medium", mark: iso(T0 + 15 * MIN), late_seconds: 180, reason: "late_start" },
    ]);
  });

  it("a mark that passed wholly while the loop was held is skipped, its window folding into the next scan's", async () => {
    const { result, ticks } = await play({
      work: { full: { ms: 40 * MIN } },
      block: { after_ms: 13 * MIN, for_ms: 17 * MIN },
    });
    expect(ticks.map((t) => [(t.mark - T0) / MIN, (t.window.from - T0) / MIN, (t.at - T0) / MIN])).toEqual([
      [0, -5, 0],
      [5, 0, 5],
      [10, 5, 10],
      [30, 10, 31],
      [35, 30, 35],
      [40, 35, 40],
    ]);
    expect(result.signals).toEqual([
      { code: "TICK_SKIPPED", severity: "medium", mark: iso(T0 + 15 * MIN), late_seconds: 960, reason: "passed" },
      { code: "TICK_SKIPPED", severity: "medium", mark: iso(T0 + 20 * MIN), late_seconds: 660, reason: "passed" },
      { code: "TICK_SKIPPED", severity: "medium", mark: iso(T0 + 25 * MIN), late_seconds: 360, reason: "passed" },
    ]);
  });

  it("a scheduled scan stuck past its hard wall is failed at 3 minutes, and the next mark keeps its time", async () => {
    const { result, ticks, recorded } = await play({
      work: { full: { ms: 20 * MIN } },
      tickMs: (n) => (n === 0 ? 60 * MIN : MIN),
    });
    expect(recorded[0]).toMatchObject({ outcome: "failed", ended: T0 + TICK_WALL.hard_ms });
    expect(result.ticks.map((t) => [(t.mark - T0) / MIN, (t.ended - t.started) / MIN, t.outcome])).toEqual([
      [0, 3, "failed"],
      [5, 1, "ok"],
      [10, 1, "ok"],
      [15, 1, "ok"],
      [20, 1, "ok"],
    ]);
    expect(ticks[0]?.signal.aborted).toBe(true);
    expect(result.signals).toEqual([]);
  });

  it("marks no pod answered since the last recorded tick are each TICK_SKIPPED, capped, with the rest counted", async () => {
    const few = await play({ state: { v: 1, last_tick_mark: T0 - 3 * TICK_PERIOD_MS, overrun_streak: 0 } });
    expect(few.result.signals).toEqual([
      expect.objectContaining({ code: "TICK_SKIPPED", mark: iso(T0 - 2 * TICK_PERIOD_MS), reason: "no_tick" }),
      expect.objectContaining({ code: "TICK_SKIPPED", mark: iso(T0 - TICK_PERIOD_MS), reason: "no_tick" }),
    ]);
    // The tick's window reaches back to the last answered mark.
    expect(few.ticks[0]?.window).toEqual({ from: T0 - 3 * TICK_PERIOD_MS, to: T0 });

    const many = await play({ state: { v: 1, last_tick_mark: T0 - 40 * TICK_PERIOD_MS, overrun_streak: 0 } });
    expect(many.result.signals).toHaveLength(SKIPPED_REPORT_CAP);
    expect(many.result.skipped_unreported).toBe(39 - SKIPPED_REPORT_CAP);
  });

  it("a duplicate start for a mark already answered runs no second tick", async () => {
    const { result, ticks } = await play({
      start: T0 + 30_000,
      state: { v: 1, last_tick_mark: T0, overrun_streak: 0 },
    });
    expect(ticks).toEqual([]);
    expect(result.signals).toEqual([]);
    expect(result.items.map((i) => i.item)).toEqual(["full"]);
  });

  it("a scheduled scan that throws is recorded as failed; the cadence and the sweep go on", async () => {
    const { result, ran } = await play({ work: { full: { ms: 20 * MIN } }, tickMs: (n) => (n === 0 ? "throw" : MIN) });
    const outcomes = result.ticks.map((t) => t.outcome);
    expect(outcomes[0]).toBe("failed");
    expect(outcomes.length).toBeGreaterThan(1);
    expect(outcomes.slice(1).every((o) => o === "ok")).toBe(true);
    expect(ran.map((r) => r.item)).toEqual(["full"]);
  });

  it("runs the due items in order, the log profile after the sweep, scheduled scans running through both", async () => {
    const { ran, ticks } = await play({
      items: ["tick", "full", "log"],
      work: { full: { ms: 10 * MIN }, log: { ms: 20 * MIN } },
    });
    expect(ran.map((r) => [r.item, (r.at - T0) / MIN])).toEqual([
      ["full", 1],
      ["log", 11],
    ]);
    expect(ticks.map((t) => (t.mark - T0) / MIN)).toEqual([0, 5, 10, 15, 20, 25, 30]);
  });

  it("records an unread gate item with its cause and keeps the next tick on the grid", async () => {
    const first = new VirtualClock(T0);
    const store = memoryCadenceStore(null);
    const prior = await first.drive(
      runCadence({
        clock: first,
        items: ["tick", "full"],
        store,
        tick: async () => "ok",
        run: async () => ({ outcome: "unread", cause: "ServiceUnavailable" }),
      }),
    );
    expect(prior.items).toEqual([
      expect.objectContaining({
        item: "full",
        outcome: "unread",
        cause: "ServiceUnavailable",
      }),
    ]);
    const { result, ticks } = await play({
      start: T0 + TICK_PERIOD_MS,
      state: store.current(),
      work: { full: { ms: 0, outcome: "ran" } },
    });
    expect(ticks.map((t) => t.mark)).toEqual([T0 + TICK_PERIOD_MS]);
    expect(result.items).toEqual([expect.objectContaining({ item: "full", outcome: "ran" })]);
  });

  it("an item that throws is failed and the next item still runs", async () => {
    const clock = new VirtualClock(T0);
    const order: string[] = [];
    const result = await clock.drive(
      runCadence({
        clock,
        items: ["tick", "full", "log"],
        store: null,
        tick: async () => "ok",
        run: (item) => {
          order.push(item);
          if (item === "full") return Promise.reject(new Error("boom"));
          return Promise.resolve({ outcome: "ran" });
        },
      }),
    );
    expect(order).toEqual(["full", "log"]);
    expect(result.items.map((i) => [i.item, i.outcome])).toEqual([
      ["full", "failed"],
      ["log", "ran"],
    ]);
  });

  it("an unreadable or unwritable store never stops the watch", async () => {
    const clock = new VirtualClock(T0);
    const result = await clock.drive(
      runCadence({
        clock,
        items: ["tick", "full"],
        store: {
          read: () => Promise.reject(new Error("denied")),
          write: () => Promise.reject(new Error("denied")),
        },
        tick: async () => "ok",
        run: async () => ({ outcome: "not_due" }),
      }),
    );
    expect(result.ticks.map((t) => t.outcome)).toEqual(["ok"]);
    expect(result.store).toEqual({ read: "failed", write: "failed" });
  });

  it("refuses a due list that does not start with the scheduled scan", async () => {
    const clock = new VirtualClock(T0);
    await expect(
      runCadence({
        clock,
        items: ["full"],
        store: null,
        tick: async () => "ok",
        run: async () => ({ outcome: "ran" }),
      }),
    ).rejects.toThrow(/scheduled scan/);
  });
});

describe("the cadence state object", () => {
  it("round-trips, and anything off its shape reads as no state", () => {
    const s: CadenceState = { v: 1, last_tick_mark: T0, overrun_streak: 2 };
    expect(parseCadenceState(serialiseCadenceState(s))).toEqual(s);
    expect(parseCadenceState("{")).toBeNull();
    expect(parseCadenceState(JSON.stringify({ ...s, extra: 1 }))).toBeNull();
    expect(parseCadenceState(JSON.stringify({ ...s, last_tick_mark: T0 + 1 }))).toBeNull();
    expect(parseCadenceState(JSON.stringify({ ...s, overrun_streak: -1 }))).toBeNull();
  });
});

// the cadence's signals as the sweep files them, and the overrun a stored state carries to the next sweep.
describe("the cadence's signals as self signals", () => {
  const hub = { account: "123456789012" as never, region: "eu-west-1" as never };

  it("files a missed tick by its reason and a sweep overrun by its streak", () => {
    expect(
      cadenceSelfSignal(
        {
          code: "TICK_SKIPPED",
          severity: "medium",
          mark: "2026-10-20T10:00:00.000Z",
          late_seconds: 480,
          reason: "no_tick",
        },
        hub,
      ),
    ).toEqual({ code: "TICK_SKIPPED", ...hub, subject: "no_tick", facts: { late_seconds: 480, reason: "no_tick" } });
    expect(
      cadenceSelfSignal(
        { code: "SWEEP_OVERRUN", severity: "high", due_at: "2026-10-20T10:00:00.000Z", over_seconds: 70, streak: 3 },
        hub,
      ),
    ).toEqual({ code: "SWEEP_OVERRUN", ...hub, subject: "overrun", facts: { over_seconds: 70, streak: 3 } });
  });

  it("carries the last sweep's overrun in the stored state: absent when it left none, high from the third", () => {
    const due = Date.parse("2026-10-20T10:00:00Z");
    expect(carriedOverrun(null, due)).toBeNull();
    expect(carriedOverrun({ v: 1, last_tick_mark: due, overrun_streak: 0 }, due)).toBeNull();
    expect(carriedOverrun({ v: 1, last_tick_mark: due, overrun_streak: 1, overrun_s: 42 }, due)).toMatchObject({
      severity: "medium",
      over_seconds: 42,
      streak: 1,
    });
    expect(carriedOverrun({ v: 1, last_tick_mark: due, overrun_streak: 3 }, due)).toMatchObject({
      severity: "high",
      over_seconds: 0,
      streak: 3,
    });
  });

  it("stores the overrun seconds, and reads a record written without them", () => {
    const text = serialiseCadenceState({ v: 1, last_tick_mark: T0, overrun_streak: 2, overrun_s: 90 });
    expect(parseCadenceState(text)).toEqual({ v: 1, last_tick_mark: T0, overrun_streak: 2, overrun_s: 90 });
    expect(parseCadenceState(JSON.stringify({ v: 1, last_tick_mark: T0, overrun_streak: 2 }))).toEqual({
      v: 1,
      last_tick_mark: T0,
      overrun_streak: 2,
    });
    expect(
      parseCadenceState(JSON.stringify({ v: 1, last_tick_mark: T0, overrun_streak: 2, overrun_s: -1 })),
    ).toBeNull();
  });

  it("a sweep that overran leaves its seconds in the state, and one that did not clears them", async () => {
    const start = { v: 1, last_tick_mark: T0 - TICK_PERIOD_MS, overrun_streak: 0 } as const;
    const over = await play({ state: start, work: { full: { ms: 70 * MIN, outcome: "ran" } } });
    expect(over.result.state).toMatchObject({ overrun_streak: 1, overrun_s: 10 * 60 });
    const clean = await play({
      state: { ...over.result.state, last_tick_mark: T0 - TICK_PERIOD_MS },
      work: { full: { ms: 5 * MIN, outcome: "ran" } },
    });
    expect(clean.result.state.overrun_streak).toBe(0);
    expect(clean.result.state.overrun_s).toBeUndefined();
  });
});

// Unit A (lane-fast): a tick whose rules found what no board holds starts a log item in the same pod.
describe("a tick's trigger", () => {
  interface Played {
    calls: { item: string; at: number; trigger: TriggerCall | undefined }[];
    result: Awaited<ReturnType<typeof runCadence>>;
    store: ReturnType<typeof memoryCadenceStore>;
    pending?: { mark: number } | null;
  }
  // `fresh(n)`: whether the n-th tick finds something no board holds; `gateRuns`: whether a triggered item's gate runs.
  async function trig(o: {
    fresh: (n: number) => boolean;
    items?: readonly DueItem[];
    logMs?: number;
    fullMs?: number;
    state?: CadenceState | null;
    gateRuns?: (t: TriggerCall) => boolean;
    unreadGate?: boolean;
    take?: boolean;
    // The first log item's gate answers the schedule (the hourly check took the item), not the trigger.
    scheduledFirst?: boolean;
  }): Promise<Played> {
    const clock = new VirtualClock(T0);
    const store = memoryCadenceStore(o.state ?? null);
    const calls: Played["calls"] = [];
    let pending: { mark: number; window: { from: number; to: number }; fresh: number } | null = null;
    let n = 0;
    const result = await clock.drive(
      runCadence({
        clock,
        items: o.items ?? ["tick", "full", "log"],
        store,
        tick: async (call) => {
          if (o.fresh(n++)) pending = { mark: call.mark, window: call.window, fresh: 1 };
          await clock.sleep(MIN);
          return "ok";
        },
        ...(o.take === false
          ? {}
          : {
              take_trigger: () => {
                const t = pending;
                pending = null;
                return t;
              },
              give_back_trigger: (t) => {
                pending ??= t;
              },
            }),
        run: async (item, _s, _r, _p, trigger) => {
          calls.push({ item, at: clock.now(), trigger });
          await clock.sleep(item === "full" ? (o.fullMs ?? 0) : (o.logMs ?? 2 * MIN));
          if (item === "log" && o.scheduledFirst === true && calls.filter((c) => c.item === "log").length === 1)
            return { outcome: "ran" };
          if (item === "log" && trigger !== undefined) {
            const runs = o.gateRuns?.(trigger) ?? true;
            return runs
              ? { outcome: "ran", triggered: true }
              : o.unreadGate
                ? { outcome: "unread", cause: "AccessDenied" }
                : { outcome: "not_due" };
          }
          return { outcome: "not_due" };
        },
      }),
    );
    return { calls, result, store, pending };
  }

  it("returns an unread trigger once and keeps its cause without retrying the same mark", async () => {
    const { calls, result, pending } = await trig({
      fresh: (n) => n === 0,
      gateRuns: () => false,
      unreadGate: true,
    });
    expect(calls.filter((item) => item.trigger !== undefined)).toHaveLength(1);
    expect(pending).toMatchObject({ mark: T0 });
    expect(result.items).toEqual(
      expect.arrayContaining([expect.objectContaining({ outcome: "unread", cause: "AccessDenied", trigger: true })]),
    );
  });

  it("the first tick's trigger is asked first at the hourly item, with the tick's mark and window; the hourly item follows", async () => {
    const { calls, result } = await trig({ fresh: (n) => n === 0 });
    const log = calls.filter((c) => c.item === "log");
    expect(log).toHaveLength(2);
    expect(log[0]?.trigger).toEqual({
      mark: T0,
      window: { from: T0 - TICK_PERIOD_MS, to: T0 },
      fresh: 1,
      last_triggered_mark: null,
      ahead: true,
    });
    // The hourly item behind it carries no trigger: it is the hour's LookupEvents check, never a second triggered run.
    expect(log[1]?.trigger).toBeUndefined();
    expect(log[0]?.at ?? Number.POSITIVE_INFINITY).toBeLessThan(log[1]?.at ?? 0);
    expect(result.state.last_triggered_mark).toBe(T0);
    expect(result.items.filter((i) => i.item === "log")).toMatchObject([
      { trigger: true, triggered: true },
      { outcome: "not_due" },
    ]);
  });

  it("a trigger a tick raises while the sweep works is asked ahead of the hourly item that follows the sweep", async () => {
    // The sweep works 12 minutes: the ticks at 5 and 10 run inside it; the one at 10 finds something.
    const { calls } = await trig({ fresh: (n) => n === 2, fullMs: 12 * MIN });
    expect(calls.map((c) => [c.item, c.trigger === undefined ? null : (c.trigger.mark - T0) / MIN])).toEqual([
      ["full", null],
      ["log", 10],
      ["log", null],
    ]);
  });

  it("with no trigger the pod runs the due list alone, as the cadence before this unit did", async () => {
    const quiet = await trig({ fresh: () => false });
    expect(quiet.calls.map((c) => [c.item, c.trigger])).toEqual([
      ["full", undefined],
      ["log", undefined],
    ]);
    // The tick before this unit asked for nothing: a cadence without take_trigger runs no extra item, whatever it found.
    const before = await trig({ fresh: () => true, take: false });
    expect(before.calls.map((c) => c.item)).toEqual(["full", "log"]);
  });

  const gapGate = (t: TriggerCall) => triggerGapOpen(t.last_triggered_mark, t.mark, TICK_PERIOD_MS);

  it("measures the gap mark to mark: the neighbouring tick's trigger runs, however late either run started", async () => {
    // The last triggered run answered the mark one period before; this pod's trigger at T0 is the next tick's.
    const { calls, result } = await trig({
      fresh: (n) => n === 0,
      state: { v: 1, last_tick_mark: T0 - TICK_PERIOD_MS, overrun_streak: 0, last_triggered_mark: T0 - TICK_PERIOD_MS },
      gateRuns: gapGate,
    });
    expect(calls.find((c) => c.item === "log")?.trigger?.last_triggered_mark).toBe(T0 - TICK_PERIOD_MS);
    expect(result.state.last_triggered_mark).toBe(T0);
    expect(result.items.find((i) => i.item === "log")).toMatchObject({ trigger: true, triggered: true });
  });

  it("a mark already answered is refused, not counted, and the pod ends on it", async () => {
    const { calls, result } = await trig({
      fresh: (n) => n === 0,
      state: { v: 1, last_tick_mark: T0 - TICK_PERIOD_MS, overrun_streak: 0, last_triggered_mark: T0 },
      gateRuns: gapGate,
    });
    expect(result.state.last_triggered_mark).toBe(T0);
    expect(result.items.filter((i) => i.triggered === true)).toHaveLength(0);
    // Asked ahead of the hourly item, the hourly item, then the handed-back trigger once after the due list; refused
    // again, the pod ends.
    expect(calls.filter((c) => c.item === "log")).toHaveLength(3);
  });

  it("a trigger whose ahead item the schedule took is handed back and answered by one more log item", async () => {
    const { calls, result } = await trig({ fresh: (n) => n === 0, scheduledFirst: true, gateRuns: gapGate });
    expect(calls.map((c) => [c.item, c.trigger === undefined ? null : (c.trigger.mark - T0) / MIN])).toEqual([
      ["full", null],
      ["log", 0],
      ["log", null],
      ["log", 0],
    ]);
    expect(result.items.at(-1)).toMatchObject({ item: "log", trigger: true, triggered: true });
    expect(result.state.last_triggered_mark).toBe(T0);
  });

  it(`a pod takes at most ${TRIGGERED_RUNS_PER_POD} triggers and none past ${TRIGGER_POD_WINDOW_MS / MIN} minutes, then ends`, async () => {
    // Every tick finds something new and each triggered run takes six minutes: the pod would never end on its own.
    const { calls, result } = await trig({ fresh: () => true, logMs: 6 * MIN });
    const triggered = result.items.filter((i) => i.triggered === true);
    expect(triggered.length).toBeLessThanOrEqual(TRIGGERED_RUNS_PER_POD);
    const lastStart = Math.max(...calls.map((c) => c.at));
    expect(lastStart - T0).toBeLessThan(TRIGGER_POD_WINDOW_MS);
  });

  it("a stored last triggered mark survives the state's round trip, and a record without one still parses", () => {
    const s: CadenceState = { v: 1, last_tick_mark: T0, overrun_streak: 0, last_triggered_mark: T0 - TICK_PERIOD_MS };
    expect(parseCadenceState(serialiseCadenceState(s))).toEqual(s);
    expect(parseCadenceState(JSON.stringify({ v: 1, last_tick_mark: T0, overrun_streak: 0 }))).toEqual({
      v: 1,
      last_tick_mark: T0,
      overrun_streak: 0,
    });
  });
});
