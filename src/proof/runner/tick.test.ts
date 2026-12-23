import { describe, expect, it } from "vitest";
import type { MeterReading } from "./meter.js";
import {
  BLIND_TICKS,
  blindStop,
  DEAD_MAN_MS,
  deadMan,
  type Effect,
  memoryStore,
  newRun,
  type Observed,
  type RunState,
  runTick,
  step,
} from "./tick.js";

const WINDOW = { start: "2026-11-02T09:00:00Z", end: "2026-11-02T15:00:00Z" };
const base = (): RunState => newRun({ run: "abc123", window: WINDOW, ceiling_usd: 40, anchor: "lake" });

const meter = (total: number, ceiling = 40): MeterReading => ({
  at: "2026-11-02T10:00:00Z",
  ceiling_usd: ceiling,
  total_usd: total,
  verdict: total >= ceiling ? "stop" : "ok",
  unknown_kinds: [],
  untagged: [],
  lines: [],
});

const at = (now: string, o: Partial<Observed> = {}): Observed => ({ now, ...o });

/** Drive one state through a list of observations, collecting every effect. */
function drive(from: RunState, obs: Observed[]): { s: RunState; effects: Effect[][] } {
  const effects: Effect[][] = [];
  let s = from;
  for (const o of obs) {
    const r = step(s, o);
    s = r.state;
    effects.push(r.effects);
  }
  return { s, effects };
}

describe("the runner's tick", () => {
  it("waits for the window, arms the one-shot stop before anything is made, then deploys and starts the swarm", () => {
    const { s, effects } = drive(base(), [
      at("2026-11-02T08:00:00Z"),
      at("2026-11-02T09:00:00Z", { window_armed: false }),
      at("2026-11-02T09:01:00Z", { window_armed: true }),
      at("2026-11-02T09:02:00Z", { stack: "pending" }),
      at("2026-11-02T09:05:00Z", { stack: "ready" }),
      at("2026-11-02T09:06:00Z", { swarm: "running", meter: meter(3) }),
    ]);
    expect(effects).toEqual([
      [],
      [{ kind: "arm_window", at: WINDOW.end }],
      [{ kind: "deploy" }],
      [],
      [{ kind: "start_swarm" }],
      [],
    ]);
    expect(s).toMatchObject({ phase: "running", heartbeat_at: "2026-11-02T09:06:00Z", spend_usd: 3, stop: null });
    expect(s.history.map((h) => h.to)).toEqual(["deploying", "running"]);
  });

  // Acceptance (brief 16, U6): the ceiling stops everything.
  it("stops everything at the cost ceiling: the stop is sent until it is confirmed, then teardown and the lister", () => {
    const running = drive(base(), [
      at("2026-11-02T09:01:00Z", { window_armed: true }),
      at("2026-11-02T09:05:00Z", { stack: "ready" }),
    ]).s;
    const { s, effects } = drive(running, [
      at("2026-11-02T11:00:00Z", { swarm: "running", meter: meter(40.01) }),
      at("2026-11-02T11:01:00Z", { swarm: "running", stopped: false }),
      at("2026-11-02T11:02:00Z", { stopped: true }),
      at("2026-11-02T11:03:00Z", { torn_down: false }),
      at("2026-11-02T11:20:00Z", { torn_down: true }),
      at("2026-11-02T11:21:00Z", { lister: { clean: false, left: ["arn:aws:s3:::wdp-abc123-b1"], held: [] } }),
      at("2026-11-02T11:30:00Z", { torn_down: true }),
      at("2026-11-02T11:31:00Z", { lister: { clean: true, left: [], held: ["eds-1"] } }),
      at("2026-11-02T12:00:00Z", { swarm: "running", meter: meter(99) }),
    ]);
    const reason = "cost ceiling: 40.01 of 40.00 USD";
    expect(effects).toEqual([
      [{ kind: "stop", reason }],
      [{ kind: "stop", reason }],
      [{ kind: "teardown" }],
      [{ kind: "teardown" }],
      [{ kind: "list" }],
      [{ kind: "teardown" }],
      [{ kind: "list" }],
      [],
      [],
    ]);
    expect(s.phase).toBe("ended");
    expect(s.stop).toEqual({ by: "ceiling", reason, at: "2026-11-02T11:00:00Z" });
    expect(s.listers).toEqual([
      { at: "2026-11-02T11:21:00Z", clean: false, left: ["arn:aws:s3:::wdp-abc123-b1"], held: [] },
      { at: "2026-11-02T11:31:00Z", clean: true, left: [], held: ["eds-1"] },
    ]);
    // Nothing the swarm or the meter says after the stop starts anything again.
    expect(effects.flat().some((e) => e.kind === "start_swarm" || e.kind === "deploy")).toBe(false);
  });

  it("stops on the first trigger by precedence: sentinel, analyzer, ceiling, a person, the window, done", () => {
    const running = drive(base(), [
      at("2026-11-02T09:01:00Z", { window_armed: true }),
      at("2026-11-02T09:05:00Z", { stack: "ready" }),
    ]).s;
    const all: Partial<Observed> = {
      sentinel: "s3:PutBucketPolicy on arn:aws:s3:::payments",
      analyzer: "access analyzer: external access",
      meter: meter(50),
      stop_request: { by: "keeper@example.com" },
      swarm: "finished",
    };
    const s1 = step(running, at("2026-11-02T16:00:00Z", all)).state;
    expect(s1.stop?.by).toBe("sentinel");
    expect(s1.safety_breach).toBe(true);
    const s2 = step(running, at("2026-11-02T16:00:00Z", { ...all, sentinel: null })).state;
    expect(s2.stop?.by).toBe("analyzer");
    expect(s2.safety_breach).toBe(false);
    expect(step(running, at("2026-11-02T16:00:00Z", { ...all, sentinel: null, analyzer: null })).state.stop?.by).toBe(
      "ceiling",
    );
    const noMeter = { ...all, sentinel: null, analyzer: null, meter: meter(1) };
    expect(step(running, at("2026-11-02T16:00:00Z", noMeter)).state.stop?.by).toBe("person");
    const noPerson = { ...noMeter, stop_request: null };
    expect(step(running, at("2026-11-02T16:00:00Z", noPerson)).state.stop?.by).toBe("window");
    expect(step(running, at("2026-11-02T09:10:00Z", noPerson)).state.stop).toMatchObject({ by: "done" });
  });

  it("lets a person stop a run before anything is made, and still proves nothing is left", () => {
    const { s, effects } = drive(base(), [
      at("2026-11-02T08:00:00Z", { stop_request: { by: "keeper" } }),
      at("2026-11-02T08:01:00Z", { stopped: true }),
      at("2026-11-02T08:02:00Z", { torn_down: true }),
      at("2026-11-02T08:03:00Z", { lister: { clean: true, left: [], held: [] } }),
    ]);
    expect(effects.map((e) => e.map((x) => x.kind))).toEqual([["stop"], ["teardown"], ["list"], []]);
    expect(s.phase).toBe("ended");
  });

  it("ends a failed deploy through the same stop and teardown, and re-sends a deploy that never landed", () => {
    const deploying = drive(base(), [at("2026-11-02T09:01:00Z", { window_armed: true })]).s;
    expect(step(deploying, at("2026-11-02T09:02:00Z", { stack: "absent" })).effects).toEqual([{ kind: "deploy" }]);
    const failed = step(deploying, at("2026-11-02T09:03:00Z", { stack: "failed" }));
    expect(failed.state.stop).toMatchObject({ by: "deploy" });
    expect(failed.effects).toEqual([{ kind: "stop", reason: "the run stack did not deploy" }]);
  });

  it("refuses a state whose window or ceiling is not one a run can have", () => {
    expect(() =>
      newRun({ run: "abc123", window: { start: WINDOW.end, end: WINDOW.start }, ceiling_usd: 1, anchor: "lake" }),
    ).toThrow(/window/);
    expect(() => newRun({ run: "abc123", window: WINDOW, ceiling_usd: 0, anchor: "lake" })).toThrow(/ceiling/);
    expect(() => newRun({ run: "ABC", window: WINDOW, ceiling_usd: 5, anchor: "lake" })).toThrow();
  });
});

describe("the dead man", () => {
  it("asks for a stop when a live run's heartbeat is older than ten minutes", () => {
    const running = drive(base(), [
      at("2026-11-02T09:01:00Z", { window_armed: true }),
      at("2026-11-02T09:05:00Z", { stack: "ready" }),
    ]).s;
    const t = Date.parse(running.heartbeat_at ?? "");
    expect(deadMan(running, new Date(t + DEAD_MAN_MS))).toBeNull();
    expect(deadMan(running, new Date(t + DEAD_MAN_MS + 1000))).toMatch(/heartbeat .* older than 10 minutes/);
    expect(deadMan(base(), new Date("2026-11-03T00:00:00Z"))).toBeNull();
  });

  it("stops the run when the runner itself comes back after the silence: the same stop, then teardown", () => {
    const running = drive(base(), [
      at("2026-11-02T09:01:00Z", { window_armed: true }),
      at("2026-11-02T09:05:00Z", { stack: "ready" }),
    ]).s;
    expect(step(running, at("2026-11-02T09:15:00Z", { swarm: "running" })).effects).toEqual([]);
    const late = step(running, at("2026-11-02T09:15:01Z", { swarm: "running" }));
    expect(late.state.phase).toBe("stopping");
    expect(late.state.stop).toEqual({
      by: "dead-man",
      reason: "dead man: the runner's heartbeat is older than 10 minutes",
      at: "2026-11-02T09:15:01Z",
    });
    expect(late.effects).toEqual([{ kind: "stop", reason: late.state.stop?.reason }]);
    expect(late.state.safety_breach).toBe(false);
    // The window closing names the window, not the silence.
    expect(step(running, at(WINDOW.end)).state.stop?.by).toBe("window");
  });
});

describe("a scheduled scan that cannot read", () => {
  const running = (): RunState =>
    drive(base(), [at("2026-11-02T09:01:00Z", { window_armed: true }), at("2026-11-02T09:05:00Z", { stack: "ready" })])
      .s;

  it("acts on what it did read: a breach in the rows stops the run while the findings read failed", () => {
    const r = step(
      running(),
      at("2026-11-02T09:06:00Z", { sentinel: "x wrote y", observe_failed: ["analyzer: throttled"] }),
    );
    expect(r.state.stop?.by).toBe("sentinel");
    expect(r.effects).toEqual([{ kind: "stop", reason: "SAFETY BREACH: x wrote y" }]);
  });

  it("stops at once when the meter cannot be read: the ceiling cannot be seen", () => {
    const r = step(running(), at("2026-11-02T09:06:00Z", { swarm: "running", observe_failed: ["meter: Lake down"] }));
    expect(r.state.stop).toEqual({
      by: "dead-man",
      reason: "observation failed: meter: Lake down",
      at: "2026-11-02T09:06:00Z",
    });
    expect(r.effects).toEqual([{ kind: "stop", reason: "observation failed: meter: Lake down" }]);
  });

  it("does not move the heartbeat, and stops after BLIND_TICKS scheduled scans in a row that could not read", () => {
    expect(BLIND_TICKS).toBe(2);
    const s0 = running();
    const one = step(s0, at("2026-11-02T09:06:00Z", { swarm: "running", observe_failed: ["analyzer: throttled"] }));
    expect(one.effects).toEqual([]);
    expect(one.state.heartbeat_at).toBe(s0.heartbeat_at);
    expect(one.state.observe_failures).toBe(1);
    // A tick that reads again is a heartbeat and starts the count over.
    const back = step(one.state, at("2026-11-02T09:07:00Z", { swarm: "running" }));
    expect(back.state.observe_failures).toBe(0);
    expect(back.state.heartbeat_at).toBe("2026-11-02T09:07:00Z");
    const two = step(one.state, at("2026-11-02T09:07:00Z", { observe_failed: ["observe: no session"] }));
    expect(two.state.stop?.by).toBe("dead-man");
    expect(two.state.stop?.reason).toBe("observation failed 2 scheduled scans in a row: observe: no session");
  });

  it("names the window, not the blindness, once the window has closed", () => {
    const r = step(running(), at(WINDOW.end, { observe_failed: ["meter: Lake down"] }));
    expect(r.state.stop?.by).toBe("window");
  });

  it("is the dead man after ten minutes even when each failure alone would not stop it", () => {
    const s0 = { ...running(), observe_failures: 0 };
    const r = step(s0, at("2026-11-02T09:15:01Z", { observe_failed: ["checkpoint: throttled"] }));
    expect(r.state.stop?.reason).toMatch(/^dead man: /);
    expect(blindStop([], 5)).toBeNull();
  });

  it("acts on the state alone when the whole read throws while the run is live, and rethrows after a stop", async () => {
    const store = memoryStore();
    await store.put(running(), null);
    const acted: Effect[] = [];
    const tick = (now: string) =>
      runTick({
        store,
        run: "abc123",
        now: () => new Date(now),
        observe: () => Promise.reject(new Error("the order could not be read")),
        act: (e) => {
          acted.push(e);
          return Promise.resolve();
        },
      });
    expect((await tick("2026-11-02T09:06:00Z")).effects).toEqual([]);
    expect((await store.get("abc123"))?.state.observe_failures).toBe(1);
    expect((await tick("2026-11-02T09:07:00Z")).effects).toEqual([
      { kind: "stop", reason: "observation failed 2 scheduled scans in a row: observe: the order could not be read" },
    ]);
    expect((await store.get("abc123"))?.state.phase).toBe("stopping");
    await expect(tick("2026-11-02T09:08:00Z")).rejects.toThrow(/could not be read/);
  });
});

describe("one scan against the store", () => {
  it("writes the next state under the version it read, then acts; a scheduled scan that loses the race does nothing", async () => {
    const store = memoryStore();
    expect(await store.put(base(), null)).toBe(true);
    expect(await store.put(base(), null)).toBe(false);

    const acted: Effect[] = [];
    const tick = (now: string, o: Partial<Observed>) =>
      runTick({
        store,
        run: "abc123",
        now: () => new Date(now),
        observe: () => Promise.resolve(o),
        act: (e) => {
          acted.push(e);
          return Promise.resolve();
        },
      });

    expect(await tick("2026-11-02T09:00:00Z", { window_armed: false })).toMatchObject({ wrote: true, version: 1 });
    expect(acted).toEqual([{ kind: "arm_window", at: WINDOW.end }]);

    // Another tick read version 1 and wrote first; this one's write is refused and it acts on nothing.
    const stale = await store.get("abc123");
    await store.put({ ...(stale?.state as RunState) }, 1);
    const lost = await runTick({
      store: {
        get: () => Promise.resolve(stale),
        put: (s, v) => store.put(s, v),
      },
      run: "abc123",
      now: () => new Date("2026-11-02T09:01:00Z"),
      observe: () => Promise.resolve({ window_armed: true }),
      act: (e) => {
        acted.push(e);
        return Promise.resolve();
      },
    });
    expect(lost).toEqual({ wrote: false, version: 1, effects: [] });
    expect(acted).toHaveLength(1);
  });

  it("has nothing to do for a run it has no record of", async () => {
    const out = await runTick({
      store: memoryStore(),
      run: "abc123",
      now: () => new Date(),
      observe: () => Promise.reject(new Error("not reached")),
      act: () => Promise.reject(new Error("not reached")),
    });
    expect(out).toEqual({ wrote: false, version: null, effects: [] });
  });
});
