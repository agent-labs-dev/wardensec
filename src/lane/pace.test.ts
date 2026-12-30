import { describe, expect, it } from "vitest";
import { ProxyRefusedError } from "../awslite/http.js";
import {
  type Clock,
  type FakeLeaseApi,
  LANE,
  PRIORITY,
  type Queues,
  type Store,
  world,
} from "./__fixtures__/worker.js";
import { backoffMs, LANE_REFUSAL_CARRY_MS, LANE_STARTUP_MS, outcomeKey, refusalOf } from "./pace.js";
import { parseReceipt } from "./receipt.js";
import { runLane } from "./run.js";

// A cycle that was not clean waits (5 s doubling to 60 s) and says so once per change of outcome; a clean cycle keeps
// its cadence (2,611 cycles in ten minutes, one per 250 ms, each logged as finished and nothing else).

const refused = (): ProxyRefusedError =>
  new ProxyRefusedError("sqs.us-east-1.amazonaws.com", 403, "EGRESS_ADDRESS_REFUSED", undefined);

function paced(over: Parameters<typeof world>[0], waits: number[]) {
  const w = world({
    ...over,
    timers: {
      every: (ms, f) => w.clock.every(ms, f),
      sleep: (ms) => {
        waits.push(ms);
        w.clock.advance(ms);
        return Promise.resolve();
      },
    },
  });
  return w;
}
const total = (waits: readonly number[]): number => waits.reduce((a, b) => a + b, 0);

/** Receives answer as `fail` says from the second cycle on: the first cycle got through egress, so start-up is over. */
function afterFirstCycle(w: ReturnType<typeof world>, fail: (url: string) => Error | null): { cycle: () => number } {
  let cycle = 0;
  const before = w.d.beforeCycle;
  (w.d as { beforeCycle?: () => Promise<void> }).beforeCycle = async () => {
    cycle++;
    await before?.();
  };
  const real = (w.queues as Queues).receiveMessage.bind(w.queues);
  (w.queues as Queues).receiveMessage = (url, o) => {
    const e = cycle > 1 ? fail(url) : null;
    return e === null ? real(url, o) : Promise.reject(e);
  };
  return { cycle: () => cycle };
}

describe("the lane's pacing after a failed cycle", () => {
  it("backs off 5 s, 10 s, 20 s, 40 s, then 60 s, and not at all for a clean cycle", () => {
    expect([0, 1, 2, 3, 4, 5, 6, 40].map((n) => backoffMs(n))).toEqual([
      0, 5_000, 10_000, 20_000, 40_000, 60_000, 60_000, 60_000,
    ]);
  });

  it("waits between failing cycles, and logs the failure once, with the class, the code and the refusal", async () => {
    const waits: number[] = [];
    const w = paced({ maxCycles: 8 }, waits);
    afterFirstCycle(w, () => refused());
    const out = await runLane(w.d);
    expect(out.cycles).toBe(8);
    // A clean first cycle, then 5 + 10 + 20 + 40 + 60 + 60 seconds between seven failing cycles, none after the last.
    expect(total(waits)).toBe(5_000 + 10_000 + 20_000 + 40_000 + 60_000 + 60_000);
    const failing = w.lines.filter((l) => l.event === "lane.cycle.failing");
    expect(failing).toHaveLength(1);
    expect(failing[0]?.level).toBe("warn");
    expect(failing[0]?.f).toMatchObject({ stage: "receive", refusal: "EGRESS_ADDRESS_REFUSED", wait_ms: 5_000 });
    expect(JSON.stringify(failing[0]?.f)).toContain("error_class");
    expect(w.lines.filter((l) => l.event === "lane.cycle.finished")).toHaveLength(8);
    expect(w.lines.some((l) => l.event === "lane.cycle.startup")).toBe(false);
  });

  it("says a changed outcome once and a recovery once, and a clean cycle waits for nothing", async () => {
    const waits: number[] = [];
    const w = paced({ maxCycles: 6 }, waits);
    let n = 0;
    // Priority receives only: each cycle also makes its lane polls after a priority fault.
    afterFirstCycle(w, (url) => {
      if (url === PRIORITY) n++;
      if (url === PRIORITY && n <= 2) return refused();
      if (url === PRIORITY && n === 3) return new Error("boom");
      return null;
    });
    await runLane(w.d);
    const failing = w.lines.filter((l) => l.event === "lane.cycle.failing");
    expect(failing).toHaveLength(2);
    expect(failing[0]?.f).toMatchObject({ refusal: "EGRESS_ADDRESS_REFUSED" });
    expect(failing[1]?.f).toMatchObject({ refusal: "none" });
    expect(w.lines.filter((l) => l.event === "lane.cycle.recovered")).toHaveLength(1);
    expect(total(waits)).toBe(5_000 + 10_000 + 20_000);
  });

  it("a healthy worker never waits on the failure path", async () => {
    const waits: number[] = [];
    const w = paced({ maxCycles: 3 }, waits);
    // nothing queued: the fake long poll returns empty without faults
    await runLane(w.d);
    expect(w.lines.some((l) => l.event === "lane.cycle.failing")).toBe(false);
    expect(total(waits)).toBe(0);
  });

  it("a failing prepare step is paced and said once", async () => {
    const waits: number[] = [];
    const w = paced(
      {
        maxCycles: 3,
        beforeCycle: () => Promise.reject(new Error("no credentials")),
      },
      waits,
    );
    await runLane(w.d);
    expect(w.lines.filter((l) => l.event === "lane.cycle.prepare_failed")).toHaveLength(1);
    expect(total(waits)).toBe(5_000 + 10_000);
  });

  it("outcomes with the same stage, class and refusal are one outcome", () => {
    expect(outcomeKey({ stage: "receive", error: refused() })).toBe(outcomeKey({ stage: "receive", error: refused() }));
    expect(outcomeKey({ stage: "receive", error: refused() })).not.toBe(
      outcomeKey({ stage: "persist", error: refused() }),
    );
    // The same refusal code at another host is another outcome.
    const at = (h: string) => new ProxyRefusedError(h, 403, "EGRESS_ADDRESS_REFUSED", undefined);
    expect(outcomeKey({ stage: "receive", error: at("sqs.us-east-1.amazonaws.com") })).not.toBe(
      outcomeKey({ stage: "receive", error: at("iam.amazonaws.com") }),
    );
    expect(outcomeKey(null)).toBe("ok");
    expect(refusalOf(new Error("x"))).toBe("none");
  });
});

describe("the lane's start-up: its egress may not admit it yet", () => {
  const finished = (w: ReturnType<typeof world>) =>
    w.lines
      .filter((l) => l.event === "lane.cycle.finished")
      .map((l) => (l.f as { faults: { receive: number; startup: number } }).faults);

  it("a first cycle the proxy refuses is start-up: faults.receive 0, no failing line, then it recovers", async () => {
    const waits: number[] = [];
    const w = paced({ maxCycles: 3 }, waits);
    let cycle = 0;
    const before = w.d.beforeCycle;
    const real = (w.queues as Queues).receiveMessage.bind(w.queues);
    (w.queues as Queues).receiveMessage = (url, o) => (cycle === 1 ? Promise.reject(refused()) : real(url, o));
    await runLane({
      ...w.d,
      beforeCycle: async () => {
        cycle++;
        await before?.();
      },
    });
    const faults = finished(w);
    // One priority receive and four lane polls, all refused while the egress allowlist was not yet in force.
    expect(faults[0]).toMatchObject({ receive: 0, startup: 5 });
    expect(faults.slice(1).every((f) => f.receive === 0 && f.startup === 0)).toBe(true);
    const startup = w.lines.filter((l) => l.event === "lane.cycle.startup");
    expect(startup).toHaveLength(1);
    expect(startup[0]?.level).toBe("info");
    expect(startup[0]?.f).toMatchObject({ refused: 5, wait_ms: 5_000 });
    expect(w.lines.some((l) => l.event === "lane.cycle.failing")).toBe(false);
    expect(w.lines.filter((l) => l.event === "lane.cycle.recovered")).toHaveLength(1);
    // Its receipt holds no receive fault, so nothing reads it as the lane failing to read its queues; it says what
    // the proxy refused instead.
    const receipts = [...w.store.objects.entries()]
      .filter(([k]) => k.startsWith("lane/receipts/"))
      .map(([, v]) => Buffer.from(v).toString("utf8"));
    expect(receipts.length).toBe(3);
    expect(receipts.some((t) => t.includes("receive_fault"))).toBe(false);
    expect(receipts.filter((t) => t.includes('"startup_refused":5'))).toHaveLength(1);
    expect(total(waits)).toBe(5_000);
  });

  it("a refusal after a receive got through counts as before, even inside the start-up window", async () => {
    const waits: number[] = [];
    const w = paced({ maxCycles: 2 }, waits);
    afterFirstCycle(w, () => refused());
    await runLane(w.d);
    expect(finished(w)[1]).toMatchObject({ receive: 5, startup: 0 });
    expect(w.lines.filter((l) => l.event === "lane.cycle.failing")).toHaveLength(1);
    const receipts = [...w.store.objects.entries()].filter(([k]) => k.startsWith("lane/receipts/"));
    expect(receipts.filter(([, v]) => Buffer.from(v).toString("utf8").includes("receive_fault"))).toHaveLength(1);
  });

  it("a proxy that keeps refusing past the window counts and is said as failing", async () => {
    const waits: number[] = [];
    const w = paced({ maxCycles: 30 }, waits);
    (w.queues as Queues).receiveMessage = () => Promise.reject(refused());
    await runLane(w.d);
    const faults = finished(w);
    const first = faults.findIndex((f) => f.receive > 0);
    // Start-up cycles, 5 s apart, until LANE_STARTUP_MS has passed since the first; every cycle after counts.
    expect(first).toBe(LANE_STARTUP_MS / 5_000);
    expect(faults.slice(0, first).every((f) => f.receive === 0 && f.startup === 5)).toBe(true);
    expect(faults.slice(first).every((f) => f.receive === 5 && f.startup === 0)).toBe(true);
    const said = w.lines.filter((l) => l.event.startsWith("lane.cycle.") && l.event !== "lane.cycle.finished");
    expect(said.map((l) => l.event)).toEqual(["lane.cycle.startup", "lane.cycle.failing"]);
    expect(said[1]?.f).toMatchObject({ stage: "receive", refusal: "EGRESS_ADDRESS_REFUSED", wait_ms: 5_000 });
  });

  it("a refusal after a receive got through in the same first cycle counts", async () => {
    const w = paced({ maxCycles: 1 }, []);
    const real = (w.queues as Queues).receiveMessage.bind(w.queues);
    // The priority queue answers; the lane polls after it are refused.
    (w.queues as Queues).receiveMessage = (url, o) => (url === PRIORITY ? real(url, o) : Promise.reject(refused()));
    await runLane(w.d);
    expect(finished(w)[0]).toMatchObject({ receive: 4, startup: 0 });
    expect(w.lines.filter((l) => l.event === "lane.cycle.failing")).toHaveLength(1);
  });

  it("only a proxy refusal is start-up: another receive error in the first cycle is a fault", async () => {
    const w = paced({ maxCycles: 1 }, []);
    (w.queues as Queues).receiveMessage = () => Promise.reject(new Error("boom"));
    await runLane(w.d);
    expect(finished(w)[0]).toMatchObject({ receive: 5, startup: 0 });
    // Nothing got through, but nothing was refused by egress either: no run of refusals starts.
    const receipts = [...w.store.objects.entries()].filter(([k]) => k.startsWith("lane/receipts/"));
    expect(receipts).toHaveLength(1);
    expect(Buffer.from(receipts[0]?.[1] as Uint8Array).toString("utf8")).not.toContain("refused_since");
    expect(w.lines.filter((l) => l.event === "lane.cycle.failing")).toHaveLength(1);
  });
});

describe("the start-up allowance is one window per run of refusals, across restarts", () => {
  type Shared = { api: FakeLeaseApi; store: Store; clock: Clock };
  /** One pod's life: `cycles` cycles, each refused unless `ok(n)` says its n-th (1-based) cycle gets through. */
  async function pod(shared: Shared | undefined, cycles: number, ok: (n: number) => boolean = () => false) {
    const w = world({ maxCycles: cycles }, shared);
    let n = 0;
    const before = w.d.beforeCycle;
    const real = (w.queues as Queues).receiveMessage.bind(w.queues);
    (w.queues as Queues).receiveMessage = (url, o) => (ok(n) ? real(url, o) : Promise.reject(refused()));
    await runLane({
      ...w.d,
      beforeCycle: async () => {
        n++;
        await before?.();
      },
    });
    const faults = w.lines
      .filter((l) => l.event === "lane.cycle.finished")
      .map((l) => (l.f as { faults: { receive: number; startup: number } }).faults);
    return { w, faults, shared: { api: w.api, store: w.store, clock: w.clock } };
  }
  const refusedReceipts = (store: Store) =>
    [...store.objects.entries()]
      .filter(([k, v]) => k.startsWith("lane/receipts/") && Buffer.from(v).toString("utf8").includes("receive_fault"))
      .map(([k]) => k);

  it("a restart inside a real start-up stays quiet: the allowance runs on from the first pod's start", async () => {
    const a = await pod(undefined, 6);
    a.shared.clock.advance(10_000);
    // Refused for about 70 s in all, then the allowlist is in force.
    const b = await pod(a.shared, 12, (n) => n > 6);
    expect([...a.faults, ...b.faults].every((f) => f.receive === 0)).toBe(true);
    expect(refusedReceipts(a.shared.store)).toEqual([]);
    expect(b.w.lines.filter((l) => l.event === "lane.cycle.recovered")).toHaveLength(1);
  });

  it("a crash loop of refusals counts from the first pod's start, not each pod's, and the next pod counts at once", async () => {
    const a = await pod(undefined, 18);
    expect(a.faults.every((f) => f.receive === 0)).toBe(true);
    a.shared.clock.advance(10_000);
    const b = await pod(a.shared, 18);
    const firstCounted = b.faults.findIndex((f) => f.receive > 0);
    // a's 18 cycles, 5 s apart, end 85 s after its start; with the 10 s restart, b's start-up ends after 25 s.
    expect(firstCounted).toBeGreaterThan(0);
    expect(firstCounted).toBeLessThanOrEqual(Math.ceil((LANE_STARTUP_MS - 95_000) / 5_000) + 1);
    expect(b.faults.slice(firstCounted).every((f) => f.receive > 0)).toBe(true);
    expect(b.w.lines.filter((l) => l.event === "lane.cycle.failing")).toHaveLength(1);
    a.shared.clock.advance(10_000);
    const c = await pod(a.shared, 3);
    expect(c.faults.every((f) => f.receive > 0 && f.startup === 0)).toBe(true);
    expect(c.w.lines.some((l) => l.event === "lane.cycle.startup")).toBe(false);
    expect(refusedReceipts(a.shared.store).length).toBeGreaterThan(firstCounted);
  });

  it("a receive that got through between restarts starts a fresh allowance", async () => {
    // 18 refused cycles, then one that gets through.
    const a = await pod(undefined, 19, (n) => n === 19);
    a.shared.clock.advance(10_000);
    const b = await pod(a.shared, 3);
    expect(b.faults.every((f) => f.receive === 0 && f.startup === 5)).toBe(true);
    expect(refusedReceipts(a.shared.store)).toEqual([]);
  });

  it("a pod that starts long after the last refused cycle starts a fresh allowance", async () => {
    const a = await pod(undefined, 18);
    a.shared.clock.advance(LANE_REFUSAL_CARRY_MS + 1_000);
    const b = await pod(a.shared, 3);
    expect(b.faults.every((f) => f.receive === 0 && f.startup === 5)).toBe(true);
  });

  /** Refuses every receive until two faulting receipts are recorded. `stopAt`: that cycle's lane polls stay open, then stop. */
  async function untilFaultShows(stopAt?: number) {
    let shared: Shared | undefined;
    let started = 0;
    let shownAfterMs: number | null = null;
    let cycle = 0;
    for (const stops of stopAt === undefined ? [false] : [true, false]) {
      let stopping = false;
      let open = 0;
      const w = world({ maxCycles: 60, stopping: () => stopping }, shared);
      shared ??= { api: w.api, store: w.store, clock: w.clock };
      if (cycle === 0) started = w.clock.now;
      (w.queues as Queues).receiveMessage = (url) => {
        if (!stops || cycle !== stopAt || url !== LANE) return Promise.reject(refused());
        if (++open === 4) {
          setImmediate(() => {
            stopping = true;
            w.clock.advance(250);
          });
        }
        return new Promise(() => undefined);
      };
      await runLane({
        ...w.d,
        beforeCycle: () => {
          cycle++;
          if (shownAfterMs === null && refusedReceipts(w.store).length >= 2) shownAfterMs = w.clock.now - started;
          return Promise.resolve();
        },
      });
      expect(open).toBe(stops ? 4 : 0);
    }
    const receipts = [...(shared as Shared).store.objects.entries()]
      .filter(([k]) => k.startsWith("lane/receipts/"))
      .map(([, v]) => parseReceipt(Buffer.from(v).toString("utf8")));
    return { shownAfterMs, receipts };
  }

  it("a pod stopped with its polls open, then restarted, shows the fault when an unbroken run would", async () => {
    const unbroken = await untilFaultShows();
    const restarted = await untilFaultShows(24);
    // The allowance, two counted cycles 5 s apart, and the 10 s wait before the cycle that sees them.
    expect(unbroken.shownAfterMs).toBe(LANE_STARTUP_MS + 15_000);
    // The restart moves the cycles by the 250 ms the stop took to be seen, and nothing more.
    expect(restarted.shownAfterMs).toBe(LANE_STARTUP_MS + 15_250);
    const [first] = restarted.receipts;
    expect(first?.refused_since).toBe(first?.started);
    expect(new Set(restarted.receipts.map((r) => r?.refused_since))).toEqual(new Set([first?.started]));
  });
});
