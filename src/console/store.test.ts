import { describe, expect, it } from "vitest";
import { dashboardHistory, dashboardInput, dashRunId } from "../render/__fixtures__/dashboard.js";
import type { DashboardHistory, DashboardInput } from "../render/dashboard-types.js";
import type { StateStore } from "../state/s3.js";
import { consoleHarness } from "./__fixtures__/signing.js";
import { ConsoleStore } from "./store.js";

// The complaint this answers: every tab after a quiet minute waited on the whole board, so the console felt like it
// reloaded itself on every click. A read older than the window is answered from the cache while one refresh runs.
describe("the console store", () => {
  const T0 = Date.parse("2026-09-12T10:00:00Z");

  async function bucket(options: { failOn?: number; hold?: boolean } = {}) {
    const h = await consoleHarness();
    const base = (await h.state.getDashboardCurrent())?.input;
    if (base === undefined) throw new Error("the harness seeds a board");
    let reads = 0;
    let release: () => void = () => undefined;
    const state = {
      getDashboardCurrent: async (): Promise<{ input: DashboardInput; etag: string }> => {
        reads += 1;
        const n = reads;
        if (n === options.failOn) throw new Error("bucket away");
        if (n > 1 && options.hold === true) {
          await new Promise<void>((r) => {
            release = r;
          });
        }
        return { input: { ...base, trust_line: `read ${n}` }, etag: String(n) };
      },
    } as unknown as StateStore;
    return { state, config: h.deps.config, reads: () => reads, release: () => release() };
  }

  it("serves the board it holds, and refreshes behind the reader once the window has passed", async () => {
    const b = await bucket({ hold: true });
    let now = T0;
    const store = new ConsoleStore(b.state, b.config, () => new Date(now), 60_000);
    expect((await store.dashboard())?.trust_line).toBe("read 1");
    now += 30_000;
    expect((await store.dashboard())?.trust_line).toBe("read 1");
    expect(b.reads()).toBe(1);
    now += 31_000;
    // Older than the window: answered at once from the cache, and one refresh runs behind both readers.
    expect((await store.dashboard())?.trust_line).toBe("read 1");
    expect((await store.dashboard())?.trust_line).toBe("read 1");
    expect(b.reads()).toBe(2);
    b.release();
    await new Promise((r) => setImmediate(r));
    expect((await store.dashboard())?.trust_line).toBe("read 2");
    expect(b.reads()).toBe(2);
  });

  it("holds an absent board for a second only: the first board shows on the first load after that", async () => {
    const h = await consoleHarness();
    const base = (await h.state.getDashboardCurrent())?.input;
    let written: DashboardInput | null = null;
    let gets = 0;
    const state = {
      getDashboardCurrent: () => {
        gets += 1;
        return Promise.resolve(written === null ? null : { input: written, etag: "1" });
      },
      headEtag: async () => (written === null ? null : "1"),
      scope: h.state.scope,
    } as unknown as StateStore;
    let now = T0;
    const store = new ConsoleStore(state, h.deps.config, () => new Date(now), 60_000);
    expect(await store.dashboard()).toBeNull();
    written = base ?? null;
    expect(await store.dashboard()).toBeNull();
    expect(gets).toBe(1);
    now += 1_000;
    expect((await store.dashboard())?.run.run_id).toBe(base?.run.run_id);
    // A board, once there, is held for the whole window.
    now += 30_000;
    await store.dashboard();
    expect(gets).toBe(2);
  });

  it("keeps the last board when a refresh fails, and tries again after the next window", async () => {
    const b = await bucket({ failOn: 2 });
    let now = T0;
    const store = new ConsoleStore(b.state, b.config, () => new Date(now), 60_000);
    expect((await store.dashboard())?.trust_line).toBe("read 1");
    now += 61_000;
    expect((await store.dashboard())?.trust_line).toBe("read 1");
    await new Promise((r) => setImmediate(r));
    expect((await store.dashboard())?.trust_line).toBe("read 1");
    expect(b.reads()).toBe(2);
    now += 61_000;
    expect((await store.dashboard())?.trust_line).toBe("read 1");
    await new Promise((r) => setImmediate(r));
    expect((await store.dashboard())?.trust_line).toBe("read 3");
  });

  it("with no window reads the bucket on every call, and after invalidate() on the next one", async () => {
    const b = await bucket();
    const store = new ConsoleStore(b.state, b.config, () => new Date(T0), 0);
    expect((await store.dashboard())?.trust_line).toBe("read 1");
    expect((await store.dashboard())?.trust_line).toBe("read 2");
    const cached = new ConsoleStore(b.state, b.config, () => new Date(T0), 60_000);
    expect((await cached.dashboard())?.trust_line).toBe("read 3");
    expect((await cached.dashboard())?.trust_line).toBe("read 3");
    cached.invalidate();
    expect((await cached.dashboard())?.trust_line).toBe("read 4");
  });

  // Unit A (lane-fast): a new board shows on the next page load after it lands, never a quiet spell later.
  it("past the window, one HEAD: an unchanged board is served at once, a changed one is read before the page answers", async () => {
    let etag = "1";
    let reads = 0;
    let heads = 0;
    const h = await consoleHarness();
    const base = (await h.state.getDashboardCurrent())?.input;
    if (base === undefined) throw new Error("the harness seeds a board");
    const state = {
      scope: h.state.scope,
      headEtag: () => {
        heads += 1;
        return Promise.resolve(etag);
      },
      getDashboardCurrent: () => {
        reads += 1;
        return Promise.resolve({ input: { ...base, trust_line: `board ${etag}` }, etag });
      },
    } as unknown as StateStore;
    let now = T0;
    const store = new ConsoleStore(state, h.deps.config, () => new Date(now), 60_000);
    expect((await store.dashboard())?.trust_line).toBe("board 1");
    now += 18 * 60_000;
    expect((await store.dashboard())?.trust_line).toBe("board 1");
    expect([reads, heads]).toEqual([1, 1]);
    // A change check lands a new board; the next load after the window shows it, with no stale answer first.
    etag = "2";
    now += 61_000;
    expect((await store.dashboard())?.trust_line).toBe("board 2");
    expect([reads, heads]).toEqual([2, 2]);
  });

  it("does not evict a newer board when a prior check finishes after invalidation", async () => {
    const h = await consoleHarness();
    const base = (await h.state.getDashboardCurrent())?.input;
    if (!base) throw new Error("missing board");
    let gets = 0;
    let now = T0;
    let finish: (value: string) => void = (value: string) => {
      throw new Error(value);
    };
    const head = new Promise<string>((resolve) => {
      finish = resolve;
    });
    const state = {
      scope: h.state.scope,
      headEtag: () => head,
      getDashboardCurrent: () => {
        gets++;
        return Promise.resolve({ input: { ...base, trust_line: `board ${gets}` }, etag: String(gets) });
      },
    } as unknown as StateStore;
    const store = new ConsoleStore(state, h.deps.config, () => new Date(now));
    expect((await store.dashboard())?.trust_line).toBe("board 1");
    now += 62_000;
    const earlier = store.dashboard();
    store.invalidate();
    expect((await store.dashboard())?.trust_line).toBe("board 2");
    finish("1");
    expect((await earlier)?.trust_line).toBe("board 2");
    expect(gets).toBe(2);
  });

  it.each(["new board", "read denied", "check and read denied"])(
    "shares a pending board check across concurrent readers (%s)",
    async (mode) => {
      const h = await consoleHarness();
      const base = (await h.state.getDashboardCurrent())?.input;
      if (!base) throw new Error("missing board");
      let gets = 0;
      let heads = 0;
      let now = T0;
      const state = {
        scope: h.state.scope,
        headEtag: () => {
          heads++;
          return mode === "check and read denied" ? Promise.reject(new Error("denied")) : Promise.resolve("new");
        },
        getDashboardCurrent: () => {
          gets++;
          if (gets === 1) return Promise.resolve(null);
          if (gets === 2 && mode !== "new board") return Promise.reject(new Error("denied"));
          return Promise.resolve({ etag: "new", input: { ...base, console_dns_unchecked: true } });
        },
      } as unknown as StateStore;
      const store = new ConsoleStore(state, h.deps.config, () => new Date(now));
      expect(await store.dashboard()).toBeNull();
      now += 62_000;
      const pair = await Promise.allSettled([store.dashboard(), store.dashboard()]);
      expect(pair.map((r) => r.status)).toEqual(
        mode === "new board" ? ["fulfilled", "fulfilled"] : ["rejected", "rejected"],
      );
      for (const result of pair) {
        if (result.status === "fulfilled") expect(result.value?.console_dns_unchecked).toBe(true);
        else expect(result.reason).toEqual(new Error("denied"));
      }
      expect([heads, gets]).toEqual([1, 2]);
      expect((await store.dashboard())?.console_dns_unchecked).toBe(true);
      expect(gets).toBe(mode === "new board" ? 2 : 3);
    },
  );

  it("keeps the change checks' history when their newest board cannot be read, and says the board was not read", async () => {
    const h = await consoleHarness();
    const history = { schema_version: 1 as const, runs: [] };
    const log = {
      getDashboardHistory: () => Promise.resolve(history),
      getDashboardCurrent: () => Promise.reject(new Error("bucket away")),
    };
    const state = { withProfile: () => log } as unknown as StateStore;
    const store = new ConsoleStore(state, h.deps.config, () => new Date(T0), 0);
    expect(await store.hourly()).toEqual({ history, board: "unreadable" });
    log.getDashboardCurrent = () => Promise.resolve(null as never);
    expect(await store.hourly()).toEqual({ history, board: null });
  });
});

describe("the earlier change checks' boards", () => {
  const T0 = Date.parse("2026-09-12T10:00:00Z");
  const MIN = 60_000;

  async function checks(count: number, startedAt = (i: number) => T0 + (i + 1) * 1_000) {
    const h = await consoleHarness();
    const base = dashboardHistory().runs.at(-1) as DashboardHistory["runs"][number];
    const run = (i: number) => ({
      ...base,
      state: "COMPLETE" as const,
      run_id: dashRunId(100 + i),
      started: new Date(startedAt(i)).toISOString(),
    });
    const runs = Array.from({ length: count }, (_, i) => run(i));
    const stored = new Map<string, DashboardInput | null>();
    const put = (id: string, finished: string, over: Partial<DashboardInput> = {}, started?: string) => {
      const board = dashboardInput();
      const run = { ...board.run, run_id: id, finished, ...(started === undefined ? {} : { started }) };
      stored.set(id, { ...board, ...over, run });
    };
    let reads: string[] = [];
    const log = {
      getDashboardRunInput: (id: string) => {
        reads.push(id);
        const board = stored.get(id) ?? null;
        return Promise.resolve(board === null ? null : structuredClone(board));
      },
    };
    const clock = { now: T0 };
    const state = { withProfile: () => log } as unknown as StateStore;
    const store = new ConsoleStore(state, h.deps.config, () => new Date(clock.now), MIN);
    const poll = async (after = T0) => {
      reads = [];
      const got = await store.earlierChangeBoards(new Date(after).toISOString(), {
        history: { schema_version: 1, runs },
        board: null,
      });
      return { ...got, reads };
    };
    return { runs, run, put, stored, clock, poll };
  }

  it("reads a board again until ten minutes after its run finished, then holds it", async () => {
    const c = await checks(1);
    const id = c.runs[0]?.run_id as string;
    c.put(id, new Date(T0).toISOString());
    c.clock.now = T0 + MIN;
    expect((await c.poll()).reads).toEqual([id]);
    c.clock.now = T0 + 10 * MIN;
    const last = await c.poll();
    expect(last.reads).toEqual([id]);
    c.clock.now = T0 + 10 * MIN + 1;
    // Inside the second that one read answers for, and past it: no read either way, and the same board object.
    for (const later of [1, 1_001, 60 * MIN]) {
      c.clock.now = T0 + 10 * MIN + later;
      const held = await c.poll();
      expect(held.reads).toEqual([]);
      expect(held.incomplete).toBe(false);
      expect(held.boards[0]).toBe(last.boards[0]);
    }
  });

  it("keeps asking for a missing board, a partly read one and one with no readable finish", async () => {
    const c = await checks(4);
    const [missing, partial, undated, whole] = c.runs.map((r) => r.run_id) as [string, string, string, string];
    const finished = new Date(T0).toISOString();
    c.put(partial, finished, { extras_unread: true });
    c.put(undated, "unknown");
    c.put(whole, finished);
    c.clock.now = T0 + 60 * MIN;
    expect((await c.poll()).reads).toHaveLength(4);
    c.clock.now += 1_000;
    const again = await c.poll();
    expect([...again.reads].sort()).toEqual([missing, partial, undated].sort());
    expect(again.incomplete).toBe(true);
    c.put(missing, finished);
    c.put(partial, finished);
    c.clock.now += 1_000;
    const landed = await c.poll();
    expect(landed.incomplete).toBe(false);
    expect(landed.boards.map((b) => b.extras_unread)).toEqual([undefined, undefined, undefined, undefined]);
    c.clock.now += 1_000;
    expect((await c.poll()).reads).toEqual([undated]);
  });

  it.each([
    ["a finish that is only a number", "0", "1999-12-31T00:00:00Z"],
    ["a finish on a day the calendar lacks", "2026-02-30T00:00:00Z", "2026-02-28T00:00:00Z"],
    ["a finish before its start", "2026-09-12T10:00:00Z", "2026-09-12T10:00:01Z"],
    ["a finish before its start within the same millisecond", "2026-09-12T10:00:00.0001Z", "2026-09-12T10:00:00.0009Z"],
    [
      "a finish before its start with more than nine fractional digits",
      "2026-09-12T10:00:00.0001000000Z",
      "2026-09-12T10:00:00.0009Z",
    ],
    ["a finish in the future", "2026-09-12T12:00:00Z", "2026-09-12T10:00:00Z"],
    ["a start that is only a number", "2026-09-12T10:00:00Z", "0"],
    ["a start on a day the calendar lacks", "2026-09-12T10:00:00Z", "2026-02-30T00:00:00Z"],
  ])("keeps asking for a board with %s, and holds it once its times are sound", async (_name, finished, started) => {
    // Each time here parses to a number, so only a strict check tells it from a sound one.
    expect(Number.isNaN(Date.parse(finished)) || Number.isNaN(Date.parse(started))).toBe(false);
    const c = await checks(1);
    const id = c.runs[0]?.run_id as string;
    c.put(id, finished, {}, started);
    c.clock.now = T0 + 60 * MIN;
    for (let i = 0; i < 3; i++) {
      expect((await c.poll()).reads).toEqual([id]);
      c.clock.now += 1_000;
    }
    // A run that starts and finishes in the same instant is sound.
    c.put(id, new Date(T0).toISOString(), {}, new Date(T0).toISOString());
    expect((await c.poll()).reads).toEqual([id]);
    c.clock.now += 1_000;
    expect((await c.poll()).reads).toEqual([]);
  });

  it("asks again for a held board when the clock goes back to before it settled", async () => {
    const c = await checks(1);
    const id = c.runs[0]?.run_id as string;
    c.put(id, new Date(T0).toISOString());
    c.clock.now = T0 + 60 * MIN;
    expect((await c.poll()).reads).toEqual([id]);
    c.clock.now += 1_000;
    expect((await c.poll()).reads).toEqual([]);
    for (const back of [T0 + 10 * MIN, T0 + MIN, T0 - 60 * MIN]) {
      c.clock.now = back;
      expect((await c.poll()).reads).toEqual([id]);
    }
    c.clock.now = T0 + 60 * MIN;
    expect((await c.poll()).reads).toEqual([]);
  });

  it("drops a run outside the listing when the hold is full, never a board still shown", async () => {
    const c = await checks(256);
    for (const r of c.runs) c.put(r.run_id, new Date(T0).toISOString());
    c.clock.now = T0 + 60 * MIN;
    let read = await c.poll();
    while (read.reads.length > 0) {
      c.clock.now += 1_000;
      read = await c.poll();
    }
    expect(read.boards).toHaveLength(256);
    // The next check pushes the oldest run out of the newest 256: one read, and every other board stays.
    const added = c.run(256);
    c.runs.push(added);
    c.put(added.run_id, new Date(T0).toISOString());
    c.clock.now += 1_000;
    const next = await c.poll();
    expect(next.reads).toEqual([added.run_id]);
    expect(next.boards).toHaveLength(256);
    c.clock.now += 1_000;
    expect((await c.poll()).reads).toEqual([]);
  });
});
