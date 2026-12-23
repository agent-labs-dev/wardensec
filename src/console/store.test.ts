import { describe, expect, it } from "vitest";
import type { DashboardInput } from "../render/dashboard-types.js";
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
