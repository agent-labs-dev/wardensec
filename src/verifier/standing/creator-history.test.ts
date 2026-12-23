import { describe, expect, it, vi } from "vitest";
import { readCreatorHistoryStatus } from "../../defend/creation-history-status.js";
import { DAY_MS, generationKey, HOUR_MS, pointerKey, windowOf } from "../../rules/clauses/creation-history.js";
import { judgeCreationHistory } from "../../rules/clauses/creation-history-evidence.js";
import { type Pointer, readCurrent } from "../../rules/clauses/creation-history-record.js";
import { HISTORY_PAGES } from "../../rules/clauses/creation-history-slice.js";
import { h32 } from "../../rules/clauses/creator-digest.js";
import { MemoryStore } from "../intake/testing.js";
import { sweepCreatorHistory } from "./creator-history.js";

const account = "000000000000";
const start = Date.parse("2026-11-19T12:00:00Z");
const alice = "arn:aws:iam::000000000000:user/alice";
const bob = "arn:aws:iam::000000000000:user/bob";
const oldest = windowOf(start).start;
const observed = { id: "00000000-0000-4000-8000-000000000001", principal: alice, at: oldest + 1 };

function fixture() {
  const store = new MemoryStore();
  let now = start;
  let scopeSince: number | null = 0;
  let failWrite: ((key: string, text: string) => boolean) | undefined;
  let pausePut: ((key: string) => Promise<void>) | undefined;
  let loseAck: ((key: string) => boolean) | undefined;
  const writes: string[] = [];
  const put = async (key: string, text: string, commit: () => Promise<string>) => {
    if (failWrite?.(key, text)) {
      failWrite = undefined;
      throw new Error("lost write");
    }
    await pausePut?.(key);
    const outcome = await commit();
    if (outcome === "ok") writes.push(key);
    if (loseAck?.(key)) {
      loseAck = undefined;
      throw new Error("lost acknowledgement");
    }
    return outcome;
  };
  const port: Parameters<typeof sweepCreatorHistory>[0]["store"] = {
    get: (k) => store.get(k),
    putIfAbsent: (key, text) =>
      put(key, text, () => store.putIfAbsent(key, text)) as ReturnType<MemoryStore["putIfAbsent"]>,
    putIfMatch: (key, text, etag) =>
      put(key, text, () => store.putIfMatch(key, text, etag)) as ReturnType<MemoryStore["putIfMatch"]>,
  };
  const get = async (key: string) => (await store.get(key))?.text ?? null;
  const options: Parameters<typeof sweepCreatorHistory>[0] = {
    store: port,
    accounts: [account],
    get scopeSince() {
      return scopeSince;
    },
    now: () => now,
    sleep: (ms) => {
      now += ms;
      return Promise.resolve();
    },
    deadline: 0,
    read: async () => ({ ok: true, events: [], next: null }),
  };
  const current = () => readCurrent(get, account);
  const tick = (read = options.read, budget = 40_000) =>
    sweepCreatorHistory({ ...options, deadline: now + budget, read });
  async function build(read = options.read, number = 1) {
    for (let i = 0; i < 30; i++) {
      await tick(read);
      const state = await current();
      if (state.generation?.number === number) return state;
      now += 60_000;
    }
    throw new Error("generation did not publish");
  }
  return {
    store,
    writes,
    current,
    get,
    tick,
    build,
    now: () => now,
    scopeChanged: (since: number | null) => {
      scopeSince = since;
    },
    advance: (ms: number) => {
      now += ms;
    },
    pausePut: (pause: NonNullable<typeof pausePut>) => {
      pausePut = pause;
    },
    loseAck: (f: NonNullable<typeof loseAck>) => {
      loseAck = f;
    },
    fail: (f: NonNullable<typeof failWrite>) => {
      failWrite = f;
    },
    readSeen: (q: Parameters<typeof options.read>[0]) =>
      Promise.resolve({
        ok: true,
        events: q.start === oldest && q.name === "CreateUser" ? [observed] : [],
        next: null,
      } as const),
  };
}

describe("immutable creator history", () => {
  it("refreshes on a scope change without waiting for the normal retry", async () => {
    const f = fixture();
    const first = await f.build();
    const since = f.now();
    const check = async (scopeSince: number | null) => {
      const trigger = { account, creator: h32(bob), trigger_sha256: "a".repeat(64), trigger_at: f.now() };
      const evidence = await judgeCreationHistory(f.get, { ...trigger, scopeSince });
      const status = await readCreatorHistoryStatus(f.get, account, f.now(), scopeSince);
      return [evidence.reason, status.state];
    };
    expect(await check(null)).toEqual(["scope", "loading"]);
    expect(await check(since)).toEqual(["scope", "loading"]);
    f.scopeChanged(since);
    f.advance(60_000);
    const next = await f.build(undefined, 2);
    expect(next.generation?.started).toBe(since + 60_000);
    expect(f.now()).toBeLessThan(first.pointer?.retry ?? 0);
    expect(await check(since)).toEqual([null, "ready"]);
    await f.tick();
    expect((await f.current()).pointer?.build).toBeNull();
  });

  it("abandons a pre-scope partial build and respects the exclusive start boundary", async () => {
    const f = fixture();
    await f.tick();
    const first = (await f.current()).pointer?.build;
    expect(first?.started).toBe(start);
    const since = f.now();
    f.scopeChanged(since);
    await f.tick();
    expect((await f.current()).pointer?.build).toEqual(first);
    f.advance(60_000);
    const { generation } = await f.build();
    expect(generation?.attempt).not.toBe(first?.attempt);
    expect(generation?.started).toBe(since + 60_000);
  });

  it.each(["slice", "generation", "pointer"])("resumes after losing the %s write", async (kind) => {
    const f = fixture();
    const prefix = `/generations/${account}/1/`;
    let failed = false;
    f.fail((k, text) => {
      failed =
        kind === "slice"
          ? k.includes("/slices/")
          : kind === "generation"
            ? k.includes(prefix)
            : k === pointerKey(account) && (JSON.parse(text) as Pointer).current?.number === 1;
      return failed;
    });
    for (let i = 0; i < 20 && !failed; i++) {
      await f.tick();
      if (!failed) f.advance(60_000);
    }
    expect(failed).toBe(true);
    expect((await f.current()).generation).toBeNull();
    expect([...f.store.objects.keys()].some((key) => key.includes(prefix))).toBe(kind === "pointer");
    f.advance(120_000);
    const state = await f.build();
    expect(state.generation?.number).toBe(1);
    const immutable = f.writes.filter((k) => k !== pointerKey(account));
    expect(new Set(immutable).size).toBe(immutable.length);
  });

  it("waits for lease expiry after an unacknowledged claim on a resumed build", async () => {
    const f = fixture();
    await f.tick();
    const before = (await f.current()).pointer?.build;
    f.advance(60_000);
    f.loseAck((key) => key === pointerKey(account));
    let pages = 0;
    await f.tick(() => {
      pages++;
      return Promise.resolve(empty);
    });
    expect(pages).toBe(0);
    expect((await f.current()).pointer?.build).toEqual(before);
    f.advance(120_000);
    expect((await f.build()).generation?.attempt).toBe(before?.attempt);
  });

  it("recovers a hash slice with a lost write acknowledgement", async () => {
    const f = fixture();
    f.loseAck((key) => key.includes("/slices/"));
    await f.tick(f.readSeen);
    expect((await f.current()).generation).toBeNull();
    let repeated = false;
    f.advance(120_000);
    const state = await f.build((q) => {
      if (q.start === oldest && q.name === "CreateUser") repeated = true;
      return Promise.resolve({ ok: true, events: [], next: null });
    });
    expect(repeated).toBe(false);
    expect(state.generation?.seen[h32(alice)]).toEqual([observed.at, oldest]);
  });

  it("lets a competing invocation neither read a page nor write over the owner", async () => {
    const f = fixture();
    let blocked = true;
    let enter: () => void = () => undefined;
    let resume: () => void = () => undefined;
    const entered = new Promise<void>((resolve) => {
      enter = resolve;
    });
    const paused = new Promise<void>((resolve) => {
      resume = resolve;
    });
    const writer = f.tick(async (q) => {
      if (blocked) {
        blocked = false;
        enter();
        await paused;
      }
      return f.readSeen(q);
    });
    await entered;
    const before = [...f.writes];
    let reads = 0;
    await f.tick(() => {
      reads++;
      return Promise.resolve({ ok: true, events: [], next: null });
    });
    expect(reads).toBe(0);
    expect(f.writes).toEqual(before);
    resume();
    await writer;
    f.advance(60_000);
    expect((await f.build(f.readSeen)).generation?.seen[h32(alice)]).toEqual([observed.at, oldest]);
  });

  it("preserves a prior creator and holds the whole account until two clean builds", async () => {
    const f = fixture();
    const first = await f.build(f.readSeen);
    expect(first.generation?.seen[h32(alice)]).toEqual([observed.at, oldest]);
    for (const n of [2, 3, 4]) {
      f.advance(2 * HOUR_MS);
      const { generation } = await f.build(undefined, n);
      expect(generation?.seen[h32(alice)]).toEqual([observed.at, oldest]);
      expect(generation?.disagrees).toBe(n !== 4);
      expect(generation?.days).toEqual(n === 4 ? {} : { [oldest]: n - 2 });
      for (const principal of [alice, bob]) {
        const h = await judgeCreationHistory(f.get, {
          account,
          creator: h32(principal),
          trigger_at: f.now(),
          trigger_sha256: "a".repeat(64),
          scopeSince: 0,
        });
        expect(h.reason).toBe(n !== 4 ? "disagrees" : principal === alice ? "seen" : null);
      }
    }
  });

  it("keeps the earliest instant until the most recent day ages out", async () => {
    const f = fixture();
    const latestDay = oldest + DAY_MS;
    const later = { ...observed, id: "00000000-0000-4000-8000-000000000002", at: latestDay + 300 };
    const read: Read = (q) =>
      q.name === "CreateUser" && q.start === latestDay ? Promise.resolve({ ...empty, events: [later] }) : f.readSeen(q);
    expect((await f.build(read)).generation?.seen[h32(alice)]).toEqual([observed.at, latestDay]);
    f.advance(DAY_MS);
    expect((await f.build(read, 2)).generation?.seen[h32(alice)]).toEqual([observed.at, latestDay]);
    f.advance(DAY_MS);
    expect((await f.build(undefined, 3)).generation?.seen).toEqual({});
  });

  it("lets disagreement and seen membership age out with their day", async () => {
    const f = fixture();
    await f.build(f.readSeen);
    f.advance(2 * HOUR_MS);
    expect((await f.build(undefined, 2)).generation?.disagrees).toBe(true);
    f.advance(DAY_MS);
    const { generation } = await f.build(undefined, 3);
    expect(generation).toMatchObject({ days: {}, disagrees: false, seen: {} });
  });

  it("publishes nothing on a failed slice and retries the same generation after backing off", async () => {
    const f = fixture();
    const first = await f.build();
    f.advance(2 * HOUR_MS);
    const unread = async () => ({ ok: false, reason: "throttled" }) as const;
    for (let n = 1; n <= 3; n++) {
      await f.tick(unread);
      expect(await f.current()).toMatchObject({
        ref: first.ref,
        generation: first.generation,
        pointer: { failures: n, failure: "throttled", build: null },
      });
      expect([...f.store.objects.keys()].some((k) => k.includes(`/generations/${account}/2/`))).toBe(false);
      f.advance(60_000);
    }
    const recovered = await f.build(undefined, 2);
    expect(recovered.pointer?.failures).toBe(0);
  });
});

type Read = Parameters<ReturnType<typeof fixture>["tick"]>[0];
const empty = { ok: true, events: [], next: null } as const;
const isFirst = (q: { start: number; name: string }) => q.start === oldest && q.name === "CreateUser";

function creations(count: number, day: number, from = 0) {
  return Array.from({ length: count }, (_, i) => ({
    id: `00000000-0000-4000-8000-${(from + i).toString(16).padStart(12, "0")}`,
    principal: `arn:aws:iam::${account}:user/creator-${day}-${from + i}`,
    at: day + 1,
  }));
}

it("passes the page token through and retains a creator found on page two", async () => {
  const f = fixture();
  const tokens: (string | null)[] = [];
  const read: Read = (q, token) => {
    if (!isFirst(q)) return Promise.resolve(empty);
    tokens.push(token);
    return Promise.resolve(
      token === null
        ? { ok: true, events: creations(50, oldest), next: "page-two" }
        : { ok: true, events: [{ ...observed, principal: bob }], next: null },
    );
  };
  expect((await f.build(read)).generation?.seen[h32(bob)]).toEqual([observed.at, oldest]);
  expect(tokens).toEqual([null, "page-two"]);
});

it("rejects a page cap, a page with gaps, and a second throttle by name", async () => {
  for (const [failure, response] of [
    ["day too busy", { ...empty, next: "more" }],
    ["unreadable page", { ...empty, gaps: 1 }],
    ["throttled", { ok: false, reason: "throttled" }],
  ] as const) {
    const f = fixture();
    let calls = 0;
    await f.tick(() => {
      calls++;
      return Promise.resolve(response);
    });
    expect((await f.current()).pointer).toMatchObject({ failures: 1, failure, build: null });
    expect(calls).toBe(failure === "day too busy" ? HISTORY_PAGES : failure === "throttled" ? 2 : 1);
  }
});

it("retries one throttle and finishes the generation", async () => {
  const f = fixture();
  let attempts = 0;
  const read: Read = (q) => {
    if (!isFirst(q)) return Promise.resolve(empty);
    return Promise.resolve(++attempts === 1 ? { ok: false, reason: "throttled" } : { ...empty, events: [observed] });
  };
  expect((await f.build(read)).generation?.seen[h32(alice)]).toEqual([observed.at, oldest]);
  expect(attempts).toBe(2);
});

it("records slice and generation size failures and never publishes either", async () => {
  const large = fixture();
  await large.tick(async (q) => ({ ...empty, events: creations(7_000, q.start) }));
  expect(await large.current()).toMatchObject({ generation: null, pointer: { failure: "slice size" } });

  const unique = fixture();
  for (let i = 0; i < 25; i++) {
    await unique.tick(async (q) => (q.name === "CreateUser" ? { ...empty, events: creations(600, q.start) } : empty));
    if ((await unique.current()).pointer?.failures) break;
    unique.advance(60_000);
  }
  expect(await unique.current()).toMatchObject({ generation: null, pointer: { failure: "generation size" } });
});

it("recognises a new omission while already disagreeing and resets an earlier clean streak", async () => {
  const f = fixture();
  const days = [oldest + 3 * DAY_MS, oldest + 4 * DAY_MS, oldest + 5 * DAY_MS];
  const read =
    (omit: number): Read =>
    async (q) =>
      q.name === "CreateUser" && days.slice(omit).includes(q.start)
        ? { ...empty, events: [{ ...observed, at: q.start + 1 }] }
        : empty;
  const [a, b, c] = days as [number, number, number];
  const expected = [
    {},
    { [a]: 0 },
    { [a]: 1 },
    { [a]: 0, [b]: 0 },
    { [a]: 0, [b]: 0, [c]: 0 },
    { [a]: 1, [b]: 1, [c]: 1 },
    {},
  ];
  for (const [index, omitted] of [0, 1, 1, 2, 3, 3, 3].entries()) {
    if (index > 0) f.advance(2 * HOUR_MS);
    const { generation } = await f.build(read(omitted), index + 1);
    expect(generation?.days).toEqual(expected[index]);
  }
});

it("yields before a busy slice on a nearly spent visit, then publishes it", async () => {
  const f = fixture();
  const busy = oldest + 6 * DAY_MS;
  let busyReads = 0;
  const read: Read = (q, token) => {
    if (q.start !== busy || q.name !== "CreateRole") return Promise.resolve(empty);
    busyReads++;
    const page = token === null ? 0 : Number(token);
    return Promise.resolve({
      ...empty,
      events: creations(50, busy, page * 50),
      next: page === 7 ? null : String(page + 1),
    });
  };
  await f.tick(read);
  expect(busyReads).toBe(0);
  expect(await f.current()).toMatchObject({ pointer: { build: { slices: expect.any(Array) }, failures: 0 } });
  const generation = (await f.build(read)).generation;
  expect(busyReads).toBe(8);
  expect(generation?.seen[h32(creations(1, busy, 390)[0]?.principal ?? "")]).toEqual([busy + 1, busy]);
});

it("names a day too busy when the slice cannot finish even with its full budget", async () => {
  const f = fixture();
  await f.tick(() => {
    f.advance(2_000);
    return Promise.resolve({ ...empty, next: "next" });
  });
  expect((await f.current()).pointer).toMatchObject({ build: null, failure: "day too busy", failures: 1 });
});

it("refuses late publication even when nobody has taken over the lease", async () => {
  const f = fixture();
  f.pausePut((key) => {
    if (key.includes("/generations/")) f.advance(4 * HOUR_MS);
    return Promise.resolve();
  });
  for (let i = 0; i < 15; i++) {
    await f.tick();
    if ((await f.current()).pointer?.failure !== null) break;
    f.advance(60_000);
  }
  expect(await f.current()).toMatchObject({ ref: null, pointer: { failure: "build deadline", build: null } });
});

it("fences an expired writer even when its candidate arrives after a competing attempt publishes", async () => {
  const f = fixture();
  let ready: (key: string) => void = () => undefined;
  let release: () => void = () => undefined;
  const entered = new Promise<string>((resolve) => {
    ready = resolve;
  });
  const paused = new Promise<void>((resolve) => {
    release = resolve;
  });
  let candidate: string | undefined;
  f.pausePut(async (key) => {
    if (candidate !== undefined || !key.includes("/generations/")) return;
    candidate = key;
    ready(key);
    await paused;
  });
  let writer: Promise<void> = Promise.resolve();
  for (let i = 0; i < 15; i++) {
    writer = f.tick(f.readSeen);
    if (await Promise.race([entered.then(() => true), writer.then(() => false)])) break;
    f.advance(60_000);
  }
  expect(candidate).toBeDefined();
  f.advance(4 * HOUR_MS);
  await f.tick();
  expect(await f.current()).toMatchObject({ pointer: { failure: "build deadline", failures: 1 } });
  f.advance(60_000);
  const newer = await f.build();
  release();
  await writer;
  expect((await f.current()).ref).toEqual(newer.ref);
  expect(newer.ref && generationKey(account, newer.ref.number, newer.ref.attempt)).not.toBe(candidate);
  expect(candidate && (await f.get(candidate))).not.toBeNull();
});

it.each([1, 10, 50, 100])(
  "builds every account within freshness at %i accounts",
  async (count) => {
    vi.useFakeTimers({ toFake: ["Date", "setTimeout", "clearTimeout"] });
    try {
      const store = new MemoryStore();
      const accounts = Array.from({ length: count }, (_, i) => String(i).padStart(12, "0"));
      const duration: number[] = [];
      const last = new Map<string, { number: number; started: number }>();
      const writes = new Map<string, number>();
      const locked = new Map<string, number>();
      const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
      let measure = false;
      let getCount = 0;
      const noted = (counts: Map<string, number>, account: string) =>
        counts.set(account, (counts.get(account) ?? 0) + 1);
      const put = async <T>(key: string, commit: () => Promise<T>) => {
        const a = accounts.find((id) => key.includes(id));
        if (measure && a !== undefined) noted(writes, a);
        await sleep(50);
        const outcome = await commit();
        if (measure && a !== undefined && outcome === "ok") noted(locked, a);
        return outcome;
      };
      const port: Parameters<typeof sweepCreatorHistory>[0]["store"] = {
        get: async (key) => {
          if (measure) getCount++;
          await sleep(50);
          return store.get(key);
        },
        putIfAbsent: (key, text) => put(key, () => store.putIfAbsent(key, text)),
        putIfMatch: async (key, text, etag) => {
          const outcome = await put(key, () => store.putIfMatch(key, text, etag));
          if (outcome !== "ok" || !text.includes('"build":null')) return outcome;
          const { current } = JSON.parse(text) as Pointer;
          const a = key.split("/").at(-1)?.slice(0, 12) ?? "";
          const previous = last.get(a);
          if (current === null || current.number === previous?.number) return outcome;
          const generation = await store.get(generationKey(a, current.number, current.attempt));
          if (generation === null) throw new Error("No published generation");
          const g = JSON.parse(generation.text) as { started: number; finished: number };
          expect(Date.now() - (previous?.started ?? start)).toBeLessThan(6 * HOUR_MS);
          last.set(a, { number: current.number, started: g.started });
          duration.push(Date.now() - g.started);
          return outcome;
        },
      };
      const busyDay = oldest + 8 * DAY_MS;
      const read: NonNullable<Read> = async (q, token) => {
        await sleep(50);
        if (Number(q.account) % 10 !== 0 || q.name !== "CreateRole" || q.start !== busyDay) return empty;
        const page = token === null ? 0 : Number(token);
        return {
          ...empty,
          events: creations(50, busyDay, page * 50),
          next: page + 1 === HISTORY_PAGES ? null : String(page + 1),
        };
      };
      for (let minute = 0; minute < 26 * 60; minute++) {
        measure = minute >= 120;
        const now = start + minute * 60_000 + 2_000;
        vi.setSystemTime(now);
        const wake = sweepCreatorHistory({
          store: port,
          accounts,
          scopeSince: 0,
          read,
          now: Date.now,
          sleep,
          deadline: now + 38_000,
        });
        await vi.runAllTimersAsync();
        await wake;
      }
      expect(last.size).toBe(count);
      for (const row of last.values()) {
        expect(row.number).toBeGreaterThan(1);
        expect(Date.now() - row.started).toBeLessThan(6 * HOUR_MS);
      }
      const mean = (xs: Map<string, number>) => [...xs.values()].reduce((a, n) => a + n, 0) / count;
      const maxWrites = Math.max(...writes.values());
      expect(maxWrites).toBeLessThan(200);
      const cost = (30 * (mean(writes) * 0.005 + (getCount / count) * 0.0004)) / 1000;
      process.stderr.write(`history ${count} accounts: build ${(Math.min(...duration) / 60_000).toFixed(2)}–${(Math.max(...duration) / 60_000).toFixed(2)} min, ${mean(writes).toFixed(1)}/${maxWrites} mean/max PUTs, ${mean(locked).toFixed(1)}/${Math.max(...locked.values())} mean/max locked versions per account per day, $${cost.toFixed(3)} requests per account per month, ${HISTORY_PAGES * 50} creations per kind per day
`);
    } finally {
      vi.useRealTimers();
    }
  },
  180_000,
);
