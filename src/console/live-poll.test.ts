import { afterEach, describe, expect, it, vi } from "vitest";
import { LIVE_POLL_JS } from "./live-poll.js";

const TICK = 2500;
const WINDOW = 300_000;

// The page's shared reader over a clock the test moves and answers the test gives.
function reader(answer: (init: RequestInit) => Response | Promise<Response>) {
  const clock = { now: 0 };
  let changed: () => void = () => {
    throw new Error("missing foreground listener");
  };
  const doc = {
    hidden: false,
    addEventListener: (_: string, f: () => void) => {
      changed = f;
    },
  };
  const fetch = vi.fn(async (_url: string, init: { headers: Record<string, string> }) => await answer(init));
  const poll = new Function("document", "Date", "fetch", `${LIVE_POLL_JS}return document.wardenPollLive;`)(
    doc,
    { now: () => clock.now },
    fetch,
  ) as (url: string, opts: { headers: Record<string, string> }) => Promise<Response>;
  const get = (tag?: string) => poll("/live.json", { headers: tag ? { "if-none-match": tag } : {} });
  return {
    clock,
    fetch,
    get,
    hideAndShow: () => {
      doc.hidden = true;
      changed();
      doc.hidden = false;
      changed();
    },
    // Asks on the shell's tick until `end`, as an open page does, and gives the time of each request that went out.
    run: async (end: number) => {
      const asked: number[] = [];
      for (; clock.now < end; clock.now += TICK) {
        const before = fetch.mock.calls.length;
        await get().catch(() => undefined);
        if (fetch.mock.calls.length > before) asked.push(clock.now);
      }
      return asked;
    },
  };
}

const refused = (headers: Record<string, string> = {}) => new Response(null, { status: 403, headers });
const live = (tag?: string) => new Response('{"live":true}', { headers: tag ? { etag: tag } : {} });

describe("live polling on a page with multiple panels", () => {
  afterEach(() => vi.useRealTimers());

  it("ends a request that hangs, its body included, and asks again afterwards", async () => {
    vi.useFakeTimers();
    const untilAborted = (init: RequestInit) =>
      new Promise<never>((_, reject) => {
        init.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      });
    const slowBody = (init: RequestInit) =>
      ({ status: 200, ok: true, headers: new Headers(), json: () => untilAborted(init) }) as unknown as Response;
    for (const hang of [untilAborted, slowBody]) {
      let hung = true;
      const { clock, fetch, get } = reader((init) => (hung ? hang(init) : live('"a"')));
      const ended = vi.fn();
      get().catch(ended);
      await vi.advanceTimersByTimeAsync(9_999);
      expect(ended).not.toHaveBeenCalled();
      await vi.advanceTimersByTimeAsync(1);
      expect(ended).toHaveBeenCalledTimes(1);
      hung = false;
      clock.now += 60_000;
      expect((await get()).status).toBe(200);
      expect(fetch).toHaveBeenCalledTimes(2);
    }
  });

  it("shares one read, preserves each reader's validator, slows quiet polls and revalidates on foreground", async () => {
    const answers = [live('"a"'), new Response(null, { status: 304 }), refused()];
    const { clock, fetch, get, hideAndShow } = reader(() => answers.shift() as Response);
    const [shell, plan] = await Promise.all([get(), get()]);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(await shell.json()).toEqual(await plan.json());
    clock.now = 2001;
    expect((await get('"a"')).status).toBe(304);
    clock.now += 2500;
    expect((await get()).status).toBe(200);
    expect(fetch).toHaveBeenCalledTimes(2);
    hideAndShow();
    expect((await get('"a"')).status).toBe(403);
    expect((await get()).status).toBe(403);
    expect(fetch).toHaveBeenCalledTimes(3);
  });

  it("asks less and less often while it is refused, down to once a minute", async () => {
    const { run, get, fetch } = reader(() => refused());
    const asked = await run(WINDOW);
    expect(asked.length).toBeLessThan(15);
    const gaps = asked.slice(1).map((at, i) => at - (asked[i] as number));
    expect(gaps).toEqual([...gaps].sort((a, b) => a - b));
    expect(gaps.at(-1)).toBe(60_000);
    // Every panel still learns that the page is refused, without a request of its own.
    const before = fetch.mock.calls.length;
    expect((await get()).status).toBe(403);
    expect(fetch).toHaveBeenCalledTimes(before);
  });

  it("waits as long as Retry-After asks, and never on a value it cannot read", async () => {
    const waits = async (value: string) => (await reader(() => refused({ "retry-after": value })).run(WINDOW))[1];
    expect(await waits("45")).toBe(45_000);
    expect(await waits("86400")).toBe(60_000);
    for (const unread of ["Thu, 24 Dec 2026 10:00:00 GMT", "-5", "soon"])
      expect(await waits(unread), unread).toBe(5000);
  });

  it("returns to two seconds on the first answer that carries a validator", async () => {
    let blocked = true;
    let version = 0;
    const { clock, run } = reader(() => (blocked ? refused() : live(`"${++version}"`)));
    await run(WINDOW);
    blocked = false;
    const [first = 0, ...rest] = await run(clock.now + WINDOW);
    expect(rest.slice(0, 4)).toEqual([1, 2, 3, 4].map((n) => first + n * TICK));
  });

  it("slows to ten seconds when a good answer carries no validator", async () => {
    const asked = await reader(() => live()).run(WINDOW);
    expect(asked.length).toBeGreaterThan(28);
    expect(asked.length).toBeLessThan(36);
  });

  it("does not let a change of tabs cut a refusal short", async () => {
    const { clock, fetch, get, hideAndShow } = reader(() => refused({ "retry-after": "45" }));
    await get();
    for (clock.now = TICK; clock.now < 45_000; clock.now += TICK) {
      hideAndShow();
      expect((await get()).status).toBe(403);
    }
    expect(fetch).toHaveBeenCalledTimes(1);
    await get();
    expect(fetch).toHaveBeenCalledTimes(2);
  });

  it("backs off when the request itself fails, tells every reader so, and keeps the validator for the next try", async () => {
    let down = false;
    const { clock, fetch, get, run } = reader(() => {
      if (down) throw new TypeError("Failed to fetch");
      return fetch.mock.calls.length === 1 ? live('"a"') : new Response(null, { status: 304 });
    });
    expect((await get()).status).toBe(200);
    down = true;
    clock.now = TICK;
    const asked = await run(WINDOW);
    expect(asked.length).toBeLessThan(15);
    const before = fetch.mock.calls.length;
    await expect(get()).rejects.toThrow("Failed to fetch");
    expect(fetch).toHaveBeenCalledTimes(before);
    down = false;
    clock.now += 60_000;
    expect((await get('"a"')).status).toBe(304);
    expect(fetch.mock.lastCall?.[1].headers["if-none-match"]).toBe('"a"');
  });
});
