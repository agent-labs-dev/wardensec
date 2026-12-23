import { describe, expect, it, vi } from "vitest";
import { LIVE_POLL_JS } from "./live-poll.js";

describe("live polling on a page with multiple panels", () => {
  it("shares one read, preserves each reader's validator, slows quiet polls and revalidates on foreground", async () => {
    let now = 0;
    let visible: () => void = () => {
      throw new Error("missing foreground listener");
    };
    const doc = {
      hidden: false,
      addEventListener: (_: string, f: () => void) => {
        visible = f;
      },
    };
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(new Response('{"live":true}', { headers: { etag: '"a"' } }))
      .mockResolvedValueOnce(new Response(null, { status: 304 }))
      .mockResolvedValueOnce(new Response(null, { status: 403 }));
    const poll = new Function("document", "Date", "fetch", `${LIVE_POLL_JS}return document.wardenPollLive;`)(
      doc,
      { now: () => now },
      fetch,
    ) as (url: string, opts: { headers: Record<string, string> }) => Promise<Response>;
    const get = (tag?: string) => poll("/live.json", { headers: tag ? { "if-none-match": tag } : {} });
    const [shell, plan] = await Promise.all([get(), get()]);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(await shell.json()).toEqual(await plan.json());
    now = 2001;
    expect((await get('"a"')).status).toBe(304);
    now += 2500;
    expect((await get()).status).toBe(200);
    expect(fetch).toHaveBeenCalledTimes(2);
    visible();
    expect((await get('"a"')).status).toBe(403);
    expect((await get()).status).toBe(403);
    expect(fetch).toHaveBeenCalledTimes(3);
  });
});
