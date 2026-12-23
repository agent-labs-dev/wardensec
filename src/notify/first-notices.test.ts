import { describe, expect, it, vi } from "vitest";
import { sendMail } from "../witness/courier/run.js";
import {
  closeFirstNotices,
  FIRST_NOTICE_WINDOW_MS,
  type FirstNoticeStore,
  firstNoticeCloser,
  holdFirstNotice,
  replayFirstNotices,
} from "./first-notices.js";

const notice = { subject: "Full scan finished", message: "One critical finding." };
const owner = "owner@example.test";

function world() {
  let state: Awaited<ReturnType<FirstNoticeStore["read"]>> = null;
  let version = 0;
  let now = 100;
  let fail: "attempted" | "sent" | null = null;
  const store: FirstNoticeStore = {
    read: () => Promise.resolve(structuredClone(state)),
    write(batch, etag) {
      if ((state?.etag ?? null) !== etag || (fail && batch.entries.some((entry) => entry.status === fail)))
        return Promise.reject(new Error("checkpoint failed"));
      state = { batch: structuredClone(batch), etag: String(++version) };
      return Promise.resolve(state.etag);
    },
    erase(etag) {
      if (state?.etag !== etag) return Promise.reject(new Error("erase raced"));
      state = null;
      return Promise.resolve();
    },
  };
  const publish = vi.fn((): Promise<"accepted"> => Promise.resolve("accepted"));
  const tick = {
    store,
    now: () => now,
    eligible: () => Promise.resolve([owner]),
    gate: { packs: [], canaries: [] },
    publish,
  };
  return {
    store,
    tick,
    publish,
    advance: (ms: number) => {
      now += ms;
    },
    fail: (next: typeof fail) => {
      fail = next;
    },
  };
}

describe("the first-scan Notice outbox", () => {
  it("closes a held batch on its own deadline while the publisher remains open", async () => {
    vi.useFakeTimers();
    try {
      const w = world();
      await holdFirstNotice(w.store, notice, 100);
      const close = firstNoticeCloser(w.store, (error) => {
        throw error;
      });
      close.arm(100);
      await vi.advanceTimersByTimeAsync(99);
      close.arm(100);
      expect((await w.store.read())?.batch.closed).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      expect((await w.store.read())?.batch.closed).toBe(true);
      await close.close();
    } finally {
      vi.useRealTimers();
    }
  });
  it("does not publish an original when the pending route's store refuses the body", async () => {
    const publish = vi.fn(() => Promise.resolve());
    const draft = { subject: notice.subject, lines: [notice.message] };
    const outcome = await sendMail(draft, "run", null, {
      frame: (mail) => mail,
      gate: (mail) => ({ ok: true, mail }),
      hold: () => Promise.reject(new Error("store unavailable")),
      publish,
    });
    expect(outcome).toMatchObject({ outcome: "failed", attempts: 0, reason: "confirmation_pending" });
    expect(publish).not.toHaveBeenCalled();
  });

  it("sends nothing when its durable reservation fails", async () => {
    const w = world();
    await holdFirstNotice(w.store, notice, w.tick.now());
    w.fail("attempted");
    await expect(replayFirstNotices(w.tick)).rejects.toThrow("checkpoint failed");
    expect(w.publish).not.toHaveBeenCalled();
    expect((await w.store.read())?.batch.entries).toMatchObject([{ status: "held", notice }]);
  });

  it("keeps the body and never republishes after SNS accepts but its checkpoint fails", async () => {
    const w = world();
    await holdFirstNotice(w.store, notice, w.tick.now());
    await closeFirstNotices(w.store);
    w.fail("sent");
    await expect(replayFirstNotices(w.tick)).rejects.toThrow("checkpoint failed");
    expect(w.publish).toHaveBeenCalledExactlyOnceWith({ ...notice, subject: "Late: Full scan finished" });
    expect((await w.store.read())?.batch.entries).toMatchObject([
      { status: "attempted", notice, endpoints: [expect.stringMatching(/^[a-f0-9]{64}$/)] },
    ]);
    w.fail(null);
    w.advance(300_000);
    await expect(replayFirstNotices(w.tick)).rejects.toThrow("FIRST_NOTICE_SEND_UNCERTAIN");
    expect(w.publish).toHaveBeenCalledTimes(1);
    expect((await w.store.read())?.batch.entries[0]).toHaveProperty("notice", notice);
  });

  it("retains an uncertain provider attempt without trying it again", async () => {
    const w = world();
    await holdFirstNotice(w.store, notice, w.tick.now());
    w.publish.mockRejectedValueOnce(new Error("response lost"));
    await expect(replayFirstNotices(w.tick)).rejects.toThrow("response lost");
    expect((await w.store.read())?.batch.entries).toMatchObject([{ status: "attempted", notice }]);
    await expect(replayFirstNotices(w.tick)).rejects.toThrow("FIRST_NOTICE_SEND_UNCERTAIN");
    expect(w.publish).toHaveBeenCalledTimes(1);
  });

  it("limits the retained count and individual body length", async () => {
    const w = world();
    await expect(holdFirstNotice(w.store, { ...notice, message: "a".repeat(4097) }, w.tick.now())).rejects.toThrow();
    for (let n = 0; n < 16; n++)
      await holdFirstNotice(w.store, { ...notice, subject: `Scan summary ${n}` }, w.tick.now());
    await expect(holdFirstNotice(w.store, notice, w.tick.now())).rejects.toThrow("FIRST_NOTICE_RETAIN_REFUSED");
    expect((await w.store.read())?.batch.entries).toHaveLength(16);
  });

  it("removes confirmed batches and expires unresolved ones without sending them", async () => {
    const w = world();
    await holdFirstNotice(w.store, notice, w.tick.now());
    await closeFirstNotices(w.store);
    await replayFirstNotices(w.tick);
    expect(await w.store.read()).toBeNull();
    expect(w.publish).toHaveBeenCalledTimes(1);
    await holdFirstNotice(w.store, notice, w.tick.now());
    w.advance(FIRST_NOTICE_WINDOW_MS);
    await expect(replayFirstNotices(w.tick)).rejects.toThrow("FIRST_NOTICE_EXPIRED_UNVERIFIED");
    expect(await w.store.read()).toBeNull();
    expect(w.publish).toHaveBeenCalledTimes(1);
  });

  it("closes the window from the hub's creation, even if the first scan finished later", async () => {
    const w = world();
    w.advance(300_000);
    await holdFirstNotice(w.store, notice, w.tick.now(), 100);
    w.advance(FIRST_NOTICE_WINDOW_MS - 300_000);
    await expect(replayFirstNotices(w.tick)).rejects.toThrow("FIRST_NOTICE_EXPIRED_UNVERIFIED");
    expect(w.publish).not.toHaveBeenCalled();
  });

  it("checks the recipient again for each retained Notice", async () => {
    const w = world();
    await holdFirstNotice(w.store, notice, w.tick.now());
    await holdFirstNotice(w.store, { ...notice, subject: "Daily report" }, w.tick.now());
    const eligible = vi.fn().mockResolvedValueOnce([owner]).mockResolvedValueOnce([]);
    await replayFirstNotices({ ...w.tick, eligible });
    expect(w.publish).toHaveBeenCalledTimes(1);
    expect((await w.store.read())?.batch.entries).toMatchObject([
      { status: "sent" },
      { status: "held", notice: { subject: "Daily report" } },
    ]);
  });
});
