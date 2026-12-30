import { describe, expect, it, vi } from "vitest";
import { FakeS3 } from "./__fixtures__/fake-s3.js";
import { holderIdentity, LaneLease, LEASE_DURATION_S } from "./lease.js";
import {
  MAX_CLOCK_SKEW_MS,
  RUN_LEASE_DURATION_S,
  RUN_LEASE_MARGIN_MS,
  RUN_LEASE_RENEW_MS,
  type RunLeaseHeartbeat,
  type S3LeaseApi,
  s3LeaseApi,
  s3LeaseKey,
  takeRunLease,
} from "./s3-lease.js";

// One object of the state bucket stands in for the Kubernetes Lease on ECS. S3's conditional writes decide every
// race: of two writers working from one read exactly one lands, a holder that lost the lease cannot write over its
// successor, a reply lost on the way back does not cost the holder its lease, and an expired run lease is taken over.

const BUCKET = "wardensec-state-111122223333-abc123";

function world() {
  const clock = { now: Date.UTC(2026, 10, 19, 12) };
  const s3 = new FakeS3(clock);
  const api = (name: "lane" | "scanner") => s3LeaseApi({ s3, bucket: BUCKET, instanceId: "abc123", name });
  const holder = (name: "lane" | "scanner") => s3.holderAt(s3LeaseKey("abc123", name));
  return { clock, s3, api, holder };
}

const A = holderIdentity("lane-a", "000000aa");
const B = holderIdentity("lane-b", "000000bb");

describe("the lane's lease in S3", () => {
  it("lives at the install's own lease key", () => {
    expect(s3LeaseKey("abc123", "lane")).toBe("wardensec/abc123/leases/lane");
    expect(() => s3LeaseKey("../x", "lane")).toThrow();
  });

  it("two contenders at once: exactly one holds it", async () => {
    const w = world();
    const read = () => w.clock.now;
    const a = new LaneLease({ api: w.api("lane"), identity: A, clock: read });
    const b = new LaneLease({ api: w.api("lane"), identity: B, clock: read });
    const [ga, gb] = await Promise.all([a.tryAcquire(), b.tryAcquire()]);
    expect([ga, gb].filter(Boolean)).toHaveLength(1);
    expect(w.holder("lane")).toBe(ga ? A : B);
    // The loser keeps watching; it never wins while the holder renews.
    const [holder, other] = ga ? [a, b] : [b, a];
    for (let i = 0; i < 10; i++) {
      w.clock.now += 20_000;
      expect(await holder.renew()).toBe(true);
      expect(await other.tryAcquire()).toBe(false);
    }
  });

  it("is taken over only after it went unrenewed for a whole duration, and names the last cycle", async () => {
    const w = world();
    const read = () => w.clock.now;
    const a = new LaneLease({ api: w.api("lane"), identity: A, clock: read });
    const b = new LaneLease({ api: w.api("lane"), identity: B, clock: read });
    expect(await a.tryAcquire()).toBe(true);
    expect(await a.renew("20261119T120000Z-0000beef")).toBe(true);
    expect(await b.tryAcquire()).toBe(false);
    w.clock.now += LEASE_DURATION_S * 1000 - 1;
    expect(await b.tryAcquire()).toBe(false);
    w.clock.now += 1;
    expect(await b.tryAcquire()).toBe(true);
    expect(b.previousCycle).toBe("20261119T120000Z-0000beef");
    expect(w.holder("lane")).toBe(B);
  });

  it("a stale holder whose clock says it still holds cannot write over its successor", async () => {
    const w = world();
    const slow = { now: w.clock.now };
    const a = new LaneLease({ api: w.api("lane"), identity: A, clock: () => slow.now });
    const b = new LaneLease({ api: w.api("lane"), identity: B, clock: () => w.clock.now });
    expect(await a.tryAcquire()).toBe(true);
    expect(await b.tryAcquire()).toBe(false);
    w.clock.now += LEASE_DURATION_S * 1000;
    expect(await b.tryAcquire()).toBe(true);
    // A was paused and its clock barely moved: it believes it holds, and tries to renew on the ETag it last wrote.
    expect(a.held).toBe(true);
    const puts = w.s3.puts;
    expect(await a.renew()).toBe(false);
    expect(a.lost).toBe("taken");
    expect(w.s3.puts).toBe(puts);
    // Its release is refused too: the lease still names the successor.
    await a.release();
    expect(w.holder("lane")).toBe(B);
    expect(b.held).toBe(true);
  });

  it("a renewal whose reply was lost does not cost the holder its lease", async () => {
    const w = world();
    const read = () => w.clock.now;
    const a = new LaneLease({ api: w.api("lane"), identity: A, clock: read });
    const b = new LaneLease({ api: w.api("lane"), identity: B, clock: read });
    expect(await a.tryAcquire()).toBe(true);
    w.clock.now += 20_000;
    w.s3.loseNextReply = true;
    // The write landed, the reply did not: still held inside the safety margin.
    expect(await a.renew()).toBe(true);
    w.clock.now += 20_000;
    // The next renewal sends the old ETag, finds its own name on the object and renews over it.
    expect(await a.renew()).toBe(true);
    expect(a.lost).toBeNull();
    expect(await b.tryAcquire()).toBe(false);
    w.clock.now += 20_000;
    expect(await a.renew()).toBe(true);
    expect(w.holder("lane")).toBe(A);
  });

  it("a create whose reply was lost is held at the next try", async () => {
    const w = world();
    const a = new LaneLease({ api: w.api("lane"), identity: A, clock: () => w.clock.now });
    w.s3.loseNextReply = true;
    expect(await a.tryAcquire()).toBe(false);
    expect(await a.tryAcquire()).toBe(true);
    expect(w.holder("lane")).toBe(A);
  });

  it("refuses a lease object off its shape, and an unreadable bucket is no lease", async () => {
    const w = world();
    w.s3.objects.set(s3LeaseKey("abc123", "lane"), { body: Buffer.from("{}"), etag: '"x"', modified: 0 });
    await expect(w.api("lane").get()).rejects.toThrow("lease read failed");
    const a = new LaneLease({ api: w.api("lane"), identity: A, clock: () => w.clock.now });
    expect(await a.tryAcquire()).toBe(false);
    w.s3.objects.clear();
    w.s3.readFails = true;
    expect(await a.tryAcquire()).toBe(false);
  });
});

describe("the scanner's run lease", () => {
  const S1 = holderIdentity("scan-1", "00000001");
  const S2 = holderIdentity("scan-2", "00000002");

  it("one run at a time: a second task finds it held and does not run", async () => {
    const w = world();
    const read = () => w.clock.now;
    const [one, two] = await Promise.all([
      takeRunLease(w.api("scanner"), S1, read),
      takeRunLease(w.api("scanner"), S2, read),
    ]);
    expect([one.status, two.status].sort()).toEqual(["busy", "held"]);
    w.clock.now += 119_000;
    expect((await takeRunLease(w.api("scanner"), holderIdentity("scan-3", "00000003"), read)).status).toBe("busy");
  });

  it("a finished run gives it up, and the next scheduled run takes it at once", async () => {
    const w = world();
    const read = () => w.clock.now;
    const one = await takeRunLease(w.api("scanner"), S1, read);
    if (one.status !== "held") throw new Error("not held");
    await one.release();
    expect(w.holder("scanner")).toBeNull();
    expect((await takeRunLease(w.api("scanner"), S2, read)).status).toBe("held");
  });

  it("a run that never gave it up is taken over once it ran out by S3's clock, and cannot clear its successor", async () => {
    const w = world();
    const read = () => w.clock.now;
    const one = await takeRunLease(w.api("scanner"), S1, read);
    if (one.status !== "held") throw new Error("not held");
    expect(await one.stillHeld()).toBe(true);
    w.s3.readFails = true;
    expect(await one.stillHeld()).toBe(false);
    w.s3.readFails = false;
    w.clock.now += RUN_LEASE_DURATION_S * 1000 - 1;
    expect((await takeRunLease(w.api("scanner"), S2, read)).status).toBe("busy");
    w.clock.now += 1;
    expect(await one.stillHeld()).toBe(false);
    const two = await takeRunLease(w.api("scanner"), S2, read);
    expect(await one.stillHeld()).toBe(false);
    expect(two.status).toBe("held");
    await one.release();
    expect(w.holder("scanner")).toBe(S2);
  });

  it("a holder clock far ahead keeps it at most one more duration", async () => {
    const w = world();
    const ahead = { now: w.clock.now + 365 * 86_400_000 };
    expect((await takeRunLease(w.api("scanner"), S1, () => ahead.now)).status).toBe("held");
    w.clock.now += 2 * RUN_LEASE_DURATION_S * 1000;
    expect((await takeRunLease(w.api("scanner"), S2, () => w.clock.now)).status).toBe("held");
  });

  it("a take whose reply was lost is held when the lease names this run, and unread when nothing can be read", async () => {
    const w = world();
    w.s3.loseNextReply = true;
    const one = await takeRunLease(w.api("scanner"), S1, () => w.clock.now);
    expect(one.status).toBe("held");
    expect(w.holder("scanner")).toBe(S1);
    const v = world();
    v.s3.readFails = true;
    expect((await takeRunLease(v.api("scanner"), S2, () => v.clock.now)).status).toBe("unread");
  });
});

describe("the scanner's run lease while the run lasts", () => {
  const S1 = holderIdentity("scan-1", "00000001");
  const S2 = holderIdentity("scan-2", "00000002");
  const KEY = s3LeaseKey("abc123", "scanner");
  const settle = async () => {
    for (let i = 0; i < 20; i++) await Promise.resolve();
  };

  /** The first run, held with timers the test drives: `pass` moves the clock and fires each one as it falls due. */
  async function running(api?: (real: S3LeaseApi) => S3LeaseApi, skew = 0) {
    const w = world();
    // The wall clock can be set; the timers and the monotonic clock follow the world's own time.
    const wall = { skew };
    const read = () => w.clock.now + wall.skew;
    type Timer = { every: number | null; fire: () => void; next: number };
    const timers = new Set<Timer>();
    const start = (ms: number, fire: () => void, every: number | null) => {
      const timer = { every, fire, next: w.clock.now + ms };
      timers.add(timer);
      return () => void timers.delete(timer);
    };
    const onLost = vi.fn();
    const onUnreleased = vi.fn();
    const heartbeat: RunLeaseHeartbeat = {
      every: (ms, beat) => start(ms, beat, ms),
      after: (ms, expire) => start(ms, expire, null),
      monotonic: () => w.clock.now,
      onLost,
      onUnreleased,
    };
    const real = w.api("scanner");
    const lease = await takeRunLease(api?.(real) ?? real, S1, read, undefined, heartbeat);
    if (lease.status !== "held") throw new Error("not held");
    const pass = async (seconds: number) => {
      const end = w.clock.now + seconds * 1000;
      for (;;) {
        const due = [...timers].filter((t) => t.next <= end).sort((a, b) => a.next - b.next)[0];
        if (due === undefined) break;
        w.clock.now = Math.max(w.clock.now, due.next);
        if (due.every === null) timers.delete(due);
        else due.next = w.clock.now + due.every;
        due.fire();
        await settle();
      }
      w.clock.now = end;
    };
    const rival = async (skew = 0) => (await takeRunLease(w.api("scanner"), S2, () => w.clock.now + skew)).status;
    const beat = () => [...timers].find((t) => t.every !== null)?.fire();
    return { ...w, wall, lease, onLost, onUnreleased, pass, rival, beat, ticking: () => timers.size > 0 };
  }

  /** A run whose renewals go through `mode`: they land, fail, or never answer. */
  async function controlled() {
    const mode: { now: "lands" | "fails" | "hangs" } = { now: "lands" };
    const late: (() => void)[] = [];
    const w = await running((real) => ({
      ...real,
      replace: (spec, rv, wanted) => {
        if (mode.now === "fails") return Promise.reject(new Error("unreachable"));
        if (mode.now === "lands") return real.replace(spec, rv, wanted);
        return new Promise((resolve) => late.push(() => resolve(real.replace(spec, rv, wanted))));
      },
    }));
    return { ...w, mode, late };
  }

  const taken = (s3: FakeS3) => {
    const held = s3.objects.get(KEY);
    if (held === undefined) throw new Error("no lease");
    s3.objects.set(KEY, { ...held, body: Buffer.from(held.body.toString("utf8").replace(S1, S2)), etag: '"rival"' });
  };

  it("renews every 40 seconds, so a rival stays busy for as long as the run lasts", async () => {
    const w = await running();
    expect([RUN_LEASE_DURATION_S, RUN_LEASE_RENEW_MS]).toEqual([120, 40_000]);
    await w.pass(39);
    expect(w.s3.puts).toBe(1);
    await w.pass(1);
    expect(w.s3.puts).toBe(2);
    for (let i = 0; i < 30; i++) {
      await w.pass(120);
      expect(await w.lease.stillHeld()).toBe(true);
      expect(await w.rival()).toBe("busy");
    }
    expect(w.onLost).not.toHaveBeenCalled();
  });

  it("keeps when it was taken and its number of holders across renewals", async () => {
    const w = await running();
    const body = () => w.s3.objects.get(KEY)?.body.toString("utf8") ?? "";
    const taken = body();
    const renewed = (at: number) => `"renew_time":"${new Date(at).toISOString()}"`;
    const start = renewed(w.clock.now);
    expect(taken).toContain(start);
    await w.pass(40);
    expect(body()).toBe(taken.replace(start, renewed(w.clock.now)));
  });

  it("is free 120 seconds after a killed run's last renewal, and not before", async () => {
    const w = await running();
    await w.pass(80);
    // Killed: no further beat and no release.
    w.clock.now += 119_000;
    expect(await w.rival()).toBe("busy");
    w.clock.now += 2_000;
    expect(await w.rival()).toBe("held");
  });

  it.each([-299_000, 21_000, 82_000, 299_000])(
    "is taken by S3's time alone when the next run's clock is %i ms off",
    async (skew) => {
      const w = await running();
      // One renewal failed to come: the last landed 119 seconds ago.
      w.clock.now += 119_000;
      expect(await w.rival(skew)).toBe("busy");
      expect(w.holder("scanner")).toBe(S1);
      w.clock.now += 1_000;
      expect(await w.rival(skew)).toBe("held");
    },
  );

  it("is not taken early by a clock far ahead when S3's answer carries no time, and is free in the end", async () => {
    const w = await running();
    w.s3.dated = false;
    w.clock.now += 39_000;
    expect(await w.rival(299_000)).toBe("busy");
    w.clock.now += 81_000 + MAX_CLOCK_SKEW_MS;
    expect(await w.rival()).toBe("held");
  });

  it.each([
    ["90 seconds", 90_000],
    ["as far as S3 lets it be", MAX_CLOCK_SKEW_MS],
  ])("is not taken from a holder %s behind when S3 does not say when it was written", async (_what, behind) => {
    const w = await running(undefined, -behind);
    w.s3.modifiedSent = false;
    // 30 seconds on, the holder still counts on its lease.
    w.clock.now += 30_000;
    expect(await w.lease.stillHeld()).toBe(true);
    expect(await w.rival()).toBe("busy");
    // Neither time from S3, and the next run's clock as far ahead as it can be.
    w.s3.dated = false;
    expect(await w.rival(MAX_CLOCK_SKEW_MS)).toBe("busy");
    w.s3.dated = true;
    w.clock.now += 89_000;
    expect(await w.rival()).toBe("busy");
    // It is still free in the end.
    w.clock.now += 1_000 + MAX_CLOCK_SKEW_MS;
    expect(await w.rival()).toBe("held");
  });

  /** A first take whose write lands at once and whose answer comes `ms` later, after `meanwhile`. */
  async function slowTake(ms: number, meanwhile?: (w: ReturnType<typeof world>) => Promise<void>) {
    const w = world();
    const put = w.s3.putObjectIfAbsent.bind(w.s3);
    vi.spyOn(w.s3, "putObjectIfAbsent").mockImplementationOnce((...a) => {
      const landed = put(...a);
      w.clock.now += ms;
      return Promise.resolve(meanwhile?.(w)).then(async () => await landed) as typeof landed;
    });
    const heartbeat = {
      every: vi.fn(() => () => undefined),
      after: vi.fn(() => () => undefined),
      monotonic: () => w.clock.now,
      onLost: vi.fn(),
      onUnreleased: vi.fn(),
    };
    const take = await takeRunLease(w.api("scanner"), S1, () => w.clock.now, undefined, heartbeat);
    return { ...w, heartbeat, take };
  }

  it("is never held when S3's answer comes 121 seconds late and another run took it meanwhile", async () => {
    const w = await slowTake(121_000, async (v) => {
      expect((await takeRunLease(v.api("scanner"), S2, () => v.clock.now)).status).toBe("held");
    });
    expect(w.take).toEqual({ status: "busy" });
    expect(w.holder("scanner")).toBe(S2);
    expect(w.heartbeat.every).not.toHaveBeenCalled();
    expect(w.heartbeat.after).not.toHaveBeenCalled();
    expect(w.heartbeat.onLost).not.toHaveBeenCalled();
  });

  it.each([100_000, 121_000])("is given back, not held, when S3's answer comes %i ms late", async (ms) => {
    const w = await slowTake(ms);
    expect(w.take).toEqual({ status: "unread" });
    expect(w.holder("scanner")).toBeNull();
    expect(w.heartbeat.every).not.toHaveBeenCalled();
    expect(w.heartbeat.after).not.toHaveBeenCalled();
    expect(w.heartbeat.onUnreleased).not.toHaveBeenCalled();
  });

  it("is held for what is left of it when S3's answer comes just in time", async () => {
    const w = await slowTake(99_000);
    expect(w.take.status).toBe("held");
    expect(w.heartbeat.after.mock.calls).toEqual([[1_000, expect.any(Function)]]);
  });

  it("does not renew without a heartbeat", async () => {
    const w = world();
    const one = await takeRunLease(w.api("scanner"), S1, () => w.clock.now);
    expect(one.status).toBe("held");
    expect(w.s3.puts).toBe(1);
  });

  it("reads as held during a renewal, and right after one when S3's clock runs ahead", async () => {
    let gate: Promise<void> | null = null;
    let open: () => void = () => undefined;
    const w = await running((real) => ({
      ...real,
      replace: async (spec, rv) => {
        const landed = await real.replace(spec, rv);
        await gate;
        return landed;
      },
    }));
    gate = new Promise((resolve) => {
      open = resolve;
    });
    const beat = w.pass(40);
    await settle();
    // The renewal has moved the version on; its reply has not come back.
    const asked = w.lease.stillHeld();
    open();
    gate = null;
    await beat;
    expect(await asked).toBe(true);
    const held = w.s3.objects.get(KEY);
    if (held === undefined) throw new Error("no lease");
    held.modified = w.clock.now + 900;
    expect(await w.lease.stillHeld()).toBe(true);
  });

  it("outlives a failed beat when the next lands", async () => {
    const w = await controlled();
    w.mode.now = "fails";
    await w.pass(40);
    w.mode.now = "lands";
    await w.pass(100);
    expect(w.onLost).not.toHaveBeenCalled();
    expect(await w.lease.stillHeld()).toBe(true);
    expect(await w.rival()).toBe("busy");
  });

  it.each(["fails", "hangs"] as const)(
    "is lost once, 20 seconds before a rival can take it, when every renewal %s",
    async (mode) => {
      const w = await controlled();
      await w.pass(40);
      w.mode.now = mode;
      // Confirmed at 40 seconds: the lease lapses at 160 and is given up for lost at 140.
      await w.pass(99);
      expect(w.onLost).not.toHaveBeenCalled();
      await w.pass(1);
      expect(w.onLost).toHaveBeenCalledTimes(1);
      expect(w.ticking()).toBe(false);
      w.clock.now += RUN_LEASE_MARGIN_MS - 1;
      expect(await w.rival()).toBe("busy");
      w.clock.now += 1;
      expect(await w.rival()).toBe("held");
    },
  );

  it("counts from when the last good renewal was sent, not from when its reply came", async () => {
    const w = await controlled();
    w.mode.now = "hangs";
    await w.pass(55);
    w.mode.now = "fails";
    w.late[0]?.();
    await settle();
    await w.pass(84);
    expect(w.onLost).not.toHaveBeenCalled();
    await w.pass(1);
    expect(w.onLost).toHaveBeenCalledTimes(1);
  });

  it("stays lost when a renewal in flight lands afterwards", async () => {
    const w = await controlled();
    w.mode.now = "hangs";
    await w.pass(100);
    expect(w.onLost).toHaveBeenCalledTimes(1);
    w.late[0]?.();
    await settle();
    expect(w.ticking()).toBe(false);
    expect(await w.lease.stillHeld()).toBe(false);
    await w.pass(400);
    expect(w.onLost).toHaveBeenCalledTimes(1);
  });

  it.each([-3_600_000, 3_600_000])("keeps its deadline when the wall clock is set %i ms off", async (skew) => {
    const w = await controlled();
    w.wall.skew = skew;
    w.mode.now = "fails";
    await w.pass(99);
    expect(w.onLost).not.toHaveBeenCalled();
    await w.pass(1);
    expect(w.onLost).toHaveBeenCalledTimes(1);
  });

  it("reads as held when a renewal landed but its reply and the read-back were both lost", async () => {
    const w = await running();
    w.s3.loseNextReply = true;
    w.s3.readFails = true;
    await w.pass(40);
    w.s3.readFails = false;
    expect(w.s3.puts).toBe(2);
    expect(await w.lease.stillHeld()).toBe(true);
    await w.lease.release();
    expect(w.holder("scanner")).toBeNull();
  });

  it.each([-60_000, 0, 60_000])(
    "dates a renewal read back later by when it was sent, with the wall clock %i ms off",
    async (skew) => {
      const w = await controlled();
      w.wall.skew = skew;
      // The renewal at 40 seconds lands; its reply and the read-back are lost. The one at 80 fails and reads it back.
      w.s3.loseNextReply = true;
      w.s3.readFails = true;
      await w.pass(40);
      w.s3.readFails = false;
      w.mode.now = "fails";
      await w.pass(55);
      expect(await w.lease.stillHeld()).toBe(true);
      await w.pass(44);
      expect(w.onLost).not.toHaveBeenCalled();
      // At 140, 20 seconds before the lapse of what was written at 40.
      await w.pass(1);
      expect(w.onLost).toHaveBeenCalledTimes(1);
      expect(await w.rival()).toBe("busy");
    },
  );

  it("does not write a second time when the lease was lost while a renewal read it back", async () => {
    const w = await running();
    w.s3.loseNextReply = true;
    w.s3.readFails = true;
    await w.pass(40);
    w.s3.readFails = false;
    let answer: () => void = () => undefined;
    const read = w.s3.getObject.bind(w.s3);
    vi.spyOn(w.s3, "getObject").mockImplementationOnce(async (...a) => {
      await new Promise<void>((resolve) => {
        answer = resolve;
      });
      return read(...a);
    });
    // The renewal at 80 conflicts with the one that landed at 40, and its read-back takes until after the loss.
    await w.pass(60);
    expect(w.onLost).toHaveBeenCalledTimes(1);
    const puts = w.s3.puts;
    answer();
    await settle();
    expect(w.s3.puts).toBe(puts);
  });

  it("does not write a second time once its time is up, though the timer has not fired yet", async () => {
    const w = await running();
    w.s3.loseNextReply = true;
    w.s3.readFails = true;
    await w.pass(40);
    w.s3.readFails = false;
    let answer: () => void = () => undefined;
    const read = w.s3.getObject.bind(w.s3);
    vi.spyOn(w.s3, "getObject").mockImplementationOnce(async (...a) => {
      await new Promise<void>((resolve) => {
        answer = resolve;
      });
      return read(...a);
    });
    await w.pass(40);
    const puts = w.s3.puts;
    // The process stalls past the 100 seconds, and the reply is handled before the timer.
    w.clock.now += 30_000;
    answer();
    await settle();
    expect(w.s3.puts).toBe(puts);
  });

  it("dates a renewal that lands after an earlier one was read back by when it was sent", async () => {
    let land: () => Promise<unknown> = () => Promise.reject(new Error("nothing sent"));
    let mode: "lands" | "late" | "fails" = "lands";
    const w = await running((real) => ({
      ...real,
      replace: (spec, rv, wanted) => {
        if (mode === "lands") return real.replace(spec, rv, wanted);
        if (mode === "late") land = () => real.replace(spec, rv, wanted);
        return Promise.reject(new Error("no answer"));
      },
    }));
    // The one sent at 40 seconds lands unseen. The one at 80 gets no answer, and S3 still shows the one from 40.
    w.s3.loseNextReply = true;
    w.s3.readFails = true;
    await w.pass(40);
    w.s3.readFails = false;
    mode = "late";
    await w.pass(45);
    mode = "fails";
    await land();
    expect(await w.lease.stillHeld()).toBe(true);
    await w.pass(94);
    expect(w.onLost).not.toHaveBeenCalled();
    // At 180, 20 seconds before the lapse of what was written at 80.
    await w.pass(1);
    expect(w.onLost).toHaveBeenCalledTimes(1);
  });

  it("is lost after a stall longer than the lease, and renews nothing", async () => {
    const w = await running();
    // The event loop was stopped for ten minutes; every timer fires late.
    w.clock.now += 600_000;
    await w.pass(0);
    expect(w.onLost).toHaveBeenCalledTimes(1);
    expect(w.s3.puts).toBe(1);
    expect(await w.rival()).toBe("held");
  });

  it("says how long is left before the lapse: the margin in time, and less after a stall", async () => {
    const w = await running();
    w.s3.readFails = true;
    vi.spyOn(w.s3, "putObjectIfMatch").mockRejectedValue(new Error("unreachable"));
    await w.pass(100);
    expect(w.onLost.mock.calls).toEqual([[RUN_LEASE_MARGIN_MS]]);
    const v = await running();
    v.clock.now += 130_000;
    await v.pass(0);
    expect(v.onLost.mock.calls).toEqual([[-10_000]]);
  });

  it("is lost as soon as a check reads another holder, or no lease, and not when the check cannot read", async () => {
    for (const change of [taken, (s3: FakeS3) => void s3.objects.clear()]) {
      const w = await running();
      w.s3.readFails = true;
      expect(await w.lease.stillHeld()).toBe(false);
      expect(w.onLost).not.toHaveBeenCalled();
      w.s3.readFails = false;
      expect(await w.lease.stillHeld()).toBe(true);
      change(w.s3);
      expect(await w.lease.stillHeld()).toBe(false);
      expect(w.onLost).toHaveBeenCalledTimes(1);
      expect(w.ticking()).toBe(false);
      const puts = w.s3.puts;
      await w.lease.release();
      expect(w.s3.puts).toBe(puts);
    }
  });

  it("is lost at the next beat when another run took it, and never clears that run", async () => {
    const w = await running();
    await w.pass(39);
    taken(w.s3);
    await w.pass(1);
    expect(w.onLost).toHaveBeenCalledTimes(1);
    await w.pass(200);
    expect(w.onLost).toHaveBeenCalledTimes(1);
    const puts = w.s3.puts;
    await w.lease.release();
    expect(w.s3.puts).toBe(puts);
    expect(w.holder("scanner")).toBe(S2);
  });

  it("is given up at once after a renewal that landed without its reply", async () => {
    const w = await running();
    w.s3.loseNextReply = true;
    w.s3.readFails = true;
    await w.pass(40);
    w.s3.readFails = false;
    // The run still holds the version before that renewal, so its release conflicts first.
    const reads = w.s3.reads.length;
    await w.lease.release();
    expect(w.s3.reads.length).toBe(reads + 1);
    expect(w.holder("scanner")).toBeNull();
    expect(await w.rival()).toBe("held");
    expect(w.onUnreleased).not.toHaveBeenCalled();
  });

  it("leaves a successor's lease alone when its release conflicts", async () => {
    const w = await running();
    taken(w.s3);
    const puts = w.s3.puts;
    await w.lease.release();
    expect(w.s3.puts).toBe(puts);
    expect(w.holder("scanner")).toBe(S2);
    expect(w.onUnreleased).not.toHaveBeenCalled();
  });

  it("says when it could not be given up, and not when only the reply was lost", async () => {
    const w = await controlled();
    w.mode.now = "fails";
    await w.lease.release();
    expect(w.onUnreleased.mock.calls).toEqual([[new Error("unreachable")]]);
    expect(w.holder("scanner")).toBe(S1);
    const unread = await controlled();
    unread.mode.now = "fails";
    unread.s3.readFails = true;
    await unread.lease.release();
    expect(unread.onUnreleased).toHaveBeenCalledTimes(1);
    const v = await running();
    v.s3.loseNextReply = true;
    await v.lease.release();
    expect(v.holder("scanner")).toBeNull();
    expect(v.onUnreleased).not.toHaveBeenCalled();
  });

  it("reads back a renewal whose reply was lost and holds that version", async () => {
    const w = await running();
    w.s3.loseNextReply = true;
    await w.pass(40);
    expect(w.s3.puts).toBe(2);
    expect(await w.lease.stillHeld()).toBe(true);
    // The read-back renewal counts: 119 seconds later the lease is still this run's.
    await w.pass(39);
    w.clock.now += 80_000;
    expect(w.onLost).not.toHaveBeenCalled();
    expect(await w.rival()).toBe("busy");
    await w.lease.release();
    expect(w.holder("scanner")).toBeNull();
  });

  it("is given up while a renewal gets no answer, and that renewal changes nothing when it comes later", async () => {
    const w = await controlled();
    w.mode.now = "hangs";
    await w.pass(40);
    expect(w.late).toHaveLength(1);
    w.mode.now = "lands";
    void w.lease.release();
    await settle();
    expect(w.holder("scanner")).toBeNull();
    expect(await w.rival()).toBe("held");
    const puts = w.s3.puts;
    w.late[0]?.();
    await settle();
    expect(w.s3.puts).toBe(puts);
    expect(w.holder("scanner")).toBe(S2);
    expect(w.onLost).not.toHaveBeenCalled();
    expect(w.onUnreleased).not.toHaveBeenCalled();
  });

  it("is given up over a renewal that landed and whose answer has not come", async () => {
    const w = await running();
    const put = w.s3.putObjectIfMatch.bind(w.s3);
    vi.spyOn(w.s3, "putObjectIfMatch").mockImplementationOnce(async (...a) => {
      await put(...a);
      return new Promise<never>(() => undefined);
    });
    await w.pass(40);
    expect(w.s3.puts).toBe(2);
    void w.lease.release();
    await settle();
    expect(w.holder("scanner")).toBeNull();
    expect(w.onUnreleased).not.toHaveBeenCalled();
  });

  it("a release that races a renewal wins, no renewal follows it, and a second one does nothing", async () => {
    let gate: Promise<void> | null = null;
    let open: () => void = () => undefined;
    const w = await running((real) => ({
      ...real,
      replace: async (spec, rv) => {
        await gate;
        return real.replace(spec, rv);
      },
    }));
    gate = new Promise((resolve) => {
      open = resolve;
    });
    const beat = w.pass(40);
    await settle();
    const released = w.lease.release();
    expect(w.ticking()).toBe(false);
    await settle();
    expect(w.holder("scanner")).toBe(S1);
    open();
    gate = null;
    await Promise.all([beat, released]);
    expect(w.holder("scanner")).toBeNull();
    const puts = w.s3.puts;
    await w.pass(400);
    await w.lease.release();
    expect(w.s3.puts).toBe(puts);
    expect(await w.lease.stillHeld()).toBe(false);
    expect(w.onLost).not.toHaveBeenCalled();
  });

  it("refuses a lease whose lapse is off its shape", async () => {
    for (const lapse of [0, 1.5, "120", 3901, null]) {
      const w = await running();
      const held = w.s3.objects.get(KEY);
      if (held === undefined) throw new Error("no lease");
      const body = { ...JSON.parse(held.body.toString("utf8")), lapse_s: lapse };
      w.s3.objects.set(KEY, { ...held, body: Buffer.from(JSON.stringify(body)) });
      expect(await w.rival()).toBe("unread");
    }
  });
});
