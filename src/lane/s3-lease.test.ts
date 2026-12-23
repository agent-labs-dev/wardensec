import { describe, expect, it } from "vitest";
import { FakeS3 } from "./__fixtures__/fake-s3.js";
import { holderIdentity, LaneLease, LEASE_DURATION_S } from "./lease.js";
import { RUN_LEASE_DURATION_S, s3LeaseApi, s3LeaseKey, takeRunLease } from "./s3-lease.js";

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
    w.clock.now += 5 * 60_000;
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
