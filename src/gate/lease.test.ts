import { describe, expect, it } from "vitest";
import { MemoryGateStore } from "./__fixtures__/gate-store.js";
import {
  JOURNAL_PREFIX,
  journalKey,
  LEASE_PREFIX,
  leaseKey,
  newest,
  QUEUED_PREFIX,
  queuedKey,
  rungDuring,
  runOf,
  takeBootstrapLease,
  takeLease,
  takeNext,
} from "./lease.js";

// (item 2): one reconcile at a time over write-once keys; a ring behind a held lease is queued, never dropped; a lease
// whose holder died is free after the head's 15 minute timeout and a minute for clock skew.

const T0 = Date.parse("2027-04-04T00:00:00Z");
function setup() {
  let t = T0;
  const now = () => t;
  const store = new MemoryGateStore(now);
  return { store, now, advance: (ms: number) => (t += ms) };
}

describe("keys", () => {
  it("list newest first and read back to their run", () => {
    expect(leaseKey(1)).toBe("gate/lease/9999999998.json");
    expect(journalKey(12)).toBe("gate/reconcile/9999999987.json");
    expect(queuedKey(3)).toBe("gate/queued/9999999996.json");
    expect(leaseKey(2) < leaseKey(1)).toBe(true);
    expect(runOf(LEASE_PREFIX, leaseKey(41))).toBe(41);
    expect(runOf(LEASE_PREFIX, "gate/lease/x.json")).toBeNull();
    expect(runOf(JOURNAL_PREFIX, leaseKey(41))).toBeNull();
    expect(() => leaseKey(0)).toThrow();
  });

  it("finds the newest run from one listed key", async () => {
    const { store } = setup();
    expect(await newest(store, LEASE_PREFIX)).toBeNull();
    for (const k of [1, 2, 3]) await store.putIfAbsent(leaseKey(k), new Uint8Array());
    expect((await newest(store, LEASE_PREFIX))?.k).toBe(3);
  });
});

describe("taking the lease", () => {
  it("takes run 1 on an empty prefix, with IfNoneMatch", async () => {
    const { store, now } = setup();
    expect(await takeLease(store, now)).toEqual({ held: true, k: 1 });
    expect(store.keys(LEASE_PREFIX)).toEqual([leaseKey(1)]);
  });

  it("queues a second caller while the first holds it, and a third ring is the same ring", async () => {
    const { store, now } = setup();
    await takeLease(store, now);
    expect(await takeLease(store, now)).toEqual({ held: false, k: 1, queued: "put" });
    expect(await takeLease(store, now)).toEqual({ held: false, k: 1, queued: "exists" });
    expect(store.keys(QUEUED_PREFIX)).toEqual([queuedKey(1)]);
    expect(await rungDuring(store, 1)).toBe(true);
  });

  it("is free once the holder's journal is written, and the next caller takes run k+1", async () => {
    const { store, now } = setup();
    await takeLease(store, now);
    await store.putIfAbsent(journalKey(1), new TextEncoder().encode("{}"));
    expect(await takeLease(store, now)).toEqual({ held: true, k: 2 });
  });

  it("is free 16 minutes after a holder that never wrote its journal, and not a moment before", async () => {
    const { store, now, advance } = setup();
    await takeLease(store, now);
    // A caller whose clock runs ahead finds the lease held while the holder can still be running.
    advance(15 * 60_000);
    expect((await takeLease(store, now)).held).toBe(false);
    advance(60_000 - 1);
    expect((await takeLease(store, now)).held).toBe(false);
    advance(1);
    expect(await takeLease(store, now)).toEqual({ held: true, k: 2 });
  });

  it("does not let a holder's clock shorten its lease: S3's later time stands", async () => {
    const { store, now, advance } = setup();
    // A lease body claiming to be an hour old, written now.
    const body = { v: 1, k: 1, taken_ms: T0 - 3_600_000 };
    await store.putIfAbsent(leaseKey(1), new TextEncoder().encode(JSON.stringify(body)));
    advance(60_000);
    expect((await takeLease(store, now)).held).toBe(false);
  });

  it("lets two callers racing for run k+1 hold it once: the loser is queued on it", async () => {
    const { store, now } = setup();
    let raced = false;
    store.beforePut = async (key) => {
      if (raced || key !== leaseKey(1)) return;
      raced = true;
      store.beforePut = null;
      expect(await takeLease(store, now)).toEqual({ held: true, k: 1 });
    };
    expect(await takeLease(store, now)).toEqual({ held: false, k: 1, queued: "put" });
  });

  it("catches a ring that lands as the holder releases: the ringer takes the lease itself", async () => {
    const { store, now } = setup();
    await takeLease(store, now);
    // The holder writes its journal between the ringer's queue and its look.
    store.beforePut = async (key) => {
      if (key === queuedKey(1)) {
        store.beforePut = null;
        await store.putIfAbsent(journalKey(1), new TextEncoder().encode("{}"));
      }
    };
    expect(await takeLease(store, now)).toEqual({ held: true, k: 2 });
  });

  it("hands a queued ring to the holder as run k+1, unless another caller took it first", async () => {
    const { store, now } = setup();
    await takeLease(store, now);
    expect(await takeNext(store, 1, now)).toBe(true);
    expect(await takeNext(store, 1, now)).toBe(false);
  });
});

describe("the bootstrap lease", () => {
  it("admits one writer across concurrent calls, then allows the next writer after release or timeout", async () => {
    const { store, now, advance } = setup();
    const contenders = await Promise.all([takeBootstrapLease(store, now), takeBootstrapLease(store, now)]);
    expect(contenders.filter((x) => x.release !== null)).toHaveLength(1);
    expect((await takeBootstrapLease(store, now)).release).toBeNull();
    await contenders.find((x) => x.release !== null)?.release?.();
    expect((await takeBootstrapLease(store, now)).release).toBeInstanceOf(Function);
    const { until } = await takeBootstrapLease(store, now);
    if (until === null) throw new Error("no lease expiry");
    expect(until - now()).toBe(900_000 + 330_000 + 300_000);
    advance(until - now() - 1);
    expect((await takeBootstrapLease(store, now)).release).toBeNull();
    advance(1);
    expect((await takeBootstrapLease(store, now)).release).toBeInstanceOf(Function);
  });
});
