import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { ProxyRefusedError } from "../../awslite/http.js";
import { type Clock, type FakeLeaseApi, LANE, type Queues, type Store, world } from "../../lane/__fixtures__/worker.js";
import { LANE_STARTUP_MS } from "../../lane/pace.js";
import { RECEIVE_FAULT_CLASSES } from "../../lane/receipt.js";
import { runLane } from "../../lane/run.js";
import { authenticEvent } from "./authentic.js";
import {
  bodiesKeyOf,
  CURSOR_KEY,
  entryOf,
  INDEX_SEQ_MAX,
  type IndexEntry,
  indexHolds,
  indexKey,
  LANE_RECEIVE_FAULT_CLASSES,
  LaneIds,
  laneReceiveFaults,
  minuteName,
  minuteOfIndexKey,
  parseIndex,
  readBodies,
  readCursor,
  readIndex,
  readLaneEnvelopes,
  readLaneFault,
  serialiseBodies,
  serialiseIndex,
  serialiseSuppressed,
  writeCursor,
  writeIndex,
} from "./event-index.js";
import { envelope, MemoryLane, MemoryStore } from "./testing.js";

// acceptance: the verifier's event index and LANE_SUPPRESSED's comparison.

const A = "111122223333";
const T0 = Date.parse("2026-10-22T10:03:00Z");
const id = (n: number): string => `0a1b2c3d-4e5f-4a6b-8c7d-${n.toString(16).padStart(12, "0")}`;

function event(n: number, over: Record<string, unknown> = {}): { body: string; entry: IndexEntry } {
  const body = JSON.stringify(envelope({}, { eventID: id(n), ...over }));
  const r = authenticEvent(body, { accounts: new Set([A]) });
  if (!r.ok) throw new Error(r.reason);
  return { body, entry: entryOf(r.event) };
}

describe("the verifier's event index", () => {
  it("keeps one canonical object per minute under the verifier's own prefix", async () => {
    const store = new MemoryStore();
    const [e1, e2] = [event(2), event(1)];
    const key = await writeIndex(store, T0 + 17_000, [e1.entry, e2.entry, e1.entry]);
    expect(key).toBe("defend/intake/index/2026/10/22/10/03-00.json");
    const text = store.objects.get(key as string)?.text as string;
    expect(canon(JSON.parse(text))).toBe(text);
    const parsed = parseIndex(text);
    expect(parsed?.minute).toBe("2026-10-22T10:03Z");
    // De-duplicated by account and id, sorted.
    expect(parsed?.events.map((e) => e.event_id)).toEqual([id(1), id(2)]);
    expect(parsed?.events[0]).toEqual(e2.entry);
    // Same minute, same entries: one text.
    expect(serialiseIndex(T0, [e2.entry, e1.entry])).toBe(text);
  });

  it("never overwrites: a second write in the minute takes the next number, and runs out loudly", async () => {
    const store = new MemoryStore();
    expect(await writeIndex(store, T0, [event(1).entry])).toBe(indexKey(T0, 0));
    expect(await writeIndex(store, T0 + 59_000, [event(2).entry])).toBe(indexKey(T0, 1));
    for (let s = 2; s < INDEX_SEQ_MAX; s++) await writeIndex(store, T0, [event(s + 10).entry]);
    expect(await writeIndex(store, T0, [event(99).entry])).toBeNull();
    const failing = new MemoryStore();
    failing.failPut = () => true;
    expect(await writeIndex(failing, T0, [event(1).entry])).toBeNull();
  });

  it("reads back exactly what it wrote, and refuses anything else as unread", async () => {
    const store = new MemoryStore();
    await writeIndex(store, T0, [event(1).entry]);
    await writeIndex(store, T0 + 60_000, [event(2).entry]);
    await writeIndex(store, T0 + 120_000, [event(3).entry]);
    const r = await readIndex(store, T0, T0 + 60_000);
    expect(r.complete && [...r.entries.keys()]).toEqual([`${A}:${id(1)}`, `${A}:${id(2)}`]);
    // A key outside the minute shape is ignored; an object in the shape's place that is not the index is unread.
    store.objects.set("defend/intake/index/2026/10/22/10/03-00.json.bak", {
      text: "x",
      etag: "z",
    });
    expect((await readIndex(store, T0, T0)).complete).toBe(true);
    store.objects.set(indexKey(T0, 5), { text: '{"v":1}', etag: "z" });
    expect(await readIndex(store, T0, T0)).toEqual({ complete: false, why: "unparsed" });
    // An object whose minute is not its key's.
    const other = new MemoryStore();
    other.objects.set(indexKey(T0, 0), { text: serialiseIndex(T0 + 60_000, [event(1).entry]), etag: "z" });
    expect((await readIndex(other, T0, T0)).complete).toBe(false);
    other.failList = true;
    expect(await readIndex(other, T0, T0)).toEqual({ complete: false, why: "list_failed" });
  });

  it("distinguishes missing checkpoints and empty listings from failed reads", async () => {
    const store = new MemoryStore();
    expect(await readCursor(store)).toBeNull();
    expect(await readLaneFault(store)).toBeNull();
    expect(await readBodies(store, T0, T0)).toEqual({ complete: true, bodies: [] });
    const { entry, body } = event(1);
    const key = indexKey(T0, 0);
    await store.putIfAbsent(key, serialiseIndex(T0, [entry]));
    await store.putIfAbsent(String(bodiesKeyOf(key)), serialiseBodies(T0, [body]));
    store.failGet = true;
    expect(await readCursor(store)).toBe("unread");
    expect(await readLaneFault(store)).toBe("unread");
    for (const read of [readIndex, readBodies]) {
      store.failList = false;
      expect(await read(store, T0, T0)).toEqual({ complete: false, why: "get_failed" });
      store.failList = true;
      expect(await read(store, T0, T0)).toEqual({ complete: false, why: "list_failed" });
    }
  });

  it("parses strictly: an extra field, a bad hash or a duplicate key is not an index object", () => {
    const good = serialiseIndex(T0, [event(1).entry]);
    expect(parseIndex(good)).not.toBeNull();
    expect(parseIndex(good.replace('"v":1', '"v":1,"x":1'))).toBeNull();
    expect(parseIndex(good.replace(/"sha256":"[0-9a-f]{64}"/, '"sha256":"00"'))).toBeNull();
    expect(parseIndex(good.replace('"v":1', '"v":1,"v":1'))).toBeNull();
    expect(parseIndex(good.replace('"region":"us-east-1"', '"region":"us-east-1","more":"x"'))).toBeNull();
  });

  it("answers whether it holds an event, with the same hash, for the step's now-eligibility", async () => {
    const store = new MemoryStore();
    const e = event(1).entry;
    await writeIndex(store, T0, [e]);
    expect(await indexHolds(store, e, T0, T0)).toBe("held");
    expect(await indexHolds(store, { ...e, sha256: "f".repeat(64) }, T0, T0)).toBe("different");
    expect(await indexHolds(store, { account: A, event_id: id(9) }, T0, T0)).toBe("absent");
    store.failList = true;
    expect(await indexHolds(store, e, T0, T0)).toBe("unread");
  });

  it("names a key's minute only for its own exact shape", () => {
    expect(minuteOfIndexKey(indexKey(T0, 3))).toBe(T0);
    expect(minuteOfIndexKey(indexKey(T0, 3).replace("/03-", "/3-"))).toBeNull();
    expect(minuteOfIndexKey("defend/intake/index/2026/02/30/10/03-00.json")).toBeNull();
    expect(minuteName(T0 + 59_999)).toBe("2026-10-22T10:03Z");
  });

  it("keeps its cursor by compare-and-swap", async () => {
    const store = new MemoryStore();
    expect(await readCursor(store)).toBeNull();
    expect(await writeCursor(store, null, T0)).toBe(true);
    const c = await readCursor(store);
    expect(c !== null && c !== "unread" && c.checked_through_ms).toBe(T0);
    if (c === null || c === "unread") return;
    expect(await writeCursor(store, c, T0 + 60_000)).toBe(true);
    // A stale cursor loses: another run moved it.
    expect(await writeCursor(store, c, T0 + 120_000)).toBe(false);
    store.objects.set(CURSOR_KEY, { text: '{"v":2,"checked_through":"x"}', etag: "q" });
    expect(await readCursor(store)).toBe("unread");
  });
});

describe("LANE_SUPPRESSED's comparison", () => {
  it("finds the indexed event the lane never kept, and only that one", async () => {
    const lane = new MemoryLane();
    const [e1, e2, e3] = [event(1), event(2), event(3)];
    lane.putEvents(T0 + 30_000, [e1.body]);
    lane.putEvents(T0 + 90_000, [e3.body], 1);
    const ids = new LaneIds();
    expect(await ids.refresh(lane, T0 - 300_000, T0 + 600_000)).toBe(true);
    expect(ids.missing([e1.entry, e2.entry, e3.entry]).map((e) => e.event_id)).toEqual([id(2)]);
  });

  it("counts an event the lane rejected (by the body's hash) as reached", async () => {
    const lane = new MemoryLane();
    const e = event(4);
    lane.putRejects(T0 + 30_000, [e.body]);
    const ids = new LaneIds();
    expect(await ids.refresh(lane, T0 - 300_000, T0 + 600_000)).toBe(true);
    expect(ids.missing([e.entry])).toEqual([]);
    // A different body with the same id is not the same delivery.
    const forged = event(4, { eventName: "CreateUser" });
    expect(ids.missing([forged.entry])).toHaveLength(1);
  });

  it("reads each lane object once while the process is warm, and forgets what is older than the window", async () => {
    const lane = new MemoryLane();
    lane.putEvents(T0, [event(1).body]);
    const ids = new LaneIds();
    await ids.refresh(lane, T0 - 60_000, T0 + 60_000);
    await ids.refresh(lane, T0 - 60_000, T0 + 120_000);
    expect(lane.gets).toBe(1);
    await ids.refresh(lane, T0 + 60_000, T0 + 180_000);
    expect(ids.size).toBe(0);
  });

  it("vouches for nothing when a lane object cannot be read", async () => {
    const lane = new MemoryLane();
    lane.putEvents(T0, [event(1).body]);
    lane.failGet = true;
    expect(await new LaneIds().refresh(lane, T0 - 60_000, T0 + 60_000)).toBe(false);
    // Keys outside the drain's shape are not lane objects.
    const other = new MemoryLane();
    other.objects.set("events/2026/10/22/10/x.ndjson.gz", new Uint8Array([1]));
    expect(await new LaneIds().refresh(other, T0 - 60_000, T0 + 60_000)).toBe(true);
  });

  it("refuses corrupt compressed events for both live use and suppression checks", async () => {
    const lane = new MemoryLane();
    const key = lane.putEvents(T0, [event(1).body]);
    lane.objects.set(key, new Uint8Array([1]));
    expect(await readLaneEnvelopes(lane, T0, T0)).toEqual({ complete: false });
    expect(await new LaneIds().refresh(lane, T0, T0)).toBe(false);
  });

  it("records what was suppressed with closed fields only", () => {
    const text = serialiseSuppressed(T0, T0 + 60_000, [event(2).entry, event(1).entry]);
    const v = JSON.parse(text);
    expect(v.code).toBe("LANE_SUPPRESSED");
    expect([v.from, v.through]).toEqual(["2026-10-22T10:03Z", "2026-10-22T10:04Z"]);
    expect(v.events.map((e: IndexEntry) => e.event_id)).toEqual([id(1), id(2)]);
    expect(Object.keys(v.events[0]).sort()).toEqual(
      ["account", "event_id", "event_name", "event_source", "event_time", "ok", "region", "sha256"].sort(),
    );
  });
});

describe("the lane's receive-fault classes", () => {
  it("are the drain's closed list, restated here because the verifier imports nothing of the lane", () => {
    expect([...LANE_RECEIVE_FAULT_CLASSES]).toEqual([...RECEIVE_FAULT_CLASSES]);
  });

  it("reports lane receive faults on time after a pod stops with its long polls open and restarts", async () => {
    type Shared = { api: FakeLeaseApi; store: Store; clock: Clock };
    const refused = () =>
      new ProxyRefusedError("sqs.us-east-1.amazonaws.com", 403, "EGRESS_ADDRESS_REFUSED", undefined);
    async function untilFaultShows(stopAt?: number): Promise<number | null> {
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
        const reader = {
          list: (prefix: string) => Promise.resolve([...w.store.objects.keys()].filter((k) => k.startsWith(prefix))),
          get: (key: string) => Promise.resolve(w.store.objects.get(key) as Uint8Array),
        };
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
          beforeCycle: async () => {
            cycle++;
            if (shownAfterMs === null && (await laneReceiveFaults(reader, w.clock.now)) !== null)
              shownAfterMs = w.clock.now - started;
          },
        });
        expect(open).toBe(stops ? 4 : 0);
      }
      return shownAfterMs;
    }
    expect(await untilFaultShows()).toBe(LANE_STARTUP_MS + 15_000);
    expect(await untilFaultShows(24)).toBe(LANE_STARTUP_MS + 15_250);
  });
});

it("reads only selected companion objects and refuses an incomplete mutation scan", async () => {
  const store = new MemoryStore();
  const matching = event(1, { eventName: "AddRoleToInstanceProfile" });
  const unrelated = event(2);
  const good = indexKey(T0, 0),
    other = indexKey(T0, 1);
  await store.putIfAbsent(good, serialiseIndex(T0, [matching.entry]));
  await store.putIfAbsent(other, serialiseIndex(T0, [unrelated.entry]));
  await store.putIfAbsent(String(bodiesKeyOf(good)), serialiseBodies(T0, [matching.body, unrelated.body]));
  await store.putIfAbsent(
    String(bodiesKeyOf(other)),
    serialiseBodies(T0, []).replace('"complete":true', '"complete":false'),
  );
  const locations = new Map<string, string>();
  const selection = { locations, keep: (r: IndexEntry) => r.event_name === "AddRoleToInstanceProfile" };
  const index = await readIndex(store, T0, T0, selection);
  expect(index.complete && [...index.entries.values()]).toEqual([matching.entry]);
  expect([...locations.values()]).toEqual([good]);
  const keys = new Set([String(bodiesKeyOf(good))]);
  expect(await readBodies(store, T0, T0, (b) => b === matching.body, keys)).toEqual({
    complete: true,
    bodies: [matching.body],
  });
  expect(await readBodies(store, T0, T0)).toEqual({ complete: false, why: "partial" });
  expect(await readIndex(store, T0, T0, { ...selection, maxObjects: 1 })).toEqual({ complete: false, why: "partial" });
  expect(await readIndex(store, T0, T0, { ...selection, maxEntries: 0 })).toEqual({ complete: false, why: "partial" });
});
