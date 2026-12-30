import { describe, expect, it, vi } from "vitest";
import { stateKeys } from "../model/index.js";
import { attackedEstate, LIVE_INSTANCE } from "../run/__fixtures__/live-runs.js";
import { snapshotBytes } from "../run/live-snapshot-store.js";
import { BUCKET, fakeBucket, silentLog } from "../state/__fixtures__/fakes.js";
import { JSON_WRITE_VERSION_BYTES } from "../state/conditional-json.js";
import { StateStore } from "../state/s3.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { readLive } from "./live-read.js";
import { codeOnlyChat, liveSourceOf, snapshotTrip, stateLiveSource } from "./live-source.js";
import {
  ChatAnswer,
  LIVE_SNAPSHOT_READ_MAX_BYTES,
  type LiveSnapshot,
  readSnapshot,
  sentenceText,
} from "./model/cases.js";

// the production live source over the state bucket's live/snapshot.json (written by the scanner), and the code-only
// chat over it. Fixture runs through the production stages write the bucket the source reads.

async function fixture(agents = false, around?: Parameters<typeof attackedEstate>[0]) {
  const { estate, attacked } = await attackedEstate({ agents, ...around });
  const state = new StateStore({
    s3: estate.bucket.client,
    bucket: BUCKET,
    instance_id: LIVE_INSTANCE,
    log: silentLog,
  });
  // The console command's own builder (command.ts), over the state store.
  const source = liveSourceOf(state);
  const log = { warn: () => undefined } as never;
  return { estate, attacked, state, source, deps: { live: source, log } as never };
}

describe("the console's live source", () => {
  it("publishes cases and finishes the run with a stalled blast cache", async () => {
    let heldAt = 0;
    const held = vi.spyOn(StateStore.prototype, "putBlastSweep").mockImplementation(() => {
      heldAt = performance.now();
      return new Promise(() => undefined);
    });
    try {
      let elapsed = Infinity;
      const { attacked, state, source } = await fixture(false, {
        around: (stages) => ({
          ...stages,
          cases: async (ctx, artifacts) => {
            const result = await stages.cases(ctx, artifacts);
            elapsed = performance.now() - heldAt;
            return result;
          },
        }),
      });
      expect(elapsed).toBeLessThan(2000);
      expect(held).toHaveBeenCalled();
      expect(attacked.state).not.toMatch(/FAILED/);
      expect((await source.snapshot())?.cases.length).toBeGreaterThan(0);
      expect(await state.getPost(attacked.run_id)).toBeTruthy();
    } finally {
      held.mockRestore();
    }
  });
  it("reads the snapshot the run wrote, fails closed on one the seam refuses, and is none before any", async () => {
    const { estate, attacked, source, deps } = await fixture();
    expect(stateKeys.liveSnapshot(LIVE_INSTANCE)).toBe("wardensec/wardensec/live/snapshot.json");
    const read = await readLive({ deps });
    expect(read.kind).toBe("ok");
    expect(read.kind === "ok" ? read.snap.version : "").toBe(`${attacked.run_id}.code`);
    const v1 = await source.version();
    expect(v1).toMatch(/^[A-Za-z0-9._-]{1,64}$/);

    const key = stateKeys.liveSnapshot(LIVE_INSTANCE);
    const good = estate.bucket.objects.get(key) as Uint8Array;
    estate.bucket.objects.set(key, new TextEncoder().encode("{not json"));
    expect((await readLive({ deps })).kind).toBe("unread");
    const forged = { ...(JSON.parse(Buffer.from(good).toString("utf8")) as object), note: "safe" };
    estate.bucket.objects.set(key, new TextEncoder().encode(JSON.stringify(forged)));
    expect((await readLive({ deps })).kind).toBe("unread");
    estate.bucket.objects.delete(key);
    expect((await readLive({ deps })).kind).toBe("none");
    expect(await source.version()).toBe("none");
  }, 60_000);

  // `added` is what the store itself appends to the bytes a writer hands it.
  it.each([
    ["a run's snapshot", JSON_WRITE_VERSION_BYTES, (s: StateStore, b: Uint8Array) => s.putLiveSnapshotBytes(b)],
    [
      "a merged snapshot",
      0,
      async (s: StateStore, b: Uint8Array) => {
        const ifMatch = (await s.headEtag(s.liveSnapshotKey())) ?? "";
        await s.putBytesConditional(s.liveSnapshotKey(), b, "application/json", { ifMatch });
      },
    ],
  ])(
    "lands %s at the size it reads to, and keeps the one before when the next is a byte over",
    async (_n, added, put) => {
      const bucket = fakeBucket();
      const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: LIVE_INSTANCE, log: silentLog });
      const source = liveSourceOf(state);
      const key = state.liveSnapshotKey();
      const wall = Date.parse("2026-01-01T00:00:00Z");
      const first = await new DemoScenario("suspected", { wall: () => wall }).snapshot();
      await state.putLiveSnapshotBytes(snapshotBytes({ ...first, version: "before" }));
      expect((await source.snapshot())?.version).toBe("before");

      const sized = (version: string, bytes: number) => {
        const body = snapshotBytes({ ...first, version });
        return Buffer.concat([body, Buffer.alloc(bytes - added - body.length, " ")]);
      };
      await put(state, sized("whole", LIVE_SNAPSHOT_READ_MAX_BYTES));
      expect(bucket.objects.get(key)?.byteLength).toBe(LIVE_SNAPSHOT_READ_MAX_BYTES);
      expect((await source.snapshot())?.version).toBe("whole");
      expect(state.runWrites.unproven()).toEqual([]);

      const etag = await state.headEtag(key);
      await expect(put(state, sized("over", LIVE_SNAPSHOT_READ_MAX_BYTES + 1))).rejects.toMatchObject({
        name: "UnreadableWrite",
        code: "STATE_OBJECT_INVALID",
        bytes: LIVE_SNAPSHOT_READ_MAX_BYTES + 1,
      });
      expect(await state.headEtag(key)).toBe(etag);
      expect((await liveSourceOf(state).snapshot())?.version).toBe("whole");
      expect(state.runWrites.unproven()).toEqual([key]);
      expect(await state.runWrites.allLanded()).toBe(false);
    },
  );

  // The case pages poll version every 2.5 s per open tab. It is a HEAD; the snapshot's body is fetched only when its
  // ETag moved, never on a poll.
  it("polls without pulling the snapshot: version() fetches no body, and snapshot() fetches it once per change", async () => {
    const { estate, state, source } = await fixture();
    const key = state.liveSnapshotKey();
    const gets = () => estate.bucket.trace.filter((t) => t === `s3:get ${key}`).length;
    const before = gets();
    const v = await source.version();
    for (let i = 0; i < 20; i++) expect(await source.version()).toBe(v);
    expect(gets()).toBe(before);
    await source.snapshot();
    await source.snapshot();
    expect(gets()).toBe(before + 1);
    const good = estate.bucket.objects.get(key) as Uint8Array;
    estate.bucket.objects.set(key, new TextEncoder().encode(`${Buffer.from(good).toString("utf8")} `));
    expect(await source.version()).not.toBe(v);
    expect(gets()).toBe(before + 1);
    await source.snapshot();
    expect(gets()).toBe(before + 2);
  }, 60_000);

  it("answers the chat from code alone over the snapshot: the case's own plan or none, never a model's word", async () => {
    const { deps } = await fixture();
    const read = await readLive({ deps });
    const snap = (read.kind === "ok" ? read.snap : null) as LiveSnapshot;
    const attack = snap.cases.find((c) => c.status === "active_attack");
    const chat = codeOnlyChat();
    const ctx = {
      snapshot: snap,
      case_id: attack?.case_id ?? null,
      history: [],
      now: new Date(snap.at),
      keeper: "k:1",
    };
    const intercept = ChatAnswer.parse(await chat.ask("block them now", ctx));
    expect(intercept.intent).toBe("intercept");
    // A free install has no plan, and the answer says so rather than inventing one.
    expect(intercept.plan_id).toBeNull();
    expect(intercept.answer.map(sentenceText).join(" ")).toContain("No plan to contain this case is ready yet");
    const explain = ChatAnswer.parse(await chat.ask("what happened here?", ctx));
    expect(explain.intent).toBe("explain");
    expect(explain.answer.length).toBeGreaterThan(0);
    // The trip it is handed: unknown until the agents recorded none (code-only, it never needs one to stop a call).
    expect(snapshotTrip(snap)).toEqual({ kind: "unknown" });
  }, 60_000);

  it("takes the trip the agents step recorded on the snapshot", async () => {
    const { deps } = await fixture(true);
    const read = await readLive({ deps });
    const snap = read.kind === "ok" ? read.snap : null;
    expect(snap === null ? null : readSnapshot(snap).ok).toBe(true);
    expect(snapshotTrip(snap as LiveSnapshot)).toEqual({ kind: "clear" });
  }, 60_000);
});

describe("the live source and a transient readiness sibling failure", () => {
  it("does not cache the degraded snapshot under an unchanged ETag and recovers the report", async () => {
    const key = "live/snapshot.json";
    const snap = { version: "01run.code", at: "2026-01-01T00:00:00.000Z", cases: [] };
    const doc = {
      items: [{ rule: "pq-key", resource: "a".repeat(32), status: "observed", algorithm: "RSA_2048", remedy: "Test." }],
      unread: [],
      total: 1,
      more: 0,
      version: "01run",
    };
    let snapshotReads = 0;
    let pqReads = 0;
    const source = stateLiveSource({
      key,
      head: async () => "etag-1",
      get: (asked: string) => {
        if (asked.includes("/pq-v1/")) {
          pqReads += 1;
          if (pqReads === 1) return Promise.reject(new Error("slow store"));
          return Promise.resolve({ bytes: Buffer.from(JSON.stringify(doc)), etag: "pq-1" });
        }
        snapshotReads += 1;
        return Promise.resolve({ bytes: Buffer.from(JSON.stringify(snap)), etag: "etag-1", pq: true });
      },
    });
    const first = await source.snapshot();
    expect(first?.pq_readiness?.report_unread).toBe(true);
    const second = await source.snapshot();
    expect(second?.pq_readiness?.total).toBe(1);
    expect(snapshotReads).toBe(2);
    expect(pqReads).toBe(2);
  });

  it("rechecks an expected missing readiness sibling on the clock under an unchanged ETag, then recovers", async () => {
    const key = "live/snapshot.json";
    const realNow = Date.now();
    let wall = realNow;
    const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => wall);
    try {
      const at = new Date(wall - 16 * 60_000).toISOString();
      const snap = { version: "01run.code", at, cases: [] };
      const doc = {
        items: [
          { rule: "pq-key", resource: "a".repeat(32), status: "observed", algorithm: "RSA_2048", remedy: "Test." },
        ],
        unread: [],
        total: 1,
        more: 0,
        version: "01run",
      };
      let available = false;
      let snapshotReads = 0;
      let pqReads = 0;
      const source = stateLiveSource({
        key,
        head: async () => "etag-1",
        get: (asked: string) => {
          if (asked.includes("/pq-v1/")) {
            pqReads += 1;
            return Promise.resolve(
              available && asked.endsWith(".json") ? { bytes: Buffer.from(JSON.stringify(doc)), etag: "pq-1" } : null,
            );
          }
          snapshotReads += 1;
          return Promise.resolve({ bytes: Buffer.from(JSON.stringify(snap)), etag: "etag-1", pq: true });
        },
      });
      // A burst of quick misses serves the cached placeholder without reopening the store.
      for (let i = 0; i < 7; i += 1) {
        expect((await source.snapshot())?.pq_readiness?.report_state).toBe("failed");
      }
      expect(snapshotReads).toBe(1);
      const burstPqReads = pqReads;
      available = true;
      expect((await source.snapshot())?.pq_readiness?.report_state).toBe("failed");
      expect(pqReads).toBe(burstPqReads);
      wall += 10 * 60_000;
      const recovered = await source.snapshot();
      expect(recovered?.pq_readiness?.total).toBe(1);
      expect(snapshotReads).toBe(2);
      expect(pqReads).toBeGreaterThan(burstPqReads);
    } finally {
      nowSpy.mockRestore();
    }
  });

  it("recovers a timed-out readiness write that lands late, on the same source and ETag, after the recheck wait", async () => {
    const key = "live/snapshot.json";
    let wall = Date.now();
    const nowSpy = vi.spyOn(Date, "now").mockImplementation(() => wall);
    try {
      const at = new Date(wall - 16 * 60_000).toISOString();
      const snap = { version: "01run.code", at, cases: [] };
      const doc = {
        items: [
          { rule: "pq-key", resource: "a".repeat(32), status: "observed", algorithm: "RSA_2048", remedy: "Test." },
          { rule: "pq-key", resource: "b".repeat(32), status: "observed", algorithm: "RSA_2048", remedy: "Test." },
        ],
        unread: [],
        total: 2,
        more: 0,
        version: "01run",
      };
      let landed = false;
      const source = stateLiveSource({
        key,
        head: async () => "etag-1",
        get: (asked: string) => {
          if (asked.endsWith(".outcome")) {
            return Promise.resolve({
              bytes: Buffer.from(JSON.stringify({ state: "failed", reason: "timed out" })),
              etag: "pq-outcome",
            });
          }
          if (asked.includes("/pq-v1/")) {
            return Promise.resolve(landed ? { bytes: Buffer.from(JSON.stringify(doc)), etag: "pq-1" } : null);
          }
          return Promise.resolve({ bytes: Buffer.from(JSON.stringify(snap)), etag: "etag-1", pq: true });
        },
      });
      expect((await source.snapshot())?.pq_readiness?.report_state).toBe("failed");
      landed = true;
      expect((await source.snapshot())?.pq_readiness?.report_state).toBe("failed");
      wall += 10 * 60_000;
      expect((await source.snapshot())?.pq_readiness?.total).toBe(2);
    } finally {
      nowSpy.mockRestore();
    }
  });

  it("makes no readiness reads and stays blank for a genuine legacy snapshot with no marker", async () => {
    const key = "live/snapshot.json";
    const at = new Date(Date.now() - 16 * 60_000).toISOString();
    const snap = { version: "01run.code", at, cases: [] };
    let pqReads = 0;
    let snapshotReads = 0;
    const source = stateLiveSource({
      key,
      head: async () => "etag-1",
      get: (asked: string) => {
        if (asked.includes("/pq-v1/")) {
          pqReads += 1;
          return Promise.resolve(null);
        }
        snapshotReads += 1;
        return Promise.resolve({ bytes: Buffer.from(JSON.stringify(snap)), etag: "etag-1" });
      },
    });
    expect((await source.snapshot())?.pq_readiness).toBeUndefined();
    expect((await source.snapshot())?.pq_readiness).toBeUndefined();
    expect(pqReads).toBe(0);
    expect(snapshotReads).toBe(1);
  });
});
