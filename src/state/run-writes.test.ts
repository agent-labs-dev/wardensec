import { afterEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import type { RunProfile } from "../model/index.js";
import { stateKeys } from "../model/manifest.js";
import { settledHeapBytes } from "../run/__fixtures__/heap.js";
import { BUCKET, fakeBucket } from "./__fixtures__/fakes.js";
import { DETAIL_DEADLINE_MS, OptionalWrites, optionalWrite } from "./optional-details.js";
import { type OpenWrite, RunWrites } from "./run-writes.js";
import { objectBytes, StateStore } from "./s3.js";

type Fault = "suffix" | "head" | "value";
const fault = vi.hoisted(() => ({ suffix: null as (() => Error) | null }));
vi.mock("./conditional-json.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./conditional-json.js")>();
  return {
    ...real,
    jsonWriteVersion: (made: Uint8Array) => {
      if (fault.suffix !== null) throw fault.suffix();
      return real.jsonWriteVersion(made);
    },
  };
});

const PREFIX = "wardensec/prod";
const RUN = "01JAB3C4D5E6F7G8H9J0K1M2N3";
const KEY = `${PREFIX}/runs/${RUN}.rules.json`;
const AT = { prefix: PREFIX, key: KEY };
// Paths beneath a store's prefix.
const OPTIONAL = [
  `runs/${RUN}.telemetry.json.gz`,
  `obs/counters/log/${RUN}.json`,
  `agent/memory/2026-09/${RUN}.json`,
  "notify/readback/G.json",
  "blast/sweep.json",
  "dashboard/index.html",
  "dashboard/extras-v1/D.json",
  `footprint/${RUN}.json.D.extras.json`,
];
const REQUIRED = [
  `runs/${RUN}.rules.json`,
  `footprint/${RUN}.json`,
  "vulns/open.json",
  "notify/delivery.json",
  `agent/runs/2026-09/${RUN}.json`,
  `obs/died/F-${RUN}.json`,
];
const NAMES = ["dashboard", "runs", "obs", "counters", "agent", "memory", "notify", "readback", "blast", "footprint"];
const failed = () => Promise.reject(new Error("SlowDown"));

describe("a run's write record", () => {
  afterEach(() => {
    vi.useRealTimers();
    fault.suffix = null;
  });

  it("names a conflict from the moment S3 refuses until the bytes are proved", async () => {
    const writes = new RunWrites();
    let prove = (): void => undefined;
    const held = writes.track(AT, async (open: OpenWrite) => {
      open.conflicted();
      await new Promise<void>((resolve) => {
        prove = resolve;
      });
      return "idempotent";
    });
    expect(writes.unproven()).toEqual([KEY]);
    const landed = writes.allLanded();
    prove();
    expect(await held).toBe("idempotent");
    expect(writes.unproven()).toEqual([]);
    expect(await landed).toBe(true);
  });

  it("keeps a conflict when another write of the key lands, and drops a failure once its bytes land", async () => {
    const writes = new RunWrites();
    const landed = (sha256: string) => writes.track(AT, async (open) => open.carries(sha256));
    const lost = writes.track(AT, (open) => {
      open.carries("a");
      return failed();
    });
    await expect(lost).rejects.toThrow();
    await landed("b");
    expect(writes.unproven()).toEqual([KEY]);
    await landed("a");
    expect(writes.unproven()).toEqual([]);
    const refused = writes.track(AT, (open) => {
      open.conflicted();
      return failed();
    });
    await expect(refused).rejects.toThrow();
    await landed("a");
    expect(writes.unproven()).toEqual([KEY]);
  });

  it("passes over a failed optional write, and never over its conflict", async () => {
    for (const path of OPTIONAL) {
      const at = { prefix: PREFIX, key: `${PREFIX}/${path}` };
      const writes = new RunWrites();
      await expect(writes.track(at, failed)).rejects.toThrow();
      expect(await writes.allLanded(), path).toBe(true);
      const refused = writes.track(at, (open) => {
        open.conflicted();
        return failed();
      });
      await expect(refused).rejects.toThrow();
      expect(await writes.allLanded(), path).toBe(false);
    }
  });

  it("requires every other key, and an optional path that is not beneath the prefix it was written under", async () => {
    const optional = `${PREFIX}/dashboard/index.html`;
    for (const at of [
      ...REQUIRED.map((path) => ({ prefix: PREFIX, key: `${PREFIX}/${path}` })),
      { prefix: "", key: optional },
      { prefix: "wardensec", key: optional },
      { prefix: "wardensec/pro", key: optional },
      { prefix: `${PREFIX}/profiles/log`, key: optional },
      { prefix: PREFIX, key: `${PREFIX}/profiles/log/dashboard/index.html` },
      { prefix: PREFIX, key: `${PREFIX}/evidence/dashboard/index.html` },
      { prefix: PREFIX, key: "dashboard/index.html" },
    ]) {
      const writes = new RunWrites();
      await expect(writes.track(at, failed)).rejects.toThrow();
      expect(writes.unproven(), `${at.prefix} ${at.key}`).toEqual([at.key]);
    }
  });

  // An instance may carry the name of any folder, and its name stands in every key it writes.
  it.each(NAMES)("tells required from optional for an instance named %s, in both profiles", async (instance_id) => {
    for (const profile of ["full", "log"] satisfies RunProfile[]) {
      const lost = async (path: (store: StateStore) => string) => {
        const bucket = fakeBucket();
        const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id, profile });
        const key = path(store);
        bucket.failPut = () => new Error("SlowDown");
        await expect(
          store.putBytesConditional(key, objectBytes("{}"), "application/json", { ifNoneMatch: true }),
        ).rejects.toThrow();
        return { key, unproven: store.runWrites.unproven() };
      };
      for (const path of [
        (store: StateStore) => stateKeys.runStart(store.scope, RUN),
        (store: StateStore) => stateKeys.ruleSummary(store.scope, RUN),
        ...REQUIRED.map((required) => (store: StateStore) => `${store.prefix}/${required}`),
      ]) {
        const { key, unproven } = await lost(path);
        expect(unproven, key).toEqual([key]);
      }
      for (const path of OPTIONAL) {
        const { key, unproven } = await lost((store) => `${store.prefix}/${path}`);
        expect(unproven, key).toEqual([]);
      }
    }
  });

  type Put = (store: StateStore, key: string) => Promise<unknown>;
  const bytes = objectBytes("{}");
  it.each<[string, Put]>([
    ["putBytesConditional", (s, key) => s.putBytesConditional(key, bytes, "text/plain", { ifNoneMatch: true })],
    [
      "putBytesConditional over a version",
      (s, key) => s.putBytesConditional(key, bytes, "text/plain", { ifMatch: "e" }),
    ],
    ["putBytesOnce", (s, key) => s.putBytesOnce(key, bytes, "text/plain")],
    ["putVersionedJsonForMerge", (s, key) => s.putVersionedJsonForMerge(z.unknown(), key, {}, null)],
  ])("records a refusal of %s, for an optional key too", async (_name, put) => {
    for (const path of ["cases/current.json", "dashboard/history.json"]) {
      const bucket = fakeBucket();
      const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: "prod" });
      const key = `${store.prefix}/${path}`;
      bucket.failPut = () => Object.assign(new Error("lost"), { name: "PreconditionFailed" });
      await expect(put(store, key)).rejects.toThrow();
      expect(store.runWrites.unproven()).toEqual([key]);
    }
  });

  it.each<[string, (r: { store: StateStore; bucket: ReturnType<typeof fakeBucket> }) => Promise<unknown>]>([
    [
      "was refused",
      ({ store, bucket }) => {
        bucket.failPut = () => new Error("SlowDown");
        return store.putBytes(stateKeys.casesCurrent("prod"), bytes, "application/json");
      },
    ],
    [
      "could not be compared with what is held",
      ({ store, bucket }) => {
        bucket.failHead = () => new Error("SlowDown");
        return store.putBytes(stateKeys.casesCurrent("prod"), bytes, "application/json");
      },
    ],
    ["could not be encoded", ({ store }) => store.putJson(z.string(), stateKeys.casesCurrent("prod"), 1 as never)],
  ])("records a plain write that %s", async (_why, write) => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: "prod" });
    await expect(write({ store, bucket })).rejects.toThrow();
    expect(store.runWrites.unproven()).toEqual([stateKeys.casesCurrent("prod")]);
  });

  it("keeps a write that failed before its bytes were made, whatever lands after it", async () => {
    const writes = new RunWrites();
    const bad = () => {
      throw new Error("invalid");
    };
    await expect(writes.track(AT, bad)).rejects.toThrow("invalid");
    await writes.track(AT, async (open) => open.carries("a"));
    await writes.track(AT, () => Promise.resolve());
    expect(writes.unproven()).toEqual([KEY]);
  });

  // What a writer does before its request: each step fails here with S3 never asked to put, and its caller goes on.
  const slow = () => new Error("SlowDown");
  const merge = stateKeys.vulnsOpen("prod");
  const live = stateKeys.liveSnapshot("prod");
  const cadence = stateKeys.cadence("prod");
  const rules = stateKeys.ruleSummary("prod", RUN);
  const wrong = 1 as never;
  it.each<[string, string, Fault, (s: StateStore) => Promise<unknown>]>([
    ["suffix of a merged object", merge, "suffix", (s) => s.putVersionedJsonForMerge(z.unknown(), merge, {}, null)],
    ["suffix of the live snapshot", live, "suffix", (s) => s.putLiveSnapshotBytes(bytes, undefined, null)],
    ["suffix of the cadence", cadence, "suffix", (s) => s.putCadenceText("{}", null)],
    ["read before the live snapshot", live, "head", (s) => s.putLiveSnapshotBytes(bytes)],
    ["read before a plain put", merge, "head", (s) => s.putBytes(merge, bytes, "application/json")],
    ["encoding of a merged object", merge, "value", (s) => s.putVersionedJsonForMerge(z.string(), merge, wrong, null)],
    ["encoding of a versioned object", merge, "value", (s) => s.putJsonVersioned(z.string(), merge, wrong)],
    ["encoding of a compressed object", merge, "value", (s) => s.putGzJson(z.string(), merge, wrong)],
    ["encoding of a write-once object", rules, "value", (s) => s.putJsonOnce(z.string(), rules, wrong)],
    ["encoding of a compressed run object", rules, "value", (s) => s.putGzJsonOnce(z.string(), rules, wrong)],
    [
      "encoding of a conditional record",
      stateKeys.runRequested("prod", RUN),
      "value",
      (s) => s.putRunRequestRecord({ instance_id: "prod", request_id: RUN } as never),
    ],
    [
      "encoding of a stopped-run record",
      stateKeys.died("prod", RUN),
      "value",
      (s) => s.putDied({ run_id: RUN } as never, "F"),
    ],
    ["check of the objects list", stateKeys.objects("prod", RUN), "value", (s) => s.putObjectsList(RUN, bytes)],
    [
      "instance of a record",
      "wardensec/prod/",
      "value",
      (s) => s.putRunStart({ instance_id: "other", run_id: RUN } as never),
    ],
  ])("records a write lost at the %s", async (_step, key, at, write) => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: "prod" });
    if (at === "head") bucket.failHead = slow;
    fault.suffix = at === "suffix" ? slow : null;
    await expect(write(store)).rejects.toThrow();
    expect(store.runWrites.unproven()).toEqual([key]);
    expect(bucket.trace.filter((line) => line.startsWith("s3:put"))).toEqual([]);
    expect(await store.runWrites.allLanded()).toBe(false);
  });

  it("clears an unread live snapshot once the same snapshot lands", async () => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: "prod" });
    bucket.failHead = slow;
    await expect(store.putLiveSnapshotBytes(bytes)).rejects.toThrow("SlowDown");
    expect(store.runWrites.unproven()).toEqual([live]);
    bucket.failHead = () => null;
    await store.putLiveSnapshotBytes(objectBytes('{"other":1}'));
    expect(store.runWrites.unproven()).toEqual([live]);
    await store.putLiveSnapshotBytes(bytes);
    expect(store.runWrites.unproven()).toEqual([]);
  });

  it("records a refusal as the store's own when the caller brings another record's open write", async () => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: "prod" });
    bucket.failPut = () => Object.assign(new Error("lost"), { name: "PreconditionFailed" });
    const foreign = new RunWrites();
    await foreign.track(AT, async (open) => {
      const put = store.putBytesConditional.bind(store) as (...args: unknown[]) => Promise<void>;
      const brought = put(KEY, bytes, "text/plain", { ifNoneMatch: true }, undefined, undefined, undefined, open);
      await expect(brought).rejects.toMatchObject({ code: "STATE_PRECONDITION_FAILED" });
      expect(store.runWrites.unproven()).toEqual([KEY]);
    });
    expect(store.runWrites.unproven()).toEqual([KEY]);
    expect(foreign.unproven()).toEqual([]);
  });

  it("stops waiting for a write that never answers, and says it did not land", async () => {
    vi.useFakeTimers();
    const writes = new RunWrites();
    void writes.track(AT, () => new Promise(() => undefined));
    const landed = writes.allLanded();
    await vi.advanceTimersByTimeAsync(2 * DETAIL_DEADLINE_MS);
    expect(await landed).toBe(false);
    expect(await writes.allLanded(AbortSignal.abort())).toBe(false);
  });

  it("waits for the record of an optional write's outcome, not only for the write", async () => {
    const writes = new RunWrites();
    await new OptionalWrites().run(async () => {
      void optionalWrite(
        () => writes.track({ prefix: PREFIX, key: `${KEY}.a` }, () => Promise.resolve("saved")),
        () =>
          writes.track(AT, async (open: OpenWrite) => {
            await new Promise((resolve) => setTimeout(resolve, 20));
            open.conflicted();
            throw new Error("refused");
          }),
      );
      expect(await writes.allLanded()).toBe(false);
    });
    expect(writes.unproven()).toEqual([KEY]);
  });

  it.each(["putJson", "putGzJson", "putJsonOnce", "putGzJsonOnce"] as const)(
    "lets go of what %s wrote while a trace of its request is kept",
    async (put) => {
      const { client } = fakeBucket();
      const store = new StateStore({ s3: client, bucket: BUCKET, instance_id: "prod" });
      const traces: Error[] = [];
      const send = client.send.bind(client) as (...sent: unknown[]) => Promise<unknown>;
      vi.spyOn(client, "send").mockImplementation((...sent: unknown[]) => {
        traces.push(new Error("sent"));
        return send(...sent) as never;
      });
      const written = async () => {
        const value = { n: 1 };
        await store[put](z.object({ n: z.number() }), put.endsWith("Once") ? KEY : `${PREFIX}/vulns/open.json`, value);
        return new WeakRef(value);
      };
      const held = await written();
      await settledHeapBytes();
      expect(traces.length).toBeGreaterThan(0);
      expect(held.deref()).toBeUndefined();
    },
  );
});
