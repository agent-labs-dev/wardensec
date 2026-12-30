import { afterEach, expect, it, vi } from "vitest";
import { DemoScenario } from "../src/console/__fixtures__/scenarios.js";
import { restoreSnapshot } from "../src/console/model/reach-storage.js";
import { eksRemovalScan } from "../src/footprint/__fixtures__/uninstall.js";
import { type WriteOnceStore, writeInventory } from "../src/footprint/inventory.js";
import { newestInventory } from "../src/footprint/read.js";
import { inventoryKey, parseInventory } from "../src/footprint/record.js";
import { dashboardInput } from "../src/render/__fixtures__/dashboard.js";
import { advanceLastEvent } from "../src/run/live-snapshot.js";
import { BUCKET, fakeBucket, INSTANCE, RUN_B, silentLog } from "../src/state/__fixtures__/fakes.js";
import { DETAIL_DEADLINE_MS } from "../src/state/optional-details.js";
import { StateStore } from "../src/state/s3.js";

function delayed() {
  let finish: () => void = () => undefined;
  const wait = new Promise<void>((resolve) => {
    finish = resolve;
  });
  return { wait, finish };
}

afterEach(() => vi.useRealTimers());

it.each(["saved", "refused", "threw", "rejected", "timed out"] as const)(
  "publishes an immutable inventory when the certificate write is %s",
  async (mode) => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance", "Date"] });
    const prefix = "state";
    const objects = new Map<string, Uint8Array>();
    const parent = inventoryKey(RUN_B);
    const late = delayed();
    let reference: string | undefined;
    let sibling: string | undefined;
    const store: WriteOnceStore = {
      putIfAbsent(key, body, metadata) {
        if (key === parent) {
          expect(objects.has(key)).toBe(false);
          reference = metadata?.extras;
          objects.set(key, body);
          return Promise.resolve("written");
        }
        if (key.endsWith(".outcome.json")) {
          objects.set(key, body);
          return Promise.resolve("written");
        }
        sibling = key;
        if (mode === "threw") throw new Error("unavailable");
        if (mode === "rejected") return Promise.reject(new Error("unavailable"));
        if (mode === "refused") return Promise.resolve("exists");
        return (mode === "timed out" ? late.wait : Promise.resolve()).then(() => {
          objects.set(key, body);
          return "written" as const;
        });
      },
    };
    const inv = eksRemovalScan();
    const certs = ["arn:aws:acm:us-east-1:123456789012:certificate/01234567-89ab-cdef-0123-456789abcdef"];
    const published = writeInventory(store, RUN_B, { ...inv, stranded_certificates: certs });
    await vi.advanceTimersByTimeAsync(0);
    expect(objects.has(parent)).toBe(true);
    expect(await published).toBe("written");
    const reason = mode === "timed out" ? mode : mode === "refused" ? "write refused" : "write failed";
    expect(reference?.split(":").at(-1)).toBe(RUN_B);
    const get = vi.fn(async (k: string) => objects.get(k.slice(prefix.length + 1)) ?? null);
    const read = newestInventory({
      prefix,
      listKeys: async () => ({ keys: [...objects.keys()].map((k) => `${prefix}/${k}`), complete: true }),
      getBytesWithEtag: async () => ({
        bytes: objects.get(parent) ?? new Uint8Array(),
        ...(reference && { extras: reference }),
      }),
      getBytes: get,
    });
    if (mode === "timed out") {
      expect(await read()).toMatchObject({ certificate_details_unread: "pending" });
      await vi.advanceTimersByTimeAsync(DETAIL_DEADLINE_MS);
      late.finish();
      await vi.advanceTimersByTimeAsync(0);
      expect(objects.has(sibling ?? "")).toBe(true);
    }
    const saved = objects.get(`${parent}.outcome.json`);
    expect(JSON.parse(Buffer.from(saved ?? []).toString())).toEqual(
      mode === "saved"
        ? { state: "saved", reference: expect.stringMatching(/^[a-f0-9]{64}$/) }
        : { state: "failed", reason },
    );
    // Read as every reader does: a reason id v0.1.0 does not know is saved as null and restored here.
    expect(parseInventory(await read())).toEqual({
      ...inv,
      ...(mode === "saved" ? { stranded_certificates: certs } : { certificate_details_unread: reason }),
    });
    objects.delete(`${parent}.outcome.json`);
    await vi.advanceTimersByTimeAsync(DETAIL_DEADLINE_MS);
    expect(await read()).toMatchObject({ certificate_details_unread: "outcome not recorded" });
  },
);

it("ignores dashboard extras that arrive after both boards published their timeout", async () => {
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance", "Date"] });
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const late = delayed();
  const finished = delayed();
  const put = store.putBytesOnce.bind(store);
  vi.spyOn(store, "putBytesOnce").mockImplementation(async (key, ...rest) => {
    if (!key.includes("/extras-v1/") || key.endsWith(".outcome.json")) return put(key, ...rest);
    await late.wait;
    const saved = await put(key, ...rest);
    finished.finish();
    return saved;
  });
  const board = { ...dashboardInput(), pack_inputs: [{ pack: "crypto-signing", kind: "kms.key", observed: 1 }] };
  const publish = store.putDashboardInput(RUN_B, board);
  await vi.advanceTimersByTimeAsync(0);
  try {
    expect([...bucket.metadata.values()].filter((m) => m.extras?.startsWith("outcome:"))).toHaveLength(2);
    expect((await store.getDashboardRunInput(RUN_B))?.extras_reason).toBe("pending");
    await vi.advanceTimersByTimeAsync(DETAIL_DEADLINE_MS);
    await publish;
  } finally {
    late.finish();
  }
  await finished.wait;
  expect([...bucket.objects.keys()].some((k) => k.includes("/extras-v1/"))).toBe(true);
  for (const result of [(await store.getDashboardCurrent())?.input, await store.getDashboardRunInput(RUN_B)]) {
    expect(result?.run).toEqual(board.run);
    expect(result?.extras_reason).toBe("timed out");
    expect(result?.pack_inputs).toBeUndefined();
  }
});

it("publishes the live base with the timeout even when the reach object eventually arrives", async () => {
  let wall = Date.parse("2026-01-01T00:00:00Z");
  const scenario = new DemoScenario("attack", { wall: () => wall });
  wall += 200000;
  const snap = await scenario.snapshot();
  const first = snap.cases[0];
  if (!first) throw new Error("Expected case");
  first.blast_radius.tested_count = 1;
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const liveKey = store.liveSnapshotKey();
  await store.putLiveSnapshotBytes(Buffer.from(JSON.stringify(snap)));
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "performance", "Date"] });
  const late = delayed();
  const finished = delayed();
  const put = store.putBytesOnce.bind(store);
  vi.spyOn(store, "putBytesOnce").mockImplementation(async (...args) => {
    if (!args[0].endsWith(".outcome.json")) await late.wait;
    const saved = await put(...args);
    finished.finish();
    return saved;
  });
  wall += 10000;
  const at = new Date(wall).toISOString();
  const publish = advanceLastEvent(store, silentLog, at, wall);
  await vi.advanceTimersByTimeAsync(0);
  try {
    expect(bucket.getJson(liveKey)).toMatchObject({ now: { last_event_at: at } });
    expect(await publish).toBe(true);
    await vi.advanceTimersByTimeAsync(DETAIL_DEADLINE_MS);
  } finally {
    late.finish();
  }
  await finished.wait;
  expect([...bucket.objects.keys()].some((k) => k.includes("/reach-v1/"))).toBe(true);
  const reference = bucket.metadata.get(liveKey)?.reach;
  expect(reference).toMatch(/^outcome:/);
  const get = vi.fn(store.getBytes.bind(store));
  const result = await restoreSnapshot(
    JSON.parse(Buffer.from(bucket.objects.get(liveKey) ?? []).toString()),
    liveKey,
    reference,
    get,
  );
  expect(result.cases[0]?.blast_radius.missing).toContainEqual(["Reach details not saved: timed out."]);
  expect(get).toHaveBeenCalledTimes(1);
});
