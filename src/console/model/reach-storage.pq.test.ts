import { expect, it, vi } from "vitest";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../../state/__fixtures__/fakes.js";
import { StateStore } from "../../state/s3.js";
import { advanceUntilSettled, useVirtualTime } from "../../testing/__fixtures__/virtual-time.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { pqReadinessPanel } from "../pages/posture.js";
import { restoreSnapshot, storedSnapshot } from "./reach-storage.js";

const settle = async (): Promise<void> => {
  for (let i = 0; i < 10; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

// A restore that carries the base write's readiness expectation, as a reader of the stored object does.
const restoreWithPq = (
  snap: Parameters<typeof restoreSnapshot>[0],
  key: string,
  reference: string | undefined,
  get: (key: string) => Promise<Uint8Array | null>,
  expected: boolean,
  onUnread?: Parameters<typeof restoreSnapshot>[4],
) => restoreSnapshot(snap, key, reference, get, onUnread, undefined, undefined, undefined, undefined, false, expected);

async function storedWithReport(version = "01run.code") {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const scenario = new DemoScenario("attack", { wall: () => Date.parse("2026-01-01T00:00:00Z") });
  const snap = await scenario.snapshot();
  snap.version = version;
  snap.pq_readiness = {
    items: [
      { rule: "pq-key", resource: "a".repeat(32), status: "observed", algorithm: "RSA_2048", remedy: "Test a key." },
    ],
    overflow: [
      { rule: "pq-domain", resource: "b".repeat(32), status: "unavailable", algorithm: "unknown", remedy: "Read it." },
    ],
    unread: [{ surface: "CloudFront", text: "Not read." }],
    total: 2,
    more: 1,
    counts: { observed: 1, providerFixed: 0, offline: 0, unavailable: 1, notCollected: 0 },
  };
  const encoded = storedSnapshot(snap, store);
  await settle();
  return { bucket, store, encoded, snap };
}

it("stores the readiness report beside the snapshot and restores it by version", async () => {
  const { bucket, store, encoded } = await storedWithReport();
  expect(encoded.snapshot.pq_readiness).toBeUndefined();
  expect(encoded.pqExpected).toBe(true);
  expect([...bucket.objects.keys()].some((k) => k.includes("/pq-v1/"))).toBe(true);
  const restored = await restoreWithPq(
    encoded.snapshot,
    store.liveSnapshotKey(),
    encoded.reference,
    (key) => store.getBytes(key),
    encoded.pqExpected,
  );
  expect(restored.pq_readiness?.total).toBe(2);
  expect(restored.pq_readiness?.overflow).toHaveLength(1);
  expect(pqReadinessPanel(restored)).toContain("1 unavailable");
});

it("keeps the report across the advisory revision of the same run and never across runs", async () => {
  const { store, encoded } = await storedWithReport("01run.code");
  // The advisory writer stores the same run under a new revision with a real advisory case and no report of
  // its own; the run's sibling must still restore, untouched.
  const advisoryCase = encoded.snapshot.cases[0];
  const advisory =
    advisoryCase === undefined
      ? encoded.snapshot
      : {
          ...encoded.snapshot,
          version: "01run.advisory",
          advisory_cases: [{ ...advisoryCase, origin: "model-found" as const }],
        };
  const storedAdvisory = storedSnapshot(advisory, store);
  await settle();
  expect(storedAdvisory.snapshot.pq_readiness).toBeUndefined();
  // The advisory base keeps the run's expectation marker, as its writer preserves the held metadata.
  const restored = await restoreWithPq(
    storedAdvisory.snapshot,
    store.liveSnapshotKey(),
    undefined,
    (key) => store.getBytes(key),
    encoded.pqExpected,
  );
  expect(restored.pq_readiness?.total).toBe(2);
  const otherRun = await restoreWithPq(
    { ...storedAdvisory.snapshot, version: "02run.advisory" },
    store.liveSnapshotKey(),
    undefined,
    (key) => store.getBytes(key),
    encoded.pqExpected,
  );
  expect(otherRun.pq_readiness?.total).toBe(0);
  expect(otherRun.pq_readiness?.items).toEqual([]);
});

it("names a transient sibling failure as unread, then recovers on the next read", async () => {
  const { store, encoded } = await storedWithReport();
  const failures: string[] = [];
  let pqReads = 0;
  const get = (key: string): Promise<Uint8Array | null> => {
    if (key.includes("/pq-v1/")) {
      pqReads += 1;
      if (pqReads === 1) return Promise.reject(new Error("slow store"));
    }
    return store.getBytes(key);
  };
  const first = await restoreWithPq(
    encoded.snapshot,
    store.liveSnapshotKey(),
    undefined,
    get,
    encoded.pqExpected,
    (r) => failures.push(r),
  );
  expect(first.pq_readiness?.report_unread).toBe(true);
  expect(pqReadinessPanel(first)).toContain("could not be read back whole");
  expect(failures).toEqual(["read failed"]);
  const second = await restoreWithPq(
    encoded.snapshot,
    store.liveSnapshotKey(),
    undefined,
    get,
    encoded.pqExpected,
    (r) => failures.push(r),
  );
  expect(second.pq_readiness?.total).toBe(2);
  expect(pqReads).toBeGreaterThan(1);
});

it("names an invalid sibling document as unread instead of absent", async () => {
  const { store, encoded } = await storedWithReport();
  const failures: string[] = [];
  const get = async (key: string): Promise<Uint8Array | null> =>
    key.includes("/pq-v1/") ? Buffer.from("{not json") : store.getBytes(key);
  const restored = await restoreWithPq(
    encoded.snapshot,
    store.liveSnapshotKey(),
    undefined,
    get,
    encoded.pqExpected,
    (r) => failures.push(r),
  );
  expect(restored.pq_readiness?.report_unread).toBe(true);
  expect(failures).toEqual(["invalid JSON"]);
});

it("keeps an expected missing sibling pending while fresh and failed when old, and an unmarked old absence legacy", async () => {
  const { store, encoded } = await storedWithReport();
  const failures: string[] = [];
  let reads = 0;
  const none = (): Promise<Uint8Array | null> => {
    reads += 1;
    return Promise.resolve(null);
  };
  const fresh = { ...encoded.snapshot, at: new Date().toISOString() };
  const delayed = await restoreWithPq(fresh, store.liveSnapshotKey(), undefined, none, encoded.pqExpected, (r) =>
    failures.push(r),
  );
  expect(delayed.pq_readiness?.report_state).toBe("pending");
  expect(pqReadinessPanel(delayed)).toContain("has not landed");
  expect(failures).toEqual(["pending"]);
  const aged = { ...encoded.snapshot, at: new Date(Date.now() - 16 * 60_000).toISOString() };
  const failed = await restoreWithPq(aged, store.liveSnapshotKey(), undefined, none, encoded.pqExpected, (r) =>
    failures.push(r),
  );
  expect(failed.pq_readiness?.report_state).toBe("failed");
  expect(pqReadinessPanel(failed)).toContain("saving it failed");
  expect(failures).toEqual(["pending", "outcome not recorded"]);
  reads = 0;
  const legacy = await restoreWithPq(aged, store.liveSnapshotKey(), undefined, none, false, (r) => failures.push(r));
  expect(legacy.pq_readiness).toBeUndefined();
  expect(reads).toBe(0);
  expect(failures).toEqual(["pending", "outcome not recorded"]);
});

it("surfaces a rejected readiness write as failed publication, never as a silent absence", async () => {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const scenario = new DemoScenario("attack", { wall: () => Date.parse("2026-01-01T00:00:00Z") });
  const snap = await scenario.snapshot();
  snap.version = "01run.code";
  snap.pq_readiness = {
    items: [
      { rule: "pq-key", resource: "a".repeat(32), status: "observed", algorithm: "RSA_2048", remedy: "Test a key." },
    ],
    unread: [],
    total: 1,
    more: 0,
  };
  bucket.failPut = (k) => (k.includes("/pq-v1/") && k.endsWith(".json") ? new Error("denied") : null);
  const encoded = storedSnapshot(snap, store);
  for (let i = 0; i < 10; i += 1) await new Promise((resolve) => setImmediate(resolve));
  bucket.failPut = () => null;
  const failures: string[] = [];
  const restored = await restoreWithPq(
    encoded.snapshot,
    store.liveSnapshotKey(),
    undefined,
    (k) => store.getBytes(k),
    encoded.pqExpected,
    (r) => failures.push(r),
  );
  expect(restored.pq_readiness?.report_state).toBe("failed");
  expect(pqReadinessPanel(restored)).toContain("saving it failed");
  expect(failures).toEqual(["write failed"]);
});

it("keeps both rejected readiness writes distinct from a legacy absence through the base marker", async () => {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const scenario = new DemoScenario("attack", { wall: () => Date.parse("2026-01-01T00:00:00Z") });
  const snap = await scenario.snapshot();
  snap.version = "01run.code";
  snap.pq_readiness = {
    items: [
      { rule: "pq-key", resource: "a".repeat(32), status: "observed", algorithm: "RSA_2048", remedy: "Test a key." },
    ],
    unread: [],
    total: 1,
    more: 0,
  };
  bucket.failPut = (k) => (k.includes("/pq-v1/") ? new Error("denied") : null);
  const encoded = storedSnapshot(snap, store);
  for (let i = 0; i < 10; i += 1) await new Promise((resolve) => setImmediate(resolve));
  bucket.failPut = () => null;
  expect(encoded.pqExpected).toBe(true);
  expect([...bucket.objects.keys()].some((k) => k.includes("/pq-v1/"))).toBe(false);
  const aged = { ...encoded.snapshot, at: new Date(Date.now() - 16 * 60_000).toISOString() };
  const failures: string[] = [];
  const restored = await restoreWithPq(
    aged,
    store.liveSnapshotKey(),
    undefined,
    (k) => store.getBytes(k),
    encoded.pqExpected,
    (r) => failures.push(r),
  );
  expect(restored.pq_readiness?.report_state).toBe("failed");
  expect(pqReadinessPanel(restored)).toContain("saving it failed");
  expect(failures).toEqual(["outcome not recorded"]);
  const legacy = await restoreWithPq(aged, store.liveSnapshotKey(), undefined, (k) => store.getBytes(k), false);
  expect(legacy.pq_readiness).toBeUndefined();
  expect(pqReadinessPanel(legacy)).toBe("");
});

it("retries a missing sibling on an old current-format snapshot from its recorded outcome, then recovers", async () => {
  const { bucket, store, encoded } = await storedWithReport();
  const siblingKey = [...bucket.objects.keys()].find((k) => k.includes("/pq-v1/") && k.endsWith(".json")) as string;
  const siblingBytes = bucket.objects.get(siblingKey) as Uint8Array;
  bucket.objects.delete(siblingKey);
  const aged = { ...encoded.snapshot, at: new Date(Date.now() - 16 * 60_000).toISOString() };
  const failures: string[] = [];
  const first = await restoreWithPq(
    aged,
    store.liveSnapshotKey(),
    undefined,
    (k) => store.getBytes(k),
    encoded.pqExpected,
    (r) => failures.push(r),
  );
  expect(first.pq_readiness?.report_state).toBe("pending");
  expect(failures).toEqual(["pending"]);
  bucket.objects.set(siblingKey, siblingBytes);
  const second = await restoreWithPq(
    aged,
    store.liveSnapshotKey(),
    undefined,
    (k) => store.getBytes(k),
    encoded.pqExpected,
    (r) => failures.push(r),
  );
  expect(second.pq_readiness?.total).toBe(2);
  expect(failures).toEqual(["pending"]);
});

it("restores reach details intact while a slow readiness report times out on its own deadline", async () => {
  useVirtualTime();
  try {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const scenario = new DemoScenario("attack", { wall: () => Date.parse("2026-01-01T00:00:00Z") });
    const snap = await scenario.snapshot();
    snap.version = "01run.code";
    const firstCase = snap.cases[0];
    if (!firstCase) throw new Error("Expected case");
    firstCase.blast_radius.tested_count = 1;
    firstCase.blast_radius.evaluations = { ["a".repeat(64)]: true };
    snap.pq_readiness = {
      items: [
        { rule: "pq-key", resource: "a".repeat(32), status: "observed", algorithm: "RSA_2048", remedy: "Test a key." },
      ],
      unread: [],
      total: 1,
      more: 0,
    };
    const encoded = storedSnapshot(snap, store);
    await settle();
    expect([...bucket.objects.keys()].some((k) => k.includes("/reach-v1/"))).toBe(true);
    expect([...bucket.objects.keys()].some((k) => k.includes("/pq-v1/") && k.endsWith(".json"))).toBe(true);
    const slowReport = (key: string): Promise<Uint8Array | null> =>
      key.includes("/pq-v1/") && key.endsWith(".json")
        ? new Promise((resolve) => setTimeout(() => resolve(null), 2_400))
        : store.getBytes(key);
    const restored = await advanceUntilSettled(
      restoreWithPq(encoded.snapshot, store.liveSnapshotKey(), encoded.reference, slowReport, encoded.pqExpected),
    );
    expect(restored.pq_readiness?.report_unread).toBe(true);
    expect(restored.cases[0]?.blast_radius.tested_count).toBe(1);
    expect(restored.cases[0]?.blast_radius.evaluations).toEqual({ ["a".repeat(64)]: true });
    expect(
      restored.cases[0]?.blast_radius.missing.some((gap) =>
        gap.some((part) => typeof part === "string" && part.includes("Reach details could not be read")),
      ),
    ).toBe(false);
    const healthy = await restoreWithPq(
      encoded.snapshot,
      store.liveSnapshotKey(),
      encoded.reference,
      (k) => store.getBytes(k),
      encoded.pqExpected,
    );
    expect(healthy.pq_readiness?.total).toBe(1);
    expect(healthy.cases[0]?.blast_radius.tested_count).toBe(1);
  } finally {
    vi.useRealTimers();
  }
}, 30_000);
