import { expect, it } from "vitest";
import { footprintText } from "../src/cli/footprint-view.js";
import { DemoScenario } from "../src/console/__fixtures__/scenarios.js";
import { readInstallCheckHistory, writeInstallCheckRecord } from "../src/console/model/install-checks.js";
import { reachFields, restoreSnapshot } from "../src/console/model/reach-storage.js";
import { footprintSections } from "../src/console/pages/footprint.js";
import { unadoptedPackRows } from "../src/console/pages/insights.js";
import { readRunDelivery } from "../src/console/routes/read.js";
import type { RequestContext } from "../src/console/types.js";
import { deliveryReceiptWords } from "../src/console/words/run-delivery.js";
import { eksRemovalScan } from "../src/footprint/__fixtures__/uninstall.js";
import { writeInventory } from "../src/footprint/inventory.js";
import { newestInventory } from "../src/footprint/read.js";
import { type InstallInventory, inventoryKey, parseInventory, savedInventory } from "../src/footprint/record.js";
import { readLaneCountedHits } from "../src/lane/counted-hits.js";
import { stateKeys } from "../src/model/index.js";
import { sha256Hex } from "../src/model/primitives.js";
import { dashboardInput } from "../src/render/__fixtures__/dashboard.js";
import { advanceLastEvent } from "../src/run/live-snapshot.js";
import { BUCKET, fakeBucket, INSTANCE, RUN_A, RUN_B, silentLog } from "../src/state/__fixtures__/fakes.js";
import { StateStore } from "../src/state/s3.js";

const failures = ["read failed", "invalid JSON", "object missing", "absent"] as const;
const malformed = Buffer.from("{");
const digest = sha256Hex(malformed);

it.each(["saved", "write failed", "unread prior"] as const)(
  "publishes a later event clock with reach details %s",
  async (mode) => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    let wall = Date.parse("2026-01-01T00:00:00Z");
    const scenario = new DemoScenario("attack", { wall: () => wall });
    wall += 200000;
    const snap = await scenario.snapshot();
    const c = snap.cases[0];
    if (!c) throw new Error("Expected case");
    if (mode !== "unread prior") c.blast_radius.tested_count = 1;
    else
      for (const row of snap.cases)
        for (const k of Object.keys(reachFields) as (keyof typeof reachFields)[]) delete row.blast_radius[k];
    await store.putLiveSnapshotBytes(Buffer.from(JSON.stringify(snap)), digest);
    if (mode === "write failed")
      bucket.failPut = (k) => (k.includes("/reach-v1/") && !k.endsWith(".outcome.json") ? new Error() : null);
    wall += 10000;
    const clock = new Date(wall).toISOString();
    expect(await advanceLastEvent(store, silentLog, clock, wall)).toBe(true);
    await new Promise((resolve) => setImmediate(resolve));
    const got = await store.getBytesWithEtag(store.liveSnapshotKey());
    if (!got) throw new Error("Expected clock snapshot");
    const restored = await restoreSnapshot(
      JSON.parse(Buffer.from(got.bytes).toString()),
      store.liveSnapshotKey(),
      got.reach,
      (k) => store.getBytes(k),
    );
    expect(restored.now.last_event_at).toBe(clock);
    if (mode === "unread prior") expect(got.reach).toBeUndefined();
    else {
      expect(got.reach).toMatch(/^outcome:/);
      const outcomes = [...bucket.objects.keys()].filter((k) => k.endsWith(".outcome.json"));
      expect(outcomes.map((k) => bucket.getJson(k))).toEqual([
        mode === "saved"
          ? { state: "saved", reference: expect.stringMatching(/^[0-9a-f]{64}$/) }
          : { state: "failed", reason: "write failed" },
      ]);
    }
    if (mode === "unread prior") {
      expect(restored.cases[0]?.blast_radius.missing).toContainEqual([
        "Reach details could not be read (object missing).",
      ]);
    } else {
      expect(restored.cases[0]?.blast_radius.tested_count).toBe(1);
    }
  },
);

it.each(["saved", "write failed", "invalid JSON"] as const)(
  "publishes the inventory with certificate details %s",
  async (mode) => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const writer = {
      putIfAbsent: async (key: string, bytes: Uint8Array, metadata?: Record<string, string>) => {
        await store.putBytesOnce(`${store.prefix}/${key}`, bytes, "application/json", undefined, metadata);
        return "written" as const;
      },
    };
    const base = eksRemovalScan();
    const cert = "arn:aws:acm:us-east-1:123456789012:certificate/01234567-89ab-cdef-0123-456789abcdef";
    let inventory: InstallInventory = { ...base, stranded_certificates: [cert] };
    if (mode === "invalid JSON") {
      await writeInventory(writer, RUN_A, inventory);
      await new Promise((resolve) => setImmediate(resolve));
      const sibling = [...bucket.objects.keys()].find((k) => k.endsWith(".extras.json"));
      if (!sibling) throw new Error("Expected certificate details");
      bucket.objects.set(sibling, malformed);
      const prior = parseInventory(await newestInventory(store)());
      if (!prior) throw new Error("Expected prior inventory");
      inventory = prior;
    }
    if (mode === "write failed") bucket.failPut = (k) => (k.endsWith(".extras.json") ? new Error() : null);
    await writeInventory(writer, RUN_B, inventory);
    await new Promise((resolve) => setImmediate(resolve));
    const key = `${store.prefix}/${inventoryKey(RUN_B)}`;
    expect(bucket.getJson(key)).toEqual(savedInventory(base));
    const result = parseInventory(await newestInventory(store)());
    if (!result) throw new Error("Expected inventory");
    if (mode === "saved") {
      expect(result.stranded_certificates).toEqual([cert]);
      expect(footprintSections({ kind: "inventory", inventory: result })).toContain(cert);
      expect(footprintText(result).join(" ")).toContain(cert);
      const partial = footprintSections({
        kind: "inventory",
        inventory: { ...result, certificate_details_unread: "read failed" },
      });
      expect(partial).toContain(cert);
      expect(partial).toContain("read failed");
    } else {
      expect(bucket.metadata.get(key)?.extras).toEqual(
        mode === "write failed" ? expect.stringMatching(/^outcome:/) : `not saved: ${mode}`,
      );
      expect(result.certificate_details_unread).toBe(mode);
      expect(footprintText(result).join(" ")).toContain(
        mode === "write failed" ? "not saved: write failed" : "could not be read (invalid JSON)",
      );
    }
  },
);

it.each(["saved", "write failed", "invalid JSON"] as const)(
  "publishes both boards with candidate and pack details %s",
  async (mode) => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    let board = {
      ...dashboardInput(),
      pack_inputs: [{ pack: "crypto-signing", kind: "kms.key", observed: 1 }],
    } as ReturnType<typeof dashboardInput>;
    if (mode === "invalid JSON") {
      await store.putDashboardInput(RUN_A, board);
      await new Promise((resolve) => setImmediate(resolve));
      const sibling = [...bucket.objects.keys()].find((k) => k.includes("/extras-v1/"));
      if (!sibling) throw new Error("Expected dashboard extras");
      bucket.objects.set(sibling, malformed);
      const prior = await store.getDashboardCurrent();
      if (!prior) throw new Error("Expected prior board");
      board = prior.input;
    }
    if (mode === "write failed")
      bucket.failPut = (k) => (k.includes("/extras-v1/") && !k.endsWith(".outcome.json") ? new Error() : null);
    await store.putDashboardInput(RUN_B, board);
    await new Promise((resolve) => setImmediate(resolve));
    if (mode !== "saved") {
      for (const key of [stateKeys.dashboardCurrent(store.scope), stateKeys.dashboardRunInput(store.scope, RUN_B)])
        expect(bucket.metadata.get(key)?.extras).toEqual(
          mode === "write failed" ? expect.stringMatching(/^outcome:/) : `not saved: ${mode}`,
        );
    }
    for (const result of [(await store.getDashboardCurrent())?.input, await store.getDashboardRunInput(RUN_B)]) {
      expect(result?.run).toEqual(board.run);
      if (mode === "saved") {
        expect(result?.pack_inputs).toEqual(board.pack_inputs);
        const partial = unadoptedPackRows({ ...board, extras_unread: true, extras_reason: "invalid fields" }).join(" ");
        expect(partial).toContain("invalid fields");
        expect(partial).toContain('data-key="pack-crypto-signing"');
      } else {
        expect(result?.extras_reason).toBe(mode);
        expect(unadoptedPackRows(result ?? null).join(" ")).toContain(
          mode === "write failed" ? "not saved: write failed" : "could not be read (invalid JSON)",
        );
      }
    }
  },
);

it.each(failures)("keeps the base inventory when certificate details are %s", async (mode) => {
  const base = eksRemovalScan();
  const bytes = Buffer.from(JSON.stringify(base));
  const key = `prefix/${inventoryKey(RUN_B)}`;
  const sibling = `${key}.${sha256Hex(bytes)}.extras.json`;
  const raw = await newestInventory({
    prefix: "prefix",
    listKeys: async () => ({ keys: mode === "absent" ? [key] : [key, sibling], complete: true }),
    getBytes: (k) => {
      if (k === key) return Promise.resolve(bytes);
      if (mode === "read failed") return Promise.reject(new Error());
      return Promise.resolve(mode === "invalid JSON" ? malformed : null);
    },
  })();
  expect(parseInventory(raw)).toEqual({ ...base, ...(mode !== "absent" && { certificate_details_unread: mode }) });
});

it.each(failures)("keeps the live case when reach details are %s", async (mode) => {
  let wall = Date.parse("2026-01-01T00:00:00Z");
  const scenario = new DemoScenario("attack", { wall: () => wall });
  wall += 200000;
  const snap = await scenario.snapshot();
  const restored = await restoreSnapshot(snap, "live/snapshot.json", mode === "absent" ? undefined : digest, () => {
    if (mode === "read failed") return Promise.reject(new Error());
    return Promise.resolve(mode === "invalid JSON" ? malformed : null);
  });
  expect(restored.cases[0]?.case_id).toBe(snap.cases[0]?.case_id);
  if (mode === "absent") expect(restored).toEqual(snap);
  else expect(restored.cases[0]?.blast_radius.missing).toContainEqual([`Reach details could not be read (${mode}).`]);
});

it.each(failures)("keeps the current and historical boards when pack and candidate details are %s", async (mode) => {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const board = dashboardInput();
  await store.putDashboardInput(RUN_B, board);
  for (const [key, meta] of bucket.metadata)
    if (key.includes("/dashboard/")) meta.extras = mode === "absent" ? "empty" : digest;
  const sibling = `${store.prefix}/dashboard/extras-v1/${digest}.json`;
  if (mode === "invalid JSON") bucket.objects.set(sibling, malformed);
  if (mode === "read failed") bucket.failGet = (k) => (k === sibling ? new Error() : null);
  for (const got of [(await store.getDashboardCurrent())?.input, await store.getDashboardRunInput(RUN_B)]) {
    expect(got?.run).toEqual(board.run);
    expect(got?.extras_reason).toBe(mode === "absent" ? undefined : mode);
  }
});

it.each(failures)("keeps other install checks when one check's history is %s", async (mode) => {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const good = { check: "dns_delegation" as const, at: "2026-01-01T00:00:00Z", answer: null };
  await writeInstallCheckRecord(store, good);
  const id = "org_trusted_access";
  const key = `${store.prefix}/console/install-checks/${id}/slot-0.json`;
  if (mode !== "absent") bucket.objects.set(key, malformed);
  if (mode === "read failed") bucket.failGet = (k) => (k === key ? new Error() : null);
  const errors = new Map<string, string>();
  const source = {
    prefix: store.prefix,
    listKeys: store.listKeys.bind(store),
    getBytes: (k: string) => (mode === "object missing" && k === key ? Promise.resolve(null) : store.getBytes(k)),
  };
  const history = await readInstallCheckHistory(source, 20, (check, reason) => errors.set(check, reason));
  expect(history.dns_delegation?.[0]).toMatchObject(good);
  expect(errors.get(id)).toBe(mode === "absent" ? undefined : mode);
});

it.each(failures)(
  "identifies the missing or unreadable matches for a lane rule when the record is %s",
  async (mode) => {
    const read = () =>
      readLaneCountedHits(
        {
          prefix: "prefix",
          listKeys: async () => ({ keys: mode === "absent" ? [] : ["cycle"], complete: true }),
          getBytes: () => {
            if (mode === "read failed") return Promise.reject(new Error());
            return Promise.resolve(mode === "object missing" ? null : malformed);
          },
        },
        "LR-13",
      );
    if (mode === "absent") expect(await read()).toEqual([]);
    else await expect(read()).rejects.toMatchObject({ reason: mode });
  },
);

it.each(["absent", "invalid JSON", "read failed"] as const)(
  "shows the reason when a run's delivery receipt is %s",
  async (mode) => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const key = stateKeys.runDelivery(store.scope, RUN_B);
    if (mode === "invalid JSON") bucket.objects.set(key, malformed);
    if (mode === "read failed") bucket.failGet = (k) => (k === key ? new Error() : null);
    const ctx = { deps: { log: silentLog } } as RequestContext;
    const result = await readRunDelivery(ctx, store, RUN_B);
    const words = deliveryReceiptWords(result).join(" ");
    expect(words).toContain(mode === "absent" ? "not recorded" : `could not be read. (${mode})`);
  },
);
