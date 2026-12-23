import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { ConsoleStore } from "../console/store.js";
import { EID, evidence, llmCache, manifest, receipt, SHA_A, SHA_B } from "../model/__fixtures__/samples.js";
import { type LoadedConfig, WardenConfig } from "../model/config.js";
import { type SnapshotManifest, stateKeys } from "../model/manifest.js";
import { CollectorReceipt, ReadObservation } from "../model/receipt.js";
import { latestEnrolmentAnchor } from "../policy/enrolments.js";
import {
  BUCKET,
  boardFor,
  fakeBucket,
  INSTANCE,
  manifestFor,
  RUN_A,
  RUN_B,
  RUN_C,
  silentLog,
  snapshotFor,
} from "./__fixtures__/fakes.js";
import { isStateError } from "./errors.js";
import { FindingsBoard, PostRecord, StateStore } from "./s3.js";
import { BundleReader } from "./show.js";
import { walkChain } from "./verify.js";

function storeOn(bucket = fakeBucket()) {
  return {
    bucket,
    store: new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog }),
  };
}

describe("manifest read observations across consumers", () => {
  const observations: ReadObservation[] = [
    { subject: "defend_inventory", status: "absent" },
    {
      subject: "ecs_egress_cidr",
      status: "unread",
      cause: "AccessDenied",
      denial: {
        permission: "cloudformation:DescribeStacks",
        role: "arn:aws:iam::123456789012:role/Watch",
      },
    },
    {
      subject: "tick_overlay",
      status: "stale",
      cause: "ServiceUnavailable",
      observed_at: "2026-10-20T08:00:00.000Z",
      previous_run_id: RUN_A,
    },
  ];

  it("refuses stale provenance missing either the run or time", () => {
    const stale = observations.find((entry) => entry.status === "stale");
    expect(ReadObservation.safeParse({ ...stale, previous_run_id: undefined }).success).toBe(false);
    expect(ReadObservation.safeParse({ ...stale, observed_at: undefined }).success).toBe(false);
  });

  async function stored() {
    const { bucket, store } = storeOn();
    const m = manifestFor(RUN_B);
    const withObservations: SnapshotManifest = {
      ...m,
      enrolments_head: null,
      enrolments_count: 2,
      coverage: {
        ...m.coverage,
        receipts: [
          {
            ...receipt(),
            errors: [
              { api: "cloudformation:DescribeStacks", code: "AccessDenied", count: 1 },
              { api: "s3:GetObject", code: "ServiceUnavailable", count: 1 },
            ],
            read_observations: observations,
          },
        ],
      },
    };
    await store.putManifest(withObservations);
    return { bucket, store, withObservations };
  }

  it("the scanner reads all three states and an older receipt retains its exact shape", async () => {
    expect(CollectorReceipt.parse(receipt())).toEqual(receipt());
    const { store, bucket, withObservations } = await stored();
    const wire = bucket.getJson(stateKeys.manifest(INSTANCE, RUN_B));
    expect(wire).toMatchObject({
      coverage: {
        receipts: [
          {
            errors: [
              { api: "cloudformation:DescribeStacks", code: "AccessDenied", count: 1 },
              { api: "s3:GetObject", code: "ServiceUnavailable", count: 1 },
            ],
          },
        ],
      },
    });
    expect(JSON.stringify(wire)).not.toContain("read_observations");
    await expect(store.getManifest(RUN_B)).resolves.toEqual(withObservations);
  });

  it.each(["AccessDenied", "TimeoutError", "STATE_OBJECT_INVALID"] as const)(
    "returns a failed coverage receipt when the observations sidecar is denied, timed out or malformed (%s)",
    async (cause) => {
      const { store, bucket } = await stored();
      const key = stateKeys.readObservations(INSTANCE, RUN_B);
      if (cause === "STATE_OBJECT_INVALID") bucket.objects.set(key, Buffer.from("{broken"));
      else
        bucket.failGet = (name) => (name === key ? Object.assign(new Error("fixture fault"), { name: cause }) : null);
      const manifest = await store.getManifest(RUN_B);
      expect(manifest?.coverage.receipts).toEqual(
        expect.arrayContaining([
          expect.objectContaining({
            status: "FAILED",
            errors: [expect.objectContaining({ api: "s3:GetObject", code: cause })],
            read_observations: [expect.objectContaining({ subject: "receipt_observations", status: "unread" })],
          }),
        ]),
      );
    },
  );

  it("the console reads the manifest with observations", async () => {
    const { store } = await stored();
    const loaded = {
      config: WardenConfig.parse({
        instance_id: INSTANCE,
        state: { bucket: BUCKET },
        admission: { managers: ["system:serviceaccount:argocd:argocd-application-controller"] },
      }),
    } as LoadedConfig;
    const consoleStore = new ConsoleStore(store, loaded, () => new Date("2026-10-20T09:00:00.000Z"));
    expect((await consoleStore.latestManifest())?.coverage.receipts[0]?.read_observations).toEqual(observations);
  });

  it("the verifier links the manifest with observations", async () => {
    const { store } = await stored();
    const walk = await walkChain(store, await store.listRuns());
    expect(walk.links.map((link) => link.run_id)).toEqual([RUN_B]);
    expect(walk.unreadable).toEqual([]);
  });

  it("the scan gate's credential anchor reader accepts the manifest with observations", async () => {
    const { store } = await stored();
    await expect(latestEnrolmentAnchor(store, await store.listRuns())).resolves.toMatchObject({ count: 2 });
  });

  it("the CLI bundle reader reads the manifest with observations", async () => {
    const { store } = await stored();
    const view = await new BundleReader(store).run(RUN_B);
    expect(view?.manifest?.coverage.receipts[0]?.read_observations).toEqual(observations);
  });
});

describe("StateStore.verifyLock", () => {
  it("passes on versioning + Object Lock COMPLIANCE with enough default retention", async () => {
    const { store } = storeOn();
    await expect(store.verifyLock(400)).resolves.toEqual({
      versioning: "Enabled",
      object_lock_enabled: true,
      mode: "COMPLIANCE",
      retention_days: 400,
    });
  });

  it("accepts a retention expressed in years", async () => {
    const { bucket, store } = storeOn();
    bucket.lock = { enabled: true, mode: "COMPLIANCE", years: 2 };
    await expect(store.verifyLock(400)).resolves.toMatchObject({ retention_days: 730 });
  });

  type Mutate = (b: ReturnType<typeof fakeBucket>) => void;
  const cases: [string, Mutate, RegExp][] = [
    [
      "versioning suspended",
      (b) => {
        b.versioning = "Suspended";
      },
      /versioning Suspended/,
    ],
    [
      "lock disabled",
      (b) => {
        b.lock = { enabled: false };
      },
      /object lock disabled/,
    ],
    [
      "no lock configuration",
      (b) => {
        b.lock = null;
      },
      /unreadable/,
    ],
    [
      "governance mode",
      (b) => {
        b.lock = { enabled: true, mode: "GOVERNANCE", days: 400 };
      },
      /retention mode GOVERNANCE/,
    ],
    [
      "retention too short",
      (b) => {
        b.lock = { enabled: true, mode: "COMPLIANCE", days: 30 };
      },
      /default retention 30 < 400 d/,
    ],
    [
      "api failure",
      (b) => {
        b.lockError = new Error("AccessDenied");
      },
      /unreadable/,
    ],
  ];
  it.each(cases)("fails loudly on %s", async (_name, mutate, message) => {
    const { bucket, store } = storeOn();
    mutate(bucket);
    await expect(store.verifyLock(400)).rejects.toThrow(message);
    await expect(store.verifyLock(400)).rejects.toMatchObject({ code: "STATE_LOCK_UNVERIFIED", exitCode: 1 });
  });
});

describe("StateStore objects", () => {
  it("round-trips a manifest as canonical JSON under the instance prefix and reads absence as null", async () => {
    const { bucket, store } = storeOn();
    await expect(store.getManifest(RUN_B)).resolves.toBeNull();
    await store.putManifest(manifest());
    const key = stateKeys.manifest(INSTANCE, RUN_B);
    expect([...bucket.objects.keys()]).toEqual([key]);
    expect(
      Buffer.from(bucket.objects.get(key) ?? [])
        .toString("utf8")
        .startsWith('{"aggregates_ref":'),
    ).toBe(true);
    await expect(store.getManifest(RUN_B)).resolves.toEqual(manifest());
  });

  it("refuses to write an invalid object and nothing reaches the bucket", async () => {
    const { bucket, store } = storeOn();
    await expect(store.putManifest({ ...manifest(), chain_hash: SHA_A })).rejects.toMatchObject({
      code: "STATE_OBJECT_INVALID",
    });
    expect(bucket.trace).toEqual([]);
  });

  it("rejects an object that fails its schema on read", async () => {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), { ...manifest(), state: "DONE" });
    await expect(store.getManifest(RUN_B)).rejects.toMatchObject({ code: "STATE_OBJECT_INVALID" });
    bucket.objects.set(stateKeys.manifest(INSTANCE, RUN_B), new Uint8Array(Buffer.from("not json")));
    await expect(store.getManifest(RUN_B)).rejects.toThrow(/not JSON/);
  });

  it("gzips snapshots and boards and recomputes the board's report_hash on read", async () => {
    const { bucket, store } = storeOn();
    await store.putSnapshot(snapshotFor(RUN_B));
    await store.putFindings(boardFor(RUN_B));
    const gz = bucket.objects.get(stateKeys.snapshot(INSTANCE, RUN_B)) ?? new Uint8Array();
    expect([gz[0], gz[1]]).toEqual([0x1f, 0x8b]);
    await expect(store.getSnapshot(RUN_B)).resolves.toEqual(snapshotFor(RUN_B));
    await expect(store.getFindings(RUN_B)).resolves.toEqual(boardFor(RUN_B));
    const index = { v: 1 as const, run_id: RUN_B, entries: { [SHA_A]: "2026-09-20T06:00:00Z" } };
    await store.putResolvedIndex(index);
    await expect(store.getResolvedIndex()).resolves.toEqual(index);
    // The baseline read keeps the evidence and drops the events at the boundary.
    await expect(store.getBaselineSnapshot(RUN_B)).resolves.toEqual({ ...snapshotFor(RUN_B), events: [] });

    const edited = { ...boardFor(RUN_B), findings: [{ ...boardFor(RUN_B).findings[0], age_days: 9 }] };
    expect(FindingsBoard.safeParse(edited).success).toBe(false);
    bucket.objects.set(
      stateKeys.findings(INSTANCE, RUN_B),
      new Uint8Array(gzipSync(Buffer.from(JSON.stringify(edited), "utf8"))),
    );
    await expect(store.getFindings(RUN_B)).rejects.toThrow(/report_hash/);
  });

  it("caps raw and inflated sizes", async () => {
    const { bucket, store } = storeOn();
    const small = new StateStore({
      s3: bucket.client,
      bucket: BUCKET,
      instance_id: INSTANCE,
      max_inflated_bytes: 64,
      log: silentLog,
    });
    await store.putSnapshot(snapshotFor(RUN_B));
    await expect(small.getSnapshot(RUN_B)).rejects.toThrow(/inflate/);
    const tiny = new StateStore({
      s3: bucket.client,
      bucket: BUCKET,
      instance_id: INSTANCE,
      max_object_bytes: 8,
      log: silentLog,
    });
    await expect(tiny.getSnapshot(RUN_B)).rejects.toThrow(/exceeds 8 bytes/);
  });

  it("only touches keys under its own prefix and objects of its own instance", async () => {
    const { bucket, store } = storeOn();
    await expect(store.getBytes("wardensec/other/runs/x.json")).rejects.toMatchObject({ code: "STATE_KEY_FOREIGN" });
    await expect(store.getBytes("wardensec/wardensec/../x")).rejects.toMatchObject({ code: "STATE_KEY_FOREIGN" });
    await expect(store.putManifest({ ...manifest(), instance_id: "sat-1" })).rejects.toMatchObject({
      code: "STATE_KEY_FOREIGN",
    });
    expect(bucket.trace).toEqual([]);
  });

  it("wraps a PutObject failure as STATE_WRITE_FAILED naming the key", async () => {
    const { bucket, store } = storeOn();
    bucket.failPut = (key) => (key.includes("/aggregates/") ? new Error("SlowDown") : null);
    await expect(
      store.putAggregates({ fingerprint_key_id: "0123456789abcdef", warm_days: 0, daily: {} }),
    ).rejects.toMatchObject({
      code: "STATE_WRITE_FAILED",
      key: stateKeys.aggregates(INSTANCE),
    });
    await expect(store.getAggregates()).resolves.toBeNull();
  });

  it("writes every cited evidence record under evidence/<run_id>/<eid>.json", async () => {
    const { bucket, store } = storeOn();
    const other = { ...evidence(), eid: "e/2222222222Ab" };
    await store.putEvidence(RUN_B, [evidence(), other], 1);
    expect([...bucket.objects.keys()].sort()).toEqual(
      [stateKeys.evidence(INSTANCE, RUN_B, EID), stateKeys.evidence(INSTANCE, RUN_B, "e/2222222222Ab")].sort(),
    );
    await expect(store.getEvidence(RUN_B, EID)).resolves.toEqual(evidence());
    await store.putEvidence(RUN_B, []);
  });

  it("serves the llm cache only while unexpired and only under its own key", async () => {
    const { bucket, store } = storeOn();
    await store.putLlmCache(llmCache());
    await expect(store.getLlmCache(SHA_A, new Date("2026-09-20T00:00:00Z"))).resolves.toEqual(llmCache());
    await expect(store.getLlmCache(SHA_A, new Date("2026-10-08T06:00:00Z"))).resolves.toBeNull();
    await expect(store.getLlmCache(SHA_B, new Date("2026-09-20T00:00:00Z"))).resolves.toBeNull();
    bucket.putJson(stateKeys.llmCache(INSTANCE, SHA_B), llmCache());
    await expect(store.getLlmCache(SHA_B, new Date("2026-09-20T00:00:00Z"))).rejects.toThrow(/differs from its path/);
  });

  it("stores post records and the ledger head", async () => {
    const { store } = storeOn();
    const post = {
      run_id: RUN_B,
      instance_id: INSTANCE,
      posted_at: "2026-09-08T06:21:00Z",
      push_status: 200 as const,
      digest_sha256: SHA_A,
      attempts: 1,
      payloads: 1,
    };
    await store.putPost(post);
    await expect(store.getPost(RUN_B)).resolves.toEqual(post);
    expect(PostRecord.safeParse({ ...post, push_status: "pending" }).success).toBe(false);
    expect(PostRecord.safeParse({ ...post, push_status: "SINK_UNREACHABLE" }).success).toBe(true);
    await expect(store.getLedgerHead()).resolves.toBeNull();
  });

  it("writes the console intent key once and refuses a second write", async () => {
    // The key is the install's, not a pod's, and a replica that rewrote it would refuse every form the others had
    // already issued. If-None-Match is what makes the write land once however many replicas start at the same moment.
    const { bucket, store } = storeOn();
    const record = { v: 1 as const, created: "2026-09-12T10:00:00.000Z", key: Buffer.alloc(32, 1).toString("base64") };
    await expect(store.getConsoleIntentKey()).resolves.toBeNull();
    await store.putConsoleIntentKey(record);
    await expect(store.getConsoleIntentKey()).resolves.toEqual(record);
    await expect(store.putConsoleIntentKey({ ...record, key: Buffer.alloc(32, 2).toString("base64") })).rejects.toThrow(
      /conditional PutObject lost/,
    );
    await expect(store.getConsoleIntentKey()).resolves.toEqual(record);
    expect(bucket.contentTypes.get(stateKeys.consoleIntentKey(INSTANCE))).toBe("application/json");
    bucket.putJson(stateKeys.consoleIntentKey(INSTANCE), { ...record, key: "short" });
    await expect(store.getConsoleIntentKey()).rejects.toThrow(/key/);
  });
});

describe("StateStore.listRuns", () => {
  it("drains pagination, pairs manifest, post and start objects, ignores strays and orders newest first", async () => {
    const { bucket, store } = storeOn();
    bucket.pageSize = 2;
    for (const run of [RUN_A, RUN_B, RUN_C]) bucket.putJson(stateKeys.manifest(INSTANCE, run), manifestFor(run));
    bucket.putJson(stateKeys.post(INSTANCE, RUN_A), {});
    // The tick gate's start marker is a third object per run, so RUN_KEY_RE has to know it or every call warns
    // "unexpected object under runs/" and the run it belongs to disappears from the listing.
    bucket.putJson(stateKeys.runStart(INSTANCE, RUN_B), {});
    bucket.putJson(`wardensec/${INSTANCE}/runs/notes.txt`, {});
    bucket.putJson(`wardensec/${INSTANCE}/snapshots/${RUN_A}.json.gz`, {});
    bucket.putJson(`wardensec/other/runs/${RUN_C}.manifest.json`, {});
    await expect(store.listRuns()).resolves.toEqual([
      { run_id: RUN_C, manifest: true, post: false, started: false },
      { run_id: RUN_B, manifest: true, post: false, started: true },
      { run_id: RUN_A, manifest: true, post: true, started: false },
    ]);
    expect(bucket.trace.filter((t) => t.startsWith("s3:list")).length).toBe(3);
  });

  it("returns an empty listing on an empty prefix", async () => {
    const { store } = storeOn();
    await expect(store.listRuns()).resolves.toEqual([]);
  });

  it("propagates a listing failure untouched", async () => {
    const { bucket, store } = storeOn();
    bucket.failList = new Error("AccessDenied");
    await expect(store.listRuns()).rejects.toThrow("AccessDenied");
    expect(isStateError(new Error("x"))).toBe(false);
  });
});

describe("StateStore.listKeys startAfter", () => {
  it("lists only the keys after a key inside the directory, and refuses one outside it", async () => {
    const { bucket, store } = storeOn();
    bucket.pageSize = 1;
    const dir = `wardensec/${INSTANCE}/console/defend/acts/`;
    for (const h of ["2026010100", "2026010101", "2026010102"]) bucket.putJson(`${dir}${h}/${"a".repeat(64)}.json`, {});
    const r = await store.listKeys(dir, { startAfter: `${dir}2026010101` });
    expect(r).toEqual({
      keys: [`${dir}2026010101/${"a".repeat(64)}.json`, `${dir}2026010102/${"a".repeat(64)}.json`],
      complete: true,
    });
    expect((await store.listKeys(dir, { maxPages: 1 })).complete).toBe(false);
    await expect(store.listKeys(dir, { startAfter: `wardensec/${INSTANCE}/runs/x` })).rejects.toThrow(/outside/);
  });
});

describe("a log-profile store keeps its objects under profiles/log/", () => {
  it("prefixes every key with the profile, apart from the full profile's keys", async () => {
    const { bucket } = storeOn();
    const store = new StateStore({
      s3: bucket.client,
      bucket: BUCKET,
      instance_id: INSTANCE,
      profile: "log",
      log: silentLog,
    });
    expect(store.prefix).toBe(`wardensec/${INSTANCE}/profiles/log`);
    await store.putManifest(manifestFor(RUN_B));
    expect(bucket.objects.has(stateKeys.manifest({ instance_id: INSTANCE, profile: "log" }, RUN_B))).toBe(true);
    expect(bucket.objects.has(stateKeys.manifest(INSTANCE, RUN_B))).toBe(false);
  });
});
