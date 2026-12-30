import { Readable } from "node:stream";
import { gunzipSync, gzipSync } from "node:zlib";
import type { NodeHttpHandler } from "@smithy/node-http-handler";
import { describe, expect, it } from "vitest";
import { s3ClientOf } from "../aws/s3-client.js";
import { ConsoleStore } from "../console/store.js";
import { aggregates, EID, evidence, llmCache, manifest, receipt, SHA_A, SHA_B } from "../model/__fixtures__/samples.js";
import type { SweepState } from "../model/blast-sweep.js";
import type { CaseIndexEntry } from "../model/case-index.js";
import { type LoadedConfig, WardenConfig } from "../model/config.js";
import { type SnapshotManifest, stateKeys } from "../model/manifest.js";
import { CollectorReceipt, ReadObservation } from "../model/receipt.js";
import { ResolvedIndex, RevocationHistory } from "../model/resolved.js";
import { ScopedHistory } from "../model/scoped-history.js";
import { RoutingHttpHandler } from "../net/http.js";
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
import { FindingsBoard, OBJECTS_LIST_MAX_BYTES, objectBytes, PostRecord, StateStore } from "./s3.js";
import { BundleReader } from "./show.js";
import { walkChain } from "./verify.js";

function storeOn(bucket = fakeBucket()) {
  return {
    bucket,
    store: new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog }),
  };
}

describe("writes the store's own reads would refuse", () => {
  const sized = (over: { max_object_bytes?: number; max_inflated_bytes?: number }) => {
    const bucket = fakeBucket();
    const opts = { s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog, ...over };
    return { bucket, store: new StateStore(opts) };
  };
  const refusal = (key: string, measure: "stored" | "inflated", bytes: number, maxBytes: number) => ({
    name: "UnreadableWrite",
    code: "STATE_OBJECT_INVALID",
    key,
    measure,
    bytes,
    maxBytes,
  });

  it("writes a manifest at the read ceiling and refuses one a byte over it, its observations included", async () => {
    const key = stateKeys.manifest(INSTANCE, RUN_A);
    const base = manifestFor(RUN_A);
    const m: SnapshotManifest = {
      ...base,
      coverage: {
        ...base.coverage,
        receipts: [{ ...receipt(), read_observations: [{ subject: "defend_inventory", status: "absent" }] }],
      },
    };
    const free = sized({});
    await free.store.putManifest(m);
    const size = free.bucket.objects.get(key)?.byteLength ?? 0;
    const at = sized({ max_object_bytes: size });
    await at.store.putManifest(m);
    await expect(at.store.getManifest(RUN_A)).resolves.toMatchObject({ run_id: RUN_A });
    for (const [over, measure] of [
      [{ max_object_bytes: size - 1 }, "stored"],
      [{ max_inflated_bytes: size - 1 }, "inflated"],
    ] as const) {
      const { bucket, store } = sized(over);
      await expect(store.putManifest(m)).rejects.toMatchObject(refusal(key, measure, size, size - 1));
      expect(bucket.objects.size).toBe(0);
    }
  });

  it("refuses observations past either ceiling before it writes them or their manifest", async () => {
    const key = stateKeys.readObservations(INSTANCE, RUN_A);
    const base = manifestFor(RUN_A);
    const read_observations = Array.from({ length: 64 }, (_, i) => ({
      subject: `subject_${i}_${"x".repeat(40)}`,
      status: "absent" as const,
    }));
    const m: SnapshotManifest = {
      ...base,
      coverage: { ...base.coverage, receipts: [{ ...receipt(), read_observations }] },
    };
    const free = sized({});
    await free.store.putManifest(m);
    const size = free.bucket.objects.get(key)?.byteLength ?? 0;
    expect(size).toBeGreaterThan(free.bucket.objects.get(stateKeys.manifest(INSTANCE, RUN_A))?.byteLength ?? size);
    const at = sized({ max_object_bytes: size, max_inflated_bytes: size });
    await at.store.putManifest(m);
    await expect(at.store.getManifest(RUN_A)).resolves.toMatchObject({
      coverage: { receipts: [{ read_observations }] },
    });
    for (const [over, measure] of [
      [{ max_object_bytes: size - 1 }, "stored"],
      [{ max_inflated_bytes: size - 1 }, "inflated"],
    ] as const) {
      const { bucket, store } = sized(over);
      await expect(store.putManifest(m)).rejects.toMatchObject(refusal(key, measure, size, size - 1));
      expect(bucket.objects.size).toBe(0);
    }
  });

  it("holds a snapshot to both the stored and the inflated ceiling", async () => {
    const key = stateKeys.snapshot(INSTANCE, RUN_A);
    const snapshot = snapshotFor(RUN_A);
    const free = sized({});
    await free.store.putSnapshot(snapshot);
    const gz = free.bucket.objects.get(key) ?? new Uint8Array();
    const inflated = gunzipSync(gz).byteLength;
    const at = sized({ max_object_bytes: gz.byteLength, max_inflated_bytes: inflated });
    await at.store.putSnapshot(snapshot);
    await expect(at.store.getSnapshot(RUN_A)).resolves.toMatchObject({ run_id: RUN_A });

    const stored = sized({ max_object_bytes: gz.byteLength - 1 });
    await expect(stored.store.putSnapshot(snapshot)).rejects.toMatchObject(
      refusal(key, "stored", gz.byteLength, gz.byteLength - 1),
    );
    const wide = sized({ max_inflated_bytes: inflated - 1 });
    await expect(wide.store.putSnapshot(snapshot)).rejects.toMatchObject(
      refusal(key, "inflated", inflated, inflated - 1),
    );
    expect(stored.bucket.objects.size + wide.bucket.objects.size).toBe(0);
  });

  it("refuses a case index past the 4 MiB its read stops at, and writes one under it", async () => {
    const entry: CaseIndexEntry = {
      case_id: SHA_A,
      merged_from: Array.from({ length: 32 }, () => SHA_A),
      opened_at: "2026-10-19T14:00:00.000Z",
      updated_at: "2026-10-19T14:00:00.000Z",
      seed_fingerprints: Array.from({ length: 64 }, () => SHA_B),
      status: "suspected",
      phase: "quiet",
      severity: "high",
      case_sha256: SHA_B,
      history: {
        changes: Array.from({ length: 24 }, () => ({
          at: "2026-10-19T14:00:00.000Z",
          case_id: SHA_A,
          kind: "merge" as const,
          absorbed: SHA_B,
        })),
      },
    };
    const index = (n: number) => ({
      v: 1 as const,
      run_id: RUN_A,
      at: "2026-10-19T14:00:00.000Z",
      cases: Array.from({ length: n }, () => entry),
    });
    const { bucket, store } = sized({});
    const key = stateKeys.runCases(INSTANCE, RUN_A);
    await expect(store.putRunCases(index(500))).rejects.toMatchObject({
      code: "STATE_OBJECT_INVALID",
      key,
      measure: "stored",
      maxBytes: 4 * 1024 * 1024,
    });
    expect(bucket.objects.size).toBe(0);
    await store.putRunCases(index(300));
    expect(bucket.objects.has(key)).toBe(true);
  });

  const resolved = { v: 1 as const, run_id: RUN_A, entries: { [SHA_A]: "2026-09-20T06:00:00Z" } };
  const scoped = { "123456789012|us-east-1": aggregates() };
  const resolvedKey = stateKeys.resolvedIndex(INSTANCE);
  const scopedKey = stateKeys.scopedHistory(INSTANCE, RUN_A);
  const revocationsKey = stateKeys.revocations(INSTANCE, RUN_A);
  type Io = (s: StateStore) => Promise<unknown>;
  const writers: [name: string, key: string, write: Io, read: Io][] = [
    [
      "findings board",
      stateKeys.findings(INSTANCE, RUN_A),
      (s) => s.putFindings(boardFor(RUN_A)),
      (s) => s.getFindings(RUN_A),
    ],
    ["aggregates", stateKeys.aggregates(INSTANCE), (s) => s.putAggregates(aggregates()), (s) => s.getAggregates()],
    ["resolved index", resolvedKey, (s) => s.putResolvedIndex(resolved), (s) => s.getResolvedIndex()],
    [
      "scoped history",
      scopedKey,
      (s) => s.putGzJsonOnce(ScopedHistory, scopedKey, scoped),
      (s) => s.getGzJson(ScopedHistory, scopedKey),
    ],
    [
      "revocations",
      revocationsKey,
      (s) => s.putGzJsonOnce(RevocationHistory, revocationsKey, []),
      (s) => s.getGzJson(RevocationHistory, revocationsKey),
    ],
    [
      "plain JSON",
      stateKeys.llmCache(INSTANCE, SHA_A),
      (s) => s.putLlmCache(llmCache()),
      (s) => s.getLlmCache(SHA_A, new Date("2026-09-20T00:00:00Z")),
    ],
    [
      "write-once JSON",
      stateKeys.evidence(INSTANCE, RUN_A, EID),
      (s) => s.putEvidence(RUN_A, [evidence()]),
      (s) => s.getEvidence(RUN_A, EID),
    ],
    [
      "overwritable gzip",
      resolvedKey,
      (s) => s.putGzJson(ResolvedIndex, resolvedKey, resolved),
      (s) => s.getGzJson(ResolvedIndex, resolvedKey),
    ],
    [
      "merged JSON, its write version included",
      resolvedKey,
      (s) => s.putVersionedJsonForMerge(ResolvedIndex, resolvedKey, resolved, null),
      async (s) => (await s.readVersionedJsonForMerge(ResolvedIndex, resolvedKey)).value,
    ],
    [
      "dashboard history, its write version included",
      stateKeys.dashboardHistory(INSTANCE),
      (s) => s.putDashboardHistory({ schema_version: 1, runs: [] }, null),
      (s) => s.getDashboardHistory(),
    ],
  ];

  it.each(writers)(
    "writes the %s at the read ceiling and sends nothing a byte over it",
    async (_, key, write, read) => {
      const free = sized({});
      await write(free.store);
      const bytes = free.bucket.objects.get(key) ?? new Uint8Array();
      const stored = bytes.byteLength;
      const inflated = bytes[0] === 0x1f ? gunzipSync(bytes).byteLength : stored;
      expect(stored).toBeGreaterThan(0);

      const at = sized({ max_object_bytes: stored, max_inflated_bytes: inflated });
      await write(at.store);
      expect(at.bucket.objects.get(key)?.byteLength).toBe(stored);
      await expect(read(at.store)).resolves.toEqual(await read(free.store));

      for (const [over, measure, size] of [
        [{ max_object_bytes: stored - 1 }, "stored", stored],
        [{ max_inflated_bytes: inflated - 1 }, "inflated", inflated],
      ] as const) {
        const { bucket, store } = sized(over);
        await expect(write(store)).rejects.toMatchObject(refusal(key, measure, size, size - 1));
        expect(bucket.trace).toEqual([]);
      }
    },
  );

  it("holds a sweep cache and an objects list to the smaller ceilings their reads stop at", async () => {
    const { bucket, store } = sized({});
    const sweep: SweepState = {
      v: 1,
      last_sweep_at: null,
      entries: Array.from({ length: 6 }, (_, i) => ({
        principal_arn: `arn:aws:iam::123456789012:role/r${i}`,
        at: "2026-10-19T14:00:00.000Z",
        ok: true,
        sim_ref: null,
        pairs: [],
        checked: Array.from({ length: 400 }, () => "x".repeat(2048)),
        gaps: [],
      })),
    };
    await expect(store.putBlastSweep(sweep, null)).rejects.toMatchObject({
      name: "UnreadableWrite",
      key: stateKeys.blastSweep(INSTANCE),
      maxBytes: 4 * 1024 * 1024,
    });
    const list = Array.from({ length: 16_500 }, (_, i) => ({
      key: `wardensec/${INSTANCE}/evidence/${"x".repeat(960)}${String(i).padStart(6, "0")}`,
      sha256: SHA_A,
      bytes: 1,
      bucket: "state",
    }));
    await expect(store.putObjectsList(RUN_A, objectBytes(JSON.stringify(list)))).rejects.toMatchObject({
      name: "UnreadableWrite",
      key: stateKeys.objects(INSTANCE, RUN_A),
      maxBytes: OBJECTS_LIST_MAX_BYTES,
    });
    expect(bucket.trace).toEqual([]);
  });
});

describe("an object past the limit of its read", () => {
  const key = `wardensec/${INSTANCE}/runs/notes.txt`;
  const reads: [name: string, read: (s: StateStore) => Promise<{ bytes: Uint8Array } | null>][] = [
    ["the current object", (s) => s.getBytesWithEtag(key, 8)],
    ["one version", (s) => s.getBytesVersion(key, "v1", 8)],
  ];
  const cases = reads.flatMap(([name, read]) => [undefined, 4].map((stated) => [name, stated, read] as const));

  it.each(cases)("ends the stream of %s when its stated length is %s", async (_, stated, read) => {
    const stream = (length: number) => {
      const sent = { bytes: 0 };
      const body = Readable.from(
        (function* () {
          for (; sent.bytes < length; sent.bytes += 1) yield Buffer.from("x");
        })(),
      );
      // The whole stream at once, as the SDK's own body offers it.
      const Body = Object.assign(body, { transformToByteArray: async () => Buffer.concat(await body.toArray()) });
      const s3 = { send: () => Promise.resolve({ Body, ContentLength: stated, ETag: '"e"' }) };
      const store = new StateStore({ s3: s3 as never, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
      return { sent, body, store };
    };
    const over = stream(64);
    await expect(read(over.store)).rejects.toMatchObject({ code: "STATE_OBJECT_INVALID", key });
    expect(over.body.destroyed).toBe(true);
    // The byte past the limit, and what the stream had already read ahead.
    expect(over.sent.bytes).toBeLessThan(16);
    const at = await read(stream(8).store);
    expect(Buffer.from(at?.bytes ?? []).toString()).toBe("xxxxxxxx");
  });

  // The run's own client and request handler, over a wire that counts what is taken from it.
  const wired = (length: number, stated: number | undefined, statusCode = 200, text?: string) => {
    const wire = { requests: 0, bytes: 0 };
    const direct = {
      handle: () => {
        wire.requests += 1;
        const body = Readable.from(
          (function* () {
            for (let i = 0; i < length; i += 1) {
              wire.bytes += 1;
              yield Buffer.from(text?.[i] ?? "x");
            }
          })(),
        );
        const headers = { etag: '"e"', ...(stated === undefined ? {} : { "content-length": String(stated) }) };
        return Promise.resolve({ response: { statusCode, headers, body } });
      },
    } as unknown as NodeHttpHandler;
    const s3 = s3ClientOf({
      region: "us-east-1",
      credentials: { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" },
      requestHandler: new RoutingHttpHandler(direct, null, {}),
    });
    return { wire, store: new StateStore({ s3, bucket: BUCKET, instance_id: INSTANCE, log: silentLog }) };
  };

  it.each(cases)("stops %s in the request handler when its stated length is %s", async (name, stated, read) => {
    const over = wired(64, stated);
    await expect(read(over.store)).rejects.toMatchObject({
      code: "STATE_OBJECT_INVALID",
      key,
      message: expect.stringContaining("object exceeds 8 bytes"),
      // What lets a writer replace the object it could not read.
      ...(name === "the current object" ? { etag: '"e"' } : {}),
    });
    expect(over.wire.requests).toBe(1);
    expect(over.wire.bytes).toBeLessThan(32);
    const at = await read(wired(8, stated).store);
    expect(Buffer.from(at?.bytes ?? []).toString()).toBe("xxxxxxxx");
  });

  it.each(reads)("still reads S3's own error past the limit: %s", async (_, read) => {
    const text = "<Error><Code>NoSuchKey</Code><Message>gone</Message></Error>";
    await expect(read(wired(text.length, undefined, 404, text).store)).resolves.toBeNull();
  });
});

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
