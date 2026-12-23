import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { event, evidence } from "../model/__fixtures__/samples.js";
import { eidFor } from "../model/index.js";
import { stateKeys } from "../model/manifest.js";
import { settledHeapBytes } from "../run/__fixtures__/heap.js";
import { BUCKET, fakeBucket, INSTANCE, RUN_A, RUN_B, silentLog } from "./__fixtures__/fakes.js";
import { canonicalJson } from "./chain.js";
import { type Snapshot as SnapshotDoc, StateStore } from "./s3.js";

// The baseline snapshot is the largest object a run reads: yesterday's whole estate. The run keeps the evidence for
// the differ and nothing else, so once the run drops what the read returned, nothing of the document may still be
// held — not the parsed records, not the raw JSON they came from, not yesterday's events. A schema library that
// remembers its last input would hold all of it through every later step (rules, model, render, persist).

const RECORDS = 6000;

function largeSnapshot(runId = RUN_B, records = RECORDS): SnapshotDoc {
  const base = evidence();
  const ev = Array.from({ length: records }, (_, i) => ({
    ...base,
    eid: eidFor(base.kind, base.source.account, base.source.region, `user-${i}`),
    material: { ...base.material, UserName: `user-${i}`, Tags: [{ Key: "team", Value: `t-${i % 50}` }] },
  }));
  const one = event();
  const events = Array.from({ length: records }, (_, i) => ({
    ...one,
    tid: `t/${i.toString(16).padStart(8, "0")}-0000-4000-8000-${i.toString(16).padStart(12, "0")}`,
  }));
  return { schema_version: "1.0", run_id: runId, instance_id: INSTANCE, evidence: ev, events };
}

function seed(bucket: ReturnType<typeof fakeBucket>, snapshot: SnapshotDoc): void {
  const gz = gzipSync(Buffer.from(canonicalJson(snapshot), "utf8"));
  bucket.objects.set(stateKeys.snapshot(INSTANCE, snapshot.run_id), new Uint8Array(gz));
}

describe("StateStore.getBaselineSnapshot on a large snapshot", () => {
  it("holds nothing of the document once the caller drops the result", async () => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    seed(bucket, largeSnapshot());
    seed(bucket, largeSnapshot(RUN_A, 10));

    // A first, small read compiles the parsers; the measured one then counts data only.
    await store.getBaselineSnapshot(RUN_A);
    const before = await settledHeapBytes();
    let read: SnapshotDoc | null = await store.getBaselineSnapshot(RUN_B);
    const held = await settledHeapBytes();
    // Read into plain numbers: an assertion library may keep the last value it was handed.
    const records = read?.evidence.length;
    const events = read?.events.length;
    read = null;
    const after = await settledHeapBytes();
    expect(records).toBe(RECORDS);
    expect(events).toBe(0);

    const result = held - before;
    const left = after - before;
    // The result is the records and nothing else; once it is dropped the heap is back where it started.
    expect(result).toBeGreaterThan(0);
    expect(left).toBeLessThan(result * 0.05);
  });
});
