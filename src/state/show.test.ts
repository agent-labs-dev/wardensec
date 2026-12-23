import { describe, expect, it } from "vitest";
import { EID, EID2, evidence, FINDING_ID, FINGERPRINT, finding, TID } from "../model/__fixtures__/samples.js";
import { type Finding, findingIdFor } from "../model/finding.js";
import { stateKeys } from "../model/manifest.js";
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
import { StateStore } from "./s3.js";
import { BundleReader } from "./show.js";

// The bundle reader over the in-memory bucket of the state fixtures: two runs, the newest (RUN_B) carrying the
// board, a cited evidence copy, a snapshot and a confirmed post.

const GID = "g-01";
const SID = "S-0012";

function cited(): Finding {
  return {
    ...finding(),
    evidence: [
      { ref: EID, fields: ["material.PasswordEnabled"], ahash_at_eval: evidence().ahash },
      { ref: TID, fields: ["event_name"], ahash_at_eval: evidence().ahash },
    ],
    group_id: GID,
  };
}

const OTHER_FP = "d".repeat(64);

function suppressed(): Finding {
  const f = finding();
  return {
    ...f,
    finding_id: findingIdFor(OTHER_FP),
    fingerprint: OTHER_FP,
    state: "SUPPRESSED",
    suppression: { id: SID, expires: "2026-11-01T00:00:00Z" },
  };
}

async function seeded() {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  await store.putManifest(manifestFor(RUN_A, { baseline_run_id: null, baseline_status: "NONE" }));
  await store.putFindings(boardFor(RUN_A, [{ ...cited(), state: "NEW" }]));
  await store.putManifest(manifestFor(RUN_B, { baseline_run_id: RUN_A, baseline_status: "OK" }));
  await store.putPost({
    run_id: RUN_B,
    instance_id: INSTANCE,
    posted_at: "2026-09-08T06:21:00Z",
    push_status: 200,
    digest_sha256: "a".repeat(64),
    attempts: 1,
    payloads: 1,
  });
  return { bucket, store, reader: new BundleReader(store) };
}

describe("BundleReader", () => {
  it("names the newest run with a manifest as the latest bundle and reads a run's manifest, post and board", async () => {
    const { store, reader } = await seeded();
    await store.putFindings(boardFor(RUN_B, [cited()]));
    // A post record without a manifest is a crash between steps 10b and 10d: not the latest bundle.
    store.assertOwnKey(stateKeys.post(INSTANCE, RUN_C));
    expect(await reader.latestRunId()).toBe(RUN_B);
    const run = await reader.run(RUN_B);
    expect(run).toMatchObject({ run_id: RUN_B, latest: true, post: { push_status: 200 } });
    expect(run?.manifest?.baseline_run_id).toBe(RUN_A);
    expect(run?.board?.findings).toHaveLength(1);
    const older = await reader.run(RUN_A);
    expect(older).toMatchObject({ run_id: RUN_A, latest: false, post: null });
    expect(await reader.run(RUN_C)).toBeNull();
  });

  it("finds a finding on the newest board that carries it, with the persisted cited records", async () => {
    const { store, reader } = await seeded();
    await store.putFindings(boardFor(RUN_B, [cited()]));
    await store.putEvidence(RUN_B, [evidence()]);
    const view = await reader.finding(FINDING_ID);
    expect(view).toMatchObject({ run_id: RUN_B, latest: true, missing: [] });
    expect(view?.cited.map((r) => r.eid)).toEqual([EID]);
    expect(view?.finding.finding_id).toBe(FINDING_ID);
  });

  it("falls back to an older board and reports missing evidence copies", async () => {
    const { store, reader } = await seeded();
    await store.putFindings(boardFor(RUN_B, [suppressed()]));
    const view = await reader.finding(FINDING_ID);
    expect(view).toMatchObject({ run_id: RUN_A, latest: false, cited: [], missing: [EID] });
    expect(await reader.finding("f/1111111111")).toBeNull();
  });

  it("reads evidence from the cited copy first, then the latest snapshot; events from the snapshots", async () => {
    const { store, reader } = await seeded();
    await store.putFindings(boardFor(RUN_B, [cited()]));
    await store.putEvidence(RUN_A, [evidence()]);
    const uncited = { ...evidence(), eid: EID2, kind: "ec2.instance" as const };
    await store.putSnapshot({ ...snapshotFor(RUN_B), evidence: [evidence(), uncited] });
    expect(await reader.evidence(EID)).toMatchObject({ run_id: RUN_A, latest: false, source: "evidence" });
    expect(await reader.evidence(EID2)).toMatchObject({ run_id: RUN_B, latest: true, source: "snapshot" });
    expect(await reader.evidence("e/111111111111")).toBeNull();
    expect(await reader.event(TID)).toMatchObject({ run_id: RUN_B, latest: true, record: { tid: TID } });
    expect(await reader.event("t/00000000-0000-4000-8000-000000000000")).toBeNull();
  });

  it("resolves a group from the latest board's group ids and a suppression's applied/matching findings", async () => {
    const { store, reader } = await seeded();
    await store.putFindings(boardFor(RUN_B, [cited(), suppressed()]));
    const group = await reader.group(GID);
    expect(group?.findings.map((f) => f.finding_id)).toEqual([FINDING_ID]);
    expect(await reader.group("g-99")).toBeNull();
    const applied = await reader.suppression(SID, OTHER_FP);
    expect(applied.run_id).toBe(RUN_B);
    expect(applied.suppressed.map((f) => f.finding_id)).toEqual([findingIdFor(OTHER_FP)]);
    const orphan = await reader.suppression("S-0099", "e".repeat(64));
    expect(orphan).toMatchObject({ run_id: RUN_B, suppressed: [], matching: [] });
    const present = await reader.suppression("S-0098", FINGERPRINT);
    expect(present.matching.map((f) => f.finding_id)).toEqual([FINDING_ID]);
    expect(present.suppressed).toEqual([]);
  });

  it("hands draftSuppression the persisted records by eid and lists the rest as missing", async () => {
    const { store, reader } = await seeded();
    await store.putEvidence(RUN_B, [evidence()]);
    const f = {
      ...cited(),
      evidence: [...cited().evidence, { ref: EID2, fields: ["material.x"], ahash_at_eval: "1".repeat(64) }],
    };
    const out = await reader.citedRecords(RUN_B, f);
    expect(out.records.map((r) => r.eid)).toEqual([EID]);
    expect(out.missing).toEqual([EID2]);
    expect(out.cited.byEid(EID)?.eid).toBe(EID);
    expect(out.cited.byEid(EID2)).toBeUndefined();
  });

  it("refuses an edited board instead of answering from it", async () => {
    const { bucket, store, reader } = await seeded();
    await store.putFindings(boardFor(RUN_B, [cited()]));
    const key = stateKeys.findings(INSTANCE, RUN_B);
    const tampered = boardFor(RUN_B, [{ ...cited(), title: "edited after the fact" }]);
    const { gzipSync } = await import("node:zlib");
    bucket.objects.set(
      key,
      new Uint8Array(
        gzipSync(Buffer.from(JSON.stringify({ ...tampered, report_hash: boardFor(RUN_B, [cited()]).report_hash }))),
      ),
    );
    await expect(reader.finding(FINDING_ID)).rejects.toSatisfy((e) => isStateError(e, "STATE_OBJECT_INVALID"));
  });

  it("is empty on an empty prefix", async () => {
    const bucket = fakeBucket();
    const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
    const reader = new BundleReader(store);
    expect(await reader.latestRunId()).toBeNull();
    expect(await reader.finding(FINDING_ID)).toBeNull();
    expect(await reader.evidence(EID)).toBeNull();
    expect(await reader.event(TID)).toBeNull();
    expect(await reader.group(GID)).toBeNull();
    expect(await reader.suppression(SID, FINGERPRINT)).toEqual({ run_id: null, suppressed: [], matching: [] });
  });
});
