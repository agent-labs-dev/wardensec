import { describe, expect, it } from "vitest";
import {
  ACCOUNT,
  event,
  evidence,
  finding,
  manifest,
  OTHER_ACCOUNT,
  receipt,
  SHA_A,
} from "../model/__fixtures__/samples.js";
import { NOT_PUSHED, RunLedgerRecord } from "../model/ledger.js";
import { GENESIS_CHAIN_HASH, stateKeys } from "../model/manifest.js";
import { IsoDateTime, sha256Hex } from "../model/primitives.js";
import type { CollectorReceipt } from "../model/receipt.js";
import { dashboardInput } from "../render/__fixtures__/dashboard.js";
import {
  BUCKET,
  boardFor,
  fakeBucket,
  INSTANCE,
  ledgerFor,
  manifestFor,
  RUN_A,
  RUN_B,
  RUN_C,
  silentLog,
  snapshotFor,
} from "./__fixtures__/fakes.js";
import { canonicalJson } from "./chain.js";
import {
  type Baseline,
  baselineView,
  bootstrapBaseline,
  eventScopeId,
  evidenceScopeId,
  okScopes,
  receiptScopeId,
  resolvedWithin,
  scopeContributes,
  selectBaseline,
  ulidTime,
  watchingSinceOf,
} from "./manifest.js";
import { objectsListBytes, type RunObjectEntry, sealRun } from "./rc.js";
import { type ListedObject, objectBytes, PostRecord, StateStore } from "./s3.js";

function storeOn(bucket = fakeBucket()) {
  return {
    bucket,
    store: new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog }),
  };
}

function post(run: string, status: number | string = 200) {
  return {
    run_id: run,
    instance_id: INSTANCE,
    posted_at: "2026-09-08T06:21:00Z",
    push_status: status,
    digest_sha256: SHA_A,
    attempts: 1,
    payloads: 1,
  };
}

describe("selectBaseline", () => {
  it("is BOOTSTRAP on an empty prefix", async () => {
    const { store } = storeOn();
    const b = await selectBaseline(store);
    expect(b).toEqual(bootstrapBaseline());
    expect(b.mode).toBe("BOOTSTRAP");
    expect(b.status).toBe("NONE");
  });

  it("takes the most recent COMPLETE manifest with a confirmed post; digest unverified by default", async () => {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A));
    bucket.putJson(stateKeys.post(INSTANCE, RUN_A), post(RUN_A));
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_B));
    bucket.putJson(stateKeys.post(INSTANCE, RUN_B), post(RUN_B));
    const b = await selectBaseline(store);
    expect(b.mode).toBe("BASELINE");
    expect(b.run_id).toBe(RUN_B);
    expect(b.status).toBe("UNVERIFIED");
    expect(b.partial).toBe(false);
    expect(b.ok_scopes).toBe("all");
    expect(b.unconfirmed_post).toBe(false);
    expect(b.repost).toBe(false);
    expect(b.skipped).toEqual([]);
    const ok = await selectBaseline(store, { verifyDigest: () => Promise.resolve("OK") });
    expect(ok.status).toBe("OK");
  });

  it("skips FAILED, DEGRADED and FAILED_POST manifests, foreign instances and unreadable ones, reporting each", async () => {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A, { state: "PARTIAL" }));
    bucket.putJson(stateKeys.post(INSTANCE, RUN_A), post(RUN_A));
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_B, { state: "FAILED" }));
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_C), { garbage: true });
    bucket.putJson(stateKeys.post(INSTANCE, "01J9Q9ZZZZZZZZZZZZZZZZZZZZ"), post("01J9Q9ZZZZZZZZZZZZZZZZZZZZ"));
    const b = await selectBaseline(store);
    expect(b.run_id).toBe(RUN_A);
    expect(b.partial).toBe(true);
    expect(b.skipped).toEqual([
      { run_id: "01J9Q9ZZZZZZZZZZZZZZZZZZZZ", reason: "no_manifest" },
      { run_id: RUN_C, reason: "invalid" },
      { run_id: RUN_B, reason: "state", state: "FAILED" },
    ]);
    for (const state of ["DEGRADED", "FAILED_POST"] as const) {
      bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_B, { state }));
      expect((await selectBaseline(store)).skipped).toContainEqual({ run_id: RUN_B, reason: "state", state });
    }
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), { ...manifestFor(RUN_B), instance_id: "sat-1" });
    expect((await selectBaseline(store)).skipped).toContainEqual({ run_id: RUN_B, reason: "foreign" });
  });

  it("skips a manifest that names another run than the one it is stored under, and takes no claim from it", async () => {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A));
    bucket.putJson(stateKeys.post(INSTANCE, RUN_A), post(RUN_A));
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_C, { set_aside: [RUN_A] }));
    bucket.putJson(stateKeys.post(INSTANCE, RUN_B), post(RUN_B));
    const b = await selectBaseline(store);
    expect(b.run_id).toBe(RUN_A);
    expect(b.skipped).toEqual([{ run_id: RUN_B, reason: "invalid" }]);
  });

  it("walks past a SUSPECT manifest to the last trusted one and reports the suspect", async () => {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A));
    bucket.putJson(stateKeys.post(INSTANCE, RUN_A), post(RUN_A));
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_B));
    bucket.putJson(stateKeys.post(INSTANCE, RUN_B), post(RUN_B));
    const b = await selectBaseline(store, {
      verifyDigest: (m) => Promise.resolve(m.run_id === RUN_B ? "SUSPECT" : "OK"),
    });
    expect(b.run_id).toBe(RUN_A);
    expect(b.status).toBe("OK");
    expect(b.skipped).toEqual([{ run_id: RUN_B, reason: "digest_suspect", state: "COMPLETE" }]);
    const none = await selectBaseline(store, { verifyDigest: () => Promise.resolve("SUSPECT") });
    expect(none.mode).toBe("BOOTSTRAP");
    expect(none.skipped.map((s) => s.run_id)).toEqual([RUN_B, RUN_A]);
  });

  it("flags an unconfirmed delivery (no post.json, or a failed one) and honors repost_next", async () => {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_B));
    let b = await selectBaseline(store);
    expect(b.unconfirmed_post).toBe(true);
    expect(b.repost).toBe(true);
    bucket.putJson(stateKeys.post(INSTANCE, RUN_B), post(RUN_B, 502));
    b = await selectBaseline(store);
    expect(b.unconfirmed_post).toBe(true);
    // Nowhere to push, or nothing to itemise: nothing was owed, so nothing is unconfirmed. Since no sink answers 200,
    // a run with no failed push is NOT_PUSHED, and reading that as unconfirmed would re-post every day's NEW set.
    bucket.putJson(stateKeys.post(INSTANCE, RUN_B), post(RUN_B, NOT_PUSHED));
    b = await selectBaseline(store);
    expect(b.unconfirmed_post).toBe(false);
    for (const failed of ["PUSH_FAILED", "UPSTREAM_FAILURE", "NOTIFY_REFUSED"]) {
      bucket.putJson(stateKeys.post(INSTANCE, RUN_B), post(RUN_B, failed));
      expect((await selectBaseline(store)).unconfirmed_post, failed).toBe(true);
    }
    bucket.putJson(stateKeys.post(INSTANCE, RUN_B), post(RUN_B));
    b = await selectBaseline(store);
    expect(b.unconfirmed_post).toBe(false);
    expect(b.repost).toBe(false);
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_B, { repost_next: true }));
    b = await selectBaseline(store);
    expect(b.unconfirmed_post).toBe(false);
    expect(b.repost).toBe(true);
  });

  it("bootstraps with STATE_UNREADABLE when the listing or a manifest read fails outright", async () => {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_B));
    bucket.failGet = () => new Error("AccessDenied");
    const b = await selectBaseline(store);
    expect(b.mode).toBe("BOOTSTRAP");
    expect(b.issues).toEqual(["STATE_UNREADABLE"]);
  });

  it("stops after max_candidates", async () => {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A));
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_B, { state: "FAILED" }));
    const b = await selectBaseline(store, { max_candidates: 1 });
    expect(b.mode).toBe("BOOTSTRAP");
    expect(b.skipped).toHaveLength(1);
  });
});

// A refused report is a fault of the report: the findings were judged and sealed before it was made. The board says so,
// and the board can be written over, so it counts only at the bytes the run's ledger record seals.
describe("selectBaseline over a run whose report was refused", () => {
  type Run = Partial<ReturnType<typeof dashboardInput>["run"]>;
  const board = (over: Run = {}) => {
    const { known_good_candidates: _k, pack_inputs: _p, ...input } = dashboardInput();
    const own = { run_id: RUN_B, instance_id: INSTANCE, state: "DEGRADED", layout: "failed", degraded_by: [] } as const;
    return { ...input, run: { ...input.run, ...own, ...over } };
  };
  const receipts: CollectorReceipt[] = [
    receipt(),
    { ...receipt(), collector: "ec2", region: "us-east-1", status: "FAILED", reason: "AccessDenied" },
  ];
  const partlyRead = { state: "DEGRADED", coverage: { ...manifest().coverage, receipts } } as const;
  const BOARD = stateKeys.dashboardRunInput(INSTANCE, RUN_B);
  const MANIFEST = stateKeys.manifest(INSTANCE, RUN_B);

  interface Stored {
    board?: unknown;
    manifest?: Parameters<typeof manifestFor>[1];
    // Objects the run did not list.
    unlisted?: readonly string[];
    record?: Partial<RunLedgerRecord>;
  }
  /** A good RUN_A, then a RUN_B with this board, each object listed and the list sealed by RUN_B's record. */
  async function stored(run: Stored = {}) {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A));
    bucket.putJson(stateKeys.post(INSTANCE, RUN_A), post(RUN_A));
    const degraded = manifestFor(RUN_B, { state: "DEGRADED", ...run.manifest });
    const entries: RunObjectEntry[] = [];
    const list = (o: ListedObject) => {
      if (run.unlisted?.includes(o.key) !== true) entries.push({ ...o, bucket: "state" });
    };
    await store.putSnapshot(snapshotFor(RUN_B), list);
    await store.putFindings(boardFor(RUN_B), list);
    await store.putManifest(degraded, list);
    await store.putPost(PostRecord.parse(post(RUN_B)), list);
    if (run.board !== undefined) {
      const bytes = objectBytes(canonicalJson(run.board));
      bucket.objects.set(BOARD, bytes);
      list({ key: BOARD, sha256: sha256Hex(bytes), bytes: bytes.byteLength });
    }
    const listBytes = objectsListBytes(entries);
    await store.putObjectsList(RUN_B, listBytes);
    const { prev_chain_hash, report_hash } = degraded;
    const base = ledgerFor(RUN_B, prev_chain_hash, { state: degraded.state, ...run.record }, report_hash);
    const record = RunLedgerRecord.parse(sealRun(base, listBytes, null));
    const choose = (given: RunLedgerRecord | null = record) =>
      selectBaseline(store, { recordFor: (id) => Promise.resolve(id === RUN_B ? given : null) });
    return { bucket, store, record, choose };
  }
  const runBefore = {
    run_id: RUN_A,
    skipped: [{ run_id: RUN_B, reason: "state", state: "DEGRADED" }],
  };

  it("is that run when the refusal is its one fault, and only the scopes it read count", async () => {
    const b = await (await stored({ board: board(), manifest: partlyRead })).choose();
    expect(b).toMatchObject({ mode: "BASELINE", run_id: RUN_B, partial: true, skipped: [] });
    expect(b.ok_scopes).toEqual(new Set([receiptScopeId(receipt())]));
  });

  it("is that run when part of the account was unread as well: the unread scopes do not count", async () => {
    for (const mark of ["COLLECT_PARTIAL", "K8S_PARTIAL", "STEP_COLLECT_AWS_BREACHED", "STEP_RULES_OVERRAN"]) {
      const b = await (await stored({ board: board({ degraded_by: [mark] }), manifest: partlyRead })).choose();
      expect(b.run_id, mark).toBe(RUN_B);
      expect(b.ok_scopes, mark).toEqual(new Set([receiptScopeId(receipt())]));
    }
  });

  it.each<[string, unknown]>([
    ["no board was stored", undefined],
    ["the board cannot be read", { garbage: true }],
    ["the board is another run's", board({ run_id: RUN_C })],
    ["the board is another install's", board({ instance_id: "sat-1" })],
    ["the run on the board is not degraded", board({ state: "PARTIAL" })],
    ["the report was made", board({ layout: "daily" })],
    ["the rules were cut short", board({ degraded_by: ["STEP_RULES_BREACHED"] })],
    ["a record was rejected", board({ degraded_by: ["COLLECT_PARTIAL", "NORMALISE_REJECTED"] })],
    ["the state could not be written", board({ degraded_by: ["CHECKPOINT_WRITE_FAILED"] })],
    ["the mark is not one it knows", board({ degraded_by: ["SOMETHING_ELSE"] })],
    ["the list of marks is full", board({ degraded_by: Array.from({ length: 32 }, () => "COLLECT_PARTIAL") })],
  ])("is the run before when %s", async (_case, input) => {
    expect(await (await stored({ board: input })).choose()).toMatchObject(runBefore);
  });

  it("is the run before when a degraded run's board is written over to say its report was refused", async () => {
    const forged = board();
    // The run never sealed its board: its report was made, or something else degraded it too.
    const unsealed = await stored({ board: board({ degraded_by: ["NORMALISE_REJECTED"] }), unlisted: [BOARD] });
    unsealed.bucket.putJson(BOARD, forged);
    expect(await unsealed.choose()).toMatchObject(runBefore);
    // It did, over other bytes.
    const sealed = await stored({ board: board({ degraded_by: ["NORMALISE_REJECTED"] }) });
    sealed.bucket.putJson(BOARD, forged);
    expect(await sealed.choose()).toMatchObject(runBefore);
    // The list is written over with the board.
    const both = await stored({ board: board({ degraded_by: ["NORMALISE_REJECTED"] }), unlisted: [BOARD] });
    both.bucket.putJson(BOARD, forged);
    const bytes = both.bucket.objects.get(BOARD) ?? new Uint8Array();
    const listKey = stateKeys.objects(INSTANCE, RUN_B);
    const entries = both.bucket.getJson(listKey) as RunObjectEntry[];
    const entry = { key: BOARD, sha256: sha256Hex(bytes), bytes: bytes.byteLength };
    both.bucket.objects.set(listKey, objectsListBytes([...entries, entry]));
    expect(await both.choose()).toMatchObject(runBefore);
  });

  it("is the run before when the ledger does not hold the run's own sealed record", async () => {
    const run = await stored({ board: board() });
    const { rc: _rc, schema: _schema, ...unsealed } = run.record;
    const listed = run.bucket.objects.get(stateKeys.objects(INSTANCE, RUN_B)) ?? new Uint8Array();
    const reseal = (over: Partial<RunLedgerRecord>) => sealRun({ ...unsealed, ...over }, listed, null);
    expect((await run.choose()).run_id).toBe(RUN_B);
    expect(await selectBaseline(run.store)).toMatchObject(runBefore);
    for (const [why, given] of [
      ["no record", null],
      ["no seal", unsealed],
      ["changed after its seal", { ...run.record, digest_sha256: "f".repeat(64) }],
      ["another state", reseal({ state: "FAILED" })],
      ["another profile", reseal({ profile: "log" })],
      ["another install", reseal({ instance_id: "sat-1" })],
      ["another run", reseal({ run_id: RUN_C })],
      ["other findings", reseal({ report_hash: "e".repeat(64) })],
    ] as const) {
      expect(await run.choose(given), why).toMatchObject(runBefore);
    }
    const failing = selectBaseline(run.store, { recordFor: () => Promise.reject(new Error("throttled")) });
    expect(await failing).toMatchObject(runBefore);
  });

  it("is the run before when its manifest, snapshot or findings are not the ones it sealed", async () => {
    for (const key of [MANIFEST, stateKeys.snapshot(INSTANCE, RUN_B), stateKeys.findings(INSTANCE, RUN_B)]) {
      expect(await (await stored({ board: board(), unlisted: [key] })).choose(), key).toMatchObject(runBefore);
      const run = await stored({ board: board() });
      if (key === MANIFEST) run.bucket.putJson(key, manifestFor(RUN_B, partlyRead));
      else run.bucket.objects.set(key, objectBytes("other"));
      expect(await run.choose(), key).toMatchObject(runBefore);
    }
  });

  it("is the run before when the scan itself failed or its digest is not trusted, whatever the board says", async () => {
    for (const state of ["FAILED", "FAILED_POST"] as const) {
      expect((await (await stored({ board: board(), manifest: { state } })).choose()).run_id, state).toBe(RUN_A);
    }
    const { store, record } = await stored({ board: board() });
    const suspect = await selectBaseline(store, {
      recordFor: () => Promise.resolve(record),
      verifyDigest: () => Promise.resolve("SUSPECT"),
    });
    expect(suspect.mode).toBe("BOOTSTRAP");
  });
});

describe("scopes and the baseline view", () => {
  const k8sReceipt: CollectorReceipt = {
    ...receipt(),
    collector: "k8s",
    region: undefined,
    cluster: "reference-cluster",
  };

  it("keys scopes by collector × account × region|cluster", () => {
    expect(receiptScopeId(receipt())).toBe(`iam|${ACCOUNT}/global`);
    expect(receiptScopeId(k8sReceipt)).toBe(`k8s|${ACCOUNT}/reference-cluster`);
    expect(evidenceScopeId(evidence())).toBe(`iam|${ACCOUNT}/global`);
    const pod = {
      ...evidence(),
      kind: "k8s.pod" as const,
      source: { ...evidence().source, region: "us-west-2", cluster: "reference-cluster" },
    };
    expect(evidenceScopeId(pod)).toBe(`k8s|${ACCOUNT}/reference-cluster`);
    expect(evidenceScopeId({ ...evidence(), kind: "canary" })).toBeNull();
    expect(eventScopeId(event())).toBe(`cloudtrail-events|${ACCOUNT}/us-east-1`);
  });

  it("a PARTIAL baseline contributes only OK scopes; COMPLETE contributes everything; BOOTSTRAP nothing", () => {
    const partialReceipt: CollectorReceipt = {
      ...receipt(),
      collector: "cloudtrail-events",
      region: "us-east-1",
      status: "PARTIAL",
      reason: "Throttled",
      next_token_exhausted: false,
    };
    const m = manifestFor(RUN_A, { state: "PARTIAL" });
    m.coverage.receipts = [receipt(), partialReceipt, { ...receipt(), account: OTHER_ACCOUNT }];
    expect([...okScopes(m)].sort()).toEqual([`iam|${ACCOUNT}/global`, `iam|${OTHER_ACCOUNT}/global`]);

    const partial: Baseline = {
      ...bootstrapBaseline(),
      mode: "BASELINE",
      manifest: m,
      run_id: RUN_A,
      status: "OK",
      partial: true,
      ok_scopes: okScopes(m),
    };
    const snap = snapshotFor(RUN_A);
    const foreignEvidence = {
      ...evidence(),
      eid: "e/3333333333Ab",
      source: { ...evidence().source, account: "999999999999" },
    };
    snap.evidence.push(foreignEvidence, { ...evidence(), eid: "e/4444444444Ab", kind: "canary" });
    const view = baselineView(partial, snap);
    expect(view.evidence.map((e) => e.eid)).toEqual([evidence().eid]);
    expect(view.index).toEqual({ [evidence().eid]: { ahash: evidence().ahash, vhash: evidence().vhash } });
    expect(view.excluded_evidence).toBe(2);
    expect(view.events).toEqual([]);
    expect(view.excluded_events).toBe(1);
    expect(scopeContributes(partial, `cloudtrail-events|${ACCOUNT}/us-east-1`)).toBe(false);

    // The Inspector status record is written only when the read answered: no collector's receipt stands behind it.
    const status = { ...evidence(), eid: "e/5555555555Ab", kind: "insp.status" as const };
    const vouched = baselineView(partial, { ...snap, evidence: [...snap.evidence, status] });
    expect(vouched.evidence.map((e) => e.eid)).toEqual([evidence().eid, status.eid]);
    expect(vouched.index[status.eid]).toEqual({ ahash: status.ahash, vhash: status.vhash });
    expect(vouched.excluded_evidence).toBe(2);

    const complete: Baseline = { ...partial, partial: false, ok_scopes: "all" };
    const all = baselineView(complete, snap);
    expect(all.evidence).toHaveLength(2);
    expect(all.excluded_evidence).toBe(1);
    expect(all.events).toHaveLength(1);

    expect(baselineView(bootstrapBaseline(), snap).evidence).toEqual([]);
    expect(baselineView(complete, null).evidence).toEqual([]);
  });
});

describe("history helpers", () => {
  it("decodes ULID time and orders runs", () => {
    expect(ulidTime(RUN_A).getTime()).toBeLessThan(ulidTime(RUN_B).getTime());
    expect(ulidTime(RUN_B).getTime()).toBeLessThan(ulidTime(RUN_C).getTime());
    expect(ulidTime("00000000000000000000000000").getTime()).toBe(0);
    expect(ulidTime("00000000010000000000000000").getTime()).toBe(1);
  });

  it("indexes fingerprints RESOLVED within the window over the findings history", async () => {
    const { bucket, store } = storeOn();
    const now = new Date(ulidTime(RUN_C).getTime() + 3600_000);
    const resolved = {
      ...finding(),
      state: "RESOLVED" as const,
      resolved_at: new Date(now.getTime() - 5 * 86400_000).toISOString().replace(/\.\d{3}Z$/, "Z"),
    };
    const stale = { ...resolved, resolved_at: "2020-01-01T00:00:00Z" };
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A));
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_B));
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_C), manifestFor(RUN_C));
    await store.putFindings(boardFor(RUN_B, [stale]));
    await store.putFindings(boardFor(RUN_C, [resolved]));
    const listing = await store.listRuns();
    const index = await resolvedWithin(store, listing, 30, now);
    expect([...index.entries()]).toEqual([[resolved.fingerprint, resolved.resolved_at]]);
    const none = await resolvedWithin(store, listing, 30, now, 0);
    expect(none.size).toBe(0);
  });
});

// A run that stops between its manifest write and its ledger record leaves a manifest that says COMPLETE over a run
// nothing delivered, nothing counted and nothing chained to. The ledger is written last and is the authority on which
// runs completed, so selection consults its head and never takes such a manifest for a baseline.
describe("selectBaseline against the ledger head", () => {
  it("skips every manifest newer than the newest ledger record as unrecorded, and takes the recorded one", async () => {
    const { bucket, store } = storeOn();
    for (const run of [RUN_A, RUN_B, RUN_C]) bucket.putJson(stateKeys.manifest(INSTANCE, run), manifestFor(run));
    const b = await selectBaseline(store, { newest_recorded: RUN_A });
    expect(b.run_id).toBe(RUN_A);
    expect(b.skipped).toEqual([
      { run_id: RUN_C, reason: "unrecorded" },
      { run_id: RUN_B, reason: "unrecorded" },
    ]);
  });

  it("reads every manifest as unrecorded when the ledger records no run at all", async () => {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A));
    const b = await selectBaseline(store, { newest_recorded: null });
    expect(b.mode).toBe("BOOTSTRAP");
    expect(b.skipped).toEqual([{ run_id: RUN_A, reason: "unrecorded" }]);
  });

  it("skips a run a later manifest set aside, even below the ledger head", async () => {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A));
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_B));
    // RUN_C is recorded but not a baseline (DEGRADED), and it set RUN_B aside: the walk must not fall back onto it.
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_C), manifestFor(RUN_C, { state: "DEGRADED", set_aside: [RUN_B] }));
    const b = await selectBaseline(store, { newest_recorded: RUN_C });
    expect(b.run_id).toBe(RUN_A);
    expect(b.skipped).toEqual([
      { run_id: RUN_C, reason: "state", state: "DEGRADED" },
      { run_id: RUN_B, reason: "set_aside" },
    ]);
  });

  it("takes every manifest at its word when no ledger head is supplied, as before", async () => {
    const { bucket, store } = storeOn();
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_A), manifestFor(RUN_A));
    bucket.putJson(stateKeys.manifest(INSTANCE, RUN_B), manifestFor(RUN_B));
    expect((await selectBaseline(store)).run_id).toBe(RUN_B);
  });
});

describe("watchingSinceOf: the install watches from its first signature", () => {
  const END = "2026-09-08T06:20:00Z";
  const GENESIS = "2026-09-08T06:25:00Z";
  const EARLY = "2026-09-08T05:00:00Z";
  const based = (m: ReturnType<typeof manifest>): Baseline => ({
    ...bootstrapBaseline(),
    mode: "BASELINE",
    manifest: m,
  });

  const FIRST = { first: true, leads: true };
  const LATER = { first: false, leads: true };
  const LED = { first: true, leads: false };
  const DAY_MS = 24 * 60 * 60 * 1000;

  it("is genesis once the fold verified it, on every chain, and records it", () => {
    for (const chain of [FIRST, LATER, LED, { ...LED, sibling: null }]) {
      expect(watchingSinceOf(bootstrapBaseline(), chain, { at: EARLY }, END)).toEqual({
        since: EARLY,
        recorded: EARLY,
      });
    }
  });

  it("is genesis when the first full read ends before or after it", () => {
    // The read ends inside the install: the calls up to genesis are history, the record says genesis.
    expect(watchingSinceOf(bootstrapBaseline(), FIRST, { at: GENESIS }, END)).toEqual({
      since: GENESIS,
      recorded: GENESIS,
    });
    // The first full read starts after the owner signed: genesis, never the later read end.
    expect(watchingSinceOf(bootstrapBaseline(), FIRST, { at: EARLY }, END)).toEqual({ since: EARLY, recorded: EARLY });
  });

  it("judges nothing while the ledger was read and holds no genesis, and records nothing", () => {
    for (const chain of [FIRST, LATER, LED]) {
      const w = watchingSinceOf(bootstrapBaseline(), chain, "none", END);
      expect(w.recorded).toBeNull();
      // Later than any row the run can read: audit rows, GuardDuty activity and the lane's calls reach past the
      // trail read's end, up to the run's own start and beyond any clock this install will see.
      expect(IsoDateTime.safeParse(w.since).success).toBe(true);
      expect(Date.parse(w.since ?? "")).toBeGreaterThan(Date.parse(END) + 5000 * 365 * DAY_MS);
    }
  });

  it("falls back to the chain's first read end when the ledger could not be read, and records nothing", () => {
    expect(watchingSinceOf(bootstrapBaseline(), FIRST, "unread", END)).toEqual({ since: END, recorded: null });
    const m = { ...manifest(), prev_chain_hash: GENESIS_CHAIN_HASH };
    expect(watchingSinceOf(based(m), LATER, "unread", END)).toEqual({ since: m.event_window.to, recorded: null });
    // Nothing to fall back to: unknown, so nothing is history.
    expect(watchingSinceOf(based(manifest()), LATER, "unread", END)).toEqual({ since: null, recorded: null });
    expect(watchingSinceOf(null, LATER, "unread", END)).toEqual({ since: null, recorded: null });
    expect(watchingSinceOf(bootstrapBaseline([], ["STATE_UNREADABLE"]), LATER, "unread", END)).toEqual({
      since: null,
      recorded: null,
    });
  });

  it("gives a chain that does not lead the same fallback: its own first read end, on its first two runs", () => {
    expect(watchingSinceOf(bootstrapBaseline(), LED, "unread", END)).toEqual({ since: END, recorded: null });
    const m = { ...manifest(), prev_chain_hash: GENESIS_CHAIN_HASH };
    const second = { first: false, leads: false, sibling: null };
    expect(watchingSinceOf(based(m), second, "unread", END)).toEqual({ since: m.event_window.to, recorded: null });
    expect(watchingSinceOf(based(manifest()), second, "unread", END)).toEqual({ since: null, recorded: null });
  });

  it("carries a recorded watch start and never replaces it, by genesis or anything else", () => {
    const m = { ...manifest(), watching_since: "2026-09-01T00:00:00Z" };
    for (const g of [{ at: GENESIS }, { at: EARLY }, "none" as const, "unread" as const]) {
      expect(watchingSinceOf(based(m), LATER, g, END)).toEqual({
        since: "2026-09-01T00:00:00Z",
        recorded: "2026-09-01T00:00:00Z",
      });
    }
  });

  it("carries the leading chain's recorded start before its own, and its own while the leader recorded none", () => {
    const own = { ...manifest(), watching_since: "2026-09-02T00:00:00Z" };
    const led = { first: false, leads: false, sibling: "2026-09-01T00:00:00Z" };
    expect(watchingSinceOf(based(own), led, { at: EARLY }, END).recorded).toBe("2026-09-01T00:00:00Z");
    expect(watchingSinceOf(based(own), { ...led, sibling: null }, { at: EARLY }, END).recorded).toBe(
      "2026-09-02T00:00:00Z",
    );
  });

  it("a leading chain with nothing of its own carries the other chain's recorded start, before genesis or fallback", () => {
    // A tick recorded genesis; the next full run's fold cannot read the ledger, or reads a later generation.
    const ticked = { first: false, leads: true, sibling: GENESIS };
    const prior = { ...manifest(), prev_chain_hash: GENESIS_CHAIN_HASH };
    for (const g of ["unread" as const, "none" as const, { at: EARLY }]) {
      expect(watchingSinceOf(based(prior), ticked, g, END)).toEqual({ since: GENESIS, recorded: GENESIS });
    }
    // Its own recorded start comes first.
    const own = { ...manifest(), watching_since: EARLY };
    expect(watchingSinceOf(based(own), ticked, "unread", END)).toEqual({ since: EARLY, recorded: EARLY });
  });

  it("keeps a recorded start later than this run's read: every call it read is history", () => {
    const m = { ...manifest(), watching_since: "2026-09-09T00:00:00Z" };
    expect(watchingSinceOf(based(m), LATER, "unread", END).since).toBe("2026-09-09T00:00:00Z");
  });
});
