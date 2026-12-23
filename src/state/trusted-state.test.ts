import { describe, expect, it } from "vitest";
import { z } from "zod";
import { aggregates, evidence, SHA_A } from "../model/__fixtures__/samples.js";
import { BehavioralAggregates } from "../model/aggregates.js";
import type { RunLedgerRecord } from "../model/ledger.js";
import {
  GENESIS_CHAIN_HASH,
  SnapshotManifest,
  type StateScope,
  stateKeys,
  TrustedKey,
  type TrustedState,
} from "../model/manifest.js";
import { sha256Hex } from "../model/primitives.js";
import { ResolvedIndex, type RevocationHistory } from "../model/resolved.js";
import type { ScopedHistory } from "../model/scoped-history.js";
import { ulid } from "../model/ulid.js";
import { ALICE_KEY_H, revokeKey } from "../rules/__fixtures__/V-016.js";
import { loadRevocations, readRevocations, reconstructRevocations } from "../run/steps/scope.js";
import {
  BUCKET,
  boardFor,
  fakeBucket,
  fakeLogGroup,
  INSTANCE,
  ledgerFor,
  manifestFor,
  RUN_A,
  RUN_B,
  RUN_C,
  silentLog,
  snapshotFor,
} from "./__fixtures__/fakes.js";
import { canonicalJson, newestChainedRun } from "./chain.js";
import { Ledger } from "./ledger.js";
import { ulidTime } from "./manifest.js";
import { type PersistPlan, type PostResult, persistRun } from "./persist.js";
import { objectsListBytes, sealRun } from "./rc.js";
import { StateStore } from "./s3.js";
import { readScopedHistory } from "./scoped-history.js";
import { anchorOf, readTrusted, type TrustedAnchor } from "./trusted.js";

// (H13): every object a later run trusts is read at the version the newest chained manifest recorded. An edit between
// runs changes nothing, and it is announced.

const LOG_SCOPE: StateScope = { instance_id: INSTANCE, profile: "log" };

function rig(profile: "full" | "log" = "full") {
  const bucket = fakeBucket();
  const group = fakeLogGroup();
  const store = new StateStore({
    s3: bucket.client,
    bucket: BUCKET,
    instance_id: INSTANCE,
    ...(profile === "full" ? {} : { profile }),
    log: silentLog,
  });
  const clock = () => new Date("2026-09-08T06:20:00Z");
  const ledger = new Ledger({ logs: group.client, store, instance_id: INSTANCE, profile, clock, log: silentLog });
  const plan = (patch: Partial<PersistPlan> = {}): PersistPlan => ({
    snapshot: snapshotFor(RUN_B),
    board: boardFor(RUN_B),
    aggregates: aggregates(),
    resolved_index: { v: 1, run_id: RUN_B, entries: {} },
    evidence: [evidence()],
    manifest: manifestFor(RUN_B, {
      prev_chain_hash: GENESIS_CHAIN_HASH,
      baseline_run_id: null,
      baseline_status: "NONE",
      ...(profile === "full" ? {} : { profile }),
    }),
    digest_sha256: SHA_A,
    post: () => Promise.resolve<PostResult>({ push_status: 200, attempts: 1, payloads: 1 }),
    ledgerRecord: (post): RunLedgerRecord => ledgerFor(RUN_B, GENESIS_CHAIN_HASH, { push_status: post.push_status }),
    ...patch,
  });
  const persist = (patch: Partial<PersistPlan> = {}) =>
    persistRun({ store, ledger, clock, log: silentLog }, plan(patch));
  const manifest = () =>
    SnapshotManifest.parse(bucket.getJson(stateKeys.manifest(profile === "full" ? INSTANCE : LOG_SCOPE, RUN_B)));
  return { bucket, group, store, ledger, persist, manifest };
}

// The aggregates the attacker wants the next run to learn: a principal seen on a day it never acted.
function forged() {
  const a = aggregates();
  const day = Object.keys(a.daily)[0] ?? "2026-09-07";
  const daily = a.daily[day];
  if (daily === undefined) throw new Error("fixture aggregates hold no day");
  daily.first_seen = { ...daily.first_seen, ["f".repeat(32)]: "2026-01-01T00:00:00Z" };
  return a;
}

describe("trusted state: the writing run binds what it wrote", () => {
  it.each([6, 70])(
    "seeds an hourly history after %i legacy runs and skips a stopped manifest between linked records",
    async (count) => {
      const { bucket, store } = rig("log");
      const records = new Map<string, RunLedgerRecord>();
      const listing: { run_id: string; manifest: boolean; post: boolean; started: boolean }[] = [];
      const start = Date.parse("2026-09-01T00:00:00Z");
      const hour = 3_600_000;
      const at = (i: number) => new Date(start + i * hour);
      const point = { kind: "access_key" as const, h: ALICE_KEY_H, revoked_at: at(count - 4).toISOString() };
      const append = (i: number, prior: RunLedgerRecord | null, history?: RevocationHistory) => {
        const id = ulid(at(i).getTime(), new Uint8Array(10));
        listing.unshift({ run_id: id, manifest: true, post: true, started: true });
        if (i === count - 2) return prior;
        const key = history ? stateKeys.revocations(LOG_SCOPE, id) : stateKeys.snapshot(LOG_SCOPE, id);
        bucket.putGzJson(
          key,
          history ?? { ...snapshotFor(id), events: i === count - 4 ? [revokeKey(point.revoked_at)] : [] },
        );
        const bytes = bucket.objects.get(key);
        if (!bytes) throw new Error("fixture write failed");
        const objects = objectsListBytes([{ key, bytes: bytes.length, sha256: sha256Hex(bytes) }]);
        bucket.objects.set(stateKeys.objects(LOG_SCOPE, id), objects);
        const record = sealRun(
          ledgerFor(id, prior?.chain_hash ?? GENESIS_CHAIN_HASH, { profile: "log" }),
          objects,
          prior?.rc ?? null,
        );
        records.set(id, record);
        return record;
      };
      let head: RunLedgerRecord | null = null;
      for (let i = 0; i < count; i++) head = append(i, head);
      const ledger = { recordFor: (id: string) => Promise.resolve(records.get(id) ?? null) };
      const first = await loadRevocations(store, ledger, head, listing, at(count));
      expect(first.points).toEqual([point]);
      expect(first.complete).toBe(true);
      expect(first.bounded === true).toBe(count > 60);
      expect(first.damaged).toBe(false);
      for (let i = count; i < count + 3; i++) {
        head = append(i, head, first.points);
        const next = await loadRevocations(
          store,
          { recordFor: () => Promise.reject(new Error("unexpected history walk")) },
          head,
          listing,
          at(i + 1),
        );
        expect(next).toEqual({ points: [point], complete: true, damaged: false });
      }
      records.delete(listing[5]?.run_id ?? "");
      const original = listing.slice(3);
      const missing = await loadRevocations(
        store,
        ledger,
        records.get(original[0]?.run_id ?? "") ?? null,
        original,
        at(count),
      );
      expect(missing.complete).toBe(false);
    },
  );

  it.each(["missing", "changed", "list missing", "list changed"] as const)(
    "recovers only verifiable history when a sealed object is %s",
    async (fault) => {
      const r = rig();
      const now = ulidTime(RUN_B);
      const revoked_at = now.toISOString();
      const revocations = [{ kind: "access_key" as const, h: ALICE_KEY_H, revoked_at }];
      await r.persist({
        snapshot: { ...snapshotFor(RUN_B), events: [revokeKey(revoked_at)] },
        revocations,
        ledgerRecord: (post, _at, objects) =>
          sealRun(ledgerFor(RUN_B, GENESIS_CHAIN_HASH, { push_status: post.push_status }), objects, null),
      });
      const head = await r.store.getLedgerHead();
      const key = fault.startsWith("list")
        ? stateKeys.objects(INSTANCE, RUN_B)
        : stateKeys.revocations(INSTANCE, RUN_B);
      if (fault.endsWith("missing")) r.bucket.objects.delete(key);
      else if (fault === "list changed") r.bucket.putJson(key, []);
      else r.bucket.putGzJson(key, []);
      await expect(readRevocations(r.store, head)).rejects.toThrow();
      const rebuilt = await loadRevocations(
        r.store,
        { recordFor: async () => head },
        head,
        await r.store.listRuns(),
        now,
      );
      expect(rebuilt.damaged).toBe(true);
      expect(rebuilt.complete).toBe(!fault.startsWith("list"));
      expect(rebuilt.points).toEqual(fault.startsWith("list") ? [] : revocations);
    },
  );

  it("loads a sealed revocation through the normal and reconstructed history, with an unchanged index", async () => {
    const r = rig();
    const now = ulidTime(RUN_B);
    const revocations = [{ kind: "access_key" as const, h: "a".repeat(32), revoked_at: now.toISOString() }];
    await r.persist({
      revocations,
      ledgerRecord: (post, _at, objects) =>
        sealRun(ledgerFor(RUN_B, GENESIS_CHAIN_HASH, { push_status: post.push_status }), objects, null),
    });
    const head = await r.store.getLedgerHead();
    expect(ResolvedIndex.parse(r.bucket.getJson(stateKeys.resolvedIndex(INSTANCE)))).toEqual({
      v: 1,
      run_id: RUN_B,
      entries: {},
    });
    expect(await readRevocations(r.store, head)).toEqual(revocations);
    expect(
      await reconstructRevocations(r.store, { recordFor: async () => head }, await r.store.listRuns(), now),
    ).toEqual({ points: revocations, complete: true, damaged: false });
    r.bucket.putGzJson(stateKeys.revocations(INSTANCE, RUN_B), []);
    await expect(readRevocations(r.store, head)).rejects.toThrow(/not the pinned ones/);
  });

  it.each([true, false])("preserves the previous aggregate reader with scoped history present: %s", async (present) => {
    const r = rig();
    const history: ScopedHistory = present ? { "123456789012|us-east-1": aggregates() } : {};
    await r.persist({
      scoped_history: history,
      ledgerRecord: (post, _at, objects) =>
        sealRun(ledgerFor(RUN_B, GENESIS_CHAIN_HASH, { push_status: post.push_status }), objects, null),
    });
    expect(BehavioralAggregates.parse(r.bucket.getJson(stateKeys.aggregates(INSTANCE)))).toEqual(aggregates());
    const head = await r.store.getLedgerHead();
    expect(head?.rc).toBeDefined();
    expect(await readScopedHistory(r.store, head)).toEqual(present ? history : undefined);
    if (present) {
      r.bucket.putGzJson(stateKeys.scopedHistory(INSTANCE, RUN_B), { "123456789012|us-east-1": forged() });
      await expect(readScopedHistory(r.store, head)).rejects.toThrow(/not the pinned ones/);
    }
  });

  it("records each trusted object's key, the version S3 assigned and the SHA-256 of the bytes in its manifest", async () => {
    const r = rig();
    await r.persist();
    const m = r.manifest();
    const agg = m.trusted_state?.aggregates;
    const idx = m.trusted_state?.resolved_index;
    expect(agg?.key).toBe(stateKeys.aggregates(INSTANCE));
    expect(idx?.key).toBe(stateKeys.resolvedIndex(INSTANCE));
    expect(agg?.version_id).toBe(r.bucket.versions.get(stateKeys.aggregates(INSTANCE))?.at(-1)?.versionId);
    expect(idx?.version_id).toBe(r.bucket.versions.get(stateKeys.resolvedIndex(INSTANCE))?.at(-1)?.versionId);
    const stored = await r.store.getBytes(stateKeys.aggregates(INSTANCE));
    const { createHash } = await import("node:crypto");
    expect(agg?.sha256).toBe(
      createHash("sha256")
        .update(stored ?? new Uint8Array())
        .digest("hex"),
    );
  });

  it("carries the trusted binding forward when its own write does not land", async () => {
    const r = rig();
    const prior: TrustedState = {
      aggregates: { key: stateKeys.aggregates(INSTANCE), version_id: "older.version", sha256: SHA_A },
    };
    r.bucket.failPut = (key) => (key.endsWith("/aggregates/current.json") ? new Error("throttled") : null);
    const out = await r.persist({ trusted_prior: prior });
    expect(out.steps.aggregates).toBe("FAILED");
    expect(r.manifest().trusted_state?.aggregates).toEqual(prior.aggregates);
    expect(r.manifest().trusted_state?.resolved_index?.key).toBe(stateKeys.resolvedIndex(INSTANCE));
  });

  it("a log run never writes the behavior baseline: one baseline writer", async () => {
    const r = rig("log");
    const out = await r.persist();
    expect(out.steps.aggregates).toBe("SKIPPED");
    expect(r.bucket.objects.has(stateKeys.aggregates(LOG_SCOPE))).toBe(false);
    expect(r.manifest().trusted_state?.aggregates).toBeUndefined();
    expect(r.manifest().trusted_state?.resolved_index?.key).toBe(stateKeys.resolvedIndex(LOG_SCOPE));
  });

  it("the manifest refuses a binding to an unknown name or a key outside the state prefix", () => {
    const base = manifestFor(RUN_B);
    const binding = { key: stateKeys.aggregates(INSTANCE), version_id: "v1", sha256: SHA_A };
    expect(SnapshotManifest.safeParse({ ...base, trusted_state: { aggregates: binding } }).success).toBe(true);
    expect(SnapshotManifest.safeParse({ ...base, trusted_state: { scratch: binding } }).success).toBe(false);
    expect(
      SnapshotManifest.safeParse({ ...base, trusted_state: { aggregates: { ...binding, key: "elsewhere/x.json" } } })
        .success,
    ).toBe(false);
  });
});

describe("trusted state: the next run reads the recorded version", () => {
  async function written() {
    const r = rig();
    await r.persist();
    const anchor = anchorOf(r.manifest());
    return { ...r, anchor };
  }

  it("ignores a forged aggregates/current.json, uses the recorded version and names the rewrite", async () => {
    const r = await written();
    r.bucket.putJson(stateKeys.aggregates(INSTANCE), forged());
    const forgedVersion = r.bucket.versions.get(stateKeys.aggregates(INSTANCE))?.at(-1)?.versionId;
    const read = await readTrusted(
      r.store,
      r.anchor,
      "aggregates",
      stateKeys.aggregates(INSTANCE),
      BehavioralAggregates,
    );
    expect(read.status).toBe("bound");
    expect(read.value).toEqual(aggregates());
    expect(read.rewrite).toEqual({ name: "aggregates", current: forgedVersion, recorded: "readable" });
  });

  it("raises nothing when the key still holds the recorded version", async () => {
    const r = await written();
    const read = await readTrusted(
      r.store,
      r.anchor,
      "resolved_index",
      stateKeys.resolvedIndex(INSTANCE),
      ResolvedIndex,
    );
    expect(read).toEqual({ value: { v: 1, run_id: RUN_B, entries: {} }, status: "bound", rewrite: null });
  });

  it("a delete marker on top of the recorded version changes nothing and is named", async () => {
    const r = await written();
    r.bucket.objects.delete(stateKeys.aggregates(INSTANCE));
    r.bucket.deleteMarkers.add(stateKeys.aggregates(INSTANCE));
    const read = await readTrusted(
      r.store,
      r.anchor,
      "aggregates",
      stateKeys.aggregates(INSTANCE),
      BehavioralAggregates,
    );
    expect(read.value).toEqual(aggregates());
    expect(read.rewrite).toMatchObject({ name: "aggregates", current: "absent", recorded: "readable" });
  });

  it("a recorded version that is gone, or does not hash to its binding, trusts nothing and is named", async () => {
    const r = await written();
    const key = stateKeys.aggregates(INSTANCE);
    const recorded = r.bucket.versions.get(key)?.[0];
    if (recorded === undefined) throw new Error("no recorded version");
    recorded.bytes = new Uint8Array(Buffer.from(canonicalJson(forged()), "utf8"));
    const mismatch = await readTrusted(r.store, r.anchor, "aggregates", key, BehavioralAggregates);
    expect(mismatch).toMatchObject({ value: null, status: "unreadable", rewrite: { recorded: "mismatch" } });
    r.bucket.versions.set(key, []);
    const missing = await readTrusted(r.store, r.anchor, "aggregates", key, BehavioralAggregates);
    expect(missing).toMatchObject({ value: null, status: "unreadable", rewrite: { recorded: "missing" } });
  });

  it("a binding that names another key is never followed", async () => {
    const r = await written();
    const read = await readTrusted(r.store, r.anchor, "aggregates", stateKeys.resolvedIndex(INSTANCE), ResolvedIndex);
    expect(read).toEqual({ value: null, status: "unreadable", rewrite: null });
  });

  // long.json, graph.json and the exclusion files are bound by the slices that write them; the reader is the same
  // for every name, so a forgery of any of them is ignored the same way.
  it.each(TrustedKey.options)("ignores a forged %s the same way", async (name) => {
    const r = rig();
    const key = `wardensec/${INSTANCE}/trusted-test/${name}.json`;
    const doc = z.strictObject({ n: z.number() });
    await r.store.putJson(doc, key, { n: 1 });
    const v = r.bucket.versions.get(key)?.at(-1);
    if (v === undefined) throw new Error("no version");
    const { createHash } = await import("node:crypto");
    const anchor: TrustedAnchor = {
      kind: "bound",
      run_id: RUN_B,
      state: { [name]: { key, version_id: v.versionId, sha256: createHash("sha256").update(v.bytes).digest("hex") } },
    };
    r.bucket.putJson(key, { n: 999 });
    const read = await readTrusted(r.store, anchor, name, key, doc);
    expect(read.value).toEqual({ n: 1 });
    expect(read.rewrite?.name).toBe(name);
  });

  it("with no chained record nothing is trusted: the baselines start empty", async () => {
    const r = await written();
    const read = await readTrusted(
      r.store,
      anchorOf(null),
      "aggregates",
      stateKeys.aggregates(INSTANCE),
      BehavioralAggregates,
    );
    expect(read).toEqual({ value: null, status: "none", rewrite: null });
  });

  it("a manifest written before the binding reads the current object once, unbound", async () => {
    const r = await written();
    const legacy = anchorOf(manifestFor(RUN_B));
    expect(legacy.kind).toBe("legacy");
    const read = await readTrusted(r.store, legacy, "aggregates", stateKeys.aggregates(INSTANCE), BehavioralAggregates);
    expect(read).toEqual({ value: aggregates(), status: "unbound", rewrite: null });
  });
});

describe("trusted state: the anchor is the ledger head, never a listing (I6)", () => {
  it("the hourly run takes the full run from the full profile's ledger head, not the newest manifest listed", async () => {
    const r = rig();
    r.group.streams.set(`${INSTANCE}/${RUN_A}`, [canonicalJson(ledgerFor(RUN_A, GENESIS_CHAIN_HASH))]);
    // A manifest for a newer run, planted where a listing would find it first. No ledger record names it.
    r.bucket.putJson(stateKeys.manifest(INSTANCE, RUN_C), manifestFor(RUN_C));
    expect(await newestChainedRun(r.ledger)).toBe(RUN_A);
  });

  it("no ledger record is no chained run", async () => {
    const r = rig();
    r.bucket.putJson(stateKeys.manifest(INSTANCE, RUN_C), manifestFor(RUN_C));
    expect(await newestChainedRun(r.ledger)).toBeNull();
  });
});
