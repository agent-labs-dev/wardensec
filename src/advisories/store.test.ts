import { readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { canonicalJson, type Json } from "../release/canon.js";
import { bucket, rec } from "./__fixtures__/bucket.js";
import {
  delegationBody,
  feedSigned,
  feedTrust,
  head,
  memoryObjects,
  ndjson,
  sha,
  sshSigned,
} from "./__fixtures__/feed.js";
import { DELEGATION_NAMESPACE, verifyDelegation } from "./delegation.js";
import { HEAD_LIFETIME_MS, SHARD_CTX } from "./format.js";
import { emptyGuard } from "./guard.js";
import { loadKnowledge, OBJECTS, SNAPSHOT_EXPIRED_MS, SNAPSHOT_KEPT_DAYS, viewDigest } from "./store.js";

const t = feedTrust();
const NOW = new Date("2026-10-22T12:05:00Z");

const load = (
  files: Map<string, Buffer>,
  inventory: Iterable<string>,
  o: Partial<Parameters<typeof loadKnowledge>[0]> = {},
) =>
  loadKnowledge({
    objects: memoryObjects(files),
    baseline: null,
    baselineFiles: null,
    root: t.state,
    inventory,
    now: NOW,
    guard: emptyGuard(),
    chain: null,
    held: null,
    ...o,
  });

describe("the advisory store", () => {
  const inv = ["purl:pkg:npm/a"];
  const before = rec("a", "CVE-2026-0001", {
    exploitation: { kev: { added: "2026-10-01", ransomware: false }, refs: [] },
  });
  const carry = (k: Awaited<ReturnType<typeof load>>) => ({
    chain: k.chain,
    guard: k.guard,
    held: {
      delegation: k.delegation,
      snapshotSerial: k.chain?.snapshotSerial ?? 0,
      feedSeq: k.watermark?.feed_seq ?? 0,
    },
  });
  const rotate = (files: Map<string, Buffer>, serial: number) => {
    const keys = [t.feed.b, t.feed.c];
    files.set(
      OBJECTS.delegation,
      sshSigned(
        delegationBody(
          keys.map((k) => k.kid),
          { serial: 2 },
        ),
        t.release.slice(0, 2),
        DELEGATION_NAMESPACE,
      ),
    );
    for (const file of [OBJECTS.head, OBJECTS.manifest(serial)]) {
      const body = JSON.parse((files.get(file) as Buffer).toString()).body;
      files.set(file, feedSigned(body, keys));
    }
  };

  function rollover(rotateKeys: boolean) {
    const files = bucket({ shards: { "osv-npm": [before] }, issued: "2026-11-18T12:00:00Z" });
    files.set(
      OBJECTS.delegation,
      sshSigned(delegationBody([t.feed.a.kid, t.feed.b.kid]), t.release.slice(0, 2), DELEGATION_NAMESPACE),
    );
    const next = () => {
      bucket({ files, serial: 4, anchor: 92, shards: { "osv-npm": [] }, issued: "2026-11-19T12:00:00Z" });
      const keys = rotateKeys ? [t.feed.b, t.feed.c] : [t.feed.a, t.feed.b];
      files.set(
        OBJECTS.delegation,
        sshSigned(
          delegationBody(
            keys.map((k) => k.kid),
            {
              serial: 2,
              issued: "2026-11-18T00:00:00Z",
              not_after: "2026-12-18T00:00:00Z",
            },
          ),
          t.release.slice(0, 2),
          DELEGATION_NAMESPACE,
        ),
      );
      for (const name of [OBJECTS.head, OBJECTS.manifest(4)]) {
        const body = JSON.parse((files.get(name) as Buffer).toString()).body;
        if (name === OBJECTS.head) body.delegation_serial = 2;
        files.set(name, feedSigned(body, keys));
      }
    };
    return { files, next };
  }

  it.each([false, true])("compares the prior snapshot after delegation expiry with rotation %s", async (rotation) => {
    const { files, next } = rollover(rotation);
    const first = await load(files, inv, { now: new Date("2026-11-18T12:05:00Z") });
    expect(first.delegation?.notAfter).toBe("2026-11-19T00:00:00Z");
    next();
    const now = new Date("2026-11-19T12:05:00Z");
    const result = await load(files, inv, { ...carry(first), now });
    expect(result.fallback).toBeNull();
    expect(result.chain?.snapshotSerial).toBe(4);
    expect(result.delegation?.serial).toBe(2);
    expect(result.guard.held.size).toBe(1);
    expect(viewDigest(result.view)).toBe(viewDigest(first.view));
    const replay = await load(files, inv, { ...carry(result), now });
    expect(replay.fallback).toBeNull();
    expect(viewDigest(replay.view)).toBe(viewDigest(first.view));
  });

  it.each(["anchor", "serial", "late issue", "quorum", "retirement", "distrust"])(
    "retains the historical manifest check for %s",
    async (fault) => {
      const { files, next } = rollover(true);
      const first = await load(files, inv, { now: new Date("2026-11-18T12:05:00Z") });
      next();
      const name = OBJECTS.manifest(3);
      const body = JSON.parse((files.get(name) as Buffer).toString()).body;
      if (fault === "anchor") body.anchor_seq = 91;
      if (fault === "serial") body.serial = 2;
      if (fault === "late issue") body.issued = "2026-11-19T00:00:01Z";
      files.set(name, feedSigned(body, fault === "quorum" ? [t.feed.a, t.feed.c] : [t.feed.a, t.feed.b]));
      const root = { ...t.state, retiredFeed: new Map(t.state.retiredFeed), distrusted: new Set(t.state.distrusted) };
      if (fault === "retirement") root.retiredFeed.set(t.feed.a.kid, 89);
      if (fault === "distrust") root.distrusted.add(t.feed.a.kid);
      const prior = carry(first);
      // A different anchor can remain trusted while one prior manifest signer is distrusted.
      if (fault === "distrust" && prior.chain)
        prior.chain = { ...prior.chain, last: { ...prior.chain.last, signers: [t.feed.b.kid, t.feed.c.kid] } };
      const rejected = await load(files, inv, { ...prior, root, now: new Date("2026-11-19T12:05:00Z") });
      expect(rejected.fallback?.kind).toBe("manifest");
      expect(rejected.watermark).toBeNull();
    },
  );

  it("guards a narrowing across key rotation and rechecks the original snapshot on every scan", async () => {
    const files = bucket({ shards: { "osv-npm": [before] } });
    const first = await load(files, inv);
    bucket({ files, serial: 4, anchor: 92, shards: { "osv-npm": [rec("a", "CVE-2026-0001")] } });
    rotate(files, 4);
    const held = await load(files, inv, carry(first));
    expect(held.fallback).toBeNull();
    expect(held.guard.held.size).toBe(1);
    expect(viewDigest(held.view)).toBe(viewDigest(first.view));
    const again = await load(files, inv, carry(held));
    expect(again.fallback).toBeNull();
    expect(viewDigest(again.view)).toBe(viewDigest(first.view));
    expect(again.notices).toEqual([]);
    const changed = bucket({ serial: 3, shards: { "osv-npm": [rec("a", "CVE-2026-0002")] } });
    files.set(OBJECTS.manifest(3), changed.get(OBJECTS.manifest(3)) as Buffer);
    files.set(OBJECTS.shard(3, "osv-npm"), changed.get(OBJECTS.shard(3, "osv-npm")) as Buffer);
    expect((await load(files, inv, carry(again))).fallback?.kind).toBe("manifest");
  });

  it("upgrades an older hold label and keeps a changed removal until it is repeated", async () => {
    const files = bucket({ shards: { "osv-npm": [before] } });
    const first = await load(files, inv);
    bucket({ files, serial: 4, anchor: 92, shards: { "osv-npm": [] } });
    const next = await load(files, inv, carry(first));
    const legacy = new Map([...next.guard.held].map(([key, h]) => [key, { ...h, since: "snapshot 4" }]));
    const replay = await load(files, inv, { ...carry(next), guard: { held: legacy } });
    expect(viewDigest(replay.view)).toBe(viewDigest(first.view));
    expect([...replay.guard.held.values()][0]?.since).toMatch(/^snapshot 4 from 3 /);
    const changed = rec("a", "CVE-2026-0001", { withdrawn: "2026-10-22T11:00:00Z" });
    bucket({ files, serial: 5, anchor: 94, shards: { "osv-npm": [changed] } });
    const revised = await load(files, inv, carry(replay));
    expect(viewDigest(revised.view)).toBe(viewDigest(first.view));
    expect(revised.guard.held.size).toBe(1);
    bucket({ files, serial: 6, anchor: 96, shards: { "osv-npm": [changed] } });
    const repeated = await load(files, inv, carry(revised));
    expect(repeated.guard.held.size).toBe(0);
    expect([...repeated.view.values()][0]?.advisory.withdrawn).toBe(changed.advisory.withdrawn);
  });

  it("refuses an advance without the previous snapshot rather than accepting an unchecked removal", async () => {
    const first = await load(bucket({ shards: { "osv-npm": [before] } }), inv);
    const next = bucket({ serial: 4, anchor: 92, shards: { "osv-npm": [] } });
    expect((await load(next, inv, carry(first))).fallback?.kind).toBe("manifest");
  });

  describe("after the bucket has expired the snapshot last matched against", () => {
    const DAY = 86_400_000;
    const FIRST = "2026-10-22T12:00:00Z";
    const later = (days: number) => new Date(Date.parse(FIRST) + days * DAY);
    /** A bucket whose lifecycle took every earlier snapshot, the newest one fetched `days` on. */
    const onward = (
      days: number,
      lines: ReturnType<typeof rec>[],
      o: { serial?: number; anchor?: number; seq?: number } = {},
    ) => {
      const anchor = o.anchor ?? 92;
      const seq = o.seq ?? anchor;
      return bucket({
        serial: o.serial ?? 4,
        anchor,
        seq,
        catchup: { through: seq, lines: [] },
        shards: { "osv-npm": lines },
        issued: later(days).toISOString().replace(".000Z", "Z"),
        delegation: 2,
      });
    };
    const newer = rec("a", "CVE-2026-0002");

    it("knows how long the bucket's lifecycle keeps a snapshot, and asks for less age than that", () => {
      const hub = readFileSync(new URL("../../infra/cloudformation/wardensec-hub.yaml", import.meta.url), "utf8");
      const days = /Id: snapshots\n\s+Status: Enabled\n\s+Prefix: snapshot\/\n\s+ExpirationInDays: (\d+)/.exec(
        hub,
      )?.[1];
      expect(Number(days)).toBe(SNAPSHOT_KEPT_DAYS);
      expect(SNAPSHOT_EXPIRED_MS).toBeLessThan(SNAPSHOT_KEPT_DAYS * DAY);
    });

    it("takes the verified new snapshot as the base, says so once, and guards the next one against it", async () => {
      const first = await load(bucket({ shards: { "osv-npm": [before] } }), inv);
      const files = onward(40, [newer]);
      const now = new Date(later(40).getTime() + 60_000);
      const k = await load(files, inv, { ...carry(first), now });
      expect(k.fallback).toBeNull();
      expect(k.watermark).toMatchObject({ source: "feed", feed_seq: 92 });
      expect([...k.view.values()].map((r) => r.advisory.id)).toEqual(["CVE-2026-0002"]);
      expect(k.notices).toEqual([
        { code: "ADVISORIES_DIFF_HELD", held: 0, volume: false, exploited: 0, expired_snapshots: [3] },
      ]);
      const again = await load(files, inv, { ...carry(k), now });
      expect(again.fallback).toBeNull();
      expect(again.notices).toEqual([]);
      // The comparison is back from here on: a snapshot that drops the record is held.
      bucket({
        files,
        serial: 5,
        anchor: 94,
        shards: { "osv-npm": [] },
        issued: later(41).toISOString().replace(".000Z", "Z"),
        delegation: 3,
      });
      const next = await load(files, inv, { ...carry(k), now: new Date(later(41).getTime() + 60_000) });
      expect(next.fallback).toBeNull();
      expect(next.guard.held.size).toBe(1);
      expect([...next.view.values()].map((r) => r.advisory.id)).toEqual(["CVE-2026-0002"]);
    });

    it("refuses the new snapshot while the held chain is too young for the old one to have expired", async () => {
      const first = await load(bucket({ shards: { "osv-npm": [before] } }), inv);
      // Issued an hour before the age is reached, so the head is inside its lifetime on both sides of it.
      const files = onward(SNAPSHOT_EXPIRED_MS / DAY - 1 / 24, []);
      const at = (ms: number) => load(files, inv, { ...carry(first), now: new Date(Date.parse(FIRST) + ms) });
      const early = await at(SNAPSHOT_EXPIRED_MS - 1);
      expect(early.fallback).toEqual({ kind: "manifest", check: "empty" });
      expect(early.notices).toEqual([]);
      expect((await at(SNAPSHOT_EXPIRED_MS)).fallback).toBeNull();
    });

    it("never takes a new snapshot without the comparison on the word of a head past its expiry", async () => {
      const first = await load(bucket({ shards: { "osv-npm": [before] } }), inv);
      const files = onward(40, []);
      const at = (ms: number) => load(files, inv, { ...carry(first), now: new Date(later(40).getTime() + ms) });
      const stale = await at(HEAD_LIFETIME_MS + 1);
      expect(stale.fallback).toEqual({ kind: "manifest", check: "empty" });
      expect(stale.watermark).toBeNull();
      expect(stale.notices).toEqual([]);
      // What the last run stood on is kept, so a head inside its lifetime recovers from here.
      expect(stale.chain).toEqual(first.chain);
      expect((await at(HEAD_LIFETIME_MS)).fallback).toBeNull();
    });

    it("still refuses an old snapshot that is there and fails its check, whatever its age", async () => {
      const kept = bucket({ shards: { "osv-npm": [before] } });
      const first = await load(kept, inv);
      const files = onward(40, []);
      files.set(OBJECTS.manifest(3), Buffer.from("{}"));
      const k = await load(files, inv, { ...carry(first), now: later(40) });
      expect(k.fallback?.kind).toBe("manifest");
      expect(k.fallback?.check).not.toBe("empty");
    });

    it("takes a snapshot whose manifest outlived its shard as expired too", async () => {
      const kept = bucket({ shards: { "osv-npm": [before] } });
      const first = await load(kept, inv);
      const files = onward(40, [newer]);
      files.set(OBJECTS.manifest(3), kept.get(OBJECTS.manifest(3)) as Buffer);
      const k = await load(files, inv, { ...carry(first), now: later(40) });
      expect(k.fallback).toBeNull();
      expect(k.notices.map((n) => n.expired_snapshots)).toEqual([[3]]);
    });

    it("lets go of a hold whose own source expired, with the same snapshot still in use", async () => {
      const files = bucket({ shards: { "osv-npm": [before] } });
      const first = await load(files, inv);
      bucket({ files, serial: 4, anchor: 92, shards: { "osv-npm": [newer] } });
      const held = await load(files, inv, carry(first));
      expect(held.guard.held.size).toBe(1);
      expect(held.view.size).toBe(2);
      files.delete(OBJECTS.manifest(3));
      expect((await load(files, inv, carry(held))).fallback).toEqual({ kind: "manifest", check: "empty" });
      // The head that was held has expired by then, and settles nothing: the hold stands until a current one is read.
      const stale = await load(files, inv, { ...carry(held), now: later(34) });
      expect(stale.fallback).toEqual({ kind: "manifest", check: "empty" });
      expect(stale.guard.held.size).toBe(1);
      const current = onward(34, [newer], { seq: 94 });
      const k = await load(current, inv, { ...carry(held), now: later(34) });
      expect(k.fallback).toBeNull();
      expect(k.guard.held.size).toBe(0);
      expect([...k.view.values()].map((r) => r.advisory.id)).toEqual(["CVE-2026-0002"]);
      expect(k.notices.map((n) => n.expired_snapshots)).toEqual([[3]]);
    });

    /**
     * Serial 9 in use with the removal of `before` held, and the bucket weeks on: snapshot `serial` under head 110, and
     * a delegation whose reset names that head, or `named`.
     */
    async function heldThenReset(serial: number, named?: { seq: number; head_sha256: string }) {
      const files = bucket({ serial: 8, anchor: 98, shards: { "osv-npm": [before] } });
      const first = await load(files, inv);
      bucket({ files, serial: 9, anchor: 100, shards: { "osv-npm": [newer] } });
      const held = await load(files, inv, carry(first));
      expect([...held.guard.held.values()].map((h) => h.since)).toEqual([expect.stringMatching(/^snapshot 9 from 8 /)]);
      const reset = onward(40, [newer], { serial, anchor: 110 });
      const body = (JSON.parse((reset.get(OBJECTS.head) as Buffer).toString()) as { body: Json }).body;
      const iso = (days: number) => later(days).toISOString().replace(".000Z", "Z");
      reset.set(
        OBJECTS.delegation,
        sshSigned(
          delegationBody([t.feed.a.kid, t.feed.b.kid], {
            serial: 2,
            issued: iso(38),
            not_after: iso(66),
            reset: named ?? { seq: 110, head_sha256: sha(Buffer.from(canonicalJson(body))) },
          }),
          t.release.slice(0, 2),
          DELEGATION_NAMESPACE,
        ),
      );
      if (named === undefined) reset.set(OBJECTS.resetHead(2), reset.get(OBJECTS.head) as Buffer);
      return { files, held, reset };
    }

    it("keeps a hold through a reset onto a lower snapshot until the head is inside its lifetime", async () => {
      const { held, reset } = await heldThenReset(4);
      const at = (ms: number) => load(reset, inv, { ...carry(held), now: new Date(later(40).getTime() + ms) });
      const stale = await at(HEAD_LIFETIME_MS + 1);
      expect(stale.fallback).toEqual({ kind: "head", check: "chain_broken" });
      expect(stale.watermark).toBeNull();
      expect(stale.notices).toEqual([]);
      // The hold and the unspent reset are both there for a current head.
      expect(stale.guard).toEqual(held.guard);
      expect(stale.chain).toEqual(held.chain);
      const current = await at(HEAD_LIFETIME_MS);
      expect(current.fallback).toBeNull();
      expect(current.guard.held.size).toBe(0);
      expect(current.chain).toMatchObject({ snapshotSerial: 4, resetSerial: 2 });
      expect([...current.view.values()].map((r) => r.advisory.id)).toEqual(["CVE-2026-0002"]);
    });

    it.each([
      ["there", 2],
      ["missing", 0],
    ])(
      "releases a held removal a later snapshot repeats only under a head inside its lifetime, with the reset's own head %s",
      async (kept, spent) => {
        const { files, held, reset } = await heldThenReset(10);
        // Without that object the reset waits, and the head goes on from the held chain by itself.
        if (kept === "missing") reset.delete(OBJECTS.resetHead(2));
        // Both snapshots the comparison and the hold stand on still read, so nothing else refuses the reset.
        for (const serial of [8, 9])
          for (const key of [OBJECTS.manifest(serial), OBJECTS.shard(serial, "osv-npm")])
            reset.set(key, files.get(key) as Buffer);
        const at = (ms: number) => load(reset, inv, { ...carry(held), now: new Date(later(40).getTime() + ms) });
        const stale = await at(HEAD_LIFETIME_MS + 1);
        expect(stale.fallback).toEqual({ kind: "head", check: "chain_broken" });
        expect(stale.watermark).toBeNull();
        expect(stale.notices).toEqual([]);
        expect(stale.guard).toEqual(held.guard);
        expect(stale.guard.held.size).toBe(1);
        expect(stale.chain).toEqual(held.chain);
        expect(stale.chain?.resetSerial).toBe(0);
        // The same files under a head inside its lifetime: the repeated removal is released, and the reset spent only with
        // the head it names.
        const current = await at(HEAD_LIFETIME_MS);
        expect(current.fallback).toBeNull();
        expect(current.notices).toEqual([]);
        expect(current.guard.held.size).toBe(0);
        expect(current.chain).toMatchObject({ last: { seq: 110 }, snapshotSerial: 10, resetSerial: spent });
        expect([...current.view.values()].map((r) => r.advisory.id)).toEqual(["CVE-2026-0002"]);
      },
    );

    it.each([
      ["at", 100],
      ["behind", 98],
    ])("spends a reset %s the held head only under a head inside its lifetime", async (_, seq) => {
      const onto = bucket({ serial: 9, anchor: 100, shards: { "osv-npm": [newer] } });
      const head100 = (JSON.parse((onto.get(OBJECTS.head) as Buffer).toString()) as { body: Json }).body;
      const digest = seq === 100 ? sha(Buffer.from(canonicalJson(head100))) : sha(`head ${seq}`);
      const { files, held, reset } = await heldThenReset(10, { seq, head_sha256: digest });
      // The reset moves nothing: at the held head it names that very head.
      expect(held.chain?.last).toMatchObject({ seq: 100, ...(seq === 100 ? { sha256: digest } : {}) });
      for (const serial of [8, 9])
        for (const key of [OBJECTS.manifest(serial), OBJECTS.shard(serial, "osv-npm")])
          reset.set(key, files.get(key) as Buffer);
      const at = (ms: number) => load(reset, inv, { ...carry(held), now: new Date(later(40).getTime() + ms) });
      const stale = await at(HEAD_LIFETIME_MS + 1);
      expect(stale.fallback).toEqual({ kind: "head", check: "chain_broken" });
      expect(stale.watermark).toBeNull();
      expect(stale.notices).toEqual([]);
      expect(stale.guard).toEqual(held.guard);
      expect(stale.guard.held.size).toBe(1);
      expect(stale.chain).toEqual(held.chain);
      expect(stale.chain?.resetSerial).toBe(0);
      const current = await at(HEAD_LIFETIME_MS);
      expect(current.fallback).toBeNull();
      expect(current.guard.held.size).toBe(0);
      expect(current.chain).toMatchObject({ last: { seq: 110 }, snapshotSerial: 10, resetSerial: 2 });
      expect([...current.view.values()].map((r) => r.advisory.id)).toEqual(["CVE-2026-0002"]);
    });

    it("keeps matching on the held head past its expiry, with a reset behind it left unspent", async () => {
      const { files, held } = await heldThenReset(10);
      files.set(
        OBJECTS.delegation,
        sshSigned(
          delegationBody([t.feed.a.kid, t.feed.b.kid], { serial: 2, reset: { seq: 98, head_sha256: sha("head 98") } }),
          t.release.slice(0, 2),
          DELEGATION_NAMESPACE,
        ),
      );
      const at = (ms: number) => load(files, inv, { ...carry(held), now: new Date(Date.parse(FIRST) + ms) });
      const stale = await at(HEAD_LIFETIME_MS + 1);
      expect(stale.fallback).toBeNull();
      expect(stale.delegation?.serial).toBe(2);
      expect(viewDigest(stale.view)).toBe(viewDigest(held.view));
      expect(stale.guard).toEqual(held.guard);
      expect(stale.chain).toEqual(held.chain);
      const current = await at(HEAD_LIFETIME_MS);
      expect(current.chain).toEqual({ ...held.chain, resetSerial: 2 });
      expect(current.guard).toEqual(held.guard);
    });

    it("names every expired snapshot: the one last matched against and each one a hold still stood on", async () => {
      const other = rec("b", "CVE-2026-0005", {
        exploitation: { kev: { added: "2026-10-01", ransomware: false }, refs: [] },
      });
      const both = [...inv, "purl:pkg:npm/b"];
      const files = bucket({ shards: { "osv-npm": [before, other] } });
      const first = await load(files, both);
      bucket({ files, serial: 4, anchor: 92, shards: { "osv-npm": [other] } });
      const second = await load(files, both, carry(first));
      // The first record comes back changed, not as it was removed: its hold goes on beside the second record's.
      const changed = rec("a", "CVE-2026-0001", { withdrawn: "2026-10-22T11:00:00Z" });
      bucket({ files, serial: 5, anchor: 94, shards: { "osv-npm": [newer, changed] } });
      const third = await load(files, both, carry(second));
      expect([...third.guard.held.values()].map((h) => h.since.split(" ").slice(0, 4).join(" ")).sort()).toEqual([
        "snapshot 4 from 3",
        "snapshot 5 from 4",
      ]);
      const now = later(40);
      const k = await load(onward(40, [newer], { serial: 6, anchor: 96 }), both, { ...carry(third), now });
      expect(k.fallback).toBeNull();
      expect(k.guard.held.size).toBe(0);
      expect(k.notices).toEqual([
        { code: "ADVISORIES_DIFF_HELD", held: 0, volume: false, exploited: 0, expired_snapshots: [3, 4, 5] },
      ]);
    });
  });

  describe("a catch-up that is not the one the head names", () => {
    const base = [rec("a", "CVE-2026-0001")];
    const at = (seq: number, id: string) =>
      bucket({ shards: { "osv-npm": base }, seq, catchup: { through: seq, lines: [rec("a", id)] } });
    /** The bucket as a fetch that runs during the scan leaves it: `heads` in turn, the last one from then on. */
    const during = (files: Map<string, Buffer>, heads: (Buffer | Error | null)[]) => {
      const objects = memoryObjects(files);
      return {
        ...objects,
        bytes(name: string, max: number) {
          const read = objects.bytes(name, max);
          if (name !== OBJECTS.head) return read;
          const next = (heads.length > 1 ? heads.shift() : heads[0]) as Buffer | Error | null;
          return next instanceof Error ? Promise.reject(next) : Promise.resolve(next);
        },
      };
    };
    const headOf = (files: Map<string, Buffer>) => files.get(OBJECTS.head) as Buffer;

    it("reads the head again when a fetch published in between, and matches against the new list", async () => {
      const old = at(91, "CVE-2026-0002");
      const now = at(92, "CVE-2026-0003");
      const objects = during(now, [headOf(old), headOf(now)]);
      const k = await load(now, inv, { objects });
      expect(k.fallback).toBeNull();
      expect(k.watermark).toMatchObject({ source: "feed", feed_seq: 92 });
      expect([...k.view.values()].map((r) => r.advisory.id)).toEqual(["CVE-2026-0001", "CVE-2026-0003"]);
      // The first pass's lines are not counted twice against the run's memory.
      expect(k.stats.keptRecords).toBe(1);
      expect(objects.reads.filter((n) => n === OBJECTS.catchup)).toHaveLength(2);
    });

    it("refuses it at once when the head has not moved", async () => {
      const files = at(91, "CVE-2026-0002");
      files.set(OBJECTS.catchup, at(91, "CVE-2026-0009").get(OBJECTS.catchup) as Buffer);
      const objects = memoryObjects(files);
      const k = await load(files, inv, { objects });
      expect(k.fallback).toEqual({ kind: "catchup", check: "digest" });
      expect(k.view.size).toBe(0);
      expect(objects.reads.filter((n) => n === OBJECTS.catchup)).toHaveLength(1);
    });

    it.each([
      ["the same head in other bytes", 92, "CVE-2026-0002", true],
      ["another head under the same seq", 92, "CVE-2026-0003", false],
      ["an earlier head", 91, "CVE-2026-0003", false],
    ])("refuses it when the head read again is %s", async (_, seq, id, sameBody) => {
      const old = at(92, "CVE-2026-0002");
      const now = at(seq, id);
      const again = JSON.parse(headOf(now).toString()) as { sigs: unknown[] };
      if (sameBody) {
        now.set(OBJECTS.catchup, at(92, "CVE-2026-0009").get(OBJECTS.catchup) as Buffer);
        now.set(OBJECTS.head, Buffer.from(`${JSON.stringify({ ...again, sigs: [...again.sigs].reverse() })}\n`));
        expect(headOf(now).equals(headOf(old))).toBe(false);
      }
      const objects = during(now, [headOf(old), headOf(now)]);
      const k = await load(now, inv, { objects });
      expect(k.fallback).toEqual({ kind: "catchup", check: "digest" });
      expect(k.watermark).toBeNull();
      expect(k.view.size).toBe(0);
      expect(objects.reads.filter((n) => n === OBJECTS.catchup)).toHaveLength(1);
    });

    it.each<[string, (later: Buffer) => Buffer | Error | null]>([
      ["is signed by one feed key", (b) => feedSigned((JSON.parse(b.toString()) as { body: Json }).body, [t.feed.a])],
      ["is not a head at all", () => Buffer.from("{")],
      ["cannot be read", () => new Error("socket hang up")],
      ["is gone", () => null],
    ])("keeps the mismatch as the refusal when the head read again %s", async (_, spoil) => {
      const now = at(92, "CVE-2026-0003");
      const objects = during(now, [headOf(at(91, "CVE-2026-0002")), spoil(headOf(now))]);
      const k = await load(now, inv, { objects });
      expect(k.fallback).toEqual({ kind: "catchup", check: "digest" });
      expect(k.watermark).toBeNull();
      expect(k.view.size).toBe(0);
      expect(objects.reads.filter((n) => n === OBJECTS.head)).toHaveLength(2);
      expect(objects.reads.filter((n) => n === OBJECTS.catchup)).toHaveLength(1);
    });

    /** The same bucket, whose `name` fails to read from its second read on. */
    const failingAgain = (objects: ReturnType<typeof during>, name: string) => {
      let reads = 0;
      return {
        ...objects,
        bytes: (n: string, max: number) =>
          n === name && ++reads > 1 ? Promise.reject(new Error("socket hang up")) : objects.bytes(n, max),
      };
    };

    it("keeps the mismatch when the delegation cannot be read to check the later head", async () => {
      const now = at(92, "CVE-2026-0003");
      const objects = during(now, [headOf(at(91, "CVE-2026-0002")), headOf(now)]);
      const k = await load(now, inv, { objects: failingAgain(objects, OBJECTS.delegation) });
      expect(k.fallback).toEqual({ kind: "catchup", check: "digest" });
    });

    it("says the bucket did not answer when a read fails after the later head verified", async () => {
      const now = at(92, "CVE-2026-0003");
      const objects = during(now, [headOf(at(91, "CVE-2026-0002")), headOf(now)]);
      await expect(load(now, inv, { objects: failingAgain(objects, OBJECTS.catchup) })).rejects.toThrow(
        "socket hang up",
      );
    });

    it("checks and uses one read of the head on the second try", async () => {
      const now = at(92, "CVE-2026-0003");
      // A third read would meet a head whose catch-up is not there yet.
      const heads = [at(91, "CVE-2026-0002"), now, at(93, "CVE-2026-0004")].map(headOf);
      const objects = during(now, heads);
      const k = await load(now, inv, { objects });
      expect(k.fallback).toBeNull();
      expect(k.watermark).toMatchObject({ source: "feed", feed_seq: 92 });
      expect(objects.reads.filter((n) => n === OBJECTS.head)).toHaveLength(2);
    });

    it("refuses it after one more try, however often the head moves", async () => {
      const files = at(91, "CVE-2026-0009");
      const heads = [91, 92, 93, 94, 95, 96].map((seq) => headOf(at(seq, "CVE-2026-0002")));
      const objects = during(files, heads);
      const k = await load(files, inv, { objects });
      expect(k.fallback).toEqual({ kind: "catchup", check: "digest" });
      expect(k.watermark).toBeNull();
      expect(objects.reads.filter((n) => n === OBJECTS.catchup)).toHaveLength(2);
    });
  });

  it("rejects a stream read failure without an uncaught error and closes the upstream iterator", async () => {
    const files = bucket({ shards: { "osv-npm": [before] } });
    const objects = memoryObjects(files);
    let closed = false;
    async function* interrupted() {
      try {
        yield await Promise.resolve((files.get(OBJECTS.shard(3, "osv-npm")) as Buffer).subarray(0, 10));
        throw new Error("connection closed");
      } finally {
        closed = true;
      }
    }
    const result = await load(files, inv, { objects: { ...objects, stream: async () => interrupted() } });
    expect(result.fallback).toEqual({ kind: "shard", check: "inflate" });
    expect(closed).toBe(true);
    expect(result.view.size).toBe(0);
  });

  it("checks reset eligibility after discarding a removed signer's fork and replaces both floors", async () => {
    const files = bucket({ shards: { "osv-npm": [before] } });
    const current = await load(files, inv);
    const chain = current.chain;
    if (!chain) throw new Error("chain missing");
    const fork = {
      ...chain,
      last: { ...chain.last, seq: 150, signers: [t.feed.b.kid, t.feed.c.kid] },
      snapshotSerial: 9,
    };
    const prior = verifyDelegation(
      sshSigned(delegationBody([t.feed.b.kid, t.feed.c.kid]), t.release.slice(0, 2), DELEGATION_NAMESPACE),
      t.state,
      NOW,
    );
    if (!prior.ok) throw new Error(prior.check);
    const base = {
      ...JSON.parse((files.get(OBJECTS.manifest(3)) as Buffer).toString()).body,
      serial: 1,
      anchor_seq: 5,
      issued: "2026-10-22T11:55:00Z",
    };
    const old = {
      chain: fork,
      held: { snapshotSerial: 9, feedSeq: 150, delegation: prior.delegation },
      baseline: { release: "v1", manifest: base, delegation: null, shards: new Map() },
    };
    files.set(
      OBJECTS.delegation,
      sshSigned(
        delegationBody([t.feed.a.kid, t.feed.b.kid], { serial: 2, reset: { seq: 90, head_sha256: chain.last.sha256 } }),
        t.release.slice(0, 2),
        DELEGATION_NAMESPACE,
      ),
    );
    const unproven = await load(files, inv, old);
    expect(unproven.fallback).not.toBeNull();
    files.set(OBJECTS.resetHead(2), files.get(OBJECTS.head) as Buffer);
    const recovered = await load(files, inv, old);
    expect(recovered.fallback).toBeNull();
    expect(recovered.chain).toMatchObject({ last: { seq: 90, from: "reset" }, snapshotSerial: 3, resetSerial: 2 });
    const sealed = { feed_seq: 150, head_sha256: sha("independent floor") };
    const refused = await load(files, inv, { ...old, held: { ...old.held, sealed } });
    expect(refused.fallback?.check).toBe("seq_not_increasing");
    const noBase = await load(files, inv, { ...old, baseline: null });
    expect(noBase.chain).toMatchObject({ last: { seq: 90, from: "reset" }, snapshotSerial: 3, resetSerial: 2 });
    expect((await load(files, inv, carry(recovered))).fallback).toBeNull();
  });

  it("discards a root-distrusted anchor without a release baseline even when the delegation did not change", async () => {
    const files = bucket({ shards: { "osv-npm": [before] } });
    const current = await load(files, inv);
    if (!current.chain) throw new Error("chain missing");
    const chain = {
      ...current.chain,
      last: { ...current.chain.last, seq: 200, signers: [t.feed.c.kid, t.feed.b.kid] },
      snapshotSerial: 9,
    };
    const root = { ...t.state, distrusted: new Set([...t.state.distrusted, t.feed.c.kid]) };
    const guard = {
      held: new Map([
        ["k", { key: "k", identity: "purl:pkg:npm/a", next: null, reason: "exploited" as const, since: "delta 200" }],
      ]),
    };
    const prior = { chain, root, guard, held: { delegation: current.delegation, snapshotSerial: 9, feedSeq: 200 } };
    // An expired head does not take the install back below what it held, nor drop the change held there.
    const expired = new Date(Date.parse("2026-10-22T12:00:00Z") + HEAD_LIFETIME_MS + 1);
    const stale = await load(files, inv, { ...prior, now: expired });
    expect(stale.fallback).toEqual({ kind: "head", check: "seq_not_increasing" });
    expect(stale.guard).toEqual(guard);
    expect(stale.chain).toEqual(chain);
    const fresh = await load(files, inv, prior);
    expect(fresh.fallback).toBeNull();
    expect(fresh.guard.held.size).toBe(0);
    expect(fresh.chain?.last.seq).toBe(90);
    expect(fresh.chain?.last.signers).not.toContain(t.feed.c.kid);
  });

  it("keeps only identities in the inventory, and exposes the watermark", async () => {
    const files = bucket({
      shards: { "osv-npm": [rec("a", "CVE-2026-0001"), rec("b", "CVE-2026-0002"), rec("c", "CVE-2026-0003")] },
    });
    const k = await load(files, ["purl:pkg:npm/a", "purl:pkg:npm/c", "purl:pkg:npm/a"]);
    expect(k.fallback).toBe(null);
    expect([...k.view.values()].map((r) => r.advisory.id)).toEqual(["CVE-2026-0001", "CVE-2026-0003"]);
    expect(k.watermark).toMatchObject({
      feed_seq: 90,
      delegation_serial: 1,
      issued: "2026-10-22T12:00:00Z",
      source: "feed",
    });
    expect(k.watermark?.head_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(k.watermark?.age_ms).toBe(5 * 60_000);
  });

  it("gives the same view for the same files and inventory", async () => {
    const lines = Array.from({ length: 200 }, (_, i) => rec(`p${i % 40}`, `CVE-2026-${String(1000 + i)}`));
    const files = bucket({ shards: { "osv-npm": lines.slice(0, 120), "osv-pypi": lines.slice(120) } });
    const inv = Array.from({ length: 40 }, (_, i) => `purl:pkg:npm/p${i}`).filter((_, i) => i % 3 === 0);
    const a = await load(files, inv);
    const b = await load(files, [...inv].reverse());
    expect(a.view.size).toBeGreaterThan(0);
    expect(viewDigest(a.view)).toBe(viewDigest(b.view));
  });

  it("applies the deltas in seq order, and falls back to the catch-up when a delta is missing", async () => {
    const base = [rec("a", "CVE-2026-0001")];
    const d91 = [rec("a", "CVE-2026-0002")];
    const d92 = [rec("a", "CVE-2026-0003")];
    const files = bucket({ shards: { "osv-npm": base }, seq: 92, deltas: { 91: d91, 92: d92 } });
    const k = await load(files, ["purl:pkg:npm/a"]);
    expect([...k.view.values()].map((r) => r.advisory.id).sort()).toEqual([
      "CVE-2026-0001",
      "CVE-2026-0002",
      "CVE-2026-0003",
    ]);
    // Delta 91 gone from the bucket: the catch-up through 91 and delta 92 cover it.
    const gap = bucket({
      shards: { "osv-npm": base },
      seq: 92,
      deltas: { 92: d92 },
      catchup: { through: 91, lines: d91 },
    });
    const g = await load(gap, ["purl:pkg:npm/a"]);
    expect(g.fallback).toBe(null);
    expect([...g.view.values()].map((r) => r.advisory.id).sort()).toEqual([
      "CVE-2026-0001",
      "CVE-2026-0002",
      "CVE-2026-0003",
    ]);
    // A gap neither covers falls back to the baseline (here: none), naming the check.
    const hole = bucket({
      shards: { "osv-npm": base },
      seq: 93,
      deltas: { 93: d92 },
      catchup: { through: 91, lines: d91 },
    });
    const h = await load(hole, ["purl:pkg:npm/a"]);
    expect(h.fallback).toEqual({ kind: "delta", check: "delta_gap" });
    expect(h.watermark).toBe(null);
  });

  it("keeps held changes unapplied", async () => {
    const kev = { exploitation: { kev: { added: "2026-10-01", ransomware: false }, refs: [] } };
    const before = rec("a", "CVE-2026-0001", kev);
    const withdrawn = rec("a", "CVE-2026-0001", { ...kev, withdrawn: "2026-10-22T11:00:00Z" });
    const files = bucket({ shards: { "osv-npm": [before] }, seq: 91, deltas: { 91: [withdrawn] } });
    const k = await load(files, ["purl:pkg:npm/a"]);
    expect([...k.view.values()][0]?.advisory.withdrawn).toBeUndefined();
    // One identity of a one-identity estate is past 2% as well; the KEV fact alone would hold it.
    expect(k.notices).toEqual([{ code: "ADVISORIES_DIFF_HELD", held: 1, volume: true, exploited: 1 }]);
    expect(k.guard.held.size).toBe(1);
    // The next run, same files: still held, no second notice.
    const again = await load(files, ["purl:pkg:npm/a"], { guard: k.guard });
    expect([...again.view.values()][0]?.advisory.withdrawn).toBeUndefined();
    expect(again.notices).toEqual([]);
  });

  it("rejects a shard whole for one bad line, a wrong hash, or a size past its line, and falls back", async () => {
    const files = bucket({ shards: { "osv-npm": [rec("a", "CVE-2026-0001")] } });
    const name = OBJECTS.shard(3, "osv-npm");
    const tampered = new Map(files);
    tampered.set(
      name,
      gzipSync(
        ndjson([
          { v: 1, ctx: SHARD_CTX, name: "osv-npm", serial: 3 },
          { identity: "x", advisory: {} },
        ]),
      ),
    );
    const k = await load(tampered, ["purl:pkg:npm/a"]);
    expect(k.fallback).toEqual({ kind: "shard", check: "schema" });
    // A shard longer than its manifest line is cut off at the line's size.
    const longer = new Map(files);
    longer.set(name, Buffer.concat([files.get(name) as Buffer, gzipSync(Buffer.from("x\n"))]));
    expect((await load(longer, ["purl:pkg:npm/a"])).fallback).toEqual({ kind: "shard", check: "size" });
    const sameSize = new Map(files);
    const orig = files.get(name) as Buffer;
    const flipped = Buffer.from(orig);
    flipped[flipped.length - 5] = (flipped[flipped.length - 5] as number) ^ 1;
    sameSize.set(name, flipped);
    const f = await load(sameSize, ["purl:pkg:npm/a"]);
    expect(f.fallback?.kind).toBe("shard");
    expect(["digest", "inflate"]).toContain(f.fallback?.check);
    expect(f.view.size).toBe(0);
  });

  it("holds its memory to the budget on a 2-million-row inventory, streaming each shard once", async () => {
    // 2 million inventory rows over 100,000 identities, against shards of 60,000 records of which 6,000 match.
    function* rows() {
      for (let i = 0; i < 2_000_000; i++) yield `purl:pkg:npm/p${i % 100_000}`;
    }
    const lines = Array.from({ length: 60_000 }, (_, i) =>
      rec(i % 10 === 0 ? `p${i}` : `other${i}`, `CVE-2026-${String(100000 + i)}`),
    );
    const files = bucket({ shards: { "osv-npm": lines.slice(0, 30_000), "osv-pypi": lines.slice(30_000) } });
    const objects = memoryObjects(files, 16 * 1024);
    const k = await loadKnowledge({
      objects,
      baseline: null,
      baselineFiles: null,
      root: t.state,
      inventory: rows(),
      now: NOW,
      guard: emptyGuard(),
      chain: null,
      held: null,
    });
    expect(k.fallback).toBe(null);
    expect(k.view.size).toBe(6_000);
    expect(k.stats.keptRecords).toBe(6_000);
    expect(k.stats.linesRead).toBe(60_002);
    // Only the line being assembled is ever buffered, never a shard.
    expect(k.stats.peakPendingBytes).toBeLessThan(4 * 1024);
    expect(objects.reads.filter((n) => n.startsWith("snapshot/3/osv-"))).toEqual([
      OBJECTS.shard(3, "osv-npm"),
      OBJECTS.shard(3, "osv-pypi"),
    ]);
    // A budget the kept lines exceed refuses the view rather than growing past it.
    const tight = await load(files, rows(), { budgetBytes: 100_000 });
    expect(tight.fallback).toEqual({ kind: "shard", check: "memory" });
  }, 600_000);

  it("refuses a replayed older delegation, snapshot or seq against what the last run held", async () => {
    const files = bucket({ shards: { "osv-npm": [rec("a", "CVE-2026-0001")] } });
    const first = await load(files, ["purl:pkg:npm/a"]);
    expect(first.fallback).toBe(null);
    const held = { delegation: first.delegation, snapshotSerial: 3, feedSeq: 90 };
    // A newer delegation held drops feed key a: the bucket's older delegation cannot bring it back.
    const d2 = verifyDelegation(
      sshSigned(
        delegationBody([t.feed.b.kid, t.feed.c.kid], { serial: 2 }),
        t.release.slice(0, 2),
        DELEGATION_NAMESPACE,
      ),
      t.state,
      NOW,
    );
    if (!d2.ok) throw new Error(d2.check);
    const replay = await load(files, ["purl:pkg:npm/a"], { held: { ...held, delegation: d2.delegation } });
    expect(replay.fallback).toEqual({ kind: "head", check: "signatures_short" });
    expect(replay.delegation?.serial).toBe(2);
    // An older snapshot than the last run's is refused, not guarded and applied.
    const older = await load(files, ["purl:pkg:npm/a"], { held: { ...held, snapshotSerial: 4 } });
    expect(older.fallback).toEqual({ kind: "manifest", check: "snapshot_serial" });
    // A head below the last run's watermark is refused.
    const behind = await load(files, ["purl:pkg:npm/a"], { held: { ...held, feedSeq: 95 } });
    expect(behind.fallback).toEqual({ kind: "head", check: "seq_not_increasing" });
    // The persisted chain is checked too: a head that is not the chain's next step is refused.
    const chain = first.chain;
    if (chain === null) throw new Error("chain");
    const ahead = { ...chain, last: { ...chain.last, seq: 95 } };
    const fork = await load(files, ["purl:pkg:npm/a"], { held, chain: ahead });
    expect(fork.fallback).toEqual({ kind: "head", check: "seq_not_increasing" });
    // The same files again with the chain and watermark they produced are accepted.
    const again = await load(files, ["purl:pkg:npm/a"], { held, chain });
    expect(again.fallback).toBe(null);
  });

  it("after the delegation lapses, keeps the head already accepted (stale) and refuses any other", async () => {
    const files = bucket({ shards: { "osv-npm": [rec("a", "CVE-2026-0001")] } });
    const first = await load(files, ["purl:pkg:npm/a"]);
    const late = new Date("2026-11-20T00:00:00Z");
    const held = { delegation: first.delegation, snapshotSerial: 3, feedSeq: 90 };
    const kept = await load(files, ["purl:pkg:npm/a"], { now: late, held, chain: first.chain });
    expect(kept.fallback).toBe(null);
    expect(kept.view.size).toBe(1);
    const fresh = await load(files, ["purl:pkg:npm/a"], { now: late });
    expect(fresh.fallback).toEqual({ kind: "head", check: "delegation_lapsed" });
  });

  it("anchors an install's first head at its own issue time, so a head replayed late does not hold the feed back", async () => {
    const replayed = await load(
      bucket({ shards: { "osv-npm": [rec("a", "CVE-2026-0001")] }, issued: "2026-10-21T12:00:00Z" }),
      ["purl:pkg:npm/a"],
    );
    expect(replayed.chain?.last.at).toBe(Date.parse("2026-10-21T12:00:00Z"));
    const ahead = bucket({
      shards: { "osv-npm": [rec("a", "CVE-2026-0001")] },
      seq: 187,
      catchup: { through: 187, lines: [] },
      issued: "2026-10-22T12:10:00Z",
    });
    const k = await load(ahead, ["purl:pkg:npm/a"], {
      chain: replayed.chain,
      now: new Date("2026-10-22T12:15:00Z"),
    });
    expect(k.fallback).toBe(null);
    expect(k.chain?.last.seq).toBe(187);
  });

  it("follows a delegation reset only through the reset head the fetch function kept, anchored at that head's issue", async () => {
    const files = bucket({ shards: { "osv-npm": [rec("a", "CVE-2026-0001")] } });
    const inv = ["purl:pkg:npm/a"];
    // The reset head, issued seven hours before the bucket's head 90: the feed's pace since then lets 90 in.
    const named = head({
      seq: 60,
      issued: "2026-10-22T05:00:00Z",
      catchup: { sha256: sha("catchup"), bytes: 1000, through_seq: 59 },
      deltas: [],
    });
    const namedSha = sha(Buffer.from(canonicalJson(named as unknown as Json)));
    files.set(
      OBJECTS.delegation,
      sshSigned(
        delegationBody([t.feed.a.kid, t.feed.b.kid], { serial: 2, reset: { seq: 60, head_sha256: namedSha } }),
        t.release.slice(0, 2),
        DELEGATION_NAMESPACE,
      ),
    );
    const behind = {
      last: {
        seq: 10,
        sha256: sha("head 10"),
        at: NOW.getTime() - 60_000,
        signers: [t.feed.a.kid, t.feed.b.kid],
        from: "head" as const,
      },
      snapshotSerial: 3,
      resetSerial: 0,
      lastIssued: "2026-10-01T00:00:00Z",
    };
    // Without the kept reset head, or with one a single feed key signed, the reset is not applied.
    expect((await load(files, inv, { chain: behind })).fallback).toEqual({ kind: "head", check: "seq_jump" });
    files.set(OBJECTS.resetHead(2), feedSigned(named, [t.feed.a]));
    expect((await load(files, inv, { chain: behind })).fallback).toEqual({ kind: "head", check: "seq_jump" });
    // Two signatures, one by a key outside the delegation: the store's own check of the kept head refuses it.
    files.set(OBJECTS.resetHead(2), feedSigned(named, [t.feed.b, t.feed.c]));
    expect((await load(files, inv, { chain: behind })).fallback).toEqual({ kind: "head", check: "seq_jump" });
    files.set(OBJECTS.resetHead(2), feedSigned(named, [t.feed.a, t.feed.b]));
    const k = await load(files, inv, { chain: behind });
    expect(k.fallback).toBe(null);
    expect(k.chain).toMatchObject({ last: { seq: 90 }, resetSerial: 2 });
    expect(k.view.size).toBe(1);
  });
});
