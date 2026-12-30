import { gunzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { bucket } from "../advisories/__fixtures__/bucket.js";
import {
  advisory,
  delegationBody,
  feedSigned,
  feedTrust,
  memoryObjects,
  sha,
  sshSigned,
} from "../advisories/__fixtures__/feed.js";
import { BASELINE_MANIFEST, baselineShardName, loadBaseline } from "../advisories/baseline.js";
import { DELEGATION_NAMESPACE } from "../advisories/delegation.js";
import { identityOf, parseHead, type RecordLine } from "../advisories/format.js";
import { OBJECTS } from "../advisories/store.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { Facts, type Finding } from "../model/finding.js";
import { KnowledgeRecord } from "../model/knowledge.js";
import type { RunLedgerRecord } from "../model/ledger.js";
import { SnapshotManifest, stateKeys } from "../model/manifest.js";
import type { AccountId } from "../model/primitives.js";
import type { PackageRaw, PlatformRaw } from "../vulns/inventory.js";
import { indexFeed, matchAll, type VulnMatch } from "../vulns/match/index.js";
import { InventoryResource } from "../vulns/read.js";
import {
  CONSOLE_ONLY_ESTATE_CONFIG_YAML,
  deterministicRandom,
  ENV,
  installAwsMocks,
  makeOfflineEstate,
  NO_SLACK_PIN,
  T0,
} from "./__fixtures__/estate.js";
import { runLifecycle } from "./lifecycle.js";
import { buildStages } from "./stages.js";
import {
  type AdvisorySources,
  advisoriesBucketOf,
  expiredFacts,
  inventoryOf,
  KnowledgeState,
  runVulnChain,
  STATUS_OBJECT,
} from "./vuln-chain.js";
import { packageKeyOf } from "./vulns-view.js";

// the vulnerability chain in the run. wantedIdentities -> loadKnowledge -> indexFeed -> matchAll over the platform rows
// the collectors returned, the knowledge watermark in the manifest and the ledger, and ADVISORIES_STALE when the
// knowledge is stale or absent. A run with no feed says so plainly and completes.

const HUB = "123456789012" as AccountId;
const trust = feedTrust();
const NOW = new Date("2026-10-22T12:05:00Z");

const engineLine = (id: string, fixed: string): RecordLine => ({
  identity: identityOf({ aws_engine: "rds/postgres" }),
  advisory: advisory({
    id,
    affects: [
      { target: { aws_engine: "rds/postgres" }, ranges: [{ introduced: "0", fixed }], fixed_sources: ["aws_bulletin"] },
    ],
    source: "aws_bulletin",
  }),
});
const npmLine = (): RecordLine => ({
  identity: identityOf({ purl: "pkg:npm/left-pad" }),
  advisory: advisory({ id: "CVE-2026-0999" }),
});

const PG: PlatformRaw = {
  resource: "arn:aws:rds:eu-west-1:123456789012:db:orders",
  identity_class: "aws_engine",
  name: "rds/postgres",
  version: "16.4",
  reported_by: "aws",
};

function sources(files: Map<string, Buffer>, root: AdvisorySources["root"] = trust.state): AdvisorySources {
  return { objects: memoryObjects(files), root, baseline: null };
}

const unreadableObjects: AdvisorySources["objects"] = {
  bytes: () => Promise.reject(new Error("socket hang up")),
  stream: () => Promise.reject(new Error("socket hang up")),
};

const chain = (o: Partial<Parameters<typeof runVulnChain>[0]>) =>
  runVulnChain({
    sources: null,
    platforms: [PG],
    now: NOW,
    hub: HUB,
    mode: "live",
    prior: null,
    sealed: null,
    ...o,
  });

describe("runVulnChain", () => {
  it("carries an omitted advisory and its citation through repeated scans until a newer snapshot agrees", async () => {
    const before = engineLine("CVE-2026-1001", "16.5");
    const files = bucket({ shards: { "osv-aws": [before] } });
    const run = (prior: KnowledgeState | null) => chain({ sources: sources(files), prior });
    const first = await run(null);
    bucket({ files, serial: 4, anchor: 92, shards: { "osv-aws": [] } });
    const held = await run(KnowledgeState.parse(first.next));
    expect(held.matches).toEqual(first.matches);
    expect(held.record.held).toBe(1);
    const again = await run(KnowledgeState.parse(JSON.parse(JSON.stringify(held.next))));
    expect(again.matches).toEqual(first.matches);
    expect(again.signals.map((s) => s.code)).not.toContain("ADVISORIES_DIFF_HELD");
    expect(again.next?.guard).toHaveLength(1);
    bucket({ files, serial: 5, anchor: 94, shards: { "osv-aws": [] } });
    const repeated = await run(KnowledgeState.parse(again.next));
    expect(repeated.record.source).toBe("feed");
    expect(repeated.next?.guard).toEqual([]);
    expect(repeated.matches).toEqual([]);
  });

  it("recovers through an intervening sealed baseline without discarding an independent higher floor", async () => {
    const shards = { "osv-aws": [engineLine("CVE-2026-1001", "16.5")] };
    const fork = await chain({ sources: sources(bucket({ serial: 9, anchor: 150, shards })) });
    expect(fork.record.watermark).toMatchObject({ feed_seq: 150, source: "feed" });

    const base = bucket({ serial: 1, anchor: 5, shards });
    const release = new Map([
      [
        BASELINE_MANIFEST,
        Buffer.from(JSON.stringify(JSON.parse((base.get(OBJECTS.manifest(1)) as Buffer).toString()).body)),
      ],
      [baselineShardName("osv-aws"), base.get(OBJECTS.shard(1, "osv-aws")) as Buffer],
    ]);
    const read = memoryObjects(release);
    const baseline = await loadBaseline({
      release: "v1.0.0",
      files: [...release].map(([name, bytes]) => ({ name, bytes: bytes.length, sha256: sha(bytes) })),
      read,
      root: trust.state,
    });
    if (!baseline.ok) throw new Error("invalid baseline fixture");
    const files = bucket({ serial: 3, anchor: 90, shards });
    const keys = [trust.feed.b, trust.feed.c];
    for (const name of [OBJECTS.head, OBJECTS.manifest(3)]) {
      const body = JSON.parse((files.get(name) as Buffer).toString()).body;
      if (name === OBJECTS.head) body.delegation_serial = 2;
      files.set(name, feedSigned(body, keys));
    }
    const reset = files.get(OBJECTS.head) as Buffer;
    const named = parseHead(reset);
    if (!named.ok) throw new Error(named.check);
    files.set(
      OBJECTS.delegation,
      sshSigned(
        delegationBody(
          keys.map((k) => k.kid),
          { serial: 2, reset: { seq: 90, head_sha256: sha(named.file.canonical) } },
        ),
        trust.release.slice(0, 2),
        DELEGATION_NAMESPACE,
      ),
    );
    const current = { ...sources(files), baseline: { baseline: baseline.baseline, files: read } };
    const fallback = await chain({
      sources: current,
      prior: KnowledgeState.parse(fork.next),
      sealed: fork.record.watermark,
    });
    expect(fallback.record.watermark).toMatchObject({ feed_seq: 5, source: "baseline" });
    expect(fallback.next?.held).toMatchObject({ feedSeq: 150, snapshotSerial: 9 });
    expect(fallback.next?.chain?.last.seq).toBe(150);
    files.set(OBJECTS.resetHead(2), reset);
    const prior = KnowledgeState.parse(fallback.next);
    const other = await chain({
      sources: current,
      prior,
      sealed: { feed_seq: 91, head_sha256: sha("separate sealed head") },
    });
    expect(other.record.fallback?.check).toBe("seq_not_increasing");
    const recovered = await chain({ sources: current, prior, sealed: fallback.record.watermark });
    expect(recovered.record.fallback).toBeNull();
    expect(recovered.record.watermark).toMatchObject({ feed_seq: 90, source: "feed" });
    expect(recovered.next?.held).toMatchObject({ feedSeq: 90, snapshotSerial: 3 });
    expect(recovered.next?.chain).toMatchObject({ last: { seq: 90, from: "reset" }, resetSerial: 2 });
    const again = await chain({
      sources: current,
      prior: KnowledgeState.parse(recovered.next),
      sealed: recovered.record.watermark,
    });
    expect(again.record.source).toBe("feed");
  });

  it("persists both recovered floors only when the sealed head belongs to the discarded chain", async () => {
    const files = bucket({ shards: { "osv-aws": [engineLine("CVE-2026-1001", "16.5")] } });
    const prior = KnowledgeState.parse((await chain({ sources: sources(files) })).next);
    if (!prior.chain || !prior.held) throw new Error("missing accepted head");
    const priorDigest = "a".repeat(64);
    prior.chain.last = {
      ...prior.chain.last,
      seq: 190,
      sha256: priorDigest,
      signers: [trust.feed.c.kid, trust.feed.b.kid],
    };
    prior.chain.snapshotSerial = prior.held.snapshotSerial = 9;
    prior.held.feedSeq = 190;
    const source = sources(files, {
      ...trust.state,
      distrusted: new Set([...trust.state.distrusted, trust.feed.c.kid]),
    });
    const recovered = await chain({ sources: source, prior, sealed: { feed_seq: 190, head_sha256: priorDigest } });
    expect(recovered.record.source).toBe("feed");
    expect(recovered.next?.held).toMatchObject({ feedSeq: 90, snapshotSerial: 3 });
    expect(
      (
        await chain({
          sources: source,
          prior: KnowledgeState.parse(recovered.next),
          sealed: recovered.record.watermark,
        })
      ).record.source,
    ).toBe("feed");
    const independent = await chain({ sources: source, prior, sealed: { feed_seq: 190, head_sha256: "b".repeat(64) } });
    expect(independent.record.fallback?.check).toBe("seq_not_increasing");
  });

  it("matches the inventory against the verified feed, cites the file and record, and records the watermark", async () => {
    const files = bucket({ shards: { "osv-aws": [engineLine("CVE-2026-1001", "16.5"), npmLine()] } });
    const r = await chain({ sources: sources(files) });
    expect(KnowledgeRecord.parse(r.record)).toEqual(r.record);
    expect(r.record).toMatchObject({
      source: "feed",
      watermark: {
        feed_seq: 90,
        delegation_serial: 1,
        issued: "2026-10-22T12:00:00Z",
        source: "feed",
        age_ms: 300_000,
      },
      fallback: null,
      inventory: { resources: 1, identities: 2 },
      // The store kept only what the inventory wants: the npm record never entered the view.
      records: 1,
      matches: 1,
    });
    expect(r.matches).toHaveLength(1);
    const [m] = r.matches;
    expect(m).toMatchObject({
      resource: PG.resource,
      advisory: "CVE-2026-1001",
      identity: "aws_engine:rds/postgres",
      status: "affected",
      basis: "aws_engine_advisory",
      installed: "16.4",
      fixed: "16.5",
    });
    expect(m?.citations[0]?.file_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(m?.citations[0]?.index).toBe(0);
    // Fresh knowledge on a live install: nothing to raise.
    expect(r.signals).toEqual([]);
    // The next run's floor and chain.
    const next = KnowledgeState.parse(r.next);
    expect(next.held).toMatchObject({ feedSeq: 90, snapshotSerial: 3 });
    expect(next.chain?.last.seq).toBe(90);
    expect(next.first_run_at).toBe(NOW.toISOString());
  });

  it("matches nothing for a version past the fix, and still records the knowledge it stood on", async () => {
    const files = bucket({ shards: { "osv-aws": [engineLine("CVE-2026-1002", "16.3")] } });
    const r = await chain({ sources: sources(files) });
    expect(r.record).toMatchObject({ source: "feed", records: 1, matches: 0 });
    expect(r.matches).toEqual([]);
  });

  it("holds the floor to the sealed manifest: a rewritten state object cannot take this run below it", async () => {
    const files = bucket({ shards: { "osv-aws": [engineLine("CVE-2026-1001", "16.5")] } });
    const first = await chain({ sources: sources(files) });
    // The overwritable object rewritten to a lower floor; the last sealed manifest recorded seq 95.
    const lowered = { ...(first.next as KnowledgeState), held: { delegation: null, snapshotSerial: 0, feedSeq: 0 } };
    const r = await chain({ sources: sources(files), prior: lowered, sealed: { feed_seq: 95 } });
    expect(r.record).toMatchObject({
      source: "none",
      none_reason: "rejected",
      fallback: { kind: "head", check: "seq_not_increasing" },
      matches: 0,
    });
    // Refused, named by its check; and, with nothing to match against, absent knowledge on its first day.
    expect(r.signals.map((s) => [s.code, s.facts?.check ?? s.facts?.level])).toEqual([
      ["ADVISORIES_REJECTED", "seq_not_increasing"],
      ["ADVISORIES_STALE", "info"],
    ]);
  });

  it("records an empty bucket plainly as no feed, raises ADVISORIES_STALE by mode, and keeps the install's first day", async () => {
    const r = await chain({ sources: sources(new Map()) });
    expect(KnowledgeRecord.parse(r.record)).toMatchObject({
      source: "none",
      watermark: null,
      none_reason: "no_feed",
      fallback: { kind: "delegation", check: "empty" },
      matches: 0,
    });
    // An absent feed is not a rejected one.
    expect(r.signals.map((s) => [s.code, s.facts?.level])).toEqual([["ADVISORIES_STALE", "info"]]);
    // Two days later, live, still nothing: medium; a week later, high.
    const prior = r.next as KnowledgeState;
    const later = await chain({ sources: sources(new Map()), prior, now: new Date(NOW.getTime() + 2 * 86_400_000) });
    expect(later.signals.map((s) => s.facts?.level)).toEqual(["medium"]);
    const week = await chain({ sources: sources(new Map()), prior, now: new Date(NOW.getTime() + 8 * 86_400_000) });
    expect(week.signals.map((s) => s.facts?.level)).toEqual(["high"]);
    // A keeper's slower mode is quiet at the same age.
    const daily = await chain({
      sources: sources(new Map()),
      prior,
      mode: "daily",
      now: new Date(NOW.getTime() + 8 * 86_400_000),
    });
    expect(daily.signals).toEqual([]);
    expect(later.next?.first_run_at).toBe(NOW.toISOString());
  });

  it("a feed head six days past its expiry raises ADVISORIES_STALE from that expiry, however recent the last fetch", async () => {
    const files = bucket({
      shards: { "osv-aws": [engineLine("CVE-2026-1001", "16.5")] },
      issued: "2026-11-06T17:51:25Z",
    });
    // A status written as a fetch that found the same head again counted it a success, five minutes ago.
    const recent = {
      v: 1,
      mode: "live",
      last_success: "2026-11-12T17:55:00.000Z",
      failing_since: null,
      failed: [],
      last_error: null,
    };
    files.set(STATUS_OBJECT, Buffer.from(JSON.stringify(recent)));
    const at = (iso: string) => chain({ sources: sources(files), now: new Date(iso) });
    const sixDays = await at("2026-11-12T18:00:00Z");
    expect(sixDays.record).toMatchObject({ source: "feed", matches: 1 });
    expect(sixDays.signals.filter((s) => s.code === "ADVISORIES_STALE").map((s) => s.facts)).toEqual([
      { level: "medium", mode: "live", hours: 138, expired_since: "2026-11-06T23:51:25.000Z" },
    ]);
    // A week past the expiry: high.
    const week = await at("2026-11-13T23:52:00Z");
    expect(week.signals.filter((s) => s.code === "ADVISORIES_STALE").map((s) => s.facts?.level)).toEqual(["high"]);
    // Inside its lifetime the same head is fresh knowledge.
    const fresh = await at("2026-11-06T19:00:00Z");
    expect(fresh.signals.filter((s) => s.code === "ADVISORIES_STALE")).toEqual([]);
  });

  it("a run with no knowledge raises ADVISORIES_STALE from the expiry of the head the fetch function holds", async () => {
    const files = new Map<string, Buffer>();
    // A fresh install whose fetches only ever took the feed's last head, six days past its expiry.
    const status = {
      v: 1,
      mode: "live",
      last_success: null,
      failing_since: null,
      failed: [],
      last_error: null,
      last_attempt: "2026-11-12T17:55:00.000Z",
      head: { seq: 99, issued: "2026-11-06T17:51:25Z", expired_since: "2026-11-06T23:51:25.000Z" },
    };
    files.set(STATUS_OBJECT, Buffer.from(JSON.stringify(status)));
    const r = await chain({ sources: sources(files), now: new Date("2026-11-12T18:00:00Z") });
    expect(r.record).toMatchObject({ source: "none", watermark: null });
    expect(r.signals.filter((s) => s.code === "ADVISORIES_STALE").map((s) => s.facts)).toEqual([
      { level: "medium", mode: "live", hours: 138, expired_since: "2026-11-06T23:51:25.000Z" },
    ]);
  });

  it("recovers onto the feed after a gap longer than the bucket keeps a snapshot, and says the comparison was skipped", async () => {
    const first = await chain({
      sources: sources(bucket({ shards: { "osv-aws": [engineLine("CVE-2026-1001", "16.5")] } })),
    });
    const now = new Date(NOW.getTime() + 40 * 86_400_000);
    const files = bucket({
      serial: 4,
      anchor: 92,
      shards: { "osv-aws": [engineLine("CVE-2026-1002", "16.6")] },
      issued: now.toISOString().replace(".000Z", "Z"),
      delegation: 2,
    });
    const r = await chain({
      sources: sources(files),
      prior: KnowledgeState.parse(first.next),
      sealed: first.record.watermark,
      mode: "on_request",
      now,
    });
    expect(r.record).toMatchObject({ source: "feed", fallback: null, matches: 1, held: 0 });
    expect(r.matches.map((m) => m.advisory)).toEqual(["CVE-2026-1002"]);
    expect(r.signals.map((s) => [s.code, s.facts])).toEqual([
      [
        "ADVISORIES_DIFF_HELD",
        { held: 0, volume: false, exploited: 0, expired_snapshots: 1, expired_snapshot_serials: "3" },
      ],
    ]);
    expect(KnowledgeState.parse(r.next).held).toMatchObject({ feedSeq: 92, snapshotSerial: 4 });
  });

  it("lists every expired snapshot in one signal, and counts those past a fact's length", () => {
    expect(expiredFacts([])).toEqual({});
    const notice = (...expired_snapshots: number[]) => ({
      code: "ADVISORIES_DIFF_HELD" as const,
      held: 0,
      volume: false,
      exploited: 0,
      expired_snapshots,
    });
    const held = { code: "ADVISORIES_DIFF_HELD" as const, held: 2, volume: true, exploited: 0 };
    expect(expiredFacts([held])).toEqual({});
    expect(expiredFacts([notice(5, 12), held, notice(3, 5)])).toEqual({
      expired_snapshots: 3,
      expired_snapshot_serials: "3+5+12",
    });
    const many = Array.from({ length: 60 }, (_, i) => 1000 + i);
    const facts = expiredFacts([notice(...many)]);
    expect(facts.expired_snapshots).toBe(60);
    expect(Facts.safeParse(facts).success).toBe(true);
    // Whole serials only, the newest ones when not all fit.
    const listed = String(facts.expired_snapshot_serials).split("+").map(Number);
    expect(listed).toEqual(many.slice(-listed.length));
    expect(listed.length).toBeGreaterThan(20);
  });

  it("raises a snapshot the head names and the bucket does not hold: only an absent head or delegation is no feed", async () => {
    const full = () => bucket({ shards: { "osv-aws": [engineLine("CVE-2026-1001", "16.5")] } });
    const without = async (name: string) => {
      const files = full();
      files.delete(name);
      const r = await chain({ sources: sources(files) });
      return [
        r.record.none_reason,
        r.signals.filter((s) => s.code === "ADVISORIES_REJECTED").map((s) => s.facts),
      ] as const;
    };
    expect(await without(OBJECTS.head)).toEqual(["no_feed", []]);
    expect(await without(OBJECTS.delegation)).toEqual(["no_feed", []]);
    expect(await without(OBJECTS.manifest(3))).toEqual(["rejected", [{ kind: "manifest", check: "empty" }]]);
    expect(await without(OBJECTS.shard(3, "osv-aws"))).toEqual(["rejected", [{ kind: "shard", check: "empty" }]]);
  });

  it("raises the split view the fetch function refused, once a run, for as long as its status names it", async () => {
    const status = (rejected?: { kind: string; check: string }) => {
      const files = bucket({ shards: { "osv-aws": [engineLine("CVE-2026-1001", "16.5")] } });
      const body = {
        v: 1,
        mode: "live",
        last_success: "2026-10-22T12:00:00.000Z",
        failing_since: "2026-10-22T12:04:00.000Z",
        failed: [],
        last_error: "rejected",
        ...(rejected === undefined ? {} : { rejected: { ...rejected, since: "2026-10-22T12:04:00.000Z" } }),
      };
      files.set(STATUS_OBJECT, Buffer.from(JSON.stringify(body)));
      return files;
    };
    const split = {
      code: "ADVISORIES_SPLIT_VIEW",
      account: HUB,
      subject: "advisories",
      facts: { kind: "head", since: "2026-10-22T12:04:00.000Z" },
    };
    const r = await chain({ sources: sources(status({ kind: "head", check: "split_view" })) });
    // The head accepted earlier stays in use.
    expect(r.record).toMatchObject({ source: "feed", matches: 1 });
    expect(r.signals).toEqual([split]);
    // A feed the run cannot read does not hide it.
    const files = status({ kind: "head", check: "split_view" });
    const broken = { ...memoryObjects(files), stream: () => Promise.reject(new Error("socket hang up")) };
    const unread = await chain({ sources: { objects: broken, root: trust.state, baseline: null } });
    expect(unread.record.none_reason).toBe("unread");
    expect(unread.signals).toContainEqual(split);
    // Neither does a release root the run cannot verify.
    const rootless = await chain({ sources: sources(files, null) });
    expect(rootless.record.none_reason).toBe("no_root");
    expect(rootless.signals).toEqual([split, expect.objectContaining({ code: "ADVISORIES_STALE" })]);
    const unreadable = await chain({ sources: { objects: unreadableObjects, root: null, baseline: null } });
    expect(unreadable.signals.map((s) => s.code)).toEqual(["ADVISORIES_STALE"]);
    for (const other of [undefined, { kind: "head", check: "seq_jump" }])
      expect((await chain({ sources: sources(status(other)) })).signals).toEqual([]);
  });

  it("says why there is no knowledge when nothing could verify, or no source was wired", async () => {
    const files = bucket({ shards: { "osv-aws": [engineLine("CVE-2026-1001", "16.5")] } });
    expect((await chain({ sources: sources(files, null) })).record).toMatchObject({
      source: "none",
      none_reason: "no_root",
    });
    expect((await chain({ sources: null })).record).toMatchObject({ source: "none", none_reason: "no_source" });
  });

  it("matches nothing while a higher floor may be on record unread, and keeps the last state", async () => {
    const files = bucket({ shards: { "osv-aws": [engineLine("CVE-2026-1001", "16.5")] } });
    const prior = KnowledgeState.parse((await chain({ sources: sources(files) })).next);
    for (const from of [sources(files), sources(files, null), null]) {
      const r = await chain({ sources: from, prior, sealed: { feed_seq: 40 }, floor_unread: true });
      expect(r.record).toMatchObject({ source: "none", none_reason: "unread", matches: 0 });
      expect(r.matches).toEqual([]);
      expect(r.next).toEqual(prior);
    }
    expect((await chain({ sources: sources(files), sealed: { feed_seq: 40 } })).matches).toHaveLength(1);
  });

  it("records a bucket that throws as unread and keeps the last state", async () => {
    const broken: AdvisorySources = {
      objects: unreadableObjects,
      root: trust.state,
      baseline: null,
    };
    const prior: KnowledgeState = { v: 1, first_run_at: NOW.toISOString(), chain: null, held: null, guard: [] };
    const r = await chain({ sources: broken, prior });
    expect(r.record).toMatchObject({ source: "none", none_reason: "unread" });
    expect(r.next).toEqual(prior);
  });
});

describe("inventoryOf", () => {
  it("groups the rows by resource, once each, in a fixed order with a receipt over them", () => {
    const k8s: PlatformRaw = {
      resource: "arn:aws:eks:eu-west-1:123456789012:cluster/a",
      identity_class: "k8s",
      name: "k8s/control-plane",
      version: "1.30",
      reported_by: "aws",
    };
    const a = inventoryOf([PG, k8s, PG]);
    const b = inventoryOf([k8s, PG]);
    expect(a).toEqual(b);
    expect(a.map((r) => [r.resource, r.platforms.length])).toEqual([
      [k8s.resource, 1],
      [PG.resource, 1],
    ]);
    expect(a[0]?.receipt).toMatch(/^[0-9a-f]{64}$/);
  });

  it("carries where a language package is installed, so the distro's own copy is unconfirmed and no other is", () => {
    const row = (
      resource: string,
      ecosystem: "pypi" | "golang",
      name: string,
      version: string,
      path?: string,
    ): PackageRaw => ({
      key: `${resource}|${name}`,
      resource,
      purl: { ecosystem, name, version },
      ...(path === undefined ? {} : { path }),
      source: "inspector",
      captured_at: "2026-10-22T00:00:00Z" as PackageRaw["captured_at"],
      reported_by: "scanner",
    });
    const inventory = inventoryOf(
      [],
      [
        row("distro-copy", "pypi", "urllib3", "1.26.5", "/usr/lib/python3/dist-packages/urllib3"),
        // The collector gives no path where the version is also in a virtualenv, and none for a Go program.
        row("both-copies", "pypi", "urllib3", "1.26.5"),
        row("go-program", "golang", "golang.org/x/net", "0.1.0"),
      ],
    );
    const fixes = (purl: string, id: string, fixed: string) => ({
      identity: identityOf({ purl }),
      advisory: advisory({
        id,
        affects: [{ target: { purl }, ranges: [{ introduced: "0", fixed }], fixed_sources: [] }],
      }),
      cite: { file_sha256: "a".repeat(64), index: 0 },
    });
    const matches = matchAll(
      inventory,
      indexFeed([
        fixes("pkg:pypi/urllib3", "CVE-2023-43804", "1.26.17"),
        fixes("pkg:golang/golang.org/x/net", "CVE-2023-39325", "0.17.0"),
      ]),
    );
    expect(Object.fromEntries(matches.map((m) => [m.resource, [m.confidence, m.basis]]))).toEqual({
      "distro-copy": ["unconfirmed", "distro_path_upstream_only"],
      "both-copies": ["confirmed", "ecosystem_advisory"],
      "go-program": ["confirmed", "ecosystem_advisory"],
    });
  });

  it("keeps a match on the row it came from: a binary's by its source, and a version not in canonical form", () => {
    const row = (ecosystem: "deb" | "rpm", distro: string, name: string, version: string): PackageRaw => ({
      key: `i-1|${name}`,
      resource: "i-1",
      purl: { ecosystem, distro, name, version },
      source: "ssm",
      captured_at: "2026-10-22T00:00:00Z" as PackageRaw["captured_at"],
      reported_by: "instance",
    });
    const packages = [
      row("deb", "ubuntu-22.04", "libssl3", "3.0.2-0ubuntu1.10"),
      row("rpm", "rhel-9.3", "openssh", "0:8.7p1-34.el9_3.3"),
    ];
    const fixes = (purl: string, id: string, fixed: string) => ({
      identity: identityOf({ purl }),
      advisory: advisory({
        id,
        affects: [{ target: { purl }, ranges: [{ introduced: "0", fixed }], fixed_sources: [] }],
      }),
      cite: { file_sha256: "a".repeat(64), index: 0 },
    });
    const matches = matchAll(
      inventoryOf([], packages),
      indexFeed([
        fixes("pkg:deb/ubuntu/openssl?distro=ubuntu-22.04", "CVE-2026-1001", "3.0.2-0ubuntu1.20"),
        fixes("pkg:rpm/redhat/openssh?distro=rhel-9", "CVE-2026-1002", "8.7p1-38.el9_4.1"),
      ]),
    );
    expect(matches.map((m) => [m.advisory, m.installed, packageKeyOf(m, packages)])).toEqual([
      ["CVE-2026-1001", "3.0.2-0ubuntu1.10", "i-1|libssl3"],
      ["CVE-2026-1002", "8.7p1-34.el9_3.3", "i-1|openssh"],
    ]);
    // The run's list grows while its sources are read.
    const growing = packages.slice(0, 1);
    expect(packageKeyOf(matches[1] as VulnMatch, growing)).toBeUndefined();
    growing.push(packages[1] as PackageRaw);
    expect(packageKeyOf(matches[1] as VulnMatch, growing)).toBe("i-1|openssh");
  });

  it("writes an inventory the last release reads: a path is a field it already has", () => {
    const pkg: PackageRaw = {
      key: "k",
      resource: "i-1",
      purl: { ecosystem: "pypi", name: "urllib3", version: "1.26.5" },
      path: "/usr/lib/python3/dist-packages/urllib3",
      source: "inspector",
      captured_at: "2026-10-22T00:00:00Z" as PackageRaw["captured_at"],
      reported_by: "scanner",
    };
    const written = JSON.parse(JSON.stringify(inventoryOf([], [pkg]))) as unknown[];
    expect(InventoryResource.parse(written[0]).packages[0]).toMatchObject({ path: pkg.path });
  });

  it("names the advisories bucket beside the state bucket, and nothing for another name", () => {
    expect(advisoriesBucketOf("wardensec-state-123456789012-abcdefgh")).toBe(
      "wardensec-advisories-123456789012-abcdefgh",
    );
    expect(advisoriesBucketOf("someone-elses-bucket")).toBeNull();
  });
});

// Through the production run: the composed stages over the offline estate, the RDS collector's engine rows as the
// inventory, the fixture feed through the step's advisory seam, the manifest, the ledger head and the state object.
describe("the vulns step in the run", () => {
  async function runEstate(files: () => Map<string, Buffer>, runs = 1) {
    const estate = makeOfflineEstate();
    estate.sink.slackPinned = { ...NO_SLACK_PIN };
    const paths = makeEstate({ modelsLock: null, config: CONSOLE_ONLY_ESTATE_CONFIG_YAML, sinkSecrets: null });
    const config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
    const instance = config.config.instance_id;
    const out: { manifest: SnapshotManifest; ledger: RunLedgerRecord; findings: Finding[]; state: string }[] = [];
    for (let n = 0; n < runs; n++) {
      installAwsMocks(estate.clock, estate.scenario);
      const result = await runLifecycle({
        config,
        log: createObsLogger({ level: "silent" }),
        env: ENV,
        paths,
        clock: estate.clock,
        random: deterministicRandom(`wr-34-${n}`),
        localClocks: { wall: () => estate.clock.now(), mono: () => estate.clock.now() },
        awsTime: (sink) => {
          sink.observe("sts", new Date(estate.clock.now()).toUTCString(), sink.sent());
          return Promise.resolve();
        },
        ...buildStages({ ...estate.deps(n + 1), advisories: () => sources(files()) }),
      });
      expect(result.state).not.toBe("FAILED");
      const manifest = SnapshotManifest.parse(estate.bucket.getJson(stateKeys.manifest(instance, result.run_id)));
      const ledger = estate.bucket.getJson(stateKeys.ledgerHead(instance)) as RunLedgerRecord;
      const board = estate.bucket.objects.get(stateKeys.findings(instance, result.run_id));
      if (board === undefined) throw new Error("the run wrote its board");
      const findings = (JSON.parse(gunzipSync(board).toString("utf8")) as { findings: Finding[] }).findings;
      const stored = estate.bucket.objects.get(stateKeys.knowledgeState(instance));
      const state = stored === undefined ? "" : Buffer.from(stored).toString("utf8");
      out.push({ manifest, ledger, findings, state });
      estate.clock.advance(86_400_000);
    }
    return out;
  }

  const advisoryAt = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

  it("matches the estate's engine against the fixture feed and writes the watermark into the manifest and the ledger", async () => {
    const [day] = await runEstate(() =>
      bucket({ shards: { "osv-aws": [engineLine("CVE-2026-1001", "16.5")] }, issued: advisoryAt(T0 - 600_000) }),
    );
    if (day === undefined) throw new Error("one run");
    const k = day.manifest.knowledge;
    expect(k).toMatchObject({ source: "feed", watermark: { feed_seq: 90, source: "feed" }, records: 1 });
    expect(k?.matches).toBeGreaterThanOrEqual(1);
    expect(k?.inventory.identities).toBeGreaterThanOrEqual(1);
    expect(day.ledger.knowledge).toEqual(k);
    expect(KnowledgeState.parse(JSON.parse(day.state)).held?.feedSeq).toBe(90);
    expect(day.findings.filter((f) => f.rule_id === "V-025" && f.facts.code === "ADVISORIES_STALE")).toEqual([]);
  });

  it("a run with no feed records that plainly, raises ADVISORIES_STALE and still completes", async () => {
    const [day] = await runEstate(() => new Map());
    if (day === undefined) throw new Error("one run");
    expect(day.manifest.knowledge).toMatchObject({
      source: "none",
      watermark: null,
      none_reason: "no_feed",
      records: 0,
      matches: 0,
    });
    expect(day.ledger.knowledge).toEqual(day.manifest.knowledge);
    expect(["COMPLETE", "PARTIAL", "DEGRADED"]).toContain(day.manifest.state);
    const stale = day.findings.filter((f) => f.rule_id === "V-025" && f.facts.code === "ADVISORIES_STALE");
    expect(stale.map((f) => f.severity.assigned)).toEqual(["info"]);
  });
});
