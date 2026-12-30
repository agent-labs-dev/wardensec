import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { bucket } from "../advisories/__fixtures__/bucket.js";
import { advisory, feedTrust, memoryObjects, sha } from "../advisories/__fixtures__/feed.js";
import { BASELINE_MANIFEST, baselineShardName, loadBaseline } from "../advisories/baseline.js";
import { identityOf, type RecordLine } from "../advisories/format.js";
import { OBJECTS } from "../advisories/store.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { vulnReaders } from "../console/vulns-readers.js";
import { FieldPolicy } from "../fieldpolicy/policy.js";
import { createObsLogger } from "../log.js";
import { EVIDENCE_KINDS } from "../model/index.js";
import { stateKeys } from "../model/manifest.js";
import { readHeldState } from "../state/held.js";
import { StateStore } from "../state/s3.js";
import { Ledger } from "../testing/authority-ledger.js";
import { readFirstKnowledge, readFirstMatch, readVulnView } from "../vulns/read.js";
import { HUB, T0 } from "./__fixtures__/estate.js";
import { runDays } from "./__fixtures__/run-days.js";
import { VULN_VIEW_KINDS } from "./first-match.js";
import { tickCycleId } from "./tick-records.js";
import { TickVulnHits, tickVulnHitsKey } from "./tick-vuln-hits.js";
import { type ListHead, listHeadOf, memoRematch, type TickVulnDeps } from "./tick-vulns.js";
import type { AdvisorySources, KnowledgeState } from "./vuln-chain.js";

// Day one on the production composition: the first full run comes before the first signature, stores what runs and
// matches none of it; the first 5-minute check after the signature matches that stored inventory and writes the result
// the Vulnerabilities page reads.

const silent = createObsLogger({ level: "silent" });
const RELEASE = "e".repeat(64);
const MINUTE = 60_000;
const at = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const npm = (id: string): RecordLine => ({
  identity: identityOf({ purl: "pkg:npm/left-pad" }),
  advisory: advisory({
    id,
    affects: [
      { target: { purl: "pkg:npm/left-pad" }, ranges: [{ introduced: "0", fixed: "1.3.1" }], fixed_sources: ["osv"] },
    ],
  }),
});
const rds: RecordLine = {
  identity: identityOf({ aws_engine: "rds/postgres" }),
  advisory: advisory({
    id: "CVE-2026-1001",
    affects: [
      {
        target: { aws_engine: "rds/postgres" },
        ranges: [{ introduced: "0", fixed: "99.0" }],
        fixed_sources: ["aws_bulletin"],
      },
    ],
    source: "aws_bulletin",
  }),
};
const FEED = () =>
  bucket({ shards: { "osv-aws": [rds], "osv-npm": [npm("CVE-2026-2002")] }, issued: at(T0 - 10 * MINUTE) });
// The next list, with one advisory more, as the feed publishes one.
const NEWER = () =>
  bucket({
    shards: { "osv-aws": [rds], "osv-npm": [npm("CVE-2026-2002")] },
    seq: 92,
    deltas: { 91: [npm("CVE-2026-3003")], 92: [] },
    issued: at(T0 + 30 * MINUTE),
  });
/** The list at `seq`, issued `hours` after the first run, with one advisory for the package more. */
const listAt = (seq: number, hours: number) =>
  bucket({
    shards: { "osv-aws": [rds], "osv-npm": [npm("CVE-2026-2002")] },
    seq,
    deltas: Object.fromEntries(
      Array.from({ length: seq - 90 }, (_, i) => [91 + i, i === 0 ? [npm("CVE-2026-3003")] : []]),
    ),
    issued: at(T0 + hours * 60 * MINUTE),
  });
const SCENARIO = { vulnNpm: { name: "left-pad", version: "1.3.0" }, vulnDepth: { images: true } } as const;

const trust = feedTrust();
const feedOf = (files: Map<string, Buffer>): AdvisorySources => ({
  objects: memoryObjects(files),
  root: trust.state,
  baseline: null,
});
/** The advisory list a release ships with, whole: the snapshot the lists after sequence 90 go on from. */
async function releaseBaseline(): Promise<NonNullable<AdvisorySources["baseline"]>> {
  const shards = { "osv-aws": [rds], "osv-npm": [npm("CVE-2026-2002")] };
  const base = bucket({ shards, issued: at(T0 - 10 * MINUTE) });
  const signed = JSON.parse((base.get(OBJECTS.manifest(3)) as Buffer).toString()) as { body: unknown };
  const release = new Map([
    [BASELINE_MANIFEST, Buffer.from(JSON.stringify(signed.body))],
    ...Object.keys(shards).map((n) => [baselineShardName(n), base.get(OBJECTS.shard(3, n)) as Buffer] as const),
  ]);
  const files = memoryObjects(release);
  const b = await loadBaseline({
    release: "v1.0.0",
    files: [...release].map(([name, bytes]) => ({ name, bytes: bytes.length, sha256: sha(bytes) })),
    read: files,
    root: trust.state,
  });
  if (!b.ok) throw new Error("the baseline loads");
  return { baseline: b.baseline, files };
}
/** The same list, head bytes included, while the bucket does not hold its manifest. */
const withheld = (files: Map<string, Buffer>) =>
  new Map([...files].filter(([name]) => !/^snapshot\/\d+\/manifest$/.test(name)));
// The full run before the signature: the list is there, and no approved release says how to verify it.
const unsignedRun = () => ({ ...feedOf(FEED()), root: null });

type Days = Awaited<ReturnType<typeof runDays>>;

/** A pod's 5-minute check over what a full run stored in `b`. */
function checksOver(b: Days["bucket"], instance: string, config: Days["config"], matched = false) {
  const store = new StateStore({
    s3: b.client,
    bucket: config.config.state.bucket,
    instance_id: instance,
    log: silent,
  });
  const keyring = FieldPolicy.fromLoaded(config).keyring;
  const s = {
    adopted: null as string | null,
    files: FEED(),
    /** What the approved release ships with. */
    baseline: null as AdvisorySources["baseline"],
    now: T0 + 20 * MINUTE,
    /** The releases the check asked an advisory list for. */
    asked: [] as (string | null)[],
    /** The reads of the list's head object. */
    heads: 0,
  };
  const deps: TickVulnDeps & { listHead: () => Promise<ListHead | null> } = {
    store,
    adopted: () => Promise.resolve(s.adopted),
    advisories: (release) => {
      s.asked.push(release);
      return Promise.resolve(
        matched || release === RELEASE ? { ...feedOf(s.files), baseline: s.baseline } : unsignedRun(),
      );
    },
    hub: HUB as never,
    mode: config.policy.intel.advisories.fetch,
    now: () => new Date(s.now),
    listHead: () => {
      s.heads++;
      return Promise.resolve(listHeadOf(s.files.get(OBJECTS.head) as Buffer));
    },
    first: {
      held: async () => await readHeldState(store, await store.getLedgerHead(), new Date(s.now), VULN_VIEW_KINDS),
      store,
      keyed: (v) => keyring.hash(v),
    },
    recorder: {
      prefix: store.prefix,
      putBytesOnce: (key, bytes, type) => store.putBytesOnce(key, bytes, type),
      keyed: (v) => keyring.hash(v),
    },
  };
  return { store, s, deps, pod: () => memoRematch(deps) };
}

/** One full run, before the first signature unless it `matched`, and a pod's 5-minute check over what it stored. */
async function dayOne(matched = false) {
  const {
    out,
    bucket: b,
    instance,
    config,
  } = await runDays(FEED, undefined, 1, {
    scenario: SCENARIO,
    // Installed, and nobody signed yet.
    ...(matched ? {} : { advisories: unsignedRun, ledger: new Ledger(HUB, "wardensec") }),
  });
  const run = out[0];
  if (run === undefined) throw new Error("one run");
  const { store, s, deps, pod } = checksOver(b, instance, config, matched);
  const readers = (genesis_lm?: number) =>
    vulnReaders(
      store,
      () => "live",
      () => s.now,
      undefined,
      undefined,
      () =>
        Promise.resolve({
          status: genesis_lm === undefined ? "awaiting_genesis" : "folded",
          degraded: null,
          exceptions: [],
          ...(genesis_lm === undefined ? {} : { install: { genesis_lm } }),
        } as unknown as FoldState),
    );
  const firstKeys = () => [...b.objects.keys()].filter((k) => k.includes("/vulns/first/"));
  return { b, store, instance, run, s, deps, readers, firstKeys, pod };
}

const listOf = (files: Map<string, Buffer>) => listHeadOf(files.get(OBJECTS.head) as Buffer).body_sha256 as never;
const knowledgeKey = (d: { store: StateStore }, run: string) =>
  stateKeys.firstMatchKnowledge(d.store.scope, run as never);

const cycleAt = (ms: number) => tickCycleId(ms, "tick-run" as never);

describe("the first match after the first signature", () => {
  it("matches nothing and writes nothing before the first signature", async () => {
    const d = await dayOne();
    expect(d.run.manifest.knowledge).toMatchObject({ source: "none", none_reason: "no_root" });
    const before = new Set(d.b.objects.keys());
    const tick = d.pod();
    for (let n = 0; n < 3; n++) {
      d.s.now += 5 * MINUTE;
      const r = await tick(cycleAt(d.s.now));
      expect(r).toMatchObject({ status: "no_knowledge", affected: 0, new_matches: 0, source: "none" });
      expect(r.resources).toBeGreaterThan(0);
    }
    // No list was even opened, and no object was written.
    expect(d.s.asked).toEqual([]);
    expect(d.s.heads).toBe(0);
    expect([...d.b.objects.keys()].filter((k) => !before.has(k))).toEqual([]);
    expect(await d.readers().vulnsState()).toMatchObject({ kind: "unmatched", reason: "before_first_signature" });
  }, 180_000);

  it("the very next check after the signature fills the page, and later checks match again only for a newer list", async () => {
    const d = await dayOne();
    const tick = d.pod();
    await tick(cycleAt(d.s.now));
    const signedAt = d.s.now + MINUTE;
    d.s.adopted = RELEASE;
    d.s.now += 5 * MINUTE;
    // Between the signature and the check the page says the matching is under way.
    expect(await d.readers(signedAt).vulnsState()).toMatchObject({ kind: "unmatched", reason: "matching_now" });

    const cycle = cycleAt(d.s.now);
    const first = await tick(cycle);
    expect(first).toMatchObject({ status: "matched", source: "feed", published: "written", recorded: "written" });
    expect(first.affected).toBeGreaterThanOrEqual(2);
    expect(first.new_matches).toBe(first.affected);
    expect(d.s.asked).toEqual([RELEASE]);
    expect(d.firstKeys()).toHaveLength(2);
    // The next full run dates its findings from this check.
    const hits = TickVulnHits.parse(d.b.getJson(`${d.store.prefix}/${tickVulnHitsKey(cycle)}`));
    expect(hits.hits).toHaveLength(first.new_matches);

    const state = await d.readers(signedAt).vulnsState();
    if (state.kind !== "model") throw new Error(`the page has its model, not ${state.kind}`);
    const matches = [...state.model.units.flatMap((u) => u.matches)];
    const named = [...matches.map((m) => m.advisory), ...state.model.long_tail.map((r) => r.advisory)];
    expect(named).toContain("CVE-2026-2002");
    expect(named).toContain("CVE-2026-1001");
    expect(matches.every((m) => m.finding_next_scan === true && m.finding === undefined)).toBe(true);
    expect(state.model.knowledge).toMatchObject({ as_of_ms: T0 - 10 * MINUTE, stale: false });
    expect(state.model.exceptions_unread).toBe(false);

    // Same run, same list: no list is opened again, on this pod or on a new one.
    for (const check of [tick, d.pod()]) {
      for (let n = 0; n < 2; n++) {
        d.s.now += 5 * MINUTE;
        const r = await check(cycleAt(d.s.now));
        expect(r).toMatchObject({ status: "unchanged", affected: first.affected, new_matches: 0 });
        expect(r.recorded).toBeUndefined();
      }
    }
    expect(d.s.asked).toEqual([RELEASE]);

    // A newer list is matched once, and only what it adds is new.
    d.s.files = NEWER();
    d.s.now = T0 + 60 * MINUTE;
    const next = d.pod();
    expect(await next(cycleAt(d.s.now))).toMatchObject({ status: "matched", published: "written", new_matches: 1 });
    expect((await next(cycleAt(d.s.now))).status).toBe("unchanged");
    expect(d.s.asked).toEqual([RELEASE, RELEASE]);
    const later = await d.readers(signedAt).vulnsState();
    expect(JSON.stringify(later)).toContain("CVE-2026-3003");

    // An older list than the one matched is refused, and the page keeps what it had.
    d.s.files = FEED();
    expect((await d.pod()(cycleAt(d.s.now))).source).not.toBe("feed");
    expect(JSON.stringify(await d.readers(signedAt).vulnsState())).toContain("CVE-2026-3003");
  }, 240_000);

  it("shows the same matches, of the same records, as a full run that could match", async () => {
    const d = await dayOne();
    d.s.adopted = RELEASE;
    await d.pod()(cycleAt(d.s.now));
    const first = await readFirstMatch(d.store, d.store.scope, d.run.run_id as never);
    if (!first.read) throw new Error("the first match reads");
    const signed = await runDays(FEED, undefined, 1, { scenario: SCENARIO });
    const run = signed.out[0];
    if (run === undefined) throw new Error("one run");
    const store = new StateStore({
      s3: signed.bucket.client,
      bucket: signed.config.config.state.bucket,
      instance_id: signed.instance,
      log: silent,
    });
    const whole = await readVulnView(store, store.scope, run.run_id as never);
    if (!whole.read) throw new Error("the run's view reads");
    const shape = (v: typeof whole.value) =>
      v.view.items
        .map((i) => ({ eid: i.eid, resource: i.match.resource, advisory: i.match.advisory, facts: i.facts }))
        .sort((a, z) => `${a.eid}${a.advisory}`.localeCompare(`${z.eid}${z.advisory}`));
    expect(shape(first.value.view).length).toBeGreaterThan(0);
    expect(shape(first.value.view)).toEqual(shape(whole.value));
    expect(first.value.view.matches_sha256).toBe(whole.value.matches_sha256);
  }, 240_000);

  it("writes again after a failed put, and says the page's state until the pair is whole", async () => {
    const d = await dayOne();
    d.s.adopted = RELEASE;
    const put = d.store.putVersionedJsonForMerge.bind(d.store);
    let refuse = true;
    const first = d.deps.first as NonNullable<TickVulnDeps["first"]>;
    d.deps.first = {
      ...first,
      store: {
        scope: d.store.scope,
        putJson: d.store.putJson.bind(d.store),
        putVersionedJsonForMerge: ((...a: Parameters<typeof put>) =>
          refuse ? Promise.reject(new Error("network")) : put(...a)) as typeof put,
      },
    };
    const tick = d.pod();
    expect(await tick(cycleAt(d.s.now))).toMatchObject({ status: "matched", published: "unwritten" });
    // The view alone is no result: the page still says the matching is under way.
    expect(await d.readers(d.s.now).vulnsState()).toMatchObject({ kind: "unmatched", reason: "matching_now" });
    refuse = false;
    expect(await tick(cycleAt(d.s.now))).toMatchObject({ status: "matched", published: "written" });
    expect((await d.readers(d.s.now).vulnsState()).kind).toBe("model");

    // A pair that names another run is a failed read, never this run's result, and a new pod writes it again.
    const key = stateKeys.firstMatchView(d.store.scope, d.run.run_id as never, listOf(d.s.files));
    const view = d.b.getJson(key) as Record<string, unknown>;
    d.b.putJson(key, { ...view, run_id: "01JB0000000000000000000000" });
    expect((await d.readers(d.s.now).vulnsState()).kind).toBe("unread");
    expect(await d.pod()(cycleAt(d.s.now))).toMatchObject({ status: "matched", published: "written" });
    expect((await d.readers(d.s.now).vulnsState()).kind).toBe("model");
  }, 180_000);

  it("keeps the earlier pair when a newer list's second write fails, and never pairs its view with the old list", async () => {
    const d = await dayOne();
    d.s.adopted = RELEASE;
    await d.pod()(cycleAt(d.s.now));
    const signedAt = d.s.now;
    const before = await readFirstMatch(d.store, d.store.scope, d.run.run_id as never);
    if (!before.read) throw new Error("the first match reads");

    const first = d.deps.first as NonNullable<TickVulnDeps["first"]>;
    d.deps.first = {
      ...first,
      store: {
        scope: d.store.scope,
        putJson: d.store.putJson.bind(d.store),
        putVersionedJsonForMerge: () => Promise.reject(new Error("network")),
      },
    };
    d.s.files = NEWER();
    d.s.now = T0 + 60 * MINUTE;
    expect(await d.pod()(cycleAt(d.s.now))).toMatchObject({ status: "matched", published: "unwritten" });
    // The newer view did land, and nothing names it yet.
    expect(d.firstKeys().some((k) => k.includes(listOf(d.s.files)))).toBe(true);
    expect(await readFirstMatch(d.store, d.store.scope, d.run.run_id as never)).toEqual(before);
    expect(JSON.stringify(await d.readers(signedAt).vulnsState())).not.toContain("CVE-2026-3003");

    d.deps.first = first;
    expect(await d.pod()(cycleAt(d.s.now))).toMatchObject({ status: "matched", published: "written" });
    expect(JSON.stringify(await d.readers(signedAt).vulnsState())).toContain("CVE-2026-3003");
  }, 180_000);

  it("matches nothing and writes nothing while the list it matched before cannot be read", async () => {
    const d = await dayOne();
    d.s.adopted = RELEASE;
    d.s.files = NEWER();
    d.s.now = T0 + 60 * MINUTE;
    expect(await d.pod()(cycleAt(d.s.now))).toMatchObject({ status: "matched", published: "written" });
    const key = knowledgeKey(d, d.run.run_id);
    const good = d.b.getJson(key);
    const asked = d.s.asked.length;

    d.s.files = FEED();
    for (const bad of [{ v: 1 }, { ...(good as object), held: null }]) {
      d.b.putJson(key, bad);
      const was = new Map(d.b.objects);
      expect(await d.pod()(cycleAt(d.s.now))).toMatchObject({ status: "unread", affected: 0, source: "none" });
      expect(new Map(d.b.objects)).toEqual(was);
    }
    expect(d.s.asked).toHaveLength(asked);
    // Readable again, it is the floor: the older list is asked for and refused.
    d.b.putJson(key, good);
    expect(await d.pod()(cycleAt(d.s.now))).toMatchObject({ status: "no_knowledge", source: "none" });
    expect(d.b.getJson(key)).toEqual(good);
  }, 180_000);

  it("does not repeat, after a restart, the match of a scan that matched by itself", async () => {
    const d = await dayOne(true);
    expect(d.run.manifest.knowledge?.source).toBe("feed");
    // The scan's own list: no pod opens it again.
    for (const check of [d.pod(), d.pod()])
      expect(await check(cycleAt(d.s.now))).toMatchObject({ status: "unchanged", new_matches: 0 });
    expect(d.s.asked).toEqual([]);

    // A newer list is matched once, by one pod, and every later pod knows it.
    d.s.files = NEWER();
    d.s.now = T0 + 60 * MINUTE;
    const tick = d.pod();
    const cycle = cycleAt(d.s.now);
    expect(await tick(cycle)).toMatchObject({ status: "matched", new_matches: 1, recorded: "written" });
    expect(d.b.objects.has(`${d.store.prefix}/${tickVulnHitsKey(cycle)}`)).toBe(true);
    for (const check of [tick, d.pod(), d.pod()]) {
      d.s.now += 5 * MINUTE;
      expect(await check(cycleAt(d.s.now))).toMatchObject({ status: "unchanged", new_matches: 0 });
    }
    expect(d.s.asked).toHaveLength(1);
    // The scan has a view of its own, so none is written for the page.
    expect(d.firstKeys()).toEqual([knowledgeKey(d, d.run.run_id)]);
  }, 180_000);

  it("puts a page's lost or damaged view back on the very next check of the same pod", async () => {
    const d = await dayOne();
    d.s.adopted = RELEASE;
    const tick = d.pod();
    const first = await tick(cycleAt(d.s.now));
    expect(first).toMatchObject({ status: "matched", published: "written" });
    d.s.now += 5 * MINUTE;
    expect((await tick(cycleAt(d.s.now))).status).toBe("unchanged");

    const view = stateKeys.firstMatchView(d.store.scope, d.run.run_id as never, listOf(d.s.files));
    const list = knowledgeKey(d, d.run.run_id);
    const losses: [string, () => void][] = [
      ["the view is deleted", () => d.b.objects.delete(view)],
      ["the view does not parse", () => d.b.putJson(view, { v: 1 })],
      ["the list is deleted", () => d.b.objects.delete(list)],
    ];
    for (const [what, lose] of losses) {
      lose();
      expect((await d.readers(d.s.now).vulnsState()).kind, what).not.toBe("model");
      d.s.now += 5 * MINUTE;
      const again = await tick(cycleAt(d.s.now));
      // The matches were new once: putting the view back finds nothing new.
      expect(again, what).toMatchObject({ status: "matched", published: "written", new_matches: 0 });
      expect(again.affected, what).toBe(first.affected);
      expect((await d.readers(d.s.now).vulnsState()).kind, what).toBe("model");
      d.s.now += 5 * MINUTE;
      expect((await tick(cycleAt(d.s.now))).status, what).toBe("unchanged");
    }
  }, 180_000);

  for (const pod of ["the same pod", "a new pod"] as const)
    it(`dates a pair that lost its list's issue time on the next check of ${pod}, and holds its sequence`, async () => {
      const d = await dayOne();
      d.s.adopted = RELEASE;
      d.s.files = listAt(94, 0.9);
      d.s.now = T0 + 60 * MINUTE;
      const tick = d.pod();
      const first = await tick(cycleAt(d.s.now));
      expect(first).toMatchObject({ status: "matched", published: "written" });
      const key = knowledgeKey(d, d.run.run_id);
      const good = d.b.getJson(key) as KnowledgeState;
      expect(good).toMatchObject({ chain: { last: { seq: 94 }, lastIssued: at(T0 + 54 * MINUTE) } });
      const page = async () => (await d.readers(d.s.now).vulnsState()).kind;
      expect(await page()).toBe("model");

      const undated = { ...good, chain: { ...good.chain, lastIssued: null } };
      d.b.putJson(key, undated);
      expect(await page()).toBe("unmatched");
      const check = pod === "the same pod" ? tick : d.pod();
      d.s.now += 5 * MINUTE;
      expect(await check(cycleAt(d.s.now))).toMatchObject({
        status: "matched",
        published: "written",
        affected: first.affected,
        new_matches: 0,
      });
      expect(d.b.getJson(key)).toEqual(good);
      expect(await page()).toBe("model");
      d.s.now += 5 * MINUTE;
      expect((await check(cycleAt(d.s.now))).status).toBe("unchanged");

      // Without its issue time the record still binds: an older list is refused and changes nothing.
      d.b.putJson(key, undated);
      d.s.files = listAt(92, 1);
      expect(await check(cycleAt(d.s.now))).toMatchObject({ status: "no_knowledge", source: "none" });
      expect(d.b.getJson(key)).toEqual(undated);
    });

  /** A pair at sequence 94 that lost its issue time, and one check of its pod that had only the release's own list. */
  async function fellBack() {
    const d = await dayOne();
    d.s.adopted = RELEASE;
    d.s.baseline = await releaseBaseline();
    const files = listAt(94, 0.9);
    d.s.files = files;
    d.s.now = T0 + 60 * MINUTE;
    const pod = d.pod();
    const tick = () => {
      d.s.now += 5 * MINUTE;
      return pod(cycleAt(d.s.now));
    };
    const first = await tick();
    expect(first).toMatchObject({ status: "matched", source: "feed", published: "written" });
    const key = knowledgeKey(d, d.run.run_id);
    const good = d.b.getJson(key) as KnowledgeState & { chain: object };
    const page = async () => (await d.readers(d.s.now).vulnsState()).kind;

    d.b.putJson(key, { ...good, chain: { ...good.chain, lastIssued: null } });
    d.s.files = withheld(files);
    const fallback = await tick();
    expect(fallback).toMatchObject({ status: "matched", source: "baseline" });
    expect(fallback.published).toBeUndefined();
    expect(await page()).toBe("unmatched");
    // The manifest is back, and the head is the same bytes.
    d.s.files = files;
    return { ...d, tick, first, key, good, page };
  }

  it("puts an undated pair right on the same pod after a check that had only the release's own list", async () => {
    const d = await fellBack();
    expect(await d.tick()).toMatchObject({
      status: "matched",
      source: "feed",
      published: "written",
      affected: d.first.affected,
      new_matches: 0,
    });
    expect(d.b.getJson(d.key)).toEqual(d.good);
    expect(await d.page()).toBe("model");
    expect((await d.tick()).status).toBe("unchanged");
  });

  for (const [what, date] of [
    ["is missing", {}],
    ["does not parse", { lastIssued: "yesterday" }],
  ] as const)
    it(`reads nothing, and never says unchanged, when the issue time ${what} after such a check`, async () => {
      const d = await fellBack();
      const { lastIssued: _, ...chain } = d.good.chain as Record<string, unknown>;
      const bad = { ...d.good, chain: { ...chain, ...date } };
      d.b.putJson(d.key, bad);
      for (let n = 0; n < 2; n++) expect(await d.tick()).toMatchObject({ status: "unread", source: "none" });
      expect(d.b.getJson(d.key)).toEqual(bad);
      d.b.putJson(d.key, d.good);
      expect((await d.tick()).status).toBe("unchanged");
      expect(await d.page()).toBe("model");
    });

  it("matches a scan's inventory on the newer list once its manifest is back under the same head", async () => {
    const d = await dayOne(true);
    d.s.baseline = await releaseBaseline();
    const files = listAt(94, 0.9);
    d.s.files = withheld(files);
    d.s.now = T0 + 60 * MINUTE;
    const tick = d.pod();
    expect(await tick(cycleAt(d.s.now))).toMatchObject({ status: "matched", source: "baseline", new_matches: 0 });
    d.s.files = files;
    d.s.now += 5 * MINUTE;
    expect(await tick(cycleAt(d.s.now))).toMatchObject({ status: "matched", source: "feed", new_matches: 1 });
    d.s.now += 5 * MINUTE;
    expect((await tick(cycleAt(d.s.now))).status).toBe("unchanged");
  });

  it("counts a match once however many newer lists still hold it", async () => {
    const d = await dayOne(true);
    const seen = () => [...d.b.objects.keys()].filter((k) => k.includes("/tick-vulns/")).length;
    d.s.files = listAt(92, 0.5);
    d.s.now = T0 + 60 * MINUTE;
    const tick = d.pod();
    const one = await tick(cycleAt(d.s.now));
    expect(one).toMatchObject({ status: "matched", new_matches: 1, recorded: "written" });
    expect(seen()).toBe(1);
    for (const [seq, check] of [
      [94, tick],
      [96, d.pod()],
    ] as const) {
      d.s.files = listAt(seq, seq / 100);
      d.s.now += 15 * MINUTE;
      const r = await check(cycleAt(d.s.now));
      expect(r).toMatchObject({ status: "matched", affected: one.affected, new_matches: 0, published: "written" });
      expect(r.recorded).toBeUndefined();
    }
    expect(seen()).toBe(1);
  }, 180_000);

  it("never writes its list over a newer one another pod wrote meanwhile", async () => {
    const d = await dayOne(true);
    const other = d.pod();
    d.s.now = T0 + 60 * MINUTE;
    const ask = d.deps.advisories;
    let raced = false;
    d.deps.advisories = async (release) => {
      const mine = feedOf(listAt(92, 0.5));
      if (raced) return await ask(release);
      raced = true;
      d.s.files = listAt(94, 0.9);
      expect(await other(cycleAt(d.s.now))).toMatchObject({ status: "matched", published: "written" });
      return mine;
    };
    const slow = memoRematch({
      ...d.deps,
      listHead: () => Promise.resolve(listHeadOf(listAt(92, 0.5).get(OBJECTS.head) as Buffer)),
    });
    expect(await slow(cycleAt(d.s.now + MINUTE))).toMatchObject({ status: "matched", published: "unwritten" });
    const kept = await readFirstKnowledge(d.store, d.store.scope, d.run.run_id as never);
    expect(kept.read && kept.value.held.feedSeq).toBe(94);
  }, 180_000);

  it("matches again after a restart when the new matches could not be recorded", async () => {
    const d = await dayOne(true);
    d.s.files = NEWER();
    d.s.now = T0 + 60 * MINUTE;
    const recorder = d.deps.recorder as NonNullable<TickVulnDeps["recorder"]>;
    d.deps.recorder = { ...recorder, putBytesOnce: () => Promise.reject(new Error("network")) };
    expect(await d.pod()(cycleAt(d.s.now))).toMatchObject({ status: "matched", recorded: "unwritten" });
    expect(d.firstKeys()).toEqual([]);
    d.deps.recorder = recorder;
    expect(await d.pod()(cycleAt(d.s.now))).toMatchObject({ new_matches: 1, recorded: "written" });
  }, 180_000);

  it("reads every evidence kind the view's code names", () => {
    const source = ["vulns-view.ts", "vulns-reach.ts"]
      .map((f) => readFileSync(new URL(`./${f}`, import.meta.url), "utf8"))
      .join("\n");
    const named = EVIDENCE_KINDS.filter((k) => source.includes(`"${k}"`));
    expect(named.length).toBeGreaterThan(5);
    expect(named.filter((k) => !VULN_VIEW_KINDS.has(k))).toEqual([]);
  });
});

describe("the next full scan after a first match", () => {
  /** Day one unsigned, a check that matched the newer list, `then`, and a second full scan offered `files`. */
  async function dayTwo(files: () => Map<string, Buffer>, then?: (b: Days["bucket"], key: string) => void) {
    let day = 0;
    let key = "";
    let checks: ReturnType<typeof checksOver> | undefined;
    const days = await runDays(
      FEED,
      async (n, b, instance, config) => {
        day = n;
        if (n !== 1) return;
        checks = checksOver(b, instance, config);
        checks.s.adopted = RELEASE;
        checks.s.files = NEWER();
        checks.s.now = T0 + 60 * MINUTE;
        const head = await checks.store.getLedgerHead();
        key = knowledgeKey(checks, head?.run_id as string);
        expect(await checks.pod()(cycleAt(checks.s.now))).toMatchObject({ status: "matched", published: "written" });
        then?.(b, key);
      },
      2,
      { scenario: SCENARIO, advisories: () => (day === 0 ? unsignedRun() : feedOf(files())) },
    );
    const run = days.out[1];
    if (run === undefined || checks === undefined) throw new Error("two runs and a check");
    checks.s.now = T0 + 24 * 60 * MINUTE + 60 * MINUTE;
    checks.s.files = files();
    return { ...days, run, checks, key };
  }

  it("refuses a list older than the one the check matched, and so do the checks after it", async () => {
    const d = await dayTwo(FEED);
    expect(d.run.manifest.knowledge).toMatchObject({
      source: "none",
      none_reason: "rejected",
      fallback: { check: "seq_not_increasing" },
    });
    // The checks after that scan are held to it too.
    expect(await d.checks.pod()(cycleAt(d.checks.s.now))).toMatchObject({ status: "no_knowledge", source: "none" });
  }, 180_000);

  it("accepts the list the check matched", async () => {
    const d = await dayTwo(NEWER);
    expect(d.run.manifest.knowledge).toMatchObject({ source: "feed", watermark: { feed_seq: 92 } });
  }, 180_000);

  it("matches nothing while the check's list cannot be read, and the checks after it do not either", async () => {
    let good: unknown;
    const d = await dayTwo(FEED, (b, key) => {
      good = b.getJson(key);
      b.putJson(key, { v: 1 });
    });
    expect(d.run.manifest.knowledge).toMatchObject({ source: "none", none_reason: "unread", matches: 0 });
    expect(await d.checks.pod()(cycleAt(d.checks.s.now))).toMatchObject({ status: "unread" });
    // Readable again, its sequence still binds across the scan that could not read it.
    d.bucket.putJson(d.key, good);
    expect(await d.checks.pod()(cycleAt(d.checks.s.now))).toMatchObject({ status: "no_knowledge", source: "none" });
    d.checks.s.files = NEWER();
    expect(await d.checks.pod()(cycleAt(d.checks.s.now))).toMatchObject({ status: "matched", published: "written" });
  }, 180_000);
});

describe("a scan and the 5-minute checks accepting lists side by side", () => {
  const NONE = { status: "no_knowledge", source: "none" };
  const REFUSED = { source: "none", none_reason: "rejected", fallback: { check: "seq_not_increasing" } };

  /**
   * An unsigned first scan, then a scan a day. `offered` is the list each later scan reads; `before` runs ahead of it.
   */
  async function daily(
    days: number,
    offered: (day: number) => AdvisorySources,
    before: (day: number, c: ReturnType<typeof checksOver>, b: Days["bucket"]) => Promise<void>,
  ) {
    let day = 0;
    const checks: ReturnType<typeof checksOver>[] = [];
    const ran = await runDays(
      FEED,
      async (n, b, instance, config) => {
        day = n;
        if (n === 0) return;
        const c = checksOver(b, instance, config, true);
        c.s.adopted = RELEASE;
        c.s.now = T0 + (n * 24 - 1) * 60 * MINUTE;
        checks.push(c);
        await before(n, c, b);
      },
      days,
      { scenario: SCENARIO, advisories: () => (day === 0 ? unsignedRun() : offered(day)) },
    );
    const last = checks.at(-1);
    if (last === undefined) throw new Error("a check");
    last.s.now = T0 + days * 24 * 60 * MINUTE;
    return { ...ran, checks: last, knowledge: ran.out.map((o) => o.manifest.knowledge) };
  }

  /** Runs `act` once, ahead of the first read of the list's head or the first write of `key`. */
  const once = (act: () => Promise<void>) => {
    let done = false;
    return async () => {
      if (done) return;
      done = true;
      await act();
    };
  };

  for (const when of ["after the scan last looked", "while the scan reads its list"] as const)
    it(`holds every later scan and check to a list a check accepted ${when}`, async () => {
      let overlap = () => Promise.resolve();
      const d = await daily(
        3,
        (day) => {
          if (day === 2) return feedOf(listAt(92, 47));
          const feed = feedOf(FEED());
          const bytes: AdvisorySources["objects"]["bytes"] = async (name, max) => {
            if (when.startsWith("while") && name === OBJECTS.head) await overlap();
            return await feed.objects.bytes(name, max);
          };
          return { ...feed, objects: { ...feed.objects, bytes } };
        },
        async (day, c, b) => {
          if (day === 1) {
            overlap = once(async () => {
              c.s.files = listAt(94, 23);
              expect(await c.pod()(cycleAt(c.s.now))).toMatchObject({ status: "matched", published: "written" });
            });
            if (!when.startsWith("after")) return;
            const send = b.client.send.bind(b.client) as (command: unknown, ...rest: unknown[]) => Promise<unknown>;
            const key = stateKeys.knowledgeState(c.store.scope);
            b.client.send = (async (
              command: { constructor: { name: string }; input: { Key?: string } },
              ...rest: unknown[]
            ) => {
              if (command.constructor.name === "PutObjectCommand" && command.input.Key === key) await overlap();
              return await send(command, ...rest);
            }) as never;
            return;
          }
          // The check after the overlapped scan.
          c.s.files = listAt(92, 47);
          expect(await c.pod()(cycleAt(c.s.now)), "the check after the scan").toMatchObject(NONE);
        },
      );
      // Overtaken as it read, the scan reads again and refuses its older list. Overtaken later, it ends on it.
      expect(d.knowledge[1]).toMatchObject(
        when.startsWith("after") ? { source: "feed", watermark: { feed_seq: 90 } } : REFUSED,
      );
      expect(d.knowledge[2]).toMatchObject(REFUSED);
      d.checks.s.files = listAt(92, 71);
      expect(await d.checks.pod()(cycleAt(d.checks.s.now))).toMatchObject(NONE);
      d.checks.s.files = listAt(94, 71);
      expect(await d.checks.pod()(cycleAt(d.checks.s.now))).toMatchObject({ status: "matched", source: "feed" });
    }, 240_000);

  it("still holds after scans that refused their list and could not write what they knew", async () => {
    const d = await daily(
      4,
      () => feedOf(FEED()),
      async (day, c, b) => {
        if (day === 1) {
          c.s.files = listAt(92, 22);
          expect(await c.pod()(cycleAt(c.s.now))).toMatchObject({ status: "matched", published: "written" });
          const key = stateKeys.knowledgeState(c.store.scope);
          b.failPut = (k) => (k === key ? new Error("network") : null);
          return;
        }
        c.s.files = listAt(90, day * 24 - 2);
        expect(await c.pod()(cycleAt(c.s.now))).toMatchObject(NONE);
      },
    );
    for (const k of d.knowledge.slice(1)) expect(k).toMatchObject(REFUSED);
    // What the first scan bound is what every later one still binds.
    const bound = d.out.map((o) => o.manifest.trusted_state?.vuln_knowledge?.version_id);
    expect(new Set(bound).size).toBe(1);
    d.checks.s.files = listAt(90, 95);
    expect(await d.checks.pod()(cycleAt(d.checks.s.now))).toMatchObject(NONE);
    d.checks.s.files = listAt(92, 95);
    expect(await d.checks.pod()(cycleAt(d.checks.s.now))).toMatchObject({ status: "matched", source: "feed" });
  }, 300_000);
});
