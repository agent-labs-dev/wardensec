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
import { DELEGATION_NAMESPACE } from "../advisories/delegation.js";
import { identityOf, parseHead, type RecordLine } from "../advisories/format.js";
import { OBJECTS } from "../advisories/store.js";
import { stateKeys } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import { BUCKET, fakeBucket, INSTANCE, manifestFor, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { type FirstKnowledge, firstKnowledgeOf } from "../vulns/read.js";
import { floorOf, type ListFloor, readListFloor, type WalkedRuns } from "./list-floor.js";
import { type AdvisorySources, KnowledgeState, runVulnChain } from "./vuln-chain.js";

const DAY = 86_400_000;
const T0 = Date.parse("2026-10-01T00:00:00Z");
const WATERMARK = { delegation_serial: 1, issued: "2026-10-01T00:00:00.000Z", baseline_release: null, age_ms: 0 };
const iso = (ms: number) => new Date(ms).toISOString();
const runId = (n: number) => `01J9Q${String(n).padStart(21, "0")}` as RunId;

/** The state bucket after `runs`, oldest first: what each accepted, and the list a check matched its inventory on. */
function history(
  runs: { feed?: number; baseline?: number; check?: number; start?: number; end?: number; dead?: true }[],
) {
  const b = fakeBucket();
  const store = new StateStore({ s3: b.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  runs.forEach((r, n) => {
    const run = runId(n);
    if (r.dead === true) b.putJson(stateKeys.runStart(store.scope, run), {});
    else {
      const seq = r.feed ?? r.baseline;
      const source = r.feed === undefined ? "baseline" : "feed";
      const watermark = { ...WATERMARK, feed_seq: seq ?? 0, head_sha256: sha(`${seq}`), source } as const;
      const counts = { fallback: null, inventory: { resources: 0, identities: 0 }, records: 0, matches: 0, held: 0 };
      b.putJson(
        stateKeys.manifest(store.scope, run),
        manifestFor(run, {
          started: iso(T0 + (r.start ?? n) * DAY),
          finished: iso(T0 + (r.end ?? n + 0.1) * DAY),
          knowledge:
            seq === undefined
              ? { source: "none", watermark: null, none_reason: "rejected", ...counts }
              : { source, watermark, ...counts },
        }),
      );
    }
    if (r.check !== undefined) b.putJson(stateKeys.firstMatchKnowledge(store.scope, run), checkOf(r.check));
  });
  const reads: string[] = [];
  b.failGet = (key) => {
    reads.push(key);
    return null;
  };
  const top = async (newest: RunId | null = null, walked?: WalkedRuns) => {
    const floor = await readListFloor(store, newest, walked);
    return floor === null ? "unread" : ((await bound(floor))?.feed_seq ?? null);
  };
  return { b, store, reads, top };
}

const bound = (floor: ListFloor) => floorOf({ sealed: null, floor, prior: null, sources: null, now: new Date(T0) });

function checkOf(seq: number): KnowledgeState {
  return KnowledgeState.parse({
    v: 1,
    first_run_at: iso(T0),
    chain: {
      last: { seq, sha256: sha(`${seq}`), at: T0, signers: [], from: "head" },
      snapshotSerial: 1,
      resetSerial: 0,
      lastIssued: null,
    },
    held: { delegation: null, snapshotSerial: 1, feedSeq: seq },
    guard: [],
  });
}

describe("the lists on record", () => {
  it("has no floor before anything accepted a list", async () => {
    expect(await history([]).top()).toBeNull();
    expect(await history([{}, { dead: true }]).top()).toBeNull();
  });

  it("goes on past every run that accepted nothing, whatever it left out", async () => {
    // Refused, dead before its manifest, and matched on the release's own baseline: none of them proves a floor.
    expect(await history([{ check: 92 }, {}, { dead: true }, { baseline: 5 }, {}]).top()).toBe(92);
    expect(await history([{ feed: 95 }, {}, {}, {}, {}, {}, {}, {}, {}]).top()).toBe(95);
  });

  it("holds a list a check accepted beside a scan that ended on an older one", async () => {
    expect(await history([{ check: 94 }, { feed: 90 }]).top()).toBe(94);
    expect(await history([{ feed: 88, check: 94 }, { feed: 90 }, {}]).top()).toBe(94);
  });

  it("ends behind the second scan that accepted a list, the first having started after it ended", async () => {
    const h = history([
      { check: 80 },
      { feed: 85 },
      { feed: 90 },
      {},
      { feed: 95 },
      { feed: 96 },
      { feed: 97 },
      { feed: 98 },
      { feed: 99 },
    ]);
    expect(await h.top()).toBe(99);
    expect(h.reads.some((k) => k.includes(runId(0)))).toBe(false);
    // Two scans side by side: neither was held to the other, so the walk goes on.
    const beside = [{ check: 99 }, { feed: 90, start: 1, end: 3 }, { feed: 91, start: 2, end: 2.5 }];
    expect(await history(beside).top()).toBe(99);
  });

  it("lets a later scan's lower list stand, which only a revoked key's chain allows", async () => {
    expect(await history([{ feed: 500 }, { feed: 90 }]).top()).toBe(90);
    // Not between two scans side by side.
    expect(
      await history([
        { feed: 500, start: 0, end: 3 },
        { feed: 90, start: 1, end: 2 },
      ]).top(),
    ).toBe(500);
  });

  it("looks at no run past the newest the ledger records", async () => {
    const h = history([{ feed: 90 }, { feed: 1 }]);
    expect(await h.top(runId(0))).toBe(90);
  });

  it("is unread when anything on the way does not read", async () => {
    const runs = [{ check: 92 }, {}, {}];
    for (const spoil of [
      (h: ReturnType<typeof history>) => h.b.putJson(stateKeys.firstMatchKnowledge(h.store.scope, runId(0)), { v: 1 }),
      (h: ReturnType<typeof history>) => {
        h.b.failGet = (k) => (k === stateKeys.manifest(h.store.scope, runId(1)) ? new Error("network") : null);
      },
      (h: ReturnType<typeof history>) => {
        h.b.failGet = (k) =>
          k === stateKeys.firstMatchKnowledge(h.store.scope, runId(0)) ? new Error("network") : null;
      },
      (h: ReturnType<typeof history>) => {
        h.b.failList = new Error("network");
      },
    ]) {
      const h = history(runs);
      spoil(h);
      expect(await h.top()).toBe("unread");
    }
  });

  it("passes over a manifest another build wrote, and still reads the checks' list of that run", async () => {
    const h = history([{ feed: 90 }, { check: 92 }, {}]);
    h.b.putJson(stateKeys.manifest(h.store.scope, runId(1)), { later: true });
    expect(await h.top()).toBe(92);
  });

  it("reads an older run once in one process, and the newest two every time", async () => {
    const h = history([{ check: 92 }, {}, {}, {}]);
    const walked: WalkedRuns = new Map();
    expect(await h.top(null, walked)).toBe(92);
    h.reads.length = 0;
    h.b.putJson(stateKeys.firstMatchKnowledge(h.store.scope, runId(3)), checkOf(94));
    expect(await h.top(null, walked)).toBe(94);
    expect(h.reads.some((k) => k.includes(runId(3)))).toBe(true);
    expect(h.reads.some((k) => k.includes(runId(2)))).toBe(true);
    expect(h.reads.some((k) => k.includes(runId(1)) || k.includes(runId(0)))).toBe(false);
  });
});

describe("a check's list signed by a key revoked since", () => {
  const t = feedTrust();
  const now = new Date("2026-10-22T12:05:00Z");
  const line: RecordLine = {
    identity: identityOf({ purl: "pkg:npm/left-pad" }),
    advisory: advisory({ id: "CVE-2026-2002" }),
  };
  const sourcesOf = (files: Map<string, Buffer>, root = t.state): AdvisorySources => ({
    objects: memoryObjects(files),
    root,
    baseline: null,
  });
  const chain = (sources: AdvisorySources, prior: KnowledgeState | null, sealed: { feed_seq: number } | null) =>
    runVulnChain({ sources, platforms: [], now, hub: "123456789012" as never, mode: "live", prior, sealed });
  const accepted = async (serial: number, seq: number, prior: KnowledgeState | null) => {
    const r = await chain(sourcesOf(bucket({ serial, anchor: seq, shards: { "osv-npm": [line] } })), prior, null);
    const next = r.next === null ? null : firstKnowledgeOf(r.next);
    if (r.record.source !== "feed" || next === null) throw new Error(`accepted: ${JSON.stringify(r.record)}`);
    return next;
  };

  /** The feed once `keys` replaced the first two, from head 90 on. */
  function replaced(delegation = 2) {
    const keys = [t.feed.b, t.feed.c];
    const files = bucket({ anchor: 90, shards: { "osv-npm": [line] } });
    for (const name of [OBJECTS.head, OBJECTS.manifest(3)]) {
      const body = JSON.parse((files.get(name) as Buffer).toString()).body;
      if (name === OBJECTS.head) body.delegation_serial = delegation;
      files.set(name, feedSigned(body, keys));
    }
    const head = files.get(OBJECTS.head) as Buffer;
    const named = parseHead(head);
    if (!named.ok) throw new Error(named.check);
    const reset = { seq: 90, head_sha256: sha(named.file.canonical) };
    const body = delegationBody(
      keys.map((k) => k.kid),
      { serial: delegation, reset },
    );
    files.set(OBJECTS.delegation, sshSigned(body, t.release.slice(0, 2), DELEGATION_NAMESPACE));
    files.set(OBJECTS.resetHead(delegation), head);
    return files;
  }
  const floorWith = (
    checked: FirstKnowledge[],
    files: Map<string, Buffer>,
    prior: KnowledgeState | null,
    root = t.state,
  ) => floorOf({ sealed: null, floor: { sealed: null, checked }, prior, sources: sourcesOf(files, root), now });

  it("binds no longer, so the feed that replaced it is accepted", async () => {
    const scan = await accepted(9, 100, null);
    const check = await accepted(9, 105, null);
    const sealed = { feed_seq: 100, head_sha256: scan.chain.last.sha256 };
    const files = replaced();
    const floor = { sealed, checked: [check] };
    const at = await floorOf({ sealed, floor, prior: scan, sources: sourcesOf(files), now });
    expect(at).toEqual(sealed);
    const r = await chain(sourcesOf(files), scan, at);
    expect(r.record).toMatchObject({ source: "feed", watermark: { feed_seq: 90 }, fallback: null });
  });

  it("still binds under the delegation it was accepted under, an older one, one that does not read, and none", async () => {
    const check = await accepted(9, 105, null);
    const mark = { feed_seq: 105, head_sha256: check.chain.last.sha256 };
    const same = bucket({ shards: { "osv-npm": [line] } });
    expect(await floorWith([check], same, null)).toEqual(mark);
    // The delegation that names other keys, replayed after a newer one named these.
    const since = {
      ...check,
      held: { ...check.held, delegation: { ...check.held.delegation, serial: 3 } },
    } as FirstKnowledge;
    expect(await floorWith([since], replaced(), null)).toEqual(mark);
    const damaged = replaced().set(OBJECTS.delegation, Buffer.from("{}"));
    expect(await floorWith([check], damaged, null)).toEqual(mark);
    expect(await floorWith([check], new Map(), null)).toEqual(mark);
  });

  it("falls to the next list on record when the root distrusts a signer, and the chain's own list always binds", async () => {
    const check = await accepted(9, 105, null);
    const older = checkOf(80) as FirstKnowledge;
    const root = { ...t.state, distrusted: new Set([t.feed.a.kid]) };
    const files = bucket({ shards: { "osv-npm": [line] } });
    expect((await floorWith([older, check], files, null, root))?.feed_seq).toBe(80);
    expect((await floorWith([older, check], files, check, root))?.feed_seq).toBe(105);
  });
});
