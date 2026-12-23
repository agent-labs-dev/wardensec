import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import type { FeedTestKey } from "../../release/__fixtures__/roots.js";
import { canonicalJson, type Json } from "../../release/canon.js";
import { rec } from "../__fixtures__/bucket.js";
import {
  delegationBody,
  feedSigned,
  feedTrust,
  head,
  manifestBody,
  memoryObjects,
  ndjson,
  sha,
  sshSigned,
} from "../__fixtures__/feed.js";
import { baselineChain, type ChainState } from "../chain.js";
import { DELEGATION_NAMESPACE, type VerifiedDelegation } from "../delegation.js";
import { CATCHUP_CTX, DELTA_CTX, type Head, SHARD_CTX } from "../format.js";
import { emptyGuard } from "../guard.js";
import type { FetchStatus } from "../stale.js";
import { loadKnowledge, OBJECTS } from "../store.js";
import {
  ADVISORY_FEED_BASE,
  type AdvisoriesBucket,
  CHAIN_KEY,
  type FetchDeps,
  feedSources,
  runFetch,
  STATUS_KEY,
} from "./handler.js";
import { fixedUrl, type GetResult, type RunGetter } from "./http.js";

// An install that took the feed's last signed head before the feed stopped publishing: it says its list is out of date
// from that head's expiry, and it comes back onto the recovered feed only through a delegation reset that verifies.
// Every file here is a fixture: test keys, made-up content, seqs and times chosen to match the outage's shape.

const t = feedTrust();
const BOTH = [t.feed.a, t.feed.b];
const ACCEPTED = "2026-11-06T18:05:00Z";
const HEAD_99_ISSUED = "2026-11-06T17:51:25Z";
const HEAD_99_EXPIRES = "2026-11-06T23:51:25.000Z";
const SIX_DAYS_ON = "2026-11-12T18:00:00Z";
const N = 1000;

const bodySha = (body: unknown) => sha(Buffer.from(canonicalJson(body as Json)));

/** What wardensec.ai/feed serves, built by hand: content by its hash, the delegation, the head and head/<seq>. */
function feedServer() {
  const served = new Map<string, Buffer>();
  const content = (text: string | Buffer) => {
    const b = Buffer.from(text);
    served.set(`sha256/${sha(b)}`, b);
    return { sha256: sha(b), bytes: b.length };
  };
  // Files the scanner's store reads as they are: a gzip shard with one record, a catch-up and a delta.
  const manifest = (serial: number, issued: string, keys: readonly FeedTestKey[] = BOTH) => {
    const shard = gzipSync(ndjson([{ v: 1, ctx: SHARD_CTX, name: "osv-npm", serial }, rec("a", "CVE-2026-0001")]));
    const body = manifestBody({
      serial,
      issued,
      anchor_seq: 1,
      anchor_sha256: sha("anchor 1"),
      shards: [{ name: "osv-npm", ...content(shard), records: 1 }],
    });
    served.set(`sha256/${bodySha(body)}`, feedSigned(body, keys));
    return { serial, manifest_sha256: bodySha(body) };
  };
  const snapshot5 = manifest(5, "2026-11-04T15:30:50Z");
  const signed = (
    o: { seq: number; issued: string; prev?: string; serial?: number; snapshot?: ReturnType<typeof manifest> },
    keys = BOTH,
  ) => {
    const snapshot = o.snapshot ?? snapshot5;
    const through = { v: 1, ctx: CATCHUP_CTX, snapshot_serial: snapshot.serial, through_seq: o.seq - 1 };
    const body: Head = head({
      seq: o.seq,
      prev_sha256: o.prev ?? sha(`head ${o.seq - 1}`),
      issued: o.issued,
      snapshot,
      catchup: { ...content(ndjson([through])), through_seq: o.seq - 1 },
      deltas: [{ seq: o.seq, ...content(ndjson([{ v: 1, ctx: DELTA_CTX, seq: o.seq }])) }],
      epss: { date: o.issued.slice(0, 10), ...content(`epss ${o.seq}`) },
      delegation_serial: o.serial ?? 1,
    });
    return { bytes: feedSigned(body, keys), sha256: bodySha(body), body };
  };
  const delegation = (
    serial: number,
    issued: string,
    notAfter: string,
    o: { reset?: { seq: number; head_sha256: string }; signers?: number; keys?: string[] } = {},
  ) =>
    sshSigned(
      delegationBody(o.keys ?? [t.feed.a.kid, t.feed.b.kid], {
        serial,
        issued,
        not_after: notAfter,
        ...(o.reset === undefined ? {} : { reset: o.reset }),
      }),
      t.release.slice(0, o.signers ?? 2),
      DELEGATION_NAMESPACE,
    );
  return {
    served,
    manifest,
    signed,
    delegation,
    serve(o: { delegation: Buffer; head: { bytes: Buffer }; at?: Record<number, { bytes: Buffer }> }) {
      served.set("delegation", o.delegation);
      served.set("head", o.head.bytes);
      for (const [seq, h] of Object.entries(o.at ?? {})) served.set(`head/${seq}`, h.bytes);
    },
  };
}

function install(served: Map<string, Buffer>) {
  const files = new Map<string, Buffer>();
  const writes: string[] = [];
  const urls: string[][] = [];
  let now = new Date(ACCEPTED);
  const bucket: AdvisoriesBucket = {
    get: (key, maxBytes) => {
      const b = files.get(key);
      return Promise.resolve(b === undefined ? null : b.length > maxBytes ? new Uint8Array(maxBytes + 1) : b);
    },
    putOnce(key, bytes) {
      writes.push(key);
      if (!files.has(key)) files.set(key, Buffer.from(bytes));
      return Promise.resolve();
    },
    replace(key, bytes) {
      writes.push(key);
      files.set(key, Buffer.from(bytes));
      return Promise.resolve();
    },
  };
  const getter = (): RunGetter => {
    const run: string[] = [];
    urls.push(run);
    return {
      get(url: string, maxBytes: number): Promise<GetResult> {
        fixedUrl(url);
        run.push(url.slice(ADVISORY_FEED_BASE.length));
        const b = served.get(url.slice(ADVISORY_FEED_BASE.length));
        if (b === undefined) return Promise.resolve({ ok: false, error: "http_status", status: 404 });
        if (b.length > maxBytes) return Promise.resolve({ ok: false, error: "too_large" });
        return Promise.resolve({ ok: true, bytes: new Uint8Array(b) });
      },
      close() {
        // nothing to close: no connection pool in a test
      },
    };
  };
  const deps: FetchDeps = {
    now: () => now,
    random: () => 0,
    sleep: () => Promise.resolve(),
    getter,
    bucket,
    roots: () => Promise.resolve(t.state),
    sources: feedSources(),
    mode: "live",
  };
  return {
    files,
    writes,
    urls,
    fetch: () => runFetch(deps, { now: true }),
    at(iso: string) {
      now = new Date(iso);
    },
    status: () => JSON.parse((files.get(STATUS_KEY) as Buffer).toString()) as FetchStatus,
    chain: () =>
      (
        JSON.parse((files.get(CHAIN_KEY) as Buffer).toString()) as {
          chain: { last: { seq: number; at: number; signers: string[]; from: string }; resetSerial: number };
        }
      ).chain,
    headSeq: () => (JSON.parse((files.get(OBJECTS.head) as Buffer).toString()) as { body: Head }).body.seq,
  };
}

/** An install that accepted head 99 at 18:05 on 6 Nov, six days before the feed came back. */
async function holding99() {
  const f = feedServer();
  const d1 = f.delegation(1, "2026-11-03T07:23:23Z", "2026-12-03T07:23:23Z");
  const h99 = f.signed({ seq: 99, issued: HEAD_99_ISSUED });
  f.serve({ delegation: d1, head: h99 });
  const i = install(f.served);
  const first = await i.fetch();
  expect(first).toMatchObject({ outcome: "written", seq: 99 });
  i.at(SIX_DAYS_ON);
  return { f, i, d1, h99 };
}

describe("an install that holds an expired head", () => {
  it("does not count finding it unchanged as a successful fetch, and records the head's issue and since when it expired", async () => {
    const { i } = await holding99();
    const r = await i.fetch();
    expect(r.outcome).toBe("unchanged");
    expect(i.status()).toMatchObject({
      last_success: "2026-11-06T18:05:00.000Z",
      last_attempt: "2026-11-12T18:00:00.000Z",
      last_error: null,
      head: { seq: 99, issued: HEAD_99_ISSUED, expired_since: HEAD_99_EXPIRES },
    });
  });

  it("a fresh install whose first fetch takes an expired head has no successful fetch yet, and says why", async () => {
    const f = feedServer();
    f.serve({
      delegation: f.delegation(1, "2026-11-03T07:23:23Z", "2026-12-03T07:23:23Z"),
      head: f.signed({ seq: 99, issued: HEAD_99_ISSUED }),
    });
    const i = install(f.served);
    i.at(SIX_DAYS_ON);
    expect((await i.fetch()).outcome).toBe("written");
    expect(i.status()).toMatchObject({ last_success: null, head: { seq: 99, expired_since: HEAD_99_EXPIRES } });
  });

  it("a head inside its lifetime is a success and names no expiry", async () => {
    const { i } = await holding99();
    i.at("2026-11-06T19:05:00Z");
    expect((await i.fetch()).outcome).toBe("unchanged");
    expect(i.status()).toMatchObject({
      last_success: "2026-11-06T19:05:00.000Z",
      head: { seq: 99, issued: HEAD_99_ISSUED, expired_since: null },
    });
  });
});

describe("rejoining a recovered feed through a delegation reset", () => {
  it("without a reset, the recovered head far ahead is refused as a seq jump and head 99 stays", async () => {
    const { f, i } = await holding99();
    const d2 = f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z");
    f.serve({ delegation: d2, head: f.signed({ seq: N, issued: "2026-11-12T17:30:00Z", serial: 2 }) });
    const r = await i.fetch();
    expect(r.outcome).toBe("failed");
    expect(r.signals).toContainEqual(expect.objectContaining({ code: "ADVISORIES_REJECTED", check: "seq_jump" }));
    expect(i.headSeq()).toBe(99);
    expect(i.chain().last.seq).toBe(99);
  });

  it("a verified reset to head N moves the install to N, fetching N's content as on a first fetch", async () => {
    const { f, i } = await holding99();
    const hN = f.signed({ seq: N, issued: "2026-11-12T17:30:00Z", serial: 2 });
    const d2 = f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", {
      reset: { seq: N, head_sha256: hN.sha256 },
    });
    f.serve({ delegation: d2, head: hN, at: { [N]: hN } });
    const r = await i.fetch();
    expect(r).toMatchObject({ outcome: "written", seq: N });
    expect(i.headSeq()).toBe(N);
    expect(i.chain()).toMatchObject({ last: { seq: N }, resetSerial: 2 });
    expect(i.files.has(OBJECTS.delta(N))).toBe(true);
    expect(i.status()).toMatchObject({
      last_success: "2026-11-12T18:00:00.000Z",
      head: { seq: N, expired_since: null },
    });

    // Once per delegation serial: the same delegation read again does not take the chain back to N.
    const next = f.signed({ seq: N + 1, issued: "2026-11-12T18:10:00Z", prev: hN.sha256, serial: 2 });
    f.serve({ delegation: d2, head: next, at: { [N]: hN } });
    i.at("2026-11-12T18:15:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 1 });
    i.at("2026-11-12T18:30:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "unchanged", seq: N + 1, written: 0 });
    expect(i.chain()).toMatchObject({ last: { seq: N + 1 }, resetSerial: 2 });
  });

  it("a reset to a head the feed has since moved past is checked against that head and advances to the newest", async () => {
    const { f, i } = await holding99();
    const hN = f.signed({ seq: N, issued: "2026-11-12T16:00:00Z", serial: 2 });
    const newest = f.signed({ seq: N + 3, issued: "2026-11-12T17:30:00Z", serial: 2 });
    const d2 = f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", {
      reset: { seq: N, head_sha256: hN.sha256 },
    });
    f.serve({ delegation: d2, head: newest, at: { [N]: hN } });
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 3 });
    expect(i.urls.at(-1)).toContain(`head/${N}`);
  });

  it("a reset is refused when the delegation does not verify, or the head it names is not one both feed keys signed", async () => {
    const cases: Record<
      string,
      (f: ReturnType<typeof feedServer>) => {
        d2: Buffer;
        head: { bytes: Buffer };
        at?: Record<number, { bytes: Buffer }>;
      }
    > = {
      "a delegation one release key signed": (f) => {
        const hN = f.signed({ seq: N, issued: "2026-11-12T17:30:00Z", serial: 1 });
        return {
          d2: f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", {
            reset: { seq: N, head_sha256: hN.sha256 },
            signers: 1,
          }),
          head: hN,
          at: { [N]: hN },
        };
      },
      "a reset head one feed key signed": (f) => {
        const forged = f.signed({ seq: N, issued: "2026-11-12T17:00:00Z", serial: 2 }, [t.feed.a]);
        const after = f.signed({ seq: N + 1, issued: "2026-11-12T17:30:00Z", prev: forged.sha256, serial: 2 });
        return {
          d2: f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", {
            reset: { seq: N, head_sha256: forged.sha256 },
          }),
          head: after,
          at: { [N]: forged },
        };
      },
      "a reset naming a head the feed does not serve at that seq": (f) => {
        const hN = f.signed({ seq: N, issued: "2026-11-12T17:00:00Z", serial: 2 });
        // The next head chains to the digest the reset names, so only the check of head/<seq> stands in the way.
        const after = f.signed({
          seq: N + 1,
          issued: "2026-11-12T17:30:00Z",
          prev: sha("a head nobody signed"),
          serial: 2,
        });
        return {
          d2: f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", {
            reset: { seq: N, head_sha256: sha("a head nobody signed") },
          }),
          head: after,
          at: { [N]: hN },
        };
      },
      "a reset whose head is not served": (f) => {
        const after = f.signed({ seq: N + 1, issued: "2026-11-12T17:30:00Z", prev: sha("head 1000"), serial: 2 });
        return {
          d2: f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", {
            reset: { seq: N, head_sha256: sha("head 1000") },
          }),
          head: after,
        };
      },
    };
    for (const [name, make] of Object.entries(cases)) {
      const { f, i } = await holding99();
      const c = make(f);
      f.serve({ delegation: c.d2, head: c.head, ...(c.at === undefined ? {} : { at: c.at }) });
      const r = await i.fetch();
      expect(r.outcome, name).toBe("failed");
      expect(i.headSeq(), name).toBe(99);
      expect(i.chain().last.seq, name).toBe(99);
      expect(i.chain().resetSerial, name).toBe(0);
    }
  });

  it("an install whose first fetch already stands past a reset never rewinds to it", async () => {
    const f = feedServer();
    const hN = f.signed({ seq: N, issued: "2026-11-12T17:00:00Z", serial: 2 });
    const newest = f.signed({ seq: N + 1, issued: "2026-11-12T17:30:00Z", prev: hN.sha256, serial: 2 });
    const d2 = f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", {
      reset: { seq: N, head_sha256: hN.sha256 },
    });
    f.serve({ delegation: d2, head: newest, at: { [N]: hN } });
    const i = install(f.served);
    i.at(SIX_DAYS_ON);
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 1 });
    i.at("2026-11-12T18:15:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "unchanged", seq: N + 1, written: 0 });
    expect(i.chain()).toMatchObject({ last: { seq: N + 1 }, resetSerial: 2 });
  });
});

describe("a reset read hours or days after the head it names", () => {
  const N_ISSUED = "2026-11-12T06:00:00Z";
  const d2Of = (f: ReturnType<typeof feedServer>, hN: { sha256: string }) =>
    f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", { reset: { seq: N, head_sha256: hN.sha256 } });

  it("follows the feed's pace since that head: 40 heads on after 12 hours, and on to the newest a day later", async () => {
    const { f, i } = await holding99();
    const hN = f.signed({ seq: N, issued: N_ISSUED, serial: 2 });
    const d2 = d2Of(f, hN);
    f.serve({
      delegation: d2,
      head: f.signed({ seq: N + 40, issued: "2026-11-12T17:50:00Z", serial: 2 }),
      at: { [N]: hN },
    });
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 40 });
    expect(i.files.get(OBJECTS.resetHead(2))?.equals(hN.bytes)).toBe(true);
    f.serve({
      delegation: d2,
      head: f.signed({ seq: N + 136, issued: "2026-11-13T17:50:00Z", serial: 2 }),
      at: { [N]: hN },
    });
    i.at("2026-11-13T18:00:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 136 });
    expect(i.chain()).toMatchObject({ last: { seq: N + 136 }, resetSerial: 2 });
  });

  it("an install that first reads the reset a day after its head still rejoins at the newest head", async () => {
    const { f, i } = await holding99();
    const hN = f.signed({ seq: N, issued: N_ISSUED, serial: 2 });
    f.serve({
      delegation: d2Of(f, hN),
      head: f.signed({ seq: N + 96, issued: "2026-11-13T05:50:00Z", serial: 2 }),
      at: { [N]: hN },
    });
    i.at("2026-11-13T06:00:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 96 });
    expect(i.headSeq()).toBe(N + 96);
  });

  /** An install that went past head N on its own before the delegation carrying the reset was published. */
  async function pastN() {
    const f = feedServer();
    const d1 = f.delegation(1, "2026-11-03T07:23:23Z", "2026-12-03T07:23:23Z");
    const hN = f.signed({ seq: N, issued: N_ISSUED });
    f.serve({ delegation: d1, head: hN });
    const i = install(f.served);
    i.at("2026-11-12T06:05:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N });
    f.serve({ delegation: d1, head: f.signed({ seq: N + 5, issued: "2026-11-12T07:15:00Z" }) });
    i.at("2026-11-12T07:20:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 5 });
    expect(i.chain().resetSerial).toBe(0);
    return { f, i, hN };
  }

  it("never takes an install back to a reset head it already went past, when the old head is served again", async () => {
    const { f, i, hN } = await pastN();
    f.serve({ delegation: d2Of(f, hN), head: hN, at: { [N]: hN } });
    i.at("2026-11-12T12:30:00Z");
    const r = await i.fetch();
    expect(r.outcome).toBe("failed");
    // The delegation itself is taken; only the step back to head N is refused.
    expect(r.signals).toEqual([{ code: "ADVISORIES_REJECTED", kind: "head", check: "seq_not_increasing" }]);
    expect(i.headSeq()).toBe(N + 5);
    expect(i.chain().last.seq).toBe(N + 5);
  });

  it("an install already past the reset head goes on to the newest head a day later", async () => {
    const { f, i, hN } = await pastN();
    f.serve({
      delegation: d2Of(f, hN),
      head: f.signed({ seq: N + 35, issued: "2026-11-13T06:00:00Z", serial: 2 }),
      at: { [N]: hN },
    });
    i.at("2026-11-13T06:05:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 35 });
    expect(i.chain()).toMatchObject({ last: { seq: N + 35 }, resetSerial: 2 });
  });

  it("a fresh install whose first fetch takes an old head beside the reset still applies the reset later", async () => {
    const f = feedServer();
    const hN = f.signed({ seq: N, issued: N_ISSUED, serial: 2 });
    const d2 = d2Of(f, hN);
    f.serve({ delegation: d2, head: f.signed({ seq: 99, issued: HEAD_99_ISSUED }) });
    const i = install(f.served);
    i.at(SIX_DAYS_ON);
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: 99 });
    expect(i.chain().resetSerial).toBe(0);
    f.serve({
      delegation: d2,
      head: f.signed({ seq: N + 40, issued: "2026-11-12T17:50:00Z", serial: 2 }),
      at: { [N]: hN },
    });
    i.at("2026-11-12T18:10:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 40 });
  });

  it("refuses a reset whose head/<seq> serves a signed head of another seq with the digest the reset names", async () => {
    const { f, i } = await holding99();
    const other = f.signed({ seq: N + 1, issued: "2026-11-12T16:00:00Z", serial: 2 });
    f.serve({
      delegation: f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", {
        reset: { seq: N, head_sha256: other.sha256 },
      }),
      head: f.signed({ seq: N + 2, issued: "2026-11-12T17:30:00Z", serial: 2 }),
      at: { [N]: other },
    });
    expect((await i.fetch()).outcome).toBe("failed");
    expect(i.files.has(OBJECTS.resetHead(2))).toBe(false);
    expect(i.chain()).toMatchObject({ last: { seq: 99 }, resetSerial: 0 });
  });

  it("refuses a reset head issued before the head the install holds", async () => {
    const { f, i } = await holding99();
    const early = f.signed({ seq: N, issued: "2026-11-06T10:00:00Z", serial: 2 });
    f.serve({
      delegation: d2Of(f, early),
      head: f.signed({ seq: N + 1, issued: "2026-11-12T17:30:00Z", prev: early.sha256, serial: 2 }),
      at: { [N]: early },
    });
    const r = await i.fetch();
    expect(r.outcome).toBe("failed");
    expect(r.signals).toContainEqual(
      expect.objectContaining({ code: "ADVISORIES_REJECTED", check: "issued_regressed" }),
    );
    expect(i.headSeq()).toBe(99);
    expect(i.files.has(OBJECTS.resetHead(2))).toBe(false);
  });

  it("a reset head issued before the held head is spent, and the next head inside the bound is taken without it", async () => {
    const { f, i } = await holding99();
    const early = f.signed({ seq: 100, issued: "2026-11-06T10:00:00Z", serial: 2 });
    f.serve({
      delegation: f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", {
        reset: { seq: 100, head_sha256: early.sha256 },
      }),
      head: f.signed({ seq: 101, issued: "2026-11-12T17:30:00Z", serial: 2 }),
      at: { 100: early },
    });
    const r = await i.fetch();
    expect(r).toMatchObject({ outcome: "written", seq: 101 });
    expect(r.signals).toContainEqual(expect.objectContaining({ check: "issued_regressed" }));
    expect(i.chain()).toMatchObject({ last: { seq: 101, from: "head" }, resetSerial: 2 });
    expect(i.files.has(OBJECTS.resetHead(2))).toBe(false);
  });

  it("the reset head's signers carry the chain: a later delegation that drops one of them takes the chain with it", async () => {
    const { f, i } = await holding99();
    const hN = f.signed({ seq: N, issued: N_ISSUED, serial: 2 });
    f.serve({ delegation: d2Of(f, hN), head: hN, at: { [N]: hN } });
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N });
    expect([...i.chain().last.signers].sort()).toEqual([t.feed.a.kid, t.feed.b.kid].sort());
    const d3 = f.delegation(3, "2026-11-12T19:00:00Z", "2026-12-12T19:00:00Z", { keys: [t.feed.b.kid, t.feed.c.kid] });
    const next = f.signed({ seq: N + 1, issued: "2026-11-12T19:10:00Z", prev: hN.sha256, serial: 3 }, [
      t.feed.b,
      t.feed.c,
    ]);
    f.serve({ delegation: d3, head: next });
    i.at("2026-11-12T19:15:00Z");
    const r = await i.fetch();
    expect(r.signals[0]).toEqual({ code: "ADVISORIES_FEED_KEY_DISTRUSTED", keys: 1 });
    // The fixture's snapshot was signed with the dropped key too, so this fetch stops there; the chain is not kept.
    expect(r.outcome).toBe("failed");
  });
});

describe("a fetch that finds an expired head unchanged", () => {
  it("is not a failure either: failing_since and last_error stay empty", async () => {
    const { i } = await holding99();
    expect((await i.fetch()).outcome).toBe("unchanged");
    expect(i.status()).toMatchObject({ failing_since: null, last_error: null, failed: [] });
  });
});

/** The scanner's store reading what the fetch function wrote, as the scheduled scan does. */
const scan = (
  files: Map<string, Buffer>,
  now: string,
  chain: ChainState | null,
  held: { delegation: VerifiedDelegation | null; feedSeq: number } | null = null,
) =>
  loadKnowledge({
    objects: memoryObjects(files),
    baseline: null,
    baselineFiles: null,
    root: t.state,
    inventory: ["purl:pkg:npm/a"],
    now: new Date(now),
    guard: emptyGuard(),
    chain,
    held: held === null ? null : { ...held, snapshotSerial: 5 },
  });

/** A new install's scanner: its chain is the release's built-in baseline, far behind the feed, signed days before. */
const RELEASE_BASELINE = baselineChain(
  { anchor_seq: 1, anchor_sha256: sha("anchor 1"), serial: 1 },
  Date.parse("2026-11-06T17:00:00Z"),
);

describe("a new install after a reset", () => {
  const N_ISSUED = "2026-11-12T06:00:00Z";
  const d2Of = (f: ReturnType<typeof feedServer>, hN: { sha256: string }) =>
    f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", { reset: { seq: N, head_sha256: hN.sha256 } });

  /** A fresh install whose first fetch lands 40 heads past the reset head. */
  async function freshPastN(serveN: boolean) {
    const f = feedServer();
    const hN = f.signed({ seq: N, issued: N_ISSUED, serial: 2 });
    const d2 = d2Of(f, hN);
    f.serve({
      delegation: d2,
      head: f.signed({ seq: N + 40, issued: "2026-11-12T17:50:00Z", serial: 2 }),
      ...(serveN ? { at: { [N]: hN } } : {}),
    });
    const i = install(f.served);
    i.at(SIX_DAYS_ON);
    const r = await i.fetch();
    return { f, i, hN, d2, r };
  }

  it("keeps the reset head its first fetch spends, before the head and the chain, and its scanner follows", async () => {
    const { f, i, hN, d2, r } = await freshPastN(true);
    expect(r).toMatchObject({ outcome: "written", seq: N + 40 });
    expect(r.signals).toEqual([]);
    expect(i.chain()).toMatchObject({ last: { seq: N + 40 }, resetSerial: 2 });
    expect(i.files.get(OBJECTS.resetHead(2))?.equals(hN.bytes)).toBe(true);
    const kept = i.writes.indexOf(OBJECTS.resetHead(2));
    expect(kept).toBeGreaterThanOrEqual(0);
    expect(kept).toBeLessThan(i.writes.lastIndexOf(OBJECTS.head));
    expect(kept).toBeLessThan(i.writes.lastIndexOf(CHAIN_KEY));

    const k = await scan(i.files, "2026-11-12T18:05:00Z", RELEASE_BASELINE);
    expect(k.fallback).toBe(null);
    expect(k.watermark).toMatchObject({ source: "feed", feed_seq: N + 40 });
    expect(k.chain).toMatchObject({ last: { seq: N + 40 }, resetSerial: 2 });
    expect(k.view.size).toBe(1);

    f.serve({ delegation: d2, head: f.signed({ seq: N + 136, issued: "2026-11-13T17:50:00Z", serial: 2 }) });
    i.at("2026-11-13T18:00:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 136 });
    const next = await scan(i.files, "2026-11-13T18:05:00Z", k.chain, { delegation: k.delegation, feedSeq: N + 40 });
    expect(next.fallback).toBe(null);
    expect(next.watermark).toMatchObject({ source: "feed", feed_seq: N + 136 });
  });

  it("after a key leaves the delegation, keeps the new reset head, and a re-baselined scanner follows", async () => {
    const { f, i } = await freshPastN(true);
    const k = await scan(i.files, "2026-11-12T18:05:00Z", RELEASE_BASELINE);
    // The new keys' line: a snapshot, a reset head and the newest head, none signed by the key that left.
    const keys = [t.feed.b, t.feed.c];
    const snapshot = f.manifest(6, "2026-11-13T01:00:00Z", keys);
    const M = N + 300;
    const hM = f.signed({ seq: M, issued: "2026-11-13T06:00:00Z", serial: 3, snapshot }, keys);
    const d3 = f.delegation(3, "2026-11-13T12:00:00Z", "2026-12-13T12:00:00Z", {
      keys: [t.feed.b.kid, t.feed.c.kid],
      reset: { seq: M, head_sha256: hM.sha256 },
    });
    f.serve({
      delegation: d3,
      head: f.signed({ seq: M + 40, issued: "2026-11-13T17:50:00Z", serial: 3, snapshot }, keys),
      at: { [M]: hM },
    });
    i.at("2026-11-13T18:00:00Z");
    const r = await i.fetch();
    expect(r).toMatchObject({ outcome: "written", seq: M + 40 });
    expect(r.signals[0]).toEqual({ code: "ADVISORIES_FEED_KEY_DISTRUSTED", keys: 1 });
    expect(i.chain()).toMatchObject({ last: { seq: M + 40 }, resetSerial: 3 });
    expect(i.files.get(OBJECTS.resetHead(3))?.equals(hM.bytes)).toBe(true);

    // The scanner's chain, taken back to its release baseline by the key that left, as its store does.
    const rebased = { ...RELEASE_BASELINE, resetSerial: 2, lastIssued: "2026-11-12T17:50:00Z" };
    const next = await scan(i.files, "2026-11-13T18:05:00Z", rebased, { delegation: k.delegation, feedSeq: N + 40 });
    expect(next.fallback).toBe(null);
    expect(next.watermark).toMatchObject({ source: "feed", feed_seq: M + 40 });
    expect(next.chain).toMatchObject({ last: { seq: M + 40 }, resetSerial: 3 });
  });

  it("a withheld reset head does not hold the fetch back; the reset stays open and its head is kept once served", async () => {
    const { f, i, hN, r } = await freshPastN(false);
    expect(r).toMatchObject({ outcome: "written", seq: N + 40 });
    expect(r.signals).toEqual([{ code: "ADVISORIES_REJECTED", kind: "head", check: "empty" }]);
    expect(i.chain()).toMatchObject({ last: { seq: N + 40 }, resetSerial: 0 });
    expect(i.files.has(OBJECTS.resetHead(2))).toBe(false);
    // The scanner is never handed a head nobody verified: it stays on its baseline.
    expect((await scan(i.files, "2026-11-12T18:05:00Z", RELEASE_BASELINE)).fallback).toEqual({
      kind: "head",
      check: "seq_jump",
    });

    f.served.set(`head/${N}`, hN.bytes);
    i.at("2026-11-12T18:10:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "unchanged", seq: N + 40 });
    expect(i.files.get(OBJECTS.resetHead(2))?.equals(hN.bytes)).toBe(true);
    expect(i.chain()).toMatchObject({ last: { seq: N + 40 }, resetSerial: 2 });
    expect((await scan(i.files, "2026-11-12T18:15:00Z", RELEASE_BASELINE)).watermark?.feed_seq).toBe(N + 40);
    // Spent and kept: later fetches do not read the reset head again.
    i.at("2026-11-12T18:20:00Z");
    await i.fetch();
    expect(i.urls.at(-1)).not.toContain(`head/${N}`);
  });

  it("never keeps a reset head one of whose two signatures is by a key outside the delegation", async () => {
    const f = feedServer();
    const forged = f.signed({ seq: N, issued: N_ISSUED, serial: 2 }, [t.feed.b, t.feed.c]);
    f.serve({
      delegation: d2Of(f, forged),
      head: f.signed({ seq: N + 40, issued: "2026-11-12T17:50:00Z", serial: 2 }),
      at: { [N]: forged },
    });
    const i = install(f.served);
    i.at(SIX_DAYS_ON);
    const r = await i.fetch();
    expect(r).toMatchObject({ outcome: "written", seq: N + 40 });
    expect(r.signals).toContainEqual(expect.objectContaining({ code: "ADVISORIES_REJECTED", kind: "head" }));
    expect(i.files.has(OBJECTS.resetHead(2))).toBe(false);
    expect(i.chain().resetSerial).toBe(0);
  });
});

describe("an install past the reset head when the reset arrives", () => {
  it("does not spend the reset while its head is withheld or is another head, and keeps it once served", async () => {
    const f = feedServer();
    const d1 = f.delegation(1, "2026-11-03T07:23:23Z", "2026-12-03T07:23:23Z");
    const hN = f.signed({ seq: N, issued: "2026-11-12T06:00:00Z" });
    f.serve({ delegation: d1, head: f.signed({ seq: N + 5, issued: "2026-11-12T07:15:00Z" }) });
    const i = install(f.served);
    i.at("2026-11-12T07:20:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 5 });
    const d2 = f.delegation(2, "2026-11-12T12:00:00Z", "2026-12-12T12:00:00Z", {
      reset: { seq: N, head_sha256: hN.sha256 },
    });
    const newest = f.signed({ seq: N + 35, issued: "2026-11-13T06:00:00Z", serial: 2 });
    // Withheld, then a signed head of that seq with another digest: the fetch goes on, the reset stays open.
    const other = f.signed({ seq: N, issued: "2026-11-12T06:01:00Z" });
    for (const at of [undefined, { [N]: other }]) {
      f.serve({ delegation: d2, head: newest, ...(at === undefined ? {} : { at }) });
      i.at("2026-11-13T06:05:00Z");
      const r = await i.fetch();
      expect(r.signals).toEqual([
        { code: "ADVISORIES_REJECTED", kind: "head", check: at === undefined ? "empty" : "digest" },
      ]);
      expect(i.headSeq()).toBe(N + 35);
      expect(i.chain()).toMatchObject({ last: { seq: N + 35 }, resetSerial: 0 });
      expect(i.files.has(OBJECTS.resetHead(2))).toBe(false);
    }
    f.serve({ delegation: d2, head: newest, at: { [N]: hN } });
    i.at("2026-11-13T06:10:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "unchanged", seq: N + 35 });
    expect(i.files.get(OBJECTS.resetHead(2))?.equals(hN.bytes)).toBe(true);
    expect(i.chain()).toMatchObject({ last: { seq: N + 35 }, resetSerial: 2 });
  });
});

describe("a first head replayed long after it was signed", () => {
  it("anchors at the head's issue time, so the honest feed far ahead is taken by the fetch and the scanner", async () => {
    const f = feedServer();
    const d1 = f.delegation(1, "2026-11-03T07:23:23Z", "2026-12-03T07:23:23Z");
    f.serve({ delegation: d1, head: f.signed({ seq: N, issued: "2026-11-12T06:00:00Z" }) });
    const i = install(f.served);
    i.at("2026-11-13T06:00:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N });
    expect(i.chain().last.at).toBe(Date.parse("2026-11-12T06:00:00Z"));
    const k = await scan(i.files, "2026-11-13T06:01:00Z", null);
    expect(k.chain?.last.at).toBe(Date.parse("2026-11-12T06:00:00Z"));

    f.serve({ delegation: d1, head: f.signed({ seq: N + 97, issued: "2026-11-13T06:10:00Z" }) });
    i.at("2026-11-13T06:15:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 97 });
    const k2 = await scan(i.files, "2026-11-13T06:15:00Z", k.chain, { delegation: k.delegation, feedSeq: N });
    expect(k2.watermark?.feed_seq).toBe(N + 97);

    f.serve({ delegation: d1, head: f.signed({ seq: N + 193, issued: "2026-11-14T06:10:00Z" }) });
    i.at("2026-11-14T06:15:00Z");
    expect(await i.fetch()).toMatchObject({ outcome: "written", seq: N + 193 });
    const k3 = await scan(i.files, "2026-11-14T06:15:00Z", k2.chain, { delegation: k2.delegation, feedSeq: N + 97 });
    expect(k3.watermark?.feed_seq).toBe(N + 193);
  });
});
