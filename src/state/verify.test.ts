import { describe, expect, it } from "vitest";
import { GENESIS_CHAIN_HASH, stateKeys } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import { BUCKET, fakeBucket, INSTANCE, manifestFor, RUN_A, RUN_B, RUN_C, silentLog } from "./__fixtures__/fakes.js";
import { linkChain, reportHash } from "./chain.js";
import { StateStore } from "./s3.js";
import { chainWalkOutcome, chainWalkSentence, walkChain } from "./verify.js";

// SECURITY.md property 11 — an edited history is detectable — is only true if something recomputes the chain. These
// hold the walk to what it may claim: a verdict over the links it actually read, genesis asserted only when it reached
// the oldest run in the bucket, and a hole reported as a hole rather than linked across.

const RUNS: RunId[] = [RUN_A, RUN_B, RUN_C];

// Three chained runs, oldest first, each manifest's prev_chain_hash the previous one's chain_hash.
async function chained(store: StateStore, runs: readonly RunId[] = RUNS) {
  let prev: string | null = null;
  for (const run of runs) {
    const report = reportHash([]);
    const link = linkChain(prev as never, report, run);
    await store.putManifest(
      manifestFor(run, {
        prev_chain_hash: link.prev_chain_hash,
        report_hash: report,
        baseline_run_id: null,
        baseline_status: "NONE",
      }),
    );
    prev = link.chain_hash;
  }
}

function harness() {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  return { bucket, store, walk: async (max = 0) => walkChain(store, await store.listRuns(), { max }) };
}

describe("the run chain, recomputed (K11)", () => {
  it("verifies three chained runs and asserts genesis when it reached the oldest", async () => {
    const h = harness();
    await chained(h.store);
    const walk = await h.walk();
    expect(walk.verdict).toEqual({ ok: true, length: 3 });
    expect(walk.from_genesis).toBe(true);
    expect(walk.links.map((l) => l.run_id)).toEqual(RUNS);
    expect(walk.links[0]?.prev_chain_hash).toBe(GENESIS_CHAIN_HASH);
    expect(chainWalkSentence(walk)).toContain("verifies from the first run in this bucket");
  });

  it("catches a link that names the wrong predecessor", async () => {
    const h = harness();
    await chained(h.store);
    const report = reportHash([]);
    // RUN_C rewritten to hang off genesis: its own hash still recomputes, so only the link to RUN_B catches it. The
    // store writes a run object once, so the rewrite is set in the bucket directly, as a writer outside it would.
    h.bucket.putJson(
      stateKeys.manifest(INSTANCE, RUN_C),
      manifestFor(RUN_C, {
        prev_chain_hash: GENESIS_CHAIN_HASH,
        report_hash: report,
        baseline_run_id: null,
        baseline_status: "NONE",
      }),
    );
    const walk = await h.walk();
    expect(walk.verdict).toEqual({ ok: false, run_id: RUN_C, reason: "prev_link" });
    expect(chainWalkSentence(walk)).toContain(`${RUN_C} breaks it (prev_link)`);
  });

  it("does not claim genesis, or more links than it read, when the window is bounded", async () => {
    const h = harness();
    await chained(h.store);
    const walk = await h.walk(2);
    expect(walk.verdict.ok).toBe(true);
    expect(walk.links.map((l) => l.run_id)).toEqual([RUN_B, RUN_C]);
    expect(walk.from_genesis).toBe(false);
    expect(chainWalkSentence(walk)).toContain("over the newest 2 runs");
    expect(chainWalkSentence(walk)).not.toContain("first run");
  });

  // A deleted or hidden manifest is exactly what a delete marker leaves behind. Joining the links either side of it
  // would report a break that is not one, or — worse — verify across a gap and call the history whole.
  it("stops at an unreadable manifest and names it, rather than linking across the hole", async () => {
    const h = harness();
    await chained(h.store);
    // The listing still names the run; the object itself does not parse, which is what a restored or rewritten
    // object looks like from here.
    h.bucket.objects.set(stateKeys.manifest(INSTANCE, RUN_B), new Uint8Array(Buffer.from("{", "utf8")));
    const walk = await h.walk();
    expect(walk.unreadable).toEqual([RUN_B]);
    expect(walk.links.map((l) => l.run_id)).toEqual([RUN_C]);
    expect(walk.from_genesis).toBe(false);
    expect(walk.verdict.ok).toBe(true);
    expect(chainWalkSentence(walk)).toContain("would not read");
  });

  it("says there is nothing to verify rather than passing an empty bucket", async () => {
    const h = harness();
    const walk = await h.walk();
    expect(walk.links).toEqual([]);
    expect(walk.listed).toBe(0);
    expect(walk.from_genesis).toBe(false);
    expect(chainWalkOutcome(walk)).toBe("empty");
    expect(chainWalkSentence(walk)).toContain("no readable manifest");
  });

  // A delete marker hides the manifest and leaves the run's other keys behind, so the listing still names the run
  // but does not name its manifest. Filtering those out made the walk join the two neighbours either side of the
  // hole, report `prev_link` against the INNOCENT following run, and still claim it reached genesis.
  it("treats a listed run whose manifest is not listed as a hole, never as a non-event", async () => {
    const h = harness();
    await chained(h.store);
    // The run's other key survives — a delete marker hides one object, not the prefix — so the listing still names
    // RUN_B and does not name its manifest.
    h.bucket.objects.set(stateKeys.post(INSTANCE, RUN_B), new Uint8Array(Buffer.from("{}", "utf8")));
    h.bucket.objects.delete(stateKeys.manifest(INSTANCE, RUN_B));
    const listing = await h.store.listRuns();
    expect(listing.find((r) => r.run_id === RUN_B)?.manifest).toBe(false);
    const walk = await walkChain(h.store, listing, { max: 0 });
    expect(walk.unreadable).toEqual([RUN_B]);
    expect(walk.links.map((l) => l.run_id)).toEqual([RUN_C]);
    expect(walk.verdict.ok).toBe(true);
    expect(walk.from_genesis).toBe(false);
    expect(walk.listed).toBe(3);
    expect(chainWalkOutcome(walk)).toBe("hole");
    expect(chainWalkSentence(walk)).toContain("would not read");
  });

  // Zero links is what a bucket of perfectly readable manifests produces when the NEWEST one will not read: the walk
  // breaks at the first hole and never reaches the ones behind it. "This bucket holds no readable manifest" over a
  // bucket of three is the first sentence a 3am reader meets, and `warden verify` contradicted it two lines later.
  it("does not report total loss when only the newest manifest would not read", async () => {
    const h = harness();
    await chained(h.store);
    h.bucket.objects.set(stateKeys.manifest(INSTANCE, RUN_C), new Uint8Array(Buffer.from("{", "utf8")));
    const walk = await h.walk();
    expect(walk.links).toEqual([]);
    expect(walk.unreadable).toEqual([RUN_C]);
    expect(walk.listed).toBe(3);
    expect(chainWalkOutcome(walk)).toBe("hole");
    const sentence = chainWalkSentence(walk);
    expect(sentence).toContain(`the newest manifest, ${RUN_C}, would not read`);
    expect(sentence).toContain("3 runs are listed");
    expect(sentence).not.toContain("no readable manifest");
  });

  // `persistRun` writes manifest.json before post.json and the post record fails on its own, so a run with a manifest
  // and nothing else is an ordinary outcome. One delete marker then takes its ONLY object out of the listing and the
  // run is not in `listRuns()` at all — so the walk cannot call it unreadable, and at the newest position what is
  // left chains perfectly and must not be reported `verified` over a history with its newest run cut off. The ledger
  // is the append-only record that still names it: its CWL record is written after the manifest and is not an object
  // to delete-marker.
  it("reports a run the ledger records and the listing does not name at all", async () => {
    const h = harness();
    await chained(h.store);
    // RUN_C as persistRun leaves it when the post-record write failed: a manifest and nothing else. Then the manifest
    // is delete-markered, which removes the run from ListObjectsV2 entirely.
    h.bucket.objects.delete(stateKeys.manifest(INSTANCE, RUN_C));
    const listing = await h.store.listRuns();
    expect(listing.map((r) => r.run_id)).toEqual([RUN_B, RUN_A]);

    // Without the anchor the walk has nothing to notice with, and reports a clean history over a truncated one.
    const blind = await walkChain(h.store, listing, { max: 0 });
    expect(blind.missing).toEqual([]);
    expect(chainWalkOutcome(blind)).toBe("verified");

    const walk = await walkChain(h.store, listing, { max: 0, newest_recorded: RUN_C });
    expect(walk.missing).toEqual([RUN_C]);
    expect(walk.unreadable).toEqual([]);
    expect(walk.verdict.ok).toBe(true);
    expect(chainWalkOutcome(walk)).toBe("hole");
    const sentence = chainWalkSentence(walk);
    expect(sentence).toContain(`The ledger records run ${RUN_C}`);
    expect(sentence).toContain("does not list at all");
  });

  // The ordinary window between step 10's manifest write and its ledger write leaves the head one run behind the
  // listing. Calling that a hole would file a CRITICAL against every run whose ledger write failed, so only a record
  // NEWER than the newest listed run counts.
  it("never invents a hole from a ledger head that is behind the listing", async () => {
    const h = harness();
    await chained(h.store);
    for (const anchor of RUNS) {
      const walk = await walkChain(h.store, await h.store.listRuns(), { max: 0, newest_recorded: anchor });
      expect(walk.missing, anchor).toEqual([]);
      expect(chainWalkOutcome(walk), anchor).toBe("verified");
    }
  });

  // `listRuns()` takes a run's identity from its KEY; `getManifest()` validates the payload alone, and the schema
  // recomputes `chain_hash` over the payload's OWN run id. So a manifest copied under another run's key parses,
  // self-verifies and must not be appended as though it were that run's — a valid object in the wrong place.
  // `putManifest` derives the key from `manifest.run_id`, so Warden can never write one: a mismatch is always
  // something else's doing.
  it("refuses a manifest whose payload names a run other than the key it was read from", async () => {
    const h = harness();
    await chained(h.store);
    // RUN_B's manifest, byte for byte, moved onto RUN_C's key.
    const moved = h.bucket.objects.get(stateKeys.manifest(INSTANCE, RUN_B));
    expect(moved, "RUN_B has a manifest to move").toBeDefined();
    h.bucket.objects.set(stateKeys.manifest(INSTANCE, RUN_C), moved as Uint8Array);

    const walk = await h.walk();
    expect(walk.verdict).toEqual({ ok: false, run_id: RUN_C, reason: "key_identity" });
    expect(chainWalkOutcome(walk)).toBe("break");
    // Nothing below it is claimed either: the walk stopped at the object it could not trust.
    expect(walk.links).toEqual([]);
    expect(walk.from_genesis).toBe(false);
    expect(chainWalkSentence(walk)).toContain("names a different run");
  });

  // The same defect where it was silent rather than mis-attributed. Above, the moved manifest duplicated a run id in
  // the window and `order` caught it — at the innocent run, for the wrong reason. Put it under a key that duplicates
  // nothing and the recomputation is flawless: every link hashes, every link names its predecessor, the ids ascend.
  // The walk verified a history whose newest key holds another run's manifest.
  it("refuses it even when the recomputed chain is flawless", async () => {
    const h = harness();
    await chained(h.store);
    const newerKey: RunId = "01J9Q8AAAAAAAAAAAAAAAAAAAA";
    expect(newerKey > RUN_C).toBe(true);
    const moved = h.bucket.objects.get(stateKeys.manifest(INSTANCE, RUN_C));
    h.bucket.objects.delete(stateKeys.manifest(INSTANCE, RUN_C));
    h.bucket.objects.set(stateKeys.manifest(INSTANCE, newerKey), moved as Uint8Array);

    const walk = await h.walk();
    expect(walk.verdict).toEqual({ ok: false, run_id: newerKey, reason: "key_identity" });
    expect(chainWalkOutcome(walk)).toBe("break");
  });

  it("calls a verified walk verified and a broken one broken, so every surface says one word", async () => {
    const h = harness();
    await chained(h.store);
    expect(chainWalkOutcome(await h.walk())).toBe("verified");
    h.bucket.putJson(
      stateKeys.manifest(INSTANCE, RUN_C),
      manifestFor(RUN_C, {
        prev_chain_hash: GENESIS_CHAIN_HASH,
        report_hash: reportHash([]),
        baseline_run_id: null,
        baseline_status: "NONE",
      }),
    );
    expect(chainWalkOutcome(await h.walk())).toBe("break");
  });
});

// A run that wrote its manifest and stopped before the ledger recorded it leaves a fork: the run after it chained
// from the ledger head, past it. That successor names it in `set_aside`, and the walk steps over it on that word —
// and only on that word, so the same fork with no declaration is still the break it always was.
describe("a run set aside by the run after it", () => {
  async function forked(store: StateStore, declared: boolean) {
    const report = reportHash([]);
    const a = linkChain(null as never, report, RUN_A);
    const stub = { report_hash: report, baseline_run_id: null, baseline_status: "NONE" as const };
    await store.putManifest(manifestFor(RUN_A, { ...stub, prev_chain_hash: a.prev_chain_hash }));
    // RUN_B: chained from RUN_A, then stopped before its ledger record.
    await store.putManifest(manifestFor(RUN_B, { ...stub, prev_chain_hash: a.chain_hash }));
    // RUN_C: chained from the ledger head, which is still RUN_A.
    await store.putManifest(
      manifestFor(RUN_C, { ...stub, prev_chain_hash: a.chain_hash, ...(declared ? { set_aside: [RUN_B] } : {}) }),
    );
  }

  it("is stepped over and counted, and the chain verifies to genesis", async () => {
    const h = harness();
    await forked(h.store, true);
    const walk = await h.walk();
    expect(walk.verdict).toEqual({ ok: true, length: 2 });
    expect(walk.links.map((l) => l.run_id)).toEqual([RUN_A, RUN_C]);
    expect(walk.set_aside).toEqual([RUN_B]);
    expect(walk.from_genesis).toBe(true);
    expect(chainWalkOutcome(walk)).toBe("verified");
    expect(chainWalkSentence(walk)).toContain("1 run that stopped before the ledger recorded it was stepped over");
  });

  it("is a break when nobody declared it", async () => {
    const h = harness();
    await forked(h.store, false);
    const walk = await h.walk();
    expect(walk.verdict).toEqual({ ok: false, run_id: RUN_C, reason: "prev_link" });
    expect(walk.set_aside).toEqual([]);
  });
});
