import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { ROOT2_RELEASE, ROOT2_ROOT, testRoots } from "../release/__fixtures__/release.js";
import { rootText } from "../release/__fixtures__/roots.js";
import { signer, type TestSigner } from "../release/__fixtures__/sshsig/sign.js";
import { INDEX_NAMESPACE } from "../release/index.js";
import { ROOT_APPLICATION, ROOT_NAMESPACE } from "../release/root.js";
import { RELEASE_NAMESPACE, verifyRelease } from "../release/verify.js";
import { recordingAws } from "../setup/__fixtures__/verified.js";
import { stockIndexOffer, stockObjects } from "../setup/stock.js";
import {
  A,
  B,
  BUILT_IN,
  Bucket,
  DAY,
  enc,
  hex,
  indexText,
  R1_ROOT,
  type Rel,
  ROOT2,
  release,
  stock,
  T0,
} from "./__fixtures__/stocked.js";
import { checkStocked, type LoadInput, loadRelease, stockKey } from "./release-load.js";

// Release loading: from `release_sha256` alone, through the stocked manifest, the gate finds release.txt, release.json,
// their signatures, the root files and the index files, each by its content address and each hashed on read; verifies
// the root chain from the root built into its own code, the release, and the caller's index chain on top of the newest
// index it stored; and stores each newer index write-once. Below threshold, revoked, below `minimum`, an older index, a
// candidate without AllowCandidate and an expired index (when freshness is asked) are each refused by their own code.

const input = (r: Rel, chain: string[], over: Partial<LoadInput> = {}): LoadInput => ({
  release_sha256: r.sha,
  index_chain: chain,
  builtInRoot: BUILT_IN,
  allowTestRoots: true,
  now: null,
  allowCandidate: false,
  ...over,
});

describe("loading a release from its hash", () => {
  it("finds release, signatures, roots and index through the load manifest, and stores the index write-once", async () => {
    const bucket = new Bucket();
    const r = release();
    const chain = stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
    const got = await loadRelease(bucket, input(r, chain));
    expect(got).toMatchObject({ ok: true });
    if (!got.ok) return;
    expect(got.release.release_sha256).toBe(r.sha);
    expect(got.release.counted).toHaveLength(2);
    expect(got.index.serial).toBe(1);
    expect(got.entry).toMatchObject({ name: "v1.4.2", seq: 15, channel: "stable" });
    expect(got.stored).toEqual([1]);
    // The signatures are stored first, so the index key is written last.
    expect(bucket.puts).toEqual(["index/00000001.sigs", "index/00000001.txt"]);
    // A second load finds the stored index and writes nothing.
    const again = await loadRelease(bucket, input(r, []));
    expect(again).toMatchObject({ ok: true, stored: [] });
    expect(bucket.puts).toHaveLength(2);
  });

  it("refuses below the release threshold, and an object that does not hash to its name", async () => {
    const one = new Bucket();
    const r = release();
    const chain = stock(one, r, [indexText({ serial: 1, releases: [r] })], { releaseSigners: [A as TestSigner] });
    expect(await loadRelease(one, input(r, chain))).toMatchObject({ ok: false, code: "GATE_RELEASE_UNSIGNED" });

    const swapped = new Bucket();
    const c2 = stock(swapped, r, [indexText({ serial: 1, releases: [r] })]);
    swapped.objects.set(`sha256/${hex(r.json)}`, enc("{}"));
    const got = await loadRelease(swapped, input(r, c2));
    expect(got).toMatchObject({ ok: false, code: "GATE_RELEASE_UNSIGNED" });
    if (!got.ok) expect(got.detail).toContain(hex(r.json));
  });

  it("loads a release signed with an earlier file set, so an adoption or a rollback reaches it", async () => {
    const bucket = new Bucket();
    const r = release({ earlierFiles: "selftest-before-skill" });
    const got = await loadRelease(bucket, input(r, stock(bucket, r, [indexText({ serial: 1, releases: [r] })])));
    expect(got).toMatchObject({ ok: true });
    expect(got.ok && got.release.text.files.map((f) => f.name)).toContain("wardensec-selftest.yaml");
    expect(got.ok && got.release.text.files.map((f) => f.name)).not.toContain("wardensec-ecs.yaml");
  });

  it("refuses a release with no load manifest, no release.json line, or no release.txt", async () => {
    const r = release();
    expect(await loadRelease(new Bucket(), input(r, []))).toMatchObject({ ok: false, code: "GATE_RELEASE_UNSIGNED" });
    const noJson = new Bucket();
    const chain = stock(noJson, r, [indexText({ serial: 1, releases: [r] })], { omit: "json" });
    expect(await loadRelease(noJson, input(r, chain))).toMatchObject({ ok: false, code: "GATE_RELEASE_UNSIGNED" });
    const noText = new Bucket();
    const c3 = stock(noText, r, [indexText({ serial: 1, releases: [r] })]);
    noText.objects.delete(`sha256/${r.sha}`);
    expect(await loadRelease(noText, input(r, c3))).toMatchObject({ ok: false, code: "GATE_RELEASE_UNSIGNED" });
  });

  it("refuses a load manifest line outside its grammar", async () => {
    const bucket = new Bucket();
    const r = release();
    const chain = stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
    const text = new TextDecoder().decode(bucket.objects.get(stockKey(r.sha)));
    bucket.objects.set(stockKey(r.sha), enc(`${text}curl http://example.test\n`));
    expect(await loadRelease(bucket, input(r, chain))).toMatchObject({ ok: false, code: "GATE_RELEASE_UNSIGNED" });
  });

  it("refuses a release the verified index does not name", async () => {
    const bucket = new Bucket();
    const r = release();
    const other = release({ seq: 14, name: "v1.4.1" });
    const chain = stock(bucket, r, [indexText({ serial: 1, releases: [other] })]);
    expect(await loadRelease(bucket, input(r, chain))).toMatchObject({ ok: false, code: "GATE_RELEASE_UNSIGNED" });
  });

  it("refuses a revoked release and one below the index minimum, each by its code", async () => {
    const r = release();
    const revoked = new Bucket();
    const c1 = stock(revoked, r, [indexText({ serial: 1, releases: [r], revokes: ["v1.4.2"] })]);
    expect(await loadRelease(revoked, input(r, c1))).toMatchObject({ ok: false, code: "GATE_RELEASE_REVOKED" });
    const low = new Bucket();
    const c2 = stock(low, r, [indexText({ serial: 1, releases: [r], minimum: 16 })]);
    const got = await loadRelease(low, input(r, c2));
    expect(got).toMatchObject({ ok: false, code: "GATE_INDEX_ROLLBACK" });
    if (!got.ok) expect(got.detail).toBe("seq 15 below minimum 16");
  });

  it("refuses an index older than the one it stored", async () => {
    const bucket = new Bucket();
    const r = release();
    const i1 = indexText({ serial: 1, releases: [r] });
    const i2 = indexText({ serial: 2, prev: hex(i1), releases: [r] });
    const chain = stock(bucket, r, [i1, i2]);
    expect(await loadRelease(bucket, input(r, chain))).toMatchObject({ ok: true, stored: [1, 2] });
    expect(await loadRelease(bucket, input(r, [chain[0] as string]))).toMatchObject({
      ok: false,
      code: "GATE_INDEX_ROLLBACK",
    });
  });

  it("refuses a candidate unless AllowCandidate is set", async () => {
    const bucket = new Bucket();
    const r = release({ channel: "candidate", name: "v1.5.0-rc.1", seq: 16 });
    const chain = stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
    expect(await loadRelease(bucket, input(r, chain))).toMatchObject({ ok: false, code: "GATE_RELEASE_CANDIDATE" });
    expect(await loadRelease(bucket, input(r, chain, { allowCandidate: true }))).toMatchObject({ ok: true });
  });

  it("asks freshness only when the caller does: an expired index refuses a move, not a refresh", async () => {
    const bucket = new Bucket();
    const r = release();
    const chain = stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
    const later = T0 + 40 * DAY;
    expect(await loadRelease(bucket, input(r, chain, { now: later }))).toMatchObject({
      ok: false,
      code: "GATE_INDEX_EXPIRED",
    });
    expect(await loadRelease(bucket, input(r, chain, { now: null }))).toMatchObject({ ok: true });
  });

  it("before any stored index, holds a caller naming none to the loaded chain, and names a missing one", async () => {
    const bucket = new Bucket();
    const r = release();
    const chain = stock(bucket, r, [indexText({ serial: 4, prev: hex("3"), releases: [r] })]);
    expect(await loadRelease(bucket, input(r, []))).toMatchObject({ ok: true, stored: [4] });
    expect(bucket.objects.get("index/00000004.txt")).toEqual(bucket.objects.get(`sha256/${chain[0]}`));
    expect(await loadRelease(bucket, input(r, []))).toMatchObject({ ok: true, stored: [] });

    const bare = new Bucket();
    stock(bare, r, []);
    expect(await loadRelease(bare, input(r, []))).toEqual({
      ok: false,
      code: "GATE_INDEX_UNWITNESSED",
      detail:
        "index chain: no index was loaded with this release, and its load manifest is written once. Store a release this install has not loaded with the current launcher (`warden --root-sha256=<root-sha256> setup --to <release>`), which keeps its signed index beside it, then A03",
    });
    const unread = new Bucket();
    stock(unread, r, [indexText({ serial: 1, releases: [r] })]);
    for (const k of [...unread.objects.keys()]) {
      const b = unread.objects.get(k);
      if (b !== undefined && Buffer.from(b).toString("latin1").startsWith("wardensec-index 1"))
        unread.objects.delete(k);
    }
    expect(await loadRelease(unread, input(r, []))).toMatchObject({
      code: "GATE_INDEX_UNWITNESSED",
      detail: "index chain: the index loaded with this release could not be read as an index",
    });
  });

  it("before any stored index, follows the loaded indexes by serial to the newest verified one", async () => {
    const r14 = release({ seq: 14, name: "v1.4.1" });
    const r15 = release();
    const i1 = indexText({ serial: 1, releases: [r14] });
    const i2 = indexText({ serial: 2, prev: hex(i1), releases: [r14, r15] });
    const fresh = new Bucket();
    stock(fresh, r14, [i1]);
    stock(fresh, r15, [i2], { counter: 2 });
    const unsigned = fresh.content(indexText({ serial: 3, prev: hex(i2), releases: [r14, r15] }));
    fresh.objects.set(stockKey("f".repeat(64)), enc(`index 3 sha256:${unsigned}\njson sha256:${"0".repeat(64)}\n`));
    expect(await loadRelease(fresh, input(r15, []))).toMatchObject({ ok: true, stored: [1, 2] });
    expect((await loadRelease(fresh, input(r14, []))).ok).toBe(true);

    const after = new Bucket();
    stock(after, r14, [i1]);
    expect(await loadRelease(after, input(r14, []))).toMatchObject({ ok: true, stored: [1] });
    stock(after, r15, [i2], { counter: 2 });
    expect(await loadRelease(after, input(r15, []))).toMatchObject({ ok: true, stored: [2] });
  });

  it("refuses two different loaded texts at one serial, stored or not, and never calls it an absent release", async () => {
    const r14 = release({ seq: 14, name: "v1.4.1" });
    const r15 = release();
    const own14 = indexText({ serial: 1, releases: [r14] });
    const own15 = indexText({ serial: 1, releases: [r14, r15] });
    const holding = (where: Record<string, string>) =>
      `index chain: the release bucket holds two different index 1 texts (${[hex(own14), hex(own15)]
        .sort()
        .map((h) => `${h.slice(0, 12)} in ${where[h]}`)
        .join(
          "; ",
        )}); a signed index history has one text per serial, so the install service follows neither until the object holding the one outside it is removed`;
    const said = holding({ [hex(own14)]: stockKey(r14.sha), [hex(own15)]: stockKey(r15.sha) });
    const stocked = new Bucket();
    stock(stocked, r14, [own14]);
    stock(stocked, r15, [own15]);
    expect(await loadRelease(stocked, input(r15, []))).toEqual({
      ok: false,
      code: "GATE_INDEX_FORKED",
      detail: said,
    });
    expect([...stocked.objects.keys()].filter((k) => k.startsWith("index/"))).toEqual([]);

    const stored = new Bucket();
    stock(stored, r14, [own14]);
    expect((await loadRelease(stored, input(r14, []))).ok).toBe(true);
    stored.objects.delete(stockKey(r14.sha));
    stock(stored, r15, [own15]);
    const index1 = [...stored.objects.keys()].find((k) => /^index\/\d{8}\.txt$/.test(k)) ?? "";
    expect(await loadRelease(stored, input(r15, []))).toEqual({
      ok: false,
      code: "GATE_INDEX_FORKED",
      detail: holding({ [hex(own14)]: index1, [hex(own15)]: stockKey(r15.sha) }),
    });
  });

  it("refuses loaded indexes that do not form one chain", async () => {
    const r14 = release({ seq: 14, name: "v1.4.1" });
    const r15 = release();
    const i1 = indexText({ serial: 1, releases: [r14] });
    const forked = new Bucket();
    stock(forked, r14, [i1]);
    stock(forked, r15, [indexText({ serial: 2, prev: hex("another 1"), releases: [r14, r15] })], { counter: 2 });
    expect(await loadRelease(forked, input(r15, []))).toEqual({
      ok: false,
      code: "GATE_INDEX_FORKED",
      detail: `index chain: the release bucket's index 2 follows an index 1 (${hex("another 1").slice(0, 12)}) other than the one it holds (${hex(i1).slice(0, 12)}); its indexes do not form one chain`,
    });
    const gap = new Bucket();
    stock(gap, r14, [i1]);
    stock(gap, r15, [indexText({ serial: 3, prev: hex("2"), releases: [r14, r15] })], { counter: 3 });
    const unstored = new Bucket();
    for (const [k, v] of gap.objects) unstored.objects.set(k, v);
    expect(await loadRelease(unstored, input(r15, []))).toMatchObject({ ok: true, stored: [3] });
    expect((await loadRelease(gap, input(r14, [hex(i1)]))).ok).toBe(true);
    expect(await loadRelease(gap, input(r15, []))).toEqual({
      ok: false,
      code: "GATE_INDEX_FORKED",
      detail:
        "index chain: the release bucket holds index 3 and the stored index 1, but not the index 2 between them; its indexes do not form one chain. A loaded manifest cannot change, so fetch a newer release with the current launcher (`warden --root-sha256=<root-sha256> setup --to <release>`, or `warden --root-sha256=<root-sha256> bundle fetch --to <release>` for the whole log) and run A03 for it: it stocks index 2 onward",
    });
  });

  it("loads a release that skipped one over the stored index when its stock carries the index between", async () => {
    const r14 = release({ seq: 14, name: "v1.4.1" });
    const r15 = release();
    const i1 = indexText({ serial: 1, releases: [r14] });
    const i2 = indexText({ serial: 2, prev: hex(i1), releases: [r14] });
    const i3 = indexText({ serial: 3, prev: hex(i2), releases: [r14, r15] });
    const bucket = new Bucket();
    stock(bucket, r14, [i1]);
    expect(await loadRelease(bucket, input(r14, []))).toMatchObject({ ok: true, stored: [1] });
    stock(bucket, r15, [i2, i3], { counter: 2 });
    expect(await loadRelease(bucket, input(r15, []))).toMatchObject({ ok: true, stored: [2, 3] });
  });

  it("follows an index the newest root resets onto its target, over the serials the reset drops", async () => {
    const r14 = release({ seq: 14, name: "v1.4.1" });
    const r15 = release();
    const i1 = indexText({ serial: 1, releases: [r14] });
    const dropped = indexText({ serial: 2, prev: hex(i1), releases: [r14, release({ seq: 16, name: "v6.6.6" })] });
    const onto = indexText({ serial: 3, prev: hex(i1), releases: [r14, r15] }).toString("latin1");
    const reset = Buffer.from(onto.replace("\nroot 2\n", "\nroot 3\n"), "latin1");
    const root3Keys = [0, 1, 2].map((i) => signer(`gate root3 ${i}`, undefined, ROOT_APPLICATION));
    const root3 = rootText({ serial: 3, root: root3Keys, release: ROOT2_RELEASE, reset: [1, hex(i1)] });
    for (const indexes of [[reset], [dropped, reset]]) {
      const bucket = new Bucket();
      stock(bucket, r14, [i1]);
      expect(await loadRelease(bucket, input(r14, []))).toMatchObject({ ok: true, stored: [1] });
      stock(bucket, r15, indexes, { counter: 2 });
      const manifest = new TextDecoder()
        .decode(bucket.objects.get(stockKey(r15.sha)))
        .trimEnd()
        .split("\n");
      manifest.push(`root 3 sha256:${bucket.content(root3)}`);
      for (const k of [...ROOT2_ROOT, ...root3Keys] as TestSigner[])
        manifest.push(`sig root ${k.kid} sha256:${bucket.content(k.sign(root3, ROOT_NAMESPACE))}`);
      bucket.objects.set(stockKey(r15.sha), enc(`${manifest.sort().join("\n")}\n`));
      expect(await loadRelease(bucket, input(r15, []))).toMatchObject({ ok: true, stored: [3] });
    }
  });

  it("refuses a release the newest loaded index does not list as absent from it", async () => {
    const bucket = new Bucket();
    const r = release();
    stock(bucket, r, [indexText({ serial: 1, releases: [release({ seq: 14, name: "v1.4.1" })] })]);
    expect(await loadRelease(bucket, input(r, []))).toEqual({
      ok: false,
      code: "GATE_RELEASE_UNSIGNED",
      detail: `release ${r.sha}: INDEX_RELEASE_ABSENT in index 1`,
    });
  });

  it("refuses a stored index that no longer verifies, and a different index at a stored serial", async () => {
    const bucket = new Bucket();
    const r = release();
    const chain = stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
    expect((await loadRelease(bucket, input(r, chain))).ok).toBe(true);
    bucket.objects.set("index/00000001.txt", enc("wardensec-index 1\n"));
    expect(await loadRelease(bucket, input(r, []))).toMatchObject({ ok: false, code: "GATE_INDEX_UNWITNESSED" });

    const forked = new Bucket();
    const other = indexText({ serial: 1, releases: [r], minimum: 2 });
    forked.objects.set("index/00000001.txt", other);
    forked.objects.set("index/00000001.sigs", enc(JSON.stringify([])));
    const c2 = stock(forked, r, [indexText({ serial: 1, releases: [r] })]);
    expect(await loadRelease(forked, input(r, c2))).toMatchObject({ ok: false });
  });

  it("completes an interrupted store on retry: either put failing once leaves no stuck index", async () => {
    for (const key of ["index/00000001.sigs", "index/00000001.txt"]) {
      const bucket = new Bucket();
      const r = release();
      const chain = stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
      bucket.failOnce.add(key);
      await expect(loadRelease(bucket, input(r, chain))).rejects.toThrow("InternalError");
      expect(await loadRelease(bucket, input(r, chain))).toMatchObject({ ok: true, stored: [1] });
      expect(await loadRelease(bucket, input(r, []))).toMatchObject({ ok: true, stored: [] });
    }
  });

  it("reads a stored index's signatures from its own prefix, not from the loaded sha256/ objects", async () => {
    const bucket = new Bucket();
    const r = release();
    const chain = stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
    expect((await loadRelease(bucket, input(r, chain))).ok).toBe(true);
    const stored = new TextDecoder().decode(bucket.objects.get("index/00000001.sigs"));
    for (const sig of JSON.parse(stored) as string[])
      bucket.objects.delete(`sha256/${hex(Buffer.from(sig, "base64"))}`);
    expect(await loadRelease(bucket, input(r, []))).toMatchObject({ ok: true, index: { serial: 1 } });
  });

  it("refuses stored signatures at a serial that do not verify over the index being stored", async () => {
    const bucket = new Bucket();
    const r = release();
    const chain = stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
    bucket.objects.set("index/00000001.sigs", enc(JSON.stringify([Buffer.from("not a signature").toString("base64")])));
    expect(await loadRelease(bucket, input(r, chain))).toMatchObject({ ok: false, code: "GATE_INDEX_ROLLBACK" });
    expect(bucket.objects.has("index/00000001.txt")).toBe(false);
  });

  it("refuses a malformed hash before any read", async () => {
    const bucket = new Bucket();
    const r = release();
    expect(await loadRelease(bucket, { ...input(r, []), release_sha256: "../x" })).toMatchObject({
      ok: false,
      code: "GATE_RELEASE_UNSIGNED",
    });
    expect(await loadRelease(bucket, input(r, ["sha256/../../x"]))).toMatchObject({ ok: false });
  });
});

// what setup's A03 stocks is what this file loads. One key builder (src/release/stock.ts) names the manifest for both,
// and a release stocked by stockObjects through an S3 door loads back by its hash alone.
describe("a release loaded by setup", () => {
  it("accepts a newer signed index for the same write-once stocked release, then expires it", async () => {
    const r = release();
    const bucket = new Bucket();
    const first = indexText({ serial: 1, releases: [r] });
    stock(bucket, r, [first]);
    const manifest = await bucket.get(stockKey(r.sha));
    expect(await loadRelease(bucket, input(r, [], { now: T0 + DAY }))).toMatchObject({
      ok: true,
      index: { serial: 1 },
    });
    const checkAt = (now: number) => checkStocked(bucket, input(r, [], { now }));
    expect(await checkAt(T0 + 31 * DAY)).toMatchObject({ ok: false, code: "GATE_INDEX_EXPIRED" });
    const next = indexText({ serial: 2, prev: hex(first), issued: T0 + 29 * DAY, releases: [r] });
    const aws = recordingAws({
      "s3:PutObject": (i) => {
        const key = String(i.Key);
        if (bucket.objects.has(key)) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
        bucket.objects.set(key, i.Body as Uint8Array);
        return { VersionId: "v1" };
      },
    });
    await stockIndexOffer(
      { aws, account: "111122223333", bucket: "wardensec-release-111122223333-abcd2345" },
      {
        releaseJson: r.json,
        indexes: [{ serial: 2, bytes: next }],
        sigs: [A, B].map((k) => ({
          file: "index.txt" as const,
          kid: k.kid,
          bytes: enc(k.sign(next, INDEX_NAMESPACE, { counter: 9 })),
        })),
      },
    );
    expect(await bucket.get(stockKey(r.sha))).toEqual(manifest);
    expect(await checkAt(T0 + 31 * DAY)).toMatchObject({ ok: true, index: { serial: 2 }, stored: [] });
    expect(await loadRelease(bucket, input(r, [], { now: T0 + 31 * DAY }))).toMatchObject({ ok: true, stored: [2] });
    expect(await checkAt(T0 + 60 * DAY)).toMatchObject({ ok: false, code: "GATE_INDEX_EXPIRED" });
  });

  it("loads back by hash through the manifest stockObjects put at stock/<release_sha256>.txt", async () => {
    const r = release();
    const [a, b] = ROOT2_RELEASE;
    const sigs = [a, b].map((k) => ({ k, bytes: enc(k.sign(r.text, RELEASE_NAMESPACE, { counter: 7 })) }));
    const v = verifyRelease(
      r.text,
      sigs.map((s) => ({ name: s.k.kid, bytes: s.bytes })),
      testRoots(),
      r.json,
    );
    expect(v.ok).toBe(true);
    if (!v.ok) return;
    // The release files are the image layouts here, so only the release's own objects are stocked.
    const verified = {
      ...v.release,
      manifest: {
        ...v.release.manifest,
        files: Object.fromEntries(
          Object.entries(v.release.manifest.files).map(([n, f]) => [n, { ...f, delivery: ["registry" as const] }]),
        ),
      },
    };
    const idx = indexText({ serial: 1, releases: [r] });
    const bucket = new Bucket();
    const aws = recordingAws({
      "s3:PutObject": (i) => {
        const key = String(i.Key);
        if (bucket.objects.has(key)) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
        bucket.objects.set(key, i.Body as Uint8Array);
        return { VersionId: "v1" };
      },
    });
    const rootSigners = [R1_ROOT[0], R1_ROOT[1], ROOT2_ROOT[0], ROOT2_ROOT[1]] as TestSigner[];
    const out = await stockObjects(
      { aws, account: "111122223333", bucket: "wardensec-release-111122223333-abcd2345", read: () => null },
      {
        release: verified,
        releaseText: r.text,
        releaseJson: r.json,
        sigs: [
          ...sigs.map((s) => ({ file: "release.txt" as const, kid: s.k.kid, bytes: s.bytes })),
          ...rootSigners.map((k) => ({ file: "root" as const, kid: k.kid, bytes: enc(k.sign(ROOT2, ROOT_NAMESPACE)) })),
          ...[a, b].map((k) => ({
            file: "index.txt" as const,
            kid: k.kid,
            bytes: enc(k.sign(idx, INDEX_NAMESPACE, { counter: 1 })),
          })),
        ],
        roots: [{ serial: 2, bytes: ROOT2 }],
        indexes: [{ serial: 1, bytes: idx }],
      },
    );
    expect(out.ok).toBe(true);
    if (!out.ok) return;
    expect(out.manifest.key).toBe(stockKey(r.sha));
    expect(stockKey(r.sha)).toBe(`stock/${r.sha}.txt`);
    const got = await loadRelease(bucket, input(r, [hex(idx)]));
    expect(got).toMatchObject({ ok: true, entry: { seq: 15 } });
  });
});

// The console's read of the stock: loadRelease's checks, with nothing written to the bucket.
describe("checking a stocked release without writing", () => {
  const check = (bucket: Bucket, r: Rel) =>
    checkStocked(bucket, { release_sha256: r.sha, index_chain: [], builtInRoot: BUILT_IN, allowTestRoots: true });

  it("verifies what loadRelease verifies and stores no index", async () => {
    const bucket = new Bucket();
    const r = release();
    stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
    expect(await check(bucket, r)).toMatchObject({ ok: true, entry: { name: "v1.4.2", seq: 15 }, stored: [] });
    expect(bucket.puts).toEqual([]);
  });

  it("refuses exactly what loadRelease refuses, by the same code, and still writes nothing", async () => {
    const r = release();
    const cases: [string, (b: Bucket) => void][] = [
      ["revoked", (b) => stock(b, r, [indexText({ serial: 1, releases: [r], revokes: ["v1.4.2"] })])],
      ["below the minimum", (b) => stock(b, r, [indexText({ serial: 1, releases: [r], minimum: 16 })])],
      ["one signature", (b) => stock(b, r, [indexText({ serial: 1, releases: [r] })], { releaseSigners: [A] })],
      ["absent from the index", (b) => stock(b, r, [indexText({ serial: 1, releases: [release({ seq: 14 })] })])],
      [
        "a swapped release.json",
        (b) => {
          stock(b, r, [indexText({ serial: 1, releases: [r] })]);
          b.objects.set(`sha256/${hex(r.json)}`, enc("{}"));
        },
      ],
    ];
    for (const [what, make] of cases) {
      const a = new Bucket();
      const b = new Bucket();
      make(a);
      make(b);
      const loaded = await loadRelease(a, input(r, []));
      expect(loaded.ok, what).toBe(false);
      const checked = await check(b, r);
      expect(checked.ok ? null : checked.code, what).toBe(loaded.ok ? null : loaded.code);
      expect(b.puts, what).toEqual([]);
      // only a revoked or below-minimum release keeps its verified place, and only in the console's read.
      const placed = what === "revoked" || what === "below the minimum";
      expect("placed" in checked && checked.placed?.entry.seq, what).toBe(placed ? 15 : false);
      expect("placed" in loaded, what).toBe(false);
    }
  });

  it("does not refuse a candidate: its channel is in the entry", async () => {
    const bucket = new Bucket();
    const r = release({ channel: "candidate" });
    stock(bucket, r, [indexText({ serial: 1, releases: [r] })]);
    expect(await loadRelease(bucket, input(r, []))).toMatchObject({ ok: false, code: "GATE_RELEASE_CANDIDATE" });
    expect(await check(bucket, r)).toMatchObject({ ok: true, entry: { channel: "candidate" } });
  });
});
