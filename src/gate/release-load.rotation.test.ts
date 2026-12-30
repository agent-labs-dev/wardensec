import { describe, expect, it } from "vitest";
import { ROOT2_RELEASE, ROOT2_ROOT, sampleManifest } from "../release/__fixtures__/release.js";
import { FIXTURE_ROOT_1, R1_RELEASE, R1_ROOT } from "../release/__fixtures__/root-1.js";
import { rootText } from "../release/__fixtures__/roots.js";
import { signer, type TestSigner } from "../release/__fixtures__/sshsig/sign.js";
import { INDEX_NAMESPACE } from "../release/index.js";
import { manifestText } from "../release/manifest.js";
import { ROOT_APPLICATION, ROOT_NAMESPACE } from "../release/root.js";
import { releaseText } from "../release/text.js";
import { RELEASE_NAMESPACE } from "../release/verify.js";
import { Bucket, enc, hex, indexText } from "./__fixtures__/stocked.js";
import { checkStocked, type LoadInput, loadRelease, stockKey } from "./release-load.js";

// A root rotation as an install meets it: release A and index 1 were stocked and stored under root 1, then root 2 came
// with release B, and distrusts a release key root 1 lists. The gate must keep reading its own stored index, load B, and
// load A again for a rollback, while the newest index stays held to a quorum of today's keys. A bucket whose newest index
// names a root nothing proves is refused by name: passed over, it would hide what that index revokes.

type Signers = readonly (TestSigner | undefined)[];
type Rel = Parameters<typeof indexText>[0]["releases"][number];
type Idx = { bytes: Buffer; by: Signers; counter?: number };
type Root = { serial: number; bytes: Buffer; by: Signers };

const pair = (k: Signers): Signers => [k[0], k[1]];
const LOST = R1_RELEASE[1] as TestSigner;
const root2 = (o: { distrust?: string[]; reset?: [number, string] } = {}): Root => ({
  serial: 2,
  bytes: rootText({ serial: 2, root: ROOT2_ROOT, release: ROOT2_RELEASE, ...o }),
  by: [...pair(R1_ROOT), ...pair(ROOT2_ROOT)],
});
const PLAIN = root2();
const DISTRUSTS = root2({ distrust: [LOST.kid] });

function rel(root: number, seq: number, name: string): Rel {
  const m = sampleManifest({ root, seq });
  m.release = name;
  const json = Buffer.from(JSON.stringify(m));
  const text = Buffer.from(releaseText(manifestText(m)), "latin1");
  return { m, json, text, sha: hex(text) } as Rel;
}
const RA = rel(1, 14, "v1.4.1");
const RB = rel(2, 15, "v1.4.2");

const index = (root: number, o: Parameters<typeof indexText>[0]) =>
  Buffer.from(indexText(o).toString("latin1").replace("\nroot 2\n", `\nroot ${root}\n`), "latin1");
const I1 = index(1, { serial: 1, releases: [RA] });
const I2 = index(2, { serial: 2, prev: hex(I1), releases: [RA, RB] });
const i1: Idx = { bytes: I1, by: pair(R1_RELEASE), counter: 1 };
const i2: Idx = { bytes: I2, by: pair(ROOT2_RELEASE), counter: 1 };

function lines(bucket: Bucket, indexes: Idx[], roots: Root[]): string[] {
  const out: string[] = [];
  for (const r of roots) {
    out.push(`root ${r.serial} sha256:${bucket.content(r.bytes)}`);
    for (const k of r.by)
      out.push(`sig root ${k?.kid} sha256:${bucket.content(k?.sign(r.bytes, ROOT_NAMESPACE) ?? "")}`);
  }
  for (const i of indexes) {
    out.push(`index ${/^serial (\d+)$/m.exec(i.bytes.toString("latin1"))?.[1]} sha256:${bucket.content(i.bytes)}`);
    for (const k of i.by) {
      const sig = k?.sign(i.bytes, INDEX_NAMESPACE, { counter: i.counter ?? 1 }) ?? "";
      out.push(`sig index.txt ${k?.kid} sha256:${bucket.content(sig)}`);
    }
  }
  return out;
}
const text = (l: string[]) => enc(`${[...new Set(l)].sort().join("\n")}\n`);

/** Stocks one release as A03 does. */
function put(bucket: Bucket, r: Rel, by: Signers, indexes: Idx[], roots: Root[] = []): void {
  bucket.content(r.text);
  const l = [`json sha256:${bucket.content(r.json)}`, ...lines(bucket, indexes, roots)];
  for (const k of by)
    l.push(
      `sig release.txt ${k?.kid} sha256:${bucket.content(k?.sign(r.text, RELEASE_NAMESPACE, { counter: 1 }) ?? "")}`,
    );
  bucket.objects.set(stockKey(r.sha), text(l));
}
/** Stocks one index offer, as a refresh does. */
function offer(bucket: Bucket, indexes: Idx[], roots: Root[] = []): string {
  const bytes = text([`json sha256:${hex(RA.json)}`, ...lines(bucket, indexes, roots)]);
  const key = `stock/index/${hex(bytes)}.txt`;
  bucket.objects.set(key, bytes);
  return key;
}
const load = (bucket: Bucket, r: Rel, over: Partial<LoadInput> = {}) =>
  loadRelease(bucket, {
    release_sha256: r.sha,
    index_chain: [],
    builtInRoot: FIXTURE_ROOT_1,
    allowTestRoots: true,
    now: null,
    allowCandidate: false,
    ...over,
  });

/** Release A stocked and index 1 stored, all under root 1. */
async function installed(): Promise<Bucket> {
  const bucket = new Bucket();
  put(bucket, RA, pair(R1_RELEASE), [i1]);
  expect(await load(bucket, RA)).toMatchObject({ ok: true, stored: [1] });
  return bucket;
}

describe("a root rotation over a stored index", () => {
  it("a distrusted key under the stored index stops neither the upgrade nor the rollback", async () => {
    const bucket = await installed();
    put(bucket, RB, pair(ROOT2_RELEASE), [i2], [DISTRUSTS]);
    const up = await load(bucket, RB);
    expect(up).toMatchObject({ ok: true, stored: [2] });
    expect(up.ok && [up.index.serial, up.roots.current.serial]).toEqual([2, 2]);
    // Read back from the gate's own store, and from A's manifest, which was stocked before root 2.
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [] });
    const back = await load(bucket, RA);
    expect(back).toMatchObject({ ok: true, stored: [], entry: { name: "v1.4.1" } });
    expect(back.ok && [back.index.serial, back.roots.current.serial]).toEqual([2, 2]);
    expect(
      await checkStocked(bucket, {
        release_sha256: RA.sha,
        index_chain: [],
        builtInRoot: FIXTURE_ROOT_1,
        allowTestRoots: true,
        storedIndexOnly: true,
      }),
    ).toMatchObject({ ok: true });
  });

  it("a plain rotation loads the release stocked before it, stored index or not", async () => {
    const stored = await installed();
    const fresh = new Bucket();
    put(fresh, RA, pair(R1_RELEASE), [i1]);
    for (const [bucket, wrote] of [
      [stored, [2]],
      [fresh, [1, 2]],
    ] as const) {
      put(bucket, RB, pair(ROOT2_RELEASE), [i2], [PLAIN]);
      expect(await load(bucket, RA)).toMatchObject({ ok: true, stored: wrote });
      expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [] });
    }
  });

  it("a gate that stored nothing keeps the index the lost key signed as history, by the hash the next one names", async () => {
    const bucket = new Bucket();
    put(bucket, RA, pair(R1_RELEASE), [i1]);
    put(bucket, RB, pair(ROOT2_RELEASE), [i2], [DISTRUSTS]);
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [1, 2] });
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [] });
    expect(await load(bucket, RA)).toMatchObject({ ok: true, stored: [] });
  });

  it("completes a store that stopped between the two indexes", async () => {
    const bucket = new Bucket();
    put(bucket, RA, pair(R1_RELEASE), [i1]);
    put(bucket, RB, pair(ROOT2_RELEASE), [i2], [DISTRUSTS]);
    bucket.failOnce.add("index/00000002.txt");
    await expect(load(bucket, RB)).rejects.toThrow("InternalError");
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [2] });
  });

  it("a refresh offer that brings root 2 and its index moves a release stocked under root 1", async () => {
    const bucket = await installed();
    offer(bucket, [i2], [DISTRUSTS]);
    expect(await load(bucket, RA)).toMatchObject({ ok: true, stored: [2] });
  });

  it("a revocation under root 2 reaches the release stocked before it", async () => {
    const bucket = await installed();
    const revoking = index(2, { serial: 2, prev: hex(I1), releases: [RA, RB], revokes: ["v1.4.1"] });
    put(bucket, RB, pair(ROOT2_RELEASE), [{ ...i2, bytes: revoking }], [DISTRUSTS]);
    expect(await load(bucket, RA)).toMatchObject({ ok: false, code: "GATE_RELEASE_REVOKED" });
    expect(await load(bucket, RB)).toMatchObject({ ok: true });
  });
});

// Index 2 was a mistake: it raised the minimum past every release. Root 2 resets to index 1, and index 3 extends that.
describe("a root that resets a bad index", () => {
  const BAD = index(1, { serial: 2, prev: hex(I1), releases: [RA], minimum: 99 });
  const bad: Idx = { bytes: BAD, by: pair(R1_RELEASE), counter: 2 };
  const RESETS = root2({ reset: [1, hex(I1)], distrust: [LOST.kid] });
  const i3: Idx = {
    bytes: index(2, { serial: 3, prev: hex(I1), releases: [RA, RB] }),
    by: pair(ROOT2_RELEASE),
    counter: 1,
  };
  const resetFile = `index/reset/${hex(I1)}.txt`;

  /** A gate that stored the bad index, having stored index 1 before it or not. */
  async function stuck(o: { sawTarget: boolean }): Promise<Bucket> {
    const bucket = o.sawTarget ? await installed() : new Bucket();
    if (o.sawTarget) offer(bucket, [bad]);
    else put(bucket, RA, pair(R1_RELEASE), [bad]);
    expect(await load(bucket, RA)).toMatchObject({ ok: false, code: "GATE_INDEX_ROLLBACK" });
    expect(bucket.objects.has("index/00000002.txt")).toBe(true);
    return bucket;
  }

  it.each([true, false])(
    "recovers a gate that stored the bad index (held the target before: %s)",
    async (sawTarget) => {
      const bucket = await stuck({ sawTarget });
      put(bucket, RB, pair(ROOT2_RELEASE), sawTarget ? [i3] : [i1, i3], [RESETS]);
      expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [3], index: { serial: 3, minimum: 1 } });
      // Read back from its own store alone: the stocked copy of the target can go.
      bucket.objects.delete(`sha256/${hex(I1)}`);
      expect(bucket.objects.has(resetFile)).toBe(true);
      expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [] });
      if (sawTarget) {
        bucket.objects.delete(resetFile);
        expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [] });
      }
    },
  );

  it("recovers a gate stored at the target, and a gate that stored nothing", async () => {
    for (const bucket of [await installed(), new Bucket()]) {
      put(bucket, RB, pair(ROOT2_RELEASE), [i1, i3], [RESETS]);
      expect(await load(bucket, RB)).toMatchObject({ ok: true, index: { serial: 3 } });
      expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [] });
    }
  });

  it("follows the text the reset names where the history forked at one serial", async () => {
    const other = index(1, { serial: 1, releases: [RA], minimum: 99 });
    const bucket = new Bucket();
    put(bucket, RA, pair(R1_RELEASE), [{ ...i1, bytes: other }]);
    expect((await load(bucket, RA)).ok).toBe(false);
    expect(bucket.objects.get("index/00000001.txt")).toEqual(new Uint8Array(other));
    put(bucket, RB, pair(ROOT2_RELEASE), [i1, i3], [RESETS]);
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [3] });
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [] });
  });

  it("refuses the reset when no bytes hash to its target, or the gate's copy of it was changed", async () => {
    const bucket = await stuck({ sawTarget: false });
    put(bucket, RB, pair(ROOT2_RELEASE), [i3], [RESETS]);
    const missing = {
      ok: false,
      code: "GATE_INDEX_UNWITNESSED",
      detail: expect.stringContaining("INDEX_RESET_TARGET"),
    };
    expect(await load(bucket, RB)).toMatchObject(missing);
    bucket.objects.set(`sha256/${hex(I1)}`, new Uint8Array(BAD));
    bucket.objects.set(resetFile, new Uint8Array(BAD));
    expect(await load(bucket, RB)).toMatchObject(missing);
    expect(bucket.objects.has("index/00000003.txt")).toBe(false);
  });

  it("takes a reset 64 serials past its target only with the target's own bytes", async () => {
    const i65: Idx = {
      bytes: index(2, { serial: 65, prev: hex(I1), releases: [RA, RB] }),
      by: pair(ROOT2_RELEASE),
      counter: 1,
    };
    const altered: Idx = { ...i1, bytes: index(1, { serial: 1, releases: [RA], minimum: 0 }) };
    expect(hex(altered.bytes)).not.toBe(hex(I1));
    for (const carried of [[i65], [altered, i65]]) {
      const bucket = await stuck({ sawTarget: false });
      put(bucket, RB, pair(ROOT2_RELEASE), carried, [RESETS]);
      expect(await load(bucket, RB)).toMatchObject({
        ok: false,
        code: "GATE_INDEX_UNWITNESSED",
        detail: expect.stringContaining("INDEX_RESET_TARGET"),
      });
      expect(bucket.objects.has("index/00000065.txt")).toBe(false);
    }
    const bucket = await stuck({ sawTarget: false });
    put(bucket, RB, pair(ROOT2_RELEASE), [i1, i65], [RESETS]);
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [65], index: { serial: 65, minimum: 1 } });
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [] });
  });

  it("refuses a reset that pairs the stored index's hash with another serial", async () => {
    const at65: Idx = {
      bytes: index(2, { serial: 65, prev: hex(BAD), releases: [RA, RB], minimum: 99 }),
      by: pair(ROOT2_RELEASE),
      counter: 1,
    };
    const bucket = await stuck({ sawTarget: true });
    put(bucket, RB, pair(ROOT2_RELEASE), [at65], [root2({ reset: [1, hex(BAD)] })]);
    expect(await load(bucket, RB)).toMatchObject({
      ok: false,
      code: "GATE_INDEX_UNWITNESSED",
      detail: expect.stringContaining("INDEX_RESET_TARGET"),
    });
    expect(bucket.objects.has("index/00000065.txt")).toBe(false);
    // Named by its own serial, the stored index is the target and the gate moves on.
    const right = await stuck({ sawTarget: true });
    put(right, RB, pair(ROOT2_RELEASE), [at65], [root2({ reset: [2, hex(BAD)] })]);
    await load(right, RB);
    expect(right.objects.has("index/00000065.txt")).toBe(true);
  });

  it("refuses a second use of the reset, and keeps the revocation and minimum stored since", async () => {
    const next = (o: Partial<Parameters<typeof indexText>[0]> & { serial: number; prev: string }): Idx => ({
      bytes: index(2, { releases: [RA, RB], ...o }),
      by: pair(ROOT2_RELEASE),
      counter: o.serial,
    });
    const revoked = { revokes: ["v1.4.1"], minimum: 15 };
    const i4 = next({ serial: 4, prev: hex(i3.bytes), ...revoked });
    const again = next({ serial: 5, prev: hex(I1) });
    const refused = {
      ok: false,
      code: "GATE_INDEX_UNWITNESSED",
      detail: expect.stringContaining("INDEX_RESET_ROOT"),
    };
    const bucket = await stuck({ sawTarget: true });
    put(bucket, RB, pair(ROOT2_RELEASE), [i3], [RESETS]);
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [3] });
    offer(bucket, [i4]);
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [4], index: { serial: 4, minimum: 15 } });
    expect(await load(bucket, RA)).toMatchObject({ ok: false, code: "GATE_RELEASE_REVOKED" });

    const stored = () => [...bucket.objects].filter(([key]) => key.startsWith("index/"));
    const before = stored();
    const key = offer(bucket, [again]);
    for (const r of [RA, RB]) expect(await load(bucket, r)).toMatchObject(refused);
    // Below a newer index that names it, it is refused the same way.
    const below = offer(bucket, [again, next({ serial: 6, prev: hex(again.bytes) })]);
    expect(await load(bucket, RA)).toMatchObject(refused);
    expect(stored()).toEqual(before);

    // The history the gate stored still reads back, and an index that extends it is taken.
    for (const k of [key, below]) bucket.objects.delete(k);
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [], index: { serial: 4, minimum: 15 } });
    expect(await load(bucket, RA)).toMatchObject({ ok: false, code: "GATE_RELEASE_REVOKED" });
    offer(bucket, [next({ serial: 5, prev: hex(i4.bytes), ...revoked })]);
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [5], index: { serial: 5, minimum: 15 } });
  });

  it("refuses the same index under a root that resets nothing, or resets to another index", async () => {
    for (const root of [DISTRUSTS, root2({ reset: [1, hex("another index")] })]) {
      const bucket = await stuck({ sawTarget: true });
      put(bucket, RB, pair(ROOT2_RELEASE), [i3], [root]);
      expect(await load(bucket, RB)).toMatchObject({ ok: false, code: "GATE_INDEX_FORKED" });
    }
  });
});

describe("what a rotation must not let through", () => {
  const unsigned = { ok: false, code: "GATE_INDEX_UNWITNESSED", detail: expect.stringContaining("INDEX_UNSIGNED") };

  it("a stored index the lost key signed proves nothing while no newer one is signed", async () => {
    const bucket = await installed();
    put(bucket, RB, pair(ROOT2_RELEASE), [], [DISTRUSTS]);
    expect(await load(bucket, RA)).toMatchObject(unsigned);
    expect(await load(bucket, RB)).toMatchObject(unsigned);
    // Offering the stored index again by its hash does not sign it.
    expect(await load(bucket, RA, { index_chain: [hex(I1)] })).toMatchObject(unsigned);
  });

  it("a newest index short of its quorum, or signed with the lost key, is refused and never stored", async () => {
    for (const bad of [
      { ...i2, by: [ROOT2_RELEASE[0]] },
      { ...i2, by: [signer("rotation stranger a"), signer("rotation stranger b")] },
      { bytes: index(1, { serial: 2, prev: hex(I1), releases: [RA, RB] }), by: pair(R1_RELEASE), counter: 9 },
    ] as Idx[]) {
      const bucket = await installed();
      put(bucket, RB, pair(ROOT2_RELEASE), [bad], [DISTRUSTS]);
      expect(await load(bucket, RB)).toMatchObject(unsigned);
      expect(await load(bucket, RB, { index_chain: [hex(bad.bytes)] })).toMatchObject(unsigned);
      expect(bucket.objects.has("index/00000002.txt")).toBe(false);
    }
  });

  it("a signed newest index that breaks the chain is refused: a fork, a gap, a dropped line", async () => {
    const cases: [Buffer, string][] = [
      [index(2, { serial: 2, prev: hex("another"), releases: [RA, RB] }), "GATE_INDEX_FORKED"],
      [index(2, { serial: 3, prev: hex(I2), releases: [RA, RB] }), "GATE_INDEX_FORKED"],
      [index(2, { serial: 2, prev: hex(I1), releases: [RB] }), "GATE_INDEX_ROLLBACK"],
    ];
    for (const [bytes, code] of cases) {
      const bucket = await installed();
      put(bucket, RB, pair(ROOT2_RELEASE), [{ ...i2, bytes }], [DISTRUSTS]);
      expect(await load(bucket, RB)).toMatchObject({ ok: false, code });
    }
  });

  it("a stored run that no longer joins is refused", async () => {
    const bucket = await installed();
    put(bucket, RB, pair(ROOT2_RELEASE), [i2], [DISTRUSTS]);
    expect((await load(bucket, RB)).ok).toBe(true);
    bucket.objects.set("index/00000001.txt", index(1, { serial: 1, releases: [RA], minimum: 2 }));
    bucket.objects.delete(stockKey(RA.sha));
    expect((await load(bucket, RB)).ok).toBe(false);
  });

  it("a newer index under a root nothing proves is refused by name, stored index or not", async () => {
    const stored = await installed();
    const fresh = new Bucket();
    put(fresh, RA, pair(R1_RELEASE), [i1]);
    for (const bucket of [stored, fresh]) {
      const key = offer(bucket, [i2]);
      const got = await load(bucket, RA);
      expect(got).toMatchObject({
        ok: false,
        code: "GATE_INDEX_UNWITNESSED",
        detail: expect.stringContaining("INDEX_ROOT_UNKNOWN"),
      });
      expect(!got.ok && got.detail).toContain(`${key} loads index 2 under root 2`);
      expect(bucket.objects.has("index/00000002.txt")).toBe(false);
      // The root file is all it needed, and any manifest may bring it.
      put(bucket, RB, pair(ROOT2_RELEASE), [i2], [PLAIN]);
      expect((await load(bucket, RA)).ok).toBe(true);
    }
  });

  it("a root file the root before it did not sign proves no root, so its index stays refused", async () => {
    const bucket = await installed();
    offer(bucket, [i2], [{ ...PLAIN, by: [R1_ROOT[0], ...pair(ROOT2_ROOT)] }]);
    expect(await load(bucket, RA)).toMatchObject({
      ok: false,
      code: "GATE_INDEX_UNWITNESSED",
      detail: expect.stringContaining("INDEX_ROOT_UNKNOWN"),
    });
  });

  it("an unproved root under an index no newer than the verified one stops nothing", async () => {
    const bucket = await installed();
    put(bucket, RB, pair(ROOT2_RELEASE), [i2], [PLAIN]);
    offer(bucket, [{ ...i2, bytes: index(7, { serial: 2, prev: hex(I1), releases: [RA, RB] }) }]);
    expect(await load(bucket, RB)).toMatchObject({ ok: true, stored: [2] });
  });

  it("a forged root 2 beside the signed one extends nothing, and two signed ones are refused as a fork", async () => {
    const forged = [0, 1, 2].map((i) => signer(`rotation forged ${i}`, undefined, ROOT_APPLICATION));
    const mine: Root = {
      serial: 2,
      bytes: rootText({ serial: 2, root: forged, release: ROOT2_RELEASE }),
      by: pair(forged),
    };
    const bucket = await installed();
    put(bucket, RB, pair(ROOT2_RELEASE), [i2], [DISTRUSTS]);
    offer(bucket, [], [mine]);
    const got = await load(bucket, RA);
    expect(got.ok && got.roots.current.sha256).toBe(hex(DISTRUSTS.bytes));

    offer(bucket, [], [PLAIN]);
    const forked = await load(bucket, RA);
    expect(forked).toMatchObject({ ok: false, code: "GATE_ROOT_CHAIN" });
    expect(!forked.ok && forked.detail).toContain("two different signed root 2 files");
  });
});
