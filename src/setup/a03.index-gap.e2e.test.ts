import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { Bucket, DAY, hex, indexText, type Rel, release as stockedRelease, T0 } from "../gate/__fixtures__/stocked.js";
import { loadRelease } from "../gate/release-load.js";
import { AwsCallError } from "../install/aws-call.js";
import {
  CHAIN_ROOT1,
  CHAIN_ROOT2,
  distinctPair,
  G2,
  G3,
  generation,
  root2Sigs,
  rootSigs,
} from "../release/__fixtures__/chain.js";
import { rootText } from "../release/__fixtures__/roots.js";
import { INDEX_NAMESPACE } from "../release/index.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import { MAX_STOCK_LINES } from "../release/stock.js";
import { RELEASE_NAMESPACE } from "../release/verify.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { a03Plan, readStoredIndex, type StoredIndex, walkA03 } from "./a03.js";
import { loadReleaseDir } from "./release-dir.js";

// an install whose gate stored index 1 adopts a release signed as index 3. The launcher's directory carries
// index 2 under index/; setup verifies it as one chain with index.txt, A03 stocks 2 and 3, and the gate's chain walk
// then loads the release. Without index 2, or with an index 2 that does not follow the stored 1, A03 refuses.

type Files = Record<string, Uint8Array>;
const dirIo = (files: Files) => ({
  read: (p: string) => files[p.replace(/^\/release\//, "")] ?? null,
  list: (d: string) => {
    const prefix = d.replace(/^\/release\/?/, "");
    return Object.keys(files)
      .filter((n) =>
        prefix === "" ? !n.includes("/") : n.startsWith(`${prefix}/`) && !n.slice(prefix.length + 1).includes("/"),
      )
      .map((n) => (prefix === "" ? n : n.slice(prefix.length + 1)));
  },
});
const ACCOUNT = "111122223333";
const BUCKET = "wardensec-release-111122223333-abcd2345";
const r14 = stockedRelease({ seq: 14, name: "v1.4.1" });
const r15 = stockedRelease();
const i1 = indexText({ serial: 1, releases: [r14] });
const i2 = indexText({ serial: 2, prev: hex(i1), releases: [r14] });
const i3 = indexText({ serial: 3, prev: hex(i2), releases: [r14, r15] });
const sign = (bytes: Uint8Array, counter: number, by = [G2.release[0], G2.release[1]]) =>
  by.map((k) => ({ kid: k?.kid as string, bytes: Buffer.from(k?.sign(bytes, INDEX_NAMESPACE, { counter }) ?? "") }));

/** A launcher's directory for REL with index.txt INDEX and the carried indexes under index/. */
function launcherDir(rel: Rel, index: Buffer, serial: number, carried: [number, Buffer][] = []): Files {
  const files: Files = { "release.txt": rel.text, "index.txt": index, "root/2.txt": CHAIN_ROOT2 };
  for (const k of [G2.release[0], G2.release[1]])
    files[`release.txt.${k?.kid}.sig`] = Buffer.from(k?.sign(rel.text, RELEASE_NAMESPACE) ?? "");
  for (const s of sign(index, serial)) files[`index.txt.${s.kid}.sig`] = s.bytes;
  for (const s of root2Sigs()) files[`root/2.txt.${s.kid}.sig`] = s.bytes;
  for (const [n, bytes] of carried) {
    files[`index/${n}.txt`] = bytes;
    for (const s of sign(bytes, n)) files[`index/${n}.txt.${s.kid}.sig`] = s.bytes;
  }
  return files;
}

const load = (files: Files) => {
  const out = loadReleaseDir(dirIo(files), "/release", { builtInRoot: CHAIN_ROOT1 });
  if (!out.ok) throw new Error(out.why);
  // Every file is registry-delivered here, so only the release's own objects are stocked.
  const verified = {
    ...out.release.verified,
    manifest: {
      ...out.release.verified.manifest,
      files: Object.fromEntries(
        Object.entries(out.release.verified.manifest.files).map(([n, f]) => [
          n,
          { ...f, delivery: ["registry" as const] },
        ]),
      ),
    },
  };
  return { release: { ...out.release, verified }, bytes: out.bytes };
};

function installerAws(bucket: Bucket) {
  return recordingAws({
    "s3:PutObject": (i) => {
      const key = String(i.Key);
      if (bucket.objects.has(key)) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
      bucket.objects.set(key, i.Body as Uint8Array);
      return { VersionId: "v1" };
    },
    // An object already there (root 2 and its signatures, from the first release) is kept when it is the same.
    "s3:HeadObject": (i) => {
      const bytes = bucket.objects.get(String(i.Key));
      if (bytes === undefined) throw new AwsCallError("s3", "HeadObject", "NotFound", 404);
      return {
        ChecksumSHA256: createHash("sha256").update(bytes).digest("base64"),
        ServerSideEncryption: "AES256",
        VersionId: "v1",
      };
    },
    "s3:ListObjectsV2": (i) => ({
      Contents: [...bucket.objects.keys()].filter((k) => k.startsWith(String(i.Prefix))).map((Key) => ({ Key })),
    }),
    "s3:GetObject": (i) => {
      const bytes = bucket.objects.get(String(i.Key));
      if (bytes === undefined) throw new AwsCallError("s3", "GetObject", "NoSuchKey", 404);
      return { Body: { transformToByteArray: async () => bytes } };
    },
  });
}

const gateLoads = (bucket: Bucket, rel: Rel) =>
  loadRelease(bucket, {
    release_sha256: rel.sha,
    index_chain: [],
    builtInRoot: CHAIN_ROOT1,
    allowTestRoots: false,
    now: T0 + 3 * DAY,
    allowCandidate: false,
  });

/** A bucket whose gate stored index 1, adopted through A03 as a fresh install. */
async function storedAt1(): Promise<Bucket> {
  const bucket = new Bucket();
  const aws = installerAws(bucket);
  const out = await walkA03({
    aws,
    dir: load(launcherDir(r14, i1, 1)),
    stored: null,
    bucket: BUCKET,
    account: ACCOUNT,
    ask: async () => "A03",
    say: () => undefined,
  });
  expect(out).toMatchObject({ ok: true });
  expect(await gateLoads(bucket, r14)).toMatchObject({ ok: true, stored: [1] });
  return bucket;
}

describe("an install that skipped a release", () => {
  it("reads the carried index as one chain with index.txt, and drops a run that breaks", () => {
    const serials = (files: Files) => load(files).bytes.indexes.map((i) => i.serial);
    expect(serials(launcherDir(r15, i3, 3, [[2, i2]]))).toEqual([2, 3]);
    expect(serials(launcherDir(r15, i3, 3, [[1, i1]]))).toEqual([3]);
    const unlinked = indexText({ serial: 2, prev: hex("another 1"), issued: T0 + 1000, releases: [r14] });
    expect(serials(launcherDir(r15, i3, 3, [[2, unlinked]]))).toEqual([3]);
    const badSig = launcherDir(r15, i3, 3, [[2, i2]]);
    for (const k of Object.keys(badSig)) if (k.startsWith("index/2.txt.")) badSig[k] = sign(i1, 2)[0]?.bytes as Buffer;
    // Index 3 names index 2 by hash, which is what holds it.
    expect(serials(badSig)).toEqual([2, 3]);
    // index.txt itself stands on its signatures alone.
    const badTop = launcherDir(r15, i3, 3, [[2, i2]]);
    for (const k of Object.keys(badTop)) if (k.startsWith("index.txt.")) badTop[k] = sign(i1, 3)[0]?.bytes as Buffer;
    expect(serials(badTop)).toEqual([]);
  });

  it("refuses at A03 a backfill whose load manifest would pass the gate's line limit", () => {
    const dir = load(launcherDir(r15, i3, 3, [[2, i2]]));
    const many = Array.from({ length: MAX_STOCK_LINES }, (_, n) => ({ serial: n + 2, bytes: i2 }));
    const big = { ...dir, bytes: { ...dir.bytes, indexes: [...many, ...dir.bytes.indexes.slice(-1)] } };
    const plan = a03Plan(big, BUCKET, { serial: 1, sha256: hex(i1), root: 2 });
    expect(plan.ok ? "planned" : plan.unread).toContain(`past the install service's ${MAX_STOCK_LINES}`);
  });

  it("stocks the index between through A03, and the gate then loads the release", async () => {
    const bucket = await storedAt1();
    const aws = installerAws(bucket);
    const stored = await readStoredIndex(aws, BUCKET, ACCOUNT);
    expect(stored).toEqual({ ok: true, stored: { serial: 1, sha256: hex(i1), root: 2 } });
    const dir = load(
      launcherDir(r15, i3, 3, [
        [1, i1],
        [2, i2],
      ]),
    );
    const plan = a03Plan(dir, BUCKET, stored.ok ? stored.stored : null);
    expect(plan.ok ? plan.lines[0] : plan.unread).toBe("A03 stocks indexes 2 and 3 (this install stored 1).");
    if (plan.ok) {
      expect(plan.changes.objects.filter((o) => o.what.startsWith("index ")).map((o) => o.what)).toEqual([
        "index 2",
        "index 3",
      ]);
      expect(plan.changes.objects.filter((o) => o.what.startsWith("sig index.txt"))).toHaveLength(4);
    }
    const out = await walkA03({
      aws,
      dir,
      stored: stored.ok ? stored.stored : null,
      bucket: BUCKET,
      account: ACCOUNT,
      ask: async () => "A03",
      say: () => undefined,
    });
    expect(out).toMatchObject({ ok: true });
    expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored: [2, 3] });
  });

  it("refuses at A03, naming the missing index, when the directory does not carry it", async () => {
    const bucket = await storedAt1();
    const stored: StoredIndex = { serial: 1, sha256: hex(i1), root: 2 };
    const plan = a03Plan(load(launcherDir(r15, i3, 3)), BUCKET, stored);
    expect(plan).toEqual({
      ok: false,
      unread: `this install stored index 1; the release directory carries index 3 alone; index 2 is missing. Run warden --root-sha256=${BUILT_IN_ROOT_SHA256} bundle fetch --to ${r15.m.release} to get the whole index log, then follow the pinned setup command printed by the fetch and run A03`,
    });
    const said: string[] = [];
    const aws = installerAws(bucket);
    const out = await walkA03({
      aws,
      dir: load(launcherDir(r15, i3, 3)),
      stored,
      bucket: BUCKET,
      account: ACCOUNT,
      ask: async () => "A03",
      say: (l) => said.push(...l),
    });
    expect(out).toBeNull();
    expect(said.join("\n")).toContain("index 2 is missing");
    expect(aws.calls).toEqual([]);
  });

  it("refuses at A03 a carried index that does not follow the stored one", () => {
    const other1 = indexText({ serial: 1, issued: T0 - 1000, releases: [r14] });
    const other2 = indexText({ serial: 2, prev: hex(other1), releases: [r14] });
    const other3 = indexText({ serial: 3, prev: hex(other2), releases: [r14, r15] });
    const plan = a03Plan(load(launcherDir(r15, other3, 3, [[2, other2]])), BUCKET, {
      serial: 1,
      sha256: hex(i1),
      root: 2,
    });
    expect(plan.ok ? "planned" : plan.unread).toContain("index 2 does not follow the index 1 this install stored");
  });

  it("stocks the release's own index alone for a fresh install, or one already at or past it", () => {
    const dir = load(launcherDir(r15, i3, 3, [[2, i2]]));
    for (const stored of [
      null,
      { serial: 3, sha256: hex(i3), root: 2 },
      { serial: 2, sha256: hex(i2), root: 2 },
    ] as StoredIndex[]) {
      const plan = a03Plan(dir, BUCKET, stored);
      expect(
        plan.ok ? plan.changes.objects.filter((o) => o.what.startsWith("index ")).map((o) => o.what) : plan,
      ).toEqual(["index 3"]);
      if (plan.ok) expect(plan.changes.objects.filter((o) => o.what.startsWith("sig index.txt"))).toHaveLength(2);
    }
    const fresh = a03Plan(dir, BUCKET, null);
    expect(fresh.ok && fresh.lines[0]?.startsWith("A03 puts these")).toBe(true);
  });
});

// The install stored index 1, then skipped the release index 2 brought. Root 3 followed: it distrusts a release key
// that signed index 2, which leaves index 2 short of its own threshold. Index 3, signed under root 3, names it by hash.
describe("an install that skipped a release before a root distrusted one of its signers", () => {
  const [k0, , LOST] = G2.release;
  const under3 = (b: Buffer) => Buffer.from(b.toString("latin1").replace("\nroot 2\n", "\nroot 3\n"), "latin1");
  const root3 = (reset?: [number, string]) =>
    rootText({
      serial: 3,
      root: [...G3.root],
      release: [...G3.release],
      witnesses: [],
      log: [],
      test: false,
      thresholds: [2, 2, 0],
      custody: G3.custody,
      distinctCustody: true,
      distrust: [LOST?.kid as string],
      ...(reset === undefined ? {} : { reset }),
    });
  const top3 = (o: Parameters<typeof indexText>[0]) => under3(indexText(o));

  /** The directory for r15 whose index.txt TOP is signed under ROOT, over history the lost key signed. */
  function rotatedDir(root: Buffer, top: Buffer, serial: number, carried: [number, Buffer][]): Files {
    const files = launcherDir(r15, top, serial, carried);
    files["root/3.txt"] = root;
    for (const s of rootSigs(root, [...distinctPair(G2), ...distinctPair(G3)]))
      files[`root/3.txt.${s.kid}.sig`] = s.bytes;
    for (const name of Object.keys(files)) if (/^index(\.txt|\/\d+\.txt)\./.test(name)) delete files[name];
    for (const s of sign(top, serial, [G3.release[0], G3.release[1]])) files[`index.txt.${s.kid}.sig`] = s.bytes;
    for (const [n, bytes] of carried)
      for (const s of sign(bytes, n, [k0, LOST])) files[`index/${n}.txt.${s.kid}.sig`] = s.bytes;
    return files;
  }

  async function adopt(bucket: Bucket, files: Files) {
    const aws = installerAws(bucket);
    const stored = await readStoredIndex(aws, BUCKET, ACCOUNT);
    if (!stored.ok) throw new Error(stored.unread);
    const said: string[] = [];
    const out = await walkA03({
      aws,
      dir: load(files),
      stored: stored.stored,
      bucket: BUCKET,
      account: ACCOUNT,
      ask: async () => "A03",
      say: (l) => said.push(...l),
    });
    return { out, said: said.join("\n") };
  }

  it("is carried by the release directory, stocked by A03 and loaded by the gate", async () => {
    const top = top3({ serial: 3, prev: hex(i2), releases: [r14, r15] });
    const files = rotatedDir(root3(), top, 3, [
      [1, i1],
      [2, i2],
    ]);
    expect(load(files).bytes.indexes.map((i) => i.serial)).toEqual([1, 2, 3]);
    const bucket = await storedAt1();
    expect((await adopt(bucket, files)).out).toMatchObject({ ok: true });
    expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored: [2, 3] });
    // Read back from the gate's own store, and the release stocked before the rotation still loads for a rollback.
    expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored: [] });
    expect(await gateLoads(bucket, r14)).toMatchObject({ ok: true, stored: [] });
  });

  it("carries history only by the hash the next index names, and index.txt only by today's signatures", () => {
    const top = top3({ serial: 3, prev: hex(i2), releases: [r14, r15] });
    const swapped = indexText({ serial: 2, prev: hex(i1), releases: [r14], minimum: 9 });
    expect(load(rotatedDir(root3(), top, 3, [[2, swapped]])).bytes.indexes.map((i) => i.serial)).toEqual([3]);
    const lost = rotatedDir(root3(), top, 3, [[2, i2]]);
    for (const name of Object.keys(lost)) if (name.startsWith("index.txt.")) delete lost[name];
    for (const s of sign(top, 3, [k0, LOST])) lost[`index.txt.${s.kid}.sig`] = s.bytes;
    expect(load(lost).bytes.indexes).toEqual([]);
  });

  it("recovers through a reset the gate has no target for: A03 stocks the target with the index that extends it", async () => {
    // Index 2 raised the minimum past every release. Root 3 resets to index 1, and index 3 extends that.
    const wrong = indexText({ serial: 2, prev: hex(i1), releases: [r14], minimum: 99 });
    const top = top3({ serial: 3, prev: hex(i1), releases: [r14, r15] });
    const files = rotatedDir(root3([1, hex(i1)]), top, 3, [
      [1, i1],
      [2, wrong],
    ]);
    expect(load(files).bytes.indexes.map((i) => i.serial)).toEqual([1, 3]);

    // This gate was installed at the bad index, so it never held index 1.
    const bucket = new Bucket();
    expect((await adopt(bucket, launcherDir(r14, wrong, 2))).out).toMatchObject({ ok: true });
    expect(await gateLoads(bucket, r14)).toMatchObject({ ok: false, code: "GATE_INDEX_ROLLBACK" });
    expect(bucket.objects.has("index/00000002.txt")).toBe(true);
    expect((await adopt(bucket, files)).out).toMatchObject({ ok: true });
    expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored: [3] });
    expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored: [] });

    // One stored at the target needs only the new index; one behind it needs the target named as missing.
    const at = await storedAt1();
    expect((await adopt(at, files)).out).toMatchObject({ ok: true });
    expect(await gateLoads(at, r15)).toMatchObject({ ok: true, stored: [3] });
    const alone = load(
      rotatedDir(root3([2, hex(i2)]), top3({ serial: 4, prev: hex(i2), releases: [r14, r15] }), 4, []),
    );
    const behind = a03Plan(alone, BUCKET, { serial: 1, sha256: hex(i1), root: 2 });
    expect(behind.ok ? "planned" : behind.unread).toContain("carries index 4 alone; index 2 is missing");
  });

  // The launcher carries 64 indexes, and a reset's target however far below them it is. Index 2 is the bad one.
  describe("a reset to an index below the launcher's window", () => {
    const wrong = indexText({ serial: 2, prev: hex(i1), releases: [r14], minimum: 99 });
    const at = (serial: number, prev: string) =>
      top3({ serial, prev, issued: T0 + 2 * DAY + serial * 1000, releases: [r14, r15] });
    const resets = root3([1, hex(i1)]);
    /** What the launcher stages for TOP: the indexes from the reset at serial FROM on, and CARRIED below them. */
    const staged = (from: number, top: number, carried: [number, Buffer][]) => {
      const run: [number, Buffer][] = [];
      let last = at(from, hex(i1));
      for (let n = from; n < top; n++) {
        run.push([n, last]);
        last = at(n + 1, hex(last));
      }
      return rotatedDir(resets, last, top, [...carried, ...run]);
    };
    const storedAt2 = async () => {
      const bucket = new Bucket();
      expect((await adopt(bucket, launcherDir(r14, wrong, 2))).out).toMatchObject({ ok: true });
      await gateLoads(bucket, r14);
      expect(bucket.objects.has("index/00000002.txt")).toBe(true);
      return bucket;
    };

    it.each([
      ["index 64 is the reset", 64, 64, "A03 stocks indexes 1 and 64 (this install stored 2)."],
      ["index 65 is the reset", 65, 65, "A03 stocks indexes 1 and 65 (this install stored 2)."],
      ["index 100 is the reset", 100, 100, "A03 stocks indexes 1 and 100 (this install stored 2)."],
      ["the reset is one below index 66", 65, 66, "A03 stocks indexes 1, 65 and 66 (this install stored 2)."],
      ["the reset is index 3 of 65", 3, 65, "A03 stocks index 1 and indexes 3 to 65 (this install stored 2)."],
    ])("recovers when %s", async (_case, from, top, line) => {
      const bucket = await storedAt2();
      const files = staged(from, top, [[1, i1]]);
      const { out, said } = await adopt(bucket, files);
      expect(out, said).toMatchObject({ ok: true });
      expect(said).toContain(line);
      const stored = Array.from({ length: top - from + 1 }, (_, n) => from + n);
      expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored, index: { serial: top } });
      expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored: [] });
    });

    it.each<[string, [number, Buffer][]]>([
      ["missing", []],
      ["altered", [[1, indexText({ serial: 1, issued: T0 - 1000, releases: [r14] })]]],
    ])("puts nothing when the target is %s, and names the bundle that carries it", async (_case, carried) => {
      for (const [from, top] of [
        [65, 65],
        [3, 65],
      ] as const) {
        const files = staged(from, top, carried);
        const bucket = await storedAt2();
        const before = [...bucket.objects.keys()];
        const { out, said } = await adopt(bucket, files);
        expect(out).toBeNull();
        expect(said).toContain(
          `index ${from} goes back to index 1 (${hex(i1).slice(0, 12)}) by a signed root's reset, and the directory does not carry that index. Run warden`,
        );
        expect(said).toContain(`bundle fetch --to ${r15.m.release}`);
        expect([...bucket.objects.keys()]).toEqual(before);
        // Its hash unread, or another index at the target's own serial: the target is still needed.
        for (const stored of [
          { serial: 2, sha256: null, root: null },
          { serial: 1, sha256: hex("another index 1"), root: 2 },
        ])
          expect(a03Plan(load(files), BUCKET, stored).ok).toBe(false);
        // An install stored at the target holds its bytes.
        expect(a03Plan(load(files), BUCKET, { serial: 1, sha256: hex(i1), root: 2 }).ok).toBe(true);
      }
    });
  });

  // Root 4 follows root 3 and states no reset unless it is given one.
  describe("a reset counts once, for the root that states it and the exact index it names", () => {
    const G4 = generation("four");
    const root4 = (reset?: [number, string]) =>
      rootText({
        serial: 4,
        root: [...G4.root],
        release: [...G4.release],
        witnesses: [],
        log: [],
        test: false,
        thresholds: [2, 2, 0],
        custody: G4.custody,
        distinctCustody: true,
        distrust: [LOST?.kid as string],
        ...(reset === undefined ? {} : { reset }),
      });
    const at = (root: number, serial: number, prev: string) =>
      Buffer.from(
        indexText({ serial, prev, issued: T0 + 2 * DAY + serial * 1000, releases: [r14, r15] })
          .toString("latin1")
          .replace("\nroot 2\n", `\nroot ${root}\n`),
        "latin1",
      );
    const from1 = root3([1, hex(i1)]);
    const i65 = at(3, 65, hex(i1));
    /** The directory for r15 whose index.txt TOP is signed under root 4, over CARRIED indexes that root 3 signed. */
    function under4(three: Buffer, four: Buffer, top: Buffer, serial: number, carried: [number, Buffer][]): Files {
      const files = rotatedDir(three, top, serial, carried);
      files["root/4.txt"] = four;
      for (const s of rootSigs(four, [...distinctPair(G3), ...distinctPair(G4)]))
        files[`root/4.txt.${s.kid}.sig`] = s.bytes;
      for (const name of Object.keys(files)) if (name.startsWith("index.txt.")) delete files[name];
      for (const s of sign(top, serial, [G4.release[0], G4.release[1]])) files[`index.txt.${s.kid}.sig`] = s.bytes;
      return files;
    }
    /** A03 neither asks nor puts, and the gate still loads the release it held. */
    async function refused(bucket: Bucket, files: Files, why: string) {
      const before = new Map(bucket.objects);
      const aws = installerAws(bucket);
      const stored = await readStoredIndex(aws, BUCKET, ACCOUNT);
      if (!stored.ok) throw new Error(stored.unread);
      const asked: string[] = [];
      const said: string[] = [];
      const dir = load(files);
      const out = await walkA03({
        aws,
        dir,
        stored: stored.stored,
        bucket: BUCKET,
        account: ACCOUNT,
        ask: (step) => {
          asked.push(step);
          return Promise.resolve(step);
        },
        say: (l) => said.push(...l),
      });
      expect(out, said.join("\n")).toBeNull();
      expect(asked).toEqual([]);
      expect(said.join("\n")).toContain(why);
      expect(aws.calls.filter((c) => c.action === "PutObject")).toEqual([]);
      expect(bucket.objects).toEqual(before);
      expect(a03Plan(dir, BUCKET, stored.stored)).toMatchObject({ ok: false, unread: expect.stringContaining(why) });
    }
    async function recoveredAt65(): Promise<Bucket> {
      const bucket = await storedAt1();
      expect((await adopt(bucket, rotatedDir(from1, i65, 65, [[1, i1]]))).out).toMatchObject({ ok: true });
      expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored: [65] });
      return bucket;
    }

    it("puts nothing for an index under root 4 that only root 3's reset would let back", async () => {
      const bucket = await storedAt1();
      const top = at(4, 130, hex(i1));
      const carried: [number, Buffer][] = [[1, i1]];
      await refused(bucket, under4(from1, root4(), top, 130, carried), "indexes 2 to 129 are missing");
      expect(await gateLoads(bucket, r14)).toMatchObject({ ok: true, stored: [] });
      // The same index is taken when root 4 itself states the reset.
      const own = under4(from1, root4([1, hex(i1)]), top, 130, carried);
      expect((await adopt(bucket, own)).out).toMatchObject({ ok: true });
      expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored: [130] });
    });

    it("puts nothing for a second use of a reset the install has moved past", async () => {
      const bucket = await recoveredAt65();
      const again = rotatedDir(from1, at(3, 66, hex(i1)), 66, [[1, i1]]);
      await refused(bucket, again, "this install already stored index 65 under root 3, which spends that reset");
      expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored: [], index: { serial: 65 } });
      // An index that extends index 65 is taken.
      const next = rotatedDir(from1, at(3, 66, hex(i65)), 66, [
        [1, i1],
        [65, i65],
      ]);
      expect(a03Plan(load(next), BUCKET, { serial: 65, sha256: hex(i65), root: 3 }).ok).toBe(true);
    });

    it("needs the stored index's root before it can take a reset past it", () => {
      const dir = load(rotatedDir(from1, i65, 65, [[1, i1]]));
      const plan = a03Plan(dir, BUCKET, { serial: 2, sha256: null, root: null });
      expect(plan.ok ? "planned" : plan.unread).toContain("setup could not read the index 2 this install stored");
      expect(a03Plan(dir, BUCKET, { serial: 2, sha256: hex("index 2"), root: 2 }).ok).toBe(true);
      expect(a03Plan(dir, BUCKET, { serial: 2, sha256: hex("index 2"), root: 3 }).ok).toBe(false);
    });

    it("puts nothing when the reset pairs the stored index's hash with another serial", async () => {
      const bucket = new Bucket();
      expect((await adopt(bucket, launcherDir(r14, i2, 2, [[1, i1]]))).out).toMatchObject({ ok: true });
      expect(await gateLoads(bucket, r14)).toMatchObject({ ok: true, stored: [2] });
      const wrongSerial = root3([1, hex(i2)]);
      const files = rotatedDir(wrongSerial, at(3, 65, hex(i2)), 65, [
        [1, i1],
        [2, i2],
      ]);
      await refused(bucket, files, `goes back to index 1 (${hex(i2).slice(0, 12)}) by a signed root's reset`);
      // With the serial it really has, the stored index is the target.
      const right = rotatedDir(root3([2, hex(i2)]), at(3, 65, hex(i2)), 65, [[2, i2]]);
      expect((await adopt(bucket, right)).out).toMatchObject({ ok: true });
      expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored: [65] });
    });

    it("names each index of a chain of resets, and none of the serials they set aside", async () => {
      const bucket = new Bucket();
      const wrong = indexText({ serial: 2, prev: hex(i1), releases: [r14], minimum: 99 });
      expect((await adopt(bucket, launcherDir(r14, wrong, 2))).out).toMatchObject({ ok: true });
      await gateLoads(bucket, r14);
      const files = under4(from1, root4([65, hex(i65)]), at(4, 130, hex(i65)), 130, [[1, i1]]);
      files["index/65.txt"] = i65;
      for (const s of sign(i65, 65, [G3.release[0], G3.release[1]])) files[`index/65.txt.${s.kid}.sig`] = s.bytes;
      expect(load(files).bytes.indexes.map((i) => i.serial)).toEqual([1, 65, 130]);
      const { out, said } = await adopt(bucket, files);
      expect(out, said).toMatchObject({ ok: true });
      expect(said).toContain("A03 stocks indexes 1, 65 and 130 (this install stored 2).");
      expect(await gateLoads(bucket, r15)).toMatchObject({ ok: true, stored: [65, 130] });
    });
  });

  it("refuses at A03 the same index under a root that resets nothing", async () => {
    const wrong = indexText({ serial: 2, prev: hex(i1), releases: [r14], minimum: 99 });
    const bucket = new Bucket();
    await adopt(bucket, launcherDir(r14, wrong, 2));
    await gateLoads(bucket, r14);
    const { out, said } = await adopt(
      bucket,
      rotatedDir(root3(), top3({ serial: 3, prev: hex(i1), releases: [r14, r15] }), 3, []),
    );
    expect(out).toBeNull();
    expect(said).toContain("index 3 does not follow the index 2 this install stored");
  });
});
