import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { Bucket, DAY, hex, indexText, type Rel, release as stockedRelease, T0 } from "../gate/__fixtures__/stocked.js";
import { loadRelease } from "../gate/release-load.js";
import { AwsCallError } from "../install/aws-call.js";
import { CHAIN_ROOT1, CHAIN_ROOT2, distinctPair, G2, G3, root2Sigs, rootSigs } from "../release/__fixtures__/chain.js";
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
    expect(serials(badSig)).toEqual([3]);
  });

  it("ends the carried run at an index the current roots refuse, keeping the newer ones", () => {
    const [k0, , k2] = G2.release;
    const root3 = rootText({
      serial: 3,
      root: [...G3.root],
      release: [...G3.release],
      witnesses: [],
      log: [],
      test: false,
      thresholds: [2, 2, 0],
      custody: G3.custody,
      distinctCustody: true,
      distrust: [k2?.kid as string],
    });
    const files = launcherDir(r15, i3, 3, [
      [1, i1],
      [2, i2],
    ]);
    files["root/3.txt"] = root3;
    for (const s of rootSigs(root3, [...distinctPair(G2), ...distinctPair(G3)]))
      files[`root/3.txt.${s.kid}.sig`] = s.bytes;
    for (const k of Object.keys(files)) if (k.startsWith("index/1.txt.")) delete files[k];
    for (const s of sign(i1, 1, [k0, k2])) files[`index/1.txt.${s.kid}.sig`] = s.bytes;
    expect(load(files).bytes.indexes.map((i) => i.serial)).toEqual([2, 3]);
  });

  it("refuses at A03 a backfill whose load manifest would pass the gate's line limit", () => {
    const dir = load(launcherDir(r15, i3, 3, [[2, i2]]));
    const many = Array.from({ length: MAX_STOCK_LINES }, (_, n) => ({ serial: n + 2, bytes: i2 }));
    const big = { ...dir, bytes: { ...dir.bytes, indexes: [...many, ...dir.bytes.indexes.slice(-1)] } };
    const plan = a03Plan(big, BUCKET, { serial: 1, sha256: hex(i1) });
    expect(plan.ok ? "planned" : plan.unread).toContain(`past the install service's ${MAX_STOCK_LINES}`);
  });

  it("stocks the index between through A03, and the gate then loads the release", async () => {
    const bucket = await storedAt1();
    const aws = installerAws(bucket);
    const stored = await readStoredIndex(aws, BUCKET, ACCOUNT);
    expect(stored).toEqual({ ok: true, stored: { serial: 1, sha256: hex(i1) } });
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
    const stored: StoredIndex = { serial: 1, sha256: hex(i1) };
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
    const plan = a03Plan(load(launcherDir(r15, other3, 3, [[2, other2]])), BUCKET, { serial: 1, sha256: hex(i1) });
    expect(plan.ok ? "planned" : plan.unread).toContain("index 2 does not follow the index 1 this install stored");
  });

  it("stocks the release's own index alone for a fresh install, or one already at or past it", () => {
    const dir = load(launcherDir(r15, i3, 3, [[2, i2]]));
    for (const stored of [null, { serial: 3, sha256: hex(i3) }, { serial: 2, sha256: hex(i2) }] as StoredIndex[]) {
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
