import { describe, expect, it } from "vitest";
import { applierRelease } from "../applier/release.js";
import { Bucket, DAY, hex, indexText, release as stockedRelease, T0 } from "../gate/__fixtures__/stocked.js";
import { loadRelease, stockKey, verifyStocked } from "../gate/release-load.js";
import { AwsCallError } from "../install/aws-call.js";
import { DEPLOYMENT_TEMPLATE_FILES, HUB_DEPLOYMENT_ARCHIVES } from "../install/deployment-intent.js";
import { CHAIN_ROOT1, CHAIN_ROOT2, G1, G2, root2Sigs, samePair } from "../release/__fixtures__/chain.js";
import { INDEX_NAMESPACE, PUBLICATION_HOLD_MS } from "../release/index.js";
import { RELEASE_NAMESPACE } from "../release/verify.js";
import { type Held, ISSUED, mounted, NEWER, OLDER, writeOnceAws } from "./__fixtures__/restocked.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { walkA03 } from "./a03.js";
import {
  deploymentReleaseReady,
  offerProtectedIndex,
  protectedReleaseProof,
  publishDeploymentRelease,
} from "./bootstrap/release-proof.js";
import { publishWithCause } from "./dispatch.js";
import { loadReleaseDir } from "./release-dir.js";

// End to end: a release directory as the launcher stores it (release, index, root 2 and its signatures) is verified by
// setup from the built-in root, stocked by A03, and then read back by the gate from the stock alone; a directory whose
// root chain does not verify never gets as far as a put.

type Files = Record<string, Uint8Array>;
const dirIo = (files: Files) => ({
  read: (p: string) => files[p.replace(/^\/release\//, "")] ?? null,
  list: (d: string) => {
    const prefix = d.replace(/^\/release\/?/, "");
    return Object.keys(files)
      .filter((n) => (prefix === "" ? !n.includes("/") : n.startsWith(`${prefix}/`)))
      .map((n) => (prefix === "" ? n : n.slice(prefix.length + 1)));
  },
});

// A release under root 2 (the fixture manifest names root 2), the text and json the launcher stores.
const params = Buffer.from('{"v":1}\n');
const release = stockedRelease({
  edit(files) {
    files["params.json"] = { bytes: params.length, sha256: hex(params), delivery: ["bucket"] };
  },
});
const rel = { text: release.text, manifest: release.m };
const m = rel.manifest;

function launcherDir(o: { rootSigs?: ReturnType<typeof root2Sigs>; offered?: typeof release } = {}): Files {
  const offered = o.offered ?? release;
  const idx = indexText({ serial: 1, releases: [offered] });
  const files: Files = { "release.txt": offered.text, "index.txt": idx, "params.json": params };
  for (const k of [G2.release[0], G2.release[1]]) {
    files[`release.txt.${k?.kid}.sig`] = Buffer.from(k?.sign(offered.text, RELEASE_NAMESPACE) ?? "");
    files[`index.txt.${k?.kid}.sig`] = Buffer.from(k?.sign(idx, INDEX_NAMESPACE, { counter: 1 }) ?? "");
  }
  files["root/2.txt"] = CHAIN_ROOT2;
  for (const s of o.rootSigs ?? root2Sigs()) files[`root/2.txt.${s.kid}.sig`] = s.bytes;
  return files;
}

describe("a release under root 2, from the launcher's directory to the gate", () => {
  it("publishes incoming deployment artifacts before the release completion record", async () => {
    const names = [
      ...DEPLOYMENT_TEMPLATE_FILES,
      ...Object.values(HUB_DEPLOYMENT_ARCHIVES),
      "wardensec-applier.zip",
      "wardensec-gate.zip",
      "wardensec-signer.zip",
      "wardensec-verifier.zip",
      "wardensec-fence-writer.zip",
    ];
    const files = Object.fromEntries(names.map((name) => [name, Buffer.from(name)]));
    const offered = stockedRelease({
      edit(signed) {
        for (const [name, bytes] of Object.entries(files))
          signed[name] = { ...signed[name], bytes: bytes.length, sha256: hex(bytes), delivery: ["bucket"] };
        signed["params.json"] = { bytes: params.length, sha256: hex(params), delivery: ["bucket"] };
      },
    });
    const loaded = loadReleaseDir(
      dirIo({ ...files, ...launcherDir({ offered }), "publication.txt": Buffer.from("2026-01-01T01:00:00Z\n") }),
      "/release",
      { builtInRoot: CHAIN_ROOT1 },
    );
    if (!loaded.ok) throw new Error(loaded.why);
    const stored = new Map<string, string>();
    const aws = recordingAws({
      "s3:PutObject": ({ Key, ChecksumSHA256 }) => {
        stored.set(String(Key), String(ChecksumSHA256));
        return { VersionId: "protected-version" };
      },
      "s3:HeadObject": ({ Key }) => {
        const checksum = stored.get(String(Key));
        if (checksum === undefined) throw new AwsCallError("s3", "HeadObject", "NotFound", 404);
        return { VersionId: "protected-version", ChecksumSHA256: checksum };
      },
    });
    const custody = { account: "111122223333", region: "us-east-1", installId: "abcd2345", aws };
    const verified = loaded.release.verified;
    await expect(
      publishDeploymentRelease(custody, verified, () => Buffer.from("changed file"), loaded.bytes),
    ).resolves.toEqual({ ok: false, cause: "the release's signed index or parameter proof is unread" });
    expect(aws.calls).toHaveLength(0);
    await expect(publishDeploymentRelease(custody, verified, loaded.release.read, loaded.bytes)).resolves.toEqual({
      ok: true,
    });
    expect(aws.calls.at(-1)?.input).toMatchObject({ Key: stockKey(verified.release_sha256), IfNoneMatch: "*" });
    await expect(deploymentReleaseReady(custody, verified)).resolves.toBe(true);
    const gate = files["wardensec-gate.zip"];
    if (!gate) throw new Error("the verified gate archive is missing");
    stored.delete(`code/${hex(gate)}`);
    await expect(deploymentReleaseReady(custody, verified)).resolves.toBe(false);
  });
  // A bundle carries no publication receipt (the launcher never trusts a bundle's headers), so an upgrade from one
  // reads no publication time. Its deployment artifacts are still stocked: the applier permits the release as soon as
  // the publication record is stocked and the signed checks pass, with no post-stocking hold of its own.
  it("stocks a bundle's release with no publication receipt, and the applier permits it as soon as it is stocked", async () => {
    const names = [
      ...DEPLOYMENT_TEMPLATE_FILES,
      ...Object.values(HUB_DEPLOYMENT_ARCHIVES),
      "wardensec-applier.zip",
      "wardensec-gate.zip",
      "wardensec-signer.zip",
      "wardensec-verifier.zip",
      "wardensec-fence-writer.zip",
    ];
    const files = Object.fromEntries(names.map((name) => [name, Buffer.from(name)]));
    const offered = stockedRelease({
      edit(signed) {
        for (const [name, bytes] of Object.entries(files))
          signed[name] = { ...signed[name], bytes: bytes.length, sha256: hex(bytes), delivery: ["bucket"] };
        signed["params.json"] = { bytes: params.length, sha256: hex(params), delivery: ["bucket"] };
      },
    });
    const loaded = loadReleaseDir(dirIo({ ...files, ...launcherDir({ offered }) }), "/release", {
      builtInRoot: CHAIN_ROOT1,
    });
    if (!loaded.ok) throw new Error(loaded.why);
    expect(loaded.bytes.publishedAt).toBeUndefined();
    const bucket = new Bucket();
    const aws = recordingAws({
      "s3:PutObject": ({ Key, Body }) => {
        bucket.objects.set(String(Key), Buffer.from(Body as Uint8Array));
        return { VersionId: "protected-version" };
      },
      "s3:HeadObject": ({ Key }) => {
        const held = bucket.objects.get(String(Key));
        if (held === undefined) throw new AwsCallError("s3", "HeadObject", "NotFound", 404);
        return { VersionId: "protected-version", ChecksumSHA256: Buffer.from(hex(held), "hex").toString("base64") };
      },
    });
    const custody = { account: "111122223333", region: "us-east-1", installId: "abcd2345", aws };
    const verified = loaded.release.verified;
    await expect(deploymentReleaseReady(custody, verified)).resolves.toBe(false);
    await expect(publishDeploymentRelease(custody, verified, loaded.release.read, loaded.bytes)).resolves.toEqual({
      ok: true,
    });
    // A rerun of the upgrade finds the stocked release and goes straight on to its review.
    await expect(deploymentReleaseReady(custody, verified)).resolves.toBe(true);
    const record = `publication/${verified.release_sha256}`;
    expect(Buffer.from(bucket.objects.get(record) ?? "").toString()).toBe(verified.text.created);
    // Retrying online with a later publication receipt writes byte-identical bytes and never trips RELEASE_OBJECT_TAMPERED.
    await expect(
      publishDeploymentRelease(custody, verified, loaded.release.read, {
        ...loaded.bytes,
        publishedAt: "2027-04-06T00:00:00Z",
      }),
    ).resolves.toEqual({ ok: true });
    expect(aws.calls.filter((c) => c.action === "PutObject").at(-1)?.input).toMatchObject({
      Key: stockKey(verified.release_sha256),
      IfNoneMatch: "*",
    });
    // Stocked a day after the signed date: readiness follows the stocking, whatever the record says. Rewriting the
    // record's body backdates nothing: the permit follows only the stocked record's presence and the signed checks.
    const stockedAt = T0 + 86_400_000;
    const store = {
      get: (key: string) => bucket.get(key),
      list: (prefix: string) => bucket.list(prefix),
      firstSeen: (key: string) => Promise.resolve(bucket.objects.has(key) ? stockedAt : null),
    };
    const at = (now: number) => ({
      release_sha256: verified.release_sha256,
      builtInRoot: CHAIN_ROOT1,
      now,
      allowCandidate: false,
    });
    expect(await applierRelease(store, at(stockedAt), offered.m.seq)).toMatchObject({
      release_sha256: verified.release_sha256,
    });
    bucket.objects.set(record, Buffer.from("2000-01-01T00:00:00Z"));
    expect(await applierRelease(store, at(stockedAt), offered.m.seq)).toMatchObject({
      release_sha256: verified.release_sha256,
    });
    expect(await applierRelease(store, at(stockedAt + 60_000), offered.m.seq)).toMatchObject({
      release_sha256: verified.release_sha256,
    });
    bucket.objects.delete(record);
    expect(await applierRelease(store, at(stockedAt + 60_000), offered.m.seq)).toEqual({
      state: "publication_unread",
    });
  });

  // Each stop of the stocking says which one it was, and writes nothing after it.
  it.each([
    ["a missing archive", "the release lists no wardensec-fence-writer.zip"],
    ["changed bytes", "wardensec-gate.zip: the bytes differ from the release's line"],
    ["a put with no version", "s3:PutObject templates/"],
    ["a signing stop", "signing wardensec-gate.zip stopped: the hub's signing profile name is not usable"],
    ["a refused put", "s3:PutObject (AccessDenied)"],
  ])("names %s", async (what, cause) => {
    const names = [
      ...DEPLOYMENT_TEMPLATE_FILES,
      ...Object.values(HUB_DEPLOYMENT_ARCHIVES),
      "wardensec-applier.zip",
      "wardensec-gate.zip",
      "wardensec-signer.zip",
      "wardensec-verifier.zip",
      "wardensec-fence-writer.zip",
    ];
    const files = Object.fromEntries(names.map((name) => [name, Buffer.from(name)]));
    const offered = stockedRelease({
      edit(signed) {
        for (const [name, bytes] of Object.entries(files))
          signed[name] = { ...signed[name], bytes: bytes.length, sha256: hex(bytes), delivery: ["bucket"] };
        signed["params.json"] = { bytes: params.length, sha256: hex(params), delivery: ["bucket"] };
      },
    });
    const loaded = loadReleaseDir(dirIo({ ...files, ...launcherDir({ offered }) }), "/release", {
      builtInRoot: CHAIN_ROOT1,
    });
    if (!loaded.ok) throw new Error(loaded.why);
    const aws = recordingAws({
      "s3:PutObject": () => {
        if (what === "a refused put") throw new AwsCallError("s3", "PutObject", "AccessDenied", 403);
        return what === "a put with no version" ? {} : { VersionId: "protected-version" };
      },
    });
    const custody = { account: "111122223333", region: "us-east-1", installId: "abcd2345", aws };
    const read = (name: string) =>
      what === "changed bytes" && name === "wardensec-gate.zip" ? Buffer.from("changed") : loaded.release.read(name);
    const signCode = async () =>
      what === "a signing stop"
        ? {
            ok: false as const,
            cause: "signing wardensec-gate.zip stopped: the hub's signing profile name is not usable",
          }
        : { ok: true as const };
    const listed = loaded.release.verified;
    const verified =
      what === "a missing archive"
        ? {
            ...listed,
            text: { ...listed.text, files: listed.text.files.filter((f) => f.name !== "wardensec-fence-writer.zip") },
          }
        : listed;
    const published = publishDeploymentRelease(custody, verified, read, loaded.bytes, signCode);
    if (what === "a refused put") {
      await expect(published).rejects.toBeInstanceOf(AwsCallError);
      expect(await publishWithCause(custody, () => published)()).toEqual({ ok: false, cause });
      return;
    }
    const got = await published;
    expect(got.ok).toBe(false);
    expect(got.ok ? "" : got.cause).toContain(cause);
    const stock = stockKey(loaded.release.verified.release_sha256);
    expect(aws.calls.some((c) => c.input.Key === stock)).toBe(false);
    if (what === "a missing archive" || what === "changed bytes") expect(aws.calls).toEqual([]);
  });

  it("lets the applier verify the same protected proof it receives from the approved setup", async () => {
    const publishedAt = "2026-01-01T01:00:00Z";
    const files = { ...launcherDir(), "publication.txt": Buffer.from(`${publishedAt}\n`) };
    const loaded = loadReleaseDir(dirIo(files), "/release", { builtInRoot: CHAIN_ROOT1 });
    if (!loaded.ok) throw new Error(loaded.why);
    expect(loaded.bytes.publishedAt).toBe(publishedAt);
    const objects = protectedReleaseProof(loaded.release.verified, loaded.release.read, loaded.bytes);
    if (objects === null) throw new Error("the protected proof was refused");
    const bucket = new Bucket();
    for (const { key, bytes } of objects) bucket.objects.set(key, bytes);
    const store = {
      get: (key: string) => bucket.get(key),
      list: (prefix: string) => bucket.list(prefix),
      firstSeen: (key: string) => Promise.resolve(bucket.objects.has(key) ? Date.parse(publishedAt) : null),
    };
    const options = {
      release_sha256: release.sha,
      builtInRoot: CHAIN_ROOT1,
      now: T0 + PUBLICATION_HOLD_MS + 60_000,
      allowCandidate: false,
    };
    expect(await applierRelease(store, options, m.seq)).toMatchObject({ release_sha256: release.sha });
    expect(await applierRelease(store, options, m.seq + 1)).toBeNull();
    bucket.objects.delete(`publication/${release.sha}`);
    expect(await applierRelease(store, options, m.seq)).toEqual({ state: "publication_unread" });
  });
  it("is verified, stocked with its roots, and loads back from the stock under the root built into the gate", async () => {
    const files = launcherDir();
    const loaded = loadReleaseDir(dirIo(files), "/release", { builtInRoot: CHAIN_ROOT1 });
    expect(loaded.ok ? "ok" : loaded.why).toBe("ok");
    if (!loaded.ok) return;
    // Every file of the release is registry-delivered here, so only its own objects are stocked.
    const verified = {
      ...loaded.release.verified,
      manifest: {
        ...loaded.release.verified.manifest,
        files: Object.fromEntries(
          Object.entries(loaded.release.verified.manifest.files).map(([n, f]) => [
            n,
            { ...f, delivery: ["registry" as const] },
          ]),
        ),
      },
    };
    const bucket = new Bucket();
    const aws = recordingAws({
      "s3:PutObject": (i) => {
        const key = String(i.Key);
        if (bucket.objects.has(key)) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
        bucket.objects.set(key, i.Body as Uint8Array);
        return { VersionId: "v1" };
      },
    });
    const out = await walkA03({
      aws,
      dir: { release: { ...loaded.release, verified }, bytes: loaded.bytes },
      bucket: "wardensec-release-111122223333-abcd2345",
      account: "111122223333",
      ask: async () => "A03",
      say: () => undefined,
    });
    expect(out).toMatchObject({ ok: true });
    expect(bucket.objects.has(stockKey(release.sha))).toBe(true);
    // The gate holds only root 1 in its own code; the rest of the chain comes from what A03 stocked.
    const stock = await verifyStocked(bucket, release.sha, CHAIN_ROOT1);
    expect(stock.ok ? [...stock.roots.roots.keys()] : stock).toEqual([1, 2]);
    const got = await loadRelease(bucket, {
      release_sha256: release.sha,
      index_chain: [hex(files["index.txt"] as Uint8Array)],
      builtInRoot: CHAIN_ROOT1,
      allowTestRoots: false,
      now: T0 + 60_000,
      allowCandidate: false,
    });
    expect(got).toMatchObject({ ok: true, entry: { seq: m.seq } });
  });

  it("is refused by setup before any put when the directory's root 2 lacks two custodies of root 1", () => {
    const files = launcherDir({ rootSigs: root2Sigs({ prev: samePair(G1) }) });
    const out = loadReleaseDir(dirIo(files), "/release", { builtInRoot: CHAIN_ROOT1 });
    expect(out).toMatchObject({ ok: false, why: expect.stringContaining("ROOT_CUSTODY_DUPLICATE") });
  });
});

// A release's load manifest is write-once and names the index it was stocked under. A return to the release comes under
// a later index, so its manifest differs from the one held.
describe("a return to a release stocked under an earlier index", () => {
  const TEMPLATES = "wardensec-templates-111122223333-us-east-1-abcd2345";
  const KEY = `${TEMPLATES}/${stockKey(OLDER.sha)}`;
  const TRUST = { builtInRoot: CHAIN_ROOT1 };
  const TAMPERED = "RELEASE_OBJECT_TAMPERED";

  async function stocked() {
    const s3 = writeOnceAws();
    const custody = { account: "111122223333", region: "us-east-1", installId: "abcd2345", aws: s3.aws };
    const publish = (
      serial: number,
      r = OLDER,
      trust: Parameters<typeof publishDeploymentRelease>[5] = TRUST,
    ): ReturnType<typeof publishDeploymentRelease> => {
      const { release: dir, bytes } = mounted(serial, r);
      return publishDeploymentRelease(custody, dir.verified, dir.read, bytes, undefined, trust);
    };
    const offers = () => s3.bucket(TEMPLATES).list("stock/index/");
    const permitted = (now: number) =>
      applierRelease(
        s3.bucket(TEMPLATES),
        { release_sha256: OLDER.sha, builtInRoot: CHAIN_ROOT1, now, allowCandidate: false },
        OLDER.m.seq,
      );
    expect(await publish(1)).toEqual({ ok: true });
    const first = s3.held.get(KEY);
    if (first === undefined) throw new Error("the load manifest was not stocked");
    return { ...s3, custody, publish, offers, permitted, first };
  }

  it("keeps the first load manifest and offers the later index, so the applier permits it past the first's expiry", async () => {
    const s = await stocked();
    const now = ISSUED(2) + DAY;
    expect(await s.permitted(ISSUED(1) + DAY)).toMatchObject({ release_sha256: OLDER.sha });
    expect(await s.permitted(now)).toBeNull();
    // The same index again finds the same manifest, and has nothing to offer.
    expect(await s.publish(1)).toEqual({ ok: true });
    expect(await s.offers()).toEqual([]);

    expect(await s.publish(2)).toEqual({ ok: true });
    expect(s.held.get(KEY)).toBe(s.first);
    const [offer, ...more] = await s.offers();
    expect(more).toEqual([]);
    const written = s.held.get(`${TEMPLATES}/${offer}`);
    expect(offer).toBe(`stock/index/${hex(written?.bytes ?? "")}.txt`);
    expect(written?.head.VersionId).toMatch(/^v-\d+$/);
    expect(s.puts().at(-1)?.input).toMatchObject({ Key: offer, IfNoneMatch: "*", ExpectedBucketOwner: "111122223333" });
    expect(await s.permitted(now)).toMatchObject({ release_sha256: OLDER.sha });

    // Away to the newer release and back under a third index, and a rerun of that return.
    expect(await s.publish(2, NEWER)).toEqual({ ok: true });
    expect(await s.permitted(ISSUED(3) + DAY)).toBeNull();
    for (const _ of ["return", "rerun"]) expect(await s.publish(3)).toEqual({ ok: true });
    expect(s.held.get(KEY)).toBe(s.first);
    expect(await s.offers()).toHaveLength(2);
    expect(await s.permitted(ISSUED(3) + DAY)).toMatchObject({ release_sha256: OLDER.sha });
  });

  const edited = (from: RegExp, to: string) => (held: Held) =>
    Buffer.from(Buffer.from(held.bytes).toString("latin1").replace(from, to), "latin1");
  it.each<[string, (held: Held) => Uint8Array]>([
    ["is not a manifest", () => Buffer.from("not a manifest\n")],
    ["names another release.json", edited(/^json sha256:[0-9a-f]{64}$/m, `json sha256:${hex("another")}`)],
    [
      "names an object that is not stored",
      edited(/^(sig release\.txt \S+ sha256:)[0-9a-f]{64}$/m, `$1${hex("absent")}`),
    ],
    ["is larger than a manifest can be", (held) => Buffer.concat([held.bytes, Buffer.alloc(1024 * 1024, "\n")])],
  ])("refuses a held manifest that %s", async (_what, change) => {
    const s = await stocked();
    s.put(KEY, change(s.first));
    await expect(s.publish(2)).rejects.toMatchObject({ code: TAMPERED, message: expect.stringContaining("checksum") });
    expect(await s.offers()).toEqual([]);
  });

  it("refuses another release's manifest, bytes that are not the checksum's, and a manifest it cannot verify", async () => {
    const s = await stocked();
    expect(await s.publish(2, NEWER)).toEqual({ ok: true });
    const other = s.held.get(`${TEMPLATES}/${stockKey(NEWER.sha)}`);
    if (other === undefined) throw new Error("the newer release was not stocked");
    s.held.set(KEY, other);
    await expect(s.publish(3)).rejects.toMatchObject({ code: TAMPERED });
    s.held.set(KEY, { ...s.first, bytes: Buffer.concat([s.first.bytes, Buffer.from("\n")]) });
    await expect(s.publish(3)).rejects.toMatchObject({ code: TAMPERED });
    s.held.set(KEY, s.first);
    // No root to verify it from, and a root that did not sign it. The default is the root this build ships.
    for (const trust of [null, { builtInRoot: CHAIN_ROOT2 }, undefined])
      await expect(
        (() => {
          const { release: dir, bytes } = mounted(3);
          return publishDeploymentRelease(s.custody, dir.verified, dir.read, bytes, undefined, trust);
        })(),
      ).rejects.toMatchObject({ code: TAMPERED });
    expect(await s.offers()).toEqual([]);
    expect(await s.publish(3)).toEqual({ ok: true });
  });

  // An equal checksum does not excuse storage setup never writes.
  it.each([
    ["another storage class", { StorageClass: "GLACIER" }, "storage class"],
    ["a KMS key", { ServerSideEncryption: "aws:kms", SSEKMSKeyId: "key" }, "encryption"],
    ["a KMS key id alone", { SSEKMSKeyId: "key" }, "encryption"],
    ["a customer key", { SSECustomerAlgorithm: "AES256" }, "encryption"],
    ["no encryption", { ServerSideEncryption: undefined }, "encryption"],
    ["no version", { VersionId: undefined }, "version"],
    ["the null version", { VersionId: "null" }, "version"],
  ])("refuses a held manifest stored with %s", async (_what, head, field) => {
    const s = await stocked();
    s.held.set(KEY, { ...s.first, head: { ...s.first.head, ...head } });
    for (const serial of [1, 2])
      await expect(s.publish(serial)).rejects.toMatchObject({
        code: TAMPERED,
        message: expect.stringContaining(field),
      });
    expect(await s.offers()).toEqual([]);
  });

  it("offers a later index beside a staged release, once, and nothing under the index it was stocked with", async () => {
    const s = await stocked();
    const offer = (serial: number) => {
      const { release: dir, bytes } = mounted(serial);
      return offerProtectedIndex(s.custody, dir.verified, bytes);
    };
    const before = s.puts().length;
    expect(await offer(1)).toEqual({ ok: true });
    expect(s.puts()).toHaveLength(before);

    expect(await offer(2)).toEqual({ ok: true });
    const held = s.held.size;
    expect(await offer(2)).toEqual({ ok: true });
    expect(s.held.size).toBe(held);
    expect(s.held.get(KEY)).toBe(s.first);
    expect(await s.offers()).toHaveLength(1);
    expect(s.puts().every(({ input }) => input.IfNoneMatch === "*")).toBe(true);
    expect(await s.permitted(ISSUED(2) + DAY)).toMatchObject({ release_sha256: OLDER.sha });
    // The administrator's session lists nothing in this store.
    expect(s.aws.calls.map(({ action }) => action)).not.toContain("ListObjectsV2");
  });

  it("offers no index where the release is not stored, or where an object has no pinned version", async () => {
    const s = await stocked();
    const { release: dir, bytes } = mounted(2);
    const offer = () => offerProtectedIndex(s.custody, dir.verified, bytes);
    const before = s.puts().length;
    const cause = `the deployment store holds no pinned version of ${stockKey(OLDER.sha)}`;
    s.held.set(KEY, { ...s.first, head: { ...s.first.head, VersionId: "null" } });
    expect(await offer()).toEqual({ ok: false, cause });
    s.held.delete(KEY);
    expect(await offer()).toEqual({ ok: false, cause });
    expect(s.puts()).toHaveLength(before);

    s.held.set(KEY, s.first);
    const call = s.aws.call.bind(s.aws);
    s.aws.call = async (service, action, input, out, ...rest) => {
      const answer = await call(service, action, input, out, ...rest);
      return action === "PutObject" && String(input.Key).startsWith("stock/index/") ? out.parse({}) : answer;
    };
    expect(await offer()).toEqual({
      ok: false,
      cause: expect.stringMatching(/^s3:PutObject stock\/index\/[0-9a-f]{64}\.txt returned no object version$/),
    });
  });

  it("names a refused read of the held manifest as the refusal it is, and offers nothing", async () => {
    const s = await stocked();
    const call = s.aws.call.bind(s.aws);
    s.aws.call = (service, action, ...rest) =>
      action === "GetObject"
        ? Promise.reject(new AwsCallError("s3", "GetObject", "AccessDenied", 403))
        : call(service, action, ...rest);
    expect(await publishWithCause(s.custody, () => s.publish(2))()).toEqual({
      ok: false,
      cause: "s3:GetObject (AccessDenied)",
    });
    expect(await s.offers()).toEqual([]);
  });
});
