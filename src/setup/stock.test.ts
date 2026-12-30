import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { releaseObjectKey } from "../install/contract.js";
import { codeRecordKey, parseStock, releaseCodeKey, stockKey } from "../release/stock.js";
import { recordingAws, sha256, verifiedWith } from "./__fixtures__/verified.js";
import { stockIndexOffer, stockManifestText, stockObjects } from "./stock.js";

// Bytes hashed before put; 412 with equal checksum is reuse; different checksum stops with
// exit 65; signatures, roots and index stocked with the manifest.

const ACCOUNT = "111122223333";
const BUCKET = "wardensec-release-111122223333-abcd2345";
const enc = (s: string) => new TextEncoder().encode(s);
const b64 = (b: Uint8Array) => createHash("sha256").update(b).digest("base64");

const GATE_ZIP = enc("gate zip");
const PARAMS = enc('{"params":[]}');
const HUB = enc("hub template");
const release0 = verifiedWith({
  "wardensec-gate.zip": { bytes: GATE_ZIP, delivery: ["bucket"] },
  "params.json": { bytes: PARAMS, delivery: ["bucket", "local"] },
  "wardensec-hub.yaml": { bytes: HUB, delivery: ["inline"] },
});
const RELEASE_TXT = enc("release text bytes");
const release = { ...release0, release_sha256: sha256(RELEASE_TXT) };
const files: Record<string, Uint8Array> = {
  "wardensec-gate.zip": GATE_ZIP,
  "params.json": PARAMS,
  "wardensec-hub.yaml": HUB,
};

// Every other bucket file in the sample release reads as the bytes its line was hashed from in the fixture.
function reader(over: Record<string, Uint8Array> = {}) {
  return (name: string): Uint8Array | null => {
    if (over[name] !== undefined) return over[name] ?? null;
    if (files[name] !== undefined) return files[name] ?? null;
    return null;
  };
}

// The sample manifest lists files with fixture hashes; mark every one we do not hold registry-only, which is the one
// delivery stocking skips (the image layouts reach the cluster by the pull-through cache).
const narrowed = {
  ...release,
  manifest: {
    ...release.manifest,
    files: Object.fromEntries(
      Object.entries(release.manifest.files).map(([n, f]) => [
        n,
        files[n] !== undefined ? f : { ...f, delivery: ["registry" as const] },
      ]),
    ),
  },
};

const input = {
  release: narrowed,
  releaseText: RELEASE_TXT,
  releaseJson: enc('{"v":2}'),
  sigs: [
    { file: "release.txt" as const, kid: "rel-a", bytes: enc("sig a") },
    { file: "release.txt" as const, kid: "rel-b", bytes: enc("sig b") },
  ],
  roots: [{ serial: 1, bytes: enc("root 1") }],
  indexes: [{ serial: 7, bytes: enc("index 7") }],
};

// A versioned bucket, as the base stack makes it (the subject changed; S3 answers every put with a version id).
function fakeS3(existing: Map<string, Record<string, unknown>> = new Map(), o: { unversioned?: boolean } = {}) {
  let n = 0;
  return recordingAws({
    "s3:PutObject": (i) => {
      const key = String(i.Key);
      if (existing.has(key)) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
      const VersionId = o.unversioned === true ? "null" : `Vx${++n}.example+version/id=`;
      existing.set(key, { ChecksumSHA256: i.ChecksumSHA256, ServerSideEncryption: "AES256", VersionId });
      return { VersionId };
    },
    "s3:HeadObject": (i) => existing.get(String(i.Key)) ?? {},
  });
}

const deps = (aws: ReturnType<typeof fakeS3>, read = reader()) => ({ aws, account: ACCOUNT, bucket: BUCKET, read });

describe("releaseObjectKey", () => {
  it("is sha256/<hex> and nothing else", () => {
    expect(releaseObjectKey("a".repeat(64))).toBe(`sha256/${"a".repeat(64)}`);
    for (const bad of ["", "A".repeat(64), "../x", "a".repeat(63)]) expect(() => releaseObjectKey(bad)).toThrow();
  });
});

describe("stockObjects", () => {
  it("puts every object add-only by its content address, with its checksum and the caller as bucket owner", async () => {
    const aws = fakeS3();
    const out = await stockObjects(deps(aws), input);
    if (!out.ok) throw new Error(JSON.stringify(out));
    const puts = aws.calls.filter((c) => c.action === "PutObject");
    // release files, release.txt/json, sigs, root, index, the zip at releases/, the code record, manifest
    expect(puts.length).toBe(3 + 2 + 2 + 1 + 1 + 1 + 1 + 1);
    for (const p of puts.filter((c) => String(c.input.Key).startsWith("sha256/"))) {
      const body = p.input.Body as Uint8Array;
      expect(p.input.Key).toBe(`sha256/${sha256(body)}`);
      expect(p.input.ChecksumSHA256).toBe(b64(body));
      expect(p.input.IfNoneMatch).toBe("*");
      expect(p.input.ExpectedBucketOwner).toBe(ACCOUNT);
      expect(p.input.Bucket).toBe(BUCKET);
    }
    // Subject changed: every file the gate may load is stocked, the inline template too (the gate plans it from the
    // bucket); only registry-only files, the image layouts, are not.
    expect(out.stocked.map((s) => s.what)).toContain("wardensec-hub.yaml");
    expect(out.stocked.map((s) => s.what)).toContain("wardensec-gate.zip");
    expect(out.stocked.map((s) => s.what)).toContain("params.json");
    const registryOnly = Object.entries(narrowed.manifest.files).find(([, f]) => f.delivery[0] === "registry")?.[0];
    expect(registryOnly).toBeDefined();
    expect(out.stocked.map((s) => s.what)).not.toContain(registryOnly);
  });

  it("hashes the bytes before the put: a file that changed since verification stops with no put of it", async () => {
    const aws = fakeS3();
    const out = await stockObjects(deps(aws, reader({ "params.json": enc("changed") })), input);
    expect(out).toMatchObject({ ok: false, code: "RELEASE_FILE_CHANGED", detail: "params.json", exit: 65 });
    const bodies = aws.calls.filter((c) => c.action === "PutObject").map((c) => sha256(c.input.Body as Uint8Array));
    expect(bodies).not.toContain(sha256(enc("changed")));
    // A release.txt that is not the verified release stops before anything.
    const aws2 = fakeS3();
    expect(await stockObjects(deps(aws2), { ...input, releaseText: enc("other") })).toMatchObject({
      code: "RELEASE_FILE_CHANGED",
    });
    expect(aws2.calls).toEqual([]);
  });

  it("treats a 412 with an equal checksum, STANDARD class and SSE-S3 as already stocked", async () => {
    const existing = new Map<string, Record<string, unknown>>([
      [
        `sha256/${sha256(GATE_ZIP)}`,
        { ChecksumSHA256: b64(GATE_ZIP), StorageClass: "STANDARD", ServerSideEncryption: "AES256" },
      ],
    ]);
    const aws = fakeS3(existing);
    const out = await stockObjects(deps(aws), input);
    if (!out.ok) throw new Error(JSON.stringify(out));
    expect(out.stocked.find((s) => s.what === "wardensec-gate.zip")?.state).toBe("present");
    const head = aws.calls.find((c) => c.action === "HeadObject");
    expect(head?.input).toMatchObject({ ChecksumMode: "ENABLED", ExpectedBucketOwner: ACCOUNT });
  });

  it("stops with RELEASE_OBJECT_TAMPERED and exit 65 naming the field that differs", async () => {
    const key = `sha256/${sha256(GATE_ZIP)}`;
    for (const [head, field] of [
      [{ ChecksumSHA256: b64(enc("other")), ServerSideEncryption: "AES256" }, "checksum"],
      [{ ChecksumSHA256: b64(GATE_ZIP), StorageClass: "GLACIER", ServerSideEncryption: "AES256" }, "storage class"],
      [{ ChecksumSHA256: b64(GATE_ZIP), ServerSideEncryption: "aws:kms", SSEKMSKeyId: "k" }, "encryption"],
      [{ ChecksumSHA256: b64(GATE_ZIP), ServerSideEncryption: "AES256", SSECustomerAlgorithm: "AES256" }, "encryption"],
    ] as const) {
      const aws = fakeS3(new Map([[key, head as Record<string, unknown>]]));
      const out = await stockObjects(deps(aws), input);
      expect(out).toEqual({ ok: false, code: "RELEASE_OBJECT_TAMPERED", detail: `${key} ${field}`, exit: 65 });
    }
  });

  // Subject changed: the manifest names release.json and goes to stock/<release_sha256>.txt, the key the gate's
  // loadRelease reads (src/gate/release-load.test.ts loads one stocked by this function back).
  it("stocks signatures, roots and indexes, and lists them with release.json in the manifest at the stock key", async () => {
    const aws = fakeS3();
    const out = await stockObjects(deps(aws), input);
    if (!out.ok) throw new Error(JSON.stringify(out));
    expect(out.manifest.text).toBe(
      [
        `index 7 sha256:${sha256(enc("index 7"))}`,
        `json sha256:${sha256(enc('{"v":2}'))}`,
        `root 1 sha256:${sha256(enc("root 1"))}`,
        `sig release.txt rel-a sha256:${sha256(enc("sig a"))}`,
        `sig release.txt rel-b sha256:${sha256(enc("sig b"))}`,
        "",
      ].join("\n"),
    );
    expect(out.manifest.key).toBe(stockKey(release.release_sha256));
    expect(out.manifest.key).toBe(`stock/${release.release_sha256}.txt`);
    expect(out.manifest.sha256).toBe(sha256(enc(out.manifest.text)));
    const last = aws.calls.filter((c) => c.action === "PutObject").at(-1);
    expect(last?.input.Key).toBe(out.manifest.key);
    for (const what of ["sig release.txt rel-a", "root 1", "index 7", "release.txt", "release.json"]) {
      expect(out.stocked.map((s) => s.what)).toContain(what);
    }
  });

  // (wiring audit 2, E6): the hub loads its functions' code by version from releases/<release>/<zip>.
  it("puts each bucket-delivered zip at releases/<release>/<zip>, add-only, and records its version", async () => {
    const aws = fakeS3();
    const out = await stockObjects(deps(aws), input);
    if (!out.ok) throw new Error(JSON.stringify(out));
    const key = releaseCodeKey(release.text.release, "wardensec-gate.zip");
    const put = aws.calls.find((c) => c.action === "PutObject" && c.input.Key === key);
    expect(put?.input).toMatchObject({ IfNoneMatch: "*", ChecksumSHA256: b64(GATE_ZIP), ExpectedBucketOwner: ACCOUNT });
    // Only zips: the inline template and params.json are not code a template loads by version.
    expect(aws.calls.filter((c) => String(c.input.Key).startsWith("releases/")).map((c) => c.input.Key)).toEqual([key]);
    const version = out.stocked.find((s) => s.key === key)?.version as string;
    expect(out.code).toEqual({
      key: codeRecordKey(release.release_sha256),
      entries: [{ zip: "wardensec-gate.zip", sha256: sha256(GATE_ZIP), version }],
    });
    const record = aws.calls.find((c) => c.input.Key === codeRecordKey(release.release_sha256));
    expect(new TextDecoder().decode(record?.input.Body as Uint8Array)).toBe(
      `code wardensec-gate.zip sha256:${sha256(GATE_ZIP)} ${version}\n`,
    );
    // The record goes in before the stock manifest, so a stocked release always has it.
    const keys = aws.calls.filter((c) => c.action === "PutObject").map((c) => c.input.Key);
    expect(keys.indexOf(codeRecordKey(release.release_sha256))).toBeLessThan(keys.indexOf(out.manifest.key));
  });

  it("a re-run finds the zip and its record there and the same, with the version S3 already gave it", async () => {
    const existing = new Map<string, Record<string, unknown>>();
    const first = await stockObjects(deps(fakeS3(existing)), input);
    const again = await stockObjects(deps(fakeS3(existing)), input);
    if (!first.ok || !again.ok) throw new Error("not stocked");
    expect(again.stocked.every((s) => s.state === "present")).toBe(true);
    expect(again.code).toEqual(first.code);
  });

  it("refuses a bucket that gives no object version: nothing could pin the code", async () => {
    const out = await stockObjects(deps(fakeS3(new Map(), { unversioned: true })), input);
    expect(out).toMatchObject({ ok: false, code: "RELEASE_STOCK_INPUT", exit: 65 });
  });

  it("refuses a key id that could shape the manifest", async () => {
    const aws = fakeS3();
    const out = await stockObjects(deps(aws), {
      ...input,
      sigs: [{ file: "release.txt", kid: "a\nroot 9 sha256:00", bytes: enc("x") }],
    });
    expect(out).toMatchObject({ ok: false, code: "RELEASE_STOCK_INPUT" });
  });
});

describe("a stock manifest carrying the index history", () => {
  it("parses 64 indexes, three signatures each, under the manifest's line bound", () => {
    const h = (s: string) => `sha256:${createHash("sha256").update(s).digest("hex")}`;
    const lines = [`json ${h("json")}`, `root 2 ${h("root 2")}`];
    for (let k = 0; k < 4; k++) lines.push(`sig release.txt wdr-${String(k).repeat(16)} ${h(`release ${k}`)}`);
    for (let k = 0; k < 4; k++) lines.push(`sig root wdr-${String(k).repeat(16)} ${h(`root ${k}`)}`);
    for (let n = 1; n <= 64; n++) {
      lines.push(`index ${n} ${h(`index ${n}`)}`);
      for (let k = 0; k < 3; k++) lines.push(`sig index.txt wdr-${String(k).repeat(16)} ${h(`index ${n} sig ${k}`)}`);
    }
    const stock = parseStock(enc(stockManifestText(lines)));
    expect(stock?.indexes.size).toBe(64);
    expect(stock?.sigs["index.txt"]).toHaveLength(192);
  });
});

describe("an index offered after the release was stocked", () => {
  const offer = {
    releaseJson: input.releaseJson,
    indexes: [{ serial: 8, bytes: enc("index 8") }],
    sigs: [...input.sigs, { file: "index.txt" as const, kid: "rel-a", bytes: enc("index sig a") }],
  };
  const rootSig = { file: "root" as const, kid: "root-a", bytes: enc("root sig a") };
  async function offered(over: Partial<Parameters<typeof stockIndexOffer>[1]>) {
    const bodies = new Map<string, Uint8Array>();
    const aws = recordingAws({
      "s3:PutObject": (i) => {
        bodies.set(String(i.Key), i.Body as Uint8Array);
        return { VersionId: "v1" };
      },
    });
    await stockIndexOffer({ aws, account: ACCOUNT, bucket: BUCKET }, { ...offer, ...over });
    const [key, bytes] = [...bodies].find(([k]) => k.startsWith("stock/index/")) ?? [];
    return { key, stock: parseStock(bytes ?? enc("")), bodies };
  }

  it("carries each root after root 1 with its signatures, so the gate can prove who signed the index", async () => {
    const roots = [{ serial: 2, bytes: enc("root 2") }];
    const { stock, bodies } = await offered({ roots, sigs: [...offer.sigs, rootSig] });
    expect(stock?.roots).toEqual(new Map([[2, sha256(enc("root 2"))]]));
    expect(stock?.sigs).toEqual({
      "release.txt": [],
      "index.txt": [sha256(enc("index sig a"))],
      root: [sha256(rootSig.bytes)],
    });
    expect(bodies.has(releaseObjectKey(sha256(enc("root 2"))))).toBe(true);
    expect(bodies.has(releaseObjectKey(sha256(rootSig.bytes)))).toBe(true);
  });

  it("is the same object as before while the release carries no newer root", async () => {
    const plain = await offered({});
    expect((await offered({ roots: [] })).key).toBe(plain.key);
    expect(plain.stock?.roots.size).toBe(0);
  });

  it("refuses an offer whose only signatures are over roots", async () => {
    await expect(offered({ roots: [{ serial: 2, bytes: enc("root 2") }], sigs: [rootSig] })).rejects.toThrow(
      "no bounded signed index chain",
    );
  });

  // The parser reads at most eight digits, and a stock manifest is written once: a serial past that must stop first.
  it("takes the largest serial the gate can read back", async () => {
    const top = 99_999_999;
    const { stock } = await offered({
      roots: [{ serial: top, bytes: enc("root") }],
      indexes: [{ serial: top, bytes: enc("index") }],
      sigs: [...offer.sigs, rootSig],
    });
    expect([[...(stock?.roots.keys() ?? [])], [...(stock?.indexes.keys() ?? [])]]).toEqual([[top], [top]]);
  });

  it.each([100_000_000, 0, -1, 1.5, Number.NaN])("refuses serial %s before anything is put", async (serial) => {
    const at = [{ serial, bytes: enc("x") }];
    for (const [over, why] of [
      [{ indexes: [...offer.indexes, ...at] }, "index serial"],
      [{ roots: at, sigs: [...offer.sigs, rootSig] }, "root serial"],
    ] as const) {
      const aws = recordingAws({ "s3:PutObject": () => ({ VersionId: "v1" }) });
      await expect(stockIndexOffer({ aws, account: ACCOUNT, bucket: BUCKET }, { ...offer, ...over })).rejects.toThrow(
        why,
      );
      expect(aws.calls).toEqual([]);
    }
    for (const [over, detail] of [
      [{ indexes: at }, "index serial"],
      [{ roots: at }, "root serial"],
    ] as const) {
      const aws = fakeS3();
      const out = await stockObjects(deps(aws), { ...input, ...over });
      expect(out).toMatchObject({ ok: false, code: "RELEASE_STOCK_INPUT", detail });
      expect(aws.calls).toEqual([]);
    }
  });
});
