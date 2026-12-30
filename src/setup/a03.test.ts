import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import { stockKey } from "../release/stock.js";
import { recordingAws, verifiedWith } from "./__fixtures__/verified.js";
import { a03Gap, a03Indexes, a03Plan, indexNames, readStockRow, readStoredIndex, walkA03 } from "./a03.js";
import { isStockedFile } from "./stock.js";

// Setup's own A03: the release stocked into the base's bucket on the typed act id, R0c reading the stock manifest.

const enc = (s: string) => new TextEncoder().encode(s);
const ACCOUNT = "111122223333";
const BUCKET = "wardensec-release-111122223333-abcd2345";
const FILES: Record<string, Uint8Array> = { "wardensec-gate.zip": enc("zip"), "params.json": enc("{}") };
const base = verifiedWith({
  "wardensec-gate.zip": { bytes: FILES["wardensec-gate.zip"] as Uint8Array, delivery: ["bucket"] },
  "params.json": { bytes: FILES["params.json"] as Uint8Array, delivery: ["local"] },
});
const TEXT = enc("release text");
const verified = {
  ...base,
  release_sha256: createHash("sha256").update(TEXT).digest("hex"),
  manifest: {
    ...base.manifest,
    files: Object.fromEntries(
      Object.entries(base.manifest.files).map(([n, f]) => [
        n,
        FILES[n] !== undefined ? f : { ...f, delivery: ["registry" as const] },
      ]),
    ),
  },
};
const dir = {
  release: { verified, read: (n: string) => FILES[n] ?? null },
  bytes: {
    text: TEXT,
    json: enc('{"v":2}'),
    sigs: [
      { file: "release.txt" as const, kid: "wdr-0000000000000000", bytes: enc("sig") },
      { file: "index.txt" as const, kid: "wdr-0000000000000000", bytes: enc("index sig") },
    ],
    roots: [] as { serial: number; bytes: Uint8Array }[],
    indexes: [{ serial: 3, bytes: enc("index 3") }],
  },
};
// The same release directory when the launcher carried the chain: root 2 and the four signatures that chain it.
const ROOT_SIGS = [
  { file: "root" as const, kid: "wdr-1111111111111111", bytes: enc("root sig 1") },
  { file: "root" as const, kid: "wdr-2222222222222222", bytes: enc("root sig 2") },
];
const carrying = {
  ...dir,
  bytes: {
    ...dir.bytes,
    sigs: [...dir.bytes.sigs, ...ROOT_SIGS],
    roots: [{ serial: 2, bytes: enc("root 2 bytes") }],
  },
};

// A versioned bucket (the subject changed; every put is answered with a version id, as the base's bucket is).
function bucket(o: { deny?: boolean } = {}) {
  const objects = new Map<string, string>();
  const versions = new Map<string, string>();
  const aws = recordingAws({
    "s3:PutObject": (i) => {
      if (o.deny === true) throw new AwsCallError("s3", "PutObject", "AccessDenied", 403);
      const key = String(i.Key);
      if (objects.has(key)) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
      objects.set(key, String(i.ChecksumSHA256));
      versions.set(key, `v${versions.size + 1}.Example`);
      return { VersionId: versions.get(key) };
    },
    "s3:HeadObject": (i) => {
      const c = objects.get(String(i.Key));
      if (c === undefined) throw new AwsCallError("s3", "HeadObject", "NotFound", 404);
      return { ChecksumSHA256: c, ServerSideEncryption: "AES256", VersionId: versions.get(String(i.Key)) };
    },
  });
  return { aws, objects };
}
const at = { bucket: BUCKET, account: ACCOUNT, releaseSha256: verified.release_sha256 };

describe("A03 at the keyboard", () => {
  it("loads the release after plan approval, and R0c then finds the load manifest", async () => {
    const b = bucket();
    expect(await readStockRow(b.aws, at, new Date(0))).toMatchObject({ id: "R0c", status: "needs_you" });
    const said: string[] = [];
    const prompts: string[] = [];
    const out = await walkA03({
      aws: b.aws,
      dir,
      bucket: BUCKET,
      account: ACCOUNT,
      ask: (prompt) => {
        prompts.push(prompt);
        return Promise.resolve("A03");
      },
      say: (l) => said.push(...l),
    });
    expect(out).toMatchObject({ ok: true, manifest: { key: stockKey(verified.release_sha256) } });
    if (out?.ok !== true) throw new Error("release was not stocked");
    const files = verified.text.files.length;
    expect(prompts).toEqual(["A03"]);
    expect(said.join(" ")).toContain(`loads ${files} release files`);
    expect(out.stocked.length).not.toBe(files);
    // One sentence says how the prompt's file count and the result's object count meet.
    const stockedFiles = verified.text.files.filter((line) => isStockedFile(verified, line.name)).length;
    const layouts = files - stockedFiles;
    const which =
      layouts === 0
        ? `all ${files} release files`
        : `${stockedFiles} of the ${files} release files (the other ${layouts} are image layout files, which a registry takes, not the bucket)`;
    expect(said.join("\n")).toContain(
      `Those ${out.stocked.length} objects are ${which} and ${out.stocked.length - stockedFiles} records A03 writes beside them: release.txt and release.json, the signatures, root and index records, each code zip again under releases/ at its own S3 version, the code record and the load manifest.`,
    );
    expect(b.objects.has(stockKey(verified.release_sha256))).toBe(true);
    expect(said.join("\n")).toContain("A03 is done");
    expect(await readStockRow(b.aws, at, new Date(0))).toMatchObject({ id: "R0c", status: "done" });
    // A re-run puts nothing new: every object is already there and the same.
    const again = await walkA03({
      aws: b.aws,
      dir,
      bucket: BUCKET,
      account: ACCOUNT,
      ask: async () => "A03",
      say: () => undefined,
    });
    expect(again).toMatchObject({ ok: true });
    if (again?.ok === true) expect(again.stocked.every((s) => s.state === "present")).toBe(true);
  });

  it("puts nothing on any other answer, and says who may put when S3 refuses", async () => {
    const b = bucket();
    expect(
      await walkA03({ aws: b.aws, dir, bucket: BUCKET, account: ACCOUNT, ask: async () => "no", say: () => undefined }),
    ).toBeNull();
    expect(b.aws.calls).toEqual([]);
    const denied = bucket({ deny: true });
    const said: string[] = [];
    const out = await walkA03({
      aws: denied.aws,
      dir,
      bucket: BUCKET,
      account: ACCOUNT,
      ask: async () => "A03",
      say: (l) => said.push(...l),
    });
    expect(out).toBeNull();
    expect(said.join("\n")).toContain("Wardensec-Installer");
  });

  it("puts nothing from a release directory without its signed index, and says how to get one", async () => {
    const noIndex = { ...dir, bytes: { ...dir.bytes, indexes: [] } };
    const unsigned = { ...dir, bytes: { ...dir.bytes, sigs: dir.bytes.sigs.filter((s) => s.file !== "index.txt") } };
    for (const d of [noIndex, unsigned]) {
      const b = bucket();
      const said: string[] = [];
      const ask = async () => "A03";
      expect(
        await walkA03({ aws: b.aws, dir: d, bucket: BUCKET, account: ACCOUNT, ask, say: (l) => said.push(...l) }),
      ).toBeNull();
      expect(b.aws.calls).toEqual([]);
      expect(said.join("\n")).toContain(
        `no signed index.txt for the install service. Run warden --root-sha256=${BUILT_IN_ROOT_SHA256} setup --to ${verified.text.release}`,
      );
      expect(a03Plan(d, BUCKET)).toMatchObject({ ok: false, unread: expect.stringContaining("then run A03 again") });
    }
    expect(a03Plan(dir, BUCKET)).toMatchObject({ ok: true });
  });

  it("stops with RELEASE_OBJECT_TAMPERED when the load key holds another manifest", async () => {
    const b = bucket();
    b.objects.set(stockKey(verified.release_sha256), "AAAA");
    const out = await walkA03({
      aws: b.aws,
      dir,
      bucket: BUCKET,
      account: ACCOUNT,
      ask: async () => "A03",
      say: () => undefined,
    });
    expect(out).toMatchObject({ ok: false, code: "RELEASE_OBJECT_TAMPERED", exit: 65 });
  });
});

describe("A03 loads the root chain the release directory carries", () => {
  const hex = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");

  it("lists each root and each root signature in the plan, by hash, and puts them add-only", async () => {
    const plan = a03Plan(carrying, BUCKET);
    expect(plan.ok).toBe(true);
    if (!plan.ok) return;
    const keys = plan.changes.objects.map((o) => `${o.what} ${o.key}`);
    expect(keys).toContain(`root 2 sha256/${hex(enc("root 2 bytes"))}`);
    for (const s of ROOT_SIGS) expect(keys).toContain(`sig root ${s.kid} sha256/${hex(s.bytes)}`);
    // The plan of a directory that carries no roots names none.
    const bare = a03Plan(dir, BUCKET);
    expect(
      bare.ok && bare.changes.objects.filter((o) => o.what.startsWith("root ") || o.what.startsWith("sig root")),
    ).toEqual([]);

    const b = bucket();
    const out = await walkA03({
      aws: b.aws,
      dir: carrying,
      bucket: BUCKET,
      account: ACCOUNT,
      ask: async () => "A03",
      say: () => undefined,
    });
    expect(out).toMatchObject({ ok: true });
    if (out === null || !out.ok) return;
    // Every object the plan named is in the bucket, and the stock manifest lists the chain for the gate to read.
    for (const o of plan.changes.objects) expect(b.objects.has(o.key), o.key).toBe(true);
    expect(out.manifest.text).toContain(`root 2 sha256:${hex(enc("root 2 bytes"))}`);
    for (const s of ROOT_SIGS) expect(out.manifest.text).toContain(`sig root ${s.kid} sha256:${hex(s.bytes)}`);
    // A re-run finds them there and the same.
    const again = await walkA03({
      aws: b.aws,
      dir: carrying,
      bucket: BUCKET,
      account: ACCOUNT,
      ask: async () => "A03",
      say: () => undefined,
    });
    expect(again?.ok === true && again.stocked.every((s) => s.state === "present")).toBe(true);
  });

  it("gives an index offered on its own the roots that prove its signers", () => {
    expect(a03Indexes(carrying, 2)).toEqual({
      indexes: carrying.bytes.indexes,
      roots: carrying.bytes.roots,
      sigs: carrying.bytes.sigs,
    });
    expect(a03Indexes(dir, 2).roots).toEqual([]);
  });

  it("stops with RELEASE_OBJECT_TAMPERED when an object at a root's address is not that root", async () => {
    const b = bucket();
    b.objects.set(`sha256/${hex(enc("root 2 bytes"))}`, "AAAA");
    const out = await walkA03({
      aws: b.aws,
      dir: carrying,
      bucket: BUCKET,
      account: ACCOUNT,
      ask: async () => "A03",
      say: () => undefined,
    });
    expect(out).toMatchObject({ ok: false, code: "RELEASE_OBJECT_TAMPERED", exit: 65 });
  });
});

describe("R0c before A03", () => {
  // HeadObject's error carries no body, so a 403 reaches the door as Forbidden as often as AccessDenied.
  it("says the load is not there yet when the installer's HeadObject answers 403, never that it could not read", async () => {
    for (const code of ["Forbidden", "AccessDenied"]) {
      const aws = recordingAws({
        "s3:HeadObject": () => {
          throw new AwsCallError("s3", "HeadObject", code, 403);
        },
      });
      const r = await readStockRow(aws, at, new Date(0));
      expect(r, code).toMatchObject({ id: "R0c", status: "needs_you" });
      expect(r.summary).toContain(`${stockKey(verified.release_sha256)} is not in ${BUCKET} yet`);
      expect(r.summary).not.toContain("could not read");
      expect(aws.calls[0]?.input).toMatchObject({ ExpectedBucketOwner: ACCOUNT });
    }
    const slow = recordingAws({
      "s3:HeadObject": () => {
        throw new AwsCallError("s3", "HeadObject", "SlowDown", 503);
      },
    });
    expect(await readStockRow(slow, at, new Date(0))).toMatchObject({ status: "waiting" });
  });
});

describe("A03 and the index the gate stored", () => {
  const at40 = {
    ...dir,
    bytes: { ...dir.bytes, indexes: [40, 41, 42].map((serial) => ({ serial, bytes: enc(`index ${serial}`) })) },
  };

  it("names every missing serial and the bundle that carries them", () => {
    expect(a03Gap(at40, { serial: 27, sha256: null, root: null })).toBe(
      `this install stored index 27; the release directory carries indexes back to 40; indexes 28 to 39 are missing. Run warden --root-sha256=${BUILT_IN_ROOT_SHA256} bundle fetch --to ${verified.text.release} to get the whole index log, then follow the pinned setup command printed by the fetch and run A03`,
    );
    expect(a03Gap(at40, { serial: 39, sha256: null, root: null })).toBeNull();
    expect(a03Gap(at40, null)).toBeNull();
    expect(a03Plan(at40, BUCKET, { serial: 38, sha256: null, root: null })).toMatchObject({
      ok: false,
      unread: expect.stringContaining("index 39 is missing"),
    });
  });

  it.each<[number[], string]>([
    [[7], "index 7"],
    [[2, 3], "indexes 2 and 3"],
    [[1, 65], "indexes 1 and 65"],
    [[1, 65, 130], "indexes 1, 65 and 130"],
    [[130, 1, 65], "indexes 1, 65 and 130"],
    [[1, 65, 66], "indexes 1, 65 and 66"],
    [[1, 65, 66, 67], "index 1 and indexes 65 to 67"],
    [[3, 4, 5, 6], "indexes 3 to 6"],
    [[1, 65, 66, 67, 130], "index 1, indexes 65 to 67 and index 130"],
    [[], ""],
  ])("names exactly the serials it stocks: %j", (serials, words) => {
    expect(indexNames(serials)).toBe(words);
  });

  it("reads the newest stored serial by key name, its hash and its root, and a base without the read still finds the gap", async () => {
    const stored = new Map([
      ["index/00000027.txt", enc("index 27\nroot 3\n")],
      ["index/00000026.txt", enc("index 26")],
      ["index/00000027.sigs", enc("[]")],
    ]);
    const aws = (denyGet: boolean) =>
      recordingAws({
        "s3:ListObjectsV2": () => ({ Contents: [...stored.keys()].map((Key) => ({ Key })) }),
        "s3:GetObject": (i) => {
          if (denyGet) throw new AwsCallError("s3", "GetObject", "AccessDenied", 403);
          const bytes = stored.get(String(i.Key));
          return { Body: { transformToByteArray: async () => bytes } };
        },
      });
    const sha = createHash("sha256").update(enc("index 27\nroot 3\n")).digest("hex");
    expect(await readStoredIndex(aws(false), BUCKET, ACCOUNT)).toEqual({
      ok: true,
      stored: { serial: 27, sha256: sha, root: 3 },
    });
    expect(await readStoredIndex(aws(true), BUCKET, ACCOUNT)).toEqual({
      ok: true,
      stored: { serial: 27, sha256: null, root: null },
    });
    expect(await readStoredIndex(recordingAws({}), BUCKET, ACCOUNT)).toEqual({
      ok: false,
      unread: `listing the indexes the install service stored in ${BUCKET} was refused`,
    });
    const none = recordingAws({ "s3:ListObjectsV2": () => ({}) });
    expect(await readStoredIndex(none, BUCKET, ACCOUNT)).toEqual({ ok: true, stored: null });
  });
});
