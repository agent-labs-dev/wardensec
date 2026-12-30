import { DAY, hex, indexText, type Rel, release, T0 } from "../../gate/__fixtures__/stocked.js";
import { AwsCallError } from "../../install/aws-call.js";
import { DEPLOYMENT_TEMPLATE_FILES, HUB_DEPLOYMENT_ARCHIVES } from "../../install/deployment-intent.js";
import { CHAIN_ROOT1, CHAIN_ROOT2, G2, root2Sigs } from "../../release/__fixtures__/chain.js";
import { INDEX_NAMESPACE } from "../../release/index.js";
import { RELEASE_NAMESPACE } from "../../release/verify.js";
import type { ReleaseDirPort } from "../a03.js";
import { loadReleaseDir } from "../release-dir.js";
import { recordingAws } from "./verified.js";

// Test-only: one signed release as the launcher stores it under each later index, and an account's write-once buckets.

const files: Readonly<Record<string, Buffer>> = {
  ...Object.fromEntries(
    [
      ...DEPLOYMENT_TEMPLATE_FILES,
      ...Object.values(HUB_DEPLOYMENT_ARCHIVES),
      "wardensec-applier.zip",
      "wardensec-gate.zip",
      "wardensec-signer.zip",
      "wardensec-verifier.zip",
      "wardensec-fence-writer.zip",
    ].map((name) => [name, Buffer.from(name)]),
  ),
  "wardensec-hub.yaml": Buffer.from("Resources: {}\n"),
  "params.json": Buffer.from('{"v":1}\n'),
};

const signed = (seq: number, name: string) =>
  release({
    seq,
    name,
    edit(listed) {
      for (const [file, bytes] of Object.entries(files))
        listed[file] = { ...listed[file], bytes: bytes.length, sha256: hex(bytes), delivery: ["bucket"] };
    },
  });
export const OLDER = signed(15, "v1.4.2");
export const NEWER = signed(16, "v1.4.3");

/** Index N lists the older release, and the newer one from index 2 on. Each is issued after the one before expired. */
export const ISSUED = (serial: number) => T0 + (serial - 1) * 40 * DAY;
function indexAt(serial: number): Buffer {
  return indexText({
    serial,
    ...(serial === 1 ? {} : { prev: hex(indexAt(serial - 1)) }),
    issued: ISSUED(serial),
    releases: serial === 1 ? [OLDER] : [OLDER, NEWER],
  });
}

/** A release's directory as the launcher mounts it while index SERIAL is the current one. */
export function mounted(serial: number, r: Rel = OLDER): ReleaseDirPort {
  const index = indexAt(serial);
  const dir: Record<string, Uint8Array> = {
    ...files,
    "release.txt": r.text,
    "index.txt": index,
    "root/2.txt": CHAIN_ROOT2,
  };
  for (const k of G2.release.slice(0, 2)) {
    dir[`release.txt.${k.kid}.sig`] = Buffer.from(k.sign(r.text, RELEASE_NAMESPACE));
    dir[`index.txt.${k.kid}.sig`] = Buffer.from(k.sign(index, INDEX_NAMESPACE, { counter: serial }));
  }
  for (const s of root2Sigs()) dir[`root/2.txt.${s.kid}.sig`] = s.bytes;
  const loaded = loadReleaseDir(
    {
      read: (p) => dir[p.replace(/^\/release\//, "")] ?? null,
      list(d) {
        const prefix = d.replace(/^\/release\/?/, "");
        const at = prefix === "" ? "" : `${prefix}/`;
        return Object.keys(dir).flatMap((n) => {
          const rest = n.startsWith(at) ? n.slice(at.length) : "/";
          return rest.includes("/") ? [] : [rest];
        });
      },
    },
    "/release",
    { builtInRoot: CHAIN_ROOT1 },
  );
  if (!loaded.ok) throw new Error(loaded.why);
  return loaded;
}

export type Held = { bytes: Uint8Array; head: Record<string, unknown> };

/** Buckets that answer as S3 does: an add-only put over a held key is a 412, and a head names the object's version. */
export function writeOnceAws() {
  const held = new Map<string, Held>();
  const at = (i: Readonly<Record<string, unknown>>) => `${String(i.Bucket)}/${String(i.Key)}`;
  const put = (key: string, bytes: Uint8Array) => {
    const ChecksumSHA256 = Buffer.from(hex(bytes), "hex").toString("base64");
    held.set(key, { bytes, head: { VersionId: `v-${held.size + 1}`, ServerSideEncryption: "AES256", ChecksumSHA256 } });
  };
  const found = (action: string, i: Readonly<Record<string, unknown>>) => {
    const object = held.get(at(i));
    if (object !== undefined) return object;
    throw new AwsCallError("s3", action, action === "GetObject" ? "NoSuchKey" : "NotFound", 404);
  };
  const aws = recordingAws({
    "s3:PutObject": (i) => {
      if (i.IfNoneMatch !== "*") throw new Error("a put that could replace an object");
      if (held.has(at(i))) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
      put(at(i), Buffer.from(i.Body as Uint8Array));
      return { VersionId: held.get(at(i))?.head.VersionId };
    },
    "s3:HeadObject": (i) => found("HeadObject", i).head,
    "s3:GetObject": (i) => {
      const { bytes, head } = found("GetObject", i);
      return {
        Body: { transformToByteArray: async () => bytes },
        ContentLength: bytes.length,
        VersionId: head.VersionId,
      };
    },
    "s3:ListObjectsV2": (i) => {
      const from = `${String(i.Bucket)}/`;
      const keys = [...held.keys()].filter((k) => k.startsWith(from + String(i.Prefix ?? "")));
      return { Contents: keys.map((k) => ({ Key: k.slice(from.length) })), KeyCount: keys.length };
    },
  });
  /** One bucket as the applier and the install service read it. */
  const bucket = (name: string) => ({
    get: async (key: string) => held.get(`${name}/${key}`)?.bytes ?? null,
    list: async (prefix: string) =>
      [...held.keys()]
        .filter((k) => k.startsWith(`${name}/${prefix}`))
        .map((k) => k.slice(name.length + 1))
        .sort(),
    putIfAbsent(key: string, bytes: Uint8Array) {
      if (held.has(`${name}/${key}`)) return Promise.resolve("exists" as const);
      put(`${name}/${key}`, bytes);
      return Promise.resolve("put" as const);
    },
    firstSeen: async (key: string) => (held.has(`${name}/${key}`) ? T0 : null),
  });
  const puts = () => aws.calls.filter((c) => c.action === "PutObject");
  return { aws, held, put, bucket, puts };
}
