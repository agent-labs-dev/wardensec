import { createHash } from "node:crypto";
import { writeTar } from "../../../tools/release/tar.js";
import { AwsCallError } from "../../install/aws-call.js";
import type { VerifiedRelease } from "../../release/verify.js";
import type { ReleaseDirPort } from "../a03.js";
import { PART_BYTES } from "../registry.js";
import type { SdkHandler } from "./sdk.js";
import { recordingAws, verifiedWith } from "./verified.js";

const enc = (s: string) => new TextEncoder().encode(s);
const dg = (b: Uint8Array) => `sha256:${createHash("sha256").update(b).digest("hex")}`;
export function content(o: { wrongArch?: boolean; big?: boolean } = {}) {
  const blobs = new Map<string, Uint8Array>();
  const add = (b: Uint8Array) => {
    blobs.set(dg(b), b);
    return dg(b);
  };
  const big = new Uint8Array(o.big === true ? PART_BYTES * 2 + 17 : 17).fill(7);
  const platform = (arch: string, layer: Uint8Array, configArch = arch) => {
    const config = add(enc(`{"os":"linux","architecture":"${configArch}"}`));
    const l = add(layer);
    const c = blobs.get(config)?.length;
    // Odd spacing on purpose: the bytes ECR stores must be these bytes, not a re-serialisation.
    const manifest = add(
      enc(
        `{ "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": "${config}", "size": ${c}, "mediaType": "application/vnd.oci.image.config.v1+json"}, "layers": [{"digest": "${l}", "size": ${layer.length}, "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}] }`,
      ),
    );
    return { manifest, config };
  };
  const amd = platform("amd64", big);
  const arm = platform("arm64", enc("arm layer"), o.wrongArch === true ? "amd64" : "arm64");
  const index = add(
    enc(
      JSON.stringify({
        schemaVersion: 2,
        mediaType: "application/vnd.oci.image.index.v1+json",
        manifests: [
          ["amd64", amd.manifest],
          ["arm64", arm.manifest],
        ].map(([architecture, digest]) => ({
          digest,
          size: blobs.get(digest as string)?.length,
          mediaType: "application/vnd.oci.image.manifest.v1+json",
          platform: { os: "linux", architecture },
        })),
      }),
    ),
  );
  const tgz = enc("chart archive");
  const tgzDigest = add(tgz);
  const chartConfig = add(enc('{"name":"wardensec"}'));
  const chartManifest = add(
    enc(`{"schemaVersion":2,"config":{"digest":"${chartConfig}"},"layers":[{"digest":"${tgzDigest}"}]}`),
  );
  const base = verifiedWith({});
  const release: VerifiedRelease = {
    ...base,
    text: {
      ...base.text,
      image: { index, platforms: { "linux/amd64": amd, "linux/arm64": arm } },
      chart: { ...base.text.chart, oci_manifest: chartManifest, tgz_sha256: tgzDigest.slice(7) },
    },
  };
  return { blobs, release, amd, arm, index, chartManifest };
}

// A fake ECR with real content addressing: it refuses a CompleteLayerUpload whose bytes are not the digest and a
// PutImage whose manifest is not its imageDigest, as ECR does.
export function fakeEcr(o: { rewrite?: boolean; failIndexOnce?: boolean } = {}) {
  const repos = new Map<string, { blobs: Set<string>; images: Map<string, string> }>();
  const uploads = new Map<string, Buffer[]>();
  const repo = (name: unknown) => {
    const key = String(name);
    if (!repos.has(key)) repos.set(key, { blobs: new Set(), images: new Map() });
    return repos.get(key) as { blobs: Set<string>; images: Map<string, string> };
  };
  let n = 0;
  let failIndex = o.failIndexOnce === true;
  const objects = new Map<string, string>();
  const bodies = new Map<string, Uint8Array>();
  const handlers: Record<string, SdkHandler> = {
    "logs:DescribeResourcePolicies": () => ({ resourcePolicies: [] }),
    "s3:PutObject": (i) => {
      const key = String(i.Key);
      if (objects.has(key)) throw new AwsCallError("s3", "PutObject", "PreconditionFailed", 412);
      objects.set(key, String(i.ChecksumSHA256));
      bodies.set(key, i.Body as Uint8Array);
      return { VersionId: "one" };
    },
    "s3:HeadObject": (i) => {
      const checksum = objects.get(String(i.Key));
      if (checksum === undefined) throw new AwsCallError("s3", "HeadObject", "NotFound", 404);
      return { ChecksumSHA256: checksum, VersionId: "one", ServerSideEncryption: "AES256" };
    },
    "ecr:BatchCheckLayerAvailability": (i) => ({
      layers: (i.layerDigests as string[]).map((d) => ({
        layerDigest: d,
        layerAvailability: repo(i.repositoryName).blobs.has(d) ? "AVAILABLE" : "UNAVAILABLE",
      })),
    }),
    "ecr:InitiateLayerUpload": () => {
      const id = `u${n++}`;
      uploads.set(id, []);
      return { uploadId: id, partSize: PART_BYTES };
    },
    "ecr:UploadLayerPart": (i) => {
      uploads.get(String(i.uploadId))?.push(Buffer.from(i.layerPartBlob as Uint8Array));
      return {};
    },
    "ecr:CompleteLayerUpload": (i) => {
      const bytes = Buffer.concat(uploads.get(String(i.uploadId)) ?? []);
      const d = (i.layerDigests as string[])[0];
      if (dg(bytes) !== d) throw new Error("LayerDigestMismatch");
      repo(i.repositoryName).blobs.add(d as string);
      return {};
    },
    "ecr:PutImage": (i) => {
      if (failIndex && i.imageManifestMediaType === "application/vnd.oci.image.index.v1+json") {
        failIndex = false;
        throw new AwsCallError("ecr", "PutImage", "ServerException", 500);
      }
      if (dg(enc(String(i.imageManifest))) !== i.imageDigest) throw new Error("ImageDigestDoesNotMatch");
      repo(i.repositoryName).images.set(String(i.imageDigest), String(i.imageManifest));
      return {};
    },
    "ecr:BatchGetImage": (i) => ({
      images: (i.imageIds as { imageDigest: string }[])
        .filter((id) => repo(i.repositoryName).images.has(id.imageDigest))
        .map((id) => ({
          imageId: { imageDigest: id.imageDigest },
          registryId: i.registryId,
          repositoryName: i.repositoryName,
          imageManifest: o.rewrite
            ? (repo(i.repositoryName).images.get(id.imageDigest) ?? "").replace('"schemaVersion"', '"schemaversion"')
            : repo(i.repositoryName).images.get(id.imageDigest),
        })),
    }),
  };
  return { aws: recordingAws(handlers), handlers, repos, objects, bodies };
}

export function dirWithImage(o: { missing?: boolean; wrongArch?: boolean } = {}): ReleaseDirPort {
  const c = content(o);
  const index = c.blobs.get(c.index) as Uint8Array;
  const indexLine = { bytes: index, delivery: ["registry" as const] };
  const layout = (arch: "amd64" | "arm64", manifest: string) => {
    const child = JSON.parse(Buffer.from(c.blobs.get(manifest) as Uint8Array).toString());
    const needed = [manifest, child.config.digest, ...child.layers.map((l: { digest: string }) => l.digest)];
    const entries = [...c.blobs].filter(([digest]) => needed.includes(digest));
    return {
      bytes: writeTar(
        [
          { path: "oci-layout", data: Buffer.from('{"imageLayoutVersion":"1.0.0"}') },
          { path: "index.json", data: Buffer.from(JSON.stringify({ manifests: [{ digest: manifest }] })) },
          ...entries
            .filter(([digest]) => o.missing !== true || arch !== "arm64" || digest !== dg(enc("arm layer")))
            .map(([digest, data]) => ({ path: `blobs/sha256/${digest.slice(7)}`, data: Buffer.from(data) })),
        ],
        1,
      ),
      delivery: ["registry" as const],
    };
  };
  const files = {
    "image-index.json": indexLine,
    "image-linux-amd64.oci.tar": layout("amd64", c.amd.manifest),
    "image-linux-arm64.oci.tar": layout("arm64", c.arm.manifest),
  };
  const text = enc("verified release text");
  const base = verifiedWith(files);
  const verified = {
    ...base,
    release_sha256: dg(text).slice(7),
    text: { ...base.text, image: c.release.text.image, min_launcher: 3 },
    manifest: {
      ...base.manifest,
      files: Object.fromEntries(
        Object.entries(base.manifest.files).map(([name, f]) => [name, { ...f, delivery: ["registry" as const] }]),
      ),
    },
  };
  const dir = {
    release: {
      verified,
      read: (name: string) => files[name as keyof typeof files]?.bytes ?? null,
    },
    bytes: {
      text,
      json: enc("{}"),
      roots: [],
      sigs: [{ file: "index.txt" as const, kid: "test", bytes: enc("index signature") }],
      indexes: [{ serial: 1, bytes: enc("index") }],
    },
  };
  return dir;
}
