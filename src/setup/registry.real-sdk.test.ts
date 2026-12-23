import { createHash } from "node:crypto";
import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { writeTar } from "../../tools/release/tar.js";
import { realSdkLoader, type SentRequest, stubRequestHandler } from "../install/__fixtures__/real-sdk.js";
import type { VerifiedRelease } from "../release/verify.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { verifiedWith } from "./__fixtures__/verified.js";
import { imageSourceOf } from "./a03.js";
import { setupAws } from "./aws.js";
import type { LocalRelease } from "./gate-client.js";
import { imageRepository, stockImage } from "./registry.js";

// A03's image import with nothing faked but AWS's answers: the signed OCI layouts are real tar files in a real
// directory, read by imageSourceOf (which no other test runs), and every ECR call goes through setup's own door into
// the REAL ECR client, whose wire requests (JSON 1.1, the layer parts as base64) a stub registry answers as ECR does,
// holding every upload to its digest. The snapshot that signs them is frozen, as `warden setup` holds it.

const ACCOUNT = "111122223333";
const INSTALL = "abcd2345";
const REGION = "us-east-1";
const enc = (s: string) => Buffer.from(s, "utf8");
const dg = (b: Uint8Array) => `sha256:${createHash("sha256").update(b).digest("hex")}`;

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

/** A two-platform signed image as the release ships it: image-index.json and one OCI layout tar per platform. */
function signedImage() {
  const platform = (arch: string, layer: Buffer) => {
    const config = enc(`{"os":"linux","architecture":"${arch}"}`);
    // Odd spacing on purpose: ECR must store these bytes, not a re-serialisation.
    const manifest = enc(
      `{ "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"digest": "${dg(config)}", "size": ${config.length}, "mediaType": "application/vnd.oci.image.config.v1+json"}, "layers": [{"digest": "${dg(layer)}", "size": ${layer.length}, "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip"}] }`,
    );
    const tar = writeTar(
      [config, layer, manifest].map((b) => ({ path: `blobs/sha256/${dg(b).slice(7)}`, data: b })),
      0,
    );
    return { manifest: dg(manifest), size: manifest.length, config: dg(config), layer: dg(layer), tar };
  };
  const amd = platform("amd64", Buffer.alloc(70_000, 7));
  const arm = platform("arm64", enc("arm layer"));
  const index = enc(
    JSON.stringify({
      schemaVersion: 2,
      mediaType: "application/vnd.oci.image.index.v1+json",
      manifests: [
        ["amd64", amd],
        ["arm64", arm],
      ].map(([architecture, m]) => ({
        digest: (m as typeof amd).manifest,
        size: (m as typeof amd).size,
        mediaType: "application/vnd.oci.image.manifest.v1+json",
        platform: { os: "linux", architecture: architecture as string },
      })),
    }),
  );
  return { amd, arm, index };
}

/** The release directory on disk, read back the way setup reads it. */
function releaseOnDisk(): { release: LocalRelease; verified: VerifiedRelease; image: ReturnType<typeof signedImage> } {
  const image = signedImage();
  const dir = makeTempDir("wd-a03-real-");
  dirs.push(dir);
  const files = {
    "image-index.json": image.index,
    "image-linux-amd64.oci.tar": image.amd.tar,
    "image-linux-arm64.oci.tar": image.arm.tar,
  };
  for (const [name, bytes] of Object.entries(files)) writeFileSync(join(dir, name), bytes);
  const base = verifiedWith(
    Object.fromEntries(
      Object.entries(files).map(([name, bytes]) => [name, { bytes, delivery: ["registry" as const] }]),
    ),
  );
  const verified: VerifiedRelease = {
    ...base,
    text: {
      ...base.text,
      image: {
        index: dg(image.index),
        platforms: {
          "linux/amd64": { manifest: image.amd.manifest, config: image.amd.config },
          "linux/arm64": { manifest: image.arm.manifest, config: image.arm.config },
        },
      },
    },
  };
  const release: LocalRelease = {
    verified,
    read: (name) => {
      try {
        return new Uint8Array(readFileSync(join(dir, name)));
      } catch {
        return null;
      }
    },
  };
  return { release, verified, image };
}

/** An ECR registry behind the real client's requests: content-addressed, refusing what ECR refuses. */
function stubEcr() {
  const blobs = new Set<string>();
  const images = new Map<string, string>();
  const uploads = new Map<string, Buffer[]>();
  let n = 0;
  const json = (body: unknown) => ({
    status: 200,
    headers: { "content-type": "application/x-amz-json-1.1" },
    body: JSON.stringify(body),
  });
  const refuse = (type: string) => ({
    status: 400,
    headers: { "content-type": "application/x-amz-json-1.1" },
    body: JSON.stringify({ __type: type, message: type }),
  });
  const { handler, sent } = stubRequestHandler((req: SentRequest) => {
    const target = req.headers["x-amz-target"] ?? "";
    const action = target.replace(/^AmazonEC2ContainerRegistry_V20150921\./, "");
    const i = JSON.parse(req.body || "{}") as Record<string, unknown>;
    if (i.registryId !== ACCOUNT || i.repositoryName !== imageRepository(INSTALL))
      return refuse("RepositoryNotFoundException");
    switch (action) {
      case "BatchCheckLayerAvailability":
        return json({
          layers: (i.layerDigests as string[]).map((d) => ({
            layerDigest: d,
            layerAvailability: blobs.has(d) ? "AVAILABLE" : "UNAVAILABLE",
          })),
          failures: [],
        });
      case "InitiateLayerUpload": {
        const uploadId = `upload-${n++}`;
        uploads.set(uploadId, []);
        // A part size smaller than the blob, as ECR may answer: the import must follow it.
        return json({ uploadId, partSize: 32_768 });
      }
      case "UploadLayerPart": {
        const parts = uploads.get(String(i.uploadId));
        const part = Buffer.from(String(i.layerPartBlob), "base64");
        const have = Buffer.concat(parts ?? []).length;
        if (parts === undefined || i.partFirstByte !== have || i.partLastByte !== have + part.length - 1)
          return refuse("InvalidLayerPartException");
        parts.push(part);
        return json({ uploadId: i.uploadId, lastByteReceived: i.partLastByte });
      }
      case "CompleteLayerUpload": {
        const digest = (i.layerDigests as string[])[0] ?? "";
        if (dg(Buffer.concat(uploads.get(String(i.uploadId)) ?? [])) !== digest)
          return refuse("LayerPartTooSmallException");
        blobs.add(digest);
        return json({ uploadId: i.uploadId, layerDigest: digest });
      }
      case "PutImage": {
        const text = String(i.imageManifest);
        if (dg(enc(text)) !== i.imageDigest) return refuse("ImageDigestDoesNotMatchException");
        images.set(String(i.imageDigest), text);
        return json({ image: { imageId: { imageDigest: i.imageDigest }, imageManifest: text } });
      }
      case "BatchGetImage":
        return json({
          images: (i.imageIds as { imageDigest: string }[])
            .filter((id) => images.has(id.imageDigest))
            .map((id) => ({ imageId: { imageDigest: id.imageDigest }, imageManifest: images.get(id.imageDigest) })),
          failures: [],
        });
      default:
        return refuse("AccessDeniedException");
    }
  });
  return { handler, sent, blobs, images };
}

describe("A03's image import through the real ECR client (stubbed handler, real files)", () => {
  it("reads the signed layouts from disk and imports every blob and manifest, byte for byte", async () => {
    const { release, verified, image } = releaseOnDisk();
    const ecr = stubEcr();
    const { loader } = realSdkLoader(ecr.handler);
    const credentials = Object.freeze({ accessKeyId: "ASIAEXAMPLEA03", secretAccessKey: "example", sessionToken: "t" });
    const aws = setupAws({ region: REGION, credentials, loader });
    const out = await stockImage(
      { aws, account: ACCOUNT, installId: INSTALL, source: imageSourceOf(release) },
      verified,
    );
    expect(out, JSON.stringify(out)).toMatchObject({ ok: true });
    // Every blob and every manifest arrived, and the index's bytes are the signed file's.
    for (const d of [image.amd.layer, image.amd.config, image.arm.layer, image.arm.config])
      expect(ecr.blobs).toContain(d);
    expect(ecr.images.get(dg(image.index))).toBe(image.index.toString("utf8"));
    expect([...ecr.images.keys()].sort()).toEqual([dg(image.index), image.amd.manifest, image.arm.manifest].sort());
    // The 70 000-byte layer went up in the registry's own part size, each part signed with the snapshot.
    const parts = ecr.sent.filter((r) => r.headers["x-amz-target"]?.endsWith(".UploadLayerPart"));
    expect(parts.length).toBeGreaterThanOrEqual(3 + 2);
    for (const r of ecr.sent) expect(r.headers.authorization).toContain("Credential=ASIAEXAMPLEA03/");
    expect(ecr.sent[0]?.hostname).toBe("api.ecr.us-east-1.amazonaws.com");
  });

  it("refuses a layout whose bytes on disk are not the signed ones", () => {
    const { release, verified } = releaseOnDisk();
    const tampered: LocalRelease = {
      ...release,
      read: (name) => {
        const b = release.read(name);
        if (b === null || name !== "image-linux-arm64.oci.tar") return b;
        const copy = new Uint8Array(b);
        copy[copy.length - 1] = (copy[copy.length - 1] ?? 0) ^ 1;
        return copy;
      },
    };
    expect(() => imageSourceOf(tampered)).toThrow(/bytes differ from the signed release/);
    expect(verified.text.image.index).toMatch(/^sha256:/);
  });
});
