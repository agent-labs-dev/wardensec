import { createHash } from "node:crypto";
import type { ReleaseText } from "./text.js";

const DIGEST = /^sha256:[0-9a-f]{64}$/;
export const OCI_INDEX = "application/vnd.oci.image.index.v1+json";
export const OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json";
const OCI_CONFIG = "application/vnd.oci.image.config.v1+json";
const LAYER_MEDIA_TYPES = new Set([
  "application/vnd.oci.image.layer.v1.tar",
  "application/vnd.oci.image.layer.v1.tar+gzip",
  "application/vnd.oci.image.layer.v1.tar+zstd",
]);

export const digestOf = (b: Uint8Array): string => `sha256:${createHash("sha256").update(b).digest("hex")}`;

export class ImageIntegrityError extends Error {}

const invalid = (what: string): never => {
  throw new ImageIntegrityError(`${what}: invalid OCI metadata`);
};

function record(value: unknown, what: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return invalid(what);
  return value as Record<string, unknown>;
}

function json(bytes: Uint8Array, what: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes));
  } catch {
    return invalid(what);
  }
  return record(value, what);
}

function descriptor(value: unknown, what: string) {
  const { digest, size, mediaType, urls } = record(value, what);
  if (
    typeof digest !== "string" ||
    !DIGEST.test(digest) ||
    typeof size !== "number" ||
    !Number.isSafeInteger(size) ||
    size < 1 ||
    typeof mediaType !== "string" ||
    urls !== undefined
  ) {
    return invalid(what);
  }
  return { digest, size, mediaType };
}

export interface ImageGraph {
  manifests: { digest: string; text: string; mediaType: string }[];
  blobs: { digest: string; size: number; architecture?: string }[];
}

/** The signed index and platform lines must name the same manifests, in the same architectures. */
export function imageGraph(
  image: ReleaseText["image"],
  getManifest: (digest: string) => Uint8Array | null,
): ImageGraph {
  function exact(digest: string, size?: number): Uint8Array {
    const bytes = getManifest(digest);
    if (bytes === null || (size !== undefined && bytes.length !== size) || digestOf(bytes) !== digest) {
      throw new ImageIntegrityError(`${digest}: missing or altered OCI manifest`);
    }
    return bytes;
  }
  const indexBytes = exact(image.index);
  const index = json(indexBytes, "image index");
  if (
    index.schemaVersion !== 2 ||
    index.mediaType !== OCI_INDEX ||
    !Array.isArray(index.manifests) ||
    index.manifests.length !== 2
  )
    return invalid("image index");
  const indexed = index.manifests.map((value) => {
    const { platform } = record(value, "index platform descriptor");
    const { os, architecture } = record(platform, "index platform");
    if (os !== "linux" || typeof architecture !== "string") return invalid("index platform");
    return { ...descriptor(value, "index platform descriptor"), platform: `${os}/${architecture}`, architecture };
  });
  const blobs: ImageGraph["blobs"] = [];
  const manifests: ImageGraph["manifests"] = Object.entries(image.platforms).map(([platform, signed]) => {
    const indexedManifest = indexed.find((m) => m.platform === platform);
    if (indexedManifest?.digest !== signed.manifest || indexedManifest.mediaType !== OCI_MANIFEST) {
      throw new ImageIntegrityError(`${platform}: index does not name the signed platform manifest`);
    }
    const bytes = exact(signed.manifest, indexedManifest.size);
    const manifest = json(bytes, platform);
    if (
      manifest.schemaVersion !== 2 ||
      (manifest.mediaType !== undefined && manifest.mediaType !== OCI_MANIFEST) ||
      !Array.isArray(manifest.layers) ||
      manifest.layers.length < 1 ||
      manifest.layers.length > 256
    ) {
      return invalid(platform);
    }
    const config = descriptor(manifest.config, `${platform} config`);
    if (config.digest !== signed.config || config.mediaType !== OCI_CONFIG) {
      throw new ImageIntegrityError(`${platform}: wrong config digest or media type`);
    }
    blobs.push({ ...config, architecture: indexedManifest.architecture });
    for (const value of manifest.layers) {
      const layer = descriptor(value, `${platform} layer`);
      if (!LAYER_MEDIA_TYPES.has(layer.mediaType)) return invalid(`${platform} layer`);
      blobs.push(layer);
    }
    return { digest: signed.manifest, text: Buffer.from(bytes).toString("utf8"), mediaType: OCI_MANIFEST };
  });
  manifests.push({ digest: image.index, text: Buffer.from(indexBytes).toString("utf8"), mediaType: OCI_INDEX });
  return { manifests, blobs };
}

export function verifyImageBlob(descriptor: ImageGraph["blobs"][number], bytes: Uint8Array | null): void {
  const { digest, size, architecture } = descriptor;
  if (bytes === null || bytes.length !== size || digestOf(bytes) !== digest) {
    throw new ImageIntegrityError(`${digest}: missing or altered OCI blob`);
  }
  if (architecture === undefined) return;
  const config = json(bytes, "image config");
  if (config.os !== "linux" || config.architecture !== architecture) {
    throw new ImageIntegrityError(`linux/${architecture}: wrong platform in image config`);
  }
}

export interface ImageRegistryReader {
  manifests(digests: readonly string[]): Promise<ReadonlyMap<string, string>>;
  available(digests: readonly string[]): Promise<ReadonlySet<string>>;
}

/** Registry-side verification proves content availability at this repository, independently of a runtime pull. */
export async function verifyRegistryImage(reader: ImageRegistryReader, image: ReleaseText["image"]): Promise<void> {
  const manifests = await reader.manifests([image.index, ...Object.values(image.platforms).map((p) => p.manifest)]);
  const graph = imageGraph(image, (d) => {
    const text = manifests.get(d);
    return text === undefined ? null : Buffer.from(text, "utf8");
  });
  const digests = [...new Set(graph.blobs.map((b) => b.digest))];
  for (let i = 0; i < digests.length; i += 100) {
    const batch = digests.slice(i, i + 100);
    const available = await reader.available(batch);
    const missing = batch.find((d) => !available.has(d));
    if (missing !== undefined) throw new ImageIntegrityError(`layer or config ${missing} is unavailable`);
  }
}
