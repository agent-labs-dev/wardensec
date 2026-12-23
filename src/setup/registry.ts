import { createHash } from "node:crypto";
import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { ImageIntegrityError, imageGraph, verifyImageBlob, verifyRegistryImage } from "../release/image-graph.js";
import { imageRepository } from "../release/image-source.js";
import type { VerifiedRelease } from "../release/verify.js";
import { acceptSetupRefusals, raiseSetupRefusal } from "./refusal.js";

// Stocking the image and the chart into the customer's own registry (act A03). For each blob:
// BatchCheckLayerAvailability, and for each missing one InitiateLayerUpload, UploadLayerPart in 20 MiB chunks,
// CompleteLayerUpload with the expected digest (ECR refuses a mismatch).

export const PART_BYTES = 20 * 1024 * 1024;
export const EXIT_TAMPERED = 65;
const UPLOAD_TIMEOUT_MS = 600_000;
const CHECK_BATCH = 100;

const INSTALL_ID = /^[a-z2-7]{8}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;

export { imageRepository } from "../release/image-source.js";
export function chartRepository(installId: string): string {
  if (!INSTALL_ID.test(installId)) throw new Error("not an install id");
  return `wardensec/${installId}/charts/wardensec`;
}

/** Content-addressed bytes from the release's OCI layouts: a blob or manifest by its digest, or null. */
export interface BlobSource {
  blob(digest: string): Uint8Array | null;
}

export interface RegistryDeps {
  aws: AwsCaller;
  /** The account the operator's own session reported; the registry id of both repositories. */
  account: string;
  installId: string;
  source: BlobSource;
}

export type RegistryCode = "REGISTRY_BLOB_CHANGED" | "REGISTRY_MANIFEST_INVALID" | "REGISTRY_READBACK_MISMATCH";

acceptSetupRefusals(["REGISTRY_BLOB_CHANGED", "REGISTRY_READBACK_MISMATCH"], "APPROVED");
export type RegistryResult =
  | { ok: true; uploaded: string[]; put: string[] }
  | { ok: false; code: RegistryCode; detail: string; exit: typeof EXIT_TAMPERED };

class Stop extends Error {
  constructor(
    readonly code: RegistryCode,
    readonly detail: string,
  ) {
    super(`${code} ${detail}`);
  }
}

const digestOf = (b: Uint8Array): string => `sha256:${createHash("sha256").update(b).digest("hex")}`;

const OciManifest = z.object({
  mediaType: z.string().optional(),
  config: z.object({ digest: z.string().regex(DIGEST) }),
  layers: z.array(z.object({ digest: z.string().regex(DIGEST) })).max(256),
});
const AvailabilityOut = z.object({
  layers: z
    .array(z.object({ layerDigest: z.string().optional(), layerAvailability: z.string().optional() }))
    .optional(),
});
const InitiateOut = z.object({ uploadId: z.string(), partSize: z.number().int().positive().optional() });
const GetImageOut = z.object({
  images: z
    .array(
      z.object({
        imageId: z.object({ imageDigest: z.string().optional() }).optional(),
        imageManifest: z.string().optional(),
      }),
    )
    .optional(),
});

/** Bytes for a digest from the source, held to that digest. */
function bytesOf(deps: RegistryDeps, digest: string, what: string): Uint8Array {
  const b = deps.source.blob(digest);
  if (b === null || digestOf(b) !== digest)
    throw new Stop(raiseSetupRefusal("REGISTRY_BLOB_CHANGED", "APPROVED"), `${what} ${digest}`);
  return b;
}

/** Exact bytes as a string ECR will store byte for byte; refuses anything that does not round-trip. */
function exactText(bytes: Uint8Array, what: string): string {
  const text = Buffer.from(bytes).toString("utf8");
  if (!Buffer.from(text, "utf8").equals(Buffer.from(bytes)))
    throw new Stop(raiseSetupRefusal("REGISTRY_MANIFEST_INVALID", "APPROVED"), what);
  return text;
}

function parseJson<T>(schema: z.ZodType<T>, bytes: Uint8Array, what: string): T {
  let raw: unknown;
  try {
    raw = JSON.parse(exactText(bytes, what));
  } catch (e) {
    if (e instanceof Stop) throw e;
    throw new Stop(raiseSetupRefusal("REGISTRY_MANIFEST_INVALID", "APPROVED"), what);
  }
  const parsed = schema.safeParse(raw);
  if (!parsed.success) throw new Stop(raiseSetupRefusal("REGISTRY_MANIFEST_INVALID", "APPROVED"), what);
  return parsed.data;
}

async function availableBlobs(deps: RegistryReadDeps, repo: string, batch: readonly string[]): Promise<Set<string>> {
  const out = await deps.aws.call(
    "ecr",
    "BatchCheckLayerAvailability",
    { registryId: deps.account, repositoryName: repo, layerDigests: batch },
    AvailabilityOut,
  );
  return new Set(
    (out.layers ?? []).flatMap((l) =>
      l.layerAvailability === "AVAILABLE" && l.layerDigest !== undefined ? [l.layerDigest] : [],
    ),
  );
}

async function missingBlobs(deps: RegistryReadDeps, repo: string, digests: readonly string[]): Promise<string[]> {
  const unique = [...new Set(digests)];
  const missing: string[] = [];
  for (let i = 0; i < unique.length; i += CHECK_BATCH) {
    const batch = unique.slice(i, i + CHECK_BATCH);
    const available = await availableBlobs(deps, repo, batch);
    missing.push(...batch.filter((d) => !available.has(d)));
  }
  return missing;
}

async function uploadBlobs(deps: RegistryDeps, repo: string, digests: readonly string[]): Promise<string[]> {
  const missing = await missingBlobs(deps, repo, digests);
  for (const digest of missing) {
    const bytes = bytesOf(deps, digest, "blob");
    const { uploadId, partSize } = await deps.aws.call(
      "ecr",
      "InitiateLayerUpload",
      { registryId: deps.account, repositoryName: repo },
      InitiateOut,
    );
    const chunk = Math.min(partSize ?? PART_BYTES, PART_BYTES);
    for (let first = 0; first < bytes.length; first += chunk) {
      const part = bytes.subarray(first, Math.min(first + chunk, bytes.length));
      await deps.aws.call(
        "ecr",
        "UploadLayerPart",
        {
          registryId: deps.account,
          repositoryName: repo,
          uploadId,
          partFirstByte: first,
          partLastByte: first + part.length - 1,
          layerPartBlob: part,
        },
        z.unknown(),
        { timeoutMs: UPLOAD_TIMEOUT_MS },
      );
    }
    try {
      await deps.aws.call(
        "ecr",
        "CompleteLayerUpload",
        { registryId: deps.account, repositoryName: repo, uploadId, layerDigests: [digest] },
        z.unknown(),
        { timeoutMs: UPLOAD_TIMEOUT_MS },
      );
    } catch (e) {
      if (!(e instanceof AwsCallError) || e.code !== "LayerAlreadyExistsException") throw e;
    }
  }
  return missing;
}

async function readManifests(
  deps: RegistryReadDeps,
  repo: string,
  digests: readonly string[],
): Promise<Map<string, string>> {
  const out = await deps.aws.call(
    "ecr",
    "BatchGetImage",
    {
      registryId: deps.account,
      repositoryName: repo,
      imageIds: digests.map((imageDigest) => ({ imageDigest })),
      // ECR does not accept an OCI index in acceptedMediaTypes. A digest read requests the stored bytes.
    },
    GetImageOut,
  );
  const found = new Map<string, string>();
  for (const img of out.images ?? []) {
    const d = img.imageId?.imageDigest;
    if (d !== undefined && img.imageManifest !== undefined) found.set(d, img.imageManifest);
  }
  return found;
}

/** Put each manifest that is not already there by its exact bytes, children before parents. */
async function putManifests(
  deps: RegistryDeps,
  repo: string,
  manifests: readonly { digest: string; text: string; mediaType: string }[],
): Promise<string[]> {
  const present = await readManifests(
    deps,
    repo,
    manifests.map((m) => m.digest),
  );
  const put: string[] = [];
  for (const m of manifests) {
    if (present.has(m.digest)) continue;
    try {
      await deps.aws.call(
        "ecr",
        "PutImage",
        {
          registryId: deps.account,
          repositoryName: repo,
          imageManifest: m.text,
          imageManifestMediaType: m.mediaType,
          imageDigest: m.digest,
        },
        z.unknown(),
      );
    } catch (e) {
      if (!(e instanceof AwsCallError) || e.code !== "ImageAlreadyExistsException") throw e;
    }
    put.push(m.digest);
  }
  return put;
}

/** Read every manifest back and hold its bytes to the digest the release names. */
async function readBack(deps: RegistryDeps, repo: string, digests: readonly string[]): Promise<void> {
  const found = await readManifests(deps, repo, digests);
  for (const d of digests) {
    const text = found.get(d);
    if (text === undefined || digestOf(Buffer.from(text, "utf8")) !== d) {
      throw new Stop(raiseSetupRefusal("REGISTRY_READBACK_MISMATCH", "APPROVED"), `${repo} ${d}`);
    }
  }
}

function manifestEntry(bytes: Uint8Array, digest: string, fallbackType: string, what: string) {
  const parsed = parseJson(OciManifest, bytes, what);
  return {
    parsed,
    entry: { digest, text: exactText(bytes, what), mediaType: parsed.mediaType ?? fallbackType },
  };
}

type RegistryReadDeps = Pick<RegistryDeps, "aws" | "account" | "installId">;

export function readStockedImage(deps: RegistryReadDeps, image: VerifiedRelease["text"]["image"]): Promise<void> {
  const repo = imageRepository(deps.installId);
  return verifyRegistryImage(
    {
      manifests: (digests) => readManifests(deps, repo, digests),
      available: (digests) => availableBlobs(deps, repo, digests),
    },
    image,
  );
}

async function importImage(deps: RegistryDeps, release: VerifiedRelease) {
  const image = imageRepository(deps.installId);
  const graph = imageGraph(release.text.image, (d) => deps.source.blob(d));
  for (const blob of graph.blobs) verifyImageBlob(blob, deps.source.blob(blob.digest));
  const uploaded = await uploadBlobs(
    deps,
    image,
    graph.blobs.map((b) => b.digest),
  );
  const put = await putManifests(deps, image, graph.manifests);
  await readStockedImage(deps, release.text.image);
  return { uploaded, put };
}

/** A03 imports only the runtime image. The gate consumes the signed chart archive from S3. */
export function stockImage(deps: RegistryDeps, release: VerifiedRelease): Promise<RegistryResult> {
  return registryResult(() => importImage(deps, release));
}

export function stockRegistry(deps: RegistryDeps, release: VerifiedRelease): Promise<RegistryResult> {
  return registryResult(async () => {
    const { uploaded, put } = await importImage(deps, release);
    const chart = chartRepository(deps.installId);
    // The chart: its OCI manifest and blobs, the same way.
    const c = manifestEntry(
      bytesOf(deps, release.text.chart.oci_manifest, "chart manifest"),
      release.text.chart.oci_manifest,
      "application/vnd.oci.image.manifest.v1+json",
      "chart manifest",
    );
    if (!c.parsed.layers.some((l) => l.digest === `sha256:${release.text.chart.tgz_sha256}`)) {
      throw new Stop(
        raiseSetupRefusal("REGISTRY_MANIFEST_INVALID", "APPROVED"),
        "the chart manifest does not carry the release's chart archive",
      );
    }
    uploaded.push(
      ...(await uploadBlobs(deps, chart, [c.parsed.config.digest, ...c.parsed.layers.map((l) => l.digest)])),
    );
    put.push(...(await putManifests(deps, chart, [c.entry])));
    await readBack(deps, chart, [release.text.chart.oci_manifest]);
    return { uploaded, put };
  });
}

async function registryResult(run: () => Promise<{ uploaded: string[]; put: string[] }>): Promise<RegistryResult> {
  try {
    return { ok: true, ...(await run()) };
  } catch (e) {
    if (e instanceof ImageIntegrityError) {
      return {
        ok: false,
        code: raiseSetupRefusal("REGISTRY_MANIFEST_INVALID", "APPROVED"),
        detail: e.message,
        exit: EXIT_TAMPERED,
      };
    }
    if (e instanceof Stop) return { ok: false, code: e.code, detail: e.detail, exit: EXIT_TAMPERED };
    throw e;
  }
}
