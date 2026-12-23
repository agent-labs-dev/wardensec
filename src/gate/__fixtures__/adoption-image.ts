import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import { packChart } from "../../../tools/release/chart-pack.js";
import { embedEcsWorkloads } from "../../../tools/release/ecs-workloads.js";
import type { HttpRequest } from "../../awslite/http.js";
import { sampleManifest } from "../../release/__fixtures__/release.js";

const sha = (bytes: string) => createHash("sha256").update(bytes).digest("hex");
const response = (body: unknown) => ({ status: 200, headers: {}, body: Buffer.from(JSON.stringify(body)) });
const OCI = "application/vnd.oci.image";
const date = 1_700_000_000;
const chart = packChart(fileURLToPath(new URL("../../../charts/wardensec", import.meta.url)), date).tgz;

export function adoptionImage(seq: number, release: string, ecs: boolean) {
  const files = new Map<string, string>();
  const descriptor = (text: string, mediaType: string) => {
    const digest = `sha256:${sha(text)}`;
    files.set(digest, text);
    return { digest, size: Buffer.byteLength(text), mediaType };
  };
  const platforms = (["amd64", "arm64"] as const).map((architecture) => {
    const config = descriptor(JSON.stringify({ architecture, os: "linux" }), `${OCI}.config.v1+json`);
    const layers = [descriptor(`${architecture} release ${seq}`, "application/vnd.oci.image.layer.v1.tar+gzip")];
    const mediaType = `${OCI}.manifest.v1+json`;
    const manifest = descriptor(JSON.stringify({ schemaVersion: 2, mediaType, config, layers }), mediaType);
    return { manifest: { ...manifest, platform: { architecture, os: "linux" } }, config };
  });
  const mediaType = `${OCI}.index.v1+json`;
  const index = descriptor(
    JSON.stringify({ schemaVersion: 2, mediaType, manifests: platforms.map((p) => p.manifest) }),
    mediaType,
  );
  const image = {
    index: index.digest,
    platforms: Object.fromEntries(
      platforms.map((p) => [
        `linux/${p.manifest.platform.architecture}`,
        {
          manifest: p.manifest.digest,
          config: p.config.digest,
        },
      ]),
    ) as ReturnType<typeof sampleManifest>["image"]["platforms"],
    entrypoints: sampleManifest().image.entrypoints,
  };
  const opts = {
    ecs,
    seq,
    release,
    salt: release,
    minLauncher: 3,
    image,
    gateZip: Buffer.from(ecs ? `gate for ${release}` : "same EKS gate ZIP"),
    chart: ecs ? embedEcsWorkloads(Buffer.from(chart), image, date) : chart,
    files: { "image-index.json": Buffer.from(files.get(index.digest) as string) },
  };
  return { files, opts, image };
}

export function adoptionRegistry(
  req: HttpRequest,
  account: string,
  images: readonly ReturnType<typeof adoptionImage>[],
) {
  if (!req.host.startsWith("api.ecr.")) return undefined;
  const ask = JSON.parse(req.body.toString());
  const file = (digest: string) => images.map((image) => image.files.get(digest)).find((bytes) => bytes !== undefined);
  if (req.headers["x-amz-target"]?.endsWith(".BatchGetImage")) {
    return response({
      images: ask.imageIds.flatMap((imageId: { imageDigest: string }) => {
        const imageManifest = file(imageId.imageDigest);
        return imageManifest === undefined
          ? []
          : [
              {
                imageId,
                imageManifest,
                registryId: account,
                repositoryName: ask.repositoryName,
              },
            ];
      }),
    });
  }
  return response({
    layers: ask.layerDigests
      .filter((d: string) => file(d) !== undefined)
      .map((layerDigest: string) => ({
        layerDigest,
        layerAvailability: "AVAILABLE",
      })),
  });
}
