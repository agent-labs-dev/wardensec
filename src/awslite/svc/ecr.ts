import { jsonClient } from "../json.js";
import { globalEndpoint, type Page, ProtocolInputError, regionalEndpoint } from "../protocol.js";
import { int, list, opt, req, str, struct, time } from "../shape.js";
import { checkPattern, checkToken, clientOptionsAt, malformedAnswer, type ServiceOptions } from "./service.js";

// ECR (JSON 1.1): DescribeImages, the one ECR read of the reader role's `Release` statement, for the two release
// repositories: which digests exist, with which tags, pushed when.

const TARGET = "AmazonEC2ContainerRegistry_V20150921";
const SERVICE = "ecr";

const REPOSITORY = /^(?=.{2,256}$)(?:[a-z0-9]+(?:[._-][a-z0-9]+)*\/)*[a-z0-9]+(?:[._-][a-z0-9]+)*$/;
const REGISTRY = /^\d{12}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const TAG = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,299}$/;
const MEDIA_TYPE = /^[\x21-\x7e]{1,255}$/;

export type ImageId = { readonly imageDigest: string } | { readonly imageTag: string };

export interface ImageDetail {
  readonly registryId: string;
  readonly repositoryName: string;
  readonly imageDigest: string;
  readonly imageTags: readonly string[];
  readonly imageSizeInBytes: number | null;
  readonly imagePushedAt: Date | null;
  readonly imageManifestMediaType: string | null;
  readonly artifactMediaType: string | null;
}

export interface ImageFailure {
  readonly imageDigest: string | null;
  readonly imageTag: string | null;
  readonly failureCode: string;
}

export interface ImagePage extends Page<ImageDetail> {
  readonly failures: readonly ImageFailure[];
}

export interface DescribeImagesInput {
  readonly registryId?: string | undefined;
  // Up to 100. Cannot be paged: a request naming images reads them in one answer.
  readonly imageIds?: readonly ImageId[] | undefined;
  readonly tagStatus?: "TAGGED" | "UNTAGGED" | "ANY" | undefined;
}

export interface EcrClient {
  describeImages(repositoryName: string, input: DescribeImagesInput, token: string | null): Promise<ImagePage>;
}

function imageIdIn(id: ImageId): { imageDigest?: string; imageTag?: string } {
  const digest = "imageDigest" in id ? id.imageDigest : undefined;
  const tag = "imageTag" in id ? id.imageTag : undefined;
  if ((digest === undefined) === (tag === undefined)) throw new ProtocolInputError("an image id is a digest or a tag");
  return digest !== undefined
    ? { imageDigest: checkPattern(digest, DIGEST, "image digest") }
    : { imageTag: checkPattern(tag as string, TAG, "image tag") };
}

function ecrJson(opts: ServiceOptions) {
  const regional = regionalEndpoint("ecr", opts.region, { dnsSuffix: opts.dnsSuffix });
  const endpoint = globalEndpoint(opts.host ?? `api.${regional.host}`, regional.signingRegion, "ecr");
  return jsonClient({ ...clientOptionsAt(endpoint, opts), version: "1.1", targetPrefix: TARGET });
}

/** Read only the install's own registry, by digest. Indexes are requested without media-type conversion. */
export function releaseImageClient(opts: ServiceOptions, account: string, repository: string) {
  const client = ecrJson(opts);
  const held = {
    registryId: checkPattern(account, REGISTRY, "registry id"),
    repositoryName: checkPattern(repository, REPOSITORY, "repository name"),
  };
  return {
    async manifests(digests: readonly string[]) {
      const r = await client.call(
        "BatchGetImage",
        { ...held, imageIds: digests.map((imageDigest) => imageIdIn({ imageDigest })) },
        struct({
          images: opt(
            list(
              struct({
                registryId: req(str({ pattern: REGISTRY })),
                repositoryName: req(str({ pattern: REPOSITORY })),
                imageId: req(struct({ imageDigest: req(str({ pattern: DIGEST })) })),
                imageManifest: req(str({ maxLength: 4 * 1024 * 1024 })),
              }),
              { maxItems: 3 },
            ),
          ),
        }),
        { maxResponseBytes: 8 * 1024 * 1024 },
      );
      const result = new Map<string, string>();
      for (const i of r.value.images ?? []) {
        const digest = i.imageId.imageDigest;
        if (
          i.registryId !== account ||
          i.repositoryName !== repository ||
          !digests.includes(digest) ||
          result.has(digest)
        ) {
          throw malformedAnswer(SERVICE, "BatchGetImage", r);
        }
        result.set(digest, i.imageManifest);
      }
      return result;
    },
    async available(digests: readonly string[]) {
      const r = await client.call(
        "BatchCheckLayerAvailability",
        { ...held, layerDigests: digests.map((d) => checkPattern(d, DIGEST, "layer digest")) },
        struct({
          layers: opt(
            list(
              struct({
                layerDigest: req(str({ pattern: DIGEST })),
                layerAvailability: req(str({ maxLength: 32 })),
              }),
              { maxItems: 100 },
            ),
          ),
        }),
      );
      return new Set(
        (r.value.layers ?? []).filter((l) => l.layerAvailability === "AVAILABLE").map((l) => l.layerDigest),
      );
    },
  };
}

export function ecrClient(opts: ServiceOptions): EcrClient {
  const client = ecrJson(opts);

  return {
    async describeImages(repositoryName, input, token) {
      const repository = checkPattern(repositoryName, REPOSITORY, "repository name");
      const ids = input.imageIds;
      if (ids !== undefined && (!Array.isArray(ids) || ids.length < 1 || ids.length > 100)) {
        throw new ProtocolInputError("image ids are 1 to 100");
      }
      if (ids !== undefined && token !== null) throw new ProtocolInputError("a request naming images is not paged");
      if (ids !== undefined && input.tagStatus !== undefined) {
        throw new ProtocolInputError("a request naming images takes no tag filter");
      }
      if (input.tagStatus !== undefined && !["TAGGED", "UNTAGGED", "ANY"].includes(input.tagStatus)) {
        throw new ProtocolInputError("tag status is TAGGED, UNTAGGED or ANY");
      }
      const sent = ids?.map(imageIdIn);
      const r = await client.call(
        "DescribeImages",
        {
          registryId:
            input.registryId === undefined ? undefined : checkPattern(input.registryId, REGISTRY, "registry id"),
          repositoryName: repository,
          imageIds: sent,
          nextToken: checkToken(token, 4096),
          filter: input.tagStatus === undefined ? undefined : { tagStatus: input.tagStatus },
        },
        struct({
          imageDetails: opt(
            list(
              struct({
                registryId: req(str({ pattern: REGISTRY })),
                repositoryName: req(str({ pattern: REPOSITORY })),
                imageDigest: req(str({ pattern: DIGEST })),
                imageTags: opt(list(str({ pattern: TAG }), { maxItems: 1000 })),
                imageSizeInBytes: opt(int()),
                imagePushedAt: opt(time()),
                imageManifestMediaType: opt(str({ pattern: MEDIA_TYPE })),
                artifactMediaType: opt(str({ pattern: MEDIA_TYPE })),
              }),
              { maxItems: 1000 },
            ),
          ),
          failures: opt(
            list(
              struct({
                imageId: opt(
                  struct({ imageDigest: opt(str({ maxLength: 255 })), imageTag: opt(str({ maxLength: 300 })) }),
                ),
                failureCode: req(str({ pattern: /^[A-Za-z]{1,64}$/ })),
              }),
              { maxItems: 100 },
            ),
          ),
          nextToken: opt(str({ maxLength: 4096 })),
        }),
        { maxResponseBytes: 4 * 1024 * 1024 },
      );
      const askedDigests = new Set(sent?.flatMap((s) => (s.imageDigest === undefined ? [] : [s.imageDigest])));
      const askedTags = new Set(sent?.flatMap((s) => (s.imageTag === undefined ? [] : [s.imageTag])));
      const items = (r.value.imageDetails ?? []).map((d) => {
        const tags = [...(d.imageTags ?? [])];
        const wrongRepository = d.repositoryName !== repository;
        const unasked = sent !== undefined && !askedDigests.has(d.imageDigest) && !tags.some((t) => askedTags.has(t));
        if (wrongRepository || unasked) throw malformedAnswer(SERVICE, "DescribeImages", r);
        return {
          registryId: d.registryId,
          repositoryName: d.repositoryName,
          imageDigest: d.imageDigest,
          imageTags: tags,
          imageSizeInBytes: d.imageSizeInBytes,
          imagePushedAt: d.imagePushedAt,
          imageManifestMediaType: d.imageManifestMediaType,
          artifactMediaType: d.artifactMediaType,
        };
      });
      const failures = (r.value.failures ?? []).map((f) => ({
        imageDigest: f.imageId?.imageDigest ?? null,
        imageTag: f.imageId?.imageTag ?? null,
        failureCode: f.failureCode,
      }));
      return { items, failures, next: r.value.nextToken };
    },
  };
}
