import { describe, expect, it } from "vitest";
import {
  awsliteRequest,
  Fake,
  holdRequests,
  jsonAnswer,
  rejection,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { ProtocolInputError } from "../protocol.js";
import { ecrClient, type ImageId } from "./ecr.js";

// ECR (`Release`): DescribeImages on the release repositories. The SDK's ECR client is not in this tree, so the
// recording was written by hand from ECR's published JSON 1.1 protocol (host api.ecr.<region>, signed as ecr, target
// AmazonEC2ContainerRegistry_V20150921.DescribeImages, members in model order) and is held by awslite alone.

const REPO = "wardensec/scanner";
const DIGEST = `sha256:${"ab".repeat(32)}`;
const OTHER = `sha256:${"cd".repeat(32)}`;
const ecr = (t: Transport) => ecrClient(serviceOptions(t));

function image(digest: string, tags: string[] = ["1.4.0"]) {
  return {
    registryId: "111122223333",
    repositoryName: REPO,
    imageDigest: digest,
    imageTags: tags,
    imageSizeInBytes: 52_428_800,
    imagePushedAt: 1790000000,
    imageManifestMediaType: "application/vnd.oci.image.manifest.v1+json",
  };
}

describe("ECR request bytes equal the recorded examples (written from ECR's published JSON 1.1 protocol)", async () => {
  await holdRequests(new URL("./__fixtures__/ecr.requests.json", import.meta.url), [
    {
      name: "DescribeImages by digest and tag",
      sdk: null,
      awslite: () =>
        awsliteRequest((t) =>
          ecr(t).describeImages(
            REPO,
            { registryId: "111122223333", imageIds: [{ imageDigest: DIGEST }, { imageTag: "1.4.0" }] },
            null,
          ),
        ),
    },
    {
      name: "DescribeImages, tagged only, second page",
      sdk: null,
      awslite: () => awsliteRequest((t) => ecr(t).describeImages(REPO, { tagStatus: "TAGGED" }, "n/2=")),
    },
  ]);
});

describe("DescribeImages", () => {
  it("reads digests, tags and push times from api.ecr, signed as ecr", async () => {
    const fake = new Fake(() => jsonAnswer({ imageDetails: [image(DIGEST)], nextToken: "n1" }));
    const page = await ecr(fake.transport).describeImages(REPO, {}, null);
    expect(page).toEqual({
      items: [
        {
          registryId: "111122223333",
          repositoryName: REPO,
          imageDigest: DIGEST,
          imageTags: ["1.4.0"],
          imageSizeInBytes: 52_428_800,
          imagePushedAt: new Date(1790000000 * 1000),
          imageManifestMediaType: "application/vnd.oci.image.manifest.v1+json",
          artifactMediaType: null,
        },
      ],
      failures: [],
      next: "n1",
    });
    expect(fake.requests[0]?.host).toBe("api.ecr.eu-west-1.amazonaws.com");
    expect(fake.requests[0]?.headers.authorization).toContain("/eu-west-1/ecr/aws4_request");
  });

  it("an image ECR could not find is a failure, returned, never no images", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        imageDetails: [],
        failures: [{ imageId: { imageDigest: DIGEST }, failureCode: "ImageNotFound", failureReason: "x" }],
      }),
    );
    const page = await ecr(fake.transport).describeImages(REPO, { imageIds: [{ imageDigest: DIGEST }] }, null);
    expect(page.failures).toEqual([{ imageDigest: DIGEST, imageTag: null, failureCode: "ImageNotFound" }]);
  });

  it("an image from another repository, one not asked for, or a malformed digest is malformed", async () => {
    for (const [body, ids] of [
      [{ imageDetails: [{ ...image(DIGEST), repositoryName: "wardensec/other" }] }, undefined],
      [{ imageDetails: [image(OTHER, ["9.9.9"])] }, [{ imageDigest: DIGEST }]],
      [{ imageDetails: [image("sha256:short")] }, undefined],
    ] as const) {
      const e = await rejection(
        ecr(new Fake(() => jsonAnswer(body)).transport).describeImages(
          REPO,
          { imageIds: ids as ImageId[] | undefined },
          null,
        ),
      );
      expect(e).toMatchObject({ kind: "malformed", operation: "DescribeImages" });
    }
    // Asked by tag: the image carrying that tag is the one asked for.
    const byTag = new Fake(() => jsonAnswer({ imageDetails: [image(OTHER, ["1.4.0"])] }));
    expect(
      (await ecr(byTag.transport).describeImages(REPO, { imageIds: [{ imageTag: "1.4.0" }] }, null)).items,
    ).toHaveLength(1);
  });

  it("refuses bad names, ids and combinations before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    const c = ecr(fake.transport);
    for (const p of [
      c.describeImages("Upper/case", {}, null),
      c.describeImages(REPO, { imageIds: [] }, null),
      c.describeImages(REPO, { imageIds: [{ imageDigest: "sha256:abc" }] }, null),
      c.describeImages(REPO, { imageIds: [{ imageTag: "bad tag" }] }, null),
      c.describeImages(REPO, { imageIds: [{ imageDigest: DIGEST, imageTag: "x" } as unknown as ImageId] }, null),
      c.describeImages(REPO, { imageIds: [{ imageDigest: DIGEST }] }, "n1"),
      c.describeImages(REPO, { imageIds: [{ imageDigest: DIGEST }], tagStatus: "ANY" }, null),
      c.describeImages(REPO, { registryId: "1" }, null),
    ]) {
      expect(await rejection(p)).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});
