import { type ActSpec, MINUTE } from "./spec.js";

// A03 IS STOCKING.
export const A03: ActSpec = {
  id: "A03",
  title: "Load",
  kind: "local",
  purpose:
    "Put every file of this release the install service loads, its signatures and its load manifest into the base's release bucket, each by its own hash and add-only, including stock/<release-sha>.txt and stock/<release-sha>.code.txt.",
  cardNotes: [
    "An object already at a key is reused only when its checksum, storage class and encryption match; anything else stops with RELEASE_OBJECT_TAMPERED and exit 65.",
    "For launcher 3 releases, A03 verifies both OCI platforms and imports the signed image into the install-owned repository before stocking the load manifest.",
    "Release bucket writers: Wardensec-Installer writes sha256/, stock/, releases/. Wardensec-Gate writes index/, gate/. Wardensec-Authority-Notary writes door/.",
    "When configured, the bootstrap principal can write only the install service's zip and template under sha256/, each at its configured hash.",
  ],
  modifies: [
    {
      logicalId: "ReleaseStore",
      what: "Release bucket",
      from: "release absent or partly stocked",
      to: "verified release stocked",
      sentence: "Adds release objects under their verified checksums.",
    },
    {
      logicalId: "ReleaseImages",
      what: "Release image repository",
      from: "release image absent or partly stocked",
      to: "verified release image stocked",
      sentence: "Imports both verified image platforms when the release uses the container launcher.",
    },
  ],
  actions: [
    ["ec2", "DescribeNetworkInterfaces"],
    ["s3", "ListBucket"],
    ["cloudformation", "DescribeStacks"],
    ["cloudformation", "GetTemplate"],
    ["s3", "ListObjectsV2"],
    ["s3", "ListObjectVersions"],
    ["s3", "GetObject"],
    ["s3", "PutObject"],
    ["s3", "HeadObject"],
    ["ecr", "BatchCheckLayerAvailability"],
    ["ecr", "InitiateLayerUpload"],
    ["ecr", "UploadLayerPart"],
    ["ecr", "CompleteLayerUpload"],
    ["ecr", "PutImage"],
    ["ecr", "BatchGetImage"],
  ],
  needs: ["A02"],
  because: ["the release bucket is the base's, and A02 creates the base"],
  optional: false,
  verifiedBy: "R0c",
  typicalMs: 5 * MINUTE,
};
