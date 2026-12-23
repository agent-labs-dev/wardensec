import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { pinHubTemplate } from "../../tools/release/tree.js";
import { AwsCallError } from "../install/aws-call.js";
import { recordingAws, verifiedWith } from "./__fixtures__/verified.js";
import {
  HUB_ARCHIVE_PARAMETERS,
  hubArchiveStore,
  protectedReleaseCodePort,
  verifiedDeploymentArchive,
} from "./release-code.js";

const account = "111122223333";
const bucket = `wardensec-templates-${account}-us-east-1-abcd2345`;
const releaseBucket = `wardensec-release-${account}-abcd2345`;
const archives = Object.values(HUB_ARCHIVE_PARAMETERS).map((name, i) => ({
  name,
  bytes: Buffer.from(name),
  deployVersion: `protected-${i + 1}`,
  releaseVersion: `stock-${i + 1}`,
}));
const verified = verifiedWith(Object.fromEntries(archives.map(({ name, bytes }) => [name, { bytes }])));

function storage(fault: "denied" | "composite" | "missing" | "wrong length" | undefined = undefined) {
  return recordingAws({
    "s3:HeadObject": (input) => {
      const archive = archives.find(({ name }) =>
        input.Bucket === bucket
          ? input.Key === `code/${verified.manifest.files[name]?.sha256}`
          : input.Bucket === releaseBucket && input.Key === `releases/${verified.text.release}/${name}`,
      );
      const version = input.Bucket === bucket ? archive?.deployVersion : archive?.releaseVersion;
      if (!archive || !version || (input.VersionId !== undefined && input.VersionId !== version))
        throw new AwsCallError("s3", "HeadObject", "NotFound", 404);
      if (fault === "denied") throw new AwsCallError("s3", "HeadObject", "AccessDenied", 403);
      return {
        VersionId: version,
        ...(fault === "missing" ? {} : { ChecksumSHA256: createHash("sha256").update(archive.bytes).digest("base64") }),
        ChecksumType: fault === "composite" ? "COMPOSITE" : "FULL_OBJECT",
        ContentLength: archive.bytes.length + (fault === "wrong length" ? 1 : 0),
      };
    },
  });
}

it("selects a single version source from every verified hub archive slot", () => {
  const legacy = readFileSync("infra/cloudformation/wardensec-hub.yaml");
  const digests = Object.fromEntries(
    archives.map(({ name, bytes }) => [name, createHash("sha256").update(bytes).digest("hex")]),
  );
  const pinned = pinHubTemplate(legacy, digests);
  const checked = (bytes: Uint8Array) =>
    hubArchiveStore(
      bytes,
      verifiedWith({
        ...Object.fromEntries(archives.map(({ name, bytes }) => [name, { bytes }])),
        "wardensec-hub.yaml": { bytes },
      }),
    );
  expect(checked(legacy)).toBe("release");
  expect(checked(pinned)).toBe("deployment");
  const swappedKey = pinned
    .toString()
    .replace(`code/${digests["wardensec-notary.zip"]}`, `code/${digests["wardensec-checks.zip"]}`);
  expect(checked(Buffer.from(swappedKey))).toBeNull();
  const swappedVersion = pinned
    .toString()
    .replace("S3ObjectVersion: !Ref NotaryCodeVersion", "S3ObjectVersion: !Ref ChecksCodeVersion");
  expect(checked(Buffer.from(swappedVersion))).toBeNull();
});

it("proves every hub archive at its signed deployment-store key", async () => {
  const aws = storage();
  const port = protectedReleaseCodePort({ source: async () => ({ aws, bucket }), account, verified, requested: {} });
  await expect(port.versions()).resolves.toEqual(Object.fromEntries(archives.map((a) => [a.name, a.deployVersion])));
  expect(aws.calls.map(({ input }) => input)).toEqual(
    archives.map(({ name }) => ({
      Bucket: bucket,
      Key: `code/${verified.manifest.files[name]?.sha256}`,
      ChecksumMode: "ENABLED",
      ExpectedBucketOwner: account,
    })),
  );
});

it("refuses a typed version from the same bytes in the release bucket", async () => {
  const aws = storage();
  const port = protectedReleaseCodePort({
    source: async () => ({ aws, bucket }),
    account,
    verified,
    requested: { AdvisoriesCodeVersion: "stock-3" },
  });
  await expect(port.versions()).resolves.toMatchObject({ unread: expect.stringContaining("AdvisoriesCodeVersion") });
  expect(aws.calls.at(-1)?.input).toMatchObject({ Bucket: bucket, VersionId: "stock-3" });
});

it("requires the signed checksum and length even when the version is supplied", async () => {
  const aws = recordingAws({
    "s3:HeadObject": () => ({
      VersionId: "protected-1",
      ChecksumSHA256: Buffer.alloc(32).toString("base64"),
      ContentLength: archives[0]?.bytes.length,
    }),
  });
  const port = protectedReleaseCodePort({
    source: async () => ({ aws, bucket }),
    account,
    verified,
    requested: { NotaryCodeVersion: "protected-1" },
  });
  await expect(port.versions()).resolves.toMatchObject({ unread: expect.stringContaining("NotaryCodeVersion") });
});

it.each([undefined, "protected-1"])(
  "proves a current or explicitly pinned archive from the single exact response (%s)",
  async (version) => {
    const aws = storage();
    const line = verified.text.files.find(({ name }) => name === HUB_ARCHIVE_PARAMETERS.NotaryCodeVersion);
    if (!line) throw new Error("the fixture lacks Notary");
    await expect(verifiedDeploymentArchive(aws, account, bucket, line, version)).resolves.toBe("protected-1");
    expect(aws.calls).toHaveLength(1);
    expect(aws.calls[0]?.input.VersionId).toBe(version);
  },
);

it.each(["denied", "composite", "missing", "wrong length"] as const)(
  "refuses discovered and typed archive versions if their proof is %s",
  async (fault) => {
    for (const requested of [{}, { NotaryCodeVersion: "protected-1" }] as Readonly<Record<string, string>>[]) {
      const aws = storage(fault);
      const port = protectedReleaseCodePort({ source: async () => ({ aws, bucket }), account, verified, requested });
      await expect(port.versions()).resolves.toMatchObject({ unread: expect.stringContaining("NotaryCodeVersion") });
      expect(aws.calls).toHaveLength(1);
      expect(aws.calls[0]?.input.VersionId).toBe(requested.NotaryCodeVersion);
    }
  },
);
