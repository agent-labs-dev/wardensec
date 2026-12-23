import { describe, expect, it } from "vitest";
import { expectUninstallWrites } from "../../install/__fixtures__/uninstall-writes.js";
import { AwsCallError } from "../../install/aws-call.js";
import { recordingAws } from "../__fixtures__/verified.js";
import { emptyApprovedRelease, preflightReleaseExit, verifyReleaseBucketEmpty } from "./release-exit.js";

const scope = { account: "111122223333", install: "abcd2345", region: "us-east-1", partition: "aws" };
const bucket = "wardensec-release-111122223333-abcd2345";
const normal = { Key: "releases/fixture.txt", VersionId: "opaque+/=._" };

function estate(pages: { Key: string; VersionId: string }[][], locked = false) {
  return recordingAws({
    "s3:GetBucketVersioning": () => ({ Status: "Enabled" }),
    "s3:GetObjectLockConfiguration": () => {
      if (locked) return { ObjectLockConfiguration: { ObjectLockEnabled: "Enabled" } };
      throw new AwsCallError("s3", "GetObjectLockConfiguration", "ObjectLockConfigurationNotFoundError", 404);
    },
    "s3:ListObjectVersions": (input) => {
      const page = input.KeyMarker === undefined ? 0 : Number(input.KeyMarker);
      return {
        Versions: pages[page],
        IsTruncated: page + 1 < pages.length,
        ...(page + 1 < pages.length ? { NextKeyMarker: String(page + 1), NextVersionIdMarker: "marker" } : {}),
      };
    },
    "s3:DeleteObjects": (input) => ({ Deleted: (input.Delete as { Objects: unknown[] }).Objects }),
  });
}

describe("preflight of the exact release bucket", () => {
  // No parked ECS network review bucket statement remains: a version left
  // under its old prefix by an earlier build is one more version to empty, never a hold that leaves the store behind.
  it("reads every page and holds no version back, an old review file's included", async () => {
    const review = { Key: "gate/ecs-review/provenance/proof.json", VersionId: "v2" };
    const aws = estate([[normal], [review]]);
    const approved = await preflightReleaseExit(aws, scope, bucket);
    expect(approved.versions).toEqual([normal, review]);
    expect(aws.calls.filter((c) => c.action === "ListObjectVersions")).toHaveLength(2);
    await emptyApprovedRelease(aws, scope, approved, () => Promise.resolve());
    expectUninstallWrites(
      aws.calls,
      true,
      ({ service, action, input }) =>
        service === "s3" &&
        action === "DeleteObjects" &&
        input.Bucket === bucket &&
        JSON.stringify((input.Delete as { Objects: unknown[] }).Objects) === JSON.stringify([normal, review]),
    );
    const deleted = aws.calls.filter((c) => c.action === "DeleteObjects");
    expect(deleted.map((c) => (c.input as { Delete: { Objects: unknown[] } }).Delete.Objects)).toEqual([
      [normal, review],
    ]);
  });
  it("holds a locked store, and holds a new version that appears after the approval", async () => {
    const locked = estate([[normal]], true);
    await expect(preflightReleaseExit(locked, scope, bucket)).rejects.toThrow("Object Lock");
    expectUninstallWrites(locked.calls, false, () => false);
    const aws = estate([[{ ...normal, VersionId: "replacement" }]]);
    await expect(
      emptyApprovedRelease(aws, scope, { bucket, versions: [normal] }, () => Promise.resolve()),
    ).rejects.toThrow("acquired versions");
    expectUninstallWrites(aws.calls, false, () => false);
  });
  it("deletes only the exact version IDs in the independently rechecked eligible store", async () => {
    const aws = estate([[normal]]);
    const approved = await preflightReleaseExit(aws, scope, bucket);
    await emptyApprovedRelease(aws, scope, approved, () => Promise.resolve());
    expectUninstallWrites(
      aws.calls,
      true,
      ({ service, action, input }) =>
        service === "s3" &&
        action === "DeleteObjects" &&
        input.Bucket === bucket &&
        JSON.stringify((input.Delete as { Objects: unknown[] }).Objects) === JSON.stringify([normal]),
    );
    expect(aws.calls.at(-1)?.input).toEqual({
      Bucket: bucket,
      ExpectedBucketOwner: scope.account,
      Delete: { Objects: [normal], Quiet: false },
    });
  });
});

it("verifies that no version or delete marker remains before a stack delete", async () => {
  const aws = recordingAws({
    "s3:ListObjectVersions": () => ({ IsTruncated: false, DeleteMarkers: [normal] }),
  });
  await expect(verifyReleaseBucketEmpty(aws, scope, bucket)).rejects.toThrow("versions or delete markers");
  expect(aws.calls.map((call) => call.input)).toEqual([
    { Bucket: bucket, ExpectedBucketOwner: scope.account, MaxKeys: 1 },
  ]);
  await expect(verifyReleaseBucketEmpty(aws, scope, "customer-bucket")).rejects.toThrow("approved installation");
  expect(aws.calls).toHaveLength(1);
});

it.each(["NextKeyMarker", "NextVersionIdMarker"])("keeps the release bucket on a contradictory %s", async (marker) => {
  const aws = recordingAws({ "s3:ListObjectVersions": () => ({ IsTruncated: false, [marker]: "more" }) });
  await expect(verifyReleaseBucketEmpty(aws, scope, bucket)).rejects.toThrow();
  expectUninstallWrites(aws.calls, false, () => false);
});

it("distinguishes a release bucket already removed on retry from an unread or foreign bucket", async () => {
  const removed = recordingAws({
    "s3:ListObjectVersions": () => {
      throw new AwsCallError("s3", "ListObjectVersions", "NoSuchBucket", 404);
    },
  });
  const denied = recordingAws({
    "s3:ListObjectVersions": () => {
      throw new AwsCallError("s3", "ListObjectVersions", "AccessDenied", 403);
    },
  });
  await expect(verifyReleaseBucketEmpty(removed, scope, bucket)).resolves.toBeUndefined();
  await expect(verifyReleaseBucketEmpty(denied, scope, bucket)).rejects.toThrow("AccessDenied");
});
