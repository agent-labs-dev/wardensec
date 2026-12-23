import { z } from "zod";
import { AwsCallError, type AwsCaller, callAllPages } from "../../install/aws-call.js";
import type { RemovalScope } from "../../install/removal-target.js";
import {
  type BatchRecorder,
  deleteVersionBatch,
  ReleaseVersionPage,
  type Version,
} from "../../install/version-delete.js";

const Versioning = z.object({ Status: z.literal("Enabled"), MFADelete: z.literal("Disabled").optional() });

export interface ReleaseExit {
  readonly bucket: string;
  readonly versions: readonly Version[];
}

const keyOf = (v: Version) => JSON.stringify([v.Key, v.VersionId]);

export async function preflightReleaseExit(aws: AwsCaller, scope: RemovalScope, bucket: string): Promise<ReleaseExit> {
  if (bucket !== `wardensec-release-${scope.account}-${scope.install}`)
    throw new Error("the release bucket does not belong to the approved installation");
  const input = { Bucket: bucket, ExpectedBucketOwner: scope.account };
  const opts = { region: scope.region };
  await aws.call("s3", "GetBucketVersioning", input, Versioning, opts);
  try {
    await aws.call("s3", "GetObjectLockConfiguration", input, z.unknown(), opts);
    throw new Error("the release bucket has an Object Lock configuration");
  } catch (e) {
    if (!(e instanceof AwsCallError) || e.code !== "ObjectLockConfigurationNotFoundError") throw e;
  }
  return listReleaseVersions(aws, scope, bucket);
}

export async function listReleaseVersions(aws: AwsCaller, scope: RemovalScope, bucket: string): Promise<ReleaseExit> {
  if (bucket !== `wardensec-release-${scope.account}-${scope.install}`) throw new Error("The release bucket changed.");
  const pages = await callAllPages(
    aws,
    "s3",
    "ListObjectVersions",
    { Bucket: bucket, ExpectedBucketOwner: scope.account },
    ReleaseVersionPage,
    { region: scope.region, maxPages: 100 },
  );
  const versions = pages.flatMap((page) => [...(page.Versions ?? []), ...(page.DeleteMarkers ?? [])]);
  if (versions.length > 50_000 || new Set(versions.map(keyOf)).size !== versions.length)
    throw new Error("the release version inventory is ambiguous or too large");
  return { bucket, versions };
}

/** A final version-aware read before the first CloudFormation delete. */
export async function verifyReleaseBucketEmpty(aws: AwsCaller, scope: RemovalScope, bucket: string): Promise<void> {
  if (bucket !== `wardensec-release-${scope.account}-${scope.install}`)
    throw new Error("the release bucket does not belong to the approved installation");
  // An empty bucket fits in one page. A continuation means it cannot be empty.
  try {
    const pages = await callAllPages(
      aws,
      "s3",
      "ListObjectVersions",
      { Bucket: bucket, ExpectedBucketOwner: scope.account, MaxKeys: 1 },
      ReleaseVersionPage,
      { region: scope.region, maxPages: 1 },
    );
    if (pages.some((page) => page.Versions?.length || page.DeleteMarkers?.length))
      throw new Error("the approved release bucket still holds versions or delete markers");
  } catch (error) {
    if (!(error instanceof AwsCallError && error.code === "NoSuchBucket" && error.httpStatus === 404)) throw error;
  }
}

/** Recheck the whole listing before any deletion. Previously removed versions are safe to skip on a retry. */
export async function emptyApprovedRelease(
  aws: AwsCaller,
  scope: RemovalScope,
  approved: ReleaseExit,
  proveIdentity: () => Promise<void>,
  report?: (lines: readonly string[]) => void,
  record?: BatchRecorder,
): Promise<void> {
  await proveIdentity();
  const live = await preflightReleaseExit(aws, scope, approved.bucket);
  const known = new Set(approved.versions.map(keyOf));
  if (live.versions.some((version) => !known.has(keyOf(version))))
    throw new Error("the release bucket acquired versions after the approved exit inventory");
  for (let offset = 0; offset < live.versions.length; offset += 1000) {
    await proveIdentity();
    const batch = live.versions.slice(offset, offset + 1000);
    const result = await deleteVersionBatch(
      aws,
      { Bucket: live.bucket, ExpectedBucketOwner: scope.account },
      batch,
      scope.region,
      record ? { install: scope.install, record } : undefined,
    );
    if (offset === 0) report?.(result.lines.slice(0, 5));
    if (result.failed + result.unknown > 0)
      throw new Error(
        `S3 reported ${result.failed} failed and ${result.unknown} unconfirmed versions in the release bucket`,
      );
  }
  if (live.versions.length > 5)
    report?.([`S3 accepted removal of ${live.versions.length} versions. Showing the first 5.`]);
}
