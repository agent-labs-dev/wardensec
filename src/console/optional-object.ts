import { Readable } from "node:stream";
import { GetObjectCommand, ListObjectsV2Command, type S3Client } from "@aws-sdk/client-s3";
import { readBounded, TransportError } from "../awslite/http.js";
import { awsErrorName } from "../state/errors.js";

/** Optional evidence must fit in full. Read one byte beyond the cap to distinguish a prefix from a complete object. */
export async function readOptionalObject(
  s3: S3Client,
  bucket: string,
  owner: string,
  key: string,
  cap: number,
): Promise<Buffer | null> {
  // A prefix-scoped list grant does not make a missing GetObject distinguishable from access denied.
  // The exact key sorts before any longer key sharing the prefix in these general-purpose buckets.
  const listed = await s3.send(
    new ListObjectsV2Command({ Bucket: bucket, ExpectedBucketOwner: owner, Prefix: key, MaxKeys: 1 }),
  );
  if (!listed.Contents?.some((object) => object.Key === key)) return null;
  try {
    const out = await s3.send(
      new GetObjectCommand({ Bucket: bucket, ExpectedBucketOwner: owner, Key: key, Range: `bytes=0-${cap}` }),
    );
    if (out.Body === undefined) return null;
    if (!(out.Body instanceof Readable)) throw new Error("The object response has no readable stream.");
    return await readBounded(out.Body, cap, out.ContentLength?.toString());
  } catch (error) {
    if (awsErrorName(error) === "NoSuchKey" || (error instanceof TransportError && error.failure === "too_large"))
      return null;
    throw error;
  }
}
