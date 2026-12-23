import { createHash } from "node:crypto";
import { z } from "zod";
import { isGateZipVersion, releaseObjectKey } from "../install/contract.js";
import type { FileLine } from "../release/files.js";
import type { SetupAws } from "./aws.js";

export function settledTransitionStack(status: string): boolean {
  return ["CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE"].includes(status);
}

export type GateZipPin = Readonly<Record<"GateZipKey" | "GateZipSha256" | "GateZipVersion", string>>;

/** Hash the actual body returned by S3 together with its immutable version ID. */
export async function readGateZipPin(
  aws: SetupAws,
  bucket: string,
  account: string,
  file: FileLine,
  expectedVersion?: string,
): Promise<GateZipPin | null> {
  try {
    const out = await aws.call(
      "s3",
      "GetObject",
      {
        Bucket: bucket,
        Key: releaseObjectKey(file.sha256),
        ExpectedBucketOwner: account,
      },
      z.object({
        Body: z.custom<{ transformToByteArray(): Promise<Uint8Array> }>(),
        VersionId: z.string(),
        ContentLength: z.number(),
      }),
    );
    if (
      !isGateZipVersion(out.VersionId) ||
      (expectedVersion !== undefined && out.VersionId !== expectedVersion) ||
      out.ContentLength !== file.bytes
    )
      return null;
    const bytes = await out.Body.transformToByteArray();
    if (bytes.length !== file.bytes || createHash("sha256").update(bytes).digest("hex") !== file.sha256) return null;
    return { GateZipKey: "stock", GateZipSha256: file.sha256, GateZipVersion: out.VersionId };
  } catch {
    return null;
  }
}
