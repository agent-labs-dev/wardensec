import { createHash } from "node:crypto";
import { z } from "zod";
import { consistentPage } from "../awslite/shape.js";
import { redactString } from "../redact/log-text.js";
import type { AwsCaller } from "./aws-call.js";

export const Version = z.object({ Key: z.string().min(1), VersionId: z.string().min(1) });
export const ReleaseVersionPage = z
  .object({
    IsTruncated: z.boolean(),
    NextKeyMarker: z.string().optional(),
    NextVersionIdMarker: z.string().optional(),
    Versions: z.array(Version).optional(),
    DeleteMarkers: z.array(Version).optional(),
  })
  .refine((p) => consistentPage(p.IsTruncated, p.NextKeyMarker ?? null, p.NextVersionIdMarker ?? null));
export type Version = z.infer<typeof Version>;
export const versionProof = (v: Version) =>
  createHash("sha256")
    .update(JSON.stringify([v.Key, v.VersionId]))
    .digest("hex");
const Response = z.object({
  Deleted: z
    .array(
      z.object({
        Key: z.string(),
        VersionId: z.string().optional(),
        DeleteMarkerVersionId: z.string().optional(),
      }),
    )
    .optional(),
  Errors: z.array(Version.extend({ Code: z.string().optional() })).optional(),
});

const keyOf = (key: string, version: string | undefined) => JSON.stringify([key, version]);
const safe = (value: string) =>
  redactString(value.slice(0, 1024))
    .replace(/[^ -~]/g, "?")
    .slice(0, 120);

export type BatchRecorder = ((
  install: string,
  target: string,
  items: readonly string[],
) => (outcomes: readonly string[]) => void) & {
  revisionAccepted?(install: string, arn: string): boolean;
  /** The first moment public DNS showed a zone's parent delegation withdrawn, with the NS lifetime then in force. */
  delegationWithdrawnAt?(install: string, zone: string): { readonly at: number; readonly ttl: number } | null;
  recordDelegationWithdrawn?(install: string, zone: string, at: number, ttl: number): void;
  delegationTtl?(install: string, zone: string): number | null;
  resetDelegationWithdrawal?(install: string, zone: string, positiveTtl?: number): void;
};

export async function deleteVersionBatch(
  admin: AwsCaller,
  bucket: { Bucket: string; ExpectedBucketOwner: string },
  versions: readonly Version[],
  region: string,
  log?: { install: string; record: BatchRecorder },
): Promise<{ lines: string[]; failed: number; unknown: number; code: string | undefined }> {
  const record = log?.record(
    log.install,
    bucket.Bucket,
    versions.map((v) => keyOf(v.Key, v.VersionId)),
  );
  const result = await admin.call(
    "s3",
    "DeleteObjects",
    {
      ...bucket,
      Delete: { Objects: versions, Quiet: false },
    },
    Response,
    { region },
  );
  const outcomes = new Map<string, { accepted: number; refused: number }>();
  for (const { Key, VersionId } of versions) outcomes.set(keyOf(Key, VersionId), { accepted: 0, refused: 0 });
  for (const item of result.Deleted ?? []) {
    const hit = outcomes.get(keyOf(item.Key, item.VersionId ?? item.DeleteMarkerVersionId));
    if (hit !== undefined) hit.accepted++;
  }
  for (const item of result.Errors ?? []) {
    const hit = outcomes.get(keyOf(item.Key, item.VersionId));
    if (hit !== undefined) hit.refused++;
  }
  let failed = 0;
  let unknown = 0;
  const statuses: string[] = [];
  const lines = versions.map(({ Key, VersionId }) => {
    const tally = outcomes.get(keyOf(Key, VersionId));
    let status = "unknown";
    if (tally?.accepted === 1 && tally.refused === 0) status = "removal accepted";
    else if (tally?.accepted === 0 && tally.refused === 1) {
      failed++;
      status = "failed";
    } else unknown++;
    statuses.push(status);
    return `S3 version ${safe(Key)} (${safe(VersionId)}): ${status}.`;
  });
  record?.(statuses);
  const code = result.Errors?.map((item) => item.Code ?? "").find((c) => /^[A-Za-z][A-Za-z0-9.]{1,63}$/.test(c));
  return { lines, failed, unknown, code };
}
