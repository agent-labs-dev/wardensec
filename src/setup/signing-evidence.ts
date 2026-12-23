import { createHash } from "node:crypto";
import { z } from "zod";
import { type AwsCaller, callAllPages } from "../install/aws-call.js";
import { isPinnedS3Version } from "../install/contract.js";
import {
  protectedSignedArchiveKey,
  readSigningEvidence,
  SIGNING_JOB_ID,
  SIGNING_PROFILE,
  SIGNING_PROFILE_VERSION,
  type SigningEvidence,
  signingEvidenceKey,
  signingEvidencePrefix,
  signingEvidenceText,
  signingOutputKey,
} from "../install/signing-evidence.js";
import type { BootstrapPort } from "./a02.js";
import { putAt } from "./stock.js";

export interface SigningCustody {
  readonly aws: AwsCaller;
  readonly account: string;
  readonly region: string;
  readonly installId: string;
  readonly walk?: "A10";
  readonly applierUpdate?: () => BootstrapPort | null;
}

const sha256 = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

/** Called on the approved administrator session after the signing job and its output version are verified. */
export async function publishSigningEvidence(
  custody: SigningCustody,
  source: {
    readonly input: Uint8Array;
    readonly inputSha256: string;
    readonly output: Uint8Array;
    readonly profileArn: string;
    readonly profileVersion: string;
    readonly jobId: string;
    readonly signerKey: string;
    readonly signerVersion: string;
  },
): Promise<{ readonly bucket: string; readonly evidence: SigningEvidence } | null> {
  const inputSha256 = sha256(source.input);
  if (
    inputSha256 !== source.inputSha256 ||
    !SIGNING_PROFILE.test(source.profileArn) ||
    !SIGNING_PROFILE_VERSION.test(source.profileVersion) ||
    !SIGNING_JOB_ID.test(source.jobId) ||
    !isPinnedS3Version(source.signerVersion) ||
    !signingOutputKey(source.signerKey, inputSha256) ||
    !/^[0-9]{12}$/.test(custody.account) ||
    !/^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$/.test(custody.region) ||
    !/^[a-z2-7]{8}$/.test(custody.installId) ||
    !source.profileArn.startsWith(`arn:aws:signer:${custody.region}:${custody.account}:`)
  )
    return null;
  const sha = sha256(source.output);
  const bucket = `wardensec-templates-${custody.account}-${custody.region}-${custody.installId}`;
  const writer = { aws: custody.aws, account: custody.account, bucket };
  const put = (key: string, bytes: Uint8Array, name: string, digest: string) =>
    putAt(
      writer,
      key,
      bytes,
      name,
      custody.walk && { operation: "A10:signer", Bucket: bucket, Key: key, Sha256: digest },
    );
  const original = await put(`code/${source.inputSha256}`, source.input, "verified input archive", source.inputSha256);
  const output = await put(
    protectedSignedArchiveKey(source.signerKey, sha),
    source.output,
    "protected signed archive",
    sha,
  );
  if (!isPinnedS3Version(original.version) || !isPinnedS3Version(output.version)) return null;
  const evidence: SigningEvidence = {
    v: 1,
    input_sha256: inputSha256,
    profile_arn: source.profileArn,
    profile_version: source.profileVersion,
    job_id: source.jobId,
    signer_output: { key: source.signerKey, version: source.signerVersion },
    output: { key: output.key, version: output.version, sha256: sha },
  };
  const text = signingEvidenceText(evidence);
  if (readSigningEvidence(text) === null) return null;
  const bytes = Buffer.from(text);
  const recorded = await put(signingEvidenceKey(evidence, sha256(bytes)), bytes, "signing evidence", sha256(bytes));
  return isPinnedS3Version(recorded.version) ? { bucket, evidence } : null;
}

/** Read the protected receipt for a retained archive. Its bytes and pinned version must match the reviewed output. */
export async function retainedSigningEvidence(
  custody: SigningCustody,
  input: string,
  pin: { digest: string; version: string },
): Promise<SigningEvidence | null> {
  const Bucket = `wardensec-templates-${custody.account}-${custody.region}-${custody.installId}`;
  const Prefix = signingEvidencePrefix(input, pin.digest);
  const expected = { Bucket, ExpectedBucketOwner: custody.account };
  const pages = await callAllPages(
    custody.aws,
    "s3",
    "ListObjectVersions",
    { ...expected, Prefix, MaxKeys: 33 },
    z.object({
      IsTruncated: z.boolean(),
      Versions: z.array(z.object({ Key: z.string(), VersionId: z.string() })).optional(),
      DeleteMarkers: z.array(z.unknown()).optional(),
    }),
    { maxPages: 32 },
  );
  const versions = pages.flatMap((page) => page.Versions ?? []);
  if (pages.some((page) => page.DeleteMarkers?.length) || versions.length > 32) return null;
  let match: SigningEvidence | null = null;
  for (const item of versions) {
    if (!item.Key.startsWith(Prefix) || !isPinnedS3Version(item.VersionId)) return null;
    const got = await custody.aws.call(
      "s3",
      "GetObject",
      { ...expected, Key: item.Key, VersionId: item.VersionId },
      z.object({ ContentLength: z.number().int().min(1).max(4096), Body: z.unknown() }),
    );
    const bytes = Buffer.from(
      await (got.Body as { transformToByteArray(): Promise<Uint8Array> }).transformToByteArray(),
    );
    const record = readSigningEvidence(bytes.toString("utf8"));
    if (bytes.length !== got.ContentLength || !record || signingEvidenceKey(record, sha256(bytes)) !== item.Key)
      return null;
    if (
      record.input_sha256 !== input ||
      record.output.sha256 !== pin.digest ||
      record.output.key !== `member-code/${pin.digest}` ||
      record.output.version !== pin.version
    )
      continue;
    if (match) return null;
    match = record;
  }
  return match;
}
