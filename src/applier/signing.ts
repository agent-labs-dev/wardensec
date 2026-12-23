import { createHash } from "node:crypto";
import { type S3Client, s3Client } from "../awslite/s3.js";
import type { ServiceOptions } from "../awslite/svc/service.js";
import { type SigningJob, signingJobReader } from "../awslite/svc/signer.js";
import { snsClient } from "../awslite/svc/sns.js";
import type { StsClient } from "../awslite/svc/sts.js";
import { isPinnedS3Version } from "../install/contract.js";
import {
  readSigningEvidence,
  type SigningEvidence,
  signingEvidenceKey,
  signingEvidencePrefix,
} from "../install/signing-evidence.js";
import { type FileLine, fileMatches } from "../release/files.js";
import { releaseCodeKey } from "../release/stock.js";

export interface SignedArchiveStore {
  readonly verifyJob: (evidence: SigningEvidence, file: FileLine, release: string) => Promise<boolean>;
  readonly list: (prefix: string) => Promise<readonly string[]>;
  readonly get: (
    key: string,
    version?: string,
  ) => Promise<{ readonly bytes: Uint8Array; readonly version: string | null } | null>;
}

export class SignedArchiveRefused extends Error {
  constructor(
    readonly code: "APPLIER_SIGNING_EVIDENCE_MISSING" | "APPLIER_CODE_MISMATCH",
    detail: string,
  ) {
    super(detail);
  }
}

interface SignedArchive {
  /** The input file line from the independently verified release. */
  readonly input: FileLine;
  readonly release: string;
  readonly profileArn: string;
  readonly profileVersion: string;
  readonly key: string;
  readonly version: string;
  readonly functionName: string;
  readonly step: string;
}

const sha256 = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

export async function verifySignedArchive(
  store: SignedArchiveStore,
  expected: SignedArchive,
): Promise<
  | { readonly ok: true; readonly inputSha256: string; readonly key: string; readonly version: string }
  | {
      readonly ok: false;
      readonly code: "APPLIER_SIGNING_EVIDENCE_MISSING" | "APPLIER_CODE_MISMATCH";
      readonly detail: string;
    }
> {
  const mismatch = {
    ok: false,
    code: "APPLIER_CODE_MISMATCH",
    detail: "The protected signing evidence did not match the selected code.",
  } as const;
  const prefixForFile = expected.input.name === "wardensec-fence-writer.zip" ? "member-code/" : "code/";
  const digest = expected.key.startsWith(prefixForFile) ? expected.key.slice(prefixForFile.length) : "";
  if (!/^[0-9a-f]{64}$/.test(digest) || !isPinnedS3Version(expected.version)) return mismatch;
  const prefix = signingEvidencePrefix(expected.input.sha256, digest);
  const records = await store.list(prefix);
  if (records.length === 0) {
    return {
      ok: false,
      code: "APPLIER_SIGNING_EVIDENCE_MISSING",
      detail: `Run ${expected.step} to record the AWS Signer output for ${expected.functionName}.`,
    };
  }
  if (records.length > 32 || new Set(records).size !== records.length) return mismatch;
  const input = await store.get(`code/${expected.input.sha256}`);
  if (input === null || !fileMatches(expected.input.name, input.bytes, expected.input)) return mismatch;
  let matched: SigningEvidence | null = null;
  for (const key of records) {
    if (!key.startsWith(prefix) || !/^[0-9a-f]{64}\.json$/.test(key.slice(prefix.length))) return mismatch;
    const object = await store.get(key);
    if (object === null || !isPinnedS3Version(object.version) || object.bytes.length > 4096) return mismatch;
    const evidence = readSigningEvidence(new TextDecoder("utf8", { fatal: true }).decode(object.bytes));
    if (!evidence || signingEvidenceKey(evidence, sha256(object.bytes)) !== key) return mismatch;
    if (
      evidence.profile_arn === expected.profileArn &&
      evidence.profile_version === expected.profileVersion &&
      evidence.signer_output.key.startsWith(`signed/${expected.input.name.slice(0, -4)}/${expected.input.sha256}/`) &&
      evidence.output.key === expected.key &&
      evidence.output.version === expected.version
    ) {
      if (matched) return mismatch;
      matched = evidence;
    }
  }
  if (!matched || !(await store.verifyJob(matched, expected.input, expected.release))) return mismatch;
  const output = await store.get(expected.key, expected.version);
  if (output === null || output.version !== expected.version || sha256(output.bytes) !== digest) return mismatch;
  return { ok: true, inputSha256: expected.input.sha256, key: expected.key, version: expected.version };
}

/** Verify the source and the output of the actual job, separately from the protected copy and its receipt. */
export async function verifySignerProvenance(
  s3: Pick<S3Client, "getObject" | "listAllVersions">,
  readJob: (id: string) => Promise<SigningJob>,
  scope: { account: string; installId: string },
  evidence: SigningEvidence,
  file: FileLine,
  release: string,
): Promise<boolean> {
  const job = await readJob(evidence.job_id);
  const { account, installId } = scope;
  const sourceBucket = `wardensec-release-${account}-${installId}`;
  const signedBucket = `wardensec-signed-${account}-${installId}`;
  const input = job.source.s3;
  const output = job.signedObject?.s3;
  if (
    job.jobId !== evidence.job_id ||
    job.jobOwner !== account ||
    job.status !== "Succeeded" ||
    job.revocationRecord != null ||
    job.profileName !== evidence.profile_arn.split("/").at(-1) ||
    job.profileVersion !== evidence.profile_version ||
    input.bucketName !== sourceBucket ||
    input.key !== releaseCodeKey(release, file.name) ||
    !isPinnedS3Version(input.version) ||
    output?.bucketName !== signedBucket ||
    output.key !== evidence.signer_output.key
  )
    return false;

  const get = (bucket: string, key: string, versionId: string) =>
    s3.getObject(bucket, key, { versionId, maxBytes: 50 * 1024 * 1024 });
  const vendor = await get(sourceBucket, input.key, input.version);
  if (vendor.versionId !== input.version || !fileMatches(file.name, vendor.body, file)) return false;

  // Signer tells us which key it wrote. A replacement or delete marker destroys the uniqueness of that write.
  const versions = await s3.listAllVersions(signedBucket, output.key, { maxPages: 2, maxEntries: 2 }).catch(() => null);
  const original = versions?.[0];
  if (
    versions?.length !== 1 ||
    original?.kind !== "version" ||
    original.key !== output.key ||
    original.versionId !== evidence.signer_output.version ||
    !original.isLatest
  )
    return false;
  const signed = await get(signedBucket, original.key, original.versionId);
  return signed.versionId === original.versionId && sha256(signed.body) === evidence.output.sha256;
}

// Open one read session per invocation, only if provenance or pager checks need it.
// A failed session stays failed. Never retry a read using the deployment credentials.
export function evidenceReader(
  sts: Pick<StsClient, "assumeRole">,
  client: ServiceOptions,
  scope: { account: string; installId: string },
) {
  let session: ReturnType<StsClient["assumeRole"]> | undefined;
  async function options() {
    session ??= sts.assumeRole({
      roleArn: `arn:aws:iam::${scope.account}:role/Wardensec-Applier-Read`,
      roleSessionName: "wardensec-applier-read",
      durationSeconds: 900,
    });
    const { credentials } = await session;
    return { ...client, credentials: () => credentials };
  }
  const verifyJob: SignedArchiveStore["verifyJob"] = async (evidence, file, release) => {
    const opts = await options();
    const store = s3Client({ ...opts, expectedBucketOwner: scope.account });
    return verifySignerProvenance(store, signingJobReader(opts), scope, evidence, file, release);
  };
  return {
    verifyJob,
    async subscriptions(topic: string, token: string | null) {
      return snsClient(await options()).listSubscriptionsByTopic(topic, token);
    },
  };
}
