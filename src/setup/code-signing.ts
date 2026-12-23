import { createHash, randomUUID } from "node:crypto";
import { z } from "zod";
import { verifyStocked } from "../gate/release-load.js";
import { AwsCallError, callAllPages, isTransient } from "../install/aws-call.js";
import type { SetupAws } from "./aws.js";
import { publishSigningEvidence, type SigningCustody } from "./signing-evidence.js";

// Code signing for the verifier, the signer and the fence writer (7.3).

/** The zips setup signs: every function on the Defend and signing path. */
export const SIGNED_FILES = ["wardensec-verifier.zip", "wardensec-signer.zip", "wardensec-fence-writer.zip"] as const;
export type SignedFile = (typeof SIGNED_FILES)[number];

/** The template parameter that carries each signed zip's key, and the one that carries its Lambda CodeSha256. */
export const SIGNED_CODE_PARAMETERS: Readonly<Record<SignedFile, { readonly key: string; readonly sha256: string }>> =
  Object.freeze({
    "wardensec-verifier.zip": { key: "VerifierSignedKey", sha256: "VerifierCodeSha256" },
    "wardensec-signer.zip": { key: "SignerSignedKey", sha256: "SignerCodeSha256" },
    "wardensec-fence-writer.zip": { key: "FenceWriterSignedKey", sha256: "FenceWriterCodeSha256" },
  });

/** Whether a name is one of the zips setup signs. */
export function isSignedFile(file: string): file is SignedFile {
  return (SIGNED_FILES as readonly string[]).includes(file);
}

const HEX64 = /^[0-9a-f]{64}$/;
const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const PROFILE = /^[a-zA-Z0-9_]{2,64}$/;
const JOB_ID = /^[A-Za-z0-9-]{1,64}$/;
const TAIL = /^[A-Za-z0-9._-]{1,128}$/;
const RELEASE = /^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]{1,32})?$/;

/** Bounded wait for a signing job: AWS Signer finishes a Lambda zip in seconds. */
export const SIGN_POLL_MS = 2_000;
export const SIGN_MAX_POLLS = 90;
/** A Lambda zip is at most 50 MB; reading more is refused rather than hashed. */
export const MAX_ZIP_BYTES = 50 * 1024 * 1024;

/** Where the job writes, and the only prefix a carried key is accepted under: one per file and release digest. */
export function signedPrefix(file: SignedFile, releaseSha256Hex: string): string {
  return `signed/${file.replace(/\.zip$/, "")}/${releaseSha256Hex}/`;
}

export function releaseZipKey(release: string, file: SignedFile): string {
  return `releases/${release}/${file}`;
}

/** Whether a key is one this release's signing of `file` could have written. */
export function isSignedKeyFor(key: string, file: SignedFile, releaseSha256Hex: string): boolean {
  const prefix = signedPrefix(file, releaseSha256Hex);
  return HEX64.test(releaseSha256Hex) && key.startsWith(prefix) && TAIL.test(key.slice(prefix.length));
}

/**
 * What a plan carries for a signed zip's key and digest before the zip is signed. AWS Signer names the object itself
 * (`<prefix><job id>.zip`) and the signature carries its own time, so neither the key nor the signed zip's digest exists
 * until a job has run, and the plan hash must not wait for one. The plan names what is fixed: the release's zip digest,
 * which is the prefix the job is told to write under and the only digest a job may be started from. `do` then signs (or
 * finds the signing already made for that digest), holds the job's output to that prefix, and puts the real key and
 * digest in their place before anything is applied. A planned value contains characters no real key or digest can, so
 * it can never be taken for one.
 */
export function plannedSignedKey(file: SignedFile, releaseSha256Hex: string): string {
  return `${signedPrefix(file, releaseSha256Hex)}<job id>.zip`;
}

export function plannedSignedSha256(file: SignedFile, releaseSha256Hex: string): string {
  return `<base64 SHA-256 of ${file} as signed from release digest ${releaseSha256Hex}>`;
}

/** Whether a value is one a plan carries in place of a key or digest that does not exist yet. */
export function isPlannedSigned(value: string): boolean {
  return (
    (value.startsWith("signed/") && value.endsWith("/<job id>.zip")) ||
    (value.startsWith("<base64 SHA-256 of ") && value.endsWith(">"))
  );
}

export interface SignedCode {
  readonly key: string;
  /** SHA-256 of the signed zip as stored, lower-case hex. */
  readonly sha256: string;
  readonly earlier?: true;
  readonly protected?: NonNullable<Awaited<ReturnType<typeof publishSigningEvidence>>>;
}

export type SignResult =
  | {
      readonly ok: true;
      readonly signed: SignedCode;
      readonly jobId: string;
      readonly protected?: NonNullable<Awaited<ReturnType<typeof publishSigningEvidence>>>;
    }
  | { readonly ok: false; readonly why: string; readonly retryable?: boolean };

const TRANSIENT_AWS_CODES = new Set([
  "ServiceUnavailable",
  "ServiceUnavailableException",
  "SlowDown",
  "Throttling",
  "ThrottlingException",
  "TooManyRequestsException",
  "RequestTimeout",
  "RequestTimeoutException",
  "InternalError",
  "InternalFailure",
  "InternalServiceError",
  "InternalServerErrorException",
  "Timeout",
  "NetworkingError",
  "TransportError",
  "ECONNRESET",
  "ETIMEDOUT",
  "EAI_AGAIN",
]);

/** Whether an AWS error code represents a transient failure that a rerun may clear. */
export function isTransientAwsCode(code: string): boolean {
  return TRANSIENT_AWS_CODES.has(code);
}

/** Whether a thrown AWS/transport error is transient (never AccessDenied, NoSuchKey, or non-throttle 4xx refusals). */
export function isTransientAwsFailure(e: unknown): boolean {
  if (e instanceof AwsCallError) {
    if (e.deniedAction !== null || e.deniedBy !== null || /AccessDenied|Unauthorized|Forbidden/.test(e.code))
      return false;
    return isTransient(e.code, e.httpStatus) || e.httpStatus === 408 || isTransientAwsCode(e.code);
  }
  const code = e instanceof Error ? (("code" in e && typeof e.code === "string" ? e.code : null) ?? e.name) : "";
  return isTransient(code, null) || isTransientAwsCode(code);
}

/** What the launcher trusts a release by: the root built into it (`src/release/data/root-1.txt`). */
export interface ReleaseTrust {
  readonly builtInRoot: Uint8Array;
  /** Only the suites and the pre-ceremony build accept a test root. */
  readonly allowTestRoots?: boolean;
  /**
   * The newest root the launcher verified in this run. A stocked release whose root chain ends below it, or holds
   * another root at its serial, is refused: the launcher has already moved past that chain.
   */
  readonly verifiedRoot?: { readonly serial: number; readonly sha256: string };
}

export interface SignDeps {
  readonly aws: SetupAws;
  /** Null when this launcher carries no built-in root: then nothing is signed. */
  readonly trust: ReleaseTrust | null;
  /** The account the operator's session reported: every S3 read names it as the expected owner. */
  readonly owner: string;
  readonly sleep: (ms: number) => Promise<void>;
  readonly pollMs?: number;
  readonly maxPolls?: number;
  readonly custody?: SigningCustody;
}

export interface SignRequest {
  readonly file: SignedFile;
  readonly releaseBucket: string;
  readonly release: string;
  /** The release object's version id (the release's versions map, read at A01). */
  readonly sourceVersion: string;
  /** The zip's digest as the release lists it, hex: signed only when the verified release lists the same. */
  readonly releaseSha256: string;
  /** SHA-256 of the release's `release.txt`, hex: the one name of the release, under which it is stocked. */
  readonly releaseTextSha256: string;
  /** The hub's CodeSigningProfileName output. */
  readonly profileName: string;
  readonly profileVersion?: string;
  /** The hub's SignedCodeBucketName output. */
  readonly signedBucket: string;
}

const Body = z.object({ Body: z.unknown(), ContentLength: z.number().optional(), VersionId: z.string().optional() });
const Versions = z.object({
  Versions: z.array(z.object({ Key: z.string().optional(), VersionId: z.string().optional() })).optional(),
  DeleteMarkers: z.array(z.object({ Key: z.string().optional() })).optional(),
  IsTruncated: z.boolean().optional(),
});
/** A stocked release object (release.txt, release.json, a signature, a root) is small. */
const MAX_STOCKED_BYTES = 1024 * 1024;
const Started = z.object({ jobId: z.string() });
const Described = z.object({
  status: z.string().optional(),
  profileName: z.string().optional(),
  profileVersion: z.string().optional(),
  source: z
    .object({
      s3: z
        .object({ bucketName: z.string().optional(), key: z.string().optional(), version: z.string().optional() })
        .optional(),
    })
    .optional(),
  signedObject: z
    .object({ s3: z.object({ bucketName: z.string().optional(), key: z.string().optional() }).optional() })
    .optional(),
});

const reason = (e: unknown): string =>
  e instanceof Error ? (("code" in e && typeof e.code === "string" ? e.code : null) ?? e.name) : "Error";

/** One versioned read. Unread is a sentence and the object is never printed. */
async function signingObject(
  aws: SetupAws,
  at: { bucket: string; key: string; owner: string; versionId?: string; requireVersion?: boolean },
): Promise<{ sha256: string; bytes: Uint8Array } | { unread: string; retryable?: boolean }> {
  const where = `${at.bucket}/${at.key}`;
  try {
    const got = await aws.call(
      "s3",
      "GetObject",
      {
        Bucket: at.bucket,
        Key: at.key,
        ExpectedBucketOwner: at.owner,
        ...(at.versionId === undefined ? {} : { VersionId: at.versionId }),
      },
      Body,
    );
    if (at.requireVersion === true && got.VersionId !== at.versionId)
      return { unread: `reading ${where} did not return the requested object version`, retryable: false };
    if (got.ContentLength !== undefined && got.ContentLength > MAX_ZIP_BYTES)
      return { unread: `${where} is larger than a Lambda zip can be`, retryable: false };
    const body = got.Body as { transformToByteArray?: unknown } | null | undefined;
    if (body === null || typeof body !== "object" || typeof body.transformToByteArray !== "function")
      return { unread: `reading ${where} answered with no body`, retryable: false };
    const bytes = (await (body.transformToByteArray as () => Promise<Uint8Array>).call(body)) as Uint8Array;
    if (bytes.byteLength > MAX_ZIP_BYTES)
      return { unread: `${where} is larger than a Lambda zip can be`, retryable: false };
    return { sha256: createHash("sha256").update(bytes).digest("hex"), bytes };
  } catch (e) {
    return { unread: `reading ${where} failed (${reason(e)})`, retryable: isTransientAwsFailure(e) };
  }
}

export async function objectSha256(
  aws: SetupAws,
  at: { bucket: string; key: string; owner: string; versionId?: string },
): Promise<{ sha256: string } | { unread: string; retryable?: boolean }> {
  const read = await signingObject(aws, at);
  return "unread" in read ? read : { sha256: read.sha256 };
}

/** Signs one release zip with the install's own profile, after checking it against the release (links 1 to 4). */
export async function signReleaseZip(deps: SignDeps, req: SignRequest): Promise<SignResult> {
  const refuse = (why: string, retryable = false): SignResult => ({
    ok: false,
    why,
    ...(retryable ? { retryable: true } : {}),
  });
  if (!HEX64.test(req.releaseSha256)) return refuse(`the release lists no usable digest for ${req.file}`);
  if (!BUCKET.test(req.releaseBucket) || !BUCKET.test(req.signedBucket)) return refuse("a bucket name is not usable");
  if (!PROFILE.test(req.profileName)) return refuse("the hub's signing profile name is not usable");
  if (!RELEASE.test(req.release)) return refuse("the release name is not usable");
  if (req.sourceVersion === "" || req.sourceVersion.length > 1024)
    return refuse(`the release bucket names no version of ${req.file}`);
  if (!HEX64.test(req.releaseTextSha256)) return refuse("no verified release is recorded for this install");
  const key = releaseZipKey(req.release, req.file);

  // 0. The release verifies against this launcher's own root, and lists this digest for the file.
  if (deps.trust === null)
    return refuse(
      "this launcher carries no built-in release root, so no release can be verified and nothing was signed",
    );
  const verified = await verifyStocked(
    stockedReader(deps, req.releaseBucket),
    req.releaseTextSha256,
    deps.trust.builtInRoot,
    deps.trust.allowTestRoots === true,
  );
  if (!verified.ok)
    return refuse(
      `release ${req.releaseTextSha256.slice(0, 16)} does not verify against this launcher's root (${verified.code}), so nothing was signed`,
    );
  const floor = deps.trust.verifiedRoot;
  if (floor !== undefined && verified.roots.roots.get(floor.serial)?.sha256 !== floor.sha256)
    return refuse(
      `the loaded release's root chain does not hold root ${floor.serial} as the launcher verified it, so nothing was signed`,
    );
  if (verified.release.text.release !== req.release)
    return refuse(`the verified release is not ${req.release}, so nothing was signed`);
  if (verified.release.manifest.files[req.file]?.sha256 !== req.releaseSha256)
    return refuse(
      `the signed release ${req.release} lists another digest for ${req.file} than the release the launcher verified, so nothing was signed`,
    );

  // 1. The object version the job will sign is the one the release signed.
  const source = await signingObject(deps.aws, {
    bucket: req.releaseBucket,
    key,
    owner: deps.owner,
    versionId: req.sourceVersion,
    requireVersion: deps.custody !== undefined,
  });
  if ("unread" in source) return refuse(source.unread, source.retryable === true);
  if (source.sha256 !== req.releaseSha256)
    return refuse(
      `${req.releaseBucket}/${key} is not the zip release ${req.release} signed: its SHA-256 differs from the one the release lists, so nothing was signed`,
    );

  // 2. Sign exactly that version.
  const prefix = signedPrefix(req.file, req.releaseSha256);
  const token =
    deps.custody === undefined
      ? randomUUID()
      : createHash("sha256")
          .update(
            JSON.stringify([
              req.releaseTextSha256,
              req.releaseBucket,
              key,
              req.sourceVersion,
              req.profileName,
              req.profileVersion ?? "",
              req.signedBucket,
            ]),
          )
          .digest("hex")
          .slice(0, 48);
  let jobId: string;
  try {
    const started = await deps.aws.call(
      "signer",
      "StartSigningJob",
      {
        source: { s3: { bucketName: req.releaseBucket, key, version: req.sourceVersion } },
        destination: { s3: { bucketName: req.signedBucket, prefix } },
        profileName: req.profileName,
        clientRequestToken: token,
      },
      Started,
    );
    jobId = started.jobId;
  } catch (e) {
    return refuse(`starting the signing job for ${req.file} failed (${reason(e)})`, isTransientAwsFailure(e));
  }
  if (!JOB_ID.test(jobId)) return refuse("the signing job answered with an id this launcher cannot use");

  // 3. Wait for it, and take only an object under the prefix it was given.
  const pollMs = deps.pollMs ?? SIGN_POLL_MS;
  const maxPolls = deps.maxPolls ?? SIGN_MAX_POLLS;
  for (let i = 0; i < maxPolls; i += 1) {
    let job: z.infer<typeof Described>;
    try {
      job = await deps.aws.call("signer", "DescribeSigningJob", { jobId }, Described);
    } catch (e) {
      return refuse(`reading signing job ${jobId} failed (${reason(e)})`, isTransientAwsFailure(e));
    }
    if (job.status === "Failed") return refuse(`signing job ${jobId} failed; nothing was deployed`);
    if (job.status === "Succeeded") {
      const out = job.signedObject?.s3;
      const signedKey = out?.key ?? "";
      if (out?.bucketName !== req.signedBucket || !isSignedKeyFor(signedKey, req.file, req.releaseSha256))
        return refuse(`signing job ${jobId} wrote somewhere other than ${req.signedBucket}/${prefix}`);
      if (job.profileName !== undefined && job.profileName !== req.profileName)
        return refuse(`signing job ${jobId} names another signing profile`);
      // 4. The digest the version is pinned to is the signed object's, read by its one version.
      const version = await onlyVersion(deps, req.signedBucket, signedKey);
      if ("unread" in version) return refuse(version.unread, version.retryable === true);
      const signed = await signingObject(deps.aws, {
        bucket: req.signedBucket,
        key: signedKey,
        owner: deps.owner,
        versionId: version.versionId,
        requireVersion: deps.custody !== undefined,
      });
      if ("unread" in signed) return refuse(signed.unread, signed.retryable === true);
      if (deps.custody !== undefined) {
        const from = job.source?.s3;
        if (
          deps.custody.account !== deps.owner ||
          job.profileName !== req.profileName ||
          job.profileVersion === undefined ||
          (req.profileVersion !== undefined && job.profileVersion !== req.profileVersion) ||
          from?.bucketName !== req.releaseBucket ||
          from.key !== key ||
          from.version !== req.sourceVersion
        )
          return refuse("The signing job did not read back the verified input and profile version.");
        const protectedCode = await publishSigningEvidence(deps.custody, {
          input: source.bytes,
          inputSha256: req.releaseSha256,
          output: signed.bytes,
          profileArn: `arn:aws:signer:${deps.custody.region}:${deps.owner}:/signing-profiles/${req.profileName}`,
          profileVersion: job.profileVersion,
          jobId,
          signerKey: signedKey,
          signerVersion: version.versionId,
        });
        if (protectedCode === null)
          return refuse("The administrator could not pin the signed archive and signing evidence.");
        return { ok: true, jobId, signed: { key: signedKey, sha256: signed.sha256 }, protected: protectedCode };
      }
      return { ok: true, jobId, signed: { key: signedKey, sha256: signed.sha256 } };
    }
    await deps.sleep(pollMs);
  }
  return refuse(`signing job ${jobId} did not finish in ${Math.round((pollMs * maxPolls) / 1000)} s`, true);
}

const Listed = z.object({
  Versions: z
    .array(
      z.object({ Key: z.string().optional(), VersionId: z.string().optional(), LastModified: z.date().optional() }),
    )
    .optional(),
  DeleteMarkers: z.array(z.object({ Key: z.string().optional() })).optional(),
});
const MAX_EARLIER = 5;

/** The newest earlier signing by this profile, so every run plans the same key: one version, its job Succeeded. */
export async function signedEarlier(
  deps: Pick<SignDeps, "aws" | "owner">,
  req: Pick<SignRequest, "file" | "releaseSha256" | "profileName" | "signedBucket"> & { source: ReleaseSource },
): Promise<SignedCode | null | { unread: string; retryable?: boolean }> {
  if (!HEX64.test(req.releaseSha256) || !BUCKET.test(req.signedBucket)) return null;
  const { source } = req;
  const prefix = signedPrefix(req.file, req.releaseSha256);
  let listed: z.infer<typeof Listed>;
  try {
    // Every page: the newest earlier signing is chosen among all the prefix holds, never among the first thousand.
    const pages = await callAllPages(
      deps.aws,
      "s3",
      "ListObjectVersions",
      { Bucket: req.signedBucket, Prefix: prefix, ExpectedBucketOwner: deps.owner, MaxKeys: 1000 },
      Listed,
    );
    listed = {
      Versions: pages.flatMap((p) => p.Versions ?? []),
      DeleteMarkers: pages.flatMap((p) => p.DeleteMarkers ?? []),
    };
  } catch (e) {
    return {
      unread: `listing ${req.signedBucket}/${prefix} failed (${reason(e)})`,
      retryable: isTransientAwsFailure(e),
    };
  }
  const versions = new Map<string, { id: string; at: number }[]>();
  for (const v of listed.Versions ?? []) {
    if (v.Key === undefined || v.VersionId === undefined) continue;
    versions.set(v.Key, [...(versions.get(v.Key) ?? []), { id: v.VersionId, at: v.LastModified?.getTime() ?? 0 }]);
  }
  const marked = new Set((listed.DeleteMarkers ?? []).map((m) => m.Key));
  const candidates = [...versions]
    .filter(([key, vs]) => vs.length === 1 && !marked.has(key) && isSignedKeyFor(key, req.file, req.releaseSha256))
    .sort(([, a], [, b]) => (b[0]?.at ?? 0) - (a[0]?.at ?? 0))
    .slice(0, MAX_EARLIER);
  for (const [key, [version]] of candidates) {
    const jobId = key.slice(prefix.length).replace(/\.zip$/, "");
    if (version === undefined || version.id === "null" || !JOB_ID.test(jobId)) continue;
    let job: z.infer<typeof Described>;
    try {
      job = await deps.aws.call("signer", "DescribeSigningJob", { jobId }, Described);
    } catch {
      continue;
    }
    const out = job.signedObject?.s3;
    if (job.status !== "Succeeded" || job.profileName !== req.profileName) continue;
    if (out?.bucketName !== req.signedBucket || out.key !== key) continue;
    const from = job.source?.s3;
    if (from?.bucketName !== source.bucket || from.key !== source.key || from.version !== source.version) continue;
    const released = await objectSha256(deps.aws, {
      bucket: source.bucket,
      key: source.key,
      owner: deps.owner,
      versionId: source.version,
    });
    if ("unread" in released) return released;
    if (released.sha256 !== req.releaseSha256) return null;
    const hashed = await objectSha256(deps.aws, {
      bucket: req.signedBucket,
      key,
      owner: deps.owner,
      versionId: version.id,
    });
    if ("unread" in hashed) return hashed;
    return { key, sha256: hashed.sha256, earlier: true };
  }
  return null;
}

export interface ReleaseSource {
  readonly bucket: string;
  readonly key: string;
  readonly version: string;
}

export async function signedCodeFor(
  deps: Pick<SignDeps, "aws" | "owner">,
  at: Pick<SignRequest, "file" | "releaseSha256" | "profileName" | "signedBucket"> & { carriedKey: string | null },
  source: ReleaseSource | { unread: string; retryable?: boolean },
  signNow: (() => Promise<SignedCode | { unread: string; retryable?: boolean }>) | null,
): Promise<SignedCode | { unread: string; retryable?: boolean } | null> {
  if (at.carriedKey !== null) {
    const hashed = await objectSha256(deps.aws, { bucket: at.signedBucket, key: at.carriedKey, owner: deps.owner });
    return "unread" in hashed ? hashed : { key: at.carriedKey, sha256: hashed.sha256 };
  }
  if ("unread" in source) return signNow === null ? null : signNow();
  const earlier = await signedEarlier(deps, { ...at, source });
  if (earlier !== null && !("unread" in earlier)) return earlier;
  if (signNow === null) return earlier;
  return signNow();
}

/** The one version of a key the signing job just wrote. */
async function onlyVersion(
  deps: SignDeps,
  bucket: string,
  key: string,
): Promise<{ versionId: string } | { unread: string; retryable?: boolean }> {
  let got: z.infer<typeof Versions>;
  try {
    got = await deps.aws.call(
      "s3",
      "ListObjectVersions",
      { Bucket: bucket, Prefix: key, ExpectedBucketOwner: deps.owner, MaxKeys: 10 },
      Versions,
    );
  } catch (e) {
    return {
      unread: `listing the versions of ${bucket}/${key} failed (${reason(e)})`,
      retryable: isTransientAwsFailure(e),
    };
  }
  const versions = (got.Versions ?? []).filter((v) => v.Key === key);
  const markers = (got.DeleteMarkers ?? []).filter((m) => m.Key === key);
  const id = versions[0]?.VersionId;
  if (got.IsTruncated === true || versions.length !== 1 || markers.length !== 0 || id === undefined || id === "null")
    return {
      unread: `${bucket}/${key} holds more than the one version the signing job wrote, so its digest was not taken`,
      retryable: false,
    };
  return { versionId: id };
}

/** The release bucket's stocked objects, read-only, each at most MAX_STOCKED_BYTES; an absent key is null. */
export function stockedReader(
  deps: Pick<SignDeps, "aws" | "owner">,
  bucket: string,
): { get(key: string): Promise<Uint8Array | null> } {
  return {
    async get(key: string): Promise<Uint8Array | null> {
      let got: z.infer<typeof Body>;
      try {
        got = await deps.aws.call(
          "s3",
          "GetObject",
          { Bucket: bucket, Key: key, ExpectedBucketOwner: deps.owner },
          Body,
        );
      } catch (e) {
        const code = reason(e);
        if (code === "NoSuchKey" || code === "NotFound") return null;
        throw e;
      }
      if (got.ContentLength !== undefined && got.ContentLength > MAX_STOCKED_BYTES) return new Uint8Array(0);
      const body = got.Body as { transformToByteArray?: unknown } | null | undefined;
      if (body === null || typeof body !== "object" || typeof body.transformToByteArray !== "function") return null;
      return (await (body.transformToByteArray as () => Promise<Uint8Array>).call(body)) as Uint8Array;
    },
  };
}
