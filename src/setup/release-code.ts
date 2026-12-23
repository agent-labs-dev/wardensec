import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { isPinnedS3Version } from "../install/contract.js";
import { HUB_DEPLOYMENT_ARCHIVES } from "../install/deployment-intent.js";
import { parseTemplateStrict } from "../release/canon.js";
import { fileMatches } from "../release/files.js";
import { codeRecordKey, codeVersionsFor, parseCodeRecord } from "../release/stock.js";
import type { VerifiedRelease } from "../release/verify.js";

// What the hub act derives from the release this run verified (wiring audit 2, E6), rather than keeping what a
// hub stack already carries, which is nothing on a first install:
//   - ReleaseSha256: the SHA-256 of the release.txt releaseDir verified; KernelSha256: that release's
//     authority-kernel.js line;
//   - NotaryCodeVersion, ChecksCodeVersion, AdvisoriesCodeVersion: versions of the objects the signed template names.
//     Legacy templates use the A03 receipt. Protected templates use the verified content keys in the A02 store.

/** The hub act's view of the verified release; `versions` reads A03's code record when it is asked for. */
export interface ReleaseCodePort {
  readonly verified:
    | { readonly releaseSha256: string; readonly kernelSha256: string | null }
    | { readonly unread: string };
  versions(): Promise<Readonly<Record<string, string>> | { readonly unread: string }>;
  readonly protectedStore?: true;
}

export const HUB_ARCHIVE_PARAMETERS = {
  NotaryCodeVersion: HUB_DEPLOYMENT_ARCHIVES.NotaryFunction,
  ChecksCodeVersion: HUB_DEPLOYMENT_ARCHIVES.ChecksFunction,
  AdvisoriesCodeVersion: HUB_DEPLOYMENT_ARCHIVES.AdvisoriesFunction,
} as const;

export function hubDeploymentArchives(release: VerifiedRelease) {
  return Object.entries(HUB_ARCHIVE_PARAMETERS).map(([parameter, file]) => ({
    parameter,
    file,
    line: release.text.files.find(({ name }) => name === file),
  }));
}

const HubArchiveSlots = z.object({
  Resources: z.record(z.string(), z.object({ Properties: z.object({ Code: z.unknown().optional() }).optional() })),
});
const bucketExpression = `wardensec-templates-\${AWS::AccountId}-\${AWS::Region}-\${InstallId}`;

/** Check that every hub Lambda names the same store, signed archive and version parameter the resolver will use. */
export function hubArchiveStore(
  template: Uint8Array | null,
  release: VerifiedRelease,
): "deployment" | "release" | null {
  const line = release.text.files.find(({ name }) => name === "wardensec-hub.yaml");
  if (!line || !template || !fileMatches(line.name, template, line)) return null;
  try {
    const { Resources } = HubArchiveSlots.parse(parseTemplateStrict(template));
    const archives = hubDeploymentArchives(release);
    const sources = new Set(
      Object.entries(HUB_DEPLOYMENT_ARCHIVES).map(([id, file]) => {
        const entry = archives.find((archive) => archive.file === file);
        if (!entry?.line) return null;
        const code = Resources[id]?.Properties?.Code;
        const version = z.strictObject({ Ref: z.literal(entry.parameter) });
        const deployment = z.strictObject({
          S3Bucket: z.strictObject({ "Fn::Sub": z.literal(bucketExpression) }),
          S3Key: z.literal(`code/${entry.line.sha256}`),
          S3ObjectVersion: version,
        });
        const legacy = z.strictObject({
          S3Bucket: z.strictObject({ Ref: z.literal("ReleaseBucket") }),
          S3Key: z.strictObject({ "Fn::Sub": z.literal(`releases/\${Release}/${file}`) }),
          S3ObjectVersion: version,
        });
        return deployment.safeParse(code).success ? "deployment" : legacy.safeParse(code).success ? "release" : null;
      }),
    );
    return sources.size === 1 ? (sources.values().next().value ?? null) : null;
  } catch {
    return null;
  }
}

const ArchiveHead = z.object({
  VersionId: z.string(),
  ChecksumSHA256: z.string(),
  ChecksumType: z.literal("FULL_OBJECT").optional(),
  ContentLength: z.number().int(),
});

export async function verifiedDeploymentArchive(
  aws: AwsCaller,
  account: string,
  bucket: string,
  line: { readonly sha256: string; readonly bytes: number },
  requested?: string,
): Promise<string | null> {
  if (requested !== undefined && !isPinnedS3Version(requested)) return null;
  const result = await aws
    .call(
      "s3",
      "HeadObject",
      {
        Bucket: bucket,
        Key: `code/${line.sha256}`,
        ExpectedBucketOwner: account,
        ChecksumMode: "ENABLED",
        ...(requested === undefined ? {} : { VersionId: requested }),
      },
      ArchiveHead,
    )
    .catch(() => null);
  return result &&
    isPinnedS3Version(result.VersionId) &&
    (requested === undefined || result.VersionId === requested) &&
    result.ChecksumSHA256 === Buffer.from(line.sha256, "hex").toString("base64") &&
    result.ContentLength === line.bytes
    ? result.VersionId
    : null;
}

/** A02 puts these archives at their signed content addresses in the administrator's deployment bucket. */
export function protectedReleaseCodePort(d: {
  source(): Promise<{ aws: AwsCaller; bucket: string } | { unread: string }>;
  account: string;
  verified: VerifiedRelease;
  requested: Readonly<Record<string, string>>;
}): ReleaseCodePort {
  const release = d.verified;
  async function versions() {
    const source = await d.source();
    if ("unread" in source) return source;
    const versions: Record<string, string> = {};
    for (const { parameter, file, line } of hubDeploymentArchives(release)) {
      if (!line) return { unread: `${parameter}: the verified release does not list ${file}.` };
      const version = await verifiedDeploymentArchive(
        source.aws,
        d.account,
        source.bucket,
        line,
        d.requested[parameter],
      );
      if (!version)
        return {
          unread: `${parameter}: the signed deployment archive for ${file} could not be verified. Run warden setup go.`,
        };
      versions[file] = version;
    }
    return versions;
  }
  let pin: ReturnType<typeof versions> | undefined;
  return {
    verified: {
      releaseSha256: release.release_sha256,
      kernelSha256: release.manifest.files["authority-kernel.js"]?.sha256 ?? null,
    },
    protectedStore: true,
    versions: () => (pin ??= versions()),
  };
}

const Body = z.object({ Body: z.unknown(), ContentLength: z.number().optional() });
const MAX_RECORD_BYTES = 16 * 1024;

/** The production port: the verified release in this build, and A03's record read with the operator's own session. */
export function releaseCodePort(d: {
  aws: AwsCaller;
  account: string;
  // The base's release bucket, or why it is not known yet.
  bucket: string | { unread: string };
  verified: VerifiedRelease;
}): ReleaseCodePort {
  const v = d.verified;
  const kernel = v.text.files.find((f) => f.name === "authority-kernel.js")?.sha256 ?? null;
  return {
    verified: { releaseSha256: v.release_sha256, kernelSha256: kernel },
    async versions() {
      if (typeof d.bucket !== "string") return { unread: d.bucket.unread };
      const key = codeRecordKey(v.release_sha256);
      const where = `s3://${d.bucket}/${key}`;
      let bytes: Uint8Array | null;
      try {
        const got = await d.aws.call(
          "s3",
          "GetObject",
          { Bucket: d.bucket, Key: key, ExpectedBucketOwner: d.account },
          Body,
        );
        if (got.ContentLength !== undefined && got.ContentLength > MAX_RECORD_BYTES) {
          return { unread: `${where} is larger than a code record can be` };
        }
        const body = got.Body as { transformToByteArray?: unknown } | null | undefined;
        bytes =
          body !== null && typeof body === "object" && typeof body.transformToByteArray === "function"
            ? ((await (body.transformToByteArray as () => Promise<Uint8Array>).call(body)) as Uint8Array)
            : null;
      } catch (e) {
        if (e instanceof AwsCallError && (e.code === "NoSuchKey" || e.code === "NotFound" || e.httpStatus === 404)) {
          return {
            unread: `A03 has not recorded this release's code at ${where} yet. To run A03, resume setup with \`warden setup\`.`,
          };
        }
        return {
          unread: `reading ${where} failed${e instanceof AwsCallError ? ` with ${e.code}` : ""}, so no code version was read`,
        };
      }
      if (bytes === null) return { unread: `${where} answered with no body` };
      const entries = parseCodeRecord(bytes);
      if (entries === null) return { unread: `${where} is not a code record` };
      const got = codeVersionsFor(entries, v.manifest.files);
      return got.ok ? got.versions : { unread: `${where}: ${got.why}` };
    },
  };
}
