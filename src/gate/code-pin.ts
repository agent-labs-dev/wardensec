import { createHash } from "node:crypto";
import { AwsError } from "../awslite/http.js";
import { collectPages, PageLimitError } from "../awslite/protocol.js";
import type { S3Client } from "../awslite/s3.js";
import type { LambdaClient } from "../awslite/svc/lambda.js";
import { type LambdaVersionsClient, type PublishedVersion, VERSIONS_PAGE } from "../awslite/svc/lambda-versions.js";
import { isGateZipVersion, releaseObjectKey } from "../install/contract.js";
import { deploymentCodeLocation } from "../install/deployment-intent.js";
import type { InstallHosting } from "../verifier/inputs.js";
import { type AdoptionProof, mismatch, proven, unread } from "./adoption-proof.js";

const FUNCTIONS = ["wardensec-gate", "wardensec-gate-kube", "wardensec-gate-retire", "wardensec-gate-retire-kube"];
const ECS_FUNCTIONS = ["wardensec-gate", "wardensec-gate-retire"];
// Every version a function has ever published, a page of 50 at a time: a version per release, kept.
const MAX_VERSION_PAGES = 40;

/** The two reads the proof makes, each named by the function alone: IAM authorizes both on its unqualified ARN. */
export interface AliasReads {
  readonly aliases: Pick<LambdaClient, "getAlias">;
  readonly versions: LambdaVersionsClient;
}

export async function gateArchiveProof(
  s3: Pick<S3Client, "getObject">,
  scope: { account: string; storeRegion: string; installId: string; releaseBucket: string; protected: boolean },
  zip: { sha256: string; bytes: number },
  version: string,
): Promise<AdoptionProof> {
  const read = "gate package";
  if (!/^[a-f0-9]{64}$/.test(zip.sha256) || !isGateZipVersion(version)) return unread(read);
  const location = scope.protected
    ? deploymentCodeLocation({ ...scope, sha256: zip.sha256 })
    : { bucket: scope.releaseBucket, key: releaseObjectKey(zip.sha256) };
  const hash = (bytes: string | Uint8Array) => createHash("sha256").update(bytes).digest("hex");
  try {
    const object = await s3.getObject(location.bucket, location.key, {
      versionId: version,
      maxBytes: 64 * 1024 * 1024,
    });
    if (!object.versionId) return unread(read);
    if (object.versionId !== version) return mismatch(read, hash(version), hash(object.versionId));
    const digest = hash(object.body);
    if (digest !== zip.sha256) return mismatch(read, zip.sha256, digest);
    if (object.body.length !== zip.bytes) return mismatch(read, String(zip.bytes), String(object.body.length));
    return proven;
  } catch (error) {
    if (
      !scope.protected &&
      error instanceof AwsError &&
      error.status === 404 &&
      (error.code === "NoSuchKey" || error.code === "NoSuchVersion")
    )
      return mismatch(read, "present", "absent");
    return unread(read, error instanceof AwsError && error.kind === "denied");
  }
}

/**
 * Read the version behind each live alias and reject routing changes or a different deployed ZIP. Every function is
 * read even after one could not be: a refusal on one never hides a mismatch on another.
 */
export async function gateAliasProof(lambda: AliasReads, hex: string, install: InstallHosting): Promise<AdoptionProof> {
  if (!/^[0-9a-f]{64}$/.test(hex)) return unread("gate package");
  let first: AdoptionProof = proven;
  for (const name of install.hasCluster ? FUNCTIONS : ECS_FUNCTIONS) {
    const proof = await aliasAt(lambda, name, hex);
    if (proof.kind === "mismatch") return proof;
    // A refusal names what a person can do about it, so it is the one said when reads failed in more than one way.
    if (proof.kind === "unread" && (first.kind === "proven" || (proof.refused && !first.refused))) first = proof;
  }
  return first;
}

async function aliasAt(lambda: AliasReads, name: string, hex: string): Promise<AdoptionProof> {
  const read = "function alias";
  const hash = (value: string) => createHash("sha256").update(value).digest("hex");
  try {
    const before = await lambda.aliases.getAlias(name, "live");
    if (before.revisionId == null) return unread(read);
    let versions: PublishedVersion[];
    try {
      versions = await collectPages((marker) => lambda.versions.listVersions(name, marker), {
        maxPages: MAX_VERSION_PAGES,
        maxItems: MAX_VERSION_PAGES * VERSIONS_PAGE,
      });
    } catch (e) {
      // Past the cap the alias's code is not shown, and a version per release never comes near it: whoever can
      // publish versions could otherwise hide a moved alias behind them. A refusal, never a wait.
      if (e instanceof PageLimitError && e.reason !== "loop") return mismatch(read, "present", "absent");
      throw e;
    }
    const after = await lambda.aliases.getAlias(name, "live");
    if (before.revisionId !== after.revisionId || before.functionVersion !== after.functionVersion) return unread(read);
    if (before.name !== "live") return mismatch(read, hash("live"), hash(before.name));
    const weights = Object.keys(before.additionalVersionWeights).length;
    if (weights !== 0) return mismatch(read, "0", String(weights));
    if (!/^[1-9][0-9]*$/.test(before.functionVersion)) return mismatch(read, "present", "absent");
    // A published version is immutable, and the alias held still around the listing: its code is the one listed.
    const code = versions.find((v) => v.version === before.functionVersion);
    // The list is complete and the alias held still: its version is not among the function's versions.
    if (code === undefined) return mismatch(read, "present", "absent");
    if (code.functionName !== name) return mismatch(read, hash(name), hash(code.functionName));
    const observed = Buffer.from(code.codeSha256, "base64").toString("hex");
    if (observed !== hex) return mismatch(read, hex, observed);
    return proven;
  } catch (e) {
    return unread(read, e instanceof AwsError && e.kind === "denied");
  }
}
