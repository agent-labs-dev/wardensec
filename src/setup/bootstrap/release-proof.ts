import { createHash } from "node:crypto";
import { z } from "zod";
import { isNotFound } from "../../install/aws.js";
import { isPinnedS3Version, releaseObjectKey } from "../../install/contract.js";
import { DEPLOYMENT_TEMPLATE_FILES, HUB_DEPLOYMENT_ARCHIVES } from "../../install/deployment-intent.js";
import { type FileLine, fileMatches } from "../../release/files.js";
import { MAX_STOCK_LINES, stockKey } from "../../release/stock.js";
import type { VerifiedRelease } from "../../release/verify.js";
import type { ReleaseDirBytes } from "../release-dir.js";
import type { SigningCustody } from "../signing-evidence.js";
import { putAt, stockManifestText } from "../stock.js";

const sha256 = (value: Uint8Array) => createHash("sha256").update(value).digest("hex");

/** The independently owned copy of the signed release and index evidence the applier re-verifies. */
export function protectedReleaseProof(
  release: VerifiedRelease,
  read: (name: string) => Uint8Array | null,
  proof: ReleaseDirBytes,
): { readonly key: string; readonly bytes: Uint8Array }[] | null {
  if (
    proof.indexes.length === 0 ||
    !proof.sigs.some(({ file }) => file === "index.txt") ||
    sha256(proof.text) !== release.release_sha256 ||
    1 + proof.roots.length + proof.indexes.length + proof.sigs.length > MAX_STOCK_LINES
  )
    return null;
  const params = release.text.files.find(({ name }) => name === "params.json");
  const paramsBytes = read("params.json");
  if (params === undefined || paramsBytes === null || !fileMatches(params.name, paramsBytes, params)) return null;
  const objects = new Map<string, Uint8Array>();
  const add = (bytes: Uint8Array) => {
    const hash = sha256(bytes);
    objects.set(releaseObjectKey(hash), bytes);
    return `sha256:${hash}`;
  };
  add(proof.text);
  add(paramsBytes);
  const lines = [`json ${add(proof.json)}`];
  for (const { file, kid, bytes } of proof.sigs) lines.push(`sig ${file} ${kid} ${add(bytes)}`);
  for (const { serial, bytes } of proof.roots) lines.push(`root ${serial} ${add(bytes)}`);
  for (const { serial, bytes } of proof.indexes) lines.push(`index ${serial} ${add(bytes)}`);
  // Its first S3 version records the publication date the default un-pinned selection still waits on
  // (release/index.ts, release/witness.ts); the applier takes a stocked release as soon as its adoption is signed,
  // so no hold starts here. Writing the signed release date keeps online and bundle stocking byte-identical across retries.
  objects.set(`publication/${release.release_sha256}`, Buffer.from(release.text.created));
  objects.set(stockKey(release.release_sha256), Buffer.from(stockManifestText(lines)));
  return Array.from(objects, ([key, bytes]) => ({ key, bytes }));
}

function deploymentReleaseAssets(release: VerifiedRelease): { key: string; line: FileLine }[] | { missing: string } {
  const names = new Set([
    ...DEPLOYMENT_TEMPLATE_FILES,
    ...Object.values(HUB_DEPLOYMENT_ARCHIVES),
    "wardensec-gate.zip",
    "wardensec-applier.zip",
    "wardensec-signer.zip",
    "wardensec-verifier.zip",
    "wardensec-fence-writer.zip",
  ]);
  const items = [];
  for (const name of names) {
    const line = release.text.files.find((item) => item.name === name);
    if (!line) return { missing: name };
    const key = name.endsWith(".yaml") ? `templates/${name.slice(0, -5)}/${line.sha256}.yaml` : `code/${line.sha256}`;
    items.push({ key, line });
  }
  return items;
}

/** The load manifest can outlive executable versions pruned on a later release. */
export async function deploymentReleaseReady(custody: SigningCustody, release: VerifiedRelease): Promise<boolean> {
  const assets = deploymentReleaseAssets(release);
  if ("missing" in assets) return false;
  const Bucket = `wardensec-templates-${custody.account}-${custody.region}-${custody.installId}`;
  const Head = z.object({ VersionId: z.string(), ChecksumSHA256: z.string().optional() });
  const head = (Key: string) =>
    custody.aws
      .call("s3", "HeadObject", { Bucket, Key, ExpectedBucketOwner: custody.account, ChecksumMode: "ENABLED" }, Head)
      .catch((error: unknown) => {
        if (isNotFound(error, "NotFound", "NoSuchKey", "NoSuchBucket") && error.httpStatus === 404) return null;
        throw error;
      });
  const ready = await head(stockKey(release.release_sha256));
  if (!isPinnedS3Version(ready?.VersionId)) return false;
  for (const { key, line } of assets) {
    const object = await head(key);
    if (
      !isPinnedS3Version(object?.VersionId) ||
      object?.ChecksumSHA256 !== Buffer.from(line.sha256, "hex").toString("base64")
    )
      return false;
  }
  return true;
}

/** Why staging stopped, in setup's own words and AWS's error code: never a message, a key value or a credential. */
export type Published = { readonly ok: true } | { readonly ok: false; readonly cause: string };

/** Stage an incoming release under the same administrator custody as the first install. Commit the load manifest last. */
export async function publishDeploymentRelease(
  custody: SigningCustody,
  release: VerifiedRelease,
  read: (name: string) => Uint8Array | null,
  trust: ReleaseDirBytes,
  signCode?: () => Promise<Published>,
): Promise<Published> {
  const stop = (cause: string): Published => ({ ok: false, cause });
  const proof = protectedReleaseProof(release, read, trust);
  if (proof === null) return stop("the release's signed index or parameter proof is unread");
  const assets = deploymentReleaseAssets(release);
  if ("missing" in assets) return stop(`the release lists no ${assets.missing}`);
  const items = [];
  for (const { key, line } of assets) {
    const bytes = read(line.name);
    if (bytes === null || !fileMatches(line.name, bytes, line))
      return stop(`${line.name}: the bytes differ from the release's line`);
    items.push({ key, bytes });
  }
  const bucket = `wardensec-templates-${custody.account}-${custody.region}-${custody.installId}`;
  const writer = { aws: custody.aws, account: custody.account, bucket };
  const put = async (key: string, bytes: Uint8Array) => {
    const result = await putAt(writer, key, bytes, "protected release artifact");
    return isPinnedS3Version(result.version) ? null : stop(`s3:PutObject ${key} returned no object version`);
  };
  for (const { key, bytes } of items) {
    const failed = await put(key, bytes);
    if (failed !== null) return failed;
  }
  if (signCode !== undefined) {
    const signed = await signCode();
    if (!signed.ok) return signed;
  }
  for (const { key, bytes } of proof) {
    const failed = await put(key, bytes);
    if (failed !== null) return failed;
  }
  return { ok: true };
}
