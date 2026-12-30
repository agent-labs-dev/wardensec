import { createHash } from "node:crypto";
import { z } from "zod";
import { verifyStocked } from "../../gate/release-load.js";
import { isNotFound } from "../../install/aws.js";
import { isPinnedS3Version, releaseObjectKey } from "../../install/contract.js";
import { DEPLOYMENT_TEMPLATE_FILES, HUB_DEPLOYMENT_ARCHIVES } from "../../install/deployment-intent.js";
import { builtInRootBytes } from "../../release/builtin-root.js";
import { type FileLine, fileMatches } from "../../release/files.js";
import { MAX_STOCK_LINES, parseStock, stockKey } from "../../release/stock.js";
import type { VerifiedRelease } from "../../release/verify.js";
import { type ReleaseTrust, stockedReader } from "../code-signing.js";
import type { ReleaseDirBytes } from "../release-dir.js";
import type { SigningCustody } from "../signing-evidence.js";
import { putAt, putLoadManifest, stockIndexOffer, stockManifestText } from "../stock.js";

const sha256 = (value: Uint8Array) => createHash("sha256").update(value).digest("hex");

/** The load manifest a release directory is stocked under: its signed files and index, each by its hash. */
function loadManifest({ json, sigs, roots, indexes }: ReleaseDirBytes): Uint8Array {
  const at = (bytes: Uint8Array) => `sha256:${sha256(bytes)}`;
  return Buffer.from(
    stockManifestText([
      `json ${at(json)}`,
      ...sigs.map(({ file, kid, bytes }) => `sig ${file} ${kid} ${at(bytes)}`),
      ...roots.map(({ serial, bytes }) => `root ${serial} ${at(bytes)}`),
      ...indexes.map(({ serial, bytes }) => `index ${serial} ${at(bytes)}`),
    ]),
  );
}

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
  const signed = [...proof.sigs, ...proof.roots, ...proof.indexes].map(({ bytes }) => bytes);
  for (const bytes of [proof.text, paramsBytes, proof.json, ...signed])
    objects.set(releaseObjectKey(sha256(bytes)), bytes);
  // Its first S3 version records the publication date the default un-pinned selection still waits on
  // (release/index.ts, release/witness.ts); the applier takes a stocked release as soon as its adoption is signed,
  // so no hold starts here. Writing the signed release date keeps online and bundle stocking byte-identical across retries.
  objects.set(`publication/${release.release_sha256}`, Buffer.from(release.text.created));
  objects.set(stockKey(release.release_sha256), loadManifest(proof));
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

const deploymentStore = ({ account, region, installId }: SigningCustody) =>
  `wardensec-templates-${account}-${region}-${installId}`;

const Head = z.object({ VersionId: z.string(), ChecksumSHA256: z.string().optional() });

/** The version and checksum of an object in the deployment store, or null when it holds none. */
const headStored = (custody: SigningCustody, Key: string): Promise<z.infer<typeof Head> | null> =>
  custody.aws
    .call(
      "s3",
      "HeadObject",
      { Bucket: deploymentStore(custody), Key, ExpectedBucketOwner: custody.account, ChecksumMode: "ENABLED" },
      Head,
    )
    .catch((error: unknown) => {
      if (isNotFound(error, "NotFound", "NoSuchKey", "NoSuchBucket") && error.httpStatus === 404) return null;
      throw error;
    });

/** The load manifest can outlive executable versions pruned on a later release. */
export async function deploymentReleaseReady(custody: SigningCustody, release: VerifiedRelease): Promise<boolean> {
  const assets = deploymentReleaseAssets(release);
  if ("missing" in assets) return false;
  const ready = await headStored(custody, stockKey(release.release_sha256));
  if (!isPinnedS3Version(ready?.VersionId)) return false;
  for (const { key, line } of assets) {
    const object = await headStored(custody, key);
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

const stop = (cause: string): Published => ({ ok: false, cause });

const unpinned = ({ key, version }: { readonly key: string; readonly version?: string }) =>
  isPinnedS3Version(version) ? null : stop(`s3:PutObject ${key} returned no object version`);

/**
 * Offer the current signed index beside a release already in the deployment store, where the applier reads it. The load
 * manifest there is write-once and keeps the index the release was stocked under. When that is this index, nothing is
 * written.
 */
export async function offerProtectedIndex(
  custody: SigningCustody,
  release: VerifiedRelease,
  trust: ReleaseDirBytes,
): Promise<Published> {
  const key = stockKey(release.release_sha256);
  const held = await headStored(custody, key);
  if (!isPinnedS3Version(held?.VersionId)) return stop(`the deployment store holds no pinned version of ${key}`);
  if (held?.ChecksumSHA256 === createHash("sha256").update(loadManifest(trust)).digest("base64")) return { ok: true };
  const writer = { aws: custody.aws, account: custody.account, bucket: deploymentStore(custody) };
  const { json: releaseJson, indexes, roots, sigs } = trust;
  return unpinned(await stockIndexOffer(writer, { releaseJson, indexes, roots, sigs })) ?? { ok: true };
}

type RootTrust = Pick<ReleaseTrust, "builtInRoot" | "allowTestRoots">;

const builtInTrust = (): RootTrust | null => {
  const builtInRoot = builtInRootBytes();
  return builtInRoot === null ? null : { builtInRoot };
};

/**
 * Stage an incoming release under the same administrator custody as the first install. Commit the load manifest last.
 * A return to a release stocked under an earlier index finds that manifest there, and it is write-once: it stands when
 * the release it loads verifies from `rootTrust`, and the newer index is offered beside it.
 */
export async function publishDeploymentRelease(
  custody: SigningCustody,
  release: VerifiedRelease,
  read: (name: string) => Uint8Array | null,
  trust: ReleaseDirBytes,
  signCode?: () => Promise<Published>,
  rootTrust: RootTrust | null = builtInTrust(),
): Promise<Published> {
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
  const bucket = deploymentStore(custody);
  const writer = { aws: custody.aws, account: custody.account, bucket };
  const put = async (key: string, bytes: Uint8Array) =>
    unpinned(await putAt(writer, key, bytes, "protected release artifact"));
  for (const { key, bytes } of items) {
    const failed = await put(key, bytes);
    if (failed !== null) return failed;
  }
  if (signCode !== undefined) {
    const signed = await signCode();
    if (!signed.ok) return signed;
  }
  const manifestKey = stockKey(release.release_sha256);
  let manifest: Uint8Array | undefined;
  for (const { key, bytes } of proof) {
    if (key === manifestKey) {
      manifest = bytes;
      continue;
    }
    const failed = await put(key, bytes);
    if (failed !== null) return failed;
  }
  if (manifest === undefined) return stop("the release's load manifest was not built");
  const stored = stockedReader({ aws: custody.aws, owner: custody.account }, bucket);
  const loaded = await putLoadManifest(writer, manifestKey, manifest, stored.get, async (held) => {
    if (rootTrust === null || parseStock(held)?.json !== sha256(trust.json)) return false;
    // The manifest is judged from the bytes already hashed. What it names is read by content address.
    const store = { get: (key: string) => (key === manifestKey ? Promise.resolve(held) : stored.get(key)) };
    const verified = await verifyStocked(
      store,
      release.release_sha256,
      rootTrust.builtInRoot,
      rootTrust.allowTestRoots === true,
    );
    return verified.ok && verified.release.release_sha256 === release.release_sha256;
  });
  const failed = unpinned(loaded);
  if (failed !== null || !loaded.kept) return failed ?? { ok: true };
  return offerProtectedIndex(custody, release, trust);
}
