// The legacy image source. Released charts that predate the install-owned import keep this reference
// for refresh and rollback. New charts and hands refuse this repository for an installer-imported release.

/** The vendor's public registry the rule fetches from: ECR Public. */
export const UPSTREAM_REGISTRY = "ecr-public";
export const UPSTREAM_REGISTRY_URL = "public.ecr.aws";
/** The release image's repository in the vendor's public registry. */
export const UPSTREAM_REPOSITORY = "wardensec/wardensec";

const ACCOUNT = /^[0-9]{12}$/;
const REGION = /^[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const CLUSTER_ARN = /^arn:aws(?:-[a-z]+)*:eks:([a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}):([0-9]{12}):cluster\//;

export class PullThroughError extends Error {}

/**
 * The rule's repository prefix, inside the `wardensec*` names every Warden grant already uses. Fixed, like every
 * name that does not outlive its stack (tools/estate-names.test.ts): one install per account and Region, and the cache
 * is emptied with the gate stack.
 */
export const CACHE_PREFIX = "wardensec-cache";

/** The cached repository's name: the rule's prefix, then the upstream repository. */
export const CACHE_REPOSITORY = `${CACHE_PREFIX}/${UPSTREAM_REPOSITORY}`;

/** The cached repository's URI in this account and Region (what the gate stack outputs as ImageCacheRepositoryUri). */
export function cacheRepositoryUri(account: string, region: string): string {
  if (!ACCOUNT.test(account) || !REGION.test(region)) throw new PullThroughError("not an account and Region");
  const suffix = region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
  return `${account}.dkr.ecr.${region}.${suffix}/${CACHE_REPOSITORY}`;
}

/** The one image reference a release runs: the cached repository at the release's image index digest. */
export function cachedImageRef(repositoryUri: string, indexDigest: string): string {
  if (!DIGEST.test(indexDigest)) throw new PullThroughError("not an image index digest");
  return `${repositoryUri}@${indexDigest}`;
}

/**
 * The cached repository the hands hold a render to, from their own cluster's account and Region. Null when the ARN
 * does not have that shape; the hands then refuse every render.
 */
export function cacheRepositoryOf(clusterArn: string): string | null {
  const c = CLUSTER_ARN.exec(clusterArn);
  return c === null ? null : cacheRepositoryUri(c[2] as string, c[1] as string);
}

/** Whether an image reference is the cached repository's at some digest. */
export function isCachedRef(image: string, repositoryUri: string): boolean {
  if (!image.startsWith(`${repositoryUri}@`)) return false;
  return DIGEST.test(image.slice(repositoryUri.length + 1));
}
