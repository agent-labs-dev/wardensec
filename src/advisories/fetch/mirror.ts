import { BASELINE_FILES, RULEPACK_FILE } from "../../release/files.js";

// The stocked release's trust objects, mirrored for the scanner.

/** The release file the scanner matches Warden's own software from (vulns/self.ts), copied beside the chain. */
// and the vendor rule pack a release carries (release/files.ts RULEPACK_FILE), which the scanner evaluates only under
// the verified index's line for it.
export const MIRRORED_RELEASE_FILES = ["sbom.spdx.json", RULEPACK_FILE] as const;

/**
 * the release's advisory baseline files (src/release/files.ts BASELINE_FILES), copied one at a time, each only when it
 * matches the hash the verified release.txt names, and put at once rather than held with the chain's objects: the
 * shards together are tens of megabytes, and the courier keeps one in memory at a time.
 */
export const MIRRORED_BASELINE_FILES: readonly string[] = BASELINE_FILES;

/** Where the copies sit in the advisories bucket: `release/stock/<sha>.txt` and `release/sha256/<hex>`. */
export const MIRROR_PREFIX = "release/";

/** The most objects one verification reads: the stock manifest, the release and its signatures, the root chain. */
export const MIRROR_MAX_OBJECTS = 128;

export interface MirrorBucket {
  putOnce(key: string, bytes: Uint8Array): Promise<void>;
}

const MIRRORED_KEY = /^(stock\/[0-9a-f]{64}\.txt|sha256\/[0-9a-f]{64})$/;

/**
 * Copies what one verification read. Only stock manifests and content-addressed objects are copied, at most
 * MIRROR_MAX_OBJECTS; a put that fails is left for the next fetch, and never fails this one.
 */
export async function mirrorStocked(bucket: MirrorBucket, read: ReadonlyMap<string, Uint8Array>): Promise<number> {
  let copied = 0;
  for (const [key, bytes] of [...read].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    if (copied >= MIRROR_MAX_OBJECTS || !MIRRORED_KEY.test(key)) continue;
    try {
      await bucket.putOnce(`${MIRROR_PREFIX}${key}`, bytes);
      copied++;
    } catch {
      // The copy is a convenience to the scanner; the feed is the function's work.
    }
  }
  return copied;
}
