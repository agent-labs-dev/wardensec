import type { ReleaseObjects } from "../authority/trust-facts.js";
import { verifyStocked } from "../gate/release-load.js";
import { type ReleaseTrust, releaseTrustOf } from "../release/posture.js";
import type { Counted } from "../release/root.js";

// the release trust the console's Version block shows.

export interface ReleaseTrustSource {
  /** The release bucket's read half, or null when the chart named no release bucket. */
  readonly objects: (() => Pick<ReleaseObjects, "get">) | null;
  /** root-1.txt as built into this image, or null when it is not there: then nothing is shown. */
  readonly builtInRoot: Uint8Array | null;
  /** Only the suites and the pre-ceremony build accept a test root. */
  readonly allowTestRoots?: boolean;
}

/** The posture of each adopted release, verified once and kept. */
export function releaseTrustReader(src: ReleaseTrustSource): (release_sha256: string) => Promise<ReleaseTrust | null> {
  const kept = new Map<string, Promise<ReleaseTrust | null>>();
  return (sha) => {
    const objects = src.objects;
    const root = src.builtInRoot;
    if (objects === null || root === null) return Promise.resolve(null);
    const had = kept.get(sha);
    if (had !== undefined) return had;
    const read = verifyStocked(objects(), sha, root, src.allowTestRoots === true).then((v) => {
      if (!v.ok) return null;
      const record = v.roots.roots.get(v.release.root_serial);
      if (record === undefined) return null;
      const byKid = new Map(record.keys.map((k) => [k.kid, k]));
      const counted: Counted[] = [];
      for (const kid of v.release.counted) {
        const k = byKid.get(kid);
        if (k === undefined) return null;
        counted.push({ kid, counter: null, class: k.class, custody: k.custody });
      }
      return releaseTrustOf(record, counted, []);
    });
    kept.set(sha, read);
    read.catch(() => {
      if (kept.get(sha) === read) kept.delete(sha);
    });
    return read;
  };
}
