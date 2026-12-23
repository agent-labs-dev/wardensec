import type { ParamsManifest } from "../authority/kernel/kinds/install-params.js";
import type { ReleaseObjects } from "../authority/trust-facts.js";
import { readParamsOf } from "../install/params-manifest.js";

// Cache only manifests verified against the adopted release. The kernel verifies every signed change independently.
const HEX64 = /^[0-9a-f]{64}$/;

export interface ParamsManifestSource {
  /** The release bucket's read half, or null when the chart named no release bucket. */
  readonly objects: (() => Pick<ReleaseObjects, "get">) | null;
}

/** Each release's params.json, read once and kept (stocked objects never change); a failed read is not kept. */
export function paramsManifestReader(
  src: ParamsManifestSource,
): (release_sha256: string) => Promise<ParamsManifest | null> {
  const kept = new Map<string, Promise<ParamsManifest | null>>();
  return (release) => {
    const objects = src.objects;
    if (objects === null || !HEX64.test(release)) return Promise.resolve(null);
    const had = kept.get(release);
    if (had !== undefined) return had;
    const read = readParamsOf(objects(), release);
    kept.set(release, read);
    read.then(
      (m) => {
        if (m === null && kept.get(release) === read) kept.delete(release);
      },
      () => {
        if (kept.get(release) === read) kept.delete(release);
      },
    );
    return read;
  };
}
