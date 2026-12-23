import { BASELINE_DELEGATION, BASELINE_MANIFEST, baselineShardName, type FileLine } from "../release/files.js";
import type { RootState } from "../release/root.js";
import { type VerifiedDelegation, verifyDelegation } from "./delegation.js";
import { BOUNDS, type Manifest, Manifest as ManifestSchema, type Rejected, reject } from "./format.js";
import { fileMatches } from "./verify.js";

// The release baseline.

// The release file names (WIRING-AUDIT-2) are src/release/files.ts's: flat, no name contains '/', all of them or none
// in a release.
export { BASELINE_DELEGATION, BASELINE_MANIFEST, baselineShardName } from "../release/files.js";

/** Reads a release file's bytes whole (small files) or as a stream (shards). The verified release decides the names. */
export interface ReleaseFiles {
  bytes(name: string, maxBytes: number): Promise<Uint8Array | null>;
  stream(name: string): Promise<AsyncIterable<Uint8Array> | null>;
}

export type Baseline = {
  /** The release's name, as release.txt gives it: the watermark's `baseline_release`. */
  release: string;
  manifest: Manifest;
  /** The release's delegation, or null when the release was built before the feed had one. */
  delegation: VerifiedDelegation | null;
  /** Each shard's release-listed hash and size, by shard name, which a streamed shard must match. */
  shards: ReadonlyMap<string, { sha256: string; bytes: number }>;
};

export type BaselineResult =
  | { ok: true; baseline: Baseline }
  | { ok: false; absent: true }
  | (Rejected & { absent?: false });

/** Loads the baseline a verified release lists. */
export async function loadBaseline(input: {
  release: string;
  files: readonly FileLine[];
  read: ReleaseFiles;
  root: RootState;
}): Promise<BaselineResult> {
  const line = (name: string) => input.files.find((f) => f.name === name);
  const mLine = line(BASELINE_MANIFEST);
  if (mLine === undefined) return { ok: false, absent: true };
  const mBytes = await input.read.bytes(BASELINE_MANIFEST, BOUNDS.manifest);
  if (mBytes === null) return reject("manifest", "empty");
  const mOk = fileMatches("manifest", mBytes, mLine);
  if (!mOk.ok) return mOk;
  let raw: unknown;
  try {
    raw = JSON.parse(Buffer.from(mBytes).toString("latin1"));
  } catch {
    return reject("manifest", "json");
  }
  const parsed = ManifestSchema.safeParse(raw);
  if (!parsed.success) return reject("manifest", "schema");
  const shards = new Map<string, { sha256: string; bytes: number }>();
  for (const s of parsed.data.shards) {
    const l = line(baselineShardName(s.name));
    if (l === undefined || l.sha256 !== s.sha256 || l.bytes !== s.bytes) return reject("manifest", "manifest_mismatch");
    shards.set(s.name, { sha256: s.sha256, bytes: s.bytes });
  }
  let delegation: VerifiedDelegation | null = null;
  const dLine = line(BASELINE_DELEGATION);
  if (dLine !== undefined) {
    const dBytes = await input.read.bytes(BASELINE_DELEGATION, BOUNDS.delegation);
    if (dBytes === null) return reject("delegation", "empty");
    const dOk = fileMatches("delegation", dBytes, dLine);
    if (!dOk.ok) return dOk;
    const d = verifyDelegation(dBytes, input.root, null);
    if (!d.ok) return d;
    delegation = d.delegation;
  }
  return { ok: true, baseline: { release: input.release, manifest: parsed.data, delegation, shards } };
}

/** The age of baseline-only knowledge: from the baseline manifest's issue to now, never negative. */
export function baselineAgeMs(b: Baseline, now: Date): number {
  return Math.max(0, now.getTime() - Date.parse(b.manifest.issued));
}
