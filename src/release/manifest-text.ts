import { isTemplate, releaseFileNamesFor } from "./files.js";
import { PLATFORMS, type ReleaseText, releaseText, STORES } from "./text.js";

// The `release.txt` facts of a `release.json` (manifest.ts `ReleaseManifestV2`), with no package import: the notary's
// bundle may carry only relative modules and node: builtins (tools/build-lambda.ts), and the trust-facts reader
// (src/authority/trust-facts.ts) binds a release.json to its release.txt with `formsAgree` there too.

/** The fields of a `release.json` that `release.txt` also states (manifest.ts ReleaseManifestV2 is one). */
/** The SHA-256 of the empty input: the guard a release names for a guarded component it does not ship. */
export const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/**
 * guarded code (the kernel's GUARDED_CODE, in its order) and the release file each one is; null for a component the launch release
 * does not ship (the enclave), whose guard is EMPTY_SHA256.
 */
export const GUARD_FILES = {
  verifier: "wardensec-verifier.zip",
  fence_writer: "wardensec-fence-writer.zip",
  enclave: null,
} as const;

export interface ManifestFacts {
  readonly release: string;
  readonly seq: number;
  readonly channel: ReleaseText["channel"];
  readonly commit: string;
  readonly created: string;
  readonly source_date_epoch: number;
  readonly root: number;
  readonly from: number;
  readonly rollback_floor: number;
  readonly schema: Readonly<Record<(typeof STORES)[number], { readonly writes: number; readonly reads_min: number }>>;
  readonly min_launcher: number;
  readonly fold_rules?: readonly string[] | undefined;
  readonly image: {
    readonly index: string;
    readonly platforms: Readonly<
      Record<(typeof PLATFORMS)[number], { readonly manifest: string; readonly config: string }>
    >;
  };
  readonly chart: ReleaseText["chart"];
  readonly files: Readonly<
    Record<string, { readonly sha256: string; readonly bytes: number; readonly canon_sha256?: string | undefined }>
  >;
}

/** The `release.txt` facts of a manifest. */
export function manifestText(m: ManifestFacts): ReleaseText {
  const given = Object.keys(m.files);
  const names = releaseFileNamesFor(m.chart.version, given);
  if (names.length !== given.length || names.some((name) => !Object.hasOwn(m.files, name))) {
    throw new Error("RELEASE_FILES_MISMATCH");
  }
  const file = (name: string) => m.files[name] as ManifestFacts["files"][string];
  return {
    release: m.release,
    seq: m.seq,
    channel: m.channel,
    commit: m.commit,
    created: m.created,
    source_date_epoch: m.source_date_epoch,
    root: m.root,
    from: m.from,
    rollback_floor: m.rollback_floor,
    schema: Object.fromEntries(STORES.map((s) => [s, { ...m.schema[s] }])) as ReleaseText["schema"],
    min_launcher: m.min_launcher,
    // An empty declaration states nothing: the signed text carries no line for it, as a release before the field.
    ...(m.fold_rules === undefined || m.fold_rules.length === 0 ? {} : { fold_rules: [...m.fold_rules] }),
    image: {
      index: m.image.index,
      platforms: Object.fromEntries(
        PLATFORMS.map((p) => [p, { ...m.image.platforms[p] }]),
      ) as ReleaseText["image"]["platforms"],
    },
    chart: { ...m.chart },
    files: names.map((name) => ({ name, sha256: file(name).sha256, bytes: file(name).bytes })),
    canon: names.filter(isTemplate).map((name) => ({ name, sha256: file(name).canon_sha256 as string })),
  };
}

/** Do the two forms state the same release: `releaseText(parse(release.json))` byte for byte equal to release.txt. */
export function formsAgree(manifest: ManifestFacts, text: Uint8Array): boolean {
  try {
    return Buffer.from(releaseText(manifestText(manifest)), "latin1").equals(Buffer.from(text));
  } catch {
    return false;
  }
}
