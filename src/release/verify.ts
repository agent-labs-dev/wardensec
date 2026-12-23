import { type IndexRelease, revocationOf, type VerifiedIndex } from "./index.js";
import { formsAgree, parseManifest, type ReleaseManifestV2 } from "./manifest.js";
import { countSignatures, type Fail, type RootState, sha256Hex, thresholdMet } from "./root.js";
import { parseReleaseText, type ReleaseText, type ReleaseTextCode } from "./text.js";

// Verifies one release: `release.txt` and `release.json` state the same facts, and `threshold release` distinct release
// keys of the root it names signed it.

export const RELEASE_NAMESPACE = "wardensec-release-v1";

export type VerifyCode =
  | ReleaseTextCode
  | "RELEASE_MANIFEST_INVALID"
  | "RELEASE_FORMS_DISAGREE"
  | "RELEASE_ROOT_UNKNOWN"
  | "RELEASE_UNSIGNED"
  | "ROOT_CUSTODY_DUPLICATE";

/** A signature file as published: `<signed file>.<kid>.sig`. The name is for people only and is never read. */
export type SigFile = { name: string; bytes: string | Uint8Array };

export type VerifiedRelease = {
  text: ReleaseText;
  manifest: ReleaseManifestV2;
  /** The distinct kids that counted, sorted. */
  counted: string[];
  /** SHA-256 of the exact `release.txt` bytes: the one name for the release everywhere. */
  release_sha256: string;
  root_serial: number;
};

export function verifyRelease(
  text: Uint8Array,
  sigs: readonly SigFile[],
  roots: RootState,
  manifest: Uint8Array,
): { ok: true; release: VerifiedRelease } | Fail<VerifyCode> {
  const parsed = parseReleaseText(text);
  if (!parsed.ok) return parsed;
  const m = parseManifest(manifest);
  if (!m.ok) return { ok: false, code: "RELEASE_MANIFEST_INVALID" };
  if (!formsAgree(m.manifest, text)) return { ok: false, code: "RELEASE_FORMS_DISAGREE" };
  const record = roots.roots.get(parsed.text.root);
  if (record === undefined) return { ok: false, code: "RELEASE_ROOT_UNKNOWN" };
  const counted = countSignatures({
    message: text,
    sigs: sigs.map((s) => s.bytes),
    record,
    role: "release",
    namespace: RELEASE_NAMESPACE,
    distrusted: roots.distrusted,
    retired: roots.retired,
    retiredSoftware: roots.retiredSoftware,
    at: { release_seq: parsed.text.seq },
  });
  const met = thresholdMet(counted, record, "release");
  if (met !== "met") return { ok: false, code: met === "short" ? "RELEASE_UNSIGNED" : "ROOT_CUSTODY_DUPLICATE" };
  return {
    ok: true,
    release: {
      text: parsed.text,
      manifest: m.manifest,
      counted: counted.map((c) => c.kid).sort(),
      release_sha256: sha256Hex(text),
      root_serial: record.serial,
    },
  };
}

/**
 * The verified index's line for this release hash, with its revocation if it has one (a withdrawn seq reads as
 * `withdrawn`); null when it names none.
 */
export function inVerifiedIndex(
  releaseSha256: string,
  index: VerifiedIndex,
): (IndexRelease & { revoked: string | null }) | null {
  const line = index.releases.find((r) => r.sha256 === releaseSha256);
  if (line === undefined) return null;
  return { ...line, revoked: revocationOf(index, line) };
}
