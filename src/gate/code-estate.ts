import { notRead, type Read, read } from "../model/estate-read.js";
import { codeRecordKey, codeVersionsFor, parseCodeRecord } from "../release/stock.js";
import type { VerifiedRelease } from "../release/verify.js";

// The gate's estate reads gate.notaryCodeVersion, gate.checksCodeVersion and gate.advisoriesCodeVersion (wiring audit
// 2, E6): the S3 object versions of the release's zips at releases/<release>/, from the code record A03 wrote at
// stock/<release_sha256>.code.txt, the same record setup's hub act derives them from (src/setup/release-code.ts). A
// version is taken only for a zip whose recorded hash is the verified release's own line. Package-free, so the
// trust-path zip may carry it (tools/gate-bundle.test.ts).

export const CODE_ESTATE = {
  "gate.notaryCodeVersion": "wardensec-notary.zip",
  "gate.checksCodeVersion": "wardensec-checks.zip",
  "gate.advisoriesCodeVersion": "wardensec-advisories.zip",
} as const;
export type CodeEstateKey = keyof typeof CODE_ESTATE;

/**
 * The three code-version reads for one verified release. A zip the release does not ship reads as "" (the template's
 * "no such function"); a record that is missing, malformed or disagrees with the release is not read, never a guess.
 */
export async function codeEstate(
  store: { get(key: string): Promise<Uint8Array | null> },
  release: VerifiedRelease,
): Promise<Record<CodeEstateKey, Read<string>>> {
  const all = (r: Read<string>) =>
    Object.fromEntries(Object.keys(CODE_ESTATE).map((k) => [k, r])) as Record<CodeEstateKey, Read<string>>;
  let bytes: Uint8Array | null;
  try {
    bytes = await store.get(codeRecordKey(release.release_sha256));
  } catch {
    return all(notRead("the release code record could not be read"));
  }
  if (bytes === null) return all(notRead("no code record is loaded for this release"));
  const entries = parseCodeRecord(bytes);
  if (entries === null) return all(notRead("the release code record is malformed"));
  const got = codeVersionsFor(entries, release.manifest.files);
  if (!got.ok) return all(notRead("the release code record disagrees with the verified release"));
  const out = {} as Record<CodeEstateKey, Read<string>>;
  for (const [key, zip] of Object.entries(CODE_ESTATE) as [CodeEstateKey, string][]) {
    out[key] = read(got.versions[zip] ?? "");
  }
  return out;
}
