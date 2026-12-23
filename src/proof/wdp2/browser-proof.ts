import { type StandaloneVerdict, verifyWdproof } from "./wdproof-verify.mjs";

/** Produced by checking the signed release index against the production root at the website build. */
export interface ProofReleaseCatalog {
  readonly issuedMs: number;
  readonly expiresMs: number;
  readonly releases: Readonly<Record<string, string>>;
}

type SignaturesValid = Extract<StandaloneVerdict, { outcome: "partial" }>;
type Refused = Extract<StandaloneVerdict, { outcome: "not_verified" }>;
export type BrowserProofVerdict =
  | (Omit<SignaturesValid, "ok" | "outcome"> & { readonly ok: true; readonly outcome: "verified" })
  | Refused;

const SENTENCES = {
  invalid_proof_time: "The Proof’s check time is invalid.",
  index_unavailable: "This site’s copy of the signed release index is missing or out of date.",
  release_not_known: "The signed release index this site was built with does not list this release.",
  release_mismatch: "The release file’s hash differs from the signed release index for this version.",
  proof_conflict: "This Proof conflicts with another signed statement for the same test run in this install.",
} as const;

function refused(code: keyof typeof SENTENCES, checked: readonly string[] = []): Refused {
  return { ok: false, outcome: "not_verified", code, record: null, sentence: SENTENCES[code], checked };
}

/** Install-run comparisons are scoped to this verifier instance. No network, disk or browser storage. */
export function createBrowserProofVerifier(catalog: ProofReleaseCatalog | null) {
  const seen = new Map<string, string>();

  return async (bytes: Uint8Array, nowMs: number, proofAtMs = nowMs): Promise<BrowserProofVerdict> => {
    if (!Number.isSafeInteger(nowMs) || !Number.isSafeInteger(proofAtMs) || proofAtMs > nowMs) {
      return refused("invalid_proof_time");
    }
    const signatures = await verifyWdproof(bytes, proofAtMs);
    if (signatures.outcome !== "partial") return signatures;
    const checked = signatures.checked;
    if (
      catalog === null ||
      !Number.isSafeInteger(catalog.issuedMs) ||
      !Number.isSafeInteger(catalog.expiresMs) ||
      nowMs < catalog.issuedMs ||
      nowMs >= catalog.expiresMs
    ) {
      return refused("index_unavailable", checked);
    }
    const { release, run } = signatures;
    const version = `v${release.version.replace(/^v/, "")}`;
    if (!Object.hasOwn(catalog.releases, version)) return refused("release_not_known", checked);
    if (catalog.releases[version] !== release.release_txt_sha256) return refused("release_mismatch", checked);
    const runKey = JSON.stringify([run.origin, run.hub_account_id, run.instance_id, run.generation, run.id]);
    const prior = seen.get(runKey);
    if (prior !== undefined && prior !== signatures.statement_sha256) return refused("proof_conflict", checked);

    seen.set(runKey, signatures.statement_sha256);
    return {
      ...signatures,
      ok: true,
      outcome: "verified",
      checked: [...checked, "The release matches the signed release index."],
      online: signatures.online.filter((item) => item.check !== "release_index"),
    };
  };
}
