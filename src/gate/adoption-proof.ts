import { ROOT_TRUST_HINT, releaseCommand } from "../release/command.js";

export const ADOPTION_READS = [
  "installed gate",
  "function alias",
  "gate stack",
  "hub stack",
  "gate package",
  "workload listing",
  "chart archive",
  "release format",
  "release image",
  "release history",
  "ECS service counts",
  "task definitions",
  "running container image digests",
  "runtime stack",
  "pod census",
  "pod census differences",
] as const;
export type AdoptionRead = (typeof ADOPTION_READS)[number];

export type AdoptionMismatch = {
  readonly read: AdoptionRead;
  readonly expected: string;
  readonly observed: string;
};
export type AdoptionProof =
  | { readonly kind: "proven" }
  // `refused`: AWS refused the read (HTTP 403), so it was not made at all.
  | { readonly kind: "unread"; readonly read: AdoptionRead; readonly refused?: true }
  | ({ readonly kind: "mismatch" } & AdoptionMismatch);

export const proven = { kind: "proven" } as const;
export const unread = (read: AdoptionRead, refused = false): Extract<AdoptionProof, { kind: "unread" }> =>
  refused ? { kind: "unread", read, refused } : { kind: "unread", read };
export const mismatch = (read: AdoptionRead, expected: string, observed: string) =>
  ({ kind: "mismatch", read, expected, observed }) as const;

// Store public release digests, counts, versions or presence. Compare other identities by their SHA-256.
const evidenceValue = /^(?:[0-9]{1,16}|(?:sha256:)?[a-f0-9]{64}|present|absent)$/;
export function isAdoptionMismatch(value: unknown): value is AdoptionMismatch {
  if (!value || typeof value !== "object") return false;
  const fields = value as Partial<AdoptionMismatch>;
  return (
    Object.keys(fields).length === 3 &&
    ADOPTION_READS.includes(fields.read as AdoptionRead) &&
    typeof fields.expected === "string" &&
    evidenceValue.test(fields.expected) &&
    typeof fields.observed === "string" &&
    evidenceValue.test(fields.observed) &&
    fields.observed !== fields.expected
  );
}

// The aggregate gate check predates per-read evidence. False identifies neither a failed read nor a mismatch.
export const unprovedGate = { kind: "unread", read: "installed gate" } as const satisfies AdoptionProof;

const oldPackageRead = `Could not verify the active release's install service package. Run \`${releaseCommand("upgrade", undefined, [], "<release>")}\` again. ${ROOT_TRUST_HINT}`;

export function activeReleaseReadUnverified(
  evidence: "install service package" | "signed Gate template",
  release: string,
) {
  return `Could not verify the active release's ${evidence} for ${release}. Retry with \`${releaseCommand("upgrade", undefined, [], release)}\`. If you used a bundle, use the same \`--bundle\` and, if specified, \`--now\` options.`;
}

const legacyWaitingForAdoptionRead = (sha: string, read: AdoptionRead, refused: boolean) =>
  refused
    ? `AWS refused the ${read} read. Run \`${releaseCommand("upgrade", undefined, [], "<release>")}\`. ${ROOT_TRUST_HINT} Retrying signed record ${sha}.`
    : `Could not confirm the ${read}. Waiting to retry signed record ${sha}.`;

export const waitingForAdoptionRead = (sha: string, read: AdoptionRead, refused = false) => {
  const evidence = read === "gate package" ? "install service package" : read;
  const reason = refused ? `AWS refused the ${evidence} read.` : `Could not confirm the ${evidence}.`;
  return `${reason} The installation service will retry signed record ${sha}.`;
};

export const matchesWaitingForAdoptionRead = (detail: string, sha: string, read: AdoptionRead, refused: boolean) =>
  detail === waitingForAdoptionRead(sha, read, refused) ||
  detail === legacyWaitingForAdoptionRead(sha, read, refused) ||
  (read === "gate package" && detail === `${oldPackageRead} Retrying signed record ${sha}.`);
export const adoptionMismatchDetail = (m: AdoptionMismatch) =>
  `The release change was refused because the ${m.read} check expected ${m.expected} and observed ${m.observed}. Sign again.`;

export function adoptionProofResult(sha: string, proof: AdoptionProof) {
  if (proof.kind === "proven") return { record: { record_sha256: sha, outcome: "applied" as const }, issue: null };
  if (!ADOPTION_READS.includes(proof.read)) throw new Error("unknown adoption observation");
  if (proof.kind === "mismatch") {
    const evidence = { read: proof.read, expected: proof.expected, observed: proof.observed };
    if (isAdoptionMismatch(evidence))
      return {
        record: { record_sha256: sha, outcome: "refused" as const, refusal: "GATE_CODE_MISMATCH" as const, evidence },
        issue: {
          code: "GATE_CODE_MISMATCH" as const,
          detail: adoptionMismatchDetail(evidence),
        },
      };
  }
  return {
    record: null,
    issue: {
      code: "GATE_ADOPT_HEALTH_UNPROVEN" as const,
      detail: waitingForAdoptionRead(sha, proof.read, proof.kind === "unread" && proof.refused === true),
    },
  };
}
