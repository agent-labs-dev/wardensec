import { shortCommand } from "../release/command.js";
import type { RootRecord } from "../release/root.js";
import type { WitnessProof, WitnessVerdict } from "../release/witness.js";
import { formatSetupRefusal } from "./refusal.js";

export function readWitnessProof(read: (name: string) => Uint8Array | null, root: RootRecord): WitnessProof | null {
  const journal = read("witness/journal.txt");
  const logSignature = read("witness/log.sig");
  if (journal === null || logSignature === null) return null;
  const signatures = new Map<string, Uint8Array>();
  for (const { kid } of [...root.keys.filter((k) => k.role === "witness"), ...(root.pqWitnesses ?? [])]) {
    const sig = read(`witness/${kid}.sig`);
    if (sig !== null) signatures.set(kid, sig);
  }
  return { journal, logSignature, signatures };
}

export function witnessPlacementRefusal(detail: string): string {
  return formatSetupRefusal(
    "WITNESS_REQUIRED",
    "LOCAL",
    `${detail}. Obtain the proof from the independent release log. For offline verification, see ${shortCommand("help", "verify")}.`,
  );
}

export function witnessSetupRefusal(verdict: Exclude<WitnessVerdict, { ok: true }>): string {
  if (verdict.code === "RELEASE_TOO_YOUNG")
    return formatSetupRefusal(
      "RELEASE_TOO_YOUNG",
      "LOCAL",
      `The release is installable from ${new Date(verdict.eligibleAt).toISOString()}. Repeat setup then.`,
    );
  return witnessPlacementRefusal(verdict.detail);
}
