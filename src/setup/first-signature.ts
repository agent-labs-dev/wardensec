import { type PairingInstall, reviewPairing } from "../authority/genesis-pairing.js";
import { parseEnvelope } from "../authority/kernel/record.js";
import { sha256Hex } from "../model/primitives.js";
import { MIN_SIGN_BY_LEFT_MS, storedBytes } from "../notary/place.js";

export interface FirstSignaturePort {
  readonly challenge: string;
  readonly candidate: () => Promise<Uint8Array | null>;
  readonly confirm: (words: string, confirmBy: number, reading: readonly string[]) => Promise<boolean>;
  readonly submit: (
    record: string,
    body: string,
    digest: string,
    door?: string,
  ) => Promise<"landed" | "refused" | "unread">;
  readonly recordedHash: () => Promise<string | null>;
  readonly sleep: (ms: number) => Promise<void>;
  readonly now: () => number;
}

/** Waits while the founder signs. The port's candidate bytes stay opaque until the install and ceremony verify. */
export async function pairFirstSignature(
  at: PairingInstall,
  code: string,
  p: FirstSignaturePort,
): Promise<"landed" | "closed" | "occupied" | "refused" | "unread"> {
  while (p.now() < at.deadline) {
    const prior = await p.recordedHash();
    if (prior === "unread") return "unread";
    if (prior !== null) return "occupied";
    const candidate = await p.candidate();
    const reviewed = candidate === null ? null : reviewPairing(candidate, at, code, p.now(), p.challenge);
    if (candidate !== null && reviewed === null) return "refused";
    if (reviewed === null) {
      await p.sleep(Math.min(2_000, Math.max(0, at.deadline - p.now())));
      continue;
    }
    // The notary refuses a record with less time left than this, so a later confirmation could only be refused.
    const confirmBy = reviewed.signBy - MIN_SIGN_BY_LEFT_MS;
    const late = () => p.now() > confirmBy;
    if (late() || !(await p.confirm(reviewed.words, confirmBy, reviewed.reading)) || late()) return "closed";
    // A single frozen record is submitted even if another candidate arrived while the check words were visible.
    const result = await p
      .submit(reviewed.record, reviewed.body, reviewed.digest, ...(reviewed.door ? [reviewed.door] : []))
      .catch(() => "unread" as const);
    const actual = await p.recordedHash();
    if (actual === "unread") return "unread";
    // A refusal that comes back after that moment may be the time running out on the way, not a mismatch.
    if (actual === null) return result === "landed" ? "unread" : result === "refused" && late() ? "closed" : result;
    const envelope = parseEnvelope(Buffer.from(reviewed.record), { source: "mailbox" });
    return envelope.ok && sha256Hex(storedBytes(envelope.record, 0)) === actual ? "landed" : "occupied";
  }
  return "closed";
}
