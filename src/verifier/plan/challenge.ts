// What a plan signature covers: one domain tag, a zero byte, then the plan body's canonical bytes, hashed with SHA-256.
//
//   plan_hash = SHA-256("WDR1" 0x00 ‖ canonical(plan body))
//
// It is the WebAuthn challenge, the plan's id in the ledger (`plan12`, and `plan12.n` for step n, `plan12.f<k>` for
// follow item k) and the input to the six-word seal. The `WDR1` tag and the body's `ctx` keep a plan signature from
// verifying as an act (`WDD1`), a cancel (`WDD1`), a mailed confirmation (`WDDC`), an authority record (no tag, its own
// ctx) or an enrolment: a canonical body starts with `{`, never with a tag. The whole body is hashed, preview included,
// so every word the keeper reads is bound to the signature.
//
// The tag goes on the bytes the verifier holds, never on a hash a renderer sends: the challenge is computed here.

import { createHash } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import { type Seal, seal } from "../../authority/kernel/seal.js";
import { MAX_FOLLOW_TARGETS, MAX_STEPS } from "./records.js";

export const PLAN_TAG = "WDR1";

const SHA256_HEX = /^[0-9a-f]{64}$/;

function hex(h: string): string {
  if (!SHA256_HEX.test(h)) throw new Error("not a SHA-256 hex digest");
  return h;
}

/** The signed message: the tag, a zero byte, then the canonical text's UTF-8 bytes. */
export function planMessage(bodyC14n: string): Buffer {
  return Buffer.concat([Buffer.from(PLAN_TAG, "ascii"), Buffer.of(0), Buffer.from(bodyC14n, "utf8")]);
}

/** The plan hash from its canonical text, as 64 lowercase hex characters. */
export function planHash(bodyC14n: string): string {
  return createHash("sha256").update(planMessage(bodyC14n)).digest("hex");
}

/** The plan hash from a parsed body; null when the value has no canonical form. */
export function planHashOf(body: unknown): string | null {
  try {
    return planHash(canon(body));
  } catch {
    return null;
  }
}

/** The WebAuthn challenge: the hash's 32 bytes as unpadded base64url, as client data carries it back. */
export function planChallenge(planHashHex: string): string {
  return Buffer.from(hex(planHashHex), "hex").toString("base64url");
}

/** `plan12`, the first 12 hex of the plan hash. */
export function plan12(planHashHex: string): string {
  return hex(planHashHex).slice(0, 12);
}

/** The plan's id as people read and compare it: `p-` and plan12, so an all-digit plan12 never reads as an account id. */
export const planLabel = (planHashHex: string): string => `p-${plan12(planHashHex)}`;

/** Step n's ledger item, `plan12.n` (steps are numbered from 1). */
export function stepRef(planHashHex: string, n: number): string {
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_STEPS) throw new Error("a plan holds steps 1 to 60");
  return `${plan12(planHashHex)}.${n}`;
}

/** Follow item k's ledger item, `plan12.f<k>` (from 1, at most the follow ceiling). */
export function followRef(planHashHex: string, k: number): string {
  if (!Number.isSafeInteger(k) || k < 1 || k > MAX_FOLLOW_TARGETS) throw new Error("a follow clause holds 1 to 60");
  return `${plan12(planHashHex)}.f${k}`;
}

/** The plan's seal: six words and the sigil, from the kernel. */
export function planSeal(planHashHex: string): Seal {
  const s = seal(hex(planHashHex));
  if (s === null) throw new Error("not a SHA-256 hex digest");
  return s;
}
