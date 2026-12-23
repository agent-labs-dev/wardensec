// What a Defend signature covers: a domain tag, a zero byte, then the body's canonical bytes, hashed with SHA-256.
//
//   act_hash      = SHA-256("WDD1" 0x00 ‖ canonical(act body))       the act's id, its WebAuthn challenge, and the
//                                                                     message the terminal renderer signs
//   cancel hash   = SHA-256("WDD1" 0x00 ‖ canonical(cancel body))     a Defend cancel (kind defend.cancel)
//   confirm hash  = SHA-256("WDDC" 0x00 ‖ canonical(confirm body))    a mailed confirmation
//   plan hash     = SHA-256("WDR1" 0x00 ‖ canonical(plan body))       a response plan (plan/challenge.ts)
//
// An authority record's challenge is SHA-256(canonical(body)) with its own `ctx` and no tag; an enrolment's is over
// "wardensec.enrol.v2\n" then the body. A canonical body starts with `{`, never with a tag, so no Defend message is
// ever the bytes of another kind's, and `ctx` and `kind` keep a cancel from reading as an act. The seal is the act
// hash as six words of the authority design's list (the kernel's `seal`), so two keepers on a call can read it aloud.
//
// The tag goes on the bytes the verifier holds, never on a hash a renderer sends: the challenge is computed here.

import { createHash } from "node:crypto";
import { canon } from "../authority/kernel/canon.js";
import { type Seal, seal } from "../authority/kernel/seal.js";

export const ACT_TAG = "WDD1";
export const CONFIRM_TAG = "WDDC";
/** A response plan (plan/challenge.ts `PLAN_TAG`): one signature over the whole plan. */
export const RESPONSE_PLAN_TAG = "WDR1";
export type DefendTag = typeof ACT_TAG | typeof CONFIRM_TAG | typeof RESPONSE_PLAN_TAG;

/** The signed message: the tag, a zero byte, then the canonical text's UTF-8 bytes. */
export function signedMessage(tag: DefendTag, bodyC14n: string): Buffer {
  return Buffer.concat([Buffer.from(tag, "ascii"), Buffer.of(0), Buffer.from(bodyC14n, "utf8")]);
}

/** SHA-256 of the signed message, as 64 lowercase hex characters. */
export function taggedHash(tag: DefendTag, bodyC14n: string): string {
  return createHash("sha256").update(signedMessage(tag, bodyC14n)).digest("hex");
}

/** An act's hash from its canonical text. */
export function actHash(bodyC14n: string): string {
  return taggedHash(ACT_TAG, bodyC14n);
}

/** An act's hash from a parsed body; null when the value has no canonical form. */
export function actHashOf(body: unknown): string | null {
  try {
    return actHash(canon(body));
  } catch {
    return null;
  }
}

export function cancelHash(bodyC14n: string): string {
  return taggedHash(ACT_TAG, bodyC14n);
}

export function confirmHash(bodyC14n: string): string {
  return taggedHash(CONFIRM_TAG, bodyC14n);
}

/** The WebAuthn challenge for a hash: its 32 bytes as unpadded base64url, as client data carries it back. */
export function challengeOf(sha256Hex: string): string {
  if (!/^[0-9a-f]{64}$/.test(sha256Hex)) throw new Error("not a SHA-256 hex digest");
  return Buffer.from(sha256Hex, "hex").toString("base64url");
}

/** `act12`, the first 12 hex of the act hash; item `n` of a bundle is `act12.n`. */
export function act12(sha256Hex: string): string {
  if (!/^[0-9a-f]{64}$/.test(sha256Hex)) throw new Error("not a SHA-256 hex digest");
  return sha256Hex.slice(0, 12);
}

export function itemRef(sha256Hex: string, n: number): string {
  if (!Number.isSafeInteger(n) || n < 0 || n > 2) throw new Error("an action holds at most three items");
  return `${act12(sha256Hex)}.${n}`;
}

/** The act's seal: six words and the sigil, from the kernel. */
export function actSeal(sha256Hex: string): Seal {
  const s = seal(sha256Hex);
  if (s === null) throw new Error("not a SHA-256 hex digest");
  return s;
}
