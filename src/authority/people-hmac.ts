import { createHmac, timingSafeEqual } from "node:crypto";

// a person in the ledger is an `email_hmac`, HMAC-SHA256 under the install's people key of "wardensec.person.v1\0" and
// the lower-cased address.

export const PERSON_CONTEXT = "wardensec.person.v1\0";
export const PEOPLE_KEY_BYTES = 32;
const HMAC_HEX = /^[0-9a-f]{64}$/;

/** `email_hmac` for an e-mail address under the people key. Throws on a key that is not 32 bytes. */
export function emailHmac(peopleKey: Uint8Array, email: string): string {
  if (peopleKey.length !== PEOPLE_KEY_BYTES) throw new RangeError("the people key is 32 bytes");
  return createHmac("sha256", peopleKey).update(`${PERSON_CONTEXT}${email.toLowerCase()}`, "utf8").digest("hex");
}

/** Two `email_hmac`s are the same person: constant time, and false for anything that is not one. */
export function sameHmac(a: string, b: string): boolean {
  if (!HMAC_HEX.test(a) || !HMAC_HEX.test(b)) return false;
  return timingSafeEqual(Buffer.from(a, "hex"), Buffer.from(b, "hex"));
}
