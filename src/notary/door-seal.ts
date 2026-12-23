import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { PEOPLE_KEY_BYTES } from "../authority/people-hmac.js";

// The console seals addresses for the signer. During terminal pairing only the gate opens the forwarded address.

const INFO = "wardensec.door-seal.v1";
const IV_BYTES = 12;
const TAG_BYTES = 16;
const SHA256_HEX = /^[0-9a-f]{64}$/;
/** base64url of 12 + up to 254 + 16 bytes for an address, up to 560 for a sealed channel opening or value. */
export const DOOR_TOKEN = /^[A-Za-z0-9_-]{40,800}$/;

export interface DoorSealer {
  seal(address: string, body_sha256: string): string;
  /** The address, or null for a token that was not sealed by this key for this body. */
  open(token: string, body_sha256: string): string | null;
}

export function doorSealer(peopleKey: Uint8Array, purpose: "door" | "alert-review" = "door"): DoorSealer {
  const info = purpose === "door" ? INFO : "wardensec.alert-review.v1";
  if (peopleKey.length !== PEOPLE_KEY_BYTES) throw new RangeError("the people key is 32 bytes");
  const key = Buffer.from(hkdfSync("sha256", peopleKey, new Uint8Array(0), info, 32));
  const aad = (sha: string) => Buffer.from(`${info}\0${sha}`, "utf8");
  return {
    seal(address, body_sha256) {
      if (!SHA256_HEX.test(body_sha256)) throw new RangeError("a sign-in is sealed to a body's sha256");
      const iv = randomBytes(IV_BYTES);
      const c = createCipheriv("aes-256-gcm", key, iv);
      c.setAAD(aad(body_sha256));
      const ct = Buffer.concat([c.update(address, "utf8"), c.final()]);
      return Buffer.concat([iv, ct, c.getAuthTag()]).toString("base64url");
    },
    open(token, body_sha256) {
      if (typeof token !== "string" || !DOOR_TOKEN.test(token) || !SHA256_HEX.test(body_sha256)) return null;
      const raw = Buffer.from(token, "base64url");
      if (raw.length <= IV_BYTES + TAG_BYTES) return null;
      try {
        const d = createDecipheriv("aes-256-gcm", key, raw.subarray(0, IV_BYTES));
        d.setAAD(aad(body_sha256));
        d.setAuthTag(raw.subarray(raw.length - TAG_BYTES));
        const pt = Buffer.concat([d.update(raw.subarray(IV_BYTES, raw.length - TAG_BYTES)), d.final()]);
        return new TextDecoder("utf-8", { fatal: true }).decode(pt);
      } catch {
        return null;
      }
    },
  };
}
