import { randomBytes } from "node:crypto";
import { parseUnknown } from "../json/parse.js";
import { ProofAnchorError } from "./anchor-names.js";

// The estate salt: 32 random bytes made once per install, the key of every salted subject HMAC a Proof publishes (the
// account, the organisation, the licence). A 12-digit account id is a space a GPU searches in minutes, so an unsalted
// hash would publish it; under a secret salt it cannot be searched. The salt lives in the install's state bucket
// (encrypted by the bucket's own key), is written once and never replaced, because a new salt would cut the estate's
// Proofs off from each other, and it leaves the install only inside a sealed evidence bundle.

export const ESTATE_SALT_BYTES = 32;
/** The salt's object key in the install's state bucket. */
export const ESTATE_SALT_KEY = "proof/estate-salt.json";

export function newEstateSalt(random: (n: number) => Uint8Array = randomBytes): Uint8Array {
  const s = random(ESTATE_SALT_BYTES);
  if (s.length !== ESTATE_SALT_BYTES) throw new ProofAnchorError("the random source returned the wrong length");
  // A source that returns a constant is broken, and a constant salt is no salt.
  if (s.every((b) => b === s[0])) throw new ProofAnchorError("the random source returned a constant");
  return Uint8Array.from(s);
}

export function encodeEstateSalt(salt: Uint8Array, created: string): Uint8Array {
  if (salt.length !== ESTATE_SALT_BYTES) throw new ProofAnchorError("an environment salt is 32 bytes");
  if (Number.isNaN(Date.parse(created))) throw new ProofAnchorError("created is not an instant");
  return Buffer.from(`${JSON.stringify({ v: 1, created, salt: Buffer.from(salt).toString("base64") })}\n`, "utf8");
}

export function decodeEstateSalt(body: Uint8Array): { readonly salt: Uint8Array; readonly created: string } {
  let o: unknown;
  try {
    o = parseUnknown(Buffer.from(body).toString("utf8"));
  } catch {
    throw new ProofAnchorError("the environment salt object is not JSON");
  }
  const r = typeof o === "object" && o !== null ? (o as Record<string, unknown>) : {};
  const keys = Object.keys(r).sort().join(",");
  if (keys !== "created,salt,v" || r.v !== 1 || typeof r.created !== "string" || typeof r.salt !== "string") {
    throw new ProofAnchorError("the environment salt object is not version 1");
  }
  if (!/^[A-Za-z0-9+/]{43}=$/.test(r.salt))
    throw new ProofAnchorError("the environment salt is not 32 bytes of base64");
  return { salt: Uint8Array.from(Buffer.from(r.salt, "base64")), created: r.created };
}

/** The state bucket, as the salt needs it: read the object or learn it is absent; write it only if absent. */
export interface SaltStore {
  read(): Promise<Uint8Array | null>;
  writeIfAbsent(body: Uint8Array): Promise<"written" | "exists">;
}

/**
 * The install's salt: the stored one, or a new one written if none is stored. Two installers racing both read back
 * whichever write won, so an estate never holds two salts.
 */
export async function ensureEstateSalt(
  store: SaltStore,
  now: string,
  random: (n: number) => Uint8Array = randomBytes,
): Promise<Uint8Array> {
  const held = await store.read();
  if (held !== null) return decodeEstateSalt(held).salt;
  const salt = newEstateSalt(random);
  if ((await store.writeIfAbsent(encodeEstateSalt(salt, now))) === "written") return salt;
  const won = await store.read();
  if (won === null) throw new ProofAnchorError("the environment salt was neither written nor found");
  return decodeEstateSalt(won).salt;
}
