import { randomBytes } from "node:crypto";

// The install's id. Every template that takes the id declares exactly this pattern
// (tools/no-environment.test.ts).
export const INSTALL_ID_PATTERN = /^[a-z2-7]{8}$/;
export const INSTALL_ID_LENGTH = 8;

const ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

// A fresh id. 32 divides 256, so taking each random byte modulo 32 draws every character with equal chance.
export function drawInstallId(bytes: (n: number) => Uint8Array = randomBytes): string {
  const raw = bytes(INSTALL_ID_LENGTH);
  if (raw.length !== INSTALL_ID_LENGTH) throw new Error(`expected ${INSTALL_ID_LENGTH} random bytes`);
  let out = "";
  for (const b of raw) out += ALPHABET[b % ALPHABET.length];
  return out;
}
