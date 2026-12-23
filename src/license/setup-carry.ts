import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";

const MAX_TOKEN = 16_000;
const IV_BYTES = 12;
const TAG_BYTES = 16;

export const setupLicenseKey = (commitment: string): string => `stock/setup/${commitment}.bin`;

function keyOf(code: string): Buffer {
  return createHash("sha256").update("wardensec:setup-license:v1\0").update(code).digest();
}

// The same words that authorize genesis open this sidecar. Release readers see ciphertext only.
export function sealSetupLicense(token: string, code: string, commitment: string): Buffer {
  if (!/^[A-Za-z0-9_.-]{16,16000}$/.test(token)) throw new Error("Invalid setup licence");
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", keyOf(code), iv);
  cipher.setAAD(Buffer.from(commitment, "ascii"));
  const sealed = Buffer.concat([cipher.update(token, "ascii"), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), sealed]);
}

export function openSetupLicense(bytes: Uint8Array, code: string, commitment: string): string | null {
  const at = IV_BYTES + TAG_BYTES;
  if (bytes.length <= at || bytes.length > at + MAX_TOKEN) return null;
  try {
    const decipher = createDecipheriv("aes-256-gcm", keyOf(code), bytes.subarray(0, IV_BYTES));
    decipher.setAAD(Buffer.from(commitment, "ascii"));
    decipher.setAuthTag(bytes.subarray(IV_BYTES, at));
    return Buffer.concat([decipher.update(bytes.subarray(at)), decipher.final()]).toString("utf8");
  } catch {
    return null;
  }
}
