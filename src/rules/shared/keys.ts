import { z } from "zod";

// The KMS keys that move value, shared by the signing-key rules (V-005, V-006): a secp256k1 key is the one a blockchain
// account signs with, so a call that uses or changes it is weighed above the same call on any other key.
export const FUNDS_SPEC = "ECC_SECG_P256K1";
export const SIGNING_USAGE = "SIGN_VERIFY";

const KeyMaterial = z.looseObject({
  KeySpec: z.string().optional(),
  KeyUsage: z.string().optional(),
});

export function isSigningKey(material: unknown): boolean {
  const m = KeyMaterial.safeParse(material);
  return m.success && (m.data.KeySpec === FUNDS_SPEC || m.data.KeyUsage === SIGNING_USAGE);
}
