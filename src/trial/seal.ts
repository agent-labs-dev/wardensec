import { createHash, createHmac, createPublicKey, timingSafeEqual, verify } from "node:crypto";
import { z } from "zod";
import { mlDsa87PublicKey, verifyMlDsa87 } from "../release/ml-dsa.js";

// Only the trusted host selects the second authenticator, over inherited IPC.
// A file can neither select a mode nor supply its own verification material.
const edKey = z.base64().length(60);
const edSignature = z.base64().length(88);
export const trialKeys = z.union([
  z.strictObject({ classical: edKey, pq: z.base64().length(3488) }),
  z.strictObject({
    classical: edKey,
    macKey: z.instanceof(Buffer).refine((key) => key.length === 32 && key.some((byte) => byte !== 0)),
  }),
]);
export type TrialKeys = z.infer<typeof trialKeys>;

export const trialSeal = z.union([
  z.strictObject({ classical: edSignature, pq: z.base64().length(6172) }),
  z.strictObject({ classical: edSignature, tag: z.base64().length(88) }),
]);
export type TrialSeal = z.infer<typeof trialSeal>;

export function eraseTrialKeys(keys: unknown): void {
  if (typeof keys === "object" && keys !== null && "macKey" in keys && Buffer.isBuffer(keys.macKey))
    keys.macKey.fill(0);
}

export function receiptMessage(payload: string, keys: TrialKeys): Buffer {
  const domain = "macKey" in keys ? "wardensec/trial/receipt/mac/v1\0" : "wardensec/trial/receipt/v1\0";
  return createHash("sha512").update(domain).update(payload).digest();
}

export function receiptTag(key: Buffer, message: Buffer): Buffer {
  if (key.length !== 32 || !key.some((byte) => byte !== 0)) throw new Error("TRIAL_SEAL_KEY");
  return createHmac("sha512", key).update(message).digest();
}

function decode(encoded: string): Buffer {
  const bytes = Buffer.from(encoded, "base64");
  if (bytes.toString("base64") !== encoded) throw new Error("TRIAL_SEAL_ENCODING");
  return bytes;
}

export function requireTrialSeal(payload: string, input: unknown, pins: TrialKeys): void {
  const keys = trialKeys.parse(pins);
  const signatures = trialSeal.parse(input);
  const spki = decode(keys.classical);
  const ed = createPublicKey({ key: spki, type: "spki", format: "der" });
  const message = receiptMessage(payload, keys);
  if (
    ed.asymmetricKeyType !== "ed25519" ||
    !ed.export({ type: "spki", format: "der" }).equals(spki) ||
    !verify(null, message, ed, decode(signatures.classical))
  )
    throw new Error("TRIAL_SEAL_INVALID");
  if ("macKey" in keys) {
    if (!("tag" in signatures)) throw new Error("TRIAL_SEAL_INVALID");
    const tag = decode(signatures.tag);
    const expected = receiptTag(keys.macKey, message);
    if (tag.length !== expected.length || !timingSafeEqual(tag, expected)) throw new Error("TRIAL_SEAL_INVALID");
    return;
  }
  const pq = mlDsa87PublicKey(decode(keys.pq));
  if (!("pq" in signatures) || pq === null || !verifyMlDsa87(message, pq, decode(signatures.pq)))
    throw new Error("TRIAL_SEAL_INVALID");
}
