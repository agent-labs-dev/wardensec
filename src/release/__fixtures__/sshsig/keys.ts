import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";

// Deterministic Ed25519 test keys: the seed is a hash of a label, so a vector or a test root can be rebuilt exactly and
// no private key file is ever committed. Never a release or root key.
export function testKey(label: string): { raw: Buffer; signRaw: (data: Buffer) => Buffer } {
  const seed = createHash("sha256").update(`wardensec test key ${label}`).digest();
  const priv = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
  const jwk = createPublicKey(priv).export({ format: "jwk" }) as { x: string };
  return { raw: Buffer.from(jwk.x, "base64url"), signRaw: (data) => sign(null, data, priv) };
}
