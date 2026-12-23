import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  type KeyObject,
  randomBytes,
  randomFillSync,
  sign,
} from "node:crypto";
import {
  eraseTrialKeys,
  receiptMessage,
  receiptTag,
  requireTrialSeal,
  type TrialKeys,
  type TrialSeal,
} from "./seal.js";

export interface TrialSigner {
  readonly keys: TrialKeys;
  seal(payload: string): TrialSeal;
}

export interface TrialSignerOptions {
  readonly nodeVersion?: string;
  readonly signPq?: (message: Uint8Array, key: KeyObject) => Buffer;
  readonly verifySeal?: typeof requireTrialSeal;
}

// Node 22 with OpenSSL 3.5 can import and verify ML-DSA but its signing
// provider may refuse it. Only that capability failure on Node 22 permits
// a per-look MAC. Newer signing runtimes must pass native preflight.
function signingKey(
  nodeVersion: string,
  signPq: (message: Uint8Array, key: KeyObject) => Buffer,
): KeyObject | undefined {
  const seed = Buffer.alloc(54);
  try {
    seed.write("3034020100300b060960864801650304031304228020", "hex");
    randomFillSync(seed, 22);
    const key = createPrivateKey({ key: seed, type: "pkcs8", format: "der" });
    try {
      signPq(Buffer.from("wardensec/trial/provider/v1"), key);
    } catch (error) {
      if (
        nodeVersion.startsWith("22.") &&
        error instanceof Error &&
        "code" in error &&
        error.code === "ERR_OSSL_EVP_PROVIDER_SIGNATURE_NOT_SUPPORTED"
      )
        return undefined;
      throw error;
    }
    return key;
  } finally {
    seed.fill(0);
  }
}

export function trialSigner(options: TrialSignerOptions = {}): TrialSigner {
  const nodeVersion = options.nodeVersion ?? process.versions.node;
  const signPq = options.signPq ?? ((message, key) => sign(null, message, key));
  const verifySeal = options.verifySeal ?? requireTrialSeal;
  const ed = generateKeyPairSync("ed25519");
  const classical = ed.publicKey.export({ format: "der", type: "spki" }).toString("base64");
  const pq = signingKey(nodeVersion, signPq);
  const keys: TrialKeys = pq
    ? { classical, pq: createPublicKey(pq).export({ format: "der", type: "spki" }).toString("base64") }
    : { classical, macKey: randomBytes(32) };
  const seal = (payload: string): TrialSeal => {
    const message = receiptMessage(payload, keys);
    const signature = sign(null, message, ed.privateKey).toString("base64");
    if ("macKey" in keys) return { classical: signature, tag: receiptTag(keys.macKey, message).toString("base64") };
    if (!pq) throw new Error("TRIAL_SEAL_KEY");
    return { classical: signature, pq: signPq(message, pq).toString("base64") };
  };
  try {
    verifySeal("preflight", seal("preflight"), keys);
    return { keys, seal };
  } catch (error) {
    eraseTrialKeys(keys);
    throw error;
  }
}
