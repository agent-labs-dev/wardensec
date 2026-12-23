import {
  armour,
  ED25519,
  encodeSshsig,
  keyId,
  publicKeyBlob,
  SK_ED25519,
  type SshKeyType,
  signatureBlob,
  signedData,
  skSignedData,
} from "../../sshsig.js";
import { testKey } from "./keys.js";

// A signing test key for the release suites: a deterministic Ed25519 key wearing either key type, which signs an
// armoured SSHSIG exactly as ssh-keygen (software) or a security key (sk) would. Never a release or root key.
export type TestSigner = {
  kid: string;
  type: SshKeyType;
  blob: Buffer;
  /** `<type> <base64 blob>`, as a root's key line carries it. */
  line: string;
  sign(message: Uint8Array, namespace: string, opts?: { flags?: number; counter?: number }): string;
};

export function signer(
  label: string,
  type: SshKeyType = SK_ED25519,
  application = "ssh:wardensec-release",
): TestSigner {
  const k = testKey(label);
  const blob = publicKeyBlob(type, k.raw, application);
  return {
    kid: keyId(k.raw),
    type,
    blob,
    line: `${type} ${blob.toString("base64")}`,
    sign(message, namespace, opts = {}) {
      const data = signedData(message, namespace);
      if (type === ED25519) {
        return armour(encodeSshsig({ keyBlob: blob, namespace, sigBlob: signatureBlob(ED25519, k.signRaw(data)) }));
      }
      const flags = opts.flags ?? 0x05;
      const counter = opts.counter ?? 1;
      const raw = k.signRaw(skSignedData(application, flags, counter, data));
      return armour(
        encodeSshsig({ keyBlob: blob, namespace, sigBlob: signatureBlob(SK_ED25519, raw, flags, counter) }),
      );
    },
  };
}
