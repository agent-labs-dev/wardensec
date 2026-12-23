import canonicalize from "canonicalize";
import type { OperatorsFile } from "../model/config.js";
import type { InstanceId } from "../model/primitives.js";

// The RFC 8785 form every signed body is hashed over: a WebAuthn challenge is sha256(canonical(body)), so the signer,
// the console and the scanner must produce the same bytes for the same value.
export function canonical(value: unknown): string {
  const text = canonicalize(value);
  if (text === undefined) throw new Error("value has no canonical JSON form");
  return text;
}

// What a signature over a signed body is checked against.
export interface SignatureContext {
  instanceId: InstanceId;
  // Who may sign, with which passkeys.
  operators: OperatorsFile;
  // console.signing_hostname: the signer's origin every signature is bound to. Never the console's own hostname: the
  // console must not be able to put a challenge in front of an authenticator. Absent = nothing verifies.
  rpId: string | undefined;
  now: Date;
}
