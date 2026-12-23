import * as nodeCrypto from "node:crypto";

// The kernel's crypto and buffer references.
//
// Code that runs in the same process as the kernel can replace what the kernel would otherwise call. A package can
// assign a new verify to node:crypto's CommonJS exports and call syncBuiltinESMExports, and every live ES module
// binding of node:crypto moves with it. It can also replace Buffer.from, the TextEncoder global, or a method on a
// shared prototype. A verify that always says yes would make every forged record look signed.
//
// So this file reads each reference once, when it first evaluates, and keeps the values. Nothing here reads a live
// binding or a global again after that. Every entry module imports this file first (tools/entry-order.test.ts), so
// it evaluates before any third-party module can run. The kernel takes crypto, Buffer, X509Certificate, TextEncoder
// and TextDecoder from here and from nowhere else (src/authority/kernel/purity.test.ts).
//
// This file imports node:crypto and nothing else, so its own evaluation can run no third-party code.
//
// What it does not cover: methods on objects the captured functions return. A KeyObject or an X509Certificate
// instance still finds its methods on a shared prototype at call time. The helpers below capture the methods they
// call themselves. A later kernel file that calls an instance method captures that method here,
// beside the others. The decoder is not one of the six design references, so it is captured for the helper only.

export type { KeyObject } from "node:crypto";

// Read once. `nodeCrypto.verify` is a live binding; the const holds the value it had now.
const verify = nodeCrypto.verify;
const createHash = nodeCrypto.createHash;
const createPublicKey = nodeCrypto.createPublicKey;
const X509Certificate = nodeCrypto.X509Certificate;
const NodeBuffer = Buffer;
const NodeTextEncoder = TextEncoder;
const NodeTextDecoder = TextDecoder;

// Function.prototype.call, apply and bind can be replaced later too, so the helpers call through Reflect.apply as it
// is now. Binding Buffer.from here uses bind before anything else could have replaced it.
const apply = Reflect.apply;
const bufferFrom: typeof Buffer.from = NodeBuffer.from.bind(NodeBuffer);
const bufferSubarray = NodeBuffer.prototype.subarray;
const bufferEquals = NodeBuffer.prototype.equals;

// Capture the native public-key export method even on runtimes without ML-DSA. The encoded Ed25519
// base point supplies a public object for this lookup only. No issuer or fixture keys enter here.
const exportPublicKey = (() => {
  try {
    const basePoint = NodeBuffer.alloc(32, 0x66);
    basePoint[0] = 0x58;
    return createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: basePoint.toString("base64url") },
      format: "jwk",
    }).export;
  } catch {
    return null;
  }
})();

// The methods a hash and an encoder find on their prototypes, read once.
const hashPrototype: { update: unknown; digest: unknown } = Object.getPrototypeOf(createHash("sha256"));
const hashUpdate = hashPrototype.update as (this: nodeCrypto.Hash, data: Uint8Array) => nodeCrypto.Hash;
const hashDigest = hashPrototype.digest as (this: nodeCrypto.Hash) => Uint8Array;
const encoder = new NodeTextEncoder();
const encode = NodeTextEncoder.prototype.encode;
// fatal: bytes that are not UTF-8 throw. ignoreBOM: a byte order mark is kept, so strict JSON can refuse it.
const strictDecoder = new NodeTextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const decode = NodeTextDecoder.prototype.decode as (
  this: InstanceType<typeof NodeTextDecoder>,
  input: Uint8Array,
) => string;

export interface Intrinsics {
  readonly verify: typeof nodeCrypto.verify;
  readonly createHash: typeof nodeCrypto.createHash;
  readonly createPublicKey: typeof nodeCrypto.createPublicKey;
  readonly X509Certificate: typeof nodeCrypto.X509Certificate;
  readonly bufferFrom: typeof Buffer.from;
  readonly TextEncoder: typeof TextEncoder;
}

// The six references the design names, frozen so no member can be replaced, added or removed.
export const INTRINSICS: Intrinsics = Object.freeze({
  verify,
  createHash,
  createPublicKey,
  X509Certificate,
  bufferFrom,
  TextEncoder: NodeTextEncoder,
});

const ML_DSA_87_SPKI_PREFIX = bufferFrom("30820a32300b060960864801650304031303820a2100", "hex");
export const ML_DSA_87_SIGNATURE_BYTES = 4627;

/** Null for a malformed SPKI. A canonical SPKI can still lack a usable key on this runtime. */
export function readMlDsa87Spki(der: Uint8Array): { readonly key: nodeCrypto.KeyObject | null } | null {
  if (der.length !== ML_DSA_87_SPKI_PREFIX.length + 2592) return null;
  const bytes = bufferFrom(der);
  const prefix = apply(bufferSubarray, bytes, [0, ML_DSA_87_SPKI_PREFIX.length]);
  if (!apply(bufferEquals, prefix, [ML_DSA_87_SPKI_PREFIX])) return null;
  if (exportPublicKey === null) return { key: null };
  let key: nodeCrypto.KeyObject;
  try {
    key = createPublicKey({ key: bytes, format: "der", type: "spki" });
  } catch {
    return { key: null };
  }
  try {
    const canonical = apply(exportPublicKey, key, [{ format: "der", type: "spki" }]);
    return apply(bufferEquals, canonical, [bytes]) ? { key } : null;
  } catch {
    return null;
  }
}

export function mlDsa87PublicKey(der: Uint8Array): nodeCrypto.KeyObject | null {
  return readMlDsa87Spki(der)?.key ?? null;
}

export function verifyMlDsa87(message: Uint8Array, key: nodeCrypto.KeyObject, signature: Uint8Array): boolean {
  if (signature.length !== ML_DSA_87_SIGNATURE_BYTES) return false;
  try {
    return verify(null, message, key, signature);
  } catch {
    return false;
  }
}

// SHA-256 of the bytes, through the captured hash and its captured methods.
export function sha256(data: Uint8Array): Uint8Array {
  const hash = createHash("sha256");
  apply(hashUpdate, hash, [data]);
  return apply(hashDigest, hash, []);
}

// The UTF-8 bytes of a string, through the captured encoder. A lone surrogate becomes U+FFFD, as TextEncoder does;
// the kernel refuses lone surrogates before it ever hashes text (canon.ts).
export function utf8(text: string): Uint8Array {
  return apply(encode, encoder, [text]);
}

// The text of UTF-8 bytes, through the captured decoder. Bytes that are not well-formed UTF-8 (overlong forms,
// surrogates, truncated sequences) throw a TypeError. A leading byte order mark is kept as U+FEFF, never stripped,
// so the strict JSON reader refuses it. Envelopes (record.ts) and WDL1 payloads (license.ts) both decode this way.
export function utf8Strict(bytes: Uint8Array): string {
  return apply(decode, strictDecoder, [bytes]);
}
