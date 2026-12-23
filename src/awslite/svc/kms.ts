import { jsonClient } from "../json.js";
import { ProtocolInputError } from "../protocol.js";
import { blob, bool, list, opt, req, str, struct, time } from "../shape.js";
import { checkPattern, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// KMS (JSON 1.1): the reads the reader role's `Plane` statement allows (DescribeKey, GetKeyPolicy), the public half of
// a statement key (GetPublicKey; 3.4 `PublicKeyReadable`), and the two keyed operations the Witness and the cluster
// reader make: Sign, only ever over a SHA-256 digest with ECDSA_SHA_256 (the key policies allow nothing else), and
// GenerateMac with HMAC_SHA_256. The Proof attestor's one keyed call is Sign with the estate Proof key: pure Ed25519
// (ED25519_SHA_512) over the RAW message, the only form that key's policy allows (src/proof/estate-key.ts).

const TARGET = "TrentService";
const SERVICE = "kms";

// A key id, key ARN, alias name or alias ARN, as KMS takes them.
const KEY_ID =
  /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32}|alias\/[A-Za-z0-9/_-]{1,250}|arn:aws(-[a-z]+)*:kms:[a-z0-9-]{1,32}:\d{12}:(key\/(mrk-)?[0-9a-f-]{32,36}|alias\/[A-Za-z0-9/_-]{1,250}))$/;
const KEY_ARN =
  /^arn:aws(-[a-z]+)*:kms:[a-z0-9-]{1,32}:\d{12}:key\/(mrk-[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;
const BARE_ID = /^(mrk-[0-9a-f]{32}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/;
const POLICY_NAME = /^[\w]{1,128}$/;
const WORD = /^[A-Z0-9_]{1,64}$/;

// KMS's limit on a key policy is 32 KiB.
const MAX_POLICY = 32_768;
// A DER ECDSA P-256 signature is at most 72 bytes; at least 8 bytes of structure.
const MAX_SIGNATURE = 72;
const MAX_MESSAGE = 4096;

export const SIGNING_ALGORITHM = "ECDSA_SHA_256";
export const MAC_ALGORITHM = "HMAC_SHA_256";
export const ED25519_ALGORITHM = "ED25519_SHA_512";
const ED25519_SIGNATURE = 64;

export interface KeyMetadata {
  readonly keyId: string;
  readonly arn: string;
  readonly awsAccountId: string | null;
  readonly enabled: boolean;
  readonly keyState: string;
  readonly keyUsage: string;
  readonly keySpec: string | null;
  readonly keyManager: string | null;
  readonly origin: string | null;
  readonly multiRegion: boolean;
  readonly creationDate: Date | null;
  readonly deletionDate: Date | null;
  readonly description: string | null;
  readonly signingAlgorithms: readonly string[];
  readonly macAlgorithms: readonly string[];
}

export interface PublicKey {
  readonly keyId: string;
  // DER SubjectPublicKeyInfo.
  readonly publicKey: Buffer;
  readonly keySpec: string | null;
  readonly keyUsage: string | null;
  readonly signingAlgorithms: readonly string[];
}

export interface Signature {
  readonly keyId: string;
  // DER-encoded ECDSA signature over the digest.
  readonly signature: Buffer;
}

export interface Mac {
  readonly keyId: string;
  readonly mac: Buffer;
}

export interface KmsClient {
  describeKey(keyId: string): Promise<KeyMetadata>;
  getKeyPolicy(keyId: string): Promise<{ readonly policy: string; readonly policyName: string }>;
  getPublicKey(keyId: string): Promise<PublicKey>;
  // `digest` is the SHA-256 of the message: exactly 32 bytes.
  sign(keyId: string, digest: Uint8Array): Promise<Signature>;
  // Pure Ed25519 over `message` itself (1 to 4096 bytes); the signature is the raw 64 bytes.
  signEd25519(keyId: string, message: Uint8Array): Promise<Signature>;
  generateMac(keyId: string, message: Uint8Array): Promise<Mac>;
}

const Word = str({ pattern: WORD });
const Algorithms = opt(list(Word, { maxItems: 16 }));

const METADATA = struct({
  KeyId: req(str({ pattern: BARE_ID })),
  Arn: req(str({ pattern: KEY_ARN })),
  AWSAccountId: opt(str({ pattern: /^\d{12}$/ })),
  Enabled: req(bool()),
  KeyState: req(str({ pattern: /^[A-Za-z]{1,32}$/ })),
  KeyUsage: req(Word),
  KeySpec: opt(Word),
  KeyManager: opt(Word),
  Origin: opt(Word),
  MultiRegion: opt(bool()),
  CreationDate: opt(time()),
  DeletionDate: opt(time()),
  Description: opt(str({ maxLength: 8192 })),
  SigningAlgorithms: Algorithms,
  MacAlgorithms: Algorithms,
});

function bytes(v: Uint8Array, min: number, max: number, what: string): Buffer {
  if (!(v instanceof Uint8Array)) throw new ProtocolInputError(`${what} is not bytes`);
  if (v.byteLength < min || v.byteLength > max) throw new ProtocolInputError(`${what} is the wrong size`);
  return Buffer.from(v.buffer, v.byteOffset, v.byteLength);
}

export function kmsClient(opts: ServiceOptions): KmsClient {
  const client = jsonClient({ ...clientOptions("kms", opts), version: "1.1", targetPrefix: TARGET });
  const key = (v: string): string => checkPattern(v, KEY_ID, "key id");

  return {
    async describeKey(keyId) {
      const r = await client.call("DescribeKey", { KeyId: key(keyId) }, struct({ KeyMetadata: req(METADATA) }));
      const m = r.value.KeyMetadata;
      // The id and the ARN must name one key.
      if (!m.Arn.endsWith(`:key/${m.KeyId}`)) throw malformedAnswer(SERVICE, "DescribeKey", r);
      return {
        keyId: m.KeyId,
        arn: m.Arn,
        awsAccountId: m.AWSAccountId,
        enabled: m.Enabled,
        keyState: m.KeyState,
        keyUsage: m.KeyUsage,
        keySpec: m.KeySpec,
        keyManager: m.KeyManager,
        origin: m.Origin,
        multiRegion: m.MultiRegion ?? false,
        creationDate: m.CreationDate,
        deletionDate: m.DeletionDate,
        description: m.Description,
        signingAlgorithms: [...(m.SigningAlgorithms ?? [])],
        macAlgorithms: [...(m.MacAlgorithms ?? [])],
      };
    },

    async getKeyPolicy(keyId) {
      const r = await client.call(
        "GetKeyPolicy",
        { KeyId: key(keyId), PolicyName: "default" },
        struct({ Policy: req(str({ maxLength: MAX_POLICY })), PolicyName: opt(str({ pattern: POLICY_NAME })) }),
      );
      return { policy: r.value.Policy, policyName: r.value.PolicyName ?? "default" };
    },

    async getPublicKey(keyId) {
      const r = await client.call(
        "GetPublicKey",
        { KeyId: key(keyId) },
        struct({
          KeyId: req(str({ pattern: KEY_ARN })),
          PublicKey: req(blob({ maxBytes: 8192 })),
          KeySpec: opt(Word),
          KeyUsage: opt(Word),
          SigningAlgorithms: Algorithms,
        }),
      );
      if (r.value.PublicKey.length === 0) throw malformedAnswer(SERVICE, "GetPublicKey", r);
      return {
        keyId: r.value.KeyId,
        publicKey: r.value.PublicKey,
        keySpec: r.value.KeySpec,
        keyUsage: r.value.KeyUsage,
        signingAlgorithms: [...(r.value.SigningAlgorithms ?? [])],
      };
    },

    async sign(keyId, digest) {
      const r = await client.call(
        "Sign",
        {
          KeyId: key(keyId),
          Message: bytes(digest, 32, 32, "digest"),
          // In the order the SDK sends them, so the bytes equal its bytes.
          SigningAlgorithm: SIGNING_ALGORITHM,
          MessageType: "DIGEST",
        },
        struct({
          KeyId: req(str({ pattern: KEY_ARN })),
          Signature: req(blob({ maxBytes: MAX_SIGNATURE })),
          SigningAlgorithm: req(Word),
        }),
      );
      const v = r.value;
      if (v.SigningAlgorithm !== SIGNING_ALGORITHM || v.Signature.length < 8 || v.Signature[0] !== 0x30) {
        throw malformedAnswer(SERVICE, "Sign", r);
      }
      return { keyId: v.KeyId, signature: v.Signature };
    },

    async signEd25519(keyId, message) {
      const r = await client.call(
        "Sign",
        {
          KeyId: key(keyId),
          Message: bytes(message, 1, MAX_MESSAGE, "message"),
          // In the order the SDK sends them, so the bytes equal its bytes.
          SigningAlgorithm: ED25519_ALGORITHM,
          MessageType: "RAW",
        },
        struct({
          KeyId: req(str({ pattern: KEY_ARN })),
          Signature: req(blob({ maxBytes: ED25519_SIGNATURE })),
          SigningAlgorithm: req(Word),
        }),
      );
      const v = r.value;
      if (v.SigningAlgorithm !== ED25519_ALGORITHM || v.Signature.length !== ED25519_SIGNATURE) {
        throw malformedAnswer(SERVICE, "Sign", r);
      }
      return { keyId: v.KeyId, signature: v.Signature };
    },

    async generateMac(keyId, message) {
      const r = await client.call(
        "GenerateMac",
        { Message: bytes(message, 1, MAX_MESSAGE, "message"), KeyId: key(keyId), MacAlgorithm: MAC_ALGORITHM },
        struct({
          Mac: req(blob({ maxBytes: 64 })),
          MacAlgorithm: req(Word),
          KeyId: req(str({ pattern: KEY_ARN })),
        }),
      );
      const v = r.value;
      if (v.MacAlgorithm !== MAC_ALGORITHM || v.Mac.length !== 32) throw malformedAnswer(SERVICE, "GenerateMac", r);
      return { keyId: v.KeyId, mac: v.Mac };
    },
  };
}

// The key ARN pattern, for callers that pin a key by ARN.
export const KMS_KEY_ARN = KEY_ARN;
