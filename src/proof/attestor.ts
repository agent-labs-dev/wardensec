import { createHash, createPublicKey, verify } from "node:crypto";
import { ProofAnchorError } from "./anchor-names.js";
import { canonicalQuery, checkCanonicalQuery, checkResultFiles, type QueryScope } from "./lake.js";
import type { Envelope } from "./statement.js";
import { companionKey, companionValid, scalarBelowOrder, weakPoint } from "./verify.js";

// The attestor: the one function that signs with the estate Proof key, and the one that runs the AWS anchor query.
// It reaches AWS only through the ports it is handed, so the same code runs in the signing function and in tests. A
// signature is checked against the key's own public half before it is returned, so a wrong key or a garbled answer
// never leaves the attestor; a query is accepted only when AWS reports running the canonical one, byte for byte, and
// every saved result file matches the hash in CloudTrail's sign file.

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
/** KMS signs at most 4096 bytes of RAW message. */
export const MAX_SIGNED_MESSAGE = 4096;

const sha256Hex = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");

/** The estate Proof key in KMS, as the attestor uses it: pure Ed25519 over the message, and the key's public half. */
export interface EstateKeyPort {
  sign(message: Uint8Array): Promise<Uint8Array>;
  /** DER SubjectPublicKeyInfo, as KMS GetPublicKey returns it. */
  publicKey(): Promise<Uint8Array>;
}

/**
 * The raw 32-byte key of an Ed25519 SubjectPublicKeyInfo, or a refusal. A key of small order (or a non-canonical
 * encoding) is refused here, as every verifier refuses it: a statement under it could verify for any message.
 */
export function rawEd25519(spki: Uint8Array): Uint8Array {
  const b = Buffer.from(spki);
  if (
    b.length !== ED25519_SPKI_PREFIX.length + 32 ||
    !b.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)
  ) {
    throw new ProofAnchorError("the environment key is not an Ed25519 key");
  }
  const raw = Uint8Array.from(b.subarray(ED25519_SPKI_PREFIX.length));
  if (weakPoint(raw)) throw new ProofAnchorError("the environment key is a small-order or non-canonical Ed25519 point");
  return raw;
}

export async function signCompanion(
  message: Uint8Array,
  der: Buffer,
  port: EstateKeyPort,
): Promise<NonNullable<Envelope["companion"]>> {
  const key = companionKey(der);
  if (!key || message.length === 0 || message.length > MAX_SIGNED_MESSAGE)
    throw new ProofAnchorError("Invalid companion key or message");
  const signature = Buffer.from(await port.sign(message));
  if (!companionValid(message, key, signature)) throw new ProofAnchorError("Invalid companion signature");
  return { algorithm: "ml-dsa-87", spki: der.toString("base64url"), signature: signature.toString("base64url") };
}

export interface EstateSignature {
  readonly signature: Uint8Array;
  /** sha256 of the raw public key: the fingerprint the domain record and the statement name. */
  readonly keySha256: string;
}

export async function signWithEstateKey(message: Uint8Array, key: EstateKeyPort): Promise<EstateSignature> {
  if (message.length === 0 || message.length > MAX_SIGNED_MESSAGE) {
    throw new ProofAnchorError(`a signed message is 1 to ${MAX_SIGNED_MESSAGE} bytes`);
  }
  const spki = await key.publicKey();
  const raw = rawEd25519(spki);
  const signature = await key.sign(message);
  const pub = createPublicKey({ key: Buffer.from(spki), format: "der", type: "spki" });
  if (signature.length !== 64 || !verify(null, message, pub, signature)) {
    throw new ProofAnchorError("the environment key's signature does not verify under its own public key");
  }
  // The verifiers refuse a signature whose R is a weak point or whose S is not reduced; so does the attestor.
  const sig = Buffer.from(signature);
  if (weakPoint(sig.subarray(0, 32)) || !scalarBelowOrder(sig.subarray(32))) {
    throw new ProofAnchorError("the environment key's signature is not in the one form every verifier accepts");
  }
  return { signature: Uint8Array.from(signature), keySha256: sha256Hex(raw) };
}

/**
 * The boundary as IAM holds it equals the one the order was signed over: compared at run start and again at run end,
 * over the exact document text, so a change between the two reads is caught whatever it was.
 */
export function boundaryUnchanged(document: string, orderSha256: string): boolean {
  return sha256Hex(Buffer.from(document, "utf8")) === orderSha256;
}

// ---- the anchor query ----

export interface QueryState {
  readonly status: string;
  readonly queryString: string;
  readonly deliveryStatus: string | null;
}

/** CloudTrail Lake and the delivery bucket, as the anchor query needs them. */
export interface LakePort {
  startQuery(sql: string, deliveryS3Uri: string): Promise<string>;
  describeQuery(queryId: string): Promise<QueryState>;
  /** The saved results of one query: the sign file's bytes and every result file delivered beside it. */
  delivered(queryId: string): Promise<{ readonly sign: Uint8Array; readonly results: ReadonlyMap<string, Uint8Array> }>;
  wait(ms: number): Promise<void>;
}

export interface AnchorResult {
  readonly queryId: string;
  readonly signFileSha256: string;
  /** The string CloudTrail signed: the deep verifier checks the RSA signature over it. */
  readonly signingString: string;
  readonly resultSha256: Readonly<Record<string, string>>;
}

const DONE = new Set(["FINISHED", "FAILED", "CANCELLED", "TIMED_OUT"]);

export async function runAnchorQuery(
  lake: LakePort,
  scope: QueryScope,
  deliveryS3Uri: string,
  opts: { readonly pollMs?: number; readonly maxPolls?: number } = {},
): Promise<AnchorResult> {
  if (!/^s3:\/\/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9](\/[A-Za-z0-9!_.*'()/-]*)?$/.test(deliveryS3Uri)) {
    throw new ProofAnchorError("the delivery location is not an S3 URI");
  }
  const sql = canonicalQuery(scope);
  const queryId = await lake.startQuery(sql, deliveryS3Uri);
  const pollMs = opts.pollMs ?? 5_000;
  const maxPolls = opts.maxPolls ?? 360;
  let state: QueryState | null = null;
  for (let i = 0; i < maxPolls; i++) {
    state = await lake.describeQuery(queryId);
    if (DONE.has(state.status)) break;
    await lake.wait(pollMs);
  }
  if (state === null || !DONE.has(state.status)) throw new ProofAnchorError(`query ${queryId} did not finish`);
  if (state.status !== "FINISHED") throw new ProofAnchorError(`query ${queryId} ended ${state.status}`);
  const same = checkCanonicalQuery(state.queryString, scope);
  if (!same.ok) throw new ProofAnchorError(`query ${queryId}: ${same.reason}`);
  if (state.deliveryStatus !== "SUCCESS") throw new ProofAnchorError(`query ${queryId} results were not delivered`);
  const { sign, results } = await lake.delivered(queryId);
  const files = checkResultFiles(sign, results);
  if (!files.ok) throw new ProofAnchorError(`query ${queryId}: ${files.reason}`);
  const resultSha256: Record<string, string> = {};
  for (const [name, body] of [...results].sort((a, b) => (a[0] < b[0] ? -1 : 1))) resultSha256[name] = sha256Hex(body);
  return { queryId, signFileSha256: files.signFileSha256, signingString: files.signingString, resultSha256 };
}
