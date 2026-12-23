import { createHash, type KeyObject, verify } from "node:crypto";
import { gunzipSync } from "node:zlib";
import { parseUnknown } from "../json/parse.js";
import { DIGEST_SIGNATURE_ALGS, dataSigningString, parseSignFile } from "./lake.js";

// AWS's own signatures over the run's record: CloudTrail digest files (log-file validation) and the sign file
// CloudTrail Lake writes beside saved query results. Both are SHA256withRSA under a CloudTrail public key the verifier
// fetches from AWS by fingerprint (ListPublicKeys); nothing here takes a key from the evidence it checks.

/** A CloudTrail public key by its fingerprint, from `cloudtrail list-public-keys`; null when AWS has none so named. */
export type KeySource = (fingerprint: string) => KeyObject | null;

export interface DigestLogFile {
  readonly s3Bucket: string;
  readonly s3Object: string;
  readonly hashValue: string;
}
export interface DigestFile {
  readonly awsAccountId: string;
  readonly digestStartTime: string;
  readonly digestEndTime: string;
  readonly digestS3Bucket: string;
  readonly digestS3Object: string;
  readonly digestPublicKeyFingerprint: string;
  readonly previousDigestS3Bucket: string | null;
  readonly previousDigestS3Object: string | null;
  readonly previousDigestHashValue: string | null;
  readonly previousDigestSignature: string | null;
  readonly logFiles: readonly DigestLogFile[];
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX = /^[0-9a-f]+$/;
const sha256Hex = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");

/** Gunzips a delivered file when it is gzip, else returns its bytes. */
export const inflate = (b: Uint8Array): Uint8Array => (b[0] === 0x1f && b[1] === 0x8b ? gunzipSync(b) : b);

/** A digest file, read strictly. */
export function parseDigest(text: string): DigestFile {
  const o = parseUnknown(text) as Record<string, unknown> | null;
  if (typeof o !== "object" || o === null) throw new Error("digest file is not an object");
  const s = (k: string): string => {
    const v = o[k];
    if (typeof v !== "string" || v === "") throw new Error(`digest file ${k} is missing`);
    return v;
  };
  const n = (k: string): string | null => (typeof o[k] === "string" && o[k] !== "" ? (o[k] as string) : null);
  if (!DIGEST_SIGNATURE_ALGS.some((alg) => alg === o.digestSignatureAlgorithm))
    throw new Error("digest file signature algorithm is not SHA256withRSA");
  if (!Array.isArray(o.logFiles)) throw new Error("digest file has no logFiles list");
  const logFiles = o.logFiles.map((f): DigestLogFile => {
    const e = (typeof f === "object" && f !== null ? f : {}) as Record<string, unknown>;
    if (e.hashAlgorithm !== "SHA-256" || typeof e.hashValue !== "string" || !HEX64.test(e.hashValue))
      throw new Error("digest file lists a log file with a bad hash");
    if (typeof e.s3Bucket !== "string" || typeof e.s3Object !== "string")
      throw new Error("digest file log entry has no path");
    return { s3Bucket: e.s3Bucket, s3Object: e.s3Object, hashValue: e.hashValue };
  });
  const prevHash = n("previousDigestHashValue");
  if (prevHash !== null && !HEX64.test(prevHash)) throw new Error("digest file previousDigestHashValue is bad");
  return {
    awsAccountId: s("awsAccountId"),
    digestStartTime: s("digestStartTime"),
    digestEndTime: s("digestEndTime"),
    digestS3Bucket: s("digestS3Bucket"),
    digestS3Object: s("digestS3Object"),
    digestPublicKeyFingerprint: s("digestPublicKeyFingerprint"),
    previousDigestS3Bucket: n("previousDigestS3Bucket"),
    previousDigestS3Object: n("previousDigestS3Object"),
    previousDigestHashValue: prevHash,
    previousDigestSignature: n("previousDigestSignature"),
    logFiles,
  };
}

/** The string CloudTrail signs for a digest file; a chain's first digest names its previous signature as "null". */
export function digestSigningString(d: DigestFile, contentSha256: string): string {
  return [
    d.digestEndTime,
    `${d.digestS3Bucket}/${d.digestS3Object}`,
    contentSha256,
    d.previousDigestSignature ?? "null",
  ].join("\n");
}

function rsaOk(text: string, signatureHex: string, key: KeyObject): boolean {
  if (!HEX.test(signatureHex) || signatureHex.length % 2 !== 0) return false;
  return verify("sha256", Buffer.from(text, "utf8"), key, Buffer.from(signatureHex, "hex"));
}

export interface DeliveredDigest {
  /** The digest file as delivered (gzip). */
  readonly bytes: Uint8Array;
  /** The S3 object's `x-amz-meta-signature`, hex. */
  readonly signature: string;
}

export interface Coverage {
  readonly from: string;
  readonly to: string;
  /** Every account and Region whose chain must cover the window. */
  readonly accounts: readonly string[];
  readonly regions: readonly string[];
}

export interface DigestCheck {
  readonly ok: boolean;
  readonly problems: string[];
  /** `bucket/key` of every log file a verified digest vouches for, with its uncompressed bytes. */
  readonly logs: ReadonlyMap<string, Uint8Array>;
  /** sha256 over the verified digests: the statement's `anchors.cloudtrail_digests_sha256`. */
  readonly digestsSha256: string;
}

/** The digest chain's identity: the object name without its end timestamp (account, Region and trail). */
const chainOf = (object: string): string => object.replace(/_\d{8}T\d{6}Z\.json\.gz$/, "");
const regionOf = (object: string): string | null => /CloudTrail-Digest\/([a-z0-9-]+)\//.exec(object)?.[1] ?? null;

/** A delivered digest's S3 path, content hash and signature, read without checking the signature. */
export function digestEntry(g: DeliveredDigest): { object: string; sha256: string; signature: string } {
  const raw = inflate(g.bytes);
  const d = parseDigest(Buffer.from(raw).toString("utf8"));
  return { object: `${d.digestS3Bucket}/${d.digestS3Object}`, sha256: sha256Hex(raw), signature: g.signature };
}

/** sha256 of the digests as a sorted list of `{object, sha256, signature}`: the same value whoever computes it. */
export function digestsSha256(list: readonly { object: string; sha256: string; signature: string }[]): string {
  const sorted = [...list].sort((a, b) => (a.object < b.object ? -1 : a.object > b.object ? 1 : 0));
  return sha256Hex(JSON.stringify(sorted.map((d) => [d.object, d.sha256, d.signature])));
}

/**
 * Every digest's signature verifies under AWS's key; each digest names its predecessor's hash and signature; each
 * account and Region in scope has an unbroken chain from the window's start to its end; every log file a digest lists
 * was delivered and hashes to its listed value, and no log file was delivered that no digest lists.
 */
export function checkDigests(
  digests: readonly DeliveredDigest[],
  logs: ReadonlyMap<string, Uint8Array>,
  keys: KeySource,
  cover: Coverage,
): DigestCheck {
  const problems: string[] = [];
  type Seen = { d: DigestFile; object: string; sha256: string; signature: string };
  const seen = new Map<string, Seen>();
  for (const g of digests) {
    let d: DigestFile;
    let raw: Uint8Array;
    try {
      raw = inflate(g.bytes);
      d = parseDigest(Buffer.from(raw).toString("utf8"));
    } catch (e) {
      problems.push(`a digest file cannot be read: ${(e as Error).message}`);
      continue;
    }
    const object = `${d.digestS3Bucket}/${d.digestS3Object}`;
    const sha256 = sha256Hex(raw);
    const key = keys(d.digestPublicKeyFingerprint);
    if (key === null) problems.push(`${object}: AWS has no public key ${d.digestPublicKeyFingerprint}`);
    else if (!rsaOk(digestSigningString(d, sha256), g.signature, key))
      problems.push(`${object}: the signature does not verify under AWS's key`);
    else if (seen.has(object)) problems.push(`${object} is delivered twice`);
    else seen.set(object, { d, object, sha256, signature: g.signature });
  }

  const chains = new Map<string, Seen[]>();
  for (const s of seen.values()) {
    const k = chainOf(s.d.digestS3Object);
    chains.set(k, [...(chains.get(k) ?? []), s]);
  }
  const covered = new Set<string>();
  for (const [k, list] of chains) {
    list.sort((a, b) => Date.parse(a.d.digestEndTime) - Date.parse(b.d.digestEndTime));
    for (let i = 1; i < list.length; i++) {
      const prev = list[i - 1] as Seen;
      const cur = (list[i] as Seen).d;
      if (
        `${cur.previousDigestS3Bucket}/${cur.previousDigestS3Object}` !== prev.object ||
        cur.previousDigestHashValue !== prev.sha256 ||
        cur.previousDigestSignature !== prev.signature
      )
        problems.push(`${k}: the digest ending ${cur.digestEndTime} does not follow the one before it`);
    }
    const first = list[0] as Seen;
    const last = list[list.length - 1] as Seen;
    if (
      Date.parse(first.d.digestStartTime) <= Date.parse(cover.from) &&
      Date.parse(last.d.digestEndTime) >= Date.parse(cover.to)
    )
      covered.add(`${first.d.awsAccountId}/${regionOf(first.d.digestS3Object)}`);
  }
  for (const a of cover.accounts)
    for (const r of cover.regions)
      if (!covered.has(`${a}/${r}`))
        problems.push(`no digest chain covers ${a} ${r} from ${cover.from} to ${cover.to}`);

  const verified = new Map<string, Uint8Array>();
  const listed = new Set<string>();
  for (const s of seen.values())
    for (const f of s.d.logFiles) {
      const p = `${f.s3Bucket}/${f.s3Object}`;
      listed.add(p);
      const body = logs.get(p);
      if (body === undefined) problems.push(`${p} is listed in a digest but was not delivered`);
      else {
        const raw = inflate(body);
        if (sha256Hex(raw) !== f.hashValue) problems.push(`${p} does not match its digest hash`);
        else verified.set(p, raw);
      }
    }
  for (const p of logs.keys()) if (!listed.has(p)) problems.push(`${p} is in no verified digest`);
  return {
    ok: problems.length === 0,
    problems,
    logs: verified,
    digestsSha256: digestsSha256(
      [...seen.values()].map(({ object, sha256, signature }) => ({ object, sha256, signature })),
    ),
  };
}

/** CloudTrail's RSA signature over a Lake sign file's hash list, under the key it names. */
export function checkSignFileSignature(signFile: Uint8Array, keys: KeySource): string | null {
  let sf: ReturnType<typeof parseSignFile>;
  try {
    sf = parseSignFile(Buffer.from(signFile).toString("utf8"));
  } catch (e) {
    return (e as Error).message;
  }
  const key = keys(sf.publicKeyFingerprint);
  if (key === null) return `AWS has no public key ${sf.publicKeyFingerprint}`;
  return rsaOk(dataSigningString(sf), sf.hashSignature, key)
    ? null
    : "the sign file's signature does not verify under AWS's key";
}

/** Every CloudTrail record in a verified log file (`{"Records": [...]}`). */
export function recordsOf(logFile: Uint8Array): unknown[] {
  const v = parseUnknown(Buffer.from(logFile).toString("utf8")) as { Records?: unknown };
  if (!Array.isArray(v.Records)) throw new Error("a log file has no Records list");
  return v.Records;
}
