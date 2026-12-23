import { createHash, generateKeyPairSync, type KeyObject, sign } from "node:crypto";
import { gzipSync } from "node:zlib";
import type { DeliveredDigest, KeySource } from "../digest.js";
import { digestSigningString, parseDigest } from "../digest.js";

// A stand-in for CloudTrail's signing: a test RSA key under a made-up fingerprint, log files and an hourly digest chain
// signed the way AWS signs them, and a Lake sign file over gzip result files. Nothing here talks to AWS.

export const FINGERPRINT = "0123456789abcdef0123456789abcdef";
const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
export const PUBLIC: KeyObject = pair.publicKey;
export const keys: KeySource = (fp) => (fp === FINGERPRINT ? PUBLIC : null);
export const otherKey = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;

const BUCKET = "example-trail-bucket";
const sha = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");
const rsa = (text: string, key: KeyObject = pair.privateKey): string =>
  sign("sha256", Buffer.from(text, "utf8"), key).toString("hex");
const stamp = (iso: string): string => iso.replace(/[-:]/g, "").replace(/\.\d+/, "");

export interface SignedTrail {
  digests: DeliveredDigest[];
  logs: Map<string, Uint8Array>;
}

/**
 * One log file per account and Region holding its records, and an hourly digest chain per account and Region from
 * `from` to `to`; the first digest lists the log file, the later ones list none (CloudTrail still delivers them).
 */
export function signedTrail(
  records: readonly Record<string, unknown>[],
  accounts: readonly string[],
  regions: readonly string[],
  from: string,
  to: string,
): SignedTrail {
  const logs = new Map<string, Uint8Array>();
  const digests: DeliveredDigest[] = [];
  for (const account of accounts)
    for (const region of regions) {
      const mine = records.filter((r) => r.recipientAccountId === account && (r.awsRegion ?? region) === region);
      const key = `AWSLogs/${account}/CloudTrail/${region}/2026/10/30/${account}_CloudTrail_${region}_${stamp(from)}_x.json.gz`;
      const raw = Buffer.from(JSON.stringify({ Records: mine }), "utf8");
      logs.set(`${BUCKET}/${key}`, gzipSync(raw));
      let prev: { object: string; sha256: string; signature: string } | null = null;
      for (let t = Date.parse(from); t < Date.parse(to); t += 3_600_000) {
        const start = new Date(t).toISOString().replace(".000Z", "Z");
        const end = new Date(t + 3_600_000).toISOString().replace(".000Z", "Z");
        const object = `AWSLogs/${account}/CloudTrail-Digest/${region}/2026/10/30/${account}_CloudTrail-Digest_${region}_proof_${region}_${stamp(end)}.json.gz`;
        const body: Record<string, unknown> = {
          awsAccountId: account,
          digestStartTime: start,
          digestEndTime: end,
          digestS3Bucket: BUCKET,
          digestS3Object: object,
          digestPublicKeyFingerprint: FINGERPRINT,
          digestSignatureAlgorithm: "SHA256withRSA",
          previousDigestS3Bucket: prev === null ? null : BUCKET,
          previousDigestS3Object: prev === null ? null : prev.object.slice(BUCKET.length + 1),
          previousDigestHashValue: prev?.sha256 ?? null,
          previousDigestHashAlgorithm: prev === null ? null : "SHA-256",
          previousDigestSignature: prev?.signature ?? null,
          logFiles:
            prev === null ? [{ s3Bucket: BUCKET, s3Object: key, hashValue: sha(raw), hashAlgorithm: "SHA-256" }] : [],
        };
        const text: string = JSON.stringify(body);
        const signature = rsa(digestSigningString(parseDigest(text), sha(text)));
        digests.push({ bytes: gzipSync(Buffer.from(text, "utf8")), signature });
        prev = { object: `${BUCKET}/${object}`, sha256: sha(text), signature };
      }
    }
  return { digests, logs };
}

/** A Lake delivery: gzip CSV result files with a header, and the sign file CloudTrail writes over their hashes. */
export function signedLake(
  rows: readonly Record<string, unknown>[],
  key: KeyObject = pair.privateKey,
): { sign: Uint8Array; results: Map<string, Uint8Array> } {
  const cols = ["eventID", "eventTime", "eventSource", "eventName", "awsRegion", "recipientAccountId", "requestID"];
  const q = (v: unknown): string => `"${String(v ?? "").replaceAll('"', '""')}"`;
  const csv = [cols.join(","), ...rows.map((r) => cols.map((c) => q(r[c])).join(","))].join("\n");
  const gz = gzipSync(Buffer.from(csv, "utf8"));
  const results = new Map([["result_1.csv.gz", gz as Uint8Array]]);
  const hashes = [sha(gz)];
  const sf = {
    version: "1.0",
    region: "us-east-1",
    files: [{ fileHashValue: hashes[0], fileName: "result_1.csv.gz" }],
    hashAlgorithm: "SHA-256",
    signatureAlgorithm: "SHA256withRSA",
    queryCompleteTime: "2026-10-30T14:05:00Z",
    hashSignature: rsa(hashes.join(" "), key),
    publicKeyFingerprint: FINGERPRINT,
  };
  return { sign: Buffer.from(JSON.stringify(sf), "utf8"), results };
}
