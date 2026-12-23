import { isPinnedS3Version, releaseObjectKey } from "../../install/contract.js";
import { type FileLine, fileMatches } from "../../release/files.js";
import type { GateCode } from "../api.js";

// The gate's copies. For a bucket-delivered template or a function's zip,
// the gate makes ONE GetObject of the release bucket's content-addressed key `sha256/<hex>`, hashes those bytes and
// requires them equal to the release's `file` line. It then writes those same bytes to its own prefix,
// `gate/<plan_sha256 first 16 hex>/<file>`, with `IfNoneMatch: "*"` and `ChecksumSHA256`, and names that key with the
// version id its own `PutObject` returned, in `TemplateURL` or in a function's `Code`. No installer write can race an
// object only the gate may write, and the version id never comes from a second read: a key that already exists is
// refused (GATE_PLAN_STALE), not read back.
//
// SSE-C or a class other than STANDARD is GATE_OBJECT_ENCRYPTED: CloudFormation or Lambda may not read it.
// The store is the gate's S3 port; nothing here reads a clock.

export interface StockedObject {
  readonly bytes: Uint8Array;
  /** `SSECustomerAlgorithm` from the GetObject response, null when absent. */
  readonly sseCustomerAlgorithm: string | null;
  /** `StorageClass` from the GetObject response, null when absent (STANDARD). */
  readonly storageClass: string | null;
}

export interface CopyStore {
  /** One GetObject of a release-bucket key; null when there is no such object. Throws when it cannot read. */
  get(key: string): Promise<StockedObject | null>;
  /**
   * One PutObject with `IfNoneMatch: "*"` and `ChecksumSHA256` (base64): `put` with the version id S3 returned, or
   * `exists` on a 412.
   */
  putOnce(
    key: string,
    bytes: Uint8Array,
    checksumSha256: string,
  ): Promise<{ readonly status: "put"; readonly versionId: string } | { readonly status: "exists" }>;
}

export interface GateCopy {
  readonly key: string;
  /** The version id from the gate's own put. */
  readonly version_id: string;
  readonly sha256: string;
}

export type CopyResult =
  | { readonly ok: true; readonly copy: GateCopy; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly code: GateCode; readonly detail: string };

const HEX64 = /^[0-9a-f]{64}$/;
/** A release file's name: one path segment of the release's own grammar. */
const FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** The gate's own key for a plan's copy of a release file. Throws on a name outside the grammar. */
export function copyKey(planSha256: string, file: string): string {
  if (!HEX64.test(planSha256)) throw new Error("copyKey: the plan hash is not 64 hex");
  if (!FILE_NAME.test(file) || file.includes("..")) throw new Error("copyKey: not a release file name");
  return `gate/${planSha256.slice(0, 16)}/${file}`;
}

const fail = (code: GateCode, detail: string): CopyResult => ({ ok: false, code, detail });

/** Copy one release file for a plan: one read, a hash, one write-once put, the version from that put. */
export async function copyForPlan(store: CopyStore, planSha256: string, line: FileLine): Promise<CopyResult> {
  if (!HEX64.test(planSha256)) return fail("GATE_REQUEST_INVALID", "the plan hash is not 64 hex");
  if (!FILE_NAME.test(line.name) || line.name.includes("..") || !HEX64.test(line.sha256)) {
    return fail("GATE_RELEASE_UNSIGNED", "the file line is not one the install service copies");
  }
  const got = await store.get(releaseObjectKey(line.sha256));
  if (got === null) return fail("GATE_RELEASE_UNSIGNED", `${line.name}: sha256/${line.sha256} is not loaded`);
  if (got.sseCustomerAlgorithm !== null || (got.storageClass !== null && got.storageClass !== "STANDARD")) {
    return fail("GATE_OBJECT_ENCRYPTED", `${line.name}: the loaded object is SSE-C or not in STANDARD storage`);
  }
  return copyVerifiedTemplate(store, planSha256, line, got.bytes);
}

/** A template already obtained from a verified container, copied under the usual plan nonce. */
export async function copyVerifiedTemplate(
  store: Pick<CopyStore, "putOnce">,
  planSha256: string,
  line: FileLine,
  bytes: Uint8Array,
): Promise<CopyResult> {
  const key = copyKey(planSha256, line.name);
  if (!fileMatches(line.name, bytes, line))
    return fail("GATE_RELEASE_UNSIGNED", `${line.name}: sha256/${line.sha256} does not hash to its file line`);
  const checksum = Buffer.from(line.sha256, "hex").toString("base64");
  const put = await store.putOnce(key, bytes, checksum);
  if (put.status === "exists") return fail("GATE_PLAN_STALE", `${key} already exists; plan again`);
  if (!isPinnedS3Version(put.versionId)) {
    return fail("GATE_CHANGE_SET_FAILED", `${key}: the put returned no version id to pin`);
  }
  return { ok: true, copy: Object.freeze({ key, version_id: put.versionId, sha256: line.sha256 }), bytes };
}

/** `TemplateURL` for the gate's copy, pinned to the version its own put returned. */
export function templateUrl(bucket: string, region: string, copy: GateCopy): string {
  const suffix = region.startsWith("cn-") ? "amazonaws.com.cn" : "amazonaws.com";
  return `https://${bucket}.s3.${region}.${suffix}/${copy.key}?versionId=${encodeURIComponent(copy.version_id)}`;
}

/** A function's `Code` naming the gate's copy and the version its own put returned. */
export function lambdaCode(
  bucket: string,
  copy: GateCopy,
): { readonly S3Bucket: string; readonly S3Key: string; readonly S3ObjectVersion: string } {
  return { S3Bucket: bucket, S3Key: copy.key, S3ObjectVersion: copy.version_id };
}
