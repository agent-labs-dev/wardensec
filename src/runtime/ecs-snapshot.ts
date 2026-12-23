import { createHash } from "node:crypto";
import type { S3Client } from "../awslite/s3.js";

// The complete genesis snapshot is larger than a CloudFormation parameter. The parameter carries only this
// content-addressed, version-bound reference; both the gate's later plans and the console start verify the bytes.
export const MAX_ECS_SNAPSHOT_BYTES = 1024 * 1024;
const FOUNDER_STOCK = "stock/ecs-founder/";
export const founderStockKey = (sha: string): string => `${FOUNDER_STOCK}${sha}`;

export function snapshotPin(raw: string, founder = false): { key: string; version: string; sha256: string } | null {
  let p: unknown;
  try {
    p = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof p !== "object" || p === null || Array.isArray(p)) return null;
  const v = p as Record<string, unknown>;
  if (
    Object.keys(v).length !== 3 ||
    typeof v.sha256 !== "string" ||
    !/^[0-9a-f]{64}$/.test(v.sha256) ||
    (v.key !== `gate/runtime/${v.sha256}` && !(founder && v.key === founderStockKey(v.sha256))) ||
    typeof v.version !== "string" ||
    v.version === "null" ||
    !/^[!-~]{1,1024}$/.test(v.version)
  )
    return null;
  return { key: v.key as string, version: v.version, sha256: v.sha256 };
}

export async function readEcsSnapshot(
  s3: Pick<S3Client, "getObject">,
  bucket: string,
  raw: string,
  founder = false,
): Promise<string> {
  const pin = snapshotPin(raw, founder);
  if (pin === null) throw new Error("the ECS snapshot reference is malformed");
  // The console already reads the write-once stock namespace. Prove the returned version, even there.
  const got = await s3.getObject(bucket, pin.key, {
    ...(pin.key.startsWith(FOUNDER_STOCK) ? {} : { versionId: pin.version }),
    maxBytes: founder ? 254 : MAX_ECS_SNAPSHOT_BYTES,
  });
  if (
    got.body.length > (founder ? 254 : MAX_ECS_SNAPSHOT_BYTES) ||
    got.versionId !== pin.version ||
    createHash("sha256").update(got.body).digest("hex") !== pin.sha256
  )
    throw new Error("the ECS snapshot reference does not match the object");
  return new TextDecoder("utf-8", { fatal: true }).decode(got.body);
}
