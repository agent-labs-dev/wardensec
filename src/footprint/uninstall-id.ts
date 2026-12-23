import { ulid } from "../model/ulid.js";

/** Stable across machines while preserving the console's existing chronological progress keys. */
export function decommissionRunId(record: { body_sha256: string; effective_at_ms: number | null }): string {
  if (record.effective_at_ms === null || !/^[0-9a-f]{64}$/.test(record.body_sha256))
    throw new Error("the signed removal has no effective time or body hash");
  return ulid(record.effective_at_ms, Buffer.from(record.body_sha256.slice(0, 20), "hex"));
}
