import type { JsonValue } from "../model/index.js";
import type { KeyedHasher } from "./handles.js";

// An S3 ARN's shape, stored beside its keyed entry so a policy is evaluated as stored. The key text is never kept.
// The bucket is keyed as its record's stable id; the key is "bucket" (none), "all" (only `*`), "exact" or "pattern".
export type S3KeyClass = "bucket" | "all" | "exact" | "pattern";

const S3_ARN = /^arn:[a-z0-9-]+:s3:::([^/]*)(?:\/([\s\S]*))?$/;
const PATTERN = /[*?]|\$\{/;

export function s3ResourceShape(v: string, entry: string, keyed: KeyedHasher): { [key: string]: JsonValue } | null {
  const m = S3_ARN.exec(v);
  const bucket = m?.[1];
  if (bucket === undefined || bucket === "" || PATTERN.test(bucket)) return null;
  const key = m?.[2];
  const cls: S3KeyClass =
    key === undefined ? "bucket" : /^\*+$/.test(key) ? "all" : PATTERN.test(key) ? "pattern" : "exact";
  return { s3_entry: entry, s3_bucket_h: keyed(bucket), s3_key: cls };
}
