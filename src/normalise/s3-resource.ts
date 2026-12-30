import type { JsonValue } from "../model/index.js";
import type { KeyedHasher } from "./handles.js";

// An S3 ARN's shape, stored beside its keyed entry so a policy is evaluated as stored. The key text is never kept.
// The bucket is keyed as its record's stable id; the key is "bucket" (none), "all" (only `*`), "exact" or "pattern".
// A key inside one account's log folder also names that account.
export type S3KeyClass = "bucket" | "all" | "exact" | "pattern";

const S3_ARN = /^arn:[a-z0-9-]+:s3:::([^/]*)(?:\/([\s\S]*))?$/;
const PATTERN = /[*?]|\$\{/;
// The folder AWS log delivery writes under, `[prefix/]AWSLogs/<account id>/`, spelled out up to the account.
const LOG_FOLDER = /^((?:[^*?]*\/)?AWSLogs\/([0-9]{12})\/)/;

function logAccount(key: string | undefined): string | undefined {
  const m = LOG_FOLDER.exec(key ?? "");
  return m?.[1] === undefined || PATTERN.test(m[1]) ? undefined : m[2];
}

export function s3ResourceShape(v: string, entry: string, keyed: KeyedHasher): { [key: string]: JsonValue } | null {
  const m = S3_ARN.exec(v);
  const bucket = m?.[1];
  if (bucket === undefined || bucket === "" || PATTERN.test(bucket)) return null;
  const key = m?.[2];
  const cls: S3KeyClass =
    key === undefined ? "bucket" : /^\*+$/.test(key) ? "all" : PATTERN.test(key) ? "pattern" : "exact";
  const account = logAccount(key);
  return {
    s3_entry: entry,
    s3_bucket_h: keyed(bucket),
    s3_key: cls,
    ...(account === undefined ? {} : { s3_log_account: account }),
  };
}
