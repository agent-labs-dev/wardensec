import { GetObjectCommand, ListObjectsV2Command, type S3Client } from "@aws-sdk/client-s3";
import { readOnlyDefendS3 } from "../cli/defend-store.js";
import { RecordError, type RecordInput, type RecordsSource } from "./record.js";

// The record's read ports over S3 (record.ts buildProofRecord): the proof records bucket read by GET and LIST, and the
// state bucket's client with the read-only Defend port `warden defend undo` uses over it. The record itself
// reaches no network code; this adapter is the one place its reads become S3 calls, and it sends only GetObject and
// ListObjectsV2 here (ListObjectVersions through the Defend port).

/** The proof records bucket by GET and LIST, every page, refusing an object over its bound. */
export function s3RecordsSource(s3: S3Client, bucket: string): RecordsSource {
  return {
    async keys(prefix) {
      const out: string[] = [];
      let token: string | undefined;
      for (let page = 0; page < 1000; page++) {
        const r = await s3.send(new ListObjectsV2Command({ Bucket: bucket, Prefix: prefix, ContinuationToken: token }));
        for (const o of r.Contents ?? []) if (o.Key !== undefined) out.push(o.Key);
        if (r.IsTruncated !== true) return out.sort();
        token = r.NextContinuationToken;
        if (token === undefined) throw new RecordError(`the listing of ${prefix} stopped without a token`);
      }
      throw new RecordError(`the listing of ${prefix} passed its page bound`);
    },
    async text(key, max) {
      let body: Uint8Array;
      try {
        const r = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
        if (r.ContentLength !== undefined && r.ContentLength > max)
          throw new RecordError(`${key} is over ${max} bytes`);
        body = r.Body === undefined ? new Uint8Array() : await r.Body.transformToByteArray();
      } catch (e) {
        const name = (e as { name?: unknown }).name;
        const status = (e as { $metadata?: { httpStatusCode?: unknown } }).$metadata?.httpStatusCode;
        if (name === "NoSuchKey" || name === "NotFound" || status === 404) return null;
        throw e;
      }
      if (body.byteLength > max) throw new RecordError(`${key} is over ${max} bytes`);
      return new TextDecoder("utf-8", { fatal: true }).decode(body);
    },
  };
}

/** What the operator's read has: the state bucket and the install, the records bucket, each with its S3 client. */
export interface S3RecordInput extends Omit<RecordInput, "state" | "records"> {
  readonly state: { readonly s3: S3Client; readonly bucket: string; readonly instance: string };
  readonly records: { readonly s3: S3Client; readonly bucket: string };
}

/** The record's input with its read ports made over S3. */
export function s3RecordInput(i: S3RecordInput): RecordInput {
  return {
    ...i,
    state: { s3: i.state.s3, defend: readOnlyDefendS3(i.state.s3), bucket: i.state.bucket, instance: i.state.instance },
    records: s3RecordsSource(i.records.s3, i.records.bucket),
  };
}
