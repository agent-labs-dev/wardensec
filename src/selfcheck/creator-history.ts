import { AwsError } from "../awslite/http.js";
import { HISTORY_MAX_BYTES } from "../rules/clauses/creation-history.js";
import type { StoreOptions } from "../verifier/store.js";

export function historyObject(opts: StoreOptions, key: string): Promise<string | null> {
  return opts.s3.getObject(opts.bucket, `wardensec/${opts.instance}/${key}`, { maxBytes: HISTORY_MAX_BYTES }).then(
    (o) => Buffer.from(o.body).toString("utf8"),
    (e: unknown) => {
      if (e instanceof AwsError && e.status === 404 && e.code === "NoSuchKey") return null;
      throw e;
    },
  );
}
