import { BODIES_ROOT, INDEX_ROOT } from "./event-index.js";
import { type IntakeS3, s3IntakeStore } from "./index.js";

/** The same limit governs the immutable object's encoded bytes on both sides of S3.
 * A refused put leaves the queue messages for retry. History, cases and cursors keep their own bounds. */
export function boundedIntakeStore(s3: IntakeS3, bucket: string, root: string, historyMaxBytes?: number) {
  const limit = (key: string) => {
    if (key.startsWith(root + INDEX_ROOT)) return 8 * 1024 * 1024;
    if (key.startsWith(root + BODIES_ROOT)) return 16 * 1024 * 1024;
    return undefined;
  };
  const bounded: IntakeS3 = {
    ...s3,
    getObject(b, key, options) {
      return s3.getObject(b, key, { ...options, maxBytes: limit(key) ?? options?.maxBytes });
    },
    putObjectIfAbsent(b, key, body, options) {
      const max = limit(key);
      if (max !== undefined && body.byteLength > max) throw new RangeError("intake object too large");
      return s3.putObjectIfAbsent(b, key, body, options);
    },
  };
  return s3IntakeStore(bounded, bucket, root, historyMaxBytes);
}
