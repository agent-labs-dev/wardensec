import { createHash } from "node:crypto";
import { AwsError } from "../../awslite/http.js";

/** Versioned progress in the state bucket. Retire cannot list the progress prefix. */
export function progressStore(versions: string[]) {
  const current = (key: string) => {
    const bytes = [...versions].reverse().find((v) => v.startsWith(`${key}\n`));
    if (bytes === undefined) return null;
    const body = Buffer.from(bytes.slice(key.length + 1));
    return { body, etag: `"${createHash("md5").update(body).digest("hex")}"` };
  };
  return {
    get(key: string) {
      const object = current(key);
      if (!object) throw new AwsError("s3", "GetObject", "denied", 403, "AccessDenied", null);
      return object;
    },
    put(key: string, json: string, condition: { IfNoneMatch?: unknown; IfMatch?: unknown } = {}) {
      const object = current(key);
      if (condition.IfMatch !== undefined && !object)
        throw new AwsError("s3", "PutObject", "client", 404, "NoSuchKey", null);
      if (
        (condition.IfNoneMatch === "*" && object) ||
        (condition.IfMatch !== undefined && condition.IfMatch !== object?.etag)
      )
        throw new AwsError("s3", "PutObject", "client", 412, "PreconditionFailed", null);
      versions.push(`${key}\n${json}`);
      return `retire-${versions.length}`;
    },
  };
}
