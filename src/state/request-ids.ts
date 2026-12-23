import { ListObjectsV2Command, type ListObjectsV2CommandOutput, type S3Client } from "@aws-sdk/client-s3";
import { ulid } from "../model/ulid.js";
import type { ObsLog } from "../obs/log.js";
import { untrusted } from "../obs/untrusted.js";

// One object per ULID under console/runs/ and runs-requested/.
export const ULID_KEY_RE = /^([0-9A-HJKMNP-TV-Z]{26})\.json$/;

export interface RequestIds {
  ids: string[];
  truncated: boolean;
  error?: unknown;
}

// The ten-character ULID time prefix: as an exclusive StartAfter it sorts before every ULID of that millisecond.
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function ulidFloor(ms: number): string {
  return ulid(Math.max(0, Math.floor(ms)), new Uint8Array(10)).slice(0, 10);
}

// A ULID's 48-bit time. Never trusted as a clock: it only says which window a console key claims, to bound listings.
export function ulidTimeMs(id: string): number {
  let ms = 0;
  for (const c of id.slice(0, 10)) ms = ms * 32 + CROCKFORD.indexOf(c);
  return ms;
}

// These prefixes contain ULIDs in key order. Keep only the requested tail for measurements, and stop
// at the first later timestamp. A partial listing never certifies that the retained tail is the newest.
export async function readRequestIds(
  s3: S3Client,
  log: ObsLog,
  options: {
    bucket: string;
    prefix: string;
    fromMs: number;
    maxKeys: number;
    maxPages: number;
    signal: AbortSignal | undefined;
    newest?: { through: number; limit: number };
  },
): Promise<RequestIds> {
  const { bucket, prefix, fromMs, maxKeys, maxPages, signal, newest } = options;
  const ids: string[] = [];
  const seen = new Set<string>();
  let token: string | undefined;
  const result = (truncated: boolean, error?: unknown): RequestIds => ({
    ids: newest === undefined ? ids : ids.reverse(),
    truncated,
    ...(error === undefined ? {} : { error }),
  });
  for (let page = 0; page < maxPages; page++) {
    const command = new ListObjectsV2Command({
      Bucket: bucket,
      Prefix: prefix,
      ...(token === undefined ? { StartAfter: `${prefix}${ulidFloor(fromMs)}` } : { ContinuationToken: token }),
      MaxKeys: maxKeys,
    });
    let reply: ListObjectsV2CommandOutput;
    try {
      signal?.throwIfAborted();
      reply = await s3.send(command, signal === undefined ? undefined : { abortSignal: signal });
    } catch (error) {
      if (page === 0) throw error;
      return result(true, error);
    }
    for (const obj of reply.Contents ?? []) {
      const id = obj.Key?.startsWith(prefix) ? ULID_KEY_RE.exec(obj.Key.slice(prefix.length))?.[1] : undefined;
      if (id === undefined) {
        if (newest === undefined)
          log.warn("state.key.unexpected", { prefix: "runs-requested/", key: untrusted(obj.Key ?? "") });
        continue;
      }
      const at = ulidTimeMs(id);
      if (at < fromMs) continue;
      if (newest !== undefined && at > newest.through) return result(false);
      ids.push(id);
      if (newest !== undefined && ids.length > newest.limit) ids.shift();
    }
    token = reply.NextContinuationToken;
    if (!token) return result(reply.IsTruncated === true);
    if (seen.has(token) || (newest === undefined && ids.length >= maxKeys)) return result(true);
    seen.add(token);
  }
  return result(true);
}
