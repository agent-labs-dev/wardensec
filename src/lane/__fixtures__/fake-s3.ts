import { AwsError } from "../../awslite/http.js";
import type { GetObjectOptions, S3Client, S3Object } from "../../awslite/s3.js";

/**
 * S3 for the lease and the ECS start: conditional puts decided at the moment of the write, ETags from a counter, the
 * time from a shared clock, and pinned versions served only by their exact version id.
 */
export class FakeS3 implements Pick<S3Client, "getObject" | "putObjectIfAbsent" | "putObjectIfMatch"> {
  readonly objects = new Map<string, { body: Buffer; etag: string; modified: number }>();
  /** `${bucket}/${key}` -> version id -> bytes, for reads by exact version. */
  readonly versions = new Map<string, Map<string, Buffer>>();
  readonly reads: { bucket: string; key: string; versionId: string | undefined }[] = [];
  /** Every conditional write that landed, as `${bucket}/${key}`. */
  readonly writes: string[] = [];
  puts = 0;
  /** The next write lands, then the call fails as if the reply never came. */
  loseNextReply = false;
  readFails = false;
  /** A read by version answers with this version id instead of the one asked for. */
  answerVersion: string | null = null;
  /** Reads answer with S3's time, as S3 does. */
  dated = true;
  /** Reads say when the object was last written, as S3 does. */
  modifiedSent = true;
  private n = 0;
  constructor(readonly clock: { now: number }) {}

  private put(bucket: string, key: string, body: Uint8Array) {
    this.puts++;
    this.writes.push(`${bucket}/${key}`);
    const etag = `"e${++this.n}"`;
    this.objects.set(key, { body: Buffer.from(body), etag, modified: this.clock.now });
    if (this.loseNextReply) {
      this.loseNextReply = false;
      return Promise.reject(new Error("socket hang up"));
    }
    return Promise.resolve({ ok: true as const, versionId: `v${this.n}`, etag, date: new Date(this.clock.now) });
  }

  private object(body: Buffer, versionId: string | null, etag: string | null, modified: number | null): S3Object {
    return {
      body,
      versionId,
      etag,
      lastModified: modified === null || !this.modifiedSent ? null : new Date(modified),
      storageClass: "STANDARD",
      contentType: "application/json",
      checksumSha256: null,
      objectLockMode: null,
      objectLockRetainUntil: null,
      date: this.dated ? new Date(this.clock.now) : null,
    };
  }

  getObject(bucket: string, key: string, o: GetObjectOptions = {}): Promise<S3Object> {
    this.reads.push({ bucket, key, versionId: o.versionId });
    const missing = (code: string) => Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, code, null));
    if (this.readFails) return Promise.reject(new AwsError("s3", "GetObject", "server", 500, "InternalError", null));
    if (o.versionId !== undefined) {
      const body = this.versions.get(`${bucket}/${key}`)?.get(o.versionId);
      if (body === undefined) return missing("NoSuchVersion");
      return Promise.resolve(this.object(body, this.answerVersion ?? o.versionId, '"pinned"', null));
    }
    const held = this.objects.get(key);
    if (held === undefined) return missing("NoSuchKey");
    return Promise.resolve(this.object(held.body, "v", held.etag, held.modified));
  }

  putObjectIfAbsent(bucket: string, key: string, body: Uint8Array) {
    if (this.objects.has(key)) return Promise.resolve({ ok: false as const, reason: "exists" as const, date: null });
    return this.put(bucket, key, body);
  }

  putObjectIfMatch(bucket: string, key: string, body: Uint8Array, etag: string) {
    const held = this.objects.get(key);
    if (held === undefined) return Promise.resolve({ ok: false as const, reason: "absent" as const, date: null });
    if (held.etag !== etag) return Promise.resolve({ ok: false as const, reason: "changed" as const, date: null });
    return this.put(bucket, key, body);
  }

  /** The holder the lease object at `key` names, or null when it names none or does not exist. */
  holderAt(key: string): string | null {
    const o = this.objects.get(key);
    return o === undefined ? null : (JSON.parse(o.body.toString("utf8")) as { holder: string | null }).holder;
  }
}
