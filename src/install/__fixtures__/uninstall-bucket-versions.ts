import { createHash } from "node:crypto";

export const bodyOf = (text: string) => ({
  ContentLength: Buffer.byteLength(text),
  Body: { transformToByteArray: async () => new Uint8Array(Buffer.from(text)) },
});

export function uninstallBucketVersions(
  buckets: Map<string, number>,
  releaseBucket: string,
  account: string,
  now: () => number,
  notFound: (code: string, status: number) => never,
) {
  const seeded = Buffer.from(
    JSON.stringify({
      protocol: 1,
      revision: "96510a71-cc92-41a2-bd72-26c488e10c6c",
      frozen: null,
      pending: null,
      lastWrite: 0,
      emptyAt: null,
    }),
  );
  let windowVersion = { modified: new Date(0), body: seeded, version: "setup-window", etag: '"setup-window"' };
  const fuseLocks = new Map<string, { modified: Date; body: Buffer; version: string; etag: string }>();
  let fuseLockSeq = 0;
  const isFuseLock = (i: Record<string, unknown>) =>
    (i.Key === "fuse-lock/eks.json" || i.Key === "fuse-lock/ecs.json") &&
    typeof i.Bucket === "string" &&
    i.Bucket.startsWith(`wardensec-templates-${account}-`);
  const bucketVersions = new Map<string, { Key: string; VersionId: string }[]>();
  const versionsOf = (bucket: string, count: number) => {
    const existing = bucketVersions.get(bucket);
    if (existing?.length === count) return existing;
    const versions = Array.from({ length: count }, (_, i) => ({ Key: `o${i}`, VersionId: `v${i}` }));
    if (bucket === releaseBucket && count)
      versions[count - 1] = { Key: "deploy-window.json", VersionId: windowVersion.version };
    bucketVersions.set(bucket, versions);
    return versions;
  };
  return {
    bucketVersions,
    versionsOf,
    get(i: Record<string, unknown>) {
      if (isFuseLock(i)) {
        if (i.ExpectedBucketOwner !== account) return notFound("AccessDenied", 403);
        const hit = fuseLocks.get(`${String(i.Bucket)}/${String(i.Key)}`);
        if (!hit) return notFound("NoSuchKey", 404);
        return {
          ...bodyOf(hit.body.toString()),
          ContentLength: hit.body.length,
          LastModified: hit.modified,
          ETag: hit.etag,
          VersionId: hit.version,
        };
      }
      if (i.Bucket === releaseBucket && i.Key === "deploy-window.json") {
        if (
          !windowVersion ||
          !versionsOf(releaseBucket, buckets.get(releaseBucket) ?? 0).some(
            (v) => v.Key === i.Key && v.VersionId === windowVersion?.version,
          )
        )
          return notFound("NoSuchKey", 404);
        return {
          ...bodyOf(windowVersion.body.toString()),
          ContentLength: windowVersion.body.length,
          LastModified: windowVersion.modified,
          ETag: windowVersion.etag,
          VersionId: windowVersion.version,
        };
      }
      return undefined;
    },
    put(i: Record<string, unknown>) {
      if (isFuseLock(i)) {
        if (i.ExpectedBucketOwner !== account) return notFound("AccessDenied", 403);
        const slot = `${String(i.Bucket)}/${String(i.Key)}`;
        const cur = fuseLocks.get(slot);
        if (i.IfNoneMatch === "*") {
          if (cur !== undefined) return notFound("PreconditionFailed", 412);
        } else if (typeof i.IfMatch === "string") {
          if (cur === undefined || i.IfMatch !== cur.etag) return notFound("PreconditionFailed", 412);
        } else {
          return notFound("AccessDenied", 403);
        }
        const body = Buffer.from(i.Body as Uint8Array);
        const seq = ++fuseLockSeq;
        const version = `fuse-lock-${seq}`;
        const etag = `"fuse-lock-${seq}"`;
        fuseLocks.set(slot, { modified: new Date(now()), body, etag, version });
        return { VersionId: version, ETag: etag };
      }
      if (i.Bucket === releaseBucket && i.Key === "deploy-window.json") {
        if (
          i.ExpectedBucketOwner !== account ||
          (windowVersion ? i.IfMatch !== windowVersion.etag : i.IfNoneMatch !== "*")
        )
          return notFound("PreconditionFailed", 412);
        const body = Buffer.from(i.Body as Uint8Array);
        const version = createHash("sha256").update(body).digest("hex");
        const etag = `"${version}"`;
        windowVersion = { modified: new Date(now()), body, etag, version };
        const versions = [
          ...versionsOf(releaseBucket, buckets.get(releaseBucket) ?? 0),
          { Key: "deploy-window.json", VersionId: version },
        ];
        bucketVersions.set(releaseBucket, versions);
        buckets.set(releaseBucket, versions.length);
        return { VersionId: version, ETag: etag };
      }
      return undefined;
    },
  };
}
