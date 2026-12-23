import { GetObjectCommand, ListObjectVersionsCommand, type S3Client } from "@aws-sdk/client-s3";
import { ClientFactory } from "../aws/clients.js";
import type { LoadedConfig } from "../model/config.js";
import { createRequestHandler } from "../net/http.js";
import type { ObsLog } from "../obs/log.js";
import { resolveHomeRegion, ulid } from "../run/lifecycle.js";
import { DefendStore, type ListBounds, type StoreS3 } from "../verifier/store.js";

// The Defend ledger as a person reads it from a terminal (.8): the verifier's own DefendStore over the caller's own
// credentials and AWS_REGION, read-only.

type Version = Awaited<ReturnType<StoreS3["listAllVersions"]>>[number];

const MAX_PAGE = 1000;

class ReadOnly extends Error {
  constructor() {
    super("the Defend ledger is read-only from the command line");
    this.name = "ReadOnly";
  }
}

function versionsOf(out: {
  Versions?: { Key?: string; VersionId?: string; IsLatest?: boolean; ETag?: string }[];
  DeleteMarkers?: { Key?: string; VersionId?: string; IsLatest?: boolean }[];
}): Version[] {
  const list: Version[] = [];
  for (const v of out.Versions ?? []) {
    if (v.Key === undefined) continue;
    list.push({
      kind: "version",
      key: v.Key,
      versionId: v.VersionId ?? "null",
      isLatest: v.IsLatest === true,
      etag: v.ETag ?? "",
    });
  }
  for (const d of out.DeleteMarkers ?? []) {
    if (d.Key === undefined) continue;
    list.push({ kind: "delete_marker", key: d.Key, versionId: d.VersionId ?? "null", isLatest: d.IsLatest === true });
  }
  return list;
}

/** The reads DefendStore makes, over the AWS SDK's S3 client. Every write throws. */
export function readOnlyDefendS3(s3: S3Client): StoreS3 {
  async function page(bucket: string, prefix: string | null, key?: string, vid?: string, max = MAX_PAGE) {
    return await s3.send(
      new ListObjectVersionsCommand({
        Bucket: bucket,
        MaxKeys: max,
        ...(prefix === null ? {} : { Prefix: prefix }),
        ...(key === undefined ? {} : { KeyMarker: key }),
        ...(vid === undefined ? {} : { VersionIdMarker: vid }),
      }),
    );
  }
  async function all(bucket: string, prefix: string | null, bounds: ListBounds): Promise<Version[]> {
    const out: Version[] = [];
    let key: string | undefined;
    let vid: string | undefined;
    for (let n = 0; n < bounds.maxPages; n++) {
      const p = await page(bucket, prefix, key, vid);
      out.push(...versionsOf(p));
      if (out.length > bounds.maxEntries) throw new Error("the listing passed its bound");
      if (p.IsTruncated !== true) return out;
      key = p.NextKeyMarker;
      vid = p.NextVersionIdMarker;
      if (key === undefined) throw new Error("the listing stopped without a marker");
    }
    throw new Error("the listing passed its page bound");
  }
  return {
    async listObjectVersions(bucket, opts) {
      return { entries: versionsOf(await page(bucket, opts?.prefix ?? null, undefined, undefined, opts?.maxKeys)) };
    },
    listAllVersions: all,
    async versionsOfKey(bucket, key, bounds) {
      const list = await all(bucket, key, bounds ?? { maxPages: 2, maxEntries: 1000 });
      return list.filter((v) => v.key === key);
    },
    async getObject(bucket, key, opts) {
      const out = await s3.send(
        new GetObjectCommand({
          Bucket: bucket,
          Key: key,
          ...(opts?.versionId === undefined ? {} : { VersionId: opts.versionId }),
        }),
      );
      const max = opts?.maxBytes ?? 256 * 1024;
      if (out.ContentLength !== undefined && out.ContentLength > max) {
        (out.Body as { destroy?: () => void } | undefined)?.destroy?.();
        throw new Error("the object is larger than a Defend record");
      }
      const body = out.Body === undefined ? new Uint8Array() : await out.Body.transformToByteArray();
      if (body.byteLength > max) throw new Error("the object is larger than a Defend record");
      return { body, etag: out.ETag ?? null };
    },
    putObjectIfAbsent() {
      return Promise.reject(new ReadOnly());
    },
    putObjectIfMatch() {
      return Promise.reject(new ReadOnly());
    },
  };
}

export interface DefendStoreHandle {
  readonly store: DefendStore;
  close(): void;
}

/** This install's Defend ledger in its state bucket, under the caller's own session. */
export function openDefendStore(config: LoadedConfig, env: NodeJS.ProcessEnv, log: ObsLog): DefendStoreHandle {
  const region = resolveHomeRegion(env);
  const clients = new ClientFactory({ runId: ulid(Date.now()), env, requestHandler: createRequestHandler(env), log });
  const store = new DefendStore({
    s3: readOnlyDefendS3(clients.client("s3", { region })),
    bucket: config.config.state.bucket,
    instance: config.config.instance_id,
  });
  return { store, close: () => clients.destroy() };
}
