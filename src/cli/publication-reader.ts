import { Readable } from "node:stream";
import { finished } from "node:stream/promises";
import {
  type CloudWatchLogsClient,
  DescribeLogStreamsCommand,
  GetLogEventsCommand,
} from "@aws-sdk/client-cloudwatch-logs";
import type { IAMClient } from "@aws-sdk/client-iam";
import { GetObjectCommand, type GetObjectCommandOutput, ListObjectsV2Command, type S3Client } from "@aws-sdk/client-s3";
import { firstPublicationEvent, type ObservationScope } from "../authority/read-deadline.js";
import { RUN_FACTS_PAGE_SIZE, type RunLedgerPort } from "../authority/run-facts.js";
import { MAX_OBJECT_BYTES, type ReleaseObjects } from "../authority/trust-facts.js";
import { readBounded } from "../awslite/http.js";
import { type AuthoritySources, type RunLedgerAccess, sdkSources } from "../run/authority.js";

export function publicationSdkRuns(logs: CloudWatchLogsClient, group: string, signal: AbortSignal): RunLedgerPort {
  return {
    async streams(prefix, token) {
      const page = await logs.send(
        new DescribeLogStreamsCommand({
          logGroupName: group,
          logStreamNamePrefix: prefix,
          orderBy: "LogStreamName",
          descending: false,
          limit: RUN_FACTS_PAGE_SIZE,
          ...(token === null ? {} : { nextToken: token }),
        }),
        { abortSignal: signal },
      );
      return {
        names: (page.logStreams ?? []).flatMap((item) =>
          item.logStreamName === undefined ? [] : [item.logStreamName],
        ),
        next: page.nextToken ?? null,
      };
    },
    first(stream) {
      return firstPublicationEvent(async (token) => {
        const page = await logs.send(
          new GetLogEventsCommand({
            logGroupName: group,
            logStreamName: stream,
            startFromHead: true,
            limit: 1,
            ...(token === null ? {} : { nextToken: token }),
          }),
          { abortSignal: signal },
        );
        const event = page.events?.[0];
        if (event && (typeof event.message !== "string" || typeof event.ingestionTime !== "number"))
          throw new Error("the first run event was incomplete");
        return {
          event:
            event?.message !== undefined && event.ingestionTime !== undefined
              ? { message: event.message, ingested_at: event.ingestionTime }
              : null,
          next: page.nextForwardToken ?? null,
        };
      }, signal);
    },
  };
}

/** SDK streams are already open when metadata arrives. Never leave a refused body behind. */
async function bytesOf(out: GetObjectCommandOutput, maxBytes: number, signal: AbortSignal): Promise<Uint8Array> {
  const body = out.Body;
  if (!(body instanceof Readable)) {
    if (body && "cancel" in body) await body.cancel();
    throw new Error("the object has no supported response body");
  }
  const settled = finished(body, { cleanup: true }).catch(() => undefined);
  const abort = () => body.destroy();
  signal.addEventListener("abort", abort, { once: true });
  try {
    signal.throwIfAborted();
    const length = out.ContentLength;
    if (typeof length !== "number" || !Number.isSafeInteger(length) || length < 0 || length > maxBytes)
      throw new RangeError("object size was missing or above its limit");
    const bytes = await readBounded(body, maxBytes, String(length));
    signal.throwIfAborted();
    if (bytes.length !== length) throw new Error("object body length changed");
    return bytes;
  } finally {
    signal.removeEventListener("abort", abort);
    body.destroy();
    await settled;
  }
}

export function publicationSdkSources(
  s3: S3Client,
  iam: IAMClient,
  bucket: string,
  signal: AbortSignal,
  runLedger: RunLedgerAccess,
  scope?: ObservationScope,
): AuthoritySources {
  const original = sdkSources(s3, iam, bucket, signal, runLedger);
  return {
    ...original,
    hub: {
      ...original.hub,
      async getObject(key, versionId, maxBytes) {
        signal.throwIfAborted();
        const object = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key, VersionId: versionId }), {
          abortSignal: signal,
        });
        const readBody = () => bytesOf(object, maxBytes, signal);
        const bytes = await (scope ? scope.join("response body", readBody) : readBody());
        return {
          bytes,
          ...(object.ObjectLockMode === undefined
            ? {}
            : {
                retention: {
                  mode: object.ObjectLockMode,
                  retain_until_ms: object.ObjectLockRetainUntilDate?.getTime() ?? null,
                },
              }),
        };
      },
    },
  };
}

export function publicationSdkReleaseObjects(
  s3: S3Client,
  bucket: string,
  owner: string,
  signal: AbortSignal,
  scope?: ObservationScope,
): ReleaseObjects {
  return {
    async list(prefix) {
      const entries: { key: string; lm: number }[] = [];
      const seen = new Set<string>();
      let token: string | undefined;
      for (let page = 0; page < 10; page++) {
        signal.throwIfAborted();
        const result = await s3.send(
          new ListObjectsV2Command({
            Bucket: bucket,
            Prefix: prefix,
            ExpectedBucketOwner: owner,
            ContinuationToken: token,
          }),
          { abortSignal: signal },
        );
        signal.throwIfAborted();
        for (const item of result.Contents ?? []) {
          if (item.Key !== undefined) entries.push({ key: item.Key, lm: item.LastModified?.getTime() ?? 0 });
        }
        if (result.IsTruncated !== true) return entries;
        const next = result.NextContinuationToken;
        if (!next || seen.has(next)) break;
        seen.add(next);
        token = next;
      }
      throw new Error("release bucket listing was incomplete");
    },
    async get(key) {
      signal.throwIfAborted();
      try {
        const object = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key, ExpectedBucketOwner: owner }), {
          abortSignal: signal,
        });
        const readBody = () => bytesOf(object, MAX_OBJECT_BYTES, signal);
        return await (scope ? scope.join("response body", readBody) : readBody());
      } catch (error) {
        if ((error as { name?: unknown })?.name === "NoSuchKey") return null;
        throw error;
      }
    },
  };
}
