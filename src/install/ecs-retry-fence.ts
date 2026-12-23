import { createHash } from "node:crypto";
import { AwsError } from "../awslite/http.js";
import type { S3Client } from "../awslite/s3.js";
import { readStoredVersion } from "../state/stored-version.js";
import type { EcsFailedOperation } from "./ecs-removal-settlement.js";

export class RetryPersistenceUnavailable extends Error {
  override readonly name = "RetryPersistenceUnavailable";
}
export class RetrySubmissionPending extends Error {
  override readonly name = "RetrySubmissionPending";
}
export type RetryFence = { readonly etag: string; readonly preceding: { start: number; end: number } | null };

/** A reservation, never a receipt. The key is shared by retire and the ordinary after-hub continuation. */
export function ecsRetryFence(
  s3: Pick<S3Client, "getObject" | "putObjectIfAbsent" | "putObjectIfMatch">,
  scope: { account: string; install: string; approval: string; root: string; token: string },
  beforeWrite: () => void,
) {
  if (!/^[0-9A-HJKMNP-TV-Z]{26}$/.test(scope.approval)) throw new RetryPersistenceUnavailable();
  const bucket = `wardensec-state-${scope.account}-${scope.install}`;
  const context = {
    v: 1,
    kind: "ecs-delete-reservation",
    account: scope.account,
    install: scope.install,
    approval: scope.approval,
    root: scope.root,
    token: scope.token,
  };
  const key = `wardensec/${scope.install}/uninstall/retry-${createHash("sha256").update(JSON.stringify(context)).digest("hex")}/progress.json`;
  const bytes = (preceding: RetryFence["preceding"]) => Buffer.from(JSON.stringify({ ...context, preceding }));
  const read = async (): Promise<RetryFence> => {
    const result = await readStoredVersion(
      async () => {
        const value = await s3.getObject(bucket, key, { maxBytes: 4096 });
        if (!value.etag || !/^"[A-Za-z0-9-]{1,128}"$/.test(value.etag)) throw new RetryPersistenceUnavailable();
        return { body: value.body, etag: value.etag };
      },
      ({ body }) => {
        const record: unknown = JSON.parse(body.toString("utf8"));
        if (typeof record !== "object" || record === null || !("preceding" in record))
          throw new RetryPersistenceUnavailable();
        const p = record.preceding;
        if (
          p !== null &&
          (typeof p !== "object" ||
            !("start" in p) ||
            !("end" in p) ||
            typeof p.start !== "number" ||
            typeof p.end !== "number" ||
            !Number.isSafeInteger(p.start) ||
            !Number.isSafeInteger(p.end) ||
            p.start >= p.end)
        )
          throw new RetryPersistenceUnavailable();
        const preceding = p as RetryFence["preceding"];
        if (!body.equals(bytes(preceding))) throw new RetryPersistenceUnavailable();
        return preceding;
      },
    );
    if (result.etag === null) throw new RetryPersistenceUnavailable();
    return { etag: result.etag, preceding: result.value };
  };
  return {
    async load(): Promise<RetryFence> {
      try {
        return await read();
      } catch (error) {
        // Missing-key reads can be denied without ListBucket; conditional creation never overwrites an existing key.
        if (!(error instanceof AwsError) || ![403, 404].includes(error.status)) throw new RetryPersistenceUnavailable();
      }
      try {
        beforeWrite();
        await s3.putObjectIfAbsent(bucket, key, bytes(null));
        return await read();
      } catch {
        throw new RetryPersistenceUnavailable();
      }
    },
    async unchanged(old: RetryFence): Promise<boolean> {
      try {
        const current = await read();
        return current.etag === old.etag && JSON.stringify(current.preceding) === JSON.stringify(old.preceding);
      } catch {
        throw new RetryPersistenceUnavailable();
      }
    },
    async reserve(old: RetryFence, preceding: EcsFailedOperation): Promise<void> {
      if (old.preceding && preceding.start <= old.preceding.end) throw new RetrySubmissionPending();
      try {
        beforeWrite();
        const result = await s3.putObjectIfMatch(
          bucket,
          key,
          bytes({ start: preceding.start, end: preceding.end }),
          old.etag,
        );
        if (!result.ok) throw new RetrySubmissionPending();
        if (!result.etag || !result.versionId) throw new RetryPersistenceUnavailable();
      } catch (error) {
        if (error instanceof RetrySubmissionPending) throw error;
        // A lost write acknowledgement is not permission to send. Its reservation may already be durable.
        throw new RetryPersistenceUnavailable();
      }
    },
  };
}

export const RETRY_PENDING =
  "The original ECS removal has a durable pending submission. Keep the original journal and observe a newer attributed operation before sending again.";
export const RETRY_UNREAD =
  "The durable ECS removal reservation could not be verified. Keep the original journal and reconcile any potentially submitted operation before another send.";
