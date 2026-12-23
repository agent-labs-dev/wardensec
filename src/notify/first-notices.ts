import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "node:crypto";
import { GetObjectCommand, type GetObjectCommandOutput, PutObjectCommand, type S3Client } from "@aws-sdk/client-s3";
import { z } from "zod";
import { parseUnknown } from "../json/parse.js";
import type { ScannerSecrets } from "../model/config.js";
import { sha256Hex } from "../model/primitives.js";
import { readStoredVersion } from "../state/stored-version.js";
import { gateMail } from "./deliver.js";

// The first completed scan can give the outbox a bounded batch. A write to this store never becomes a
// run evidence object: those are compliance locked and their versions would retain the mail through removal.
// The body stays in a held or attempted entry. A sent receipt can omit it because a previous conditional write
// committed the attempt and SNS returned an acceptance identifier. If the acceptance was unread or the sent
// receipt could not be written, the attempted entry is the outcome we can prove and the next tick leaves it alone.
// SNS Standard publishing is topic-wide. Endpoints in the attempt identify the eligible recipients sampled before
// that call. A later membership change cannot authorize another publish of the same Notice within the window.

export const FIRST_NOTICE_WINDOW_MS = 48 * 60 * 60_000;
const MAX_BATCH_BYTES = 420_000;
const OBJECT = "r";
const Notice = z.strictObject({
  subject: z.string().max(99),
  message: z.string().max(4096),
  audience: z.literal("owner").optional(),
});
export type FirstNotice = z.infer<typeof Notice>;
const Digest = z.string().regex(/^[a-f0-9]{64}$/);
const Entry = z.discriminatedUnion("status", [
  z.strictObject({ id: Digest, status: z.literal("held"), notice: Notice }),
  z.strictObject({
    id: Digest,
    status: z.literal("attempted"),
    endpoints: z.array(Digest).min(1).max(100),
    notice: Notice,
  }),
  z.strictObject({ id: Digest, status: z.literal("sent"), endpoints: z.array(Digest).min(1).max(100) }),
]);
export const FirstNoticeBatch = z.strictObject({
  v: z.literal(1),
  expires: z.number().int().nonnegative(),
  closed: z.boolean(),
  entries: z.array(Entry).max(16),
});
type FirstNoticeBatch = z.infer<typeof FirstNoticeBatch>;
type Snapshot = { batch: FirstNoticeBatch; etag: string };
export interface FirstNoticeStore {
  read(): Promise<Snapshot | null>;
  write(batch: FirstNoticeBatch, etag: string | null): Promise<string>;
  erase(etag: string): Promise<void>;
}

const status = (error: unknown) => (error as { $metadata?: { httpStatusCode?: number } })?.$metadata?.httpStatusCode;

/** The object is unversioned and encrypted before it leaves the scanner. Scope the derived key to this install and use. */
export function firstNoticeStore(
  s3: Pick<S3Client, "send">,
  account: string,
  install: string,
  secrets: ScannerSecrets,
): FirstNoticeStore {
  const Bucket = `wardensec-advisories-${account}-${install}-n`;
  // Use a separate HKDF domain instead of using the fingerprint key bytes directly as an encryption key.
  // Scope the derivation to the account and install so the retained ciphertext cannot be copied into another
  // install's replay queue. AES-GCM authenticates the body, recipients and progress together before they are used.
  const key = (material: string) =>
    Buffer.from(hkdfSync("sha256", Buffer.from(material, "base64"), Bucket, "wardensec first Notice replay v1", 32));
  const material = key(secrets.fingerprint_hmac_key);
  const previous = secrets.fingerprint_hmac_key_prev && key(secrets.fingerprint_hmac_key_prev);
  const target = { Bucket, Key: OBJECT, ExpectedBucketOwner: account };
  const decode = (data: Buffer, using: Buffer) => {
    const cipher = createDecipheriv("aes-256-gcm", using, data.subarray(0, 12));
    cipher.setAuthTag(data.subarray(12, 28));
    return Buffer.concat([cipher.update(data.subarray(28)), cipher.final()]).toString("utf8");
  };
  return {
    async read() {
      const prior = await readStoredVersion(
        async () => {
          let out: GetObjectCommandOutput;
          try {
            out = await s3.send(new GetObjectCommand(target));
          } catch (error) {
            // An absent object may also return 403 without ListBucket.
            if (status(error) === 403 || status(error) === 404) return null;
            throw error;
          }
          if (!out.ETag || !out.Body || (out.ContentLength ?? 0) > MAX_BATCH_BYTES + 28) {
            (out.Body as { destroy?: () => void } | undefined)?.destroy?.();
            throw new Error("FIRST_NOTICE_READ_INVALID");
          }
          return { body: out.Body, etag: out.ETag };
        },
        async ({ body }) => {
          const data = Buffer.from(await body.transformToByteArray());
          if (data.length > MAX_BATCH_BYTES + 28) throw new Error("FIRST_NOTICE_READ_INVALID");
          let text: string;
          let rotated = false;
          try {
            text = decode(data, material);
          } catch (error) {
            if (!previous) throw error;
            text = decode(data, previous);
            rotated = true;
          }
          return { batch: FirstNoticeBatch.parse(parseUnknown(text)), rotated };
        },
      );
      if (prior.etag === null) return null;
      const { batch, rotated } = prior.value;
      // The predecessor key may leave on a later run. Renew the envelope while both keys are present.
      const etag = rotated ? await this.write(batch, prior.etag) : prior.etag;
      return { batch, etag };
    },
    async write(batch, etag) {
      const plain = Buffer.from(JSON.stringify(FirstNoticeBatch.parse(batch)));
      if (plain.length > MAX_BATCH_BYTES) throw new Error("FIRST_NOTICE_SIZE_LIMIT");
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", material, iv);
      const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
      const out = await s3.send(
        new PutObjectCommand({
          ...target,
          Body: Buffer.concat([iv, cipher.getAuthTag(), ciphertext]),
          ContentType: "application/octet-stream",
          ...(etag === null ? { IfNoneMatch: "*" } : { IfMatch: etag }),
        }),
      );
      if (!out.ETag) throw new Error("FIRST_NOTICE_WRITE_UNVERIFIED");
      return out.ETag;
    },
    async erase(etag) {
      // An unversioned conditional overwrite physically replaces the bodies with a closed marker. The
      // scanner keeps its existing prohibition on deleting S3 objects. Lifecycle and uninstall clear the marker.
      await this.write({ v: 1, closed: true, expires: 0, entries: [] }, etag);
    },
  };
}

export async function holdFirstNotice(
  store: FirstNoticeStore,
  notice: FirstNotice,
  now: number,
  created = now,
): Promise<void> {
  const id = sha256Hex(JSON.stringify(Notice.parse(notice)));
  for (let i = 0; i < 5; i++) {
    const current = await store.read();
    const batch: FirstNoticeBatch = current?.batch ?? {
      v: 1,
      closed: false,
      expires: Math.min(now, created) + FIRST_NOTICE_WINDOW_MS,
      entries: [],
    };
    if (batch.entries.some((entry) => entry.id === id)) return;
    if (batch.closed || batch.expires <= now || batch.entries.length >= 16)
      throw new Error("FIRST_NOTICE_RETAIN_REFUSED");
    batch.entries.push({ id, status: "held", notice });
    try {
      await store.write(batch, current?.etag ?? null);
      return;
    } catch (error) {
      if (status(error) !== 412 && status(error) !== 409) throw error;
    }
  }
  throw new Error("FIRST_NOTICE_RETAIN_CONFLICT");
}

// Closing forbids further appends. A captured item can be reserved and sent while the scan is still closing, but
// the sender may clear the object only if that batch is finished. Otherwise the case digest could race the last
// courier receipt and reopen an apparently empty queue. Compare-and-swap keeps these decisions on one version.
export async function closeFirstNotices(store: FirstNoticeStore): Promise<void> {
  for (let i = 0; i < 5; i++) {
    const current = await store.read();
    if (current === null || current.batch.closed) return;
    try {
      if (current.batch.entries.every(({ status }) => status === "sent")) await store.erase(current.etag);
      else await store.write({ ...current.batch, closed: true }, current.etag);
      return;
    } catch (error) {
      if (status(error) !== 412 && status(error) !== 409) throw error;
    }
  }
  throw new Error("FIRST_NOTICE_CLOSE_CONFLICT");
}

export function firstNoticeCloser(store: FirstNoticeStore, onError: (error: unknown) => void) {
  let armed = false;
  let timer: NodeJS.Timeout | undefined;
  let closing: Promise<void> | undefined;
  const close = () => {
    clearTimeout(timer);
    if (armed) closing ??= closeFirstNotices(store).catch(onError);
    return closing;
  };
  return {
    arm(ms: number) {
      if (armed) return;
      armed = true;
      if (Number.isFinite(ms)) timer = setTimeout(close, Math.max(0, ms));
    },
    close,
  };
}

/** One SNS publish can reach several subscribers. Reserve the Notice and its eligible endpoints before making that call. */
export async function replayFirstNotices(d: {
  store: FirstNoticeStore;
  now: () => number;
  eligible: (notice: FirstNotice) => Promise<readonly string[]>;
  gate: Parameters<typeof gateMail>[2];
  publish: (notice: FirstNotice) => Promise<"accepted" | "refused">;
}): Promise<void> {
  const { store, now } = d;
  const current = await store.read();
  if (current === null) return;
  const { batch } = current;
  if (batch.closed && batch.entries.length === 0) return;
  let { etag } = current;
  if (batch.expires <= now()) {
    await store.erase(etag);
    if (batch.entries.some(({ status }) => status !== "sent")) throw new Error("FIRST_NOTICE_EXPIRED_UNVERIFIED");
    return;
  }
  let uncertain = false;
  for (const [index, entry] of batch.entries.entries()) {
    if (entry.status === "sent") continue;
    if (entry.status === "attempted") {
      uncertain = true;
      continue;
    }
    const endpoints = [...new Set(await d.eligible(entry.notice))].sort();
    if (!endpoints.length || endpoints.length > 100 || batch.expires <= now()) continue;
    const checked = gateMail(
      { subject: `Late: ${entry.notice.subject.slice(0, 93)}`, lines: entry.notice.message.split("\n") },
      "notice",
      d.gate,
    );
    if (!checked.ok) throw new Error("FIRST_NOTICE_MAIL_REFUSED");
    const ids = endpoints.map((address) => sha256Hex(address));
    batch.entries[index] = { ...entry, status: "attempted", endpoints: ids };
    etag = await store.write(batch, etag);
    const sent = await d.publish({
      ...entry.notice,
      subject: checked.mail.subject,
      message: checked.mail.lines.join("\n"),
    });
    // A lost acknowledgement or checkpoint leaves the reservation and body in place. Never repeat that attempt.
    batch.entries[index] = sent === "accepted" ? { id: entry.id, status: "sent", endpoints: ids } : entry;
    etag = await store.write(batch, etag);
  }
  if (batch.closed && batch.entries.every(({ status }) => status === "sent")) await store.erase(etag);
  if (uncertain) throw new Error("FIRST_NOTICE_SEND_UNCERTAIN");
}
