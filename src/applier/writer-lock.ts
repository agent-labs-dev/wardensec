import { AwsError } from "../awslite/http.js";
import type { S3Client } from "../awslite/s3.js";

const PREFIX = "claims/applied/writer/";
const MAX_SLOT = 2 ** 30;
// The shipped applier times out at 900 seconds. Round up S3's second-resolution timestamp.
export const WRITER_TAKEOVER_MS = 901_000;
const MARKER = Buffer.from("v1");
export const writerSlotKey = (slot: number) => `${PREFIX}${slot}`;
export const writerCompletionKey = (slot: number) => `${writerSlotKey(slot)}.done`;

type Journal = Pick<S3Client, "putObjectIfAbsent"> & {
  getObject(bucket: string, key: string, options: { maxBytes: number }): Promise<{ lastModified: Date | null }>;
};

/** Append-only mutex. Stale lookup results can only contend for a slot already taken. */
export async function acquireWriter(
  s3: Journal,
  bucket: string,
  earliest: () => Promise<number>,
): Promise<((() => Promise<void>) & { readonly slot: number }) | null> {
  const get = async (name: string) => {
    try {
      // The transport bounds error bodies too. Leave room for the missing-key XML response.
      return await s3.getObject(bucket, name, { maxBytes: 16 * 1024 });
    } catch (error) {
      // S3 can hide absent keys without ListBucket. A conditional put still arbitrates ownership.
      if (error instanceof AwsError && (error.status === 403 || error.status === 404)) return null;
      throw error;
    }
  };
  let low = 0;
  let high = 1;
  let last: Awaited<ReturnType<typeof get>> = null;
  for (; high <= MAX_SLOT; high *= 2) {
    const found = await get(writerSlotKey(high));
    if (found === null) break;
    low = high;
    last = found;
  }
  if (high > MAX_SLOT) return null;
  while (high - low > 1) {
    const mid = low + Math.floor((high - low) / 2);
    const found = await get(writerSlotKey(mid));
    if (found === null) high = mid;
    else {
      low = mid;
      last = found;
    }
  }

  if (last !== null && (await get(writerCompletionKey(low))) === null) {
    const acquired = last.lastModified?.getTime();
    if (acquired === undefined) return null;
    const now = await earliest();
    if (!(now >= acquired + WRITER_TAKEOVER_MS)) return null;
  }
  const acquired = await s3.putObjectIfAbsent(bucket, writerSlotKey(high), MARKER);
  if (!acquired.ok) return null;
  return Object.assign(
    async () => {
      await s3.putObjectIfAbsent(bucket, writerCompletionKey(high), MARKER);
    },
    { slot: high },
  );
}
