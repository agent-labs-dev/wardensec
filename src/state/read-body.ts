import type { GetObjectCommandOutput } from "@aws-sdk/client-s3";

type StoredBody = Pick<GetObjectCommandOutput, "Body" | "ContentLength">;

/** Send options for a read of `maxBytes` at most: the run's request handler ends a longer body as it arrives. */
export function readOptions(maxBytes: number, signal?: AbortSignal) {
  return { maxResponseBytes: maxBytes, ...(signal === undefined ? {} : { abortSignal: signal }) };
}

/**
 * The handler's refusal of a body past this read's own limit (net/http.ts ResponseTooLarge), with the ETag it saw. Null
 * for any other error, the handler's refusal at its own lower bound included.
 */
export function cutAtLimit(e: unknown, maxBytes: number): { etag: string | undefined } | null {
  if (!(e instanceof Error) || e.name !== "ResponseTooLarge") return null;
  const cut = e as Error & { maxBytes?: number; etag?: string };
  return cut.maxBytes === maxBytes ? { etag: cut.etag } : null;
}

/**
 * An object's bytes, `maxBytes` at most. The length S3 states only ends an oversized read sooner: it may be missing or
 * too small, so the bytes are counted as they arrive, and the one past the limit ends the stream with `oversized`.
 */
export async function readBody(
  { Body: body, ContentLength: stated }: StoredBody,
  maxBytes: number,
  oversized: () => Error,
): Promise<Uint8Array> {
  if (body === undefined) return new Uint8Array();
  if (stated !== undefined && stated > maxBytes) {
    (body as { destroy?: () => void }).destroy?.();
    throw oversized();
  }
  if (!(Symbol.asyncIterator in body)) {
    const whole = await body.transformToByteArray();
    if (whole.byteLength > maxBytes) throw oversized();
    return whole;
  }
  const chunks: Uint8Array[] = [];
  let size = 0;
  // Leaving the loop early destroys the stream, and its connection with it.
  for await (const chunk of body as AsyncIterable<Uint8Array>) {
    size += chunk.byteLength;
    if (size > maxBytes) throw oversized();
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}
