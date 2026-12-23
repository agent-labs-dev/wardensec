import { isStateError, OversizedObject } from "./errors.js";
import { beforeDeadline, type DetailFailure, DetailReadError, detailReason } from "./optional-details.js";
import { readStoredVersion } from "./stored-version.js";

export function replaceableDetail(reason: DetailFailure): boolean {
  return reason !== "read failed" && reason !== "read timed out" && reason !== "pending";
}

export type StoredBase<T> =
  | { etag: null; value?: undefined; reason?: undefined }
  | { etag: string; value: T; reason?: undefined }
  | { etag: string; value?: undefined; reason: DetailFailure };

/** A failed read can authorize repair only when it identifies the exact object version. */
export async function readStoredMerge<H extends { etag: string }, T>(
  read: () => Promise<H | null | undefined>,
  decode: (held: H) => T | Promise<T>,
  deadline: number,
  signal?: AbortSignal,
): Promise<StoredBase<T>> {
  signal?.throwIfAborted();
  let base: Awaited<ReturnType<typeof readStoredVersion<H, { held: H }>>>;
  try {
    base = await readStoredVersion(
      () => beforeDeadline(read, deadline, signal),
      (held) => ({ held }),
    );
  } catch (error) {
    if (signal?.aborted) throw error;
    if (error instanceof OversizedObject && error.etag) return { etag: error.etag, reason: "invalid fields" };
    throw error;
  }
  signal?.throwIfAborted();
  if (base.etag === null) return { etag: null };
  try {
    return { etag: base.etag, value: await decode(base.value.held) };
  } catch (error) {
    if (signal?.aborted) throw error;
    const reason = error instanceof SyntaxError ? "invalid JSON" : detailReason(error);
    if (
      !base.etag ||
      !replaceableDetail(reason) ||
      !(error instanceof SyntaxError || error instanceof DetailReadError || isStateError(error, "STATE_OBJECT_INVALID"))
    )
      throw error;
    return { etag: base.etag, reason };
  }
}

export function storedCondition(etag: string | null): { ifNoneMatch: true } | { ifMatch: string } {
  return etag === null ? { ifNoneMatch: true } : { ifMatch: etag };
}
