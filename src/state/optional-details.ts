import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { parseUnknown } from "../json/parse.js";
import { sha256Hex } from "../model/primitives.js";
import { isStateError } from "./errors.js";

export const DetailFailure = z.enum([
  "read failed",
  "object missing",
  "invalid JSON",
  "invalid fields",
  "checksum mismatch",
  "invalid reference",
  "write failed",
  "write refused",
  "superseded",
  "timed out",
  "read timed out",
  "pending",
  "outcome not recorded",
]);

export type DetailFailure = z.infer<typeof DetailFailure>;
export const DETAIL_DEADLINE_MS = 2_000;
export const detailDeadline = () => performance.now() + DETAIL_DEADLINE_MS;
class DeadlineExpired extends Error {}

export async function beforeDeadline<T>(work: () => Promise<T>, deadline: number, signal?: AbortSignal): Promise<T> {
  signal?.throwIfAborted();
  const remaining = deadline - performance.now();
  if (remaining <= 0) throw new DeadlineExpired();
  let timer: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new DeadlineExpired()), remaining);
    if (signal !== undefined) {
      onAbort = () => reject(signal.reason ?? new DOMException("The operation was aborted", "AbortError"));
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
  try {
    const value = await Promise.race([timeout, Promise.resolve().then(work)]);
    signal?.throwIfAborted();
    if (performance.now() >= deadline) throw new DeadlineExpired();
    return value;
  } finally {
    clearTimeout(timer);
    if (signal !== undefined && onAbort !== undefined) signal.removeEventListener("abort", onAbort);
  }
}

export const WriteOutcome = z.discriminatedUnion("state", [
  z.strictObject({ state: z.literal("saved"), reference: z.string().regex(/^(?:saved|[a-f0-9]{64})$/) }),
  z.strictObject({
    state: z.literal("failed"),
    reason: z.enum(["write failed", "write refused", "superseded", "timed out"]),
  }),
]);
export type WriteOutcome = z.infer<typeof WriteOutcome>;

export const isFailedWrite = (reason: string): boolean =>
  reason === "write failed" || reason === "write refused" || reason === "superseded" || reason === "timed out";

// Keep a scan's writes separate from concurrent ticks, including writes through other store profiles.
const activeWrites = new AsyncLocalStorage<Set<Promise<void>>>();

/** The current scan's optional writes that have not settled, the records of their outcomes included. */
export const pendingOptionalWrites = (): readonly Promise<void>[] => [...(activeWrites.getStore() ?? [])];

export class OptionalWrites {
  private readonly pending = new Set<Promise<void>>();

  run<T>(work: () => T): T {
    return activeWrites.run(this.pending, work);
  }

  async drain(signal?: AbortSignal): Promise<void> {
    if (this.pending.size === 0 || signal?.aborted) return;
    // Each payload and its outcome have separate deadlines. Shutdown has one bound for all of them.
    const deadline = performance.now() + 2 * DETAIL_DEADLINE_MS;
    try {
      await beforeDeadline(
        async () => {
          while (this.pending.size && !signal?.aborted && performance.now() < deadline)
            await Promise.allSettled(this.pending);
        },
        deadline,
        signal,
      );
    } catch {
      // Expired or interrupted optional writes cannot change the run's result.
    }
  }
}

export function optionalWrite(
  write: () => Promise<string>,
  record: (outcome: WriteOutcome) => unknown,
  deadline = detailDeadline(),
): Promise<void> {
  const settled = beforeDeadline(write, deadline)
    .then(
      (reference): WriteOutcome =>
        reference === "refused" ? { state: "failed", reason: "write refused" } : { state: "saved", reference },
      (error): WriteOutcome => ({
        state: "failed",
        reason:
          error instanceof DeadlineExpired
            ? "timed out"
            : isStateError(error, "STATE_PRECONDITION_FAILED")
              ? "superseded"
              : isStateError(error, "STATE_OVERWRITE_REFUSED")
                ? "write refused"
                : "write failed",
      }),
    )
    .then((outcome) => beforeDeadline(async () => record(outcome), detailDeadline()))
    .then(
      () => undefined,
      () => undefined,
    );
  const pending = activeWrites.getStore();
  if (pending) {
    pending.add(settled);
    void settled.then(() => pending.delete(settled));
  }
  return settled;
}

export function newOutcome(deadline = detailDeadline(), id: string = randomUUID()) {
  const expires = Date.now() + Math.max(0, Math.ceil(deadline - performance.now()));
  return { id, deadline, reference: `outcome:${expires}:${id}` };
}
const outcomeId = (reference: string) => /^outcome:(\d{13}):([0-9a-f-]{36}|[0-9A-HJKMNP-TV-Z]{26})$/.exec(reference);

export async function resolveOutcome(
  reference: string | undefined,
  get: (id: string) => Promise<Uint8Array | null>,
  deadline?: number,
  expectedId?: string,
): Promise<string | undefined> {
  const match = reference && outcomeId(reference);
  if (!match) return reference;
  if (expectedId && expectedId !== match[2]) return "not saved: invalid reference";
  const read = await readDetails(WriteOutcome, () => get(match[2] as string), undefined, deadline);
  if ("reason" in read) {
    const reason =
      read.reason === "object missing"
        ? Date.now() < Number(match[1])
          ? "pending"
          : "outcome not recorded"
        : read.reason;
    return `not saved: ${reason}`;
  }
  return read.value.state === "saved" ? read.value.reference : `not saved: ${read.value.reason}`;
}

export function unavailableDetails(reference?: string): DetailFailure | undefined {
  if (reference === "unread") return "write failed";
  if (!reference?.startsWith("not saved: ")) return undefined;
  return DetailFailure.safeParse(reference.slice("not saved: ".length)).data ?? "invalid reference";
}

export const detailWords = (reason: string): string =>
  reason === "pending"
    ? "check is still pending."
    : reason === "outcome not recorded"
      ? "outcome was not recorded."
      : isFailedWrite(reason)
        ? `not saved: ${reason}.`
        : `could not be read (${reason}).`;

export class DetailReadError extends Error {
  constructor(readonly reason: DetailFailure) {
    super(reason);
  }
}

export function detailReason(error: unknown): DetailFailure {
  if (error instanceof DetailReadError) return error.reason;
  if (error instanceof SyntaxError) return "invalid JSON";
  if (error instanceof DeadlineExpired) return "read timed out";
  if (isStateError(error, "STATE_OBJECT_INVALID"))
    return error.cause instanceof SyntaxError ? "invalid JSON" : "invalid fields";
  return "read failed";
}

export async function readListingPage<T>(
  list: () => Promise<T>,
  deadline: number,
  signal?: AbortSignal,
): Promise<{ value: T } | { reason: DetailFailure }> {
  signal?.throwIfAborted();
  try {
    const value = await beforeDeadline(list, deadline, signal);
    signal?.throwIfAborted();
    return { value };
  } catch (error) {
    if (signal?.aborted) throw error;
    return { reason: detailReason(error) };
  }
}

export async function readDetails<S extends z.ZodType>(
  schema: S,
  get: () => Promise<Uint8Array | null>,
  digest?: string,
  deadline = detailDeadline(),
): Promise<{ value: z.output<S> } | { reason: z.infer<typeof DetailFailure> }> {
  let bytes: Uint8Array | null;
  try {
    bytes = await beforeDeadline(get, deadline);
  } catch (error) {
    return { reason: detailReason(error) };
  }
  if (!bytes) return { reason: "object missing" };
  let raw: unknown;
  try {
    raw = parseUnknown(Buffer.from(bytes).toString("utf8"));
  } catch {
    return { reason: "invalid JSON" };
  }
  if (digest && sha256Hex(bytes) !== digest) return { reason: "checksum mismatch" };
  const parsed = schema.safeParse(raw);
  return parsed.success ? { value: parsed.data } : { reason: "invalid fields" };
}
