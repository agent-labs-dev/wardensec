import { AwsError, TransportError } from "../awslite/http.js";
import { AwsCallError, isTransient } from "./aws-call.js";

const readDelays = [0, 1000, 2000, 4000, 8000];

export type ReconcileSleep = (ms: number) => Promise<void>;

export function transientRemovalRead(error: unknown): boolean {
  if (error instanceof AwsCallError) return isTransient(error.code, error.httpStatus);
  if (error instanceof AwsError) return isTransient(error.code, error.status);
  return error instanceof TransportError;
}

/** Retry observations only. Callers reconcile unknown sends before deciding whether to send again. */
export async function removalRead<T>(
  sleep: ReconcileSleep,
  read: () => Promise<T>,
  transient = transientRemovalRead,
): Promise<T> {
  for (const delay of readDelays) {
    if (delay > 0) await sleep(delay);
    try {
      return await read();
    } catch (error) {
      if (delay === readDelays.at(-1) || !transient(error)) throw error;
    }
  }
  throw new Error("Removal read stopped without an outcome.");
}

/** Observe once immediately and once at the boundary, with a separate attempt limit for stalled clocks. */
export async function pollRemoval<T>(o: {
  readonly now: () => number;
  readonly sleep: ReconcileSleep;
  readonly waitMs: number;
  readonly intervalMs: number;
  readonly observe: () => Promise<T | undefined>;
}): Promise<T | undefined> {
  const until = o.now() + o.waitMs;
  const attempts = Math.ceil(o.waitMs / o.intervalMs) + 1;
  for (let i = 0; i < attempts; i++) {
    const result = await o.observe();
    if (result !== undefined) return result;
    const left = until - o.now();
    if (left <= 0 || i + 1 === attempts) return undefined;
    await o.sleep(Math.min(o.intervalMs, left));
  }
  return undefined;
}
