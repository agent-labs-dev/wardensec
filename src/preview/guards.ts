// What holds a preview back, read from the records that already say it. A guard that cannot be read answers null, which
// is a wait and not a no.

import { z } from "zod";
import type { PreviewGuards } from "./job.js";

const HOUR_MS = 3_600_000;
/** A lane whose oldest message is older than this is behind: well inside LANE_STALLED's 15 minutes, past its ~1 minute. */
export const PREVIEW_LANE_AGE_BUDGET_S = 120;
/** A lane that has written no receipt for this long is not draining at all (LANE_STALLED's own bound). */
export const PREVIEW_LANE_SILENT_MS = 15 * 60_000;

// The two numbers a lane receipt is read for (src/lane/receipt.ts writes the rest).
const ReceiptAge = z.looseObject({
  oldest_age_s: z.number().int().min(0),
  ended: z.string().regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/),
});

/** The reads the guards make (StateStore satisfies it). */
export interface PreviewGuardReads {
  readonly prefix: string;
  getLedgerHead(
    signal?: AbortSignal,
  ): Promise<{ agents?: { attack_mode?: { on: boolean } | undefined } | undefined } | null>;
  listKeys(
    dir: string,
    opts?: { maxPages?: number; keepPartial?: true; signal?: AbortSignal },
  ): Promise<{ keys: string[]; complete: boolean }>;
  getBytes(key: string, maxBytes?: number, signal?: AbortSignal): Promise<Uint8Array | null>;
}

function combineSignals(a: AbortSignal | undefined, b: AbortSignal | undefined): AbortSignal | undefined {
  if (a === undefined) return b;
  if (b === undefined || a === b) return a;
  return AbortSignal.any([a, b]);
}

function awaitGuard<T>(work: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return work;
  if (signal.aborted) {
    work.catch(() => undefined);
    return Promise.reject(signal.reason ?? new DOMException("The operation was aborted", "AbortError"));
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason ?? new DOMException("The operation was aborted", "AbortError"));
    signal.addEventListener("abort", onAbort, { once: true });
    work.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

function hourDir(prefix: string, ms: number): string {
  const d = new Date(ms).toISOString();
  return `${prefix}/lane/receipts/${d.slice(0, 4)}/${d.slice(5, 7)}/${d.slice(8, 10)}/${d.slice(11, 13)}/`;
}

/** What holds a preview back, from the records that say it. */
export function previewGuards(
  state: PreviewGuardReads,
  clock: () => number,
  defaultSignal?: AbortSignal,
): PreviewGuards {
  return {
    async underAttack(callSignal?: AbortSignal) {
      const signal = combineSignals(defaultSignal, callSignal);
      signal?.throwIfAborted();
      const head = await awaitGuard(state.getLedgerHead(signal), signal);
      signal?.throwIfAborted();
      return head?.agents?.attack_mode?.on === true;
    },
    async laneBehind(callSignal?: AbortSignal) {
      const signal = combineSignals(defaultSignal, callSignal);
      signal?.throwIfAborted();
      const now = clock();
      let newest: string | null = null;
      for (const ms of [now, now - HOUR_MS]) {
        signal?.throwIfAborted();
        const dir = hourDir(state.prefix, ms);
        const got = await awaitGuard(
          state.listKeys(dir, { maxPages: 2, keepPartial: true, ...(signal === undefined ? {} : { signal }) }),
          signal,
        );
        signal?.throwIfAborted();
        if (!got.complete) return null;
        const last = got.keys
          .filter((k) => k.startsWith(dir) && k.endsWith(".json"))
          .sort()
          .at(-1);
        if (last !== undefined && (newest === null || last > newest)) newest = last;
      }
      if (newest === null) return true;
      signal?.throwIfAborted();
      const bytes = await awaitGuard(state.getBytes(newest, 1_048_576, signal), signal);
      signal?.throwIfAborted();
      if (bytes === null) return null;
      let parsed: unknown;
      try {
        parsed = JSON.parse(Buffer.from(bytes).toString("utf8"));
      } catch {
        return null;
      }
      const r = ReceiptAge.safeParse(parsed);
      if (!r.success) return null;
      const receipt = r.data;
      if (now - Date.parse(receipt.ended) > PREVIEW_LANE_SILENT_MS) return true;
      return receipt.oldest_age_s > PREVIEW_LANE_AGE_BUDGET_S;
    },
  };
}
