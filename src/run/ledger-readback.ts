import type { RunLedgerRecord } from "../model/ledger.js";
import type { ObsLog } from "../obs/log.js";
import type { LedgerStreamRead } from "../state/ledger.js";

// The run's own ledger record, read back after the write before its cases are published (persist_post). CloudWatch
// Logs does not promise that a record it accepted can be read at once, so the read is tried again with backoff for a
// bounded time. "Not there yet" is waited for; "a different record" or a refused stream is final at once. Whatever
// holds publication is logged with its reason, never silent (LIVE-DIAGNOSIS fault 1).

/** Why a run's cases were not published after its ledger write. */
export const READBACK_HOLD_CODES = [
  // the stream still held no record when the wait ran out.
  "LEDGER_READBACK_EMPTY",
  // the last read failed (the stream could not be read) when the wait ran out.
  "LEDGER_READBACK_ERROR",
  // the stream holds another record for this run, or a rewritten one.
  "LEDGER_READBACK_MISMATCH",
  // the stream was refused (flooded, or a time ahead of AWS's).
  "LEDGER_READBACK_REFUSED",
] as const;
export type ReadbackHoldCode = (typeof READBACK_HOLD_CODES)[number];

export type ReadbackVerdict =
  | { readonly kind: "committed"; readonly tries: number; readonly waited_ms: number }
  | { readonly kind: "held"; readonly code: ReadbackHoldCode; readonly tries: number; readonly waited_ms: number };

/** The longest the read-back waits for the record to appear, and the waits between tries, in milliseconds. */
export const READBACK_BUDGET_MS = 12_000;
export const READBACK_WAITS_MS: readonly number[] = [250, 500, 1000, 2000, 3000, 4000];

export interface ReadbackClock {
  now(): number;
  sleep(ms: number): Promise<void>;
}

/**
 * Reads the run's stream until the record that was written is there, or the wait runs out. `expected` is the seal of the
 * record the run wrote (its `rc.hash`).
 */
export async function readBackRecord(
  read: () => Promise<LedgerStreamRead>,
  expected: string | undefined,
  clock: ReadbackClock,
  budgetMs = READBACK_BUDGET_MS,
  onError: (e: unknown) => void = () => undefined,
): Promise<ReadbackVerdict> {
  const start = clock.now();
  let tries = 0;
  let last: "empty" | "error" = "empty";
  for (;;) {
    tries += 1;
    let got: LedgerStreamRead | null = null;
    try {
      got = await read();
    } catch (e) {
      last = "error";
      onError(e);
    }
    const waited = () => Math.max(0, clock.now() - start);
    if (got !== null) {
      if (got.refused !== null) return { kind: "held", code: "LEDGER_READBACK_REFUSED", tries, waited_ms: waited() };
      if (got.rewritten) return { kind: "held", code: "LEDGER_READBACK_MISMATCH", tries, waited_ms: waited() };
      const record: RunLedgerRecord | null = got.record;
      if (record !== null) {
        return record.rc !== undefined && expected !== undefined && record.rc.hash === expected
          ? { kind: "committed", tries, waited_ms: waited() }
          : { kind: "held", code: "LEDGER_READBACK_MISMATCH", tries, waited_ms: waited() };
      }
      last = "empty";
    }
    const wait = READBACK_WAITS_MS[Math.min(tries - 1, READBACK_WAITS_MS.length - 1)] ?? 1000;
    if (waited() + wait > budgetMs) {
      return {
        kind: "held",
        code: last === "error" ? "LEDGER_READBACK_ERROR" : "LEDGER_READBACK_EMPTY",
        tries,
        waited_ms: waited(),
      };
    }
    await clock.sleep(wait);
  }
}

/** The hold, in the run's log: its reason, how often the record was read and how long the read waited. */
export function logHold(log: Pick<ObsLog, "warn">, verdict: ReadbackVerdict | { kind: "not_written" }): void {
  if (verdict.kind === "committed") return;
  if (verdict.kind === "not_written") {
    log.warn("cases.publication_held", { code: "CASES_NOT_SEALED" });
    return;
  }
  log.warn("cases.publication_held", { code: verdict.code, tries: verdict.tries, waited_ms: verdict.waited_ms });
}
