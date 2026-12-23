import { type LaneReceipt, parseReceipt } from "../../lane/receipt.js";
import type { ConsoleDeps } from "../types.js";

export const CASE_RECORD_AGE_MS = 15 * 60_000;

export type LaneCycle = { kind: "unread"; warning?: string } | { kind: "observed" | "behind" | "stalled"; at: string };

/** Use the newest bounded cycle receipt, including its failures. A recent request is no evidence of delivery. */
export async function readCaseLane(deps: Pick<ConsoleDeps, "laneHealth">, now: number): Promise<LaneCycle> {
  const read = await deps.laneHealth?.().catch(() => null);
  if (read?.receiptsIncomplete) {
    const warning = read.warnings?.[0];
    return { kind: "unread", ...(warning && { warning }) };
  }
  const top = read?.receipts
    .slice(0, 2_000)
    .map(parseReceipt)
    .filter((receipt): receipt is LaneReceipt => receipt !== null && Date.parse(receipt.ended) <= now)
    .sort((a, b) => Date.parse(b.ended) - Date.parse(a.ended))[0];
  if (top === undefined) return { kind: "unread" };
  const at = top.ended;
  if (now - Date.parse(at) >= CASE_RECORD_AGE_MS) return { kind: "stalled", at };
  if (
    top.oldest_age_s * 1_000 >= CASE_RECORD_AGE_MS ||
    top.receive_fault !== undefined ||
    (top.startup_refused ?? 0) > 0 ||
    (top.faults?.receive ?? 0) > 0 ||
    (top.faults?.persist ?? 0) > 0
  )
    return { kind: "behind", at };
  return { kind: "observed", at };
}
