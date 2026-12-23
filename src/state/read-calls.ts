import type { WardenConfig } from "../model/config.js";
import { type ReadKind, verifiedReadCalls } from "../model/read-calls.js";
import { coverageHash } from "./chain.js";
import type { StateStore } from "./s3.js";

// Bind the receipt to this installation's accepted full scan and clean authority generation.
export async function currentReadCalls(
  store: Pick<StateStore, "getLedgerHead" | "getManifest">,
  config: WardenConfig,
  now: number,
  signal?: AbortSignal,
): Promise<ReadKind[]> {
  try {
    const head = await store.getLedgerHead(signal);
    if (
      !head ||
      head.instance_id !== config.instance_id ||
      head.profile !== "full" ||
      head.state === "FAILED" ||
      head.authority?.generation !== config.authority.generation ||
      head.authority.degraded !== null ||
      !head.authority.head_hash ||
      Date.parse(head.finished) > now ||
      now - Date.parse(head.finished) > 25 * 3_600_000
    )
      return [];
    const m = await store.getManifest(head.run_id, signal);
    if (
      !m ||
      m.instance_id !== head.instance_id ||
      m.profile !== "full" ||
      m.run_id !== head.run_id ||
      m.config_hash !== head.config_hash ||
      m.started !== head.started ||
      m.chain_hash !== head.chain_hash ||
      m.state === "FAILED" ||
      coverageHash(m.coverage) !== head.coverage_hash
    )
      return [];
    const reads = m.coverage.event_reads ?? [];
    if (reads.some((r) => Date.parse(r.to) > now || Date.parse(r.to) < Date.parse(head.started) - 2 * 3_600_000))
      return [];
    return verifiedReadCalls(reads, m.coverage.receipts, m.coverage.regions_by_account).filter(
      (f) =>
        f === "management" ||
        (config.cloudtrail.source !== "lookup" &&
          m.coverage.families?.some((row) => row.family === f && row.outcome === "ok")),
    );
  } catch {
    return [];
  }
}
