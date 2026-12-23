import type { AgentsBlock, IntelBlock, RunLedgerRecord } from "../../model/ledger.js";
import { GENESIS_CHAIN_HASH } from "../../model/manifest.js";
import type { Sha256Hex } from "../../model/primitives.js";
import { ulid } from "../../model/ulid.js";
import { BUCKET, fakeBucket, fakeLogGroup, INSTANCE, ledgerFor, silentLog } from "../../state/__fixtures__/fakes.js";
import { canonicalJson } from "../../state/chain.js";
import { Ledger } from "../../state/ledger.js";
import { StateStore } from "../../state/s3.js";

// A run ledger in the fakes for the tests: records appended in order, each chained to the one before, each ingested by
// "AWS" at the time the test names. Stream names carry ULIDs a minute before the ingestion.

export const NOW = Date.parse("2026-10-19T12:00:00.000Z");
export const HOUR = 3600 * 1000;
export const DAY = 24 * HOUR;

export function ledgerRig() {
  const trace: string[] = [];
  const bucket = fakeBucket(trace);
  const group = fakeLogGroup(trace);
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  const ledger = new Ledger({
    logs: group.client,
    store,
    instance_id: INSTANCE,
    clock: () => new Date(NOW),
    log: silentLog,
  });
  let prev: Sha256Hex = GENESIS_CHAIN_HASH;
  let seq = 0;
  const records: RunLedgerRecord[] = [];
  // Append one chained record ingested at `at`; `chained: false` writes a stream nobody links (a fork or a forgery).
  const append = (
    at: number,
    intel: IntelBlock,
    opts: { chained?: boolean; agents?: AgentsBlock } = {},
  ): RunLedgerRecord => {
    seq += 1;
    const runId = ulid(at - 60_000, new Uint8Array(10).fill(seq));
    const record = ledgerFor(
      runId,
      opts.chained === false ? ("e".repeat(64) as Sha256Hex) : prev,
      {
        started: new Date(at - 60_000).toISOString(),
        finished: new Date(at - 1000).toISOString(),
        intel,
        ...(opts.agents === undefined ? {} : { agents: opts.agents }),
      },
      createHashOf(seq),
    );
    const name = `${INSTANCE}/${runId}`;
    group.streams.set(name, [canonicalJson(record)]);
    group.stamps.set(name, [{ timestamp: at - 1000, ingestionTime: at }]);
    if (opts.chained !== false) {
      prev = record.chain_hash;
      records.push(record);
    }
    return record;
  };
  const head = (): RunLedgerRecord | null => records.at(-1) ?? null;
  return { trace, bucket, group, store, ledger, append, head };
}

function createHashOf(n: number): Sha256Hex {
  return n.toString(16).padStart(64, "0");
}

export function spent(usd: number, hits = 0): IntelBlock {
  return {
    usd,
    canary: { hits: Array.from({ length: hits }, () => ({ subject: "model", kind: "unclassified" as const })) },
  };
}
