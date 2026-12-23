import canonicalize from "canonicalize";
import type { Finding } from "../model/finding.js";
import { type Coverage, chainHash, GENESIS_CHAIN_HASH } from "../model/manifest.js";
import { type RunId, type Sha256Hex, sha256Hex } from "../model/primitives.js";

// RFC 8785 canonical JSON; undefined has no canonical form and is a programming error.
export function canonicalJson(value: unknown): string {
  const s = canonicalize(value);
  if (s === undefined) throw new TypeError("value has no canonical JSON form");
  return s;
}

function byFindingId(a: Finding, b: Finding): number {
  return a.finding_id < b.finding_id ? -1 : a.finding_id > b.finding_id ? 1 : 0;
}

// report_hash = sha256(RFC8785(findings)). Findings are ordered by finding_id first: rule evaluation order is an
// implementation detail and must never move the chain.
export function reportHash(findings: readonly Finding[]): Sha256Hex {
  return sha256Hex(canonicalJson([...findings].sort(byFindingId)));
}

export function coverageHash(coverage: Coverage): Sha256Hex {
  return sha256Hex(canonicalJson(coverage));
}

export interface ChainLink {
  run_id: RunId;
  prev_chain_hash: Sha256Hex;
  report_hash: Sha256Hex;
  chain_hash: Sha256Hex;
}

// The link this run appends: `prev` is the ledger head's chain_hash, or null on BOOTSTRAP.
export function linkChain(prev: Sha256Hex | null, report: Sha256Hex, runId: RunId): ChainLink {
  const prev_chain_hash = prev ?? GENESIS_CHAIN_HASH;
  return { run_id: runId, prev_chain_hash, report_hash: report, chain_hash: chainHash(prev_chain_hash, report, runId) };
}

// `key_identity` is the one break `verifyChain` cannot reach: it compares payloads, and this is a manifest whose
// payload names a run other than the key it was stored under. `walkChain` holds the key beside the payload and is
// the only place that can see it (state/verify.ts).
export type ChainBreak = "self_hash" | "prev_link" | "genesis" | "order" | "key_identity";

export type ChainVerdict = { ok: true; length: number } | { ok: false; run_id: RunId; reason: ChainBreak };

// Recomputes a chain oldest → newest: every link hashes correctly, links its predecessor, and run ids ascend.
// `expect_genesis` asserts the first link is the first run ever; a windowed listing leaves it off.
export function verifyChain(links: readonly ChainLink[], opts: { expect_genesis?: boolean } = {}): ChainVerdict {
  let prev: ChainLink | undefined;
  for (const link of links) {
    if (link.chain_hash !== chainHash(link.prev_chain_hash, link.report_hash, link.run_id)) {
      return { ok: false, run_id: link.run_id, reason: "self_hash" };
    }
    if (prev === undefined) {
      if (opts.expect_genesis === true && link.prev_chain_hash !== GENESIS_CHAIN_HASH) {
        return { ok: false, run_id: link.run_id, reason: "genesis" };
      }
    } else {
      if (link.run_id <= prev.run_id) return { ok: false, run_id: link.run_id, reason: "order" };
      if (link.prev_chain_hash !== prev.chain_hash) return { ok: false, run_id: link.run_id, reason: "prev_link" };
    }
    prev = link;
  }
  return { ok: true, length: links.length };
}

// The newest chained run of a profile (step 1): the run id of the newest record the run ledger's CloudWatch Logs stream
// holds, as `walkChain` takes `newest_recorded`. Never a bucket listing: a manifest anyone with a bucket write can add
// is not a chained run. The hourly profile reads the full run's trusted state through this, from the full profile's
// ledger (I6).
export async function newestChainedRun(ledger: {
  latestCwlRecord(): Promise<{ record: { run_id: RunId } | null }>;
}): Promise<RunId | null> {
  return (await ledger.latestCwlRecord()).record?.run_id ?? null;
}
