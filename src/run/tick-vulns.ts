import type { AdvisoriesFetchMode } from "../model/config.js";
import type { KnowledgeRecord } from "../model/knowledge.js";
import { RunObjectsList } from "../model/ledger.js";
import { stateKeys } from "../model/manifest.js";
import { type AccountId, type RunId, sha256Hex } from "../model/primitives.js";
import type { StateStore } from "../state/s3.js";
import { anchorOf, readTrusted } from "../state/trusted.js";
import { OpenState } from "../vulns/open.js";
import { VulnInventoryDoc } from "../vulns/read.js";
import { scanReadPass } from "./scan-read.js";
import { hitKey, TICK_VULN_HITS_MAX, TickVulnHits, tickVulnHitsKey } from "./tick-vuln-hits.js";
import { type AdvisorySources, KnowledgeState, runVulnChain } from "./vuln-chain.js";

// The tick's re-match: every tick, the inventory the newest chained full run matched is matched again against the
// newest advisory knowledge that verifies, so a new advisory needs no new estate read.

export const TICK_VULN_STATUSES = ["matched", "unchanged", "no_inventory", "no_knowledge", "unread"] as const;
export type TickVulnStatus = (typeof TICK_VULN_STATUSES)[number];

export interface TickVulns {
  status: TickVulnStatus;
  /** The full run whose inventory was re-matched, when one was. */
  run_id: RunId | null;
  resources: number;
  /** Affected matches now, and those among them the last full run's open matches did not hold. */
  affected: number;
  new_matches: number;
  source: KnowledgeRecord["source"];
  /** the cycle's object of new matches: written (or already there), none to write, or the put failed. */
  recorded?: "written" | "unwritten";
}

/** where a cycle's new matches are written once, and the keyring their identities are hashed under. */
export interface TickVulnRecorder {
  prefix: string;
  putBytesOnce(key: string, bytes: Uint8Array, contentType: string): Promise<unknown>;
  keyed: (value: string) => string;
}

export interface TickVulnDeps {
  store: Pick<
    StateStore,
    "getLedgerHead" | "getManifest" | "getJson" | "getBytes" | "getJsonVersion" | "currentVersion" | "scope"
  >;
  /** The advisory sources, verified against the given adopted release's stocked root chain. */
  advisories: (release_sha256: string | null) => Promise<AdvisorySources | null>;
  hub: AccountId;
  mode: AdvisoriesFetchMode;
  now: () => Date;
  /** absent, the new matches are counted and not recorded (a test, or an install with no state store). */
  recorder?: TickVulnRecorder;
}

const none = (status: TickVulnStatus, run_id: RunId | null = null): TickVulns => ({
  status,
  run_id,
  resources: 0,
  affected: 0,
  new_matches: 0,
  source: "none",
});

/** One re-match. Never throws: a read that fails is `unread`, and the tick says so. */
export async function tickRematch(d: TickVulnDeps, cycle?: string): Promise<TickVulns> {
  try {
    const head = await scanReadPass("vulns_state", () => d.store.getLedgerHead());
    if (head === null) return none("no_inventory");
    const run = head.run_id as RunId;
    const manifest = await scanReadPass("vulns_state", () => d.store.getManifest(run));
    if (manifest === null) return none("no_inventory", run);
    const key = stateKeys.vulnsInventory(d.store.scope, run);
    const listed = (
      await scanReadPass("vulns_state", () => d.store.getJson(RunObjectsList, stateKeys.objects(d.store.scope, run)))
    )?.find((o) => o.key === key);
    if (listed === undefined) return none("no_inventory", run);
    const bytes = await scanReadPass("vulns_state", () => d.store.getBytes(key));
    // A write-once object that does not hash to its listed entry is not the one the run wrote: nothing is matched.
    if (bytes === null || sha256Hex(bytes) !== listed.sha256) return none("unread", run);
    const doc = VulnInventoryDoc.parse(JSON.parse(Buffer.from(bytes).toString("utf8")));
    const prior = await readTrusted(
      d.store as StateStore,
      anchorOf(manifest),
      "vuln_knowledge",
      stateKeys.knowledgeState(d.store.scope),
      KnowledgeState,
    );
    const w = manifest.knowledge?.watermark ?? null;
    const r = await runVulnChain({
      sources: await d.advisories(doc.release_sha256),
      platforms: [],
      inventory: doc.inventory,
      now: d.now(),
      hub: d.hub,
      mode: d.mode,
      prior: prior.value,
      sealed: w,
    });
    if (r.record.source === "none") return { ...none("no_knowledge", run), resources: doc.inventory.length };
    const open = await scanReadPass("vulns_state", () =>
      d.store.getJson(OpenState, stateKeys.vulnsOpen(d.store.scope)),
    ).catch(() => null);
    const known = new Set((open?.open ?? []).map((o) => `${o.resource}\u0000${o.advisory}`));
    const affected = r.matches.filter((m) => m.status === "affected");
    const fresh = affected.filter((m) => !known.has(`${m.resource}\u0000${m.advisory}`));
    const out: TickVulns = {
      status: "matched",
      run_id: run,
      resources: doc.inventory.length,
      affected: affected.length,
      new_matches: fresh.length,
      source: r.record.source,
    };
    if (fresh.length === 0 || d.recorder === undefined || cycle === undefined) return out;
    return { ...out, recorded: await record(d.recorder, cycle, d.now(), run, fresh) };
  } catch {
    return none("unread");
  }
}

async function record(
  r: TickVulnRecorder,
  cycle: string,
  now: Date,
  run: RunId,
  fresh: readonly { resource: string; advisory: string }[],
): Promise<"written" | "unwritten"> {
  try {
    const hits = [...new Set(fresh.map((m) => hitKey(r.keyed, m.resource, m.advisory)))].sort();
    const doc = TickVulnHits.parse({
      v: 1,
      cycle,
      at: now.toISOString(),
      run_id: run,
      hits: hits.slice(0, TICK_VULN_HITS_MAX),
      cut: Math.max(0, hits.length - TICK_VULN_HITS_MAX),
    });
    // Once per cycle (If-None-Match): the same bytes again are the put that already landed.
    await r.putBytesOnce(
      `${r.prefix}/${tickVulnHitsKey(cycle)}`,
      Buffer.from(`${JSON.stringify(doc)}\n`, "utf8"),
      "application/json",
    );
    return "written";
  } catch {
    // The next full run matches these itself; only the earlier date is lost.
    return "unwritten";
  }
}

/**
 * The tick's re-match, once per change: the knowledge's head object and the full run it re-matches are the memo's key,
 * so a tick that finds neither changed answers `unchanged` with the last counts instead of streaming the shards again.
 */
export function memoRematch(
  d: TickVulnDeps & { headSha: () => Promise<string | null> },
): (cycle?: string) => Promise<TickVulns> {
  let last: { key: string; out: TickVulns } | null = null;
  return async (cycle?: string) => {
    const [head, sha] = await Promise.all([
      scanReadPass("vulns_state", () => d.store.getLedgerHead()).catch(() => null),
      d.headSha().catch(() => null),
    ]);
    const key = head === null || sha === null ? null : `${head.run_id}\u0000${sha}`;
    // An unchanged re-match finds what the cycle that recorded it found: that object already says so.
    if (
      key !== null &&
      last !== null &&
      last.key === key &&
      last.out.status === "matched" &&
      last.out.recorded !== "unwritten"
    ) {
      const { recorded: _, ...was } = last.out;
      return { ...was, status: "unchanged" };
    }
    const out = await tickRematch(d, cycle);
    if (key !== null) last = { key, out };
    return out;
  };
}
