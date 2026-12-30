import { parseHead } from "../advisories/format.js";
import type { AdvisoriesFetchMode } from "../model/config.js";
import type { KnowledgeRecord } from "../model/knowledge.js";
import { RunObjectsList } from "../model/ledger.js";
import { stateKeys } from "../model/manifest.js";
import { type AccountId, type RunId, sha256Hex } from "../model/primitives.js";
import type { KeyedHasher } from "../normalise/handles.js";
import type { HeldRead } from "../state/held.js";
import type { StateStore } from "../state/s3.js";
import { anchorOf, readTrusted } from "../state/trusted.js";
import { OpenState } from "../vulns/open.js";
import {
  firstKnowledgeOf,
  isDated,
  readFirstKnowledge,
  readFirstMatch,
  readFirstView,
  VulnInventoryDoc,
} from "../vulns/read.js";
import { firstMatchView, writeFirstKnowledge, writeFirstMatch } from "./first-match.js";
import { floorOf, readListFloor, type WalkedRuns } from "./list-floor.js";
import { scanReadPass } from "./scan-read.js";
import { hitKey, readTickVulnHits, TICK_VULN_HITS_MAX, TickVulnHits, tickVulnHitsKey } from "./tick-vuln-hits.js";
import { type AdvisorySources, KnowledgeState, runVulnChain } from "./vuln-chain.js";

// The tick's re-match: every tick, the inventory the newest chained full run matched is matched again against the
// newest advisory knowledge that verifies, so a new advisory needs no new estate read. A full run that could match
// nothing (it ran before the first signature, or before the first advisory list) gets its first match here, and that one
// is written for the page (first-match.ts).

export const TICK_VULN_STATUSES = ["matched", "unchanged", "no_inventory", "no_knowledge", "unread"] as const;
export type TickVulnStatus = (typeof TICK_VULN_STATUSES)[number];

export interface TickVulns {
  status: TickVulnStatus;
  /** The full run whose inventory was re-matched, when one was. */
  run_id: RunId | null;
  resources: number;
  /** Affected matches now; null when only that this list was matched before is known, not what it found. */
  affected: number | null;
  /** Those this tick was the first to find, which the last full run's open matches did not hold. */
  new_matches: number;
  source: KnowledgeRecord["source"];
  /** the cycle's object of new matches: written (or already there), none to write, or the put failed. */
  recorded?: "written" | "unwritten";
  /** the list matched, with the page's view for a run that matched nothing itself: written, or the put failed. */
  published?: "written" | "unwritten";
}

/** where a cycle's new matches are written once, and the keyring their identities are hashed under. */
export interface TickVulnRecorder {
  prefix: string;
  putBytesOnce(key: string, bytes: Uint8Array, contentType: string): Promise<unknown>;
  keyed: (value: string) => string;
}

/** What a full run's first match is built from and written with. */
export interface TickFirstMatch {
  /** The full run's sealed snapshot records and receipts (VULN_VIEW_KINDS). */
  held: () => Promise<HeldRead>;
  store: Pick<StateStore, "putJson" | "putVersionedJsonForMerge" | "scope">;
  keyed: KeyedHasher;
}

export interface TickVulnDeps {
  store: Pick<
    StateStore,
    | "getLedgerHead"
    | "getManifest"
    | "getJson"
    | "getBytes"
    | "getJsonVersion"
    | "currentVersion"
    | "listKeys"
    | "listRuns"
    | "prefix"
    | "readVersionedJsonForMerge"
    | "scope"
  >;
  /** The advisory sources, verified against the given adopted release's stocked root chain. */
  advisories: (release_sha256: string | null) => Promise<AdvisorySources | null>;
  /**
   * The release the authority ledger has adopted now, from a fold that verified; null before the first signature and
   * whenever the fold does not stand. Asked only for a run that ran before one was adopted.
   */
  adopted?: () => Promise<string | null>;
  /** The list's head object as the advisory bucket holds it now. Asked only once the run's release is known. */
  listHead?: () => Promise<ListHead | null>;
  hub: AccountId;
  mode: AdvisoriesFetchMode;
  now: () => Date;
  /** absent, the new matches are counted and not recorded (a test, or an install with no state store). */
  recorder?: TickVulnRecorder;
  /** absent, what the tick matched is counted and not kept. */
  first?: TickFirstMatch;
}

const none = (status: TickVulnStatus, run_id: RunId | null = null): TickVulns => ({
  status,
  run_id,
  resources: 0,
  affected: 0,
  new_matches: 0,
  source: "none",
});

/** The advisory list's head object now, unverified: its bytes, and its signed body as the chain names an accepted one. */
export interface ListHead {
  file_sha256: string;
  body_sha256: string | null;
}

export function listHeadOf(bytes: Uint8Array): ListHead {
  const p = parseHead(bytes);
  return { file_sha256: sha256Hex(bytes), body_sha256: p.ok ? sha256Hex(p.file.canonical) : null };
}

const matchKey = (m: { resource: string; advisory: string }): string => `${m.resource}\u0000${m.advisory}`;

// The newer of the two lists stood on so far is what the next match starts from.
const newer = (run: KnowledgeState | null, first: KnowledgeState | null): KnowledgeState | null =>
  first !== null && (run === null || (first.held?.feedSeq ?? 0) >= (run.held?.feedSeq ?? 0)) ? first : run;

/** What one process knows from its checks so far: the older runs it read, and what the last check left on record. */
interface CheckMemory {
  walked: WalkedRuns;
  /**
   * `pair`: the list and the page's view of it; `list`: the list alone, for a run with a view of its own; `own`: what
   * the run itself left, with nothing of a check beside it. Null: no signed list's match is on record.
   */
  kept: "pair" | "list" | "own" | null;
}

/** Whether what the last check left is still there and the page can show it. */
async function stillKept(d: TickVulnDeps, run: RunId, kept: CheckMemory["kept"]): Promise<boolean> {
  if (kept === null) return false;
  if (kept === "own") return true;
  if (kept === "list")
    return (await scanReadPass("vulns_state", () => readFirstKnowledge(d.store, d.store.scope, run))).read;
  const pair = await scanReadPass("vulns_state", () => readFirstMatch(d.store, d.store.scope, run));
  return pair.read && isDated(pair.value.knowledge);
}

/**
 * One re-match. Never throws: a read that fails is `unread`, and the tick says so. A list the run or a check already
 * matched this inventory on is not matched again, whichever pod did it.
 */
export async function tickRematch(
  d: TickVulnDeps,
  cycle?: string,
  memory: CheckMemory = { walked: new Map(), kept: null },
): Promise<TickVulns> {
  memory.kept = null;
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
    const own = manifest.knowledge;
    // The run matched nothing of its own, so there is no result of it for the page to show.
    const unmatched = own === undefined || own.source === "none";
    // Nothing is matched before the first signature: only the release a person approved says which list to trust. Until
    // then nothing of the advisory bucket is read, the list's head included.
    const release = doc.release_sha256 ?? (unmatched ? ((await d.adopted?.()) ?? null) : null);
    if (unmatched && release === null) return { ...none("no_knowledge", run), resources: doc.inventory.length };
    const stored = await scanReadPass("vulns_state", () =>
      d.store.readVersionedJsonForMerge(KnowledgeState, stateKeys.firstMatchKnowledge(d.store.scope, run)),
    );
    const mine = stored.etag === null ? null : firstKnowledgeOf(stored.value);
    // What the checks matched before is there and does not say which list: an older one could pass for new.
    if (stored.etag !== null && mine === null) return none("unread", run);
    const shown = unmatched && mine !== null ? await readFirstView(d.store, d.store.scope, run, mine) : null;
    const view = shown?.read === true ? shown.value : null;
    // A pair the page cannot show is matched again, which writes it whole.
    const shows = view !== null && mine !== null && isDated(mine);
    const list = (await d.listHead?.().catch(() => null)) ?? null;
    const stood = mine?.chain.last.sha256 ?? (own?.source === "feed" ? own.watermark?.head_sha256 : undefined);
    if (list?.body_sha256 != null && stood === list.body_sha256 && (!unmatched || shows)) {
      memory.kept = unmatched ? "pair" : mine === null ? "own" : "list";
      return {
        status: "unchanged",
        run_id: run,
        resources: doc.inventory.length,
        affected: view?.view.items.length ?? null,
        new_matches: 0,
        source: "feed",
      };
    }
    const prior = await readTrusted(
      d.store as StateStore,
      anchorOf(manifest),
      "vuln_knowledge",
      stateKeys.knowledgeState(d.store.scope),
      KnowledgeState,
    );
    const floor = await readListFloor(d.store, run, memory.walked);
    if (floor === null) return none("unread", run);
    const sources = await d.advisories(release);
    const now = d.now();
    const from = newer(prior.value, mine);
    const r = await runVulnChain({
      sources,
      platforms: [],
      inventory: doc.inventory,
      now,
      hub: d.hub,
      mode: d.mode,
      prior: from,
      sealed: await floorOf({ sealed: own?.watermark ?? null, floor, prior: from, sources, now }),
    });
    if (r.record.source === "none") return { ...none("no_knowledge", run), resources: doc.inventory.length };
    const open = await scanReadPass("vulns_state", () =>
      d.store.getJson(OpenState, stateKeys.vulnsOpen(d.store.scope)),
    ).catch(() => null);
    const known = new Set([...(open?.open ?? []), ...(view?.view.items ?? []).map((i) => i.match)].map(matchKey));
    const affected = r.matches.filter((m) => m.status === "affected");
    const fresh = await unseen(
      d,
      manifest.finished,
      affected.filter((m) => !known.has(matchKey(m))),
    );
    const out: TickVulns = {
      status: "matched",
      run_id: run,
      resources: doc.inventory.length,
      affected: affected.length,
      new_matches: fresh.length,
      source: r.record.source,
    };
    if (fresh.length > 0 && d.recorder !== undefined && cycle !== undefined)
      out.recorded = await record(d.recorder, cycle, d.now(), run, fresh);
    // Only the signed list itself: what the release shipped with is no answer about today's flaws. The new matches are
    // recorded before it, because a list kept as matched is not matched again.
    if (r.record.source !== "feed" || r.next === null || out.recorded === "unwritten") return out;
    if (d.first === undefined) {
      if (!unmatched) memory.kept = "own";
      return out;
    }
    const { store } = d.first;
    const next = r.next;
    let write = () => writeFirstKnowledge(store, run, next, stored.etag);
    if (unmatched) {
      const held = await d.first.held();
      if (held.status !== "read" || held.run_id !== run) return none("unread", run);
      const built = firstMatchView({
        doc,
        held,
        matches: r.matches,
        advisories: r.advisories,
        keyed: d.first.keyed,
        hub: d.hub,
        now: d.now(),
      });
      write = () => writeFirstMatch(store, built.view, next, stored.etag);
    }
    // A scan that finished meanwhile is the one to match now: the lists on record for an earlier run stay as it read them.
    const at = await scanReadPass("vulns_state", () => d.store.getLedgerHead());
    out.published =
      at?.run_id !== run
        ? "unwritten"
        : await write().then(
            () => "written" as const,
            // The next tick matches again and writes it.
            () => "unwritten" as const,
          );
    if (out.published === "written") memory.kept = unmatched ? "pair" : "list";
    return out;
  } catch {
    return none("unread");
  }
}

/** Those of `found` no check since the run recorded: the record outlasts the list, the view and the pod that made it. */
async function unseen<M extends { resource: string; advisory: string }>(
  d: TickVulnDeps,
  since: string,
  found: M[],
): Promise<M[]> {
  const { recorder } = d;
  if (recorder === undefined || found.length === 0) return found;
  // One that does not read counts a match again; the next full run dates each from the earliest.
  const { first_seen } = await readTickVulnHits(d.store, Date.parse(since), d.now().getTime());
  return found.filter((m) => !first_seen.has(hitKey(recorder.keyed, m.resource, m.advisory)));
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
 * The tick's re-match, once per change: the full run it re-matched and the list's head object are the memo's key, so a
 * tick that finds neither changed, and what it left still there, answers `unchanged` with the last count. Only a
 * run already matched here is looked up by its list; whether any other may read one is for tickRematch to say.
 */
export function memoRematch(
  d: TickVulnDeps & { listHead: () => Promise<ListHead | null> },
): (cycle?: string) => Promise<TickVulns> {
  let last: { file: string; out: TickVulns } | null = null;
  const memory: CheckMemory = { walked: new Map(), kept: null };
  return async (cycle?: string) => {
    // One read of the list's head per tick, whoever asks first.
    const asked: { list?: Promise<ListHead | null> } = {};
    const listHead = (): Promise<ListHead | null> => {
      asked.list ??= d.listHead().catch(() => null);
      return asked.list;
    };
    if (last !== null) {
      const head = await scanReadPass("vulns_state", () => d.store.getLedgerHead()).catch(() => null);
      const run = last.out.run_id;
      const same = run !== null && head?.run_id === run && (await listHead())?.file_sha256 === last.file;
      if (same && (await stillKept(d, run, memory.kept))) {
        const { recorded: _, published: __, ...was } = last.out;
        return { ...was, status: "unchanged", new_matches: 0 };
      }
    }
    const out = await tickRematch({ ...d, listHead }, cycle, memory);
    const file = (await asked.list)?.file_sha256;
    // Only the signed list's match, with its record in place: one on the release's own list, or whose new matches or
    // list did not land, is made again.
    if (out.source === "feed" && memory.kept !== null && file !== undefined) last = { file, out };
    else last = null;
    return out;
  };
}
