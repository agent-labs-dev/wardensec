import { verifyDelegation } from "../advisories/delegation.js";
import { BOUNDS } from "../advisories/format.js";
import { OBJECTS } from "../advisories/store.js";
import type { SnapshotManifest } from "../model/manifest.js";
import type { RunId } from "../model/primitives.js";
import { isStateError } from "../state/errors.js";
import type { StateStore } from "../state/s3.js";
import { type FirstKnowledge, readFirstKnowledge } from "../vulns/read.js";
import { scanReadPass } from "./scan-read.js";
import type { AdvisorySources, ChainInput, KnowledgeState } from "./vuln-chain.js";

// The sequence no advisory list may be below. Full runs and 5-minute checks accept lists side by side, and what a run
// hands on in vulns/knowledge.json can fail to write. So the floor is read from what each of them recorded, run by run,
// and no run ends the walk because of how it ended itself.

/** A list as the floor names it. */
export type ListMark = NonNullable<ChainInput["sealed"]>;

/** The lists on record: the highest a run's manifest names, and each a check matched a run's inventory on. */
export interface ListFloor {
  sealed: ListMark | null;
  checked: FirstKnowledge[];
}

interface Stood {
  /** The run's own times and list, as its manifest names them; null when it left none this build can read. */
  run: { started: number; finished: number; feed: boolean; mark: ListMark | null } | null;
  checked: FirstKnowledge | null;
}

type Store = Pick<StateStore, "getJson" | "getManifest" | "listRuns" | "scope">;
/** Runs already read whose records no check writes any more, kept by one process. */
export type WalkedRuns = Map<RunId, Stood>;

/** A manifest another build wrote and this one cannot parse is passed over, as the baseline's selection does. */
async function manifestOf(store: Store, run: RunId): Promise<SnapshotManifest | null> {
  try {
    return await scanReadPass("vulns_state", () => store.getManifest(run));
  } catch (e) {
    if (isStateError(e, "STATE_OBJECT_INVALID")) return null;
    throw e;
  }
}

/** Null when a read fails, or the checks' list is there and does not read. */
async function stoodOf(store: Store, run: RunId, sealed: boolean): Promise<Stood | null> {
  try {
    const [m, first] = await Promise.all([
      sealed ? manifestOf(store, run) : null,
      scanReadPass("vulns_state", () => readFirstKnowledge(store, store.scope, run)),
    ]);
    if (!first.read && first.reason === "unreadable") return null;
    const checked = first.read ? first.value : null;
    if (m === null) return { run: null, checked };
    const mark = m.knowledge?.watermark ?? null;
    const [started, finished] = [Date.parse(m.started), Date.parse(m.finished)];
    return { run: { started, finished, feed: m.knowledge?.source === "feed", mark }, checked };
  } catch {
    return null;
  }
}

/** The higher of two lists, the first at the same sequence. */
export function higher(a: ListMark | null, b: ListMark | null): ListMark | null {
  return a === null || (b !== null && b.feed_seq > a.feed_seq) ? b : a;
}

/**
 * Every list the runs up to `newest` and the checks between them accepted, newest run first; null when one is on record
 * and does not read. A run that accepted a list was held to every list of the runs that ended before it started. A check
 * may still have written beside such a run while it worked, so the walk ends only behind a second one, which had ended
 * by then. A run that accepted nothing proves nothing, and the walk goes on past it.
 */
export async function readListFloor(
  store: Store,
  newest: RunId | null,
  walked: WalkedRuns = new Map(),
): Promise<ListFloor | null> {
  const out: ListFloor = { sealed: null, checked: [] };
  try {
    const listed = await scanReadPass("vulns_state", () => store.listRuns());
    const runs = listed.filter((r) => newest === null || r.run_id <= newest);
    const settled = runs.filter((r) => r.manifest)[1]?.run_id;
    const accepted: number[] = [];
    // Read a few at a time and then more: the walk ends within a few runs unless none of them accepted a list.
    for (let from = 0, n = 4; from < runs.length; from += n, n = Math.min(n * 2, 32)) {
      const stood = await Promise.all(
        runs.slice(from, from + n).map(async ({ run_id, manifest }) => {
          const s = walked.get(run_id) ?? (await stoodOf(store, run_id, manifest));
          if (s !== null && settled !== undefined && run_id < settled) walked.set(run_id, s);
          return s;
        }),
      );
      for (const s of stood) {
        if (s === null) return null;
        if (s.checked !== null) out.checked.push(s.checked);
        if (s.run === null) continue;
        const { started, finished, feed, mark } = s.run;
        const bound = accepted.some((later) => later >= finished);
        // A later run accepted its own list against this one: a lower one there replaced a chain whose key was revoked.
        if (!bound) out.sealed = higher(out.sealed, mark);
        if (!feed) continue;
        if (bound) return out;
        accepted.push(started);
      }
    }
    return out;
  } catch {
    return null;
  }
}

/** Whether a key that signed the list has been revoked since, by the root or by a newer verified delegation. */
async function revokedSince(k: FirstKnowledge, sources: AdvisorySources | null, now: Date): Promise<boolean> {
  const root = sources?.root ?? null;
  if (sources === null || root === null) return false;
  const { signers } = k.chain.last;
  if (signers.some((kid) => root.distrusted.has(kid) || root.current.distrust.has(kid))) return true;
  const bytes = await sources.objects.bytes(OBJECTS.delegation, BOUNDS.delegation).catch(() => null);
  const read = bytes === null ? null : verifyDelegation(bytes, root, now);
  if (!read?.ok || read.delegation.serial <= (k.held.delegation?.serial ?? 0)) return false;
  return signers.some((kid) => !read.delegation.active.has(kid));
}

/**
 * The floor for one match. A check's list binds unless a key that signed it was revoked since: a forged high sequence
 * must not hold back the feed that replaces it. The list the match goes on from always binds: the chain itself settles
 * that one (advisories/store.ts).
 */
export async function floorOf(i: {
  sealed: ListMark | null;
  floor: ListFloor;
  prior: KnowledgeState | null;
  sources: AdvisorySources | null;
  now: Date;
}): Promise<ListMark | null> {
  const sealed = higher(i.sealed, i.floor.sealed);
  for (const k of [...i.floor.checked].sort((a, b) => b.held.feedSeq - a.held.feedSeq)) {
    const mark = { feed_seq: k.held.feedSeq, head_sha256: k.chain.last.sha256 };
    if (sealed !== null && sealed.feed_seq >= mark.feed_seq) break;
    if (mark.head_sha256 === i.prior?.chain?.last.sha256 || !(await revokedSince(k, i.sources, i.now))) return mark;
  }
  return sealed;
}
