import type {
  CandidateGroup,
  Eid,
  EventRecord,
  EvidenceRecord,
  Finding,
  FindingId,
  Gid,
  IsoDateTime,
  Tid,
} from "../model/index.js";
import { INTENT_ID_RULE } from "../model/intent-id.js";
import {
  eventKeys,
  findingKeys,
  KIND_PRIORITY,
  type LineageKey,
  lineageKeyId,
  postRevocationKeys,
  type RevocationPoint,
} from "./lineage.js";

// Stage 5b: deterministic candidate groups on lineage edges over the full window, computed before any model call.
export interface CorrelateBudget {
  max_groups: number;
}

export const DEFAULT_BUDGET: CorrelateBudget = { max_groups: 200 };

export interface CorrelateInput {
  findings: readonly Finding[];
  events: readonly EventRecord[];
  evidence: readonly EvidenceRecord[];
  revocations: readonly RevocationPoint[];
  window: [IsoDateTime, IsoDateTime];
  budget?: Partial<CorrelateBudget>;
}

export interface CorrelateOutput {
  groups: CandidateGroup[];
  assignments: Map<FindingId, Gid>;
  degraded: "GRAPH_BUDGET" | null;
}

interface Bucket {
  key: LineageKey;
  fids: Set<FindingId>;
  tids: Set<Tid>;
}

function compareKeys(a: LineageKey, b: LineageKey): number {
  const pa = KIND_PRIORITY[a.kind];
  const pb = KIND_PRIORITY[b.kind];
  if (pa !== pb) return pa - pb;
  return a.h < b.h ? -1 : a.h > b.h ? 1 : 0;
}

function sortStrings<T extends string>(xs: Iterable<T>): T[] {
  return [...xs].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function gidFor(index: number): Gid {
  return `g-${String(index + 1).padStart(2, "0")}`;
}

export function buildGroups(input: CorrelateInput): CorrelateOutput {
  const budget = { ...DEFAULT_BUDGET, ...input.budget };
  const events = [...input.events].sort((a, b) =>
    a.time < b.time ? -1 : a.time > b.time ? 1 : a.tid < b.tid ? -1 : a.tid > b.tid ? 1 : 0,
  );
  const eventByTid = new Map<Tid, EventRecord>(events.map((e) => [e.tid, e]));
  const evidenceByEid = new Map<Eid, EvidenceRecord>(input.evidence.map((r) => [r.eid, r]));
  const buckets = new Map<string, Bucket>();
  const bucket = (key: LineageKey): Bucket => {
    const id = lineageKeyId(key);
    let b = buckets.get(id);
    if (b === undefined) {
      b = { key, fids: new Set(), tids: new Set() };
      buckets.set(id, b);
    }
    return b;
  };

  for (const e of events) {
    for (const k of [...eventKeys(e), ...postRevocationKeys(e, input.revocations)]) bucket(k).tids.add(e.tid);
  }
  const idx = { events: eventByTid, evidence: evidenceByEid, revocations: input.revocations };
  const citedTids = new Map<FindingId, Tid[]>();
  for (const f of input.findings) {
    if (f.rule_id === INTENT_ID_RULE) continue;
    const cited = f.evidence.filter((c) => c.ref.startsWith("t/")).map((c) => c.ref as Tid);
    citedTids.set(f.finding_id, cited);
    for (const k of findingKeys(f, idx)) {
      const b = bucket(k);
      b.fids.add(f.finding_id);
      for (const t of cited) b.tids.add(t);
    }
  }

  const candidates = [...buckets.values()]
    .filter((b) => b.fids.size >= 2 || (b.fids.size >= 1 && b.tids.size >= 2))
    .sort((a, b) => compareKeys(a.key, b.key));

  // One group per distinct finding set; the highest-priority key names it.
  const seenSets = new Set<string>();
  const groups: CandidateGroup[] = [];
  for (const b of candidates) {
    const fids = sortStrings(b.fids);
    const signature = fids.join(",");
    if (seenSets.has(signature)) continue;
    seenSets.add(signature);
    const known = sortStrings(b.tids).filter((t) => eventByTid.has(t));
    const unknown = sortStrings(b.tids).filter((t) => !eventByTid.has(t));
    const ordered = [
      ...known.sort((x, y) => {
        const ex = eventByTid.get(x);
        const ey = eventByTid.get(y);
        const tx = ex?.time ?? "";
        const ty = ey?.time ?? "";
        return tx < ty ? -1 : tx > ty ? 1 : x < y ? -1 : x > y ? 1 : 0;
      }),
      ...unknown,
    ];
    const times = known.map((t) => eventByTid.get(t)?.time ?? "").filter((t) => t !== "");
    const from = times.length > 0 ? (times[0] as IsoDateTime) : input.window[0];
    const to = times.length > 0 ? (times[times.length - 1] as IsoDateTime) : input.window[1];
    groups.push({
      gid: gidFor(groups.length),
      key: { kind: b.key.kind, h: b.key.h },
      window: [from, to < from ? from : to],
      fids,
      tids: ordered,
      chain: ordered.map((tid, order) => ({ tid, order })),
    });
  }

  let degraded: CorrelateOutput["degraded"] = null;
  // Only groups are ever cut: every event is grouped, so the event count alone degrades nothing.
  if (groups.length > budget.max_groups) degraded = "GRAPH_BUDGET";
  const kept = groups.slice(0, budget.max_groups);

  const assignments = new Map<FindingId, Gid>();
  for (const g of kept) for (const fid of g.fids) if (!assignments.has(fid)) assignments.set(fid, g.gid);
  return { groups: kept, assignments, degraded };
}

// Writes group_id onto findings; a finding belongs to its first group in gid order.
export function assignGroups(findings: readonly Finding[], assignments: ReadonlyMap<FindingId, Gid>): Finding[] {
  return findings.map((f) => {
    const gid = assignments.get(f.finding_id);
    return gid === undefined ? f : { ...f, group_id: gid };
  });
}
