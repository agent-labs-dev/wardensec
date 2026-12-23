import type { EventFamily } from "../../model/event.js";
import type { EvidenceStore } from "../store.js";
import type { EventsQ, FqRefusal, Query } from "./types.js";

// FQ cost (step 2).

// The candidate list an events query reads: the smallest index its filters name, the whole event list when none.
export type EventSource =
  | { by: "principal"; key: string }
  | { by: "resource"; key: string }
  | { by: "family"; key: EventFamily }
  | { by: "event_name"; keys: readonly string[] }
  | { by: "all" };

function sizeOf(store: EvidenceStore, s: EventSource): number {
  switch (s.by) {
    case "principal":
      return store.byPrincipal.get(s.key)?.length ?? 0;
    case "resource":
      return store.byResource.get(s.key)?.length ?? 0;
    case "family":
      return store.byFamily.get(s.key)?.length ?? 0;
    case "event_name":
      return s.keys.reduce((n, k) => n + (store.byEventName.get(k)?.length ?? 0), 0);
    case "all":
      return store.events.size;
  }
}

// The keyed identity a user- or res- handle names in this store; validation has already refused any other.
export function keyOf(store: EvidenceStore, handle: string | undefined): string | undefined {
  return handle === undefined ? undefined : store.handles.get(handle);
}

// The keyed identity a resource ref names: a handle's, or the stable id of the evidence an eid names.
export function resourceKey(store: EvidenceStore, ref: string | undefined): string | undefined {
  if (ref === undefined) return undefined;
  return ref.startsWith("e/") ? store.evidence.get(ref)?.resource.stable_id_h : keyOf(store, ref);
}

export function eventSource(q: EventsQ, store: EvidenceStore): { source: EventSource; size: number } {
  const options: EventSource[] = [{ by: "all" }];
  const actor = keyOf(store, q.where.actor);
  if (actor !== undefined) options.push({ by: "principal", key: actor });
  const resKey = resourceKey(store, q.where.resource);
  if (resKey !== undefined) options.push({ by: "resource", key: resKey });
  if (q.where.family !== undefined) options.push({ by: "family", key: q.where.family });
  if (q.where.event_name !== undefined) options.push({ by: "event_name", keys: [...q.where.event_name] });
  let best = { source: options[0] as EventSource, size: sizeOf(store, options[0] as EventSource) };
  for (const o of options.slice(1)) {
    const size = sizeOf(store, o);
    if (size < best.size) best = { source: o, size };
  }
  return best;
}

function sumLists(store: EvidenceStore, prefix: string): number {
  let n = 0;
  for (const [k, v] of store.lineage.entries()) if (k.startsWith(prefix)) n += v.length;
  return n;
}

// The upper bound on row visits for one query.
export function estimateCost(q: Query, store: EvidenceStore): number {
  switch (q.op) {
    case "events":
      return eventSource(q, store).size;
    case "count":
      return eventSource(q.of, store).size;
    case "entity": {
      if (q.ref.startsWith("e/")) return 1;
      const k = keyOf(store, q.ref);
      return k === undefined ? 0 : (store.byResource.get(k)?.length ?? 0);
    }
    case "lineage": {
      // Seeds, then every lineage list of the kind read at most once, and every event reached read once.
      const seeds = q.from.startsWith("t/") ? 1 : (store.byPrincipal.get(keyOf(store, q.from) ?? "")?.length ?? 0);
      const lists = sumLists(store, q.kind === "credential" ? "credential_lineage:" : "session_lineage:");
      return seeds + 2 * lists;
    }
    case "reach":
    case "reached_by":
      return 0;
    case "baseline": {
      let n = 0;
      for (const day of Object.values(store.aggregates?.daily ?? {})) n += Object.keys(day[q.dimension]).length;
      return n;
    }
    case "findings":
      return store.findings.size;
    case "history":
      return store.history.baseline.length + store.history.resolved.length;
    case "coverage":
      return store.coverage.receipts.length;
  }
}

// FQ_BUDGET when the estimate is over what the phase has left; null when it fits.
export function budgetRefusal(estimate: number, remaining: number): FqRefusal | null {
  return estimate > remaining ? { ok: false, code: "FQ_BUDGET" } : null;
}
