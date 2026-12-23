import { eventKeys, lineageKeyId } from "../../correlate/lineage.js";
import type { EventRecord } from "../../model/event.js";
import { familyOf } from "../../model/event.js";
import type { Eid, FindingId, Sha256Hex, Tid } from "../../model/primitives.js";
import { sha256Hex } from "../../model/primitives.js";
import { canonicalJson } from "../../state/chain.js";
import type { EvidenceStore } from "../store.js";
import { type EventSource, eventSource, keyOf, resourceKey } from "./cost.js";
import { coverageFor, type FqCoverage } from "./coverage.js";
import { type EventsQ, FQ_LIMITS, type Query, type QueryOp } from "./types.js";
import { ValidatedQuery } from "./validate.js";

// FQ evaluation (step 3).

export type FqRow =
  | { readonly kind: "event"; readonly tid: Tid }
  | { readonly kind: "group"; readonly key: string; readonly n: number }
  | { readonly kind: "evidence"; readonly eid: Eid }
  | { readonly kind: "baseline"; readonly key: string; readonly n: number; readonly days: number }
  | { readonly kind: "first_seen"; readonly at: string }
  | { readonly kind: "finding"; readonly finding_id: FindingId }
  | { readonly kind: "history"; readonly what: "on_board" | "resolved"; readonly at: string }
  | {
      readonly kind: "receipt";
      readonly collector: string;
      readonly account: string;
      readonly region: string;
      readonly status: string;
    };

export interface QueryResult {
  readonly op: QueryOp;
  readonly rows: readonly FqRow[];
  // Rows before the cut.
  readonly total: number;
  readonly truncated: boolean;
  readonly visits: number;
  // What vouches for the rows, and whether an empty or short answer means anything.
  readonly coverage: FqCoverage;
  // Over op, rows, total, truncated and coverage.
  readonly result_sha256: Sha256Hex;
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

class Meter {
  visits = 0;
}

function hourOf(iso: string): string {
  return iso.slice(0, 13);
}

// The candidate tids of an events query, read from the source its cost was estimated on, in store order (time, tid).
function candidates(q: EventsQ, store: EvidenceStore, m: Meter): EventRecord[] {
  const { source } = eventSource(q, store);
  const ids = listOf(source, store);
  m.visits += ids.length;
  const out: EventRecord[] = [];
  const seen = new Set<string>();
  for (const id of ids) {
    if (!id.startsWith("t/") || seen.has(id)) continue;
    seen.add(id);
    const e = store.events.get(id);
    if (e !== undefined) out.push(e);
  }
  if (source.by === "event_name") out.sort((a, b) => cmp(a.time, b.time) || cmp(a.tid, b.tid));
  return out;
}

function listOf(s: EventSource, store: EvidenceStore): readonly string[] {
  switch (s.by) {
    case "principal":
      return store.byPrincipal.get(s.key) ?? [];
    case "resource":
      return store.byResource.get(s.key) ?? [];
    case "family":
      return store.byFamily.get(s.key) ?? [];
    case "event_name":
      return s.keys.flatMap((k) => store.byEventName.get(k) ?? []);
    case "all":
      return [...store.events.keys()];
  }
}

function matches(q: EventsQ, store: EvidenceStore, e: EventRecord): boolean {
  const w = q.where;
  const actor = keyOf(store, w.actor);
  if (actor !== undefined && e.principal.arn_h !== actor) return false;
  const res = resourceKey(store, w.resource);
  if (res !== undefined && !e.resources.some((r) => r.arn_h === res)) return false;
  if (w.family !== undefined && familyOf(e.event_source, e.event_name) !== w.family) return false;
  if (w.event_name !== undefined && !w.event_name.includes(e.event_name)) return false;
  if (w.failed !== undefined && (e.error_code !== undefined) !== w.failed) return false;
  if (w.read_only !== undefined && e.read_only !== w.read_only) return false;
  if (w.ip_class !== undefined && !w.ip_class.includes(e.src.ip_class)) return false;
  const h = hourOf(e.time);
  if (q.window?.from !== undefined && h < q.window.from) return false;
  if (q.window?.to !== undefined && h > q.window.to) return false;
  return true;
}

function matched(q: EventsQ, store: EvidenceStore, m: Meter): EventRecord[] {
  return candidates(q, store, m).filter((e) => matches(q, store, e));
}

function groupKey(e: EventRecord, by: "event_name" | "actor" | "region" | "hour" | "ip_class"): string {
  switch (by) {
    case "event_name":
      return e.event_name;
    case "actor":
      return e.principal.handle;
    case "region":
      return e.region;
    case "hour":
      return hourOf(e.time);
    case "ip_class":
      return e.src.ip_class;
  }
}

type Cut = Omit<QueryResult, "coverage" | "result_sha256">;

function cut(op: QueryOp, all: readonly FqRow[], limit: number, m: Meter): Cut {
  const rows = all.slice(0, limit);
  return { op, rows, total: all.length, truncated: all.length > rows.length, visits: m.visits };
}

function lineage(from: string, kind: "credential" | "session", depth: number, store: EvidenceStore, m: Meter): Tid[] {
  const want = kind === "credential" ? "credential_lineage" : "session_lineage";
  const seeds: string[] = from.startsWith("t/") ? [from] : [...(store.byPrincipal.get(keyOf(store, from) ?? "") ?? [])];
  m.visits += seeds.length;
  const reached = new Set<string>();
  const readKeys = new Set<string>();
  const readEvents = new Set<string>();
  let frontier = seeds;
  for (let level = 0; level < depth && frontier.length > 0; level += 1) {
    const next: string[] = [];
    for (const tid of frontier) {
      if (readEvents.has(tid)) continue;
      readEvents.add(tid);
      const e = store.events.get(tid);
      if (e === undefined) continue;
      for (const k of eventKeys(e)) {
        if (k.kind !== want) continue;
        const id = lineageKeyId(k);
        if (readKeys.has(id)) continue;
        readKeys.add(id);
        const list = store.lineage.get(id) ?? [];
        m.visits += list.length;
        for (const t of list) {
          if (t === from || reached.has(t)) continue;
          reached.add(t);
          next.push(t);
        }
      }
    }
    frontier = next;
  }
  return [...reached]
    .map((t) => store.events.get(t))
    .filter((e): e is EventRecord => e !== undefined)
    .sort((a, b) => cmp(a.time, b.time) || cmp(a.tid, b.tid))
    .map((e) => e.tid);
}

export function evaluate(v: ValidatedQuery, store: EvidenceStore): QueryResult {
  // A look-alike object is refused: a cast or a JSON round trip erases a type, never the brand.
  if (!ValidatedQuery.is(v)) throw new Error("FQ: evaluate takes a ValidatedQuery");
  const r = rowsOf(v.query, store);
  const coverage = coverageFor(v.query, store);
  const body = { op: r.op, rows: r.rows, total: r.total, truncated: r.truncated, coverage };
  return { ...r, coverage, result_sha256: sha256Hex(canonicalJson(body)) };
}

function rowsOf(q: Query, store: EvidenceStore): Cut {
  const m = new Meter();
  const max = FQ_LIMITS.rows_max;
  switch (q.op) {
    case "events":
      return cut(
        q.op,
        matched(q, store, m).map((e) => ({ kind: "event", tid: e.tid })),
        q.limit,
        m,
      );
    case "count": {
      const groups = new Map<string, number>();
      for (const e of matched(q.of, store, m)) {
        const k = groupKey(e, q.by);
        groups.set(k, (groups.get(k) ?? 0) + 1);
      }
      const rows: FqRow[] = [...groups.entries()]
        .sort((a, b) => b[1] - a[1] || cmp(a[0], b[0]))
        .map(([key, n]) => ({ kind: "group", key, n }));
      return cut(q.op, rows, q.of.limit, m);
    }
    case "entity": {
      if (q.ref.startsWith("e/")) {
        m.visits += 1;
        return cut(q.op, store.evidence.has(q.ref) ? [{ kind: "evidence", eid: q.ref }] : [], max, m);
      }
      const list = store.byResource.get(keyOf(store, q.ref) ?? "") ?? [];
      m.visits += list.length;
      const rows: FqRow[] = list.filter((id) => id.startsWith("e/")).map((eid) => ({ kind: "evidence", eid }));
      return cut(q.op, rows, max, m);
    }
    case "lineage":
      return cut(
        q.op,
        lineage(q.from, q.kind, q.depth, store, m).map((tid) => ({ kind: "event", tid })),
        max,
        m,
      );
    case "reach":
    case "reached_by":
      // validateQuery refuses both while the store carries no graph (FQ_GRAPH_UNAVAILABLE).
      throw new Error("FQ_GRAPH_UNAVAILABLE");
    case "baseline": {
      const h = keyOf(store, q.actor) ?? "";
      const sums = new Map<string, { n: number; days: number }>();
      let first: string | null = null;
      for (const day of Object.values(store.aggregates?.daily ?? {})) {
        const dim: Record<string, number | string> = day[q.dimension];
        for (const [k, val] of Object.entries(dim)) {
          m.visits += 1;
          if (typeof val === "string") {
            if (k === h && (first === null || val < first)) first = val;
            continue;
          }
          const rest = k === h ? "" : k.startsWith(`${h}|`) ? k.slice(h.length + 1) : null;
          if (rest === null) continue;
          const s = sums.get(rest) ?? { n: 0, days: 0 };
          sums.set(rest, { n: s.n + val, days: s.days + 1 });
        }
      }
      const rows: FqRow[] =
        first !== null
          ? [{ kind: "first_seen", at: first }]
          : [...sums.entries()]
              .sort((a, b) => b[1].n - a[1].n || cmp(a[0], b[0]))
              .map(([key, s]) => ({ kind: "baseline", key, n: s.n, days: s.days }));
      return cut(q.op, rows, max, m);
    }
    case "findings": {
      const w = q.where;
      const rows: FqRow[] = [];
      for (const f of store.findings.values()) {
        m.visits += 1;
        if (w.rule !== undefined && f.rule_id !== w.rule) continue;
        if (w.state !== undefined && !w.state.includes(f.state)) continue;
        if (w.subject !== undefined) {
          const s = w.subject;
          const hit = s.startsWith("e/")
            ? f.evidence.some((c) => c.ref === s)
            : f.resources.some((r) => r.handle === s);
          if (!hit) continue;
        }
        rows.push({ kind: "finding", finding_id: f.finding_id });
      }
      return cut(q.op, rows, max, m);
    }
    case "history": {
      const since = Date.parse(store.aws_now) - q.days * 86_400_000;
      const rows: FqRow[] = [];
      let fingerprint: string | null = store.findings.get(q.finding)?.fingerprint ?? null;
      for (const f of store.history.baseline) {
        m.visits += 1;
        if (f.finding_id !== q.finding) continue;
        fingerprint = f.fingerprint;
        rows.push({ kind: "history", what: "on_board", at: f.last_seen });
      }
      for (const r of store.history.resolved) {
        m.visits += 1;
        if (r.fingerprint !== fingerprint || Date.parse(r.resolved_at) < since) continue;
        rows.push({ kind: "history", what: "resolved", at: r.resolved_at });
      }
      rows.sort((a, b) => (a.kind === "history" && b.kind === "history" ? cmp(a.at, b.at) || cmp(a.what, b.what) : 0));
      return cut(q.op, rows, max, m);
    }
    case "coverage": {
      const rows: FqRow[] = [];
      for (const r of store.coverage.receipts) {
        m.visits += 1;
        if (q.scope.region !== undefined && r.region !== q.scope.region) continue;
        rows.push({
          kind: "receipt",
          collector: r.collector,
          account: r.account,
          region: r.region ?? "global",
          status: r.status,
        });
      }
      rows.sort((a, b) =>
        a.kind === "receipt" && b.kind === "receipt"
          ? cmp(a.collector, b.collector) ||
            cmp(a.account, b.account) ||
            cmp(a.region, b.region) ||
            cmp(a.status, b.status)
          : 0,
      );
      return cut(q.op, rows, max, m);
    }
  }
}
