import { budgetRefusal } from "../../intel/fq/cost.js";
import type { EventRecord } from "../../model/event.js";
import type { EvidenceKind, EvidenceRecord } from "../../model/evidence.js";
import type { FieldDef, FieldTable } from "./fields.js";
import { eventView, type RowView, recordView } from "./read.js";
import { buildRelationIndex, RELATIONS, relationOf } from "./relations.js";
import type { P, Wdc1Rule } from "./types.js";

// WDC1's cost on FQ's model (src/intel/fq/cost.ts), not a new one: an upper bound on the visits the interpreter will
// count, read from the estate's sizes alone before anything is evaluated, and the same refusal test (`estimate >
// remaining`).

export const RULE_NODE_BUDGET = 200_000;
export const GROUP_NODE_BUDGET = 5_000_000;
export const GROUP_CPU_MS = 2_000;
export const MAX_ENABLED_CUSTOM_RULES = 100;
export const MAX_COUNT_EVENT_RULES = 20;

// One field's values across the records of a kind (or across events): their total and the most on any one record.
export interface ValueCount {
  readonly sum: number;
  readonly max: number;
}

// The estate's sizes: records per kind, edges per declared relation, events per call key, and values per field read
// (keyed `<kind>|<field>`, `event|<field>` for events). A field the estimate needs and the counts lack makes the
// estimate infinite: a rule is never admitted on a bound nobody measured.
export interface InventoryCounts {
  readonly records: Readonly<Partial<Record<EvidenceKind, number>>>;
  readonly edges: Readonly<Record<string, number>>;
  readonly events: Readonly<Record<string, number>>;
  readonly values: Readonly<Record<string, ValueCount>>;
}

export const valueKey = (over: EvidenceKind | "event", field: string): string => `${over}|${field}`;

/** The field each atom of a predicate reads, once per atom (an atom on a field twice reads it twice). */
export function atomFields(p: P): string[] {
  if ("all" in p) return p.all.flatMap(atomFields);
  if ("any" in p) return p.any.flatMap(atomFields);
  if ("not" in p) return atomFields(p.not);
  if ("has_tag" in p) return [];
  if ("exists" in p) return [p.exists];
  const arg = Object.values(p)[0] as readonly unknown[];
  return [arg[0] as string];
}

/** Every (kind, field) the estimate of this rule reads. */
export function valueKeysOf(rule: Pick<Wdc1Rule, "match">): [EvidenceKind | "event", string][] {
  const m = rule.match;
  if (m.over === "asset") {
    const out: [EvidenceKind | "event", string][] = atomFields(m.where).map((f) => [m.kind, f]);
    const rel = m.join === undefined ? undefined : relationOf(m.join.via);
    if (m.join !== undefined && rel !== undefined) for (const f of atomFields(m.join.where)) out.push([rel.to, f]);
    return out;
  }
  const out: [EvidenceKind | "event", string][] = atomFields(m.where).map((f) => ["event", f]);
  if (m.principal !== undefined)
    for (const f of atomFields(m.principal.where)) out.push(["iam.role", f], ["iam.user", f]);
  return out;
}

/** Measure one field over a set of rows: what the interpreter would read off each. */
export function measureValues(field: FieldDef | undefined, rows: Iterable<RowView>): ValueCount {
  let sum = 0;
  let max = 0;
  if (field === undefined) return { sum, max };
  for (const r of rows) {
    const n = r.values(field)?.length ?? 0;
    sum += n;
    if (n > max) max = n;
  }
  return { sum, max };
}

export function nodesOf(p: P): number {
  if ("all" in p) return 1 + p.all.reduce((n, k) => n + nodesOf(k), 0);
  if ("any" in p) return 1 + p.any.reduce((n, k) => n + nodesOf(k), 0);
  if ("not" in p) return 1 + nodesOf(p.not);
  return 1;
}

/** The upper bound on visits for one rule over an estate of these counts. */
export function estimateRuleCost(rule: Pick<Wdc1Rule, "match">, counts: InventoryCounts): number {
  const v = (over: EvidenceKind | "event", field: string): ValueCount =>
    counts.values[valueKey(over, field)] ?? { sum: Number.POSITIVE_INFINITY, max: Number.POSITIVE_INFINITY };
  const m = rule.match;
  if (m.over === "asset") {
    const n = counts.records[m.kind] ?? 0;
    let cost = n * nodesOf(m.where) + atomFields(m.where).reduce((c, f) => c + v(m.kind, f).sum, 0);
    if (m.join !== undefined) {
      const rel = relationOf(m.join.via);
      const edges = rel === undefined ? 0 : (counts.edges[rel.id] ?? 0);
      const perTarget =
        nodesOf(m.join.where) +
        (rel === undefined ? 0 : atomFields(m.join.where).reduce((c, f) => c + v(rel.to, f).max, 0));
      cost += n + (edges === 0 ? 0 : edges * perTarget);
    }
    return cost;
  }
  const events = m.calls.reduce((n, c) => n + (counts.events[c] ?? 0), 0);
  const perEvent =
    nodesOf(m.where) +
    atomFields(m.where).reduce((c, f) => c + v("event", f).max, 0) +
    (m.principal === undefined
      ? 0
      : 1 +
        nodesOf(m.principal.where) +
        atomFields(m.principal.where).reduce((c, f) => c + Math.max(v("iam.role", f).max, v("iam.user", f).max), 0));
  return events === 0 ? 0 : events * perEvent;
}

/** Whether FQ's budget test refuses this estimate against what is left. */
export function ruleBudgetRefusal(estimate: number, remaining: number): boolean {
  return budgetRefusal(estimate, remaining) !== null;
}

/** The counts of one snapshot (and, for event rules, one event list): what the wizard estimates against. */
export function inventoryCounts(
  table: FieldTable,
  byKind: (kind: EvidenceKind) => readonly EvidenceRecord[],
  now: string,
  events: readonly EventRecord[] = [],
): InventoryCounts {
  const records: Partial<Record<EvidenceKind, number>> = {};
  for (const kind of Object.keys(table.kinds) as EvidenceKind[]) records[kind] = byKind(kind).length;
  const edges: Record<string, number> = {};
  for (const r of RELATIONS) edges[r.id] = buildRelationIndex(r, table, byKind, now).edges;
  const byCall: Record<string, number> = {};
  for (const e of events) {
    const k = `${e.event_source}|${e.event_name}`;
    byCall[k] = (byCall[k] ?? 0) + 1;
  }
  const values: Record<string, ValueCount> = {};
  for (const [kind, fields] of Object.entries(table.kinds) as [EvidenceKind, readonly FieldDef[]][]) {
    const views = byKind(kind).map((r) => recordView(r, now));
    for (const f of fields) values[valueKey(kind, f.name)] = measureValues(f, views);
  }
  const eventViews = events.map(eventView);
  for (const f of table.event) values[valueKey("event", f.name)] = measureValues(f, eventViews);
  return { records, edges, events: byCall, values };
}
