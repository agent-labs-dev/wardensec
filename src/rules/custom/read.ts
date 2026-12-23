import type { EventRecord } from "../../model/event.js";
import type { EvidenceRecord } from "../../model/evidence.js";
import { type FieldDef, suffixLast } from "./fields.js";
import type { FixtureRow, FixtureValue, P, Wdc1Rule } from "./types.js";

/** The only records whose aliases can affect an is predicate, including predicates on joins. */
export function pickedRefs(match: Wdc1Rule["match"]): string[] {
  function picks(p: P): string[] {
    if ("is" in p) return p.is[1];
    if ("all" in p) return p.all.flatMap(picks);
    if ("any" in p) return p.any.flatMap(picks);
    if ("not" in p) return picks(p.not);
    return [];
  }
  const other = match.over === "asset" ? match.join : match.principal;
  return [...picks(match.where), ...(other ? picks(other.where) : [])];
}

// ARN fields that identify the record itself, never an ARN it points to.
export function resourceArnHash(r: EvidenceRecord): string | undefined {
  const m = r.material;
  const arn = m.Arn_h ?? m.arn_h ?? m.ARN_h ?? m.DBInstanceArn_h ?? m.DBClusterArn_h ?? m.DBSnapshotArn_h;
  return typeof arn === "string" ? arn : undefined;
}

export type Aliases = (stableIdH: string) => readonly string[];

export function aliasesOf(records: Iterable<EvidenceRecord>): Aliases {
  const map = new Map<string, string[]>();
  for (const r of records) {
    const arn = resourceArnHash(r);
    const id = r.resource.stable_id_h;
    if (!arn || arn === id) continue;
    const prior = map.get(id);
    if (prior === undefined) map.set(id, [arn]);
    else if (!prior.includes(arn)) prior.push(arn);
  }
  return (h) => map.get(h) ?? [];
}

// How the interpreter reads a field's values off a record: an evidence record, an event record or a captured fixture
// row, all seen through one view so a rule means the same thing on each. A value is a plain typed value or a keyed
// hash; text is never read.

export type Val = FixtureValue;

export interface RowView {
  values(field: FieldDef): readonly Val[] | undefined;
}

const DAY_MS = 24 * 3600 * 1000;

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// Every leaf a dotted path reaches; a segment ending in `[]` fans out over its list.
export function leaves(root: unknown, path: string): unknown[] {
  let cur: unknown[] = [root];
  for (const seg of path.split(".")) {
    const list = seg.endsWith("[]");
    const key = list ? seg.slice(0, -2) : seg;
    const next: unknown[] = [];
    for (const c of cur) {
      if (!isObject(c) || !Object.hasOwn(c, key)) continue;
      const v = c[key];
      if (list) {
        if (Array.isArray(v)) for (const e of v) next.push(e);
      } else next.push(v);
    }
    cur = next;
  }
  return cur.filter((v) => v !== null && v !== undefined);
}

function plainOf(field: FieldDef, raw: unknown, now: number): Val | undefined {
  switch (field.type) {
    case "bool":
      return typeof raw === "boolean" ? raw : undefined;
    case "int":
      return typeof raw === "number" && Number.isFinite(raw) ? raw : undefined;
    case "age_days": {
      if (typeof raw !== "string") return undefined;
      const t = Date.parse(raw);
      return Number.isNaN(t) ? undefined : Math.max(0, Math.floor((now - t) / DAY_MS));
    }
    default:
      return typeof raw === "string" ? raw : undefined;
  }
}

const hashOf = (raw: unknown): Val | undefined =>
  typeof raw === "string" && /^[0-9a-f]{32}$/.test(raw) ? { h: raw } : undefined;

function collect(field: FieldDef, root: unknown, now: number): readonly Val[] | undefined {
  const out: Val[] = [];
  const push = (v: Val | undefined) => {
    if (v !== undefined) out.push(v);
  };
  const { path, store } = field.read;
  if (store === "plain" || store === "keyed_or_plain") for (const r of leaves(root, path)) push(plainOf(field, r, now));
  if (store === "keyed" || store === "keyed_or_plain")
    for (const r of leaves(root, suffixLast(path, "_h"))) push(hashOf(r));
  if (store === "hash") for (const r of leaves(root, path)) push(hashOf(r));
  return out.length === 0 ? undefined : out;
}

// A field's values are read off a record once per view: every atom on the same field reuses the list.
function cached(read: (field: FieldDef) => readonly Val[] | undefined): RowView {
  const memo = new Map<FieldDef, readonly Val[] | undefined>();
  return {
    values(field) {
      if (memo.has(field)) return memo.get(field);
      const vs = read(field);
      memo.set(field, vs);
      return vs;
    },
  };
}

export function recordView(rec: EvidenceRecord, now: string): RowView {
  const t = Date.parse(now);
  return cached((field) => {
    switch (field.read.from) {
      case "material":
        return collect(field, rec.material, t);
      case "volatile":
        return collect(field, rec.volatile, t);
      case "source":
        return collect(field, rec.source, t);
      case "resource":
        return collect(field, rec.resource, t);
      case "event":
        return undefined;
    }
  });
}

export function eventView(ev: EventRecord): RowView {
  const computed: Record<string, Val> = {
    call: `${ev.event_source}|${ev.event_name}`,
    failed: ev.error_code !== undefined,
    via_service: ev.invoked_by !== undefined,
  };
  const t = Date.parse(ev.time);
  return cached((field) => {
    if (field.read.from !== "event") return undefined;
    // CloudTrail records a role session as the caller and the underlying role as its issuer.
    if (field.name === "principal" && ev.principal.type === "AssumedRole" && ev.principal.session_issuer_h)
      return [{ h: ev.principal.arn_h }, { h: ev.principal.session_issuer_h }];
    const c = computed[field.read.path];
    if (c !== undefined) return [c];
    return collect(field, ev, t);
  });
}

export function fixtureView(row: Pick<FixtureRow, "fields">): RowView {
  return {
    values(field) {
      if (!Object.hasOwn(row.fields, field.name)) return undefined;
      const v = row.fields[field.name] as readonly Val[];
      return v.length === 0 ? undefined : v;
    },
  };
}

/** A record's values for every field of a list, as a fixture row (what the preview captures). */
export function captureRow(view: RowView, fields: readonly FieldDef[]): Pick<FixtureRow, "fields"> {
  const out: Record<string, Val[]> = {};
  for (const f of fields) {
    const v = view.values(f);
    if (v !== undefined) out[f.name] = [...v];
  }
  return { fields: out };
}
