import type { EventRecord } from "../../model/event.js";
import type { EvidenceKind, EvidenceRecord } from "../../model/evidence.js";
import { type Cidr, inCidr, parseCidr } from "../../normalise/ipclass.js";
import type { FieldDef, FieldTable } from "./fields.js";
import { eventView, type RowView, recordView, type Val } from "./read.js";
import type { RelationIndex } from "./relations.js";
import { relationOf } from "./relations.js";
import type { P, Wdc1Rule } from "./types.js";
import { type PredicateScope, scopeOf, unionScope } from "./validate.js";

// The WDC1 interpreter. Pure and total: no I/O, no clock but the run's, no dynamic code, no regex, no string operation
// but equality and, for networks, containment.

export type KeyedHasher = (value: string) => string;

interface CLit {
  readonly plain?: string | number | boolean;
  readonly h?: string;
}

// An atom's literals as sets: a value is one lookup whatever the number of literals.
interface CLits {
  readonly plain: ReadonlySet<string | number | boolean>;
  readonly h: ReadonlySet<string>;
}

function litSet(lits: readonly CLit[]): CLits {
  const plain = new Set<string | number | boolean>();
  const h = new Set<string>();
  for (const l of lits) {
    if (l.plain !== undefined) plain.add(l.plain);
    if (l.h !== undefined) h.add(l.h);
  }
  return { plain, h };
}

export type CP =
  | { readonly op: "all" | "any"; readonly kids: readonly CP[] }
  | { readonly op: "not"; readonly kid: CP }
  | { readonly op: "eq" | "ne" | "in"; readonly field: FieldDef; readonly lits: CLits }
  | { readonly op: "inside"; readonly field: FieldDef; readonly inside: (v: Val) => boolean | undefined }
  | { readonly op: "exists"; readonly field: FieldDef }
  | { readonly op: "lt" | "le" | "gt" | "ge"; readonly field: FieldDef; readonly n: number }
  | { readonly op: "is"; readonly field: FieldDef; readonly refs: ReadonlySet<string> }
  | { readonly op: "never" };

export class CompileError extends Error {
  constructor() {
    super("WDC1 compile: a field or operator the validator would refuse");
    this.name = "CompileError";
  }
}

function litOf(field: FieldDef, lit: string | number | boolean, keyed: KeyedHasher): CLit {
  switch (field.read.store) {
    case "keyed":
      return { h: keyed(String(lit)) };
    case "keyed_or_plain":
      return typeof lit === "string" ? { plain: lit, h: keyed(lit) } : { plain: lit };
    default:
      return { plain: lit };
  }
}

export interface CompileContext {
  readonly keyed: KeyedHasher;
  // The keyed identities a picked record answers to beyond its own stable id (its ARN hash), from the snapshot.
  readonly aliases?: (stableIdH: string) => readonly string[];
  // The network behind a stored keyed hash, for a run that read it. Undefined: this run did not. A caller with no run
  // behind it (a back-test, a fixture) passes none, and a hash is then inside only the network it is the hash of.
  readonly networkOf?: (h: string) => Cidr | undefined;
}

/** Whether every address of `inner` is in `outer`. A bare address is a network of one. */
function contains(outer: Cidr, inner: Cidr): boolean {
  return inner.bits >= outer.bits && inCidr(inner, outer);
}

// Whether a stored network is inside any of the literals; undefined when only its hash is known and it is none of them.
// Each distinct network is judged once, however many records carry it.
function insideAny(lits: readonly string[], cx: CompileContext): (v: Val) => boolean | undefined {
  const nets = lits.map((l) => {
    const net = parseCidr(l);
    if (net === null) throw new CompileError();
    return net;
  });
  const same = new Set(lits.map((l) => cx.keyed(l)));
  const known = new Map<string, boolean | undefined>();
  const judge = (h: string | undefined, net: Cidr | null | undefined): boolean | undefined => {
    if (h !== undefined && same.has(h)) return true;
    if (net === undefined) return cx.networkOf === undefined ? false : undefined;
    return net !== null && nets.some((n) => contains(n, net));
  };
  return (v) => {
    const h = typeof v === "object" ? v.h : undefined;
    const key = h ?? String(v);
    if (!known.has(key)) known.set(key, judge(h, h === undefined ? parseCidr(key) : cx.networkOf?.(h)));
    return known.get(key);
  };
}

export function compilePredicate(p: P, scope: PredicateScope, cx: CompileContext): CP {
  if ("all" in p) return { op: "all", kids: p.all.map((k) => compilePredicate(k, scope, cx)) };
  if ("any" in p) return { op: "any", kids: p.any.map((k) => compilePredicate(k, scope, cx)) };
  if ("not" in p) return { op: "not", kid: compilePredicate(p.not, scope, cx) };
  // No field in this release's table carries keyed tags (fields.ts); the validator refuses has_tag before here.
  if ("has_tag" in p) return { op: "never" };
  const fieldOf = (name: string): FieldDef => {
    const f = scope.field(name);
    if (f === undefined) throw new CompileError();
    return f;
  };
  if ("exists" in p) return { op: "exists", field: fieldOf(p.exists) };
  if ("eq" in p)
    return { op: "eq", field: fieldOf(p.eq[0]), lits: litSet([litOf(fieldOf(p.eq[0]), p.eq[1], cx.keyed)]) };
  if ("ne" in p)
    return { op: "ne", field: fieldOf(p.ne[0]), lits: litSet([litOf(fieldOf(p.ne[0]), p.ne[1], cx.keyed)]) };
  if ("in" in p) {
    const f = fieldOf(p.in[0]);
    return { op: "in", field: f, lits: litSet(p.in[1].map((l) => litOf(f, l, cx.keyed))) };
  }
  if ("cidr_in" in p) {
    return { op: "inside", field: fieldOf(p.cidr_in[0]), inside: insideAny(p.cidr_in[1], cx) };
  }
  if ("account_in" in p) {
    const f = fieldOf(p.account_in[0]);
    return { op: "in", field: f, lits: litSet(p.account_in[1].map((l) => litOf(f, l, cx.keyed))) };
  }
  if ("is" in p) {
    const refs = new Set<string>();
    for (const r of p.is[1]) {
      refs.add(r);
      for (const a of cx.aliases?.(r) ?? []) refs.add(a);
    }
    return { op: "is", field: fieldOf(p.is[0]), refs };
  }
  if ("lt" in p) return { op: "lt", field: fieldOf(p.lt[0]), n: p.lt[1] };
  if ("le" in p) return { op: "le", field: fieldOf(p.le[0]), n: p.le[1] };
  if ("gt" in p) return { op: "gt", field: fieldOf(p.gt[0]), n: p.gt[1] };
  if ("ge" in p) return { op: "ge", field: fieldOf(p.ge[0]), n: p.ge[1] };
  throw new CompileError();
}

function hits(v: Val, lits: CLits): boolean {
  return typeof v === "object" ? lits.h.has(v.h) : lits.plain.has(v);
}

export interface Counter {
  visits: number;
  // Networks met that this run holds only as a hash, so whether they are inside another is not known.
  unplaced?: number;
}

/**
 * Evaluate a compiled predicate on one record view; every node evaluated counts one visit, every value read one more.
 * `unsure` is the answer a network this run cannot place gives, turned over under a `not`: false asks whether the
 * predicate surely holds, true whether it may.
 */
export function evalP(p: CP, row: RowView, counter: Counter, unsure = false): boolean {
  counter.visits += 1;
  // Every atom reads its field's values once and looks each one up once.
  const read = (field: FieldDef): readonly Val[] | undefined => {
    const vs = row.values(field);
    counter.visits += vs?.length ?? 0;
    return vs;
  };
  switch (p.op) {
    case "all":
      for (const k of p.kids) if (!evalP(k, row, counter, unsure)) return false;
      return true;
    case "any":
      for (const k of p.kids) if (evalP(k, row, counter, unsure)) return true;
      return false;
    case "not":
      return !evalP(p.kid, row, counter, !unsure);
    case "never":
      return false;
    case "exists":
      return read(p.field) !== undefined;
    case "eq":
    case "in": {
      const vs = read(p.field);
      return vs?.some((v) => hits(v, p.lits)) === true;
    }
    case "inside": {
      let unplaced = false;
      for (const v of read(p.field) ?? []) {
        const inside = p.inside(v);
        if (inside === true) return true;
        if (inside === undefined) unplaced = true;
      }
      if (unplaced) counter.unplaced = (counter.unplaced ?? 0) + 1;
      return unplaced && unsure;
    }
    case "ne": {
      const vs = read(p.field);
      return vs !== undefined && !vs.some((v) => hits(v, p.lits));
    }
    case "is": {
      const vs = read(p.field);
      return vs?.some((v) => typeof v === "object" && p.refs.has(v.h)) === true;
    }
    case "lt":
    case "le":
    case "gt":
    case "ge": {
      const vs = read(p.field);
      if (vs === undefined) return false;
      const n = p.n;
      const op = p.op;
      return vs.some(
        (v) => typeof v === "number" && (op === "lt" ? v < n : op === "le" ? v <= n : op === "gt" ? v > n : v >= n),
      );
    }
  }
}

export interface CompiledAssetRule {
  readonly over: "asset";
  readonly kind: EvidenceKind;
  readonly where: CP;
  readonly join?: {
    readonly via: string;
    readonly to: EvidenceKind;
    readonly where: CP;
    readonly mode: "any" | "none";
  };
}

export interface CompiledEventRule {
  readonly over: "event";
  readonly calls: ReadonlySet<string>;
  readonly where: CP;
  readonly principal?: CP;
}

export type CompiledRule = CompiledAssetRule | CompiledEventRule;

export function compileRule(rule: Pick<Wdc1Rule, "match">, table: FieldTable, cx: CompileContext): CompiledRule {
  const m = rule.match;
  if (m.over === "asset") {
    const scope = scopeOf(table, m.kind);
    if (scope === undefined) throw new CompileError();
    const where = compilePredicate(m.where, scope, cx);
    if (m.join === undefined) return { over: "asset", kind: m.kind, where };
    const rel = relationOf(m.join.via);
    const target = rel === undefined ? undefined : scopeOf(table, rel.to);
    if (rel === undefined || target === undefined || rel.from !== m.kind) throw new CompileError();
    return {
      over: "asset",
      kind: m.kind,
      where,
      join: { via: rel.id, to: rel.to, where: compilePredicate(m.join.where, target, cx), mode: m.join.mode },
    };
  }
  const scope = scopeOf(table, "event");
  if (scope === undefined) throw new CompileError();
  const where = compilePredicate(m.where, scope, cx);
  return m.principal === undefined
    ? { over: "event", calls: new Set(m.calls), where }
    : {
        over: "event",
        calls: new Set(m.calls),
        where,
        principal: compilePredicate(m.principal.where, unionScope(table, ["iam.role", "iam.user"]), cx),
      };
}

/** One asset record against a compiled asset rule. The join is resolved only for a record its own predicate holds. */
export function evalAssetRecord(
  rule: CompiledAssetRule,
  rec: EvidenceRecord,
  now: string,
  index: RelationIndex | undefined,
  counter: Counter,
  unsure = false,
): boolean {
  if (!evalP(rule.where, recordView(rec, now), counter, unsure)) return false;
  if (rule.join === undefined) return true;
  counter.visits += 1;
  const targets = index?.targets(rec) ?? [];
  let found = false;
  for (const t of targets) {
    if (evalP(rule.join.where, recordView(t, now), counter, rule.join.mode === "any" ? unsure : !unsure)) {
      found = true;
      break;
    }
  }
  return rule.join.mode === "any" ? found : !found;
}

/** One event against a compiled event rule; `principal` is the calling identity's record when the snapshot has it. */
export function evalEventRecord(
  rule: CompiledEventRule,
  ev: EventRecord,
  principal: EvidenceRecord | undefined,
  counter: Counter,
): boolean {
  if (!rule.calls.has(`${ev.event_source}|${ev.event_name}`)) return false;
  if (!evalP(rule.where, eventView(ev), counter)) return false;
  if (rule.principal === undefined) return true;
  counter.visits += 1;
  const empty: RowView = { values: () => undefined };
  return evalP(rule.principal, principal === undefined ? empty : recordView(principal, ev.time), counter);
}
