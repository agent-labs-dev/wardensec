import { type EventFamily, familyOf, STREAM_ONLY_FAMILIES } from "../../model/event.js";
import type { EvidenceKind } from "../../model/evidence.js";
import { AccountId, Region } from "../../model/primitives.js";
import { callAvailable, type ReadCalls } from "../../model/read-calls.js";
import { parseCidr } from "../../normalise/ipclass.js";
import type { RuleNeed } from "../types.js";
import { estimateRuleCost, type InventoryCounts, RULE_NODE_BUDGET, ruleBudgetRefusal } from "./cost.js";
import { type FieldDef, type FieldTable, fieldsOf, RECEIVABLE_CALLS } from "./fields.js";
import { relationOf } from "./relations.js";
import { type P, PackRule, P as PSchema, WDC1_LIMITS, Wdc1Rule } from "./types.js";

// The WDC1 validator.

export const WDC_REFUSAL_CODES = [
  "WDC_SCHEMA",
  "WDC_FIELD",
  "WDC_OP",
  "WDC_LIMIT",
  "WDC_JOIN",
  "WDC_UNREADABLE",
  "WDC_BUDGET",
  "WDC_FIELDS_STALE",
] as const;
export type WdcRefusalCode = (typeof WDC_REFUSAL_CODES)[number];

export const WDC_SENTENCES: Readonly<Record<WdcRefusalCode, string>> = Object.freeze({
  WDC_SCHEMA: "This rule is not in the shape Warden reads; start it again from the wizard.",
  WDC_FIELD: "This rule reads a field this kind of record does not have.",
  WDC_OP: "This comparison cannot be made on this field.",
  WDC_LIMIT: "This rule is too large: at most 4 levels, 64 conditions, the listed number of values and 8 KiB.",
  WDC_JOIN: "A rule may follow one declared relation, from the kind it reads.",
  WDC_UNREADABLE: "Warden does not receive this call.",
  WDC_BUDGET: "Over this environment's records, this rule would cost more than one rule may spend in a run.",
  WDC_FIELDS_STALE: "This rule was written against another release's fields; open it to update.",
});

// The one fix a refusal may carry: the opt-in read calls are received once turned on in Watching.
export const WDC_FIXES = {
  turn_on_read_calls: "Check the trail selectors and selected management reads, then run a full scan.",
} as const;
export type WdcFix = keyof typeof WDC_FIXES;

export interface WdcRefusal {
  readonly ok: false;
  readonly code: WdcRefusalCode;
  readonly sentence: string;
  readonly at?: readonly (string | number)[];
  readonly fix?: WdcFix;
}

export interface ValidatedWdc1 {
  readonly ok: true;
  readonly rule: Wdc1Rule;
  readonly needs: readonly RuleNeed[];
  readonly nodes: number;
  readonly depth: number;
  readonly estimate?: number;
}

export interface ValidateOptions {
  readonly table: FieldTable;
  readonly fields_sha256: string;
  // The estate's counts, when the cost is to be judged (the wizard, before signing).
  readonly counts?: InventoryCounts;
  readonly budget?: number;
  // The opt-in read calls (S3 data events, signing calls) are received.
  readonly read_calls_on?: ReadCalls;
  // A vendor pack rule: a P- id, and critical admitted.
  readonly pack?: boolean;
}

// Calls Warden receives only when the keeper turns on read calls: data events read through CloudWatch Logs or the
// lake, never the management trail.
export const OPT_IN_FAMILIES: readonly EventFamily[] = STREAM_ONLY_FAMILIES;
const RECEIVABLE = new Set(RECEIVABLE_CALLS);

class Refused extends Error {
  constructor(
    readonly code: WdcRefusalCode,
    readonly at: readonly (string | number)[],
    readonly fix?: WdcFix,
  ) {
    super(code);
  }
}

export function refusal(code: WdcRefusalCode, at?: readonly (string | number)[], fix?: WdcFix): WdcRefusal {
  return {
    ok: false,
    code,
    sentence: WDC_SENTENCES[code],
    ...(at === undefined || at.length === 0 ? {} : { at }),
    ...(fix === undefined ? {} : { fix }),
  };
}

export function isWdcRefusal(v: ValidatedWdc1 | WdcRefusal): v is WdcRefusal {
  return !v.ok;
}

// The operators each field type admits. Attacker text admits only eq, ne and in (and has_tag on a tags field): never an
// ordering, a range or a pattern, and never `exists`, which would make a name's presence a signal.
const ADMITS: Readonly<Record<FieldDef["type"], ReadonlySet<string>>> = {
  bool: new Set(["eq", "ne", "in", "exists"]),
  enum: new Set(["eq", "ne", "in", "exists"]),
  int: new Set(["eq", "ne", "in", "exists", "lt", "le", "gt", "ge"]),
  age_days: new Set(["eq", "ne", "in", "exists", "lt", "le", "gt", "ge"]),
  cidr: new Set(["eq", "ne", "in", "exists", "cidr_in"]),
  account: new Set(["eq", "ne", "in", "exists", "account_in"]),
  ref: new Set(["exists", "is"]),
  tags: new Set(["has_tag"]),
  keyed_text: new Set(["eq", "ne", "in"]),
};
const ATTACKER_TEXT_OPS = new Set(["eq", "ne", "in", "has_tag"]);

export function opOf(p: P): string {
  return Object.keys(p)[0] as string;
}

export function admits(field: FieldDef, op: string): boolean {
  if (field.attacker_text && !ATTACKER_TEXT_OPS.has(op)) return false;
  return ADMITS[field.type].has(op);
}

const utf8Bytes = (s: string) => Buffer.byteLength(s, "utf8");

// Whether a literal is of the field's type.
function literalFits(field: FieldDef, lit: unknown): boolean {
  switch (field.type) {
    case "bool":
      return typeof lit === "boolean";
    case "int":
      return typeof lit === "number" && Number.isFinite(lit);
    case "age_days":
      return typeof lit === "number" && Number.isInteger(lit) && lit >= 0;
    case "enum":
      if (typeof lit !== "string") return false;
      if (field.vocab === "region")
        return Region.safeParse(lit).success || (field.need !== "event" && lit === "global");
      return (field.values ?? []).includes(lit);
    case "account":
      return typeof lit === "string" && AccountId.safeParse(lit).success;
    case "cidr":
      return typeof lit === "string" && parseCidr(lit) !== null;
    case "keyed_text":
      return typeof lit === "string" && lit.length > 0 && utf8Bytes(lit) <= WDC1_LIMITS.literal_bytes;
    case "ref":
    case "tags":
      return false;
  }
}

interface Shape {
  nodes: number;
  depth: number;
}

// Depth and node count, and the per-list caps: WDC_LIMIT before any field is judged.
function shapeOf(p: P, at: (string | number)[]): Shape {
  const op = opOf(p);
  const v = (p as Record<string, unknown>)[op];
  if (op === "all" || op === "any") {
    const kids = v as P[];
    if (kids.length > WDC1_LIMITS.children) throw new Refused("WDC_LIMIT", [...at, op]);
    let nodes = 1;
    let depth = 0;
    kids.forEach((k, i) => {
      const s = shapeOf(k, [...at, op, i]);
      nodes += s.nodes;
      depth = Math.max(depth, s.depth);
    });
    return { nodes, depth: depth + 1 };
  }
  if (op === "not") {
    const s = shapeOf(v as P, [...at, op]);
    return { nodes: s.nodes + 1, depth: s.depth + 1 };
  }
  const cap: Record<string, number> = {
    in: WDC1_LIMITS.in_list,
    cidr_in: WDC1_LIMITS.cidr_list,
    account_in: WDC1_LIMITS.account_list,
    is: WDC1_LIMITS.ref_list,
  };
  const limit = cap[op];
  if (limit !== undefined && ((v as [string, unknown[]])[1] as unknown[]).length > limit) {
    throw new Refused("WDC_LIMIT", [...at, op]);
  }
  if (op === "has_tag") {
    const t = v as { key: string; value?: string };
    if (
      utf8Bytes(t.key) > WDC1_LIMITS.literal_bytes ||
      (t.value !== undefined && utf8Bytes(t.value) > WDC1_LIMITS.literal_bytes)
    )
      throw new Refused("WDC_LIMIT", [...at, op]);
  }
  if (op === "eq" || op === "ne" || op === "in") {
    const lits = op === "in" ? ((v as [string, unknown[]])[1] as unknown[]) : [(v as [string, unknown])[1]];
    for (const l of lits)
      if (typeof l === "string" && utf8Bytes(l) > WDC1_LIMITS.literal_bytes)
        throw new Refused("WDC_LIMIT", [...at, op]);
  }
  return { nodes: 1, depth: 1 };
}

export interface PredicateScope {
  // Field lookup for this predicate's record, and whether the record carries tags.
  readonly field: (name: string) => FieldDef | undefined;
  readonly tags: boolean;
}

export function scopeOf(table: FieldTable, over: EvidenceKind | "event"): PredicateScope | undefined {
  const fields = fieldsOf(table, over);
  if (fields === undefined) return undefined;
  const byName = new Map(fields.map((f) => [f.name, f]));
  return { field: (n) => byName.get(n), tags: fields.some((f) => f.type === "tags") };
}

// A scope over the union of several kinds' fields (the calling identity: iam.role or iam.user).
export function unionScope(table: FieldTable, kinds: readonly EvidenceKind[]): PredicateScope {
  const byName = new Map<string, FieldDef>();
  for (const k of kinds) for (const f of fieldsOf(table, k) ?? []) if (!byName.has(f.name)) byName.set(f.name, f);
  return { field: (n) => byName.get(n), tags: [...byName.values()].some((f) => f.type === "tags") };
}

/** Judge a predicate's atoms against a scope's fields: WDC_FIELD, then WDC_OP. Throws Refused. */
function checkAtoms(p: P, scope: PredicateScope, at: (string | number)[]): void {
  const op = opOf(p);
  const v = (p as Record<string, unknown>)[op];
  if (op === "all" || op === "any") {
    (v as P[]).forEach((k, i) => {
      checkAtoms(k, scope, [...at, op, i]);
    });
    return;
  }
  if (op === "not") {
    checkAtoms(v as P, scope, [...at, op]);
    return;
  }
  if (op === "has_tag") {
    if (!scope.tags) throw new Refused("WDC_FIELD", [...at, op]);
    return;
  }
  const name = op === "exists" ? (v as string) : (v as [string, unknown])[0];
  const field = scope.field(name);
  if (field === undefined) throw new Refused("WDC_FIELD", [...at, op]);
  if (!admits(field, op)) throw new Refused("WDC_OP", [...at, op]);
  const arg = op === "exists" ? undefined : (v as [string, unknown])[1];
  switch (op) {
    case "eq":
    case "ne":
      if (!literalFits(field, arg)) throw new Refused("WDC_OP", [...at, op]);
      return;
    case "in":
    case "cidr_in":
    case "account_in":
      for (const l of arg as unknown[]) if (!literalFits(field, l)) throw new Refused("WDC_OP", [...at, op]);
      return;
    case "lt":
    case "le":
    case "gt":
    case "ge":
      if (field.type === "age_days" && !(Number.isInteger(arg) && (arg as number) >= 0))
        throw new Refused("WDC_OP", [...at, op]);
      return;
    default:
      return;
  }
}

/** The predicate P alone, over one scope (WDP1, is a profile of this check). */
export function validatePredicate(
  input: unknown,
  scope: PredicateScope,
): { ok: true; p: P; nodes: number; depth: number } | WdcRefusal {
  const parsed = PSchema.safeParse(input);
  if (!parsed.success) return refusal("WDC_SCHEMA");
  try {
    const s = shapeOf(parsed.data, []);
    if (s.depth > WDC1_LIMITS.depth || s.nodes > WDC1_LIMITS.nodes) return refusal("WDC_LIMIT");
    checkAtoms(parsed.data, scope, []);
    return { ok: true, p: parsed.data, nodes: s.nodes, depth: s.depth };
  } catch (e) {
    if (e instanceof Refused) return refusal(e.code, e.at, e.fix);
    throw e;
  }
}

function sortedUnique<T extends string>(xs: readonly T[]): T[] {
  return [...new Set(xs)].sort();
}

/** The needs a rule's reads derive: the kinds of every field it reads, or the event names of its calls. */
export function deriveNeeds(rule: Pick<Wdc1Rule, "match">): RuleNeed[] {
  const m = rule.match;
  if (m.over === "asset") {
    const kinds: EvidenceKind[] = [m.kind];
    if (m.join !== undefined) {
      const rel = relationOf(m.join.via);
      if (rel !== undefined) kinds.push(rel.to);
    }
    return sortedUnique(kinds);
  }
  const needs: string[] = [];
  for (const c of m.calls) {
    const bar = c.indexOf("|");
    const family = familyOf(c.slice(0, bar), c.slice(bar + 1));
    if (family !== undefined) needs.push(`ev:${family}/${c.slice(bar + 1)}`);
  }
  if (m.principal !== undefined) needs.push("iam.role", "iam.user");
  return sortedUnique(needs) as RuleNeed[];
}

function jsonBytes(input: unknown): number | null {
  try {
    const s = JSON.stringify(input);
    return s === undefined ? null : utf8Bytes(s);
  } catch {
    return null;
  }
}

/** Validate a WDC1 rule body: the closed refusals in a fixed order, or the rule with its needs. */
export function validateRule(input: unknown, opts: ValidateOptions): ValidatedWdc1 | WdcRefusal {
  const bytes = jsonBytes(input);
  if (bytes === null) return refusal("WDC_SCHEMA");
  if (bytes > WDC1_LIMITS.body_bytes) return refusal("WDC_LIMIT");
  const parsed = (opts.pack === true ? PackRule : Wdc1Rule).safeParse(input);
  if (!parsed.success) return refusal("WDC_SCHEMA");
  const rule = parsed.data as Wdc1Rule;
  if (rule.fields_sha256 !== opts.fields_sha256) return refusal("WDC_FIELDS_STALE", ["fields_sha256"]);
  try {
    // Text and list caps.
    if (rule.title.length > WDC1_LIMITS.title) throw new Refused("WDC_LIMIT", ["title"]);
    if (rule.what.length > WDC1_LIMITS.what) throw new Refused("WDC_LIMIT", ["what"]);
    if ((rule.techniques?.length ?? 0) > WDC1_LIMITS.techniques) throw new Refused("WDC_LIMIT", ["techniques"]);
    if (rule.tests.matched.length > WDC1_LIMITS.fixtures) throw new Refused("WDC_LIMIT", ["tests", "matched"]);
    if (rule.tests.unmatched.length > WDC1_LIMITS.fixtures) throw new Refused("WDC_LIMIT", ["tests", "unmatched"]);
    const m = rule.match;
    const trees: { p: P; at: (string | number)[] }[] = [{ p: m.where, at: ["match", "where"] }];
    if (m.over === "asset" && m.join !== undefined) trees.push({ p: m.join.where, at: ["match", "join", "where"] });
    if (m.over === "event" && m.principal !== undefined)
      trees.push({ p: m.principal.where, at: ["match", "principal", "where"] });
    if (m.over === "event" && m.calls.length > WDC1_LIMITS.calls) throw new Refused("WDC_LIMIT", ["match", "calls"]);
    let nodes = 0;
    let depth = 0;
    for (const t of trees) {
      const s = shapeOf(t.p, t.at);
      nodes += s.nodes;
      depth = Math.max(depth, s.depth);
      if (s.depth > WDC1_LIMITS.depth) throw new Refused("WDC_LIMIT", t.at);
    }
    if (nodes > WDC1_LIMITS.nodes) throw new Refused("WDC_LIMIT", ["match"]);

    if (m.over === "asset") {
      const scope = scopeOf(opts.table, m.kind);
      if (scope === undefined) throw new Refused("WDC_FIELD", ["match", "kind"]);
      checkAtoms(m.where, scope, ["match", "where"]);
      if (m.join !== undefined) {
        const rel = relationOf(m.join.via);
        if (rel === undefined || rel.from !== m.kind) throw new Refused("WDC_JOIN", ["match", "join", "via"]);
        const target = scopeOf(opts.table, rel.to);
        if (target === undefined) throw new Refused("WDC_JOIN", ["match", "join", "via"]);
        checkAtoms(m.join.where, target, ["match", "join", "where"]);
      }
    } else {
      m.calls.forEach((c, i) => {
        if (!RECEIVABLE.has(c)) throw new Refused("WDC_UNREADABLE", ["match", "calls", i]);
        if (!callAvailable(c, opts.read_calls_on))
          throw new Refused("WDC_UNREADABLE", ["match", "calls", i], "turn_on_read_calls");
      });
      if (new Set(m.calls).size !== m.calls.length) throw new Refused("WDC_SCHEMA", ["match", "calls"]);
      const scope = scopeOf(opts.table, "event") as PredicateScope;
      checkAtoms(m.where, scope, ["match", "where"]);
      if (m.principal !== undefined)
        checkAtoms(m.principal.where, unionScope(opts.table, ["iam.role", "iam.user"]), [
          "match",
          "principal",
          "where",
        ]);
    }
    const needs = deriveNeeds(rule);
    let estimate: number | undefined;
    if (opts.counts !== undefined) {
      estimate = estimateRuleCost(rule, opts.counts);
      const over = ruleBudgetRefusal(estimate, opts.budget ?? RULE_NODE_BUDGET);
      if (over) throw new Refused("WDC_BUDGET", ["match"]);
    }
    return {
      ok: true,
      rule,
      needs,
      nodes,
      depth,
      ...(estimate === undefined ? {} : { estimate }),
    };
  } catch (e) {
    if (e instanceof Refused) return refusal(e.code, e.at, e.fix);
    throw e;
  }
}
