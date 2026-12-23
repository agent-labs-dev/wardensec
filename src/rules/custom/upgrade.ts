import { z } from "zod";
import type { EvidenceKind } from "../../model/evidence.js";
import type { AccountId } from "../../model/index.js";
import type { ReadCalls } from "../../model/read-calls.js";
import type { SelfSignal } from "../types.js";
import type { CustomEntry, CustomProvenance } from "./engine.js";
import { type CompiledRule, compileRule, evalP, type KeyedHasher } from "./eval.js";
import type { FieldTable } from "./fields.js";
import { fixtureView } from "./read.js";
import { relationOf } from "./relations.js";
import type { FixtureRow, P, Wdc1Rule } from "./types.js";
import { isWdcRefusal, type ValidatedWdc1, validateRule, type WdcRefusal, type WdcRefusalCode } from "./validate.js";

// Written rules across releases. A release's field table is published as rule-fields.json and
// its hash travels in the detection manifest; each field is a detection line, so a release that removes or narrows a
// field removes a line and its adoption is a detection shrink that waits like any other (src/release/derive). Before
// adoption, the Adopt card names the customer and pack rules that read a field the release removes or narrows. On the
// first run of the adopted release, every customer rule and every pack rule is validated against the new table and its
// captured fixtures replayed:
//   - a rule the new table refuses is CUSTOM_RULE_STALE (high) and UNOBSERVED — raised by the rules step on every run
//     while it lasts (engine.ts), so it is never a one-day notice that then goes quiet;
//   - a rule whose fixtures now give another answer is CUSTOM_RULE_CHANGED (medium), raised here, once;
//   - a rule that validates and replays as signed raises nothing.

export type UpgradeStatus = "unchanged" | "stale" | "changed";

export interface RuleUpgrade {
  readonly rule_id: string;
  readonly provenance: CustomProvenance;
  readonly status: UpgradeStatus;
  readonly refusal?: WdcRefusalCode;
  // How many captured fixture rows now give another answer.
  readonly fixtures_differ?: number;
}

/** A rule body against a field table it may not have been written for: everything the validator holds but the hash. */
export function validateAgainstTable(
  body: unknown,
  table: FieldTable,
  pack: boolean,
  read_calls_on: ReadCalls = true,
): ValidatedWdc1 | WdcRefusal {
  const own = (body as { fields_sha256?: unknown } | null)?.fields_sha256;
  return validateRule(body, {
    table,
    fields_sha256: typeof own === "string" ? own : "",
    pack,
    read_calls_on,
  });
}

function rowAnswer(compiled: CompiledRule, row: FixtureRow): boolean {
  const c = { visits: 0 };
  if (!evalP(compiled.where, fixtureView(row), c)) return false;
  if (compiled.over === "event" || compiled.join === undefined) return true;
  const join = compiled.join;
  const found = (row.joined ?? []).some((j) => evalP(join.where, fixtureView(j), c));
  return join.mode === "any" ? found : !found;
}

/** How many of a rule's captured fixtures give another answer under this table than they were captured with. */
export function replayFixtures(rule: Wdc1Rule, table: FieldTable, keyed: KeyedHasher): number {
  const compiled = compileRule(rule, table, { keyed });
  let differ = 0;
  for (const row of rule.tests.matched) if (!rowAnswer(compiled, row)) differ += 1;
  for (const row of rule.tests.unmatched) if (rowAnswer(compiled, row)) differ += 1;
  return differ;
}

export interface UpgradeInput {
  readonly table: FieldTable;
  readonly keyed: KeyedHasher;
  readonly hub_account: AccountId;
  readonly customer: readonly CustomEntry[];
  readonly pack: readonly CustomEntry[];
  readonly read_calls_on?: ReadCalls;
}

export interface UpgradeResult {
  readonly rules: readonly RuleUpgrade[];
  readonly signals: readonly SelfSignal[];
}

const idOf = (body: unknown, provenance: CustomProvenance): string => {
  const id = (body as { id?: unknown } | null)?.id;
  return typeof id === "string" && /^(CR|P)-[0-9]{3}$/.test(id) ? id : `${provenance === "pack" ? "P" : "CR"}-unknown`;
};

/** The first run of a newly adopted release: re-validate every written rule and replay its fixtures. */
export function upgradeOnAdopt(input: UpgradeInput): UpgradeResult {
  const rules: RuleUpgrade[] = [];
  const signals: SelfSignal[] = [];
  const one = (e: CustomEntry, provenance: CustomProvenance) => {
    const v = validateAgainstTable(e.body, input.table, provenance === "pack", input.read_calls_on);
    const rule_id = idOf(e.body, provenance);
    if (isWdcRefusal(v)) {
      rules.push({ rule_id, provenance, status: "stale", refusal: v.code });
      return;
    }
    const differ = replayFixtures(v.rule, input.table, input.keyed);
    if (differ === 0) {
      rules.push({ rule_id, provenance, status: "unchanged" });
      return;
    }
    rules.push({ rule_id, provenance, status: "changed", fixtures_differ: differ });
    signals.push({
      code: "CUSTOM_RULE_CHANGED",
      account: input.hub_account,
      subject: rule_id,
      facts: { provenance, rule_version: v.rule.version, fixtures_differ: differ },
    });
  };
  for (const e of input.pack) one(e, "pack");
  for (const e of input.customer) one(e, "custom");
  return { rules, signals };
}

// ---- the Adopt card ----

// The detection line a field is held by (src/release/derive/detection.ts `fields`): `<over> <name> <type> <one|many>
// <plain|attacker>`, and one `<over> <name> = <value>` per enum value, so removing a field, changing its type, making
// it attacker text or dropping one of its values each removes a line.
export function fieldLines(table: FieldTable): string[] {
  const out: string[] = [];
  const add = (over: string, fs: FieldTable["event"]) => {
    for (const f of fs) {
      out.push(
        `${over} ${f.name} ${f.type}${f.vocab === undefined ? "" : `:${f.vocab}`} ${f.many ? "many" : "one"} ${f.attacker_text ? "attacker" : "plain"}`,
      );
      for (const v of f.values ?? []) out.push(`${over} ${f.name} = ${v}`);
    }
  };
  for (const [kind, fs] of Object.entries(table.kinds)) add(kind, fs ?? []);
  add("event", table.event);
  return [...new Set(out)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function readsIn(p: P, over: string, out: Set<string>): void {
  if ("all" in p) for (const k of p.all) readsIn(k, over, out);
  else if ("any" in p) for (const k of p.any) readsIn(k, over, out);
  else if ("not" in p) readsIn(p.not, over, out);
  else if ("has_tag" in p) out.add(`${over} tags`);
  else {
    const v = Object.values(p)[0] as unknown;
    out.add(`${over} ${typeof v === "string" ? v : (v as [string])[0]}`);
  }
}

/** Every `<over> <field>` a rule reads, the kind itself included as `<over> *`. */
export function fieldsReadBy(rule: Pick<Wdc1Rule, "match">): Set<string> {
  const out = new Set<string>();
  const m = rule.match;
  if (m.over === "asset") {
    out.add(`${m.kind} *`);
    readsIn(m.where, m.kind, out);
    if (m.join !== undefined) {
      const to = relationOf(m.join.via)?.to as EvidenceKind | undefined;
      if (to !== undefined) {
        out.add(`${to} *`);
        readsIn(m.join.where, to, out);
      }
    }
    return out;
  }
  readsIn(m.where, "event", out);
  out.add("event call");
  if (m.principal !== undefined) {
    readsIn(m.principal.where, "iam.role", out);
    readsIn(m.principal.where, "iam.user", out);
  }
  return out;
}

export interface AffectedRules {
  readonly customer: readonly string[];
  readonly pack: readonly string[];
}

/** The written rules that read a field the release's detection delta removes a line of. */
export function affectedByDelta(detectionDelta: readonly string[], entries: readonly CustomEntry[]): AffectedRules {
  const removed = new Set<string>();
  for (const l of detectionDelta) {
    const m = /^- rule field (\S+) (\S+)/.exec(l);
    if (m !== null) removed.add(`${m[1]} ${m[2]}`);
  }
  const customer: string[] = [];
  const pack: string[] = [];
  if (removed.size === 0) return { customer, pack };
  for (const e of entries) {
    const body = e.body as Wdc1Rule;
    if (typeof body !== "object" || body === null || typeof body.match !== "object") continue;
    let reads: Set<string>;
    try {
      reads = fieldsReadBy(body);
    } catch {
      continue;
    }
    if (![...reads].some((r) => removed.has(r))) continue;
    (e.provenance === "pack" ? pack : customer).push(idOf(e.body, e.provenance));
  }
  return { customer: [...new Set(customer)].sort(), pack: [...new Set(pack)].sort() };
}

// ---- the first run of a release ----

/**
 * What the first run under a field table leaves: the table's hash and its field lines, the upgrade's verdict on each
 * written rule, and the rules a removed field line affects.
 */
export const RulesUpgradeRecord = z.strictObject({
  v: z.literal(1),
  fields_sha256: z.string().regex(/^[0-9a-f]{64}$/),
  field_lines: z.array(z.string().max(512)).max(20_000),
  rules: z
    .array(
      z.strictObject({
        rule_id: z.string().regex(/^(?:CR|P)-(?:[0-9]{3}|unknown)$/),
        provenance: z.enum(["custom", "pack"]),
        status: z.enum(["unchanged", "stale", "changed"]),
        refusal: z.string().max(64).optional(),
        fixtures_differ: z.number().int().min(0).optional(),
      }),
    )
    .max(200),
  affected: z.strictObject({
    customer: z.array(z.string().max(16)).max(200),
    pack: z.array(z.string().max(16)).max(200),
  }),
});
export type RulesUpgradeRecord = z.infer<typeof RulesUpgradeRecord>;

export interface ReleaseUpgradeInput extends UpgradeInput {
  readonly fields_sha256: string;
  /** The record of each older table a written rule names, by its hash (rules/upgrades/<hash>.json); missing: unknown. */
  readonly earlier: ReadonlyMap<string, RulesUpgradeRecord>;
}

/** The older field tables the written rules were signed against: the records the first run reads. */
export function earlierTables(entries: readonly CustomEntry[], fields_sha256: string): string[] {
  const out = new Set<string>();
  for (const e of entries) {
    const own = (e.body as { fields_sha256?: unknown } | null)?.fields_sha256;
    if (typeof own === "string" && /^[0-9a-f]{64}$/.test(own) && own !== fields_sha256) out.add(own);
  }
  return [...out].sort();
}

/**
 * The first run under this field table: upgradeOnAdopt over every written rule, and affectedByDelta over the field
 * lines each older table had and this one does not (the detection delta's `- rule field` lines, from the older table's
 * record).
 */
export function upgradeOnRelease(i: ReleaseUpgradeInput): {
  readonly result: UpgradeResult;
  readonly record: RulesUpgradeRecord;
} {
  const result = upgradeOnAdopt(i);
  const lines = fieldLines(i.table);
  const now = new Set(lines);
  const delta = new Set<string>();
  for (const sha of earlierTables([...i.customer, ...i.pack], i.fields_sha256)) {
    for (const l of i.earlier.get(sha)?.field_lines ?? []) if (!now.has(l)) delta.add(`- rule field ${l}`);
  }
  const affected = affectedByDelta([...delta].sort(), [...i.customer, ...i.pack]);
  return {
    result,
    record: {
      v: 1,
      fields_sha256: i.fields_sha256,
      field_lines: lines,
      rules: result.rules.map((r) => ({
        rule_id: r.rule_id,
        provenance: r.provenance,
        status: r.status,
        ...(r.refusal === undefined ? {} : { refusal: r.refusal }),
        ...(r.fixtures_differ === undefined ? {} : { fixtures_differ: r.fixtures_differ }),
      })),
      affected: { customer: [...affected.customer], pack: [...affected.pack] },
    },
  };
}
