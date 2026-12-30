import { type AdmittedText, admitValue } from "../../fieldpolicy/finding-value.js";
import type { AccountId, EvidenceKind, EvidenceRecord, IsoDateTime, Sev } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import type { ReadCalls } from "../../model/read-calls.js";
import type { Cidr } from "../../normalise/ipclass.js";
import { collectorForNeed } from "../ctx.js";
import { factScopes } from "../facts/scope.js";
import type { CoverageView, NeedStatus, RuleNeed, ScopeRef, SelfSignal, Snapshot } from "../types.js";
import {
  estimateRuleCost,
  GROUP_CPU_MS,
  GROUP_NODE_BUDGET,
  type InventoryCounts,
  MAX_ENABLED_CUSTOM_RULES,
  measureValues,
  RULE_NODE_BUDGET,
  type ValueCount,
  valueKey,
  valueKeysOf,
} from "./cost.js";
import { customTitle } from "./effective.js";
import { type CompiledAssetRule, type Counter, compileRule, evalAssetRecord, type KeyedHasher } from "./eval.js";
import { FIELD_TABLE, FIELDS_SHA256, type FieldDef, type FieldTable, fieldOf } from "./fields.js";
import { aliasesOf, recordView } from "./read.js";
import { buildRelationIndex, RELATIONS, type RelationIndex, relationOf } from "./relations.js";
import { type P, PackRule, Wdc1Rule } from "./types.js";
import { validateAgainstTable } from "./upgrade.js";
import { deriveNeeds, isWdcRefusal, validateRule } from "./validate.js";

// WDC1 in the run's rules step. The estimate bounds the interpreter's count, list lengths included, so a rule that
// starts always finishes inside it; the clock inside the record loop is the backstop. Event rules run in the lane,
// never here.

export type CustomProvenance = "custom" | "pack";

export interface CustomEntry {
  // The signed rule body, as the record that enabled it carries it.
  readonly body: unknown;
  readonly provenance: CustomProvenance;
  // sha256 of the signed record that enabled the rule.
  readonly enabled_by: string;
  // The severity the enabling entry carries; the body must say the same.
  readonly severity: Sev;
}

export interface CustomBudgets {
  readonly rule_visits: number;
  readonly group_visits: number;
  readonly group_cpu_ms: number;
  readonly max_rules: number;
  readonly max_new_findings: number;
}

export const CUSTOM_BUDGETS: CustomBudgets = Object.freeze({
  rule_visits: RULE_NODE_BUDGET,
  group_visits: GROUP_NODE_BUDGET,
  group_cpu_ms: GROUP_CPU_MS,
  max_rules: MAX_ENABLED_CUSTOM_RULES,
  max_new_findings: 200,
});

export interface CustomStepInput {
  readonly snapshot: Snapshot;
  readonly coverage: CoverageView;
  readonly now: IsoDateTime;
  readonly hub_account: AccountId;
  // The install's keyed hasher: literals compared with keyed values are keyed with it, never stored.
  readonly keyed: KeyedHasher;
  // The network behind a stored keyed hash, when this run read it.
  readonly networkOf?: (h: string) => Cidr | undefined;
  readonly pack: readonly CustomEntry[];
  readonly custom: readonly CustomEntry[];
  // Fingerprints already on the board: a finding of one of these is not new and does not count toward the cap.
  readonly previous?: ReadonlySet<string>;
  readonly table?: FieldTable;
  readonly fields_sha256?: string;
  // The opt-in read calls are on (validation only; event rules run in the lane).
  readonly read_calls_on?: ReadCalls;
  readonly budgets?: Partial<CustomBudgets>;
  // A CPU clock in milliseconds; defaults to this process's user and system time.
  readonly cpu_ms?: () => number;
}

export type CustomFactValue = AdmittedText | number | boolean;

export interface CustomFinding {
  readonly provenance: CustomProvenance;
  readonly rule_id: string;
  readonly rule_version: number;
  readonly enabled_by: string;
  readonly severity: Sev;
  // sha256(rule id | version | eid): the rule, its version and the record's stable identity.
  readonly fingerprint: string;
  readonly account: AccountId;
  readonly region: AdmittedText;
  readonly cluster?: AdmittedText;
  readonly eid: string;
  readonly kind: string;
  readonly title: AdmittedText;
  readonly resource_type: AdmittedText;
  readonly handle: string;
  readonly ahash_at_eval: string;
  // The matched record's values of every non-attacker field the rule reads, plain typed values only.
  readonly facts: Readonly<Record<string, readonly CustomFactValue[]>>;
}

export interface CustomUnobserved {
  readonly rule_id: string;
  readonly provenance: CustomProvenance;
  readonly need: RuleNeed;
  // Absent: the whole rule (no usable receipt anywhere, or the rule did not run).
  readonly scope?: ScopeRef;
  readonly status: NeedStatus | "BUDGET" | "INVALID" | "STALE";
}

export interface CustomGroupStats {
  readonly visits: number;
  readonly cpu_ms: number;
  readonly evaluated: readonly string[];
}

export interface CustomStepResult {
  readonly findings: readonly CustomFinding[];
  readonly signals: readonly SelfSignal[];
  readonly unobserved: readonly CustomUnobserved[];
  readonly pack: CustomGroupStats;
  readonly custom: CustomGroupStats;
  // Event rules: validated here, evaluated by the lane.
  readonly lane: readonly string[];
}

function defaultCpu(): number {
  const u = process.cpuUsage();
  return (u.user + u.system) / 1000;
}

function scopeOfReceipt(r: { account: string; region?: string; cluster?: string }): ScopeRef {
  return r.cluster !== undefined
    ? ({ account: r.account, cluster: r.cluster } as ScopeRef)
    : ({ account: r.account, region: r.region } as ScopeRef);
}

// A need's coverage, as the vendor engine judges it (I1, I9): no usable receipt anywhere leaves the whole rule
// unobserved and unevaluated; a receipt not OK leaves its scope unobserved.
function needsCoverage(
  rule_id: string,
  provenance: CustomProvenance,
  needs: readonly RuleNeed[],
  coverage: CoverageView,
): { missing: boolean; unobserved: CustomUnobserved[] } {
  let missing = false;
  const unobserved: CustomUnobserved[] = [];
  for (const need of needs) {
    const collector = collectorForNeed(need);
    const receipts = collector === null ? [] : coverage.receiptsFor(collector);
    const usable = receipts.some((r) => r.status === "OK" || r.status === "PARTIAL");
    if (!usable) {
      missing = true;
      unobserved.push({ rule_id, provenance, need, status: receipts.length === 0 ? "ABSENT" : "FAILED" });
      continue;
    }
    for (const r of receipts) {
      if (r.status === "OK") continue;
      unobserved.push({ rule_id, provenance, need, scope: scopeOfReceipt(r), status: r.status });
    }
  }
  return { missing, unobserved };
}

// The scope a joined kind is read in for one record: the account for a kind read account-wide, else the record's Region.
// A bucket is listed from one Region and names its own.
function joinScope(rec: EvidenceRecord, to: EvidenceKind): ScopeRef {
  const account = rec.source.account;
  if ((factScopes as Partial<Record<EvidenceKind, string>>)[to] === "account") return { account };
  const at = rec.kind === "s3.bucket" ? rec.material.Location : undefined;
  return { account, region: typeof at === "string" && at !== "" ? at : rec.source.region } as ScopeRef;
}

function fieldsRead(p: P, scope: readonly FieldDef[], out: Map<string, FieldDef>): void {
  if ("all" in p) for (const k of p.all) fieldsRead(k, scope, out);
  else if ("any" in p) for (const k of p.any) fieldsRead(k, scope, out);
  else if ("not" in p) fieldsRead(p.not, scope, out);
  else if (!("has_tag" in p)) {
    const v = Object.values(p)[0] as unknown;
    const name = typeof v === "string" ? v : (v as [string])[0];
    const f = scope.find((x) => x.name === name);
    if (f !== undefined && !f.attacker_text) out.set(f.name, f);
  }
}

// One id-indexed join per relation per run, built on first use and shared by every rule of both groups.
class Joins {
  readonly #built = new Map<string, RelationIndex>();
  constructor(
    private readonly table: FieldTable,
    private readonly snapshot: Snapshot,
    private readonly now: string,
  ) {}
  get(id: string): RelationIndex | undefined {
    const known = this.#built.get(id);
    if (known !== undefined) return known;
    const rel = relationOf(id);
    if (rel === undefined) return undefined;
    const idx = buildRelationIndex(rel, this.table, (k) => this.snapshot.byKind(k), this.now);
    this.#built.set(id, idx);
    return idx;
  }
  edges(): Record<string, number> {
    const out: Record<string, number> = {};
    for (const r of RELATIONS) out[r.id] = this.get(r.id)?.edges ?? 0;
    return out;
  }
}

const byteOrder = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

export function runCustomRules(input: CustomStepInput): CustomStepResult {
  const table = input.table ?? FIELD_TABLE;
  const fieldsSha = input.fields_sha256 ?? FIELDS_SHA256;
  const budgets: CustomBudgets = { ...CUSTOM_BUDGETS, ...input.budgets };
  const cpu = input.cpu_ms ?? defaultCpu;
  const joins = new Joins(table, input.snapshot, input.now);
  const aliases = aliasesOf(input.snapshot.evidence);
  let counts: (InventoryCounts & { values: Record<string, ValueCount> }) | undefined;
  // The sizes the estimate reads; a field's values are measured the first time a rule reads it, then kept.
  const countsOf = (rule: Wdc1Rule): InventoryCounts => {
    if (counts === undefined) {
      const records: Record<string, number> = {};
      for (const kind of Object.keys(table.kinds)) records[kind] = input.snapshot.byKind(kind as never).length;
      counts = { records, edges: joins.edges(), events: {}, values: {} };
    }
    const c = counts;
    for (const [over, name] of valueKeysOf(rule)) {
      const key = valueKey(over, name);
      if (over === "event" || Object.hasOwn(c.values, key)) continue;
      const views = input.snapshot.byKind(over).map((r) => recordView(r, input.now));
      c.values[key] = measureValues(fieldOf(table, over, name), views);
    }
    return c;
  };

  const findings: CustomFinding[] = [];
  const signals: SelfSignal[] = [];
  const unobserved: CustomUnobserved[] = [];
  const lane: string[] = [];
  const signal = (code: SelfSignal["code"], subject: string, facts: Record<string, string | number | boolean>) =>
    signals.push({ code, account: input.hub_account, subject, facts });

  const runGroup = (entries: readonly CustomEntry[], provenance: CustomProvenance): CustomGroupStats => {
    const evaluated: string[] = [];
    let spent = 0;
    const cpu0 = cpu();
    let overCpu = false;
    for (const [i, entry] of entries.entries()) {
      const idOf = (b: unknown): string => {
        const id = (b as { id?: unknown } | null)?.id;
        return typeof id === "string" && /^(CR|P)-[0-9]{3}$/.test(id)
          ? id
          : `${provenance === "pack" ? "P" : "CR"}-unknown`;
      };
      let v = validateRule(entry.body, {
        table,
        fields_sha256: fieldsSha,
        pack: provenance === "pack",
        ...(input.read_calls_on === undefined ? {} : { read_calls_on: input.read_calls_on }),
      });
      // Written against another release's table: it runs when this table still reads it as written, and is
      // CUSTOM_RULE_STALE, UNOBSERVED, on every run until a keeper updates it when it does not.
      if (isWdcRefusal(v) && v.code === "WDC_FIELDS_STALE") {
        const again = validateAgainstTable(entry.body, table, provenance === "pack", input.read_calls_on ?? false);
        if (isWdcRefusal(again)) {
          const parsed = (provenance === "pack" ? PackRule : Wdc1Rule).safeParse(entry.body);
          signal("CUSTOM_RULE_STALE", idOf(entry.body), {
            provenance,
            refusal: again.code,
            ...(parsed.success ? { rule_version: parsed.data.version } : {}),
          });
          const needs = parsed.success ? deriveNeeds(parsed.data as Wdc1Rule) : [];
          for (const need of needs) unobserved.push({ rule_id: idOf(entry.body), provenance, need, status: "STALE" });
          continue;
        }
        v = again;
      }
      if (isWdcRefusal(v)) {
        if (v.code === "WDC_UNREADABLE" && v.fix === "turn_on_read_calls") {
          const parsed = Wdc1Rule.safeParse(entry.body);
          if (parsed.success)
            for (const need of deriveNeeds(parsed.data))
              unobserved.push({ rule_id: parsed.data.id, provenance, need, status: "ABSENT" });
          continue;
        }
        signal("CUSTOM_RULE_INVALID", idOf(entry.body), { provenance, refusal: v.code });
        continue;
      }
      const rule: Wdc1Rule = v.rule;
      if (rule.severity !== entry.severity) {
        signal("CUSTOM_RULE_INVALID", rule.id, {
          provenance,
          refusal: "SEVERITY_MISMATCH",
          rule_version: rule.version,
        });
        for (const need of v.needs) unobserved.push({ rule_id: rule.id, provenance, need, status: "INVALID" });
        continue;
      }
      if (rule.match.over === "event") {
        lane.push(rule.id);
        continue;
      }
      const skip = (reason: string): void => {
        signal("CUSTOM_RULE_BUDGET", rule.id, { provenance, reason, rule_version: rule.version });
        for (const need of v.needs) unobserved.push({ rule_id: rule.id, provenance, need, status: "BUDGET" });
      };
      if (provenance === "custom" && i >= budgets.max_rules) {
        skip("rule_count");
        continue;
      }
      if (overCpu || cpu() - cpu0 > budgets.group_cpu_ms) {
        overCpu = true;
        skip("group_cpu");
        continue;
      }
      const estimate = estimateRuleCost(rule, countsOf(rule));
      if (estimate > budgets.rule_visits) {
        skip("rule_visits");
        continue;
      }
      if (spent + estimate > budgets.group_visits) {
        skip("group_visits");
        continue;
      }

      const cov = needsCoverage(rule.id, provenance, v.needs, input.coverage);
      unobserved.push(...cov.unobserved);
      // A kind with no usable read is UNOBSERVED, never false: the rule does not run and says so.
      if (cov.missing) continue;

      const compiled = compileRule(rule, table, {
        keyed: input.keyed,
        aliases,
        ...(input.networkOf === undefined ? {} : { networkOf: input.networkOf }),
      }) as CompiledAssetRule;
      const index = compiled.join === undefined ? undefined : joins.get(compiled.join.via);
      const counter: Counter = { visits: 0 };
      const facts = new Map<string, FieldDef>();
      fieldsRead(rule.match.where, table.kinds[compiled.kind] ?? [], facts);
      const matched: CustomFinding[] = [];
      const title = customTitle(rule, input.keyed);
      // "None of the joined records" is a claim of absence: it holds only where every one of them was read.
      const absent = compiled.join?.mode === "none" ? compiled.join.to : undefined;
      const joined = new Map<string, NeedStatus>();
      const held = new Set<string>();
      const joinRead = (rec: EvidenceRecord, to: EvidenceKind): boolean => {
        const at = joinScope(rec, to);
        const key = `${at.account}|${at.region ?? ""}`;
        let status = joined.get(key);
        if (status === undefined) {
          const read = input.coverage.needStatus(to, at);
          status = read === "OK" && input.coverage.declaredUnread(to, at) ? "PARTIAL" : read;
          joined.set(key, status);
        }
        if (status === "OK") return true;
        holdAt(rec, to, status);
        return false;
      };
      // Named at the record's own scope, where its row stands on the board, so the row is held and never resolved.
      const holdAt = (rec: EvidenceRecord, need: EvidenceKind, status: NeedStatus): void => {
        const own = { account: rec.source.account, region: rec.source.region } as ScopeRef;
        const place = `${own.account}|${own.region}`;
        if (!held.has(place)) {
          held.add(place);
          const named = cov.unobserved.some(
            (u) => u.need === need && u.scope?.account === own.account && u.scope.region === own.region,
          );
          if (!named) unobserved.push({ rule_id: rule.id, provenance, need, scope: own, status });
        }
      };
      // The estimate bounds the count; the clock is the backstop.
      let abandoned = false;
      for (const rec of input.snapshot.byKind(compiled.kind)) {
        if (cpu() - cpu0 > budgets.group_cpu_ms) {
          abandoned = true;
          break;
        }
        const unplaced = counter.unplaced ?? 0;
        if (!evalAssetRecord(compiled, rec, input.now, index, counter)) {
          // It may hold: a network it turns on is known here only by its hash.
          if (
            (counter.unplaced ?? 0) > unplaced &&
            evalAssetRecord(compiled, rec, input.now, index, { visits: 0 }, true)
          )
            holdAt(rec, rec.kind, "PARTIAL");
          continue;
        }
        if (absent !== undefined && !joinRead(rec, absent)) continue;
        const view = recordView(rec, input.now);
        const f: Record<string, CustomFactValue[]> = {};
        for (const fd of facts.values()) {
          const vals = (view.values(fd) ?? []).filter((x): x is string | number | boolean => typeof x !== "object");
          if (vals.length > 0)
            f[fd.name] = vals.map((v) => (typeof v === "string" ? admitValue(v, fd.name, input.keyed) : v));
        }
        const region = admitValue(rec.source.region, "region", input.keyed);
        const resourceType = admitValue(rec.resource.type, "type", input.keyed);
        const cluster =
          rec.source.cluster === undefined ? undefined : admitValue(rec.source.cluster, "cluster", input.keyed);
        matched.push({
          provenance,
          rule_id: rule.id,
          rule_version: rule.version,
          enabled_by: entry.enabled_by,
          severity: rule.severity,
          fingerprint: sha256Hex(`${rule.id}|${rule.version}|${rec.eid}`),
          account: rec.source.account,
          region,
          ...(cluster === undefined ? {} : { cluster }),
          eid: rec.eid,
          kind: rec.kind,
          title,
          resource_type: resourceType,
          handle: rec.resource.handle,
          ahash_at_eval: rec.ahash,
          facts: f,
        });
      }
      spent += counter.visits;
      if (abandoned) {
        overCpu = true;
        skip("group_cpu");
        continue;
      }
      evaluated.push(rule.id);
      // Output cap: findings already on the board pass; new ones up to the cap, in fingerprint order.
      matched.sort((a, b) => byteOrder(a.fingerprint, b.fingerprint));
      let fresh = 0;
      let over = 0;
      for (const f of matched) {
        if (input.previous?.has(f.fingerprint) === true) {
          findings.push(f);
          continue;
        }
        if (fresh < budgets.max_new_findings) {
          fresh += 1;
          findings.push(f);
        } else over += 1;
      }
      if (over > 0) signal("CUSTOM_RULE_NOISY", rule.id, { provenance, rule_version: rule.version, count: over });
    }
    return { visits: spent, cpu_ms: Math.max(0, cpu() - cpu0), evaluated };
  };

  const pack = runGroup(input.pack, "pack");
  const custom = runGroup(input.custom, "custom");
  return { findings, signals, unobserved, pack, custom, lane };
}
