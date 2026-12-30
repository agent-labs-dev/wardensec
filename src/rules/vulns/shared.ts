import type {
  EventRecord,
  EvidenceCitation,
  EvidenceRecord,
  Facts,
  FieldPath,
  Finding,
  IsoDateTime,
  Sev,
} from "../../model/index.js";
import { sevRank, sha256Hex } from "../../model/index.js";
import type { Band, Ranked } from "../../vulns/rank.js";
import { BANDS, rank } from "../../vulns/rank.js";
import type { ReceiptSource } from "../../vulns/receipts.js";
import {
  CHECKS_WITHOUT_ROWS,
  factsOfView,
  lifecycleOf,
  receiptStatus,
  VULN_NEED_SOURCES,
  type VulnFacts,
  type VulnItem,
} from "../../vulns/view.js";
import { cite, guardDutyActivityAt, lastCallAt, makeFinding, resourceOf } from "../build.js";
import { type AnyVerifiedFact, isVerifiedTrue, type VerifiedFact } from "../facts/index.js";
import type { CheckDecl, Rule, RuleCtx, ScopeRef, UnobservedScope } from "../types.js";

// What V-046 to V-050 share: reading a match's record, ranking it with the one decision table, and building a finding
// that carries only closed values.

const ADVISORY_ID = /^[A-Za-z0-9._:-]{1,64}$/;
export const MAX_CITED = 25;

export function advisoryLabel(id: string): string | undefined {
  return ADVISORY_ID.test(id) ? id : undefined;
}

export function recordScope(rec: EvidenceRecord): ScopeRef {
  return rec.source.cluster !== undefined
    ? { account: rec.source.account, cluster: rec.source.cluster }
    : { account: rec.source.account, region: rec.source.region };
}

/** The record a match stands on, only when the inventory read behind it is usable at its scope. */
export function usableRecord(ctx: RuleCtx, eid: string): EvidenceRecord | undefined {
  const rec = ctx.snapshot.byEid(eid as EvidenceRecord["eid"]);
  if (rec === undefined) return undefined;
  return isVerifiedTrue(ctx.facts.environment.evidenceUsable(rec)) ? rec : undefined;
}

/** When the latest sign of exploitation here was made: a call's time, a GuardDuty finding's last activity. */
export function hereLastAt(ctx: RuleCtx, refs: readonly string[]): { last_call_at?: IsoDateTime } {
  const events = new Map<string, EventRecord>(ctx.events.map((e) => [e.tid, e]));
  return lastCallAt(
    refs.map((ref) => {
      if (ref.startsWith("t/")) return events.get(ref)?.time;
      const rec = ctx.snapshot.byEid(ref as EvidenceRecord["eid"]);
      return rec === undefined ? undefined : guardDutyActivityAt(rec);
    }),
  );
}

/**
 * A match as its present state is judged. When every sign of exploitation here is from before the install watched, that
 * row is history (the engine shows it at INFO); what still runs is then ranked by what the feed alone says of the
 * advisory, as a match with no sign here is.
 */
export function presentItem(ctx: RuleCtx, item: VulnItem): VulnItem {
  if (item.facts.exploited !== "here") return item;
  if (!isVerifiedTrue(ctx.facts.environment.beforeWatch(hereLastAt(ctx, item.facts.here).last_call_at))) return item;
  return { ...item, facts: { ...item.facts, exploited: item.facts.exploited_by_feed ?? "none" } };
}

const CAP_ORDER = (s: Sev): number => sevRank(s);
export function capSeverity(sev: Ranked["severity"], cap: Sev): Sev {
  return CAP_ORDER(sev) > CAP_ORDER(cap) ? cap : sev;
}

export function rankItem(item: Pick<VulnItem, "match" | "facts" | "life">): Ranked {
  return rank(factsOfView(item.facts), item.match, lifecycleOf(item.life));
}

export const bandRank = (b: Band): number => BANDS.indexOf(b);

function primitive(v: unknown): string | number | boolean | undefined {
  return typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? v : undefined;
}

function at(rec: EvidenceRecord, path: string): string | number | boolean | undefined {
  let cur: unknown = rec;
  for (const step of path.split(".")) {
    if (cur === null || typeof cur !== "object" || !Object.hasOwn(cur, step)) return undefined;
    cur = (cur as Record<string, unknown>)[step];
  }
  return primitive(cur);
}

/** Facts read verbatim from the cited inventory record (FACT_SOURCE addresses each one). */
const RECORD_FACTS: Readonly<Record<string, readonly (readonly [string, string])[]>> = {
  "sw.package": [
    ["package_ecosystem", "material.purl.ecosystem"],
    ["package_source", "material.source"],
    ["package_reported_by", "material.reported_by"],
  ],
  "sw.platform": [
    ["platform_class", "material.identity_class"],
    ["platform_reported_by", "material.reported_by"],
  ],
  "sw.image": [["image_registry_class", "material.registry_class"]],
  "insp.finding": [
    ["scanner_status", "material.status"],
    ["code_impact", "material.code_impact"],
  ],
};

const ENGINE_SOURCE: Readonly<Record<string, ReceiptSource>> = {
  eks: "eks",
  lambda: "lambda",
  inspector2: "lambda",
  elasticbeanstalk: "beanstalk",
  rds: "data",
  kafka: "data",
  mq: "data",
  elasticache: "cache",
  memorydb: "cache",
  opensearch: "search",
};

export function recordFacts(rec: EvidenceRecord): Facts {
  const facts: Facts = {};
  if (rec.kind === "sw.platform" && rec.material.identity_class === "aws_engine") {
    const source = ENGINE_SOURCE[rec.source.api.split(":")[0] ?? ""];
    if (source) facts.platform_source = source;
  }
  for (const [key, path] of RECORD_FACTS[rec.kind] ?? []) {
    const v = at(rec, path);
    if (v !== undefined) facts[key] = v;
  }
  return facts;
}

const FIELDS: Readonly<Record<string, readonly string[]>> = {
  "sw.package": ["material.purl.ecosystem", "material.source", "material.reported_by"],
  "sw.platform": ["material.identity_class", "material.reported_by"],
  "sw.image": ["material.registry_class"],
  "insp.finding": ["material.status", "material.code_impact"],
};

export function citeRecord(rec: EvidenceRecord): EvidenceCitation {
  return cite(rec, [...(FIELDS[rec.kind] ?? [])] as FieldPath[]);
}

const hashOf = (v: string): string => sha256Hex(v).slice(0, 32);

/** The facts every vulnerability finding carries, from closed values. */
export function commonFacts(item: VulnItem, r: Ranked): Facts {
  const f: VulnFacts = item.facts;
  const m = item.match;
  const cite0 = m.citations[0];
  return {
    advisory: m.advisory,
    identity_h: hashOf(m.identity),
    confidence: r.confidence,
    basis: m.basis,
    target: m.target,
    source: m.source,
    reported_by: m.reported_by,
    band: r.band,
    table_band: r.table_band,
    row: r.row,
    exploited: f.exploited,
    strength: f.strength,
    kev: f.strength === "kev",
    epss: f.epss,
    exposure: f.exposure,
    exposure_unknown: f.exposure === "unknown",
    power: f.power,
    impact: f.impact,
    running: f.running,
    network_vector: f.network_vector,
    fix_available: item.fix_available,
    ...(cite0 === undefined ? {} : { feed_sha256: cite0.file_sha256, feed_index: cite0.index }),
    receipt_h: /^[0-9a-f]{64}$/.test(m.receipt) ? m.receipt.slice(0, 32) : hashOf(m.receipt),
  };
}

export interface VulnSpec {
  check: string;
  title: string;
  record: EvidenceRecord;
  severity: Sev;
  conditionKeys: string[];
  facts: Facts;
  /** Extra citations after the record: the graph edges, the post-exploitation evidence. */
  extra?: readonly EvidenceCitation[];
  internet: boolean;
  internetFact?: VerifiedFact<boolean>;
  basis?: readonly AnyVerifiedFact[];
  sources: readonly string[];
}

export function attckOf(sources: readonly string[]): string[] {
  return sources.filter((s) => s.startsWith("attck ")).map((s) => s.slice("attck ".length));
}

export function vulnGradingBasis(
  ctx: RuleCtx,
  item: Pick<VulnItem, "facts" | "eid">,
  record: EvidenceRecord,
): { basis: readonly AnyVerifiedFact[]; internetFact: VerifiedFact<boolean> } {
  const running = ctx.facts.use.vulnRunning(item);
  const exploited = ctx.facts.use.vulnExploited(item);
  const exposure = ctx.facts.reach.vulnExposure(item);
  const power = ctx.facts.reach.vulnPower(item);
  const internetFact =
    exposure.status === "unknown"
      ? ctx.facts.reach.unknownInternet(exposure.reason, record.kind, record.observed_at, [record.eid])
      : ctx.facts.reach.internet(exposure.value === "internet", record.kind, record.observed_at, [record.eid]);
  return { basis: [running, exploited, exposure, power], internetFact };
}

/** One finding, severity pinned to `severity` (floor = ceiling) so calibration cannot move it off the table. */
export function emitVuln(rule: Rule, ctx: RuleCtx, s: VulnSpec): Finding {
  const rec = s.record;
  const graded = ctx.facts.grade({
    ruleId: rule.id,
    base: s.severity,
    ceiling: s.severity,
    band: rule.band,
    internet: s.internetFact ?? ctx.facts.reach.internet(s.internet, rec.kind, rec.observed_at, [rec.eid]),
    ...(s.basis === undefined ? {} : { basis: s.basis }),
  });
  return makeFinding(rule, ctx.clock, {
    conditionKeys: s.conditionKeys,
    mode: "state",
    title: s.title,
    account: rec.source.account,
    ...(rec.source.cluster === undefined ? { region: rec.source.region } : { cluster: rec.source.cluster }),
    resources: [resourceOf(rec)],
    evidence: [citeRecord(rec), ...(s.extra ?? [])],
    facts: { check: s.check, ...recordFacts(rec), ...s.facts },
    floor: graded.floor,
    ceiling: graded.ceiling,
    attack: { attck: attckOf(s.sources), sources: [...s.sources] },
    exposure: graded.exposure,
  });
}

/** Citations for the records a fact stands on (graph edges), only those the snapshot holds. */
export function citePath(ctx: RuleCtx, path: readonly string[]): EvidenceCitation[] {
  const out: EvidenceCitation[] = [];
  for (const eid of [...new Set(path)].sort()) {
    const rec = ctx.snapshot.byEid(eid as EvidenceRecord["eid"]);
    if (rec !== undefined) out.push(cite(rec, [] as FieldPath[]));
  }
  return out;
}

/** The items a rule judges: affected, not held by a surge, with a label for the advisory. */
export function judged(ctx: RuleCtx): VulnItem[] {
  return (ctx.vulns?.items ?? []).filter(
    (i) => i.match.status === "affected" && !i.held && advisoryLabel(i.match.advisory) !== undefined,
  );
}

export function byEid<T extends { eid: string }>(a: T, b: T): number {
  return a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0;
}

/** Every source that vouches for any kind a check needs or reads optionally (src/vulns/view.ts VULN_NEED_SOURCES). */
export function sourcesOfCheck(check: CheckDecl): ReceiptSource[] {
  const kinds = [...check.needs, ...(check.optional ?? [])];
  return [...new Set(kinds.flatMap((k) => VULN_NEED_SOURCES[k as keyof typeof VULN_NEED_SOURCES] ?? []))];
}

/**
 * Every check ABSENT: what a rule declares when the fact list its checks rest on was not built this run (the producer
 * does not exist yet, or did not run). A receipt that read the platform vouches for the platform, never for facts no
 * one derived from it (Principle 7).
 */
export function absentChecks(rule_id: Rule["id"], checks: readonly CheckDecl[]): UnobservedScope[] {
  return checks.flatMap((c) => {
    const need = c.needs[0];
    return need === undefined
      ? []
      : [{ rule_id, check: c.id, check_fact: "check" as const, need, status: "ABSENT" as const }];
  });
}

/**
 * What a list-fed rule could not read: every check when the run built no list; a check nothing builds rows for when the
 * list holds none of its rows; otherwise the scopes where the check's own sources were not read in full.
 */
export function listGaps(
  ctx: RuleCtx,
  rule_id: Rule["id"],
  checks: readonly CheckDecl[],
  rows: readonly { readonly check: string }[] | undefined,
  sourcesOf: (check: string) => readonly ReceiptSource[],
): UnobservedScope[] {
  if (rows === undefined) return absentChecks(rule_id, checks);
  return checks.flatMap((c) =>
    CHECKS_WITHOUT_ROWS.has(c.id) && !rows.some((r) => r.check === c.id)
      ? absentChecks(rule_id, [c])
      : sourceGaps(ctx, rule_id, c, sourcesOf(c.id)),
  );
}

export function withoutKnowledge(ctx: RuleCtx, checks: readonly CheckDecl[]) {
  if (ctx.vulnKnowledgeMissing !== true) return [];
  return checks.flatMap((c) => c.needs.slice(0, 1).map((need) => ({ check: c.id, need })));
}

/** The scopes where the source a check specifically rests on was not read in full. */
export function sourceGaps(
  ctx: RuleCtx,
  rule_id: Rule["id"],
  check: CheckDecl,
  sources: readonly ReceiptSource[],
  // "skip": a source that is off or excluded by policy (SKIPPED) is no gap. For a check any of several sources can
  // raise, a source the install never turned on held nothing to lose; turning one off is its own alarm (V-024
  // ALERT_CUT_EVENT, V-050 INSPECTOR_NOT_ENABLED).
  o: { readonly off?: "gap" | "skip" } = {},
): UnobservedScope[] {
  const need = check.needs[0];
  if (need === undefined) return [];
  const mine = (ctx.vulns?.cells ?? []).filter((c) => sources.includes(c.cell.slice("vuln.".length) as ReceiptSource));
  const tag = { rule_id, check: check.id, check_fact: "check" as const, need };
  if (mine.length === 0) return [{ ...tag, status: "ABSENT" }];
  const out: UnobservedScope[] = [];
  for (const c of mine) {
    if (c.status === "OK") continue;
    if (o.off === "skip" && (c.status === "SKIPPED" || c.status === "EXCLUDED")) continue;
    const { status, reason } = receiptStatus(c.status);
    const scope: ScopeRef =
      c.cluster !== undefined
        ? { account: c.account, cluster: c.cluster }
        : { account: c.account, region: c.region ?? "global" };
    out.push({ ...tag, scope, status, ...(reason === undefined ? {} : { reason }) });
  }
  return out;
}
