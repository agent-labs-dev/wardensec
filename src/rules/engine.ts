import { sameScope as sameAdmittedScope } from "../fieldpolicy/finding-value.js";
import type {
  AccountId,
  CollectorReceipt,
  EventFamilyCoverage,
  EventNeed,
  Finding,
  FindingId,
  IsoDateTime,
  RuleId,
  Token,
} from "../model/index.js";
import {
  EvidenceKind,
  EXPECTED_SKIP,
  eventNeedVouched,
  FindingId as FindingIdSchema,
  Finding as FindingSchema,
  parseEventNeed,
  withoutChange,
} from "../model/index.js";
import type { NeedReceipt } from "../vulns/view.js";
import { beforeWatch } from "./build.js";
import { collectorForNeed } from "./ctx.js";
import { type CustomStepInput, type CustomStepResult, runCustomRules } from "./custom/engine.js";
import { buildGradingFacts } from "./facts/index.js";
import { checkInvariants, ruleContractViolations } from "./invariants.js";
import {
  type CheckDecl,
  type CoverageView,
  type HeldGap,
  type HeldState,
  isMetaRule,
  type NeedStatus,
  type NeedsLine,
  type RejectedFinding,
  type Rule,
  type RuleCtx,
  type RuleError,
  type RuleNeed,
  type ScopeRef,
  type SkippedCheck,
  type Snapshot,
  type UnobservedScope,
} from "./types.js";

export type EnginePhase = "detect" | "meta";

export interface EngineResult {
  findings: Finding[];
  errors: RuleError[];
  rejected: RejectedFinding[];
  unobserved: UnobservedScope[];
  // Only the automatic audit receipt gaps can be superseded by confirmed cluster retirement.
  // A rule's own unobserved or unwired report stays authoritative even for the same check and need.
  auditReceiptGaps?: Set<UnobservedScope>;
  skipped: SkippedCheck[];
  evaluated: RuleId[];
  // The manifest's coverage `needs[]`: one line per rule, or per check of a rule that declares checks.
  needs: NeedsLine[];
}

const UNKNOWN_FINDING_ID: FindingId = "f/1111111111";

// Class name only; an error message is untrusted text (injection isolation).
function errorToken(e: unknown): Token {
  const name = e instanceof Error ? e.name : "Error";
  const cleaned = name.replace(/[^A-Za-z0-9_.:-]/g, "");
  return cleaned.length > 0 ? cleaned.slice(0, 128) : "Error";
}

function scopeOfReceipt(r: { account: string; region?: string; cluster?: string; cluster_region?: string }): ScopeRef {
  return r.cluster !== undefined
    ? ({
        account: r.account,
        cluster: r.cluster,
        ...(r.cluster_region ? { region: r.cluster_region } : {}),
      } as ScopeRef)
    : ({ account: r.account, region: r.region } as ScopeRef);
}

function isEventNeed(need: RuleNeed): need is EventNeed {
  return need.startsWith("ev:");
}

// Whether a PARTIAL event read still vouches for this need at its scope: the per-name receipts say the name (or the
// whole family) drained.
function vouchedByName(need: RuleNeed, scope: ScopeRef, coverage: RuleCtx["coverage"]): boolean {
  if (!isEventNeed(need) || coverage.eventFamilies === undefined) return false;
  const families = coverage.eventFamilies(scope);
  return families !== undefined && eventNeedVouched(need, families);
}

// The account-regions whose per-name event reads reached the view and that have no trail receipt of their own, in plan
// order.
function familyScopes(coverage: RuleCtx["coverage"]): { scope: ScopeRef; families: readonly EventFamilyCoverage[] }[] {
  if (coverage.eventFamilies === undefined) return [];
  const out: { scope: ScopeRef; families: readonly EventFamilyCoverage[] }[] = [];
  for (const [account, regions] of Object.entries(coverage.regions_by_account)) {
    const trail = coverage.receiptsFor("cloudtrail-events", account as AccountId);
    for (const region of regions) {
      if (trail.some((r) => r.region === region)) continue;
      const scope = { account, region } as ScopeRef;
      const families = coverage.eventFamilies(scope);
      if (families !== undefined) out.push({ scope, families });
    }
  }
  return out;
}

// I9: a need with no receipt anywhere, or no OK/PARTIAL receipt, cannot be evaluated; a need not OK at a scope leaves
// that scope UNOBSERVED for the rule (or the check `tag` names).
function needsOf(
  rule_id: RuleId,
  needs: readonly RuleNeed[],
  coverage: RuleCtx["coverage"],
  tag: Pick<UnobservedScope, "check" | "check_fact" | "kind_fact"> = {},
): { missing: RuleNeed[]; unobserved: UnobservedScope[] } {
  const missing: RuleNeed[] = [];
  const unobserved: UnobservedScope[] = [];
  const byFamily = needs.some(isEventNeed) ? familyScopes(coverage) : [];
  for (const need of needs) {
    const collector = collectorForNeed(need);
    const judged = isEventNeed(need) ? byFamily : [];
    const all: readonly (NeedReceipt | CollectorReceipt)[] =
      coverage.vulnReceiptsFor?.(need) ?? (collector === null ? [] : coverage.receiptsFor(collector));
    const receipts = all.filter((r) => !judged.some((j) => sameScope(j.scope, scopeOfReceipt(r))));
    if (all.length === 0 && judged.length === 0) {
      missing.push(need);
      unobserved.push({ rule_id, ...tag, need, status: "ABSENT" });
      continue;
    }
    const vouched = isEventNeed(need) ? judged.filter((j) => eventNeedVouched(need, j.families)) : [];
    // A family read at some scope, even partly, is usable there as a PARTIAL receipt is: the check runs and the scope
    // is unobserved.
    const read = isEventNeed(need)
      ? judged.some((j) => j.families.some((f) => f.family === parseEventNeed(need).family))
      : false;
    const usable = vouched.length > 0 || read || receipts.some((r) => r.status === "OK" || r.status === "PARTIAL");
    if (!usable) missing.push(need);
    if (isEventNeed(need)) {
      for (const j of judged) {
        if (vouched.includes(j)) continue;
        const own = j.families.find((f) => f.family === parseEventNeed(need).family);
        const entry: UnobservedScope = {
          rule_id,
          ...tag,
          need,
          scope: j.scope,
          status: own === undefined ? "ABSENT" : "PARTIAL",
        };
        unobserved.push(own?.reason === undefined ? entry : { ...entry, reason: own.reason });
      }
    }
    for (const r of receipts) {
      if (r.status === "OK") continue;
      const scope = scopeOfReceipt(r);
      if (r.status === "PARTIAL" && vouchedByName(need, scope, coverage)) continue;
      const entry: UnobservedScope = { rule_id, ...tag, need, scope, status: r.status };
      unobserved.push(r.reason === undefined ? entry : { ...entry, reason: r.reason });
    }
    // A need with no usable receipt anywhere cannot be evaluated at all: every finding of the rule is unobserved, the
    // account-wide ones included, whatever each receipt's own scope would vouch for.
    if (!usable)
      unobserved.push({ rule_id, ...tag, need, status: receipts.length > 0 ? worstOf(receipts) : "PARTIAL" });
  }
  return { missing, unobserved };
}

function sameScope(a: ScopeRef, b: ScopeRef): boolean {
  return a.account === b.account && a.region === b.region && a.cluster === b.cluster;
}

export function needsCoverage(
  rule: Rule,
  coverage: RuleCtx["coverage"],
): { missing: RuleNeed[]; unobserved: UnobservedScope[] } {
  return needsOf(rule.id, rule.needs, coverage);
}

export interface CheckCoverage {
  check: string;
  // Every need has a usable receipt somewhere: the check runs, and its findings are admitted.
  evaluable: boolean;
  missing: RuleNeed[];
  unobserved: UnobservedScope[];
  // Optional needs with no usable receipt: a coverage note for the check's findings, never a skip.
  optional_missing: RuleNeed[];
  // Why an hourly run could not meet the check's snapshot needs from the held state.
  held?: HeldGap;
}

// Per-check coverage: each declared check judged on its own needs, so a missing kind or an unread event name leaves
// only the checks that read it unobserved.
export function checkCoverage(rule: Rule, coverage: RuleCtx["coverage"], held?: HeldState): CheckCoverage[] {
  const checkFact = rule.checkFact ?? "check";
  return (rule.checks ?? []).map((c: CheckDecl) => {
    const tag = { check: c.id, check_fact: checkFact };
    const own = needsOf(rule.id, c.needs, coverage, tag);
    const read = snapshotNeedsOf(rule.id, c, coverage, held, tag);
    // Optional state is read where it can be; what it misses is a note on the check's findings, never a skip.
    const state = c.snapshot_needs?.optional === true ? { ...read, missing: [], unobserved: [] } : read;
    const missing = [...own.missing, ...state.missing];
    const records =
      c.record_kind_fact === undefined
        ? []
        : recordKindsUnobserved(rule.id, coverage, { ...tag, kind_fact: c.record_kind_fact }, c.record_kinds);
    const optional = needsOf(rule.id, c.optional ?? [], coverage).missing;
    return {
      check: c.id,
      evaluable: missing.length === 0,
      missing,
      unobserved: [...own.unobserved, ...state.unobserved, ...records],
      optional_missing: [...optional, ...(state === read ? [] : read.missing.filter((k) => !optional.includes(k)))],
      ...(state.gap === undefined ? {} : { held: state.gap }),
    };
  });
}

// A check the rule says this run's wiring cannot evaluate (Rule.unwired) is missing that need everywhere: skipped,
// UNOBSERVED with no scope, its needs line unmet, whatever its receipts say.
function withUnwired(rule: Rule, ctx: RuleCtx, per: CheckCoverage[]): CheckCoverage[] {
  if (rule.unwired === undefined) return per;
  let gaps: readonly { check: string; need: RuleNeed }[];
  try {
    gaps = rule.unwired(ctx);
  } catch {
    gaps = (rule.checks ?? []).flatMap((c) => (c.needs[0] === undefined ? [] : [{ check: c.id, need: c.needs[0] }]));
  }
  const checkFact = rule.checkFact ?? "check";
  return per.map((c) => {
    const own = gaps.filter((g) => g.check === c.check);
    if (own.length === 0) return c;
    const needs = [...new Set(own.map((g) => g.need))];
    return {
      ...c,
      evaluable: false,
      missing: [...c.missing, ...needs.filter((n) => !c.missing.includes(n))],
      unobserved: [
        ...c.unobserved,
        ...needs.map((need) => ({
          rule_id: rule.id,
          check: c.check,
          check_fact: checkFact,
          need,
          status: "ABSENT" as const,
        })),
      ],
    };
  });
}

// A check's snapshot needs. In a full run the state is the run's own snapshot, so its kinds are judged like any need.
function snapshotNeedsOf(
  rule_id: RuleId,
  c: CheckDecl,
  coverage: RuleCtx["coverage"],
  held: HeldState | undefined,
  tag: Pick<UnobservedScope, "check" | "check_fact">,
): { missing: RuleNeed[]; unobserved: UnobservedScope[]; gap?: HeldGap } {
  const kinds = c.snapshot_needs?.kinds ?? [];
  if (kinds.length === 0 || c.snapshot_needs === undefined) return { missing: [], unobserved: [] };
  if (held === undefined) return needsOf(rule_id, kinds, coverage, tag);
  const gap = heldGap(held, c.snapshot_needs.max_age_hours);
  if (gap === undefined) return needsOf(rule_id, kinds, held.coverage, tag);
  const status: NeedStatus = gap === "none" ? "ABSENT" : gap === "unreadable" ? "FAILED" : "SKIPPED";
  return {
    missing: [...kinds],
    unobserved: kinds.map((need) => ({ rule_id, ...tag, need, status, held: gap })),
    gap,
  };
}

function heldGap(held: HeldState, maxAgeHours: number): HeldGap | undefined {
  if (held.status !== "read") return held.status;
  return held.age_hours === null || held.age_hours > maxAgeHours ? "stale" : undefined;
}

// A record check (CheckDecl.record_kind_fact) reads every collected kind: each kind not read at a scope, or read
// nowhere, holds the check's findings on records of that kind (I1, I9). It never skips the check: the records that were
// read are still judged.
function recordKindsUnobserved(
  rule_id: RuleId,
  coverage: RuleCtx["coverage"],
  tag: Pick<UnobservedScope, "check" | "check_fact" | "kind_fact">,
  declared?: readonly EvidenceKind[],
): UnobservedScope[] {
  const kinds = declared ?? EvidenceKind.options.filter((k) => collectorForNeed(k) !== null);
  return needsOf(rule_id, kinds, coverage, tag).unobserved;
}

// The manifest's needs line counts what a check failed to read.
export function lineScopes(unobserved: readonly UnobservedScope[]): UnobservedScope[] {
  return unobserved.filter((u) => u.kind_fact === undefined || u.status !== "ABSENT");
}

function needsLine(
  rule_id: RuleId,
  check: string | undefined,
  missing: readonly RuleNeed[],
  unobserved: readonly UnobservedScope[],
  notes: Pick<CheckCoverage, "optional_missing" | "held"> = { optional_missing: [] },
): NeedsLine {
  const scopes = new Set(unobserved.flatMap((u) => (u.scope === undefined ? [] : [scopeKeyOf(u.scope)])));
  return {
    rule_id,
    ...(check === undefined ? {} : { check }),
    met: missing.length === 0 && unobserved.length === 0,
    missing: [...missing],
    scopes_unmet: scopes.size,
    ...(notes.optional_missing.length === 0 ? {} : { optional_missing: [...notes.optional_missing] }),
    ...(notes.held === undefined ? {} : { held: notes.held }),
  };
}

export function scopeKeyOf(s: ScopeRef): string {
  return `${s.account}/${s.cluster && s.region ? `${s.region}/${s.cluster}` : (s.region ?? s.cluster ?? "?")}`;
}

function worstOf(receipts: readonly { status: NeedStatus }[]): NeedStatus {
  if (receipts.some((r) => r.status === "FAILED")) return "FAILED";
  if (receipts.some((r) => r.status === "SUSPECT_ZERO")) return "SUSPECT_ZERO";
  return "SKIPPED";
}

function idOf(raw: unknown): FindingId {
  const id = (raw as { finding_id?: unknown } | null)?.finding_id;
  return FindingIdSchema.safeParse(id).success ? (id as FindingId) : UNKNOWN_FINDING_ID;
}

function byRuleThenId(a: Finding, b: Finding): number {
  if (a.rule_id !== b.rule_id) return a.rule_id < b.rule_id ? -1 : 1;
  return a.finding_id < b.finding_id ? -1 : a.finding_id > b.finding_id ? 1 : 0;
}

// How long each rule took (the per-run rule summary's `ms`).
export interface RuleTimer {
  now(): number;
  record(rule: RuleId, ms: number): void;
}

// Runs one phase of the pure rule engine (5a): needs → evaluate → schema → invariants.
export function runEngine(
  rules: readonly Rule[],
  rawCtx: RuleCtx,
  phase: EnginePhase,
  mark?: (label: string) => void,
  time?: RuleTimer,
): EngineResult {
  const ctx: RuleCtx = rawCtx.facts.matches(rawCtx) ? rawCtx : { ...rawCtx, facts: buildGradingFacts(rawCtx) };
  const result: EngineResult = {
    findings: [],
    errors: [],
    rejected: [],
    unobserved: [],
    skipped: [],
    evaluated: [],
    needs: [],
  };
  for (const rule of rules) {
    if (isMetaRule(rule) !== (phase === "meta")) continue;
    const t0 = time?.now() ?? 0;
    try {
      if (ruleContractViolations(rule).length > 0) {
        result.errors.push({ rule_id: rule.id, error: "RuleContract" });
        continue;
      }
      // The checks this run can evaluate; null for a rule that declares none (judged whole, as always).
      let evaluable: ReadonlySet<string> | null = null;
      if (rule.checks !== undefined) {
        const coverage = checkCoverage(rule, ctx.coverage, ctx.held);
        for (const check of coverage) {
          for (const gap of check.unobserved) {
            if (!gap.need.startsWith("eksaudit.")) continue;
            result.auditReceiptGaps ??= new Set();
            result.auditReceiptGaps.add(gap);
          }
        }
        const per = withUnwired(rule, ctx, coverage);
        for (const c of per) {
          result.unobserved.push(...c.unobserved);
          result.needs.push(needsLine(rule.id, c.check, c.missing, lineScopes(c.unobserved), c));
          if (!c.evaluable) result.skipped.push({ rule_id: rule.id, check: c.check, missing: c.missing });
        }
        evaluable = new Set(per.filter((c) => c.evaluable).map((c) => c.check));
        if (evaluable.size === 0) continue;
      } else {
        const { missing, unobserved } = needsCoverage(rule, ctx.coverage);
        result.unobserved.push(...unobserved);
        result.needs.push(needsLine(rule.id, undefined, missing, unobserved));
        if (missing.length > 0) {
          result.skipped.push({ rule_id: rule.id, missing });
          continue;
        }
      }
      let out: Finding[];
      try {
        out = rule.evaluate(ctx);
      } catch (e) {
        result.errors.push({ rule_id: rule.id, error: errorToken(e) });
        continue;
      }
      result.evaluated.push(rule.id);
      if (rule.unobserved !== undefined) {
        try {
          result.unobserved.push(...rule.unobserved(ctx));
        } catch (e) {
          result.errors.push({ rule_id: rule.id, error: errorToken(e) });
        }
      }
      const seen = new Set<FindingId>();
      for (const raw of out) {
        const parsed = FindingSchema.safeParse(raw);
        if (!parsed.success) {
          const finding_id = idOf(raw);
          // The finding's own fields the schema refused, so the run record says which shape broke.
          const fields = [...new Set(parsed.error.issues.map((i) => String(i.path[0] ?? "finding")))].sort();
          result.rejected.push({
            rule_id: rule.id,
            finding_id,
            violations: [
              {
                invariant: "CONTRACT",
                rule_id: rule.id,
                finding_id,
                detail: `finding fails the schema at ${fields.join(",")}`,
                fields,
              },
            ],
          });
          continue;
        }
        const f = actedOf(rule, historyOf(withStateAge(rule, parsed.data, ctx.held), ctx.run.watching_since));
        // I11 at the engine: a finding names a declared check, and that check had coverage.
        const checkBreach = evaluable === null ? null : checkBreachOf(rule, f, evaluable);
        if (checkBreach !== null) {
          result.rejected.push({
            rule_id: rule.id,
            finding_id: f.finding_id,
            violations: [{ invariant: "CONTRACT", rule_id: rule.id, finding_id: f.finding_id, detail: checkBreach }],
          });
          continue;
        }
        if (seen.has(f.finding_id)) {
          result.rejected.push({
            rule_id: rule.id,
            finding_id: f.finding_id,
            violations: [
              { invariant: "CONTRACT", rule_id: rule.id, finding_id: f.finding_id, detail: "duplicate fingerprint" },
            ],
          });
          continue;
        }
        const violations = checkInvariants(f, {
          rule,
          coverage: ctx.coverage,
          history: ctx.history,
          now: ctx.clock.now,
          suppressions: ctx.policy.suppressions,
          class_acceptances: ctx.policy.class_acceptances ?? [],
          approvals: ctx.policy.approvals,
          snapshot: ctx.snapshot,
          ...heldPages(rule, f, ctx),
          events: ctx.events,
        });
        if (violations.length > 0) {
          result.rejected.push({ rule_id: rule.id, finding_id: f.finding_id, violations });
          continue;
        }
        seen.add(f.finding_id);
        result.findings.push(f);
      }
      mark?.(`rule:${rule.id}`);
    } finally {
      time?.record(rule.id, time.now() - t0);
    }
  }
  result.findings.sort(byRuleThenId);
  return result;
}

// What the rules step needs to run the written rules; the rest comes from the run's ctx.
export type CustomRulesInput = Omit<CustomStepInput, "snapshot" | "coverage" | "now" | "hub_account" | "previous">;

export interface DetectStepResult {
  readonly engine: EngineResult;
  // Null when the run has no written rules to run.
  readonly custom: CustomStepResult | null;
}

// The detect phase of the rules step: the vendor code rules first, complete and untouched, then the adopted pack's
// rules and the customer rules over the same snapshot, each group on its own budget (rules/custom/engine.ts).
export function runDetectStep(
  rules: readonly Rule[],
  ctx: RuleCtx,
  custom: CustomRulesInput | undefined,
  mark?: (label: string) => void,
  time?: RuleTimer,
): DetectStepResult {
  const engine = runEngine(rules, ctx, "detect", mark, time);
  if (custom === undefined || (custom.pack.length === 0 && custom.custom.length === 0)) return { engine, custom: null };
  const result = runCustomRules({
    ...custom,
    snapshot: ctx.snapshot,
    coverage: ctx.coverage,
    now: ctx.clock.now,
    hub_account: ctx.run.hub_account,
    previous: new Set(ctx.history.baseline.map((f) => f.fingerprint)),
  });
  mark?.("rules:custom");
  return { engine, custom: result };
}

/**
 * History is decided here, by time, for every rule: a finding whose latest call (facts.last_call_at, the latest of every
 * call, audit row or GuardDuty activity it groups) was made before the install's watch start is shown at INFO and never
 * judged (facts.before_install). Still-open severe GuardDuty findings keep the provider priority alongside that
 * history marker; it never turns their import into watched activity. A finding that states no call time, a posture
 * row, is judged; so is every finding while the watch start is unknown.
 */
/** The check a finding names: its rule's check fact, else its check, code or subject. */
export function checkOfFinding(rule: Pick<Rule, "checkFact">, f: Finding): string | undefined {
  const c = f.facts[rule.checkFact ?? "code"] ?? f.facts.check ?? f.facts.code ?? f.facts.subject;
  return typeof c === "string" ? c : undefined;
}

/**
 * A finding of a check its rule declares an act (Rule.acts) carries facts.acted; one its rule declares a condition
 * (Rule.conditions) carries facts.condition.
 */
export function actedOf(rule: Pick<Rule, "acts" | "conditions" | "checkFact">, f: Finding): Finding {
  const check = checkOfFinding(rule, f);
  if (check === undefined) return f;
  if (rule.acts?.includes(check) === true) return { ...f, facts: { ...f.facts, acted: true } };
  if (rule.conditions?.includes(check) === true) return { ...f, facts: { ...f.facts, condition: true } };
  return f;
}

export function historyOf(f: Finding, watching: IsoDateTime | undefined): Finding {
  const last = f.facts.last_call_at;
  if (!beforeWatch(typeof last === "string" ? last : undefined, watching)) return f;
  // Only the native triage rule can preserve current provider risk separately from activity chronology. The
  // before_install marker still holds the import out of new notices, case seeds and deterministic attack signals.
  const nativeOpen =
    f.rule_id === "V-019" &&
    f.mode === "state" &&
    f.facts.check === "GD_SEVERE" &&
    f.facts.native_provider === "guardduty" &&
    f.facts.native_open === true;
  return {
    ...f,
    severity: nativeOpen ? f.severity : { ...f.severity, floor: "info", ceiling: "info", assigned: "info" },
    facts: { ...f.facts, before_install: true },
  };
}

// A finding of a check that read the held full-run state says how old that state was: whole hours, a fact and never
// part of its identity.
function withStateAge(rule: Rule, f: Finding, held: HeldState | undefined): Finding {
  if (held === undefined || held.status !== "read" || held.age_hours === null || !readsHeld(rule, f)) return f;
  return { ...f, facts: { ...f.facts, state_age_hours: Math.floor(held.age_hours) } };
}

// Whether the check a finding names has snapshot needs.
function readsHeld(rule: Rule, f: Finding): boolean {
  const id = f.facts[rule.checkFact ?? "check"];
  const check = rule.checks?.find((c) => c.id === id);
  return (check?.snapshot_needs?.kinds.length ?? 0) > 0;
}

// A check that read the held full-run state may cite that state's pages, judged on the full run's receipts. Any other
// finding citing a held page is still refused.
function heldPages(
  rule: Rule,
  f: Finding,
  ctx: Pick<RuleCtx, "held">,
  tick?: ReadonlySet<string>,
): { held?: { snapshot: Snapshot; coverage: CoverageView } } {
  const held = ctx.held;
  // a state finding that cites a record a tick refreshed cites the held state it was judged over, too.
  const citesTick = tick !== undefined && f.mode === "state" && f.evidence.some((e) => tick.has(e.ref));
  if (held === undefined || held.status !== "read" || !(citesTick || readsHeld(rule, f))) return {};
  return { held: { snapshot: held.snapshot, coverage: held.coverage } };
}

function checkBreachOf(rule: Rule, f: Finding, evaluable: ReadonlySet<string>): string | null {
  const id = f.facts[rule.checkFact ?? "check"];
  if (typeof id !== "string" || !(rule.checks ?? []).some((c) => c.id === id)) return "finding names no declared check";
  return evaluable.has(id) ? null : "check_without_coverage";
}

// Re-applies the invariants to findings the policy stages rewrote (state, severity, suppression).
export function enforceInvariants(
  findings: readonly Finding[],
  ruleById: ReadonlyMap<RuleId, Rule>,
  ctx: RuleCtx,
  tick?: ReadonlySet<string>,
): { accepted: Finding[]; rejected: RejectedFinding[] } {
  const accepted: Finding[] = [];
  const rejected: RejectedFinding[] = [];
  for (const f of findings) {
    const rule = ruleById.get(f.rule_id);
    if (rule === undefined) {
      rejected.push({
        rule_id: f.rule_id,
        finding_id: f.finding_id,
        violations: [{ invariant: "CONTRACT", rule_id: f.rule_id, finding_id: f.finding_id, detail: "unknown rule" }],
      });
      continue;
    }
    const violations = checkInvariants(f, {
      rule,
      coverage: ctx.coverage,
      history: ctx.history,
      now: ctx.clock.now,
      suppressions: ctx.policy.suppressions,
      class_acceptances: ctx.policy.class_acceptances ?? [],
      approvals: ctx.policy.approvals,
      snapshot: ctx.snapshot,
      ...heldPages(rule, f, ctx, tick),
      events: ctx.events,
      lifecycled: true,
    });
    if (violations.length > 0) rejected.push({ rule_id: f.rule_id, finding_id: f.finding_id, violations });
    else accepted.push(f);
  }
  return { accepted, rejected };
}

export function unobservedCovers(u: UnobservedScope, f: Finding): boolean {
  if (u.rule_id !== f.rule_id) return false;
  // A check left unobserved holds only that check's findings; the rule's other checks resolve as observed.
  if (u.check !== undefined && f.facts[u.check_fact ?? "check"] !== u.check) return false;
  // A record check's unread kind holds only the findings on records of that kind.
  if (u.kind_fact !== undefined && f.facts[u.kind_fact] !== u.need) return false;
  if (u.scope === undefined) return true;
  if (u.scope.account !== f.account) return false;
  // A skip the install's shape guarantees (NotResident, a region or k8s off by policy) is a scope only its own findings
  // depend on (I1): it holds them and withholds nothing from the rest of the account.
  const expected = u.status === "SKIPPED" && u.reason !== undefined && EXPECTED_SKIP.has(u.reason);
  if (u.scope.cluster !== undefined) {
    if (u.scope.region && f.region && !sameAdmittedScope(u.scope.region, f.region)) return false;
    // A cluster that failed to read leaves the account's cluster-less findings unproven as well.
    if (expected) return sameAdmittedScope(u.scope.cluster, f.cluster);
    return f.cluster === undefined || sameAdmittedScope(u.scope.cluster, f.cluster);
  }
  // A regional gap covers the region's findings and every global-scoped finding of the account: a global finding that
  // needs a regional kind (an OIDC provider vs the account's clusters) is unproven while any region is dark.
  if (u.scope.region !== undefined && u.scope.region !== "global") {
    if (expected) return sameAdmittedScope(u.scope.region, f.region);
    return f.region === undefined || f.region === "global" || sameAdmittedScope(u.scope.region, f.region);
  }
  return true;
}

// Baseline findings the rules did not re-emit and whose rule × scope was not observed become UNOBSERVED rather than
// RESOLVED (I1, I9).
export function unobservedFromBaseline(
  baseline: readonly Finding[],
  emitted: readonly Finding[],
  unobserved: readonly UnobservedScope[],
): Finding[] {
  const emittedFingerprints = new Set(emitted.map((f) => f.fingerprint));
  const out: Finding[] = [];
  for (const b of baseline) {
    if (emittedFingerprints.has(b.fingerprint) || b.state === "RESOLVED") continue;
    if (!unobserved.some((u) => unobservedCovers(u, b))) continue;
    // last_seen stays at the last positive observation; an unobserved scope observes nothing.
    const { suppression: _suppression, resolved_at: _resolved, ...rest } = withoutChange(b);
    out.push({ ...rest, state: "UNOBSERVED" });
  }
  return out;
}
