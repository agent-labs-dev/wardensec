import { z } from "zod";
import { findingKeys, type LineageIndex, lineageKeyId } from "../../correlate/lineage.js";
import type { CaseStatement, CaseStatus } from "../../intel/casefile.js";
import { ALERT_CUT_CHECKS, SELF_CHECKS } from "../../intel/cases.js";
import { authenticatedSuccess, principalOf } from "../../intel/check/common.js";
import { checkFirstUse } from "../../intel/check/first_use.js";
import { checkSeenBefore, type SeenBeforeDimension } from "../../intel/check/seen_before.js";
import type { ClaimStatus } from "../../intel/claims.js";
import { fingerprintKey, fingerprintOf } from "../../intel/fingerprint.js";
import type { OddityRow } from "../../intel/oddities.js";
import type { EvidenceStore } from "../../intel/store.js";
import { type ProjectionTable, projectFactModel } from "../../llm/project.js";
import type { EventRecord } from "../../model/event.js";
import type { Finding } from "../../model/finding.js";
import {
  type FindingId,
  type KeyedHash,
  type Sev,
  type Sha256Hex,
  sha256Hex,
  type Tid,
} from "../../model/primitives.js";
import type { ModelVisible } from "../../quarantine/types.js";
import type { CustomFinding } from "../../rules/custom/engine.js";
import type { SelfSignal } from "../../rules/types.js";
import { referencesIn } from "../payload.js";
import { REFUTER_COUNTER_MAX, REFUTER_REPLY_MAX_BYTES, RefuterCounter, type RefuterPorts } from "../refute.js";
import { type ProposalDraft, type TriageCall, TURN_LIMITS } from "../turn.js";

// TRIAGE: cut noise without ever hiding something real.

// Customer and pack findings.

/** One customer or pack finding as the model sees it. A graduated pack rule says so; it then weighs as code. */
export function customFindingModel(
  f: CustomFinding,
  table: ProjectionTable,
  graduated: readonly string[] = [],
): ModelVisible {
  const facts: Record<string, unknown> = {};
  for (const k of Object.keys(f.facts).sort().slice(0, 16)) {
    const vs = f.facts[k] ?? [];
    facts[k] = vs.length === 1 ? vs[0] : [...vs].slice(0, 8);
  }
  return projectFactModel(
    f.provenance === "custom" ? "custom_finding" : "pack_finding",
    {
      rule: f.rule_id,
      version: f.rule_version,
      severity: f.severity,
      subject: f.handle,
      record_kind: f.kind,
      ...(f.provenance === "pack" ? { graduated: graduated.includes(f.rule_id) } : {}),
      facts,
    },
    table,
  );
}

export const TRIAGE_UNITS_MAX = 40;
export const AGENT_TRIAGE_DEFERRED = "AGENT_TRIAGE_DEFERRED";
const FRESH: ReadonlySet<string> = new Set(["NEW", "CHANGED", "REOPENED"]);
const SEV_RANK: Readonly<Record<Sev, number>> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export type TriageRole = "lead" | "triage";
export type UnitBasis = "lineage" | "rule_class";

export interface TriageUnit {
  // Stable across ticks: the smallest lineage key of the unit, or `rule|class`.
  readonly key: string;
  readonly basis: UnitBasis;
  // Sorted.
  readonly findings: readonly FindingId[];
  // sha256 over the sorted (finding id, state, assigned severity, last seen) of the members.
  readonly finding_set_sha256: Sha256Hex;
  readonly max_severity: Sev;
  readonly jewel_reach: number;
  // The principals the members' cited calls were made by, sorted.
  readonly principals: readonly KeyedHash[];
}

export interface UnitsInput {
  // Jewels a finding's actor reaches (the graph's); a unit's reach is its members' largest.
  readonly jewel_reach?: ReadonlyMap<FindingId, number>;
  readonly limit?: number;
}

export interface TriageUnits {
  readonly units: readonly TriageUnit[];
  readonly deferred: number;
  readonly signal: SelfSignal | null;
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function citedEvents(f: Finding, store: EvidenceStore): EventRecord[] {
  return f.evidence.flatMap((c) => {
    const e = c.ref.startsWith("t/") ? store.events.get(c.ref as Tid) : undefined;
    return e === undefined ? [] : [e];
  });
}

function unitOf(
  key: string,
  basis: UnitBasis,
  members: readonly Finding[],
  store: EvidenceStore,
  reach: UnitsInput["jewel_reach"],
): TriageUnit {
  const sorted = [...members].sort((a, b) => cmp(a.finding_id, b.finding_id));
  const set = sorted.map((f) => `${f.finding_id}|${f.state}|${f.severity.assigned}|${f.last_seen}`).join("\n");
  const principals = new Set<KeyedHash>();
  for (const f of sorted) for (const e of citedEvents(f, store)) principals.add(e.principal.arn_h);
  return {
    key,
    basis,
    findings: sorted.map((f) => f.finding_id),
    finding_set_sha256: sha256Hex(set),
    max_severity: sorted.reduce<Sev>(
      (m, f) => (SEV_RANK[f.severity.assigned] > SEV_RANK[m] ? f.severity.assigned : m),
      "info",
    ),
    jewel_reach: Math.max(0, ...sorted.map((f) => reach?.get(f.finding_id) ?? 0)),
    principals: [...principals].sort(cmp),
  };
}

/** The tick's triage units, ranked and capped; the rest are counted. Pure and independent of input order. */
export function triageUnits(store: EvidenceStore, input: UnitsInput = {}): TriageUnits {
  const limit = Math.min(input.limit ?? TRIAGE_UNITS_MAX, TRIAGE_UNITS_MAX);
  const findings = [...store.findings.values()]
    .filter((f) => f.mode !== "meta" && FRESH.has(f.state))
    .sort((a, b) => cmp(a.finding_id, b.finding_id));
  const idx: LineageIndex = {
    events: new Map(store.events.entries()),
    evidence: new Map(store.evidence.entries()),
    revocations: [],
  };
  // Union-find over findings that share a credential or session lineage key.
  const parent = new Map<FindingId, FindingId>();
  const find = (x: FindingId): FindingId => {
    let r = x;
    for (let p = parent.get(r); p !== undefined && p !== r; p = parent.get(r)) r = p;
    parent.set(x, r);
    return r;
  };
  const keysOf = new Map<FindingId, string[]>();
  const byKey = new Map<string, FindingId>();
  for (const f of findings) {
    const keys = findingKeys(f, idx)
      .filter((k) => k.kind === "credential_lineage" || k.kind === "session_lineage")
      .map(lineageKeyId)
      .sort(cmp);
    keysOf.set(f.finding_id, keys);
    for (const k of keys) {
      const prev = byKey.get(k);
      if (prev === undefined) byKey.set(k, f.finding_id);
      else {
        const a = find(prev);
        const b = find(f.finding_id);
        if (a !== b) parent.set(cmp(a, b) <= 0 ? b : a, cmp(a, b) <= 0 ? a : b);
      }
    }
  }
  const lineage = new Map<FindingId, Finding[]>();
  const ruleClass = new Map<string, Finding[]>();
  for (const f of findings) {
    if ((keysOf.get(f.finding_id) ?? []).length > 0) {
      const root = find(f.finding_id);
      lineage.set(root, [...(lineage.get(root) ?? []), f]);
    } else {
      const k = `${f.rule_id}|${f.resources[0]?.asset_class ?? "none"}`;
      ruleClass.set(k, [...(ruleClass.get(k) ?? []), f]);
    }
  }
  const units: TriageUnit[] = [];
  for (const members of lineage.values()) {
    const keys = members.flatMap((f) => keysOf.get(f.finding_id) ?? []).sort(cmp);
    units.push(unitOf(keys[0] as string, "lineage", members, store, input.jewel_reach));
  }
  for (const [k, members] of ruleClass)
    units.push(unitOf(`rule:${k}`, "rule_class", members, store, input.jewel_reach));
  units.sort(
    (a, b) => b.jewel_reach - a.jewel_reach || SEV_RANK[b.max_severity] - SEV_RANK[a.max_severity] || cmp(a.key, b.key),
  );
  const deferred = Math.max(0, units.length - limit);
  const account = findings[0]?.account;
  const signal: SelfSignal | null =
    deferred > 0 && account !== undefined
      ? ({ code: AGENT_TRIAGE_DEFERRED, account, facts: { deferred } } as SelfSignal)
      : null;
  return { units: units.slice(0, limit), deferred, signal };
}

// ---- role ----

export type CaseMembership = ReadonlyMap<FindingId, { readonly case_id: string; readonly status: CaseStatus }>;

/** Who triages a unit: `lead` when code says so, never the model. */
export function triageRole(
  unit: TriageUnit,
  cases: CaseMembership,
  o: { readonly claims_rejected?: boolean } = {},
): TriageRole {
  if (SEV_RANK[unit.max_severity] >= SEV_RANK.high) return "lead";
  if (unit.findings.some((id) => cases.has(id))) return "lead";
  return o.claims_rejected === true ? "lead" : "triage";
}

// ---- statements ----

// What a verdict may rest on. Code builds every kind but `agent_claim`, which is a model's claim a checker confirmed.
export type TriageStatement =
  | {
      readonly id: string;
      readonly kind: "seen_before";
      readonly principal: KeyedHash;
      readonly dimension: SeenBeforeDimension;
      readonly status: ClaimStatus;
      readonly days: number;
      readonly of_days: number;
      readonly value: Tid;
    }
  | {
      readonly id: string;
      readonly kind: "first_use";
      readonly principal: KeyedHash;
      readonly dimension: string;
      readonly confirmed: boolean;
    }
  | {
      readonly id: string;
      readonly kind: "not_from_outside";
      readonly principal: KeyedHash;
      readonly confirmed: boolean;
    }
  | {
      readonly id: string;
      readonly kind: "deployer_iac";
      readonly principal: KeyedHash;
      readonly stack_op_by_deploy_role: boolean;
      readonly stack_seen_before: boolean;
    }
  | {
      readonly id: string;
      readonly kind: "keeper_disposition";
      readonly rule_id: string;
      readonly subject: string;
      readonly signed: boolean;
    }
  | { readonly id: string; readonly kind: "agent_claim" };

type NoId<T> = T extends unknown ? Omit<T, "id"> : never;
// A statement before the payload numbers it.
export type TriageStatementInput = NoId<TriageStatement>;

export function checkedTriageStatement(id: string, { claim }: CaseStatement, store: EvidenceStore): TriageStatement {
  if (claim.t === "first_use") {
    const principal = principalOf(claim.principal, store);
    if (principal.ok)
      return { id, kind: "first_use", principal: principal.v, dimension: claim.dimension, confirmed: true };
  }
  return { id, kind: "agent_claim" };
}

function unitCalls(unit: TriageUnit, store: EvidenceStore): EventRecord[] {
  return unit.findings
    .flatMap((id) => {
      const f = store.findings.get(id);
      return f === undefined ? [] : citedEvents(f, store);
    })
    .filter(authenticatedSuccess)
    .sort((a, b) => cmp(a.time, b.time) || cmp(a.tid, b.tid));
}

export function firstUseStatements(unit: TriageUnit, store: EvidenceStore): TriageStatementInput[] {
  const out: TriageStatementInput[] = [];
  const checked = new Set<string>();
  for (const use of unitCalls(unit, store)) {
    const principal = use.principal.arn_h;
    for (const dimension of ["region", "network"] as const) {
      const value = dimension === "region" ? use.region : use.src.net_h;
      const key = `${principal}|${dimension}|${value}`;
      if (value === undefined || checked.has(key)) continue;
      checked.add(key);
      const r = checkFirstUse({ t: "first_use", principal: use.tid, dimension, value: use.tid }, store);
      if (r.status === "confirmed") out.push({ kind: "first_use", principal, dimension, confirmed: true });
    }
  }
  return out;
}

// The value a call carries on one dimension; a call with no recorded fingerprint is its own value (checked, and then
// undecidable), never merged with another.
function dimensionValue(e: EventRecord, d: SeenBeforeDimension): string {
  if (d === "network") return `n:${e.src.net_h ?? `none:${e.tid}`}`;
  const f = fingerprintOf(e);
  return f === undefined ? `f:none:${e.tid}` : `f:${fingerprintKey(f)}`;
}

/**
 * Code's `seen_before` statements for a unit: for each principal and dimension, one per distinct value among the
 * members' cited successful authenticated calls, checked at the value's earliest call in the unit.
 */
export function seenBeforeStatements(
  unit: TriageUnit,
  store: EvidenceStore,
  input: { readonly oddities?: readonly OddityRow[] } = {},
): NoId<TriageStatement>[] {
  const out: NoId<TriageStatement>[] = [];
  const calls = unitCalls(unit, store);
  for (const p of unit.principals) {
    const own = calls.filter((e) => e.principal.arn_h === p);
    for (const dimension of ["network", "fingerprint"] as const) {
      const firstOf = new Map<string, EventRecord>();
      for (const e of own) {
        const v = dimensionValue(e, dimension);
        if (!firstOf.has(v)) firstOf.set(v, e);
      }
      for (const use of firstOf.values()) {
        const r = checkSeenBefore({ t: "seen_before", principal: use.tid, dimension, value: use.tid }, store, input);
        out.push({
          kind: "seen_before",
          principal: p,
          dimension,
          status: r.status,
          days: r.days,
          of_days: r.of_days,
          value: use.tid,
        });
      }
    }
  }
  return out;
}

// ---- the verdict and the proposals ----

export type HistoryFact =
  | {
      readonly kind: "seen_before";
      readonly network_days: number;
      readonly fingerprint_days: number;
      readonly of_days: number;
    }
  | { readonly kind: "keeper_disposition" }
  | { readonly kind: "deployer_iac" };

export interface CounterNote {
  // The counter claim's type, or `query`: a closed word, never the counter's text.
  readonly kind: string;
}

export interface TriageVerdict {
  readonly unit_key: string;
  readonly finding_set_sha256: Sha256Hex;
  readonly call: TriageCall["call"];
  readonly because: readonly string[];
  // matches_history only: the counted fact it is shown as.
  readonly fact: HistoryFact | null;
  readonly contested: boolean;
  readonly counter: readonly CounterNote[];
}

export interface SuppressionProposal {
  readonly provenance: "model";
  readonly unit_key: string;
  readonly finding_set_sha256: Sha256Hex;
  readonly rule_id: string;
  // The exact subject: a resource handle of a member finding with this rule.
  readonly subject: string;
  readonly expires_days: number;
  readonly because: readonly string[];
  readonly contested: boolean;
  readonly counter: readonly CounterNote[];
  // A contested proposal is signed only with the counter-evidence acknowledged in the signed body.
  readonly requires_counter_ack: boolean;
}

export const TRIAGE_DROP_REASONS = [
  "uncited",
  "no_grounds",
  "excluded_severity",
  "excluded_case",
  "excluded_first_use",
  "no_link",
  "proposals_off",
  "no_verdict",
  "scope_mismatch",
  "never_proposed",
  "refuter_unavailable",
] as const;
export type TriageDropReason = (typeof TRIAGE_DROP_REASONS)[number];

export interface JudgeInput {
  readonly unit: TriageUnit;
  readonly store: EvidenceStore;
  readonly statements: ReadonlyMap<string, TriageStatement>;
  readonly claims?: ReadonlyMap<string, CaseStatement>;
  // The admitted turn's calls and proposals for this unit (the caller maps payload unit ids).
  readonly calls: readonly TriageCall[];
  readonly proposals: readonly ProposalDraft[];
  readonly cases: CaseMembership;
  // Whether the signed policy lets agents propose suppressions (agents.proposals includes `suppress`).
  readonly proposals_allowed: boolean;
  // The references the refuter's counters may name; the unit's own when absent.
  readonly closure?: ReadonlySet<string>;
}

export interface UnitJudgement {
  readonly verdict: TriageVerdict | null;
  readonly proposals: readonly SuppressionProposal[];
  readonly drops: readonly TriageDropReason[];
  readonly refuter_off: boolean;
}

export type TriageRefuterPorts = Pick<RefuterPorts, "query" | "check"> & {
  converse(input: TriageRefuterInput): Promise<unknown>;
};

// What the refuter reads: what is argued for, and the cited statements in symbolic form (handles, never names).
export interface TriageRefuterInput {
  readonly argue: readonly ("matches_history" | "suppression")[];
  readonly statements: readonly NoId<TriageStatement>[];
  readonly closure: readonly string[];
  // A suppression pass only: the proposal argued against, by its closed rule id and its subject's handle.
  readonly proposal?: { readonly rule: string; readonly subject: string };
}

export const TriageRefuterReply = z.strictObject({ counter: z.array(RefuterCounter).max(REFUTER_COUNTER_MAX) });

const NEVER_RULES: ReadonlySet<string> = new Set(["V-045", "V-002", "V-044"]);

function checkOf(f: Finding): string | undefined {
  const c = f.facts.check ?? f.facts.code;
  return typeof c === "string" ? c : undefined;
}

/** Whether a finding may never be proposed for suppression: ember, tamper, bait, alert-cut, self, or critical. */
export function neverProposed(f: Finding): boolean {
  if (f.severity.assigned === "critical" || NEVER_RULES.has(f.rule_id)) return true;
  const check = checkOf(f);
  return f.rule_id === "V-024" && check !== undefined && (ALERT_CUT_CHECKS.has(check) || SELF_CHECKS.has(check));
}

function members(unit: TriageUnit, store: EvidenceStore): Finding[] {
  return unit.findings.flatMap((id) => {
    const f = store.findings.get(id);
    return f === undefined ? [] : [f];
  });
}

// The grounds a citation list gives the unit, or null.
function groundsOf(
  unit: TriageUnit,
  ms: readonly Finding[],
  cited: readonly TriageStatement[],
  all: Iterable<TriageStatement>,
): HistoryFact | null {
  const code = [...all];
  type Seen = Extract<TriageStatement, { kind: "seen_before" }>;
  const isSeen = (s: TriageStatement, p: KeyedHash, d: SeenBeforeDimension): s is Seen =>
    s.kind === "seen_before" && s.principal === p && s.dimension === d;
  const daysFor = (p: KeyedHash, d: SeenBeforeDimension): { days: number; of: number } | null => {
    if (!cited.some((s) => isSeen(s, p, d) && s.status === "confirmed")) return null;
    const every = [...code, ...cited].filter((s): s is Seen => isSeen(s, p, d));
    if (!every.every((s) => s.status === "confirmed")) return null;
    return { days: Math.min(...every.map((s) => s.days)), of: every[0]?.of_days ?? 30 };
  };
  if (unit.principals.length > 0) {
    const pairs = unit.principals.map((p) => [daysFor(p, "network"), daysFor(p, "fingerprint")] as const);
    if (pairs.every(([n, fp]) => n !== null && fp !== null)) {
      const days = (i: 0 | 1) => Math.min(...pairs.map((x) => x[i]?.days ?? 0));
      return {
        kind: "seen_before",
        network_days: days(0),
        fingerprint_days: days(1),
        of_days: pairs[0]?.[0]?.of ?? 30,
      };
    }
    const iac = unit.principals.every((p) =>
      cited.some(
        (s) => s.kind === "deployer_iac" && s.principal === p && s.stack_op_by_deploy_role && s.stack_seen_before,
      ),
    );
    if (iac) return { kind: "deployer_iac" };
  }
  const disposed =
    ms.length > 0 &&
    ms.every((f) =>
      cited.some(
        (s) =>
          s.kind === "keeper_disposition" &&
          s.signed &&
          s.rule_id === f.rule_id &&
          f.resources.some((r) => r.handle === s.subject),
      ),
    );
  return disposed ? { kind: "keeper_disposition" } : null;
}

function cites(ids: readonly string[], statements: ReadonlyMap<string, TriageStatement>): TriageStatement[] | null {
  const out: TriageStatement[] = [];
  for (const id of ids) {
    const s = statements.get(id);
    if (s === undefined) return null;
    out.push(s);
  }
  return out;
}

function unitClosure(unit: TriageUnit, ms: readonly Finding[], store: EvidenceStore): Set<string> {
  const c = new Set<string>();
  for (const f of ms) {
    c.add(f.finding_id);
    for (const r of f.resources) c.add(r.handle);
    for (const e of f.evidence) c.add(e.ref);
    for (const e of citedEvents(f, store)) c.add(e.principal.handle);
  }
  void unit;
  return c;
}

const LINKS = new Set([
  "minted",
  "session_of",
  "same_actor",
  "same_source",
  "precedes",
  "workload_child",
  "fanout",
  "replicates",
  "lockstep",
  "same_tooling",
  "overlapping_sessions",
  "same_origin_asn",
]);

function linksUnit(s: CaseStatement | undefined, own: ReadonlySet<string>): boolean {
  if (s?.status !== "confirmed" || !LINKS.has(s.claim.t)) return false;
  return s.cites.some((c) => own.has(c.ref)) || [...referencesIn(s.claim)].some((r) => own.has(r));
}

function bytesOf(v: unknown): number | null {
  try {
    const s = JSON.stringify(v);
    return s === undefined ? null : Buffer.byteLength(s, "utf8");
  } catch {
    return null;
  }
}

type Refuted = { readonly ok: true; readonly counter: readonly CounterNote[] } | { readonly ok: false };

async function refute(
  ports: TriageRefuterPorts | null,
  argue: TriageRefuterInput["argue"],
  cited: readonly TriageStatement[],
  closure: ReadonlySet<string>,
  proposal: NonNullable<TriageRefuterInput["proposal"]> | null,
): Promise<Refuted> {
  if (ports === null) return { ok: false };
  let raw: unknown;
  try {
    raw = await ports.converse({
      argue,
      statements: cited.map(({ id: _id, ...rest }) => rest as NoId<TriageStatement>),
      closure: [...closure].sort(cmp),
      ...(proposal === null ? {} : { proposal }),
    });
  } catch {
    return { ok: false };
  }
  const size = bytesOf(raw);
  if (raw === null || raw === undefined || size === null || size > REFUTER_REPLY_MAX_BYTES) return { ok: false };
  const reply = TriageRefuterReply.safeParse(raw);
  if (!reply.success) return { ok: false };
  const counter: CounterNote[] = [];
  for (const c of reply.data.counter) {
    if (![...referencesIn(c)].every((r) => closure.has(r))) continue;
    try {
      if ("claim" in c) {
        if ((await ports.check(c.claim)).confirmed) counter.push({ kind: c.claim.t });
      } else {
        const answer = await ports.query(c.query, closure);
        if (
          answer.ok &&
          typeof answer.value === "object" &&
          answer.value !== null &&
          "rows" in answer.value &&
          Array.isArray(answer.value.rows) &&
          answer.value.rows.length > 0
        )
          counter.push({ kind: "query" });
      }
    } catch {
      // A counter code could not run settles nothing.
    }
  }
  return { ok: true, counter };
}

/**
 * Code's judgement of one unit's turn: which verdict stands, as what, and which suppression proposals become unsigned
 * rows. Never throws for a port's failure; nothing here mutes, marks or changes a finding.
 */
export async function judgeUnit(input: JudgeInput, refuter: TriageRefuterPorts | null): Promise<UnitJudgement> {
  const { unit, store, statements } = input;
  const ms = members(unit, store);
  const drops: TriageDropReason[] = [];
  const own = unitClosure(unit, ms, store);
  const closure = input.closure ?? own;
  const base = { unit_key: unit.key, finding_set_sha256: unit.finding_set_sha256 };

  // The first call the model made for the unit is the one judged; a later one is ignored.
  const call = input.calls[0];
  let verdict: TriageVerdict | null = null;
  let lowering: { fact: HistoryFact; cited: TriageStatement[] } | null = null;
  if (call !== undefined) {
    const cited = cites(call.because, statements);
    if (cited === null) drops.push("uncited");
    else if (call.call === "needs_look") {
      verdict = { ...base, call: "needs_look", because: call.because, fact: null, contested: false, counter: [] };
    } else if (call.call === "part_of_case" || call.call === "escalate") {
      // Only a confirmed link claim carries it; code's case merge does the rest.
      if (cited.some((s) => s.kind === "agent_claim" && linksUnit(input.claims?.get(s.id), own))) {
        verdict = { ...base, call: call.call, because: call.because, fact: null, contested: false, counter: [] };
      } else drops.push("no_link");
    } else {
      const fact = groundsOf(unit, ms, cited, statements.values());
      const firstUse = [...statements.values()].some(
        (s) => s.kind === "first_use" && s.confirmed && unit.principals.includes(s.principal),
      );
      if (fact === null) drops.push("no_grounds");
      else if (SEV_RANK[unit.max_severity] >= SEV_RANK.high) drops.push("excluded_severity");
      else if (unit.findings.some((id) => input.cases.has(id))) drops.push("excluded_case");
      else if (firstUse) drops.push("excluded_first_use");
      else lowering = { fact, cited };
    }
  }

  // Suppression proposals ride on an admitted matches_history with the same grounds.
  const drafts: {
    rule: string;
    subject: string;
    expires_days: number;
    because: readonly string[];
    cited: readonly TriageStatement[];
  }[] = [];
  for (const p of input.proposals) {
    if (p.kind !== "suppression") continue;
    if (!input.proposals_allowed) {
      drops.push("proposals_off");
      continue;
    }
    if (lowering === null) {
      drops.push("no_verdict");
      continue;
    }
    const target = ms.filter((f) => f.rule_id === p.rule && f.resources.some((r) => r.handle === p.subject));
    if (target.length === 0) {
      drops.push("scope_mismatch");
      continue;
    }
    if (target.some((f) => neverProposed(f) || input.cases.get(f.finding_id)?.status === "active_attack")) {
      drops.push("never_proposed");
      continue;
    }
    const pc = cites(p.because, statements);
    if (pc === null || groundsOf(unit, target, pc, statements.values()) === null) {
      drops.push("no_grounds");
      continue;
    }
    if (p.expires_days < 1 || p.expires_days > TURN_LIMITS.expires_days_max) continue;
    drafts.push({ rule: p.rule, subject: p.subject, expires_days: p.expires_days, because: p.because, cited: pc });
  }
  // A unit whose members may never be proposed may still carry the fact, but never a proposal.
  if (ms.some(neverProposed) && drafts.length > 0) {
    drafts.length = 0;
    drops.push("never_proposed");
  }

  if (lowering === null) return { verdict, proposals: [], drops, refuter_off: false };

  // The call's own pass: its grounds, argued as matches_history; its counters are the verdict's.
  const r = await refute(refuter, ["matches_history"], lowering.cited, closure, null);
  if (!r.ok) {
    drops.push("refuter_unavailable");
    return { verdict: null, proposals: [], drops, refuter_off: true };
  }
  const contested = r.counter.length > 0;
  verdict = {
    ...base,
    call: "matches_history",
    because: call?.because ?? [],
    fact: lowering.fact,
    contested,
    counter: r.counter,
  };
  // One pass per proposal: the refuter reads its rule, its subject and its own grounds, and the proposal is contested
  // only by the counters raised against it. A proposal no refuter pass could argue against is never shown.
  const proposals: SuppressionProposal[] = [];
  for (const d of drafts) {
    const pr = await refute(refuter, ["suppression"], d.cited, closure, { rule: d.rule, subject: d.subject });
    if (!pr.ok) {
      drops.push("refuter_unavailable");
      continue;
    }
    const mine = pr.counter.length > 0;
    proposals.push({
      provenance: "model",
      ...base,
      rule_id: d.rule,
      subject: d.subject,
      expires_days: d.expires_days,
      because: [...d.because],
      contested: mine,
      counter: pr.counter,
      requires_counter_ack: mine,
    });
  }
  return { verdict, proposals, drops, refuter_off: false };
}

/** The fact a matches_history verdict is shown as, in fixed words. Never a judgement. */
export function historyFactWords(fact: HistoryFact | null): string {
  if (fact === null) return "";
  switch (fact.kind) {
    case "seen_before":
      return `This network was used on ${fact.network_days} of ${fact.of_days} days, and this connection fingerprint on ${fact.fingerprint_days} of ${fact.of_days} days, before the first finding on this principal.`;
    case "deployer_iac":
      return "A known deploy role ran a recorded stack operation for this, on a stack used before.";
    case "keeper_disposition":
      return "An approver signed a disposition for this rule and subject before.";
  }
}

// ---- reuse ----

export interface TriageMemoryEntry {
  readonly unit_key: string;
  readonly finding_set_sha256: Sha256Hex;
  readonly verdict: TriageVerdict;
  readonly statements: readonly TriageStatement[];
}

/**
 * A stored verdict, reused only while the unit's finding set is the same and every statement still holds by code's
 * re-check; otherwise null and the unit is triaged again.
 */
export function reuseVerdict(
  mem: TriageMemoryEntry,
  unit: TriageUnit,
  recheck: (s: TriageStatement) => boolean,
): TriageVerdict | null {
  if (mem.unit_key !== unit.key || mem.finding_set_sha256 !== unit.finding_set_sha256) return null;
  if (mem.verdict.finding_set_sha256 !== unit.finding_set_sha256) return null;
  return mem.statements.every((s) => recheck(s)) ? mem.verdict : null;
}
