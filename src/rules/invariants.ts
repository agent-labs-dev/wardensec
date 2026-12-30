import { isModifierToken } from "../calibrate/severity.js";
import { hasRoleHistory, historicalRoleCitation } from "../diff/role-history.js";
import { admitValue, sameScope } from "../fieldpolicy/finding-value.js";
import type {
  ApprovalQuorum,
  ClassAcceptance,
  CollectorReceipt,
  EventRecord,
  EvidenceRecord,
  Finding,
  IsoDateTime,
  Suppression,
} from "../model/index.js";
import {
  ACCOUNT_GRANULAR_COLLECTORS,
  approvalHeld,
  ClusterName,
  ControlId as ControlIdSchema,
  EVENT_FAMILIES,
  EventNeed,
  EvidenceKind,
  expectedSkip,
  GLOBAL_REGION,
  RuleId as RuleIdSchema,
  RuleVersion,
  ruleMajor,
  SourceRef,
  SUPPRESSION_MAX_DAYS,
  sevRank,
  suppressionMaxMs,
  TemplateId,
  Token,
} from "../model/index.js";
import { deployerModifierAllowed } from "../policy/allowlists.js";
import { materialAhashOf } from "../policy/bind.js";
import { inventoryScopes, isVulnNeed } from "../vulns/view.js";
import { collectorForNeed, declaredCovers, judgeEventNeed } from "./ctx.js";
import { detectorAbsentRegions } from "./finding-checks.js";
import { FACT_SOURCE } from "./legend.js";
import type {
  CoverageView,
  FindingHistory,
  InvariantId,
  InvariantViolation,
  Rule,
  RuleNeed,
  ScopeRef,
  Snapshot,
} from "./types.js";

// engine invariants as code. A finding that violates one is rejected, never emitted, and the rejection becomes a V-025
// RULE_ERROR line (5a).
export const REOPEN_WINDOW_DAYS = 30;
const DAY_MS = 24 * 3600 * 1000;

// Side-table handles and untrusted markers a rule output must never carry (I5).
const HANDLE_RE = /STR#|‹|\b(res|user)-[0-9]+\b|\bacct-[A-Z]+\b/;
// The strongest non-use claim is "no in-scope consumer found; off-estate consumers unknown" (I2).
const NONUSE_RE = /\b(unused|dormant|removable)\b/i;
const CONSUMER_UNKNOWN_RE = /consumer status unknown/i;

export interface InvariantCtx {
  rule: Rule;
  coverage: CoverageView;
  history: FindingHistory;
  now: IsoDateTime;
  suppressions: readonly Suppression[];
  // Console class decisions that verified this run.
  class_acceptances?: readonly ClassAcceptance[];
  // the roster approvals: the quorum a console CRITICAL suppression's approved_by must meet (I8).
  approvals: ApprovalQuorum;
  snapshot?: Snapshot;
  // A finding of a check with snapshot needs in an hourly run: the held full-run state it read.
  held?: { snapshot: Snapshot; coverage: CoverageView };
  events?: readonly EventRecord[];
  // True after the lifecycle assigned states: rules emit NEW, the lifecycle relabels REOPENED, so I6 is judged only
  // then (at emission a re-detected fingerprint is still NEW by construction).
  lifecycled?: boolean;
}

const EVENT_NAMES: ReadonlySet<string> = new Set(Object.values(EVENT_FAMILIES).flat());

// Static checks on the rule object itself; a rule failing them never evaluates.
export function ruleContractViolations(rule: Rule): string[] {
  const out: string[] = [];
  if (!RuleIdSchema.safeParse(rule.id).success) out.push("id");
  if (!RuleVersion.safeParse(rule.version).success) out.push("version");
  const badTitle = (t: string): boolean => t.length === 0 || t.length > 120 || /[<>@`\r\n]/.test(t);
  if (badTitle(rule.title)) out.push("title");
  if (rule.titles?.some(badTitle)) out.push("titles");
  if (rule.mode.length === 0) out.push("mode");
  if (sevRank(rule.band[0]) > sevRank(rule.band[1])) out.push("band");
  if (rule.sources.length === 0 || rule.sources.some((s) => !SourceRef.safeParse(s).success)) out.push("sources");
  for (const need of rule.needs) {
    if (!EvidenceKind.safeParse(need).success && !EventNeed.safeParse(need).success) out.push(`needs:${need}`);
  }
  // I3: pod-env hits are workload specs ∪ live pod specs; a rule reading one must read both.
  const needsPod = rule.needs.includes("k8s.pod");
  const needsWorkload = rule.needs.includes("k8s.workload");
  if (needsPod !== needsWorkload) out.push("I3:needs k8s.pod and k8s.workload together");
  if (rule.eventWatch?.some((n) => !EVENT_NAMES.has(n))) out.push("eventWatch");
  if (rule.warmDays !== undefined && !rule.mode.includes("behavioral")) out.push("warmDays");
  if (rule.controls?.some((c) => !ControlIdSchema.safeParse(c).success)) out.push("controls");
  if (!TemplateId.safeParse(rule.remediation).success) out.push("remediation");
  if (rule.remediations?.some((t) => !TemplateId.safeParse(t).success)) out.push("remediations");
  // I9: every rule ships an empty-input fixture, and at least one positive and one negative.
  if (rule.fixtures.positive.length === 0) out.push("fixtures.positive");
  if (rule.fixtures.negative.length === 0) out.push("fixtures.negative");
  if (rule.fixtures.empty.length === 0) out.push("I9:fixtures.empty");
  out.push(...checkContractViolations(rule));
  return out;
}

const validNeed = (n: RuleNeed): boolean => EvidenceKind.safeParse(n).success || EventNeed.safeParse(n).success;

// The per-check contract: when `checks` is present, `needs` is exactly their union (a check's snapshot needs counted:
// the state an hourly check reads from the full run is a need of the rule), every check's mode is one of the rule's,
// ids are unique tokens, findings name their check in `facts[checkFact]`, and a title belongs to at most one check and
// is one the rule declares.
function checkContractViolations(rule: Rule): string[] {
  if (rule.checks === undefined) return [];
  const out = new Set<string>();
  if (rule.checkFact === undefined) out.add("checkFact");
  if (rule.checks.length === 0) out.add("checks");
  const union = new Set<RuleNeed>(rule.checks.flatMap((c) => [...c.needs, ...(c.snapshot_needs?.kinds ?? [])]));
  const declared = new Set(rule.needs);
  if (union.size !== declared.size || [...union].some((n) => !declared.has(n))) out.add("checks:needs");
  const ids = new Set<string>();
  const ruleTitles = new Set([rule.title, ...(rule.titles ?? [])]);
  const titled = new Set<string>();
  for (const c of rule.checks) {
    if (!Token.safeParse(c.id).success || ids.has(c.id)) out.add("checks:id");
    ids.add(c.id);
    if (!rule.mode.includes(c.mode)) out.add("checks:mode");
    // A check names at least one need, or the fact naming the kind of the one record each finding rests on, so its
    // findings are always held by some receipt (I1, I9); never an unknown need.
    if ((c.needs.length === 0 && c.record_kind_fact === undefined) || c.needs.some((n) => !validNeed(n)))
      out.add("checks:needs");
    if (c.record_kind_fact !== undefined && !/^[a-z][a-z0-9_]{0,63}$/.test(c.record_kind_fact))
      out.add("checks:record_kind_fact");
    if (
      c.record_kinds !== undefined &&
      (c.record_kind_fact === undefined ||
        c.record_kinds.length === 0 ||
        c.record_kinds.some((k) => collectorForNeed(k) === null))
    )
      out.add("checks:record_kinds");
    if (c.optional?.some((n) => !validNeed(n))) out.add("checks:optional");
    if (c.controls?.some((id) => !ControlIdSchema.safeParse(id).success)) out.add("checks:controls");
    if (
      c.snapshot_needs !== undefined &&
      (c.snapshot_needs.kinds.some((k) => !EvidenceKind.safeParse(k).success) ||
        !Number.isInteger(c.snapshot_needs.max_age_hours) ||
        c.snapshot_needs.max_age_hours < 1)
    )
      out.add("checks:snapshot_needs");
    for (const t of c.titles ?? []) {
      if (!ruleTitles.has(t) || titled.has(t)) out.add("checks:titles");
      titled.add(t);
    }
  }
  return [...out];
}

export function scopeOf(f: Pick<Finding, "account" | "region" | "cluster">): ScopeRef {
  const s: { account: string; region?: string; cluster?: string } = { account: f.account };
  if (f.region !== undefined) s.region = f.region;
  if (f.cluster !== undefined) s.cluster = f.cluster;
  return s as ScopeRef;
}

// The receipt's own scope and the finding's, for a receipt that vouches for nothing beyond itself.
function atScope(r: CollectorReceipt, f: Finding): boolean {
  if (r.cluster !== undefined || f.cluster !== undefined) return sameScope(r.cluster, f.cluster);
  return sameScope(r.region, f.region) || (f.region === "global" && r.region === GLOBAL_REGION);
}

function recordScope(rec: EvidenceRecord): ScopeRef {
  return rec.source.cluster !== undefined
    ? {
        account: rec.source.account,
        cluster: rec.source.cluster,
        ...(rec.kind.startsWith("eksaudit.") ? { region: rec.source.region } : {}),
      }
    : { account: rec.source.account, region: rec.source.region };
}

// Receipts that vouch for `need` at the finding's scope.
function receiptsVouching(need: RuleNeed, f: Finding, coverage: CoverageView): readonly CollectorReceipt[] {
  const collector = collectorForNeed(need);
  if (collector === null) return [];
  const own = coverage.receiptsFor(collector, f.account);
  const scoped = own.filter((r) => {
    if (expectedSkip(r)) return atScope(r, f);
    if (r.region === "global") return true;
    if (f.cluster !== undefined) return sameScope(r.cluster, f.cluster) || r.cluster === undefined;
    if (f.region === "global") return r.region === GLOBAL_REGION;
    if (f.region !== undefined) return sameScope(r.region, f.region);
    return true;
  });
  if (scoped.length === 0 && f.cluster === undefined && ACCOUNT_GRANULAR_COLLECTORS.has(collector)) return own;
  return scoped;
}

// The board entry itself, not re-evaluated this run: same fingerprint, same last_seen. A finding evaluated this run
// carries this run's last_seen, so it never matches.
function carriedFromBoard(f: Finding, history: FindingHistory): boolean {
  return history.baseline.some((b) => b.fingerprint === f.fingerprint && b.last_seen === f.last_seen);
}

// The window's events by tid, built once per window (and again if it grew): every event citation of every finding is
// looked up here, so the check is linear in events and citations, never their product.
const EVENTS_BY_TID = new WeakMap<readonly EventRecord[], { n: number; index: ReadonlyMap<string, EventRecord> }>();
function eventByTid(events: readonly EventRecord[], tid: string): EventRecord | undefined {
  let held = EVENTS_BY_TID.get(events);
  if (held === undefined || held.n !== events.length) {
    held = { n: events.length, index: new Map(events.map((e) => [e.tid, e])) };
    EVENTS_BY_TID.set(events, held);
  }
  return held.index.get(tid);
}

// The record a citation names: a snapshot page by eid, or a window event by tid.
function pagesOf(ctx: InvariantCtx): Snapshot | undefined {
  const own = ctx.snapshot;
  const held = ctx.held;
  if (own === undefined || held === undefined) return own;
  return { evidence: own.evidence, byKind: own.byKind, byEid: (eid) => own.byEid(eid) ?? held.snapshot.byEid(eid) };
}

function citedRecord(f: Finding, index: number, ctx: InvariantCtx): unknown {
  const c = f.evidence[index];
  if (c === undefined) return undefined;
  if (c.ref.startsWith("e/")) return pagesOf(ctx)?.byEid(c.ref as EvidenceRecord["eid"]);
  return ctx.events === undefined ? undefined : eventByTid(ctx.events, c.ref);
}

// A dotted path through plain objects; own properties only, so a path never reads a prototype.
function fieldAt(record: unknown, path: string): unknown {
  let at: unknown = record;
  for (const step of path.split(".")) {
    if (at === null || typeof at !== "object" || Array.isArray(at) || !Object.hasOwn(at, step)) return undefined;
    at = (at as Record<string, unknown>)[step];
  }
  return at;
}

export function checkInvariants(f: Finding, ctx: InvariantCtx): InvariantViolation[] {
  const { rule, coverage } = ctx;
  const pages = pagesOf(ctx);
  const v: InvariantViolation[] = [];
  const add = (invariant: InvariantId, detail: string): void => {
    v.push({ invariant, rule_id: f.rule_id, finding_id: f.finding_id, detail });
  };

  // Rule contract: the finding belongs to this rule and cites the pages it came from.
  if (f.rule_id !== rule.id) add("CONTRACT", "rule_id differs from the emitting rule");
  if (f.pack !== rule.pack) add("CONTRACT", "pack differs from the rule pack");
  if (f.rule_version !== rule.version) {
    const compatible =
      ctx.lifecycled === true &&
      (f.state === "RESOLVED" || f.state === "UNOBSERVED") &&
      ruleMajor(f.rule_version) === ruleMajor(rule.version) &&
      ctx.history.baseline.some(
        (b) => b.fingerprint === f.fingerprint && b.rule_version === f.rule_version && b.last_seen === f.last_seen,
      );
    if (!compatible) add("CONTRACT", "rule_version differs from the rule version");
  }
  if (!rule.mode.includes(f.mode)) add("CONTRACT", "mode outside the rule modes");
  if (f.remediation_template !== rule.remediation && !(rule.remediations ?? []).includes(f.remediation_template)) {
    add("CONTRACT", "remediation template outside the rule's set");
  }
  // History (rules/engine.ts historyOf) is shown at INFO whatever the rule's band: exactly floor and ceiling info, and
  // only on a finding that says it is history and states the call time that makes it so.
  const history =
    f.facts.before_install === true &&
    typeof f.facts.last_call_at === "string" &&
    f.severity.floor === "info" &&
    f.severity.ceiling === "info";
  // The install's own work (facts.install_own) is shown at INFO the same way, only on a finding that says so.
  const installOwn = f.facts.install_own === true && f.severity.floor === "info" && f.severity.ceiling === "info";
  const outside =
    sevRank(f.severity.floor) < sevRank(rule.band[0]) || sevRank(f.severity.ceiling) > sevRank(rule.band[1]);
  if (outside && !history && !installOwn) {
    add("CONTRACT", "severity band outside the rule band");
  }
  let recomputed: string | undefined;
  try {
    recomputed = rule.fingerprint(f);
  } catch {
    recomputed = undefined;
  }
  if (recomputed !== f.fingerprint) add("CONTRACT", "fingerprint is not reproducible from the finding");
  // Citations are checked against this run's pages for findings evaluated this run.
  const evaluatedThisRun = f.state !== "RESOLVED" && !(ctx.lifecycled === true && carriedFromBoard(f, ctx.history));
  if (evaluatedThisRun) {
    const prior =
      ctx.lifecycled === true && hasRoleHistory(f)
        ? ctx.history.baseline.find((b) => b.fingerprint === f.fingerprint)
        : undefined;
    for (const c of f.evidence) {
      if (c.ref.startsWith("e/")) {
        const rec = pages?.byEid(c.ref as EvidenceRecord["eid"]);
        if (pages !== undefined && rec === undefined) add("CONTRACT", "cites evidence absent from the snapshot");
        if (rec !== undefined && rec.ahash !== c.ahash_at_eval) add("CONTRACT", "cites a stale evidence page");
      } else if (
        ctx.events !== undefined &&
        eventByTid(ctx.events, c.ref) === undefined &&
        (prior === undefined || !historicalRoleCitation(f, prior, c))
      ) {
        add("CONTRACT", "cites an event absent from the window");
      }
    }
  }

  // I1 coverage before clean: no RESOLVED or absence-based finding without OK receipts and PASSed controls.
  if (evaluatedThisRun && rule.checks !== undefined && f.mode !== "meta") {
    const id = f.facts[rule.checkFact ?? "check"];
    const check = rule.checks.find((c) => c.id === id);
    if (check === undefined) add("I11", "finding names no declared check");
    else {
      // A state finding judged over the held snapshot (a tick's record laid over it) is vouched for by the run that read
      // that snapshot: a change check skips ec2 and iam by its profile and has no receipt of its own for them.
      const judgedBy = f.mode === "state" && ctx.held !== undefined ? ctx.held.coverage : coverage;
      const recordKind = check.record_kind_fact === undefined ? undefined : f.facts[check.record_kind_fact];
      const extra = check.record_kinds?.find((kind) => kind === recordKind);
      if (check.record_kinds !== undefined && extra === undefined) add("I11", "finding names no declared record kind");
      for (const need of extra === undefined ? check.needs : [...check.needs, extra]) {
        const collector = collectorForNeed(need);
        const receipts =
          judgedBy.vulnReceiptsFor?.(need)?.filter((r) => r.account === f.account) ??
          (collector === null ? [] : judgedBy.receiptsFor(collector, f.account));
        // An event need is judged by the family the window read where the account has per-name receipts, as the engine
        // judges it: a tick's only source is the lane's objects, and its receipt is not the trail's.
        const judged = need.startsWith("ev:") ? judgeEventNeed(judgedBy, need as EventNeed, f.account) : "unjudged";
        const ok = (rs: readonly { status: string }[]) => rs.some((r) => r.status === "OK" || r.status === "PARTIAL");
        // A finding judged over the held state (a tick's record laid over it, or a check that reads it) is vouched for by
        // the full run's receipts, as the engine judged it (rules/index.ts tickStateFindings).
        const heldVouches =
          ctx.held !== undefined && collector !== null && ok(ctx.held.coverage.receiptsFor(collector, f.account));
        const usable =
          judged === "unjudged" ? ok(receipts) || heldVouches : judged === "vouched" || judged === "partial";
        if (!usable) {
          add("I11", `check ${check.id} has no usable receipt for ${need} in the finding's account`);
          break;
        }
      }
    }
  }

  const absenceBased = f.state === "RESOLVED" || f.facts.absence_based === true;
  const absenceRegions = f.state === "RESOLVED" ? [] : detectorAbsentRegions(f);
  for (const region of absenceBased ? (absenceRegions.length === 0 ? [f.region] : absenceRegions) : []) {
    const scope = region === undefined ? f : { ...f, region };
    const absenceOf = typeof f.facts.absence_of === "string" ? f.facts.absence_of : undefined;
    const inventory = inventoryScopes(scope, coverage.vulnCells);
    if (inventory === null) add("I1", "absence claimed without complete inventory");
    const needs = inventory === undefined ? rule.needs : rule.checks?.find((c) => c.id === scope.facts.check)?.needs;
    if (!needs) add("I1", "absence claimed for an unknown inventory check");
    for (const need of needs ?? []) {
      if (inventory !== undefined && isVulnNeed(need)) continue;
      const judged = need.startsWith("ev:")
        ? judgeEventNeed(coverage, need as EventNeed, scope.account, scope.region)
        : "unjudged";
      if (judged !== "unjudged") {
        // The per-name reads judge an absence over an event name: it stands only where every name drained.
        if (judged !== "vouched") add("I1", `absence claimed while ${need} receipt is not OK`);
        continue;
      }
      const receipts = receiptsVouching(need, scope, coverage);
      if (receipts.length === 0) add("I1", `absence claimed with no receipt for ${need}`);
      else if (receipts.some((r) => r.status !== "OK")) add("I1", `absence claimed while ${need} receipt is not OK`);
      else if (
        f.state !== "RESOLVED" &&
        (absenceOf === undefined || absenceOf === need) &&
        receipts.some((r) => (r.declared ?? []).some((d) => declaredCovers(r.collector, d.subject, need)))
      )
        add("I1", `absence claimed while ${need} is declared unread`);
    }
    // A control that ran and PASSed, or did not apply (NA), leaves the absence standing; FAIL or no result does not.
    for (const id of rule.controls ?? []) {
      const status = coverage.controlStatus(id, scopeOf(scope));
      if (status === "FAIL" || status === "ABSENT") add("I1", `absence claimed while control ${id} is ${status}`);
    }
    if (f.state === "RESOLVED" && coverage.controlStatus("C4", scopeOf(scope)) === "FAIL") {
      add("I1", "RESOLVED held while C4 (MassGone) failed");
    }
  }

  // I2 structural non-use. A resource policy naming the identity is a grant to it, not a consumer of it (D3): it is
  // stated in `resource_policy_ref` for the backup and never counts as a consumer found.
  const claimsNonuse = f.structural_nonuse !== undefined || f.facts.claims_nonuse === true || NONUSE_RE.test(f.title);
  if (claimsNonuse) {
    const s = f.structural_nonuse;
    if (s === undefined) add("I2", "non-use claimed without structural_nonuse");
    else {
      if (s.instance_profile || s.nodegroup_role || s.workload_env_ref || s.identity_ref) {
        add("I2", "non-use claimed while a consumer was found");
      }
      if (!s.scope_complete && !CONSUMER_UNKNOWN_RE.test(f.title)) {
        add("I2", "incomplete consumer scope must be titled consumer status unknown");
      }
    }
    if (NONUSE_RE.test(f.title)) add("I2", "title claims non-use; off-estate consumers are always unknown");
  }

  // I3 union sources: fleets are counted by image, never by name.
  if (f.facts.fleet_size !== undefined && f.facts.fleet_key !== "image")
    add("I3", "fleet counted by something other than image");

  // I4 region completeness: "no activity" needs every enabled region read.
  if (f.facts.no_activity === true) {
    const regions = coverage.regions_by_account[f.account] ?? [];
    if (regions.length === 0) add("I4", "no-activity claimed without an enabled-region list");
    for (const region of regions) {
      if (coverage.needStatus("ev:write_sample", { account: f.account, region }) !== "OK") {
        add("I4", "no-activity claimed while an enabled region was not read");
        break;
      }
    }
  }

  // I5 attacker strings never discriminate.
  if (HANDLE_RE.test(f.title)) add("I5", "title carries a side-table handle");
  if (f.coverage_note !== undefined && HANDLE_RE.test(f.coverage_note)) add("I5", "coverage note carries a handle");
  for (const [key, val] of Object.entries(f.facts)) {
    // The finding's own cluster by name, as the read was planned for: EKS accepts `payments-user-1`. Any other text
    // under this key is judged as every fact is.
    if (key === "cluster_key" && val === f.cluster && ClusterName.safeParse(val).success) continue;
    if (typeof val === "string" && HANDLE_RE.test(val)) {
      add("I5", "a fact keys on a side-table handle");
      break;
    }
  }
  for (const r of f.severity.reasons) if (!isModifierToken(r)) add("I5", "severity reason outside the modifier set");

  // I6 revocation is a point in time (post-lifecycle only, see InvariantCtx.lifecycled).
  if (ctx.lifecycled === true) {
    const prior = ctx.history.resolvedWithin(f.fingerprint, REOPEN_WINDOW_DAYS, ctx.now);
    if (f.state === "NEW" && prior !== undefined) {
      add("I6", "fingerprint RESOLVED within 30 d must be REOPENED, not NEW");
    }
    if (f.state === "REOPENED" && prior === undefined) add("I6", "REOPENED without a RESOLVED within 30 d");
  }

  // I7 deployer allowlist lowers, never exempts, and never on tamper/logging/key-lifecycle/revocation rules.
  if (f.severity.reasons.includes("deployer:-1") && !deployerModifierAllowed(f.rule_id, f.facts)) {
    add("I7", "deployer modifier applied to a rule that never takes it");
  }

  // I8 suppression binding.
  if (f.state === "SUPPRESSED") {
    if (f.mode === "meta") add("I8", "coverage findings are never suppressed");
    const s = ctx.suppressions.find((x) => x.id === f.suppression?.id);
    const cls = s === undefined ? ctx.class_acceptances?.find((x) => x.id === f.suppression?.id) : undefined;
    if (s === undefined && cls !== undefined) {
      // A console class decision: the rule, the whole facts map, the cap and the expiry, as applyClassAcceptances bound them.
      if (cls.rule_id !== f.rule_id) add("I8", "class rule differs");
      const keys = Object.keys(f.facts);
      const same =
        keys.length === Object.keys(cls.facts).length &&
        keys.every((k) => Object.hasOwn(cls.facts, k) && cls.facts[k] === f.facts[k]);
      if (!same) add("I8", "class facts differ");
      const bare = f.finding_id.startsWith("f/") ? f.finding_id.slice(2) : f.finding_id;
      if (cls.only !== undefined && !cls.only.includes(bare)) add("I8", "class does not name the finding");
      if (Date.parse(cls.expires) <= Date.parse(ctx.now)) add("I8", "class expired");
      if (sevRank(f.severity.assigned) > sevRank(cls.max_severity))
        add("I8", "assigned severity exceeds the class cap");
      if (f.suppression !== undefined && f.suppression.expires !== cls.expires) add("I8", "suppression expiry differs");
    } else if (s === undefined) add("I8", "suppression not in policy");
    else {
      if (s.fingerprint !== f.fingerprint) add("I8", "suppression fingerprint differs");
      if (s.rule_id !== f.rule_id) add("I8", "suppression rule differs");
      if (s.ahash_at_suppression !== materialAhashOf(f, pages)) add("I8", "suppression material hash differs");
      if (Date.parse(s.expires) <= Date.parse(ctx.now)) add("I8", "suppression expired");
      if (Date.parse(s.expires) - Date.parse(s.created) > SUPPRESSION_MAX_DAYS * DAY_MS)
        add("I8", "suppression exceeds 90 d");
      else if (Date.parse(s.expires) - Date.parse(s.created) > suppressionMaxMs(s.rule_id))
        add("I8", "suppression exceeds the rule's cap");
      if (sevRank(f.severity.assigned) > sevRank(s.max_severity)) add("I8", "assigned severity exceeds max_severity");
      // The approval a CRITICAL needs: a kernel record's quorum the fold counted; for an older console decision, at
      // least the install's quorum of distinct verified operators (approvals.critical_suppress, one by default).
      if (!approvalHeld(s, ctx.approvals.critical_suppress)) {
        add(
          "I8",
          s.id.startsWith("D-")
            ? "CRITICAL console suppression below approvals.critical_suppress"
            : "CRITICAL suppression without a signed record",
        );
      }
      if (f.suppression !== undefined && f.suppression.expires !== s.expires) add("I8", "suppression expiry differs");
    }
  }

  // I12 fact provenance: a fact read from a cited record reads back from it.
  if (evaluatedThisRun && ctx.snapshot !== undefined) {
    for (const [key, src] of Object.entries(FACT_SOURCE[f.rule_id] ?? {})) {
      const value = f.facts[key];
      if (value === undefined) continue;
      const record = citedRecord(f, src.ref_index, ctx);
      if (record === undefined) add("I12", `fact ${key} cites no record at ${src.ref_index}`);
      else {
        const raw = fieldAt(record, src.field_path);
        const admitted = typeof raw === "string" ? admitValue(raw, key) : raw;
        if (admitted !== value) add("I12", `fact ${key} differs from ${src.field_path}`);
      }
    }
  }

  // I9 empty is not zero: evidence cited from a scope with no usable receipt was computed from nothing.
  if (
    f.mode !== "meta" &&
    ctx.snapshot !== undefined &&
    (evaluatedThisRun || (f.state !== "UNOBSERVED" && f.state !== "RESOLVED"))
  ) {
    for (const c of f.evidence) {
      if (!c.ref.startsWith("e/")) continue;
      const eid = c.ref as EvidenceRecord["eid"];
      const own = ctx.snapshot.byEid(eid);
      const rec = own ?? ctx.held?.snapshot.byEid(eid);
      if (rec === undefined) continue;
      // A held page was read by the full run: its receipts, not this run's, say whether that scope was read.
      const status = (own !== undefined || ctx.held === undefined ? coverage : ctx.held.coverage).needStatus(
        rec.kind,
        recordScope(rec),
      );
      if (status !== "OK" && status !== "PARTIAL" && status !== "SUSPECT_ZERO") {
        add("I9", "cites evidence from a scope without a usable receipt");
        break;
      }
    }
  }

  return v;
}
