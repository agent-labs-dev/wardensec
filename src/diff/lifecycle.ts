import { admitValue, markerReason, sameScope } from "../fieldpolicy/finding-value.js";
import {
  ACCOUNT_GRANULAR_COLLECTORS,
  type CollectorId,
  type CollectorReceipt,
  citedFieldsChanged,
  type EventNeed,
  type EvidenceKind,
  expectedSkip,
  type Finding,
  type FindingChange,
  GLOBAL_REGION,
  type IsoDateTime,
  KIND_COLLECTOR,
  type Lifecycle,
  type RuleId,
  type Sha256Hex,
  sha256Hex,
  withoutChange,
} from "../model/index.js";
import { hasBlockedNodePortPath, isNodePortFinding, nodePortScopeIncomplete } from "../model/node-port.js";
import { cappedChanges, SEVERITY_PATH, severityRise } from "../model/severity-rise.js";
import { canonicalHash, leafPaths } from "../normalise/canonical.js";
import { detectorAbsentRegions } from "../rules/finding-checks.js";
import { ON_PACE, PACED_RULES } from "../rules/shared/bursts.js";
import { inventoryScopes, isVulnNeed, type VulnCellView } from "../vulns/view.js";
import { type EvidenceDiff, indexReceipts, receiptOk, scopeKey } from "./evidence.js";
import { holdRoleHistory, retainRoleHistory, roleHistoryChange } from "./role-history.js";

// Finding lifecycle (state table): NEW / CHANGED / REOPENED / PERSISTING computed for this run's findings, BASELINE on
// the first run, RESOLVED / UNOBSERVED for baseline findings that did not recur.

export const REOPEN_WINDOW_DAYS = 30;
// An open finding that counts bursts (rules/shared/bursts.ts) is told again, once, for a later burst that began more
// than this long after the burst the owner was last told about.
export const REPEAT_NOTICE_MS = 3_600_000;
const DAY_MS = 24 * 3600 * 1000;

export interface ResolvedEntry {
  fingerprint: Sha256Hex;
  resolved_at: IsoDateTime;
}

export type RuleNeed = EvidenceKind | EventNeed;
export type RuleNeeds = (ruleId: RuleId) => readonly RuleNeed[] | undefined;

// A cell the planner set out to read.
export interface PlannedCell {
  collector: CollectorId;
  account: string;
  region?: string;
  cluster?: string;
}

export interface LifecycleObservation {
  failedRules?: ReadonlySet<RuleId>;
  unobserved?: ReadonlySet<Sha256Hex>;
  // Rows whose rule is off or was edited since (rules/custom/effective.ts retiredRow): they leave the board.
  retired?: ReadonlySet<Sha256Hex>;
  vulnCells?: readonly VulnCellView[];
  checkNeeds?: (f: Finding) => readonly RuleNeed[] | undefined;
}

export interface LifecycleInput extends LifecycleObservation {
  now: IsoDateTime;
  // This run's engine output; incoming states other than LEARNING/UNOBSERVED are recomputed.
  current: readonly Finding[];
  // The baseline board (findings/<run_id>.json.gz); null on BOOTSTRAP (the renderer shows BASELINE).
  baseline: readonly Finding[] | null;
  // Rows another chain holds open that this run answers too (a change check's copy of the full scan's open self codes):
  // standing like the baseline's, on a bootstrap run as well, without making the run any less a bootstrap.
  held?: readonly Finding[];
  // RESOLVED fingerprints from the findings/ history within the reopen window.
  resolvedHistory?: readonly ResolvedEntry[];
  diff: EvidenceDiff;
  receipts: readonly CollectorReceipt[];
  // The cells this run set out to read (the scope plan); absent, the receipts that exist stand in for it.
  planned?: readonly PlannedCell[];
  // Rule.needs per rule id: every needed kind/family must be OK at the finding's scope before it can resolve.
  needsOf?: RuleNeeds;
  // Ids of the suppressions in this run's policy; a baseline SUPPRESSED finding whose entry is gone lapses.
  activeSuppressionIds?: ReadonlySet<string>;
  // Rules running here for the first time (run/analyse.ts rulesSeen): their findings take the BASELINE row of the state
  // table, exactly as a first run of the whole instance does.
  bootstrapRules?: ReadonlySet<RuleId>;
  // A run that only adds (a change check a tick started, which read the lane's window and none of the collectors the
  // board's other findings rest on): a standing finding it did not see stays as the board had it, never closed by the
  // window, RESOLVED or UNOBSERVED. The hourly check and the full scan close what is gone.
  carry?: boolean;
  // Where this run's events window ended. A log finding last seen after it (a change check filed it from the lane's
  // newer objects) is held as it stands: this window could not have seen its event, so it is not closed by the window.
  window_to?: IsoDateTime;
  // The ordinary full scan log window, for earlier evidence whose creation could not be read again.
  role_history_from?: IsoDateTime;
  // Log findings the other profile's boards announced, by fingerprint (the full scan reads the change checks' boards
  // inside its event window; a change check the burst rows of the full scan's newest board): this run's own finding
  // with one of these is open since then, never NEW again, and a burst the other told is not told again.
  // Only a finding this run produced from its own read is affected: nothing here is put on the board by itself.
  // `history`: every board that announced it told it as history (facts.before_install).
  announced?: ReadonlyMap<
    Sha256Hex,
    {
      readonly first_seen: IsoDateTime;
      readonly announced_burst_at?: string;
      readonly paced_burst_at?: string;
      readonly history?: true;
    }
  >;
  // The install's watch start when this run knows it: a row whose latest call (facts.last_call_at) is at or after it is
  // filed NEW even on a chain's first run.
  watching_since?: IsoDateTime;
}

const burstAt = (v: unknown): string | undefined => (typeof v === "string" ? v : undefined);

// The burst the owner was last told about: recorded when told, else the latest the row held then, else (a row from
// before bursts were counted) when the row was first filed, so its first later burst is told.
export function toldBurst(f: Finding): string | undefined {
  return burstAt(f.facts.announced_burst_at) ?? burstAt(f.facts.last_burst_at) ?? f.first_seen;
}

/**
 * Whether a row judged on a call at or after the watch start outranks this run's reading of it as history: a read that
 * did not hold the call never tells it as history again.
 */
export function keepsJudged(before: Finding, f: Finding, watching: IsoDateTime | undefined): boolean {
  const last = burstAt(before.facts.last_call_at);
  if (watching === undefined || last === undefined) return false;
  return (
    before.facts.before_install !== true && f.facts.before_install === true && Date.parse(last) >= Date.parse(watching)
  );
}

// A finding that counts bursts records the burst it is announced with.
function told(f: Finding, at: string | undefined, onPace = false): Finding {
  return at === undefined && !onPace
    ? f
    : {
        ...f,
        facts: {
          ...f.facts,
          ...(at === undefined ? {} : { announced_burst_at: at }),
          ...(onPace ? { [ON_PACE]: true } : {}),
        },
      };
}

// A row that counts bursts and entered its board as the baseline: no burst of it was ever told.
export function untold(f: Finding): boolean {
  return burstAt(f.facts.last_burst_at) !== undefined && burstAt(f.facts.announced_burst_at) === undefined;
}

// A burst of its own after the untold row's, not that burst read again: it began more than the burst window later and
// cites none of its calls (a read stopped by its page budget drops a burst's oldest calls, so its start moves later).
// One that ran on past the watch start is the first sight the install had of it.
function laterBurst(before: Finding, f: Finding, latest: string): boolean {
  if (before.facts.before_install === true && f.facts.before_install === false) return true;
  const window = typeof f.facts.window_minutes === "number" ? f.facts.window_minutes * 60_000 : 0;
  const cited = new Set(before.evidence.map((e) => e.ref));
  const was = burstAt(before.facts.last_burst_at) ?? latest;
  return Date.parse(latest) - Date.parse(was) > window && !f.evidence.some((e) => cited.has(e.ref));
}

export type LifecycleCounts = Record<Lifecycle, number> & { BASELINE: number; learning: number; bootstrap: boolean };

export interface LifecycleOutput {
  findings: Finding[];
  closed_by_window: Finding[];
  counts: LifecycleCounts;
  // Why each RESOLVED finding was allowed to resolve: the scopes it depends on, `collector|account|scope`, every one of
  // them read OK this run.
  resolved_scopes: Record<string, string[]>;
}

function ageDays(now: IsoDateTime, since: IsoDateTime): number {
  return Math.max(0, Math.floor((Date.parse(now) - Date.parse(since)) / DAY_MS));
}

function scalar(v: unknown): v is string | number | boolean | null {
  return v === null || typeof v === "string" || typeof v === "number" || typeof v === "boolean";
}

// Cited-field changes for one finding, with from/to when both sides are trusted scalars.
function citedChanges(f: Finding, diff: EvidenceDiff): FindingChange[] {
  const out: FindingChange[] = [];
  for (const cite of f.evidence) {
    const change = diff.byEid.get(cite.ref);
    if (change === undefined || change.kind !== "CHANGED" || change.reason !== undefined) continue;
    const before = diff.baselineByEid.get(cite.ref);
    const after = diff.currentByEid.get(cite.ref);
    const beforeLeaves = before === undefined ? null : leafPaths(before.material, "material");
    const afterLeaves = after === undefined ? null : leafPaths(after.material, "material");
    for (const p of change.changed_paths) {
      const path = admitValue(p.path);
      if (!citedFieldsChanged([p.path, path], cite.fields)) continue;
      const from = beforeLeaves?.get(p.path);
      const to = afterLeaves?.get(p.path);
      const admittedFrom = typeof from === "string" ? admitValue(from, p.path) : from;
      const admittedTo = typeof to === "string" ? admitValue(to, p.path) : to;
      out.push({
        path,
        from_hash:
          typeof admittedFrom === "string" && from !== admittedFrom ? canonicalHash(admittedFrom) : p.from_hash,
        to_hash: typeof admittedTo === "string" && to !== admittedTo ? canonicalHash(admittedTo) : p.to_hash,
        ...(scalar(admittedFrom) ? { from: admittedFrom } : {}),
        ...(scalar(admittedTo) ? { to: admittedTo } : {}),
      });
    }
  }
  return out;
}

function toldRise(f: Finding, before: Finding | undefined): Finding {
  if (f.state !== "PERSISTING" && f.state !== "CHANGED") return f;
  const rise = severityRise(f, before);
  const cited = f.change ?? [];
  if (rise === undefined || cited.some((c) => c.path === SEVERITY_PATH)) return f;
  return { ...f, state: "CHANGED", ...cappedChanges([rise, ...cited], f.change_elided) };
}

/**
 * An open finding graded above what the board last held is CHANGED, never a silent PERSISTING. For findings the
 * lifecycle took before calibration graded them; it tells its own meta findings. Only a row this run read is compared:
 * one carried from the board has no new grounds for its grade.
 */
export function tellSeverityRises(
  findings: readonly Finding[],
  baseline: readonly Finding[],
  now: IsoDateTime,
): Finding[] {
  const board = new Map(baseline.filter((b) => b.state !== "RESOLVED").map((b) => [b.fingerprint, b]));
  return findings.map((f) => (f.last_seen === now ? toldRise(f, board.get(f.fingerprint)) : f));
}

// Every (collector, scope) a baseline finding depends on: the scopes of its cited evidence plus, when the rule's needs
// are known, every needed kind/family at the finding's own scope. Empty means "cannot be proven observed".
function isGuardDutyAbsence(f: Finding): boolean {
  return f.rule_id === "V-002" && f.facts.check === "gd_detector_absent";
}

function requiredScopes(
  f: Finding,
  diff: EvidenceDiff,
  needsOf: RuleNeeds | undefined,
  receipts: ReadonlyMap<string, CollectorReceipt>,
  planned: readonly PlannedCell[] | undefined,
  observation: LifecycleObservation,
): string[] | null {
  const scopes = new Set<string>();
  if (isGuardDutyAbsence(f)) {
    const regions =
      f.region === undefined || f.region === "global"
        ? plannedScopesOf(receipts, planned, "guardduty", f.account, "region")
        : [scopeKey("guardduty", f.account, f.region)];
    if (regions === null || regions.length === 0) return null;
    const enabled = new Set(
      [...diff.currentByEid.values()]
        .filter(
          (rec) =>
            rec.kind === "guardduty.detector" && rec.source.account === f.account && rec.material.Status === "ENABLED",
        )
        .map((rec) => scopeKey("guardduty", f.account, rec.source.region)),
    );
    for (const region of regions) {
      if (!enabled.has(region)) return null;
      scopes.add(region);
    }
  }
  const inventory = inventoryScopes(f, observation.vulnCells);
  if (inventory === null) return null;
  if (inventory === undefined)
    for (const cite of f.evidence) {
      if (diff.unobserved.has(cite.ref)) return null;
      const rec = diff.currentByEid.get(cite.ref) ?? diff.baselineByEid.get(cite.ref);
      if (rec === undefined) continue;
      scopes.add(scopeKey(KIND_COLLECTOR[rec.kind], rec.source.account, rec.source.cluster ?? rec.source.region));
    }
  const needs = inventory === undefined ? needsOf?.(f.rule_id) : observation.checkNeeds?.(f);
  if (inventory && !needs) return null;
  for (const need of needs ?? []) {
    if (inventory && isVulnNeed(need)) continue;
    if (need.startsWith("ev:")) {
      scopes.add(
        scopeKey(
          "cloudtrail-events",
          f.account,
          f.region === undefined || f.region === "global" ? GLOBAL_REGION : f.region,
        ),
      );
      continue;
    }
    const kind = need as EvidenceKind;
    const collector = KIND_COLLECTOR[kind];
    if (kind.startsWith("k8s.")) {
      if (f.cluster !== undefined) {
        const cluster =
          markerReason(f.cluster) === undefined
            ? f.cluster
            : [...receipts.values()].find((r) => r.account === f.account && sameScope(r.cluster, f.cluster))?.cluster;
        if (cluster === undefined) return null;
        scopes.add(scopeKey(collector, f.account, cluster));
        continue;
      }
      // A cluster-less finding of a rule that reads the cluster (an account-wide V-001 claim) depends on the clusters
      // this install reads: every k8s receipt of the account that is not an expected skip.
      const resident = plannedScopesOf(receipts, planned, "k8s", f.account, "cluster");
      if (resident === null || resident.length === 0) return null;
      for (const s of resident) scopes.add(s);
    } else if (collector === "iam" || collector === "orgs") {
      scopes.add(scopeKey(collector, f.account, "global"));
    } else if (collector === null) {
      return null;
    } else if (f.region === undefined || f.region === "global" || ACCOUNT_GRANULAR_COLLECTORS.has(collector)) {
      // A global-scoped finding (an OIDC provider, an org policy) that needs a regional kind is proven clean only when
      // every regional receipt of that collector for the account is OK.
      const regional = plannedScopesOf(receipts, planned, collector, f.account, "region");
      if (regional === null || regional.length === 0) return null;
      for (const s of regional) scopes.add(s);
    } else {
      const region =
        markerReason(f.region) === undefined
          ? f.region
          : [...receipts.values()].find((r) => r.account === f.account && sameScope(r.region, f.region))?.region;
      if (region === undefined) return null;
      scopes.add(scopeKey(collector, f.account, region));
    }
  }
  return inventory ? [...inventory, ...scopes] : scopes.size === 0 ? null : [...scopes];
}

// The scopes of one collector in one account, by kind (a region or a cluster), less the skips the install's shape
// guarantees. With a plan: every planned cell, and a planned cell with no receipt is a read that was abandoned — null,
// cannot be proven.
function plannedScopesOf(
  receipts: ReadonlyMap<string, CollectorReceipt>,
  planned: readonly PlannedCell[] | undefined,
  collector: CollectorId,
  account: string,
  kind: "region" | "cluster",
): string[] | null {
  const out: string[] = [];
  if (planned === undefined) {
    for (const r of receipts.values()) {
      if (r.collector !== collector || r.account !== account || r[kind] === undefined || expectedSkip(r)) continue;
      out.push(scopeKey(collector, account, r[kind] as string));
    }
    return out;
  }
  for (const cell of planned) {
    const scope = cell[kind];
    if (cell.collector !== collector || cell.account !== account || scope === undefined) continue;
    const key = scopeKey(collector, account, scope);
    const r = receipts.get(key);
    if (r === undefined) return null;
    if (!expectedSkip(r)) out.push(key);
  }
  return out;
}

// SUPPRESSED row: "NEW on expiry".
function suppressionLapsed(b: Finding, now: IsoDateTime, active: ReadonlySet<string> | undefined): boolean {
  if (b.state !== "SUPPRESSED" && b.state !== "UNOBSERVED") return false;
  if (b.suppression === undefined) return b.state === "SUPPRESSED";
  if (Date.parse(b.suppression.expires) <= Date.parse(now)) return true;
  return active !== undefined && !active.has(b.suppression.id);
}

// A rule's first run absorbs a backlog: standing conditions of the estate that were already there. Two kinds are
// not backlog and are never entered as a baseline by it, however new the rule is.
//   - A meta finding (V-025 coverage and self-integrity) is recomputed from this run's receipts every run, so it
//     has no backlog at all — and "a read failed" or "the baseline is suspect" must never be quieter on the day a
//     rule arrives than on any other day. This is the silence-reads-as-health failure in its purest form.
//   - A finding that says something *happened* — `freshness_sensitive`: a quarantine that did not hold, an
//     identity the owner declared dormant and someone used — is today's activity whatever else is new.
function ruleBootstrap(f: Finding, rules: ReadonlySet<RuleId> | undefined): boolean {
  return rules?.has(f.rule_id) === true && f.mode === "state" && f.facts.freshness_sensitive !== true;
}

/**
 * What a run files of what its rules made. A carrying run files the event checks and the state findings its records
 * support; its coverage notes and behavioral reads rest on a window and collectors it did not read in full, so the
 * board keeps the hourly check's.
 */
export function filedBy(current: readonly Finding[], carry: boolean): readonly Finding[] {
  return carry ? current.filter((f) => f.mode !== "meta" && f.mode !== "behavioral") : current;
}

/** What a run filed that it shows as its own: never a row kept as the board had it (same fingerprint, same last seen). */
export function madeBy(
  out: readonly Finding[],
  filed: readonly Finding[],
  board: readonly Pick<Finding, "fingerprint" | "last_seen">[],
): Set<string> {
  const kept = new Set(board.map((b) => `${b.fingerprint}|${b.last_seen}`));
  const ran = new Set(filed.map((f) => f.fingerprint));
  return new Set(
    out.filter((f) => ran.has(f.fingerprint) && !kept.has(`${f.fingerprint}|${f.last_seen}`)).map((f) => f.fingerprint),
  );
}

export function computeLifecycle(input: LifecycleInput): LifecycleOutput {
  const { now, diff } = input;
  const receipts = indexReceipts(input.receipts);
  const baseline = [...(input.baseline ?? []), ...(input.held ?? [])];
  const bootstrap = input.baseline === null;

  const standing = new Map<Sha256Hex, Finding>();
  const resolvedAt = new Map<Sha256Hex, IsoDateTime>();
  for (const b of baseline) {
    if (b.state === "RESOLVED") {
      if (b.resolved_at !== undefined) resolvedAt.set(b.fingerprint, b.resolved_at);
      continue;
    }
    if (standing.has(b.fingerprint)) continue;
    standing.set(
      b.fingerprint,
      isGuardDutyAbsence(b) && b.severity.assigned === "critical"
        ? { ...b, severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] } }
        : b,
    );
  }
  for (const r of input.resolvedHistory ?? []) {
    const prev = resolvedAt.get(r.fingerprint);
    if (prev === undefined || prev < r.resolved_at) resolvedAt.set(r.fingerprint, r.resolved_at);
  }

  const counts: LifecycleCounts = {
    NEW: 0,
    PERSISTING: 0,
    CHANGED: 0,
    RESOLVED: 0,
    UNOBSERVED: 0,
    REOPENED: 0,
    BASELINE: 0,
    learning: 0,
    bootstrap,
  };
  const findings: Finding[] = [];
  const seen = new Set<Sha256Hex>();

  const current = filedBy(input.current, input.carry === true);
  const groupedAbsences = new Set(
    current.flatMap((f) =>
      (f.region === undefined || f.region === "global") && f.state !== "UNOBSERVED"
        ? detectorAbsentRegions(f).map((region) => scopeKey("guardduty", f.account, region))
        : [],
    ),
  );
  for (const read of current) {
    const before = standing.get(read.fingerprint);
    const f = before === undefined ? read : retainRoleHistory(read, before);
    if (seen.has(f.fingerprint)) continue;
    seen.add(f.fingerprint);
    const { resolved_at: _resolvedAt, ...rest } = withoutChange(f);
    // A board entry that was only ever a declared UNOBSERVED (never positively observed) is a coverage note under the
    // observed form's fingerprint, not an observation: the first positive observation is NEW, seen today.
    const observed = before !== undefined && before.facts.declared_unobserved !== true;
    // Suppressions and their lapse are this board's alone: both profiles read one configuration.
    const elsewhere = !observed && f.mode === "log" ? input.announced?.get(f.fingerprint) : undefined;
    const announced = observed || elsewhere !== undefined;
    const first_seen =
      elsewhere?.first_seen ?? (announced || f.state === "UNOBSERVED" ? before?.first_seen : undefined) ?? now;
    let base: Finding = { ...rest, first_seen, last_seen: now, age_days: ageDays(now, first_seen) };

    // Engine-declared states pass through: I9 UNOBSERVED (missing needs) and behavioural LEARNING.
    if (f.state === "LEARNING" || f.state === "UNOBSERVED") {
      if (f.state === "LEARNING") {
        counts.learning++;
        findings.push(base);
      } else {
        counts.UNOBSERVED++;
        const suppression = announced ? before?.suppression : undefined;
        findings.push(
          announced
            ? { ...base, ...(suppression === undefined ? {} : { suppression }) }
            : { ...base, facts: { ...base.facts, declared_unobserved: true } },
        );
      }
      continue;
    }

    // A row judged on a call at or after the watch start, read by this run only as history (its read did not reach the
    // call), is held as the board has it (rules/invariants.ts carriedFromBoard).
    if (observed && before !== undefined && keepsJudged(before, f, input.watching_since)) {
      const { resolved_at: _was, ...held } = withoutChange(before);
      counts.PERSISTING++;
      findings.push({ ...held, state: "PERSISTING" });
      continue;
    }

    // BASELINE row: the first run's findings are BASELINE, not NEW; they become PERSISTING tomorrow. History (every call
    // made before the install's watch start, rules/engine.ts historyOf) is BASELINE wherever a chain first reads it.
    // Neither is told. A row whose latest call the install watched is not backlog, even on a chain's first run: a lane
    // tick that starts the log chain after the watch start must not bury the calls it is the first to read. The engine
    // already timed the row against the watch start: one that states a call time and is not history was watched. A row
    // with no call time keeps the first run's BASELINE.
    const latest = burstAt(f.facts.last_burst_at);
    const history = f.facts.before_install === true;
    const nativeUnknown =
      f.rule_id === "V-019" && f.facts.check === "GD_SEVERE" && f.facts.native_activity_unknown === true;
    const watched = input.watching_since !== undefined && !history && burstAt(f.facts.last_call_at) !== undefined;
    if (
      (bootstrap && !watched) ||
      ((ruleBootstrap(f, input.bootstrapRules) || history || nativeUnknown) && !announced)
    ) {
      counts.BASELINE++;
      findings.push({ ...base, state: "BASELINE" });
      continue;
    }

    if (!announced || (before !== undefined && suppressionLapsed(before, now, input.activeSuppressionIds))) {
      const resolved = resolvedAt.get(f.fingerprint);
      const reopened = resolved !== undefined && ageDays(now, resolved) <= REOPEN_WINDOW_DAYS && resolved <= now;
      if (reopened) {
        counts.REOPENED++;
        findings.push(
          told(
            { ...base, state: "REOPENED", facts: { ...base.facts, resolved_days_ago: ageDays(now, resolved) } },
            burstAt(f.facts.last_burst_at),
          ),
        );
      } else {
        counts.NEW++;
        findings.push(told({ ...base, state: "NEW" }, burstAt(f.facts.last_burst_at)));
      }
      continue;
    }

    // A row told as history that now holds a call made after the install first watched is told again, once. A burst row
    // never told (a baseline) is told as new below.
    const wasHistory = observed
      ? before?.facts.before_install === true && !untold(before)
      : elsewhere?.history === true;
    if (wasHistory && f.facts.before_install !== true) {
      counts.CHANGED++;
      const change = { path: "facts.before_install", from: true, to: false };
      findings.push(
        told(
          {
            ...base,
            state: "CHANGED",
            change: [{ ...change, from_hash: sha256Hex("true"), to_hash: sha256Hex("false") }],
          },
          burstAt(f.facts.last_burst_at),
        ),
      );
      continue;
    }

    // A later burst on an open finding: seen again, never new, and told once by whichever chain reads it first: each
    // reads the latest burst the other told (the full scan the hourly boards, an hourly check the full scan's board).
    const there = input.announced?.get(f.fingerprint);
    if (latest !== undefined && there === undefined && observed && before !== undefined && untold(before)) {
      // The first burst after a baseline row's own that the install watched is the first the owner can be told: new.
      if (!history && laterBurst(before, f, latest)) {
        counts.NEW++;
        findings.push(told({ ...base, state: "NEW" }, latest));
        continue;
      }
    } else if (latest !== undefined) {
      const here = observed && before !== undefined ? toldBurst(before) : undefined;
      const was = [here, there?.announced_burst_at]
        .filter((t) => t !== undefined)
        .sort()
        .at(-1);
      // A burst on a pace the rule watched (facts.on_pace) is not told. Nor is a row that left that pace only because
      // its sittings aged out of the read: until a burst after the one the row on the pace held, it stays on the pace.
      const pacing = PACED_RULES.has(f.rule_id);
      const onPace = pacing && f.facts[ON_PACE] === true;
      const heldHere =
        pacing && observed && before?.facts[ON_PACE] === true ? burstAt(before.facts.last_burst_at) : undefined;
      const heldThere = pacing ? burstAt(there?.paced_burst_at) : undefined;
      const paced = [heldHere, heldThere]
        .filter((t) => t !== undefined)
        .sort()
        .at(-1);
      const aged = !onPace && paced !== undefined && latest <= paced;
      const quiet = onPace || aged;
      if (!quiet && was !== undefined && Date.parse(latest) - Date.parse(was) > REPEAT_NOTICE_MS) {
        counts.CHANGED++;
        findings.push(
          told(
            {
              ...base,
              state: "CHANGED",
              change: [
                {
                  path: "facts.last_burst_at",
                  from_hash: sha256Hex(was),
                  to_hash: sha256Hex(latest),
                  from: was,
                  to: latest,
                },
              ],
            },
            latest,
          ),
        );
        continue;
      }
      base = told(base, was ?? latest, aged);
    }

    const roleChange = before === undefined ? undefined : roleHistoryChange(f, before);
    const changes = citedChanges(f, diff);
    if (roleChange !== undefined) {
      changes.unshift({
        ...roleChange,
        from_hash: sha256Hex(JSON.stringify(roleChange.from)),
        to_hash: sha256Hex(JSON.stringify(roleChange.to)),
      });
    }
    if (changes.length > 0) {
      counts.CHANGED++;
      const out: Finding = { ...base, state: "CHANGED", ...cappedChanges(changes) };
      findings.push(f.mode === "meta" ? toldRise(out, before) : out);
    } else {
      // Meta findings arrive calibrated; the rest are compared once they are (tellSeverityRises).
      const open: Finding = { ...base, state: "PERSISTING" };
      const out = f.mode === "meta" ? toldRise(open, before) : open;
      counts[out.state === "CHANGED" ? "CHANGED" : "PERSISTING"]++;
      findings.push(out);
    }
  }

  const closed_by_window: Finding[] = [];
  const resolved_scopes: Record<string, string[]> = {};
  for (const b of standing.values()) {
    if (seen.has(b.fingerprint)) continue;
    seen.add(b.fingerprint);
    if (input.retired?.has(b.fingerprint)) {
      closed_by_window.push(b);
      continue;
    }
    // A confirmed account-wide absence replaces the old per-Region row without claiming it was fixed.
    if (
      isGuardDutyAbsence(b) &&
      b.region !== undefined &&
      groupedAbsences.has(scopeKey("guardduty", b.account, b.region))
    )
      continue;
    if (input.carry === true) {
      // NEW on the board it came from is not new here: carried, it persists (no second notice).
      const held = withoutChange(b);
      if (b.state === "UNOBSERVED") {
        counts.UNOBSERVED++;
        findings.push(held);
      } else {
        counts.PERSISTING++;
        findings.push({ ...held, state: "PERSISTING" });
      }
      continue;
    }
    const role = holdRoleHistory(b, input.role_history_from);
    if (role !== undefined) {
      const held = withoutChange(role);
      counts.UNOBSERVED++;
      findings.push({ ...held, state: "UNOBSERVED" });
      continue;
    }
    if (input.failedRules?.has(b.rule_id) || input.unobserved?.has(b.fingerprint)) {
      const { suppression: _suppression, resolved_at: _resolved, ...held } = withoutChange(b);
      counts.UNOBSERVED++;
      // A declared coverage note has no positive observation to age while the check is unavailable.
      const age_days = b.facts.declared_unobserved === true ? b.age_days : ageDays(now, b.first_seen);
      findings.push({ ...held, state: "UNOBSERVED", age_days });
      continue;
    }
    if (b.mode === "log" && input.window_to !== undefined && Date.parse(b.last_seen) > Date.parse(input.window_to)) {
      const held = withoutChange(b);
      counts.PERSISTING++;
      findings.push({ ...held, state: "PERSISTING" });
      continue;
    }
    if (b.mode === "log" || b.mode === "behavioral") {
      closed_by_window.push(b);
      continue;
    }
    const rest = withoutChange(b);
    // A coverage note that was never an observation has nothing to resolve: when the read returns and the check does
    // not fire, the note leaves the board in silence — no RESOLVED line for a defect nobody had, and no resolved
    // history for a later real finding to REOPEN from.
    const assessment = hasBlockedNodePortPath(b);
    if (b.facts.declared_unobserved === true && !assessment) continue;
    // A meta finding is recomputed from this run's receipts, which are always fully observed.
    const scopes = b.mode === "meta" ? [] : requiredScopes(b, diff, input.needsOf, receipts, input.planned, input);
    const optionalUnread = isNodePortFinding(b) && nodePortScopeIncomplete(b, input.receipts);
    const observed =
      b.mode === "meta" ||
      (!optionalUnread && scopes?.every((s) => s.startsWith("vuln.") || receiptOk(receipts, s)) === true);
    if (assessment && observed) continue;
    if (observed) {
      // A parity miss describes one comparison window. A later complete native read can retire the comparison,
      // but cannot prove that yesterday's sensor gap was repaired. Older boards also store these rows as state.
      if (b.rule_id === "V-019a" && b.facts.code === "PARITY_MISS") {
        closed_by_window.push(b);
        continue;
      }
      counts.RESOLVED++;
      // The grounds, not just the verdict: every scope this finding depends on, for the gate to re-check.
      resolved_scopes[b.finding_id] = [...(scopes ?? [])];
      findings.push({ ...rest, state: "RESOLVED", resolved_at: now, age_days: ageDays(now, b.first_seen) });
    } else {
      counts.UNOBSERVED++;
      findings.push({ ...rest, state: "UNOBSERVED", age_days: ageDays(now, b.first_seen) });
    }
  }

  return { findings, closed_by_window, counts, resolved_scopes };
}

export interface ReminderSettings {
  critical_reminder_days: number;
  high_reminder_days: number;
}

export const DEFAULT_REMINDERS: Readonly<ReminderSettings> = { critical_reminder_days: 7, high_reminder_days: 30 };

// OPEN row, Reminders: a PERSISTING CRIT/HIGH finding under no active suppression renders as a full item `OPEN d+N` on
// every multiple of its interval (CRIT every critical_reminder_days, HIGH every high_reminder_days).
export function promoteReminders(
  findings: readonly Finding[],
  settings: ReminderSettings,
  now: IsoDateTime,
  previousAge?: ReadonlyMap<string, number>,
): Finding[] {
  const nowMs = Date.parse(now);
  return findings.map((f) => {
    if (f.state !== "PERSISTING") return f;
    const interval =
      f.severity.assigned === "critical"
        ? settings.critical_reminder_days
        : f.severity.assigned === "high"
          ? settings.high_reminder_days
          : undefined;
    if (interval === undefined || interval < 1) return f;
    if (f.suppression !== undefined && Date.parse(f.suppression.expires) > nowMs) return f;
    if (f.age_days <= 0) return f;
    const prev = previousAge?.get(f.fingerprint);
    if (prev === undefined) {
      if (f.age_days % interval !== 0) return f;
    } else {
      const due = f.age_days - (f.age_days % interval);
      if (due < interval || prev >= due) return f;
    }
    return { ...f, state: "OPEN", facts: { ...f.facts, reminder_days: f.age_days } };
  });
}
