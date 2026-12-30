import type { Clock } from "../aws/ratelimit.js";
import { DEFAULT_RETRY, RateLimiters } from "../collectors/aws/ratelimit.js";
import { TrailEvent } from "../collectors/aws/trail-event.js";
import {
  collectLaneObjects,
  LANE_DELIVERY_BOUND_MINUTES,
  type LaneObjectReader,
  type LaneObjectsResult,
} from "../collectors/aws/trail-stream.js";
import { ApiCallBudget, type PageSink, type RawPage, type ScopeContext } from "../collectors/aws/types.js";
import type { LoadedConfig } from "../model/config.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type {
  AccountId,
  ClusterRef,
  CollectorReceipt,
  EventFamily,
  EventFamilyCoverage,
  EventRecord,
  IsoDateTime,
  KeyedHash,
  Region,
  RunId,
} from "../model/index.js";
import type { Eid } from "../model/primitives.js";
import type { TickReason } from "../model/quick-look.js";
import type { RuleSummaryRule } from "../model/rule-summary.js";
import {
  type DeployRoleGeneration,
  dedupeEvents,
  type EventContext,
  normaliseCloudTrailRecord,
} from "../normalise/events.js";
import { errorInfo } from "../obs/errors.js";
import type { ObsLog } from "../obs/log.js";
import { admitsChangeRecords } from "../rules/change-records.js";
import { buildRuleCtx, parseRuleCtxInput } from "../rules/ctx.js";
import { type EngineResult, runEngine } from "../rules/engine.js";
import { rulesForPacks } from "../rules/index.js";
import type { InvariantId, SelfSignal } from "../rules/types.js";
import { laneStalled } from "../selfcheck/lane.js";
import type { HeldRead } from "../state/held.js";
import type { LaneHealth } from "./lane-health.js";
import { eventsOf } from "./pages.js";
import {
  type DescribeOutcome,
  type Describer,
  executeRefresh,
  planRefresh,
  REFRESH_TABLE,
  type RefreshEvent,
  type RefreshRun,
} from "./refresh.js";
import { ruleInputs } from "./rule-input.js";
import { ruleSummary } from "./rule-summary.js";
import { installAlarmPath, installHostingOf, keyedAlarmPath, keyedOwnRoles } from "./self.js";
import { TICK_WALL, type TickCall, type TickOutcome } from "./tick.js";
import type { CustomWake, CustomWakeInput } from "./tick-custom.js";
import { overlayEvidence, type TickRecords, tickCycleId } from "./tick-records.js";
import type { TickVulns } from "./tick-vulns.js";

// The tick's work: read the lane's events/ objects for the window, describe only what the window's writes named, and
// run the hourly rule families over what the lane saw, judged per event family.

/** The refresh runs inside the tick's p95 wall, leaving the rules their share of it. */
export const TICK_REFRESH_WALL_MS = Math.floor(TICK_WALL.p95_ms / 2);
/** A window longer than a day is read as a day: the sweep owns what is older. */
export const TICK_MAX_WINDOW_HOURS = 24;
const HOUR_MS = 3_600_000;
const BYTES_PER_TICK_READ = 512 * 1024 * 1024;
const LANE_READS_PER_TICK = 100_000;

/** What the tick knows of the estate it watches: the last full sweep's enabled regions and clusters. */
export interface TickScope {
  firstFullPending?: boolean;
  regions_by_account: Record<AccountId, Region[]>;
  clusters: ClusterRef[];
  /** The newest chained full run's state, for hourly checks that need state; null when none was read. */
  held: HeldRead | null;
}

export interface TickRulesInput {
  now: IsoDateTime;
  run_id: RunId;
  hub_account: AccountId;
  events: EventRecord[];
  receipts: CollectorReceipt[];
  scope: TickScope;
  /** The lane's per-name read of every account-region in scope. */
  event_families: { account: AccountId; region: Region; families: EventFamilyCoverage[] }[];
  /** the records this tick's refresh made of the resources the window's writes named, and the identities it removed. */
  records?: readonly EvidenceRecord[];
  gone?: readonly Eid[];
}

/** What the hourly rule families answered, as closed counts: no text from the estate. */
export interface TickRulesResult {
  evaluated: number;
  skipped: number;
  unobserved: number;
  findings: number;
  /** Rules that threw or failed their own contract. */
  errors: number;
  /** Findings the invariants refused, each alone. */
  rejected?: number;
  /** the state-mode pass over the held snapshot with the refreshed records laid over it. */
  state?: { evaluated: number; unobserved: number; findings: number; errors: number; rejected?: number } | null;
  /** The finding ids of both passes, for the trigger's dedupe against the boards; never logged. */
  ids?: readonly string[];
  summary?: readonly RuleSummaryRule[];
  inputs?: readonly { rule: string; events: number }[];
  failures?: readonly RuleFailure[];
  rejections?: readonly FindingRejection[];
}

export type TickRules = (input: TickRulesInput) => TickRulesResult;

export interface TickWorkDeps {
  clock: Clock;
  log: ObsLog;
  run_id: RunId;
  hub: { account: AccountId; region: Region };
  lane: LaneObjectReader;
  scope: () => Promise<TickScope>;
  families: readonly EventFamily[];
  /**
   * Whether the stacks selected recon reads: a fixed answer, or one read for
   * the estate in scope.
   */
  recon: boolean | ((scope: TickScope) => Promise<boolean | null>);
  eventContext: EventContext;
  describe: Describer;
  rules: TickRules;
  /** writes the cycle's records once (tick-records.ts) for the next run to file. */
  publish?: (rec: TickRecords) => Promise<boolean>;
  /** The lane's queue ages and last receipt, for LANE_STALLED (run/lane-health.ts). Absent: the check is not made. */
  health?: (now: number) => Promise<LaneHealth>;
  /** Moves the header's last AWS event to the lane's newest event when later (live-snapshot.ts advanceLastEvent). */
  lastEvent?: (at: IsoDateTime, now: number) => Promise<boolean>;
  /**
   * the re-match of the stored inventory against newer knowledge (run/tick-vulns.ts). Absent: not made. Given the
   * cycle id, it records the cycle's new matches once for the next full run (run/tick-vuln-hits.ts).
   */
  vulns?: (cycle: string) => Promise<TickVulns>;
  /**
   * The finding ids open on the held full board and on the newest change check's board. Read only when the rules found
   * something; a tick finding an id on neither asks for a log run (TickWorkResult.trigger). Absent: no trigger is asked.
   */
  open?: () => Promise<ReadonlySet<string>>;
  /** Existing customer findings confirmed on the console views, including the log board history. */
  openCustom?: () => Promise<ReadonlySet<string>>;
  custom?: (input: CustomWakeInput) => Promise<CustomWake>;
}

export interface TickWorkResult {
  outcome: TickOutcome;
  /** Closed tokens naming what kept the tick from `ok`; empty for `ok`. */
  reasons: TickReason[];
  lane: { objects: number; events: number; complete: boolean; status: CollectorReceipt["status"] } | null;
  refresh: { events: number; targets: number; run: RefreshRun } | null;
  /** what the refresh kept and whether the cycle's object is written; null when no refresh was made. */
  records: { made: number; gone: number; unrecorded: number; written: boolean | null } | null;
  rules: TickRulesResult | null;
  receipt: CollectorReceipt | null;
  /** What the tick's own checks found (LANE_STALLED): filed with the next sweep's self signals. */
  signals: SelfSignal[];
  /** the re-match's closed counts; null when the tick made none. */
  vulns?: TickVulns | null;
  /**
   * How many of the rules' findings no board holds (`fresh`), and whether the boards were read; null when no board check
   * was made. An unread board counts every finding as fresh: the trigger's gap bounds what that costs.
   */
  trigger?: { fresh: number; open_read: boolean; customOnly?: true } | null;
  /** The trail starts the lane holds from the window on: each asks for a log run, which no rule's finding does. */
  starts?: number;
}

export function windowHours(call: Pick<TickCall, "window">): number {
  const span = call.window.to - call.window.from + LANE_DELIVERY_BOUND_MINUTES * 60_000;
  return Math.min(TICK_MAX_WINDOW_HOURS, Math.max(1, Math.ceil(span / HOUR_MS)));
}

function laneContext(deps: TickWorkDeps, deadline_ms: number): ScopeContext {
  return laneReadContext(deps.run_id, deps.clock, deps.log, deps.hub.account, deps.hub.region, deadline_ms);
}

/** The scope a read of the lane's objects runs under: the hub's home region, on the tick's own read budget. */
export function laneReadContext(
  run_id: RunId,
  clock: Clock,
  log: ObsLog,
  account: AccountId,
  region: Region,
  deadline_ms: number,
): ScopeContext {
  return {
    run_id,
    account,
    region,
    clock,
    limiters: new RateLimiters(clock),
    retry: DEFAULT_RETRY,
    budget: {
      api_calls: new ApiCallBudget(LANE_READS_PER_TICK),
      bytes_per_collector: BYTES_PER_TICK_READ,
      deadline_ms,
    },
    log,
  };
}

/**
 * One tick's work. It never throws: a read that fails is `failed`, with the reason as a closed token.
 */
export async function runTickWork(deps: TickWorkDeps, call: TickCall): Promise<TickWorkResult> {
  const reasons: TickReason[] = [];
  const empty = (outcome: TickOutcome): TickWorkResult => ({
    outcome,
    reasons,
    lane: null,
    refresh: null,
    records: null,
    rules: null,
    receipt: null,
    signals: [],
  });
  let scope: TickScope;
  try {
    scope = await deps.scope();
  } catch {
    reasons.push("scope_unread");
    return empty("failed");
  }
  if (typeof deps.recon === "function" && (await deps.recon(scope).catch(() => null)) === null) {
    reasons.push("recon_unread");
  }
  const accounts = new Set<string>(Object.keys(scope.regions_by_account));
  accounts.add(deps.hub.account);
  const regions = new Set<string>(Object.values(scope.regions_by_account).flat());
  regions.add(deps.hub.region);

  const started = deps.clock.now();
  const now = new Date(started).toISOString();
  // The refresh sees the window's writes, plus those that were still in flight at the previous tick's horizon.
  const refreshFrom = call.window.from - LANE_DELIVERY_BOUND_MINUTES * 60_000;
  const events: EventRecord[] = [];
  const refreshable = new Map<string, TrailEvent>();
  const sink: PageSink = (page: RawPage) => {
    for (const raw of eventsOf(page)) {
      const r = normaliseCloudTrailRecord(raw, deps.eventContext);
      if (r.ok) events.push(r.record);
      const parsed = TrailEvent.safeParse(raw);
      if (!parsed.success) continue;
      const trail = parsed.data;
      // Only a write the table names is kept for the refresh; every other event is the rules' alone.
      if (!REFRESH_TABLE.has(`${trail.eventSource} ${trail.eventName}`) || trail.readOnly === true) continue;
      if (Date.parse(trail.eventTime) >= refreshFrom) refreshable.set(trail.eventID, trail);
    }
  };

  let lane: LaneObjectsResult;
  try {
    lane = await collectLaneObjects(laneContext(deps, started + TICK_WALL.hard_ms), { lane: deps.lane }, sink, {
      now,
      window_hours: windowHours(call),
      families: deps.families,
    });
  } catch {
    reasons.push("lane_unread");
    return empty("failed");
  }
  const laneOk = lane.receipt.status === "OK" && lane.complete;
  if (!laneOk) reasons.push("lane_incomplete");
  if (laneOk && lane.newest !== null && deps.lastEvent !== undefined) {
    await deps.lastEvent(lane.newest, started).catch((e: unknown) => {
      deps.log.warn("live.snapshot.failed", { code: "LIVE_SNAPSHOT_WRITE_FAILED", error: errorInfo(e) });
      return false;
    });
  }

  // The refresh: the envelope account of each event is the lane's, taken from the ids it returned.
  const accountOf = new Map<string, string | null>();
  for (const id of lane.lane_ids) {
    const at = id.indexOf(":");
    const event = id.slice(at + 1);
    accountOf.set(event, accountOf.has(event) ? null : id.slice(0, at));
  }
  const refreshEvents: RefreshEvent[] = [];
  for (const [id, event] of refreshable) {
    const account = accountOf.get(id);
    if (account != null) refreshEvents.push({ account, event });
  }
  const plan = planRefresh(refreshEvents, { accounts, regions });
  const refresh = await executeRefresh(plan, deps.describe, {
    clock: deps.clock,
    deadline_ms: started + TICK_REFRESH_WALL_MS,
    signal: call.signal,
  });
  if (!refresh.complete) reasons.push("refresh_incomplete");

  // The records the refresh made are kept once for the next run to file. Records that cannot be kept are records nobody
  // will judge: the tick is partial and says why, never clean.
  let written: boolean | null = null;
  if (refresh.records.length + refresh.gone.length > 0) {
    const rec: TickRecords = {
      v: 1,
      cycle: tickCycleId(started, deps.run_id),
      records: refresh.records,
      gone: refresh.gone,
    };
    written = deps.publish === undefined ? false : await deps.publish(rec).catch(() => false);
    if (!written) reasons.push("records_unwritten");
  }
  const recordsOf: TickWorkResult["records"] = {
    made: refresh.records.length,
    gone: refresh.gone.length,
    unrecorded: refresh.unrecorded,
    written,
  };

  // LANE_STALLED: the tick's check of the lane that fed it. A feed that could not be read is a reason, never a stall
  // and never a clean answer.
  const signals: SelfSignal[] = [];
  if (deps.health !== undefined) {
    const health = await deps.health(started).catch(() => null);
    if (
      health === null ||
      health.oldestAgeS.lane === null ||
      health.oldestAgeS.priority === null ||
      !health.receiptsRead ||
      health.starting ||
      (call.firstTick && scope.firstFullPending && health.lastReceiptEnded === null)
    )
      reasons.push("stall_unread");
    if (health !== null) {
      // An unread receipt listing cannot say the lane is quiet: the receipt age is then taken as fresh.
      const stalled = laneStalled({
        hub_account: deps.hub.account,
        home_region: deps.hub.region,
        now: started,
        oldestAgeS: health.oldestAgeS,
        lastReceiptEnded: health.receiptsRead ? health.lastReceiptEnded : started,
        firstCheckStarted: call.firstTick && scope.firstFullPending ? call.mark : undefined,
        starting: health.starting,
      });
      signals.push(...stalled.signals);
    }
  }

  // the stored inventory against the newest knowledge. Its answer never stops the rules; an unread one is a reason.
  let vulns: TickVulns | null = null;
  if (deps.vulns !== undefined) {
    vulns = await deps.vulns(tickCycleId(started, deps.run_id)).catch(() => null);
    // new matches the next run cannot date from this cycle are a partial tick, never a clean one.
    if (vulns?.recorded === "unwritten" || vulns?.published === "unwritten") reasons.push("vulns_unrecorded");
    if (vulns === null || vulns.status === "unread") reasons.push("vulns_unread");
    else
      deps.log.info("vulns.tick.matched", {
        status: vulns.status,
        resources: vulns.resources,
        affected: vulns.affected,
        new_matches: vulns.new_matches,
        source: vulns.source,
      });
    if (vulns === null || vulns.status === "unread") deps.log.warn("vulns.tick.unread", {});
  }

  const families = lane.families.map((f) => f.coverage);
  const event_families = Object.entries(scope.regions_by_account).flatMap(([account, list]) =>
    list.map((region) => ({ account: account as AccountId, region, families })),
  );
  const distinct = dedupeEvents(events);
  if ([...accountOf.values()].includes(null) || distinct.ambiguous > 0) reasons.push("event_identity_ambiguous");
  let rules: TickRulesResult | null = null;
  try {
    rules = deps.rules({
      now: now as IsoDateTime,
      run_id: deps.run_id,
      hub_account: deps.hub.account,
      events: distinct.events,
      receipts: [lane.receipt],
      scope,
      event_families,
      records: refresh.records,
      gone: refresh.gone,
    });
    if (rules.errors > 0) reasons.push("rules_errored");
    if ((rules.rejected ?? 0) > 0) reasons.push("findings_rejected");
  } catch {
    reasons.push("rules_failed");
  }
  const custom =
    (!laneOk && distinct.events.length === 0) || deps.custom === undefined || call.signal.aborted
      ? null
      : await deps
          .custom({ events: distinct.events, scope, hubAccount: deps.hub.account, now: started, signal: call.signal })
          .catch(() => ({ ids: [], incomplete: true }));
  const trigger = await freshOf(deps, rules, custom?.ids ?? []);
  if (custom?.incomplete || (custom !== null && custom.ids.length > 0 && trigger?.open_read !== true))
    reasons.push("custom_hits_incomplete");
  const starts = startsFrom(distinct.events, refreshFrom);
  if (rules === null)
    return {
      ...empty("partial"),
      lane: summary(lane),
      refresh: refreshOf(plan, refresh),
      records: recordsOf,
      receipt: lane.receipt,
      signals,
      vulns,
      trigger,
      ...(starts === 0 ? {} : { starts }),
    };
  return {
    outcome: reasons.length === 0 ? "ok" : "partial",
    reasons,
    lane: summary(lane),
    refresh: refreshOf(plan, refresh),
    records: recordsOf,
    rules,
    receipt: lane.receipt,
    signals,
    vulns,
    trigger,
    ...(starts === 0 ? {} : { starts }),
  };
}

/** The successful StartLogging calls naming a trail, made at or after `from`. */
export function startsFrom(events: readonly EventRecord[], from: number): number {
  return events.filter(
    (e) =>
      e.event_source === "cloudtrail.amazonaws.com" &&
      e.event_name === "StartLogging" &&
      e.error_code === undefined &&
      typeof (e.request.trail_h ?? e.resources.find((r) => r.type === "AWS::CloudTrail::Trail")?.arn_h) === "string" &&
      Date.parse(e.time) >= from,
  ).length;
}

// The rules' findings against the boards: only ids neither board holds ask for a run.
async function freshOf(
  deps: TickWorkDeps,
  rules: TickRulesResult | null,
  custom: readonly string[],
): Promise<TickWorkResult["trigger"]> {
  const ids = rules?.ids ?? [];
  if (ids.length === 0 && custom.length === 0) return null;
  const read = (port: TickWorkDeps["open"], count: number) =>
    count === 0 || port === undefined ? Promise.resolve(null) : port().catch(() => null);
  const [open, published] = await Promise.all([read(deps.open, ids.length), read(deps.openCustom, custom.length)]);
  if (deps.open === undefined && deps.openCustom === undefined) return null;
  const builtIn = deps.open === undefined ? [] : ids.filter((id) => !open?.has(id));
  // A read failure still wakes built-in rules, as before. Customer-only requests
  // require trustworthy board readback so a prolonged outage cannot spur scans.
  const customer = published === null ? [] : custom.filter((id) => !published.has(id));
  const fresh = new Set([...builtIn, ...customer]).size;
  return {
    fresh,
    open_read: (ids.length === 0 || open !== null) && (custom.length === 0 || published !== null),
    ...(fresh > 0 && builtIn.length === 0 ? { customOnly: true as const } : {}),
  };
}

function summary(lane: LaneObjectsResult): NonNullable<TickWorkResult["lane"]> {
  return {
    objects: lane.objects,
    events: lane.lane_ids.length,
    complete: lane.complete,
    status: lane.receipt.status,
  };
}

function refreshOf(
  plan: { events: number; targets: unknown[] },
  run: RefreshRun,
): NonNullable<TickWorkResult["refresh"]> {
  return { events: plan.events, targets: plan.targets.length, run };
}

/**
 * The tick's rules: the hourly families over the lane's window, and the state-mode pass of the records the refresh
 * made, laid over the held snapshot.
 */
export function hourlyRules(
  config: LoadedConfig,
  deployRoleGeneration: DeployRoleGeneration | null,
  keyed?: (value: string) => KeyedHash,
): TickRules {
  const packs = config.policy.rules.packs;
  const all = rulesForPacks(packs);
  const rules = all.filter((r) => r.mode.includes("log"));
  const stateRules = all.filter((r) => r.mode.includes("state"));
  return (i) => {
    const held = i.scope.held;
    const parsed = parseRuleCtxInput({
      clock: { now: i.now },
      run: {
        run_id: i.run_id,
        instance_id: config.config.instance_id,
        hub_account: i.hub_account,
        profile: "log",
        packs,
        cloudtrail_source: config.config.cloudtrail.source,
        ...(keyed === undefined
          ? {}
          : {
              ...keyedOwnRoles(
                {
                  partition: config.config.partition,
                  hub_account: i.hub_account,
                  accounts: Object.keys(i.scope.regions_by_account) as AccountId[],
                  state_bucket: config.config.state.bucket,
                  spoke_role_name: config.config.spoke_role_name,
                  deployRoleGeneration,
                  hosting: installHostingOf(config),
                },
                keyed,
              ),
              self_alarm_path_h: keyedAlarmPath(installAlarmPath({ state_bucket: config.config.state.bucket }), keyed),
            }),
      },
      evidence: [],
      changes: [],
      events: i.events,
      receipts: i.receipts,
      regions_by_account: i.scope.regions_by_account,
      clusters: i.scope.clusters,
      event_families: i.event_families,
      ...(held === null ? {} : { held }),
      policy: { policy: config.policy, allowlists: config.allowlists, hashes: config.hashes },
    });
    const out = runEngine(rules, buildRuleCtx(parsed.data), "detect");
    const summarise = (catalog: typeof all, engine: EngineResult, findings: EngineResult["findings"]) =>
      ruleSummary({ run_id: i.run_id, rules: catalog, engine, findings, ms: new Map() })
        .rules.filter((rule) => rule.checks.some((check) => check.outcome !== "skipped"))
        .map((rule) => ({ ...rule, checks: rule.checks.map((check) => ({ ...check, findings_open: null })) }));
    const summary = new Map(summarise(rules, out, out.findings).map((entry) => [entry.rule, entry]));
    const inputs = [...ruleInputs(rules, i.events, [])].map(([rule, row]) => ({ rule, events: row.events }));
    const failures = failuresOf(out);
    const rejections = rejectionsOf(out);
    // A coverage note says what a read could not see, never what changed, and a behavioral read is the hourly check's
    // (the change check drops both, diff/lifecycle.ts carry): neither asks for a run.
    const ids: string[] = out.findings
      .filter((f) => f.mode !== "meta" && f.mode !== "behavioral" && f.facts.declared_unobserved !== true)
      .map((f) => f.finding_id);
    const touched = (i.records?.length ?? 0) + (i.gone?.length ?? 0);
    let state: NonNullable<TickRulesResult["state"]> | null = null;
    if (touched > 0 && held !== null && held.status === "read") {
      const over = overlayEvidence(
        held.evidence,
        [{ v: 1, cycle: "", records: [...(i.records ?? [])], gone: [...(i.gone ?? [])] }],
        "",
      );
      const stateData = parseRuleCtxInput({
        ...parsed.data,
        run: { ...parsed.data.run, profile: "full" },
        evidence: over.evidence,
        receipts: [...held.receipts, ...i.receipts],
      });
      const pass = runEngine(stateRules, buildRuleCtx(stateData.data), "detect");
      const byEid = new Map(over.evidence.map((r) => [r.eid as string, r]));
      const own = pass.findings.filter(
        (f) => f.evidence.some((e) => over.eids.has(e.ref)) && admitsChangeRecords(f, (eid) => byEid.get(eid)),
      );
      ids.push(...own.map((f) => f.finding_id));
      for (const entry of summarise(stateRules, pass, own)) {
        const previous = summary.get(entry.rule);
        const stateChecks = new Map(
          entry.checks.filter((check) => check.outcome !== "skipped").map((check) => [check.id, check]),
        );
        summary.set(
          entry.rule,
          previous === undefined
            ? entry
            : {
                ...entry,
                checks: previous.checks.map((check) => stateChecks.get(check.id) ?? check),
              },
        );
      }
      state = {
        evaluated: pass.evaluated.length,
        unobserved: pass.unobserved.length,
        findings: own.length,
        errors: pass.errors.length,
        rejected: pass.rejected.length,
      };
      failures.push(...failuresOf(pass));
      rejections.push(...rejectionsOf(pass));
    }
    return {
      evaluated: out.evaluated.length,
      skipped: out.skipped.length,
      unobserved: out.unobserved.length,
      findings: out.findings.length + (state?.findings ?? 0),
      errors: out.errors.length + (state?.errors ?? 0),
      rejected: out.rejected.length + (state?.rejected ?? 0),
      state,
      ids,
      summary: [...summary.values()],
      inputs,
      failures,
      rejections,
    };
  };
}

// The error names a rule's throw can carry, as the engine tokens them; any other name is logged as "other".
export const RULE_ERROR_NAMES = Object.freeze([
  "Error",
  "TypeError",
  "RangeError",
  "ReferenceError",
  "SyntaxError",
  "RuleContract",
] as const);

export interface RuleFailure {
  rule: string;
  error: string;
}

export interface FindingRejection {
  rule: string;
  finding: string;
  invariants: InvariantId[];
  // The finding's own fields the schema refused.
  fields: string[];
}

/** The rules that threw or failed their own contract. */
export function failuresOf(r: Pick<EngineResult, "errors">): RuleFailure[] {
  return r.errors.map((e) => ({ rule: e.rule_id as string, error: e.error as string }));
}

/** Each finding the invariants refused, alone: its rule ran, and the rule's other findings stand. */
export function rejectionsOf(r: Pick<EngineResult, "rejected">): FindingRejection[] {
  return r.rejected.map((x) => ({
    rule: x.rule_id as string,
    finding: x.finding_id as string,
    invariants: [...new Set(x.violations.map((v) => v.invariant))],
    fields: [...new Set(x.violations.flatMap((v) => v.fields ?? []))],
  }));
}

export type { DescribeOutcome };
