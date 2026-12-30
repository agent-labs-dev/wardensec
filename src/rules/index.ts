import { type CalibrationReport, calibrateAll } from "../calibrate/severity.js";
import { assignGroups, buildGroups, type CorrelateOutput } from "../correlate/groups.js";
import type { RevocationPoint } from "../correlate/lineage.js";
import type { LifecycleObservation } from "../diff/lifecycle.js";
import { DEFAULT_REMINDERS, promoteReminders, type ReminderSettings, tellSeverityRises } from "../diff/lifecycle.js";
import { sameScope } from "../fieldpolicy/finding-value.js";
import {
  type CandidateGroup,
  type Finding,
  type IsoDateTime,
  type Pack,
  type RuleId,
  withoutChange,
} from "../model/index.js";
import { profileKeeps } from "../model/profile.js";
import { type AllowlistReport, decideAllowlists } from "../policy/allowlists.js";
import { applyClassAcceptances, applySuppressions, type SuppressionReport } from "../policy/bind.js";
import { NO_USE_ALERTS, type PolicyDeltaReport, type PolicySnapshot, policyDelta } from "../policy/delta.js";
import { inventoryScopes } from "../vulns/view.js";
import { admitsChangeRecords } from "./change-records.js";
import { V020 } from "./cognito/V-020.js";
import { V020A } from "./cognito/V-020a.js";
import { V001 } from "./core/V-001.js";
import { V002 } from "./core/V-002.js";
import { V003 } from "./core/V-003.js";
import { V004 } from "./core/V-004.js";
import { V006 } from "./core/V-006.js";
import { V008 } from "./core/V-008.js";
import { V009 } from "./core/V-009.js";
import { V010 } from "./core/V-010.js";
import { bucketUnjudged, V011 } from "./core/V-011.js";
import { V012 } from "./core/V-012.js";
import { V016 } from "./core/V-016.js";
import { V017 } from "./core/V-017.js";
import { V017A } from "./core/V-017a.js";
import { V018 } from "./core/V-018.js";
import { V019 } from "./core/V-019.js";
import { V019A } from "./core/V-019a.js";
import { V021 } from "./core/V-021.js";
import { V022 } from "./core/V-022.js";
import { V023 } from "./core/V-023.js";
import { V024 } from "./core/V-024.js";
import { V025 } from "./core/V-025.js";
import { V026 } from "./core/V-026.js";
import { V027 } from "./core/V-027.js";
import { V028 } from "./core/V-028.js";
import { V029 } from "./core/V-029.js";
import { V030 } from "./core/V-030.js";
import { V031 } from "./core/V-031.js";
import { V032 } from "./core/V-032.js";
import { V033 } from "./core/V-033.js";
import { V034 } from "./core/V-034.js";
import { V035 } from "./core/V-035.js";
import { V040 } from "./core/V-040.js";
import { dormantUseState, V041 } from "./core/V-041.js";
import { V043 } from "./core/V-043.js";
import { V044 } from "./core/V-044.js";
import { V045 } from "./core/V-045.js";
import { V052 } from "./core/V-052.js";
import { V100 } from "./core/V-100.js";
import { V005 } from "./crypto/V-005.js";
import { V007 } from "./crypto/V-007.js";
import { V036 } from "./crypto/V-036.js";
import { V038 } from "./crypto-signing/V-038.js";
import { buildRuleCtx, type RuleCtxData, withFeedback } from "./ctx.js";
import {
  customBoardFinding,
  customRuleShim,
  type EnabledWrittenRules,
  retiredRow,
  unreadRow,
} from "./custom/effective.js";
import type { CustomStepResult } from "./custom/engine.js";
import { customLaneFindings, type LaneHitsInput } from "./custom/lane-findings.js";
import { foldByFingerprint } from "./custom/pack-load.js";
import { PackRule, Wdc1Rule } from "./custom/types.js";
import { V037 } from "./edge/V-037.js";
import {
  type CustomRulesInput,
  type EngineResult,
  enforceInvariants,
  historyOf,
  type RuleTimer,
  runDetectStep,
  runEngine,
  unobservedCovers,
  unobservedFromBaseline,
} from "./engine.js";
import { ruleContractViolations } from "./invariants.js";
import { type CertificateKey, type ReadinessItem, watchReadiness } from "./posture/readiness.js";
import { V011A } from "./posture/V-011a.js";
import { V013 } from "./posture/V-013.js";
import { V013A } from "./posture/V-013a.js";
import { V014 } from "./posture/V-014.js";
import { V014A } from "./posture/V-014a.js";
import { V014B } from "./posture/V-014b.js";
import { V015 } from "./posture/V-015.js";
import { V015A } from "./posture/V-015a.js";
import { V051 } from "./posture/V-051.js";
import { isLateMetaCode } from "./selfcodes.js";
import {
  EMPTY_FEEDBACK,
  type EngineFeedback,
  type RejectedFinding,
  type Rule,
  type RuleCtx,
  type RuleError,
  type SelfSignal,
  type UnobservedScope,
} from "./types.js";
import { V046 } from "./vulns/V-046.js";
import { V047 } from "./vulns/V-047.js";
import { V048 } from "./vulns/V-048.js";
import { V049 } from "./vulns/V-049.js";
import { V050 } from "./vulns/V-050.js";

export * from "./build.js";
export * from "./catalog.js";
export * from "./ctx.js";
export * from "./engine.js";
export * from "./facts/index.js";
export * from "./fixtures.js";
export * from "./invariants.js";
export * from "./selfcodes.js";
export * from "./templates.js";
export * from "./types.js";
export {
  V001,
  V002,
  V003,
  V004,
  V005,
  V006,
  V007,
  V008,
  V009,
  V010,
  V011,
  V011A,
  V012,
  V013,
  V013A,
  V014,
  V014A,
  V014B,
  V015,
  V015A,
  V016,
  V017,
  V017A,
  V018,
  V019,
  V019A,
  V020,
  V020A,
  V021,
  V022,
  V023,
  V024,
  V025,
  V026,
  V027,
  V028,
  V029,
  V030,
  V031,
  V032,
  V033,
  V034,
  V035,
  V036,
  V037,
  V038,
  V040,
  V041,
  V043,
  V044,
  V045,
  V046,
  V047,
  V048,
  V049,
  V050,
  V051,
  V052,
  V100,
};

// Registry: implemented rules only, in id order (the phase-1 set, then the phase-2 rules built since). Catalog rows
// without an implementation are reported by gen-catalog, never stubbed here, so a missing rule is UNOBSERVED by absence
// rather than a RULE_ERROR every run.
export const RULES: readonly Rule[] = [
  V001,
  V002,
  V003,
  V004,
  V005,
  V006,
  V007,
  V008,
  V009,
  V010,
  V011,
  V011A,
  V012,
  V013,
  V013A,
  V014,
  V014A,
  V014B,
  V015,
  V015A,
  V016,
  V017,
  V017A,
  V018,
  V019,
  V019A,
  V020,
  V020A,
  V021,
  V022,
  V023,
  V024,
  V025,
  V026,
  V027,
  V028,
  V029,
  V030,
  V031,
  V032,
  V033,
  V034,
  V035,
  V036,
  V037,
  V038,
  V040,
  V041,
  V043,
  V044,
  V045,
  V046,
  V047,
  V048,
  V049,
  V050,
  V051,
  V052,
  V100,
];

// The rule pack a manifest names (rulepack_version), the catalogue the install ran under. It moves only when the
// catalogue gains a rule, and each rule added after the first pack names the pack that first shipped it, so a later
// build reads from an earlier manifest which rules that install already ran under.
export const FIRST_RULEPACK = "v0.1.0";
export const RULEPACK_VERSION = "v0.2.0";
export const RULES_FIRST_PACK: Readonly<Partial<Record<RuleId, string>>> = { "V-052": RULEPACK_VERSION };

function packOrder(pack: string): number[] {
  return pack.replace(/^v/, "").split(".").map(Number);
}

export function packAtOrBefore(a: string, b: string): boolean {
  const x = packOrder(a);
  const y = packOrder(b);
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d !== 0) return d < 0;
  }
  return true;
}

// The vendor rules the named pack shipped.
export function rulesShippedBy(
  pack: string,
  registry: readonly Rule[] = RULES,
  firstPack: Readonly<Partial<Record<string, string>>> = RULES_FIRST_PACK,
): Set<string> {
  return new Set(registry.map((r) => r.id).filter((id) => packAtOrBefore(firstPack[id] ?? FIRST_RULEPACK, pack)));
}

// The rules a manifest from before `rules_seen` never ran: their first findings take the BASELINE row. Read on exactly
// one run, the first under an image whose baseline manifest predates `rules_seen` (model/manifest.ts).
export const RULES_INTRODUCED_HERE: readonly RuleId[] = [
  "V-005",
  "V-006",
  "V-007",
  "V-011",
  "V-018",
  "V-019",
  "V-020",
  "V-023",
  "V-024",
  "V-028",
  "V-029",
  "V-030",
  "V-031",
  "V-033",
  "V-035",
  "V-036",
  "V-037",
  "V-038",
  "V-040",
  "V-046",
  "V-047",
  "V-048",
  "V-049",
  "V-050",
  "V-051",
  "V-052",
  "V-100",
];

export function rulesForPacks(packs: readonly Pack[], rules: readonly Rule[] = RULES): Rule[] {
  return rules.filter((r) => r.pack === "core" || packs.includes(r.pack));
}

export function ruleById(rules: readonly Rule[] = RULES): Map<RuleId, Rule> {
  return new Map(rules.map((r) => [r.id, r]));
}

export function registryViolations(rules: readonly Rule[] = RULES): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const r of rules) {
    if (seen.has(r.id)) out.push(`${r.id}: duplicate id`);
    seen.add(r.id);
    for (const v of ruleContractViolations(r)) out.push(`${r.id}: ${v}`);
  }
  return out;
}

export interface DetectionInput {
  // Discovery is independent of the per-cluster log read. A missing audit receipt cannot establish deletion.
  clusterListings?: readonly {
    account: string;
    region: string;
    api: "eks:ListClusters";
    status: string;
    clusters: number;
  }[];
  certificates?: readonly CertificateKey[];
  ctx: RuleCtxData;
  iamPosture?: RuleCtx["iamPosture"];
  rules?: readonly Rule[];
  // diff/lifecycle.ts hook (not owned here): rewrites NEW into PERSISTING/CHANGED/REOPENED/RESOLVED against the
  // baseline. Identity when absent.
  lifecycle?: (findings: Finding[], ctx: RuleCtx, observation: LifecycleObservation) => Finding[];
  baselinePolicy?: PolicySnapshot | null;
  // Pre-hashed revocation points (policy.revocations[] and auto-derived); the history's RESOLVED records with a
  // principal_h are always added.
  revocations?: readonly RevocationPoint[];
  window?: [IsoDateTime, IsoDateTime];
  // config digest.critical_reminder_days / high_reminder_days; the reminder cadence.
  reminders?: ReminderSettings;
  // Heap checkpoints (run/heap.ts): told each phase and each rule as it finishes, so the step record names where the
  // rules step peaked.
  mark?: (label: string) => void;
  // Times each rule of both phases (the per-run rule summary's `ms`); the caller's clock, never the engine's.
  time?: RuleTimer;
  // the effective customer rules (rules/custom/effective.ts, from the fold), run after the vendor rules over the same
  // snapshot (runDetectStep). Absent: none run.
  custom?: CustomRulesInput;
  // Which written rules are enabled, those of an empty set included. Absent: not known, and no row is retired.
  enabled?: EnabledWrittenRules;
  // What the sweep read of the lane's customer event rule hits over its window (rules/custom/lane-findings.ts). Absent:
  // the run read none, and event rules post nothing from the lane.
  customLane?: LaneHitsInput;
  // the identities the ticks touched. The context's held snapshot already has their records laid over it
  // (run/steps/rules.ts).
  tick?: { eids: ReadonlySet<string> };
}

export interface DetectionOutput {
  readiness: ReadinessItem[];
  findings: Finding[];
  groups: CandidateGroup[];
  correlation: CorrelateOutput;
  allowlists: AllowlistReport;
  calibration: CalibrationReport;
  suppression: SuppressionReport;
  delta: PolicyDeltaReport;
  engine: EngineResult;
  feedback: EngineFeedback;
  // what the customer rules did this run; null when none ran.
  custom: CustomStepResult | null;
}

function merge(a: EngineResult, b: EngineResult): EngineResult {
  return {
    findings: [...a.findings, ...b.findings],
    errors: [...a.errors, ...b.errors],
    rejected: [...a.rejected, ...b.rejected],
    unobserved: [...a.unobserved, ...b.unobserved],
    skipped: [...a.skipped, ...b.skipped],
    evaluated: [...a.evaluated, ...b.evaluated],
    needs: [...a.needs, ...b.needs],
  };
}

/**
 * the state rules over the held snapshot with the ticks' records laid over it, as a full run would judge them, with the
 * full run's receipts vouching for what the snapshot read. A finding the invariants refuse there is refused alone and
 * named, and a rule that throws there is a rule error of the run, as in a full run.
 */
function tickStateFindings(
  rules: readonly Rule[],
  data: RuleCtxData,
  tick: NonNullable<DetectionInput["tick"]>,
): { findings: Finding[]; rejected: RejectedFinding[]; errors: RuleError[] } {
  const held = data.held;
  if (tick.eids.size === 0 || held === undefined || held.status !== "read")
    return { findings: [], rejected: [], errors: [] };
  const stateRules = rules.filter((r) => r.mode.includes("state"));
  const ctx = buildRuleCtx({
    ...data,
    run: { ...data.run, profile: "full" },
    evidence: [...held.evidence],
    // A cell this run skipped by its profile (a change check reads no ec2 or iam) vouches for nothing: the held run's
    // receipt for it does.
    receipts: [...data.receipts.filter((r) => r.status !== "SKIPPED"), ...held.receipts],
  });
  const out = runEngine(stateRules, ctx, "detect");
  const byEid = new Map(held.evidence.map((r) => [r.eid as string, r]));
  return {
    findings: out.findings.filter(
      (f) =>
        f.mode === "state" &&
        f.evidence.some((e) => tick.eids.has(e.ref)) &&
        admitsChangeRecords(f, (eid) => byEid.get(eid)),
    ),
    rejected: out.rejected,
    errors: out.errors,
  };
}

// The run's rule errors: its own pass's, then each rule the tick pass alone saw throw, once.
function withTickErrors(own: readonly RuleError[], tick: readonly RuleError[]): RuleError[] {
  const named = new Set<string>(own.map((e) => e.rule_id));
  const out = [...own];
  for (const e of tick) {
    if (named.has(e.rule_id)) continue;
    named.add(e.rule_id);
    out.push(e);
  }
  return out;
}

function absentFromListing(f: Finding, ctx: RuleCtx, listings: DetectionInput["clusterListings"]): boolean {
  if (!f.cluster || !f.region || !listings) return false;
  const matches = listings.filter((l) => l.account === f.account && sameScope(l.region, f.region));
  const listing = matches[0];
  if (matches.length !== 1 || listing?.api !== "eks:ListClusters" || listing.status !== "OK") return false;
  const clusters = ctx.coverage.clusters.filter((c) => c.account === f.account && c.region === listing.region);
  return clusters.length === listing.clusters && !clusters.some((c) => sameScope(c.name, f.cluster));
}

// in one pure call: rules → lifecycle → correlator → allowlists → calibration → policy delta → suppressions → reminders
// → invariants → meta rules.
function inspectorRead(ctx: RuleCtx, f: Finding): boolean {
  return ctx.snapshot.byKind("insp.status").some((r) => r.source.account === f.account && r.source.region === f.region);
}

export function runDetection(input: DetectionInput): DetectionOutput {
  const rules = rulesForPacks(input.ctx.run.packs, input.rules ?? RULES);
  const data = input.ctx;
  const tick = input.tick === undefined ? null : tickStateFindings(rules, data, input.tick);
  const mark = input.mark ?? ((_label: string): void => undefined);
  let ctx: RuleCtx = {
    ...buildRuleCtx(data),
    ...(input.iamPosture === undefined ? {} : { iamPosture: input.iamPosture }),
  };
  const now = ctx.clock.now;
  mark("detect:indexed");

  // the vendor rules first, complete; then the written customer rules over the same snapshot (engine.ts runDetectStep).
  const step = runDetectStep(rules, ctx, input.custom, mark, input.time);
  const custom = step.custom;
  const customEntries = input.custom?.custom ?? [];
  const packEntries = input.custom?.pack ?? [];
  // a pack rule that graduated into code runs in both places until a pack retires it; the code rule keeps its
  // fingerprint, so the one record raised twice is the code rule's finding, and the pack's is folded into it.
  const packFolded = foldByFingerprint(
    step.engine.findings.map((f) => f.fingerprint),
    (custom?.findings ?? []).filter((cf) => cf.provenance === "pack"),
  );
  const customFindings = [
    ...(custom?.findings ?? []).filter((cf) => cf.provenance !== "pack"),
    ...packFolded.kept,
  ].flatMap((cf) => {
    const f = customBoardFinding(cf, cf.provenance === "pack" ? packEntries : customEntries, ctx.snapshot, now);
    return f === null ? [] : [f];
  });
  // The lane's hits of the customer event rules, as CR- findings citing this run's own events.
  const lane =
    input.customLane === undefined || customEntries.length === 0
      ? null
      : customLaneFindings({
          lane: input.customLane,
          read_calls_on: input.custom?.read_calls_on ?? false,
          entries: customEntries,
          events: ctx.events.filter((e) =>
            e.region === "global"
              ? Object.hasOwn(ctx.coverage.regions_by_account, e.account)
              : ctx.coverage.regions_by_account[e.account]?.includes(e.region) === true,
          ),
          previous: new Set(ctx.history.baseline.map((f) => f.fingerprint)),
          now,
          hub_account: ctx.run.hub_account,
        });
  // A lane hit is a call: history by its time, as the engine decides it for every rule's finding.
  if (lane !== null) customFindings.push(...lane.findings.map((f) => historyOf(f, ctx.run.watching_since)));

  const detect: EngineResult =
    custom === null
      ? step.engine
      : {
          ...step.engine,
          findings: [...step.engine.findings, ...customFindings],
          evaluated: [
            ...step.engine.evaluated,
            // the adopted pack's rules enter under their P-nnn ids, so the shadow ledger starts each new one in shadow
            // for rules.shadow_days, like every rule new to the install.
            ...(custom.pack.evaluated as RuleId[]),
            ...(custom.custom.evaluated as RuleId[]),
            // An event rule ran in the lane; the run vouches for it only when it read the lane's hits.
            ...(lane === null
              ? []
              : (custom.lane as RuleId[]).filter(
                  (id) =>
                    !lane.unobserved.some((u) => u.rule_id === id) &&
                    (input.customLane?.stream?.rules.has(id) || !input.customLane?.unread),
                )),
          ],
          unobserved: [
            ...step.engine.unobserved,
            ...(lane?.unobserved ?? []),
            ...custom.unobserved
              .filter((u) => (u.provenance === "pack" ? /^P-[0-9]{3}$/ : /^CR-[0-9]{3}$/).test(u.rule_id))
              .map((u) => ({
                rule_id: u.rule_id as RuleId,
                need: u.need,
                // A rule held by its own budget, refusal or staleness reads as an error of its own, never as clean.
                status: (u.status === "BUDGET" || u.status === "INVALID" || u.status === "STALE"
                  ? "FAILED"
                  : u.status) as UnobservedScope["status"],
                ...(u.scope === undefined ? {} : { scope: u.scope }),
              })),
          ],
        };
  // The registry the invariants judge by: the vendor rules and a shim per customer rule (rules/custom/effective.ts).
  const registry = new Map(ruleById(rules));
  for (const e of customEntries) {
    const r = Wdc1Rule.safeParse(e.body);
    if (r.success) registry.set(r.data.id, customRuleShim(r.data));
  }
  for (const e of packEntries) {
    const r = PackRule.safeParse(e.body);
    if (r.success) registry.set(r.data.id, customRuleShim(r.data));
  }
  // a `log` run keeps the log-shaped findings its rules emitted and nothing of posture — before the lifecycle, so a
  // state finding never enters this profile's board even as NEW-then-dropped.
  const kept = detect.findings.filter((f) => profileKeeps(data.run.profile, f.mode));
  if (tick !== null) kept.push(...tick.findings);
  // The open rows of a written rule turned off or edited since leave the board before anything judges the board: the rule
  // that made them is not there to do it. A row raised again under the same fingerprint (a pack rule that became a code
  // rule) stands.
  const raised = new Set(kept.map((f) => f.fingerprint));
  const enabled = input.enabled;
  const retired = new Set(
    enabled === undefined
      ? []
      : ctx.history.baseline
          .filter((b) => retiredRow(b, enabled) && !raised.has(b.fingerprint))
          .map((b) => b.fingerprint),
  );
  if (retired.size > 0)
    ctx = {
      ...ctx,
      history: { ...ctx.history, baseline: ctx.history.baseline.filter((b) => !retired.has(b.fingerprint)) },
    };
  const failedRules = new Set(
    [...detect.errors, ...detect.rejected, ...(tick?.errors ?? []), ...(tick?.rejected ?? [])].map(
      (fault) => fault.rule_id,
    ),
  );
  const expired = new Set<string>();
  const unobserved = new Set(
    ctx.history.baseline
      .filter((b) => {
        // Nothing ran the rule of this row, so its silence is no answer: held before any window can close it.
        if (unreadRow(b, enabled) && !raised.has(b.fingerprint)) return true;
        // Inspector's state is written only when it was read: with no record of it, nothing says a service is on again.
        if (b.rule_id === "V-024" && b.facts.check === "INSPECTOR_OFF" && !inspectorRead(ctx, b)) return true;
        if (bucketUnjudged(ctx, b)) return true;
        // Inventory gap reports can span several alternative sources. Judge the actual source of this finding.
        const proof = inventoryScopes(b, ctx.vulns?.cells);
        if (proof === null) return true;
        if (proof && detect.unobserved.some((u) => !u.scope && unobservedCovers(u, b))) return true;
        if (proof) return false;
        if (b.rule_id !== "V-029" && b.rule_id !== "V-030")
          return detect.unobserved.some((u) => unobservedCovers(u, b));
        const own = ctx.coverage
          .receiptsFor("eks-audit", b.account)
          .filter((r) =>
            r.cluster === undefined
              ? !r.region || r.region === "global" || sameScope(r.region, b.region)
              : sameScope(r.cluster, b.cluster) && (!r.cluster_region || sameScope(r.cluster_region, b.region)),
          );
        const gaps = detect.unobserved.filter((u) => unobservedCovers(u, b));
        if (gaps.some((u) => !detect.auditReceiptGaps?.has(u))) return true;
        if (own.length && own.every((r) => r.cluster && r.cluster_region && r.status === "OK")) return gaps.length > 0;
        const excluded =
          own.length > 0 &&
          own.every((r) => r.cluster && r.cluster_region && r.status === "SKIPPED" && r.reason === "ByPolicy");
        const deleted = !own.length && absentFromListing(b, ctx, input.clusterListings);
        const last = typeof b.facts.last_call_at === "string" ? b.facts.last_call_at : b.last_seen;
        if ((excluded || deleted) && input.window && Date.parse(last) < Date.parse(input.window[0])) {
          expired.add(b.fingerprint);
          return false;
        }
        return true;
      })
      .map((f) => f.fingerprint),
  );
  const observation: LifecycleObservation = {
    failedRules,
    unobserved,
    ...(retired.size === 0 ? {} : { retired }),
    ...(ctx.vulns ? { vulnCells: ctx.vulns.cells } : {}),
    checkNeeds: (f) => registry.get(f.rule_id)?.checks?.find((c) => c.id === f.facts.check)?.needs,
  };
  let findings = input.lifecycle !== undefined ? input.lifecycle(kept, ctx, observation) : kept;
  mark("detect:lifecycle");
  const unobservedFindings = unobservedFromBaseline(ctx.history.baseline, findings, detect.unobserved).filter(
    (f) => !expired.has(f.fingerprint),
  );

  const revocations: RevocationPoint[] = [
    ...(input.revocations ?? []),
    ...(ctx.history.revocations ?? []),
    ...ctx.history.resolved.flatMap((r) =>
      r.principal_h !== undefined ? [{ h: r.principal_h, revoked_at: r.resolved_at }] : [],
    ),
  ];
  const window: [IsoDateTime, IsoDateTime] = input.window ?? [now, now];
  const correlation = buildGroups({
    findings,
    events: ctx.events,
    evidence: ctx.snapshot.evidence,
    revocations,
    window,
  });
  findings = assignGroups(findings, correlation.assignments);
  mark("detect:correlated");

  const allowlists = decideAllowlists(findings, ctx.events, {
    policy: ctx.policy.policy,
    allowlists: ctx.policy.allowlists,
  });
  const calibration = calibrateAll(findings, allowlists.decisions, data.run.packs);
  const current: PolicySnapshot = {
    hashes: ctx.policy.hashes,
    suppressions: ctx.policy.suppressions,
    allowlists: ctx.policy.allowlists,
  };
  // What V-041 saw of the use behind its CRITICAL use alerts this run: a board alert that ended because the identity is
  // gone, its use aged out, or the rule did not decide was not ended by a policy edit (policy/delta.ts).
  const useAlerts = detect.evaluated.includes(V041.id) ? dormantUseState(ctx) : NO_USE_ALERTS;
  const delta = policyDelta(
    current,
    input.baselinePolicy ?? null,
    calibration.findings,
    ctx.history.baseline,
    useAlerts,
  );
  const board = new Map(ctx.history.baseline.map((b) => [b.fingerprint, b]));
  const suppression = applySuppressions(calibration.findings, ctx.policy.suppressions, now, {
    records: ctx.snapshot,
    baseline: board,
    changeOf: ctx.diff.byEid,
  });
  // Console class decisions after the fingerprint-bound ones: a finding a suppression already holds keeps that id.
  const classed = applyClassAcceptances(suppression.findings, ctx.policy.class_acceptances ?? [], now, board);
  // After calibration and policy: the severity compared is the one the board shows, and a silenced row stays silent.
  const risen = tellSeverityRises(classed.findings, ctx.history.baseline, now);
  const reminded = promoteReminders(
    risen,
    input.reminders ?? DEFAULT_REMINDERS,
    now,
    new Map(ctx.history.baseline.map((b) => [b.fingerprint, b.age_days])),
  );
  const summary = delta.summary;
  // A held row of a written rule nothing loaded has no rule to be judged by. It is not a fault of that rule.
  const unruled = (f: Finding) => f.state === "UNOBSERVED" && !registry.has(f.rule_id) && unreadRow(f, enabled);
  const final = enforceInvariants(
    reminded.filter((f) => !unruled(f)),
    registry,
    ctx,
    input.tick?.eids,
  );
  final.accepted.push(...reminded.filter(unruled));
  if (final.rejected.length) {
    const rejected = new Set(final.rejected.map((r) => r.rule_id));
    final.accepted = final.accepted.filter((f) => !(rejected.has(f.rule_id) && f.state === "RESOLVED"));
    const accepted = new Set([...final.accepted, ...unobservedFindings].map((f) => f.fingerprint));
    for (const b of ctx.history.baseline) {
      if (b.state === "RESOLVED" || !rejected.has(b.rule_id) || accepted.has(b.fingerprint)) continue;
      const { suppression: _suppression, resolved_at: _resolved, ...held } = withoutChange(b);
      unobservedFindings.push({ ...held, state: "UNOBSERVED" });
    }
  }
  mark("detect:policy");

  const errors = withTickErrors(detect.errors, tick?.errors ?? []);
  const feedback: EngineFeedback = {
    errors,
    rejected: [...detect.rejected, ...(tick?.rejected ?? []), ...final.rejected],
    unobserved: detect.unobserved,
    skipped: detect.skipped,
    orphan_suppressions: suppression.orphans,
    policy_delta: summary,
  };
  const metaCtx = withFeedback(ctx, feedback);
  const meta = runEngine(
    rules,
    custom === null || custom.signals.length + (lane?.signals.length ?? 0) === 0
      ? metaCtx
      : {
          ...metaCtx,
          self: { ...metaCtx.self, signals: [...metaCtx.self.signals, ...custom.signals, ...(lane?.signals ?? [])] },
        },
    "meta",
    mark,
    input.time,
  );
  const metaFindings = calibrateAll(meta.findings, new Map(), data.run.packs).findings;

  return {
    readiness: watchReadiness(ctx.snapshot, input.certificates, ctx.coverage.receipts),
    findings: [...final.accepted, ...unobservedFindings, ...metaFindings],
    groups: correlation.groups,
    correlation,
    allowlists,
    calibration,
    suppression,
    delta: { ...delta, summary },
    engine: merge({ ...detect, errors }, meta),
    feedback,
    custom,
  };
}

// ---------------------------------------------------------------------------------------------------------------
//
// Late meta.

export interface LateMetaInput {
  // The rules step's input. Late meta reads its clock, run, receipts, coverage, policy and history; never its records.
  ctx: RuleCtxData;
  signals: readonly SelfSignal[];
  // The lifecycle against yesterday's late-meta board entries (run/analyse.ts). Identity when absent.
  lifecycle?: (findings: Finding[], ctx: RuleCtx, observation: LifecycleObservation) => Finding[];
}

export interface LateMetaOutput {
  findings: Finding[];
  rejected: RejectedFinding[];
  errors: EngineResult["errors"];
}

// A board entry late meta owns: V-025's, on a late-meta code. The rules step's meta lifecycle leaves these alone.
export function isLateMetaFinding(f: Pick<Finding, "rule_id" | "facts">): boolean {
  return f.rule_id === V025.id && typeof f.facts.code === "string" && isLateMetaCode(f.facts.code);
}

// The rules step's input with the estate's records dropped: late meta reads none of them, and the step that holds this
// across the model step should not hold the snapshot with it.
export function lateMetaBase(data: RuleCtxData): RuleCtxData {
  return {
    ...data,
    evidence: [],
    changes: [],
    events: [],
    aggregates: null,
    self: { signals: [], learning_families: [] },
  };
}

export function runLateMeta(input: LateMetaInput): LateMetaOutput {
  const base = lateMetaBase(input.ctx);
  const late = input.signals.filter((s) => isLateMetaCode(s.code));
  // No early return on an empty list: the lifecycle still has to resolve yesterday's late lines.
  const ctx = buildRuleCtx({ ...base, self: { signals: late, learning_families: [] } }, EMPTY_FEEDBACK);
  const meta = runEngine([V025], ctx, "meta");
  const kept = calibrateAll(meta.findings.filter(isLateMetaFinding), new Map(), base.run.packs).findings;
  const failedRules = new Set([...meta.errors, ...meta.rejected].map((fault) => fault.rule_id));
  const lived = input.lifecycle !== undefined ? input.lifecycle(kept, ctx, { failedRules }) : kept;
  const final = enforceInvariants(lived, ruleById([V025]), ctx);
  return { findings: final.accepted, rejected: [...meta.rejected, ...final.rejected], errors: meta.errors };
}

export const AREA_INDEX = {
  area: "The rule catalog, the rules, their fixtures and the self codes.",
  short: "Rule catalog and rules",
  tests: "beside the code; `fixtures/rules/` holds the recorded cases",
} as const;
