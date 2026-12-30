import { LANES } from "../authority/kernel/policykeys/model-target.js";
import { budgetTruncations, scanLimits } from "../collectors/budget.js";
import { applyC8, c9CopiesOf, settleC9Homes } from "../collectors/controls.js";
import { rollAggregates } from "../diff/aggregates.js";
import { applyMassGone, diffEvidence, withoutRecords } from "../diff/evidence.js";
import type { LifecycleObservation } from "../diff/lifecycle.js";
import { computeLifecycle, filedBy, type LifecycleOutput, madeBy, promoteReminders } from "../diff/lifecycle.js";
import { currentSignedModelRoute, type SignedRouteFold } from "../gate/derived/agent-models.js";
import { canaryValues } from "../llm/canary.js";
import { type ProjectionInput, projectableValue, withoutApiVersion } from "../llm/project.js";
import type { StageResult, StageStatus } from "../llm/stage.js";
import { FINDING_CLAIMS_MAX, verifyOrder } from "../llm/verify.js";
import { SERVICE_ACCOUNT_IDENTITY, type WardenConfig } from "../model/config.js";
import type { KeyedHash, LoadedConfig, UnwatchedPlaces } from "../model/index.js";
import {
  type CandidateGroup,
  type ClusterRef,
  type CollectorReceipt,
  clusterObservation,
  clusterScopeKey,
  type DeclaredGap,
  EVENT_FAMILIES,
  type EventFamily,
  type EventRecord,
  type EvidenceProjection,
  type EvidenceRecord,
  type Finding,
  type IsoDateTime,
  NO_OPERATORS,
  type PolicyDeltaSummary,
  type ProjectionValue,
  type RuleId,
  receiptScopeKey,
  Token as TokenSchema,
  tokenOr,
} from "../model/index.js";
import { stateKeys } from "../model/manifest.js";
import type { RunProfile } from "../model/profile.js";
import { type ReadKind, verifiedReadCalls } from "../model/read-calls.js";
import { MEASURE_MAX_PER_RUN, MEASURE_REQUEST_WINDOW_MS } from "../model/run-request.js";
import { emberDecisions, emberViewOf } from "../normalise/ember-observation.js";
import { type DeployRoleGeneration, installDeployersOf } from "../normalise/events.js";
import { resourceEntry } from "../normalise/evidence.js";
import { globRegistriesFor } from "../normalise/globs.js";
import { priorTrails } from "../normalise/trail.js";
import { errorInfo } from "../obs/errors.js";
import { logId } from "../obs/fields.js";
import { untrusted } from "../obs/untrusted.js";
import type { PolicySnapshot } from "../policy/delta.js";
import { applyShadow, precisionSignals, type RuleStatusPolicy, reviewMarks, ruleStatuses } from "../policy/shadow.js";
import { scopeGapSignals } from "../rules/coverage/unwatched.js";
import {
  type EffectiveCustomRules,
  type EnabledVersions,
  type EnabledWrittenRules,
  effectiveCustomRules,
  enabledIn,
} from "../rules/custom/effective.js";
import type { CustomEntry } from "../rules/custom/engine.js";
import { baselinesFromAggregates } from "../rules/custom/event-eval.js";
import { FIELD_TABLE, FIELDS_SHA256 } from "../rules/custom/fields.js";
import type { LaneHitsInput } from "../rules/custom/lane-findings.js";
import { streamAnswers } from "../rules/custom/stream-events.js";
import { Wdc1Rule } from "../rules/custom/types.js";
import { earlierTables, RulesUpgradeRecord, upgradeOnRelease } from "../rules/custom/upgrade.js";
import { signingApiRefs } from "../rules/iam/privilege.js";
import {
  FIRST_RULEPACK,
  isLateMetaCode,
  isLateMetaFinding,
  lateMetaBase,
  parseRuleCtxInput,
  RULES,
  RULES_INTRODUCED_HERE,
  type RuleCtxData,
  type RuleTimer,
  ruleById,
  rulesShippedBy,
  runDetection,
  runLateMeta,
} from "../rules/index.js";
import type { Rule, RunInfo, SelfSignal } from "../rules/types.js";
import { evaluateConsoleEdge, holdUnobservedEdge } from "../selfcheck/console-edge.js";
import { evaluateDeadman } from "../selfcheck/deadman.js";
import { evaluateDeployment, evaluateTickSchedule } from "../selfcheck/deployment.js";
import { profileReceipts } from "../selfcheck/profile-scope.js";
import { evaluateProxyAllowlist } from "../selfcheck/proxy.js";
import type { SelfCheckReceipt } from "../selfcheck/receipt.js";
import type { PreflightResponse } from "../sink/protocol.js";
import { baselineView } from "../state/manifest.js";
import { waitingReceipts } from "./authority.js";
import { eventWindowOf } from "./collect.js";
import {
  type Composition,
  compositionOf,
  degrade,
  eventFamiliesOf,
  hasComposition,
  instanceStore,
} from "./composition.js";
import { defendUnobserved } from "./defend-checks.js";
import { keyedDefendSessions } from "./defend-own.js";
import { projectEventPolicy } from "./event-policy.js";
import { memoryNow, stateAfterLateMeta, worstState } from "./exit.js";
import { scanProposals } from "./known-good.js";
import { installKubeWorks, keyedKubeWorks } from "./kube-own.js";
import { readLaneCustomHits } from "./lane-custom-hits.js";
import { laneSourced, type Stage } from "./lifecycle.js";
import { elsewhereOf } from "./log-announced.js";
import { recordPqReadiness } from "./pq-readiness-record.js";
import { principalTiersOf } from "./privilege-tiers.js";
import { runQuiet } from "./quiet.js";
import { ruleInputs } from "./rule-input.js";
import { absentReadReceipt, failedReadReceipt, recordReadReceipt, scanRead } from "./scan-read.js";
import { intervalCeilingSeconds } from "./schedule.js";
import type { CoverageIssue, ScopePlan } from "./scope.js";
import { installAlarmPath, installHostingOf, installPrincipals, keyedAlarmPath, keyedOwnRoles } from "./self.js";
import { signedPolicies } from "./self-policies.js";
import { type StageDeps, unwatchedOf, watchingOf } from "./steps/common.js";
import { readsOf, ruleReadCalls } from "./trail-source.js";
import { loadVendorPack, packRefusal, type StockedPacks, vendorPackOf } from "./vendor-pack.js";

// The evidence diff, the rules' view of the aggregates, the rule engine behind the lifecycle hook, and the model stage
// over the delta's lineage groups.

// The first receipt is the inventory for this scope. Later reads (such as the console setup check)
// are independent and must never inherit the inventory's item count.
const countScope = (r: CollectorReceipt) => `${r.collector}|${receiptScopeKey(r)}`;

// The diff can breach its 5 s wall on a live estate while the same inputs replay in milliseconds, so the step record
// says where the time went.
export function diffStage(): Stage {
  return (ctx, a) => {
    const c = compositionOf(a);
    const plan = a.plan;
    if (plan === undefined || c.baseline === null) throw new Error("baseline missing before the diff");
    const t0 = performance.now();
    const timings: Record<string, number> = {};
    const phases: Record<string, number> = {};
    let last = t0;
    const lap = (name: string): void => {
      const now = performance.now();
      timings[name] = Math.round(now - last);
      last = now;
    };
    ctx.log.info("diff.started", { heap_mb: memoryNow().heap_mb });
    const view = baselineView(c.baseline, c.baselineSnapshot);
    lap("baseline_view_ms");
    const baselineReceipts = c.baseline.manifest?.coverage.receipts;
    const diff = diffEvidence({
      current: a.evidence,
      baseline: view.evidence,
      receipts: [...plan.receipts, ...a.receipts],
      ...(baselineReceipts === undefined ? {} : { baselineReceipts }),
      events: a.events,
      ...(c.rekey === undefined ? {} : { rekey: c.rekey }),
      now: Date.parse(ctx.run.started),
      hubAccount: plan.hub_account,
      trace: (phase, ms) => {
        phases[`diff_${phase}_ms`] = ms;
      },
    });
    if (c.notes.includes("BASELINE_UNREAD")) {
      diff.changes = [];
      diff.byEid = new Map();
      diff.counts = { new: 0, gone: 0, changed: 0, rotated: 0, unchanged: 0, unobserved: diff.currentByEid.size };
    }
    lap("diff_evidence_ms");
    // The lifecycle's records are in the diff's baseline map; the rest would otherwise ride along to the end of the run.
    const snapshotRecords = c.baselineSnapshot?.evidence.length ?? 0;
    c.baselineSnapshot = null;
    let receipts = applyMassGone(a.receipts, diff);
    const baselineItems = new Map<string, number | null>();
    for (const r of baselineReceipts ?? []) {
      const key = countScope(r);
      if (!baselineItems.has(key)) baselineItems.set(key, r.status === "OK" ? r.items : null);
    }
    receipts = receipts.map((r) => {
      const key = countScope(r);
      const count = baselineItems.get(key) ?? null;
      baselineItems.delete(key);
      return applyC8(r, count);
    });
    receipts = settleC9Homes(receipts, c9CopiesOf(a.evidence));
    lap("controls_ms");
    a.receipts = receipts;
    a.changes = diff.changes;
    // The vacuous BOOTSTRAP verdict belongs to no receipt: counted with the standalone controls.
    a.controls.push(...diff.c4.filter((v) => v.collector === null).map((v) => v.result));
    c.diff = diff;
    const now = new Date(ctx.run.clock.now()).toISOString();
    // For the rules only: in memory, unfiltered, so today's novelty is still seen.
    c.todayRaw = rollAggregates({
      ...(c.previousHistory ? { previousHistory: c.previousHistory } : {}),
      previous: c.previousAggregates,
      date: now.slice(0, 10),
      events: a.events,
      receipts,
      fingerprintKeyId: c.policy.keyring.keyId,
      ...(c.rekey === undefined ? {} : { rekey: c.rekey }),
      // Where each event read ended and what drained: the completeness of today and of the day this read re-read.
      scopes: c.eventScopes,
    });
    lap("aggregates_ms");
    ctx.log.info("diff.totals", {
      ...diff.counts,
      c4: diff.c4.length,
      mass_gone: diff.massGone.length,
      warm_days: c.todayRaw.aggregates.warm_days,
      // Released after the view: baseline records the diff kept for the lifecycle, and the snapshot's total.
      baseline_held: diff.baselineByEid.size,
      baseline_snapshot_released: snapshotRecords,
      ...timings,
      ...phases,
      total_ms: Math.round(performance.now() - t0),
      ...memoryNow(),
    });
    return Promise.resolve({});
  };
}

// A declared gap costs no finding on the day it is true, which is exactly why the set has to be watched.
export function declaredDelta(
  receipts: readonly CollectorReceipt[],
  baseline: readonly CollectorReceipt[] | undefined,
): SelfSignal[] {
  if (baseline === undefined) return [];
  const key = (r: CollectorReceipt, subject: string) => `${r.collector}|${receiptScopeKey(r)}|${subject}`;
  const before = new Map<string, DeclaredGap>();
  for (const r of baseline) for (const d of r.declared ?? []) before.set(key(r, d.subject), d);
  const out: SelfSignal[] = [];
  for (const r of receipts) {
    for (const d of r.declared ?? []) {
      const prev = before.get(key(r, d.subject));
      // First sighting is not a change: the run that introduces a gap is the one whose code or config introduced it.
      if (prev === undefined) continue;
      if (prev.counted === d.counted && !membersChanged(prev, d)) continue;
      out.push({
        code: "COVERAGE_SCOPE_GREW",
        account: r.account,
        ...(r.cluster !== undefined ? { cluster: r.cluster } : { region: r.region ?? "global" }),
        subject: d.subject,
        facts: {
          collector: r.collector,
          code: d.code,
          was: prev.counted,
          now: d.counted,
          total: d.total,
          // Same count, different members: the swap that a cardinality check alone would miss.
          membership_changed: prev.counted === d.counted,
        },
      });
    }
  }
  return out;
}

// This run's unwatched places, the baseline's carried forward where a source did not answer, against the baseline.
export function scopeGapNew(
  plan: Pick<ScopePlan, "accounts" | "org" | "known_places" | "clusters" | "hub_account">,
  previous: UnwatchedPlaces | undefined,
): SelfSignal[] {
  const prev = previous ?? null;
  return scopeGapSignals(unwatchedOf(plan, prev), prev, plan.hub_account);
}

// Clusters the baseline counted that this run's discovery did not return.
export function clusterRosterDelta(
  clusters: readonly ClusterRef[],
  baseline: readonly ClusterRef[] | undefined,
): SelfSignal[] {
  if (baseline === undefined) return [];
  const listed = new Set(clusters.map((c) => clusterScopeKey(c)));
  const out: SelfSignal[] = [];
  for (const b of baseline) {
    if (listed.has(clusterScopeKey(b))) continue;
    out.push({
      code: "COVERAGE_GAP",
      account: b.account,
      cluster: b.name,
      subject: "cluster_not_listed",
      facts: { region: b.region, was: clusterObservation(b) },
    });
  }
  return out;
}

// The members hash is compared when both gaps were written the same way.
function membersChanged(prev: DeclaredGap, d: DeclaredGap): boolean {
  if ((prev.members === undefined) !== (d.members === undefined)) return false;
  return prev.members_hash !== d.members_hash;
}

// Scope issues the planner raised become V-025 self signals (1b); codes without a self code are logged only.
export function signalsFromIssues(issues: readonly CoverageIssue[], hubAccount: string): SelfSignal[] {
  const out: SelfSignal[] = [];
  for (const i of issues) {
    const account = i.account ?? hubAccount;
    const base = { account, ...(i.region === undefined ? {} : { region: i.region }) };
    switch (i.code) {
      case "COVERAGE_GAP":
        out.push({ code: "COVERAGE_GAP", ...base, subject: tokenOr(i.detail, "scope") });
        break;
      case "EXPECTED_PERMISSION_MISSING":
        out.push({
          code: "EXPECTED_PERMISSION_MISSING",
          ...base,
          subject: tokenOr(i.actions?.[0], "action"),
          facts: { actions_denied: i.actions?.length ?? 0 },
        });
        break;
      case "ORG_DELEGATION_MISSING":
        out.push({ code: "ORG_DELEGATION_MISSING", account, subject: "organizations" });
        break;
      case "PROVISIONAL":
        out.push({ code: "COVERAGE_PROVISIONAL", account, subject: tokenOr(i.detail, "regions") });
        break;
      case "IDENTITY_MODE_IRSA":
        out.push({ code: "IDENTITY_MODE_IRSA", account, subject: "hub" });
        break;
      case "RESIDENT_CLUSTER_UNRESOLVED":
        out.push({ code: "COVERAGE_GAP", account, subject: "k8s", facts: { resident: false } });
        break;
      case "ACCOUNT_NOT_IN_ORG":
        for (const id of i.accounts ?? []) out.push({ code: "COVERAGE_GAP", account: id, subject: "not_in_org" });
        break;
      case "ACCOUNT_INACTIVE":
      case "ACCOUNT_SUSPENDED":
        break;
    }
  }
  return out;
}

// No sink pins a Slack identity: one that reports pinning anything holds a transport nobody wrote down.
export function sinkPinMismatch(seen: PreflightResponse["slack_pinned"]): boolean {
  return seen.team_id !== "" || seen.bot_id !== "";
}

export function signalsFromPreflight(c: Pick<Composition, "preflight">, hubAccount: string): SelfSignal[] {
  const out: SelfSignal[] = [];
  const p = c.preflight;
  if (p === null) return out;
  // the sink routes no model, so its preflight carries no tier and no router key to judge; only the Slack pin.
  if (sinkPinMismatch(p.slack_pinned)) {
    out.push({ code: "SINK_PIN_MISMATCH", account: hubAccount, subject: "slack_bot" });
  }
  return out;
}

/** The standing self findings the install's own config carries; neither names the identity or the store. */
export function signalsFromConfig(
  config: Pick<WardenConfig, "admission" | "secret" | "kubernetes">,
  hubAccount: string,
): SelfSignal[] {
  const out: SelfSignal[] = [];
  if (!config.kubernetes.enabled) return out;
  const humans = new Set(config.admission.managers.filter((m) => !SERVICE_ACCOUNT_IDENTITY.test(m)));
  if (humans.size > 0) {
    out.push({
      code: "ADMISSION_MANAGER_IS_HUMAN",
      account: hubAccount,
      subject: "admission_managers",
      facts: { human_managers: humans.size },
    });
  }
  if (config.secret.source === "eso-cluster") {
    out.push({ code: "SECRET_STORE_SHARED", account: hubAccount, subject: "eso_cluster" });
  }
  return out;
}

export function admissionManagersKeyed(managers: readonly string[], keyed: (value: string) => KeyedHash): KeyedHash[] {
  return [...new Set(managers)].map((m) => keyed(m));
}

// The install's watch start as the rules read it: the one the cases and persist steps record (watchingOf).
function watchingSinceFor(c: Composition, profile: RunProfile, readEnd: IsoDateTime): { watching_since?: IsoDateTime } {
  const since = watchingOf(c, profile, readEnd);
  return since === null ? {} : { watching_since: since };
}

// The install's own principals: every account in scope carries a spoke role, the hub the rest; the namespace is the
// chart's fixed one (config.namespace; the install id is not a namespace).
export function selfPrincipals(
  config: LoadedConfig,
  plan: ScopePlan,
  keyed: (value: string) => KeyedHash,
  deployRoleGeneration: DeployRoleGeneration | null,
  fold?: SignedRouteFold,
): Pick<
  RunInfo,
  | "self_principals_h"
  | "self_role_names_h"
  | "self_secret_reader_h"
  | "self_setup_h"
  | "self_boundary_h"
  | "self_boundaries_h"
  | "self_namespace_h"
  | "admission_managers_h"
  | "self_kube_works"
  | "self_alarm_path_h"
  | "self_access_clusters"
  | "self_deploy"
  | "self_deployment_writers_h"
> {
  const names = {
    partition: config.config.partition,
    hub_account: plan.hub_account,
    accounts: plan.accounts.map((a) => a.account),
    state_bucket: config.config.state.bucket,
    spoke_role_name: config.config.spoke_role_name,
    deployRoleGeneration,
    hosting: installHostingOf(config),
    modelRoutes:
      fold === undefined
        ? []
        : LANES.flatMap((lane) => {
            const route = currentSignedModelRoute(fold, lane, {
              partition: config.config.partition,
              account: plan.hub_account,
              region: plan.home_region,
              installId: config.config.instance_id,
            });
            return route.ok && route.value !== null ? [route.value] : [];
          }),
  };
  const own = installPrincipals(names);
  return {
    ...keyedOwnRoles(names, keyed, own),
    // Discovery alone does not enroll a cluster for Warden access.
    self_access_clusters: (plan.clusters ?? [])
      .filter(
        (c) =>
          c.account === plan.hub_account &&
          c.observation !== "excluded" &&
          (c.resident ||
            config.config.kubernetes.clusters.some(
              (k) => k.account === c.account && k.name === c.name && k.region === c.region && k.mode !== "excluded",
            )),
      )
      .map((c) => ({ region: c.region, name_h: keyed(c.name) })),
    self_boundary_h: keyed(own.boundary),
    self_namespace_h: keyed(config.config.namespace),
    admission_managers_h: admissionManagersKeyed(config.config.admission.managers, keyed),
    self_kube_works: keyedKubeWorks(
      installKubeWorks({ external_secrets: config.config.admission.controllers.external_secrets }),
      keyed,
    ),
    self_alarm_path_h: keyedAlarmPath(installAlarmPath({ state_bucket: config.config.state.bucket }), keyed),
  };
}

/** The event read's end as the run's rules and evidence store both hold it: the composition's, never after `now`. */
export function readEndOf(c: Pick<Composition, "window">, now: IsoDateTime): IsoDateTime {
  const end = c.window?.[1];
  return end !== undefined && Date.parse(end) <= Date.parse(now) ? end : now;
}

export function signalsFromEgressProbe(
  c: Pick<Composition, "egressProbe">,
  hubAccount: string,
  homeRegion: string,
): SelfSignal[] {
  const p = c.egressProbe;
  if (p === null || (p.result !== "connected" && p.result !== "refused")) return [];
  return [
    {
      code: "SELF_DRIFT",
      account: hubAccount,
      region: homeRegion,
      subject: "egress_direct_reachable",
      facts: { probe_host: p.host, probe_result: p.result },
    },
  ];
}

// Every rule this install has already run: on a change check, the full run's chain's too.
export function rulesSeen(
  manifest: { rules_seen?: readonly string[] } | null,
  board: readonly Finding[],
  registry: readonly Rule[] = RULES,
  introduced: readonly RuleId[] = RULES_INTRODUCED_HERE,
  peer: { rules_seen?: readonly string[] } | null = null,
): Set<string> {
  const remembered =
    manifest?.rules_seen ?? registry.map((r) => r.id).filter((id) => !introduced.includes(id as RuleId));
  const seen = new Set<string>([...remembered, ...(peer?.rules_seen ?? [])]);
  for (const f of board) seen.add(f.rule_id);
  return seen;
}

// The pack this install ran under before this run: this chain's previous run's, else the full run's chain's when that
// run recorded its rules (a run that stopped before its rules step names a pack it never judged by). Null: neither.
export function priorPack(
  own: { rulepack_version: string } | null,
  peer: { rulepack_version: string; rules_status?: unknown } | null,
): { rulepack_version: string } | null {
  return own ?? (peer?.rules_status === undefined ? null : peer);
}

// The vendor rules the pack this install ran under before this run shipped. Null when nothing ran here before.
export function ranUnder(prior: { rulepack_version: string } | null): Set<string> | null {
  return prior === null ? null : rulesShippedBy(prior.rulepack_version);
}

// The rules in this run's output that nothing remembers: their findings take the BASELINE row.
export function firstRunRules(findings: readonly Finding[], seen: ReadonlySet<string>): Set<string> {
  const out = new Set<string>();
  for (const f of findings) if (!seen.has(f.rule_id)) out.add(f.rule_id);
  return out;
}

/** The customer rules the fold made effective, and the first run under this release's field table's upgrade. */
const CUSTOM = new WeakMap<
  object,
  {
    rules: EffectiveCustomRules;
    signals: readonly SelfSignal[];
    lane?: LaneHitsInput;
    pack?: readonly CustomEntry[];
    packEnabled?: EnabledVersions | null;
    readCalls?: readonly ReadKind[];
  }
>();

/**
 * Which written rules are enabled, for closing the rows of the others. A ledger that did not verify answers for neither
 * group, whatever fold is held in its place: the held one may be older than a change, and an empty one enables nothing.
 */
export function enabledRules(
  authority: { readonly state: { readonly degraded: unknown } } | null | undefined,
  custom: { readonly rules: EffectiveCustomRules; readonly packEnabled?: EnabledVersions | null },
): EnabledWrittenRules {
  if (!authority || authority.state.degraded !== null) return { custom: null, pack: null };
  return { custom: custom.rules.enabled, pack: custom.packEnabled ?? null, edits: custom.rules.edits };
}

/** The release the authority ledger adopted, never one a file in the pod names; null when it names none. */
function adoptedReleaseOf(held: unknown): string | null {
  const sha = (held as { trust?: { adopted?: { release_sha256?: unknown } | null } } | null | undefined)?.trust?.adopted
    ?.release_sha256;
  return typeof sha === "string" && /^[0-9a-f]{64}$/.test(sha) ? sha : null;
}

/** The vendor pack the fold made effective, loaded from the release the ledger adopted. */
async function prepareVendorPack(
  ctx: Parameters<Stage>[0],
  a: Parameters<Stage>[1],
  source: StageDeps["vendorPacks"],
): Promise<{ entries: readonly CustomEntry[]; signals: readonly SelfSignal[]; enabled: EnabledVersions | null }> {
  const c = compositionOf(a);
  const fold = c.authority?.held ?? null;
  const effective = vendorPackOf(fold);
  // A fold that adopts no pack enables no pack rule; without a fold, or with a pack that did not load, none is known.
  if (effective === null) return { entries: [], signals: [], enabled: fold === null ? null : new Map() };
  const hub = a.hub?.account ?? a.plan?.hub_account;
  const release = adoptedReleaseOf(c.authority?.held ?? null);
  let stocked: StockedPacks | null = null;
  if (source !== undefined && hub !== undefined && release !== null) {
    try {
      stocked = await source(ctx, { account: hub, region: a.plan?.home_region ?? ctx.run.home_region }, release);
    } catch (e) {
      ctx.log.warn("rules.pack.unread", { error: errorInfo(e) });
    }
  }
  // A pack from an earlier release: its body is the one the trust facts stocked into trust.manifests by its sha256.
  const manifests = c.authority?.input?.trust.manifests;
  const load = loadVendorPack(stocked, effective, (sha) => manifests?.get(sha) ?? null);
  if (load.kind === "loaded") {
    ctx.log.info("rules.pack", {
      status: "loaded",
      serial: effective.serial,
      rules: load.entries.length,
      withdrawn: load.withdrawn,
    });
    return { entries: load.entries, signals: [], enabled: enabledIn(load.entries) };
  }
  const code = packRefusal(stocked === null ? "PACK_UNREAD" : load.kind === "refused" ? load.code : "PACK_REFUSED");
  ctx.log.warn("rules.pack", { status: "refused", serial: effective.serial, code });
  if (hub === undefined) return { entries: [], signals: [], enabled: null };
  const signal: SelfSignal = {
    code: "CUSTOM_RULE_INVALID",
    account: hub,
    subject: "rules.vendor_pack",
    facts: { provenance: "pack", refusal: code, serial: effective.serial },
  };
  return { entries: [], signals: [signal], enabled: null };
}

/** Whether any effective customer rule is an event rule, whose hits the lane keeps for the sweep. */
function hasEventRule(rules: EffectiveCustomRules): boolean {
  return rules.entries.some((e) => {
    const r = Wdc1Rule.safeParse(e.body);
    return r.success && r.data.match.over === "event";
  });
}

// The changes keepers asked to have measured, newest first.
export async function readMeasureAsks(
  ctx: Parameters<Stage>[0],
  a: Parameters<Stage>[1],
): Promise<{ asks: readonly unknown[]; unread: boolean }> {
  if (!hasComposition(a) || a.plan === undefined) return { asks: [], unread: false };
  const c = compositionOf(a);
  const store = c.store;
  if (store === null || c.authority === null || c.authority.state.degraded !== null) return { asks: [], unread: false };
  const scope = { account: a.plan.hub_account, region: a.plan.home_region };
  const now = ctx.run.clock.now();
  const retry = { clock: ctx.run.clock, signal: ctx.signal, remaining: () => ctx.deadline.remaining() };
  const idsRead = await scanRead(
    "measurement_list",
    () => store.listMeasureRequests(now - MEASURE_REQUEST_WINDOW_MS, now, 4 * MEASURE_MAX_PER_RUN, ctx.signal),
    { retry, isAbsent: (list) => !list.truncated && list.ids.length === 0 },
  );
  if (idsRead.kind === "gap") {
    a.receipts.push(
      failedReadReceipt("selfcheck", scope, "s3:ListObjectsV2", idsRead.gap.error, {
        subject: "measurement_requests",
        role: a.hub?.role_arn ?? null,
      }),
    );
    degrade(c, "PARTIAL");
    return { asks: [], unread: true };
  }
  if (idsRead.kind === "absent") {
    recordReadReceipt(a.receipts, absentReadReceipt(scope, "measurement_requests"));
    return { asks: [], unread: false };
  }
  const { ids, truncated, error } = idsRead.value;
  const asks: unknown[] = [];
  let unread = truncated;
  if (truncated) {
    a.receipts.push(
      failedReadReceipt("selfcheck", scope, "s3:ListObjectsV2", error ?? { name: "PaginationIncomplete" }, {
        subject: "measurement_requests",
        role: a.hub?.role_arn ?? null,
      }),
    );
    degrade(c, "PARTIAL");
  }
  for (const id of ids) {
    const reqRead = await scanRead("measurement_request", () => store.getMeasureRequest(id, ctx.signal), {
      retry,
      isAbsent: (request) => request === null,
    });
    if (reqRead.kind === "ok" && reqRead.value !== null) {
      asks.push(reqRead.value.change);
    } else if (reqRead.kind === "absent") {
      recordReadReceipt(a.receipts, absentReadReceipt(scope, `measurement_request/${id}`));
    } else if (reqRead.kind === "gap") {
      a.receipts.push(
        failedReadReceipt("selfcheck", scope, "s3:GetObject", reqRead.gap.error, {
          subject: `measurement_request/${id}`,
          role: a.hub?.role_arn ?? null,
          permission: "s3:GetObject",
        }),
      );
      degrade(c, "PARTIAL");
      unread = true;
    }
  }
  return { asks, unread };
}

async function prepareCustomRules(ctx: Parameters<Stage>[0], a: Parameters<Stage>[1]): Promise<void> {
  if (!hasComposition(a)) return;
  const c = compositionOf(a);
  // The held fold: the fold's own, or the last known good's while degraded, so a degraded ledger never drops a signed
  // rule (detection goes loud, never quiet).
  const rules = effectiveCustomRules(c.authority?.held ?? null);
  let signals: readonly SelfSignal[] = [];
  const store = instanceStore(c);
  if (store !== null && rules.entries.length > 0 && a.plan !== undefined) {
    const key = stateKeys.rulesUpgrade(store.scope, FIELDS_SHA256);
    const currentUpgrade = await scanRead("rules_upgrade_read", () => store.getJson(RulesUpgradeRecord, key));
    if (currentUpgrade.kind === "gap") {
      // Unread, the upgrade waits for the next run; the rules themselves still run and are judged as every run judges.
      ctx.log.warn("rules.custom.upgrade_unread", { error: errorInfo(currentUpgrade.gap.error) });
    } else if (currentUpgrade.kind === "ok" && currentUpgrade.value === null) {
      const earlier = new Map<string, RulesUpgradeRecord>();
      let upgradeFailed: unknown;
      for (const sha of earlierTables(rules.entries, FIELDS_SHA256)) {
        const prev = await scanRead("rules_upgrade_read", () =>
          store.getJson(RulesUpgradeRecord, stateKeys.rulesUpgrade(store.scope, sha)),
        );
        if (prev.kind === "gap") {
          upgradeFailed = prev.gap.error;
          break;
        }
        if (prev.kind === "ok" && prev.value !== null) earlier.set(sha, prev.value);
      }
      if (upgradeFailed !== undefined) {
        ctx.log.warn("rules.custom.upgrade_unread", { error: errorInfo(upgradeFailed) });
      } else {
        const up = upgradeOnRelease({
          table: FIELD_TABLE,
          fields_sha256: FIELDS_SHA256,
          keyed: c.keyed,
          hub_account: a.plan.hub_account,
          customer: rules.entries,
          pack: [],
          earlier,
        });
        signals = up.result.signals;
        c.rulesUpgrade = up.record;
        ctx.log.info("rules.custom.upgrade", {
          rules: up.record.rules.length,
          changed: up.record.rules.filter((r) => r.status === "changed").length,
          stale: up.record.rules.filter((r) => r.status === "stale").length,
          affected: up.record.affected.customer.length,
        });
      }
    }
  }
  // The lane's hits of the customer event rules over this run's event window.
  let lane: LaneHitsInput | undefined;
  let readCalls: readonly ReadKind[] | undefined;
  if (hasEventRule(rules)) {
    const now = ctx.run.clock.now();
    const window = eventWindowOf(c, new Date(now).toISOString());
    const full = store === null ? null : store.scope === store.instance_id ? store : store.withProfile("full");
    lane =
      full === null
        ? { hits: [], noisy: {}, unread: true }
        : await readLaneCustomHits(full, Date.parse(window.from) - 3_600_000, now);
    if (a.plan) {
      readCalls = await ruleReadCalls(c, {
        config: ctx.run.config.config,
        full,
        receipts: a.receipts,
        regions: a.plan.regions_by_account,
        now,
        signal: ctx.signal,
      });
      const stream = streamAnswers({
        entries: rules.entries,
        events: a.events,
        evidence: a.evidence,
        keyed: c.keyed,
        baselines: baselinesFromAggregates(c.previousAggregates),
        read_calls_on: readCalls,
        cpu_us: () => {
          const { user, system } = process.cpuUsage();
          return user + system;
        },
      });
      lane = { ...lane, stream };
    }
    ctx.log.info("rules.custom.lane_hits", { hits: lane.hits.length, unread: lane.unread });
  }
  CUSTOM.set(c, {
    rules,
    signals,
    ...(lane === undefined ? {} : { lane }),
    ...(readCalls === undefined ? {} : { readCalls }),
  });
}

export function rulesStage(vendorPacks?: StageDeps["vendorPacks"]): Stage {
  return async (ctx, a) => {
    await prepareCustomRules(ctx, a);
    const measurement = await readMeasureAsks(ctx, a);
    if (hasComposition(a)) {
      const c = compositionOf(a);
      const pack = await prepareVendorPack(ctx, a, vendorPacks);
      const held = CUSTOM.get(c) ?? { rules: effectiveCustomRules(null), signals: [] };
      CUSTOM.set(c, {
        ...held,
        signals: [...held.signals, ...pack.signals],
        pack: pack.entries,
        packEnabled: pack.enabled,
      });
    }
    const outcome = await rulesStageInner(measurement.asks)(ctx, a);
    return measurement.unread ? { ...outcome, state: worstState(outcome.state ?? "COMPLETE", "PARTIAL") } : outcome;
  };
}

function rulesStageInner(asks: readonly unknown[]): Stage {
  return (ctx, a) => {
    const c = compositionOf(a);
    const custom = CUSTOM.get(c) ?? { rules: effectiveCustomRules(null), signals: [] };
    const plan = a.plan;
    const diff = c.diff;
    const baseline = c.baseline;
    if (plan === undefined || diff === null || baseline === null) throw new Error("diff missing before the rules");
    let config = ctx.run.config;
    const now: IsoDateTime = new Date(ctx.run.clock.now()).toISOString();
    const bootstrap = baseline.mode === "BOOTSTRAP";
    const board = c.baselineBoard?.findings ?? [];
    // A change check also holds the full scan's open self codes it answers (selfcodes CHANGE_CHECK_ANSWERED) that its own
    // board does not hold open: its read resolves one whose condition is gone, and a read that was not whole holds it.
    const own = new Set(board.filter((f) => f.state !== "RESOLVED").map((f) => f.fingerprint));
    const answered = (c.fullSelfHeld ?? []).filter((f) => !own.has(f.fingerprint) && !isLateMetaFinding(f));
    const receipts = [...plan.receipts, ...a.receipts];
    // The console's front door: bindings from the k8s collector, interfaces from ec2, the rest from reads after collection.
    const k8sCell = plan.cells.find((x) => x.collector === "k8s");
    const edge = evaluateConsoleEdge({
      console: config.config.console,
      hub_account: plan.hub_account,
      home_region: plan.home_region,
      cluster: k8sCell?.cluster === undefined ? null : { account: k8sCell.account, name: k8sCell.cluster },
      bindings: c.k8sSelf?.target_group_bindings,
      ec2_pins: c.ec2.pins,
      reads: c.edge,
      now: ctx.run.clock.now(),
    });
    c.edgeChecks = edge;
    // The dead-man plane, judged against the widest gap this install's configuration permits.
    const deadman = evaluateDeadman({
      hub_account: plan.hub_account,
      home_region: plan.home_region,
      log_group: config.config.ledger.log_group,
      profile: config.config.scan.profile,
      interval_max_seconds: intervalCeilingSeconds(config.config.scan.profile),
      reads: c.deadman,
    });
    c.deadmanChecks = deadman;
    // The image the scan CronJob declares against the image this run executes. Deploy-tool-agnostic on purpose: Warden
    // must notice its own drift under kubectl, Helm, Flux and Argo CD alike.
    const deploymentInputs = {
      hub_account: plan.hub_account,
      home_region: plan.home_region,
      cronjob: c.k8sSelf?.own_cronjob ?? null,
      image_digest_running: c.imageDigest,
    };
    const deployment = evaluateDeployment(deploymentInputs);
    // The schedule is a tick and the ConfigMap the cadence: a cluster left on the old daily schedule scans daily and looks
    // healthy while "Run now" quietly does nothing.
    const tick = evaluateTickSchedule(deploymentInputs);
    // Every egress ConfigMap in the namespace against the content address its rendered name carries.
    const proxyAllowlist = evaluateProxyAllowlist({
      hub_account: plan.hub_account,
      home_region: plan.home_region,
      egress: c.k8sSelf === null ? null : (c.k8sSelf.egress_configs ?? null),
    });
    // A run that never reached the baseline step, or had no state store, verified nothing; that must never read as a
    // clean chain, so its absence is an unobserved receipt.
    const chainReceipt: SelfCheckReceipt = c.chainReceipt ?? {
      code: "RUN_CHAIN_BROKEN",
      status: "unobserved",
      sentence:
        "Warden did not re-link the run manifests this run (no state bucket was read), so nothing here says whether the run history still links.",
    };
    const scoped = profileReceipts(config.config.scan.profile, [
      ...edge.receipts,
      ...deadman.receipts,
      ...(c.observeReceipts ?? []),
      ...deployment.receipts,
      ...tick.receipts,
      ...proxyAllowlist.receipts,
      // A run that read AWS and has no Defend proof holds every Defend code unobserved, never resolved.
      ...(c.defend?.receipts ?? (config.config.aws.enabled ? defendUnobserved(config.config.scan.profile) : [])),
      ...(c.laneChecks?.receipts ?? []),
      ...waitingReceipts(c.authority, [...board, ...answered]),
      chainReceipt,
    ]);
    const selfCheckReceipts = scoped.receipts;
    for (const code of scoped.not_on_profile) ctx.log.info("selfcheck.finished", { code, status: "not_on_profile" });
    for (const r of selfCheckReceipts) {
      // The sentence is the board's; the line carries the code and the status.
      if (r.sentence !== null) ctx.log.warn("selfcheck.finished", { code: r.code, status: r.status });
    }
    const signals = [
      ...c.signals,
      // every receipt a signed read budget cut says so, naming the budget and what was not read.
      ...budgetTruncations(a.receipts, scanLimits(config)),
      ...declaredDelta(a.receipts, c.baseline?.manifest?.coverage.receipts),
      // A cluster the baseline held and this run did not list is a named gap, never an absence.
      ...clusterRosterDelta(plan.clusters, c.baseline?.manifest?.coverage.clusters),
      // A place Warden knows and does not read that the previous run did not hold unwatched.
      ...scopeGapNew(plan, baseline.manifest?.coverage.unwatched),
      ...signalsFromIssues([...plan.issues, ...a.issues], plan.hub_account),
      ...signalsFromPreflight(c, plan.hub_account),
      ...signalsFromConfig(config.config, plan.hub_account),
      ...signalsFromEgressProbe(c, plan.hub_account, plan.home_region),
      ...edge.signals,
      // The precision ledger names a posting rule under the bar; it never demotes one.
      ...precisionSignals(
        {
          previous: baseline.manifest?.rules_status,
          exempt: META_RULE_IDS,
          marks: reviewMarks(config.suppressions, now),
          policy: shadowPolicy(config),
          now,
        },
        plan.hub_account,
      ),
      ...deadman.signals,
      ...deployment.signals,
      ...tick.signals,
      ...proxyAllowlist.signals,
      // the first run under a new field table names each written rule whose fixtures now answer otherwise.
      ...custom.signals,
      // A late-meta code has one owner, the late_meta step: the rules step's V-025 never files one.
    ].filter((s) => !isLateMetaCode(s.code));
    // The rules' input under one configuration: the run's, or one a quiet decision re-projects.
    const view = emberViewOf(c, a.evidence, [...plan.receipts, ...a.receipts]);
    const noEmbers = { key_coverage: [], state: [], state_read: true, state_gaps: [] };
    const embers = view === undefined ? undefined : { ...view, touch_decisions: emberDecisions(c, a.events, config) };
    const families = eventFamiliesOf(c.eventScopes);
    // What the other chain's boards told: the full scan reads the hourly checks', a log run the full scan's newest.
    const toldElsewhere = c.logAnnounced?.byFingerprint ?? c.fullAnnounced ?? null;
    const syncPredecessors = [...(toldElsewhere?.values() ?? [])]
      .flatMap((a) => (a.sync_predecessor === undefined ? [] : [a.sync_predecessor]))
      .slice(0, 512);
    // The sidecar failure is already in the scan receipts. Only the held data belongs in the rules input.
    const { observations_unread: _observationsUnread, ...held } = c.held ?? {};
    const observations = a.events;
    const policyViews = new Map<string, EventRecord[]>();
    const inputFor = (config: LoadedConfig, selfSignals: readonly SelfSignal[], preview = false) => {
      const view = JSON.stringify([
        preview,
        config.policy.network.org_egress_cidrs,
        config.allowlists.deployer_principals,
        config.policy.assets.embers !== null,
      ]);
      let events = policyViews.get(view);
      if (events === undefined) {
        events = projectEventPolicy(c, observations, config, preview);
        if (config.policy.assets.embers === null)
          events = events.map((event) => {
            if (event.ember === undefined) return event;
            const { ember: _ember, ...rest } = event;
            return rest;
          });
        if (policyViews.size >= 3) policyViews.clear();
        policyViews.set(view, events);
      }
      // The policy the fold put on the run: the ledger's signed exceptions and lists.
      const suppressions = config.suppressions;
      const classes = config.class_acceptances ?? [];
      const effective = {
        allowlists: config.allowlists,
        suppressions,
        classes,
        // Every suppression and class id that can hold a finding SUPPRESSED this run (the lifecycle's lapse test).
        activeIds: new Set<string>([...suppressions.map((x) => x.id), ...classes.map((k) => k.id)]),
      };
      const nativeWindow = eventWindowOf(c, now);
      const parsed = parseRuleCtxInput({
        clock: { now },
        run: {
          run_id: ctx.run.run_id,
          instance_id: config.config.instance_id,
          hub_account: plan.hub_account,
          bootstrap,
          ...watchingSinceFor(c, config.config.scan.profile, eventWindowOf(c, now).to),
          profile: config.config.scan.profile,
          packs: config.policy.rules.packs,
          baseline_status: baseline.status,
          cloudtrail_source: config.config.cloudtrail.source,
          ...selfPrincipals(config, plan, c.keyed, c.deployRoleGeneration, c.authority?.state),
          prior_trails: baseline.status === "OK" ? priorTrails(diff.baselineByEid.values()) : [],
          self_policy_documents_h: signedPolicies(
            config,
            c.authority,
            plan.hub_account,
            plan.home_region,
            c.keyed,
            [...(c.regionalTrails?.values() ?? [])].flatMap((ts) =>
              ts.flatMap((t) => {
                const group = t.log_group_arn?.split(":log-group:")[1]?.replace(/:\*$/, "");
                return group ? [group] : [];
              }),
            ),
            [...(c.confirmKeys ?? [])],
          ),
          self_defend_sessions: keyedDefendSessions(c.defend?.sessions, c.keyed),
          event_window: { from: nativeWindow.from, to: nativeWindow.to },
          event_windows: c.eventScopes.map((s) => ({
            account: s.account,
            region: s.region,
            from: s.reached_from ?? s.from,
            to: s.to,
            ...(s.source === undefined ? {} : { source: s.source }),
            ...(s.normalized_names === undefined ? {} : { normalized_names: s.normalized_names }),
          })),
          read_end: readEndOf(c, now),
        },
        evidence: a.evidence,
        changes: diff.changes,
        events,
        ...(c.todayRaw?.scoped_history ? { scoped_history: c.todayRaw.scoped_history } : {}),
        aggregates: c.todayRaw?.aggregates ?? null,
        sync_predecessors: syncPredecessors,
        ...(c.syncAggregatesBound === true && c.previousAggregates !== null
          ? { sync_history: c.previousAggregates }
          : {}),
        // a log run's held full-run state, for its checks that need state (run/steps/rules.ts).
        ...(c.held === undefined ? {} : { held }),
        receipts,
        controls: [...plan.controls, ...a.controls],
        regions_by_account: plan.regions_by_account,
        clusters: plan.clusters,
        // The per-name event reads: what vouches for an event need and for V-027's object data.
        ...(families === undefined ? {} : { event_families: families }),
        policy: {
          policy: config.policy,
          allowlists: effective.allowlists,
          suppressions: effective.suppressions,
          class_acceptances: effective.classes,
          // The quorum the ledger was read under, so the engine holds every console suppression to the same one (I8).
          approvals: (config.operators ?? NO_OPERATORS).approvals,
          invalid_suppressions: config.invalid_suppressions,
          hashes: config.hashes,
          // Keyed as the normaliser keys a statement's Resource, so a grant naming a listed API joins it.
          signing_apis_h: signingApiRefs(config.policy.assets.signing_apis, (resource) =>
            resourceEntry(resource, c.keyed),
          ),
          // Evidence carries keyed hashes, so the policy's ARNs are keyed the same way to join.
          public_by_design_h: config.policy.assets.public_by_design.map((entry) => c.keyed(entry)),
          // Over the effective lists: an overlay's entry lowers a floor exactly as a git entry does.
          dormant_by_design_h: effective.allowlists.dormant_by_design.map((entry) => ({
            h: c.keyed(entry.arn),
            kind: entry.kind,
            reviewed: entry.reviewed,
            expires: entry.expires,
          })),
          cluster_admins_h: effective.allowlists.cluster_admins.map((entry) => ({
            h: c.keyed(entry.arn),
            reviewed: entry.reviewed,
            expires: entry.expires,
          })),
          // V-015 joins a bucket's stable id (keyed name) against these, the same way.
          intentionally_public_buckets_h: effective.allowlists.intentionally_public_buckets.map((bucket) => ({
            h: c.keyed(bucket),
          })),
          sensitive_buckets_h: config.policy.assets.sensitive_buckets.map((bucket) => c.keyed(bucket)),
          // V-023 joins a container's keyed registry host against these, keyed as the k8s reader keys the host.
          image_registries_h: effective.allowlists.image_registries.map((host) => c.keyed(host)),
          // policy.revocations keyed the way the normaliser keys the identity each names (V-016).
          revocations_h: config.policy.revocations.map((r) => ({
            h: c.keyed(r.id),
            kind: r.kind,
            revoked_at: r.revoked_at,
          })),
        },
        history: {
          baseline: board,
          resolved: c.resolved,
          revocations: c.revocations ?? [],
          elsewhere: elsewhereOf(toldElsewhere),
        },
        // Absent without a collect step.
        ...(embers === undefined ? {} : { embers: config.policy.assets.embers === null ? noEmbers : embers }),
        ...(c.vulns === null ? {} : { vulns: c.vulns, vulnKnowledgeMissing: c.knowledge?.record.source === "none" }),
        ...(c.vulnEc2BlindInternet === undefined ? {} : { vulnEc2BlindInternet: c.vulnEc2BlindInternet }),
        // the attack graph as counts, for the rules that ask what edges exist (absent when the graph step did not run).
        ...(c.graph === null ? {} : { graph: c.graph.summary }),
        self: { signals: [...selfSignals], learning_families: [] },
      });
      return { parsed, effective, events };
    };
    const window = eventWindowOf(c, now);
    // the signed reminder days, read at use from the fold's policy.
    const reminders = {
      critical_reminder_days: config.policy.digest.critical_reminder_days,
      high_reminder_days: config.policy.digest.high_reminder_days,
    };
    const mark = (label: string): void => ctx.heap?.mark(label);
    const rules = ruleById(RULES);
    // The meta rule runs after the detect phase, so its findings take the same lifecycle here.
    const boardByMode = (meta: boolean) => board.filter((f) => (f.mode === "meta") === meta && !isLateMetaFinding(f));
    // A rule's first run enters its findings as the baseline, as the instance's first run does. A change check
    // remembers what the full run's chain ran too: a rule is not new to this install because this chain had not run it.
    const peer = c.fullRules ?? null;
    const seenRules = bootstrap ? null : rulesSeen(baseline.manifest, board, RULES, RULES_INTRODUCED_HERE, peer);
    // A change check a tick started only adds: what it did not see stays as the board had it (diff/lifecycle.ts carry).
    const carry = laneSourced(ctx.run);
    const lifecycleUnder =
      (activeSuppressionIds: ReadonlySet<string>) =>
      (findings: readonly Finding[], meta: boolean, observation: LifecycleObservation = {}): LifecycleOutput =>
        computeLifecycle({
          now,
          current: findings,
          ...observation,
          baseline: bootstrap ? null : boardByMode(meta),
          ...(meta && answered.length > 0 ? { held: answered } : {}),
          resolvedHistory: c.resolved,
          diff,
          receipts,
          planned: plan.cells,
          needsOf: (id) => rules.get(id)?.needs,
          activeSuppressionIds,
          carry,
          window_to: window.to,
          ...(ctx.run.config.config.scan.profile === "full" ? { role_history_from: window.from } : {}),
          ...watchingSinceFor(c, config.config.scan.profile, window.to),
          ...(meta || toldElsewhere === null ? {} : { announced: toldElsewhere }),
          ...(seenRules === null ? {} : { bootstrapRules: firstRunRules(findings, seenRules) }),
        });
    // Detection under one configuration, exactly as the run detects: the same input, lifecycle, baseline policy,
    // revocations and window.
    const detectUnder = (
      under: LoadedConfig,
      selfSignals: readonly SelfSignal[],
      sink?: {
        lifecycle: (out: LifecycleOutput, current: readonly Finding[]) => void;
        mark: (label: string) => void;
        time?: RuleTimer;
      },
      preview = false,
    ) => {
      const { parsed, effective, events } = inputFor(under, selfSignals, preview);
      sink?.mark("rules:input");
      const lifecycleOf = lifecycleUnder(effective.activeIds);
      const baselinePolicy: PolicySnapshot | null =
        baseline.manifest === null
          ? null
          : {
              hashes: {
                config_hash: baseline.manifest.config_hash,
                suppressions_hash: baseline.manifest.suppressions_hash,
                allowlists_hash: baseline.manifest.allowlists_hash,
              },
              // Only the hashes persist (manifest); entry-level deltas would need the baseline's entries.
              suppressions: effective.suppressions,
              allowlists: effective.allowlists,
            };
      const names = globRegistriesFor(c);
      const { org } = plan;
      const standalone =
        org.mode === "none" && org.configured !== "none" && org.api_calls === 1 && org.errors.length === 0
          ? plan.hub_account
          : undefined;
      const detection = runDetection({
        ctx: parsed.data,
        clusterListings: plan.known_places.clusters,
        ...(config.config.scan.profile !== "full"
          ? {}
          : {
              iamPosture: {
                orgPath: (source, member) => c.orgPaths?.get(source)?.get(member),
                arn: (hash) => names.arns.arnOf(hash),
                pattern: (entry) => names.patterns.get(entry)?.raw,
                keyed: c.keyed,
                incomplete: (record, fields) =>
                  (c.iamPostureLoss?.get(record.eid) ?? []).some(
                    (lost) =>
                      fields === undefined ||
                      fields.some(
                        (field) =>
                          lost === field ||
                          lost.startsWith(`${field}.`) ||
                          lost.startsWith(`${field}[`) ||
                          field.startsWith(`${lost}.`) ||
                          field.startsWith(`${lost}[`),
                      ),
                  ),
                ...(standalone === undefined ? {} : { standalone }),
              },
            }),
        lifecycle: (findings, _view, observation) => {
          const out = lifecycleOf(findings, false, observation);
          sink?.lifecycle(out, findings);
          return out.findings;
        },
        baselinePolicy,
        revocations: under.policy.revocations.map((r) => ({ h: c.keyed(r.id), revoked_at: r.revoked_at })),
        window: [window.from, window.to],
        reminders,
        // Customer rules run after the vendor rules over the same snapshot, the adopted vendor pack's before them.
        ...(custom.rules.entries.length === 0 && (custom.pack ?? []).length === 0
          ? {}
          : {
              custom: {
                keyed: c.keyed,
                networkOf: (h) => names.networks.networkOf(h),
                pack: custom.pack ?? [],
                custom: custom.rules.entries,
                read_calls_on: custom.readCalls ?? verifiedReadCalls(readsOf(c), a.receipts, plan.regions_by_account),
              },
            }),
        enabled: enabledRules(c.authority, custom),
        ...(custom.lane === undefined ? {} : { customLane: custom.lane }),
        // the ticks' refreshed records over the held snapshot; a log run files the state findings that cite them.
        ...(c.tick === undefined ? {} : { tick: { eids: c.tick.eids } }),
        ...(sink === undefined ? {} : { mark: sink.mark }),
        ...(sink?.time === undefined ? {} : { time: sink.time }),
      });
      return { parsed, effective, events, lifecycleOf, detection };
    };
    // Each capped quiet decision held to its ceiling, or the last known good's quiets marked while degraded.
    const quiet = runQuiet({
      authority: c.authority,
      config,
      base: c.ledgerBase,
      account: plan.hub_account,
      detect: (measured, preview) => detectUnder(measured, signals, undefined, preview).detection.findings,
      asks,
    });
    if (quiet.config !== config) {
      config = quiet.config;
      ctx.run.config = config;
    }
    c.quiet = {
      newly_quieted: quiet.newly_quieted,
      unverified: quiet.unverified,
      held: quiet.held,
      asked: quiet.asked,
    };
    c.window = [window.from, window.to];
    const { parsed, effective, events, lifecycleOf, detection } = detectUnder(config, [...signals, ...quiet.signals], {
      // What this run's own detection made and files, under this run's handles: the board names only these.
      lifecycle: (out, current) => {
        c.lifecycle = out;
        for (const fp of madeBy(out.findings, filedBy(current, carry), board)) c.made.add(fp);
      },
      mark,
      // each rule's evaluation time for the per-run rule summary, on the process's monotonic clock.
      time: {
        now: () => performance.now(),
        record: (rule, ms) => c.ruleMs.set(rule, (c.ruleMs.get(rule) ?? 0) + ms),
      },
    });
    mark("rules:detected");
    a.events = events;
    c.events = a.events;
    if (config.config.scan.profile === "full" && c.eventObservations) {
      const orgAccounts =
        plan.org.configured === "none" || plan.org.mode === "none"
          ? []
          : plan.accounts.filter((a) => a.in_org).map((a) => a.account);
      c.proposals = scanProposals({
        scanId: plan.run_id,
        watched: plan.accounts.map((a) => a.account),
        installRoles: installDeployersOf(
          config.config.partition,
          plan.hub_account,
          orgAccounts,
          c.deployRoleGeneration,
        ),
        events,
        observations: c.eventObservations,
        evidence: a.evidence,
        addresses: [...c.ec2.egress.addresses, ...c.ec2.egress.nat_gateway_ips],
        keyed: c.keyed,
        signed: {
          deployer_principals: config.allowlists.deployer_principals,
          org_egress_cidrs: config.policy.network.org_egress_cidrs,
        },
      });
    }
    c.eventObservations?.clear();
    const metaFound = detection.findings.filter((f) => f.mode === "meta");
    for (const f of filedBy(metaFound, carry)) c.made.add(f.fingerprint);
    // An edge check that did not read its whole source holds yesterday's finding of its code UNOBSERVED, never RESOLVED.
    const meta = holdUnobservedEdge(
      lifecycleOf(metaFound, true, {
        failedRules: new Set([...detection.engine.errors, ...detection.engine.rejected].map((fault) => fault.rule_id)),
      }),
      selfCheckReceipts,
    );
    // Shadow mode and the precision ledger: a shadow rule's open rows become SHADOW, a rule promoted today re-enters its
    // standing rows as NEW.
    const statusOut = ruleStatuses({
      previous: baseline.manifest?.rules_status,
      bootstrap,
      rulesSeen: seenRules,
      evaluated: detection.engine.evaluated,
      catalogue: {
        // Every pack's rules, enabled or not: a rule an upgrade brings is in shadow from then even if turned on later.
        ids: new Set(RULES.map((r) => r.id)),
        ranUnder: ranUnder(priorPack(baseline.manifest, peer)),
        first: rulesShippedBy(FIRST_RULEPACK),
      },
      ...(peer?.rules_status === undefined ? {} : { peer: peer.rules_status }),
      exempt: META_RULE_IDS,
      marks: reviewMarks(config.suppressions, now),
      // a customer rule's status is the keeper's signed one (shadow or live), never the ledger's guess.
      policy: withCustomStatus(shadowPolicy(config), custom.rules),
      now,
    });
    const findings = applyShadow(
      [
        ...detection.findings.filter((f) => f.mode !== "meta"),
        ...promoteReminders(meta.findings, reminders, now, new Map(board.map((b) => [b.fingerprint, b.age_days]))),
      ],
      statusOut.statuses,
      statusOut.promoted,
    );
    c.ruleStatus = statusOut;
    c.detection = detection;
    // A failure leaves the privilege tiers unread (the cases step then plans no tier), never fails the run.
    try {
      c.tiers = principalTiersOf(parsed.data);
    } catch (e) {
      c.tiers = null;
      ctx.log.warn("rules.tiers_unread", { code: "PRIVILEGE_TIERS_UNREAD", error: errorInfo(e) });
    }
    const resolvedIds = new Set(findings.filter((f) => f.state === "RESOLVED").map((f) => f.finding_id));
    if (c.lifecycle !== null) {
      c.lifecycle = {
        findings,
        closed_by_window: [...c.lifecycle.closed_by_window, ...meta.closed_by_window],
        counts: {
          ...c.lifecycle.counts,
          NEW: c.lifecycle.counts.NEW + meta.counts.NEW,
          PERSISTING: c.lifecycle.counts.PERSISTING + meta.counts.PERSISTING,
          CHANGED: c.lifecycle.counts.CHANGED + meta.counts.CHANGED,
          RESOLVED: findings.filter((f) => f.state === "RESOLVED").length,
          UNOBSERVED: findings.filter((f) => f.state === "UNOBSERVED").length,
          REOPENED: c.lifecycle.counts.REOPENED + meta.counts.REOPENED,
          BASELINE: c.lifecycle.counts.BASELINE + meta.counts.BASELINE,
        },
        // A meta finding is recomputed from this run's receipts and depends on no scope; it still needs an entry,
        // because the gate reads an absent claim as a finding that never stated its grounds.
        resolved_scopes: Object.fromEntries(
          Object.entries({ ...c.lifecycle.resolved_scopes, ...meta.resolved_scopes }).filter(([id]) =>
            resolvedIds.has(id),
          ),
        ),
      };
    }
    c.policyDelta = policyDeltaOf(config.hashes, baseline.manifest, detection.delta.summary);
    // The lifecycle was the last reader of the baseline's records: release them before model, render and persist.
    const baselineReleased = diff.baselineByEid.size;
    c.diff = withoutRecords(diff);
    mark("rules:released");
    // What late meta needs of this step, without the estate's records.
    LATE_META.set(
      c,
      lateMetaHeld(lateMetaBase(parsed.data), {
        now,
        baseline: bootstrap ? null : board.filter(isLateMetaFinding),
        resolvedHistory: c.resolved,
        diff: c.diff,
        receipts,
        planned: plan.cells,
        activeSuppressionIds: effective.activeIds,
        carry,
        seenRules,
      }),
    );
    a.findings = findings;
    a.groups = detection.groups;
    // The full scheduled readiness report for the console snapshot, not only its count below.
    const readiness = recordPqReadiness(a, detection.readiness);
    // Exit 70 (model/exit.ts): a SELF_DRIFT the board carries and no suppression covers, once the run has posted.
    a.self_drift = findings.some((f) => f.facts.code === "SELF_DRIFT" && f.suppression === undefined);
    const inputs = ruleInputs(RULES, a.events, families ?? []);
    ctx.log.info("rules.totals", {
      readiness_items: readiness.total,
      findings: detection.findings.length,
      groups: detection.groups.length,
      errors: detection.engine.errors.length,
      rejected: detection.feedback.rejected.length,
      // What the invariants refused, by rule, finding, invariant and the fields the schema refused: the V-025 line
      // carries only the count. Flat lists, so the line nests no deeper than the log writes.
      rejections: detection.feedback.rejected.slice(0, 10).map((r) => ({
        rule: logId("rule_id", r.rule_id),
        finding: logId("finding_id", r.finding_id),
        invariants: [...new Set(r.violations.map((v) => v.invariant))],
        fields: [...new Set(r.violations.flatMap((v) => v.fields ?? []))].map((f) => logId("field_path", f)),
      })),
      // Every suppression that matched nothing, by id: the V-025 line counts them and names only the first few.
      stale_suppressions: detection.feedback.orphan_suppressions.map((id) => untrusted(id)),
      lifecycle: c.lifecycle?.counts ?? null,
      // A rule id is upper case and a log key is snake case, so each rule's status is a row.
      // with each rule's event input, so a rule that fired nothing reads as "no event" or as "not read".
      rules_status: Object.entries(statusOut.statuses).map(([id, s]) => ({
        rule: logId("rule_id", id),
        status: s.status,
        because: s.because,
        fired: s.fired,
        ...inputs.get(id),
      })),
      promoted: [...statusOut.promoted].map((id) => logId("rule_id", id)),
      demoted: [...statusOut.demoted].map((id) => logId("rule_id", id)),
      // Records that are the run's own objects, and records the schema rewrote that the rules read as parsed copies.
      input_records: parsed.records,
      // Baseline records the diff held for the lifecycle, released when it finished.
      baseline_released: baselineReleased,
      // The quiet decisions' measurement.
      quiet: {
        measured: quiet.measured,
        held: quiet.held.length,
        newly_quieted: quiet.newly_quieted.length,
        unverified: quiet.unverified.length,
      },
    });
    if (detection.correlation.degraded !== null) {
      degrade(c, "DEGRADED", detection.correlation.degraded);
      return Promise.resolve({ state: "DEGRADED", note: detection.correlation.degraded });
    }
    return Promise.resolve({});
  };
}

const META_RULE_IDS: ReadonlySet<string> = new Set(RULES.filter((r) => r.mode.includes("meta")).map((r) => r.id));

function withCustomStatus(p: RuleStatusPolicy, custom: EffectiveCustomRules): RuleStatusPolicy {
  return Object.keys(custom.status).length === 0 ? p : { ...p, overrides: { ...p.overrides, ...custom.status } };
}

function shadowPolicy(config: LoadedConfig): RuleStatusPolicy {
  return {
    shadow_days: config.policy.rules.shadow_days,
    precision_bar: config.policy.rules.precision_bar,
    min_reviews: config.policy.rules.min_reviews,
    overrides: config.policy.rules.status,
  };
}

// I10 from what the manifest keeps: the three hashes.
export function policyDeltaOf(
  hashes: { config_hash: string; suppressions_hash: string; allowlists_hash: string },
  manifest: { config_hash: string; suppressions_hash: string; allowlists_hash: string } | null,
  engine: PolicyDeltaSummary,
): PolicyDeltaSummary {
  if (manifest === null) return engine;
  const changed = (a: string, b: string) => (a === b ? 0 : 1);
  return {
    config_changed: engine.config_changed || hashes.config_hash !== manifest.config_hash,
    suppressions: {
      added: engine.suppressions.added,
      removed: engine.suppressions.removed,
      changed: Math.max(engine.suppressions.changed, changed(hashes.suppressions_hash, manifest.suppressions_hash)),
    },
    allowlists: {
      added: engine.allowlists.added,
      removed: engine.allowlists.removed,
      changed: Math.max(engine.allowlists.changed, changed(hashes.allowlists_hash, manifest.allowlists_hash)),
    },
    demotes_critical: engine.demotes_critical,
  };
}

function familyOf(name: string): EventFamily {
  for (const family of Object.keys(EVENT_FAMILIES) as EventFamily[]) {
    if (EVENT_FAMILIES[family].includes(name)) return family;
  }
  return "write_sample";
}

// An event as the model may see it: enums, booleans, handles and keyed hashes only (EvidenceProjection). EC2 answers a
// refused dry run with `Client.DryRunOperation`: a probe of what a principal may do, which the verifier should see.
const DOTTED_ERROR_CODE = /^(?:Client|Server)(?:\.[A-Za-z]+)+$/;

export function projectEvent(e: EventRecord, packs?: ProjectionInput["detector_packs"]): EvidenceProjection {
  const attrs: Record<string, ProjectionValue> = {
    event_name: withoutApiVersion(e.event_name),
    event_source: e.event_source,
    principal: e.principal.handle,
    principal_type: e.principal.type,
    read_only: e.read_only,
    region: e.region,
    in_org: e.principal.in_org,
    mfa: e.principal.mfa,
    is_deployer: e.principal.is_deployer,
    ua_class: e.ua_class,
    ip_class: e.src.ip_class,
  };
  if (e.error_code !== undefined) attrs.error_code = e.error_code;
  if (e.invoked_by !== undefined && TokenSchema.safeParse(e.invoked_by).success) attrs.invoked_by = e.invoked_by;
  e.resources.forEach((r, i) => {
    attrs[`resources.${i}.handle`] = r.handle;
    attrs[`resources.${i}.type`] = r.type;
  });
  for (const [k, v] of Object.entries(e.request)) attrs[`request.${k}`] = v;
  // Every string through the payload check at the leaf: one odd value costs that attribute, never the model layer for
  // the day.
  const shown: Record<string, ProjectionValue> = {};
  for (const [k, v] of Object.entries(attrs)) {
    if (typeof v !== "string") {
      shown[k] = v;
      continue;
    }
    const kept = projectableValue(k === "error_code" && DOTTED_ERROR_CODE.test(v) ? v.replace(/\./g, "_") : v, packs);
    if (kept !== undefined) shown[k] = kept;
  }
  return { ref: e.tid, kind: `ev:${familyOf(e.event_name)}`, attrs: shown, time_bucket: e.time.slice(0, 13) };
}

const DELTA_STATES: ReadonlySet<Finding["state"]> = new Set(["NEW", "CHANGED", "REOPENED"]);

interface ProjectionArgs {
  run_id: string;
  findings: readonly Finding[];
  groups: readonly CandidateGroup[];
  evidence: readonly EvidenceRecord[];
  events: readonly EventRecord[];
  accounts: Readonly<Record<string, string>>;
  output_canary: string;
  detector_packs: ProjectionInput["detector_packs"];
}

// The delta and what it cites, and the persisting findings that share a group with a delta member (<= 20).
export function projectionOf(args: ProjectionArgs): {
  input: ProjectionInput;
  by_handle: Map<string, string[]>;
  handles: Set<string>;
} {
  const byEid = new Map(args.evidence.map((r) => [r.eid, r]));
  const byTid = new Map(args.events.map((e) => [e.tid, e]));
  const delta = args.findings.filter((f) => DELTA_STATES.has(f.state));
  const deltaIds = new Set(delta.map((f) => f.finding_id));
  const related = args.groups.filter((g) => g.fids.some((fid) => deltaIds.has(fid)));
  const relatedIds = new Set(related.flatMap((g) => g.fids));
  const persisting = args.findings.filter((f) => f.state === "PERSISTING" && relatedIds.has(f.finding_id)).slice(0, 20);
  const refs = new Set<string>();
  for (const f of [...delta, ...persisting]) for (const cite of f.evidence) refs.add(cite.ref);
  for (const g of related) for (const tid of g.tids) refs.add(tid);
  // The delta, then every open CRITICAL and HIGH, worst first, up to the per-run cap with room for the ones it will
  // skip; with the cited records the payload does not already carry.
  const verify = args.findings
    .filter(
      (f) =>
        VERIFY_STATES.has(f.state) &&
        (deltaIds.has(f.finding_id) || f.severity.assigned === "critical" || f.severity.assigned === "high"),
    )
    .sort(verifyOrder)
    .slice(0, FINDING_CLAIMS_MAX + 8);
  const verifyRefs = new Set<string>();
  for (const f of verify) for (const cite of f.evidence) if (!refs.has(cite.ref)) verifyRefs.add(cite.ref);
  const byHandle = new Map<string, string[]>();
  const handles = new Set<string>();
  const note = (handle: string, ref: string): void => {
    handles.add(handle);
    byHandle.set(handle, [...(byHandle.get(handle) ?? []), ref]);
  };
  const collect = (wanted: ReadonlySet<string>): (EvidenceProjection | EvidenceRecord)[] => {
    const out: (EvidenceProjection | EvidenceRecord)[] = [];
    for (const ref of [...wanted].sort()) {
      if (ref.startsWith("e/")) {
        const r = byEid.get(ref);
        if (r === undefined) continue;
        out.push(r);
        note(r.resource.handle, r.eid);
        for (const h of Object.values(r.untrusted)) note(h, r.eid);
      } else {
        const e = byTid.get(ref);
        if (e === undefined) continue;
        const p = projectEvent(e, args.detector_packs);
        out.push(p);
        for (const v of Object.values(p.attrs))
          if (typeof v === "string" && /^(STR#|res-|user-|acct-)/.test(v)) note(v, p.ref);
      }
    }
    return out;
  };
  const evidence = collect(refs);
  const verifyEvidence = collect(verifyRefs);
  for (const h of Object.values(args.accounts)) handles.add(h);
  return {
    input: {
      run_id: args.run_id,
      output_canary: args.output_canary,
      delta: {
        new: delta.filter((f) => f.state === "NEW"),
        changed: delta.filter((f) => f.state === "CHANGED"),
        reopened: delta.filter((f) => f.state === "REOPENED"),
        resolved: args.findings.filter((f) => f.state === "RESOLVED").map((f) => f.finding_id),
      },
      groups: [...related],
      persisting_related: persisting,
      evidence,
      accounts: args.accounts,
      detector_packs: args.detector_packs,
      verify: { findings: verify, evidence: verifyEvidence },
    },
    by_handle: byHandle,
    handles,
  };
}

// What the verifier may be asked about: a finding on the board. Nothing resolved, suppressed or unobserved.
const VERIFY_STATES: ReadonlySet<Finding["state"]> = new Set<Finding["state"]>([
  "NEW",
  "CHANGED",
  "REOPENED",
  "PERSISTING",
  "OPEN",
]);

export function canaryStrings(c: ReturnType<typeof compositionOf>): string[] {
  return canaryValues(c.canaries);
}

// ---------------------------------------------------------------------------------------------------------------
//
// Late meta.

interface LateMetaHeld {
  data: RuleCtxData;
  carry: boolean;
  lifecycle: (findings: Finding[], observation: LifecycleObservation) => LifecycleOutput;
}

const LATE_META = new WeakMap<Composition, LateMetaHeld>();
const RULE_NEEDS = new Map<string, Rule["needs"]>(RULES.map((r) => [r.id, r.needs]));

type LateLifecycleBase = Omit<Parameters<typeof computeLifecycle>[0], "current" | "bootstrapRules" | "needsOf"> & {
  seenRules: ReadonlySet<string> | null;
};

function lateMetaHeld(data: RuleCtxData, base: LateLifecycleBase): LateMetaHeld {
  const { seenRules, ...input } = base;
  return {
    data,
    carry: input.carry === true,
    lifecycle: (current, observation) =>
      computeLifecycle({
        ...input,
        ...observation,
        current,
        needsOf: (id) => RULE_NEEDS.get(id),
        ...(seenRules === null ? {} : { bootstrapRules: firstRunRules(current, seenRules) }),
      }),
  };
}

// The model statuses that mean the run had no model help: the router could not be reached, or the gate refused what
// came back.
const MODEL_UNAVAILABLE_STATUSES: ReadonlySet<StageStatus> = new Set<StageStatus>(["unavailable", "rejected"]);

// The run's own late-coded signals and the model step's outcome. A model step that never finished left no outcome:
// that is model help missing too.
export function lateSignalsOf(
  c: { signals: readonly SelfSignal[]; model: Pick<StageResult, "status" | "calls"> | null },
  hubAccount: string,
): SelfSignal[] {
  const out: SelfSignal[] = c.signals.filter((s) => isLateMetaCode(s.code));
  // the run has no model step, so no model result is model help that never ran, not model help that failed.
  if (c.model !== null && MODEL_UNAVAILABLE_STATUSES.has(c.model.status)) {
    out.push({ code: "LLM_UNAVAILABLE", account: hubAccount, subject: "model" });
  }
  if (c.model?.calls.some((call) => call.endpoint_drift === true)) {
    out.push({ code: "LLM_ENDPOINT_DRIFT", account: hubAccount, subject: "model" });
  }
  return out;
}

export function lateMetaStage(): Stage {
  return (_ctx, a) => {
    if (!hasComposition(a)) return Promise.resolve({});
    const c = compositionOf(a);
    const held = LATE_META.get(c);
    // No rules step, no board to append to: the run already failed before it.
    if (held === undefined) return Promise.resolve({});
    const box: { lived: LifecycleOutput | null } = { lived: null };
    const out = runLateMeta({
      ctx: held.data,
      signals: lateSignalsOf(c, held.data.run.hub_account),
      lifecycle: (findings, _ctx, observation) => {
        for (const f of filedBy(findings, held.carry)) c.made.add(f.fingerprint);
        box.lived = held.lifecycle(findings, observation);
        return box.lived.findings;
      },
    });
    LATE_META.delete(c);
    a.findings = [...a.findings, ...out.findings];
    const late = box.lived;
    if (c.lifecycle !== null && late !== null) {
      // The run's counts, with late meta's added the way the rules step adds its own meta lifecycle's.
      const counts = { ...c.lifecycle.counts };
      for (const k of ["NEW", "PERSISTING", "CHANGED", "RESOLVED", "UNOBSERVED", "REOPENED", "BASELINE"] as const) {
        counts[k] += late.counts[k];
      }
      c.lifecycle = {
        findings: [...c.lifecycle.findings, ...out.findings],
        closed_by_window: [...c.lifecycle.closed_by_window, ...late.closed_by_window],
        counts,
        resolved_scopes: { ...c.lifecycle.resolved_scopes, ...late.resolved_scopes },
      };
    }
    const state = stateAfterLateMeta(c.state, out.findings);
    if (state === c.state) return Promise.resolve({});
    degrade(c, state);
    return Promise.resolve({ state });
  };
}
