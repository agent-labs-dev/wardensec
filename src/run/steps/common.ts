import type { CloudWatchLogsClient } from "@aws-sdk/client-cloudwatch-logs";
import type { S3Client } from "@aws-sdk/client-s3";
import { recordKey } from "../../authority/kernel/record.js";
import type { FoldClock } from "../../authority/time.js";
import type { ReleaseObjects } from "../../authority/trust-facts.js";
import type { HubSession } from "../../aws/identity.js";
import { awsReceiptClean, awsSideReceipts } from "../../cluster/view.js";
import { RateLimiters } from "../../collectors/aws/ratelimit.js";
import type { K8sTransport } from "../../collectors/k8s/client.js";
import type { AlbKeySource } from "../../console/alb.js";
import type { PreviewView, Case as ShownCase } from "../../console/model/cases.js";
import { FieldPolicy } from "../../fieldpolicy/index.js";
import { loadShippedAsnTable } from "../../intel/asn.js";
import type { ReachTests } from "../../intel/blast.js";
import type { Case } from "../../intel/casefile.js";
import type { CaseId } from "../../intel/cases.js";
import { applyJewelReach, buildCaseSeeds, type CaseSeed, type CaseSeeds } from "../../intel/cases.js";
import type { PhaseGap, PhaseResult } from "../../intel/coverage-phase.js";
import { leadSeed } from "../../intel/leads.js";
import type { CasePlanRequest } from "../../intel/planreq.js";
import type { PhaseAResult } from "../../intel/playbook.js";
import type { StatusResult } from "../../intel/status.js";
import type { EvidenceStore } from "../../intel/store.js";
import { makeCanaries } from "../../llm/canary.js";
import { ADVISORY_CASE_MAX, type CaseIndexEntry } from "../../model/case-index.js";
import {
  type ClusterRead,
  type ClusterRef,
  type CollectorReceipt,
  type ControlResult,
  type Coverage,
  clusterObservation,
  clusterScopeKey,
  type EventFamily,
  type EventFamilySummary,
  type KeyedHash,
  type ReceiptReason,
  type RunProfile,
  summariseFamilies,
  type Token,
  type UnwatchedPlaces,
  WardenError,
} from "../../model/index.js";
import type { AccountId, IsoDateTime, Region, Sev, Sha256Hex } from "../../model/primitives.js";
import { signedModelRuleDeclared } from "../../model/scanner-route.js";
import type { ProbeResult } from "../../net/http.js";
import {
  AssetClassifier,
  HandleTable,
  IpClassifier,
  type KeyedHasher,
  loadAwsRanges,
  loadThreatFeeds,
  withRekey,
} from "../../normalise/index.js";
import { type KnownPlacesView, unwatchedPlaces } from "../../rules/coverage/unwatched.js";
import type { SetupSecretReads } from "../../selfcheck/console-edge.js";
import type { DeadmanReads } from "../../selfcheck/deadman.js";
import type { DelegationLookup } from "../../selfcheck/delegation.js";
import type { SinkClient } from "../../sink/client.js";
import { type LocalSink, localSink } from "../../sink/local.js";
import { linkChain, reportHash } from "../../state/index.js";
import { type GenesisRead, type WatchStart, watchingSinceOf } from "../../state/manifest.js";
import type { CourierSigner, WebhookNetwork } from "../../witness/courier/webhook.js";
import type { HubStackFacts } from "../agents/ports.js";
import { type PriorAgents, readUnchainedAgents } from "../agents/result.js";
import type { AgentsSeams } from "../agents/seams.js";
import type { AuthorityRun, AuthoritySources } from "../authority.js";
import type { CaseTargets } from "../case-targets.js";
import { type Composition, compositionOf, type EventScope, hasComposition, setComposition } from "../composition.js";
import type { DefendTrailPorts } from "../defend-trail.js";
import type { FootprintSources } from "../footprint-step.js";
import type { JewelReach } from "../jewel-reach.js";
import type { LaneCheckSources } from "../lane-checks.js";
import type { GateContext, RunArtifacts, StepContext } from "../lifecycle.js";
import type { readFlowLogs } from "../posture-live.js";
import type { S3PathClients } from "../s3-path-check.js";
import { organizationObservation, type ScopePlan } from "../scope.js";
import type { StockedPacks } from "../vendor-pack.js";
import type { AdvisorySources } from "../vuln-chain.js";

// What the run steps share: the seams every step may be handed, the run's composition, the error and environment
// tokens, and the two values more than one step writes into the record (the coverage block and the chain link).

// B0: the pipeline composed from the module entry points.

export interface StageDeps {
  exportPorts?: typeof import("./exports/index.js").liveExportPorts;
  observeReads?: typeof import("../scheduled-reads.js").liveObserveReads;
  cloudFrontReads?: typeof import("../pq-scheduled.js").liveCloudFrontReads;
  hubDeploymentStack?: (ctx: StepContext, hub: HubSession) => Promise<Pick<HubStackFacts, "parameters"> | null>;
  readFlowLogs?: typeof readFlowLogs;
  k8sTransport?: (ctx: StepContext) => Promise<K8sTransport>;
  state?: (ctx: StepContext, hub: HubSession) => { s3: S3Client; logs: CloudWatchLogsClient };
  firstNoticeS3?: (ctx: StepContext, hub: HubSession) => S3Client;
  sink?: (ctx: StepContext) => SinkClient;
  // Side-table numbering (per-run random by default; seeded in fixtures).
  handleRng?: () => number;
  canarySeed?: Uint8Array;
  // The console edge checks' reads: the parent DNS delegation lookup and the Secrets Manager client for DescribeSecret.
  lookupDelegation?: DelegationLookup;
  setupSecretReads?: (ctx: StepContext, account: string, region: string) => SetupSecretReads;
  // The dead-man plane's three reads (selfcheck/deadman.ts), taken as one object so a fixture can stand in for all three.
  deadmanReads?: (ctx: StepContext, account: string, region: string) => DeadmanReads;
  // The tick gate's S3 client.
  gateState?: (ctx: GateContext, hub: HubSession) => S3Client;
  // Trusted ALB key resolver for legacy first-enrolment verification. Absent: AWS public-keys.auth.elb.<region>.amazonaws.com.
  albKeys?: (ctx: StepContext | GateContext) => AlbKeySource | null;
  // The S3 gateway path's reads (src/run/s3-path-check.ts), in the hub account's home region. Absent: the self-check
  // step makes none (a fixture); null: no session there.
  s3Path?: (ctx: StepContext, hub: { account: AccountId; region: Region }) => S3PathClients | null;
  // The scheduled full run's start delay in seconds (stages.ts). Absent: drawn from the crypto RNG.
  startDelaySeconds?: () => number;
  // Step 1's raw TCP connect (net/http.ts probeTcp), so a fixture can answer "timeout" or "connected" without a socket.
  egressProbe?: (host: string, port: number, timeoutMs: number) => Promise<ProbeResult>;
  // The authority fold's sources (src/run/authority.ts). Absent: the SDK on the hub session, except where `state`
  // stands in a fixture's bucket, which has no authority bucket beside it, so the fold is not run.
  authority?: (ctx: StepContext, hub: HubSession) => ((signal: AbortSignal) => AuthoritySources) | null;
  // The fold's trusted clock (authority/time.ts). Absent: the system clocks, bounded by the AWS answers the sources see.
  authorityClock?: (ctx: StepContext) => FoldClock;
  // The tick gate's own fold (src/run/schedule.ts): its sources and clock. Absent: the SDK on the hub session, except
  // where `gateState` or `state` stands in a fixture's bucket, where the gate holds the release's schedule.
  gateAuthority?: (ctx: GateContext, hub: HubSession) => ((signal: AbortSignal) => AuthoritySources) | null;
  gateClock?: (ctx: GateContext) => FoldClock;
  // The cases step's exact targets: each case actor's target by the ARN text the side table holds and an AWS-written
  // hash verifies, and the ARNs no request names. Absent: the run's own reader over its store (src/run/case-targets.ts
  // runCaseTargets); a fixture may stand in a fixed set.
  caseTargets?: (ctx: StepContext, artifacts: RunArtifacts) => Promise<CaseTargets>;
  // How long persist_post waits for its own ledger record to read back before it holds the run's case publication
  // (src/run/ledger-readback.ts). Absent: READBACK_BUDGET_MS.
  readbackBudgetMs?: number;
  // The Slack incoming-webhook URLs staged for the push step.
  slackWebhooks?: (ctx: StepContext) => Promise<readonly string[]>;
  slackTransport?: WebhookNetwork;
  // the courier key derived from the staged webhook_signing_key (Secret wardensec-push-staged), or null when none is
  // staged.
  courierSigner?: (ctx: StepContext, expected: string | null) => Promise<CourierSigner | null>;
  // The agents step's seams (steps/agents.ts): the model client, the follow-up readers, the single flight and the price
  // list. Absent: the invoke-only Bedrock session, the run's own readers and the state bucket's lease.
  agents?: AgentsSeams;
  // The sweep's lane checks (run/lane-checks.ts): the hub's lane objects, the queue ages and each member's forwarders.
  // Absent: the sweep makes none (a fixture).
  footprint?: (
    ctx: StepContext,
    hub: { account: AccountId; region: Region },
  ) => FootprintSources | null | Promise<FootprintSources | null>;
  laneChecks?: (
    ctx: StepContext,
    hub: { account: AccountId; region: Region },
  ) => LaneCheckSources | null | Promise<LaneCheckSources | null>;
  // where Defend's proof reads the trail of Defend's sessions: the hub's lane objects and each account's CloudTrail for
  // the lookups by key. Absent: stays partial with its gap (a fixture).
  defendTrail?: (
    ctx: StepContext,
    hub: { account: AccountId; region: Region },
  ) => DefendTrailPorts | null | Promise<DefendTrailPorts | null>;
  // the vulns step's advisory sources (src/run/vuln-chain.ts). Absent: the step does nothing (a fixture).
  advisories?: (
    ctx: StepContext,
    hub: { account: AccountId; region: Region },
    // the release the authority ledger adopted, whose stocked root chain and baseline the chain stands on.
    release_sha256: string | null,
  ) => AdvisorySources | null | Promise<AdvisorySources | null>;
  // the release bucket the trust facts are read from, for a fixture whose authority is not AWS. Absent: the deployed
  // run reads the bucket its environment names (WARDEN_RELEASE_BUCKET) with its own session.
  releaseObjects?: (signal: AbortSignal) => ReleaseObjects;
  // the vendor packs the release the authority ledger adopted carries, verified from the stocked objects
  // (src/run/vendor-pack.ts). Absent, or null from it: no pack is read, so an effective pack is never evaluated and the
  // run says so (CUSTOM_RULE_INVALID for the pack).
  vendorPacks?: (
    ctx: StepContext,
    hub: { account: AccountId; region: Region },
    release_sha256: string,
  ) => StockedPacks | null | Promise<StockedPacks | null>;
}

export const ZERO_DIGEST = `sha256:${"0".repeat(64)}`;
export const ZERO_SHA = "0".repeat(64);
export const PLACEHOLDER_SHA = "0000000";

export function errorToken(e: unknown): Token {
  if (e instanceof WardenError) return e.code;
  const name = e instanceof Error ? e.name : "Error";
  // A failed fetch is a bare TypeError; the errno (ECONNREFUSED, ENOTFOUND, ...) sits on its cause.
  const cause =
    e instanceof Error && e.cause instanceof Error ? ((e.cause as { code?: unknown }).code ?? e.cause.name) : undefined;
  const joined = typeof cause === "string" && cause.length > 0 ? `${name}:${cause}` : name;
  return joined.replace(/[^A-Za-z0-9_.:/*+=-]/g, "_").slice(0, 128) || "Error";
}

export function envToken(
  env: Readonly<Record<string, string | undefined>>,
  key: string,
  re: RegExp,
  fallback: string,
): string {
  const v = env[key];
  return v !== undefined && re.test(v) ? v : fallback;
}

export function ensureComposition(ctx: StepContext, a: RunArtifacts, deps: StageDeps): Composition {
  if (hasComposition(a)) return compositionOf(a);
  const config = ctx.run.config;
  const policy = FieldPolicy.fromLoaded(config);
  const keyring = policy.keyring;
  // The sink, assembled in this process from the run's own config and secrets (sink/local.ts); a test stands a client
  // in through deps.sink and the manifest then records no fingerprints.
  const injected = deps.sink?.(ctx) ?? null;
  const local = injected === null ? localSink(config, ctx.run.run_id, ctx.log) : null;
  const current: KeyedHasher = (v) => keyring.hash(v);
  let keyed = current;
  let rekey: Map<KeyedHash, KeyedHash> | undefined;
  let detachRekey: Composition["detachRekey"];
  if (keyring.rotating) {
    const r = withRekey(current, (v) => {
      const h = keyring.hashPrev(v);
      if (h === undefined) throw new Error("previous fingerprint key vanished mid-run");
      return h;
    });
    keyed = r.keyed;
    rekey = r.rekey;
    detachRekey = r.detach;
  }
  // Fails closed: a build that lost a baked file cannot classify, and says so before it reads anything.
  const ipRanges = loadAwsRanges();
  const threatFeeds = loadThreatFeeds();
  // Fails open: no table means no AS numbers, never no watch (principle 8); the log says why (W07).
  const asnLoad = loadShippedAsnTable();
  if (!asnLoad.ok) ctx.log.warn("asn.table.unread", { reason: asnLoad.reason });
  const c: Composition = {
    deployRoleGeneration: null,
    state: "COMPLETE",
    notes: [],
    policy,
    keyed,
    rekey,
    ...(detachRekey === undefined ? {} : { detachRekey }),
    handles: new HandleTable(deps.handleRng === undefined ? {} : { rng: deps.handleRng }),
    assets: new AssetClassifier(config.policy.assets.classes),
    eventObservations: new Map(),
    ipClass: new IpClassifier(
      config.policy.network.org_egress_cidrs,
      ipRanges.cidrs,
      threatFeeds.tor_exits,
      threatFeeds.known_bad,
    ),
    ipRanges,
    threatFeeds,
    asn: asnLoad.ok ? asnLoad.table : null,
    canaries: makeCanaries(deps.canarySeed ?? Buffer.from(ctx.run.canary_nonces.join(""), "hex")),
    limiters: new RateLimiters(ctx.run.clock),
    sink: injected ?? (local as LocalSink).client,
    sinkDeps: local?.deps ?? null,
    preflight: null,
    preflightError: null,
    egressProbe: null,
    died: null,
    authority: null,
    defendOnNow: null,
    ledgerBase: null,
    quiet: { newly_quieted: [], unverified: [], held: [], asked: [] },
    signals: [],
    k8s: null,
    imageDigest: envToken(ctx.run.env, "WARDEN_IMAGE_DIGEST", /^sha256:[0-9a-f]{64}$/, ZERO_DIGEST),
    podName: null,
    store: null,
    consoleStore: null,
    ledger: null,
    heads: null,
    delivery: null,
    chainRecords: [],
    baseline: null,
    setAside: [],
    baselineSnapshot: null,
    baselineBoard: null,
    previousAggregates: null,
    resolved: [],
    logAnnounced: null,
    footprint: null,
    evidence: [],
    events: [],
    rejected: [],
    pages: 0,
    pending: {},
    unvisited: 0,
    inflight: new Map(),
    eventScopes: [],
    continuous: new Set(),
    eventsCellsLeft: new Map(),
    lookupBaseline: null,
    ec2: { egress: { addresses: [], nat_gateway_ips: [] }, pins: {}, snapshot_block_public_access: {} },
    trails: {},
    trailBuckets: {},
    k8sSelf: null,
    edge: null,
    edgeChecks: null,
    chainWalk: null,
    chainReceipt: null,
    deadman: null,
    deadmanChecks: null,
    defend: null,
    defendSkipped: null,
    stateLocked: null,
    agentsLogging: null,
    laneChecks: null,
    inventory: null,
    platforms: [],
    platformEids: new Map(),
    knowledge: null,
    vulns: null,
    vulnsOpen: null,
    packages: [],
    packageEids: new Map(),
    vulnCells: [],
    vulnBlindSeen: [],
    vulnInspector: [],
    vulnInventory: null,
    vulnRelease: null,
    selfVulns: null,
    vulnReceipts: null,
    vulnAdvisories: new Map(),
    vulnKnowledgeBinding: null,
    vulnSources: { eks: [], rds: [], data: [] },
    vulnsBuild: null,
    jewelReach: null,
    tiers: null,
    graph: null,
    canaryProjectorHit: false,
    diff: null,
    todayRaw: null,
    roll: null,
    excludedPrior: null,
    excludedUnread: false,
    learned: null,
    detection: null,
    ruleMs: new Map(),
    rulesUpgrade: null,
    lifecycle: null,
    made: new Set(),
    ruleStatus: null,
    window: null,
    policyDelta: null,
    model: null,
    digest: null,
    render: null,
    enrolments: null,
    enrolmentsAnchor: null,
    operators: null,
    dashboard: null,
    chain: null,
    failure: null,
    onlyReportRefused: false,
    persist: null,
  };
  setComposition(a, c);
  return c;
}

// One cluster's row as the manifest records it: how it was read from inside, whether the AWS side saw it, and
// — when nothing read it from inside — the one word that says why.
function clusterReceipt(receipts: readonly CollectorReceipt[], c: ClusterRef): CollectorReceipt | undefined {
  const all = receipts.filter(
    (r) =>
      r.collector === "k8s" &&
      r.account === c.account &&
      r.cluster === c.name &&
      (r.cluster_region === undefined || r.cluster_region === c.region),
  );
  return all.find((r) => r.status === "OK" || r.status === "PARTIAL") ?? all[0];
}

// Why there was no inside read, when the receipt cannot say.
function missingReadReason(c: ClusterRef): ReceiptReason {
  switch (clusterObservation(c)) {
    case "resident":
      return "ReadFailed";
    case "excluded":
      return "ByPolicy";
    default:
      return "NoInClusterReader";
  }
}

function withObservation(c: ClusterRef, receipts: readonly CollectorReceipt[], observedAt: string): ClusterRef {
  const inside = clusterReceipt(receipts, c);
  // The same join the /clusters row and `warden cluster preflight` make when they NAME the AWS-side read
  // (cluster/view.ts): one definition, so the flag this writes and the words those print cannot describe different
  // reads.
  const awsSide = awsSideReceipts(c, receipts);
  const read =
    inside !== undefined &&
    (inside.status === "OK" || (inside.status === "PARTIAL" && inside.cluster_region === undefined));
  return {
    ...c,
    observation: clusterObservation(c),
    observed_from_aws: awsSide.length > 0 && awsSide.every(awsReceiptClean),
    // When the inside read landed.
    ...(inside?.cluster_region === undefined || inside.status === "SKIPPED" ? {} : { inside_attempted_at: observedAt }),
    ...(read ? { inside_read_at: observedAt } : { inside_reason: inside?.reason ?? missingReadReason(c) }),
  };
}

function clusterRead(c: ClusterRef, receipts: readonly CollectorReceipt[]): ClusterRead {
  const inside = clusterReceipt(receipts, c);
  if (inside === undefined || inside.status === "SKIPPED" || inside.status === "FAILED") return { via: "none" };
  // Only the home cluster is read in process; a bundle ingest (U15) fills the rest of this shape.
  return { via: c.resident || inside.cluster_region !== undefined ? "in_process" : "bundle", items: inside.items };
}

// The manifest's coverage block: the plan's pre-filled receipts, the collectors' receipts, every control wherever it
// was recorded (the planner's, the receipts', the differ's vacuous), the planned collector set — including collectors
// not in this build, so the coverage line's denominator never narrows (1a) — and one row per discovered cluster, read
// or not.
export function coverageOf(
  plan: ScopePlan,
  receipts: readonly CollectorReceipt[],
  controls: readonly ControlResult[],
  observedAt: string = new Date(0).toISOString(),
  families: readonly EventFamilySummary[] = [],
  previousUnwatched: UnwatchedPlaces | null = null,
): Coverage {
  const all = [...plan.receipts, ...receipts];
  const every = [...plan.controls, ...controls, ...all.flatMap((r) => r.controls)];
  return {
    accounts: plan.accounts.map((p) => p.account),
    regions_by_account: plan.regions_by_account,
    clusters: plan.clusters.map((c) => withObservation(c, all, observedAt)),
    // Keyed by account/region/name, never account/name: EKS cluster names are region-scoped, so one account may hold
    // `reports` in two regions, and a two-segment key silently collapsed the two rows into one — five clusters in the
    // denominator, four read records.
    cluster_reads: Object.fromEntries(plan.clusters.map((c) => [clusterScopeKey(c), clusterRead(c, all)])),
    receipts: all,
    controls: {
      pass: every.filter((x) => x.status === "PASS").length,
      fail: every.filter((x) => x.status === "FAIL").length,
      na: every.filter((x) => x.status === "NA").length,
    },
    org_mode: plan.org.mode,
    organization: organizationObservation(plan),
    planned_collectors: [...new Set([...plan.cells, ...plan.receipts].map((x) => x.collector))].sort(),
    families: [...families],
    unwatched: unwatchedOf(plan, previousUnwatched),
  };
}

// The scope plan as the pure unwatched-places module reads it (src/rules/coverage/unwatched.ts).
export function knownPlacesView(
  plan: Pick<ScopePlan, "accounts" | "org" | "known_places" | "clusters">,
): KnownPlacesView {
  return {
    scoped_accounts: plan.accounts.map((p) => p.account),
    org_accounts:
      plan.org.configured === "none" || plan.org.accounts === null
        ? null
        : plan.org.accounts.filter((a) => a.status === "ACTIVE").map((a) => a.id),
    regions: plan.known_places.regions.map((r) => ({
      account: r.account,
      status: r.status,
      covered: r.covered,
      not_covered: r.not_covered,
    })),
    cluster_lists: plan.known_places.clusters.map((l) => ({ account: l.account, region: l.region, status: l.status })),
    clusters: plan.clusters.map((c) => ({
      account: c.account,
      region: c.region,
      name: c.name,
      mode: clusterObservation(c),
    })),
  };
}

// This run's unwatched places, the baseline's carried forward where a source did not answer.
export function unwatchedOf(
  plan: Pick<ScopePlan, "accounts" | "org" | "known_places" | "clusters">,
  previous: UnwatchedPlaces | null | undefined,
): UnwatchedPlaces {
  return unwatchedPlaces(knownPlacesView(plan), previous ?? null);
}

// The manifest's `families[]`: every family the run asked the event source for, summarised over every planned
// cloudtrail-events scope. A planned scope that never returned its receipts counts as read for nothing.
export function familiesOf(
  plan: Pick<ScopePlan, "cells">,
  scopes: readonly EventScope[],
  planned: readonly EventFamily[],
): EventFamilySummary[] {
  const cells = plan.cells.filter((x) => x.collector === "cloudtrail-events").length;
  const read = scopes.flatMap((s) => (s.families === undefined ? [] : [s.families]));
  return summariseFamilies(planned, cells, read);
}

export function chainFor(c: Composition, a: RunArtifacts, runId: string) {
  if (c.chain !== null) return c.chain;
  const prev = c.heads?.prev_chain_hash ?? null;
  c.chain = linkChain(prev, reportHash(a.findings), runId);
  return c.chain;
}

/**
 * What the run's authority fold says of the install's first genesis: position 0's first write when this fold verified
 * the first generation's genesis; `none` when it read the first generation's ledger whole and found no genesis, and no
 * earlier fold had verified one; else `unread`. A later generation's genesis is a recovery, never the watch start.
 */
export function genesisReadOf(a: Pick<AuthorityRun, "state" | "held" | "input"> | null): GenesisRead {
  const input = a?.input;
  if (a === null || input === undefined || input.bucket.generation !== 1 || a.state.degraded !== null) return "unread";
  if (a.state.status === "awaiting_genesis") return a.held.install === null ? "none" : "unread";
  if (a.state.install === null) return "unread";
  const key = recordKey(0);
  const lms = (input.hub ?? []).filter((v) => v.key === key && !v.delete_marker).map((v) => v.lm);
  return lms.length === 0 ? "unread" : { at: new Date(Math.min(...lms)).toISOString() };
}

const WATCHING = new WeakMap<Composition, WatchStart>();

// The install's watch start (watchingSinceOf), decided once per run so the rules, cases and persist steps agree.
function watchStartOf(c: Composition, profile: RunProfile, readEnd: IsoDateTime): WatchStart {
  let w = WATCHING.get(c);
  if (w === undefined) {
    const chain = {
      first: c.heads?.status === "BOOTSTRAP",
      leads: profile === "full" || c.fullHead === null,
      sibling: c.siblingWatching ?? null,
    };
    w = watchingSinceOf(c.baseline, chain, genesisReadOf(c.authority ?? null), readEnd);
    WATCHING.set(c, w);
  }
  return w;
}

/** The instant the run judges from: a call before it is history; null when unknown (nothing is). */
export function watchingOf(c: Composition, profile: RunProfile, readEnd: IsoDateTime): IsoDateTime | null {
  return watchStartOf(c, profile, readEnd).since;
}

/** The watch start the run's manifest records: carried once recorded, else the first genesis; null before it. */
export function recordedWatchOf(c: Composition, profile: RunProfile, readEnd: IsoDateTime): IsoDateTime | null {
  return watchStartOf(c, profile, readEnd).recorded;
}

// ---- what one step hands the later ones, held per run (a step file never imports another) ----

const INVESTIGATIONS = new WeakMap<Composition, { result: PhaseAResult; store: EvidenceStore }>();

/** The investigate step's phase A result and the store it read. */
export function setInvestigation(c: Composition, v: { result: PhaseAResult; store: EvidenceStore }): void {
  INVESTIGATIONS.set(c, v);
}

/** The run's phase A result and the store it read, for the cases step, the brief and the telemetry record. */
export function investigationOf(c: Composition): { result: PhaseAResult; store: EvidenceStore } | null {
  return INVESTIGATIONS.get(c) ?? null;
}

export const CASE_NOTICE_KINDS = ["blinded", "under_attack"] as const;
export type CaseNoticeKind = (typeof CASE_NOTICE_KINDS)[number];

/** What the notice step sends: one per case that is blind by a dark source or under attack. */
export interface CaseNotice {
  readonly case_id: CaseId;
  readonly kind: CaseNoticeKind;
  readonly severity: Sev;
  /** The dark source ids, for Blinded; empty otherwise. */
  readonly dark: readonly string[];
  /** When the case was last updated. */
  readonly at: IsoDateTime;
  /** When the state began: the case last entered active_attack, or its covering source went dark. */
  readonly since: IsoDateTime;
  /**
   * The newest earlier verdict on the case already held this state (an attack an earlier run of either profile
   * decided): it is told once, and so is due only while no run has delivered it, whatever instant this board dates it.
   */
  readonly continues?: true;
}

export interface CaseRecord {
  readonly evidence_unread?: boolean;
  readonly case: Case;
  readonly case_sha256: Sha256Hex;
  readonly status: StatusResult;
  readonly phase: PhaseResult;
  readonly plan_request: CasePlanRequest | null;
  /** When the case last entered active_attack; null when it is not active. */
  readonly active_since: IsoDateTime | null;
  /** Its sources dark now, as the case index keeps them (CaseIndexEntry `dark`). Absent: none. */
  readonly held?: CaseIndexEntry["dark"];
  readonly episodes?: CaseIndexEntry["episodes"];
  readonly history?: CaseIndexEntry["history"];
  /** The access tests behind the case's radius (reachTests); absent: the simulator answered for none of its actors. */
  readonly reach_tests?: ReachTests;
}

/**
 * An open case an earlier run decided whose findings this run's board does not hold (its calls left the read window,
 * or a short read did not return them): kept in the run's case index and on Now, its status decided again by the status
 * rules from its last record, never dropped by the clock alone.
 */
export interface CarriedCase {
  readonly observed?: CaseRecord;
  /** Its line in this run's case index: the earlier line with the status decided again. */
  readonly entry: CaseIndexEntry;
  /** The case as Now last showed it, with that status; null when no snapshot held it (it then stays in the index). */
  readonly view: ShownCase | null;
  readonly status: StatusResult;
}

/**
 * What a check with a narrower read learned of an open case's coverage (narrowedCases): the phase with the sources it
 * read back, the sources still dark, and the closed windows over the case to tell.
 */
export interface PhaseMend {
  readonly phase: CaseIndexEntry["phase"];
  readonly dark: readonly string[];
  readonly gaps: readonly PhaseGap[];
  /** The sources still dark as the index line keeps them; absent when the earlier line did not say which trails. */
  readonly held?: NonNullable<CaseIndexEntry["dark"]>;
}

/** The view Now last showed of a case this run decided again without reading its calls again (earlierViewsOf). */
export interface EarlierView {
  readonly view: ShownCase;
  /** What this run's event read vouches for where the records it did not read were made; null when it read nothing there. */
  readonly read: { readonly from: IsoDateTime; readonly to: IsoDateTime } | null;
  /** The run's read holds every call the case rests on: only other records were not read. */
  readonly again?: true;
  /** This run as Runs names it: its kind and its start. */
  readonly check: { readonly kind: "change_check" | "full_scan"; readonly started: IsoDateTime };
}

export interface CasesResult {
  readonly new_suspected?: number;
  readonly prior_unread?: boolean;
  readonly cases: readonly CaseRecord[];
  readonly detected_at?: IsoDateTime;
  /** The open cases carried from earlier runs (CarriedCase); absent: none. */
  readonly carried?: readonly CarriedCase[];
  readonly closed?: readonly CaseIndexEntry[];
  /** By case id, the earlier view of each case this run decided without reading its calls again. Absent: none. */
  readonly earlier?: ReadonlyMap<string, EarlierView>;
  /**
   * By case id, the view Now last showed of a case a check with a narrower read raised (narrowedCases): the snapshot
   * lays the new view over it, so the raise adds and takes nothing away. Absent: none.
   */
  readonly kept?: ReadonlyMap<string, ShownCase>;
  /** By case id, what a check with a narrower read learned of the case's coverage (PhaseMend). Absent: none. */
  readonly mended?: ReadonlyMap<string, PhaseMend>;
  readonly notices: readonly CaseNotice[];
  readonly advisory?: readonly CaseRecord[];
  /** Uses the publication step's remaining time after baseline delivery. */
  readonly decideAdvisory?: (ctx: StepContext) => readonly CaseRecord[];
  /** the locked preview of each case, by case id, built only while Defend is off; absent otherwise. */
  readonly previews?: ReadonlyMap<string, readonly PreviewView[]>;
}

const CASES = new WeakMap<Composition, CasesResult>();
const UNCOMMITTED_CASES = new WeakSet<Composition>();

export function holdCasePublication(c: Composition): void {
  UNCOMMITTED_CASES.add(c);
}

export function casePublicationHeld(c: Composition): boolean {
  return UNCOMMITTED_CASES.has(c);
}

/** The cases step's records and notices. */
export function setCases(c: Composition, v: CasesResult): void {
  CASES.set(c, v);
}

/** The run's case records and notices, for render, persist_post and the notice step; null before the step ran. */
export function casesOf(c: Composition): CasesResult | null {
  return CASES.get(c) ?? null;
}

// `used` once a step has chained the record or acted on it: from then on it is what this run says, whatever a read that
// is still running finds.
const PRIOR_AGENTS = new WeakMap<Composition, { readonly value: PriorAgents; readonly used: boolean }>();

/** Holds the previous run's agents record for the steps that need it; returns what the run holds, which use fixes. */
export function setPriorAgents(c: Composition, v: PriorAgents): PriorAgents {
  const held = PRIOR_AGENTS.get(c);
  if (held?.used === true) return held.value;
  PRIOR_AGENTS.set(c, { value: v, used: false });
  return v;
}

/**
 * The previous run's agents record as late meta read it: `unreadable` while that read is unfinished, none when none was
 * owed. The first use fixes it, so the ledger record and the agents step cannot be told two different things.
 */
export function priorAgentsOf(c: Composition): PriorAgents {
  const value = PRIOR_AGENTS.get(c)?.value ?? { kind: "none" };
  PRIOR_AGENTS.set(c, { value, used: true });
  return value;
}

/**
 * The baseline seeds built from the run's code findings.
 */
export function runSeeds(
  store: EvidenceStore,
  groups: Parameters<typeof buildCaseSeeds>[1],
  jewelReach?: JewelReach | null,
): CaseSeeds {
  // with the run's graph, every case is built, asked for its proven jewel reach once, and ranked with it before the
  // cut.
  let seeds: CaseSeeds;
  if (jewelReach == null) seeds = buildCaseSeeds(store, groups);
  else {
    const all = buildCaseSeeds(store, groups, { limit: Number.MAX_SAFE_INTEGER });
    const reach = jewelReach(all.cases.map((s) => ({ case_id: s.case_id, refs: s.seed_refs })));
    seeds = applyJewelReach(
      all,
      [...reach.entries()].map(([case_id, n]) => ({ case_id, reach: n })),
    );
  }
  return seeds;
}

/** Model leads have their own seed set and never enter baseline ranking or investigation. */
export function advisorySeeds(store: EvidenceStore, prior: PriorAgents): CaseSeeds {
  if (prior.kind !== "ok") return { cases: [], skipped: [] };
  const have = new Set<string>();
  const hunt: CaseSeed[] = [];
  for (const lead of prior.result.leads) {
    const seed = leadSeed(lead, store);
    if (seed === null || have.has(seed.case_id)) continue;
    have.add(seed.case_id);
    hunt.push(seed);
    if (hunt.length === ADVISORY_CASE_MAX) break;
  }
  return { cases: hunt, skipped: [] };
}

/**
 * Reads the previous run's agents record once a run: the first step that needs it reads it, the rest reuse it. Only a
 * full run with a state store reads one; anything else chains nothing.
 */
export async function loadPriorAgents(ctx: StepContext, c: Composition): Promise<PriorAgents> {
  const held = PRIOR_AGENTS.get(c);
  if (held !== undefined) return held.value;
  const head = c.heads?.head ?? null;
  let prior: PriorAgents = { kind: "none" };
  // The held fold too: a scan that could not read the authority turns the agents off, and still owes this read.
  const modelRule = signedModelRuleDeclared(c.authority?.state) || signedModelRuleDeclared(c.authority?.held);
  if (
    (!ctx.run.config.installedScanner || modelRule) &&
    c.store !== null &&
    ctx.run.config.config.scan.profile === "full"
  ) {
    // Held before the read starts: late meta's time can end first, and the steps after it must then charge the run and
    // read its record again, never take it for a run that left nothing.
    if (head !== null) setPriorAgents(c, { kind: "unread", run_id: head.run_id, cause: "unreadable" });
    prior = await readUnchainedAgents({
      store: c.store,
      ledger: c.ledger,
      head,
      keyed: c.keyed,
      nowMs: ctx.run.clock.now(),
    });
    if (prior.kind === "unread") ctx.log.warn("agents.prior.unread", { code: "AGENTS_RESULT_UNREAD" });
  }
  return setPriorAgents(c, prior);
}
