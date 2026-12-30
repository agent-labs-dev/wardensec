import type { Advisory } from "../advisories/format.js";
import { AbortedError } from "../aws/ratelimit.js";
import type { TrailSummary } from "../collectors/aws/cloudtrail-posture.js";
import type { Ec2Result } from "../collectors/aws/ec2.js";
import type { RateLimiters } from "../collectors/aws/ratelimit.js";
import type { TrailBucketOutcome } from "../collectors/aws/s3.js";
import type { LaneObjectsResult } from "../collectors/aws/trail-stream.js";
import type { PrevRunFootprint } from "../collectors/controls.js";
import type { K8sTransport } from "../collectors/k8s/client.js";
import type { K8sSelfObservation } from "../collectors/k8s/index.js";
import type { DefendUnread } from "../defend/integrity.js";
import type { RollOutput } from "../diff/aggregates.js";
import type { EvidenceDiff } from "../diff/evidence.js";
import type { LifecycleOutput, ResolvedEntry } from "../diff/lifecycle.js";
import type { FieldPolicy } from "../fieldpolicy/index.js";
import type { InstallInventory } from "../footprint/record.js";
import type { AsnTable } from "../intel/asn.js";
import type { CanarySet } from "../llm/canary.js";
import type { StageResult } from "../llm/stage.js";
import type { AccountReads } from "../model/account-reads.js";
import type { CaseIndexEntry } from "../model/case-index.js";
import type { LoadedConfig, OperatorsFile, RevocationKeyed } from "../model/config.js";
import type {
  BehavioralAggregates,
  Eid,
  EventFamilyCoverage,
  EventRecord,
  EvidenceRecord,
  ExcludedIndex,
  Finding,
  IsoDateTime,
  KeyedHash,
  PolicyDeltaSummary,
  RuleId,
  RunId,
  RunState,
  Token,
} from "../model/index.js";
import type { KnowledgeRecord } from "../model/knowledge.js";
import type { RunLedgerRecord, RunObjectEntry } from "../model/ledger.js";
import type { EgressProbe, SnapshotManifest, TrustedBinding, TrustedState } from "../model/manifest.js";
import type { AccountId, Region } from "../model/primitives.js";
import type { ReadManagement } from "../model/read-management.js";
import type { ScopedHistory } from "../model/scoped-history.js";
import type { DeployRoleGeneration, EventObservation } from "../normalise/events.js";
import type {
  AssetClassifier,
  AwsRanges,
  HandleTable,
  IpClassifier,
  KeyedHasher,
  RekeyingHasher,
  ThreatFeeds,
} from "../normalise/index.js";
import type { Proposal } from "../normalise/known-good-proposals.js";
import type { DeliveryBook, HeadRecord } from "../notify/delivery.js";
import type { SweepResult } from "../obs/died.js";
import type { EnrolmentAnchor, EnrolmentSet } from "../policy/enrolments.js";
import type { RuleStatusOutput } from "../policy/shadow.js";
import type { DashboardHistory, DashboardInput, DashboardPages } from "../render/dashboard-types.js";
import type { RenderOk } from "../render/index.js";
import type { DigestInput } from "../render/types.js";
import type { GraphSummary } from "../rules/ctx.js";
import type { RulesUpgradeRecord } from "../rules/custom/upgrade.js";
import type { DetectionOutput } from "../rules/index.js";
import type { SelfSignal } from "../rules/types.js";
import type { ConsoleEdgeReads, ConsoleEdgeResult } from "../selfcheck/console-edge.js";
import type { DeadmanReadResult, DeadmanResult } from "../selfcheck/deadman.js";
import type { SelfCheckReceipt } from "../selfcheck/receipt.js";
import type { SinkClient } from "../sink/client.js";
import type { PreflightResponse } from "../sink/protocol.js";
import type { SinkDeps } from "../sink/server.js";
import type { HeldRead } from "../state/held.js";
import type {
  Baseline,
  ChainLink,
  ChainWalk,
  FindingsBoard,
  Ledger,
  LedgerHeads,
  PersistOutcome,
  Snapshot,
  StateStore,
} from "../state/index.js";
import type { TrustedAnchor } from "../state/trusted.js";
import type { PackageRaw, PlatformRaw } from "../vulns/inventory.js";
import type { ResourceInventory, VulnMatch } from "../vulns/match/index.js";
import type { OpenState } from "../vulns/open.js";
import type { VulnReceipts } from "../vulns/receipts.js";
import type { SelfVulnView } from "../vulns/self.js";
import type { VulnBlindRow, VulnCellView, VulnView } from "../vulns/view.js";
import type { AuthorityRun } from "./authority.js";
import type { BaselineShown } from "./carried.js";
import type { DefendRunResult } from "./defend-checks.js";
import { worstState } from "./exit.js";
import type { JewelReach } from "./jewel-reach.js";
import type { LaneCheckResult } from "./lane-checks.js";
import type { RunArtifacts } from "./lifecycle.js";
import type { Announced, LogAnnounced } from "./log-announced.js";
import type { PrincipalTiers } from "./privilege-tiers.js";
import type { RunQuietRecord } from "./quiet.js";
import type { InspectorSeen } from "./vulns-reach.js";
import type { VulnBuild, VulnPlatformSources } from "./vulns-view.js";

// What the composed stages hand each other beyond RunArtifacts: per-run instruments, baseline and each stage's result.

const COMPOSITIONS = new WeakMap<RunArtifacts, Composition>();

export function setComposition(artifacts: RunArtifacts, c: Composition): void {
  COMPOSITIONS.set(artifacts, c);
}

export interface Rejection {
  scope: string;
  reason: Token;
  // The evidence kind and the normaliser's detail (field path and message, never a value).
  kind?: string;
  detail?: string;
}

export interface EventScope {
  source?: "lookup" | "cwlogs" | "lane" | "mixed";
  account: string;
  region: string;
  from: IsoDateTime;
  to: IsoDateTime;
  reached_from?: IsoDateTime;
  // Per-family receipts; the manifest's coverage `families[]` is summarised from these.
  families?: EventFamilyCoverage[];
  normalized_names?: string[];
}

// The ec2 collector's side outputs, keyed "<account>/<region>" where per scope.
export interface Ec2SideOutputs {
  // Rebuilt into `ipClass` before the CloudTrail lookups, so src.ip_class sees the whole estate's egress set.
  egress: { addresses: string[]; nat_gateway_ips: string[] };
  // The Deny G endpoint ids and ENI pins the self-check (M2) verifies.
  pins: Record<string, Ec2Result["pins"]>;
  // The run's own side note: V-008 decides from the `ec2.snapshot_block_public_access` evidence, never from here.
  snapshot_block_public_access: Record<string, Ec2Result["snapshot_block_public_access"]>;
  // Per "<account>/<region>" instance id -> VPC id from DescribeInstances (checked against hashed VpcId_h).
  instance_vpcs?: Record<string, Readonly<Record<string, string>>>;
}

// The board the render stage built; `summary` is what persist appends to the trend.
export interface DashboardArtifacts {
  input: DashboardInput;
  accountReads?: AccountReads;
  readManagement?: ReadManagement;
  pages: DashboardPages;
  summary: DashboardHistory["runs"][number];
}

export interface LearnedWrites {
  object: RunObjectEntry & { refused: boolean };
  index_binding: TrustedBinding | null;
}

/** obs/telemetry.ts RunTelemetry.graph, non-null. */
export type GraphTelemetry = {
  nodes: number;
  edges: number;
  jewels_complete: number;
  jewels_incomplete: number;
  paths: Record<"proven" | "conditional" | "unknown", number>;
};

/** A blind row before the view adds its reach. */
export type BlindSeen =
  | Omit<Extract<VulnBlindRow, { row: "none" }>, "reach">
  | Omit<Extract<VulnBlindRow, { row: "suppressed" }>, "reach">;

export interface EntryCall {
  readonly pair: KeyedHash;
  readonly arn?: string;
}

export interface Composition {
  // Run-local bindings for access-entry changes, including updates with no creation lineage.
  // These pins live only for this scan. The authorization details expose user and role IDs, never key material.
  principalIds?: Map<string, string>;
  residentArn?: string;
  entryCalls?: Map<string, EntryCall | null>;
  // The protected hub stack's role selector. Null means the stack or generation could not be verified.
  deployRoleGeneration: DeployRoleGeneration | null;
  // The composer's own view; the lifecycle's is the one that exits.
  state: RunState;
  notes: Token[];
  policy: FieldPolicy;
  keyed: KeyedHasher;
  rekey: Map<KeyedHash, KeyedHash> | undefined;
  // While the key rotates: the next `keyed` and `rekey`, apart from the pair the collectors were handed.
  detachRekey?: () => RekeyingHasher;
  handles: HandleTable;
  assets: AssetClassifier;
  ipClass: IpClassifier;
  readonly eventObservations?: Map<EventRecord["tid"], EventObservation | null>;
  // data/ip-ranges.json, loaded once at boot.
  ipRanges: AwsRanges;
  // data/threat-feeds, loaded once at boot; the ledger record carries their date.
  threatFeeds: ThreatFeeds;
  // W07 prefix-to-ASN table; null when missing or damaged (asn.table.unread).
  asn: AsnTable | null;
  canaries: CanarySet;
  limiters: RateLimiters;
  sink: SinkClient;
  // sink/local.ts deps, for the manifest; null when unassembled or a test stood a client in.
  sinkDeps: SinkDeps | null;
  preflight: PreflightResponse | null;
  preflightError: Token | null;
  egressProbe: EgressProbe | null;
  // src/obs/died.ts; null when the sweep did not run.
  died: SweepResult | null;
  // src/run/authority.ts, and defendOnNow a fresh fold; null until it ran, or offline with no authority source.
  authority: AuthorityRun | null;
  defendOnNow: (() => Promise<boolean | null>) | null;
  // The config before the ledger's policy: the rules step re-projects quiet decisions over it (run/quiet.ts).
  ledgerBase: LoadedConfig | null;
  // The rules step's quiet decisions (.1, 3.12), incl. UNVERIFIED_QUIET while degraded.
  quiet: RunQuietRecord;
  signals: SelfSignal[];
  k8s: K8sTransport | null;
  imageDigest: string;
  // The Job pod (HOSTNAME), recorded for the successor's digest cross-check.
  podName: string | null;
  // Step 2 (state).
  store: StateStore | null;
  // The instance's full-scope store, where the console writes: a `log` run reads decisions and enrolments there.
  consoleStore: StateStore | null;
  ledger: Ledger | null;
  heads: LedgerHeads | null;
  // src/notify/delivery.ts; null before it is read.
  delivery: DeliveryBook | null;
  // The chain heads' ledger records: the letter takes each seal (rc.hash) from these, never from the book.
  chainRecords: readonly HeadRecord[];
  baseline: Baseline | null;
  // Manifests newer than the ledger head, newest first: runs that stopped before the ledger recorded them.
  setAside: RunId[];
  // The diff step is its only reader and releases it.
  baselineSnapshot: Snapshot | null;
  baselineBoard: FindingsBoard | null;
  baselineShown?: BaselineShown | null;
  previousHistory?: ScopedHistory;
  previousAggregates: BehavioralAggregates | null;
  syncAggregatesBound?: boolean;
  // Carried into the manifest for a write that does not land.
  trustedPrior?: TrustedState;
  // `log` run only: the newest chained full run's ledger record, rule memory and sealed state (state/held.ts).
  fullHead?: RunLedgerRecord | null;
  fullHeldCasePublication?: boolean;
  // The previous run of this profile when its cases were never published (case-publication.ts): the cases it sealed,
  // or null when its index was absent or unread. Absent: they were published.
  unpublishedCases?: { readonly run_id: string; readonly cases: readonly CaseIndexEntry[] | null };
  fullRules?: Pick<SnapshotManifest, "rulepack_version" | "rules_seen" | "rules_status"> | null;
  // The watch start the other profile's newest chained run recorded; null when it records none or is unread.
  siblingWatching?: IsoDateTime | null;
  held?: HeldRead;
  // The held snapshot with ticks' records laid over it; absent when none or unreadable (UNREAD is logged).
  tick?: { eids: ReadonlySet<string>; objects: number; records: number; gone: number };
  revocationGap?: boolean;
  revocations?: readonly RevocationKeyed[];
  resolved: ResolvedEntry[];
  logAnnounced: LogAnnounced | null;
  fullAnnounced?: Announced | null;
  fullSelfHeld?: readonly Finding[] | null;
  footprint: PrevRunFootprint | null;
  // Read before the decisions it authorises.
  enrolments: EnrolmentSet | null;
  enrolmentsAnchor: EnrolmentAnchor | null;
  // The roster with the ledger's keys applied: every signature this run verifies is checked against it.
  operators: OperatorsFile | null;
  // Recomputed at the baseline step; null before it and without a state store.
  chainWalk: ChainWalk | null;
  // selfcheck/receipt.ts.
  chainReceipt: SelfCheckReceipt | null;
  // Steps 3-5 (collection, streamed into the normaliser).
  evidence: EvidenceRecord[];
  events: EventRecord[];
  rejected: Rejection[];
  // Set when the first step that reads what the collectors gathered starts: a collector that answers later writes nothing.
  collectorsClosed?: true;
  // Set once the normaliser has taken the records: no step before it writes one after that.
  collectionClosed?: true;
  // Aborted at that close (recordingSignal).
  recording?: AbortController;
  orgPaths?: Map<AccountId, Map<AccountId, import("../collectors/aws/org-parents.js").OrgPath>>;
  iamPostureLoss?: Map<string, readonly string[]>;
  pages: number;
  pending: Record<string, number>;
  unvisited: number;
  // Scope key -> started ms; logged at the step deadline so a hung call is named.
  inflight: Map<string, number>;
  eventScopes: EventScope[];
  regionalTrails?: Map<string, readonly TrailSummary[]>;
  // self-policies.ts releasedConfirmKey: the hub's Defend confirmation keys that carry exactly the released policy.
  confirmKeys?: Set<string>;
  stream?: import("./trail-source.js").RunStream;
  // read-continuity.ts: the scopes whose short read joined the last LookupEvents read, and that read's manifest.
  continuous: Set<string>;
  eventsCellsLeft: Map<string, number>;
  lookupBaseline: SnapshotManifest | null;
  lane?: Promise<LaneObjectsResult | null>;
  ec2: Ec2SideOutputs;
  // By account then trail ARN: the s3 slice reads the org trail's bucket here.
  trails: Record<string, Record<string, TrailSummary>>;
  // By account, for V-002; null when the account had no trail bucket.
  trailBuckets: Record<string, TrailBucketOutcome | null>;
  k8sSelf: K8sSelfObservation | null;
  // selfcheck/console-edge.ts reads, then verdicts; null before each and unless the provider is alb-cognito.
  edge: ConsoleEdgeReads | null;
  edgeChecks: ConsoleEdgeResult | null;
  // selfcheck/deadman.ts reads, then verdicts; null before each and on a run that reads no AWS.
  deadman: DeadmanReadResult | null;
  deadmanChecks: DeadmanResult | null;
  observeReceipts?: readonly SelfCheckReceipt[];
  // src/run/defend-checks.ts; null before it, and without AWS reads or an authority fold.
  defend: DefendRunResult | null;
  // Defend on and its checks not run (out of time, or failed): the read its numbers needed and why; else null.
  defendSkipped: DefendUnread | null;
  // StateStore.verifyLock at the baseline step; null before.
  stateLocked: boolean | null;
  // Home-region Bedrock invocation logging, for AgentsView; null before it was asked.
  agentsLogging: Promise<"on" | "off" | "unknown"> | null;
  // src/run/lane-checks.ts; null when the run made none.
  laneChecks: LaneCheckResult | null;
  // src/run/footprint-step.ts; null when none was written.
  inventory: InstallInventory | null;
  // Raw platform rows for run/vuln-chain.ts. Never a label or a log value.
  platforms: PlatformRaw[];
  // Keyed by vulns/inventory.ts platformKey.
  platformEids: Map<string, Eid>;
  // Null when the vulns step did not run (hourly, or no advisory source).
  knowledge: { record: KnowledgeRecord; matches: VulnMatch[] } | null;
  // vulns/view.ts; null without one.
  vulns: VulnView | null;
  // V-050 uses this run-only map to distinguish EC2 internet access from other reach.
  vulnEc2BlindInternet?: Readonly<Record<Eid, boolean>>;
  // vulns/open.ts; null when the step did not advance them.
  vulnsOpen: OpenState | null;
  // Raw scanner package rows (Inspector, SSM) and each one's evidence record (PackageRaw.key).
  packages: PackageRaw[];
  packageEids: Map<string, Eid>;
  // vulns/receipts.ts: one per source, account and region.
  vulnCells: VulnCellView[];
  // Scanner blind spots, on their records; the view adds each one's reach.
  vulnBlindSeen: BlindSeen[];
  // Task ARNs stay local to the run until matched to a sealed runtime incident.
  taskArns?: ReadonlyMap<KeyedHash, string>;
  // For reachability and exploit availability (run/vulns-reach.ts).
  vulnInspector: InspectorSeen[];
  // Written beside the manifest so the tick can re-match without an estate read; null when none was built.
  vulnInventory: ResourceInventory[] | null;
  // The adopted release whose root chain the vulns step verified against.
  vulnRelease: string | null;
  // run/vulns-self.ts; null when it could not check.
  selfVulns: SelfVulnView | null;
  // /68: written in the inventory object.
  vulnReceipts: VulnReceipts | null;
  vulnAdvisories: ReadonlyMap<string, Advisory>;
  // The vulns/knowledge.json version bound in the manifest; null when none was written.
  vulnKnowledgeBinding: TrustedBinding | null;
  // state/trusted.ts; absent before the scope step.
  trustedAnchor?: TrustedAnchor;
  // Raw collector facts for run/vulns-view.ts lifecycle lists, never a label.
  vulnSources: VulnPlatformSources;
  // For refineVulnView after the graph; null when no view was built.
  vulnsBuild: VulnBuild | null;
  // steps/graph.ts; null before it or without one.
  jewelReach: JewelReach | null;
  // By the record's keyed Arn_h (run/privilege-tiers.ts); null before the rules step or when unknown.
  tiers: PrincipalTiers | null;
  // Counts under closed keys; null without a graph.
  graph: { summary: GraphSummary; telemetry: GraphTelemetry } | null;
  canaryProjectorHit: boolean;
  // Steps 6-8.
  diff: EvidenceDiff | null;
  // In memory, never written: prior days plus today's raw counts...
  todayRaw: RollOutput | null;
  // ...and what the learn step kept after the seal and late meta: the roll persist writes.
  roll: RollOutput | null;
  // When a bound index is unread the learn step teaches nothing: a deleted index must not launder an exclusion.
  excludedPrior: ExcludedIndex | null;
  excludedUnread: boolean;
  learned: LearnedWrites | null;
  detection: DetectionOutput | null;
  // Both phases summed.
  ruleMs: Map<RuleId, number>;
  // rules/custom/upgrade.ts, for persist to write once; null when already run or no store.
  rulesUpgrade: RulesUpgradeRecord | null;
  lifecycle: LifecycleOutput | null;
  made: Set<string>;
  // policy/shadow.ts.
  ruleStatus: RuleStatusOutput | null;
  window: [IsoDateTime, IsoDateTime] | null;
  policyDelta: PolicyDeltaSummary | null;
  model: StageResult | null;
  // Steps 9-10.
  digest: DigestInput | null;
  render: RenderOk | null;
  // Null when digest.dashboard is false or the board failed; the run is whole without it.
  dashboard: DashboardArtifacts | null;
  proposals?: readonly Proposal[];
  chain: ChainLink | null;
  failure: { step: "render"; code: Token } | null;
  // The report was refused on a run that was COMPLETE or PARTIAL until then.
  onlyReportRefused: boolean;
  persist: PersistOutcome | null;
}

export function compositionOf(artifacts: RunArtifacts): Composition {
  const c = COMPOSITIONS.get(artifacts);
  if (c === undefined) throw new Error("run composition missing: a stage ran before the self-check initialized it");
  return c;
}

export function hasComposition(artifacts: RunArtifacts): boolean {
  return COMPOSITIONS.has(artifacts);
}

// Instance-level keys (posture, delivery book, readback marker, courier key, rule upgrades): a `log` run's own
// store refuses them as foreign.
export function instanceStore(c: Pick<Composition, "store" | "consoleStore">): StateStore | null {
  return c.consoleStore ?? c.store;
}

// Folds a stage's state into the composer's and keeps the note for the ledger and digest.
export function degrade(c: Composition, state: RunState, note?: Token): void {
  c.state = worstState(c.state, state);
  if (note !== undefined && !c.notes.includes(note)) c.notes.push(note);
}

/** Called after every wait and before the write that follows it: ends a collector whose answer came too late to count. */
export function assertCollecting(c: Pick<Composition, "collectorsClosed">): void {
  if (c.collectorsClosed) throw new AbortedError();
}

/** The same for a step that adds its own records before the normaliser takes them. */
export function assertRecording(c: Pick<Composition, "collectionClosed">): void {
  if (c.collectionClosed) throw new AbortedError();
}

/** `signal`, ended early when recording closes: a step that outlives the close asks for nothing more. */
export function recordingSignal(c: Pick<Composition, "recording">, signal: AbortSignal): AbortSignal {
  c.recording ??= new AbortController();
  return AbortSignal.any([signal, c.recording.signal]);
}

function frozenList<T>(rows: readonly T[]): T[] {
  const out = [...rows];
  Object.freeze(out);
  return out;
}

function frozenRecord<T extends object>(rows: T): T {
  const out = { ...rows };
  Object.freeze(out);
  return out;
}

/** Plain data copied and frozen at every depth. */
function frozenCopy<T>(value: T): T {
  if (typeof value !== "object" || value === null) return value;
  const out = Array.isArray(value)
    ? value.map(frozenCopy)
    : Object.fromEntries(Object.entries(value).map(([k, v]) => [k, frozenCopy(v)]));
  return Object.freeze(out) as T;
}

/** Ends collection: a collector that answers later writes nothing, and what it still hashes joins no map read later. */
export function closeCollectors(c: Composition): void {
  c.collectorsClosed = true;
  const next = c.detachRekey?.();
  if (next === undefined) return;
  c.keyed = next.keyed;
  c.rekey = next.rekey;
  c.detachRekey = next.detach;
}

/** Closes collection and hands the later steps copies, apart from every container a collector may still hold. */
export function closeCollection(c: Composition): void {
  closeCollectors(c);
  c.collectionClosed = true;
  c.recording ??= new AbortController();
  c.recording.abort(new AbortedError());
  c.rejected = frozenList(c.rejected);
  c.eventScopes = structuredClone(c.eventScopes);
  c.signals = [...c.signals];
  c.ec2 = frozenCopy(c.ec2);
  c.trails = frozenCopy(c.trails);
  c.trailBuckets = frozenCopy(c.trailBuckets);
  c.platforms = frozenList(c.platforms);
  c.platformEids = new Map(c.platformEids);
  c.vulnSources = frozenRecord({
    rds: frozenList(c.vulnSources.rds),
    data: frozenList(c.vulnSources.data),
    eks: frozenList(c.vulnSources.eks),
  });
  c.continuous = new Set(c.continuous);
  if (c.regionalTrails !== undefined) c.regionalTrails = new Map(c.regionalTrails);
  if (c.orgPaths !== undefined) c.orgPaths = new Map([...c.orgPaths].map(([id, paths]) => [id, new Map(paths)]));
  if (c.iamPostureLoss !== undefined) c.iamPostureLoss = new Map(c.iamPostureLoss);
  if (c.principalIds !== undefined) c.principalIds = new Map(c.principalIds);
  if (c.entryCalls !== undefined) c.entryCalls = new Map(c.entryCalls);
  if (c.confirmKeys !== undefined) c.confirmKeys = new Set(c.confirmKeys);
}

/** Records one EC2 region's side outputs on the run composition. */
export function noteEc2(c: Composition, account: string, region: Region, r: Ec2Result): void {
  assertCollecting(c);
  const key = `${account}/${region}`;
  c.ec2.egress.addresses.push(...r.egress.addresses);
  c.ec2.egress.nat_gateway_ips.push(...r.egress.nat_gateway_ips);
  c.ec2.pins[key] = r.pins;
  c.ec2.snapshot_block_public_access[key] = r.snapshot_block_public_access;
  if (r.instance_vpcs !== undefined) {
    c.ec2.instance_vpcs ??= {};
    c.ec2.instance_vpcs[key] = r.instance_vpcs;
  }
}

/** Each account-region's per-name event reads; undefined when none, so nothing is vouched by name. */
export function eventFamiliesOf(
  scopes: readonly EventScope[],
): { account: AccountId; region: Region; families: EventFamilyCoverage[] }[] | undefined {
  const read = scopes.flatMap((s) =>
    s.families === undefined
      ? []
      : [{ account: s.account as AccountId, region: s.region as Region, families: s.families }],
  );
  return read.length === 0 ? undefined : read;
}
