import { GetPublicAccessBlockCommand, type S3ControlClient } from "@aws-sdk/client-s3-control";
import { s3ControlRouted } from "../aws/clients.js";
import { spokeRoleArn } from "../aws/identity.js";
import { type CallBudget, CLOUDTRAIL_EVENTS_RPS, type RateLimits, type Semaphore } from "../aws/ratelimit.js";
import { AwsError } from "../awslite/http.js";
import { eksClient } from "../awslite/svc/eks.js";
import { collectAccessAnalyzers } from "../collectors/aws/access-analyzer.js";
import { collectAccountContacts } from "../collectors/aws/account-contacts.js";
import { aiSurfaceReadsFrom, collectAiSurface } from "../collectors/aws/ai-surface.js";
import { collectApiGateway } from "../collectors/aws/apigateway.js";
import { collectCicdIdentity } from "../collectors/aws/cicd-identity.js";
import { collectCloudHsm } from "../collectors/aws/cloudhsm.js";
import {
  collectCloudTrailEvents,
  type EventsControls,
  type EventsOptions,
  type EventsResult,
  PRINCIPAL_EVENT_NAMES,
  PRINCIPAL_PAGES_PER_NAME,
  RECON_READ_SECONDS,
  type SampleOverrun,
} from "../collectors/aws/cloudtrail-events.js";
import { collectCloudTrailPosture, type TrailSummary } from "../collectors/aws/cloudtrail-posture.js";
import { collectCognito } from "../collectors/aws/cognito-pools.js";
import { collectConfig } from "../collectors/aws/config.js";
import { collectDataServices } from "../collectors/aws/dataservices.js";
import { collectEc2 } from "../collectors/aws/ec2.js";
import { collectEks } from "../collectors/aws/eks.js";
import { collectEksAudit, HOURLY_WINDOW_HOURS } from "../collectors/aws/eks-audit.js";
import { collectElb } from "../collectors/aws/elb.js";
import { classifyAwsError } from "../collectors/aws/errors.js";
import { collectFlowLogs } from "../collectors/aws/flowlogs.js";
import { collectGuardDuty } from "../collectors/aws/guardduty.js";
import { collectIam } from "../collectors/aws/iam.js";
import { collectIdentityCenter, IDC_APIS } from "../collectors/aws/identity-center.js";
import { LANDED_AWS_COLLECTORS } from "../collectors/aws/index.js";
import { collectKms } from "../collectors/aws/kms.js";
import { DEFAULT_RETRY } from "../collectors/aws/ratelimit.js";
import { collectRds } from "../collectors/aws/rds.js";
import {
  collectResourcePolicies,
  ecrPolicyReadsFrom,
  lambdaPolicyReadsFrom,
  type PolicyService,
  type ResourcePolicyReads,
  snsPolicyReadsFrom,
} from "../collectors/aws/resource-policies.js";
import { collectS3, type DetailScan, S3_CONTROL_UNROUTED, type TrailBucketRef } from "../collectors/aws/s3.js";
import { collectParameters, parameterReadsFrom, secretPolicyReadsFrom } from "../collectors/aws/secrets.js";
import { collectLaneObjects, type LaneObjectsResult } from "../collectors/aws/trail-stream.js";
import {
  ApiCallBudget,
  type AwsClientFactory,
  type CollectorDeps,
  type PageSink,
  type S3ControlReads,
  type ScopeContext,
} from "../collectors/aws/types.js";
import { eksAuditGbPerRun, type ScanLimits, scanLimits } from "../collectors/budget.js";
import { C1B_MIN_WARM_DAYS } from "../collectors/controls.js";
import { InClusterTransport, type K8sTransport } from "../collectors/k8s/client.js";
import type { UnreadableGroup } from "../collectors/k8s/discovery.js";
import { collectK8s, type K8sItem, type K8sScope } from "../collectors/k8s/index.js";
import { ReceiptBuilder, type ReceiptScope } from "../collectors/receipt.js";
import { canaryEvidence } from "../llm/canary.js";
import { ProjectionRejected, projectT2 } from "../llm/project.js";
import type { LoadedConfig, WardenConfig } from "../model/config.js";
import { flowLogSources } from "../model/config.js";
import { EVENT_FAMILIES, EVENT_FAMILY_KEYS, eventKey, STREAM_ONLY_FAMILIES } from "../model/event.js";
import {
  type AccountId,
  type BehavioralAggregates,
  type ClusterName,
  CollectorId,
  type CollectorReceipt,
  type Eid,
  type EventFamily,
  type EventRecord,
  EvidenceKind,
  type EvidenceRecord,
  expectedSkip,
  type Facts,
  familiesWatched,
  GLOBAL_REGION,
  IDENTITY_CENTER_ELSEWHERE,
  type IsoDateTime,
  LOOKUP_FAMILY_ORDER,
  type Pack,
  type Region,
  type RegionOrGlobal,
  type SnapshotManifest,
  type Token,
  tokenOr,
} from "../model/index.js";
import { nodePortReadGaps } from "../model/node-port.js";
import { type JsonValue, type KeyedHash, sha256Hex } from "../model/primitives.js";
import { canonicalJson } from "../normalise/canonical.js";
import {
  emberSetOf,
  listingSink,
  noteSweep,
  settleListing,
  startEmbers,
  sweepPlanFor,
} from "../normalise/ember-observation.js";
import type { EventContext } from "../normalise/events.js";
import {
  dedupeEvents,
  installContextOf,
  linkEvents,
  normaliseCloudTrailRecord,
  orderEvents,
} from "../normalise/events.js";
import { type NormaliseContext, normaliseK8sItem } from "../normalise/evidence.js";
import { globRegistriesFor } from "../normalise/globs.js";
import { IpClassifier } from "../normalise/index.js";
import { NameCorpus } from "../normalise/nameform.js";
import { observe } from "../obs/capture.js";
import { closedMember, isoTime, logId } from "../obs/fields.js";
import type { ObsLog } from "../obs/log.js";
import { untrusted } from "../obs/untrusted.js";
import { byteOrder } from "../release/files.js";
import { eventReadSignals } from "../rules/core/V-025.js";
import { rulesForPacks } from "../rules/index.js";
import type { SelfSignal } from "../rules/types.js";
import { edgeBindingPins, edgeSubnetPins } from "../selfcheck/console-edge.js";
import { writeMedianDaily } from "../state/aggregates.js";
import { isStateError } from "../state/errors.js";
import type { Snapshot, StateStore } from "../state/s3.js";
import { type PlatformRaw, platformKey } from "../vulns/inventory.js";
import { deployGenerationOf, hubStackOf } from "./agents/ports.js";
import { breachNote, OP_BUDGETS, overrunNote } from "./budgets.js";
import {
  assertCollecting,
  type Composition,
  closeCollection,
  compositionOf,
  degrade,
  type EventScope,
  instanceStore,
  noteEc2,
  type Rejection,
} from "./composition.js";
import { collectPostureOrgs, normaliseCollectedEvidence } from "./iam-posture-evidence.js";
import { eksK8sTransport, probeEksEndpoint } from "./k8s/eks.js";
import { proveEksReader } from "./k8s/reader-proof.js";
import { laneReader } from "./lane-store.js";
import { laneSourced, type RunArtifacts, type Stage, type StepContext } from "./lifecycle.js";
import {
  accountContactReadsFor,
  apiGatewayReadsFor,
  cicdReadsFor,
  cloudHsmReadsFor,
  cognitoReadsFor,
  configReadsFor,
  elbReadsFor,
  identityCenterReadsFor,
  litePolicyReadsFor,
} from "./lite-reads.js";
import { eventsOf, isEventsPage, type KindItem, ScopeJoin } from "./pages.js";
import { judgeShortRead, lastLookupRead } from "./read-continuity.js";
import {
  absentReadReceipt,
  failedReadReceipt,
  recordReadReceipt,
  retryScanRead,
  scanRead,
  scanReadPass,
  scanReadSync,
  scanReadTrust,
  withReadDenials,
} from "./scan-read.js";
import { orgEventMembership, type ScopeCell, type ScopePlan } from "./scope.js";
import { type InstallNames, installHostingOf, keyedOwnRoles } from "./self.js";
import { releasedConfirmKey } from "./self-policies.js";
import type { StageDeps } from "./stages.js";
import { laneReadContext, windowHours } from "./tick-work.js";
import { readRunStream, selectStream, streamCell } from "./trail-source.js";

// The landed AWS collectors over the scope plan and the resident k8s collector, every page streamed into the normaliser
// as it arrives (no spooling); the normalise step then closes the window.

const LANDED: ReadonlySet<CollectorId> = new Set(LANDED_AWS_COLLECTORS);

// The state reads run first: they yield the ec2 egress set the event classifier needs and the trail bucket the s3 slice
// reads.
const SECOND_WAVE: ReadonlySet<CollectorId> = new Set(["s3", "cloudtrail-events", "flowlogs"]);

// guardduty:DescribePublishingDestination is granted by Wardensec-ReadExtras, so the DestinationArn predicate is
// observed.
const GUARDDUTY_DESCRIBE_DESTINATIONS = true;

export {
  absentReadReceipt,
  failedReadReceipt,
  recordReadReceipt,
  retryScanRead,
  S3_CONTROL_UNROUTED,
  s3ControlRouted,
  withReadDenials,
};

function s3ControlReads(client: S3ControlClient): S3ControlReads {
  return {
    getPublicAccessBlock: (input) =>
      scanReadPass("aws_collector", () => client.send(new GetPublicAccessBlockCommand(input))),
  };
}

// The client middleware already spends the account budget; this counter only asks "may I call?", so one call is never
// charged twice.
export class MirroredApiBudget extends ApiCallBudget {
  constructor(
    private readonly shared: Pick<CallBudget, "max" | "remaining">,
    private readonly reserve = 0,
  ) {
    super(shared.max);
  }
  override take(): boolean {
    return this.shared.remaining > this.reserve;
  }
  override get remaining(): number {
    return Math.max(0, this.shared.remaining - this.reserve);
  }
}

// The second wave must not find the account budget spent by the first wave's volume tails. The events scope's calls
// outside its seconds: the controls, the principal-creation read and the identity listings.
export const EVENTS_CONTROL_CALLS =
  8 + PRINCIPAL_EVENT_NAMES.length * PRINCIPAL_PAGES_PER_NAME + RECON_READ_SECONDS * CLOUDTRAIL_EVENTS_RPS;
export const S3_SLICE_CALLS = 16;
// The buckets one full scan reads the exposure of in an account, five calls each at most.
export const S3_DETAIL_BUCKETS = 200;
export const SECOND_WAVE_RESERVE_SHARE = 0.5;

// The calls one events scope may take: its seconds at the LookupEvents rate, and its reads outside them.
export function eventsCellCalls(
  config: Pick<WardenConfig["cloudtrail"], "lookup_seconds_per_scope">,
  eventsRps: number,
): number {
  return Math.ceil(config.lookup_seconds_per_scope * eventsRps) + EVENTS_CONTROL_CALLS;
}

export function secondWaveReserve(
  cells: readonly Pick<ScopeCell, "collector" | "account">[],
  config: Pick<WardenConfig["cloudtrail"], "lookup_seconds_per_scope"> & Pick<ScanLimits, "api_calls_per_account">,
  eventsRps: number,
): Map<string, number> {
  const perEvents = eventsCellCalls(config, eventsRps);
  const cap = Math.floor(config.api_calls_per_account * SECOND_WAVE_RESERVE_SHARE);
  const out = new Map<string, number>();
  for (const cell of cells) {
    if (!SECOND_WAVE.has(cell.collector)) continue;
    const need = cell.collector === "cloudtrail-events" ? perEvents : S3_SLICE_CALLS;
    out.set(cell.account, Math.min(cap, (out.get(cell.account) ?? 0) + need));
  }
  return out;
}

class MissingReadSession extends Error {}

function sessionScope(ctx: StepContext, account: string, region: Region) {
  const result = scanReadSync("broker_session", () => ctx.broker.scope(account, region));
  if (result.kind === "gap") throw result.gap.error;
  if (result.kind === "absent" || result.value === null) {
    throw new MissingReadSession(`no session for account ${account}`);
  }
  return result.value;
}

function resourcePolicyReadsFor(
  ctx: StepContext,
  service: PolicyService,
  scope: ReturnType<typeof sessionScope>,
  region: Region,
): ResourcePolicyReads {
  switch (service) {
    case "lambda":
      return lambdaPolicyReadsFrom(ctx.clients.client("lambda", scope));
    case "sns":
      return snsPolicyReadsFrom(ctx.clients.client("sns", scope));
    case "ecr":
      return ecrPolicyReadsFrom(ctx.clients.client("ecr", scope));
    case "secretsmanager":
      return secretPolicyReadsFrom(ctx.clients.client("secretsmanager", scope));
    case "sqs":
    case "backup":
      return litePolicyReadsFor(service, ctx.clients.lite(scope), region);
  }
}

function awsClientsFor(ctx: StepContext): AwsClientFactory {
  const scopeOf = (account: string, region: Region) => sessionScope(ctx, account, region);
  const home = ctx.run.home_region;
  const routed = ctx.run.config.config.network.proxied_home_hosts;
  return {
    iam: (account) => ctx.clients.client("iam", scopeOf(account, GLOBAL_REGION)),
    organizations: (account) => ctx.clients.client("organizations", scopeOf(account, GLOBAL_REGION)),
    cloudtrail: (account, region, options) => ctx.clients.client("cloudtrail", scopeOf(account, region), options),
    kms: (account, region) => ctx.clients.client("kms", scopeOf(account, region)),
    s3: (account, region) => ctx.clients.client("s3", scopeOf(account, region)),
    // The account PAB is read at the home region, at the one host per account the allowlist names.
    s3control: (account) =>
      s3ControlRouted(routed, home, account)
        ? s3ControlReads(ctx.clients.client("s3control", scopeOf(account, home)))
        : null,
    ec2: (account, region) => ctx.clients.client("ec2", scopeOf(account, region)),
    rds: (account, region) => ctx.clients.client("rds", scopeOf(account, region)),
    eks: (account, region) => ctx.clients.client("eks", scopeOf(account, region)),
    guardduty: (account, region) => ctx.clients.client("guardduty", scopeOf(account, region)),
    logs: (account, region) => ctx.clients.client("logs", scopeOf(account, region)),
    athena: (account, region) => ctx.clients.client("athena", scopeOf(account, region)),
  };
}

function scopeContextFor(
  ctx: StepContext,
  c: Composition,
  cell: ScopeCell,
  deadlineMs: number,
  log: ObsLog,
  reserve: number,
): ScopeContext {
  const region = cell.region ?? cell.cluster ?? "global";
  return {
    run_id: ctx.run.run_id,
    account: cell.account,
    region,
    clock: ctx.run.clock,
    limiters: c.limiters,
    signal: ctx.signal,
    retry: DEFAULT_RETRY,
    budget: {
      api_calls: new MirroredApiBudget(ctx.limits.budget(cell.account), reserve),
      // the signed budget, read at use from the run's fold.
      bytes_per_collector: scanLimits(ctx.run.config).bytes_per_collector,
      deadline_ms: deadlineMs,
    },
    log,
  };
}

// The ip-ranges.json syncToken is digits (the ledger's schema holds it to ^[0-9]{1,20}$): logged as a number.
function syncTokenOf(token: string): number | null {
  return /^[0-9]{1,15}$/.test(token) ? Number(token) : null;
}

export function scopeKeyOf(collector: CollectorId, account: string, scope: string): string {
  return `${collector}|${account}|${scope}`;
}

// The `lookup` families: the landed rules' eventWatch in lookup order, the trail starts the cases step closes a trail's
// stop with, and last the write sample C1b and the deployer suggestion read.
export function eventFamilies(packs: readonly Pack[], stream = false): EventFamily[] {
  const rules = rulesForPacks(packs);
  const names = rules.flatMap((r) => r.eventWatch ?? []);
  const watched = new Set(familiesWatched(names));
  const extra = stream
    ? STREAM_ONLY_FAMILIES.filter(
        (f) =>
          EVENT_FAMILIES[f].some((n) => names.includes(n)) ||
          rules.some((r) => r.needs.some((n) => n === `ev:${f}` || n.startsWith(`ev:${f}/`))),
      )
    : [];
  watched.add("trail_start");
  return [...LOOKUP_FAMILY_ORDER.filter((f) => f !== "write_sample" && watched.has(f)), ...extra, "write_sample"];
}

// A forced stream is planned even if its group is missing. Auto and lane reads record a separate stream receipt.
export function plannedEventFamilies(config: LoadedConfig, receipts: readonly CollectorReceipt[]): EventFamily[] {
  const stream = config.config.cloudtrail.source === "cwlogs" || receipts.some((r) => r.collector === "trail-stream");
  return eventFamilies(config.policy.rules.packs, stream);
}

// The clusters discovery returned for one account × region. It comes from the plan, never from the item, so a name this
// run's own denominator does not carry is refused in every scope.
export function clustersIn(
  plan: Pick<ScopePlan, "clusters">,
  account: AccountId,
  region: RegionOrGlobal,
): ClusterName[] {
  return plan.clusters.filter((c) => c.account === account && c.region === region).map((c) => c.name);
}

function normaliseKindItem(
  ctx: StepContext,
  c: Composition,
  plan: ScopePlan,
  item: KindItem,
): EvidenceRecord | undefined {
  if (c.collectionClosed) return undefined;
  const nctx: NormaliseContext = {
    run_id: ctx.run.run_id,
    account: item.source.account,
    region: item.source.region,
    // A cluster-scoped page (eks-audit) keys its records under the cluster, as the k8s collector's do.
    ...(item.source.cluster === undefined ? {} : { cluster: item.source.cluster }),
    observed_at: item.observed_at,
    source: {
      api: item.source.api,
      page: item.source.page,
      response_sha256: item.source.response_sha256,
      request: item.source.request,
    },
    keyed: c.keyed,
    handles: c.handles,
    assets: c.assets,
    scanContent: (field, value) => c.policy.scan(field, value),
    configmapValues: ctx.run.config.policy.kubernetes.configmap_values,
    weakImdsTags: ctx.run.config.allowlists.weak_imds_asgs.map((w) => w.asg_or_lt_tag),
    clusters: clustersIn(plan, item.source.account, item.source.region),
    globs: globRegistriesFor(c),
  };
  corpusItem(c, item);
  const r = normaliseCollectedEvidence(c, item, nctx);
  if (r.ok) {
    const principalId =
      item.kind === "iam.user" ? item.raw.UserId : item.kind === "iam.role" ? item.raw.RoleId : undefined;
    if (typeof principalId === "string") {
      c.principalIds ??= new Map();
      c.principalIds.set(r.record.resource.stable_id_h, principalId);
    }
    if (
      item.kind === "kms.key" &&
      item.source.account === plan.hub_account &&
      item.source.region === plan.home_region
    ) {
      const key = releasedConfirmKey(item.raw, plan.hub_account, plan.home_region, c.keyed);
      if (key !== undefined) {
        c.confirmKeys ??= new Set();
        c.confirmKeys.add(key);
      }
    }
    c.evidence.push(r.record);
    return r.record;
  }
  c.rejected.push({
    scope: scopeKeyOf(collectorFor(item.source.api), item.source.account, item.source.region),
    reason: r.reason,
    kind: item.kind,
    detail: r.detail,
  });
  return undefined;
}

// Platform rows a collector returned become sw.platform records, so a match on one has a record to cite.
export function notePlatforms(
  ctx: StepContext,
  c: Composition,
  plan: ScopePlan,
  cell: { account: AccountId },
  region: Region,
  api: string,
  rows: readonly PlatformRaw[],
): void {
  noteSoftware(ctx, c, plan, cell.account, region, api, "sw.platform", rows, (row, eid) =>
    c.platformEids.set(platformKey(row), eid),
  );
}

// The same for any software row the scanner's sources return: each becomes an evidence record and `noted` is told its
// record id.
export function noteSoftware<T extends object>(
  ctx: StepContext,
  c: Composition,
  plan: ScopePlan,
  account: AccountId,
  region: Region,
  api: string,
  kind: KindItem["kind"],
  rows: readonly T[],
  noted: (row: T, eid: Eid) => void,
): void {
  if (rows.length === 0) return;
  const response = sha256Hex(canonicalJson(rows as unknown as JsonValue));
  const observed_at = new Date(ctx.run.clock.now()).toISOString() as IsoDateTime;
  rows.forEach((row, i) => {
    const rec = normaliseKindItem(ctx, c, plan, {
      kind,
      raw: row as unknown as Record<string, JsonValue>,
      source: { api, account, region, page: i + 1, response_sha256: response, request: {} },
      observed_at,
    } as KindItem);
    if (rec !== undefined) noted(row, rec.eid);
  });
}

// The dataservices collector's platform rows by engine-name prefix, and the call each one's record is sourced from.
const DATA_PLATFORM_APIS: readonly (readonly [string, string])[] = [
  ["elasticache/", "elasticache:DescribeReplicationGroups"],
  ["memorydb/", "memorydb:DescribeClusters"],
  ["opensearch/", "opensearch:DescribeDomains"],
  ["msk/", "kafka:ListClustersV2"],
  ["mq/", "mq:DescribeBroker"],
];

// The collector behind an API name, for the rejection scope key.
export function collectorFor(api: string): CollectorId {
  // The function-URL read is the ai-surface collector's alone; lambda:ListFunctions is shared with the resource-policy
  // listing and joins to the lambda collector.
  if (api === "lambda:ListFunctionUrlConfigs") return "ai-surface";
  // The Account API is read by the census (ListRegions) too; only the contact read is the account-contacts collector's.
  if (api === "account:GetAlternateContact") return "account-contacts";
  const service = api.slice(0, api.indexOf(":"));
  switch (service) {
    case "iam":
      return "iam";
    case "organizations":
      return "orgs";
    case "kms":
      return "kms";
    case "s3":
    case "s3control":
      return "s3";
    case "ec2":
      return "ec2";
    case "rds":
      return "rds";
    case "eks":
      return "eks";
    case "guardduty":
      return "guardduty";
    case "logs":
      return "eks-audit";
    case "athena":
      return "flowlogs";
    case "sso":
    case "rolesanywhere":
      return "identity-center";
    case "secretsmanager":
      return "secretsmanager";
    // The evidence run reads ssm for DescribeParameters only; the scanner's ssm inventory never reaches this join.
    case "ssm":
      return "ssm-parameters";
    case "accessanalyzer":
      return "accessanalyzer";
    case "config":
      return "config";
    case "lambda":
      return "lambda";
    case "sqs":
      return "sqs";
    case "sns":
      return "sns";
    case "ecr":
      return "ecr";
    case "backup":
      return "backup";
    case "codebuild":
      return "cicd-identity";
    case "cognito-idp":
      return "cognito";
    case "cloudhsm":
      return "cloudhsm";
    case "elasticloadbalancing":
      return "elb";
    case "apigateway":
      return "apigateway";
    case "elasticache":
    case "memorydb":
    case "opensearch":
    case "kafka":
    case "mq":
      return "dataservices";
    default:
      return "cloudtrail-posture";
  }
}

export function eventContextFor(ctx: StepContext, c: Composition, plan: ScopePlan): EventContext {
  const set = emberSetOf(c);
  const { org, hub_account: hub } = plan;
  const installAccounts = plan.accounts.filter((a) => a.in_org).map((a) => a.account);
  return {
    keyed: c.keyed,
    handles: c.handles,
    ipClass: c.ipClass,
    ...orgEventMembership(org, hub),
    ...(c.eventObservations === undefined
      ? {}
      : {
          observe: (tid, observation) => {
            const observed = c.eventObservations;
            const prior = observed?.get(tid);
            if (prior === undefined) observed?.set(tid, observation);
            else if (prior !== null && JSON.stringify(prior) !== JSON.stringify(observation)) observed?.set(tid, null);
          },
        }),
    // A single-account install deploys no StackSet: membership read from the hub is no reason to count another
    // deploy role as the install's own.
    ...installContextOf(
      ctx.run.config.config.partition,
      hub,
      org.configured === "none" || org.mode === "none" ? [] : installAccounts,
      c.deployRoleGeneration,
      ctx.run.config.hosting,
    ),
    ...(c.asn === null ? {} : { asn: c.asn }),
    // Every event is matched against the run's watched embers and keeps only their hashes.
    ...(set === null ? {} : { embers: set }),
  };
}

// The name-form corpus, built while the raw names are in memory: every IAM user and role name the run listed, and every
// name a CreateUser or CreateRole event of this run carried.

const NAME_CORPORA = new WeakMap<Composition, NameCorpus>();
// The events that create a name, and the request field the name is in.
const CREATED_NAME: Readonly<Record<string, "userName" | "roleName">> = {
  CreateUser: "userName",
  CreateRole: "roleName",
};

export function corpusOf(c: Composition): NameCorpus {
  let corpus = NAME_CORPORA.get(c);
  if (corpus === undefined) {
    corpus = new NameCorpus();
    NAME_CORPORA.set(c, corpus);
  }
  return corpus;
}

function nameIn(raw: unknown, path: readonly string[]): string | undefined {
  let v: unknown = raw;
  for (const k of path) {
    if (typeof v !== "object" || v === null || !Object.hasOwn(v, k)) return undefined;
    v = (v as Record<string, unknown>)[k];
  }
  return typeof v === "string" ? v : undefined;
}

// The ref of an event's created name: its tid and the request key its form is written under.
export function nameRef(tid: string, field: "userName" | "roleName"): string {
  return `${tid}\n${field}.form`;
}

function noteEntryCall(c: Composition, raw: unknown, e: EventRecord): void {
  if (
    e.event_source !== "eks.amazonaws.com" ||
    e.error_code !== undefined ||
    !["CreateAccessEntry", "UpdateAccessEntry", "AssociateAccessPolicy"].includes(e.event_name)
  )
    return;
  const cluster = nameIn(raw, ["requestParameters", "clusterName"]);
  const principal = nameIn(raw, ["requestParameters", "principalArn"]);
  if (!cluster || !principal) return;
  const field = (key: string) => nameIn(raw, ["responseElements", "accessEntry", key]);
  const arn = field("accessEntryArn");
  const pair = c.keyed(`eks-access:${cluster}:${principal}`);
  c.entryCalls ??= new Map();
  const prior = c.entryCalls.get(e.tid);
  if (
    (arn !== undefined &&
      (field("clusterName") !== cluster || field("principalArn") !== principal || field("type") !== "STANDARD")) ||
    (prior !== undefined && (prior?.pair !== pair || prior.arn !== arn))
  ) {
    c.entryCalls.set(e.tid, null);
    return;
  }
  c.entryCalls.set(e.tid, arn === undefined ? { pair } : { pair, arn });
}

function corpusEvent(c: Composition, raw: unknown, record: EventRecord): void {
  const field = CREATED_NAME[record.event_name];
  if (field === undefined) return;
  const name = nameIn(raw, ["requestParameters", field]);
  if (name !== undefined) corpusOf(c).addNew(nameRef(record.tid, field), name, record.principal.handle);
}

function corpusItem(c: Composition, item: KindItem): void {
  const name =
    item.kind === "iam.user"
      ? nameIn(item.raw, ["UserName"])
      : item.kind === "iam.role"
        ? nameIn(item.raw, ["RoleName"])
        : undefined;
  if (name !== undefined) corpusOf(c).addExisting(name);
}

export function nameFormFacts(p: NameFormPass): Facts {
  const facts: Facts = { nameform_ops_used: p.ops.used, nameform_ops_limit: p.ops.limit };
  p.bounded_creators.forEach((h, i) => {
    facts[`top_${i + 1}`] = h;
  });
  return facts;
}

export interface NameFormPass {
  readonly ops: { budget: "nameform_ops"; used: number; limit: number };
  readonly marked: number;
  readonly partial: boolean;
  readonly bounded_creators: readonly string[];
}

// A new name within the edit budget of an existing one gets `mimics_existing`, unless it already carries
// `reserved_lookalike`, which ranks first.
export function nameFormPass(
  c: Composition,
  events: readonly EventRecord[],
  limit: number = OP_BUDGETS.nameform_ops,
): { events: EventRecord[]; pass: NameFormPass } {
  const corpus = NAME_CORPORA.get(c) ?? new NameCorpus();
  NAME_CORPORA.delete(c);
  const r = corpus.classify({ opsBudget: limit });
  let marked = 0;
  const out = events.map((e) => {
    const field = CREATED_NAME[e.event_name];
    if (field === undefined || !r.mimics.has(nameRef(e.tid, field))) return e;
    const key = `${field}.form`;
    if (e.request[key] === "reserved_lookalike") return e;
    marked += 1;
    return { ...e, request: { ...e.request, [key]: "mimics_existing" } };
  });
  return {
    events: out,
    pass: {
      ops: { budget: "nameform_ops", used: r.ops, limit: r.limit },
      marked,
      partial: r.partial,
      bounded_creators: r.bounded_creators,
    },
  };
}

// Whether the baseline run read an Identity Center instance's permission sets in this scope, from its evidence. The
// evidence holds the instance's ARN as the run's keyed hash (instanceArn_h, the normaliser's ARN rule), so an instance
// is matched by hashing its ARN the same way; a hash the baseline made under the previous key is matched through the
// run's rekey map.
export function permissionSetsReadBefore(
  c: Pick<Composition, "baselineSnapshot" | "keyed" | "rekey">,
  account: string,
  region: string,
): (instanceArn: string) => boolean {
  const seen = new Set<string>();
  for (const e of c.baselineSnapshot?.evidence ?? []) {
    if (e.kind !== "identitycenter.permission_set" || e.source.account !== account || e.source.region !== region)
      continue;
    for (const v of [e.material.instanceArn_h, e.material.instanceArn]) if (typeof v === "string") seen.add(v);
  }
  return (instanceArn) => {
    if (seen.size === 0) return false;
    if (seen.has(instanceArn)) return true;
    const h = c.keyed(instanceArn);
    if (seen.has(h)) return true;
    for (const [prev, current] of c.rekey ?? []) if (current === h && seen.has(prev)) return true;
    return false;
  };
}

// The install's workload roles and its secret reader, keyed: their sessions' rows are read but do not spend a name's
// page cap. The setup roles are left out: a person signs in to them, so a person's volume there stops at the cap and is
// named like anyone's.
export function capExemptRolesH(n: InstallNames, keyed: (value: string) => KeyedHash): KeyedHash[] {
  const own = keyedOwnRoles(n, keyed);
  const reader = own.self_secret_reader_h;
  return [...new Set([...own.self_principals_h, ...(reader === undefined ? [] : [reader])])];
}

// How many full runs before the baseline the permission-set memory looks back through for one that settled it.
export const SETS_HISTORY_MAX = 30;

// What one run's identity-center receipt for a scope settled about the permission-set listing. `denied`: it listed the
// refusal with no policy layer named, the way AWS refuses a caller that lost the delegation (a refusal by Warden's own
// policy or another named layer says nothing about the delegation). `settled`: the listing finished (an OK receipt) or
// the instance was declared another account's. Anything else (a failed or unfinished read, a scope the run never
// reached, a refusal a named layer caused) settles nothing.
export function setsSight(
  m: Pick<SnapshotManifest, "coverage">,
  account: string,
  region: string,
): "denied" | "settled" | "unknown" {
  const r = m.coverage.receipts.find(
    (x) => x.collector === "identity-center" && x.account === account && x.region === region,
  );
  if (r === undefined) return "unknown";
  if (
    r.expected_actions_denied.includes(IDC_APIS.permissionSets) &&
    r.errors.some((e) => e.api === IDC_APIS.permissionSets && e.cause === undefined)
  )
    return "denied";
  if (r.status === "OK" || (r.declared ?? []).some((d) => d.code === IDENTITY_CENTER_ELSEWHERE)) return "settled";
  return "unknown";
}

export interface SetsMemory {
  // The permission sets of this instance were read by the run the memory rests on.
  read_before: (instanceArn: string) => boolean;
  // Sight of an instance in this scope was already lost, or the history cannot say it was not.
  denied_before: boolean;
}

type HistoryStore = Pick<StateStore, "listRuns" | "getManifest" | "getBaselineSnapshot">;

// The full runs before the baseline, newest first, at most SETS_HISTORY_MAX manifests read; null when the listing or a
// manifest could not be read. Read once per run and shared by every scope.
const olderRuns = new WeakMap<object, Promise<SnapshotManifest[] | null>>();
function runsBeforeBaseline(c: Pick<Composition, "baseline">, store: HistoryStore): Promise<SnapshotManifest[] | null> {
  const known = olderRuns.get(c);
  if (known !== undefined) return known;
  const read = (async (): Promise<SnapshotManifest[] | null> => {
    const base = c.baseline?.manifest;
    if (base === null || base === undefined) return [];
    const setAside = new Set<string>(base.set_aside ?? []);
    const out: SnapshotManifest[] = [];
    let examined = 0;
    const listed = await scanRead("permission_sets_history", () => store.listRuns());
    if (listed.kind !== "ok") return null;
    for (const run of listed.value) {
      if (examined >= SETS_HISTORY_MAX) break;
      if (run.run_id >= base.run_id || !run.manifest || setAside.has(run.run_id)) continue;
      examined += 1;
      const manifestRead = await scanRead("permission_sets_history", () => store.getManifest(run.run_id));
      if (manifestRead.kind === "gap") {
        if (isStateError(manifestRead.gap.error, "STATE_OBJECT_INVALID")) continue;
        return null;
      }
      const m = manifestRead.kind === "ok" ? manifestRead.value : null;
      if (m === null || m.instance_id !== base.instance_id || m.profile !== base.profile) continue;
      for (const id of m.set_aside ?? []) setAside.add(id);
      if (m.state === "COMPLETE" || m.state === "PARTIAL") out.push(m);
    }
    return out;
  })();
  olderRuns.set(c, read);
  return read;
}

// Whether a refused permission-set listing of another account's instance is a lost sight (a denial) or an instance
// this account never could read (not applicable here). The baseline decides when its receipt for the scope settled
// it. When the baseline's own read of the scope failed or never ran, the newest earlier full run that settled it
// decides, so one failed scan never erases the memory. A history that settles nothing within SETS_HISTORY_MAX runs, or
// cannot be read, is a denial: an unknown past is no grounds for "not applicable". An install with no baseline at all
// has no past to lose and declares it.
export async function permissionSetsMemory(
  c: Pick<Composition, "baseline" | "baselineSnapshot" | "keyed" | "rekey">,
  store: HistoryStore | null,
  account: string,
  region: string,
): Promise<SetsMemory> {
  const readBase = permissionSetsReadBefore(c, account, region);
  const base = c.baseline?.manifest;
  if (base === null || base === undefined) return { read_before: readBase, denied_before: false };
  const sight = setsSight(base, account, region);
  if (sight !== "unknown") return { read_before: readBase, denied_before: sight === "denied" };
  const older = store === null ? null : await runsBeforeBaseline(c, store);
  for (const m of older ?? []) {
    const s = setsSight(m, account, region);
    if (s === "unknown") continue;
    if (s === "denied") return { read_before: readBase, denied_before: true };
    const snapshotRead =
      store === null ? null : await scanRead("permission_sets_history", () => store.getBaselineSnapshot(m.run_id));
    const snapshot: Snapshot | null = snapshotRead?.kind === "ok" ? snapshotRead.value : null;
    if (snapshot === null) break;
    const readThen = permissionSetsReadBefore({ ...c, baselineSnapshot: snapshot }, account, region);
    return { read_before: (arn) => readBase(arn) || readThen(arn), denied_before: false };
  }
  return { read_before: readBase, denied_before: true };
}

function busiestRegion(c: Composition, account: string, fallback: Region): Region {
  let best: { region: Region; items: number } | null = null;
  for (const r of c.baseline?.manifest?.coverage.receipts ?? []) {
    if (r.collector !== "cloudtrail-events" || r.account !== account || r.region === undefined || r.region === "global")
      continue;
    if (best === null || r.items > best.items) best = { region: r.region, items: r.items };
  }
  return best?.region ?? fallback;
}

// C1b's baseline for one scope: its 30-day daily write median, null until the aggregates hold C1B_MIN_WARM_DAYS.
export function c1bControlFor(
  aggregates: BehavioralAggregates | null,
  account: string,
  region: Region,
): NonNullable<EventsControls["c1b"]> {
  return {
    median_daily: writeMedianDaily(aggregates, account, region, C1B_MIN_WARM_DAYS),
    warm_days: aggregates?.warm_days ?? 0,
  };
}

// What the collection step does after its cells, inside its own wall: the lane checks and the footprint record.
export const SAMPLE_STEP_MARGIN_MS = 60_000;

// The write sample may read on into the step's time that no other events read is waiting for, to the step's deadline
// less its margin, and never into the calls `reserve` says the account's unfinished events reads still need.
export function sampleOverrunFor(
  deadlineMs: number,
  slots: readonly Pick<Semaphore, "waiting">[],
  reserve: () => number,
): SampleOverrun {
  return { until_ms: deadlineMs - SAMPLE_STEP_MARGIN_MS, idle: () => slots.every((s) => s.waiting === 0), reserve };
}

// The calls an account's other unfinished events reads need: each the calls its scope's seconds buy, and its reads
// outside them. `left` counts the reading cell itself.
export function readOnReserve(left: number, perCell: number): number {
  return Math.max(0, left - 1) * perCell;
}

// Roles read secret values on an earlier scan (role_secret_pairs, sync observations among them).
function secretReadersSeen(previous: BehavioralAggregates | null): boolean {
  return Object.values(previous?.daily ?? {}).some((d) => Object.keys(d.role_secret_pairs).length > 0);
}

function eventsOptionsFor(
  ctx: StepContext,
  c: Composition,
  plan: ScopePlan,
  cell: ScopeCell,
  region: Region,
  deadlineMs: number,
): EventsOptions {
  const config = ctx.run.config.config;
  const hub = plan.hub_account;
  const isHub = cell.account === hub;
  const controls: EventsControls = {};
  const prev = c.footprint;
  if (!isHub && region === plan.home_region) {
    controls.c1 = {
      account: cell.account,
      spoke_role_arn: spokeRoleArn(config.partition, cell.account, config.spoke_role_name),
      sts_region: region,
      prev,
      now: ctx.run.clock.now(),
    };
  }
  if (isHub && region === plan.home_region) {
    controls.c1h = { prev, hub_account: hub, home_region: region, now: ctx.run.clock.now() };
  }
  if (region === GLOBAL_REGION) {
    const spoke_role_arn = spokeRoleArn(config.partition, cell.account, config.spoke_role_name);
    controls.c2 = { account: cell.account, is_hub: isHub, prev, spoke_role_arn };
  }
  // the estate's organisation trails, as the posture wave listed them; the collector reads those it owns.
  const orgTrails = Object.values(c.trails).flatMap((byArn) =>
    Object.values(byArn).flatMap((t) => (t.is_organization_trail ? [t.trail_arn] : [])),
  );
  if (orgTrails.length > 0) controls.org_trail_arns = orgTrails;
  if (region === busiestRegion(c, cell.account, plan.home_region)) {
    controls.c1b = c1bControlFor(c.previousAggregates, cell.account, region);
  }
  const carry = c.baseline?.manifest?.event_window.reached_from_by_scope[`${cell.account}/${region}`];
  const sweep = sweepPlanFor(c, cell.account);
  const ownRolesH = capExemptRolesH(
    {
      partition: config.partition,
      hub_account: hub,
      accounts: plan.accounts.map((a) => a.account),
      state_bucket: config.state.bucket,
      spoke_role_name: config.spoke_role_name,
      deployRoleGeneration: c.deployRoleGeneration,
      hosting: installHostingOf(ctx.run.config),
    },
    c.keyed,
  );
  const perCell = eventsCellCalls(config.cloudtrail, ctx.limits.eventsRps);
  return {
    ...(sweep === undefined ? {} : { key_sweep: sweep }),
    own_roles_h: ownRolesH,
    sample_overrun: sampleOverrunFor(
      deadlineMs,
      [ctx.limits.eventsPodSlots, ctx.limits.eventsSlots(cell.account)],
      () => readOnReserve(c.eventsCellsLeft.get(cell.account) ?? 0, perCell),
    ),
    lookup_seconds_per_scope: config.cloudtrail.lookup_seconds_per_scope,
    ...(region === GLOBAL_REGION && secretReadersSeen(c.previousAggregates) ? { secret_readers_elsewhere: true } : {}),
    families: eventFamilies(ctx.run.config.policy.rules.packs),
    now: new Date(ctx.run.clock.now()).toISOString(),
    ...(carry === undefined ? {} : { carry_over_from: carry }),
    controls,
  };
}

// what one events scope read, what it could not, and what budget it had left, so a rule's miss is read in the log.
export function eventsReadFields(r: EventsResult) {
  const names = r.families.flatMap((f) => f.coverage.names);
  const principal = r.principal_read?.names ?? [];
  return {
    from: isoTime(Date.parse(r.window.from)),
    to: isoTime(Date.parse(r.window.to)),
    status: r.receipt.status,
    events: r.unique_events,
    pages: r.receipt.pages,
    names_whole: names.filter((n) => n.exhausted).length,
    names_capped: names.filter((n) => n.stop === "PageBudget").length,
    names_unread: names.filter((n) => !n.exhausted && n.stop !== "PageBudget").length,
    principal_rows: r.principal_read?.rows ?? 0,
    principal_whole: principal.length > 0 && principal.every((n) => n.exhausted),
    principal_unread: principal.filter((n) => n.pages === 0).length,
    calls_left: r.budget_left.calls,
    seconds_left: r.budget_left.seconds,
  };
}

function noteTrails(c: Composition, account: string, trails: readonly TrailSummary[]): void {
  const mine = c.trails[account] ?? {};
  for (const t of trails) if (t.s3_bucket !== null) mine[t.trail_arn] = t;
  c.trails[account] = mine;
}

// The trail bucket the s3 slice reads: the account's own org trail, else its multi-region trail, else any of its own,
// else the estate's org trail (only the owner lists the bucket). Ties break on the trail ARN so the choice never moves
// with cell order.
export function trailBucketFor(
  trails: Composition["trails"],
  account: string,
  regions: readonly Region[] = [],
): TrailBucketRef | null {
  const byArn = (a: TrailSummary, b: TrailSummary): number => (a.trail_arn < b.trail_arn ? -1 : 1);
  const own = Object.values(trails[account] ?? {}).sort(byArn);
  const all = Object.values(trails)
    .flatMap((x) => Object.values(x))
    .sort(byArn);
  const pick =
    own.find((t) => t.is_organization_trail) ??
    own.find((t) => t.is_multi_region) ??
    own[0] ??
    all.find((t) => t.is_organization_trail);
  if (pick === undefined || pick.s3_bucket === null) return null;
  return regions.length === 0 ? { name: pick.s3_bucket } : { name: pick.s3_bucket, regions: [...regions] };
}

// The buckets of one account the baseline holds an open V-015 or V-011 finding on, by the keyed hash this run's evidence
// carries. V-011 names its bucket by the record it cites, which may be of another kind.
export function bucketsHeld(
  c: Pick<Composition, "baselineBoard" | "baselineSnapshot" | "rekey">,
  account: string,
): Set<KeyedHash> {
  const refs = new Set(
    (c.baselineBoard?.findings ?? [])
      .filter((f) => f.state !== "RESOLVED" && f.account === account)
      .flatMap((f) =>
        f.rule_id === "V-015" ? [f.facts.bucket_ref] : f.rule_id === "V-011" ? [f.evidence[0]?.ref] : [],
      ),
  );
  const out = new Set<KeyedHash>();
  if (refs.size === 0) return out;
  for (const e of c.baselineSnapshot?.evidence ?? []) {
    if (e.kind !== "s3.bucket" || !refs.has(e.eid)) continue;
    const h = e.resource.stable_id_h;
    out.add(c.rekey?.get(h) ?? h);
  }
  return out;
}

function bucketDetailScan(ctx: StepContext, c: Composition, plan: ScopePlan, cell: ScopeCell): DetailScan {
  const config = ctx.run.config.config;
  // The events cells read beside this one: their calls stay theirs.
  const events = plan.cells.filter((x) => x.account === cell.account && x.collector === "cloudtrail-events");
  const reserve = secondWaveReserve(
    events,
    {
      lookup_seconds_per_scope: config.cloudtrail.lookup_seconds_per_scope,
      api_calls_per_account: scanLimits(ctx.run.config).api_calls_per_account,
    },
    ctx.limits.eventsRps,
  );
  return {
    max_buckets: S3_DETAIL_BUCKETS,
    sensitive: ctx.run.config.policy.assets.sensitive_buckets,
    held: bucketsHeld(c, cell.account),
    regions: config.cloudtrail.trail_bucket_region,
    keep_calls: reserve.get(cell.account) ?? 0,
  };
}

// A log run a tick's trigger started answers its events cells from the lane's objects, the ones the tick read and any
// drained since, never LookupEvents. One read for the run (its pages reach the first cell's sink, so each event is kept
// once); each cell then vouches for its own account-region with the lane's families, and its receipt says whether the
// read was whole. The lane's own receipt is filed beside them (laneReceiptOf).
async function laneEventsCell(
  ctx: StepContext,
  c: Composition,
  plan: ScopePlan,
  cell: ScopeCell,
  region: Region,
  sink: PageSink,
  deadlineMs: number,
): Promise<CollectorReceipt> {
  c.lane ??= readLane(ctx, c, plan, sink, deadlineMs);
  const lane = await c.lane;
  assertCollecting(c);
  const r = new ReceiptBuilder("cloudtrail-events", { account: cell.account, region }, ctx.run.clock);
  if (lane === null) {
    r.fail("ReadFailed");
    return r.finish();
  }
  if (!lane.complete || lane.receipt.status !== "OK") r.partial(lane.receipt.reason ?? "ReadFailed");
  c.eventScopes.push({
    account: cell.account,
    region,
    source: "lane",
    from: lane.window.from,
    to: lane.window.to,
    families: lane.families.map((f) => f.coverage),
  });
  return r.finish();
}

async function readLane(
  ctx: StepContext,
  c: Composition,
  plan: ScopePlan,
  sink: PageSink,
  deadlineMs: number,
): Promise<LaneObjectsResult | null> {
  const store = instanceStore(c);
  const window = ctx.run.lane?.window;
  if (store === null || window === undefined) return null;
  const now = new Date(ctx.run.clock.now()).toISOString();
  try {
    const lane = await collectLaneObjects(
      laneReadContext(ctx.run.run_id, ctx.run.clock, ctx.log, plan.hub_account, plan.home_region, deadlineMs),
      { lane: laneReader(store) },
      sink,
      {
        now,
        // The tick's own window: the run only adds (diff/lifecycle.ts carry), so it needs no more than the tick read.
        window_hours: windowHours({ window }),
        families: eventFamilies(ctx.run.config.policy.rules.packs, true),
      },
    );
    ctx.log.info("collect.lane.read", {
      objects: lane.objects,
      events: lane.lane_ids.length,
      complete: lane.complete,
      status: lane.receipt.status,
    });
    return lane;
  } catch {
    // Never quiet: a triggered check that could read nothing says so, and every events cell fails with it.
    ctx.log.warn("collect.lane.unread", {});
    return null;
  }
}

/** The lane's own receipt, once, for a run whose events the lane answered. */
export async function laneReceiptOf(c: Composition): Promise<CollectorReceipt | null> {
  return c.lane === undefined ? null : ((await c.lane)?.receipt ?? null);
}

function isAbort(e: unknown): boolean {
  return e instanceof Error && (e.name === "AbortError" || e.name === "TimeoutError");
}

async function readRole(ctx: StepContext, account: string): Promise<string | null> {
  const spoke = ctx.broker.results().get(account);
  if (spoke?.status === "OK") return spoke.role_arn;
  return (await scanReadTrust("hub_session", () => ctx.broker.hub())).role_arn;
}

function cellScope(cell: ScopeCell): ReceiptScope {
  if (cell.cluster === undefined) return { account: cell.account, region: cell.region ?? "global" };
  return {
    account: cell.account,
    cluster: cell.cluster,
    ...(cell.collector === "eks-audit" && cell.region && cell.region !== "global"
      ? { cluster_region: cell.region }
      : {}),
  };
}

async function runCell(
  ctx: StepContext,
  c: Composition,
  plan: ScopePlan,
  cell: ScopeCell,
  clients: AwsClientFactory,
  deadlineMs: number,
  reserve: number,
): Promise<CollectorReceipt | null> {
  const log = ctx.log.child({
    collector: cell.collector,
    account: logId("account_id", cell.account),
    region: cell.region === undefined ? null : logId("region", cell.region),
  });
  const scopeCtx = scopeContextFor(ctx, c, cell, deadlineMs, log, reserve);
  const inflightKey = scopeKeyOf(cell.collector, cell.account, cell.region ?? cell.cluster ?? "global");
  c.inflight.set(inflightKey, ctx.run.clock.now());
  const join = new ScopeJoin(cell.collector, ctx.run.config.config.partition);
  const ectx = eventContextFor(ctx, c, plan);
  const normalizationGaps = new Set<string>();
  const normalizedPages = new Map<string, number>();
  const sink: PageSink = (page) => {
    if (c.collectorsClosed) return;
    c.pages += 1;
    // The lane's pages carry the same records as LookupEvents' (collect.ts laneEventsCell).
    if (isEventsPage(page) || page.collector === "trail-stream") {
      const rawEvents = eventsOf(page);
      const name = page.source.request.LookupKey === "EventName" ? page.source.request.LookupValue : undefined;
      if (typeof name === "string") {
        normalizedPages.set(name, (normalizedPages.get(name) ?? 0) + 1);
        const body = page.body;
        if (
          rawEvents.length !== page.items ||
          (typeof body === "object" && body !== null && !Array.isArray(body) && body.Deduped !== 0)
        )
          normalizationGaps.add(name);
      }
      for (const raw of rawEvents) {
        const r = normaliseCloudTrailRecord(raw, ectx);
        if (
          typeof name === "string" &&
          (!r.ok ||
            r.dropped.length > 0 ||
            r.record.event_name !== name ||
            ((name === "GetSecretValue" || name === "BatchGetSecretValue") &&
              r.record.event_source !== "secretsmanager.amazonaws.com") ||
            (name === "AssumeRoleWithWebIdentity" && r.record.event_source !== "sts.amazonaws.com") ||
            r.record.account !== page.source.account ||
            r.record.region !== page.source.region)
        )
          normalizationGaps.add(name);
        if (r.ok) {
          c.events.push(r.record);
          noteEntryCall(c, raw, r.record);
          corpusEvent(c, raw, r.record);
        } else
          c.rejected.push({
            scope: scopeKeyOf("cloudtrail-events", page.source.account, page.source.region),
            reason: r.reason,
            kind: "cloudtrail.event",
            detail: r.detail,
          });
      }
      return;
    }
    for (const item of join.absorb(page)) normaliseKindItem(ctx, c, plan, item);
  };
  // Runs between a collector's answer and the first write of it.
  const finish = (): void => {
    assertCollecting(c);
    for (const item of join.finish()) normaliseKindItem(ctx, c, plan, item);
    const unmapped = join.unmapped;
    const unjoined = join.unjoined;
    if (Object.keys(unmapped).length > 0 || Object.keys(unjoined).length > 0) {
      log.debug("collect.pages.unkinded", {
        unmapped: Object.entries(unmapped).map(([api, pages]) => ({ api: untrusted(api), pages })),
        unjoined: Object.entries(unjoined).map(([api, pages]) => ({ api: untrusted(api), pages })),
      });
    }
  };
  const deps = { clients, keyed: c.keyed } satisfies CollectorDeps;
  const now = new Date(ctx.run.clock.now()).toISOString();
  try {
    if (cell.collector === "iam") {
      const listing = listingSink(c, cell.account, sink);
      const r = await collectIam({ ...scopeCtx, keyed: c.keyed }, deps, (page) =>
        c.collectorsClosed ? undefined : listing(page),
      );
      finish();
      settleListing(c, cell.account, r.receipt);
      return r.receipt;
    }
    if (cell.collector === "orgs") {
      const r = await collectPostureOrgs(c, scopeCtx, deps, sink, plan, ctx.run.config.config.scan.profile === "full");
      finish();
      return r.receipt;
    }
    // the Account API has one endpoint, so the security contact is read once per account at the global scope.
    if (cell.collector === "account-contacts") {
      const r = await collectAccountContacts(
        scopeCtx,
        {
          clients: {
            accountContacts: (account) =>
              accountContactReadsFor(ctx.clients.lite(sessionScope(ctx, account, GLOBAL_REGION)), GLOBAL_REGION),
          },
        },
        sink,
      );
      finish();
      return r.receipt;
    }
    const region = cell.region;
    if (region === undefined || region === "global") return null;
    switch (cell.collector) {
      case "cloudtrail-posture": {
        const r = await collectCloudTrailPosture(scopeCtx, deps, sink, { now });
        finish();
        noteTrails(c, cell.account, r.trails);
        c.regionalTrails ??= new Map();
        c.regionalTrails.set(`${cell.account}/${region}`, r.trails);
        return r.receipt;
      }
      case "cloudtrail-events": {
        if (laneSourced(ctx.run)) return await laneEventsCell(ctx, c, plan, cell, region, sink, deadlineMs);
        const source = ctx.run.config.config.cloudtrail.source;
        const stream = c.stream;
        const read = stream && streamCell(stream, cell.account, region);
        const acceptStreamRecord = (raw: ReturnType<typeof eventsOf>[number]) => {
          const e = normaliseCloudTrailRecord(raw, ectx);
          if (!e.ok || e.record.account !== cell.account || e.record.region !== region) return false;
          c.events.push(e.record);
          noteEntryCall(c, raw, e.record);
          corpusEvent(c, raw, e.record);
          return e.dropped.length === 0;
        };
        if (
          read &&
          stream &&
          (source === "cwlogs" || (read.ready && read.management && stream.result.receipt.status === "OK"))
        ) {
          const receipt = new ReceiptBuilder("cloudtrail-events", { account: cell.account, region }, ctx.run.clock);
          const result = stream.result.receipt;
          let rejected = false;
          for (const raw of read.records) if (!acceptStreamRecord(raw)) rejected = true;
          if (rejected) {
            receipt.partial("SchemaRejected");
            for (const family of read.families) {
              family.status = "PARTIAL";
              family.reason = "SchemaRejected";
              for (const n of family.names) {
                n.exhausted = false;
                n.stop = "Error";
              }
            }
          }
          if (result.status === "FAILED") receipt.fail(result.reason ?? "ReadFailed");
          else if (!read.ready || !read.management || result.status !== "OK")
            receipt.partial(result.reason ?? "ReadFailed");
          if (read.ready) receipt.page(0, read.records.length);
          c.eventScopes.push({
            account: cell.account,
            region,
            source: "cwlogs",
            from: read.from,
            to: read.to,
            families: read.families,
            ...(!rejected && read.ready && read.management && result.status === "OK"
              ? {
                  normalized_names: read.families.flatMap((f) =>
                    f.names.filter((n) => n.exhausted && n.pages > 0).map((n) => n.name),
                  ),
                }
              : {}),
          });
          return receipt.finish();
        }
        if (source === "cwlogs") {
          const failed = new ReceiptBuilder("cloudtrail-events", { account: cell.account, region }, ctx.run.clock);
          failed.fail("ReadFailed");
          c.eventScopes.push({ account: cell.account, region, source: "cwlogs", from: now, to: now, families: [] });
          return failed.finish();
        }
        const r = await collectCloudTrailEvents(
          scopeCtx,
          deps,
          sink,
          eventsOptionsFor(ctx, c, plan, cell, region, deadlineMs),
        );
        assertCollecting(c);
        noteSweep(ctx, c, cell.account, region, r.key_sweep);
        const scope: EventScope = {
          account: cell.account,
          region,
          source: "lookup",
          from: r.window.from,
          to: r.window.to,
        };
        if (r.reached_from !== undefined) scope.reached_from = r.reached_from;
        scope.families = r.families.map((f) => f.coverage);
        // A data-only trail, or a capped write sample, can still drain a named read family.
        // Attribute only those families and the interval both sources actually read.
        if (read?.ready) {
          const extra = read.families.filter(
            (f) => (f.family === "object_data" || f.family === "sign") && f.status === "OK",
          );
          const start = Math.max(Date.parse(scope.reached_from ?? scope.from), Date.parse(read.from));
          const end = Math.min(Date.parse(scope.to), Date.parse(read.to));
          if (extra.length && start < end) {
            const keys = new Set(extra.flatMap((f) => EVENT_FAMILY_KEYS[f.family]));
            let rejected = false;
            for (const raw of read.records) {
              if (!keys.has(eventKey(String(raw.eventSource), String(raw.eventName)))) continue;
              const at = Date.parse(String(raw.eventTime));
              if (at < start || at > end) continue;
              if (!acceptStreamRecord(raw)) rejected = true;
            }
            scope.source = "mixed";
            scope.from = new Date(start).toISOString();
            scope.to = new Date(end).toISOString();
            if (scope.reached_from !== undefined) scope.reached_from = scope.from;
            if (!rejected) scope.families.push(...extra);
          }
        }
        if (r.receipt.status === "OK") {
          scope.normalized_names = scope.families.flatMap((f) =>
            f.names
              .filter(
                (n) =>
                  n.exhausted &&
                  n.pages > 0 &&
                  normalizedPages.get(n.name) === n.pages &&
                  !normalizationGaps.has(n.name),
              )
              .map((n) => n.name),
          );
        }
        c.eventScopes.push(scope);
        const judged =
          ctx.run.config.config.scan.profile === "log"
            ? judgeShortRead(r, c.lookupBaseline, { account: cell.account, region })
            : null;
        if (judged?.whole === true) c.continuous.add(inflightKey);
        // the scope's starve and flood, filed as V-025 signals beside its receipt.
        c.signals.push(...eventReadSignals(cell.account, region, r.pressure));
        log.info("collect.events.read", {
          ...eventsReadFields(r),
          ...(judged === null || judged.whole
            ? {}
            : {
                gap_from: isoTime(Date.parse(judged.from)),
                gap_to: isoTime(Date.parse(judged.to)),
                gap_since_last_read: judged.since_last_read,
              }),
        });
        return r.receipt;
      }
      case "kms": {
        const r = await collectKms(scopeCtx, deps, sink);
        finish();
        return r.receipt;
      }
      case "s3": {
        const r = await collectS3(scopeCtx, deps, sink, {
          trail_bucket: trailBucketFor(c.trails, cell.account, ctx.run.config.config.cloudtrail.trail_bucket_region),
          ...(ctx.run.config.config.scan.profile === "full" ? { detail: bucketDetailScan(ctx, c, plan, cell) } : {}),
        });
        finish();
        c.trailBuckets[cell.account] = r.trail_bucket;
        return r.receipt;
      }
      case "ec2": {
        const r = await collectEc2(scopeCtx, deps, sink, {
          edge: edgeSubnetPins(ctx.run.config.config.console, cell.account, region),
        });
        finish();
        noteEc2(c, cell.account, region, r);
        return r.receipt;
      }
      case "rds": {
        const r = await collectRds(scopeCtx, deps, sink);
        finish();
        c.platforms.push(...r.platforms);
        notePlatforms(ctx, c, plan, cell, region, "rds:DescribeDBInstances", r.platforms);
        c.vulnSources.rds.push({ account: cell.account, region, engines: r.engines, pending: r.pending_updates });
        return r.receipt;
      }
      // The managed data services beyond RDS: platform rows for the matcher, lifecycle words and pending updates for
      // V-048 and V-049.
      case "dataservices": {
        const at = (account: AccountId, r: Region) => sessionScope(ctx, account, r);
        const r = await collectDataServices(
          scopeCtx,
          {
            clients: {
              elasticache: (a, g) => ctx.clients.client("elasticache", at(a, g)),
              memorydb: (a, g) => ctx.clients.client("memorydb", at(a, g)),
              opensearch: (a, g) => ctx.clients.client("opensearch", at(a, g)),
              kafka: (a, g) => ctx.clients.client("kafka", at(a, g)),
              mq: (a, g) => ctx.clients.client("mq", at(a, g)),
            },
          },
          sink,
        );
        finish();
        c.platforms.push(...r.platforms);
        for (const [prefix, api] of DATA_PLATFORM_APIS) {
          const rows = r.platforms.filter((p) => p.name.startsWith(prefix));
          notePlatforms(ctx, c, plan, cell, region, api, rows);
        }
        c.vulnSources.data.push({ account: cell.account, region, engines: r.engines, pending: r.pending_updates });
        return r.receipt;
      }
      case "eks": {
        const r = await collectEks(scopeCtx, deps, sink);
        finish();
        c.platforms.push(...r.platforms);
        notePlatforms(ctx, c, plan, cell, region, "eks:DescribeCluster", r.platforms);
        c.vulnSources.eks.push({ account: cell.account, region, clusters: r.clusters });
        return r.receipt;
      }
      case "eks-audit": {
        const cluster = cell.cluster;
        if (cluster === undefined) return null;
        const audit = ctx.run.config.config.kubernetes.eks_audit;
        // The estate's scan budget is one number; every cluster planned this run gets an equal share of it, so one
        // noisy cluster narrows its own window and no other's.
        const planned = Math.max(1, plan.cells.filter((x) => x.collector === "eks-audit").length);
        // The hourly run reads the narrow hourly slices of the audit stream on its own budget.
        const hourly = ctx.run.config.config.scan.profile === "log";
        const r = await collectEksAudit(scopeCtx, deps, sink, {
          cluster,
          now,
          window_hours: hourly ? HOURLY_WINDOW_HOURS : audit.window_hours,
          streams: hourly ? audit.streams.filter((s) => s === "audit") : audit.streams,
          // the daily read's budget is the signed sensors.eks_audit_gb_per_run, never above the signed
          // budget.insights_gb_per_run; the hourly read keeps its own per-hour budget.
          scan_budget_bytes: Math.floor(
            ((hourly ? audit.max_gb_scanned_per_hour : eksAuditGbPerRun(scanLimits(ctx.run.config))) * 2 ** 30) /
              planned,
          ),
          cadence: hourly ? "hourly" : "daily",
        });
        finish();
        return r.receipt;
      }
      case "guardduty": {
        // The listing window and the differ's expiry (LISTING_WINDOWS, diff/evidence.ts) share one anchor, the run's
        // start: a finding updated between the two clocks would otherwise be unlisted yet unexpired, and gone.
        const r = await collectGuardDuty(scopeCtx, deps, sink, {
          now: ctx.run.started,
          describe_destinations: GUARDDUTY_DESCRIBE_DESTINATIONS,
        });
        finish();
        return r.receipt;
      }
      case "identity-center": {
        const r = await collectIdentityCenter(
          scopeCtx,
          {
            clients: {
              identityCenter: (account, at) =>
                identityCenterReadsFor(ctx.clients.lite(sessionScope(ctx, account, at)), at),
            },
          },
          sink,
          await permissionSetsMemory(c, c.store, cell.account, region),
        );
        finish();
        return r.receipt;
      }
      // SSM Parameter Store: DescribeParameters only, never a value.
      case "ssm-parameters": {
        const r = await collectParameters(
          scopeCtx,
          {
            clients: {
              parameters: (account, at) =>
                parameterReadsFrom(ctx.clients.client("ssm", sessionScope(ctx, account, at))),
            },
          },
          sink,
        );
        finish();
        return r.receipt;
      }
      // Each resource-policy service is its own cell, run with only that service bound, so a service not planned in
      // this region is never read there and leaves no receipt.
      case "lambda":
      case "sqs":
      case "sns":
      case "ecr":
      case "backup":
      case "secretsmanager": {
        const bound = cell.collector;
        const [r] = await collectResourcePolicies(
          scopeCtx,
          {
            keyed: c.keyed,
            clients: {
              resourcePolicies: (service, account, at) =>
                service === bound ? resourcePolicyReadsFor(ctx, service, sessionScope(ctx, account, at), at) : null,
            },
          },
          sink,
        );
        finish();
        return r?.receipt ?? null;
      }
      case "cicd-identity": {
        const r = await collectCicdIdentity(
          scopeCtx,
          { clients: { cicd: (account, at) => cicdReadsFor(ctx.clients.lite(sessionScope(ctx, account, at)), at) } },
          sink,
        );
        finish();
        return r.receipt;
      }
      case "ai-surface": {
        const r = await collectAiSurface(
          scopeCtx,
          {
            clients: {
              aiSurface: (account, at) =>
                aiSurfaceReadsFrom(ctx.clients.client("lambda", sessionScope(ctx, account, at))),
            },
          },
          sink,
        );
        finish();
        return r.receipt;
      }
      case "cognito": {
        const r = await collectCognito(
          scopeCtx,
          {
            clients: {
              cognito: (account, at) => cognitoReadsFor(ctx.clients.lite(sessionScope(ctx, account, at)), at),
            },
          },
          sink,
        );
        finish();
        return r.receipt;
      }
      case "cloudhsm": {
        const r = await collectCloudHsm(
          scopeCtx,
          {
            clients: {
              cloudhsm: (account, at) => cloudHsmReadsFor(ctx.clients.lite(sessionScope(ctx, account, at)), at),
            },
          },
          sink,
        );
        finish();
        return r.receipt;
      }
      case "elb": {
        const r = await collectElb(
          scopeCtx,
          { clients: { elb: (account, at) => elbReadsFor(ctx.clients.lite(sessionScope(ctx, account, at)), at) } },
          sink,
        );
        finish();
        return r.receipt;
      }
      case "apigateway": {
        const r = await collectApiGateway(
          scopeCtx,
          {
            clients: {
              apigateway: (account, at) => apiGatewayReadsFor(ctx.clients.lite(sessionScope(ctx, account, at)), at),
            },
          },
          sink,
        );
        finish();
        return r.receipt;
      }
      case "accessanalyzer": {
        const client = ctx.clients.client("accessanalyzer", sessionScope(ctx, cell.account, region), {
          singleAttempt: true,
        });
        const receipt = await collectAccessAnalyzers(scopeCtx, client, sink);
        finish();
        return receipt;
      }
      case "config": {
        const r = await collectConfig(
          scopeCtx,
          {
            clients: {
              config: (account, at) => configReadsFor(ctx.clients.lite(sessionScope(ctx, account, at)), at),
            },
          },
          sink,
        );
        finish();
        return r.receipt;
      }
      case "flowlogs": {
        const region = cell.region;
        if (region === undefined || region === "global") return null;
        const conf = ctx.run.config.config.flowlogs;
        const sources = flowLogSources(ctx.run.config.config, ctx.run.config.policy.sensors.flowlogs);
        const source = sources.find((s) => s.region === region);
        if (source === undefined) return null;
        // The scan budget is one number; every source planned this run gets an equal share of it.
        const planned = Math.max(
          1,
          plan.cells.filter((x) => x.collector === "flowlogs" && sources.some((s) => s.region === x.region)).length,
        );
        const r = await collectFlowLogs(
          scopeCtx,
          { clients: deps.clients, keyed: c.keyed, classify: (ip) => c.ipClass.classify(ip) },
          sink,
          {
            now,
            bucket: source.bucket,
            ...(plan.flow_log_regions === undefined ? {} : { regions: plan.flow_log_regions }),
            workgroup: conf.workgroup,
            database: conf.database,
            table: conf.table,
            window_hours: conf.window_hours,
            scan_budget_bytes: Math.floor((scanLimits(ctx.run.config).flowlogs_gb_per_run * 2 ** 30) / planned),
          },
        );
        finish();
        return r.receipt;
      }
      default:
        return null;
    }
  } catch (e) {
    assertCollecting(c);
    const scope = cellScope(cell);
    if (e instanceof MissingReadSession) {
      const session = ctx.broker.results().get(cell.account);
      const hub = await scanReadTrust("hub_session", () => ctx.broker.hub());
      return failedReadReceipt(
        cell.collector,
        scope,
        "sts:AssumeRole",
        {
          name: session?.status === "FAILED" ? session.error_code : "SessionUnavailable",
          $metadata: { httpStatusCode: session?.status === "FAILED" ? session.http_status : undefined },
        },
        { role: hub.role_arn, permission: "sts:AssumeRole" },
      );
    }
    if (e instanceof AwsError) {
      const role = e.kind === "denied" ? await readRole(ctx, cell.account) : null;
      return failedReadReceipt(cell.collector, scope, `${e.service}:${e.operation}`, e, { role });
    }
    const role = classifyAwsError(e).cls === "AccessDenied" ? await readRole(ctx, cell.account) : null;
    return failedReadReceipt(cell.collector, scope, "scan:Collect", e, { role });
  } finally {
    // Past the close the map is the record of what the wall cut off.
    if (!c.collectorsClosed) c.inflight.delete(inflightKey);
  }
}

function receiptClean(r: CollectorReceipt): boolean {
  if (r.status === "OK") return true;
  if (r.status === "PARTIAL" && r.reason === "HighVolumeSkipped") return true;
  return expectedSkip(r);
}

export async function runInSlots<C extends Pick<ScopeCell, "account" | "collector">, R>(
  limits: Pick<RateLimits, "regionSlots" | "eventsSlots" | "eventsPodSlots">,
  cells: readonly C[],
  signal: AbortSignal,
  run: (cell: C) => Promise<R>,
): Promise<(R | null)[]> {
  return await Promise.all(
    cells.map((cell) => {
      const held =
        cell.collector === "cloudtrail-events"
          ? limits.eventsSlots(cell.account).run(() => limits.eventsPodSlots.run(() => run(cell), signal), signal)
          : limits.regionSlots(cell.account).run(() => run(cell), signal);
      return held.catch((e: unknown) => {
        if (isAbort(e)) return null;
        throw e;
      });
    }),
  );
}

// The stage's receipts in the plan's cell order, whatever order the cells finished in; one no cell planned goes last.
export function receiptsInPlanOrder(
  receipts: readonly CollectorReceipt[],
  cells: readonly ScopeCell[],
  start = 0,
): CollectorReceipt[] {
  const keyOf = (k: { collector: CollectorId; account: string; region?: string; cluster?: string }) =>
    scopeKeyOf(k.collector, k.account, k.region ?? k.cluster ?? "global");
  const at = new Map<string, number>();
  cells.forEach((cell, i) => {
    if (!at.has(keyOf(cell))) at.set(keyOf(cell), i);
  });
  const rank = (r: CollectorReceipt) => at.get(keyOf(r)) ?? cells.length;
  return receipts.slice(start).sort((a, b) => rank(a) - rank(b));
}

// Keep the shared artifacts array and its earlier receipts. A full plan can exceed the runtime's argument limit.
export function orderStageReceipts(receipts: CollectorReceipt[], start: number, cells: readonly ScopeCell[]): void {
  const ordered = receiptsInPlanOrder(receipts, cells, start);
  for (const [i, receipt] of ordered.entries()) receipts[start + i] = receipt;
}

// An aborted cell counts as unvisited.
async function runCells(
  ctx: StepContext,
  c: Composition,
  plan: ScopePlan,
  cells: readonly ScopeCell[],
  clients: AwsClientFactory,
  deadlineMs: number,
  reserveFor: (account: string) => number,
  record: (r: CollectorReceipt, startedAt: number) => void,
): Promise<CollectorReceipt[]> {
  const active = new Map<ScopeCell, { startedAt: number; deadlineReceipt?: CollectorReceipt }>();
  const atDeadline = () => {
    for (const [cell, read] of active) {
      const scope = cellScope(cell);
      read.deadlineReceipt = failedReadReceipt(cell.collector, scope, "scan:Collect", {
        name: "TimeoutError",
        code: "StageDeadlineReached",
      });
      record(read.deadlineReceipt, read.startedAt);
    }
  };
  ctx.signal.addEventListener("abort", atDeadline, { once: true });
  const out = await runInSlots(ctx.limits, cells, ctx.signal, async (cell) => {
    const read: { startedAt: number; deadlineReceipt?: CollectorReceipt } = { startedAt: ctx.run.clock.now() };
    active.set(cell, read);
    try {
      const r = await runCell(ctx, c, plan, cell, clients, deadlineMs, reserveFor(cell.account));
      if (read.deadlineReceipt !== undefined) return { r: read.deadlineReceipt };
      const role = r?.errors.some(({ code }) => classifyAwsError({ name: code }).cls === "AccessDenied")
        ? await readRole(ctx, cell.account)
        : null;
      if (read.deadlineReceipt !== undefined) return { r: read.deadlineReceipt };
      const receipt = r === null ? null : withReadDenials(r, role);
      if (receipt !== null) record(receipt, read.startedAt);
      return { r: receipt };
    } finally {
      active.delete(cell);
    }
  }).finally(() => ctx.signal.removeEventListener("abort", atDeadline));
  assertCollecting(c);
  c.unvisited += out.filter((o) => o === null).length;
  return out.flatMap((o) => (o?.r == null ? [] : [o.r]));
}

export function collectAwsStage(deps: StageDeps): Stage {
  return async (ctx, a) => {
    const c = compositionOf(a);
    const plan = a.plan;
    if (plan === undefined) throw new Error("scope plan missing before collection");
    const hub = a.hub;
    // An injected state store without a hub stack reader belongs to an offline fixture.
    const generation =
      hub && (deps.hubDeploymentStack || !deps.state)
        ? await (deps.hubDeploymentStack ?? hubStackOf)(ctx, hub)
            .then(deployGenerationOf)
            .catch(() => null)
        : null;
    assertCollecting(c);
    c.deployRoleGeneration = generation;
    const deadlineMs = ctx.run.clock.now() + ctx.deadline.remaining();
    const clients = awsClientsFor(ctx);
    // A hung call has no receipt to name it: when the step deadline fires, say which cells were still in flight and for
    // how long.
    let inflightAtWall = 0;
    // Read from the limiters when telemetry is built, so a stage that never returns still has them counted.
    observe(ctx.capture, (cap) => cap.limiters(c.limiters));
    ctx.signal.addEventListener(
      "abort",
      () => {
        const now = ctx.run.clock.now();
        // A scope key can carry a cluster name, which the estate chose: each is written as its hash.
        const inflight = [...c.inflight.entries()].map(([scope, since]) => ({
          scope: untrusted(scope),
          elapsed_ms: now - since,
        }));
        if (inflight.length === 0) return;
        inflightAtWall = inflight.length;
        // Said at the wall too: a stage that never returns never reaches its totals below.
        observe(ctx.capture, (cap) =>
          cap.wall("collect_aws", { inflight_at_wall: inflightAtWall, unvisited: c.unvisited }),
        );
        ctx.log.warn("collect.deadline.in_flight", { cells: inflight.length, inflight });
        degrade(c, "PARTIAL", "COLLECT_PARTIAL");
      },
      { once: true },
    );
    startEmbers(ctx, c, plan.hub_account);
    const cells = plan.cells.filter((cell) => cell.collector !== "k8s");
    for (const cell of cells) {
      if (!LANDED.has(cell.collector)) c.pending[cell.collector] = (c.pending[cell.collector] ?? 0) + 1;
    }
    if (Object.keys(c.pending).length > 0) {
      ctx.log.warn("collect.cells.unbuilt", {
        pending: Object.entries(c.pending).map(([collector, cells]) => ({
          collector: closedMember(CollectorId.options, collector),
          cells,
        })),
      });
    }
    const landed = cells.filter((cell) => LANDED.has(cell.collector));
    const config = ctx.run.config.config;
    const reserve = secondWaveReserve(
      landed,
      {
        lookup_seconds_per_scope: config.cloudtrail.lookup_seconds_per_scope,
        api_calls_per_account: scanLimits(ctx.run.config).api_calls_per_account,
      },
      ctx.limits.eventsRps,
    );
    ctx.log.info("collect.budget.reserved", {
      reserve: [...reserve].map(([account, calls]) => ({ account: logId("account_id", account), calls })),
    });
    const firstReceipt = a.receipts.length;
    // What a short hourly read joins: the last run that read LookupEvents, past any triggered runs since.
    if (config.scan.profile === "log" && !laneSourced(ctx.run) && c.store !== null) {
      const last = await lastLookupRead(c.store, c.baseline?.manifest ?? null);
      assertCollecting(c);
      c.lookupBaseline = last;
    }
    const record = (r: CollectorReceipt, startedAt: number): void => {
      if (c.collectorsClosed) return;
      a.receipts.push(r);
      observe(ctx.capture, (cap) => cap.receipt(r, startedAt));
    };
    const first = await runCells(
      ctx,
      c,
      plan,
      landed.filter((cell) => !SECOND_WAVE.has(cell.collector)),
      clients,
      deadlineMs,
      (account) => reserve.get(account) ?? 0,
      record,
    );
    // The run went on without this stage: end here, so none of the reads that follow it file anything either.
    assertCollecting(c);
    c.ipClass = IpClassifier.from(
      ctx.run.config.policy.network.org_egress_cidrs,
      c.ec2.egress.addresses,
      c.ec2.egress.nat_gateway_ips,
      Object.values(c.ec2.pins).flatMap((p) => p.vpc_endpoint_ids),
      c.ipRanges.cidrs,
      c.threatFeeds.tor_exits,
      c.threatFeeds.known_bad,
      [plan.hub_account, ...plan.accounts.map((x) => x.account)],
    );
    ctx.log.info("collect.state.read", {
      org_egress: c.ipClass.size,
      vpc_endpoints: c.ipClass.endpoints,
      aws_cloud: c.ipClass.awsCloudSize,
      tor_exits: c.ipClass.torExitSize,
      known_bad: c.ipClass.knownBadSize,
      ip_ranges_sync_token: syncTokenOf(c.ipRanges.sync_token),
      threat_feeds_written: isoTime(Date.parse(c.threatFeeds.written)),
      ...(c.asn === null ? {} : { asn_table_built: isoTime(Date.parse(c.asn.header.built)) }),
      rejected: c.ipClass.rejected.length,
      trails: Object.keys(c.trails).length,
    });
    const secondCells = landed.filter((cell) => SECOND_WAVE.has(cell.collector));
    // A single Insights budget for the hub group, before parallel event cells attribute the rows.
    if (
      !ctx.signal.aborted &&
      !laneSourced(ctx.run) &&
      secondCells.some((cell) => cell.collector === "cloudtrail-events")
    ) {
      const state = c.authority?.state;
      const signedGroup = ctx.run.config.installedScanner
        ? state?.status === "folded" && state.degraded === null && !c.authority?.watch
          ? (state.install_records.params.find((p) => p.stack === "hub" && p.name === "TrailLogGroupName")
              ?.value_sha256 ?? null)
          : null
        : undefined;
      const selected = selectStream(config.cloudtrail, plan.hub_account, c.regionalTrails ?? new Map(), signedGroup);
      if (selected) {
        const at = ctx.run.clock.now();
        const cell: ScopeCell = {
          collector: "trail-stream",
          account: plan.hub_account,
          session: "hub",
          region: selected.region,
        };
        const scope = scopeContextFor(ctx, c, cell, deadlineMs, ctx.log, 0);
        try {
          const stream = await readRunStream(
            scope,
            { clients, keyed: c.keyed },
            selected,
            config.cloudtrail,
            eventFamilies(ctx.run.config.policy.rules.packs, true),
          );
          assertCollecting(c);
          c.stream = stream;
          c.pages += stream.result.receipt.pages;
          record(stream.result.receipt, at);
        } catch (error) {
          if (isAbort(error)) throw error;
          record(
            failedReadReceipt(
              "trail-stream",
              { account: cell.account, region: selected.region },
              "logs:StartQuery",
              error,
            ),
            at,
          );
        }
      }
    }
    assertCollecting(c);
    delete c.regionalTrails;
    for (const cell of secondCells)
      if (cell.collector === "cloudtrail-events")
        c.eventsCellsLeft.set(cell.account, (c.eventsCellsLeft.get(cell.account) ?? 0) + 1);
    const second = await runCells(
      ctx,
      c,
      plan,
      secondCells,
      clients,
      deadlineMs,
      () => 0,
      (r, startedAt) => {
        if (c.collectorsClosed) return;
        if (r.collector === "cloudtrail-events")
          c.eventsCellsLeft.set(r.account, Math.max(0, (c.eventsCellsLeft.get(r.account) ?? 0) - 1));
        record(r, startedAt);
      },
    );
    assertCollecting(c);
    c.stream?.records.clear();
    // The lane's own receipt beside the events cells it answered, once.
    const laneReceipt = await laneReceiptOf(c);
    assertCollecting(c);
    if (laneReceipt !== null) record(laneReceipt, ctx.run.clock.now());
    orderStageReceipts(a.receipts, firstReceipt, plan.cells);
    c.eventScopes.sort((x, y) => byteOrder(x.account, y.account) || byteOrder(x.region, y.region));
    // Every receipt is already on the artifacts; the PARTIAL decision stays an end-of-stage one.
    const flat = [...first, ...second];
    const partial =
      flat.some(
        (r) =>
          nodePortReadGaps(r).length > 0 ||
          (!receiptClean(r) && !c.continuous.has(scopeKeyOf(r.collector, r.account, r.region ?? "global"))),
      ) || c.unvisited > 0;
    if (partial) degrade(c, "PARTIAL", "COLLECT_PARTIAL");
    // The stage, not the runner, notes what the wall abandoned: once the signal fires the semaphore refuses every
    // queued cell, so only a return with every planned cell receipted and the tail merely late is whole.
    if (ctx.deadline.breached) {
      const abandoned = c.unvisited > 0 || inflightAtWall > 0;
      degrade(c, "PARTIAL", abandoned ? breachNote(ctx.budget.name) : overrunNote(ctx.budget.name));
    }
    observe(ctx.capture, (cap) =>
      cap.wall("collect_aws", { inflight_at_wall: inflightAtWall, unvisited: c.unvisited }),
    );
    ctx.log.info("collect.totals", {
      receipts: flat.length,
      pages: c.pages,
      evidence: c.evidence.length,
      events: c.events.length,
      unvisited: c.unvisited,
      inflight_at_wall: inflightAtWall,
    });
    return partial ? { state: "PARTIAL", note: "COLLECT_PARTIAL" } : {};
  };
}

// A served API group is attacker-choosable text (any CRD registrant); it becomes the subject only when it is
// Token-shaped, else the static `crd_group` and the run goes on (the finding still names the cluster).
export function crdGroupSignal(u: UnreadableGroup, scope: K8sScope): SelfSignal {
  return {
    code: "CRD_GROUPS_UNREADABLE",
    account: scope.account,
    cluster: scope.cluster,
    subject: tokenOr(u.group, "crd_group"),
    security_relevant: u.security_relevant,
  };
}

// A cell's region as a Region: the literal `global` is the planner's word for a global-service cell, never a place a
// cluster lives, so it reads as absent here.
function regionOfCell(cell: ScopeCell): Region | undefined {
  return cell.region === undefined || cell.region === "global" ? undefined : cell.region;
}

export async function transportFor(ctx: StepContext, c: Composition, deps: StageDeps): Promise<K8sTransport> {
  if (c.k8s !== null) return c.k8s;
  const collecting = !c.collectorsClosed;
  const t =
    deps.k8sTransport === undefined
      ? await scanReadPass("resident_k8s_connect", () => InClusterTransport.fromEnv(ctx.run.env))
      : await deps.k8sTransport(ctx);
  // One a collector asked for that comes after the close stays with that collector.
  if (!(collecting && c.collectorsClosed)) c.k8s = t;
  return t;
}

export function collectK8sStage(deps: StageDeps): Stage {
  return async (ctx, a) => {
    const plan = a.plan;
    if (plan === undefined) throw new Error("scope plan missing before collection");
    // The in-process cell only: a `collector`-mode cluster is planned as a k8s cell too, and reading this pod's API
    // server under its name would key evidence to the wrong cluster.
    const cells = plan.cells.filter((cell) => cell.collector === "k8s" && (cell.via ?? "in_process") === "in_process");
    let partial = false;
    for (const cell of cells) {
      if (cell.cluster === undefined) continue;
      if (!(await collectK8sCell(ctx, a, deps, cell, cell.cluster))) partial = true;
    }
    return partial ? { state: "PARTIAL", note: "K8S_PARTIAL" } : {};
  };
}

async function collectK8sCell(
  ctx: StepContext,
  a: RunArtifacts,
  deps: StageDeps,
  cell: ScopeCell,
  clusterName: ClusterName,
): Promise<boolean> {
  const c = compositionOf(a);
  const region = regionOfCell(cell) ?? a.plan?.resident?.region ?? ctx.run.home_region;
  let transport: K8sTransport;
  if (cell.remote_eks_arn === undefined) {
    const connected = await scanRead("resident_k8s_connect", () => transportFor(ctx, c, deps), {
      retry: { clock: ctx.run.clock, signal: ctx.signal, remaining: () => ctx.deadline.remaining() },
    });
    assertCollecting(c);
    if (connected.kind !== "ok") {
      a.receipts.push({
        ...failedReadReceipt(
          "k8s",
          { account: cell.account, cluster: clusterName },
          "k8s:Connect",
          connected.kind === "gap" ? connected.gap.error : new Error("resident transport absent"),
          {
            role: "system:serviceaccount:wardensec:wardensec",
            permission: "k8s:Connect",
          },
        ),
        cluster_region: region,
      });
      degrade(c, "PARTIAL", "K8S_PARTIAL");
      return false;
    }
    transport = connected.value;
  } else {
    const remoteEksArn = cell.remote_eks_arn;
    let reason: "ReadFailed" | "EksEndpointUnreachable" | "AccessDenied" = "ReadFailed";
    const remote = await scanRead("remote_eks_describe", async () => {
      const scope = { account: cell.account, region };
      const binding = ctx.clients.lite(scope);
      await binding.ready();
      const cluster = await eksClient(binding.options(region)).describeCluster(clusterName);
      if (!(await probeEksEndpoint(remoteEksArn, cluster, ctx.run.env, ctx.signal)).reachable) {
        reason = "EksEndpointUnreachable";
        throw new Error("The scanner could not reach the selected EKS endpoint.");
      }
      const provider = ctx.clients.client("sts", scope).config.credentials;
      const next = eksK8sTransport(remoteEksArn, cluster, provider, ctx.run.env);
      const proof = ctx.run.config.config.kubernetes.remote_eks_receipts?.find(({ arn }) => arn === remoteEksArn);
      if (
        !proof ||
        !cluster.certificateAuthority ||
        !cluster.endpoint ||
        !(await proveEksReader(next, proof, cluster.certificateAuthority, cluster.endpoint, ctx.signal))
      ) {
        reason = "AccessDenied";
        throw new Error("The reader’s live access differs from the approved cluster receipt.");
      }
      return next;
    });
    assertCollecting(c);
    if (remote.kind !== "ok") {
      a.receipts.push({
        collector: "k8s",
        account: cell.account,
        cluster: clusterName,
        cluster_region: region,
        status: "FAILED",
        reason,
        pages: 0,
        items: 0,
        bytes: 0,
        api_calls: 0,
        duration_ms: 0,
        next_token_exhausted: false,
        errors: [],
        controls: [],
        expected_actions_denied: [],
      });
      degrade(c, "PARTIAL", "K8S_PARTIAL");
      return false;
    }
    transport = remote.value;
  }
  // A wall that fires before the receipt lands cut the read short, whatever the receipt says.
  let inflightAtWall = ctx.signal.aborted;
  const onWall = (): void => {
    inflightAtWall = true;
    observe(ctx.capture, (cap) => cap.wall("collect_k8s", { inflight_at_wall: 1, unvisited: 0 }));
  };
  const startedAt = ctx.run.clock.now();
  ctx.signal.addEventListener("abort", onWall, { once: true });
  // The cell's own region, not the pod's: a cluster's evidence is keyed to the region that cluster lives in.
  const scope: K8sScope = {
    account: cell.account,
    region,
    cluster: clusterName,
  };
  const config = ctx.run.config;
  const resident = a.plan?.resident;
  if (resident && config.hosting !== "ecs" && !cell.remote_eks_arn)
    c.residentArn = `arn:${config.config.partition}:eks:${resident.region}:${resident.account}:cluster/${resident.name}`;
  const emit = (item: K8sItem): void => {
    if (c.collectorsClosed) return;
    const r = normaliseK8sItem(item, {
      run_id: ctx.run.run_id,
      account: scope.account,
      region: scope.region,
      cluster: scope.cluster,
      observed_at: item.observed_at,
      source: { api: item.api, page: item.page, response_sha256: item.response_sha256, request: item.request },
      keyed: c.keyed,
      handles: c.handles,
      assets: c.assets,
    });
    if (r.ok) c.evidence.push(r.record);
    else
      c.rejected.push({
        scope: scopeKeyOf("k8s", scope.account, scope.cluster),
        reason: r.reason,
        kind: item.kind,
        detail: r.detail,
      });
  };
  const result = await collectK8s({
    transport,
    policy: c.policy,
    scope,
    // Where the chart runs (load.ts holds it to the pod's): instance_id is the install id, not a namespace.
    self: { namespace: config.config.namespace },
    ...(cell.remote_eks_arn === undefined
      ? { edge_bindings: edgeBindingPins(config.config.console, config.config.namespace) }
      : {}),
    crd_groups: scanLimits(config).crd_groups,
    security_relevant_crd_groups: config.config.kubernetes.security_relevant_crd_groups,
    budget: { bytes: scanLimits(config).bytes_per_collector, wall_ms: Math.max(1000, ctx.deadline.remaining()) },
    now: () => new Date(ctx.run.clock.now()),
    emit,
    signal: ctx.signal,
  });
  ctx.signal.removeEventListener("abort", onWall);
  assertCollecting(c);
  a.receipts.push(cell.remote_eks_arn === undefined ? result.receipt : { ...result.receipt, cluster_region: region });
  observe(ctx.capture, (cap) => {
    cap.receipt(result.receipt, startedAt);
    cap.wall("collect_k8s", { inflight_at_wall: inflightAtWall ? 1 : 0, unvisited: 0 });
  });
  if (cell.remote_eks_arn === undefined) c.k8sSelf = result.self;
  const unreadable = (result.discovery?.unreadable ?? []).map((u) => crdGroupSignal(u, scope));
  c.signals.push(...unreadable);
  const clean = receiptClean(result.receipt);
  if (!clean) degrade(c, "PARTIAL", "K8S_PARTIAL");
  // As collect_aws: the stage grades its own late return; the runner writes BREACHED only when it never returned.
  if (ctx.deadline.breached) {
    degrade(c, "PARTIAL", inflightAtWall ? breachNote(ctx.budget.name) : overrunNote(ctx.budget.name));
  }
  ctx.log.info("collect.cluster.read", {
    status: result.receipt.status,
    items: result.items,
    duration_ms: result.duration_ms,
    // Every served group the ClusterRole does not cover, as the subject its signal carries: V-025 folds the INFO ones
    // into one finding per cluster that counts them and names only the first few.
    unreadable_groups: unreadable.map((s) => untrusted(s.subject ?? "")),
    // The first objects of each list whose record was refused, so the operator can tell which ones the run did not judge.
    dropped: result.stats
      .filter((s) => s.dropped > 0)
      .map((s) => ({ api: untrusted(s.api), count: s.dropped, objects: s.dropped_ids.map((id) => untrusted(id)) })),
  });
  return clean;
}

function dedupeEvidence(records: readonly EvidenceRecord[]): { records: EvidenceRecord[]; duplicates: number } {
  const seen = new Set<string>();
  const out: EvidenceRecord[] = [];
  let duplicates = 0;
  for (const r of records) {
    if (seen.has(r.eid)) {
      duplicates += 1;
      continue;
    }
    seen.add(r.eid);
    out.push(r);
  }
  return { records: out, duplicates };
}

// A record dropped by the field policy makes its receipt PARTIAL(FieldPolicy); the collector finished the receipt, so
// the effect is applied here.
function applyFieldPolicyRejections(
  receipts: readonly CollectorReceipt[],
  rejected: Composition["rejected"],
): CollectorReceipt[] {
  const hit = new Set(rejected.filter((r) => r.reason === "FieldPolicy").map((r) => r.scope));
  if (hit.size === 0) return [...receipts];
  return receipts.map((r) => {
    const key = scopeKeyOf(r.collector, r.account, r.cluster ?? r.region ?? "?");
    if (!hit.has(key) || r.status !== "OK") return r;
    return { ...r, status: "PARTIAL", reason: "FieldPolicy" };
  });
}

// the `canary` kind goes through the only serialiser each run and must come back rejected; a projector that forwards it
// is a serialisation defect the digest names.
function canaryProjectorHolds(ctx: StepContext, c: Composition, hubAccount: string): boolean {
  const record = canaryEvidence(c.canaries, hubAccount, ctx.run.run_id);
  try {
    projectT2({
      run_id: ctx.run.run_id,
      output_canary: c.canaries.output_directive,
      delta: { new: [], changed: [], reopened: [], resolved: [] },
      groups: [],
      persisting_related: [],
      evidence: [record],
      accounts: { [hubAccount]: c.handles.account(hubAccount) },
      detector_packs: ctx.run.config.policy.detectors.packs,
    });
  } catch (e) {
    return e instanceof ProjectionRejected;
  }
  return false;
}

export interface SchemaRejectionRow {
  kind: string;
  detail: string;
  count: number;
}

export const SCHEMA_ROWS_MAX = 20;
const KIND_MAX = 64;
const DETAIL_MAX = 160;

function byCountThenKey(a: SchemaRejectionRow, b: SchemaRejectionRow): number {
  if (a.count !== b.count) return b.count - a.count;
  const k = a.kind === b.kind ? 0 : a.kind < b.kind ? -1 : 1;
  return k !== 0 ? k : a.detail === b.detail ? 0 : a.detail < b.detail ? -1 : 1;
}

// Schema rejections by (kind, detail), never a value, most frequent first: a count alone leaves the next run guessing
// which shape failed.
export function schemaRejectionSummary(rejected: readonly Rejection[]): SchemaRejectionRow[] {
  const rows = new Map<string, SchemaRejectionRow>();
  for (const r of rejected) {
    if (r.reason !== "Schema") continue;
    const kind = (r.kind ?? "?").slice(0, KIND_MAX);
    const detail = (r.detail ?? "").slice(0, DETAIL_MAX);
    const key = `${kind}\n${detail}`;
    const row = rows.get(key);
    if (row === undefined) rows.set(key, { kind, detail, count: 1 });
    else row.count += 1;
  }
  return [...rows.values()].sort(byCountThenKey);
}

// A duplicate that survived the individual lookups leaves no unique normalized row to vouch for
// that name across scopes, even when each paginator ended cleanly.
function withholdDuplicateSyncRows(events: readonly EventRecord[], scopes: readonly EventScope[]): void {
  const byTid = new Map<string, string>();
  const conflicts = new Set<string>();
  for (const e of events) {
    const scope = `${e.account}|${e.region}|${e.event_name}`;
    const before = byTid.get(e.tid);
    if (before === undefined) byTid.set(e.tid, scope);
    else {
      conflicts.add(before);
      conflicts.add(scope);
    }
  }
  if (conflicts.size === 0) return;
  for (const scope of scopes)
    if (scope.normalized_names !== undefined)
      scope.normalized_names = scope.normalized_names.filter(
        (n) => !conflicts.has(`${scope.account}|${scope.region}|${n}`),
      );
}

export function normaliseStage(): Stage {
  return (ctx, a) => {
    const c = compositionOf(a);
    const plan = a.plan;
    if (plan === undefined) throw new Error("scope plan missing before normalization");
    closeCollection(c);
    const events = dedupeEvents(orderEvents(c.events));
    if (events.duplicates > 0) withholdDuplicateSyncRows(c.events, c.eventScopes);
    const evidence = dedupeEvidence(c.evidence);
    const names = nameFormPass(c, events.events);
    if (names.pass.partial) {
      c.signals.push({
        code: "NAMEFORM_BOUNDED",
        account: plan.hub_account,
        facts: nameFormFacts(names.pass),
      });
    }
    // Read across the whole deduplicated run.
    c.events = linkEvents(names.events);
    c.evidence = evidence.records;
    // Copies: what the later steps judge is not the array the collectors were handed.
    a.events = [...c.events];
    a.evidence = [...c.evidence];
    a.receipts = applyFieldPolicyRejections(a.receipts, c.rejected);
    if (!canaryProjectorHolds(ctx, c, plan.hub_account)) {
      c.canaryProjectorHit = true;
      c.signals.push({ code: "LLM_CANARY_HIT", account: plan.hub_account, subject: "projector" });
    }
    const counts: Record<Token, number> = {};
    for (const r of c.rejected) counts[r.reason] = (counts[r.reason] ?? 0) + 1;
    ctx.log.info("normalise.totals", {
      evidence: c.evidence.length,
      events: c.events.length,
      duplicate_events: events.duplicates,
      ambiguous_event_ids: events.ambiguous,
      duplicate_evidence: evidence.duplicates,
      // A rejection reason is a token the normaliser chose or a resource token from the estate: written as its hash.
      rejected: Object.entries(counts).map(([reason, n]) => ({ reason: untrusted(reason), n })),
      side_table: c.handles.size,
    });
    const schema = schemaRejectionSummary(c.rejected);
    if (schema.length > 0) {
      ctx.log.warn("normalise.schema.rejected", {
        // The kind is a closed evidence kind; the detail is a field path and a message, and a path through a record
        // keyed by estate names carries those names, so it is written as its hash.
        schema: schema.slice(0, SCHEMA_ROWS_MAX).map((r) => ({
          kind: closedMember(EvidenceKind.options, r.kind),
          detail: untrusted(r.detail),
          count: r.count,
        })),
        omitted: Math.max(0, schema.length - SCHEMA_ROWS_MAX),
      });
    }
    if (c.rejected.length > 0 || events.ambiguous > 0) {
      degrade(c, "DEGRADED", "NORMALISE_REJECTED");
      return Promise.resolve({ state: "DEGRADED", note: "NORMALISE_REJECTED", ops: [names.pass.ops] });
    }
    return Promise.resolve({ ops: [names.pass.ops] });
  };
}

export function eventWindowOf(
  c: Composition,
  now: IsoDateTime,
): { from: IsoDateTime; to: IsoDateTime; reached: Record<string, IsoDateTime> } {
  let from: IsoDateTime | null = null;
  let to: IsoDateTime | null = null;
  const reached: Record<string, IsoDateTime> = {};
  for (const s of c.eventScopes) {
    if (from === null || s.from < from) from = s.from;
    if (to === null || s.to > to) to = s.to;
    if (s.reached_from !== undefined) reached[`${s.account}/${s.region}`] = s.reached_from;
  }
  return { from: from ?? now, to: to ?? now, reached };
}
