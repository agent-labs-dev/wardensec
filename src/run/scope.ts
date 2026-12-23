import { ListRegionsCommand } from "@aws-sdk/client-account";
import { DescribeClusterCommand, ListClustersCommand } from "@aws-sdk/client-eks";
import { DescribeOrganizationCommand, ListAccountsCommand } from "@aws-sdk/client-organizations";
import type { z } from "zod";
import { POLICY_DEFAULTS } from "../authority/kernel/policykeys.js";
import { type ClientFactory, classifyError } from "../aws/clients.js";
import type { CredentialBroker, HubSession, SpokeFailure } from "../aws/identity.js";
import { Semaphore } from "../aws/ratelimit.js";
import type { ClusterEntry, OrgMode, WardenConfig } from "../model/config.js";
import { flowLogSources } from "../model/config.js";
import type { ControlResult } from "../model/control.js";
import { ConfigInvalidError } from "../model/errors.js";
import type { ClusterObservation, ClusterRef, OrganizationObservation, OrgModeResolved } from "../model/manifest.js";
import { type OrgAccountState, orgAccountState } from "../model/org-account.js";
import {
  type AccountId,
  ClusterName,
  GLOBAL_REGION,
  type IamAction,
  Region,
  type RegionOrGlobal,
  type RunId,
  sha256Hex,
  type Token,
} from "../model/primitives.js";
import { profileReads } from "../model/profile.js";
import {
  type CollectorId,
  type CollectorReceipt,
  type DeclaredGap,
  PHASE1_COLLECTORS,
  type ReceiptError,
  type ReceiptReason,
} from "../model/receipt.js";
import type { ObsLog } from "../obs/log.js";
import { scanReadPass, scanReadTrust } from "./scan-read.js";
import { accountWatched, clusterWatched, regionWatched, type ScopeNarrowing, WATCH_ALL } from "./scope-policy.js";

// The release's default for `budget.region_concurrency` (kernel/data/defaults.json), for a planner given no limits.
const DEFAULT_REGION_CONCURRENCY = POLICY_DEFAULTS["budget.region_concurrency"] as number;

// Coverage planner (1b): the account × region × cluster × collector matrix, resolved from
// DescribeOrganization/ListAccounts, ListRegions per account (static list + PROVISIONAL when denied) and ListClusters
// per region.

// The regions enabled by default in the `aws` partition; asserts ListRegions >= 17.
export const STATIC_REGIONS: readonly Region[] = [
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-southeast-1",
  "ap-southeast-2",
  "ca-central-1",
  "eu-central-1",
  "eu-north-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "sa-east-1",
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
];
export const C7_MIN_REGIONS = 17;

export type OrgModeConfigured = z.infer<typeof OrgMode>;

export type CoverageIssueCode =
  | "COVERAGE_GAP"
  | "EXPECTED_PERMISSION_MISSING"
  | "ORG_DELEGATION_MISSING"
  | "PROVISIONAL"
  | "IDENTITY_MODE_IRSA"
  | "RESIDENT_CLUSTER_UNRESOLVED"
  | "ACCOUNT_SUSPENDED"
  | "ACCOUNT_INACTIVE"
  | "ACCOUNT_NOT_IN_ORG";

// Consumed by V-025; the renderer turns account ids into handles.
export interface CoverageIssue {
  code: CoverageIssueCode;
  account?: AccountId;
  region?: RegionOrGlobal;
  accounts?: AccountId[];
  actions?: IamAction[];
  detail?: Token;
}

export interface OrgAccount {
  id: AccountId;
  status: OrgAccountState;
}

export interface OrgResolution {
  configured: OrgModeConfigured;
  mode: OrgModeResolved;
  org_id: string | null;
  management_account: AccountId | null;
  // ListAccounts result when the hub holds delegation; null otherwise.
  accounts: OrgAccount[] | null;
  partial_accounts?: OrgAccount[];
  api_calls: number;
  errors: ReceiptError[];
  issues: CoverageIssue[];
}

export interface RegionResolution {
  account: AccountId;
  regions: Region[];
  // Enabled regions the config's `regions` list excludes: SKIPPED(ByPolicy), never silent.
  skipped: Region[];
  // Enabled, wanted regions the egress proxy does not admit (network.egress_regions): a COVERAGE_GAP each, not read.
  closed: Region[];
  source: "ListRegions" | "static";
  // How the ListRegions read went (known places).
  status: KnownPlaceStatus;
  provisional: boolean;
  control: ControlResult;
  expected_actions_denied: IamAction[];
  api_calls: number;
  errors: ReceiptError[];
  issues: CoverageIssue[];
}

export interface ClusterListing {
  account: AccountId;
  region: Region;
  clusters: ClusterName[];
  denied: boolean;
  api_calls: number;
  errors: ReceiptError[];
  // Why the listing did not finish, classified, when it did not.
  reason?: ReceiptReason;
  // The credential broker had no scope for this account × region: no call was attempted, so `errors` is empty and
  // `denied` is false, and without this flag an empty listing was indistinguishable from an empty region.
  unscoped?: boolean;
}

export interface ResidentHint {
  cluster_arn?: string;
  issuer?: string;
  name?: string;
}

export interface AccountPlan {
  account: AccountId;
  alias?: string;
  session: "hub" | "spoke";
  status: "OK" | "FAILED";
  reason?: SpokeFailure["reason"];
  error_code?: Token;
  in_org: boolean;
  regions: Region[];
  provisional: boolean;
}

// `source`: one cell per configured flow-log source (config flowlogs.regions × buckets), in the bucket's region, on the
// hub session — never per used region, since a bucket is where the estate put it.
export type CollectorPlacement = "global" | "regional" | "home" | "org" | "cluster" | "source";

// Where each phase-1 collector runs (catalog). `s3` is the M1 slice: home-region endpoint only.
export const COLLECTOR_PLACEMENT: Readonly<Record<CollectorId, CollectorPlacement | null>> = {
  iam: "global",
  orgs: "org",
  "cloudtrail-posture": "regional",
  "cloudtrail-events": "regional",
  kms: "regional",
  s3: "home",
  ec2: "regional",
  rds: "regional",
  eks: "regional",
  guardduty: "regional",
  k8s: "cluster",
  selfcheck: null,
  elb: "regional",
  apigateway: "regional",
  lambda: "regional",
  // lambda, sqs, sns, ecr, backup and secretsmanager are the resource-policy collector's services, one cell each (the
  // collector runs with only that cell's service bound); config is the recorder read.
  ecr: "regional",
  secretsmanager: "regional",
  ssm: "regional",
  sns: "regional",
  sqs: "regional",
  cognito: "regional",
  accessanalyzer: "regional",
  config: "regional",
  // CodeBuild projects and source credentials: per region like config; not planned until the run has a client.
  "cicd-identity": "regional",
  // CloudHSM clusters: per region; not planned until the run has a client.
  cloudhsm: "regional",
  // Identity Center and Roles Anywhere: per region (the instance lives in one home region); not planned until the run
  // has a client.
  "identity-center": "regional",
  // SSM parameter metadata: per region; not planned until the run has an SSM parameters client.
  "ssm-parameters": "regional",
  // The account's security contact: the Account API has one endpoint, so one read per account.
  "account-contacts": "global",
  securityhub: "regional",
  wafv2: "regional",
  route53: "global",
  cloudfront: "global",
  events: "regional",
  logs: "regional",
  "eks-audit": "cluster",
  flowlogs: "source",
  // The trail-stream reader reads one hub log group for the whole organisation; it is planned by the event source's own
  // cell when the run reads the stream, never per account-region.
  "trail-stream": null,
  backup: "regional",
  // the vulnerability scanner plans and runs it with the other scanner sources, not the phase-1 collector grid.
  inspector2: null,
  // The vulnerability scanner's inventory sources are planned by the scanner's own daily sweep not by the evidence
  // run's per-region cells; the run does not place them. The data services are, per region on the full run, since
  // their engines and pending updates are platform facts like RDS's.
  beanstalk: null,
  dataservices: "regional",
  // The AI and agent surface is a per-region read like config; like the other P2 collectors it is not in the phase-1
  // run set until the run dispatches it.
  "ai-surface": "regional",
};

export interface ScopeCell {
  collector: CollectorId;
  account: AccountId;
  // Every cluster cell carries its cluster's own region, not the home region.
  region?: RegionOrGlobal;
  cluster?: ClusterName;
  session: "hub" | "spoke";
  // How a `k8s` cell is to be read: in process against this pod's own API server, or from a verified bundle a collector
  // wrote (U15). Absent means in_process.
  via?: "in_process" | "bundle";
  remote_eks_arn?: string;
}

// Known places (OBSERVABILITY-FIT 1.4): what the account says it has, as receipted evidence, so an absence over "the
// account" means every enabled region and a region the scan does not cover is named.
export type KnownPlaceStatus = "OK" | "DENIED" | "FAILED" | "UNSCOPED";

export interface KnownRegions {
  account: AccountId;
  api: "account:ListRegions";
  status: KnownPlaceStatus;
  // The account's enabled regions as ListRegions answered, or the static list it stood in for.
  enabled: Region[];
  // Enabled regions the scan reads, and the ones it does not (the config narrowed them), by name.
  covered: Region[];
  not_covered: Region[];
}

export interface KnownClusters {
  account: AccountId;
  region: Region;
  api: "eks:ListClusters";
  status: KnownPlaceStatus;
  clusters: number;
}

export interface KnownPlaces {
  regions: KnownRegions[];
  clusters: KnownClusters[];
}

export interface ScopePlan {
  run_id: RunId;
  hub_account: AccountId;
  home_region: Region;
  org: OrgResolution;
  accounts: AccountPlan[];
  regions_by_account: Record<AccountId, Region[]>;
  // Every cluster discovery returned, each carrying its register mode.
  clusters: ClusterRef[];
  // The one cluster this pod runs in. Stays singular forever: the self-view and the CA suppression need to know
  // which cluster is ours.
  resident: ClusterRef | null;
  // The clusters in coverage that are not the home cluster, in discovery order.
  watched: ClusterRef[];
  cells: ScopeCell[];
  // Receipts for cells the run will not visit: FAILED(AccessDenied) per collector of a denied spoke,
  // SKIPPED(ByPolicy|NoOrganization|NoInClusterReader).
  receipts: CollectorReceipt[];
  controls: ControlResult[];
  issues: CoverageIssue[];
  provisional: boolean;
  api_calls: number;
  used_regions: "auto" | Region[];
  known_places: KnownPlaces;
  narrowing?: ScopeNarrowing;
  /** Traffic partitions in the installed flow-log bucket. Athena itself runs in the bucket's Region. */
  flow_log_regions?: Region[];
}

function receiptError(api: ReceiptError["api"], code: Token): ReceiptError {
  return { api, code, count: 1 };
}

function configuredOrMember(configured: OrgModeConfigured): OrgModeResolved {
  return configured === "auto" || configured === "none" ? "member" : configured;
}

function isNotInUse(code: string): boolean {
  return code === "AWSOrganizationsNotInUseException";
}

const DELEGATION_TEMPLATE = "infra/org/wardensec-org-delegation.json";

// org.mode from DescribeOrganization: none -> SKIPPED(NoOrganization); the hub as management account -> management;
// ListAccounts readable -> delegated; else member + ORG_DELEGATION_MISSING naming the template.
export async function resolveOrg(
  clients: ClientFactory,
  hub: HubSession,
  configured: OrgModeConfigured,
  signal?: AbortSignal,
): Promise<OrgResolution> {
  const out: OrgResolution = {
    configured,
    mode: "none",
    org_id: null,
    management_account: null,
    accounts: null,
    api_calls: 0,
    errors: [],
    issues: [],
  };
  const orgs = clients.client("organizations", { account: hub.account, region: GLOBAL_REGION });
  out.api_calls += 1;
  try {
    const described = await scanReadPass("scope_discovery", () =>
      orgs.send(new DescribeOrganizationCommand({}), { abortSignal: signal }),
    );
    const org = described.Organization;
    const management = org?.MasterAccountId;
    if (!org?.Id || management === undefined || !/^[0-9]{12}$/.test(management)) {
      throw Object.assign(new Error("Incomplete DescribeOrganization response"), { name: "InvalidOrganization" });
    }
    out.org_id = org.Id;
    out.management_account = management;
  } catch (e) {
    const c = classifyError(e);
    if (isNotInUse(c.code)) {
      if (configured !== "auto" && configured !== "none")
        out.issues.push({ code: "COVERAGE_GAP", detail: "org_not_in_use" });
      return out;
    }
    out.errors.push(receiptError("organizations:DescribeOrganization", c.code));
    out.issues.push({
      code: "EXPECTED_PERMISSION_MISSING",
      account: hub.account,
      region: "global",
      actions: ["organizations:DescribeOrganization"],
    });
    out.mode = configuredOrMember(configured);
    if (configured !== "none" && out.mode === "member")
      out.issues.push({ code: "ORG_DELEGATION_MISSING", detail: DELEGATION_TEMPLATE });
    return out;
  }

  out.mode = out.management_account === hub.account ? "management" : "delegated";
  const accounts: OrgAccount[] = [];
  let next: string | undefined;
  try {
    do {
      out.api_calls += 1;
      const page = await scanReadPass("scope_discovery", () =>
        orgs.send(new ListAccountsCommand({ NextToken: next, MaxResults: 20 }), {
          abortSignal: signal,
        }),
      );
      for (const a of page.Accounts ?? []) {
        if (a.Id === undefined || !/^[0-9]{12}$/.test(a.Id)) continue;
        accounts.push({ id: a.Id, status: orgAccountState(a) });
      }
      next = page.NextToken;
    } while (next !== undefined);
    if (!accounts.some((a) => a.id === hub.account)) {
      throw Object.assign(new Error("ListAccounts did not include the caller account"), {
        name: "IncompleteAccountDirectory",
      });
    }
    out.accounts = accounts.sort((x, y) => x.id.localeCompare(y.id));
  } catch (e) {
    const c = classifyError(e);
    out.partial_accounts = accounts;
    out.errors.push(receiptError("organizations:ListAccounts", c.code));
    if (out.mode === "delegated") {
      out.mode = "member";
      if (configured !== "none") out.issues.push({ code: "ORG_DELEGATION_MISSING", detail: DELEGATION_TEMPLATE });
    } else {
      out.issues.push({
        code: "EXPECTED_PERMISSION_MISSING",
        account: hub.account,
        region: "global",
        actions: ["organizations:ListAccounts"],
      });
    }
  }
  return out;
}

export function orgEventMembership(org: OrgResolution, hub: AccountId) {
  const members = new Set((org.accounts ?? org.partial_accounts ?? []).map((a) => a.id));
  if (org.management_account !== null) members.add(org.management_account);
  if (org.org_id !== null) members.add(hub);
  return {
    orgAccounts: members,
    orgDirectoryComplete: org.accounts !== null || (org.mode === "none" && org.api_calls > 0),
  };
}

// Where the hub sits in AWS Organizations, as this run read it: "none" only when AWS answered that there is no
// organization; a read that failed is "unobserved", never "none".
export function organizationObservation({
  org,
  hub_account: hub,
}: Pick<ScopePlan, "org" | "hub_account">): OrganizationObservation {
  const absent = org.mode === "none" && org.api_calls > 0;
  return {
    role:
      org.management_account === hub
        ? "management"
        : org.management_account !== null
          ? "member"
          : absent
            ? "none"
            : "unobserved",
    directory:
      org.accounts !== null
        ? "complete"
        : org.management_account !== null
          ? "limited"
          : absent
            ? "not_applicable"
            : "unobserved",
  };
}

export interface AccountSet {
  accounts: { id: AccountId; alias?: string; in_org: boolean }[];
  issues: CoverageIssue[];
}

// Configured vs organisation set: an org account missing from the configured list is COVERAGE_GAP; a configured account
// outside the org is ACCOUNT_NOT_IN_ORG; suspended accounts are excluded and named.
export function resolveAccounts(config: WardenConfig, org: OrgResolution, hubAccount: AccountId): AccountSet {
  const issues: CoverageIssue[] = [];
  const orgActive = org.accounts?.filter((a) => a.status === "ACTIVE").map((a) => a.id) ?? null;
  const inactive = new Set<AccountId>();
  const suspended: AccountId[] = [];
  for (const { id, status } of org.accounts ?? org.partial_accounts ?? []) {
    if (status === "ACTIVE") continue;
    if (status === "UNKNOWN") {
      // The directory cannot select this member automatically. Keep an explicitly requested read possible.
      issues.push({ code: "COVERAGE_GAP", account: id, detail: "org_account_state_unknown" });
      continue;
    }
    inactive.add(id);
    if (status === "SUSPENDED") suspended.push(id);
    else issues.push({ code: "ACCOUNT_INACTIVE", accounts: [id], detail: status });
  }
  if (suspended.length > 0) issues.push({ code: "ACCOUNT_SUSPENDED", accounts: suspended });

  const { orgAccounts } = orgEventMembership(org, hubAccount);

  const ordered: { id: AccountId; alias?: string; in_org: boolean }[] = [];
  const seen = new Set<AccountId>();
  const push = (id: AccountId, alias?: string): void => {
    if (seen.has(id) || inactive.has(id)) return;
    seen.add(id);
    const entry: { id: AccountId; alias?: string; in_org: boolean } = { id, in_org: orgAccounts.has(id) };
    if (alias !== undefined) entry.alias = alias;
    ordered.push(entry);
  };

  push(hubAccount);
  if (config.accounts === "auto") {
    if (config.org.mode !== "none") for (const id of orgActive ?? []) push(id);
  } else {
    for (const a of config.accounts) push(a.id, a.alias);
    if (config.org.mode !== "none" && orgActive !== null) {
      const gap = orgActive.filter((id) => !seen.has(id));
      if (gap.length > 0) issues.push({ code: "COVERAGE_GAP", accounts: gap, detail: "org_accounts_not_configured" });
      const outside = ordered.filter((a) => !a.in_org).map((a) => a.id);
      if (outside.length > 0) issues.push({ code: "ACCOUNT_NOT_IN_ORG", accounts: outside });
    }
  }
  return { accounts: ordered, issues };
}

function c7(account: AccountId, observed: number | null): ControlResult {
  return {
    control_id: "C7",
    scope: { account },
    status: observed === null ? "NA" : observed >= C7_MIN_REGIONS ? "PASS" : "FAIL",
    observed: observed === null ? "ListRegions denied" : observed,
    expected: `>=${C7_MIN_REGIONS}`,
  };
}

// account:ListRegions (ENABLED + ENABLED_BY_DEFAULT) drained; denied -> the static list, coverage PROVISIONAL and
// EXPECTED_PERMISSION_MISSING (the spoke policy's `Regions` statement is missing).
export async function resolveRegions(
  clients: ClientFactory,
  broker: CredentialBroker,
  account: AccountId,
  config: WardenConfig,
  signal?: AbortSignal,
  narrow: ScopeNarrowing = WATCH_ALL,
  home?: Region,
): Promise<RegionResolution> {
  const scope = broker.scope(account, GLOBAL_REGION);
  const out: RegionResolution = {
    account,
    regions: [],
    skipped: [],
    closed: [],
    source: "static",
    status: "UNSCOPED",
    provisional: true,
    control: c7(account, null),
    expected_actions_denied: [],
    api_calls: 0,
    errors: [],
    issues: [],
  };
  const fallback = new Set(STATIC_REGIONS);
  if (home !== undefined) fallback.add(home);
  if (config.regions !== "all") for (const region of config.regions) fallback.add(region);
  let enabled: Region[] = [...fallback];
  if (scope !== null) {
    const client = clients.client("account", scope);
    const found: Region[] = [];
    let next: string | undefined;
    try {
      do {
        out.api_calls += 1;
        const page = await scanReadPass("scope_discovery", () =>
          client.send(
            new ListRegionsCommand({
              RegionOptStatusContains: ["ENABLED", "ENABLED_BY_DEFAULT"],
              MaxResults: 50,
              NextToken: next,
            }),
            { abortSignal: signal },
          ),
        );
        for (const r of page.Regions ?? []) {
          const parsed = Region.safeParse(r.RegionName);
          if (parsed.success) found.push(parsed.data);
        }
        next = page.NextToken;
      } while (next !== undefined);
      enabled = [...new Set(found)].sort();
      out.source = "ListRegions";
      out.status = "OK";
      out.control = c7(account, enabled.length);
      out.provisional = out.control.status !== "PASS";
    } catch (e) {
      const c = classifyError(e);
      out.errors.push(receiptError("account:ListRegions", c.code));
      out.status = c.reason === "AccessDenied" ? "DENIED" : "FAILED";
      if (c.reason === "AccessDenied") {
        out.expected_actions_denied.push("account:ListRegions");
        out.issues.push({
          code: "EXPECTED_PERMISSION_MISSING",
          account,
          region: "global",
          actions: ["account:ListRegions"],
        });
      }
    }
  }
  if (out.provisional) out.issues.push({ code: "PROVISIONAL", account, detail: out.source });

  if (!enabled.includes(GLOBAL_REGION)) enabled.push(GLOBAL_REGION);
  // The configured list and the signed scope both only narrow: a region either leaves out is SKIPPED(ByPolicy).
  const allowed = (r: Region): boolean =>
    (config.regions === "all" || config.regions.includes(r)) && (r === home || regionWatched(narrow, r));
  // A region whose hosts the egress proxy refuses would answer every read with a refusal: one gap instead.
  const open = config.network.egress_regions;
  const reachable = (r: Region): boolean => open === undefined || open.includes(r);
  out.regions = enabled.filter((r) => allowed(r) && reachable(r)).sort();
  out.skipped = enabled.filter((r) => !allowed(r)).sort();
  out.closed = enabled.filter((r) => allowed(r) && !reachable(r)).sort();
  for (const region of out.closed)
    out.issues.push({ code: "COVERAGE_GAP", account, region, detail: "egress_not_open" });
  return out;
}

export async function listClusters(
  clients: ClientFactory,
  broker: CredentialBroker,
  account: AccountId,
  region: Region,
  signal?: AbortSignal,
): Promise<ClusterListing> {
  const out: ClusterListing = { account, region, clusters: [], denied: false, api_calls: 0, errors: [] };
  const scope = broker.scope(account, region);
  if (scope === null) {
    // No credential for this account × region. Nothing was listed, so nothing about this region's clusters is known —
    // and the planner must not read that as "no clusters here".
    out.unscoped = true;
    out.reason = "AccessDenied";
    return out;
  }
  const eks = clients.client("eks", scope);
  let next: string | undefined;
  try {
    do {
      out.api_calls += 1;
      const page = await scanReadPass("scope_discovery", () =>
        eks.send(new ListClustersCommand({ maxResults: 100, nextToken: next }), {
          abortSignal: signal,
        }),
      );
      for (const name of page.clusters ?? []) {
        const parsed = ClusterName.safeParse(name);
        if (parsed.success) out.clusters.push(parsed.data);
      }
      next = page.nextToken;
    } while (next !== undefined);
    out.clusters.sort();
  } catch (e) {
    const c = classifyError(e);
    out.errors.push(receiptError("eks:ListClusters", c.code));
    out.denied = c.reason === "AccessDenied";
    out.reason = c.reason ?? "ReadFailed";
  }
  return out;
}

export function clusterArn(partition: string, ref: Pick<ClusterRef, "account" | "region" | "name">): string {
  return `arn:${partition}:eks:${ref.region}:${ref.account}:cluster/${ref.name}`;
}

// The resident cluster is the hub-account cluster the pod runs in: matched by ARN when the deployment names it, else by
// the projected SA token's issuer against DescribeCluster's OIDC issuer, else by name.
export async function resolveResident(
  clients: ClientFactory,
  broker: CredentialBroker,
  hub: HubSession,
  candidates: readonly ClusterRef[],
  hint: ResidentHint,
  signal?: AbortSignal,
): Promise<{ resident: ClusterRef | null; api_calls: number; errors: ReceiptError[] }> {
  const hubClusters = candidates.filter((c) => c.account === hub.account);
  let api_calls = 0;
  const errors: ReceiptError[] = [];
  if (hint.cluster_arn !== undefined) {
    const byArn = hubClusters.find((c) => clusterArn(hub.partition, c) === hint.cluster_arn) ?? null;
    return { resident: byArn, api_calls, errors };
  }
  if (hint.issuer !== undefined) {
    const issuer = hint.issuer.replace(/\/$/, "");
    for (const c of hubClusters) {
      const scope = broker.scope(c.account, c.region);
      if (scope === null) continue;
      api_calls += 1;
      try {
        const d = await scanReadPass("scope_discovery", () =>
          clients.client("eks", scope).send(new DescribeClusterCommand({ name: c.name }), { abortSignal: signal }),
        );
        if ((d.cluster?.identity?.oidc?.issuer ?? "").replace(/\/$/, "") === issuer)
          return { resident: c, api_calls, errors };
      } catch (e) {
        errors.push(receiptError("eks:DescribeCluster", classifyError(e).code));
      }
    }
    return { resident: null, api_calls, errors };
  }
  if (hint.name !== undefined) {
    const byName = hubClusters.filter((c) => c.name === hint.name);
    return { resident: byName.length === 1 ? (byName[0] ?? null) : null, api_calls, errors };
  }
  return { resident: null, api_calls, errors };
}

// A receipt's scope is exactly one of region or cluster (model/receipt.ts), so a cluster cell files under its cluster
// and the cell's region is carried by the cell alone.
function skippedReceipt(
  cell: Omit<ScopeCell, "session">,
  reason: "ByPolicy" | "ByProfile" | "NoOrganization" | "NoInClusterReader" | "ClustersNotEnumerated",
  declared?: readonly DeclaredGap[],
): CollectorReceipt {
  return {
    collector: cell.collector,
    account: cell.account,
    ...(cell.cluster !== undefined
      ? { cluster: cell.cluster }
      : cell.region !== undefined
        ? { region: cell.region }
        : {}),
    status: "SKIPPED",
    reason,
    pages: 0,
    next_token_exhausted: false,
    items: 0,
    bytes: 0,
    api_calls: 0,
    duration_ms: 0,
    errors: [],
    ...(declared !== undefined && declared.length > 0 ? { declared: [...declared] } : {}),
    controls: [],
    expected_actions_denied: [],
  };
}

// A cluster listing that did not finish, as a receipt.
function failedListingReceipt(l: ClusterListing): CollectorReceipt {
  return {
    collector: "eks",
    account: l.account,
    region: l.region,
    status: "FAILED",
    reason: l.reason ?? "ReadFailed",
    pages: 0,
    next_token_exhausted: false,
    items: 0,
    bytes: 0,
    api_calls: l.api_calls,
    duration_ms: 0,
    errors: [...l.errors],
    controls: [],
    expected_actions_denied: l.denied ? ["eks:ListClusters"] : [],
  };
}

// Discovered clusters sharing an (account, name) across two regions: one receipt scope for two clusters.
function collidingClusters(clusters: readonly ClusterRef[]): ClusterRef[] {
  const seen = new Map<string, ClusterRef[]>();
  for (const c of clusters) {
    const key = `${c.account}/${c.name}`;
    seen.set(key, [...(seen.get(key) ?? []), c]);
  }
  return [...seen.values()].flatMap((group) => (group.length > 1 && group[0] !== undefined ? [group[0]] : []));
}

function failedAccountReceipt(collector: CollectorId, failure: SpokeFailure): CollectorReceipt {
  return {
    collector,
    account: failure.account,
    region: "global",
    status: "FAILED",
    reason: failure.reason,
    pages: 0,
    next_token_exhausted: false,
    items: 0,
    bytes: 0,
    api_calls: 0,
    duration_ms: 0,
    errors: [receiptError("sts:AssumeRole", failure.error_code)],
    controls: [],
    expected_actions_denied: ["sts:AssumeRole"],
  };
}

// The account × region collectors.
const AWS_COLLECTORS = PHASE1_COLLECTORS.filter((c) => COLLECTOR_PLACEMENT[c] !== "cluster");
// What a spoke account is read with: every AWS collector but the source-placed ones, which run on the hub alone.
const SPOKE_COLLECTORS = AWS_COLLECTORS.filter((c) => COLLECTOR_PLACEMENT[c] !== "source");

// The register's mode for a discovered cluster: its entry's, or `aws` — the default that makes a cluster nobody wrote
// down watched rather than invisible.
export function modeOf(
  register: readonly ClusterEntry[],
  c: Pick<ClusterRef, "account" | "region" | "name" | "resident">,
): ClusterObservation {
  if (c.resident) return "resident";
  const entry = register.find((e) => e.account === c.account && e.region === c.region && e.name === c.name);
  return entry?.mode === undefined || entry.mode === "resident" ? "aws" : entry.mode;
}

// The excluded set as a declared gap, so the existing members_hash machinery watches it: growth, or a swap at a
// constant count, is COVERAGE_SCOPE_GREW. An exclusion costs no finding on the day it is written down — which is
// exactly why the set has to be diffed.
export function excludedGap(excluded: readonly ClusterRef[]): DeclaredGap | null {
  if (excluded.length === 0) return null;
  const members = excluded.map((c) => `${c.account}/${c.region}/${c.name}`).sort();
  return {
    code: "ExcludedByRegister",
    subject: "excluded_clusters",
    counted: members.length,
    total: members.length,
    members_hash: sha256Hex(members.join("\n")),
  };
}

// The estate's own row for the excluded set: one `k8s` receipt at the hub account's global scope, carrying the declared
// gap. `SKIPPED(ByPolicy)` and therefore expected — a declaration in a file under review costs no finding — but its
// scope never moves, which is what makes the set diffable.
export function estateExcludedReceipt(hubAccount: AccountId, gap: DeclaredGap): CollectorReceipt {
  return {
    collector: "k8s",
    account: hubAccount,
    // The literal estate scope, not GLOBAL_REGION (which is us-east-1, a real region with real receipts and a row in
    // every region ratio).
    region: "global",
    status: "SKIPPED",
    reason: "ByPolicy",
    pages: 0,
    next_token_exhausted: false,
    items: 0,
    bytes: 0,
    api_calls: 0,
    duration_ms: 0,
    errors: [],
    declared: [gap],
    controls: [],
    expected_actions_denied: [],
  };
}

// Exit 65, raised here rather than at config load because both facts need discovery to have answered: a `resident`
// entry that names a cluster this pod does not run in, and an entry in an account the run does not read.
function assertRegister(register: readonly ClusterEntry[], resident: ClusterRef | null, accounts: AccountId[]): void {
  const issues: { path: string; message: string }[] = [];
  for (const [i, e] of register.entries()) {
    if (e.mode === "resident" && (resident === null || e.account !== resident.account || e.name !== resident.name)) {
      issues.push({
        path: `kubernetes.clusters.${i}`,
        message: `mode: resident names ${e.account}/${e.name}; this pod runs in ${
          resident === null ? "a cluster that could not be resolved" : `${resident.account}/${resident.name}`
        }`,
      });
    }
    if (!accounts.includes(e.account)) {
      issues.push({
        path: `kubernetes.clusters.${i}.account`,
        message: `${e.account} is not in the resolved account set: a cluster there is never discovered`,
      });
    }
  }
  if (issues.length > 0) throw new ConfigInvalidError("CONFIG_INVALID", "config.yaml", issues);
}

export interface PlanInput {
  run_id: RunId;
  config: WardenConfig;
  // The signed watch scope, read at use from the fold (run/scope-policy.ts). Absent: everything planning finds.
  scope?: ScopeNarrowing;
  flowlogs?: Parameters<typeof flowLogSources>[1];
  // The regions one account reads side by side: the run's rate limits, which hold the signed budget. Absent: the
  // release's default.
  region_concurrency?: number;
  hub: HubSession;
  broker: CredentialBroker;
  clients: ClientFactory;
  resident: ResidentHint;
  log: ObsLog;
  signal?: AbortSignal;
  // A log run a tick's trigger started: its events cells alone are dialled (model/profile.ts LANE_TRIGGERED_COLLECTORS).
  lane_sourced?: boolean;
  own_network?: boolean;
}

export async function planScope(input: PlanInput): Promise<ScopePlan> {
  const { config, hub, broker, clients, signal } = input;
  const log = input.log.child({ module: "run.scope" });
  const issues: CoverageIssue[] = [];
  const receipts: CollectorReceipt[] = [];
  const controls: ControlResult[] = [];
  const cells: ScopeCell[] = [];
  const regionsByAccount: Record<AccountId, Region[]> = {};
  let apiCalls = 0;

  if (hub.identity_mode === "irsa" || config.identity.mode === "irsa") {
    issues.push({ code: "IDENTITY_MODE_IRSA", account: hub.account, detail: hub.identity_mode });
  }

  const awsEnabled = config.aws.enabled;
  const org: OrgResolution = awsEnabled
    ? await resolveOrg(clients, hub, config.org.mode, signal)
    : {
        configured: config.org.mode,
        mode: "none",
        org_id: null,
        management_account: null,
        accounts: null,
        api_calls: 0,
        errors: [],
        issues: [],
      };
  apiCalls += org.api_calls;
  issues.push(...org.issues);

  const accountSet = awsEnabled
    ? resolveAccounts(config, org, hub.account)
    : { accounts: [{ id: hub.account, in_org: org.mode !== "none" }], issues: [] };
  issues.push(...accountSet.issues);
  // an account the signed scope leaves out is not read and no role is assumed into it; its spoke collectors are
  // SKIPPED(ByPolicy), so it stays counted. Never the hub.
  const narrow = input.scope ?? WATCH_ALL;
  const leftOut = accountSet.accounts.filter((a) => !accountWatched(narrow, a.id, hub.account));
  for (const a of leftOut) {
    for (const collector of SPOKE_COLLECTORS) {
      receipts.push(skippedReceipt({ collector, account: a.id, region: "global" }, "ByPolicy"));
    }
  }
  if (leftOut.length > 0) {
    accountSet.accounts = accountSet.accounts.filter((a) => accountWatched(narrow, a.id, hub.account));
  }

  if (awsEnabled) await scanReadTrust("hub_session", () => broker.hub());
  const spokeIds = accountSet.accounts.map((a) => a.id).filter((id) => id !== hub.account);
  const spokeResults =
    spokeIds.length > 0 ? await scanReadPass("scope_discovery", () => broker.spokes(spokeIds, signal)) : new Map();

  const plans: AccountPlan[] = [];
  for (const a of accountSet.accounts) {
    const isHub = a.id === hub.account;
    const spoke = isHub ? undefined : spokeResults.get(a.id);
    const plan: AccountPlan = {
      account: a.id,
      session: isHub ? "hub" : "spoke",
      status: isHub || spoke?.status === "OK" ? "OK" : "FAILED",
      in_org: a.in_org,
      regions: [],
      provisional: false,
    };
    if (a.alias !== undefined) plan.alias = a.alias;
    if (spoke !== undefined && spoke.status === "FAILED") {
      plan.reason = spoke.reason;
      plan.error_code = spoke.error_code;
      issues.push({ code: "COVERAGE_GAP", account: a.id, detail: `AssumeRole:${spoke.error_code}` });
      for (const collector of SPOKE_COLLECTORS) receipts.push(failedAccountReceipt(collector, spoke));
    }
    plans.push(plan);
  }

  const clusters: ClusterRef[] = [];
  const knownPlaces: KnownPlaces = { regions: [], clusters: [] };
  if (awsEnabled) {
    const okAccounts = plans.filter((p) => p.status === "OK");
    const concurrency = Math.max(1, input.region_concurrency ?? DEFAULT_REGION_CONCURRENCY);
    const gate = new Semaphore(concurrency);
    const regionResults = await Promise.all(
      okAccounts.map((p) =>
        gate.run(
          () =>
            resolveRegions(
              clients,
              broker,
              p.account,
              config,
              signal,
              narrow,
              p.account === hub.account ? hub.sts_region : undefined,
            ),
          signal,
        ),
      ),
    );
    for (const r of regionResults) {
      knownPlaces.regions.push({
        account: r.account,
        api: "account:ListRegions",
        status: r.status,
        enabled: [...new Set([...r.regions, ...r.skipped, ...r.closed])].sort(),
        covered: [...r.regions],
        not_covered: [...r.skipped, ...r.closed].sort(),
      });
      const plan = plans.find((p) => p.account === r.account);
      if (plan === undefined) continue;
      plan.regions = r.regions;
      plan.provisional = r.provisional;
      apiCalls += r.api_calls;
      controls.push(r.control);
      issues.push(...r.issues);
      for (const region of r.skipped) {
        for (const collector of AWS_COLLECTORS) {
          if (COLLECTOR_PLACEMENT[collector] !== "regional") continue;
          // `eks` is the collector whose API enumerates clusters, so its skip in an excluded region is not the same
          // fact as every other collector's.
          receipts.push(
            skippedReceipt(
              { collector, account: r.account, region },
              collector === "eks" ? "ClustersNotEnumerated" : "ByPolicy",
            ),
          );
        }
      }
    }

    const listings = await Promise.all(
      okAccounts.flatMap((p) => {
        const slots = new Semaphore(concurrency);
        return p.regions.map((region) =>
          slots.run(() => listClusters(clients, broker, p.account, region, signal), signal),
        );
      }),
    );
    for (const l of listings) {
      apiCalls += l.api_calls;
      knownPlaces.clusters.push({
        account: l.account,
        region: l.region,
        api: "eks:ListClusters",
        status: l.unscoped === true ? "UNSCOPED" : l.denied ? "DENIED" : l.reason !== undefined ? "FAILED" : "OK",
        clusters: l.clusters.length,
      });
      if (l.denied)
        issues.push({
          code: "EXPECTED_PERMISSION_MISSING",
          account: l.account,
          region: l.region,
          actions: ["eks:ListClusters"],
        });
      // A listing that did not finish is the one failure that can empty a whole region out of the denominator: a
      // throttle, a timeout, a reset or a credential-scope miss in one region would remove every cluster there with no
      // ClusterRef, no receipt, no cluster_reads row and no issue — a fully clean day for clusters nobody listed.
      if (l.reason !== undefined) {
        issues.push({
          code: "COVERAGE_GAP",
          account: l.account,
          region: l.region,
          detail: `eks:ListClusters:${l.errors[0]?.code ?? l.reason}`,
        });
        receipts.push(failedListingReceipt(l));
      }
      for (const name of l.clusters) clusters.push({ account: l.account, region: l.region, name, resident: false });
    }
    // Two discovered clusters of the same name in one account are region-distinct in AWS but scope-identical on a
    // receipt (`<account>/<cluster>`), so one V-025 board row, one absent-check answer and one digest `covers()`
    // verdict would stand for both.
    for (const c of collidingClusters(clusters)) {
      issues.push({ code: "COVERAGE_GAP", account: c.account, detail: `cluster_name_collision:${c.name}` });
    }
  }

  let resident: ClusterRef | null = null;
  if (config.kubernetes.enabled) {
    const r = await resolveResident(clients, broker, hub, clusters, input.resident, signal);
    apiCalls += r.api_calls;
    if (r.resident !== null) {
      r.resident.resident = true;
      resident = r.resident;
    } else {
      issues.push({ code: "RESIDENT_CLUSTER_UNRESOLVED", account: hub.account });
    }
    assertRegister(
      config.kubernetes.clusters,
      resident,
      plans.map((p) => p.account),
    );
  }
  // Every cluster carries its mode from here on, resident or not, whether or not it is named in the register.
  for (const c of clusters) {
    c.observation = modeOf(config.kubernetes.clusters, c);
    if (c.observation !== "resident" && !clusterWatched(narrow, c)) c.observation = "excluded";
  }
  const watched = clusters.filter((c) => !c.resident);

  // The run's profile decides which planned cells are dialled: every cell the full run would plan is planned, and one
  // outside the profile is a SKIPPED(ByProfile) receipt in its place — an expected skip, so the denominator is the same
  // in both profiles and a `log` run reads as clean over what it chose not to read.
  const profile = config.scan.profile;
  const plan = (cell: ScopeCell): void => {
    if (profileReads(profile, cell.collector, input.lane_sourced === true)) cells.push(cell);
    else receipts.push(skippedReceipt(cell, "ByProfile"));
  };
  for (const p of plans) {
    regionsByAccount[p.account] = p.regions;
    if (p.status !== "OK" || !awsEnabled) continue;
    for (const collector of AWS_COLLECTORS) {
      const placement = COLLECTOR_PLACEMENT[collector];
      if (placement === "global") plan({ collector, account: p.account, region: "global", session: p.session });
      else if (placement === "home")
        plan({ collector, account: p.account, region: hub.sts_region, session: p.session });
      else if (placement === "regional") {
        for (const region of p.regions) plan({ collector, account: p.account, region, session: p.session });
      } else if (placement === "org" && p.session === "hub") {
        if (org.mode === "none")
          receipts.push(skippedReceipt({ collector, account: p.account, region: "global" }, "NoOrganization"));
        else plan({ collector, account: p.account, region: "global", session: "hub" });
      }
    }
  }

  // The flow-log sensor (flowlogs row): one cell per configured source, in the bucket's own region, on the hub session
  // — the bucket is the hub account's in this build, and the reads are Athena's, not a region sweep's.
  if (awsEnabled) {
    const hubPlan = plans.find((p) => p.session === "hub");
    if (hubPlan !== undefined && hubPlan.status === "OK") {
      for (const source of flowLogSources(config, input.flowlogs)) {
        plan({ collector: "flowlogs", account: hubPlan.account, region: source.region, session: "hub" });
      }
    }
  }

  // The four-mode table. Every discovered cluster gets exactly one `k8s` cell or one `k8s` receipt, so a
  // cluster can be dark but never absent:
  if (config.kubernetes.enabled) {
    const gap = excludedGap(clusters.filter((c) => c.observation === "excluded"));
    if (gap !== null) receipts.push(estateExcludedReceipt(hub.account, gap));
    for (const c of clusters) {
      const cell = { collector: "k8s" as const, account: c.account, region: c.region, cluster: c.name };
      switch (c.observation) {
        case "resident":
          plan({ ...cell, session: "hub", via: "in_process" });
          break;
        case "excluded":
          // The cluster's own receipt names the exclusion; the SET is declared once, on the estate receipt above, so
          // the diff always has a fixed scope to compare against.
          receipts.push(skippedReceipt(cell, "ByPolicy"));
          break;
        default:
          receipts.push(skippedReceipt(cell, "NoInClusterReader"));
      }
    }
    // No literal-named cell when the resident cluster is unresolved.
  } else {
    const enrolled = new Set(input.own_network ? config.kubernetes.remote_eks_arns : []);
    for (const c of clusters) {
      const cell = { collector: "k8s" as const, account: c.account, region: c.region, cluster: c.name };
      const arn = clusterArn(hub.partition, c);
      if (c.account === hub.account && c.observation !== "excluded" && enrolled.has(arn)) {
        plan({ ...cell, session: "hub", remote_eks_arn: arn });
      } else {
        const receipt = skippedReceipt(cell, enrolled.size > 0 ? "NoInClusterReader" : "ByPolicy");
        receipts.push(enrolled.size === 0 ? receipt : { ...receipt, cluster_region: c.region });
      }
    }
  }

  // The AWS-side read of every cluster's control-plane streams (multi-cluster): one `eks-audit` cell per discovered
  // cluster in every mode but `excluded`, in the cluster's own region, on its account's session.
  const auditOn = awsEnabled && config.kubernetes.enabled && config.kubernetes.eks_audit.enabled;
  for (const c of clusters) {
    const scope = { collector: "eks-audit" as const, account: c.account, cluster: c.name };
    if (!auditOn || c.observation === "excluded") {
      receipts.push({ ...skippedReceipt(scope, "ByPolicy"), cluster_region: c.region });
      continue;
    }
    const session = plans.find((p) => p.account === c.account)?.session ?? "spoke";
    plan({ ...scope, region: c.region, session });
  }

  const provisional = plans.some((p) => p.provisional);
  // Named per mode, so the log says what the digest will: four clusters, one read from inside.
  const inMode = (m: ClusterObservation): number => clusters.filter((c) => c.observation === m).length;
  const clustersByMode = {
    resident: inMode("resident"),
    aws: inMode("aws"),
    excluded: inMode("excluded"),
  } satisfies Record<ClusterObservation, number>;
  log.info("scope.planned", {
    accounts: plans.length,
    accounts_failed: plans.filter((p) => p.status === "FAILED").length,
    org_mode: org.mode,
    regions: Object.values(regionsByAccount).reduce((n, r) => n + r.length, 0),
    clusters: clusters.length,
    clusters_by_mode: clustersByMode,
    resident: resident !== null,
    cells: cells.length,
    skipped: receipts.length,
    issues: issues.length,
    provisional,
  });

  return {
    run_id: input.run_id,
    hub_account: hub.account,
    home_region: hub.sts_region,
    org,
    accounts: plans,
    regions_by_account: regionsByAccount,
    clusters,
    resident,
    watched,
    cells,
    receipts,
    controls,
    issues,
    provisional,
    api_calls: apiCalls,
    used_regions: config.used_regions,
    known_places: knownPlaces,
    narrowing: narrow,
  };
}

// The `iss` of the projected service-account token names the resident cluster's OIDC issuer; nothing else in the token
// is read and the token never leaves this function.
export function residentHintFromToken(jwt: string): ResidentHint {
  const payload = jwt.split(".")[1];
  if (payload === undefined) return {};
  try {
    const doc: unknown = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    const iss = typeof doc === "object" && doc !== null ? (doc as { iss?: unknown }).iss : undefined;
    return typeof iss === "string" && /^https:\/\/oidc\.eks\.[a-z0-9-]+\.amazonaws\.com\/id\/[A-Z0-9]+\/?$/.test(iss)
      ? { issuer: iss }
      : {};
  } catch {
    return {};
  }
}
