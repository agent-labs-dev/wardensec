import {
  BatchGetAccountStatusCommand,
  type CoveredResource,
  type Filter,
  type Finding,
  GetConfigurationCommand,
  GetDelegatedAdminAccountCommand,
  type Inspector2Client,
  ListCoverageCommand,
  ListCoverageStatisticsCommand,
  ListFiltersCommand,
  ListFindingAggregationsCommand,
  ListFindingsCommand,
} from "@aws-sdk/client-inspector2";
import { AccountId, type ApiName, type IamAction, type IsoDateTime, type Region } from "../../model/primitives.js";
import { codeImpact } from "../../vulns/cwe.js";
import { type PackageRaw, packageRaw } from "../../vulns/inventory.js";
import { INSPECTOR_SCAN_REASONS, type ResourceReads, type ScanReason, scanReason } from "../../vulns/knowledge.js";
import { normalisePath, underDistroPath } from "../../vulns/match/distro-paths.js";
import { type Ecosystem, nameKey } from "../../vulns/purl.js";
import { ReceiptBuilder } from "../receipt.js";
import { lambdaRuntimeOfInspector } from "./lambda.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  type PageEnvelope,
  type PaginateOutcome,
  paginate,
  type RequestParams,
  rawPage,
  SCOPE_HALTING,
  type SingleOutcome,
  type StopReason,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";
import { lambdaVersionArn } from "./workload-identity.js";

// Amazon Inspector collector (4.4, 4.7, 4.9; absorbs).

export const FINDINGS_PAGE_SIZE = 100;
export const COVERAGE_PAGE_SIZE = 200;
export const DEFAULT_WINDOW_PAGES = 20;
export const DEFAULT_LISTING_PAGES = 50;
// A window this narrow is not bisected: it is read to its end under the run's overall budgets alone (no per-window page
// cap), so a burst of findings updated in one second (a bulk re-evaluation, a new suppression filter) cannot hold the
// cursor before it for good.
export const MIN_WINDOW_MS = 1000;
// Findings become visible a little after the updatedAt they carry; the next incremental read starts this far back.
export const CURSOR_OVERLAP_MS = 5 * 60 * 1000;
// Inspector v2 did not exist before this; the sweep's first window starts here.
export const SWEEP_FROM: IsoDateTime = "2021-01-01T00:00:00.000Z";
// BatchGetAccountStatus takes a short list of ids per call [verify against the quota in the first cloud run].
export const STATUS_BATCH = 10;

export const FINDING_TYPES = ["PACKAGE_VULNERABILITY", "CODE_VULNERABILITY", "NETWORK_REACHABILITY"] as const;
export type FindingType = (typeof FINDING_TYPES)[number];

export const FINDING_STATUSES = ["ACTIVE", "SUPPRESSED", "CLOSED"] as const;
export const SEVERITIES = ["INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNTRIAGED"] as const;
export const RESOURCE_TYPES = [
  "AWS_EC2_INSTANCE",
  "AWS_ECR_CONTAINER_IMAGE",
  "AWS_ECR_REPOSITORY",
  "AWS_LAMBDA_FUNCTION",
  "CODE_REPOSITORY",
  "OTHER",
] as const;
export type ResourceType = (typeof RESOURCE_TYPES)[number];
export const SCAN_TYPES = ["NETWORK", "PACKAGE", "CODE", "OTHER"] as const;
export const COVERAGE_STATUSES = ["ACTIVE", "INACTIVE", "UNKNOWN"] as const;
export const YES_NO = ["YES", "NO", "UNKNOWN"] as const;
export const FIX_AVAILABLE = ["YES", "NO", "PARTIAL", "UNKNOWN"] as const;
export const FILTER_ACTIONS = ["NONE", "SUPPRESS", "OTHER"] as const;
export const PROTOCOLS = ["TCP", "UDP", "OTHER"] as const;
// Why a CLOSED finding closed, judged from the coverage at that time.
export const CLOSURE_BASES = ["rescanned", "gone", "lapsed", "unknown"] as const;
export type ClosureBasis = (typeof CLOSURE_BASES)[number];
export const SERVICE_STATES = [
  "ENABLED",
  "DISABLED",
  "ENABLING",
  "DISABLING",
  "SUSPENDING",
  "SUSPENDED",
  "UNKNOWN",
] as const;
export const CRITERIA_KEYS_MAX = 64;

export interface Inspector2Clients {
  inspector2(account: AccountId, region: Region): Inspector2Client;
}
export interface Inspector2Deps {
  clients: Inspector2Clients;
}

export interface Inspector2Options {
  // Delegated administrator: the member accounts this read attributes records to (the administrator's own account
  // included when it is watched).
  members?: readonly AccountId[];
  // Full reconciliation: every finding type from SWEEP_FROM, all severities and statuses.
  sweep?: boolean;
  // The last finished incremental read's end; absent on the first run (the read then starts at the sweep floor).
  cursor?: IsoDateTime | undefined;
  window_pages?: number;
  listing_pages?: number;
  min_window_ms?: number;
  // The page cap of a window at min_window_ms. Unset (the default) means none: only the run's budgets bound it.
  min_window_pages?: number;
}

export interface InspStatusRaw {
  key: string;
  account: AccountId;
  state: string;
  ec2: string;
  ecr: string;
  lambda: string;
  lambda_code: string;
  error_code?: string;
  ec2_scan_mode?: string;
  ecr_rescan?: string;
  delegated_admin?: AccountId;
  delegated_status?: string;
}

export interface InspCoverageRaw {
  key: string;
  account: AccountId;
  resource: string;
  resource_type: ResourceType;
  scan_type: (typeof SCAN_TYPES)[number];
  scan_status: (typeof COVERAGE_STATUSES)[number];
  reason: ScanReason;
  last_scanned_at?: IsoDateTime;
  scan_mode?: string;
  lambda_runtime?: string;
  lambda_layers?: string[];
}

export interface InspFilterRaw {
  key: string;
  owner: AccountId;
  name?: string;
  action: (typeof FILTER_ACTIONS)[number];
  criteria_keys: string[];
  created_at?: IsoDateTime;
  updated_at?: IsoDateTime;
}

export interface InspFindingRaw {
  key: string;
  account: AccountId;
  type: FindingType | "OTHER";
  status: (typeof FINDING_STATUSES)[number];
  severity: (typeof SEVERITIES)[number];
  // A vulnerability id token (CVE-2024-1234, GHSA-xxxx-xxxx-xxxx, ALAS2-2024-1234 ...); absent when it failed the grammar.
  vuln_id?: string;
  resource: string;
  resource_type: ResourceType;
  region?: string;
  exploit_available: (typeof YES_NO)[number];
  fix_available: (typeof FIX_AVAILABLE)[number];
  epss?: number;
  inspector_score?: number;
  network_reachable: boolean;
  port_from?: number;
  port_to?: number;
  protocol?: (typeof PROTOCOLS)[number];
  detector?: string;
  // Code findings only: the impact the finding's CWE ids give (vulns/cwe.ts).
  code_impact?: "takeover" | "partial" | "unknown";
  first_observed_at?: IsoDateTime;
  last_observed_at?: IsoDateTime;
  updated_at?: IsoDateTime;
  // Images only: the in-use fields Inspector reports.
  in_use_count?: number;
  last_in_use_at?: IsoDateTime;
  // The sw.package keys of this finding's vulnerable packages (packages[] holds the records).
  package_keys: string[];
  // CLOSED only: the coverage at the time.
  closure?: {
    basis: ClosureBasis;
    scan_status: (typeof COVERAGE_STATUSES)[number];
    reason: ScanReason;
    last_scanned_at?: IsoDateTime;
  };
}

export interface AggregationRow {
  account: AccountId;
  all: number;
  critical: number;
  high: number;
  medium: number;
  exploit_available: number;
  fix_available: number;
}

export type InspectorReadState = "read" | "not_enabled" | "denied" | "partial" | "budget";

export interface UnfinishedWindow {
  // Absent for an incremental read, the finding type for a sweep.
  finding_type?: FindingType;
  from: IsoDateTime;
  to: IsoDateTime;
  stop: StopReason;
}

export interface Inspector2Result extends CollectorResult {
  account: AccountId;
  region: Region;
  members: readonly AccountId[] | null;
  status: InspStatusRaw[];
  coverage: InspCoverageRaw[];
  filters: InspFilterRaw[];
  findings: InspFindingRaw[];
  packages: PackageRaw[];
  aggregations: AggregationRow[];
  coverage_stats: { total: number | null; by_reason: Record<string, number> } | null;
  state: InspectorReadState;
  gaps: { reason: "denied" | "budget" | "error"; count: number }[];
  // True only when every finding window and the coverage list finished, or Inspector is off everywhere in scope.
  read_complete: boolean;
  unfinished: UnfinishedWindow[];
  // The next incremental read's cursor: where the finished prefix of this read ended; unchanged when none finished.
  cursor: IsoDateTime | undefined;
  swept: boolean;
  dropped: { out_of_scope: number; no_resource: number; bad_package: number; skipped_package: number };
}

// ---- Closed vocabularies: third-party enums are mapped, never passed through. ----

const has = <T extends string>(list: readonly T[], v: unknown): v is T =>
  typeof v === "string" && (list as readonly string[]).includes(v);
const oneOf = <T extends string>(list: readonly T[], v: unknown, fallback: T): T => (has(list, v) ? v : fallback);

function isAlnum(c: number): boolean {
  return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
}

// A short token of letters, digits and "_", "-", ".": the only text of a third-party enum that is kept as a value.
export function tokenOf(v: unknown, max = 48): string | undefined {
  if (typeof v !== "string" || v.length === 0 || v.length > max) return undefined;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (!(isAlnum(c) || c === 0x5f || c === 0x2d || c === 0x2e)) return undefined;
  }
  return v;
}

// A vulnerability id: letters, digits and single dashes, starting with a letter, at least one digit, 4 to 48 chars.
export function vulnIdOf(v: unknown): string | undefined {
  if (typeof v !== "string" || v.length < 4 || v.length > 48) return undefined;
  const first = v.charCodeAt(0);
  if (!((first >= 0x41 && first <= 0x5a) || (first >= 0x61 && first <= 0x7a))) return undefined;
  let digit = false;
  let prevDash = false;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c === 0x2d) {
      if (prevDash || i === v.length - 1) return undefined;
      prevDash = true;
      continue;
    }
    if (!isAlnum(c)) return undefined;
    if (c >= 0x30 && c <= 0x39) digit = true;
    prevDash = false;
  }
  return digit ? v : undefined;
}

function untrustedText(v: unknown, max = 512): string | undefined {
  if (typeof v !== "string" || v.length === 0 || v.length > max) return undefined;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return undefined;
  }
  return v;
}

function iso(v: unknown): IsoDateTime | undefined {
  const d = v instanceof Date ? v : typeof v === "string" ? new Date(v) : undefined;
  if (d === undefined || Number.isNaN(d.getTime())) return undefined;
  return d.toISOString();
}

const finite = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const count = (v: unknown): number => {
  const n = finite(v);
  return n === undefined || n < 0 ? 0 : Math.floor(n);
};

function accountOf(v: unknown): AccountId | undefined {
  const r = AccountId.safeParse(v);
  return r.success ? r.data : undefined;
}

const RESOURCE_TYPE_MAP: Readonly<Record<string, ResourceType>> = {
  AWS_EC2_INSTANCE: "AWS_EC2_INSTANCE",
  AWS_ECR_CONTAINER_IMAGE: "AWS_ECR_CONTAINER_IMAGE",
  AWS_ECR_REPOSITORY: "AWS_ECR_REPOSITORY",
  AWS_LAMBDA_FUNCTION: "AWS_LAMBDA_FUNCTION",
  CODE_REPOSITORY: "CODE_REPOSITORY",
};
const resourceTypeOf = (v: unknown): ResourceType =>
  typeof v === "string" && Object.hasOwn(RESOURCE_TYPE_MAP, v) ? (RESOURCE_TYPE_MAP[v] as ResourceType) : "OTHER";

// ---- Packages ----

// Inspector's packageManager to an ecosystem. "OS" needs the resource's platform (platformEcosystem).
const MANAGER_ECOSYSTEM: Readonly<
  Record<string, "npm" | "pypi" | "maven" | "golang" | "cargo" | "gem" | "composer" | "nuget">
> = {
  NPM: "npm",
  NODEPKG: "npm",
  YARN: "npm",
  PIP: "pypi",
  PIPENV: "pypi",
  POETRY: "pypi",
  PYTHONPKG: "pypi",
  JAR: "maven",
  POM: "maven",
  GOBINARY: "golang",
  GOMOD: "golang",
  CARGO: "cargo",
  BUNDLER: "gem",
  GEMSPEC: "gem",
  COMPOSER: "composer",
  NUGET: "nuget",
  DOTNET_CORE: "nuget",
};

const PLATFORM_FAMILIES: readonly { prefix: string; ecosystem: "deb" | "rpm" | "apk"; id: string }[] = [
  { prefix: "AMAZON_LINUX_", ecosystem: "rpm", id: "amzn" },
  { prefix: "UBUNTU_", ecosystem: "deb", id: "ubuntu" },
  { prefix: "DEBIAN_", ecosystem: "deb", id: "debian" },
  { prefix: "ALPINE_", ecosystem: "apk", id: "alpine" },
  { prefix: "RHEL_", ecosystem: "rpm", id: "rhel" },
  { prefix: "CENTOS_", ecosystem: "rpm", id: "centos" },
  { prefix: "ROCKY_", ecosystem: "rpm", id: "rocky" },
  { prefix: "ALMA_LINUX_", ecosystem: "rpm", id: "almalinux" },
  { prefix: "ORACLE_LINUX_", ecosystem: "rpm", id: "ol" },
  { prefix: "FEDORA_", ecosystem: "rpm", id: "fedora" },
  { prefix: "SLES_", ecosystem: "rpm", id: "sles" },
];

export interface PlatformEcosystem {
  ecosystem: "deb" | "rpm" | "apk" | "windows";
  distro?: string;
}

// An Inspector platform ("UBUNTU_20_04", "AMAZON_LINUX_2023", "ALPINE_3_16", "WINDOWS_SERVER_2019") to the package
// ecosystem and the distro token keys on ("ubuntu-20.04", "amzn-2023").
export function platformEcosystem(platform: unknown): PlatformEcosystem | null {
  if (typeof platform !== "string" || platform.length === 0 || platform.length > 64) return null;
  const p = platform.toUpperCase();
  if (p.startsWith("WINDOWS")) return { ecosystem: "windows" };
  for (const f of PLATFORM_FAMILIES) {
    if (!p.startsWith(f.prefix)) continue;
    let version = "";
    for (let i = f.prefix.length; i < p.length; i++) {
      const c = p.charCodeAt(i);
      if (c === 0x5f) version += ".";
      else if ((c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a)) version += p[i]?.toLowerCase();
      else return null;
    }
    const base = { ecosystem: f.ecosystem } as PlatformEcosystem;
    return version === "" ? base : { ...base, distro: `${f.id}-${version}` };
  }
  return null;
}

// The language ecosystems whose modules a distro installs in directories of its own. Go and Rust programs are left out:
// an image puts its own in /usr/bin beside the distro's.
const DISTRO_INSTALLED: ReadonlySet<Ecosystem> = new Set<Ecosystem>(["pypi", "gem", "npm", "maven"]);

/** Where a language package is installed, when a distro installs that directory; undefined for every other place. */
function distroPathOf(ecosystem: Ecosystem, filePath: unknown): string | undefined {
  if (!DISTRO_INSTALLED.has(ecosystem) || !underDistroPath(filePath)) return undefined;
  return normalisePath(filePath) ?? undefined;
}

/**
 * The rows with the path of each package a distro installed. One version can sit in several places, and one row stands
 * for all of them: a copy anywhere else keeps the path off, so it is never judged as the distro's.
 */
function withInstallPaths(rows: readonly PackageRaw[], reported: readonly PackageRaw[]): PackageRaw[] {
  const keyOf = (r: PackageRaw) => `${r.resource}\u0000${nameKey(r.purl)}\u0000${r.purl.version}`;
  const paths = new Map<string, string | null>();
  for (const r of reported) {
    const seen = paths.get(keyOf(r));
    if (r.path === undefined) paths.set(keyOf(r), null);
    else if (seen === undefined || (seen !== null && r.path < seen)) paths.set(keyOf(r), r.path);
  }
  return rows.map(({ path: _one, ...row }) => {
    const path = paths.get(keyOf(row));
    return path === undefined || path === null ? row : { ...row, path };
  });
}

type FindingPackage = NonNullable<NonNullable<Finding["packageVulnerabilityDetails"]>["vulnerablePackages"]>[number];

// The installed version as the comparators read it: [epoch:]version[-release].
function versionOf(p: FindingPackage): string | undefined {
  const v = untrustedText(p.version, 128);
  if (v === undefined) return undefined;
  const epoch = finite(p.epoch);
  const release = untrustedText(p.release, 64);
  return `${epoch !== undefined && epoch > 0 ? `${Math.floor(epoch)}:` : ""}${v}${release === undefined ? "" : `-${release}`}`;
}

function platformOfResource(f: Finding): unknown {
  const d = f.resources?.[0]?.details;
  return d?.awsEc2Instance?.platform ?? d?.awsEcrContainerImage?.platform;
}

// ---- Record builders (pure) ----

export function statusRaw(
  account: AccountId,
  s: {
    state?: string | undefined;
    ec2?: string | undefined;
    ecr?: string | undefined;
    lambda?: string | undefined;
    lambdaCode?: string | undefined;
    errorCode?: string | undefined;
  },
): InspStatusRaw {
  const st = (v: unknown): string => oneOf(SERVICE_STATES, v, "UNKNOWN");
  const err = tokenOf(s.errorCode);
  return {
    key: account,
    account,
    state: st(s.state),
    ec2: st(s.ec2),
    ecr: st(s.ecr),
    lambda: st(s.lambda),
    lambda_code: st(s.lambdaCode),
    ...(err === undefined ? {} : { error_code: err }),
  };
}

// Inspector reports every resource type disabled for the account (or the account itself disabled).
export function allOff(s: InspStatusRaw): boolean {
  return s.state === "DISABLED" || [s.ec2, s.ecr, s.lambda, s.lambda_code].every((v) => v === "DISABLED");
}

export function coverageRaw(c: CoveredResource): InspCoverageRaw | null {
  const account = accountOf(c.accountId);
  const resource = untrustedText(c.resourceId, 512);
  if (account === undefined || resource === undefined) return null;
  const resource_type = resourceTypeOf(c.resourceType);
  const scan_type = oneOf(SCAN_TYPES, c.scanType, "OTHER");
  const code = c.scanStatus?.statusCode;
  const last = iso(c.lastScannedAt);
  const mode = tokenOf(c.scanMode);
  const fn = c.resourceMetadata?.lambdaFunction;
  const runtime = tokenOf(fn?.runtime, 32);
  const layers = (fn?.layers ?? []).map((l) => untrustedText(l, 512)).filter((l): l is string => l !== undefined);
  return {
    key: `${account}\u0000${resource_type}\u0000${scan_type}\u0000${resource}`,
    account,
    resource,
    resource_type,
    scan_type,
    scan_status: oneOf(COVERAGE_STATUSES, code, "UNKNOWN"),
    reason: scanReason(c.scanStatus?.reason),
    ...(last === undefined ? {} : { last_scanned_at: last }),
    ...(mode === undefined ? {} : { scan_mode: mode }),
    ...(runtime === undefined ? {} : { lambda_runtime: runtime }),
    ...(layers.length === 0 ? {} : { lambda_layers: layers.slice(0, 5) }),
  };
}

// Filter criteria are recorded as the names of the criteria that are set, never their values.
export function filterRaw(f: Filter): InspFilterRaw | null {
  const key = untrustedText(f.arn, 512);
  const owner = accountOf(f.ownerId);
  if (key === undefined || owner === undefined) return null;
  const name = untrustedText(f.name, 128);
  const criteria_keys = Object.entries((f.criteria ?? {}) as Record<string, unknown>)
    .filter(([k, v]) => Array.isArray(v) && v.length > 0 && tokenOf(k, 64) !== undefined)
    .map(([k]) => k)
    .sort()
    .slice(0, CRITERIA_KEYS_MAX);
  const created = iso(f.createdAt);
  const updated = iso(f.updatedAt);
  return {
    key,
    owner,
    ...(name === undefined ? {} : { name }),
    action: oneOf(FILTER_ACTIONS, f.action, "OTHER"),
    criteria_keys,
    ...(created === undefined ? {} : { created_at: created }),
    ...(updated === undefined ? {} : { updated_at: updated }),
  };
}

interface CoverageIndex {
  byResource: Map<string, InspCoverageRaw[]>;
  status: Map<AccountId, InspStatusRaw>;
}

const digestOf = (id: string): string | undefined => {
  const tail = id.slice(id.lastIndexOf("/") + 1);
  return tail.startsWith("sha256:") ? tail : undefined;
};

function coverageFor(
  idx: CoverageIndex,
  account: AccountId,
  resource: string,
  type: ResourceType,
): InspCoverageRaw | undefined {
  const keys = [`${account}\u0000${resource}`];
  if (type === "AWS_ECR_CONTAINER_IMAGE") {
    const d = digestOf(resource);
    if (d !== undefined) keys.push(`${account}\u0000${d}`);
  }
  for (const k of keys) {
    const rows = idx.byResource.get(k);
    if (rows === undefined) continue;
    return rows.find((r) => r.scan_type === "PACKAGE") ?? rows[0];
  }
  return undefined;
}

// 4.9: judge a CLOSED finding from the coverage at the time. Only a covered, active resource scanned at or after the
// closing update is positive evidence; everything else is named as what it is.
export function closureOf(
  cov: InspCoverageRaw | undefined,
  updatedAt: IsoDateTime | undefined,
  accountStatus: InspStatusRaw | undefined,
): NonNullable<InspFindingRaw["closure"]> {
  if (cov === undefined) {
    const off = accountStatus !== undefined && allOff(accountStatus);
    return { basis: off ? "lapsed" : "unknown", scan_status: "UNKNOWN", reason: "OTHER" };
  }
  const base = {
    scan_status: cov.scan_status,
    reason: cov.reason,
    ...(cov.last_scanned_at === undefined ? {} : { last_scanned_at: cov.last_scanned_at }),
  };
  if (cov.reason === "RESOURCE_TERMINATED") return { basis: "gone", ...base };
  if (cov.scan_status !== "ACTIVE") return { basis: "lapsed", ...base };
  if (cov.last_scanned_at !== undefined && updatedAt !== undefined && cov.last_scanned_at >= updatedAt)
    return { basis: "rescanned", ...base };
  return { basis: "unknown", ...base };
}

export interface FindingBuild {
  finding: InspFindingRaw;
  packages: PackageRaw[];
  skipped_packages: number;
  bad_packages: number;
}

export function findingRaw(f: Finding, idx: CoverageIndex, capturedFallback: IsoDateTime): FindingBuild | null {
  const account = accountOf(f.awsAccountId);
  const key = untrustedText(f.findingArn, 512);
  const r = f.resources?.[0];
  const resource = untrustedText(r?.id, 512);
  if (account === undefined || key === undefined || resource === undefined) return null;
  const type = has(FINDING_TYPES, f.type) ? f.type : "OTHER";
  const status = oneOf(FINDING_STATUSES, f.status, "ACTIVE");
  const resource_type = resourceTypeOf(r?.type);
  const updated = iso(f.updatedAt) ?? iso(f.lastObservedAt);
  const first = iso(f.firstObservedAt);
  const last = iso(f.lastObservedAt);
  const vuln = vulnIdOf(f.packageVulnerabilityDetails?.vulnerabilityId);
  const epss = finite(f.epss?.score);
  const score = finite(f.inspectorScore);
  const region = tokenOf(r?.region, 32);
  const ports = f.networkReachabilityDetails?.openPortRange;
  const image = r?.details?.awsEcrContainerImage;
  const inUse = finite(image?.inUseCount);
  const inUseAt = iso(image?.lastInUseAt);
  const detector = untrustedText(f.codeVulnerabilityDetails?.detectorId, 256);

  const lambda = resource_type === "AWS_LAMBDA_FUNCTION" ? r?.details?.awsLambdaFunction : undefined;
  const lambdaChanged = iso(lambda?.lastModifiedAt);
  const lambdaArn =
    lambdaChanged === undefined ? undefined : lambdaVersionArn(resource, lambda?.version, account, region ?? "");
  const packages: PackageRaw[] = [];
  let skipped = 0;
  let bad = 0;
  const plat = platformEcosystem(platformOfResource(f));
  for (const p of f.packageVulnerabilityDetails?.vulnerablePackages ?? []) {
    const version = versionOf(p);
    const name = untrustedText(p.name, 256);
    if (version === undefined || name === undefined) {
      bad += 1;
      continue;
    }
    const manager = typeof p.packageManager === "string" ? p.packageManager : "";
    let ecosystem: PlatformEcosystem["ecosystem"] | (typeof MANAGER_ECOSYSTEM)[string] | undefined;
    let distro: string | undefined;
    if (manager === "OS") {
      if (plat === null) {
        skipped += 1;
        continue;
      }
      ecosystem = plat.ecosystem;
      distro = plat.distro;
    } else if (Object.hasOwn(MANAGER_ECOSYSTEM, manager)) ecosystem = MANAGER_ECOSYSTEM[manager];
    if (ecosystem === undefined) {
      skipped += 1;
      continue;
    }
    const fixed = untrustedText(p.fixedInVersion, 128);
    const row = packageRaw({
      resource: lambdaArn ?? resource,
      ecosystem,
      ...(distro === undefined ? {} : { distro }),
      name,
      version,
      ...(fixed === undefined ? {} : { fixed_version: fixed }),
      source: "inspector",
      captured_at: updated ?? capturedFallback,
      reported_by: "scanner",
    });
    const path = distroPathOf(ecosystem, p.filePath);
    // The fix belongs to the finding, not to the installed package: one package can carry a different repair per
    // vulnerability, so the record's key carries it and none is lost.
    if (row === null) bad += 1;
    else
      packages.push({
        ...row,
        ...(row.fixed_version === undefined ? {} : { key: `${row.key}\u0000${row.fixed_version}` }),
        ...(path === undefined ? {} : { path }),
        ...(lambdaArn === undefined || lambdaChanged === undefined ? {} : { lambda_modified_at: lambdaChanged }),
      });
  }

  const finding: InspFindingRaw = {
    key,
    account,
    type,
    status,
    severity: oneOf(SEVERITIES, f.severity, "UNTRIAGED"),
    ...(vuln === undefined ? {} : { vuln_id: vuln }),
    resource: type === "PACKAGE_VULNERABILITY" ? (lambdaArn ?? resource) : resource,
    resource_type,
    ...(region === undefined ? {} : { region }),
    exploit_available: oneOf(YES_NO, f.exploitAvailable, "UNKNOWN"),
    fix_available: oneOf(FIX_AVAILABLE, f.fixAvailable, "UNKNOWN"),
    ...(epss === undefined ? {} : { epss }),
    ...(score === undefined ? {} : { inspector_score: score }),
    network_reachable: type === "NETWORK_REACHABILITY",
    ...(f.networkReachabilityDetails === undefined
      ? {}
      : {
          port_from: count(ports?.begin),
          port_to: count(ports?.end),
          protocol: oneOf(PROTOCOLS, f.networkReachabilityDetails.protocol, "OTHER"),
        }),
    ...(detector === undefined ? {} : { detector }),
    ...(type === "CODE_VULNERABILITY" ? { code_impact: codeImpact(f.codeVulnerabilityDetails?.cwes) } : {}),
    ...(first === undefined ? {} : { first_observed_at: first }),
    ...(last === undefined ? {} : { last_observed_at: last }),
    ...(updated === undefined ? {} : { updated_at: updated }),
    ...(inUse === undefined ? {} : { in_use_count: Math.max(0, Math.floor(inUse)) }),
    ...(inUseAt === undefined ? {} : { last_in_use_at: inUseAt }),
    package_keys: packages.map((p) => p.key),
  };
  if (status === "CLOSED")
    finding.closure = closureOf(coverageFor(idx, account, resource, resource_type), updated, idx.status.get(account));
  return { finding, packages, skipped_packages: skipped, bad_packages: bad };
}

// ---- Page bodies: free text and tags are dropped before a page is streamed ----

const FINDING_DROPPED = [
  "title",
  "description",
  "remediation",
  "exploitabilityDetails",
  "inspectorScoreDetails",
  "codeVulnerabilityDetails",
] as const;

function scrubFinding(f: Finding): Record<string, unknown> {
  const out: Record<string, unknown> = { ...f };
  for (const k of FINDING_DROPPED) delete out[k];
  if (f.packageVulnerabilityDetails !== undefined) {
    const {
      referenceUrls: _r,
      sourceUrl: _s,
      cvss: _c,
      ...rest
    } = f.packageVulnerabilityDetails as unknown as Record<string, unknown>;
    out.packageVulnerabilityDetails = rest;
  }
  if (f.codeVulnerabilityDetails !== undefined)
    out.codeVulnerabilityDetails = { detectorId: f.codeVulnerabilityDetails.detectorId };
  out.resources = (f.resources ?? []).map((r) => {
    const { tags: _t, ...rest } = r as unknown as Record<string, unknown>;
    return rest;
  });
  return out;
}

function scrubCoverage(c: CoveredResource): Record<string, unknown> {
  const out: Record<string, unknown> = { ...c };
  const m = c.resourceMetadata;
  if (m !== undefined) {
    const meta: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(m)) {
      if (v === undefined || v === null || typeof v !== "object") continue;
      const { tags: _t, functionTags: _f, ...rest } = v as Record<string, unknown>;
      meta[k] = rest;
    }
    out.resourceMetadata = meta;
  }
  return out;
}

// ---- The read ----

const API = {
  status: "inspector2:BatchGetAccountStatus",
  config: "inspector2:GetConfiguration",
  admin: "inspector2:GetDelegatedAdminAccount",
  coverage: "inspector2:ListCoverage",
  stats: "inspector2:ListCoverageStatistics",
  filters: "inspector2:ListFilters",
  aggregations: "inspector2:ListFindingAggregations",
  findings: "inspector2:ListFindings",
} as const satisfies Record<string, ApiName>;
const action = (api: ApiName): IamAction => api;

function chunks<T>(xs: readonly T[], n: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < xs.length; i += n) out.push(xs.slice(i, i + n));
  return out;
}

const byKey = <T extends { key: string }>(a: T, b: T): number => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);

export async function collectInspector2(
  deps: Inspector2Deps,
  ctx: ScopeContext,
  sink: PageSink,
  options: Inspector2Options = {},
): Promise<Inspector2Result> {
  if (ctx.region === "global") throw new TypeError("inspector2 reads a region, not the global scope");
  const region = ctx.region;
  // AWS counts these calls per account and Region, so each has its own rate here, as in the other collectors.
  const bucket = `inspector2/${ctx.account}/${region}`;
  const client = deps.clients.inspector2(ctx.account, region);
  const receipt = new ReceiptBuilder("inspector2", { account: ctx.account, region }, ctx.clock);
  const members = options.members === undefined ? null : [...new Set(options.members)].sort();
  const inScope = (a: AccountId): boolean => members === null || members.includes(a);
  const windowPages = options.window_pages ?? DEFAULT_WINDOW_PAGES;
  const listingPages = options.listing_pages ?? DEFAULT_LISTING_PAGES;
  const minWindow = options.min_window_ms ?? MIN_WINDOW_MS;
  const minWindowPages = options.min_window_pages;
  const nowMs = ctx.clock.now();
  const dropped = { out_of_scope: 0, no_resource: 0, bad_package: 0, skipped_package: 0 };

  let halted = false;
  const gaps = new Map<"denied" | "budget" | "error", number>();
  const note = (stop: StopReason | undefined): void => {
    if (stop === undefined) return;
    const reason =
      stop === "AccessDenied" ? "denied" : SCOPE_HALTING.has(stop) || stop === "PageBudget" ? "budget" : "error";
    gaps.set(reason, (gaps.get(reason) ?? 0) + 1);
    if (SCOPE_HALTING.has(stop)) halted = true;
  };
  const failedCall = (api: ApiName, out: Extract<SingleOutcome<unknown>, { ok: false }>): void => {
    absorbSingle(receipt, out, { action: action(api) });
    note(out.stop);
  };

  const emit = async (api: ApiName, request: RequestParams, env: PageEnvelope<unknown>): Promise<void> => {
    await sink(rawPage("inspector2", ctx, { api, request }, env));
  };

  // ---- Status, configuration, delegated administrator ----
  const status: InspStatusRaw[] = [];
  const statusReq: RequestParams = { members: members?.length ?? 0 };
  const accountIds: (string[] | undefined)[] = members === null ? [undefined] : chunks(members, STATUS_BATCH);
  for (const ids of accountIds) {
    if (halted) break;
    const out = await callOnce(ctx, receipt, {
      api: API.status,
      bucket,
      request: statusReq,
      send: () => client.send(new BatchGetAccountStatusCommand(ids === undefined ? {} : { accountIds: ids })),
    });
    if (!out.ok) {
      failedCall(API.status, out);
      continue;
    }
    await emit(API.status, statusReq, out.env);
    for (const a of out.env.out.accounts ?? []) {
      const id = accountOf(a.accountId);
      if (id === undefined || !inScope(id)) continue;
      status.push(
        statusRaw(id, {
          state: a.state?.status,
          ec2: a.resourceState?.ec2?.status,
          ecr: a.resourceState?.ecr?.status,
          lambda: a.resourceState?.lambda?.status,
          lambdaCode: a.resourceState?.lambdaCode?.status,
          errorCode: a.state?.errorCode,
        }),
      );
    }
    // A member the call could not answer for is a gap, not a disabled account.
    for (const failed of out.env.out.failedAccounts ?? []) {
      const id = accountOf(failed.accountId);
      if (id !== undefined && inScope(id)) {
        note("Error");
        receipt.partial("ReadFailed");
      }
    }
  }

  const own = status.find((s) => s.account === ctx.account);
  if (!halted) {
    const disabled = own !== undefined && allOff(own);
    const cfg = await callOnce(ctx, receipt, {
      api: API.config,
      bucket,
      request: {},
      send: () => client.send(new GetConfigurationCommand({})),
      expectNotFound: disabled,
    });
    if (cfg.ok) {
      await emit(API.config, {}, cfg.env);
      const mode = tokenOf(cfg.env.out.ec2Configuration?.scanModeState?.scanMode);
      const rescan = tokenOf(cfg.env.out.ecrConfiguration?.rescanDurationState?.rescanDuration);
      if (own !== undefined) {
        if (mode !== undefined) own.ec2_scan_mode = mode;
        if (rescan !== undefined) own.ecr_rescan = rescan;
      }
    } else if (cfg.stop !== "NotFound" || !disabled) failedCall(API.config, cfg);
  }
  if (!halted) {
    const adm = await callOnce(ctx, receipt, {
      api: API.admin,
      bucket,
      request: {},
      send: () => client.send(new GetDelegatedAdminAccountCommand({})),
      // This parameterless call also reports no organisation as a validation error.
      expectNotFound: members === null ? { also: "ValidationException" } : true,
    });
    if (adm.ok) {
      await emit(API.admin, {}, adm.env);
      const a = accountOf(adm.env.out.delegatedAdmin?.accountId);
      const rel = tokenOf(adm.env.out.delegatedAdmin?.relationshipStatus);
      if (a !== undefined)
        for (const s of status) {
          s.delegated_admin = a;
          if (rel !== undefined) s.delegated_status = rel;
        }
    } else if (adm.stop !== "NotFound") failedCall(API.admin, adm);
  }

  const statusKnown = status.length > 0;
  const allDisabled = statusKnown && status.every(allOff) && gaps.size === 0;

  const coverage: InspCoverageRaw[] = [];
  const filters: InspFilterRaw[] = [];
  const findings = new Map<string, InspFindingRaw>();
  const packages = new Map<string, PackageRaw>();
  const reported: PackageRaw[] = [];
  const aggregations: AggregationRow[] = [];
  let coverageStats: Inspector2Result["coverage_stats"] = null;
  const unfinished: UnfinishedWindow[] = [];
  let cursor: IsoDateTime | undefined = options.cursor;
  let coverageDone = false;
  let findingsDone = false;

  if (!allDisabled && !halted) {
    // ---- Coverage ----
    const covReq: RequestParams = { maxResults: COVERAGE_PAGE_SIZE };
    const seen = new Set<string>();
    const outcome = await paginate(
      ctx,
      receipt,
      {
        api: API.coverage,
        bucket,
        request: covReq,
        maxPages: listingPages,
        send: (token) =>
          client.send(
            new ListCoverageCommand({
              maxResults: COVERAGE_PAGE_SIZE,
              ...(token === undefined ? {} : { nextToken: token }),
            }),
          ),
        nextToken: (o) => o.nextToken,
        items: (o) => o.coveredResources?.length ?? 0,
        body: (o) => ({ coveredResources: (o.coveredResources ?? []).map(scrubCoverage) }),
      },
      async (env) => {
        await emit(API.coverage, covReq, env);
        for (const c of env.out.coveredResources ?? []) {
          const row = coverageRaw(c);
          if (row === null) continue;
          if (!inScope(row.account)) {
            dropped.out_of_scope += 1;
            continue;
          }
          if (seen.has(row.key)) continue;
          seen.add(row.key);
          coverage.push(row);
        }
      },
    );
    absorb(receipt, outcome, { action: action(API.coverage) });
    note(outcome.stop);
    coverageDone = outcome.exhausted;

    if (!halted) {
      const statsReq: RequestParams = { groupBy: "SCAN_STATUS_REASON" };
      const by_reason: Record<string, number> = {};
      let total: number | null = null;
      const so = await paginate(
        ctx,
        receipt,
        {
          api: API.stats,
          bucket,
          request: statsReq,
          maxPages: listingPages,
          send: (token) =>
            client.send(
              new ListCoverageStatisticsCommand({
                groupBy: "SCAN_STATUS_REASON",
                ...(token === undefined ? {} : { nextToken: token }),
              }),
            ),
          nextToken: (o) => o.nextToken,
          items: (o) => o.countsByGroup?.length ?? 0,
        },
        async (env) => {
          await emit(API.stats, statsReq, env);
          total = count(env.out.totalCounts);
          for (const g of env.out.countsByGroup ?? []) {
            const k = typeof g.groupKey === "string" ? scanReason(g.groupKey) : "OTHER";
            by_reason[k] = (by_reason[k] ?? 0) + count(g.count);
          }
        },
      );
      absorb(receipt, so, { action: action(API.stats) });
      note(so.stop);
      if (so.pages > 0) coverageStats = { total, by_reason };
    }

    // ---- Filters: recorded, never followed ----
    if (!halted) {
      const fReq: RequestParams = { maxResults: 100 };
      const fo = await paginate(
        ctx,
        receipt,
        {
          api: API.filters,
          bucket,
          request: fReq,
          maxPages: listingPages,
          send: (token) =>
            client.send(
              new ListFiltersCommand({ maxResults: 100, ...(token === undefined ? {} : { nextToken: token }) }),
            ),
          nextToken: (o) => o.nextToken,
          items: (o) => o.filters?.length ?? 0,
          body: (o) => ({
            filters: (o.filters ?? []).map((f) => ({
              arn: f.arn,
              ownerId: f.ownerId,
              action: f.action,
              createdAt: f.createdAt,
              updatedAt: f.updatedAt,
              criteriaKeys: Object.keys(f.criteria ?? {}),
            })),
          }),
        },
        async (env) => {
          await emit(API.filters, fReq, env);
          for (const f of env.out.filters ?? []) {
            const row = filterRaw(f);
            if (row !== null && inScope(row.owner)) filters.push(row);
          }
        },
      );
      absorb(receipt, fo, { action: action(API.filters) });
      note(fo.stop);
    }

    // ---- Aggregations: counts only ----
    if (!halted) {
      const aReq: RequestParams = { aggregationType: "ACCOUNT", maxResults: 100 };
      const ao = await paginate(
        ctx,
        receipt,
        {
          api: API.aggregations,
          bucket,
          request: aReq,
          maxPages: listingPages,
          send: (token) =>
            client.send(
              new ListFindingAggregationsCommand({
                aggregationType: "ACCOUNT",
                maxResults: 100,
                ...(token === undefined ? {} : { nextToken: token }),
              }),
            ),
          nextToken: (o) => o.nextToken,
          items: (o) => o.responses?.length ?? 0,
        },
        async (env) => {
          await emit(API.aggregations, aReq, env);
          for (const r of env.out.responses ?? []) {
            const a = r.accountAggregation;
            const id = accountOf(a?.accountId);
            if (a === undefined || id === undefined || !inScope(id)) continue;
            aggregations.push({
              account: id,
              all: count(a.severityCounts?.all),
              critical: count(a.severityCounts?.critical),
              high: count(a.severityCounts?.high),
              medium: count(a.severityCounts?.medium),
              exploit_available: count(a.exploitAvailableCount),
              fix_available: count(a.fixAvailableCount),
            });
          }
        },
      );
      absorb(receipt, ao, { action: action(API.aggregations) });
      note(ao.stop);
    }

    // ---- Findings in updatedAt windows ----
    if (!halted) {
      const idx: CoverageIndex = { byResource: new Map(), status: new Map(status.map((s) => [s.account, s])) };
      for (const c of coverage) {
        const k = `${c.account}\u0000${c.resource}`;
        const list = idx.byResource.get(k);
        if (list === undefined) idx.byResource.set(k, [c]);
        else list.push(c);
      }
      const fallback = new Date(nowMs).toISOString();
      const hi = nowMs;
      const incrementalLo =
        options.cursor === undefined
          ? Date.parse(SWEEP_FROM)
          : Math.max(Date.parse(SWEEP_FROM), Date.parse(options.cursor) - CURSOR_OVERLAP_MS);
      const sweeping = options.sweep === true;
      const types: (FindingType | undefined)[] = sweeping ? [...FINDING_TYPES] : [undefined];
      let allFinished = true;
      let prefixEnd: number | undefined;

      const readOne = (type: FindingType | undefined, lo: number, to: number): Promise<PaginateOutcome> => {
        // A window that cannot be bisected further reads to its end: see MIN_WINDOW_MS.
        const maxPages = to - lo > minWindow ? windowPages : minWindowPages;
        const req: RequestParams = {
          maxResults: FINDINGS_PAGE_SIZE,
          updated_from_s: Math.floor(lo / 1000),
          updated_to_s: Math.floor(to / 1000),
          ...(type === undefined ? {} : { finding_type: type }),
        };
        return paginate(
          ctx,
          receipt,
          {
            api: API.findings,
            bucket,
            request: req,
            ...(maxPages === undefined ? {} : { maxPages }),
            send: (token) =>
              client.send(
                new ListFindingsCommand({
                  maxResults: FINDINGS_PAGE_SIZE,
                  filterCriteria: {
                    updatedAt: [{ startInclusive: new Date(lo), endInclusive: new Date(to) }],
                    ...(type === undefined ? {} : { findingType: [{ comparison: "EQUALS", value: type }] }),
                  },
                  ...(token === undefined ? {} : { nextToken: token }),
                }),
              ),
            nextToken: (o) => o.nextToken,
            items: (o) => o.findings?.length ?? 0,
            body: (o) => ({ findings: (o.findings ?? []).map(scrubFinding) }),
          },
          async (env) => {
            await emit(API.findings, req, env);
            for (const f of env.out.findings ?? []) {
              const built = findingRaw(f, idx, fallback);
              if (built === null) {
                dropped.no_resource += 1;
                continue;
              }
              if (!inScope(built.finding.account)) {
                dropped.out_of_scope += 1;
                continue;
              }
              findings.set(built.finding.key, built.finding);
              for (const p of built.packages) {
                reported.push(p);
                const prev = packages.get(p.key);
                if (prev === undefined || prev.captured_at < p.captured_at) packages.set(p.key, p);
              }
              dropped.bad_package += built.bad_packages;
              dropped.skipped_package += built.skipped_packages;
            }
          },
        );
      };

      // Left to right, so the windows that finish are always a prefix; the first that cannot finish ends the read.
      const readWindow = async (type: FindingType | undefined, lo: number, to: number): Promise<boolean> => {
        if (halted) return false;
        const o = await readOne(type, lo, to);
        if (o.exhausted) {
          prefixEnd = to;
          return true;
        }
        if (o.stop === "PageBudget" && to - lo > minWindow) {
          const mid = lo + Math.floor((to - lo) / 2);
          if (!(await readWindow(type, lo, mid))) return false;
          return readWindow(type, mid, to);
        }
        // Unresolved: the receipt names it, the result lists it.
        absorb(receipt, o, { action: action(API.findings) });
        note(o.stop);
        unfinished.push({
          ...(type === undefined ? {} : { finding_type: type }),
          from: new Date(lo).toISOString(),
          to: new Date(to).toISOString(),
          stop: o.stop ?? "Error",
        });
        return false;
      };

      for (const type of types) {
        prefixEnd = undefined;
        const lo = sweeping ? Date.parse(SWEEP_FROM) : incrementalLo;
        const ok = await readWindow(type, lo, hi);
        if (!ok) allFinished = false;
        if (!sweeping && prefixEnd !== undefined) cursor = new Date(prefixEnd).toISOString();
        if (halted) break;
      }
      if (allFinished && !halted) {
        cursor = new Date(hi).toISOString();
        findingsDone = true;
      }
    }
  }

  // ---- The verdict ----
  let state: InspectorReadState;
  if (allDisabled) state = "not_enabled";
  else if (gaps.has("denied")) state = "denied";
  else if (gaps.has("budget")) state = "budget";
  else if (gaps.size > 0 || !coverageDone || !findingsDone) state = "partial";
  else state = "read";
  const read_complete = state === "not_enabled" || (state === "read" && coverageDone && findingsDone);

  const sweptOk = options.sweep === true && read_complete;
  // Only a read of every finding knows every place a package is installed.
  const everyFinding = findingsDone && (options.sweep === true || options.cursor === undefined);
  const rows = withInstallPaths([...packages.values()], everyFinding ? reported : []);
  return {
    receipt: receipt.finish(),
    account: ctx.account,
    region,
    members,
    status: status.sort(byKey),
    coverage: coverage.sort(byKey),
    filters: filters.sort(byKey),
    findings: [...findings.values()].sort(byKey),
    packages: rows.sort(byKey),
    aggregations: aggregations.sort((a, b) => (a.account < b.account ? -1 : a.account > b.account ? 1 : 0)),
    coverage_stats: coverageStats,
    state,
    gaps: [...gaps].map(([reason, count]) => ({ reason, count })),
    read_complete,
    unfinished,
    cursor,
    swept: sweptOk,
    dropped,
  };
}

// What the knowledge state needs about one resource from this read: "could not tell" unless the read finished.
export function scannerRead(
  result: Pick<Inspector2Result, "state" | "read_complete" | "coverage">,
  account: AccountId,
  resource: string,
): NonNullable<ResourceReads["scanners"]>[number] {
  const source = "inspector" as const;
  switch (result.state) {
    case "not_enabled":
      return { source, read: "off" };
    case "denied":
      return { source, read: "denied" };
    case "budget":
      return { source, read: "budget" };
    case "partial":
      return { source, read: "unfinished" };
    case "read":
      break;
  }
  if (!result.read_complete) return { source, read: "unfinished" };
  const rows = result.coverage.filter((c) => c.account === account && c.resource === resource);
  const row = rows.find((c) => c.scan_type === "PACKAGE") ?? rows[0];
  if (row === undefined) return { source, read: "complete", status: "NOT_COVERED" };
  return {
    source,
    read: "complete",
    status: row.scan_status === "ACTIVE" ? "ACTIVE" : row.reason,
    ...(row.last_scanned_at === undefined ? {} : { last_scanned_at: row.last_scanned_at }),
  };
}

// The raw items this read hands the normaliser, by evidence kind.
export function inspectorRawItems(
  result: Pick<Inspector2Result, "status" | "coverage" | "filters" | "findings" | "packages">,
): { kind: "insp.status" | "insp.coverage" | "insp.filter" | "insp.finding" | "sw.package"; raw: object }[] {
  return [
    ...result.status.map((raw) => ({ kind: "insp.status" as const, raw })),
    ...result.coverage.map((raw) => ({ kind: "insp.coverage" as const, raw })),
    ...result.filters.map((raw) => ({ kind: "insp.filter" as const, raw })),
    ...result.findings.map((raw) => ({ kind: "insp.finding" as const, raw })),
    ...result.packages.map((raw) => ({ kind: "sw.package" as const, raw })),
  ];
}

export { INSPECTOR_SCAN_REASONS };

/**
 * whether this read's Lambda coverage already gives every function's runtime and layers in the account, so
 * lambda:ListFunctions is not called there.
 */
export function inspectorCoversLambda(
  result: Pick<Inspector2Result, "state" | "read_complete" | "status" | "coverage">,
  account: AccountId,
): boolean {
  if (result.state !== "read" || !result.read_complete) return false;
  const st = result.status.find((s) => s.account === account);
  if (st === undefined || st.state !== "ENABLED" || st.lambda !== "ENABLED") return false;
  return result.coverage
    .filter((c) => c.account === account && c.resource_type === "AWS_LAMBDA_FUNCTION")
    .every((c) => lambdaRuntimeOfInspector(c.lambda_runtime) !== undefined);
}
