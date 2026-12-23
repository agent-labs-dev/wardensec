// The knowledge state of each running resource. Exactly one state per resource per run, computed by code from what each
// source's read returned, strongest first:

import type { IsoDateTime } from "../model/index.js";
import type { PlatformIdentityClass } from "./inventory.js";
import type { Ecosystem, OsEcosystem } from "./purl.js";

export const KNOWLEDGE_STATES = ["packages", "sbom", "scanner", "versions", "declared", "none"] as const;
export type KnowledgeState = (typeof KNOWLEDGE_STATES)[number];

export const NONE_REASONS = [
  "inspector_off",
  "inspector_not_scanning",
  "ssm_unmanaged",
  "inventory_stale",
  "registry_unscanned",
  "access_denied",
  "budget",
  "read_unfinished",
  "region_unread",
] as const;
export type NoneReason = (typeof NONE_REASONS)[number];

// When several reasons apply, the first in this order is the one shown: what blocked the read itself before what the
// customer could turn on.
const REASON_ORDER: readonly NoneReason[] = [
  "region_unread",
  "access_denied",
  "read_unfinished",
  "budget",
  "inspector_not_scanning",
  "inspector_off",
  "inventory_stale",
  "ssm_unmanaged",
  "registry_unscanned",
];

// Inspector's coverage scanStatus reason codes (inspector2 ListCoverage scanStatus.reason).
export const INSPECTOR_SCAN_REASONS = [
  "PENDING_INITIAL_SCAN",
  "ACCESS_DENIED",
  "INTERNAL_ERROR",
  "UNMANAGED_EC2_INSTANCE",
  "UNSUPPORTED_OS",
  "SCAN_ELIGIBILITY_EXPIRED",
  "RESOURCE_TERMINATED",
  "SUCCESSFUL",
  "NO_RESOURCES_FOUND",
  "IMAGE_SIZE_EXCEEDED",
  "SCAN_FREQUENCY_MANUAL",
  "SCAN_FREQUENCY_SCAN_ON_PUSH",
  "EC2_INSTANCE_STOPPED",
  "PENDING_DISABLE",
  "NO_INVENTORY",
  "STALE_INVENTORY",
  "EXCLUDED_BY_TAG",
  "UNSUPPORTED_RUNTIME",
  "UNSUPPORTED_MEDIA_TYPE",
  "UNSUPPORTED_CONFIG_FILE",
  "DEEP_INSPECTION_PACKAGE_COLLECTION_LIMIT_EXCEEDED",
  "DEEP_INSPECTION_DAILY_SSM_INVENTORY_LIMIT_EXCEEDED",
  "DEEP_INSPECTION_COLLECTION_TIME_LIMIT_EXCEEDED",
  "DEEP_INSPECTION_NO_INVENTORY",
  "AGENTLESS_INSTANCE_STORAGE_LIMIT_EXCEEDED",
  "AGENTLESS_INSTANCE_COLLECTION_TIME_LIMIT_EXCEEDED",
  "PENDING_REVIVAL_SCAN",
  "UNSUPPORTED_LANGUAGE",
] as const;
export type ScanReason = (typeof INSPECTOR_SCAN_REASONS)[number] | "OTHER";

export function scanReason(value: unknown): ScanReason {
  return typeof value === "string" && (INSPECTOR_SCAN_REASONS as readonly string[]).includes(value)
    ? (value as ScanReason)
    : "OTHER";
}

export type RunningKind = "instance" | "image" | "ecs_task" | "lambda" | "cluster" | "engine";

// What one run's reads returned for one resource. A source that was not consulted is absent.
export interface ResourceReads {
  resource: string;
  kind: RunningKind;
  // The account and region (or cluster) the resource lives in was read this run at all.
  region_read: boolean;
  ssm?: {
    read: "complete" | "unfinished" | "denied" | "budget" | "stale" | "unmanaged";
    // The instance's OS package manager, from AWS:InstanceInformation.
    ecosystem?: Exclude<OsEcosystem, "windows"> | undefined;
    windows?: boolean | undefined;
    captured_at?: IsoDateTime | undefined;
  };
  sbom?: { read: "complete" | "unfinished" | "denied"; exported_at?: IsoDateTime | undefined };
  scanners?: readonly {
    source: "inspector" | "ecr_basic";
    // "budget": the scanner's listing stopped on a call, byte or time budget: "could not tell: budget".
    read: "complete" | "unfinished" | "denied" | "off" | "budget";
    // "ACTIVE" when the scanner covers and scans the resource; otherwise the scan status reason.
    status?: string | undefined;
    last_scanned_at?: IsoDateTime | undefined;
  }[];
  versions?: readonly {
    identity_class: PlatformIdentityClass;
    read: "complete" | "unfinished" | "denied";
    from: "aws" | "node" | "instance";
  }[];
  declared?: boolean;
  // Images only: false when the registry has neither basic nor enhanced scanning.
  registry_scanning?: boolean;
}

export interface Knowledge {
  resource: string;
  kind: RunningKind;
  state: KnowledgeState;
  reason?: NoneReason;
  scan_status?: ScanReason;
  // Capture, export or latest scan time behind the state.
  at?: IsoDateTime;
  reported_by?: "instance" | "node";
  authoritative: { ecosystems: Ecosystem[]; platforms: PlatformIdentityClass[] };
}

const SSM_RANK = { complete: 0, budget: 1, stale: 2, unmanaged: 3, unfinished: 4, denied: 5 } as const;
const SBOM_RANK = { complete: 0, unfinished: 1, denied: 2 } as const;

// Two reads of one resource in one run (two pages, two regions' views) merge conservatively: the weaker SSM and SBOM
// outcome wins, and every scanner and version read is kept.
function merge(a: ResourceReads, b: ResourceReads): ResourceReads {
  const ssm =
    a.ssm === undefined
      ? b.ssm
      : b.ssm === undefined
        ? a.ssm
        : SSM_RANK[b.ssm.read] > SSM_RANK[a.ssm.read]
          ? b.ssm
          : a.ssm;
  const sbom =
    a.sbom === undefined
      ? b.sbom
      : b.sbom === undefined
        ? a.sbom
        : SBOM_RANK[b.sbom.read] > SBOM_RANK[a.sbom.read]
          ? b.sbom
          : a.sbom;
  return {
    resource: a.resource,
    kind: a.kind,
    region_read: a.region_read && b.region_read,
    ...(ssm === undefined ? {} : { ssm }),
    ...(sbom === undefined ? {} : { sbom }),
    scanners: [...(a.scanners ?? []), ...(b.scanners ?? [])],
    versions: [...(a.versions ?? []), ...(b.versions ?? [])],
    declared: a.declared === true || b.declared === true,
    ...(a.registry_scanning === false || b.registry_scanning === false ? { registry_scanning: false } : {}),
  };
}

const latest = (ts: (string | undefined)[]): string | undefined =>
  ts
    .filter((t): t is string => t !== undefined)
    .sort()
    .at(-1);

function noneReason(r: ResourceReads): { reason: NoneReason; scan_status?: ScanReason } {
  const applies = new Map<NoneReason, ScanReason | undefined>();
  const add = (reason: NoneReason, s?: ScanReason): void => {
    if (!applies.has(reason)) applies.set(reason, s);
  };
  if (!r.region_read) add("region_unread");
  const ssm = r.ssm?.read;
  if (ssm === "denied") add("access_denied");
  if (ssm === "unfinished") add("read_unfinished");
  if (ssm === "budget") add("budget");
  if (ssm === "stale") add("inventory_stale");
  if (ssm === "unmanaged") add("ssm_unmanaged");
  if (r.sbom?.read === "denied") add("access_denied");
  if (r.sbom?.read === "unfinished") add("read_unfinished");
  for (const s of r.scanners ?? []) {
    if (s.read === "denied") add("access_denied");
    else if (s.read === "unfinished") add("read_unfinished");
    else if (s.read === "budget") add("budget");
    else if (s.read === "off") add(s.source === "inspector" ? "inspector_off" : "registry_unscanned");
    else if (s.status !== "ACTIVE") {
      if (s.source === "inspector") add("inspector_not_scanning", scanReason(s.status));
      else add("registry_unscanned");
    }
  }
  for (const v of r.versions ?? []) {
    if (v.read === "denied") add("access_denied");
    if (v.read === "unfinished") add("read_unfinished");
  }
  if (r.kind === "image" && r.registry_scanning === false) add("registry_unscanned");
  for (const reason of REASON_ORDER) {
    if (applies.has(reason)) {
      const s = applies.get(reason);
      return s === undefined ? { reason } : { reason, scan_status: s };
    }
  }
  // Nothing was read and nothing said why: the read did not happen.
  return { reason: "read_unfinished" };
}

function authorityOf(r: ResourceReads): Knowledge["authoritative"] {
  const ecosystems: Ecosystem[] = [];
  const platforms: PlatformIdentityClass[] = [];
  if (!r.region_read) return { ecosystems, platforms };
  if (r.ssm?.read === "complete" && r.ssm.captured_at !== undefined) {
    if (r.ssm.ecosystem !== undefined) ecosystems.push(r.ssm.ecosystem);
    if (r.ssm.windows === true) ecosystems.push("windows");
  }
  for (const v of r.versions ?? []) {
    if (v.read === "complete" && v.from === "aws" && !platforms.includes(v.identity_class))
      platforms.push(v.identity_class);
  }
  return { ecosystems: ecosystems.sort(), platforms: platforms.sort() };
}

function stateOf(r: ResourceReads): Knowledge {
  const authoritative = authorityOf(r);
  const base = { resource: r.resource, kind: r.kind, authoritative };
  const none = (): Knowledge => ({ ...base, state: "none", ...noneReason(r) });
  if (!r.region_read) return none();
  const ssm = r.ssm;
  if (
    ssm?.read === "complete" &&
    ssm.captured_at !== undefined &&
    (ssm.ecosystem !== undefined || ssm.windows === true)
  ) {
    return { ...base, state: "packages", at: ssm.captured_at, reported_by: "instance" };
  }
  if (r.sbom?.read === "complete" && r.sbom.exported_at !== undefined)
    return { ...base, state: "sbom", at: r.sbom.exported_at };
  const scanning = (r.scanners ?? []).filter(
    (s) => s.read === "complete" && s.status === "ACTIVE" && s.last_scanned_at !== undefined,
  );
  if (scanning.length > 0) {
    const at = latest(scanning.map((s) => s.last_scanned_at));
    return { ...base, state: "scanner", ...(at === undefined ? {} : { at }) };
  }
  const versions = (r.versions ?? []).filter((v) => v.read === "complete");
  if (versions.length > 0) {
    const selfReported = versions.every((v) => v.from !== "aws");
    const reporter = versions.some((v) => v.from === "node") ? "node" : "instance";
    return { ...base, state: "versions", ...(selfReported ? { reported_by: reporter } : {}) };
  }
  if (r.declared === true) return { ...base, state: "declared" };
  return none();
}

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

// One Knowledge per distinct resource, sorted by resource (byte order), whatever the input order.
export function knowledgeStates(reads: readonly ResourceReads[]): Knowledge[] {
  const by = new Map<string, ResourceReads>();
  for (const r of reads) {
    const prev = by.get(r.resource);
    by.set(r.resource, prev === undefined ? r : merge(prev, r));
  }
  return [...by.values()].sort((a, b) => byteOrder(a.resource, b.resource)).map(stateOf);
}

// Whether a source finished a complete list of this ecosystem on this resource: the only ground for "not affected" by
// absence.
export function authoritativeFor(k: Knowledge, ecosystem: Ecosystem): boolean {
  return k.authoritative.ecosystems.includes(ecosystem);
}

// The reason as the design writes it: `inspector_not_scanning:<scanStatus>` or the bare reason.
export function reasonLabel(k: Knowledge): string | undefined {
  if (k.reason === undefined) return undefined;
  return k.reason === "inspector_not_scanning" ? `${k.reason}:${k.scan_status ?? "OTHER"}` : k.reason;
}
