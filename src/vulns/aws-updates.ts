// AWS's own pending updates as typed records (7 V-049).

import type { IsoDateTime } from "../model/index.js";
import { isStrictAwsVersion } from "./inventory.js";

export const UPDATE_CHECKS = ["CACHE_SECURITY_UPDATE", "DB_MAINTENANCE_PENDING", "SEARCH_SOFTWARE_UPDATE"] as const;
export type UpdateCheck = (typeof UPDATE_CHECKS)[number];

export const CACHE_SERVICES = ["elasticache", "memorydb"] as const;
export type CacheService = (typeof CACHE_SERVICES)[number];

// ElastiCache grades a service update; MemoryDB does not.
export const AWS_SEVERITIES = ["critical", "important", "medium", "low"] as const;
export type AwsSeverity = (typeof AWS_SEVERITIES)[number];

// The update types the cache check reads. An `engine-update` is not a security update and is not a record.
export const CACHE_UPDATE_TYPES = ["security-update"] as const;

// Update-action statuses that mean the update is still to be applied on that resource.
export const CACHE_PENDING_STATUSES = ["not-applied", "waiting-to-start", "scheduling", "scheduled"] as const;
export type CachePendingStatus = (typeof CACHE_PENDING_STATUSES)[number];

// RDS pending-maintenance action types the DB check reads (a closed set; AWS has others, such as certificate rotation).
export const RDS_ACTION_TYPES = ["system-update", "db-upgrade", "os-upgrade"] as const;
export type RdsActionType = (typeof RDS_ACTION_TYPES)[number];
export const RDS_OPT_IN_STATUSES = ["immediate", "next-maintenance", "opt-in", "undo-opt-in"] as const;
export type RdsOptInStatus = (typeof RDS_OPT_IN_STATUSES)[number];

// OpenSearch ServiceSoftwareOptions.UpdateStatus.
export const SEARCH_UPDATE_STATUSES = [
  "PENDING_UPDATE",
  "IN_PROGRESS",
  "COMPLETED",
  "NOT_ELIGIBLE",
  "ELIGIBLE",
  "ABORTED",
] as const;
export type SearchUpdateStatus = (typeof SEARCH_UPDATE_STATUSES)[number];

const has = <T extends string>(list: readonly T[], v: unknown): v is T =>
  typeof v === "string" && (list as readonly string[]).includes(v);

export function isoOf(v: unknown): IsoDateTime | null {
  if (!(v instanceof Date) || Number.isNaN(v.getTime())) return null;
  return v.toISOString() as IsoDateTime;
}

// A name AWS wrote for a service update ("elc-20240315-001", "memorydb-20240301"): lower-case token characters.
export function updateNameOrNull(v: unknown): string | null {
  if (typeof v !== "string" || v.length === 0 || v.length > 64) return null;
  for (let i = 0; i < v.length; i++) {
    const c = v.charCodeAt(i);
    const ok = (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c === 0x2d || c === 0x5f || c === 0x2e;
    if (!ok) return null;
  }
  return v;
}

function versionOrNull(v: unknown): string | null {
  return isStrictAwsVersion(v) ? v : null;
}

function refOk(v: unknown): v is string {
  return typeof v === "string" && v !== "" && v.length <= 512;
}

export interface CacheSecurityUpdate {
  check: "CACHE_SECURITY_UPDATE";
  service: CacheService;
  // The replication group, cache cluster or MemoryDB cluster: untrusted, keyed and handled by the normaliser.
  resource: string;
  update_name: string;
  // AWS's severity (ElastiCache only); null when AWS gave none.
  severity: AwsSeverity | null;
  recommended_apply_by: IsoDateTime | null;
  // ElastiCache: applied automatically after the recommended date. MemoryDB: the date AWS starts applying it.
  auto_update_after_apply_by: boolean | null;
  auto_update_start: IsoDateTime | null;
  action_status: CachePendingStatus | null;
}

export interface CacheUpdateRow {
  service: CacheService;
  resource: unknown;
  update_name: unknown;
  type: unknown;
  severity?: unknown;
  recommended_apply_by?: unknown;
  auto_update_after_apply_by?: unknown;
  auto_update_start?: unknown;
  action_status: unknown;
}

// A security update still to apply: type security-update and a pending status. Anything else is not a record.
export function cacheSecurityUpdate(row: CacheUpdateRow): CacheSecurityUpdate | null {
  if (!has(CACHE_SERVICES, row.service) || !refOk(row.resource)) return null;
  if (!has(CACHE_UPDATE_TYPES, row.type) || !has(CACHE_PENDING_STATUSES, row.action_status)) return null;
  const name = updateNameOrNull(row.update_name);
  if (name === null) return null;
  return {
    check: "CACHE_SECURITY_UPDATE",
    service: row.service,
    resource: row.resource,
    update_name: name,
    severity: has(AWS_SEVERITIES, row.severity) ? row.severity : null,
    recommended_apply_by: isoOf(row.recommended_apply_by),
    auto_update_after_apply_by:
      typeof row.auto_update_after_apply_by === "boolean" ? row.auto_update_after_apply_by : null,
    auto_update_start: isoOf(row.auto_update_start),
    action_status: row.action_status,
  };
}

export interface DbMaintenancePending {
  check: "DB_MAINTENANCE_PENDING";
  resource: string;
  action: RdsActionType;
  auto_applied_after: IsoDateTime | null;
  forced_apply_date: IsoDateTime | null;
  current_apply_date: IsoDateTime | null;
  opt_in_status: RdsOptInStatus | null;
}

export interface DbMaintenanceRow {
  resource: unknown;
  action: unknown;
  auto_applied_after?: unknown;
  forced_apply_date?: unknown;
  current_apply_date?: unknown;
  opt_in_status?: unknown;
}

export function dbMaintenancePending(row: DbMaintenanceRow): DbMaintenancePending | null {
  if (!refOk(row.resource) || !has(RDS_ACTION_TYPES, row.action)) return null;
  return {
    check: "DB_MAINTENANCE_PENDING",
    resource: row.resource,
    action: row.action,
    auto_applied_after: isoOf(row.auto_applied_after),
    forced_apply_date: isoOf(row.forced_apply_date),
    current_apply_date: isoOf(row.current_apply_date),
    opt_in_status: has(RDS_OPT_IN_STATUSES, row.opt_in_status) ? row.opt_in_status : null,
  };
}

export interface SearchSoftwareUpdate {
  check: "SEARCH_SOFTWARE_UPDATE";
  resource: string;
  update_status: SearchUpdateStatus | null;
  current_version: string | null;
  new_version: string | null;
  // AWS scheduled an automatic update: the date, or null when none is scheduled.
  automated_update_date: IsoDateTime | null;
}

export interface SearchUpdateRow {
  resource: unknown;
  update_available: unknown;
  update_status?: unknown;
  current_version?: unknown;
  new_version?: unknown;
  automated_update_date?: unknown;
}

// Only a domain whose ServiceSoftwareOptions says UpdateAvailable is a record.
export function searchSoftwareUpdate(row: SearchUpdateRow): SearchSoftwareUpdate | null {
  if (!refOk(row.resource) || row.update_available !== true) return null;
  return {
    check: "SEARCH_SOFTWARE_UPDATE",
    resource: row.resource,
    update_status: has(SEARCH_UPDATE_STATUSES, row.update_status) ? row.update_status : null,
    current_version: versionOrNull(row.current_version),
    new_version: versionOrNull(row.new_version),
    automated_update_date: isoOf(row.automated_update_date),
  };
}

export type PendingAwsUpdate = CacheSecurityUpdate | DbMaintenancePending | SearchSoftwareUpdate;
