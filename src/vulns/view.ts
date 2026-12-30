// What the vulnerability rules read. `needReceipts` turns the cells into the receipts a rule's needs are judged on, so
// a source that did not read leaves its checks UNOBSERVED at that scope, never clean.

import { z } from "zod";
import {
  AccountId,
  ClusterName,
  Eid,
  type EvidenceKind,
  type Finding,
  IsoDate,
  IsoDateTime,
  type ReceiptReason,
  type ReceiptStatus,
  RegionOrGlobal,
  Tid,
} from "../model/index.js";
import { CELL_STATUSES } from "../rules/coverage/cells.js";
import { VulnMatch } from "./match/shape.js";
import type { Lifecycle, RankFacts } from "./rank.js";
import { RECEIPT_SOURCES, type ReceiptSource, type VulnCell } from "./receipts.js";

const Count = z.number().int().nonnegative();

/** The facts of 5.1 the rules and the rank read, as closed values. `here` keeps only the refs of its evidence. */
export const VulnFacts = z.strictObject({
  exploited: z.enum(["here", "wild", "public", "none"]),
  /**
   * Only when exploited is here: what the feed alone says (wild, public or none), so the present state of a match whose
   * every sign here is from before the install watched is still judged.
   */
  exploited_by_feed: z.enum(["wild", "public", "none"]).optional(),
  strength: z.enum(["here", "kev", "curated", "public", "epss", "none"]),
  exposure: z.enum(["internet", "inside", "unknown", "not_running"]),
  exposure_reason: z.enum(["graph_incomplete", "network_unread", "targets_unread"]).optional(),
  power: z.enum(["admin_or_jewel", "data", "little"]),
  impact: z.enum(["takeover", "partial", "unknown"]),
  running: z.enum(["running", "stopped", "registry_only"]),
  network_vector: z.boolean(),
  /** EPSS in thousandths. */
  epss: Count.max(1000),
  malicious: z.enum(["artefact", "name_only"]).nullable(),
  /** The records of the post-exploitation evidence behind `here` (a GuardDuty record, a V-029 event), at most 8. */
  here: z.array(z.union([Eid, Tid])).max(8),
  /** The records the exposure and power facts stand on (load balancer, security group, role), at most 8: a finding cites them. */
  path: z.array(Eid).max(8),
});
export type VulnFacts = z.infer<typeof VulnFacts>;

export const VulnLifecycle = z.strictObject({
  eos_no_fixes: z.boolean().optional(),
  eos_soon_or_past: z.boolean().optional(),
  aws_update_waiting: z.boolean().optional(),
});

/** One match, with what ranking needs. */
export const VulnItem = z.strictObject({
  match: VulnMatch,
  /** The record the finding cites: the resource's inventory row (sw.package, sw.platform, sw.image) or Inspector's. */
  eid: Eid,
  facts: VulnFacts,
  life: VulnLifecycle.optional(),
  /** The advisory group (aliases joined along trusted edges, 3.5): one NEW_TODAY finding per group. */
  group: z.string().regex(/^[A-Za-z0-9._:-]{1,64}$/),
  /** When the group's first record reached the feed. */
  first_in_feed: IsoDateTime,
  /** Held by a surge: shown in its band, no notice and no case. */
  held: z.boolean(),
  /** An estate-side source agrees (src/vulns/hold.ts corroborated). */
  corroborated: z.boolean(),
  fix_available: z.boolean(),
});
export type VulnItem = z.infer<typeof VulnItem>;

/** An Inspector code-scanning finding on a Lambda function, with the impact its CWE gives (src/vulns/cwe.ts). */
export const VulnCodeItem = z.strictObject({
  eid: Eid,
  facts: VulnFacts,
  fix_available: z.boolean(),
});
export type VulnCodeItem = z.infer<typeof VulnCodeItem>;

// ---- lifecycle and AWS updates (V-048, V-049) ----

export const LIFE_CHECKS = [
  "EKS_SUPPORT",
  "EKS_UPGRADE_BLOCKED",
  "ENGINE_SUPPORT",
  "RUNTIME_DEPRECATED",
  "OS_END_OF_LIFE",
  "AMI_OLD",
  "IMAGE_STALE",
] as const;
export type LifeCheck = (typeof LIFE_CHECKS)[number];

/** "Within 90 days of the end of support" (V-048): the window every lifecycle check opens in. */
export const SUPPORT_WINDOW_DAYS = 90;

export const LIFE_PRODUCTS = [
  "eks",
  "rds",
  "aurora",
  "docdb",
  "neptune",
  "elasticache",
  "memorydb",
  "opensearch",
  "msk",
  "mq",
  "lambda",
  "beanstalk",
  "os",
  "ami",
  "image",
] as const;

/** One lifecycle fact of one resource, with the record it stands on. */
export const VulnLifeFact = z.strictObject({
  eid: Eid,
  check: z.enum(LIFE_CHECKS),
  product: z.enum(LIFE_PRODUCTS),
  source: z.enum(["aws", "feed"]),
  /** End of standard support, the deprecation date or the end-of-life date. */
  support_ends: IsoDate.optional(),
  /** End of extended support, or the retirement date. */
  extended_ends: IsoDate.optional(),
  /** Extended support is the state now (and billing, where it bills). */
  in_extended: z.boolean().optional(),
  /** AWS marks it deprecated (a runtime, a platform, an engine version, an AMI). */
  deprecated: z.boolean().optional(),
  exposure: z.enum(["internet", "inside", "unknown", "not_running"]),
  /** An AMI's creation time, an image's push time. */
  since: IsoDateTime.optional(),
  /** Running images only: how many high matches have a fix. */
  fixable_high: Count.optional(),
});
export type VulnLifeFact = z.infer<typeof VulnLifeFact>;

/** AWS's own pending updates and Patch Manager's missing patches, as typed records (src/vulns/aws-updates.ts). */
export const VulnUpdate = z.discriminatedUnion("check", [
  z.strictObject({
    eid: Eid,
    check: z.literal("CACHE_SECURITY_UPDATE"),
    service: z.enum(["elasticache", "memorydb"]),
    severity: z.enum(["critical", "important", "medium", "low"]).nullable(),
    recommended_apply_by: IsoDateTime.nullable(),
  }),
  z.strictObject({
    eid: Eid,
    check: z.literal("DB_MAINTENANCE_PENDING"),
    action: z.enum(["system-update", "db-upgrade", "os-upgrade"]),
    forced_apply_date: IsoDateTime.nullable(),
  }),
  z.strictObject({
    eid: Eid,
    check: z.literal("SEARCH_SOFTWARE_UPDATE"),
    automated_update_date: IsoDateTime.nullable(),
  }),
  z.strictObject({
    eid: Eid,
    check: z.literal("PATCHES_MISSING"),
    /** How many missing security patches Patch Manager reports on the instance. */
    patches: Count,
    /** The facts of the advisories the patches' CVE ids join, at most 25: ranked by 5.2 like any match. */
    cves: z.array(VulnFacts).max(25),
  }),
]);
export type VulnUpdate = z.infer<typeof VulnUpdate>;

// ---- blind spots (V-050) ----

/** Why a resource's software is not known (src/vulns/knowledge.ts NONE_REASONS) or a match is not seen (LOST_SIGHT). */
export const BLIND_NONE_REASONS = [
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
export const BLIND_LOST = ["coverage_lapsed", "no_knowledge", "read_unfinished", "not_seen"] as const;

/**
 * One resource the scanner cannot see into, or one thing it can see less of than it did. V-050 groups these per
 * account, region and option; the rows never become findings of their own.
 */
export const VulnBlindRow = z.discriminatedUnion("row", [
  z.strictObject({
    row: z.literal("none"),
    eid: Eid,
    resource: z.enum(["instance", "image", "ecs_task", "lambda", "cluster", "engine"]),
    reason: z.enum(BLIND_NONE_REASONS),
    /** Inspector's scan status reason, for inspector_not_scanning. */
    scan_status: z
      .string()
      .regex(/^[A-Z0-9_]{1,64}$/)
      .optional(),
    reach: z.boolean(),
  }),
  z.strictObject({
    row: z.literal("lost"),
    eid: Eid,
    lost: z.enum(BLIND_LOST),
    fix_now: z.boolean(),
    reach: z.boolean(),
  }),
  z.strictObject({ row: z.literal("suppressed"), eid: Eid, reach: z.boolean() }),
]);
export type VulnBlindRow = z.infer<typeof VulnBlindRow>;

export const VulnCellView = z.strictObject({
  cell: z.enum(RECEIPT_SOURCES.map((s) => `vuln.${s}`) as [string, ...string[]]),
  account: AccountId,
  region: RegionOrGlobal.optional(),
  cluster: ClusterName.optional(),
  status: z.enum(CELL_STATUSES),
  resources_seen: z.number().int().nonnegative().optional(),
  /** The oldest scan or capture behind the cell (receipts.ts `oldest_scan`): INVENTORY_STALE reads its age. */
  oldest_scan: IsoDateTime.optional(),
});

export type VulnCellView = z.infer<typeof VulnCellView>;

export const VulnView = z.strictObject({
  items: z.array(VulnItem),
  code: z.array(VulnCodeItem),
  cells: z.array(VulnCellView),
  /** V-048: lifecycle facts. Absent when the run built none. */
  lifecycle: z.array(VulnLifeFact).optional(),
  /** V-049: pending AWS updates and missing patches. */
  updates: z.array(VulnUpdate).optional(),
  /** V-050: the resources and matches the scanner cannot see into. */
  blind: z.array(VulnBlindRow).optional(),
});
export type VulnView = z.infer<typeof VulnView>;

/** The evidence kinds the vulnerability rules need, and the receipt sources that vouch for each. */
export const VULN_NEED_SOURCES: Readonly<Partial<Record<EvidenceKind, readonly ReceiptSource[]>>> = {
  "sw.package": ["inspector", "ecr", "ssm", "sbom", "lambda"],
  "sw.platform": ["eks", "data", "cache", "search", "ami", "beanstalk", "self", "ssm"],
  "sw.image": ["images", "ecr"],
  "insp.status": ["inspector"],
  "insp.coverage": ["inspector"],
  "insp.filter": ["inspector"],
  "insp.finding": ["inspector"],
};

// The inventory sources a check can depend on, shared by evaluation, closure and the digest gate.
export const CHECK_SOURCES = {
  EKS_SUPPORT: ["eks"],
  EKS_UPGRADE_BLOCKED: ["eks"],
  // The managed engines are read by two collectors: RDS, Aurora, DocumentDB, Neptune, MSK and MQ under `data`, the
  // caches and OpenSearch under cells of their own.
  ENGINE_SUPPORT: ["data", "cache", "search"],
  RUNTIME_DEPRECATED: ["lambda", "beanstalk"],
  OS_END_OF_LIFE: ["ssm"],
  AMI_OLD: ["ami"],
  IMAGE_STALE: ["images"],

  // ElastiCache and MemoryDB, and OpenSearch, are read under cells of their own; an RDS read never vouches for them.
  CACHE_SECURITY_UPDATE: ["cache"],
  DB_MAINTENANCE_PENDING: ["data"],
  SEARCH_SOFTWARE_UPDATE: ["search"],
  PATCHES_MISSING: ["ssm"],

  INSPECTOR_NOT_ENABLED: ["inspector"],
  INSPECTOR_OFF: ["inspector"],
  INSPECTOR_NOT_SCANNING: ["inspector"],
  ECR_SCANNING_OFF: ["ecr", "images"],
  IMAGE_UNSCANNED_REGISTRY: ["images"],
  INSTANCE_NOT_MANAGED: ["ssm"],
  INVENTORY_STALE: ["ssm", "inspector"],
  VISIBILITY_LOST: ["eks", "data", "cache", "search", "inspector", "ssm"],
  SCANNER_SUPPRESSED: ["inspector"],
} as const satisfies Readonly<Record<string, readonly ReceiptSource[]>>;

/**
 * The lifecycle and pending-update checks that no step of the run builds rows for yet. Their inventory source can read in
 * full and the check still judges nothing, so each is unobserved until its rows are built; remove one with its producer.
 */
export const CHECKS_WITHOUT_ROWS: ReadonlySet<string> = new Set<LifeCheck | VulnUpdate["check"]>([
  "RUNTIME_DEPRECATED",
  "OS_END_OF_LIFE",
  "AMI_OLD",
  "IMAGE_STALE",
  "PATCHES_MISSING",
]);

function sourcesFor(f: Finding): readonly ReceiptSource[] {
  const check = String(f.facts.check);
  if (check === "ENGINE_SUPPORT") {
    if (f.facts.product === "elasticache" || f.facts.product === "memorydb") return ["cache"];
    return f.facts.product === "opensearch" ? ["search"] : ["data"];
  }
  if (check === "RUNTIME_DEPRECATED") return f.facts.product === "beanstalk" ? ["beanstalk"] : ["lambda"];
  if (check === "INVENTORY_STALE" && (f.facts.option === "ssm" || f.facts.option === "inspector"))
    return [f.facts.option];
  if (Object.hasOwn(CHECK_SOURCES, check)) return CHECK_SOURCES[check as keyof typeof CHECK_SOURCES];
  if (check === "CODE_WEAKNESS") return ["inspector"];
  const source = f.facts.package_source ?? f.facts.source;
  if (source === "inspector" || source === "ssm" || source === "sbom") return [source];
  if (source === "ecr_basic") return ["ecr"];
  if (source === "declared") return ["images"];
  if (f.facts.image_registry_class) return ["images"];
  switch (f.facts.platform_class) {
    case "k8s":
      return ["eks"];
    case "ami":
      return ["ami"];
    case "os":
    case "distro_kernel":
      return ["ssm"];
    case "aws_engine": {
      const possible: ReceiptSource[] = ["data", "cache", "search", "eks", "lambda", "beanstalk"];
      const producer = possible.find((s) => s === f.facts.platform_source);
      // Older boards lack the API-derived source. Only a complete read of all candidates can retire them.
      return producer ? [producer] : possible;
    }
    default:
      return [];
  }
}

const INVENTORY_RULES = new Set<string>(["V-046", "V-047", "V-048", "V-049", "V-050"]);
// One check of V-024 rests on the Inspector status read; the rest of the rule on ordinary collectors.
const judgedByInventory = (f: Finding): boolean =>
  INVENTORY_RULES.has(f.rule_id) || (f.rule_id === "V-024" && f.facts.check === "INSPECTOR_OFF");

// Undefined denotes an ordinary collector. A missing, ambiguous or incomplete inventory proof is null.
export function inventoryScopes(f: Finding, cells: readonly VulnCellView[] | undefined): string[] | null | undefined {
  if (!judgedByInventory(f)) return undefined;
  const sources = sourcesFor(f);
  if (!cells || !sources.length) return null;
  const scopes: string[] = [];
  for (const source of sources) {
    const cell = `vuln.${source}`;
    const matches = cells.filter(
      (c) =>
        c.cell === cell &&
        c.account === f.account &&
        c.cluster === f.cluster &&
        (f.cluster ? f.region === undefined || c.region === f.region : c.region === f.region),
    );
    if (matches.length !== 1 || matches[0]?.status !== "OK") return null;
    scopes.push(`${cell}|${f.account}|${f.cluster ?? f.region}`);
  }
  return scopes;
}

export function isVulnNeed(need: string): boolean {
  return Object.hasOwn(VULN_NEED_SOURCES, need);
}

/** A receipt as the engine reads one: the fields needsOf, the invariants and the coverage view use. */
export interface NeedReceipt {
  readonly status: ReceiptStatus;
  readonly account: AccountId;
  readonly region?: RegionOrGlobal;
  readonly cluster?: ClusterName;
  readonly reason?: ReceiptReason;
  readonly declared?: undefined;
}

const RANK: Readonly<Record<VulnCell["status"], number>> = {
  OK: 0,
  PARTIAL: 1,
  CAPPED: 2,
  SKIPPED: 3,
  EXCLUDED: 3,
  STARVED: 4,
  SUSPECT_ZERO: 4,
  DENIED: 5,
  FAILED: 5,
  MISSING: 6,
};

/** A cell's status as a receipt's: the pair the engine's coverage lines and a rule's own gaps carry. */
export function receiptStatus(s: VulnCell["status"]): { status: ReceiptStatus; reason?: ReceiptReason } {
  switch (s) {
    case "OK":
      return { status: "OK" };
    case "PARTIAL":
      return { status: "PARTIAL" };
    case "CAPPED":
    case "STARVED":
      return { status: "PARTIAL", reason: "BudgetExhausted" };
    case "DENIED":
      return { status: "FAILED", reason: "AccessDenied" };
    case "SKIPPED":
    case "EXCLUDED":
      return { status: "SKIPPED", reason: "ByPolicy" };
    case "SUSPECT_ZERO":
      return { status: "SUSPECT_ZERO" };
    default:
      return { status: "FAILED", reason: "ReadFailed" };
  }
}

/** The receipts a need is judged on, one per scope: the best state among the sources that vouch for the need there. */
export function needReceipts(view: VulnView | undefined, need: EvidenceKind): NeedReceipt[] {
  const sources = VULN_NEED_SOURCES[need];
  if (sources === undefined) return [];
  const best = new Map<
    string,
    { account: AccountId; region?: RegionOrGlobal; cluster?: ClusterName; s: VulnCell["status"] }
  >();
  for (const c of view?.cells ?? []) {
    if (!sources.includes(c.cell.slice("vuln.".length) as ReceiptSource)) continue;
    const key = `${c.account}\u0000${c.cluster ?? c.region ?? ""}`;
    // An off response is a successful status read and supplies no scan coverage.
    const status = need === "insp.status" && c.status === "SKIPPED" ? "OK" : c.status;
    const have = best.get(key);
    if (have === undefined || RANK[status] < RANK[have.s]) {
      best.set(key, {
        account: c.account,
        ...(c.cluster === undefined ? {} : { cluster: c.cluster }),
        ...(c.region === undefined ? {} : { region: c.region }),
        s: status,
      });
    }
  }
  return [...best.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([, v]) => ({
      account: v.account,
      ...(v.cluster === undefined ? {} : { cluster: v.cluster }),
      ...(v.region === undefined ? {} : { region: v.region }),
      ...receiptStatus(v.s),
    }));
}

/** The shape rank.ts reads, from the view's closed facts. */
export function factsOfView(f: VulnFacts): RankFacts {
  return {
    exploited: f.exploited,
    exposure: f.exposure,
    ...(f.exposure_reason === undefined ? {} : { exposure_reason: f.exposure_reason }),
    power: f.power,
    impact: f.impact,
    running: f.running,
    malicious: f.malicious,
  };
}

export function lifecycleOf(l: z.infer<typeof VulnLifecycle> | undefined): Lifecycle {
  return {
    ...(l?.eos_no_fixes === undefined ? {} : { eos_no_fixes: l.eos_no_fixes }),
    ...(l?.eos_soon_or_past === undefined ? {} : { eos_soon_or_past: l.eos_soon_or_past }),
    ...(l?.aws_update_waiting === undefined ? {} : { aws_update_waiting: l.aws_update_waiting }),
  };
}
