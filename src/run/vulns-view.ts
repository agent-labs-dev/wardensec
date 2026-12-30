import { createHash } from "node:crypto";
import { z } from "zod";
import type { Advisory } from "../advisories/format.js";
import type { DataEngineFact } from "../collectors/aws/dataservices.js";
import type { EksClusterSummary } from "../collectors/aws/eks.js";
import type { RdsEngineFact } from "../collectors/aws/rds-versions.js";
import type { CaseId } from "../intel/cases.js";
import { declaredKinds } from "../model/evidence.js";
import {
  AccountId,
  type CollectorReceipt,
  type Eid,
  ENDPOINT_NOT_OPEN,
  type EvidenceRecord,
  eidFor,
  IsoDateTime,
  Region,
} from "../model/index.js";
import type { KnowledgeRecord } from "../model/knowledge.js";
import { stateKeys } from "../model/manifest.js";
import { errorInfo } from "../obs/errors.js";
import { guardDutyActivityAt } from "../rules/build.js";
import type { RunObjectEntry } from "../state/rc.js";
import type { DbMaintenancePending, PendingAwsUpdate } from "../vulns/aws-updates.js";
import type { ExposureUnknownReason, FactInput } from "../vulns/facts.js";
import { ecsImageTasks, guardDutyInstance, guardDutyWorkload } from "../vulns/here.js";
import { type PackageRaw, type PlatformRaw, platformKey } from "../vulns/inventory.js";
import { dataLifeFact, eksLifeFacts, rdsLifeFact } from "../vulns/lifecycle.js";
import { packageWants } from "../vulns/match/distro.js";
import type { VulnMatch } from "../vulns/match/index.js";
import { platformOfMatch } from "../vulns/open.js";
import type { PurlIdentity } from "../vulns/purl.js";
import { VulnInventoryDoc, VulnViewDoc } from "../vulns/read.js";
import { versionsFor } from "../vulns/versions/index.js";
import {
  type VulnBlindRow,
  type VulnCellView,
  type VulnItem,
  type VulnLifeFact,
  type VulnUpdate,
  VulnView,
} from "../vulns/view.js";
import { buildItem, type RefEvidence, updateItem } from "../vulns/view-build.js";
import type { Composition } from "./composition.js";
import { compositionOf } from "./composition.js";
import type { RunArtifacts, StepContext } from "./lifecycle.js";
import { type IamScope, type Reach, type ReachIndex, reachIndexOf } from "./vulns-reach.js";

// The vulnerability view a run builds and writes: shared by the vulns step, which builds it, the rules step, which
// rebuilds it once the graph has run, and the persist step, which writes it beside the manifest. Not a step file, so
// none of them imports another.

// ---- the collectors' facts the view is built from ----

export interface VulnPlatformSources {
  eks: { account: AccountId; region: Region; clusters: readonly EksClusterSummary[] }[];
  rds: {
    account: AccountId;
    region: Region;
    engines: readonly RdsEngineFact[];
    pending: readonly DbMaintenancePending[];
  }[];
  data: {
    account: AccountId;
    region: Region;
    engines: readonly DataEngineFact[];
    pending: readonly PendingAwsUpdate[];
  }[];
}

/** What the vulns step leaves the rules step to rebuild the view with. */
export interface VulnBuild {
  matches: readonly VulnMatch[];
  advisories: ReadonlyMap<string, Advisory>;
  priorPackages?: ReadonlyMap<Eid, Pick<EvidenceRecord, "ahash" | "observed_at">>;
  priorImages?: ReadonlyMap<Eid, EvidenceRecord>;
}

/**
 * What the view is built from. A run hands its whole composition; the first match of a run's stored inventory
 * (run/first-match.ts) hands what that run stored.
 */
export type VulnViewSource = Pick<
  Composition,
  | "platforms"
  | "packages"
  | "platformEids"
  | "packageEids"
  | "vulnsOpen"
  | "vulnBlindSeen"
  | "vulnInspector"
  | "vulnCells"
  | "keyed"
  | "jewelReach"
> & {
  /** null: the lifecycle and update facts were not kept, so the view leaves both out instead of showing none. */
  readonly vulnSources: Composition["vulnSources"] | null;
  readonly knowledge: { readonly record: Pick<KnowledgeRecord, "source"> } | null;
};

/** The graph's answer for the view: what the rules step hands the rebuild. Absent before the graph step ran. */
export interface VulnGraphInput {
  /** The attack graph is whole (graphSummaryOf `complete`). */
  complete: boolean;
}

/** What the view is built over beyond the composition: the graph's answer, once it ran, and the IAM scope to judge roles in. */
export interface VulnViewOpts {
  graph?: VulnGraphInput;
  iam?: IamScope;
}

// ---- cells ----

const STATUS_ORDER: readonly VulnCellView["status"][] = [
  "OK",
  "PARTIAL",
  "CAPPED",
  "SKIPPED",
  "EXCLUDED",
  "STARVED",
  "SUSPECT_ZERO",
  "DENIED",
  "FAILED",
  "MISSING",
];
const worse = (a: VulnCellView["status"], b: VulnCellView["status"]): VulnCellView["status"] =>
  STATUS_ORDER.indexOf(b) > STATUS_ORDER.indexOf(a) ? b : a;

/** A collector receipt's whole status as a cell status. */
export function receiptCellStatus(r: CollectorReceipt): VulnCellView["status"] {
  return cellStatus(r);
}

function cellStatus(r: CollectorReceipt): VulnCellView["status"] {
  switch (r.status) {
    case "OK":
      return "OK";
    case "PARTIAL":
      return r.reason === "BudgetExhausted" ? "CAPPED" : "PARTIAL";
    case "SUSPECT_ZERO":
      return "SUSPECT_ZERO";
    case "SKIPPED":
      return "SKIPPED";
    case "FAILED":
      return r.reason === "AccessDenied" || r.reason === "ResourcePolicy" ? "DENIED" : "FAILED";
  }
}

const DENIAL_CODE = /AccessDenied|Unauthori[sz]ed|Forbidden|NotAuthorized|AuthFailure|AuthorizationError/;

/** The status of one part of a receipt: the calls whose API names start with one of `prefixes`. */
export function partStatus(r: CollectorReceipt, prefixes: readonly string[]): VulnCellView["status"] {
  const errs = errorStatus(r, prefixes);
  // A service named as not open (ENDPOINT_NOT_OPEN) was never listed, though its receipt is OK: its part is unread
  // when every service in it is shut, partial when some are.
  const services = prefixes.map((p) => SERVICE_OF_PREFIX[p] ?? p.replace(/:$/, ""));
  const shut = new Set(
    (r.declared ?? [])
      .filter((d) => ENDPOINT_NOT_OPEN.has(d.code) && services.includes(d.subject))
      .map((d) => d.subject),
  );
  if (shut.size === 0) return errs;
  return worse(errs, shut.size === services.length ? "FAILED" : "PARTIAL");
}

// The dataservices collector's API prefix whose service name differs from it.
const SERVICE_OF_PREFIX: Readonly<Record<string, string>> = { "kafka:": "msk" };

function errorStatus(r: CollectorReceipt, prefixes: readonly string[]): VulnCellView["status"] {
  const whole = cellStatus(r);
  if (whole === "OK") return "OK";
  const mine = r.errors.filter((e) => prefixes.some((p) => e.api.startsWith(p)));
  if (mine.length > 0) {
    if (mine.some((e) => e.cause !== undefined || DENIAL_CODE.test(e.code))) return "DENIED";
    return whole === "DENIED" ? "FAILED" : whole;
  }
  // The reason is only the highest-ranked partial, so a budget stop can hide under a denial.
  const elsewhere =
    r.errors.length > 0 && r.status === "PARTIAL" && r.reason !== "BudgetExhausted" && (r.pages_skipped ?? 0) === 0;
  return elsewhere ? "OK" : whole;
}

const DATA_PARTS: readonly (readonly [VulnCellView["cell"], readonly string[]])[] = [
  ["vuln.cache", ["elasticache:", "memorydb:"]],
  ["vuln.search", ["opensearch:"]],
  ["vuln.data", ["kafka:", "mq:"]],
];

/**
 * An RDS receipt is OK with a database whose engine or version is not one this release judges: that one has no version
 * row, so the cell is partial and an open finding on an engine is held, never closed by the row's absence.
 */
function enginesStatus(r: CollectorReceipt): VulnCellView["status"] {
  const unjudged = (r.declared ?? []).some((d) => declaredKinds(r.collector, d.subject)?.includes("sw.platform"));
  return unjudged ? worse(cellStatus(r), "PARTIAL") : cellStatus(r);
}

/** The cells the platform collectors' receipts make, one per source, account and region, the worst status where several meet. */
export function platformCells(receipts: readonly CollectorReceipt[]): VulnCellView[] {
  const by = new Map<string, VulnCellView>();
  const put = (cell: VulnCellView["cell"], r: CollectorReceipt, status: VulnCellView["status"]): void => {
    const k = `${cell}\u0000${r.account}\u0000${r.region}`;
    const have = by.get(k);
    by.set(k, {
      cell,
      account: r.account as AccountId,
      region: r.region as Region,
      status: have === undefined ? status : worse(have.status, status),
    });
  };
  for (const r of receipts) {
    if (r.region === undefined || r.cluster !== undefined) continue;
    if (r.collector === "eks") put("vuln.eks", r, cellStatus(r));
    else if (r.collector === "rds") put("vuln.data", r, enginesStatus(r));
    else if (r.collector === "dataservices") for (const [cell, p] of DATA_PARTS) put(cell, r, partStatus(r, p));
  }
  return [...by.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, v]) => v);
}

// ---- records ----

/** The records of the run's platform rows, by resource: the key a row is found by, and its record. */
function rowIndex(c: VulnViewSource): Map<string, { key: string; name: string; eid: Eid }[]> {
  const out = new Map<string, { key: string; name: string; eid: Eid }[]>();
  for (const p of c.platforms) {
    const key = platformKey(p);
    const eid = c.platformEids.get(key);
    if (eid === undefined) continue;
    const list = out.get(p.resource) ?? [];
    if (!list.some((x) => x.key === key)) list.push({ key, name: p.name, eid });
    out.set(p.resource, list);
  }
  for (const list of out.values()) list.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  return out;
}

function eidOf(
  idx: ReadonlyMap<string, readonly { name: string; eid: Eid }[]>,
  resource: string,
  names: readonly string[] = [],
): Eid | undefined {
  const rows = idx.get(resource);
  if (rows === undefined || rows.length === 0) return undefined;
  for (const n of names) {
    const hit = rows.find((r) => r.name === n);
    if (hit !== undefined) return hit.eid;
  }
  return names.length === 0 ? rows[0]?.eid : undefined;
}

// An ARN's account and region (arn:<partition>:<service>:<region>:<account>:<rest>), each checked against its grammar.
function arnScope(arn: string): { account: string; region: string } | undefined {
  const parts = arn.split(":", 6);
  if (parts.length < 6 || parts[0] !== "arn") return undefined;
  const region = Region.safeParse(parts[3]);
  const account = AccountId.safeParse(parts[4]);
  return region.success && account.success ? { account: account.data, region: region.data } : undefined;
}

/**
 * The record a platform row is (or was) keyed by: the run's own record when the row was read, else the id its record
 * carries in every run (normalise/evidence.ts eidFor over the row's stable id), from the account and region its ARN
 * names. Undefined when the resource names neither.
 */
function rowEid(c: VulnViewSource, platform: string, resource: string): Eid | undefined {
  const have = c.platformEids.get(platform);
  if (have !== undefined) return have;
  const at = arnScope(resource);
  return at === undefined ? undefined : eidFor("sw.platform", at.account, at.region, platform);
}

// ---- lifecycle (V-048) and pending updates (V-049) ----

const EKS_ROWS = ["k8s/control-plane", "eks/platform"] as const;

export function lifecycleFacts(c: VulnViewSource): { facts: VulnLifeFact[]; left_out: number } {
  const idx = rowIndex(c);
  const facts: VulnLifeFact[] = [];
  let leftOut = 0;
  // Exposure is the graph's to tell, and the graph does not model a platform's network path yet (open item).
  const exposure = "unknown" as const;
  for (const s of c.vulnSources?.eks ?? []) {
    for (const cl of s.clusters) {
      const eid = eidOf(idx, cl.arn ?? `eks:cluster/${cl.name}`, EKS_ROWS);
      if (eid === undefined) {
        if (cl.kubernetes_version !== null) leftOut++;
        continue;
      }
      facts.push(
        ...eksLifeFacts({
          eid,
          status: cl.support.status,
          end_of_standard_support: cl.support.end_of_standard_support,
          end_of_extended_support: cl.support.end_of_extended_support,
          insight_errors: cl.insight_summary.error,
          complete: cl.complete,
          exposure,
        }),
      );
    }
  }
  for (const s of c.vulnSources?.rds ?? []) {
    for (const e of s.engines) {
      const eid = eidOf(idx, e.resource, [e.name]);
      if (eid === undefined) {
        leftOut++;
        continue;
      }
      const f = rdsLifeFact({
        eid,
        name: e.name,
        status: e.status ?? null,
        support_phase: e.support_phase,
        standard_support_end: e.standard_support_end,
        extended_support_end: e.extended_support_end,
        exposure,
      });
      if (f !== null) facts.push(f);
    }
  }
  for (const s of c.vulnSources?.data ?? []) {
    for (const e of s.engines) {
      const eid = eidOf(idx, e.resource, [e.name]);
      if (eid === undefined) {
        leftOut++;
        continue;
      }
      const f = dataLifeFact({ eid, service: e.service, lifecycle: e.lifecycle, exposure });
      if (f !== null) facts.push(f);
    }
  }
  facts.sort((a, b) => (a.eid + a.check < b.eid + b.check ? -1 : a.eid + a.check > b.eid + b.check ? 1 : 0));
  return { facts, left_out: leftOut };
}

export function pendingUpdates(c: VulnViewSource): { updates: VulnUpdate[]; left_out: number } {
  const idx = rowIndex(c);
  const updates: VulnUpdate[] = [];
  let leftOut = 0;
  const all: PendingAwsUpdate[] = [
    ...(c.vulnSources?.rds ?? []).flatMap((s) => s.pending),
    ...(c.vulnSources?.data ?? []).flatMap((s) => s.pending),
  ];
  for (const u of all) {
    const eid = eidOf(idx, u.resource);
    if (eid === undefined) {
      // An update on a resource whose platform row was not read has no record to cite: counted, never guessed.
      leftOut++;
      continue;
    }
    updates.push(updateItem(u, eid));
  }
  updates.sort((a, b) => (a.eid + a.check < b.eid + b.check ? -1 : a.eid + a.check > b.eid + b.check ? 1 : 0));
  return { updates, left_out: leftOut };
}

// ---- blind spots (V-050) ----

export function blindRows(
  c: VulnViewSource,
  reachOf: (eid: Eid) => boolean,
): { rows: VulnBlindRow[]; left_out: number } {
  const rows: VulnBlindRow[] = [];
  let leftOut = 0;
  for (const o of c.vulnsOpen?.open ?? []) {
    if (o.label !== "last_seen_affected") continue;
    const eid = rowEid(c, o.platform, o.resource);
    if (eid === undefined) {
      leftOut++;
      continue;
    }
    // Whether the match was Fix now is not kept on the open record (open item): the row says it was not.
    rows.push({ row: "lost", eid, lost: o.reason ?? "not_seen", fix_now: false, reach: reachOf(eid) });
  }
  // what the scanner's own reads showed it cannot see into, each once per record.
  const seen = new Set<string>();
  for (const b of c.vulnBlindSeen) {
    const k = `${b.row}\u0000${b.eid}\u0000${b.row === "none" ? b.reason : ""}`;
    if (seen.has(k)) continue;
    seen.add(k);
    rows.push({ ...b, reach: reachOf(b.eid) } as VulnBlindRow);
  }
  rows.sort((a, b) => (a.eid < b.eid ? -1 : a.eid > b.eid ? 1 : 0));
  return { rows, left_out: leftOut };
}

// ---- items ----

// Each run's package rows by resource. Every match looks its row up, and a large estate has both by the hundred thousand.
const rowsByResource = new WeakMap<readonly PackageRaw[], { size: number; by: Map<string, PackageRaw[]> }>();

function rowsOf(resource: string, packages: readonly PackageRaw[]): readonly PackageRaw[] {
  let index = rowsByResource.get(packages);
  // The collectors append to the run's list, so an index over fewer rows is not this one's.
  if (index === undefined || index.size !== packages.length) {
    const by = new Map<string, PackageRaw[]>();
    for (const p of packages) {
      const rows = by.get(p.resource);
      if (rows === undefined) by.set(p.resource, [p]);
      else rows.push(p);
    }
    index = { size: packages.length, by };
    rowsByResource.set(packages, index);
  }
  return index.by.get(resource) ?? [];
}

/**
 * the package row a package match stands on: the resource's row at the installed version whose identity the matcher
 * keyed the match by. Undefined when none is (the match is then left out and counted, never guessed).
 */
export function packageKeyOf(m: VulnMatch, packages: readonly PackageRaw[]): string | undefined {
  for (const p of rowsOf(m.resource, packages)) {
    // A match carries the version as its ecosystem prints it ("1.2-3"), a row as the source sent it ("0:1.2-3").
    if (p.purl.version !== m.installed && versionsFor(p.purl.ecosystem).canonical(p.purl.version) !== m.installed) {
      continue;
    }
    const ids = new Set<string>();
    packageWants({ kind: "package", purl: p.purl as PurlIdentity, source: p.source, reported_by: p.reported_by }, ids);
    if (ids.has(m.identity)) return p.key;
  }
  return undefined;
}

const QUIET_POWER = { admin_paths: 0, jewels: 0, data_stores: 0, privileged_workload: false } as const;

const GdFinding = z.looseObject({ Type: z.string().optional(), CreatedAt: z.string().optional() });

/**
 * GuardDuty's findings on each EKS cluster the run read, by the cluster's ARN: the post-exploitation evidence a match
 * on that cluster's control plane can be `here` by (src/vulns/here.ts keeps only the closed list, dated after the
 * vulnerable version was first seen running).
 */
function guardDutyByCluster(c: VulnViewSource, evidence: readonly EvidenceRecord[]): Map<string, RefEvidence[]> {
  const clusterArn = new Map<string, string>();
  for (const s of c.vulnSources?.eks ?? []) {
    for (const cl of s.clusters) clusterArn.set(`${s.account}\u0000${s.region}\u0000${cl.name}`, cl.arn ?? "");
  }
  const out = new Map<string, RefEvidence[]>();
  for (const r of evidence) {
    if (r.kind !== "guardduty.finding" || r.cluster_attribution === undefined) continue;
    const arn = clusterArn.get(`${r.source.account}\u0000${r.source.region}\u0000${r.cluster_attribution.cluster}`);
    if (arn === undefined || arn === "") continue;
    const m = GdFinding.safeParse(r.material);
    if (!m.success || m.data.Type === undefined || m.data.CreatedAt === undefined) continue;
    const list = out.get(arn) ?? [];
    const last = guardDutyActivityAt(r);
    list.push({
      source: "guardduty",
      type: m.data.Type,
      at: m.data.CreatedAt,
      ref: r.eid,
      ...(last === undefined ? {} : { last }),
    });
    out.set(arn, list);
  }
  for (const list of out.values()) list.sort((a, b) => (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0));
  return out;
}

const instanceKey = (scope: EvidenceRecord["source"], id: string) => `${scope.account}\u0000${scope.region}\u0000${id}`;

function guardDutyByInstance(evidence: readonly EvidenceRecord[]): Map<string, RefEvidence[]> {
  const out = new Map<string, RefEvidence[]>();
  for (const record of evidence) {
    const activity = guardDutyInstance(record);
    if (activity === undefined) continue;
    const key = instanceKey(record.source, activity.instance);
    const list = out.get(key) ?? [];
    list.push({ source: "guardduty", type: activity.type, at: activity.at, last: activity.last, ref: record.eid });
    out.set(key, list);
  }
  for (const list of out.values()) list.sort((a, b) => a.ref.localeCompare(b.ref));
  return out;
}

const RunningInstance = z.looseObject({
  State: z.looseObject({ Name: z.literal("running") }),
  LaunchTime: IsoDateTime,
});

function ec2Activity(
  software: EvidenceRecord | undefined,
  host: EvidenceRecord | undefined,
  prior: Pick<EvidenceRecord, "ahash" | "observed_at"> | undefined,
  gd: ReadonlyMap<string, RefEvidence[]>,
): { evidence: readonly RefEvidence[]; since: string } | undefined {
  if (
    software?.kind !== "sw.package" ||
    host?.kind !== "ec2.instance" ||
    software.collector_run_id !== host.collector_run_id
  )
    return undefined;
  const id = host.resource.stable_id_h;
  const active = RunningInstance.safeParse(host.material);
  if (
    !active.success ||
    software.material.resource_h !== id ||
    instanceKey(software.source, id) !== instanceKey(host.source, id) ||
    prior?.ahash !== software.ahash ||
    Date.parse(prior.observed_at) < Date.parse(active.data.LaunchTime)
  )
    return undefined;
  return { evidence: gd.get(instanceKey(host.source, id)) ?? [], since: prior.observed_at };
}

type RuntimeActivity = NonNullable<ReturnType<typeof guardDutyWorkload>> & { ref: Eid };

function workloadActivityEvidence(evidence: readonly EvidenceRecord[]): Map<string, RuntimeActivity[]> {
  const out = new Map<string, RuntimeActivity[]>();
  for (const record of evidence) {
    const activity = guardDutyWorkload(record);
    if (activity === undefined) continue;
    const key = instanceKey(record.source, activity.id);
    const list = out.get(key) ?? [];
    list.push({ ...activity, ref: record.eid });
    out.set(key, list);
  }
  return out;
}

// Only the GuardDuty timestamp may use coarser precision. The two inventory reads and the activity cutoff stay exact.
function sameGuardDutyTime(reported: string, observed: number): boolean {
  const time = Date.parse(reported);
  return time === observed || (time % 1000 === 0 && time === Math.floor(observed / 1000) * 1000);
}

function workloadActivity(
  software: EvidenceRecord,
  prior: Pick<EvidenceRecord, "ahash" | "observed_at"> | undefined,
  image: EvidenceRecord | undefined,
  priorImage: EvidenceRecord | undefined,
  runtime: ReadonlyMap<string, RuntimeActivity[]>,
): { evidence: RefEvidence[]; since: string } | undefined {
  if (prior?.ahash !== software.ahash) return undefined;
  const since = prior.observed_at;
  const id = software.material.resource_h;
  if (typeof id !== "string") return undefined;
  let matches: RuntimeActivity[];
  if (image !== undefined && priorImage !== undefined && image.collector_run_id === software.collector_run_id) {
    const earlier = ecsImageTasks(priorImage);
    const seenAt = Math.max(Date.parse(since), Date.parse(priorImage.observed_at));
    matches = ecsImageTasks(image).flatMap((task) => {
      const created = Date.parse(task.created_at);
      const old = earlier.find(
        (p) => p.task_h === task.task_h && p.cluster_h === task.cluster_h && Date.parse(p.created_at) === created,
      );
      if (old === undefined || created > Date.parse(priorImage.observed_at)) return [];
      return (runtime.get(instanceKey(image.source, task.task_h)) ?? []).filter(
        (entry) =>
          entry.kind === "ecs" &&
          entry.cluster === task.cluster_h &&
          sameGuardDutyTime(entry.created, created) &&
          Date.parse(entry.at) > seenAt &&
          task.runtime_ids_h.includes(entry.runtime) &&
          old.runtime_ids_h.includes(entry.runtime),
      );
    });
  } else {
    const modified = IsoDateTime.safeParse(software.material.lambda_modified_at);
    if (!modified.success || Date.parse(modified.data) > Date.parse(since)) return undefined;
    matches = (runtime.get(instanceKey(software.source, id)) ?? []).filter(
      (entry) => entry.kind === "lambda" && sameGuardDutyTime(entry.created, Date.parse(modified.data)),
    );
  }
  return {
    since,
    evidence: matches
      .sort((a, b) => a.ref.localeCompare(b.ref))
      .map(({ type, at, last, ref }) => ({ source: "guardduty", type, at, last, ref })),
  };
}

const matchKey = (m: Pick<VulnMatch, "resource" | "advisory">): string => `${m.resource}\u0000${m.advisory}`;

/** What a workload this run cannot place shows: the graph proves identity paths and does not read its network. */
function exposureGraph(g: VulnGraphInput | undefined): { complete: false; reason: ExposureUnknownReason } {
  return { complete: false, reason: g?.complete === true ? "network_unread" : "graph_incomplete" };
}

/** The proven jewel reach of each record (steps/graph.ts jewelReachOf), by record id. */
function jewelsOf(c: VulnViewSource, subjects: Iterable<Eid>): Map<Eid, number> {
  const out = new Map<Eid, number>();
  const wanted = [...new Set(subjects)].sort();
  if (c.jewelReach === null || wanted.length === 0) return out;
  const ids = new Map(wanted.map((eid) => [caseIdOf(eid), eid]));
  const reach = c.jewelReach([...ids.entries()].map(([case_id, eid]) => ({ case_id, refs: [eid] })));
  for (const [id, n] of reach) {
    const eid = ids.get(id);
    if (eid !== undefined) out.set(eid, n);
  }
  return out;
}

/** A match with its record and the reach of the workload it stands on, before the graph's jewel reach is added. */
interface Prepared {
  m: VulnMatch;
  adv: Advisory;
  eid: Eid;
  row: PlatformRaw | undefined;
  reach: Reach | undefined;
  inspector: FactInput["inspector"] | undefined;
}

function prepareItems(
  c: VulnViewSource,
  build: VulnBuild,
  reach: ReachIndex,
  records: ReadonlyMap<Eid, EvidenceRecord>,
): { prepared: Prepared[]; left_out: number } {
  const prepared: Prepared[] = [];
  let leftOut = 0;
  for (const m of build.matches) {
    if (m.status !== "affected") continue;
    const adv = build.advisories.get(m.advisory);
    // a package match stands on its package row's record, a platform match on its platform row's.
    const row = m.source === "platform" ? platformOfMatch(m, c.platforms) : undefined;
    const eid =
      m.source === "platform"
        ? row === undefined
          ? undefined
          : c.platformEids.get(platformKey(row))
        : c.packageEids.get(packageKeyOf(m, c.packages) ?? "");
    if (adv === undefined || eid === undefined) {
      leftOut++;
      continue;
    }
    prepared.push({ m, adv, eid, row, reach: reach.of(m, records.get(eid)), inspector: reach.inspector(m, adv) });
  }
  return { prepared, left_out: leftOut };
}

function itemsOf(
  c: VulnViewSource,
  build: VulnBuild,
  prepared: readonly Prepared[],
  evidence: readonly EvidenceRecord[],
  graph: VulnGraphInput | undefined,
  jewels: ReadonlyMap<Eid, number>,
): VulnItem[] {
  const items: VulnItem[] = [];
  const clusters = guardDutyByCluster(c, evidence);
  const instances = guardDutyByInstance(evidence);
  const records = new Map(evidence.map((r) => [r.eid, r]));
  const runtime = workloadActivityEvidence(evidence);
  const images = new Map(
    evidence
      .filter((r) => r.kind === "sw.image" && typeof r.material.digest === "string")
      .map((r) => [instanceKey(r.source, String(r.material.digest)), r]),
  );
  const firstSeen = new Map((c.vulnsOpen?.open ?? []).map((o) => [matchKey(o), o.raised_at]));
  for (const { m, adv, eid, row, reach, inspector } of prepared) {
    const hostRef = reach?.path[0];
    const host = hostRef === undefined ? undefined : records.get(hostRef);
    // The prior sealed package record binds both the version and the scope of the first observation.
    const software = records.get(eid);
    const prior = build.priorPackages?.get(eid);
    const ec2 = ec2Activity(software, host, prior, instances);
    const digest = m.digest ?? m.resource.match(/sha256:[0-9a-f]{64}$/)?.[0];
    const image =
      software === undefined || digest === undefined ? undefined : images.get(instanceKey(software.source, digest));
    const workload =
      software?.kind !== "sw.package"
        ? undefined
        : workloadActivity(
            software,
            prior,
            image,
            image === undefined ? undefined : build.priorImages?.get(image.eid),
            runtime,
          );
    const activity = ec2 ?? workload;
    const since = row?.identity_class === "k8s" ? firstSeen.get(matchKey(m)) : activity?.since;
    // the graph's proven reach to a crown jewel, from the workload and from each role it holds.
    const reached = Math.max(0, ...(reach?.subjects ?? [eid]).map((s) => jewels.get(s) ?? 0));
    const power = reach?.power ?? QUIET_POWER;
    items.push(
      buildItem(m, {
        advisory: adv,
        running: "running",
        evidence: row?.identity_class === "k8s" ? (clusters.get(row.resource) ?? []) : (activity?.evidence ?? []),
        ...(since === undefined ? {} : { first_seen_running: since }),
        graph: reach?.graph ?? exposureGraph(graph),
        ...(inspector === undefined ? {} : { inspector }),
        power: { ...power, jewels: power.jewels + reached },
        eid,
        path:
          image !== undefined && workload !== undefined
            ? [...new Set([image.eid, ...(reach?.path ?? [])])].slice(0, 8)
            : (reach?.path ?? []),
        held: false,
        corroborated: false,
      }),
    );
  }
  items.sort((a, b) => (a.eid + a.match.advisory < b.eid + b.match.advisory ? -1 : 1));
  return items;
}

// ---- the view ----

/** The view the rules read. */
export function vulnViewOf(
  c: VulnViewSource,
  build: VulnBuild,
  receipts: readonly CollectorReceipt[],
  evidence: readonly EvidenceRecord[],
  opts: VulnViewOpts = {},
): { view: VulnView; left_out: number; ec2BlindInternet: Record<Eid, boolean> } {
  const reach = reachIndexOf({
    evidence,
    receipts,
    keyed: c.keyed,
    inspector: c.vulnInspector,
    ...(opts.iam === undefined ? {} : { iam: opts.iam }),
  });
  const records = new Map(evidence.map((r) => [r.eid, r]));
  const { prepared, left_out } = prepareItems(c, build, reach, records);
  const life = lifecycleFacts(c);
  const ups = pendingUpdates(c);
  const blind = blindRows(c, () => false);
  const instances = new Map(
    evidence.filter((r) => r.kind === "ec2.instance").map((r) => [instanceKey(r.source, r.resource.stable_id_h), r]),
  );
  const ec2Blind = blind.rows.flatMap((row) => {
    const rec = records.get(row.eid);
    if (rec?.kind === "ec2.instance") return [{ eid: row.eid, instance: rec }];
    if (row.row !== "none" || row.resource !== "instance" || rec?.kind !== "insp.coverage") return [];
    const id = rec.material.resource_h;
    const instance =
      typeof id === "string" &&
      rec.material.account === rec.source.account &&
      rec.material.resource_type === "AWS_EC2_INSTANCE"
        ? instances.get(instanceKey(rec.source, id))
        : undefined;
    return [{ eid: row.eid, instance }];
  });
  const jewels = jewelsOf(c, [
    ...prepared.flatMap((p) => p.reach?.subjects ?? [p.eid]),
    ...blind.rows.map((r) => r.eid),
    ...ec2Blind.flatMap(({ instance }) => (instance === undefined ? [] : [instance.eid])),
  ]);
  const items = itemsOf(c, build, prepared, evidence, opts.graph, jewels);
  const ec2BlindInternet: Record<Eid, boolean> = {};
  const ec2BlindJewels = new Set<Eid>();
  for (const { eid, instance } of ec2Blind) {
    const network = instance === undefined ? undefined : reach.instance(instance).graph;
    ec2BlindInternet[eid] = network?.complete === true && network.internet.length > 0;
    if (instance !== undefined && (jewels.get(instance.eid) ?? 0) > 0) ec2BlindJewels.add(eid);
  }
  const blindRowsOut = blind.rows.map((r) => ({
    ...r,
    reach: ec2BlindInternet[r.eid] === true || ec2BlindJewels.has(r.eid) || (jewels.get(r.eid) ?? 0) > 0,
  }));
  // the scanner's sources make their own cells, beside the platform collectors'.
  const merged = new Map<string, VulnCellView>();
  for (const cell of [...platformCells(receipts), ...c.vulnCells]) {
    const k = `${cell.cell}\u0000${cell.account}\u0000${cell.region ?? cell.cluster ?? ""}`;
    const have = merged.get(k);
    merged.set(k, have === undefined ? cell : { ...have, ...cell, status: worse(have.status, cell.status) });
  }
  const cells = [...merged.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([, v]) => v);
  const view = VulnView.parse({
    items,
    code: [],
    cells,
    ...(c.vulnSources === null || c.knowledge?.record.source === "none"
      ? {}
      : { lifecycle: life.facts, updates: ups.updates }),
    blind: blindRowsOut,
  });
  return { view, ec2BlindInternet, left_out: left_out + life.left_out + ups.left_out + blind.left_out };
}

/** The scope the rules' privilege code judges the roles in: this run, its hub, now. Absent without a hub. */
export function iamScopeOf(ctx: Pick<StepContext, "run">, a: RunArtifacts): IamScope | undefined {
  const hub = a.hub?.account ?? a.plan?.hub_account;
  return hub === undefined
    ? undefined
    : { run_id: ctx.run.run_id, hub, now: new Date(ctx.run.clock.now()).toISOString() as IsoDateTime };
}

/**
 * the rules step's rebuild, once the graph ran: the items take the graph's proven jewel reach and its completeness, the
 * blind rows their reach.
 */
export function refineVulnView(ctx: Pick<StepContext, "run">, a: RunArtifacts): number | null {
  const c = compositionOf(a);
  if (c.vulns === null || c.vulnsBuild === null) return null;
  const graph: VulnGraphInput | undefined = c.graph === null ? undefined : { complete: c.graph.summary.complete };
  const iam = iamScopeOf(ctx, a);
  const built = vulnViewOf(c, c.vulnsBuild, a.receipts, a.evidence, {
    ...(graph === undefined ? {} : { graph }),
    ...(iam === undefined ? {} : { iam }),
  });
  c.vulns = built.view;
  c.vulnEc2BlindInternet = built.ec2BlindInternet;
  return built.left_out;
}

const caseIdOf = (eid: string): CaseId =>
  createHash("sha256").update(`vuln-subject\u0000${eid}`).digest("hex") as CaseId;

/**
 * the run's view, written once beside its manifest and listed with it, so the Vulnerabilities pages read what the rules
 * read. Null when the run built no view or has no store; a write that fails is logged and the run goes on.
 */
export async function writeVulnView(
  ctx: StepContext,
  a: RunArtifacts,
): Promise<(RunObjectEntry & { refused: boolean }) | null> {
  const c = compositionOf(a);
  const sha = c.knowledge?.record.matches_sha256;
  if (c.vulns === null || c.store === null || sha === undefined) return null;
  const doc: VulnViewDoc = {
    v: 1,
    run_id: ctx.run.run_id,
    at: new Date(ctx.run.clock.now()).toISOString() as IsoDateTime,
    matches_sha256: sha,
    view: c.vulns,
    ...(c.selfVulns === null ? {} : { self: c.selfVulns as NonNullable<VulnViewDoc["self"]> }),
  };
  let object: (RunObjectEntry & { refused: boolean }) | null = null;
  try {
    await c.store.putJsonOnce(VulnViewDoc, stateKeys.vulnsView(c.store.scope, ctx.run.run_id), doc, (o, outcome) => {
      object = { key: o.key, sha256: o.sha256, bytes: o.bytes, refused: outcome === "refused" };
    });
  } catch (e) {
    ctx.log.warn("vulns.state.unwritten", { error: errorInfo(e) });
    return null;
  }
  return object;
}

/**
 * the inventory the run matched, written once beside its manifest and listed with it (its hash in the manifest), so the
 * tick re-matches exactly what this run read against newer knowledge. Null when the step built none.
 */
export async function writeVulnInventory(
  ctx: StepContext,
  a: RunArtifacts,
): Promise<(RunObjectEntry & { refused: boolean }) | null> {
  const c = compositionOf(a);
  if (c.vulnInventory === null || c.store === null) return null;
  const doc: VulnInventoryDoc = {
    v: 1,
    run_id: ctx.run.run_id,
    at: new Date(ctx.run.clock.now()).toISOString() as IsoDateTime,
    release_sha256: c.vulnRelease,
    ...(c.vulnReceipts === null ? {} : { receipts: c.vulnReceipts }),
    inventory: c.vulnInventory as VulnInventoryDoc["inventory"],
  };
  let object: (RunObjectEntry & { refused: boolean }) | null = null;
  try {
    await c.store.putJsonOnce(
      VulnInventoryDoc,
      stateKeys.vulnsInventory(c.store.scope, ctx.run.run_id),
      doc,
      (o, outcome) => {
        object = { key: o.key, sha256: o.sha256, bytes: o.bytes, refused: outcome === "refused" };
      },
    );
  } catch (e) {
    ctx.log.warn("vulns.state.unwritten", { error: errorInfo(e) });
    return null;
  }
  return object;
}
