import type { FoldState } from "../../authority/kernel/fold.js";
import {
  classifyRegionForwarding,
  type RegionalAuditReceipt,
  type RegionalCoverageSummary,
  type RegionForwardingEntry,
  summarizeRegionalCoverage,
} from "../../install/regional-audit.js";
import { type LaneReceipt, parseReceipt } from "../../lane/receipt.js";
import type { AccountReads } from "../../model/account-reads.js";
import { AccountId, GLOBAL_REGION, Region } from "../../model/primitives.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { regionClusterScopeHash } from "../../run/scope-policy.js";
import type { LaneHealthRead } from "../pages/health.js";
import type { ConsoleDeps } from "../types.js";
import { readFailures } from "../words/read-failures.js";
import { dateTimeWords, isoDateTimeWords } from "../words/when.js";
import { captureRead, type ReadCause, type ReadResult } from "./read-model.js";

export const LIVE_AUDIT_FRESH_MS = 5 * 60_000;
export const LIVE_AUDIT_BEHIND_S = 5 * 60;
const ROUTE_AGE_MS = 60 * 60_000;
const LIMIT = 2_000;

export interface UnifiedLaneStatus {
  readonly state: "ok" | "behind" | "stalled" | "incomplete" | "unread" | "unknown";
  readonly lastCycleAt: string | null;
  readonly incomplete: boolean;
}

/** True when the installed `wardensec-lane-stalled` alarm is actively firing. */
export function isLaneStalledAlarm(
  alarms: { readonly alarms?: readonly { readonly name: string; readonly state: string }[] | null } | null | undefined,
): boolean {
  return alarms?.alarms?.some((a) => a.name === "wardensec-lane-stalled" && a.state === "ALARM") === true;
}

export const LANE_STALE_MS = 15 * 60_000;
export function readerStalled(now: number, ended: string): boolean {
  return now - Date.parse(ended) >= LANE_STALE_MS;
}

/** One canonical lane status shared by page headers, `/live.json`, and `readConsoleVerdict`. */
export function laneStatusOf(input: {
  readonly audit: LiveAudit;
  readonly laneStalled: boolean;
  readonly notWatching?: boolean;
  readonly lastCycleEnded?: string | null;
}): UnifiedLaneStatus {
  const topReceipt = input.audit.receipts[0];
  const lastCycleAt = input.audit.latestCycle ?? topReceipt?.ended ?? input.lastCycleEnded ?? null;
  const incomplete =
    (input.audit.refused ?? 0) > 0 ||
    input.audit.laneReadFailed === true ||
    input.audit.receiptWarnings !== undefined ||
    (topReceipt !== undefined &&
      (topReceipt.receive_fault !== undefined ||
        (topReceipt.startup_refused ?? 0) > 0 ||
        (topReceipt.faults?.receive ?? 0) > 0 ||
        (topReceipt.faults?.persist ?? 0) > 0));
  const stale =
    !input.audit.laneReadFailed &&
    input.audit.receiptWarnings === undefined &&
    lastCycleAt !== null &&
    readerStalled(input.audit.now, lastCycleAt);
  const state: UnifiedLaneStatus["state"] =
    input.laneStalled || stale
      ? "stalled"
      : input.audit.laneReadFailed === true
        ? "unread"
        : incomplete
          ? "incomplete"
          : input.audit.oldestAgeS !== null && input.audit.oldestAgeS >= LIVE_AUDIT_BEHIND_S
            ? "behind"
            : input.notWatching === true
              ? "unknown"
              : topReceipt !== undefined || lastCycleAt !== null
                ? "ok"
                : "unknown";
  return { state, lastCycleAt, incomplete };
}

export interface AuditScope {
  readonly account: string;
  readonly region: string;
  readonly sources: ReadonlyMap<string, string>;
  readonly eventCount: number;
  readonly lastReceiptAt: string | null;
  readonly unmanaged: boolean;
  readonly isHome: boolean;
  readonly readFailed: boolean;
  readonly deployment?: RegionalAuditReceipt;
  readonly optedOut: boolean;
  readonly status: RegionForwardingEntry;
}

/** Why the list of watched Regions is not confirmed. Only `unread` is a fault that a person can look for. */
export type ScopeGap =
  | { readonly why: "unread" | "unsigned" | "no_plan" | "other_scope" }
  | { readonly why: "cut"; readonly shown: number; readonly total: number };

export interface LiveAudit {
  /** The newest reader cycle, even when too old to count towards current forwarding. */
  readonly latestCycle?: string;
  readonly refused?: number;
  readonly now: number;
  readonly source?: string;
  readonly readAt?: string;
  readonly laneReadFailed?: boolean;
  readonly regionalReadFailed?: boolean;
  readonly laneCause?: ReadCause;
  readonly regionalCause?: ReadCause;
  readonly receipts: readonly LaneReceipt[];
  readonly newestEvent: string | null;
  readonly oldestAgeS: number | null;
  readonly ready: boolean;
  readonly scopeRead: boolean;
  readonly scopeGap?: ScopeGap;
  readonly receiptWarnings?: readonly string[];
  readonly scopes: readonly AuditScope[];
  readonly regionalSummary: RegionalCoverageSummary;
  readonly hitsByRule?: Readonly<Record<string, number>>;
  readonly lastHitAtByRule?: Readonly<Record<string, string>>;
}

export async function readLiveAudit(
  deps: Pick<ConsoleDeps, "laneHealth" | "laneReceipts" | "regionalAudit">,
  now: Date = new Date(),
) {
  const laneKey = deps.laneReceipts !== undefined ? "laneReceipts" : "laneHealth";
  const laneSource = deps.laneReceipts ?? deps.laneHealth;
  const [laneResult, regionalResult] = await Promise.all([
    captureRead<LaneHealthRead>(laneKey, now, laneSource),
    captureRead<readonly RegionalAuditReceipt[]>("regionalAudit", now, deps.regionalAudit),
  ]);
  const read = laneResult.kind === "ok" ? laneResult.value : null;
  const regional = regionalResult.kind === "ok" ? regionalResult.value : undefined;
  const laneUnread = laneResult.kind === "failed";
  const regionalUnread = regionalResult.kind === "failed";
  return read === null && regional === undefined && !laneUnread && !regionalUnread
    ? null
    : {
        ...(read ?? { now_ms: 0, receipts: [], latency: [] }),
        regional: regional ?? [],
        hasLaneReceipts: read !== null,
        laneResult,
        regionalResult,
        ...(laneUnread ? { laneUnread: true as const } : {}),
        ...(regionalUnread ? { regionalUnread: true as const } : {}),
      };
}

/** Reader audit for the live page header whenever a live-event reader source is wired. */
export async function headerLiveAudit(
  deps: Pick<ConsoleDeps, "laneHealth" | "laneReceipts" | "regionalAudit" | "installAlarms">,
  now: number,
  opts?: { readonly notWatching?: boolean },
): Promise<LiveAudit | undefined> {
  if (deps.laneHealth === undefined && deps.laneReceipts === undefined) return undefined;
  const [raw, alarms] = await Promise.all([
    readLiveAudit(deps, new Date(now)),
    deps.installAlarms?.().catch(() => null) ?? Promise.resolve(null),
  ]);
  return liveAudit(raw, now, undefined, undefined, undefined, isLaneStalledAlarm(alarms), opts?.notWatching === true);
}

// A Region counts once. Every watched account there has to receive before the Region can.
function regionalSummary(entries: RegionForwardingEntry[]): RegionalCoverageSummary {
  const all = summarizeRegionalCoverage(entries);
  const byRegion = new Map<string, RegionForwardingEntry>();
  const rank = { not_deployed: 0, unread: 1, deployed_quiet: 2, receiving: 3, opted_out: 4 };
  for (const entry of entries) {
    const current = byRegion.get(entry.region);
    if (!current || rank[entry.state] < rank[current.state]) byRegion.set(entry.region, entry);
  }
  if (byRegion.size === entries.length) return all;
  const counted = summarizeRegionalCoverage([...byRegion.values()]);
  return {
    ...all,
    total: counted.total,
    covered: counted.covered,
    receiving: counted.receiving,
    summaryLine: counted.summaryLine,
  };
}

/**
 * No deployment receipt covers a member account, so only an event that arrived proves its forwarder. The organization's
 * stack always reaches the global and hub Regions, so silence there is quiet and unproven. It reaches the others only
 * where its administrator named them, and an account where it failed does not stop the rest, so silence there counts
 * as not deployed. The label carries the instruction, because Install and Settings print it: `action` would call the
 * whole Region blind, and would replace the hub account's repair command for the same Region.
 */
function memberForwarding(
  entry: RegionForwardingEntry,
  account: string,
  home: string | undefined,
  incomplete: boolean,
): RegionForwardingEntry {
  if (entry.state !== "deployed_quiet") return entry;
  const always = entry.region === home || entry.region === GLOBAL_REGION;
  if (incomplete)
    return {
      ...entry,
      state: always ? entry.state : "unread",
      label: "Input receipts could not all be read",
      blindGap: `Some reader receipts could not be read because the scan input was incomplete, so live detection for account ${account} in ${entry.region} is unproven. Open Coverage to see which reads failed, then check that role's permissions.`,
    };
  if (always)
    return {
      ...entry,
      label: "No events in the last hour, forwarder unproven",
      blindGap: `No live event from account ${account} in ${entry.region} in the last hour, so live detection there is unproven.`,
    };
  return {
    ...entry,
    state: "not_deployed",
    notDeployedKind: "unverified",
    label:
      "No forwarder proven. Have your organization's administrator check MemberRegions and FailedMemberStacks on the wardensec-org stack.",
    blindGap: `No live event from account ${account} in ${entry.region} in the last hour, and no proof that a forwarder is deployed there.`,
  };
}

export function liveAudit(
  read:
    | (LaneHealthRead & {
        regional?: readonly RegionalAuditReceipt[];
        laneUnread?: boolean;
        regionalUnread?: boolean;
        laneResult?: ReadResult<LaneHealthRead>;
        regionalResult?: ReadResult<readonly RegionalAuditReceipt[]>;
      })
    | null,
  now: number,
  fold?: FoldState | null,
  board?: DashboardInput | null,
  planned?: AccountReads | null,
  laneStalled = false,
  notWatching = false,
): LiveAudit {
  const source = read?.laneResult?.source ?? "laneReceipts";
  const readAt = read?.laneResult?.readAt ?? new Date(now).toISOString();
  const laneReadFailed = read?.laneUnread === true || read?.laneResult?.kind === "failed";
  const regionalReadFailed = read?.regionalUnread === true || read?.regionalResult?.kind === "failed";
  const laneCause = read?.laneResult?.kind === "failed" ? read.laneResult.cause : undefined;
  const regionalCause = read?.regionalResult?.kind === "failed" ? read.regionalResult.cause : undefined;
  const cycles = (read?.receipts ?? [])
    .slice(0, LIMIT)
    .map((text) => (typeof text === "string" ? parseReceipt(text) : null))
    .filter((r): r is LaneReceipt => r !== null && Date.parse(r.ended) <= now)
    .sort((a, b) => b.ended.localeCompare(a.ended));
  const refused = Math.min(read?.receipts?.length ?? 0, LIMIT) - cycles.length;
  const receipts = cycles.filter((r) => Date.parse(r.ended) >= now - ROUTE_AGE_MS);
  const top = receipts[0];
  const current = receipts.filter((r) => Date.parse(r.ended) >= now - LIVE_AUDIT_FRESH_MS);
  const oldestAgeS = current.length === 0 ? null : Math.max(...current.map((r) => r.oldest_age_s));
  const newestEvent = receipts.reduce<string | null>((last, r) => {
    const when = r.newest_event_time;
    return when !== null && Date.parse(when) <= Date.parse(r.ended) && when > (last ?? "") ? when : last;
  }, null);
  const hitsByRule: Record<string, number> = {};
  const lastHitAtByRule: Record<string, string> = {};
  for (const r of receipts) {
    for (const [ruleId, count] of Object.entries(r.hits_by_rule)) {
      if (count <= 0) continue;
      hitsByRule[ruleId] = (hitsByRule[ruleId] ?? 0) + count;
      const prev = lastHitAtByRule[ruleId];
      if (prev === undefined || r.ended > prev) lastHitAtByRule[ruleId] = r.ended;
    }
  }
  const ready =
    !laneStalled &&
    !notWatching &&
    !laneReadFailed &&
    !read?.receiptsIncomplete &&
    top !== undefined &&
    current.length > 0 &&
    oldestAgeS !== null &&
    oldestAgeS < LIVE_AUDIT_BEHIND_S &&
    top.receive_fault === undefined &&
    (top.startup_refused ?? 0) === 0 &&
    (top.faults?.receive ?? 0) === 0 &&
    (top.faults?.persist ?? 0) === 0;

  const hubParam = (name: string) =>
    fold?.install_records?.params?.find((p) => p.stack === "hub" && p.name === name) ??
    fold?.genesis?.params?.find((p) => p.stack === "hub" && p.name === name);
  const optedOut = new Set((hubParam("RegionalAuditOptOut")?.shown ?? "").split(",").filter(Boolean));
  const account = fold?.install?.hub_account_id;
  const accounts = fold?.policy?.["scope.accounts"];
  const regions = fold?.policy?.["scope.regions"];
  const scopeRead = fold?.status === "folded" && fold.degraded === null && account !== undefined;
  const regionOnly =
    regions !== null &&
    typeof regions === "object" &&
    "mode" in regions &&
    regions.mode === "only" &&
    "regions" in regions &&
    Array.isArray(regions.regions)
      ? regions.regions.filter((r): r is string => typeof r === "string")
      : null;
  const home = fold?.genesis?.hub?.home_region;
  const accountOnly =
    accounts !== null &&
    typeof accounts === "object" &&
    "mode" in accounts &&
    accounts.mode === "only" &&
    "accounts" in accounts &&
    Array.isArray(accounts.accounts)
      ? [account, ...accounts.accounts]
      : null;
  const accountExcept =
    accounts !== null &&
    typeof accounts === "object" &&
    "mode" in accounts &&
    accounts.mode === "except" &&
    "accounts" in accounts &&
    Array.isArray(accounts.accounts)
      ? accounts.accounts
      : [];
  const included = (id: string) =>
    id === account || (accountOnly === null ? !accountExcept.includes(id) : accountOnly.includes(id));
  const planRead =
    planned != null &&
    planned.generation === fold?.install?.generation &&
    planned.total_accounts === planned.rows.length &&
    planned.scope_hash === regionClusterScopeHash(regions, fold?.policy["scope.clusters"]);
  const expected = new Map<
    string,
    Omit<AuditScope, "status" | "sources" | "eventCount" | "lastReceiptAt"> & {
      sources: Map<string, string>;
      eventCount: number;
      lastNewest: string | null;
    }
  >();
  const add = (a: string, region: string) => {
    if (!AccountId.safeParse(a).success || !Region.safeParse(region).success) return;
    const key = `${a}/${region}`;
    if (!expected.has(key)) {
      const deployment =
        a === account ? read?.regional?.find((row) => row.region === region && Date.parse(row.at) <= now) : undefined;
      const unmanaged = a === account && home !== undefined && region !== home;
      const isHome = !unmanaged;
      expected.set(key, {
        account: a,
        region,
        sources: new Map(),
        eventCount: 0,
        lastNewest: null,
        // Outside the home Region a Region's events arrive only through its own regional stack. The global Region's
        // IAM writes and sign-ins also have the core install's route (GLOBAL_ROUTE), which says nothing of its others.
        unmanaged,
        isHome,
        readFailed: isHome ? laneReadFailed : regionalReadFailed,
        optedOut: a === account && optedOut.has(region),
        ...(deployment === undefined ? {} : { deployment }),
      });
    }
  };
  if (scopeRead) {
    const watched = new Set(accountOnly?.filter((a): a is string => typeof a === "string") ?? [account]);
    if (home !== undefined) add(account, home);
    const declared = hubParam("RegionalAuditRegions");
    for (const region of [...(declared?.shown ?? "").split(","), ...optedOut]) {
      if (regionOnly === null || regionOnly.includes(region)) add(account, region);
    }
    for (const a of board?.accounts ?? []) {
      if (included(a.id)) watched.add(a.id);
    }
    for (const r of board?.coverage?.receipts ?? []) {
      if (!included(r.account)) continue;
      watched.add(r.account);
      if (r.region !== undefined && (regionOnly === null || regionOnly.includes(r.region))) add(r.account, r.region);
    }
    if (planRead) {
      for (const row of planned.rows) {
        if (!included(row.account)) continue;
        watched.add(row.account);
        for (const region of row.regions) {
          if (regionOnly === null || regionOnly.includes(region)) add(row.account, region);
        }
      }
    }
    for (const a of watched) {
      for (const region of [GLOBAL_REGION, ...(regionOnly ?? [])]) add(a, region);
    }
  }
  for (const r of receipts) {
    for (const s of r.per_scope) {
      const scope = expected.get(`${s.account}/${s.region}`);
      if (scope === undefined) continue;
      scope.eventCount += s.count;
      if (s.newest !== null) {
        const newestMs = Date.parse(s.newest);
        if (
          Number.isFinite(newestMs) &&
          newestMs >= now - ROUTE_AGE_MS &&
          newestMs <= Date.parse(r.ended) &&
          s.newest > (scope.lastNewest ?? "")
        ) {
          scope.lastNewest = s.newest;
        }
      }
      for (const [source, at] of Object.entries(s.audit_sources ?? {})) {
        const time = Date.parse(at);
        if (time < now - ROUTE_AGE_MS || time > Date.parse(r.ended) || !Number.isFinite(time)) continue;
        if (at > (scope.sources.get(source) ?? "")) scope.sources.set(source, at);
      }
    }
  }
  const scopes: AuditScope[] = [...expected.values()]
    .sort((a, b) => a.region.localeCompare(b.region) || a.account.localeCompare(b.account))
    .map(({ lastNewest, ...scope }) => {
      const lastSourceAt = [...scope.sources.values()].sort().at(-1) ?? null;
      const lastReceiptAt =
        lastNewest !== null && (lastSourceAt === null || lastNewest > lastSourceAt) ? lastNewest : lastSourceAt;
      const classified = classifyRegionForwarding({
        region: scope.region,
        account: scope.account,
        isHome: scope.isHome,
        optedOut: scope.optedOut,
        lastReceiptAt,
        ...(scope.deployment === undefined ? {} : { deployment: scope.deployment }),
        readFailed: scope.readFailed,
      });
      const status =
        scope.account === account
          ? classified
          : memberForwarding(classified, scope.account, home, read?.receiptsIncomplete === true || refused > 0);
      return { ...scope, lastReceiptAt, status };
    });
  const confirmed =
    scopeRead &&
    (planRead || (regionOnly !== null && (accountOnly !== null || scopes.every((s) => s.account === account))));
  const scopeGap = (): ScopeGap => {
    if (fold?.status === "awaiting_genesis" && fold.degraded === null) return { why: "unsigned" };
    if (!scopeRead) return { why: "unread" };
    if (planned == null || planned.generation !== fold.install?.generation) return { why: "no_plan" };
    const { rows, total_accounts: total } = planned;
    return total === rows.length ? { why: "other_scope" } : { why: "cut", shown: rows.length, total };
  };
  return {
    now,
    source,
    readAt,
    laneReadFailed,
    ...(refused > 0 && { refused }),
    ...(cycles[0] && { latestCycle: cycles[0].ended }),
    regionalReadFailed,
    ...(laneCause === undefined ? {} : { laneCause }),
    ...(regionalCause === undefined ? {} : { regionalCause }),
    receipts,
    newestEvent: read?.receiptsIncomplete ? null : newestEvent,
    oldestAgeS: read?.receiptsIncomplete ? null : oldestAgeS,
    ...(read?.receiptsIncomplete && {
      receiptWarnings: read.warnings ?? [
        "Some reader receipts could not be read. The cycle history is incomplete. Review the reader in Health.",
      ],
    }),
    ready,
    scopeRead: confirmed,
    ...(confirmed ? {} : { scopeGap: scopeGap() }),
    scopes,
    regionalSummary: regionalSummary(scopes.map((s) => s.status)),
    hitsByRule,
    lastHitAtByRule,
  };
}

const AUDIT_INPUTS: Readonly<Record<string, readonly string[]>> = {
  "LR-01": ["cloudtrail", "guardduty", "securityhub", "config", "ec2"],
  "LR-03": ["iam"],
  "LR-05": ["iam"],
  "LR-06": ["ec2", "rds", "s3", "lambda"],
  "LR-07": ["ec2"],
  "LR-13": ["bedrock"],
};

/** The sources the global Region forwards to a hub elsewhere without its regional stack. */
const GLOBAL_ROUTE: ReadonlySet<string> = new Set(["iam", "signin"]);

export function ruleAudit(audit: LiveAudit | undefined, id: string, observedHits?: number, managementReady = false) {
  const iam = id === "LR-03" || id === "LR-05";
  const scopes = (audit?.scopes ?? []).filter((s) => !iam || s.region === GLOBAL_REGION);
  const since = (audit?.now ?? 0) - LIVE_AUDIT_FRESH_MS;
  const checked = scopes.map((scope) => {
    const sources =
      AUDIT_INPUTS[id] ??
      (id === "LR-04"
        ? scope.region === GLOBAL_REGION
          ? ["iam", "sts"]
          : ["sts"]
        : id === "LR-08" && scope.region === GLOBAL_REGION
          ? ["signin"]
          : []);
    const dates =
      sources.length === 0
        ? [...scope.sources.values()].sort().slice(-1)
        : sources.map((source) => scope.sources.get(`${source}.amazonaws.com`) ?? "");
    const routed =
      scope.deployment?.state === "deployed" ||
      (scope.region === GLOBAL_REGION && sources.length > 0 && sources.every((source) => GLOBAL_ROUTE.has(source)));
    const oldest = scope.optedOut || (scope.unmanaged && !routed) ? undefined : dates.sort()[0];
    return { region: scope.region, at: oldest !== undefined && Date.parse(oldest) >= since ? oldest : null };
  });
  const missing = checked.filter((s) => s.at === null).map((s) => s.region);
  const available =
    audit?.ready === true &&
    audit.scopeRead &&
    checked.length > 0 &&
    (id === "LR-10" ? managementReady : missing.length === 0);
  const observedFrom = available && missing.length === 0 ? (checked.map((s) => s.at).sort()[0] ?? null) : null;
  const hits = Math.max(observedHits ?? 0, audit?.hitsByRule?.[id] ?? 0);
  const lastAt = audit?.lastHitAtByRule?.[id] ?? observedFrom ?? (hits > 0 ? (audit?.newestEvent ?? null) : null);
  const receiving = hits > 0 || available;
  let statusText: string | null = null;
  if (audit?.laneReadFailed === true) {
    statusText = readFailures.readerAt(
      audit.laneCause ?? "unavailable",
      isoDateTimeWords(audit.readAt ?? new Date(audit.now).toISOString()),
    );
  } else if (hits > 0) {
    const atSuffix = lastAt === null ? "" : `, last at ${dateTimeWords(Date.parse(lastAt))}`;
    statusText = `Receiving (${hits} ${hits === 1 ? "event" : "events"}${atSuffix})`;
  } else if (available) {
    const total = audit.receipts.reduce((n, r) => n + r.received, 0);
    const atSuffix = observedFrom === null ? "" : `, last at ${dateTimeWords(Date.parse(observedFrom))}`;
    statusText = `Receiving (${total} ${total === 1 ? "event" : "events"}${atSuffix})`;
  } else if (
    audit !== undefined &&
    audit.regionalReadFailed !== true &&
    audit.receiptWarnings === undefined &&
    scopes.some((s) => s.status.state === "deployed_quiet") &&
    scopes.every((s) => s.eventCount === 0)
  ) {
    statusText = "Not yet receiving";
  }
  return {
    available,
    receiving,
    hits,
    lastAt,
    observedFrom,
    missing: [...new Set(missing)],
    statusText,
  };
}
