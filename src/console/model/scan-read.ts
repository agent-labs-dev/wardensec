import { REGIONAL_AUDIT_CAUSES } from "../../install/regional-audit.js";
import { type AccountReads, accountDenials, assumeRoleDenied } from "../../model/account-reads.js";
import { READ_MANAGEMENT_COLLECTOR } from "../../model/lane-forward.js";
import { isReadObservationStatus } from "../../model/receipt.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { fmtInt } from "../../render/layouts.js";
import { gapReceipt, plannedSkip, type ReadGap, receiptGaps } from "../words/run-gaps.js";
import { SCAN_READ_WORDS } from "../words/scan-read.js";
import { regionNames, SERVICE_NAMES } from "../words/settings.js";
import { isoDateTimeWords } from "../words/when.js";

/**
 * What one full scan read and did not, counted once for every page that says it (Now, Runs, the run's page, Install,
 * Settings). The reads it tried exclude the scopes its plan left out before any call, as the run page counts them;
 * the accounts and regions are the scan's own denominators; each read that did not complete is one gap.
 */
export interface ScanRead {
  readonly tried: number;
  readonly made: number;
  readonly leftOut: number;
  readonly deniedAccounts: number;
  readonly blockedScopes: number;
  readonly accounts: number;
  readonly regions: number;
  /** The regions it read every read of, of `regions`. */
  readonly regionsWhole: number;
  /** The clusters in the estate (watched from AWS where the scan says so); 0 says nothing of clusters. */
  readonly clusters: number;
  readonly gaps: readonly ReadGap[];
  /** Services the scan could not reach in a region where its other hosts answered, by cause: said apart from a failed read. */
  readonly unread: readonly UnreadService[];
  /** The scopes (a collector in a region) the plan held and the scan completed, from the account reads; null when not stored. */
  readonly scopes: { readonly planned: number; readonly completed: number } | null;
}

/** One service a scan could not read in some regions, and why. */
export interface UnreadService {
  readonly service: string;
  readonly regions: readonly string[];
  readonly cause: "not_open" | "unresolved";
}

/** The services whose regional host the scan could not use, from the board's receipts: one entry per service and cause. */
export function unreadServices(board: DashboardInput): UnreadService[] {
  const by = new Map<string, { service: string; cause: UnreadService["cause"]; regions: Set<string> }>();
  for (const r of board.coverage.receipts) {
    if (r.collector === READ_MANAGEMENT_COLLECTOR || r.region === undefined) continue;
    for (const cause of ["not_open", "unresolved"] as const) {
      for (const service of r[cause] ?? []) {
        const k = `${cause}|${service}`;
        const g = by.get(k) ?? { service, cause, regions: new Set<string>() };
        g.regions.add(r.region);
        by.set(k, g);
      }
    }
  }
  return [...by.values()]
    .sort((a, b) => (a.service < b.service ? -1 : a.service > b.service ? 1 : a.cause < b.cause ? -1 : 1))
    .map((g) => ({ service: g.service, cause: g.cause, regions: [...g.regions].sort() }));
}

type Receipt = DashboardInput["coverage"]["receipts"][number];

/** A receipt denominator may describe the whole scan or only the receipts for a rule's inputs. */
export function receiptReadsOf(receipts: readonly Receipt[]) {
  const cells = receipts.filter((r) => !isReadObservationStatus(r.status));
  const included = cells.filter((r) => !plannedSkip(r));
  const completed = included.filter((r) => !gapReceipt(r));
  return {
    included,
    completed,
    places: included.length,
    unread: included.length - completed.length,
    partial: included.filter((r) => r.status === "PARTIAL" && gapReceipt(r)).length,
    leftOut: cells.length - included.length,
  };
}

export function scanReceipts(board: DashboardInput): readonly Receipt[] {
  return board.coverage.receipts.filter(
    (r) => r.collector !== READ_MANAGEMENT_COLLECTOR && !isReadObservationStatus(r.status) && !assumeRoleDenied(r),
  );
}

/** Counts the attempted event-history scopes of this run, excluding planned skips, and names the Regions not read. */
export function eventHistoryReadOf(board: DashboardInput) {
  const read = receiptReadsOf(board.coverage.receipts.filter((r) => r.collector === "cloudtrail-events"));
  const done = new Set(read.completed);
  const regions = [
    ...new Set(read.included.flatMap((r) => (done.has(r) || r.region === undefined ? [] : [r.region]))),
  ].sort();
  return { ...read, regions };
}

/**
 * One Region's record of live-event forwarding, as the install service writes it beside its other derived records
 * (src/install/regional-audit.ts). Without `deps.regionalAudit` the records are "not_available", which claims nothing.
 */
export interface RouteReceipt {
  readonly region: string;
  readonly at: string;
  readonly state: "submitted" | "deployed" | "failed";
  readonly stack_id: string | null;
  readonly cause: string | null;
  readonly next_step: "inspect_stack_events" | "wait_for_event";
}

export type RouteRead = { readonly kind: "not_available" } | { readonly kind: "unread" } | RouteGaps;
export interface RouteGaps {
  readonly kind: "read";
  /** The Regions whose newest record says forwarding failed, and the earliest of those failures. */
  readonly failed: readonly string[];
  readonly since: string | null;
  /** Regions whose newest dated record says forwarding is deployed. */
  readonly deployed: readonly string[];
  /** Regions whose newest dated record says forwarding stack creation was submitted and not yet deployed. */
  readonly submitted?: readonly string[];
  /** Regions whose newest dated record shows no forwarding stack has been created yet. */
  readonly absent?: readonly string[];
  /** Regions whose newest dated record shows the stack could not be read. */
  readonly unread?: readonly string[];
}

/** The forwarding records dated at or before `now`, the newest per Region; a throw is unread, never "none failed". */
export async function readRouteGaps(
  regionalAudit: (() => Promise<readonly RouteReceipt[]>) | undefined,
  now: number,
): Promise<RouteRead> {
  if (regionalAudit === undefined) return { kind: "not_available" };
  let rows: readonly RouteReceipt[];
  try {
    rows = await regionalAudit();
    if (!Array.isArray(rows)) return { kind: "unread" };
  } catch {
    return { kind: "unread" };
  }
  const newest = new Map<string, RouteReceipt>();
  const futureOrInvalid = new Set<string>();
  for (const r of rows) {
    const at = Date.parse(r.at);
    if (!Number.isFinite(at) || at > now) {
      futureOrInvalid.add(r.region);
      continue;
    }
    const seen = newest.get(r.region);
    if (seen === undefined || Date.parse(seen.at) < at) newest.set(r.region, r);
  }
  const failed = [...newest.values()].filter(
    (r) =>
      r.state === "failed" && r.cause !== REGIONAL_AUDIT_CAUSES.absent && r.cause !== REGIONAL_AUDIT_CAUSES.readFailed,
  );
  const submitted = [...newest.values()]
    .filter((r) => r.state === "submitted")
    .map((r) => r.region)
    .sort();
  const absent = [...newest.values()]
    .filter((r) => r.state === "failed" && r.cause === REGIONAL_AUDIT_CAUSES.absent)
    .map((r) => r.region)
    .sort();
  const unreadSet = new Set(
    [...newest.values()]
      .filter((r) => r.state === "failed" && r.cause === REGIONAL_AUDIT_CAUSES.readFailed)
      .map((r) => r.region),
  );
  for (const region of futureOrInvalid) {
    if (!newest.has(region)) unreadSet.add(region);
  }
  const unread = [...unreadSet].sort();
  return {
    kind: "read",
    failed: failed.map((r) => r.region).sort(),
    since: failed.reduce<string | null>((last, r) => (last === null || r.at < last ? r.at : last), null),
    deployed: [...newest.values()]
      .filter((r) => r.state === "deployed")
      .map((r) => r.region)
      .sort(),
    ...(submitted.length > 0 ? { submitted } : {}),
    ...(absent.length > 0 ? { absent } : {}),
    ...(unread.length > 0 ? { unread } : {}),
  };
}

export function scanReadOf(board: DashboardInput, accountReads?: AccountReads | null): ScanRead {
  const denials = accountDenials(accountReads?.rows, board.coverage.receipts);
  const receipts = scanReceipts(board);
  const { places, unread, leftOut } = receiptReadsOf(receipts);
  return {
    tried: places,
    made: places - unread,
    leftOut,
    deniedAccounts: denials.size,
    blockedScopes: [...denials.values()].reduce((total, count) => total + count, 0),
    accounts: board.coverage.accounts[1],
    regions: board.coverage.regions[1],
    regionsWhole: board.coverage.regions[0],
    clusters: (board.coverage.clusters_from_aws ?? board.coverage.clusters)[1],
    gaps: receiptGaps(receipts, accountNames(board)),
    unread: unreadServices(board),
    scopes:
      accountReads == null || accountReads.rows.length === 0
        ? null
        : {
            planned: accountReads.rows.reduce((t, a) => t + a.planned, 0),
            completed: accountReads.rows.reduce((t, a) => t + a.completed, 0),
          },
  };
}

/**
 * How a read names its account: on an install that watches one, never (null); with several, by the name Settings shows,
 * else its number.
 */
export function accountNames(board: DashboardInput): (id: string) => string | null | undefined {
  const ids = new Set([...board.accounts.map((a) => a.id), ...board.coverage.receipts.map((r) => r.account)]);
  if (ids.size <= 1 && board.coverage.accounts[1] <= 1) return () => null;
  const aliases = new Map(board.accounts.map((a) => [a.id, a.alias] as const));
  return (id) => {
    const alias = aliases.get(id);
    return alias === undefined || alias === "" ? undefined : alias;
  };
}

/** The gaps as a list a sentence carries, the first three named and the rest counted. */
function gapList(gaps: readonly ReadGap[]): string {
  const named = gaps.slice(0, 3).map((g) => SCAN_READ_WORDS.gap(g.what, g.where, g.cluster));
  const more = gaps.length - named.length;
  const all = more > 0 ? [...named, SCAN_READ_WORDS.more(more)] : named;
  return all.length <= 1 ? (all[0] ?? "") : `${all.slice(0, -1).join(", ")} and ${all.at(-1)}`;
}

/** The scopes' own count, only when some were not completed: the same fact as the reads, in the units Settings keeps. */
function scopeCounts(r: ScanRead): string | null {
  return r.scopes === null || r.scopes.completed >= r.scopes.planned
    ? null
    : SCAN_READ_WORDS.scopes(r.scopes.completed, r.scopes.planned);
}

/** "MemoryDB was not read in 1 region (us-west-1): AWS does not offer it there", one clause per cause. */
export function unreadSentence(unread: readonly UnreadService[]): string {
  const causes = (["unresolved", "not_open"] as const).flatMap((cause) => {
    const rows = unread.filter((u) => u.cause === cause);
    if (rows.length === 0) return [];
    const regions = [...new Set(rows.flatMap((u) => u.regions))];
    const names = rows.map((u) => SERVICE_NAMES[u.service] ?? u.service).join(", ");
    return [SCAN_READ_WORDS.unreadService(names, regionNames(regions), cause)];
  });
  return causes.join("; ");
}

/** "made 398 of 400 reads in 1 account and 17 regions; 2 did not complete: ...": the predicate every page prints. */
export function scanReadCounts(r: ScanRead): string {
  const where = SCAN_READ_WORDS.where(r.accounts, r.regions, r.regionsWhole, r.clusters);
  const counts =
    r.tried === 0
      ? SCAN_READ_WORDS.noAttempts
      : r.gaps.length > 0
        ? SCAN_READ_WORDS.partly(fmtInt(r.made), fmtInt(r.tried), where, fmtInt(r.gaps.length), gapList(r.gaps))
        : r.deniedAccounts > 0
          ? SCAN_READ_WORDS.attempts(fmtInt(r.made), fmtInt(r.tried))
          : SCAN_READ_WORDS.whole(fmtInt(r.tried), where);
  // A service the scan could not use in some Regions is a fact of its own, beside the reads: said once, with the scopes
  // counted in the units Settings keeps, so "every read made" and "395 of 396 scopes" are one statement.
  const unread =
    r.unread.length === 0 ? "" : `. ${SCAN_READ_WORDS.unreadWithScopes(unreadSentence(r.unread), scopeCounts(r))}`;
  const blocked = r.deniedAccounts === 0 ? "" : `. ${SCAN_READ_WORDS.blocked(r.deniedAccounts, r.blockedScopes)}`;
  return `${counts}${unread}${blocked}`;
}

/** The coverage counts when listing the affected scopes would dominate the page. */
export function conciseScanRead(r: Pick<ScanRead, "made" | "tried" | "accounts" | "regions">): string {
  return SCAN_READ_WORDS.concise(fmtInt(r.made), fmtInt(r.tried), fmtInt(r.tried - r.made), r.accounts, r.regions);
}

/** The whole sentence, with the scan named as Runs names it. */
export function scanReadSentence(r: ScanRead, when: string): string {
  return SCAN_READ_WORDS.sentence(when, scanReadCounts(r));
}

/** A full scan's one name on every page: when it started, as Runs lists it. Its end is only ever called its end. */
export function scanName(board: { readonly run: { readonly started: string } }): string {
  return isoDateTimeWords(board.run.started);
}

/** A full scan's span, as every page names it: "19 Nov 2026, 13:05 to 13:23 UTC". */
export function scanSpanWords(board: {
  readonly run: { readonly started: string; readonly finished: string };
}): string {
  const from = Date.parse(board.run.started);
  const to = Date.parse(board.run.finished);
  if (!Number.isFinite(from) || !Number.isFinite(to)) return isoDateTimeWords(board.run.started);
  const day = (ms: number) => Math.floor(ms / 86_400_000);
  const end = new Date(to).toISOString().slice(11, 16);
  return day(from) === day(to)
    ? `${isoDateTimeWords(board.run.started).replace(/ UTC$/, "")} to ${end} UTC`
    : `${isoDateTimeWords(board.run.started)} to ${isoDateTimeWords(board.run.finished)}`;
}

/** The whole sentence for a board's scan, named by its start. */
export function boardReadSentence(board: DashboardInput, accountReads?: AccountReads | null): string {
  return scanReadSentence(scanReadOf(board, accountReads), scanName(board));
}
