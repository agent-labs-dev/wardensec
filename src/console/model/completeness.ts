import type { AccountReads } from "../../model/account-reads.js";
import type { CollectorId } from "../../model/receipt.js";
import type { RuleSummaryRule } from "../../model/rule-summary.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { collectorForNeed } from "../../rules/ctx.js";
import { projectScope } from "../../rules/evidence-view.js";
import { RULES } from "../../rules/index.js";
import { CRD_GROUPS_AGGREGATE, selfCodeSpec } from "../../rules/selfcodes/index.js";
import type { RuleNeed } from "../../rules/types.js";
import { OPEN_STATES } from "../../run/digest.js";
import { COMPLETENESS_WORDS as W } from "../words/completeness.js";
import { isoDateTimeWords } from "../words/when.js";
import { ownHealthOf } from "./own-health.js";
import { wholeCountsOf } from "./scan-counts.js";
import { accountNames, receiptReadsOf, scanName, scanReadOf, scanReadSentence } from "./scan-read.js";

// Did the last full scan read everything it planned? One answer, computed here once, for every page that says it:
// Now, Overview, Install, Runs, Settings › Watching and Rules. It counts the API reads the scan made (its receipts),
// names each thing it did not read once (a read that did not complete, a planned scope not explained by AWS not
// offering the service there, the organization's list of accounts, groups of cluster objects, a read that came back
// empty where data was expected), and says when the estate was last read in full. A scope AWS does not offer is not a
// gap: it is said as a note. Warden's own resources it could not list are about Warden, not your accounts: said apart.

type Board = DashboardInput;

export interface CompletenessGap {
  /** What was left unread: reads that did not complete, the list of accounts, cluster objects, and so on. */
  readonly of: "reads" | "accounts" | "clusters" | "scopes" | "checks" | "scan";
  /** One sentence, plain words. A cluster's name is quoted as estate text. */
  readonly what: string;
  /** Where the person sees it in full, or acts on it. */
  readonly href: string;
}

export interface Completeness {
  readonly run_id: string;
  /** The scan's one name, by its start, as Runs lists it. */
  readonly scan: string;
  readonly made: number;
  readonly tried: number;
  readonly accounts: number;
  readonly regions: number;
  readonly clusters: number;
  /** Whether the organization's list of accounts was read: when not, `accounts` is a floor. */
  readonly accountsListed: boolean;
  /** Each thing about your accounts the scan did not read, once: its reads that did not complete first. */
  readonly gaps: readonly CompletenessGap[];
  /** The gaps the read sentence does not name itself: everything but the reads that did not complete. */
  readonly extra: readonly CompletenessGap[];
  /** Scopes with nothing to read, and why: never a gap. */
  readonly notes: readonly string[];
  /** Warden's own resources it could not list, apart from the estate's gaps; null when not read. */
  readonly unlisted: number | null;
  /** True when nothing about your accounts was left unread. */
  readonly whole: boolean;
  /** When your accounts were last read in full: this scan's end when whole, else an earlier one recorded, else null. */
  readonly lastFullAt: string | null;
  /** The status word. */
  readonly word: string;
  /**
   * The one sentence: the read sentence every page prints (scan-read.ts), naming the reads that did not complete, then
   * a colon when the gaps it does not name follow.
   */
  readonly sentence: string;
}

export interface CompletenessReads {
  readonly accountReads?: AccountReads | null;
  /** The places the newest footprint could not list Warden's own resources in; null or absent when not read. */
  readonly unlisted?: number | null;
  /**
   * What each rule did on this scan (its rule summary): a check that could not run, for a read it needs that was not
   * made, is a gap like any other, named once. Null or absent when not read.
   */
  readonly rules?: readonly RuleSummaryRule[] | null;
}

/** The rules of a scan's summary with a check that did not run, and how many checks did not, sorted by rule id. */
export function checksNotRun(rules: readonly RuleSummaryRule[] | null | undefined): {
  readonly rules: readonly string[];
  readonly checks: number;
} {
  const hit = (rules ?? []).filter((r) => r.source !== "lane" && r.checks.some((c) => c.outcome === "skipped"));
  return {
    rules: hit.map((r) => r.rule).sort((a, b) => a.localeCompare(b, "en", { numeric: true })),
    checks: hit.reduce((n, r) => n + r.checks.filter((c) => c.outcome === "skipped").length, 0),
  };
}

export function collectorsOf(needs: readonly RuleNeed[]): CollectorId[] {
  const collectors = needs.map(collectorForNeed).filter((c) => c !== null);
  return [...new Set(collectors)];
}

export function ruleReadsOf(board: Board, collectors: readonly CollectorId[]) {
  const want = new Set<string>(collectors);
  return receiptReadsOf(board.coverage.receipts.filter((r) => want.has(r.collector)));
}

/** Only rules with retained findings warrant a rule-specific coverage line alongside the scan's own counts. */
export function rulesWithUncheckedFindings(board: Board) {
  const counts = wholeCountsOf(board, board.run.run_id);
  if (counts === null) return [];
  return RULES.flatMap((rule) => {
    const unchecked = counts.uncheckedByRule[rule.id] ?? 0;
    if (unchecked === 0) return [];
    const collectors = collectorsOf(rule.needs);
    if (collectors.length === 0) return [];
    const { unread, places, leftOut } = ruleReadsOf(board, collectors);
    // Of those, the ones an earlier scan raised: the rest this scan raised and could not decide.
    const earlier = counts.uncheckedEarlierByRule[rule.id] ?? 0;
    return [{ id: rule.id, unread, places, leftOut, unchecked, earlier }];
  });
}

const ORG_TITLE = selfCodeSpec("ORG_DELEGATION_MISSING").title;
const CRD_TITLES: ReadonlySet<string> = new Set([CRD_GROUPS_AGGREGATE.title, "Configured CRD group unreadable"]);

const CACHE = new WeakMap<Board, Map<string, Completeness>>();

export function completenessOf(board: Board, reads: CompletenessReads = {}): Completeness {
  const key = `${reads.unlisted ?? "-"}`;
  const plain = (reads.accountReads === undefined || reads.accountReads === null) && (reads.rules ?? null) === null;
  const kept = plain ? CACHE.get(board)?.get(key) : undefined;
  if (kept !== undefined) return kept;
  const out = compute(board, reads);
  if (plain) {
    const m = CACHE.get(board) ?? new Map<string, Completeness>();
    m.set(key, out);
    CACHE.set(board, m);
  }
  return out;
}

function compute(board: Board, reads: CompletenessReads): Completeness {
  const read = scanReadOf(board, reads.accountReads);
  const own = ownHealthOf(board).filter((f) => OPEN_STATES.has(f.state));
  const runHref = `/runs/${encodeURIComponent(board.run.run_id)}`;
  const failed: CompletenessGap[] = read.gaps.map((g) => {
    const where = g.cluster === null ? g.where : `${g.where}, cluster ‹${g.cluster}›`;
    return { of: "reads", what: W.readGap(g.what, where, g.why), href: runHref };
  });
  const gaps: CompletenessGap[] = [];
  const orgUnread = own.some((f) => f.title === ORG_TITLE);
  if (orgUnread) gaps.push({ of: "accounts", what: W.orgList, href: "/settings#w-accounts" });
  const crd = own.filter((f) => CRD_TITLES.has(f.title));
  if (crd.length > 0) {
    const clusters = [...new Set(crd.map((f) => projectScope(f).cluster).filter((cluster) => cluster !== null))].sort();
    gaps.push({ of: "clusters", what: W.crdGroups(clusters), href: "/settings#w-clusters" });
  }
  // A scope AWS does not offer: the service's regional host has no address while the region's others resolved.
  const offered = new Map<string, Set<string>>();
  let notOfferedScopes = 0;
  for (const r of board.coverage.receipts) {
    if (r.unresolved === undefined || r.unresolved.length === 0 || r.region === undefined) continue;
    notOfferedScopes += 1;
    for (const s of r.unresolved) {
      const at = offered.get(s) ?? new Set<string>();
      at.add(r.region);
      offered.set(s, at);
    }
  }
  const notes = [...offered.entries()]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([service, regions]) => W.notOffered([service], [...regions].sort()));
  // The account read's planned scopes the receipts do not explain.
  const name = accountNames(board);
  let unexplained = notOfferedScopes;
  for (const row of reads.accountReads?.rows ?? []) {
    const short = row.planned - row.completed;
    const missing = Math.max(0, short - unexplained);
    unexplained = Math.max(0, unexplained - short);
    if (missing > 0 && row.assume_role_denied === undefined && read.gaps.length === 0) {
      gaps.push({
        of: "scopes",
        what: W.scopes(missing, name(row.account) ?? row.account),
        href: "/settings#w-accounts",
      });
    }
  }
  // A check a rule could not run, for a read it needs that was not made: named once, with the rules it belongs to.
  const notRun = checksNotRun(reads.rules);
  if (notRun.rules.length > 0)
    gaps.push({ of: "checks", what: W.checksNotRun(notRun.checks, notRun.rules), href: "/rules?unread=1" });
  // A read that came back empty where data was expected is Warden's own check on itself (CONTROL_FAILED), said apart.
  if (gaps.length === 0 && failed.length === 0 && (board.run.state === "PARTIAL" || board.run.state === "FAILED"))
    gaps.push({ of: "scan", what: W.stopped, href: runHref });
  const whole = gaps.length === 0 && failed.length === 0;
  const earlier = (reads.accountReads?.rows ?? [])
    .flatMap((r) => (r.last_full === null ? [] : [r.last_full.finished]))
    .sort()
    .at(0);
  const lastFullAt = whole ? board.run.finished : (earlier ?? null);
  const scan = scanName(board);
  return {
    run_id: board.run.run_id,
    scan,
    made: read.made,
    tried: read.tried,
    accounts: read.accounts,
    regions: read.regions,
    clusters: read.clusters,
    accountsListed: !orgUnread,
    gaps: [...failed, ...gaps],
    extra: gaps,
    notes,
    unlisted: reads.unlisted ?? null,
    whole,
    lastFullAt,
    word: whole ? W.whole : W.partly,
    sentence: W.sentence(scanReadSentence(read, scan), gaps.length, failed.length > 0),
  };
}

/** "Last read in full: 19 Nov 2026, 13:23 UTC." or why not yet. */
export function lastFullWords(c: Completeness): string {
  return c.lastFullAt === null ? W.notYetFull : W.lastFullAt(isoDateTimeWords(c.lastFullAt));
}
