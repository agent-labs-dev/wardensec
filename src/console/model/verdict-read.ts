import { defendOn } from "../../authority/kernel/defend-on.js";
import type { FoldAlarmCode, FoldState } from "../../authority/kernel/fold.js";
import { entitlementsOf } from "../../authority/kernel/licstate.js";
import { wholeSecondNow } from "../../authority/time.js";
import { RUN_ACTIVE_DEADLINE_MS } from "../../model/scan-deadline.js";
import { changeLateMs, watchingChanges } from "../../obs/change-read.js";
import { errorInfo } from "../../obs/errors.js";
import { type DashboardInput, isNotRechecked } from "../../render/dashboard-types.js";
import { projectScope } from "../../rules/evidence-view.js";
import { RULES } from "../../rules/index.js";
import { ADVISORIES_STALE_CAUSES, selfCodeSpec } from "../../rules/selfcodes/index.js";
import { OPEN_STATES } from "../../run/digest.js";
import { ulidMs } from "../../run/gate.js";
import type { RunListing } from "../../state/s3.js";
import { VerdictReadError } from "../../state/verdict-read.js";
import { ordersInForce } from "../../verifier/authority.js";
import { deploymentOf, type ObservedDefend } from "../defend-deployment.js";
import { displayReadOwner } from "../display-reads.js";
import { firstScanDue } from "../first-scan.js";
import { displayedHistory, lastCaseList, readLive, snapOf } from "../live-read.js";
import { currentChecks, HEALTH_NONE, validHealth } from "../pages/health.js";
import { pauseWords } from "../pages/settings/defend.js";
import type { RequestContext } from "../types.js";
import { gapSentence, NOT_AGAIN, type RowFinding } from "../words/row.js";
import { GAP_WORDS, OPERATING_GAP, sinceWords } from "../words/verdict.js";
import { coverageReadsOf } from "./account-reads.js";
import { pagerEvidence } from "./alert-delivery.js";
import { type LiveSnapshot, type Sentence, sentenceText } from "./cases.js";
import { type Completeness, collectorsOf, completenessOf } from "./completeness.js";
import {
  isLaneStalledAlarm,
  LANE_STALE_MS,
  type LiveAudit,
  laneStatusOf,
  liveAudit,
  readLiveAudit,
} from "./live-audit.js";
import { alarmsClearAt, codeOfTitle, estateBoard, ownHealthOf } from "./own-health.js";
import { type NeedsNow, needsNow } from "./problems.js";
import { canonicalOpenFindings, changesUnread, type HourlyRead } from "./scan-counts.js";
import { eventHistoryReadOf, scanReadOf } from "./scan-read.js";
import {
  type ConsoleVerdict,
  defendCanonicalState,
  type NotChecked,
  type VerdictFacts,
  type VerdictGap,
  verdictOf,
} from "./verdict.js";
import type { VulnReadState } from "./vulns.js";

/** What this page's own reading finds wrong with the signed record. The next check of the scanner says the same. */
export const RECORD_FAULTS: ReadonlySet<string> = new Set<FoldAlarmCode>([
  "AUTHORITY_FLOOD",
  "AUTHORITY_GENESIS_MISMATCH",
  "AUTHORITY_TAMPERED",
  "AUTHORITY_STRAY",
  "WITNESS_DISAGREES",
]);

/** The answers of the alert check that mean no address is confirmed. */
const NOBODY: ReadonlySet<string> = new Set(["none", "no_email", "pending", "unconfirmed", "awaiting_defend"]);

export interface VerdictReadInputs {
  readonly fold?: FoldState | null;
  readonly board?: DashboardInput | null;
  readonly boardFailed?: boolean;
  readonly deployment?: ObservedDefend | null;
  readonly notWatching?: boolean;
  /** The change checks since the board, where the page has read them. */
  readonly hourly?: HourlyRead | null;
  /** The page asked for the change checks and got none. */
  readonly hourlyFailed?: boolean;
  /** The live record, where the answer is about one that was read already. */
  readonly live?: LiveSnapshot | null;
}

// Every page of one request says the same state, so the menu and the page head need no second read.
const pageVerdicts = new WeakMap<RequestContext, ConsoleVerdict>();
export function operatingGap(ctx: RequestContext): typeof OPERATING_GAP | null {
  return pageVerdicts.get(ctx)?.kind === "working_with_gaps" ? OPERATING_GAP : null;
}

type Row = DashboardInput["findings"][number];

const BUCKETS = "Bucket public exposure not observed";

const gapOf = (key: string, words: Sentence, href: string, actionLabel: string): VerdictGap => ({
  key,
  words,
  impact: sentenceText(words),
  href,
  actionLabel,
});

/** One line for each check, not for each thing it looks at. */
function byCheck(rows: readonly Row[]): Row[][] {
  const groups = new Map<string, Row[]>();
  for (const row of rows) {
    const key = `${row.rule_id} ${row.title}`;
    groups.set(key, [...(groups.get(key) ?? []), row]);
  }
  return [...groups.values()];
}

/** The rows of one check as one row, so that its sentence can count what they name. */
function oneRow(rows: readonly Row[], first: Row): RowFinding {
  if (rows.length === 1) return first;
  const things = [...new Map(rows.flatMap((r) => r.resources).map((r) => [r.handle, r] as const)).values()];
  const hidden = rows.reduce((n, r) => n + Math.max(0, (r.resources_total ?? 0) - r.resources.length), 0);
  const places = rows.map(projectScope);
  const differ = (key: "region" | "cluster") => places.some((at) => at[key] !== places[0]?.[key]);
  return {
    ...first,
    resources: things,
    resources_total: things.length + hidden,
    ...(differ("region") ? { region: undefined } : {}),
    ...(differ("cluster") ? { cluster: undefined } : {}),
  };
}

/** The page of the one row, or the list of them all. */
const rowsHref = (rows: readonly Row[], first: Row): string =>
  rows.length === 1 ? `/${first.fid}` : `/findings?state=unobserved&rule=${encodeURIComponent(first.rule_id)}`;

const openTitles = (board: DashboardInput): ReadonlySet<string> =>
  new Set(ownHealthOf(board).flatMap((f) => (OPEN_STATES.has(f.state) ? [f.title] : [])));

/** The last scan ran before the first signature, so it left the comparison with known flaws to the check after it. */
const matchWaits = (board: DashboardInput): boolean =>
  openTitles(board).has(ADVISORIES_STALE_CAUSES.first_signature.title);

/**
 * Software is compared with a list of known flaws. Null when the last scan did it, else why it did not. `match` is what
 * became of that comparison after the first signature. It answers for a scan from before it and for no other cause.
 */
function softwareGap(
  board: DashboardInput,
  settled: ReadonlySet<string>,
  signed: boolean,
  match: VulnReadState | null,
): VerdictGap | null {
  if (settled.has("ADVISORIES_STALE")) return null;
  const open = openTitles(board);
  const gap = (words: string, href: string, actionLabel: string) => gapOf("software", [words], href, actionLabel);
  if (matchWaits(board) && !(signed && match?.kind === "model")) {
    if (!signed) return gap(GAP_WORDS.software_waits, "/genesis", GAP_WORDS.software_waits_act);
    return match?.kind === "unmatched" && match.reason === "matching_now"
      ? gap(GAP_WORDS.software_matching, "/vulnerabilities", GAP_WORDS.software_matching_act)
      : gap(GAP_WORDS.software_unsigned, "/runs#run-now", GAP_WORDS.software_unsigned_act);
  }
  if (open.has(ADVISORIES_STALE_CAUSES.unchecked.title))
    return gap(GAP_WORDS.software_unchecked, "/install/reference/version", GAP_WORDS.software_act);
  if (open.has(ADVISORIES_STALE_CAUSES.not_fetched.title))
    return gap(GAP_WORDS.software_not_fetched, "/settings#w-knowledge", GAP_WORDS.software_act);
  if (open.has(selfCodeSpec("ADVISORIES_STALE").title))
    return gap(GAP_WORDS.software_old, "/settings#w-knowledge", GAP_WORDS.software_act);
  return null;
}

/** What the coverage counts as not read and no other line says: the scan's failed reads in one, then each thing. */
function coverageGaps(board: DashboardInput, coverage: Completeness, told: ReadonlySet<string>): VerdictGap[] {
  const run = `/runs/${encodeURIComponent(board.run.run_id)}`;
  // The past day's events have a line of their own, and so has a check that a failed read stopped.
  const said = new Set<string>([
    "cloudtrail-events",
    ...RULES.filter((rule) => told.has(rule.id)).flatMap((rule) => collectorsOf(rule.needs)),
  ]);
  const reads = scanReadOf(board).gaps.filter((g) => g.collector === undefined || !said.has(g.collector));
  const names = [...new Set(reads.map((g) => g.what))];
  return [
    ...(reads.length === 0 ? [] : [gapOf("reads", [GAP_WORDS.reads(reads.length, names)], run, GAP_WORDS.history_act)]),
    ...coverage.gaps.flatMap((g) => {
      // A check that did not run is missing because of a read, which has its own line, or by the owner's choice.
      if (g.of === "reads" || g.of === "checks") return [];
      // An account that did not let the scan in is why it stopped short, and has its own line.
      if (g.of === "scan" && scanReadOf(board).deniedAccounts > 0) return [];
      const words = quoted(g.of === "accounts" || g.of === "scan" ? g.what : GAP_WORDS.left_out(g.what));
      return [gapOf(g.of, words, g.href, GAP_WORDS.history_act)];
    }),
  ];
}

/** Words that quote a name as ‹name›, with the name as a part of its own. */
const quoted = (words: string): Sentence =>
  words.split(/‹([^›]*)›/).flatMap((part, i) => (part === "" ? [] : [i % 2 === 0 ? part : { estate: part }]));

const HOUR_MS = 3_600_000;

/** What the last full scan and the Region records leave unchecked: the gaps, the biggest first, and the rest. */
export function uncheckedOf(
  board: DashboardInput | null,
  audit: Pick<LiveAudit, "now" | "regionalSummary"> | null,
  opts: {
    readonly settled?: readonly string[];
    readonly signed?: boolean;
    readonly match?: VulnReadState | null;
    /** The coverage that the pages show for this scan. */
    readonly coverage?: Completeness;
  } = {},
): { readonly gaps: readonly VerdictGap[]; readonly choices: readonly NotChecked[] } {
  const kinds: VerdictGap[] = [];
  const parts: VerdictGap[] = [];
  const unread: VerdictGap[] = [];
  const choices: NotChecked[] = [];
  if (board !== null) {
    const accounts = Math.max(1, board.coverage.accounts[1]);
    const rows = estateBoard(board).findings.filter((f) => f.parked === undefined);
    const buckets = rows.filter((f) => f.title === BUCKETS && (OPEN_STATES.has(f.state) || f.state === "UNOBSERVED"));
    for (const group of byCheck([...buckets, ...rows.filter((f) => isNotRechecked(f) && f.title !== BUCKETS)])) {
      const [first] = group;
      if (first === undefined) continue;
      const counted = first.title === BUCKETS ? group : group.filter((f) => f.cause === "failure");
      const [one] = counted;
      if (one !== undefined) {
        const words = gapSentence(oneRow(counted, one), accounts);
        const whole =
          one.title === BUCKETS || (words.length === 1 && !`${words[0]}`.startsWith("Warden could not check this"));
        (whole ? kinds : parts).push(gapOf("kind", words, rowsHref(counted, one), GAP_WORDS.finding_act));
      }
      for (const why of ["config", "policy", "build", undefined] as const) {
        const left = first.title === BUCKETS ? [] : group.filter((f) => f.cause === why);
        const [other] = left;
        if (other === undefined) continue;
        const words = gapSentence(oneRow(left, other), accounts);
        choices.push({
          words,
          href: rowsHref(left, other),
          why: why ?? "unsaid",
          ...(words[0] === NOT_AGAIN ? { again: left.length } : {}),
        });
      }
    }
    const software = softwareGap(board, new Set(opts.settled ?? []), opts.signed !== false, opts.match ?? null);
    if (software !== null) kinds.push(software);
    const { deniedAccounts, accounts: all } = scanReadOf(board);
    if (deniedAccounts > 0)
      kinds.push(
        gapOf(
          "account",
          [GAP_WORDS.account(deniedAccounts, Math.max(all, deniedAccounts))],
          "/settings#w-accounts",
          GAP_WORDS.account_act,
        ),
      );
    const told = rows.flatMap((f) => (isNotRechecked(f) && f.cause === "failure" ? [f.rule_id] : []));
    unread.push(...coverageGaps(board, opts.coverage ?? completenessOf(board), new Set(told)));
  }
  const entries = audit?.regionalSummary.entries ?? [];
  const named = (keep: (e: (typeof entries)[number]) => boolean) => [
    ...new Set(entries.filter(keep).map((e) => e.region)),
  ];
  // A forwarder that AWS is still making is not due yet. One that is still being made an hour later is a gap.
  const silent = named(
    (e) =>
      e.state === "not_deployed" &&
      !(e.notDeployedKind === "submitted" && (audit?.now ?? 0) - Date.parse(e.observedAt ?? "") < HOUR_MS),
  );
  const unreadRegions = named((e) => e.state === "unread").filter((region) => !silent.includes(region));
  const regions = (list: readonly string[], words: string): VerdictGap[] =>
    list.length === 0 ? [] : [gapOf("regions", [words], "/install#not-checked", GAP_WORDS.region_act)];
  if (board !== null) {
    const history = eventHistoryReadOf(board);
    if (history.unread > 0) {
      const live = history.regions.length > 0 && history.regions.every((r) => audit !== null && covers(audit, r));
      parts.push(
        gapOf(
          "history",
          [GAP_WORDS.history(history.regions, live, history.partial === history.unread)],
          `/runs/${encodeURIComponent(board.run.run_id)}`,
          GAP_WORDS.history_act,
        ),
      );
    }
  }
  return {
    gaps: [
      ...kinds,
      ...regions(silent, GAP_WORDS.region(silent)),
      ...regions(unreadRegions, GAP_WORDS.region_unread(unreadRegions)),
      ...parts,
      ...unread,
    ],
    choices: [
      ...choices,
      ...(audit?.regionalSummary.opted_out ?? []).map(
        (region): NotChecked => ({
          words: [GAP_WORDS.region_opted_out(region)],
          href: "/settings#w-regions",
          why: "config",
        }),
      ),
    ],
  };
}

export const COMPLETE_RUNS: ReadonlySet<string> = new Set(["COMPLETE", "PARTIAL"]);

/**
 * The last complete read the scheduled run's record shows: the board's run if it completed, else the newest complete
 * run in its history (by when it started, which is never later than when it finished).
 */
export function lastCompleteRun(
  board: DashboardInput | null,
  unrecorded: ReadonlySet<string> = new Set(),
): string | null {
  // The board that setup writes before the first scan holds no run.
  if (board?.run === undefined) return null;
  if (COMPLETE_RUNS.has(board.run.state) && !unrecorded.has(board.run.run_id)) return board.run.finished;
  const runs = board.history.runs.filter((r) => COMPLETE_RUNS.has(r.state) && !unrecorded.has(r.run_id));
  return runs.at(-1)?.started ?? null;
}

type RecentRuns = Awaited<ReturnType<RequestContext["deps"]["store"]["state"]["listRunsSince"]>>;
const recentRead = new WeakMap<RequestContext, Promise<RecentRuns>>();

/** Recent full scans, with the unrecorded and the failed ones since the last complete read. Listed once a request. */
export function recentRuns(ctx: RequestContext, since: number, lastRead: string | null): Promise<RecentRuns> {
  const held = recentRead.get(ctx);
  if (held !== undefined) return held;
  const read = (async () => {
    const { state } = ctx.deps.store;
    if (!Number.isFinite(since) || typeof state.listRunsSince !== "function") return { runs: [], truncated: false };
    try {
      return await state.listRunsSince(Math.min(since, Date.parse(lastRead ?? "") || Infinity));
    } catch (e) {
      ctx.deps.log.debug("console.read.failed", { read: "runs", error: errorInfo(e) });
      return { runs: [], truncated: true };
    }
  })();
  recentRead.set(ctx, read);
  return read;
}

/** A full scan that failed, died or left nothing. Only a completed full scan supersedes it, never a change check. */
export function stoppedFullScan(
  runs: readonly RunListing[],
  board: DashboardInput | null,
  last: string | null,
  nowMs: number,
): RunListing | undefined {
  return runs.find((r) => {
    const at = ulidMs(r.run_id);
    const missing = r.started && !r.manifest && !r.post && (r.died === true || at + RUN_ACTIVE_DEADLINE_MS <= nowMs);
    return (
      (r.failed === true || missing) && (r.run_id === board?.run.run_id || last === null || at >= Date.parse(last))
    );
  });
}

/**
 * An open critical problem with Warden itself, one that the first full scan found included: nothing had checked the
 * install before. What setup or an uninstall left of Defend is the owner's business, and Defend's page says so.
 */
const selfCritical = (board: DashboardInput | null): boolean =>
  board !== null &&
  ownHealthOf(board).some(
    (f) => f.severity === "critical" && OPEN_STATES.has(f.state) && codeOfTitle(f.title) !== "DEFEND_RESIDUE",
  );

const covers = (audit: Pick<LiveAudit, "regionalSummary">, region: string): boolean =>
  audit.regionalSummary.receiving.includes(region) || audit.regionalSummary.deployed_quiet.includes(region);

/** The checks whose value is an age. */
const DATED_CHECKS: ReadonlySet<string> = new Set(["cadence.full", "cadence.log", "witness.fresh"]);

/** The time `ageS` seconds before `iso`. An age that leads to no real time was not read. */
function timeBefore(iso: string, ageS: number): string | null {
  const at = new Date(Date.parse(iso) - ageS * 1000);
  return at.getTime() >= 0 ? at.toISOString() : null;
}

/** The last state that was read whole, for the minutes in which a read fails. */
const lastRead = new WeakMap<object, { readonly verdict: ConsoleVerdict; readonly at: number }>();

function heldState(ctx: RequestContext, facts: VerdictFacts, unread: boolean): ConsoleVerdict {
  const owner = displayReadOwner(ctx.deps.store);
  const now = facts.nowMs;
  if (!unread) {
    const verdict = verdictOf(facts);
    lastRead.set(owner, { verdict, at: now });
    return verdict;
  }
  const last = lastRead.get(owner);
  // An alarm list that could not be read may hold a tamper alarm, so the last calm state cannot stand in for it.
  const calm = last !== undefined && last.verdict.kind !== "action_needed";
  const at = last === undefined ? null : new Date(last.at).toISOString();
  const verdict = verdictOf({ ...facts, unreadSince: at });
  // What was read is enough for red. Without it the last known state stands for a quarter of an hour, with its time.
  if (verdict.state !== "unknown" || last === undefined || now - last.at >= LANE_STALE_MS || now < last.at)
    return verdict;
  if (facts.alarmsUnread === true && calm) return verdict;
  // A start is over once a full scan has ended.
  if (last.verdict.state === "starting" && facts.lastFullScanEnded != null) return verdict;
  const since = sinceWords(at, now) ?? "";
  const words = GAP_WORDS.held(since);
  return {
    ...last.verdict,
    label: `${last.verdict.label}, read at ${since}`,
    heldFrom: at,
    summary: `${last.verdict.summary} ${words}`,
    line: { ...last.verdict.line, rest: [...last.verdict.line.rest, ` ${words}`] },
  };
}

/**
 * The findings that change checks added since the last full scan. Null when no check ran since, undefined when the checks
 * could not be read. The store holds the boards that are final. Any other can stop being readable under the same run, so
 * each state asks for them again.
 */
async function changesSince(ctx: RequestContext, board: DashboardInput | null): Promise<HourlyRead | null | undefined> {
  const { store } = ctx.deps;
  if (board === null || typeof store.hourly !== "function") return null;
  const got = await store.hourly().catch(() => null);
  const newest = got?.history?.runs.at(-1);
  if (got === null) return undefined;
  if (newest === undefined) return null;
  const last = got.board === "unreadable" ? null : got.board;
  const prior = await store.earlierChangeBoards?.(board.run.finished, got).catch(() => null);
  const unread = got.board === "unreadable" ? { unread: true as const } : {};
  return {
    started: newest.started,
    state: newest.state,
    board: last,
    earlier: prior?.boards ?? [],
    incomplete: prior === null || prior?.incomplete === true,
    ...(prior === null ? { earlierFailure: "unavailable" } : {}),
    ...unread,
  };
}

/** A board without its reads or its findings says nothing about the state or about what to do. */
const wholeOrNull = (board: DashboardInput | null): DashboardInput | null =>
  board?.coverage?.receipts === undefined || board.findings === undefined ? null : board;

const needsRead = new WeakMap<RequestContext, Promise<NeedsNow>>();

/** What a person has to do now, read once for each request: Home, Needs you and the menu hold the same number. */
export function readNeeds(ctx: RequestContext, pre: VerdictReadInputs = {}): Promise<NeedsNow> {
  const held = needsRead.get(ctx);
  if (held !== undefined) return held;
  const read = (async () => {
    const [state, live, board, installWindow] = await Promise.all([
      pre.fold !== undefined ? pre.fold : (ctx.deps.authority?.fold().catch(() => null) ?? null),
      pre.live === undefined ? readLive(ctx).then(snapOf, () => null) : pre.live,
      (pre.board !== undefined
        ? Promise.resolve(pre.board)
        : currentChecks(ctx).then((checks) => checks.board.board)
      ).then(wholeOrNull),
      currentChecks(ctx).then((checks) => checks.installWindow),
    ]);
    // A page that read the change checks itself has its own number for the menu.
    const hourly = pre.hourly === undefined ? await changesSince(ctx, board) : (pre.hourly ?? undefined);
    const now = needsNow({
      state,
      board,
      hourly: hourly ?? null,
      live,
      deployment: pre.deployment === undefined ? await deploymentOf(ctx, state) : pre.deployment,
      installWindow,
      approver:
        state?.status !== "folded" || state.degraded !== null || ctx.role === "viewer"
          ? null
          : (ctx.deps.authority?.keeperOf(ctx.identity, state) ?? null),
      nowMs: ctx.now.getTime(),
    });
    return board === null || hourly === undefined || hourly?.unread === true
      ? now
      : { ...now, open: canonicalOpenFindings(board, hourly).open.length };
  })();
  needsRead.set(ctx, read);
  return read;
}

/** Read canonical console facts and compute the shared verdict across Home, Install, Health, Defend, Cases and /live.json. */
export async function readConsoleVerdict(ctx: RequestContext, pre: VerdictReadInputs = {}): Promise<ConsoleVerdict> {
  const { verdict: state, deployment, changesMissing } = await readOperatingState(ctx, pre, ordersInForce);
  // The menu's numbers are an extra: the state never fails with them.
  const needs = await readNeeds(ctx, { deployment, ...pre }).catch((e: unknown) => {
    ctx.deps.log.error("console.read.failed", { read: "needs", error: errorInfo(e) });
    return null;
  });
  const open = needs?.open === undefined ? {} : { openFindings: needs.open };
  const verdict = {
    ...state,
    ...(needs === null ? {} : { needsYou: needs.count }),
    ...open,
    ...(changesMissing ? { changesUnread: true as const } : {}),
  };
  pageVerdicts.set(ctx, verdict);
  return verdict;
}

/** What a page says when a fault stopped the read of the state: that the state is not known. */
export function unknownState(ctx: RequestContext, e: unknown): ConsoleVerdict {
  ctx.deps.log.error("console.read.failed", { read: "state", error: errorInfo(e) });
  return verdictOf({ nowMs: ctx.now.getTime(), firstScanDone: true, storeReadFailed: true });
}

/** The state for a page, which a fault in one of its reads must not take away. */
export const stateOrUnknown = (ctx: RequestContext, pre: VerdictReadInputs): Promise<ConsoleVerdict> =>
  readConsoleVerdict(ctx, pre).catch((e: unknown) => unknownState(ctx, e));

// The HTML and polling adapters supply the order reader. Both evaluate
// it against the same fold and clock as the rest of the operating state.
export async function readOperatingState(
  ctx: RequestContext,
  pre: VerdictReadInputs,
  activeOrders: typeof ordersInForce,
) {
  const nowMs = ctx.now.getTime();
  const checksRead = currentChecks(ctx);
  const [fold, auditRaw, checks, liveRead, recent] = await Promise.all([
    pre.fold !== undefined
      ? Promise.resolve(pre.fold)
      : (ctx.deps.authority?.fold().catch(() => null) ?? Promise.resolve(null)),
    readLiveAudit(ctx.deps, ctx.now),
    checksRead,
    pre.notWatching !== undefined ? Promise.resolve(null) : readLive(ctx).catch(() => null),
    checksRead.then((c) => {
      const shown = pre.board === undefined ? c.board.board : pre.board;
      const last = lastCompleteRun(shown);
      // The list begins with the board's own run, so that every page knows when that run could not write its record.
      return last === null ? null : recentRuns(ctx, Math.min(ulidMs(shown?.run.run_id ?? "") || nowMs, nowMs), last);
    }),
  ]);
  const deployment = pre.deployment === undefined ? await deploymentOf(ctx, fold) : pre.deployment;
  const installWindow = checks.installWindow;
  const { alarms, last: lastCycle } = checks;
  const read = pre.board === undefined ? checks.board.board : pre.board;
  const board = wholeOrNull(read);
  const boardFailed = pre.boardFailed === true || checks.board.failed || board !== read;
  const laneStalledAlarm = isLaneStalledAlarm(alarms) || checks.panel.rows.some((row) => row.code === "LANE_STALLED");
  const notWatching = pre.notWatching ?? (liveRead?.kind === "ok" && liveRead.snap.now.state === "not_watching");
  const audit = liveAudit(auditRaw, nowMs, fold, board, undefined, laneStalledAlarm, notWatching);
  const lane = laneStatusOf({
    audit,
    laneStalled: laneStalledAlarm,
    notWatching,
    lastCycleEnded: lastCycle?.ended ?? null,
  });
  const { state: laneState, lastCycleAt } = lane;
  const hasDefend = fold?.defend != null && defendOn(fold);
  const licensed = fold?.license !== undefined ? entitlementsOf(fold.license).defend : hasDefend;
  const readable =
    fold !== null &&
    fold.status === "folded" &&
    fold.degraded === null &&
    fold.defend !== undefined &&
    Array.isArray(fold.defend_orders) &&
    Array.isArray(fold.standdowns)
      ? fold
      : null;
  const orders = readable === null ? 0 : activeOrders(readable, wholeSecondNow(nowMs)).length;
  const pause = readable === null ? null : pauseWords(readable, nowMs);
  const defendState = defendCanonicalState({
    licensed,
    deployment,
    ordersInForce: orders,
    defendOn: hasDefend,
  });
  const health = validHealth(checks.read);
  const failing = (id: string) => health?.full.checks.find((c) => c.id === id && c.status === "fail");
  // When the thing a check measures last happened: the check holds its age at the time of the read.
  const lastAt = (c: { readonly value?: number | null | undefined } | undefined): string | null =>
    health === null || typeof c?.value !== "number" ? null : timeBefore(health.full.as_of, c.value);
  const agesUnread =
    health?.full.checks.some((c) => DATED_CHECKS.has(c.id) && typeof c.value === "number" && lastAt(c) === null) ===
    true;
  const { stage } = checks;
  const scanned = board?.run?.finished !== undefined;
  const firstDied = !scanned && stage?.kind === "later" && !stage.hasReceipt;
  const due = firstScanDue(ctx.deps.authority);
  const full = failing("run.state") ?? (firstDied ? {} : undefined);
  // A run that could not write its record is no read. The scan before it is the last one that counts.
  const unrecorded = new Set(recent?.runs.filter((r) => r.unrecorded === true).map((r) => r.run_id));
  const uncounted = board?.run !== undefined && unrecorded.has(board.run.run_id);
  const stopped =
    recent === null || recent.truncated
      ? undefined
      : stoppedFullScan(recent.runs, board, lastCompleteRun(board, unrecorded), nowMs);
  const lateFull = failing("cadence.full");
  const lateChange = failing("cadence.log");
  const changeCheck = health?.full.checks.find((c) => c.id === "cadence.log");
  // The check has no age when no change check ever ran. The full scan's own read stands in until the first is late.
  const neverChecked =
    changeCheck?.status === "pass" &&
    typeof changeCheck.value !== "number" &&
    scanned &&
    !watchingChanges(Date.parse(board?.run?.finished ?? ""), nowMs);
  const who = checks.delivery?.subscribed;
  const alertsUnread = who === "unread" && ctx.deps.installTopics !== undefined;
  // Mails about an attack still arrive then, so it is a gap and not "alerts reach nobody".
  const silence =
    checks.delivery?.kind === "cannot_page"
      ? [gapOf("silence_alarm", [GAP_WORDS.silence_alarm], "/install#needs", GAP_WORDS.silence_alarm_act)]
      : [];
  const watchdog = failing("witness.fresh");
  const signed = fold?.status === "folded";
  const [records, changes, match] = await Promise.all([
    board === null ? null : coverageReadsOf(ctx, board),
    // The page draws its own read, so the state speaks for that one, and not for an earlier one that went well.
    pre.hourlyFailed === true ? undefined : (pre.hourly ?? changesSince(ctx, board)),
    board !== null && signed && matchWaits(board) ? (ctx.deps.vulnsState?.("summary").catch(() => null) ?? null) : null,
  ]);
  const coverage = board === null ? null : completenessOf(board, records?.reads);
  const unchecked = uncheckedOf(board, ctx.deps.regionalAudit === undefined ? null : audit, {
    settled: health?.settled ?? [],
    signed,
    match,
    ...(coverage === null ? {} : { coverage }),
  });
  const reads = board === null ? null : scanReadOf(board);
  const changesMissing =
    changes === undefined ||
    (board !== null && changes !== null && changesUnread(board, displayedHistory(changes, liveRead)));
  const ringing = (alarms?.alarms ?? []).filter((a) => a.state === "ALARM");
  // While an approved upgrade waits out its lock, the running version is not the approved one, and that is expected.
  const adopting = fold?.decisions?.some(
    (d) => d.kind === "release.adopt" && (d.status === "pending" || d.status === "locked"),
  );
  const wrongRelease = health?.self_codes?.some(
    ({ code }) =>
      health.settled?.includes(code) !== true &&
      (code === "IMAGE_UNVERIFIED" || (code === "RELEASE_NOT_ADOPTED" && adopting !== true)),
  );
  // Every full scan and every change check writes the live record. One from long before the last of them has missed
  // what they found, so its cases are not the present ones.
  const recordAt = Date.parse((liveRead?.kind === "ok" ? liveRead.snap.at : lastCaseList(ctx.deps)?.at) ?? "");
  const lastChecks = [board?.run?.finished, lastAt(changeCheck)].map((at) => Date.parse(at ?? ""));
  const recordOld = lastChecks.some((at) => at <= nowMs && recordAt < at - changeLateMs());
  // Receipts that could not be read may hold a newer cycle than the newest one that could. A fresh one is proof enough.
  const cyclesUnread =
    (audit.receiptWarnings !== undefined && !(nowMs - Date.parse(lastCycleAt ?? "") < LANE_STALE_MS)) ||
    ((audit.refused ?? 0) > 0 && lastCycleAt === null);
  // A scan that finished leaves a board and a health record. One without the other is a record this page did not get.
  const recordsUnread =
    boardFailed ||
    (board === null && !checks.firstScan && !firstDied) ||
    (scanned && checks.read === HEALTH_NONE) ||
    stage?.kind === "failed" ||
    checks.read instanceof VerdictReadError ||
    (checks.read === null && ctx.deps.health !== undefined) ||
    (fold === null && ctx.deps.authority !== undefined) ||
    liveRead?.kind === "unread" ||
    recordOld ||
    agesUnread ||
    recent?.truncated === true ||
    audit.laneReadFailed === true ||
    (ctx.deps.regionalAudit !== undefined && auditRaw?.regionalResult.kind !== "ok") ||
    alarms?.alarms === null ||
    cyclesUnread;
  const never = auditRaw?.hasLaneReceipts === true && lastCycleAt === null && !recordsUnread;
  const verdict = heldState(
    ctx,
    {
      nowMs,
      asOf: lastCycleAt ?? board?.run?.finished ?? installWindow?.readAt ?? deployment?.readAt ?? ctx.now.toISOString(),
      firstScanDone: scanned || full !== undefined || !checks.firstScan,
      firstScanStarted: stage?.kind === "running" ? stage.since : null,
      firstScanLate:
        due !== undefined && nowMs >= due && stage?.kind === "before" ? { due: new Date(due).toISOString() } : null,
      firstScanEnded:
        board?.history.runs.every((r) => r.run_id === board.run.run_id) === true ? board.run.finished : null,
      installWindow,
      alarms: ringing,
      alarmsUnread: alarms?.alarms === null,
      alarmsClearAt: alarmsClearAt(health, ringing, nowMs),
      ...(watchdog === undefined ? {} : { watchdogSilent: { since: lastAt(watchdog) } }),
      signedFault:
        (failing("chain.run") ?? failing("chain.authority"))
          ? "record"
          : fold?.alarms?.some((a) => RECORD_FAULTS.has(a.code))
            ? "record_here"
            : wrongRelease === true
              ? "release"
              : null,
      selfCritical: selfCritical(board),
      storeReadFailed: recordsUnread,
      lane: {
        state: laneState,
        lastCycleAt: cyclesUnread ? null : lastCycleAt,
        oldestAgeS: audit.oldestAgeS,
        ...(never ? { never } : {}),
      },
      lastEventAt: audit.newestEvent,
      forwarding:
        audit.laneReadFailed && audit.regionalReadFailed
          ? null
          : {
              receiving: audit.regionalSummary.receiving.length,
              covered: audit.regionalSummary.covered,
              total: audit.regionalSummary.total,
              unread:
                ctx.deps.regionalAudit === undefined
                  ? audit.regionalSummary.total
                  : new Set(audit.regionalSummary.unread).size,
            },
      scan:
        stopped !== undefined
          ? { fault: "failed", at: new Date(ulidMs(stopped.run_id)).toISOString(), run: stopped.run_id }
          : full !== undefined
            ? {
                fault: "failed",
                at: firstDied ? null : lastAt(health?.full.checks.find((c) => c.id === "cadence.full")),
              }
            : lateFull !== undefined
              ? { fault: "late", at: lastAt(lateFull) }
              : lateChange !== undefined || neverChecked
                ? { fault: "change_late", at: lastAt(lateChange) }
                : null,
      lastFullScan: uncounted ? lastCompleteRun(board, unrecorded) : (board?.run?.started ?? null),
      lastFullScanEnded: board?.run?.finished ?? null,
      allRead:
        !uncounted &&
        coverage?.whole === true &&
        records?.unread === false &&
        reads !== null &&
        reads.tried > 0 &&
        reads.made === reads.tried &&
        reads.deniedAccounts === 0 &&
        checks.board.skipped === 0 &&
        !changesMissing &&
        !unchecked.choices.some((c) => c.why === "unsaid") &&
        audit.regionalSummary.unread.length === 0,
      ...(who === undefined || (who === "unread" && !alertsUnread)
        ? {}
        : { alerts: alertsUnread ? "unread" : NOBODY.has(who) ? "nobody" : "confirmed" }),
      ...(checks.delivery?.current?.active === undefined ? {} : { alertsTo: checks.delivery.current.active }),
      alertsReadAt: checks.delivery == null ? null : (pagerEvidence(checks.delivery)?.at ?? null),
      record:
        fold === null || (fold.status === "folded" && fold.degraded !== null)
          ? "unread"
          : fold.status === "folded"
            ? "ok"
            : "unsigned",
      recordCheckedAt: health?.full.checks.some(
        (c) => c.id === "chain.authority" && (c.status === "pass" || c.status === "attention"),
      )
        ? health.full.as_of
        : ctx.now.toISOString(),
      defend: {
        state: defendState,
        pause,
        readAt: deployment?.readAt ?? (deployment ? new Date(deployment.at).toISOString() : null),
      },
      notWatching,
      found: [...silence, ...unchecked.gaps],
      choices: unchecked.choices,
    },
    recordsUnread || alertsUnread || installWindow?.kind === "read_failed",
  );
  pageVerdicts.set(ctx, verdict);
  return {
    verdict,
    changesMissing,
    unchecked,
    coverageReads: records?.reads ?? {},
    checks,
    installWindow,
    deployment,
    lane,
    audit,
    laneStalledAlarm,
    laneResult: auditRaw?.laneResult,
  };
}
