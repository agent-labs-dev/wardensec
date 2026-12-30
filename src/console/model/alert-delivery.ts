import type { FoldState } from "../../authority/kernel/fold.js";
import type { CheckAnswer } from "../../checks/catalogue.js";
import {
  type AlertDelivery,
  alertDelivery,
  type DatedPagerRead,
  type DatedRouteRead,
  emailCheckFacts,
  newestRoute,
  PAGER_TEST_RUNBOOK,
  type PagerRead,
  pagerKind,
  type TopicCount,
  type TopicRead,
  ALERT_DELIVERY_WORDS as W,
  worstPagerRead,
} from "../../notify/alert-delivery.js";
import { fixedAlertAcceptedAt } from "../../notify/case-outbox-shapes.js";
import type { CaseNoticeStatus } from "../../notify/case-outbox-status.js";
import { errorInfo } from "../../obs/errors.js";
import { alarmNameOf } from "../../obs/plane.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { escHtml } from "../../render/html-escape.js";
import { OPEN_STATES } from "../../run/digest.js";
import type { ChecksCall } from "../checks.js";
import { displayReadOwner } from "../display-reads.js";
import { defendChosenNotRun } from "../pages/settings/defend.js";
import type { RequestContext } from "../types.js";
import { CHECK_WORDS } from "../words/install.js";
import { readFailures } from "../words/read-failures.js";
import { dateTimeWords } from "../words/when.js";
import { type AlarmRead, codeOfTitle, ownHealthOf, readInstallAlarms } from "./own-health.js";

// The console's side of the one delivery decision (src/notify/alert-delivery.ts): what the stored boards and the ledger
// say, turned into its facts. Settings › Alerts, Install, Now and Cases call readAlertDelivery or alertDeliveryFrom and
// print what comes back; none of them decides delivery on its own.

export type { TopicRead } from "../../notify/alert-delivery.js";

type BoardRow = DashboardInput["findings"][number];

const CODE = "DEADMAN_UNSUBSCRIBED";
// The subjects the dead-man check files its row under (src/selfcheck/deadman.ts subscriptionCheck), as the row's text
// carries them: "(no subscription)", "(subscription unconfirmed)", with a space or the code's underscore.
const CANNOT_PAGE = /\b(alarm[ _]absent|actions[ _]disabled|no[ _]pager[ _]topic)\b/;

function subjectRead(row: BoardRow): PagerRead {
  const text = [row.observed, ...row.resources.map((r) => `${r.type} ${r.handle} ${r.name ?? ""}`)].join(" ");
  if (/\bsubscription[ _]unconfirmed\b/.test(text)) return "pending";
  if (/\bno[ _]subscription\b/.test(text)) return "none";
  if (CANNOT_PAGE.test(text)) return "cannot_page";
  return "unconfirmed";
}

const isDeadman = (f: BoardRow) => codeOfTitle(f.title) === CODE;

// A partial dead-man receipt can name another failed call ahead of a partial subscription listing.
const DEADMAN_READ = /^(DescribeMetricFilters|DescribeAlarms|ListSubscriptionsByTopic) /;

function subscriptionsUnread(board: DashboardInput): boolean {
  return board.coverage.receipts.some(
    (r) => r.collector === "selfcheck" && r.status !== "OK" && (r.detail === undefined || DEADMAN_READ.test(r.detail)),
  );
}

function pagerReadOf(board: DashboardInput, change = false): DatedPagerRead | null {
  const at = board.run.finished;
  if (!Number.isFinite(Date.parse(at))) return null;
  const rows = ownHealthOf(board).filter(isDeadman);
  const reads = rows
    .filter((row) => row.state !== "RESOLVED")
    .map((row) => (OPEN_STATES.has(row.state) ? subjectRead(row) : ("unread" as const)));
  if (reads.includes("cannot_page")) return { at, pager: "cannot_page" };
  if (subscriptionsUnread(board)) return { at, pager: "unread" };
  if (reads.length > 0) return { at, pager: worstPagerRead(reads) };
  if (change && rows.length === 0) return null;
  return {
    at,
    pager: board.findings_truncated || board.run.state !== "COMPLETE" ? "unread" : "confirmed",
  };
}

export interface AlertDeliveryInput {
  readonly board: DashboardInput | null;
  readonly hourly?: DashboardInput | null;
  readonly state: FoldState | null;
  /** The e-mail check's answer, when a person just ran it. */
  readonly check?: CheckAnswer | null;
  readonly automaticEmailCheck?: boolean;
  readonly current?: DatedPagerRead;
  readonly route?: DatedRouteRead | null;
}

/** The decision from what a page already holds. */
export function alertDeliveryFrom(i: AlertDeliveryInput): AlertDelivery {
  const checkedAt = i.check?.at ?? null;
  const check =
    i.check == null || checkedAt === null
      ? null
      : {
          at: checkedAt,
          facts: emailCheckFacts(i.check),
          automatic: i.automaticEmailCheck === true,
        };
  let scan: DatedPagerRead | null = null;
  let change: DatedPagerRead | null = null;
  try {
    if (i.board !== null) scan = pagerReadOf(i.board);
    if (i.hourly != null && (scan === null || Date.parse(i.hourly.run.started) > Date.parse(scan.at)))
      change = pagerReadOf(i.hourly, true);
  } catch {
    // A board that could not be read supplies no evidence.
  }
  return alertDelivery({
    scan,
    change,
    defendWaiting: i.state?.defend != null && i.state.degraded === null && defendChosenNotRun(i.state),
    check,
    ...(i.current === undefined ? {} : { current: i.current }),
    ...(i.route == null ? {} : { route: i.route }),
  });
}

const freshEmailReads = new WeakMap<
  ChecksCall,
  { readonly until: number; readonly result: Promise<CheckAnswer | null> }
>();

function freshEmailRead(check: ChecksCall, now: number): Promise<CheckAnswer | null> {
  const current = freshEmailReads.get(check);
  if (current !== undefined && current.until > now) return current.result;
  const result = check("email_confirmed").catch(() => null);
  freshEmailReads.set(check, { until: now + 60_000, result });
  return result;
}

/** The decision from the stores: the whole full board, the newest change check's, and the ledger. */
export async function readAlertDelivery(
  ctx: Pick<RequestContext, "deps">,
  check: CheckAnswer | null = null,
  freshAt?: number,
  nextScan?: string | null,
  observed?: readonly [AlarmRead | null, TopicRead | null],
): Promise<AlertDelivery> {
  let board: DashboardInput | null = null;
  let hourly: DashboardInput | null = null;
  let state: FoldState | null = null;
  try {
    board = await ctx.deps.store.dashboard();
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "dashboard", error: errorInfo(e) });
  }
  try {
    const store = ctx.deps.store;
    const held = typeof store.hourly === "function" ? (await store.hourly().catch(() => null))?.board : null;
    hourly = held === "unreadable" ? null : (held ?? null);
  } catch {
    hourly = null;
  }
  try {
    state = ctx.deps.authority === undefined ? null : await ctx.deps.authority.fold();
  } catch {
    state = null;
  }
  const emailCheck =
    check === null && board === null && freshAt !== undefined && ctx.deps.checks !== undefined
      ? await freshEmailRead(ctx.deps.checks, freshAt)
      : check;
  const [alarms, topics] = observed ?? (await Promise.all([readInstallAlarms(ctx.deps), readInstallTopics(ctx)]));
  const current = currentPagerRead(alarms, topics);
  const route = keptRoute(ctx.deps, alarmRouteRead(alarms));
  const delivery = alertDeliveryFrom({
    board,
    hourly,
    state,
    check: emailCheck,
    automaticEmailCheck: check === null && emailCheck !== null,
    ...(current === undefined ? {} : { current }),
    ...(route === null ? {} : { route }),
  });
  return {
    ...delivery,
    ...(delivery.kind === "unread" ? { status: "Pager check incomplete" } : {}),
    ...(topics === null ? {} : { topics }),
    ...(nextScan == null ? {} : { nextScan }),
  };
}

const time = (at: string): string => `<time datetime="${escHtml(at)}">${dateTimeWords(Date.parse(at))}</time>`;

// The newest alarm-route reading each console has made: a later denied read keeps it, a later conclusive one replaces it.
const keptRoutes = new WeakMap<object, DatedRouteRead>();

function keptRoute(deps: object, read: DatedRouteRead | null): DatedRouteRead | null {
  const owner = displayReadOwner(deps);
  const kept = newestRoute([read, keptRoutes.get(owner)]);
  if (kept !== null) keptRoutes.set(owner, kept);
  return kept;
}

const ROUTE_LABEL: Readonly<Record<DatedRouteRead["from"], string>> = {
  scan: W.scan_at,
  change: "Pager · change check",
  alarms: "CloudWatch alarms checked at",
};

/** The reading behind a route that cannot page, when that is the status. */
function routeFailure(d: AlertDelivery): { label: string; read: DatedPagerRead } | null {
  const route = d.route;
  if (d.kind !== "cannot_page" || route == null || route.pages) return null;
  return { label: ROUTE_LABEL[route.from], read: { at: route.at, pager: "cannot_page" } };
}

/** The receipt that supports the current Pager status, in reader order. */
export function pagerEvidence(d: AlertDelivery): { label: string; at: string } | null {
  const failure = routeFailure(d);
  if (failure !== null) return { label: failure.label, at: failure.read.at };
  const match = (read: DatedPagerRead | null): read is DatedPagerRead =>
    read !== null && pagerKind(read.pager, d.kind === "awaiting_defend") === d.kind;
  const reads = [
    [d.current ?? null, d.current === undefined ? "" : currentEvidenceLabel(d.current)],
    [d.change, "Pager · change check"],
    [d.scan, W.scan_at],
  ] as const;
  const latest = reads
    .flatMap(([read, label]) => (match(read) ? [{ label, at: read.at }] : []))
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at))[0];
  if (latest !== undefined) return latest;
  return d.check === null ? null : { label: W.check_at, at: d.check.at };
}

const SNS_AT = "SNS subscriptions checked at";

function currentEvidenceLabel(read: DatedPagerRead): string {
  if (read.pager === "none" || read.pager === "pending" || read.active !== undefined) return SNS_AT;
  if (read.pager === "cannot_page") return "CloudWatch alarms checked at";
  return "CloudWatch and SNS checks at";
}

// Each reading once, the current one first: with a known current reading, only newer readings that count; with an
// unread one, the newest earlier reading beside it, never every one. A route that cannot page names its own reading.
function scanEvidence(d: AlertDelivery, topics: TopicRead | null = null): string {
  const evidence = (label: string, read: DatedPagerRead) => {
    const kind = pagerKind(read.pager, d.kind === "awaiting_defend");
    const words = read.active !== undefined && kind === "test_needed" ? W.confirmed(read.active) : W.status[kind];
    const status = kind === d.kind ? "" : ` · ${escHtml(words)}`;
    return `${escHtml(label)} ${time(read.at)}${status}`;
  };
  const failure = routeFailure(d);
  const route = failure !== null && d.route?.from === "change" ? { ...failure, label: W.change_at } : failure;
  const shown = new Set<string>();
  const line = (entries: readonly ({ label: string; read: DatedPagerRead } | null)[]) =>
    entries
      .flatMap((e) => {
        if (e === null || shown.has(`${e.label}@${e.read.at}`)) return [];
        shown.add(`${e.label}@${e.read.at}`);
        return [evidence(e.label, e.read)];
      })
      .join(" · ");
  if (d.current !== undefined) {
    const current = d.current;
    const known = current.pager !== "unread";
    const later = (read: DatedPagerRead | null) =>
      read !== null && (known ? read.pager !== "unread" && Date.parse(read.at) > Date.parse(current.at) : true);
    const others = (
      [
        [W.scan_at, d.scan],
        [W.change_at, d.change],
      ] as const
    )
      .flatMap(([label, read]) => (later(read) && read !== null ? [{ label, read }] : []))
      .sort((a, b) => Date.parse(b.read.at) - Date.parse(a.read.at))
      .slice(0, known ? 2 : 1);
    const label = currentEvidenceLabel(current);
    // The SNS count printed beside it already carries this reading's time.
    const own = topics !== null && current.at === topics.at && label === SNS_AT;
    return line([own ? null : { label, read: current }, route, ...others]);
  }
  const scan = d.scan === null ? escHtml(W.no_scan) : evidence(W.scan_at, d.scan);
  if (d.scan !== null) shown.add(`${W.scan_at}@${d.scan.at}`);
  const change = d.change === null ? null : { label: W.change_at, read: d.change };
  const rest = line([route, change]);
  return rest === "" ? scan : `${scan} · ${rest}`;
}

export function emailCheckOutcome(answer: CheckAnswer | null, failure?: import("../checks.js").CheckFailure): string {
  if (failure !== undefined) return `<p class="warn">${escHtml(CHECK_WORDS.failure[failure])}</p>`;
  if (answer === null) return `<p class="warn">${escHtml(CHECK_WORDS.no_answer)}</p>`;
  if (answer.at !== null) return "";
  const words = answer.status === "limited" ? CHECK_WORDS.status.limited : "Check did not run. Try again in a minute";
  return `<p class="warn">${escHtml(words)}.</p>`;
}

/** Subscription evidence and the next step for verifying delivery; with topics, the SNS count follows it. */
export function alertDeliveryHtml(
  d: AlertDelivery,
  link: { href: string; text: string } | null = null,
  showCheck = true,
  showStatus = true,
  topics: TopicRead | null = null,
): string {
  const to = link === null ? "" : ` <a href="${escHtml(link.href)}">${escHtml(link.text)}</a>`;
  const check =
    d.check === null || !showCheck
      ? ""
      : `<p class="quiet">${escHtml(W.check_at)} ${time(d.check.at)}. ${escHtml(W.check_scope)}</p><p>${escHtml(d.check.pager)}</p><p>${escHtml(d.check.notice)}</p>`;
  const detail = d.kind === "unconfirmed" || d.kind === "no_email" ? "" : ` <strong>${escHtml(d.sentence)}</strong>`;
  const todo = d.kind === "test_needed" ? `<a href="${PAGER_TEST_RUNBOOK}">${escHtml(d.todo)}</a>` : escHtml(d.todo);
  const status = showStatus ? `<span class="pill warn">${escHtml(d.status)}</span>` : "";
  const read = scanEvidence(d, topics);
  const evidence = read === "" ? "" : `<p class="quiet">${read}</p>`;
  return `<div class="delivery-state delivery-warn" role="status" data-delivery="${d.kind}"><p>${status}${detail}${to}</p>${evidence}${check}<p class="delivery-todo">${todo}</p></div>${topics === null ? "" : topicReadHtml(topics)}`;
}

/** A live SNS confirmation leaves a test reminder, not a subscription action. */
export function confirmedPager(d: AlertDelivery | null): boolean {
  return d?.kind === "test_needed" && (d.topics?.pager?.confirmed ?? 0) > 0;
}

/** Show evidence outside the urgent list, keeping the count when the Pager owns the only action. */
export function pagerContext(input: { delivery?: AlertDelivery; pagerOnly?: boolean; checkLine?: string }): string {
  const d = input.delivery;
  const reminder =
    d && confirmedPager(d) ? `<p class="muted" data-confirmed-pager>Pager · ${escHtml(d.status)}</p>` : "";
  const checks =
    input.pagerOnly && input.checkLine
      ? `<p class="muted"><a href="/install#needs">${escHtml(input.checkLine)}</a></p>`
      : "";
  return reminder + checks;
}

// One status, one sentence and the one reading behind them.
export function alertDeliveryLine(d: AlertDelivery, showEvidence = true): string {
  const read = pagerEvidence(d);
  // An unread live reading keeps the newest earlier reading beside it, so a failed SNS read never hides the scan's.
  const dated =
    d.current?.pager === "unread"
      ? scanEvidence(d)
      : read === null
        ? escHtml(W.no_scan)
        : `${escHtml(read.label)} ${time(read.at)}`;
  if (d.kind === "none") {
    const evidence = showEvidence && read !== null ? ` · <span class="quiet">${dated}</span>` : "";
    return `<p class="delivery-line delivery-line-warn" data-delivery="${d.kind}"><a href="/settings#alerts">${escHtml(d.status)}</a> · ${escHtml(d.todo)}${evidence}</p>`;
  }
  const detail = !showEvidence && d.kind === "unconfirmed" ? "" : ` ${escHtml(d.sentence)}`;
  const evidence = showEvidence ? ` <span class="quiet">${dated}</span>` : "";
  if (confirmedPager(d)) {
    return `<p class="delivery-line" data-delivery="${d.kind}"><span>Pager · ${escHtml(d.status)}.${detail}</span>${evidence} <a href="/settings#alerts">Test pager</a></p>`;
  }
  return `<p class="delivery-line delivery-line-warn" data-delivery="${d.kind}"><a href="/settings#alerts">${escHtml(d.status)}.${detail}</a>${evidence}</p>`;
}

/**
 * The live Pager subscription reading: SNS's own count. Only when SNS gave no Pager count does an alarm list that was
 * read and does not page stand in for it; the alarm's route is otherwise its own reading (alarmRouteRead).
 */
export function currentPagerRead(alarms: AlarmRead | null, topics: TopicRead | null): DatedPagerRead | undefined {
  const pager = topics?.pager;
  if (topics !== null && pager != null) {
    if (pager.confirmed === 0) return { at: topics.at, pager: pager.pending > 0 ? "pending" : "none" };
    return { at: topics.at, pager: "confirmed", active: pager.confirmed };
  }
  const route = alarmRouteRead(alarms);
  if (route?.pages === false) return { at: route.at, pager: "cannot_page" };
  const at =
    alarms === null
      ? topics?.at
      : topics === null || Date.parse(alarms.at) <= Date.parse(topics.at)
        ? alarms.at
        : topics.at;
  return at === undefined ? undefined : { at, pager: "unread" };
}

/** Whether the alarm for Warden going silent pages the Pager topic; nothing when the alarm list was not read. */
export function alarmRouteRead(alarms: AlarmRead | null): DatedRouteRead | null {
  if (alarms?.alarms == null) return null;
  const pages = alarms.alarms.some((alarm) => alarm.name === alarmNameOf("deadman_full") && alarm.pages);
  return { at: alarms.at, pages, from: "alarms" };
}

export function topicCount(attributes: Readonly<Record<string, string>>): TopicCount | null {
  const count = (value: string | undefined): number =>
    value !== undefined && /^\d+$/.test(value) ? Number(value) : Number.NaN;
  const confirmed = count(attributes.SubscriptionsConfirmed);
  const pending = count(attributes.SubscriptionsPending);
  return Number.isSafeInteger(confirmed) && Number.isSafeInteger(pending) ? { confirmed, pending } : null;
}

export async function readInstallTopics(ctx: Pick<RequestContext, "deps">): Promise<TopicRead | null> {
  try {
    return (await ctx.deps.installTopics?.()) ?? null;
  } catch (e) {
    ctx.deps.log.debug("console.read.failed", { read: "install_topics", error: errorInfo(e) });
    return { at: ctx.deps.clock().toISOString(), pager: null, notice: null };
  }
}

export interface AlertPublish {
  readonly id: string;
  readonly at: string;
  readonly route: "pager" | "notice";
  readonly watcher: string;
  readonly alarmState?: "ALARM" | "OK" | "INSUFFICIENT_DATA";
  readonly pending?: boolean;
}

/** Only the Notice topic's acknowledged case mail is attributable in the installed outbox.
 * Missing acknowledgements, incomplete discovery and an unread outbox cannot prove an empty history. */
export function casePublications(records: CaseNoticeStatus | "unread" | undefined): readonly AlertPublish[] | null {
  if (!records || records === "unread" || records.partial || records.atCapacity) return null;
  const accepted: AlertPublish[] = [];
  for (const row of records.notices) {
    const fixedAt = fixedAlertAcceptedAt(row);
    if (row.target || (row.state !== "provider_accepted" && fixedAt === undefined)) continue;
    const at = fixedAt ?? row.acknowledged_at;
    if (!at || !Number.isFinite(Date.parse(at))) return null;
    accepted.push({ id: row.notice_id ?? row.id, at, route: "notice", watcher: row.kind });
  }
  return accepted;
}

export type PublicationHistory =
  | readonly AlertPublish[]
  | Awaited<ReturnType<typeof import("../../notify/alert-publishes.js").alertPublicationReport>>;

export async function readPublishes(ctx: Pick<RequestContext, "deps">): Promise<PublicationHistory | null> {
  if (!ctx.deps.alertPublishes) return null;
  try {
    const history = await ctx.deps.alertPublishes();
    const events = "rows" in history ? history.rows : history;
    return events.every(
      (e) =>
        typeof e.id === "string" &&
        e.id.length > 0 &&
        typeof e.watcher === "string" &&
        e.watcher.length > 0 &&
        typeof e.at === "string" &&
        Number.isFinite(Date.parse(e.at)) &&
        (e.route === "pager" || e.route === "notice") &&
        (e.alarmState === undefined || ["OK", "ALARM", "INSUFFICIENT_DATA"].includes(e.alarmState)) &&
        (e.pending === undefined || typeof e.pending === "boolean"),
    )
      ? history
      : null;
  } catch {
    return null;
  }
}

export function topicReadHtml(read: TopicRead): string {
  const count = (name: string, c: TopicCount | null) =>
    c === null
      ? readFailures.topic(name).slice(0, -1)
      : `${name} has ${c.confirmed} confirmed and ${c.pending} pending`;
  const none = read.pager?.confirmed === 0 ? " Pager alarms reach nobody." : "";
  return `<p>${count("Pager", read.pager)}. ${count("Notice", read.notice)}.${none} <span class="quiet">SNS, ${time(read.at)}</span></p>`;
}

export function deliveryEvidenceHtml(
  delivery: AlertDelivery | null,
  topics: TopicRead | null,
  showStatus: boolean,
): string {
  if (delivery === null) return topics === null ? "" : topicReadHtml(topics);
  const link = { href: "/settings#alerts", text: "Settings › Alerts" };
  const pager = alertDeliveryHtml(delivery, link, true, showStatus, topics);
  return `<details class="fold"><summary>Delivery evidence</summary>${pager}</details>`;
}
