import { SCAN_TICK_PERIOD_MS } from "../../model/grid.js";
import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
import { isoSecondWords } from "./when.js";

// The words of "Run a scan now" on /runs (pages/runs.ts, runstate.ts). The tick is read from the one cadence constant,
// so the page cannot promise a check the scanner does not make.

const TICK_MINUTES = Math.round(SCAN_TICK_PERIOD_MS / 60_000);

const minutes = (seconds: number): number => Math.round(seconds / 60);

export const RUN_NOW_WORDS = {
  /** The reason box: a field of its own, with a name, a hint and what happens to the words. */
  why_label: "Why you want a scan now",
  why_hint: "For example: changed a security group, want it checked",
  why_note: "Required, one line, up to 200 characters. It is kept with the request in the signed record.",
  /** Runs, AI checks column, for a run that called no model. */
  no_model_calls: "no model called",
  /** Beside the button while a full scan runs. */
  running: (since: string): string => `A full scan is running now, since ${since}.`,
  allowance_now: "Allowed now",
  allowance_unread: failureCopy`No usable run allowance was returned. Reload Runs.`,
  allowance_next: (at: string): string => `Next allowed at ${at}`,
  allowance_cap: (today: number, cap: number): string => `${today} of ${cap} today`,
  allowance_gap: (min: number): string => `minimum gap ${min} min`,
  finding_reason: (fid: string): string => `Re-check a fix for ${fid}`,
  hint: `Warden starts it at its next check, within ${TICK_MINUTES} minutes, if the minimum gap and daily limit allow.`,
  recorded: "Your request is recorded and signed. The scanner takes it at its next check.",
  requested: (validUntil: string | null): string =>
    validUntil === null
      ? "Recorded and signed. The scanner takes it at its next check."
      : `Recorded and signed. The scanner takes it at its next check, within ${TICK_MINUTES} minutes; it is valid until ${validUntil}.`,
  // The gate's own verdict: no check read the request before its signed window closed.
  expired: (from: string | null, decided: string): string =>
    from === null
      ? `A request expired before the scanner's next check (recorded at ${decided}); sign again.`
      : `Your request from ${from} expired before the scanner's next check; sign again.`,
  // No verdict and the signed window has closed: no check read it, so the scans themselves may not be running.
  lapsed: (from: string): string =>
    `Your request from ${from} was not taken: its window closed and no check recorded a result for it. If the scheduled scans are running, sign again.`,
  // No verdict yet, and the minimum gap outlasts the next check: that check answers the request, and says so here.
  gapAhead: (until: string, next: string, gapSeconds: number): string =>
    `A scan started less than ${minutes(gapSeconds)} minutes ago, so this install's minimum gap lasts until ${until}, past the scanner's next check at ${next}. That check takes this request only if a scheduled scan is due then; otherwise it records it as not taken, and you can sign again after ${until}.`,
  // The check that read a good request answered it as held by the install's own limits.
  held: (why: "min_gap" | "daily_limit" | "uncounted", decided: string, gapSeconds: number, until: string | null) => {
    if (why === "min_gap") {
      const again = until === null ? "You can sign again now." : `You can sign again after ${until}.`;
      return `Not taken at ${decided}: a scan had started inside this install's ${minutes(gapSeconds)}-minute minimum gap. ${again}`;
    }
    if (why === "daily_limit") {
      return `Not taken at ${decided}: this install's daily limit of manual scans was reached. You can sign again after midnight UTC.`;
    }
    return `Not taken at ${decided}: the scanner could not count today's manual scans, so it started none. Sign again.`;
  },
  // A scheduled scan the check was starting anyway answered the request.
  served: "The check that read this request was starting a scheduled scan, and that scan answers it.",
} as const;

// A full scan that is still running, on Runs and on its own page: present tense, and what comes when it ends.
export const RUN_RUNNING_WORDS = {
  row: "Running. What it finds and what it sends are written here when it ends.",
  page: (at: string, how: string, span: string): string =>
    `It started at ${at}${how} and is running: for ${span} so far. What it finds, what it reads and what it sends are written on this page when it ends.`,
  first: "the first full scan after install",
} as const;

// What a scan runs as, by where Warden is hosted, and what the console can say of one that has written no summary yet.
export const scanHostWords = (ecs: boolean) => (ecs ? ON_ECS : ON_EKS);
const ECS_UNFINISHED =
  "The scan task has not finished writing its run summary yet. Check the stopped or running scanner task in Amazon ECS.";
const ON_ECS = { unit: "task", label: "Task", active: ECS_UNFINISHED, unseen: ECS_UNFINISHED } as const;
const ON_EKS = {
  unit: "pod",
  label: "Pod",
  active: "The scan has not finished writing its run summary yet. The scan job is still active.",
  unseen:
    "The scan has not finished writing its run summary yet. Cluster access is unconfirmed, so the console cannot tell whether the scan job is still running. Check the scanner job in your cluster.",
} as const;

// Runs, Alerts column: what the run's own notification round recorded, and nothing it did not. The record says how many
// messages went to the channels set for it; what reached an inbox is its own record (Settings, Alerts), so this cell
// never says anything reached one.
export const ALERT_CELL_WORDS = {
  sent: (n: number): string => `Sent: ${n}`,
  /** A run that had nothing to itemize wrote its notification and sent none. */
  nothing: "None sent",
  /** Every count with its time: the run's post record (its posted_at) and its subscription read. */
  notice_published: (
    count: number,
    at: string,
    subscriptions?: { at: string; confirmed: number; pending: number },
  ): string =>
    `The Notice topic accepted ${count} ${count === 1 ? "message" : "messages"} in this run’s delivery round by ${isoSecondWords(at)}. ${
      subscriptions === undefined
        ? "Subscription status was not recorded."
        : `Email subscriptions checked at ${isoSecondWords(subscriptions.at)}: ${subscriptions.confirmed} confirmed, ${subscriptions.pending} pending. Inbox delivery is unverified.`
    }`,
  notice_held: (count: number): string =>
    `${count} ${count === 1 ? "notice held" : "notices held"} for email confirmation. Check your inbox after confirming.`,
  notice_without_recipient: (count: number): string =>
    `${count} ${count === 1 ? "notice" : "notices"} accepted. The subscription check showed no confirmed email recipients.`,
  notice_unread: failureCopy`Notice delivery was not recorded for this run.`,
  short_notice: (
    count: number,
    held: number | undefined,
    subs?: { readonly confirmed: number; readonly pending: number },
  ): string => {
    const base = `${count} ${count === 1 ? "notice" : "notices"} accepted`;
    const parts = [
      base,
      ...(held !== undefined && held > 0 ? [`${held} held`] : []),
      ...(subs === undefined ? [] : [`${subs.confirmed} confirmed, ${subs.pending} pending`]),
    ];
    return parts.join("; ");
  },
  unverified_footnote: "Inbox delivery is unverified: open a run's page for its full subscription receipt.",
} as const;

/** The Notice receipt shared by the run list and its detail. */
export function noticeReceiptWords(post: {
  notice_held?: number;
  notice_published?: number;
  notice_subscriptions?: Parameters<typeof ALERT_CELL_WORDS.notice_published>[2];
  posted_at: string;
}): string[] {
  const w = ALERT_CELL_WORDS;
  const accepted = post.notice_published;
  const held = post.notice_held;
  if (accepted === undefined && held === undefined && post.notice_subscriptions === undefined) return [];
  return [
    w.notice_published(accepted ?? 0, post.posted_at, post.notice_subscriptions),
    ...(held === undefined ? [] : [w.notice_held(held)]),
  ];
}

export const RUN_AI_HISTORY = "AI checks recorded for this run";

export const RUN_BEFORE_SIGNATURE =
  "This full scan used the scope approved at installation, before the first signature set the watching scope.";
export const RUN_SIGNED_SCOPE = "This full scan used the watching scope set by signature.";
export const RUN_SCOPE_UNREAD = readFailures.runPolicy("incomplete");
