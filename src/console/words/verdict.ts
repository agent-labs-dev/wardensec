import type { Sentence } from "../model/cases.js";
import type { DefendCanonicalState, WardenState } from "../model/verdict.js";
import { type FailureCopy, failureCopy } from "./failure-copy.js";
import { type ReadCause, readFailures } from "./read-failures.js";
import { CASE_STATUS_WORDS, STATUS_WORDS } from "./status.js";

export const OPERATING_GAP = "Working with gaps";

export const DEFEND_STATE_LABELS: Readonly<Record<DefendCanonicalState, string>> = Object.freeze({
  not_included: "Not included",
  licensed_not_deployed: "Licensed (not deployed)",
  deploying: "Deploying",
  ready_no_orders: "Ready (standing orders off)",
  protecting: "Protecting",
  read_failed: failureCopy`Read failed`,
});

export const VERDICT_STRIP_LABELS = Object.freeze({
  event_lane: "Live events",
  regions: "Regions forwarding",
  defend: "Defend",
  install_window: "Install window",
  lane_ok: "Working",
  lane_incomplete: "Incomplete",
  lane_stalled: "Stalled",
  lane_behind: "Behind",
  lane_unread: failureCopy`Read failed`,
  lane_unknown: "Not yet",
  regions_unchecked: STATUS_WORDS.unknown,
  window_closed: CASE_STATUS_WORDS.closed,
  window_open: "Open",
  window_expired: "Expired · setting still on",
  window_read_failed: failureCopy`Read failed`,
  window_unknown: "Unknown",
});

export const VERDICT_GAPS = Object.freeze({
  window_read_failed: (cause?: ReadCause) => readFailures.window(cause ?? "incomplete"),
  window_read_failed_action: "Review Parameters",
  lane_behind: "Live events are arriving late, delaying alerts while scheduled scans continue.",
  lane_unread: failureCopy`Live detection status is unknown after a failed check, and scheduled scans still run.`,
  lane_action: "Check live detection",
  get defend_read_failed() {
    return readFailures.deploymentState();
  },
});

const DAY_MS = 86_400_000;
const clock = (ms: number): string => `${new Date(ms).toISOString().slice(11, 16)} UTC`;

/** The day of a past moment as a person says it: "today", "yesterday" or "24 December". */
function dayOf(ms: number, nowMs: number): string {
  const days = Math.floor(nowMs / DAY_MS) - Math.floor(ms / DAY_MS);
  if (days === 0) return "today";
  if (days === 1) return "yesterday";
  const sameYear = new Date(ms).getUTCFullYear() === new Date(nowMs).getUTCFullYear();
  return new Date(ms).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "long",
    timeZone: "UTC",
    ...(sameYear ? {} : { year: "numeric" }),
  });
}

/** "today, 06:00 UTC", or null for a time the record does not give. */
export function dayClockWords(iso: string | null | undefined, nowMs: number): string | null {
  const ms = Date.parse(iso ?? "");
  return Number.isFinite(ms) ? `${dayOf(ms, nowMs)}, ${clock(ms)}` : null;
}

/** The clock alone on the same day, for "since" and "at": "11:05 UTC". */
export function sinceWords(iso: string | null | undefined, nowMs: number): string | null {
  const ms = Date.parse(iso ?? "");
  if (!Number.isFinite(ms)) return null;
  return Math.floor(ms / DAY_MS) === Math.floor(nowMs / DAY_MS) ? clock(ms) : `${dayOf(ms, nowMs)}, ${clock(ms)}`;
}

/** The age of the newest event in whole words. The page script counts it on in the same words (client.ts data-long). */
export function longAgo(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const [n, unit] =
    s < 60
      ? [s, "second"]
      : s < 3600
        ? [Math.floor(s / 60), "minute"]
        : s < 172_800
          ? [Math.floor(s / 3600), "hour"]
          : [Math.floor(s / 86_400), "day"];
  return `${n} ${unit}${n === 1 ? "" : "s"} ago`;
}

export const STATE_WORDS = Object.freeze({
  last_event: "Last event",
  cases_quiet: "An empty list here does not mean that nothing is happening.",
  pause_act: "Open Defend in Settings",
});

/** Warden's state in words: the first sentence, what follows it, and the one thing to press. */
export interface StateLine {
  readonly lead: string;
  readonly rest: Sentence;
  readonly act: { readonly href: string; readonly label: string } | null;
}

const line = (lead: string, rest: string | Sentence, href: string, label: string): StateLine => ({
  lead,
  rest: typeof rest === "string" ? [rest] : rest,
  act: { href, label },
});

const gapCount = (n: number): string => `${n} ${n === 1 ? "gap" : "gaps"}`;
const QUEUE_DAYS = 4;
const CHECK = "Check your Warden install.";
const SCHEDULED = "Until the reader is back, only scheduled scans watch your account.";
const LIVE_GOES_ON = " Live watching goes on.";

/** Every sentence Warden says about its own state. Each one names what is lost, since when, and what to press. */
export const STATE_LINES = {
  starting: (at: string | null): StateLine =>
    line(
      "Warden is starting.",
      at === null
        ? "The first full scan begins in a few minutes."
        : `The first full scan began at ${at}. Its results appear here when it ends.`,
      "/runs",
      "Follow the scan",
    ),
  reader_stopped: (at: string | null, forMs: number): StateLine =>
    line(
      at === null ? "Warden is not reading live events." : `Warden stopped reading live events at ${at}.`,
      forMs >= QUEUE_DAYS * DAY_MS
        ? `A queue keeps new events for ${QUEUE_DAYS} days, so the oldest ones are lost. ${SCHEDULED}`
        : `New events wait in a queue for ${QUEUE_DAYS} days, so none is lost. ${SCHEDULED}`,
      "/runbooks/R-14#live-event-reader-stalled",
      "See what to do",
    ),
  no_region: (): StateLine =>
    line(
      "Warden gets no live events from any Region.",
      "Only scheduled scans watch your account.",
      "/install#not-checked",
      "See how to repair it",
    ),
  scan_failed: (at: string | null, live: boolean, run?: string): StateLine =>
    line(
      failureCopy`The last full scan did not finish${at === null ? "" : ` (${at})`}.`,
      live ? LIVE_GOES_ON.trim() : "",
      run === undefined ? "/runs" : `/runs/${run}`,
      "See why",
    ),
  scan_late: (at: string | null, live: boolean): StateLine =>
    line(
      "The next full scan is late.",
      `${at === null ? "None has finished yet." : `The last one ended ${at}.`}${live ? LIVE_GOES_ON : ""}`,
      "/runs",
      "See why",
    ),
  first_scan_late: (due: string | null): StateLine =>
    line(
      "The first full scan has not run.",
      due === null ? "It is late." : `It was due ${due}.`,
      "/runs",
      "See what to do",
    ),
  change_late: (at: string | null, live: boolean): StateLine =>
    line(
      "The next change check is late.",
      `${at === null ? "None has finished yet." : `The last one ended ${at}.`}${live ? LIVE_GOES_ON : ""}`,
      "/runs",
      "See why",
    ),
  no_scan: (): StateLine =>
    line("Warden is not watching.", "It has no recent full scan of your account.", "/runs", "See why"),
  alerts: (): StateLine =>
    line(
      "Warden is watching, but its alerts reach nobody.",
      "No alarm address is confirmed.",
      "/settings#alerts",
      "Confirm an address",
    ),
  unexpected_write: (): StateLine =>
    line(
      CHECK,
      "Warden's own access was used for a change that neither Warden nor its setup makes. Treat it as a break-in.",
      "/runbooks/SELF-revoke",
      "See what to do",
    ),
  self_critical: (): StateLine =>
    line(CHECK, "The last scan found a critical problem with Warden itself.", "/install#needs", "See the problem"),
  record: (who: "The last scan" | "This page" | "Warden"): StateLine =>
    line(
      CHECK,
      `${who} found a critical problem with the signed record, the list of everything you approved.`,
      "/ledger",
      "See the problem",
    ),
  release: (): StateLine =>
    line(
      CHECK,
      "The last scan could not confirm that the running version is the one you approved.",
      "/install/reference/version",
      "See the problem",
    ),
  watchdog: (at: string | null): StateLine =>
    line(
      CHECK,
      at === null
        ? "The Watchdog's last report cannot be trusted, so nothing outside the scanner checks Warden."
        : `The Watchdog has been silent since ${at}, so nothing outside the scanner checks Warden.`,
      "/runbooks/R-01",
      "See what to do",
    ),
  setup_access: (): StateLine =>
    line(
      CHECK,
      "The access that setup used is still switched on and its time is over.",
      "/install/reference/parameters#param-gate-GateBootstrap",
      "See what to do",
    ),
  unknown: (at: string | null): StateLine =>
    line(
      "Warden cannot tell if it is working.",
      at === null
        ? "This page could not read Warden's own records."
        : `This page could not read Warden's own records since ${at}.`,
      "/",
      "Try again",
    ),
  alerts_unread: (at: string | null): StateLine =>
    line(
      failureCopy`Warden does not know if its alerts reach you.`,
      at === null ? "The list of who gets them did not load." : `The list of who gets them has not loaded since ${at}.`,
      "/settings#alerts",
      "Check the address",
    ),
  setup_unread: (at: string | null): StateLine =>
    line(
      failureCopy`Warden does not know if the access that setup used is closed.`,
      at === null ? "That setting did not load." : `That setting has not loaded since ${at}.`,
      "/install/reference/parameters#param-gate-GateBootstrap",
      "Check the setting",
    ),
  gap: (words: Sentence, act: { readonly href: string; readonly label: string }): StateLine => ({
    lead: `Warden is working, with ${gapCount(1)}.`,
    rest: words,
    act,
  }),
  gaps: (n: number, words: Sentence): StateLine => ({
    lead: `Warden is working, with ${gapCount(n)}.`,
    rest: ["The biggest: ", ...words],
    act: { href: "/#not-checked", label: `See all ${n}` },
  }),
  working: (scan: string | null, all: boolean): StateLine => ({
    lead: "Warden is working.",
    rest: [
      [scan === null ? "" : `Last full scan ${scan}.`, all ? "Everything it should read was read." : ""]
        .filter((part) => part !== "")
        .join(" "),
    ],
    act: null,
  }),
};

/** The one group of words at the foot of the menu. */
export function footWords(state: WardenState, gaps = 0): string {
  const words: Readonly<Record<WardenState, string>> = {
    starting: "starting",
    "not-watching": "not watching",
    "alerts-reach-nobody": "alerts reach nobody",
    "check-install": "check the install",
    unknown: "state unknown",
    gaps: `working, ${gapCount(gaps)}`,
    working: "working",
  };
  return `Warden: ${words[state]}`;
}

/** A list of names in a sentence, never cut to "+8 more": "a, b and 13 other Regions". */
export function regionWords(regions: readonly string[]): string {
  if (regions.length <= 1) return regions[0] ?? "";
  const shown = regions.length <= 3 ? regions.slice(0, -1) : regions.slice(0, 2);
  const last = regions.length <= 3 ? regions[regions.length - 1] : `${regions.length - 2} other Regions`;
  return `${shown.join(", ")} and ${last}`;
}

const listWords = (names: readonly string[]): string => {
  const shown = names.length <= 3 ? names : [...names.slice(0, 2), `${names.length - 2} more`];
  return shown.length <= 1 ? (shown[0] ?? "") : `${shown.slice(0, -1).join(", ")} and ${shown.at(-1)}`;
};

const COUNT_WORDS = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine", "Ten"];
const alarmCount = (n: number): string => `${COUNT_WORDS[n] ?? n} alarm${n === 1 ? "" : "s"}`;

/** The four parts of Warden that Health lists, each with what it does now. The time stands beside these words. */
export const PART_WORDS = Object.freeze({
  title: "Is Warden running?",
  live: "Live events",
  scan: "Full scan",
  alerts: "Alerts",
  record: "Signed record",
  unread: failureCopy`Did not load just now.`,
  not_yet: "Nothing read yet.",
  live_from: (covered: number, total: number): string =>
    total <= 0
      ? "Arrive."
      : covered < total
        ? `Arrive from ${covered} of ${total} Regions.`
        : total === 1
          ? "Arrive from your Region."
          : `Arrive from all ${total} Regions.`,
  live_none: "Arrive from no Region.",
  live_stopped: "The reader has stopped.",
  live_waits: "The reader has not started yet.",
  live_at: (at: string): string => `Last read ${at}`,
  scan_done: "The last one finished.",
  scan_runs: "The first one runs now.",
  scan_waits: "The first one begins in a few minutes.",
  scan_failed: failureCopy`The last one did not finish.`,
  scan_late: "The next one is late.",
  scan_overdue: "The first one is late.",
  change_late: "The last one finished, but the next change check is late.",
  scan_since: (at: string): string => `Since ${at}`,
  scan_due: (at: string): string => `Due ${at}`,
  scan_at: (at: string): string => `Ended ${at}`,
  scan_began: (at: string): string => `Began ${at}`,
  scan_stopped: (at: string): string => `Stopped ${at}`,
  scan_last: (at: string): string => `Last one ended ${at}`,
  alerts_to: (n: number | undefined): string =>
    n === undefined || n <= 1 ? "Go to one confirmed address." : `Go to ${n} confirmed addresses.`,
  alerts_nobody: "Reach nobody. No alarm address is confirmed.",
  alerts_at: (at: string): string => `Read ${at}`,
  record_ok: "In order.",
  record_fault: "Has a critical problem.",
  record_none: "Holds nothing yet. You have not signed.",
  record_at: (at: string): string => `Checked ${at}`,
  see: "See what to do",
  why: "See why",
  problem: "See the problem",
  confirm: "Confirm an address",
  approver: "Make yourself the approver",
  /** Alarms that began while Warden was set up. They change nothing and leave by themselves. */
  setup_alarms: (n: number, clears: string | null): string =>
    `${alarmCount(n)} rang during setup. Nothing is wrong and you do not need to act.${clears === null ? "" : ` ${n === 1 ? "It" : "They"} should clear by ${clears}.`}`,
  other_alarms: (n: number): string =>
    `${alarmCount(n)} of Warden's own ${n === 1 ? "rings" : "ring"} now. ${n === 1 ? "It does" : "They do"} not change the answer above. The details below name ${n === 1 ? "it" : "them"}.`,
  alarm_rang: "An alarm of Warden's own was ringing when Warden last read them. The list of alarms names it.",
  support: "Details for support",
});

/** What Warden did not check, said in things. */
export const GAP_WORDS = Object.freeze({
  title: STATUS_WORDS.unknown,
  finding_act: "See why and what to do",
  region: (regions: readonly string[]): string => `Live events from ${regionWords(regions)} do not arrive.`,
  region_unread: (regions: readonly string[]): FailureCopy =>
    failureCopy`Warden could not check whether live events from ${regionWords(regions)} arrive.`,
  region_opted_out: (region: string): string => `Live events from ${region} are switched off.`,
  region_act: "See how to repair it",
  account: (denied: number, total: number): string =>
    total === 1
      ? "AWS refused Warden access to this account."
      : `AWS refused Warden access to ${denied} of your ${total} accounts.`,
  account_act: "See how to repair it",
  history: (regions: readonly string[], live: boolean, part: boolean): string =>
    `${regions.length === 0 ? "The" : `In ${regionWords(regions)} the`} last scan ${part ? "read only part of" : "did not read all of"} the past day's events.${live ? " Live watching there goes on." : ""}`,
  history_act: "See what was missed",
  reads: (n: number, names: readonly string[]): string =>
    `${n === 1 ? "One read" : `${n} reads`} of the last scan did not finish: ${listWords(names)}.`,
  left_out: (what: string): string =>
    `The last scan did not read everything. It left out ${what.charAt(0).toLowerCase()}${what.slice(1)}`,
  silence_alarm: "If Warden stops, no mail tells you: its alarm for that reaches no address.",
  silence_alarm_act: "See what to do",
  software_unsigned:
    "Your software has not been compared with known flaws yet, because the first scan ran before you signed.",
  software_unsigned_act: "Run a scan now",
  software_matching: "Your software is being compared with known flaws now.",
  software_matching_act: "Follow it",
  software_unchecked:
    "Your software was not compared with known flaws: Warden could not check the signatures of its own release.",
  software_not_fetched: "Your software has not been compared with known flaws yet: the list of flaws has not arrived.",
  software_old: "Your software was compared with an old list of known flaws.",
  software_waits: "Your software is compared with known flaws after your first signature.",
  software_waits_act: "Make yourself the approver",
  software_act: "See why",
  choice_act: "Details",
  /** The findings the last scan did not look at again: one sentence with their number, their names closed below it. */
  not_again: (n: number): string =>
    n === 1
      ? "1 open finding was not looked at again in the last scan, so it may be fixed already."
      : `${n} open findings were not looked at again in the last scan, so they may be fixed already.`,
  not_again_names: "Show them",
  /** Why Warden does not check a thing, when that is no gap. */
  why: Object.freeze({
    config: "Your choice in setup",
    policy: "Your choice",
    build: "This version cannot check it",
    unsaid: "An older scan did not say why",
  }),
  held: (at: string): string => `Last read at ${at}.`,
});
