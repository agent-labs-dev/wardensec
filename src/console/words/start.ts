import { failureCopy } from "./failure-copy.js";
// The words of an install whose first full scan is running: it is starting, nothing has failed, and nothing is judged
// until that scan finishes. Now's band, the header and the rail's foot each say it in their own length.

export const START_WORDS = Object.freeze({
  word: "Starting",
  no_scans: "No scans yet",
  headline: (since: string, span: string): string =>
    `Warden is starting: its first full scan has been running since ${since}, for ${span}. Nothing has failed.`,
  nothingRead:
    "Nothing is read in full yet. Until the scan finishes, Warden cannot tell you whether anything is happening. The first scan is incomplete. Open Runs to follow it.",
  changeRead: (at: string): string =>
    `A change check read your accounts' recent events at ${at}; the rest is read when the full scan finishes.`,
  fix: "Runs shows the scan while it runs; Install lists what it set up.",
  /** Cases, Chat, Risks and Agents, which the first full scan fills. */
  page: (since: string): string =>
    `Warden's first full scan has been running since ${since}. Nothing has been decided yet; this page fills in when the scan ends.`,
  chat_running: "Approvers can ask about coverage and costs while it runs.",
  chat_due: "Approvers can ask about the install now.",
  /** The same pages before the first full scan has started. */
  page_due:
    "Warden's first full scan has not started yet. Nothing has been decided; this page fills in once it has run.",
  page_recorded: "Runs has scan records. This page has no full scan board to show yet.",
  list_failed: (at: string, cause?: string) =>
    failureCopy`The run list read failed at ${at}. ${cause === undefined ? "" : `${cause} `}The scan status is unknown.`,
  /** The latest time the first full scan can end, from the signed install time and the run's own deadline. */
  due: (at: string): string => `The first full scan is due by ${at}.`,
  next_after: (at: string): string => `After this scan, the next scheduled scan starts at ${at}.`,
  noAccounts: "Warden has not read your accounts yet. The first scan is incomplete. Open Runs to follow it.",
  noBoard: "Warden has not finished a scan that writes a board yet",
  noFullScan: "No full scan has finished",
  noRun: "No scan has run on this install yet",
  noSoftware: "No run has read your software yet",
  nextReadsSoftware: "The next scheduled run reads it",
  no_cases: "No case yet",
  /** A Health tile no verdict has answered yet. */
  pill: "First scan running",
  rail: (since: string): string => `First scan started at ${since}`,
} as const);

/** First-run claims that require a confirmed empty read. */
export const FIRST_RUN_SENTENCES = [
  START_WORDS.no_scans,
  START_WORDS.page_due,
  START_WORDS.noAccounts,
  START_WORDS.noBoard,
  START_WORDS.noFullScan,
  START_WORDS.noRun,
] as const;
