// One run's findings in the one set of words every page prints: "found" raised first, "open" still open, "fixed"
// closed.

const n = (k: number): string => k.toLocaleString("en-US");

export const SCAN_COUNT_WORDS = Object.freeze({
  unread_change_check:
    "Change-check findings could not be read. The change check returned no usable results. Review Runs.",
  includes_change_check: (finished: string): string => `Includes the change check completed ${finished}.`,
  /** Runs' Changes cell. */
  changes: (found: number, changed: number, reopened: number, fixed: number): string =>
    `${n(found)} found, ${n(changed)} changed, ${n(reopened)} reopened, ${n(fixed)} fixed`,
  /** Runs' Open cell. */
  open: (critical: number, high: number): string => `${n(critical)} critical, ${n(high)} high`,
  /** A run's page, under "What it found". */
  found: (found: number, changed: number, reopened: number, fixed: number): string =>
    `${n(found)} found, ${n(changed)} changed, ${n(reopened)} reopened and ${n(fixed)} fixed.`,
  open_after: (critical: number, high: number, unchecked: number, suppressed: number): string =>
    `Open after the run: ${n(critical)} critical and ${n(high)} high; ${n(unchecked)} not re-checked; ${n(suppressed)} suppressed.`,
  /** The run's own checks on Warden itself, which Install lists and these counts leave out. */
  own: (k: number): string =>
    `Scan findings about Warden: ${n(k)} ${k === 1 ? "row" : "rows"} this run. Live install checks are counted separately. ${k === 1 ? "It is" : "They are"} listed on Install under Needs a person, and the counts on this page, Runs and Findings leave ${k === 1 ? "it" : "them"} out.`,
  /** Runs, under the table, when an older row's counts come from its stored summary. */
  summary_rows:
    "Rows older than the newest full scan are counted from the summary each run stored, which includes Warden's checks on itself.",
  // Install's 24-hour row counts full scans only; Findings also lists what change checks raised.
  first_privileged: "New first privileged uses found by full scans",
});
