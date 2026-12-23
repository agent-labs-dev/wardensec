import { failureCopy } from "./failure-copy.js";
// The hourly runs (the log profile) as Runs and Findings name them, in the one vocabulary (obs/words.ts W01): each
// is a "change check". Their records live under their own prefix, so a page that read the full runs alone looked frozen.

import { SCAN_KIND_WORDS, stepFailed, stepsStopped } from "../../obs/words.js";
import type { ChangeMissed } from "../types.js";
import { degradedWords } from "./run-gaps.js";

export const HOURLY_WORDS = Object.freeze({
  title: "Change checks",
  lead: "Between full scans Warden checks a change it sees in the live events within minutes, and reads the whole trail on its schedule: each read is a change check. A scheduled read answers a point on the schedule that no earlier read answered, so two can fall close together, as the first one after a full scan does. Newest first.",
  none: "No change check has finished yet.",
  earlier_result: "Earlier change check",
  earlier_finding: "This finding comes from an earlier change check.",
  earlier_failure: (cause: string) =>
    `Earlier change-check records could not be read. The history request failed (${cause}). Check access and reload Runs to retry.`,
  recording_summary:
    "Earlier change-check records are missing because this recording keeps only their summaries. These counts cover the records shown.",
  some_unread: failureCopy`Earlier change-check records are incomplete. These counts cover the records shown.`,
  unreadable: "The latest change check returned no usable results. Reload Runs.",
  head: ["Started", "State", "Changes", "Open", "Alerts"] as const,
  changes: (n: string, fixed: string) => `${n} found, ${fixed} fixed`,
  /** A change check's row from its own board, as Findings counts it. */
  found_since: (fresh: string) => `${fresh} not on the full scan's list`,
  /** The full scan a change check read its held state from, by the id it recorded (its post record). */
  held_from: (full: string) => `${full} used for held state:`,
  /** A change check's row with no board read: its own tally. */
  changes_own: (n: string, fixed: string) => `${n} new and ${fixed} fixed against the check before it`,
  kind: {
    tick: "Check of live events",
    scheduled: "Scheduled read of the whole trail",
    manual: "Asked for on Runs",
    break_glass: "Started by hand",
  } as const,
  open: (critical: string, high: string) => `${critical} critical, ${high} high`,
  /** A check's steps past their budget, under its state: "Its rules step ran longer than its budget (15.8 s of 15 s)." */
  steps: (clauses: string) => `${clauses.charAt(0).toUpperCase()}${clauses.slice(1)}.`,
  /** The same card's second line when the change check left nothing to list, or its board could not be read. */
  nothing_new: "It found nothing new since this scan. The findings list is the full scan's.",
  left_none: "It left no list of findings. The findings list is the full scan's.",
  unread: failureCopy`What it found could not be read just now. The findings list is the full scan's. The change check returned no usable results. Review Runs.`,
  /**
   * The same card, with the one figure Findings' header and Runs state: what the change checks found that the full
   * scan's list does not hold, and its rows with activity after it.
   */
  listed: (fresh: number, again: number) => `${fresh} new · ${again} already listed`,
  latest: (at: string, state: string) => `Latest change check: ${at} · ${STATE_WORD[state] ?? "ended"}`,
  findings_header: (open: string, critical: string, fresh: string, raised: string) =>
    `${open} open · ${critical} critical · ${fresh} new${raised} since the full scan`,
  /** After the header: another service's alerts, counted apart from the critical count before them. */
  findings_apart: (n: number, critical: number, provider: string) =>
    n === 0
      ? ""
      : ` · ${n.toLocaleString("en-US")} ${provider} ${n === 1 ? "alert" : "alerts"} to triage${critical === 0 ? "" : ` (${critical.toLocaleString("en-US")} graded critical by ${provider})`}`,
  findings_scope: (total: string, scope: string, scan: string, notOpen: number) =>
    `${total}${scope} · full scan of ${scan}${notOpen === 0 ? "" : ` · ${notOpen.toLocaleString("en-US")} not open`} · worst first`,
  findings_raised: (raised: readonly { n: number; sev: string }[]) =>
    raised.map(({ n, sev }) => `↑${n} raised to ${sev}`).join(" · "),
  /** The card on a filtered list when the change checks found rows, none of them in this view. */
  none_in_view: (fresh: number) =>
    `Since the full scan, change checks found ${fresh} not on its list; none of them is in this view. The findings list is the full scan's.`,
  /** Runs, above the change checks: the same figure, so each check's own count is not read as it. */
  since_scan: (fresh: number, scan: string, check: string, raised: readonly { n: number; sev: string }[]) => {
    const lead = raised.map(({ n, sev }) => `${n} filed ${sev} after new activity`).join(", ");
    const found = `${fresh} ${fresh === 1 ? "finding" : "findings"} off the full scan's list`;
    return `${SCAN_KIND_WORDS.change} of ${check} since the full scan of ${scan}: ${lead === "" ? found : `${lead}; ${found}`}.`;
  },
  found: "Found by change checks since this scan",
  more: (n: string) => `${n} more are not listed here; the worst come first.`,
  /** Findings' header, after the full scan's count: "and 21 found since by change checks, 7 critical". */
  since_meta: (n: string, critical: string | null) =>
    `${n} found since by change checks${critical === null ? "" : `, ${critical} critical`}`,
  /** Findings' subtitle, in its chips' terms: "; 9 more found since by change checks, 1 of them critical". */
  since_line: (n: string, critical: string | null) =>
    `; includes ${n} found since by change checks${critical === null ? "" : `, ${critical} of them critical`}`,
  /**
   * The scan's own rows read again with activity after it, said beside the count so the header adds up and the chips
   * count each finding once.
   */
  since_again: (n: string, lead: boolean, raised: readonly { n: number; sev: string }[] = []) => {
    const all = raised.length === 1 && String(raised[0]?.n) === n;
    const up = all ? `, now filed ${raised[0]?.sev}` : raised.map((r) => `, ${r.n} now filed ${r.sev}`).join("");
    return `${lead ? "; " : ", and "}${n} the list holds${up}, with activity since`;
  },
  /** A severity chip's and the rail badge's extra rows, said in full for a screen reader and a pointer's title. */
  since_chip: (n: string) => `${n} found since by change checks`,
  /** A chip's findings the scan's list holds at a lower severity, filed at this one since. */
  raised_chip: (n: string, sev: string) =>
    `${n} the list holds at a lower severity, filed ${sev} since by a change check`,
  alike: (n: string) => `${n} findings like this`,
  /** A linked group's count of the rows a change check found in it since the scan. */
  since_group: (n: string) => `${n} found since`,
});

/** The reads of changes as the watch counts them, said the same on Now, Install and the rail. */
export const CHANGE_READ_WORDS = Object.freeze({
  overran: (at: string, limited: boolean, steps: string) =>
    `The change check of ${at} finished${limited ? " with limits" : ""}: ${steps}. It made its reads and wrote its results.`,
  missed: (at: string, why: string) => `The change check of ${at} did not make its reads: ${why}.`,
  newest: (full: boolean, started: string, ended: string) =>
    `The newest read of changes is the ${full ? "full scan" : "change check"} of ${started}, ended ${ended}.`,
  since: "Nothing has read changes in the 90 minutes since.",
  late: (ended: string) => `No read of changes has ended since ${ended}, over 90 minutes ago.`,
  none: "No full scan or change check on record has read changes.",
});

/** What a change check's record states about why it is no read, as a clause. */
export function missedWhy(m: ChangeMissed): string {
  const parts = [
    ...(m.failed === undefined ? [] : [stepFailed(m.failed)]),
    ...(m.cut.length === 0
      ? []
      : [`${stepsStopped(m.cut)}${m.cut.some((s) => s.step === "rules") ? ", so its rules were not evaluated" : ""}`]),
    ...m.marks.filter((k) => !m.cut.some((c) => k === `STEP_${c.step.toUpperCase()}_BREACHED`)).map(degradedWords),
  ];
  if (parts.length > 0) return parts.join("; ");
  if (m.state === "FAILED") return "it failed";
  return m.state === "COMPLETE" || m.state === "PARTIAL"
    ? "its run record was not written"
    : "its record does not show that its reads and rules stand";
}

// Every run state has its words; the test holds this table to RunState.
export const STATE_WORD: Readonly<Record<string, string>> = Object.freeze({
  COMPLETE: "completed",
  PARTIAL: "read part of what it wanted",
  DEGRADED: "finished with limits",
  FAILED: "failed",
  FAILED_POST: "read, and could not deliver its alerts",
  STOPPED: "stopped before it wrote its manifest",
});
