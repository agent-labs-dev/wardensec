import { escHtml } from "../../render/escape.js";
import { GLOSSARY } from "./plain.js";
import { ACCOUNT_STATUS_WORDS, RUN_STATE_WORDS, STATUS_WORDS } from "./status.js";

export interface GlossaryEntry {
  readonly id: string;
  readonly term: string;
  readonly means: string;
  readonly continues?: true;
}

/**
 * Canonical finding-state vocabulary shared across Overview, Findings, Finding detail,
 * Runs, Rules, and Help. Every state pill links to or discloses these exact definitions.
 */
export const FINDING_STATE_GLOSSARY: Readonly<Record<string, GlossaryEntry>> = Object.freeze({
  NEW: Object.freeze({
    id: "finding-new",
    term: "New since last scan",
    means: "First seen on the newest scan or change check and still open.",
  }),
  BASELINE: Object.freeze({
    id: "finding-baseline",
    term: "First-scan baseline",
    means: "Open on the first full scan, before any earlier scan existed to compare against.",
  }),
  REOPENED: Object.freeze({
    id: "finding-reopened",
    term: "Reopened",
    means: "Was resolved on an earlier scan and appeared again on a later scan.",
  }),
  PERSISTING: Object.freeze({
    id: "finding-persisting",
    term: "Persisting",
    means: "Remained open from an earlier scan without being resolved.",
  }),
  CHANGED: Object.freeze({
    id: "finding-changed",
    term: "Changed",
    means: "Still open, with updated evidence or severity since the previous scan.",
  }),
  SUPPRESSED: Object.freeze({
    id: "finding-suppressed",
    term: "Suppressed",
    means: "Quieted by a signed exception until its expiry date; excluded from open counts.",
  }),
  RESOLVED: Object.freeze({
    id: "finding-resolved",
    term: "Resolved",
    means: "No longer present on the latest scan; excluded from open counts.",
  }),
  UNOBSERVED: Object.freeze({
    id: "finding-unobserved",
    term: "Not re-checked",
    means: "Skipped on the newest scan because its source did not answer.",
  }),
});

/** Canonical run and install state definitions extending words/status.ts. */
export const RUN_STATE_GLOSSARY: readonly GlossaryEntry[] = Object.freeze([
  Object.freeze({
    id: "run-complete",
    term: `Scan ${RUN_STATE_WORDS.COMPLETE}`,
    means: "All planned scan sources returned a result and no gaps were recorded for that run.",
  }),
  Object.freeze({
    id: "run-partial",
    term: `Scan ${RUN_STATE_WORDS.PARTIAL}`,
    means: "The scan finished with gaps; every missing read is named beside the count.",
  }),
  Object.freeze({
    id: "run-degraded",
    term: `Scan ${RUN_STATE_WORDS.DEGRADED}`,
    means: "The scan hit a configured time or budget cap before finishing every step.",
  }),
  Object.freeze({
    id: "run-failed",
    term: `Scan ${RUN_STATE_WORDS.FAILED}`,
    means:
      "The scan stopped before writing a complete result; earlier confirmed findings stay marked as of their scan.",
  }),
  Object.freeze({
    id: "install-ok",
    term: STATUS_WORDS.ok,
    means: "All install checks passed on their latest read.",
  }),
  Object.freeze({
    id: "install-look",
    term: STATUS_WORDS.look,
    means: "A check reported a warning or gap that should be reviewed.",
  }),
  Object.freeze({
    id: "install-failing",
    term: STATUS_WORDS.failing,
    means: "A required check is not passing and needs attention.",
  }),
  Object.freeze({
    id: "install-unknown",
    term: STATUS_WORDS.unknown,
    means:
      "The signal needed to judge this check is currently unavailable. The check returned no usable signal. Review Health.",
  }),
]);

export const CONSOLE_GLOSSARY: readonly GlossaryEntry[] = Object.freeze([
  ...Object.values(FINDING_STATE_GLOSSARY),
  ...RUN_STATE_GLOSSARY,
]);

/**
 * Complete shell glossary rendered in Help across every console page.
 * Built from the same vocabulary constants as the shell chrome, status bar, navigation, and finding states.
 */
export const SHELL_GLOSSARY: readonly GlossaryEntry[] = Object.freeze([
  ...GLOSSARY,
  Object.freeze({
    id: "shell-needs-you",
    term: "Needs you",
    means: "Items waiting on a person: active cases, unsigned response plans, install checks, and approvals.",
  }),
  Object.freeze({
    id: "shell-pending",
    term: "Pending",
    means: "Signed changes waiting for another approver or for their waiting period to finish before taking effect.",
  }),
  Object.freeze({
    id: "shell-full-scan",
    term: "Full scan",
    means: "Scheduled check across every watched account, Region, and cluster.",
  }),
  Object.freeze({
    id: "shell-change-check",
    term: "Change check",
    means: "Shorter check between full scans that tracks newly changed resources and findings.",
  }),
  Object.freeze({
    id: "shell-reader-cycle",
    term: "Reader cycle",
    means: "How recently the live-event reader processed incoming AWS activity logs.",
  }),
  Object.freeze({
    id: "shell-quiet",
    term: "Calm state",
    means: "No active case, no urgent item needing you, and install checks are passing.",
  }),
  Object.freeze({
    id: "shell-watching",
    term: ACCOUNT_STATUS_WORDS.watching,
    means: "Scans and live-event reading are active on your accounts.",
  }),
  Object.freeze({
    id: "shell-containment-hold",
    term: "Containment hold",
    means: "Every active actor in the case has been held by a signed Defend response.",
  }),
  Object.freeze({
    id: "shell-defend",
    term: "Defend",
    means: "Response actions that run only after a person signs a plan or a standing order.",
  }),
  Object.freeze({
    id: "shell-standing-order",
    term: "Standing order",
    means: "Pre-signed boundary that lets Defend act within explicit limits while keeping out-of-scope events held.",
  }),
  Object.freeze({
    id: "shell-passkey",
    term: "Passkey",
    means: "Your device key used to sign approvals and response plans on the separate signer page.",
  }),
  Object.freeze({
    id: "shell-signer",
    term: "Signer",
    means: "Separate page on its own address that shows the exact record and collects your passkey signature.",
  }),
  Object.freeze({
    id: "shell-ledger",
    term: "Ledger",
    means: "Append-only record of every signed decision, approval, and setting change.",
  }),
  Object.freeze({
    id: "shell-check-words",
    term: "Check words",
    means:
      "Short words derived from a record's cryptographic digest so you can confirm the signer shows the same record.",
  }),
  Object.freeze({
    id: "shell-run-history",
    term: "Run history strip",
    means: "Compact bar of the last 30 full scans from oldest to newest.",
  }),
  Object.freeze({
    id: "shell-read-whole",
    term: STATUS_WORDS.whole,
    means: "Every planned source answered during the scan.",
  }),
  Object.freeze({
    id: "shell-read-partly",
    term: STATUS_WORDS.partly,
    means: "One or more planned sources did not answer; missing sources are named beside the count.",
  }),
  Object.freeze({
    id: "shell-run-limits",
    term: `Scan ${RUN_STATE_WORDS.DEGRADED}`,
    means: "The scan reached a configured time or budget cap before checking every step.",
  }),
  Object.freeze({
    id: "shell-status-ok",
    term: STATUS_WORDS.ok,
    means: "Install checks passed on their latest read.",
  }),
  Object.freeze({
    id: "shell-status-look",
    term: STATUS_WORDS.look,
    means: "A check reported a warning or gap worth reviewing.",
  }),
  Object.freeze({
    id: "shell-status-failing",
    term: STATUS_WORDS.failing,
    means: "A required install check needs attention.",
  }),
  Object.freeze({
    id: "shell-status-unknown",
    term: STATUS_WORDS.unknown,
    means: "The signal needed to judge this check did not answer.",
  }),
  ...Object.values(FINDING_STATE_GLOSSARY),
]);

export function findingStateDefinition(state: string): GlossaryEntry | undefined {
  return FINDING_STATE_GLOSSARY[state.toUpperCase()];
}

/** Compact disclosure legend rendered wherever state pills appear. */
export function glossaryLegendHtml(entries: readonly GlossaryEntry[] = Object.values(FINDING_STATE_GLOSSARY)): string {
  const items = entries
    .map(
      (entry) =>
        `<p data-glossary-term="${escHtml(entry.id)}"><b>${escHtml(entry.term)}:</b> ${escHtml(entry.means)}</p>`,
    )
    .join("");
  return `<details class="glossary-legend" data-state-glossary><summary>State definitions</summary>${items}</details>`;
}
