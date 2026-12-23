import type { CaseNoticeStatus } from "../../notify/case-outbox-status.js";
import { escHtml } from "../../render/html-escape.js";
import type { Case } from "../model/cases.js";
import { CASE_ALERT_WORDS, caseAlertClocks, caseAlertOpen, caseAlertOutcome } from "../words/case-notices.js";
import { isoSecondWords } from "../words/when.js";
import { caseAlertItem } from "./settings/alerts.js";

/**
 * The case's own "Under attack" and "Blinded" alerts, with what the mail service or Slack answered: an alert still
 * waiting or failed is shown as such, never as sent. Empty when the case has none, or the record was not read.
 */
export function caseAlertsCard(status: CaseNoticeStatus | "unread" | undefined, caseId: string): string {
  const A = CASE_ALERT_WORDS;
  if (status === undefined) return "";
  if (status === "unread")
    return `<section class="card cc-alerts" id="case-alerts"><h2>${escHtml(A.case_title)}</h2><p class="warn">${escHtml(A.unread)}</p></section>`;
  const mine = status.notices.filter((n) => n.case_id === caseId);
  if (mine.length === 0) return "";
  const warn = mine.some(caseAlertOpen) ? " warn" : "";
  const items = mine.map((n) => `<li>${caseAlertItem(n)}</li>`).join("");
  return `<section class="card cc-alerts${warn}" id="case-alerts"><h2>${escHtml(A.case_title)}</h2><p class="cc-note">${escHtml(A.accepted_note)}</p><ul>${items}</ul></section>`;
}

/** Older cases can outlive the bounded outbox. Absence only establishes that this read found no receipt. */
export function caseAlertGap(status: CaseNoticeStatus | "unread" | undefined, c: Case): string {
  const recentCritical = c.severity.word === "critical" && (c.status === "suspected" || c.status === "active_attack");
  if (!recentCritical || status === undefined) return "";
  const since = c.active_since ?? c.opened_at;
  const notices =
    status === "unread"
      ? []
      : status.notices.filter((n) => n.case_id === c.case_id && Date.parse(n.since) >= Date.parse(since));
  const waiting = notices.find(caseAlertOpen);
  const W = CASE_ALERT_WORDS;
  const words =
    status === "unread"
      ? W.read_failed
      : waiting !== undefined
        ? `${caseAlertOutcome(waiting)}. ${caseAlertClocks(waiting)}.`
        : notices.length === 0
          ? W.no_receipt(isoSecondWords(since))
          : null;
  return words === null ? "" : `<p class="warn">${escHtml(words)} <a href="/settings#alerts">Check alerts</a></p>`;
}
