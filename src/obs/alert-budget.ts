import { isWardenSubject, SNS_DEFAULT_SUBJECT } from "../awslite/pager-subject.js";

// The install-day alert budget and the words every page and alarm carries (src/obs/alert-budget.test.ts,
// tools/alarms.test.ts).

export { isWardenSubject, SNS_DEFAULT_SUBJECT };

// The install's own mails: INSTALL_DAY_MAILS.
export const MAX_INSTALL_DAY_EMAILS = 3;

// Pages from the install's own approved work. A page means somebody other than Warden changed Warden.
export const MAX_INSTALL_DAY_INCIDENT_PAGES = 0;

export const INSTALL_DAY_MAILS = Object.freeze([
  { id: "first-sign-in", when: "the console's user pool invites the first operator" },
  { id: "first-scan-report", when: "the first full scan has finished" },
  { id: "pager-confirmation", when: "the alert subscription is still pending after the install" },
] as const);

// Warden's own words, which stay in runbooks.
export const BANNED_PAGE_WORDS = /\b(?:marker|journal|forged|selfHeal|V-025|break-glass|the board)\b/i;

export function bareRunbookPaths(text: string): string[] {
  const bare: string[] = [];
  for (const m of text.matchAll(/\/runbooks\/[A-Za-z0-9-]*/g)) {
    const before = text.slice(0, m.index);
    if (!/https:\/\/[A-Za-z0-9.${}-]+$/.test(before)) bare.push(m[0]);
  }
  return bare;
}

// One act a reader can take from the mail alone.
export function namesNextAct(text: string): boolean {
  return /https:\/\/[A-Za-z0-9.${}-]+\//.test(text) || /\bwarden [a-z]/.test(text);
}

/** What a page, notice or alarm text lacks or carries that it must not; empty when it is fit to send. */
export function pageTextProblems(text: string): string[] {
  const problems: string[] = [];
  const word = BANNED_PAGE_WORDS.exec(text);
  if (word !== null) problems.push(`internal word "${word[0]}"`);
  for (const path of bareRunbookPaths(text)) problems.push(`bare path ${path}`);
  if (/Open the Warden console(?! at https:)/.test(text)) problems.push("points to the console without its address");
  if (!namesNextAct(text)) problems.push("names no next act (a full https address or a warden command)");
  return problems;
}
