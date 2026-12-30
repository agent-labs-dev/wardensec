import { failureCopy } from "./failure-copy.js";
import { ACCOUNT_STATUS_WORDS, CASE_STATUS_WORDS } from "./status.js";

// The words at the foot of the rail on every page: the state badge, the one-line scan age and what the fold holds.

export const RAIL_WORDS = Object.freeze({
  model_off: "Fixed rules decide findings and cases. Model checks are off.",
  rules_only: "Rules only",
  ai_checks_off: "AI checks off",
  contained: CASE_STATUS_WORDS.contained,
  // The same words as the health line under it: one form for the full scan's age.
  scanned: "full scan",
  runs_label: "Last 30 full scans, oldest first",
  health_link: "Health",
  group_monitor: "Monitor",
  group_system: "System",
  shortcuts_label: "Shortcuts",
  /**
   * The rail foot's health line when all is well, each part named for its scope: "Watching your accounts · Warden's
   * install checks pass · full scan 4 hours ago".
   */
  healthy: (fullScan: string): string =>
    `${ACCOUNT_STATUS_WORDS.watching} your accounts · Warden's install checks pass · full scan ${fullScan}`,
} as const);

export const ROLE_WORDS = Object.freeze({
  keeper: "Your role: approver",
  viewer: "Your role: viewer (reads only)",
} as const);

export const SHELL_EMPTY_WORDS = Object.freeze({
  harden_empty: "Hardening proposals appear here once a release with AI checks proposes suppressions or tighter rules.",
  needs_empty: "New active cases, unsigned response plans, and approval requests appear here.",
  needs_pending_link: "Waiting approvals and countdowns are listed on",
  needs_live_unread: failureCopy`Live case actions could not be read. The case status request failed. Check Health and reload Needs you.`,
} as const);
