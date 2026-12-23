import { failureCopy } from "./failure-copy.js";
// The words of the coverage fold ("What the last run could not read") and its selected management reads table.

export const COVERAGE_WORDS = Object.freeze({
  no_failed: failureCopy`Every read Warden made came back. What it did not read is listed above.`,
  whole: "Every planned read finished, and nothing the scan planned was left unread.",
  gaps_lead: (n: number): string =>
    `Not read in full: ${n === 1 ? "one thing was" : `${n} things were`} not read or not run, each named once. Coverage is incomplete. Review Runs.`,
  gap_link: "See it",
  failed_reads: (n: number): string =>
    `${n} ${n === 1 ? "read" : "reads"} that did not complete, each listed below with its account, region and reason.`,
  blocked: (accounts: string): string =>
    `Access was denied for ${accounts}. Blocked scopes are listed with their account.`,
  held: "Forwarder enrolled. Hub consent is unconfirmed. Review the signed scope.",
  management_unproven: "No full scan has recorded yet what Selected management reads delivered.",
  management_lede:
    "Configuration and receipts are from the last accepted full scan. The exact forwarding route of each receipt is unknown. Actions without receipts remain unproven. A hub outside the global Region uses its global watchers stack. Regional STS calls are observed only where AWS emits them.",
  no_receipt: "No receipt observed in the window.",
  live_incomplete: " Live event read incomplete.",
  over_limit: "Additional scopes are outside the display limit.",
});
