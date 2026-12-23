export const RULE_INPUT_WORDS = {
  title: "Coverage by input class",
  management_reads: "Selected management reads",
  management_writes: "Management writes",
  other_events: "Other CloudTrail events",
  data: "S3 object data events",
  no_scope: "No accepted input receipt is available for this scan.",
  scope_count: (shown: number, total: number) =>
    total === 0
      ? "The accepted scan recorded no account and Region pairs for these reads."
      : `Showing ${shown} of ${total} account and Region pairs recorded by the accepted scan.`,
  lead: "These receipts show delivery to the live-event reader. Rule results are shown separately.",
  unmeasured: "This release was not tested against a recorded example of this input.",
  partial: "Incomplete read",
  selection: {
    off: "Selected management reads are off",
    unenrolled: "No enrolled forwarder in this Region",
    held: "Forwarder enrolled. Hub consent is unconfirmed. Review the signed scope.",
    unknown: "Source selection unread",
  },
  trail: {
    absent: "Applicable trail logging absent",
    denied: "Trail read denied",
    unknown: "Trail logging and selectors unconfirmed",
  },
  forwarder: {
    missing: "Forwarder missing",
    different: "Forwarder or target differs",
    unknown: "Forwarder unread",
  },
  destination: {
    missing: "Destination missing",
    different: "Destination or target differs",
    unknown: "Destination unread",
  },
  unseen: "No matching input recorded",
  received: "Matching input received",
  account: "Account",
  region: "Source Region",
  result: "Input delivery",
} as const;
