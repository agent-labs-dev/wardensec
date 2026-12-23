import { failureCopy } from "./failure-copy.js";

// The words for the case page's Close and Downgrade, a baseline finding's Teach this value, and why the console
// would not draft one of them. Each says only what the signed record does.

const CASE_RECHECK =
  "Warden rechecks before submission and judges later evidence only if its event time is after the signed cutoff.";

export const CASE_DECIDE_WORDS = Object.freeze({
  related_while_unavailable: failureCopy`The case decision is unconfirmed. Review the related findings.`,
  scan_remedy: "Check the full scan and its unread sources",
  heading: "Decide this case",
  intro: "Choose a reason, review the evidence and sign with a passkey.",
  help: `Your decision covers evidence through the cutoff. ${CASE_RECHECK}`,
  close: "Close this case",
  downgrade: "Lower this case to suspected",
  case_and_evidence: "Case and evidence",
  case_label: "Case",
  cutoff: "Evidence cutoff",
  current_cutoff: "Current evidence cutoff",
  evidence_through: "Evidence through the cutoff",
  evidence_changes: "Evidence changes since you opened the case",
  open_evidence_row: "Open evidence row",
  omitted: (count: number) => `${count} more evidence ${count === 1 ? "row is" : "rows are"} not shown here.`,
  archived: (path: string) => `Read all rows in your Warden state bucket under the install prefix at ${path}/.`,
  read_evidence: "Read the case evidence",
  open_survivor: "Open the case that absorbed this one",
  back_to_cases: "Back to Cases",
  open_case: "Open the case",
  review_current: "Review current case evidence",
  before: "Before",
  now: "Now",
  evidence: Object.freeze({ added: "Added evidence", changed: "Changed evidence", removed: "Removed evidence" }),
  earlier_unread: failureCopy`The earlier evidence could not be read. No usable copy was returned. Open the case for the current evidence.`,
  merged: "This case was merged into another case. Open that case to review its evidence.",
  reason_label: "Reason",
  choose: "Choose a reason",
  /** The fold over Close and Downgrade while the attack is live and not contained. */
  later: "Close or lower this case, once the attack is contained or shown to be harmless",
  note: "Why (one line, up to 200 characters)",
  review: "Review before you sign",
  // Short enough to read whole in a closed select on a phone, which cannot wrap its text.
  reasons: Object.freeze({
    resolved: "Resolved: dealt with",
    false_positive: "False alarm: nothing harmful",
    authorised: "Authorized activity",
    duplicate: "Duplicate of another case",
    unconfirmed: "Not confirmed: no proof of harm",
  }),
});

export const TEACH_WORDS = Object.freeze({
  heading: "Teach this value",
  help: (dimension: string, value: string) =>
    `Teaches Warden that ${dimension} ${value} is normal for this principal, for 400 days. It teaches that one value for that one principal, and nothing else.`,
  dimensions: Object.freeze({
    region: "the region",
    network: "the network",
    api_family: "the kind of call",
    ua_class: "the client",
    hour: "the hour of the week",
    tier: "the privilege level",
  }),
  note: "Why it is normal (one line, up to 200 characters)",
  review: "Review before you sign",
});

/** Why the console would not draft a case decision or a teaching; one sentence per closed word. */
export const CASE_DECIDE_REFUSAL_WORDS = Object.freeze({
  bad_form: "The form did not name a case, the time you saw it and one of the reasons it offers.",
  case_evidence_unread: failureCopy`The scan could not read enough evidence to close or lower this case. The next full scan checks again. The case evidence is incomplete. Review the latest findings.`,
  cases_unread: failureCopy`The console received no current case index. Reload Cases.`,
  case_gone: "That case is not in the last run's cases. Open it again from Cases.",
  case_stale: "The case has changed. Review the current evidence and sign a new decision.",
  case_closed: "This case has already closed.",
  case_refreshing:
    "The console cannot match this case to the scan that published its evidence. Wait for the next scan or open the case again to review it.",
  case_not_open: "Only a case in progress can be lowered to suspected.",
  teach_none: "This finding names no single value Warden could learn.",
  teach_changed: "The value on this finding is not the one the form showed. Open the finding again.",
});
