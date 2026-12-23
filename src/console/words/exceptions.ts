import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
// (4.2 and 5.2 section 6): the words for exceptions: the finding page's two buttons, the warrant lines, the refusals,
// and Settings, Exceptions.

/** The finding page's two ways to quiet a finding, and what each says before anyone signs. */
export const FINDING_EXCEPTION_WORDS = Object.freeze({
  heading: "Not a problem?",
  intro:
    "Signing one of these quiets this finding. Nothing changes until you sign with your passkey, and it ends on its own date unless someone renews it.",
  one: "Not a problem",
  one_help: (maxDays: number) =>
    `Quiets this finding alone, while what it cites stays as it is now. Up to ${maxDays} days.`,
  all: "Accept all like this",
  // a vulnerability is accepted for one of these reasons, which the kernel records as a word.
  kind: "Kind of reason",
  kinds: Object.freeze({
    compensating_control: "A control stands in the way (for example a firewall rule group)",
    not_affected: "Not affected: the flawed code is not reachable here",
    withdrawn_by_source: "Withdrawn: the source took the advisory back",
    private_package: "A private package that only shares a public package's name",
    false_positive: "A false positive: the match is wrong",
    accepted_risk: "Accepted risk: fixing it is not worth it now",
    documented_exception: "A documented exception",
  }),
  vuln_cap: (days: number) =>
    `For this finding the longest it can be accepted is ${days} ${days === 1 ? "day" : "days"}.`,
  vuln_cap_exploited:
    "An exploited flaw can be accepted for at most 30 days, and a malicious package for one day, unless it is a private package: that is bound to the package's hash, ends when the hash changes, and can run up to 90 days.",
  all_help: (rule: string) =>
    `Quiets every finding of rule ${rule} with exactly these facts that is on the board today. A new one that matches later stays loud until an approver lets it through.`,
  reason: "Why (one line, up to 200 characters)",
  // A secret reader's exception records what the reader is for, so the signature documents the purpose it allows.
  reader_purpose: "What this reader is expected to read the secret for (one line, up to 200 characters)",
  days: "Days until it ends",
  review: "Review before you sign",
  never: "This finding is one Warden never quiets: fix what it reports instead.",
  resolved: "This finding is fixed: there is nothing to quiet.",
  no_class: "This finding cannot define a class: decide it alone.",
  signed_by: "Quieted by a signed record",
  effective_now: (need: number) =>
    need > 1
      ? `In effect immediately after all ${need} approvals are signed.`
      : "In effect immediately after you sign.",
  effective_wait: (duration: string, when: string, need: number, solo: boolean) =>
    solo
      ? `In effect after a solo lock of ${duration} (around ${when}) after you sign.`
      : need > 1
        ? `Requires ${need} approvals, then takes effect after ${duration} (around ${when}).`
        : `In effect ${duration} after you sign (around ${when}).`,
  effective_unknown_roster: (normalDuration: string | null, soloDuration: string, soloWhen: string) =>
    normalDuration === null
      ? `In effect immediately with quorum, or after a solo lock of ${soloDuration} (around ${soloWhen}) when signing alone.`
      : `In effect after ${normalDuration} with quorum, or after a solo lock of ${soloDuration} (around ${soloWhen}) when signing alone.`,
  effective_no_quorum: "No approver quorum is currently available to sign this change.",
});

/** Plain words for bulk exception renewal refusals and review queue. */
export const RENEW_BATCH_REFUSAL_WORDS = Object.freeze({
  none_selected: "Select at least one expiring exception to renew.",
  duplicate_selected: "Each exception may only be selected once.",
  not_renew_due: "Only exceptions ending within 14 days can be renewed.",
  too_many_selected: "You can renew at most 20 exceptions in one workflow.",
  already_renewed:
    "One of the selected exceptions has already been renewed on the ledger. Open Findings to select only the ones still expiring.",
});
export type RenewBatchExtraRefusal = keyof typeof RENEW_BATCH_REFUSAL_WORDS;

/** Plain words explaining why a queued exception was skipped when the ledger moved between steps. */
export const RENEW_SKIP_WORDS = Object.freeze({
  expired: "expired before this step",
  withdrawn: "ended or withdrawn before this step",
  already_renewed: "already renewed on the ledger",
  never_quiet: "this rule can no longer be quieted",
  not_renew_due: "no longer ending within 14 days",
  not_draftable: "could not be drafted against the current board",
});
export type RenewSkipReason = keyof typeof RENEW_SKIP_WORDS;

export const RENEW_BATCH_WORDS = Object.freeze({
  title: "Review renewal queue",
  heading: (n: number) => `Review before you sign — renew ${n} selected ${n === 1 ? "exception" : "exceptions"}`,
  intro: (n: number) =>
    `Each exception is signed separately (${n} passkey ${n === 1 ? "confirmation" : "confirmations"}) and takes effect one by one after it lands. Only item 1 is drafted now; each next item is drafted against the ledger after the previous one lands. If you stop early, the renewals already signed stay on the ledger and the rest remain expiring on Findings.`,
  step: (i: number, total: number) => `Step ${i} of ${total}`,
  open_signer: (i: number, total: number) => `Sign item ${i} of ${total} with passkey`,
  queued_note: (i: number) => `Queued — drafted against the ledger after step ${i - 1} lands.`,
  queued_expiry: (fromDate: string) =>
    `Currently expires on ${fromDate}. The new expiry is set when this renewal is drafted.`,
  changes_until: (fromDate: string, toDate: string) => `Extends expiry from ${fromDate} until ${toDate}.`,
  progress: (done: number, total: number) => `${done} of ${total} renewed`,
  next_heading: (done: number, total: number) => `${done} of ${total} renewed — sign the next exception`,
  complete_heading: (done: number, total: number) => `Renewal complete — ${done} of ${total} renewed`,
  skipped_heading: "Skipped because the ledger changed",
  skipped_row: (seq: number, reason: RenewSkipReason) => `Exception #${seq}: skipped (${RENEW_SKIP_WORDS[reason]}).`,
  stop_early: "Stop here and return to Findings",
  stop_early_note: (done: number) =>
    `${done} ${done === 1 ? "renewal is" : "renewals are"} already recorded on the ledger. Any remaining expiring exceptions stay selectable on Findings.`,
  tampered_queue:
    "The renewal queue state did not match what the console issued. Nothing was written; start again from Findings.",
  resign_queue: (done: number, total: number) =>
    done > 0
      ? `Someone signed first while you were confirming this step, so this renewal was not recorded. ${done} of ${total} earlier renewals stay on the ledger; open Findings to continue with the remaining exceptions.`
      : "Someone signed first, so nothing was recorded. Open Findings to review and sign again.",
  refused_queue: (seq: number, done: number, total: number, detail: string) =>
    done > 0
      ? `Renewal stopped at exception #${seq}: ${detail} ${done} of ${total} earlier renewals stay on the ledger; the remaining exceptions stay selectable on Findings.`
      : `Renewal stopped at exception #${seq}: ${detail} The other exceptions stay selectable on Findings.`,
  fold_failed_next: (seq: number, done: number, total: number) =>
    `Recorded at position #${seq} (${done} of ${total} renewed). The latest ledger state is unconfirmed. Open Findings to continue with the remaining exceptions.`,
  continue_remaining: (renewed: number, remaining: number) =>
    `${renewed} already renewed on the ledger; continue with the remaining ${remaining} expiring ${remaining === 1 ? "exception" : "exceptions"} below.`,
  select_intro:
    "Select exceptions ending within 14 days to review them together and sign each renewal in turn. Each exception is signed separately on the signer page.",
  back: "Back to Findings",
});

/** Plain words for the record a warrant line counts. */
export const EXCEPTION_COUNT_WORDS = Object.freeze({
  quiets: (today: number, ceiling: number) =>
    `Quiets ${today} ${today === 1 ? "finding" : "findings"} today; may quiet at most ${ceiling} in any run.`,
  ends_now: "Ends it now. Warden is louder from the next run.",
});

/** Why the console would not draft an exception; one sentence per closed word. */
export const EXCEPTION_REFUSAL_WORDS = Object.freeze({
  not_on_board: "That finding is not on the board the last run wrote. Open it from the Findings page.",
  never_quiet: "Warden never quiets this rule or a finding about itself. Fix what it reports instead.",
  not_suppressible: "Only an open finding can be quieted.",
  class_facts: "This finding's facts cannot define a class. Quiet it alone instead.",
  class_refused: "This kind of finding is decided one at a time, never as a class.",
  bad_days: "Choose how many days, within the limit the form shows.",
  basis_unavailable: failureCopy`The console could not read the last run's board, so it cannot say what this would quiet. The scan evidence is incomplete. Open the latest run in Runs.`,
  counter_unread: failureCopy`This proposal is contested: code confirmed a fact against it. Tick the box to say you read the counter-evidence, then review again.`,
  finding_contested:
    "A proposal to quiet this finding is contested: code confirmed a fact against it. Open Harden, read the counter-evidence and sign it there.",
  contest_unread: failureCopy`The current proposals did not confirm whether this finding is contested. No change was drafted. Reload Harden.`,
  proposal_gone:
    "That proposal is not on the Harden page any more (it may have been signed, or the agents changed it). Open Harden and review it again.",
  proposal_mismatch: "That proposal does not cover this finding or this many days. Open Harden and review it again.",
  not_in_force: "That exception is not in force any more, so there is nothing to renew or end.",
  pass_not_in_force:
    "The record that form names is not a class pass in force, so there is nothing to extend. Open Needs you again.",
  pass_unread: failureCopy`The pass could not be verified. No change was drafted. Open Needs you for the current pass.`,
  not_a_pass_match:
    "That finding is not one a pass in force matches and leaves loud on the last run's board. Open Needs you again.",
});

/** Needs you's row for a new resource that matches an existing pass, and its one form. */
export const PASS_EXTEND_WORDS = Object.freeze({
  row: "A new resource matches an existing pass",
  detail: (rule: string, seq: number) =>
    `It matches the class pass for rule ${rule} (record ${seq}), which quiets exactly the findings its approvers saw. Until an approver lets this one through, it stays loud, and so do the others that pass quiets.`,
  detail_allowlist: (setting: string, seq: number) =>
    `The last run measured that the ${setting} entry at record ${seq} would quiet it, beyond the most that entry may quiet in one run. Until an approver lets this one through, it stays loud, and so does everything that entry quiets.`,
  carried_row: "A new resource matches an entry carried from the previous approver set",
  carried: (setting: string) =>
    `The ${setting} entry came from the previous approver set and cannot be widened, so it and everything it quiets stay loud. To cover the new resource, end the entry and sign it again from the latest run.`,
  let_through: "Let this one through",
  waiting: "An approver signed to let this one through. It waits out its lock, and it stays loud until then.",
  reason: "Why (one line, up to 200 characters)",
});
export type ExceptionRefusalWord = keyof typeof EXCEPTION_REFUSAL_WORDS;

/** Settings, Exceptions (section 6). */
export const EXCEPTIONS_SECTION = Object.freeze({
  missing_scan:
    "The scan did not supply deployment and outbound address records. Reload after the next full scan or review the lists below.",
  suppressions: "Suppressions",
  suppressions_none: "No finding is suppressed.",
  policy_title: "Quieted by your policy file",
  policy_intro:
    "These suppressions come from the policy file in your repository, not from a signed record. Change them there.",
  policy_line: (n: number, until: string) =>
    `Quiets ${n} ${n === 1 ? "finding" : "findings"}${until === "" ? "" : ` until ${until}`}`,
  policy_link: "See the suppressed findings",
  passes: "Class passes",
  passes_none: "No class of findings is accepted.",
  sync_scope:
    "Routine secret sync is verified against earlier runs. Check the finding’s role and secret scope before signing an exception for a specific finding.",
  known_good: "Known good",
  never: "These are never silenced",
  never_intro:
    "No signature can quiet these rules or any finding about Warden itself. A finding about Warden's own parts is closed by a release that fixes the part, so Install › Version, which shows the latest signed release, is where to look for one.",
  quiets_one: (rule: string, finding: string) => `Rule ${rule}, finding ${finding}`,
  quiets_class: (rule: string) => `Every finding of rule ${rule} with these facts`,
  today: (n: number) => `${n} on the board today`,
  ceiling: (n: number) => `At most ${n} in any run`,
  ceiling_named: (named: number, counted: number) =>
    `At most ${named} in any run: the findings it names. It matched ${counted} when signed; the others stay loud.`,
  signed: (who: string, date: string) => `Signed by ${who} on ${date}`,
  expires: (date: string) => `Ends ${date}`,
  renew: "Renew",
  end: "End",
  get unread() {
    return readFailures.changes("incomplete");
  },
  list_none: "Nothing listed.",
  quiets_label: "What it quiets",
  today_label: "Findings today",
  ceiling_label: "Ceiling",
  signed_label: "Signed",
  expires_label: "Ends",
  not_measured:
    "Not measured: the last run's board could not be read. The scan evidence is incomplete. Open the latest run in Runs.",
  renew_soon: (days: number) => `ends in ${days} ${days === 1 ? "day" : "days"}`,
  why: "Why (one line, up to 200 characters)",
  days: "Days from today",
  review: "Review before you sign",
  candidates_unread: failureCopy`Candidate accounts could not be read. The scan evidence is incomplete. Open the latest run in Runs.`,
  candidates_none: "No candidates suggested by this scan.",
  candidates_empty: "No outside accounts were suggested as known-good candidates by this scan.",
  candidates_title: "Candidates from the latest scan",
  candidates_intro:
    "Outside accounts observed in open findings. Nothing is trusted until an approver signs a change with a reason and expiry.",
  candidates_review: "Review signed change",
  candidates_account: "External account",
  candidates_reason: "Why this account is trusted",
  candidates_entry_expires: "Entry expires",
  candidates_change_expires: "Change expires",
  candidates_finding: (ruleId: string) => `${ruleId} finding`,
});
