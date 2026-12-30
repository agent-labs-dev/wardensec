import { removalInProgress } from "../../verifier/removal.js";
import { failureCopy } from "./failure-copy.js";
// Install › Uninstall: the lines the section says beyond the plan's own text.

export const UNINSTALL_WORDS = Object.freeze({
  irreversible:
    "Once removal starts, Warden stops protecting this account and cannot be restarted, so install it again to use Warden.",
  removal_in_progress: removalInProgress,
  lede: "Review what the scan found, what removal would delete and what would stay.",
  approvers_only:
    "An approver signs it on this page, with a button that shows only for an approver. This sign-in has no button: ask an approver.",
  who: "Who the approvers are",
  release_unknown:
    "Warden could not read which release this install adopted, because the signed release read failed. Check Ledger and reload before drafting a decommission.",
  unlisted:
    "The same places are listed under Footprint, where the scan could not read them because the inventory is incomplete. Review the gaps before removal.",
  /** What the cluster keeps: the console names it; the terminal's list carries the commands. */
  kept_check: "The terminal's list gives the exact command that deletes it.",
  kept_with_namespace: "They go with the namespace.",
  kept_delete: "The terminal's list gives the exact command that deletes them.",
  kept_unchecked: "its state could not be read because the inventory is incomplete. Review Footprint before removal.",
  kept_commands:
    "Delete what the cluster keeps by hand, with the commands the terminal's list gives. The uninstall prints them again when it finishes.",
  // Before the first signature: removal needs no signature and waits for nothing.
  pre_signature_title: "Remove Warden now, with no signature",
  pre_signature_lede:
    "Nobody has made the first signature on this install yet, so removal does not need one and does not wait. Run this on the setup machine; it asks you to type the install id it shows, then removes what setup made.",
  pre_signature_id: (id: string) => `This install's id is ${id}.`,
  pre_signature_after: "After the first signature, removal needs approval and must wait for any signed lock to end.",
  close_pending:
    "The install service's setup window is still open. It closes after the first signature, and Warden checks that close before it trusts the install.",
  close_unread: failureCopy`Warden could not read whether the install service's setup window has closed. The check of its stack failed. Check Setup window in Install › Parameters before removal.`,
  founded_unread: failureCopy`Warden could not read whether the first signature has been made, so it offers neither removal path here. The signed history check failed. Reload this page to read it again.`,
  // The preview-first card: one command, what it proves, and how long its receipt lasts.
  preview_title: "First, verify the stacks removal would delete",
  preview_proves:
    "This reads every stack removal would delete, checks each one is this install's own, and records the list for 10 minutes. The decommission you then sign covers exactly that list, nothing else.",
  preview_missing:
    "No verified stack list is in force. One lasts 10 minutes, so run this, then reload this page and sign while it lasts.",
  preview_expired: (expires: string) =>
    `The verified stack list expired at ${expires}. Nothing was signed against it. Run this again for a fresh list, then reload this page.`,
  preview_signers_check:
    "If required approvers cannot sign and no signed decommission is in force, skip the command below (waiting cannot complete without the required signatures) and follow the administrator setup-record removal steps below.",
  receipt_line: (issued: string, expires: string, left: string) =>
    `Verified stack list: recorded ${issued}, usable until ${expires} (${left} left). Sign before then, or run the check again.`,
  // A signed decommission already stands: newer reads never replace it on this page.
  signed_reference: (digest: string, count: number) =>
    `Signed decommission on record: ${count} ${count === 1 ? "stack" : "stacks"}, list SHA-256 ${digest}. A newer scan does not change it; only a new signature replaces it.`,
  preview_differs:
    "A newer verified stack list names different stacks than the signed decommission. The signed one above still stands. Sign a new decommission below only if the new list is the one to remove.",
  defend_never: "Defend has never been turned on for this install, so it holds nothing and does not block removal.",
  defend_unread_next:
    "Removal cannot be signed until this can be read: an unread check is never counted as nothing held. Reload this page to read it again.",
  admin_removal_title: "If required approvers cannot sign: removal by the account's administrator",
});

/**
 * The way out when required approvers cannot sign (lost passkeys, a withdrawn release): the account's own AWS administrator
 * removes Warden directly using the setup record, in Warden's own words, complete on this page. Published with the site facts.
 */
export const ADMINISTRATOR_REMOVAL_PROCEDURE: readonly string[] = Object.freeze([
  "Use an AWS administrator session for the account Warden is installed in, on the setup machine (or CloudShell in the install's home Region). Warden's own identities never hold the deploy role, so this step is always the account owner's.",
  "Before the first signature, run the release's uninstall command: it removes Warden at once with no signature. After the first signature, if a signed decommission is already in force, run that command to remove the exact stacks it names; it prints the install id and asks you to type it back before deleting anything.",
  "If required approvers cannot sign (for example, every passkey is lost, or one of two enrolled approvers loses access when both must sign) and no signed decommission is in force, skip the uninstall command: it refuses without a signed decommission, and waiting for a signature cannot complete when the required approvers cannot sign. Remove Warden directly as the AWS account administrator using your setup record (deleting the account stacks in reverse order); Warden records any unsigned removal as tampering.",
  "For an organization install, the command does not reach other accounts. Leave wardensec-org in place until wardensec-hub is deleted: its policies guard it. Then, in the management account with administrator credentials, set HubGuards to lifted on wardensec-org, finish the removal here, and delete wardensec-org, which removes its member StackSet and member-account stacks. If the account Warden runs in is inside a target OU, delete wardensec-org as soon as wardensec-hub is gone. Named stacks only: nothing else in that account is Warden's.",
  "What the command keeps is named at the end of its plan, with the exact command that deletes each kept item. Nothing is deleted that the plan did not name.",
]);
