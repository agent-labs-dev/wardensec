import type { AdoptionHold, StockedRead } from "../stocked-releases.js";
import { failureCopy } from "./failure-copy.js";
import { isoDateTimeWords } from "./when.js";

// Install › Version: what adopting a release does, and the loaded releases the console offers or names.

const CATALOGUE_WORDS: Readonly<Record<string, string>> = Object.freeze({
  "capabilities.json": "What it may do in your accounts and cluster",
  "capabilities-defend.json": "What Defend may do",
  "detection.json": "What it detects",
});

export const VERSION_WORDS = Object.freeze({
  // The top of Install › Version: the running, adopted and latest signed release, one row each.
  heads: ["", "Version", "Fingerprint", "Kernel"] as const,
  // What the key list can and cannot say: it holds what each key reports of itself, not where the key is kept.
  custody: "A software key can be a file or a password-manager entry, with no proof of where it lives.",
  keys_heading: "Release keys",
  keys_unread: failureCopy`The keys behind the running release were not given to this console when it started.`,
  key_columns: ["Key", "Role", "Class", "Self-reported custody", "Signed this release"],
  signed: "Signed",
  no_pending: "No release is waiting out the root’s delay.",
  signature_count: (signed: number, needed: number) => `${signed} release signatures counted · ${needed} required.`,
  row_running: "Running now (this console)",
  row_adopted: "Adopted in the signed record",
  row_latest: "Latest signed release on offer",
  copy: "Copy",
  none_adopted: "The signed record has adopted no release.",
  not_running: "This console was not told which release it runs. Check the image tag on the running scanner.",
  latest_unread: failureCopy`Not read: the releases loaded into this install's release bucket could not be read just now. The release listing failed. Check list access and reload Version.`,
  latest_unwired:
    "Not read: this console cannot list the release bucket, so it cannot name a newer release. Check the bucket listing with an administrator.",
  latest_none: "None: no signed release is loaded in this install's release bucket.",
  latest_same: "the release verified by this console’s launcher",
  latest_uncompared: "the adopted release could not be compared against the release bucket",
  latest_newer: "newer than the adopted release; see Available below",
  latest_candidate: "a candidate release: it is named, never offered here",
  latest_older: "not newer than the adopted release",
  latest_checked: (at: string) =>
    `Release bucket read ${at}. Signed means it verified against the release keys this install trusts.`,
  index_ends: (at: string) =>
    `The signed release index ends on ${at}. An administrator renews it with warden refresh on the setup machine. Settings of the running release keep working after that date.`,
  index_ended: (at: string) =>
    `The signed release index ended on ${at}, so this install cannot move to another release. An administrator renews it with warden refresh on the setup machine. Settings of the running release keep working.`,
  adopt_index_ended: (at: string) =>
    `The signed release index ended on ${at}, so no release can be adopted now. An administrator runs warden refresh on the setup machine. Then reload Version and adopt the release.`,
  adopt_unread: failureCopy`The releases loaded into this install's release bucket could not be read, so no release can be adopted now. The release listing failed. Check list access and reload Version.`,
  adopt_no_index:
    "No signed release index could be verified, so no release can be adopted now. An administrator runs warden refresh on the setup machine. Then reload Version.",
  adopt_not_listed:
    "The signed release index does not list this release as one to run, so it cannot be adopted. It may be withdrawn, revoked or not loaded. Reload Version to see what is offered now.",
  latest_line: (version: string, seq: number, note: string) => `${version} (sequence ${seq}): ${note}`,
  console_matches_adoption:
    "The release verified by this console’s launcher matches the signed record’s adopted release.",
  console_differs_from_adoption:
    "The release verified by this console’s launcher differs from the signed record’s adopted release.",
  wait: (duration?: string) =>
    duration === undefined
      ? "Adoption waits after approval. Any approver can cancel it during that wait."
      : `Adoption waits ${duration} after approval. Any approver can cancel it during that wait.`,
  widens: "Adopting widens trust, so every approver is told first.",
  narrows: "Adopting only narrows trust.",
  unread: failureCopy`The releases loaded into this install's release bucket could not be read, so none is offered here. The release listing failed. Check list access and reload Version.`,
  adopted_unknown:
    "The adopted release is not among the verified releases in the release bucket, so this console cannot tell which are newer and offers none. Check the adopted version on Ledger and reload Version.",
  trust_unknown:
    "A newer release is loaded, but this console does not hold the adopted release's trust files, so it cannot draft its adoption.",
  none_newer:
    "Nothing to adopt. No release newer than the adopted one is loaded. Setup loads one when you run it with the newer launcher.",
  loaded: (release: string) => `Loaded and verified: ${release}, release `,
  moves: (version: string) =>
    `Approval authorizes delivery of ${version}. Install reports delivery and the running-workload check after the install service reads them.`,
  keeps_trust:
    "It keeps the adopted release's trust files (passkey models, licence keys, floors and duties). If the new release carries different ones, its console offers that change for adoption once it runs.",
  same_code: "The kernel and the guarded code are the same.",
  runs_it: "This console’s launcher verified this release. Use the form above to approve it.",
  skipped: (release: string) => `Also loaded: ${release}. Only the newest stable release is offered.`,
  candidate: (release: string) =>
    `Also loaded: ${release}. A candidate release is never offered here: the install service runs only stable releases as the adopted one.`,
  adopted_refused: (code: string) =>
    code === "GATE_RELEASE_REVOKED"
      ? "The vendor has revoked the adopted release, so the install service refuses its plans. Adopt the newer release below to move off it."
      : "The adopted release is below the oldest release the vendor still supports, so the install service refuses its plans. Adopt the newer release below to move off it.",
  changes_head: "Compared with the adopted release, by the files each release declares:",
  changes_none: "No declared capability, detection, parameter, trust-path or schema change.",
  changes_scope:
    "These lines come from the files each release names. The install service plans only the adopted release, and checks it again before every plan.",
  catalogue: (file: string) =>
    `${CATALOGUE_WORDS[file] ?? "A declared list"} changed (${file}). Read the release notes for what was added or removed.`,
  params: "Its parameter list changed (params.json).",
  trust_path: (file: string) => `A file the install service trusts changed: ${file}.`,
  schema: (store: string, to: number, from: string) =>
    `It writes ${store} schema ${to}; ${from} and older cannot read it.`,
  older: (release: string) => `Also loaded: ${release}, not newer than the adopted release, so not offered.`,
  return_heading: (version: string) => `Return to ${version}`,
  return_refused_heading: (version: string) => `No return to ${version}`,
  return_loaded: (release: string) => `This install adopted it before. Loaded and verified: ${release}, release `,
  return_steps:
    "Run this command first, as an AWS administrator. It publishes the deployment plan this approval signs. After the approval takes effect, run it again to verify the delivery.",
  return_settings: "No setting can be signed while a return waits.",
  return_note_label: "Why you return to it",
  return_blocked: Object.freeze({
    console_rolled_back:
      "The last update of the console stack, wardensec-ecs, rolled back. The install service of an older release stops at a stack in that state, so a return would never finish. This install can only move forward, to a newer release.",
    console_failed: failureCopy`The console stack, wardensec-ecs, stopped in a failed state, so no release can be installed now. An AWS administrator continues its rollback in CloudFormation first. After that this install can only move forward, to a newer release.`,
    console_updating:
      "The console stack, wardensec-ecs, is still being updated. If that update rolls back, a return would never finish. Reload Version after the update completes.",
    floor: "This release is below the oldest one the adopted release allows, so it cannot be restored.",
    schema: "This release cannot read the state the adopted release writes, so it cannot be restored.",
    rules: "Returning would turn off a ledger rule in force, so the ledger would refuse it.",
    settings:
      "A setting was signed after a newer release was adopted. This older release cannot read it, so returning would stop its install service. This install can upgrade, but it cannot return.",
    unread: failureCopy`The facts needed to check a return could not be read. The release bucket did not give them. Reload Version.`,
    console_unread: failureCopy`The state of the console stack, wardensec-ecs, could not be read, so a return cannot be checked. The install service did not report it in the last 20 minutes. It runs every 15 minutes. Reload Version after its next run.`,
  }),
  return_waiting:
    "A return to an older release is waiting. Change settings after it finishes, or cancel the return first.",
  return_waiting_unread: failureCopy`A signed release is waiting, and the loaded releases could not be read. It may be a return to an older release, so no setting can be signed now. The release bucket did not give them. Check list access and try again.`,
  return_not_offered:
    "This install cannot return to that release now. Open Install › Version to see the release it can return to.",
  // Said by the offline signer, which reads the ledger and neither AWS nor the release bucket.
  return_offline:
    "This record returns the install to an older release. Before you sign, check that the stack wardensec-ecs is CREATE_COMPLETE or UPDATE_COMPLETE, if this install has one. The install service checks it again after the wait and holds the return if it is not.",
  // A signed return in its wait while the console stack is not settled. The install service holds it when the wait ends.
  return_waits_heading: (version: string) => `The return to ${version} is waiting`,
  return_waits: Object.freeze({
    rolled_back:
      "The console stack, wardensec-ecs, rolled back after this return was signed. The return cannot finish, and the install service will hold it. Cancel it, then adopt a newer release.",
    failed: failureCopy`The console stack, wardensec-ecs, stopped in a failed state after this return was signed. The return cannot finish, and the install service will hold it. Cancel it, and continue the stack's rollback in CloudFormation.`,
    updating:
      "The console stack, wardensec-ecs, is being updated. The install service starts this return only after that update completes. If the update rolls back, cancel the return.",
    unread: failureCopy`The state of the console stack, wardensec-ecs, could not be read. The install service did not report it in the last 20 minutes. Reload Version after its next run. This return starts only once the install service reads the stack as settled.`,
  }),
  // The same return when it is too late to stop it from this console.
  return_closing: Object.freeze({
    rolled_back:
      "The console stack, wardensec-ecs, rolled back after this return was signed. The return can no longer be cancelled here. It cannot finish, and the install service will hold it. Adopt a newer release.",
    failed: failureCopy`The console stack, wardensec-ecs, stopped in a failed state after this return was signed. The return can no longer be cancelled here. It cannot finish, and the install service will hold it. Continue the stack's rollback in CloudFormation, then adopt a newer release.`,
    updating:
      "The console stack, wardensec-ecs, is being updated. The return can no longer be cancelled here. The install service starts it only after that update completes, and holds it if the update rolls back.",
    unread: failureCopy`The state of the console stack, wardensec-ecs, could not be read. The install service did not report it in the last 20 minutes. Reload Version after its next run. This return can no longer be cancelled here. It starts only once the install service reads the stack as settled.`,
  }),
  return_waits_cancel: "Any approver can cancel it before the wait ends.",
  return_waits_link: "Open Pending",
  refused: (short: string, code: string) =>
    `A loaded release, ${short}, did not verify (${code}), so it is not offered.`,
  release: (version: string, seq: number, candidate: boolean) =>
    `${version} (sequence ${seq}${candidate ? ", a candidate release" : ""})`,
  rules_heading: "Ledger rules",
  rules_turn_on: (n: number) =>
    `Turn on ${n === 1 ? "1 ledger rule" : `${n} ledger rules`} that came with this release`,
  rules_off:
    "This install reached its current release before these rules could be declared, so they are not in force. Turning them on is one record an approver signs; it adopts the release this install already runs, with only these rules added.",
  rules_in_force_since: (when: string) => `The ledger rules that came with this release are in force since ${when}.`,
  rules_in_force_genesis:
    "The ledger rules that came with this release have been in force since this install's first record.",
  rules_note_label: "Why you turn them on",
  rules_button: "Turn on these rules",
  rules_cannot_drop:
    "Adopting that release would turn off a rule of the signed record that is in force, so it would be refused; it is not offered.",
});

/** Why no release, or not this one, can be adopted now. */
export function adoptionHoldWords(hold: AdoptionHold, read: StockedRead | null | undefined): string {
  switch (hold) {
    case "unread":
      return VERSION_WORDS.adopt_unread;
    case "no_index":
      return VERSION_WORDS.adopt_no_index;
    case "ended":
      return VERSION_WORDS.adopt_index_ended(isoDateTimeWords(read?.index_expires ?? ""));
    case "not_listed":
      return VERSION_WORDS.adopt_not_listed;
  }
}
