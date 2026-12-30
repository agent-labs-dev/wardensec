import { type AuthorityKind, isAuthorityKind } from "../../authority/kernel/body.js";
import { READ_LEDGER_WORDS } from "../../cli/words.js";
import { PAGER_CHANGE_WORDS } from "../../gate/api.js";
import { SUBSCRIPTION_DECLINED_WORDS } from "../../gate/codes.js";
import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";

// The Ledger page's words: what each entry is, and what the page does not show.

const KIND_LABELS = {
  genesis: ["Set up approvals", "Your first signature"],
  "keeper.invite": ["Invite an approver", "Approver invited"],
  "keeper.accept": ["Accept an invitation", "Invitation accepted"],
  "keeper.confirm": ["Confirm an approver", "Approver confirmed"],
  "keeper.remove": ["Remove an approver", "Approver removed"],
  "credential.add": ["Add a passkey", "Passkey added"],
  "credential.revoke": ["Revoke a passkey", "Passkey revoked"],
  "credential.freeze": ["Freeze a passkey", "Passkey frozen"],
  "quorum.set": ["Change required approvals", "Required approvals changed"],
  "trust.restrict": ["Refuse a passkey model", "Passkey model refused"],
  "recovery.set": ["Change the recovery wait", "Recovery wait changed"],
  "witness.bind": ["Bind the watchdog", "Watchdog bound"],
  "witness.change": ["Change the watchdog", "Watchdog changed"],
  "witness.channels": ["Change alert destinations", "Alert destinations changed"],
  "witness.ack": ["Acknowledge a watchdog letter", "Watchdog letter acknowledged"],
  "witness.test": ["Request an alert test", "Alert test requested"],
  "release.adopt": ["Adopt a release", "Release adopted"],
  "people.set": ["Change viewer access", "Viewer access changed"],
  "policy.change": ["Change a setting", "Setting changed"],
  suppress: ["Suppress a finding", "Finding suppressed"],
  accept_class: ["Accept a class of findings", "Class of findings accepted"],
  "pass.extend": ["Extend a pass", "Pass extended"],
  "secret.stage": ["Stage a secret", "Secret staged"],
  "defend.enable": ["Authorize Defend deployment", "Defend deployment authorized"],
  "defend.disable": ["Authorize Defend stand-down", "Defend stand-down authorized"],
  "defend.pause": ["Pause Defend", "Defend paused"],
  "defend.resume": ["Resume Defend", "Defend resumed"],
  "defend.settings": ["Change Defend limits", "Defend limits changed"],
  "defend.order": ["Sign a standing order", "Standing order signed"],
  "defend.order_end": ["End a standing order", "Standing order ended"],
  "defend.order_review": ["Review a standing order", "Standing order reviewed"],
  "license.install": ["Add a license", "License added"],
  approve: ["Approve a change", "Approval"],
  withdraw: ["Withdraw a change", "Withdrawn"],
  veto: ["Veto a change", "Veto"],
  countermand: ["Undo a decision", "Decision undone"],
  revoke: ["Revoke a decision", "Revoked"],
  regenesis: ["Restart approvals", "Approvals started over"],
  "ember.drill": ["Authorize a decoy drill", "Decoy drill authorized"],
  "ember.except": ["Allow a decoy read", "Decoy read allowed"],
  "cluster.enrol": ["Enroll a cluster", "Cluster enrolled"],
  "cluster.rekey": ["Change a cluster key", "Cluster key changed"],
  "cluster.unenrol": ["Stop trusting a cluster", "Cluster trust ended"],
  "chain.acknowledge": ["Acknowledge a chain break", "Chain break acknowledged"],
  "install.params": ["Change an install setting", "Install setting changed"],
  "install.decommission": ["Sign an uninstall", "Uninstall signed"],
  "baseline.accept": ["Accept a baseline value", "Baseline value accepted"],
  "case.close": ["Close a case", "Case closed"],
  "case.downgrade": ["Downgrade a case", "Case downgraded"],
  "proof.order": ["Order a proof run", "Proof run ordered"],
  "proof.seal": ["Seal a proof", "Proof sealed"],
  "proof.publish": ["Publish a proof", "Proof published"],
  "proof.end": ["End a proof order", "Proof order ended"],
  "proof.withdraw": ["Withdraw a proof", "Proof withdrawn"],
} as const satisfies Record<AuthorityKind, readonly [action: string, result: string]>;

export function kindLabel(kind: string, waiting = false): string {
  return isAuthorityKind(kind) ? KIND_LABELS[kind][waiting ? 0 : 1] : LEDGER_WORDS.unread_type;
}

function refusalReason(code: string | undefined, codeInDetails = false): string {
  if (code === "GATE_PARAM_UNSUPPORTED") return "the install service does not support this setting after setup";
  if (code === "GATE_PARAM_PREREQUISITE") return "a required stack or setting was not ready";
  if (code === "GATE_SNS_SUBSCRIPTION_DECLINED") return "Amazon SNS declined the subscription request";
  if (code === "GATE_PAGER_RECIPIENT_REQUIRED") return PAGER_CHANGE_WORDS.last;
  if (code === "GATE_PARAM_TRANSITION") return "setup has ended and the value can no longer be changed";
  if (code === "GATE_PARAM_REAPPROVAL_INVALID") return "the approval did not match the previous refusal";
  if (code === "GATE_PARAM_NOT_READ") return "the install service could not verify the required value";
  if (code === "GATE_CHANGE_SET_FAILED") return "CloudFormation did not leave the stack at the signed value";
  if (code === "GATE_PARAM_UNSIGNED") return "the plan did not match the signed value";
  if (code === "GATE_PLAN_STALE") return "the starting value or the approved plan changed";
  if (code === "GATE_CHANGE_UNDECLARED")
    return "the plan included a resource change the install service does not permit";
  if (code === "GATE_OP_UNAVAILABLE") return "the install service cannot perform this change";
  if (code === "GATE_CODE_MISMATCH") return "the install service code did not match the approved release";
  if (code === "GATE_RELEASE_UNSIGNED") return "the install service could not verify the release files";
  if (code === "GATE_DOOR_ADDRESS_MISMATCH") return "the stored address did not match the signature";
  if (code === "GATE_DOOR_ADDRESS_TAKEN") return "the sign-in pool reported that the address was already in use";
  if (code === "GATE_DOOR_USERNAME_TAKEN") return "the username was already in use";
  if (code === "GATE_DOOR_IDENTITY_CONFLICT") return "the pool reported a conflicting identity";
  if (code === "GATE_DOOR_RESEND_FAILED") return "resend not delivered: the pool could not send the invitation mail";
  if (code === "GATE_DOOR_MAIL_FAILED") return "the sign-in mail could not be sent";
  if (code === "GATE_DOOR_CREATE_REFUSED") return "the sign-in pool declined the request";
  if (code === "GATE_STAGE_UNPROVED") return "the stored value did not match the approved stage";
  if (code === "GATE_STAGE_SUPERSEDED") return "a newer key was signed before this key was written";
  if (code === "GATE_STAGE_UNWRITTEN") return "the secret store declined the update";
  if (code === "GATE_ADOPT_UNHEALTHY" || code === "GATE_ADOPT_ROLLED_BACK")
    return "the release did not pass its health check";
  if (code === "GATE_TEMPLATE_SHAPE") return "the approved change does not fit the installed template";
  return code === undefined || codeInDetails
    ? "the install service declined it"
    : `the install service declined it (${code})`;
}

/** A refused record's plain sentence, for the codes a person meets most. The code itself stays one fold away. */
const REFUSED_SENTENCES: Readonly<Record<string, string>> = Object.freeze({
  bad_body: "The record was malformed, so it was not applied.",
  refused_before: "The same record was refused before, so it was not applied again.",
  replay: "The same record was already in the ledger, so it was not applied again.",
  license_refused: "The license did not verify, so it was not applied.",
  expires_refused: "This setting takes no end date, so the record was not applied.",
  kind_not_in_kernel: "This release does not know this type of record, so it was not applied.",
});

export const LEDGER_WORDS = Object.freeze({
  /** What a refused record asked for, never what it would have done. */
  refused_kind: (kind: string) => (kind === "suppress" ? "Request to suppress a finding" : kindLabel(kind, true)),
  refused_why: (code: string) =>
    Object.hasOwn(REFUSED_SENTENCES, code)
      ? (REFUSED_SENTENCES[code] as string)
      : "The record did not meet the ledger's rules, so it was not applied.",
  refused_code: "Refusal code",
  /** A signed Defend field in words; a field with none here reads as its own name, spaced. */
  defend_field: (name: string) =>
    (
      ({
        protected_add: "never-touch list",
        protected_remove: "never-touch list removals",
        limits: "limits",
      }) as Record<string, string>
    )[name] ?? name.replaceAll("_", " "),
  draft_unavailable: readFailures.writerUnavailable("incomplete"),
  invitation_unread: readFailures.invitation("incomplete"),
  sensor_unread: readFailures.sensor("incomplete"),
  regions_unread: readFailures.regions("incomplete"),

  failed_read: readFailures.ledger("unavailable"),
  partial_read: (reason: string) =>
    `The console could not read the whole signed record (${reason}). The list below is incomplete. Check Health for the affected records.`,
  unread_type: readFailures.recordType("incomplete"),
  verified_first:
    "The console checked the first signature against the signed record. No additional AWS permissions are needed to read these lines.",
  offline_session: "Runs on your machine with read access to ledger.export. No AWS permissions needed.",
  export_session: "Runs on the setup machine as wardensec-auditor in the Warden account and Region.",
  pending_apply: "The install service has not yet reported applying this change.",
  pending_journal: "The install history returned no usable result. Reload to see whether the change took effect.",
  pending_attempt: "The install service has not confirmed the result of its attempt.",
  /** Entry 0, the install's first signature. */
  first: "Your first signature",
  first_status: "In force",
  fingerprint_note:
    "Check words: a fingerprint of each record, not a secret. Compare them with the words your terminal printed.",
  /** One record's offline check (`/ledger/:seq`): who may run it, then its three commands. */
  check: {
    head: "Check this record yourself",
    who: `Every console role can open this page. For the first command, use wardensec-auditor in the Warden account with ${READ_LEDGER_WORDS} to read signed records that can hold licence bodies. The other two commands read only the file and need no AWS session.`,
    export: "Copy every signed record into one hashed file:",
    verify: "Check the whole history offline:",
    clean: "It exits 0 only when the history folds clean.",
    at: "Read the signed record as it stood at this record:",
    whole: "Read the signed record the export holds:",
    line: "This record is its line that starts",
  },
  only_first: "No record beyond your first signature.",
  /** An entry that is a step of another record (an acceptance of its invitation), listed by its number. */
  step: "A step of another record, such as an acceptance: it counts toward that record and is shown with it.",
  stray_reason: {
    bad_key: "The key is outside the allowed record names.",
    multipart: "The object was uploaded in parts.",
    storage_class: "The object is outside the Standard storage class.",
    too_large: "The listed size is invalid or exceeds the record limit.",
    not_utf8: "The bytes are not valid UTF-8.",
    not_json: "The bytes are not valid record JSON.",
    not_envelope: "The object does not have the signed record format.",
    wrong_version: "The record format version is unsupported.",
    seq_mismatch: "The position in the record differs from its key.",
    invalid_claim:
      "The listed object does not match a valid write-once choice between the first signature and stopped removal.",
  },
  unknown_files_act: { text: "See the objects on Ledger", href: "/ledger#unknown-files" },
  stray_unavailable: failureCopy`The signed record could not identify the object from this finding.`,
  unknown_files_head: "Unknown files",
  unknown_files:
    "The check of the signed record could not accept these objects. Each row gives the key, version and reason.",
  no_unknown_file: "No unknown file.",
  refusals_unread: failureCopy`The signed record shows no refused record. The console could not read the install service’s result. The change record request failed. Review Ledger.`,
  parameter_applied: "The install service verified the current signed values from this record.",
  parameter_refused: "The signed change did not take effect. See Refused below for the reason before signing again.",
  parameter_unread: failureCopy`Signed and effective. The console could not read the install service's result. The change record request failed. Review Ledger.`,
  parameter_waiting: "Signed and effective. Waiting for the install service to verify the value in the stack.",
  writer_reason: refusalReason,
  writer_applied: "The install service verified the signed change.",
  created_unconfirmed: "Sign-in user exists. The invitation is unconfirmed and needs a resend.",
  attempt_unrecorded: "Pending because the install service could not record the attempt.",
  attempt_pending: "Could not verify the deployment now. Reload this page to check again.",
  parameter_refusal: (code: string | undefined, options?: { codeInDetails: boolean }): string => {
    if (code === "GATE_SNS_SUBSCRIPTION_DECLINED") return SUBSCRIPTION_DECLINED_WORDS;
    if (code === "GATE_PAGER_RECIPIENT_REQUIRED")
      return `${PAGER_CHANGE_WORDS.last} The change was not made. Confirm another recipient, then sign a fresh change.`;
    return `The signed change did not take effect because ${refusalReason(code, options?.codeInDetails)}, so sign again to try it.`;
  },
  locked: (when: string, wait: string): string => `Locked until ${when} (a lock of ${wait})`,
  order_settling: (when: string): string => `Lock ended at ${when}. Waiting to apply.`,
  // A viewer's record: a cancel counts only before the hold ends; the record applies a settle time after it. When the
  // viewer can read is Settings › People's to say, from the install service's rows.
  viewer_locked: (cancelBefore: string, applies: string, wait: string): string =>
    `Locked: any approver can cancel it before ${cancelBefore}, when the viewer hold of ${wait} ends; it applies at ${applies}`,
  viewer_locked_late: (applies: string): string => `Locked: it can no longer be canceled; it applies at ${applies}`,
  // Any waiting record on the approvals page: a veto counts only before the lock ends. A sole approver's record held
  // for its notice has no end yet: its lock counts from the notice.
  waiting_locked: (applies: string, vetoBefore: string | null, fromNotice = false): string =>
    `Locked: it applies at ${applies}. ${fromNotice ? "A veto counts until the lock, counted from the owner's notice, ends." : vetoBefore === null ? "It can no longer be vetoed." : `Any approver may veto it before ${vetoBefore}.`}`,
  // A sole approver's record whose owner's notice is not sent yet: no apply time can be named before it.
  waiting_notice:
    "Locked. Its lock counts from the owner's notice, which has not gone out yet: any approver may veto it until that lock ends.",
  veto_too_late:
    "This change can no longer be vetoed: its waiting time has ended, and a veto from now on would not count.",
  viewer_applied: (effective: string, applied: string): string =>
    `Effective since ${effective}, the end of its cancel time; it applied at ${applied}`,
});
