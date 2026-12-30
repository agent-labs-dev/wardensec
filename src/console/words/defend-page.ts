// Defend's words on its own page (/defend): one place for them, so the page holds no sentence.
import { CONFIRM_COMMAND } from "../../checks/words.js";
import type { DefendReadReason } from "../../defend/integrity.js";
import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
import { EKS_READER_WORDS } from "./status.js";

// Every reason a Defend read can end with, in words; a reason without words fails the type check.
const UNREAD_REASON: Readonly<Record<DefendReadReason, string>> = {
  Throttled: "throttled",
  AccessDenied: "access refused",
  ResourcePolicy: "refused by the resource's own policy",
  Timeout: "the read timed out",
  BudgetExhausted: "the check ran out of time",
  PaginationIncomplete: "the listing stopped part-way",
  ReadFailed: "the check failed",
  EksEndpointUnreachable: EKS_READER_WORDS.unreachable,
  ByteBudget: "too large to read",
  HighVolumeSkipped: "skipped for volume",
  WriteStreamQuiet: "its stream is quiet",
  DeliveryLag: "delivery is behind",
  FieldPolicy: "blocked by redaction policy",
  SchemaRejected: "incompatible record format: check Install › Version",
  NotResident: "outside the cluster read",
  ByPolicy: "outside policy",
  NoOrganization: "no organization",
  ByProfile: "outside this run",
  NoInClusterReader: "no reader inside the cluster",
  CollectorSilent: "in-cluster reader is not reporting",
  CollectorStale: "in-cluster reader is behind",
  SignatureUnverified: "its signature did not verify",
  LedgerBroken: "its chain does not hold",
  BeaconUnknown: "in-cluster freshness check failed",
  ClusterIdentityChanged: "the cluster's identity changed",
  CollectorSkew: "in-cluster reader version mismatch",
  PolicySkew: "in-cluster redaction policy mismatch",
  ClustersNotEnumerated: "its region is outside this read",
  AuditLogAbsent: "no audit log",
  StreamSilent: "its stream is silent",
  ControlFailed: "self-check failed: open Health",
  FootprintUnverified: "Warden's own run could not be confirmed",
  MassGone: "too much went missing at once",
  NotForwarded: "not forwarded",
  no_session: "no session",
  tampered: "it reads as tampered",
  ledger_broken: "its chain does not hold",
  AccessDeniedException: "access refused",
  NoSuchKey: "not found",
  NoSuchBucket: "its bucket was not found",
  AbortError: "the read was cut off",
  TimeoutError: "the read timed out",
  ThrottlingException: "throttled",
  Throttling: "throttled",
  other: "unexpected read error: check verifier logs",
};

/** Defend's words on its own page, one place. */
export const DEFEND_PAGE_WORDS = Object.freeze({
  second_approver: "A second approver is needed",
  own_confirmation:
    "Your confirmation is recorded. You signed this action, so a different approver must enter the four words from the email and confirm with their passkey.",
  coverage_off: "No signed standing order is acting for this install.",
  coverage_unread: failureCopy`The signed standing orders in force could not be verified.`,
  coverage_scoped: (orders: string, rehearsing: number) =>
    `${orders} in force${rehearsing === 0 ? "" : `, ${rehearsing} still in rehearsal`}. Protection is limited to the scope signed for each order.`,
  cases_unread: failureCopy`The list of open cases is unconfirmed. Reload Cases.`,
  attack_count: (attacks: string) => `${attacks} in progress.`,
  cases_waiting: (open: string, waiting: number) =>
    `Of ${open}, ${waiting} ${waiting === 1 ? "has" : "have"} a response plan waiting for signature.`,

  // Health's Defend tile, when a read Defend's numbers need was refused.
  health_unread: (read: "ledger" | "tick", reason: DefendReadReason) =>
    failureCopy`${read === "ledger" ? "The list of undos" : "The verifier's healthy scans"} could not be read: ${UNREAD_REASON[reason]}. Verification is incomplete. Check the verifier log.`,
  self_check: (acts: string, ago?: number) =>
    `On. Defend's self-check reported ${ago === undefined ? "this hour" : `${ago} s ago`}; ${acts}.`,
  silent: "On. Defend's self-check has not reported this hour.",
  first_due: (by: string) => `On. Defend is being set up; its first self-check is due by ${by}.`,
  waiting_none: "Nothing is waiting for a signature. A response plan appears here the moment Warden drafts one.",
  count_unread: failureCopy`the number of blocks in force could not be verified`,
  in_force_none: "Nothing Defend did is in force now.",
  // A response plan's steps are claimed against the plans' own daily limit, never the hand-started blocks' (slots.ts).
  limit: (left: number, cap: number) => `Blocks an approver starts by hand: ${left} of ${cap} left today.`,
  limit_unread: failureCopy`The daily limit could not be read. The spending policy read failed. Check the limit in Settings.`,
  plans_limit: (used: number, cap: number) => `Response plans signed today: ${used} of ${cap}.`,
  plans_limit_unread: failureCopy`The response plans signed today could not be counted.`,
  limits_title: "Today's limits",
  plan_live: (steps: string) => `Response plan: ${steps} in force`,
  practice_title: "Practice runs",
  practice_path: { mail: "the four words from the Warden email", terminal: "a signature from the terminal" } as const,
  practice: (path: string) =>
    `Practice run: each approver signs one practice plan using ${path}. It is checked like a real signature, skips the waiting period and changes nothing.`,
  // Where to start one: from a plan's review page, which exists once Defend has drafted a plan.
  practice_start_none: "Start an approval test run from Defend.",
  practice_start_link: "the newest plan's review page",
  // Once an approver has passed one, the way to it is known: the review page of any plan, a single action's too.
  practice_again: "Each approver can practise again from any plan's review page.",
  // One signed action that has not run yet, by what it waits for now. Each is said only while it is that state.
  waiting_signed: "Signed. Warden's verifier checks it next.",
  waiting_confirm_mail: (until: string) =>
    `Waiting for its confirmation: the four words from the Warden email, by ${until}.`,
  waiting_confirm_terminal: (until: string) =>
    `Waiting for a second approver's signature from the terminal, by ${until}.`,
  waiting_held: (at: string, hold: string) => `Confirmed. Takes effect at ${at}, once its hold of ${hold} ends.`,
  waiting_held_over: (at: string) =>
    `Confirmed. Its hold ended at ${at}; it takes effect at the verifier's next check.`,
  intent_revert: "Undo",
  intent_renew: "Renew",
  practice_name: "Practice run",
  signed_by: (who: string, at: string) => `Signed by ${who} at ${at}.`,
  // The single actions an approver signed today, beside the response plans' own count.
  acts_today: (n: number, complete: boolean) => `Single actions signed today: ${complete ? "" : "at least "}${n}.`,
  acts_today_unread: failureCopy`The single actions signed today could not be counted.`,
  singles_title: "Single actions, last 30 days",
  singles: (n: number, median: string, complete: boolean) =>
    n === 0
      ? complete
        ? "No single action took effect in the last 30 days."
        : "The available history shows no verified single action in the last 30 days."
      : `${complete ? "" : "At least "}${n} single action${n === 1 ? "" : "s"} took effect in the last 30 days: a median of ${median} from the signature to the first verified effect, any hold included.`,
  singles_unread: failureCopy`The single actions of the last 30 days could not be read. The action list is incomplete. Open Ledger.`,
  // Now's Handled by Warden and the Cases count line: the single actions an approver signed that took effect.
  handled_partial: "Only single actions verified in the available history are counted.",
  handled_singles: (n: number, complete: boolean) =>
    `Carried out ${complete ? "" : "at least "}${n} single action${n === 1 ? "" : "s"} an approver signed, in the last 24 hours.`,
  cases_singles: (n: number, complete: boolean) =>
    `${complete ? "" : "at least "}${n} single action${n === 1 ? "" : "s"} took effect this week`,
  practice_unread: failureCopy`The practice runs could not be read. The action history is incomplete. Check Defend and Ledger.`,
});

// A single action in force, as the pages beside Defend's say it: the case, Cases, the finding, Settings and Uninstall.
export const SINGLE_HELD_WORDS = Object.freeze({
  // An undo signed for it and not run yet, by what the undo waits for now.
  undo_held: (at: string, hold: string) =>
    `An undo is signed and takes effect at ${at}, once its hold of ${hold} ends.`,
  undo_held_over: (at: string) =>
    `An undo is signed; its hold ended at ${at}, and it takes effect at the verifier's next check.`,
  undo_confirm: (until: string) => `An undo is signed and waits for its confirmation, by ${until}.`,
  undo_signed: "An undo is signed; Warden's verifier checks it next.",
  // The case's Contained tile and its Everything involved line.
  tile: (target: string, at: string, more: number) =>
    `${target} by a single action until ${at}${more > 0 ? `, and ${more} more` : ""}`,
  involved: (target: string, at: string) => `Contained by a single action until ${at}: ${target}.`,
  // What Warden did on the case: the action and its target, then who signed, when it took effect and when it ends.
  did: "a single action an approver signed",
  did_when: (who: string, signed: string, applied: string | null, ends: string) =>
    `Signed by ${who} at ${signed}; ${applied === null ? "in force" : `took effect at ${applied}`}, ends by itself at ${ends}.`,
  // A single action from the case that has ended: who signed, when it took effect, and how it ended.
  did_past: (who: string, signed: string, applied: string, end: string) =>
    `Signed by ${who} at ${signed}; took effect at ${applied}; ${end}.`,
  end_expired: (at: string) => `ended by itself at ${at}`,
  end_undone: (at: string, who: string | null) => `undone at ${at}${who === null ? "" : `, signed by ${who}`}`,
  end_early: (at: string) => `reversed by Warden at ${at}, before its end, with no undo signed`,
  end_external: (at: string) => `undone outside Warden at ${at}`,
  end_moot: (at: string) => `ended at ${at}, with nothing of it left to undo`,
  // The case bar, after when the blocks lift by themselves.
  bar_undo: (at: string) => `; an undo signed takes effect at ${at}`,
  // Cases, beside its count of contained cases.
  cases_counted: (n: number) => `${n} ${n === 1 ? "case" : "cases"} contained this week`,
  cases_none: (n: number, complete: boolean) =>
    n === 1 && complete
      ? "No case was contained this week. 1 single action took effect this week, on one target; its case and Defend name it."
      : `No case was contained this week. ${complete ? "" : "At least "}${n} single actions took effect this week, each on one target; their cases and Defend name them.`,
});

// What an accepted action is now: in force only once its effect was read back after its write.
export const FIRING_PAGE_WORDS = Object.freeze({
  title: (id: string) => `Standing order action ${id}`,
  evidence: (order: string, event: string, at: string) => `Order ${order} matched trigger event ${event} at ${at}.`,
  undo: "Undo now",
  renew: "Renew",
});
export { ACT_STATE_WORDS } from "../../defend/act-state-words.js";

// The Contain panel and the review (pages/defend-review.ts): the route from a finding, and what one action waits for.
export const CONTAIN_PANEL_WORDS = Object.freeze({
  in_case:
    "This finding belongs to a case. Contain it from the case's response plan: one plan covers the steps the case needs.",
  open_case: "Open the case's response plan",
  in_case_no_plan:
    "This finding belongs to a case, and the case has no response plan that fits it whole: plan one action on its own below.",
  held_until: (at: string) => `Contained by a single action until ${at}.`,
  or_single: "Or plan one action on its own below.",
  plan_one: "Plan this one action",
  applies: "It applies once you sign, unless the plan raises its class.",
  waits_second: "After you sign, it waits for another approver to confirm.",
  waits_solo: (wait: string) =>
    `After you sign, it waits for the four words from the Warden email, then ${wait}, because you are the only approver.`,
  solo_confirm: "You, then the four words from the Warden email, because you are the only approver.",
  undo_lead: "everything it still holds is reversed now.",
  renew_lead: (box: string) =>
    `everything it still holds stays in place for up to ${box} more, counted from when Warden's verifier accepts the renewal.`,
  plan_undo_covers:
    "Approval ends this plan. Its undo covers the steps in effect when approved, whatever their time boxes.",
  plan_renew_covers: (box: string) =>
    `Every step listed stays in place to the same new end, up to ${box} from when Warden's verifier accepts the renewal, even a step whose own time box was shorter.`,
  solo_sign: (wait: string) =>
    `You, then the four words from the Warden email; it takes effect ${wait} later, because you are the only approver. With a second approver, their confirmation replaces that wait.`,
});

// A plan the verifier refused (/defend/p/:plan): its own code and the request field it names, as the verifier logs them.
const REFUSED_FIELD_WORDS: Readonly<Record<string, string>> = {
  action: "action",
  target: "target",
  time_box_s: "time box",
};
// What to change, by the field the verifier named.
const REFUSED_FIELD_HINTS: Readonly<Record<string, string>> = {
  action: "Pick an action Warden can take on this kind of resource.",
  target: "Check that the resource still exists, sits in an account Defend covers and is not on the protected list.",
  time_box_s: "Pick a time box from one minute up to the longest the action allows.",
};
export const REFUSED_PLAN_WORDS = Object.freeze({
  code: (code: string, field: string | null) =>
    field === null
      ? `The verifier's code: ${code}.`
      : `The verifier's code: ${code}, on the request's ${REFUSED_FIELD_WORDS[field] ?? "item"} (${field}). ${REFUSED_FIELD_HINTS[field] ?? ""}`.trimEnd(),
});

// the act page's second reading says "sent" only when the approver's subscription on the confirmation topic was
// confirmed by the time the verifier mailed; otherwise what is true, and the step. There is no resend: new words come
// only with a new action from the plan.
const AGAIN = "go back to sign or test the plan again";
/**
 * the AWS mails the first approver gets (the pager's only while no alert address is proved), and how each is confirmed: never by following its link, which a
 * mail scanner's fetch would not confirm and a click would confirm without AuthenticateOnUnsubscribe.
 */
export const AWS_MAILS = `AWS Notifications mails the first approver once for the confirmation topic (the four words) and, unless an alert address was already confirmed in Settings › Alerts, once more for the pager (what Defend did, and Warden's alarms). Do not open their links: copy them and paste them into ${CONFIRM_COMMAND} with your own AWS session; it says which one it confirmed. A link would leave the alerts open to being switched off by anyone who holds one of those mails; the command confirms them so that only your AWS account can switch them off.`;
export const CONFIRM_MAIL_WORDS = Object.freeze({
  confirmed: "Confirmation sent by email.",
  // no pending_quorum entry yet, so the verifier has not judged it or mailed anything.
  coming:
    "Not sent yet: the verifier mails four words to your confirmation address when it next judges this action, within a few minutes.",
  late: `Not delivered: your subscription was confirmed after this action's mail went out, so its four words did not reach you. To get new words, ${AGAIN}.`,
  unsure: `Your confirmation address is confirmed now, but whether it was when this action's mail went out could not be read because that earlier status is unconfirmed. Open the plan again if the mail did not arrive.`,
  pending: `Not delivered yet: AWS has mailed your confirmation address a subscription confirmation, and it is not confirmed. ${AWS_MAILS} Then ${AGAIN}: words mailed before you confirm do not reach you.`,
  unproved:
    "Not sent: the install service could not prove your confirmation address, so nothing is subscribed to receive the words. In Settings › Alerts, add your address and make it your confirmation address.",
  missing:
    "Not sent: you have no confirmation email address. In Settings › Alerts, add one and make it your confirmation address.",
  unknown: readFailures.address("incomplete"),
});

export { IDENTITY_WORDS } from "../../defend/words.js";

/** The timeline lines a Defend action's page says for one outcome of one event. */
export const ACT_TIMELINE_WORDS = Object.freeze({
  viewer_plan: "An approver signs the response. You can read it here.",
  plan_signed: "A signature is recorded.",
  plan_second: "The steps that wait need one more check",
  holds_unread: failureCopy`The actions still in effect could not be read. The action history is incomplete. Check Defend and Ledger.`,
  reference_ended: "This action has no item in effect to undo or renew.",
  never_on: "Defend has never been enabled on this install.",
  disabled: "Defend is disabled for new actions. You can still undo or renew an action in effect.",
  paused: "Defend is paused for new actions. You can still undo or renew an action in effect.",
  removal: (until: string) =>
    `Defend takes no new action while the signed removal is in force, until ${until}. You can still undo or renew an action in effect.`,
  class_off: "This kind of new action is switched off. You can still undo or renew an action in effect.",
  bridge_waiting: "This renewal needs its second reading. An approver can renew this action alone once every 24 hours.",
  bridge_renewed: "Renewed under the one-approver rule",
  undo_approved: "Undo approved",
  plan_ending_controls:
    "Each step has its own time box. Renew plan asks to extend the steps in effect. Undo plan asks to end the plan and undo the steps in effect at approval. Both require a signature.",
  plan_ended_by_undo:
    "The approved undo ended this plan. It covers the steps in effect at approval. To contain again, sign a new plan.",
  undo_in_progress: "The containment is being undone.",
  undo_progress_link: "Follow the undo on the original action or plan.",
  cutoff_mismatch:
    "Warden could not verify the deny policy. Ask your AWS administrator to check its default version and attachments.",
  write_unknown: "A write may have landed. Undo is being checked.",
  undo_needs_you: "Undo finished the steps it could complete. The remaining undo requires your approval.",
  verify_target: "Verify the original target's identity before making any change.",
});

/** Canonical Defend deployment status words: four explicit states with source and timestamp. */
export const DEFEND_DEPLOYMENT_WORDS = Object.freeze({
  stack_retry: "Review the stack events in AWS and correct the reported cause before retrying.",
  not_deployed_licensed: "Not deployed (licensed — ready to deploy).",
  not_deployed_unlicensed: "Defend is not deployed — Not included in licence.",
  deploying: (startedAt: string): string => `Deploying (started ${startedAt}).`,
  running: (verifiedAt: string): string => `Running (verified ${verifiedAt}).`,
  read_failed: (
    cause: import("./read-failures.js").ReadCause,
    readAt: string,
    lastKnown?: { readonly state: string; readonly at: string },
  ) =>
    readFailures.deployment(
      cause,
      cause,
      readAt,
      lastKnown === undefined ? "" : `; last known: ${lastKnown.state} at ${lastKnown.at}`,
    ),
  source_cloudformation: "Install service read CloudFormation",
  source_cloudformation_attempted: "Install service attempted to read CloudFormation",
  source_evidence: "Console checked deployment evidence",
  source_status: "Console checked Defend deployment status",
});

/** What approving a Defend step requires, shown once on /defend with links to each setting. */
export const DEFEND_APPROVAL_WORDS = Object.freeze({
  title: "To approve a Defend step you need",
  passkey_unknown: "Check the passkey requirement in Settings",
  plan: (key: string) => `${key} for immediate response plan steps`,
  manual: (key: string) => `${key} for standard steps started by hand.`,
  critical: (key: string) => `${key} for critical steps.`,
  passkey_link: "Passkey and approval settings",
  email: "For the most dangerous steps, a confirmation by email: four words sent to your confirmation address",
  email_link: "Alert addresses",
  approvers: (count: number, seconds: number): string => {
    if (count === 0) return "No approver has a qualifying passkey. Check passkey settings before approving this step.";
    if (count >= 2) return "2 approvers required. The step can run once both sign, without a solo countdown.";
    const wait = seconds % 60 === 0 ? `${seconds / 60}-minute` : `${seconds}-second`;
    return `1 approver, then a ${wait} countdown.`;
  },
});

/** Numbered Defend activation path from licensed to protecting on /defend. */
export const DEFEND_ACTIVATION_WORDS = Object.freeze({
  state_heading: "Defend state",
  steps_heading: "How to turn on Defend",
  command: "warden defend on",
  copy: "Copy",
  step1_title: "Verify license",
  step1_body: "Confirm your Defend license is active in Settings › License (console, 1 minute, read-only).",
  step2_title: "Deploy Defend stack",
  step2_body:
    "On the computer that ran setup, with your AWS administrator identity (about 10–15 minutes), run the command below to deploy the Defend CloudFormation stacks and confirm your signed choices.",
  step3_title: "Sign first standing order or plan",
  step3_body:
    "Choose a standing order or case response plan, review it and sign with your passkey. Follow the confirmation instructions shown for that decision.",
  settings_link: "Open Settings › License",
});
