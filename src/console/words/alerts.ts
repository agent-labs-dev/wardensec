import { lockRow } from "../../authority/kernel/classes.js";
import { ALERT_TEST_ROUTE_WORDS } from "../../authority/kernel/kinds/witness-test.js";
import { failureCopy } from "./failure-copy.js";
// The Alerts words (5.2 section 5): every sentence a channel form, its warrant line and Settings › Alerts show.

import { ALERT_DELIVERY_WORDS, CONFIRM_COMMAND } from "../../notify/words.js";
import type { ChannelDraft, ChannelFormRefusal } from "../authority/channels.js";
import { AWS_MAILS } from "./defend-page.js";

/** Why the console would not draft a Settings › Alerts form (console/authority/channels.ts). */
export const CHANNEL_FORM_WORDS: Readonly<Record<ChannelFormRefusal, string>> = Object.freeze({
  bad_form: "The form is not a change to where Warden sends alarms, notices or reports.",
  no_channels: "The ledger holds no places to send to yet, so there is nothing to change.",
  bad_address: "That is not one plain email address.",
  bad_role:
    "Choose what this place receives: alarms, reports, or an approver's notices. A webhook never takes notices.",
  bad_keeper: "A notice address belongs to one approver: choose whose.",
  not_staged: "Stage the address first, and wait until the stage is in effect.",
  no_signing_key: "A signed webhook needs a signing key staged and in effect first.",
  in_use: "That address is already in use.",
  unknown_channel: "That place is not one Warden sends to now.",
  owner_fixed:
    "The owner address is fixed here: only Install › Parameters changes it, by a root change that waits 24 hours and is mailed to the old address.",
  not_notice: "Only a notice address can be an approver's confirmation address.",
  bad_value:
    "That value is not one Warden can use: a Slack incoming-webhook address, an https address, or a key of 32 to 256 characters.",
  full: "Warden sends to at most 32 places.",
  channels_no_alarm: "At least one place must receive alarms.",
  channels_notice_missing: "Every approver needs a notice address.",
  channels_unknown_keeper: "A notice address must belong to an approver.",
});

/** The warrant line for a channel or stage draft, from what the kernel computed for it. */
export function channelWarrantWords(d: Pick<ChannelDraft, "cls" | "wait" | "mails_old_and_owner" | "egress">): string {
  const wait = (s: number) => (s <= 0 ? "at once" : `${s / 3600} hour${s === 3600 ? "" : "s"}`);
  const both = (row: ReturnType<typeof lockRow>) =>
    `${wait(row.lock_s)} with two approvers, ${wait(row.solo_lock_s)} with one approver`;
  const lead =
    d.cls === "loud"
      ? "Makes Warden louder by adding a Pager email."
      : d.cls === "access"
        ? `Stages a webhook value. Waits ${both(lockRow("access"))}. The value is never shown again.`
        : `Changes where alarms, notices or reports go. Waits ${both(lockRow("root.long"))}${d.mails_old_and_owner ? ", and mails the old address and the owner address" : ""}.`;
  if (d.egress === null || !d.egress.missing) return lead;
  return `${lead} Warden may not reach ${d.egress.host} yet. The egress proxy allows the host when the channel takes effect and the install service verifies the staged address. Removing or replacing the channel waits ${both(lockRow("root.long"))}.`;
}

/** When the console cannot seal what was typed to the drafted body, it drafts nothing. */
export const CHANNEL_NO_SEAL =
  "This console cannot tie the address to the decision, so nothing was drafted. The people key is not set.";

/** The decide route's answer to an opening that does not prove the body it came back with. */
export const CHANNEL_SEAL_REFUSED =
  "The address that came back with this signature does not match the decision. Nothing was written: draft it again.";

function waitLabel(seconds: number): string {
  if (seconds <= 0) return "at once";
  if (seconds === 3600) return "1 hour";
  if (seconds % 3600 === 0) return `${seconds / 3600} hours`;
  const minutes = Math.max(1, Math.round(seconds / 60));
  return `${minutes} ${minutes === 1 ? "minute" : "minutes"}`;
}

function waitAdjective(seconds: number): string {
  if (seconds <= 0) return "immediate";
  if (seconds === 3600) return "1-hour";
  if (seconds % 3600 === 0) return `${seconds / 3600}-hour`;
  const minutes = Math.max(1, Math.round(seconds / 60));
  return `${minutes}-minute`;
}

/** Settings › Alerts (and 5.2 section 5). */
export const ALERTS_WORDS = Object.freeze({
  partial_history: "These are minimum counts.",
  global_gap: failureCopy`The check for global watchers in us-east-1 failed. Reload Alerts after the next check.`,
  truncated: "The history reached its storage limit. Check SNS delivery records for earlier messages.",
  publication: "These counts record publication. Check the recipient’s inbox to confirm delivery.",
  missed: "recipient was pending and missed this change.",
  publish_unread: failureCopy`Publication records are unavailable. The read returned no usable history. Reload Alerts or check SNS delivery records.`,
  accepted_today: "Recorded case notices accepted today (UTC)",
  history: "Full topic history was not supplied. Check the SNS delivery records for other messages.",
  webhook_prereq_summary: (met: number) => `Prerequisites: ${met}/2 ready`,
  stage_pending: "Waiting for approval or the protected wait",
  stage_kind: {
    chat: "Slack address",
    json: "Webhook address",
    key: "Webhook signing key",
    address: "Channel address",
    unknown: "Channel change",
  },
  slack_prereq_title: "Before the Slack channel is signed:",
  slack_prereq_summary: (met: number, total: number) => `Slack prerequisites: ${met} of ${total} met`,
  prereq_met: "Done",
  prereq_unmet: "Not yet",
  prereq_stage_ready: "a staged address has finished its protected 1-hour wait.",
  prereq_stage_waiting: "the staged address is still in its protected 1-hour wait.",
  prereq_stage_none: "Stage a Slack address (waits 1 hour)",
  prereq_stage_ready_for: (stageWaitS: number) =>
    stageWaitS <= 0
      ? "a staged address has taken effect."
      : `a staged address has finished its protected ${waitAdjective(stageWaitS)} wait.`,
  prereq_stage_waiting_for: (stageWaitS: number) =>
    stageWaitS <= 0
      ? "the staged address is waiting for approval to take effect."
      : `the staged address is still in its protected ${waitAdjective(stageWaitS)} wait.`,
  prereq_stage_none_for: (stageWaitS: number) =>
    stageWaitS <= 0
      ? "Stage a Slack address (takes effect at once after approval)"
      : `Stage a Slack address (waits ${waitLabel(stageWaitS)})`,
  slack_earliest_one: (when: string) => `You can sign the channel change from ${when} if the address is approved now.`,
  slack_earliest_ready: "Sign Add the channel to begin the approval wait.",
  delivery_separate: "Delivery is checked separately under Settings › Alerts.",
  refused: (signed: string) => `The install service refused the recipient list signed on ${signed}.`,
  refusal_reported: (when: string) => `The install service reported this refusal in its check on ${when}.`,
  signed_alarms: "Signed alarm email recipients",
  none_signed: "None",
  after_refusal:
    "Sign a list that keeps a confirmed recipient. Removing a recipient needs the usual approval and wait (1 hour with two approvers, 24 hours with one). A new recipient must confirm before you remove the recipient it replaces.",
  email: "Email",
  confirmation_limits: "Confirmation alone cannot verify delivery or unsubscribe protection.",
  recipient_state: { confirmed: "Confirmed", pending: "Waiting for confirmation", gone: "Gone" },
  slack: "Slack",
  webhooks: "Signed webhooks",
  role_alarm: "Alarms",
  role_alarm_email: "Pager (alarms)",
  role_report: "Reports",
  role_notice: "Notices for",
  owner: "The owner address",
  owner_value: "Fixed here. Change it in Install › Parameters with root approval after 24 hours.",
  owner_value_for: (ownerWaitS: number) =>
    `Fixed here. Change it in Install › Parameters with root approval after ${waitLabel(ownerWaitS)}.`,
  held_by_fingerprint: "Signed fingerprint only. Address hidden.",
  confirmation: "Before Defend acts, enter the four words sent only to this approver’s confirmation address.",
  in_effect: "In effect",
  // An e-mail channel is signed in the ledger, and AWS still sends nothing to it until its subscription is confirmed.
  signed_email: "Signed address",
  change: "Change",
  remove: "Remove",
  make_confirmation: "Make it the confirmation address",
  restage: "Replace the address",
  why: "Why",
  review: "Review and sign",
  add_email: "Add an address",
  manage_email: "Manage email addresses",
  address: "Email address",
  receives: "It receives",
  whose: "Whose notices",
  confirm_box: "Make it their confirmation address",
  stage_slack: "Stage a Slack address",
  stage_webhook: "Stage a webhook address",
  stage_key: "Stage a signing key",
  slack_url: "Slack incoming-webhook address",
  webhook_url: "Webhook address (https)",
  signing_key: "Signing key (32 to 256 characters)",
  add_channel: "Add the channel",
  staged: "Staged address",
  staged_waiting: "Staged, waiting until",
  staged_ready: "Staged and in effect, not yet a channel",
  none_email: "No email address besides the owner's.",
  none_slack: "No Slack channel.",
  none_webhooks: "No signed webhook.",
  send_test: "Send test",
  send_test_needs_key: "Testing needs an active signing key.",
  send_test_note: "This test needs a signature and may start a scan.",
  email_test_title: "Test alert delivery",
  test_route: ALERT_TEST_ROUTE_WORDS,
  test_send: (route: string) => `Send ${route} test`,
  test_budget: "Sign to test one configured route without using a scan.",
  test_asked: "Asked · signed ledger",
  test_pending: "Publish acceptance unverified.",
  test_published: "Published · AWS accepted",
  test_receipt: "Receipt unverified. A confirmed subscription does not confirm receipt of this message.",
  viewer: "Only an approver changes where Warden sends.",
  // The class of each change, named on its form before anything is drafted; the review page shows the kernel's own.
  class_add:
    "One signature adds a Pager email after Warden notifies the current Pager recipients. AWS alarms include the alarm name, state and account ID. Pager can also carry event details and Defend refusal reasons. Report and approver notice addresses wait 24 hours.",
  class_add_for: (channelWaitS: number) =>
    `One signature adds a Pager email after Warden notifies the current Pager recipients. AWS alarms include the alarm name, state and account ID. Pager can also carry event details and Defend refusal reasons. Report and approver notice addresses wait ${waitLabel(channelWaitS)}.`,
  class_change:
    "Removing a channel, replacing its address or moving a confirmation address waits 24 hours and mails the old address and the owner address.",
  class_change_for: (channelWaitS: number) =>
    `Removing a channel, replacing its address or moving a confirmation address waits ${waitLabel(channelWaitS)} and mails the old address and the owner address.`,
  class_stage: "Staging waits 1 hour, adds no channel, and the value is never shown again.",
  class_stage_for: (stageWaitS: number) =>
    stageWaitS <= 0
      ? "Staging takes effect at once after approval, adds no channel, and the value is never shown again."
      : `Staging waits ${waitLabel(stageWaitS)}, adds no channel, and the value is never shown again.`,
  class_channel:
    "This webhook can receive detailed notices. After staging, adding the channel waits 24 hours and can allow outbound connections to its host.",
  class_channel_for: (channelWaitS: number) =>
    `This webhook can receive detailed notices. After staging, adding the channel waits ${waitLabel(channelWaitS)} and can allow outbound connections to its host.`,
  egress_slack:
    "Warden adds hooks.slack.com only once the channel takes effect and the install service verifies the staged address for the egress proxy.",
  // The guided step: a card, the steps in order, the AWS console, a Check that only reads.
  how_confirm: "How to confirm",
  confirm_cli: "Confirm by mail or command.",
  recipient_details: "Recipient details",
  recipient_line: (channel: string, status: string) => `${channel}: ${status}`,
  recipient_ok: "confirmed",
  recipient_missing: "not confirmed",
  recipient_unread: failureCopy`not read`,
  recipient_test: "Send a test",
  recipient_confirm: "Check or confirm",
  confirm_why:
    "AWS sends nothing to an address until a person confirms its subscription. Confirm each AWS Notifications mail like this:",
  confirm_find:
    'Find the mail from AWS Notifications with the subject "AWS Notification - Subscription Confirmation". No mail, or it expired after 3 days? Open the subscriptions in the AWS console, select the one marked Pending confirmation, and choose Request confirmation: AWS mails it again.',
  confirm_token:
    "For Pager and Notice mail, choosing Confirm subscription in the mail starts delivery at once, and Check sees it. For unsubscribe protection, and always for Defend's confirmation address, copy the whole link instead of opening it.",
  confirm_run: `Save the copied links in a file only you can read (chmod 600) and run the protected command above on the machine that ran setup, with an AWS session for this account, or pipe the links into it. It confirms with an authenticated request, so only an authenticated request can unsubscribe the address. This console never takes the link.`,
  confirm_command_session:
    "Runs on the setup machine with this account’s AWS session and sns:ConfirmSubscription permission.",
  confirm_command: `${CONFIRM_COMMAND} --url-file <file>`,
  confirm_handoff: "Copy these steps for whoever reads the alert mail",
  confirm_check: "Press Check to see subscription status. Then receive a test on each route.",
  recovery: ALERT_DELIVERY_WORDS.recovery,
  check: "Check",
  check_open: "Open the subscriptions in the AWS console",
  cannot_check: "This console cannot run checks.",
  // with Defend on, the install service subscribes the first approver to two more topics.
  defend_mails: `With Defend on: ${AWS_MAILS.replace(CONFIRM_COMMAND, "the protected command above")}`,
});
