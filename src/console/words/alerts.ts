import { lockRow } from "../../authority/kernel/classes.js";
import { ALERT_TEST_ROUTE_WORDS } from "../../authority/kernel/kinds/witness-test.js";
import { failureCopy } from "./failure-copy.js";
// The Alerts words (5.2 section 5): every sentence a channel form, its warrant line and Settings › Alerts show.

import { ALERT_DELIVERY_WORDS, CONFIRM_COMMAND } from "../../notify/words.js";
import type { ChannelChange, ChannelDraft, ChannelFormRefusal } from "../authority/channels.js";
import { AWS_MAILS } from "./defend-page.js";
import { dateWords } from "./when.js";

/** Why the console would not draft a Settings › Alerts form (console/authority/channels.ts). */
export const CHANNEL_FORM_WORDS: Readonly<Record<ChannelFormRefusal, string>> = Object.freeze({
  bad_form: "The form is not a change to where Warden sends alarms, notices or reports.",
  no_choice: "Choose one: replace the address or remove it.",
  remove_or_replace: "Do you want to remove the old address or replace it?",
  confirm_or_replace: "Do you want to make the old address the confirmation address, or replace it?",
  no_channels: "The signed record holds no places to send to yet, so there is nothing to change.",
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
    "That value is not one Warden can use: a Slack incoming-webhook address, an https address, or a key of 32 to 256 characters. Paste it again.",
  slack_workflow:
    "That is a Slack workflow address. Warden takes an incoming-webhook address, which starts with https://hooks.slack.com/services/. Create one in your Slack app's settings, under Incoming Webhooks.",
  full: "Warden sends to at most 32 places.",
  channels_no_alarm:
    "This list must keep one alarm address, or alerts could reach nobody. Add a new alarm address first.",
  channels_notice_missing: "Every approver needs a notice address. Add a new one for this approver first.",
  channels_unknown_keeper: "A notice address must belong to an approver.",
});

const GETS = { alarm: "alarms", report: "reports", notice: "notices" } as const;

/** What the console read about the addresses as they are now, for the sentence on the review page. */
export interface ChannelFacts {
  /** How many alarm addresses confirmed the mail from AWS; null when that was not read. */
  readonly confirmed: number | null;
  /** When each channel was added, by id. */
  readonly added?: ReadonlyMap<string, number>;
}

/**
 * What tells one hidden address from the others with its name: the day it was added, and its id only where that day
 * does not. Settings and the review page name it alike.
 */
export function addressMark(
  id: string,
  namesakes: readonly string[],
  added: ChannelFacts["added"],
): { readonly id: string; readonly day: string } {
  const dayOf = (channel: string) => {
    const at = added?.get(channel);
    return at === undefined ? "" : dateWords(at);
  };
  const day = dayOf(id);
  const alike = namesakes.length > 0 && (day === "" || namesakes.some((other) => dayOf(other) === day));
  return { id: alike ? id : "", day };
}

function namedAddress({ channel, namesakes, person }: ChannelChange, added: ChannelFacts["added"]): string {
  const kind = channel.kind === "email" ? "" : channel.format === "chat" ? "Slack " : "webhook ";
  const name = `the ${kind}${channel.role} address${channel.role === "notice" ? ` of ${person}` : ""}`;
  if (namesakes.length === 0) return name;
  const mark = addressMark(channel.channel_id, namesakes, added);
  if (mark.id === "") return `${name} added on ${mark.day}`;
  return `${name} ${mark.id}${mark.day === "" ? "" : ` (added on ${mark.day})`}`;
}

/** Who still gets what this address got, as far as the console can tell. */
function whoIsLeft({ channel, left }: ChannelChange, confirmed: number | null): string {
  const gets = GETS[channel.role];
  const n = left.email + left.webhook;
  const alarm = channel.role === "alarm";
  if (alarm && confirmed === 0 && left.webhook === 0)
    return "After this, alerts reach nobody: no alarm address is confirmed.";
  if (n === 0) return `After this, nobody gets ${gets}.`;
  const addresses = `${n} ${n === 1 ? "address" : "addresses"}`;
  return alarm && confirmed === null
    ? `${addresses} ${n === 1 ? "is" : "are"} left for alarms.`
    : `${addresses} still ${n === 1 ? "gets" : "get"} ${gets}.`;
}

/** What a change to one address does, in open text: the typed address as it is signed, and who is left. */
export function channelChangeWords(c: ChannelChange, { confirmed, added }: ChannelFacts): string {
  const { role, kind, format } = c.channel;
  const old = namedAddress(c, added);
  const mail = kind === "email" && role !== "report" ? [ALERTS_WORDS.confirm_first] : [];
  const only = role === "alarm" && kind === "email" && confirmed === 1 ? [ALERTS_WORDS.one_confirmed] : [];
  const said: Record<ChannelChange["op"], readonly string[]> = {
    add: [
      `Add ${kind === "email" ? c.address : `the staged ${format === "chat" ? "Slack" : "webhook"} address ${c.address}`}.`,
      `It gets ${role === "notice" ? `${c.person}'s notices` : GETS[role]}.`,
      ...(c.confirm ? [ALERTS_WORDS.four_words] : []),
      ...mail,
    ],
    replace: [`Replace ${old} with ${c.address}.`, ...mail, ...only],
    remove: [`Remove ${old}.`, ...(only.length > 0 ? only : [whoIsLeft(c, confirmed)])],
    confirm: [`Make ${old} the confirmation address.`, ALERTS_WORDS.four_words],
  };
  return said[c.op].join(" ");
}

/** The warrant line for a channel or stage draft, from what the kernel computed for it. */
export function channelWarrantWords(
  d: Pick<ChannelDraft, "cls" | "wait" | "mails_old_and_owner" | "egress" | "change">,
  facts: ChannelFacts = { confirmed: null },
): string {
  const wait = (s: number) => (s <= 0 ? "at once" : `${s / 3600} hour${s === 3600 ? "" : "s"}`);
  const both = (row: ReturnType<typeof lockRow>) =>
    `${wait(row.lock_s)} with two approvers, ${wait(row.solo_lock_s)} with one approver`;
  const change = d.change === null ? "" : `${channelChangeWords(d.change, facts)} `;
  const lead =
    d.cls === "loud"
      ? `${change}Takes effect once signed.`
      : d.cls === "access"
        ? `Stages a webhook value. Waits ${both(lockRow("access"))}. The value is never shown again.`
        : `${change}Waits ${both(lockRow("root.long"))}${d.mails_old_and_owner ? ", and mails the old address and the owner address" : ""}.`;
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
  from_setup: "Set at setup",
  setup_change: "Change it in Install › Parameters",
  held_by_fingerprint: "The address itself is hidden.",
  added_on: (day: string) => `Added on ${day}.`,
  masked_as: (address: string) => `AWS shows it as ${address}.`,
  confirmation: "Before Defend acts, enter the four words sent only to this approver’s confirmation address.",
  in_effect: "In effect",
  // An e-mail channel is signed in the ledger, and AWS still sends nothing to it until its subscription is confirmed.
  signed_email: "Signed address",
  change: "Change",
  question: (address: string) => `What do you want to do with ${address}?`,
  this_address: "this address",
  restage: "Replace it with another address",
  new_address: "New address",
  remove: "Remove it",
  make_confirmation: "Make it the confirmation address",
  not_saved: "Nothing was saved.",
  to_remove: "To remove it, clear the new address.",
  cannot_remove: (why: string) => `You cannot remove this address yet. ${why}`,
  only_confirmed: "This is the only alarm address that works. Warden keeps it until another one works too.",
  replace_steps: [
    "Add the new address.",
    "Open the mail from AWS there and confirm it.",
    "Come back here and remove this one.",
  ],
  add_first: "Add the new address",
  one_confirmed:
    "Only one alarm address is confirmed. If it is this one, alerts would reach nobody, so Warden will refuse this change.",
  see_which: "Press Check to see which one it is.",
  stage_first: "To replace it, stage the new address first.",
  confirm_first: "AWS sends it a mail first. Somebody must confirm that mail, or nothing arrives.",
  four_words: "Defend's four confirmation words go to it.",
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
  test_asked: "Asked · signed record",
  test_pending: "Publish acceptance unverified.",
  test_published: "Published · AWS accepted",
  test_receipt: "Sent to SNS — check your inbox to confirm delivery.",
  viewer: "Only an approver changes where Warden sends.",
  // The class of each change, named on its form before anything is drafted; the review page shows the kernel's own.
  class_add:
    "One signature adds a Pager email after Warden notifies the current Pager recipients. AWS alarms include the alarm name, state and account ID. Pager can also carry event details and Defend refusal reasons. Report and approver notice addresses wait 24 hours.",
  class_add_for: (channelWaitS: number) =>
    `One signature adds a Pager email after Warden notifies the current Pager recipients. AWS alarms include the alarm name, state and account ID. Pager can also carry event details and Defend refusal reasons. Report and approver notice addresses wait ${waitLabel(channelWaitS)}.`,
  class_change: "The change waits 24 hours. Warden mails the old address and the owner address meanwhile.",
  class_change_for: (channelWaitS: number) =>
    `The change waits ${waitLabel(channelWaitS)}. Warden mails the old address and the owner address meanwhile.`,
  class_stage: "Staging waits 1 hour, adds no channel, and the value is never shown again.",
  class_stage_for: (stageWaitS: number) =>
    stageWaitS <= 0
      ? "Staging takes effect at once after approval, adds no channel, and the value is never shown again."
      : `Staging waits ${waitLabel(stageWaitS)}, adds no channel, and the value is never shown again.`,
  class_channel:
    "Slack receives Under attack and Blinded alerts with either choice. A signed webhook set to Alarms receives those alerts and each run summary; set to Reports, it receives run summaries. After staging, adding the channel waits 24 hours and can allow outbound connections to its host.",
  class_channel_for: (channelWaitS: number) =>
    `Slack receives Under attack and Blinded alerts with either choice. A signed webhook set to Alarms receives those alerts and each run summary; set to Reports, it receives run summaries. After staging, adding the channel waits ${waitLabel(channelWaitS)} and can allow outbound connections to its host.`,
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
