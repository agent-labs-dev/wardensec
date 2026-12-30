import { CONFIRM_COMMAND, EMAIL_CONFIRMATION_WORDS } from "../checks/words.js";
import { ACCOUNT_STATUS_WORDS } from "../console/words/status.js";

// The mail words: every sentence a notice mail says, so the wording is read and changed in this file alone. A function
// takes facts already formatted by its caller; none reads state, and none puts an address, a name from the estate or
// attacker-controlled text into a sentence.

export const OPEN_CASES = "Read them on the Cases page of your console.";
export const OPEN_VULNERABILITIES = "Open your console yourself and read the Vulnerabilities page.";

export const CASE_WORDS = Object.freeze({
  openCase: (ref: string) => `Read case ${ref} on the Cases page of your console.`,
  casePage: (path: string) => `Case page: ${path}`,
  blindedSince: (since: string, sources: string) =>
    `${ACCOUNT_STATUS_WORDS.blinded} since ${since}: ${sources} went dark.`,
  blindedConsequence: "The case stays Blinded until a check verifies coverage for its actors.",
  blindedCase: (ref: string) => `In Cases, look for ${ref} with the Blinded label.`,
  holds: (held: string) => `What the attacker holds: ${held}.`,
  linked: (count: string, one: boolean) =>
    `${count} more ${one ? "actor is" : "actors are"} linked by behavior only and ${one ? "is" : "are"} not in the response.`,
  reachUnknown: "What the attacker can reach: not checked yet.",
  reach: (jewels: string) => `What the attacker can reach: ${jewels}.`,
  blindedSubject: (ref: string, sources: string) =>
    `${ACCOUNT_STATUS_WORDS.blinded}: case ${ref}, ${sources} went dark`,
  attackSubject: (ref: string) => `${ACCOUNT_STATUS_WORDS.under_attack}: case ${ref}`,
  heldBackSubject: "Warden: case alert, details held back",
  heldBack: (kind: "blinded" | "under_attack") =>
    `A case is ${ACCOUNT_STATUS_WORDS[kind]}. Warden's safety check held back the details.`,
  noticeId: (reference: string) => `Notice ID: ${reference}`,
  overflowSubject: (cases: string) =>
    `${cases} ${ACCOUNT_STATUS_WORDS.under_attack.toLowerCase()} or ${ACCOUNT_STATUS_WORDS.blinded.toLowerCase()}`,
  overflow: (cases: string) =>
    `${cases} became ${ACCOUNT_STATUS_WORDS.under_attack} or ${ACCOUNT_STATUS_WORDS.blinded} in this run.`,
});

export const DEFEND_WORDS = Object.freeze({
  holdAccount: (account: string) => `${account}: held by re-assertion (an undo pages and is put back)`,
  holdOrganisation: (account: string, hold: string, hub: string, sts: string) =>
    `${account}: held by organization policies ${hold}, ${hub}, ${sts}`,
  head: (seq: number) =>
    `An approver signed record #${seq}: authorize Defend deployment. Any approver may cancel during the 1-hour wait before deployment is authorized.`,
  listed: "The requested Defend settings follow.",
  foot: "If you did not expect this, open your console yourself, read the signed records page and cancel the record while it waits. Defend never acts on emergency access identities.",
  short: (accounts: string, clusters: string, identities: string) =>
    `It names ${accounts}, ${clusters} and ${identities}. The mail gate would not carry their names in this mail: read them on the console's Ledger page.`,
  subject: "Warden: Defend deployment approval is waiting",
});

export const WITHHELD_WORDS = Object.freeze({
  run: (run: string, code: string) =>
    `Run ${run} finished; the report was held back by Warden's safety check: ${code}.`,
  slackSubject: (kind: string) => `Warden: a ${kind} message was held back by its safety check`,
  slackBody: (kind: string, code: string) => `A ${kind} message was held back by Warden's safety check: ${code}.`,
  slackRead: "Open your console yourself to read it.",
});

export const ALERT_ADDITION_WORDS = Object.freeze({
  subject: "Warden: alert destination added",
  message: "An approver signed an addition to Warden's alert routes. Review the signed change in Settings › Alerts.",
});

export const ALARM_SUMMARY_MAIL = Object.freeze({
  subject: "Warden: current alarms after Notice confirmation",
  before: "Earlier changes may have been missed while email confirmation was pending.",
  after: "Run warden status to find the console and review current alarms.",
});

export const ALERT_TEST_MAIL = Object.freeze({
  subject: "Warden alert test",
  message: "TEST RUN: this is a test notice from Warden",
});

export const SEND_TEST_WORDS = Object.freeze({
  subject: "TEST RUN: Warden alert test",
  lines: Object.freeze([
    "TEST RUN. Nothing happened: this mail checks that Warden's alerts reach you.",
    "If it reached the wrong person, change the address under Alerts in Settings.",
  ] as const),
});

export const DIGEST_WORDS = Object.freeze({
  suspected: "Open the Suspected section in Cases.",
  counts_only: "Open the console to review these counts.",
  findings_counts: "This email gives counts. Open Findings for resource names and evidence.",
  outside: (critical: string, high: string) => `Findings outside cases: ${critical} critical, ${high} high.`,
  reach: (n: string) => `Suspected cases that can reach a protected resource: ${n}.`,
  plans: (n: string) => `Response plans waiting for a passkey: ${n}.`,
  tasks: (n: string) => `Approver tasks open: ${n}.`,
  holds: (n: string) => `Holds that end within 12 hours: ${n}.`,
  findings: "Read them on the Findings page of your console.",
  id: (finished: string, scan: string) => `Digest ID: ${finished}, ${scan}. A repeat has the same ID.`,
  casesAndFindings: "Open the Suspected section in Cases and check Findings.",
});

export const EMAIL_WORDS = Object.freeze({
  counts: (c: { new: number; changed: number; resolved: number; open_critical: number; open_high: number }) =>
    `new ${c.new} · changed ${c.changed} · resolved ${c.resolved} · open critical ${c.open_critical} · open high ${c.open_high}`,
  findingDetails: "This email gives finding counts. Open Findings in your console for resource names and evidence.",
});

export const NIGHT_WORDS = Object.freeze({
  none: (ref: string) => `Night watch recorded no firings last night under order ${ref}.`,
  some: (count: string, plural: boolean, ref: string) =>
    `Night watch recorded ${count} firing${plural ? "s" : ""} last night under order ${ref}.`,
  live: "To undo it, open the action on the Defend page and choose Undo now.",
  undoAll: (acts: string, minutes: number) =>
    `Undo all from last night: open Undo all on the Defend page. It drafts one undo for each of the ${acts} acts still in force, as a critical act; with one approver it waits ${minutes} minutes before it runs.`,
  subject: (ref: string) => `Warden night watch: the morning report for order ${ref}`,
});

export const READBACK_WORDS = Object.freeze({
  stopLane: "    To stop a lane, open Settings → Agents, choose Off and sign the change.",
  intro: "Warden was set up. This mail lists every choice made at setup that differs from Warden's defaults.",
  undoHint: "If you did not make one of these choices, undo it in Settings and tell the other approvers.",
  everything: "  Everything: every account, region and cluster Warden can reach.",
  undoScope: "    To undo: Settings > Watching, choose All. Nothing outside this was ever enrolled.",
  defendOff: "Defend was not requested at setup.",
  defendChosen: "Defend was requested at setup. Your administrator can review the choice with warden defend on.",
  value: (key: string, value: string, fallback: string) => `  ${key} is ${value} (Warden's default is ${fallback}).`,
});

export const VULN_WORDS = Object.freeze({
  surge: (matches: string) => `A burst of new vulnerability findings is held back: ${matches}.`,
  surgeShown: "They show on the Vulnerabilities page in their bands and notify nobody until an approver releases them.",
  fixNow: "Open your console yourself and read the Vulnerabilities page, Fix now.",
  shadow: (rule: string, units: string) =>
    `Vulnerabilities in shadow: ${rule} is not posting yet; ${units} on the page only.`,
  held: (units: string) => `${units} held back by a surge and shown on the page.`,
  overflow: (units: string, cap: string) => `${units} past the ${cap} mailed one by one.`,
});

// Whether alerts reach a person (alert-delivery.ts), as Settings › Alerts, Install, Now and Cases say it.
export { CONFIRM_COMMAND } from "../checks/words.js";

export const PAGER_TEST_RUNBOOK = "/settings#s-email-tests";

export const ALERT_DELIVERY_WORDS = Object.freeze({
  status: Object.freeze({
    test_needed: "Pager test needed",
    receipt_not_verified: "Receipt not verified",
    awaiting_defend: "Not set up yet",
    pending: "Confirmation pending",
    none: "No paging subscription",
    no_email: "No Pager email subscription",
    protection_unverified: "Unsubscribe protection not verified",
    unconfirmed: "Pager subscription problem",
    cannot_page: "Cannot page",
    unread: "Pager subscriptions not read",
  }),
  sentence: Object.freeze({
    test_needed: "Test the silence alarm’s Pager route after setup and after each change.",
    receipt_not_verified: "AWS accepted the test. Warden cannot verify that it reached an inbox.",
    awaiting_defend: "Pager had no confirmed or pending subscription.",
    pending: "At least one Pager subscription is awaiting confirmation.",
    none: "Pager had no confirmed or pending subscription.",
    no_email: "Pager topic: no email subscriptions were found.",
    protection_unverified: "Pager email is confirmed. Unsubscribe protection is not verified.",
    unconfirmed: "The scan reported a subscription problem for the Pager topic.",
    cannot_page: "The alarm for Warden going silent has no working Pager route.",
    unread: "Warden could not verify the Pager route.",
  }),
  todo: Object.freeze({
    test_needed: "Send a Pager test from Settings › Alerts, then check the intended inbox.",
    receipt_not_verified: "Ask each intended recipient to check their inbox.",
    awaiting_defend: `Defend was chosen at setup. Its verifier and containment step (A17) can request a pager subscription. Run it next with \`warden defend on\`. If you receive a pager confirmation mail from AWS, confirm it with ${CONFIRM_COMMAND}.`,
    pending: `Copy the link from the AWS Notifications mail without opening it, paste it into ${CONFIRM_COMMAND} with your own AWS session, then press Check.`,
    none: `Add a Pager subscription, then confirm any AWS email with ${CONFIRM_COMMAND}.`,
    no_email: "If you intend to page by email, add a Pager email subscription in Settings › Alerts.",
    protection_unverified: `Confirm new Pager email subscriptions with ${CONFIRM_COMMAND} to request unsubscribe protection.`,
    unconfirmed: "Review the Pager subscriptions in AWS.",
    cannot_page:
      "Re-apply the hub stack from this release's template. Install › Needs a person names which part is missing.",
    unread: "The next full scan reads it. To read email subscriptions now, press Check in Settings › Alerts.",
  }),
  // The same steps as Settings › Alerts itself says them: the control is further down that page.
  todo_here: Object.freeze({
    test_needed: "Send a Pager test below, then check the intended inbox.",
    no_email: "If you intend to page by email, add a Pager email subscription below.",
    unread: "The next full scan reads it. To read email subscriptions now, press Check below.",
  }),
  confirmed: (active: number) => `Confirmed (${active} active)`,
  subscribed: "Confirmed",
  // Beside a route that cannot page, the subscription state is said too, never hidden behind it.
  subscriptions_beside: (status: string) => `Pager subscriptions: ${status}.`,
  no_scan: "No scan reading is available.",
  scan_at: "Pager reading from the last full scan",
  change_at: "Change check reading",
  check_at: "This check's reading",
  recovery: EMAIL_CONFIRMATION_WORDS.recovery,
  operations_open: "Warden operations notices opened",
  operations_closed: "OK: Warden operations notices closed",
  operations_next: "Check Health in your console. The warden status command shows its address.",
  pager_loss_subject: "Warden: Pager subscription lost",
  pager_loss: (count: number) =>
    `Pager lost ${count} previously confirmed ${count === 1 ? "subscription" : "subscriptions"}. Open Settings to check alert delivery.`,
  check_scope: "This check covers email subscriptions.",
  topic: (
    name: "Pager" | "Notice",
    read: { state: "read" | "empty" | "unread"; confirmed: number; authenticated: number; pending: number },
  ) => {
    if (read.state === "unread") return `${name} topic: email subscriptions could not be read.`;
    if (read.state === "empty") return `${name} topic: no email subscriptions were found.`;
    const authenticated =
      read.authenticated === 0
        ? ""
        : ` Of those confirmed, ${read.authenticated} ${read.authenticated === 1 ? "was" : "were"} confirmed with an authenticated request.`;
    const protection = read.confirmed > 0 ? " Unsubscribe protection is not verified." : "";
    return `${name} topic: ${read.confirmed} confirmed email ${read.confirmed === 1 ? "subscription" : "subscriptions"}, ${read.pending} awaiting confirmation.${authenticated}${protection}`;
  },
});
