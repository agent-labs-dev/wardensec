import { failureCopy } from "./failure-copy.js";
import { PLAIN } from "./plain.js";
import { readFailures } from "./read-failures.js";

/** The five screens, in order, with the anchor each is reached by. */
export const ONBOARDING_SCREENS = Object.freeze([
  { id: "you", title: "You" },
  { id: "watch", title: "What to watch" },
  { id: "agents", title: "Agents" },
  { id: "alerts", title: "Alerts" },
  { id: "defend", title: "Defend and license" },
] as const);
export type OnboardingScreen = (typeof ONBOARDING_SCREENS)[number]["id"];

export const ONBOARDING_WORDS = Object.freeze({
  gate_reader_unavailable: failureCopy`Warden could not read what Defend needs. The request failed. Try again, or finish setup with Watch now and turn on Defend later in Settings.`,
  title: "Make yourself the approver",
  step_one: "Step 1 of 2. Your passkey will approve every change to Warden.",
  setup_name: "Your name",
  setup_name_help: "Shown next to everything you approve.",
  setup_defend: "Turn on Defend",
  setup_defend_help: "Needs a Defend license and one check from your terminal.",
  defend_kinds: "What Defend may do",
  cluster_example: "One EKS cluster ARN per line, for example arn:aws:eks:us-east-1:123456789012:cluster/team",
  setup_words: "Setup words",
  /** The file's own name goes between the two halves, in the shape a person looks for on the disk. */
  setup_words_open: "Open the file",
  setup_words_open_any: "Open the file whose name starts with",
  setup_words_copy: "on the computer that ran setup. Copy line 2 and paste it here.",
  setup_words_count: (n: number, of: number) => `${n} of ${of} words`,
  setup_continue: "Next: create your passkey",
  lost_title: "I cannot find the setup words",
  lost_where: "Setup saves them in a hidden folder. This command shows the file.",
  lost_session: "Runs on your machine, the one that ran setup.",
  lost_else: "Not there? The last lines of setup show where the file is.",
  lost_gone_before: "Is the file gone, or did somebody else see the words? Run",
  lost_gone_after: "on that computer. Nothing is signed yet, so this works at once. Then install Warden once more.",
  removal_title: "What changes after I sign?",
  removal_line:
    "After you sign, removing Warden needs a signature: a 1 hour wait with one approver, or at once with two.",
  removal_judges: "Warden starts to judge what happens in your account. Every change to Warden needs your passkey.",
  removal_change:
    "Until you sign, the computer that ran setup can remove Warden at once. After you sign, removing Warden needs your signature and a wait of 1 hour. If a second approver signs too, there is no wait. An invitation alone does not count.",
  removal_close_unread: failureCopy`Setup access ends after you sign. The setup status read failed. Check Parameters on the Install page afterwards.`,
  options_link: "Invite a second approver or limit what Warden watches",
  options_back: "Leave this part out",
  invite_title: "Invite a second approver",
  invite_name: "Second approver's name",
  invite_email: "Second approver's e-mail address",
  invite_name_help: "Shown next to everything they approve.",
  invite_email_help: "They sign in with this address.",
  invite_line: "After you sign, this person can become an approver. They need their own passkey, and you confirm it.",
  scope_title: "Limit what Warden watches",
  items_hint: (what: string) => `${what}, one per line`,
  scope_line: "Leave this as it is, and Warden watches everything setup gave it access to.",
  // The form while setup's own terminal still waits for this step: no words to paste.
  paired_terminal: "Keep the terminal that ran setup open. It asks you to confirm your passkey.",
  paired_wait: "The setup terminal waits up to 15 minutes.",
  paired_change: "Change these choices",
  paired_words: "Use setup words",
  row_approver: "Approver",
  row_second: "Second approver",
  row_watch: "Watch",
  row_defend: "Defend",
  second_none: "None yet. You can invite one later.",
  watch_account: "This account",
  watch_accounts_all: "All accounts",
  watch_regions_all: "all Regions",
  defend_off: "Off. You can turn it on later in Settings.",
  defend_after: "Turn on Defend after you sign",
  // The same step once that terminal is gone. The first line names a reason only when it is known.
  offer_stopped: "The setup terminal stopped waiting.",
  offer_unread: failureCopy`Warden could not reach the setup terminal.`,
  choices_kept: "Your choices are kept.",
  choices_kept_not_defend: "Your choices are kept, except Defend. You can turn it on after you sign.",
  words_next: (of: number) => `Paste the ${of} setup words to continue.`,
  // Step 2
  passkey_title: "Create your passkey",
  passkey_lede: (host: string) =>
    `Step 2 of 2. The next page opens at ${host}. It must show these six words. If it shows others, close it.`,
  passkey_invite: (name: string, email: string) =>
    `You also invite ${name}, ${email}. After you sign, this person can become an approver.`,
  passkey_open: "Open the passkey page",
  passkey_back: "Back",
  signs_title: "What you will sign",
  // A second tab, or a second click
  done_title: "This step is already done.",
  done_text: "Nothing was signed twice.",
  done_next: "See what Warden found",
  finish_setup: "Finish setup",
  // Labels also used by validation and the earlier review.
  change: "Change",
  mode_all: "All of them",
  mode_only: "Only these",
  mode_except: "All except these",
  accounts: "Accounts",
  regions: "Regions",
  clusters: "Clusters",
  owner_unknown: "The address this install was set up with.",
  // Review
  review_title: "Review",
  review_lede: `Every choice, one line each. One signature sets all of this and names you the first approver.`,
  judged_from:
    "Warden judges what happens in your accounts from this signature on: activity it reads from before then is shown as history and opens no case, while its checks of how things are set up now still raise what they find.",
  review_after: "Right after this signature",
  review_back: "Change a choice",
  words: `Your ${PLAIN.setup_words}. Enter all 27 words, or all thirteen from an earlier install.`,
  sign: "Sign with your passkey",
  // Lines on Review
  review_agents_on: "yes",
  review_rules_only: "no, rules only",
  line_name: (n: string) => `First approver: ${n}`,
  line_invite: (n: string) => `Invited as second approver: ${n}`,
  line_no_invite: "Invited: nobody",
  line_owner: (a: string) => `Always sent to ${a}`,
  line_defaults: "Everything else: the defaults",
  line_watch_only: "Defend is off. Warden only watches.",
  line_defend_later: "Defend: turned on by one more passkey touch, then a 1-hour wait",
  line_defend_now: (classes: string, account: string) => `Defend requested for ${classes} in account ${account}`,
  line_license: "License: from setup",
  line_free: "License: none yet. You can add one in Settings › License.",
  // After the signature
  defend_touch_title: "Turn on Defend: one more touch",
  defend_touch_lede: "Sign to turn on Defend after a 1-hour wait.",
  defend_touch_skip: "Chose Watch only? Leave this; Settings › Defend turns it on any time.",
  defend_touch_note: "Turn on Defend, as chosen at setup.",
  defend_waiting: "Defend is waiting to turn on. Settings › Defend shows when.",
  defend_terminal:
    "Defend starts when your terminal check reads your signature back. Open Defend for the steps and command.",
  refused: (screen: string) => `A choice under ${screen} is not one Warden can carry. Check it and try again.`,
  refused_defend_licence:
    "Turning on Defend needs a Defend license from setup. Clear Turn on Defend to start with Watch.",
  review_error_title: "Not signed yet",
  review_again: "Change a choice",
  review_again_hint: "Your choices are kept. Enter the words again before signing.",
} as const);

export const REFUSAL_WORDS = Object.freeze({
  display_empty: "Type your name.",
  display_long: (max: number) => `Your name is too long. Use at most ${max} characters. Initials are enough.`,
  display_hidden: "Your name has a character that cannot be shown. Type it again.",
  invite_no_name: "The second approver has an e-mail address but no name. Add the name, or empty the field.",
  invite_no_email: "The second approver has a name but no e-mail address. Add the address, or empty the field.",
  invite_unsealed: failureCopy`Warden could not protect the second approver's address, so the invitation was not added. Empty both fields to sign now, then invite them in Settings under People.`,
  invite_email: "This e-mail address does not look right. Check it, or empty both fields.",
  invite_long: "The second approver's name or address is too long. Shorten it, or empty both fields.",
  scope_empty: (what: string) =>
    `${what}: "Only these" needs at least one line. List them, one per line, or choose "All of them".`,
  cluster_scope_at_setup:
    "This setup no longer accepts a list of clusters. Reload onboarding and review the current Watching choices. (cluster_scope_at_setup)",
  scope_bad: (what: string) =>
    `${what}: Warden could not use one of the lines. Check each one, one per line (account numbers are 12 digits, regions look like us-east-1).`,
  policy_bad: (head: string) => `${head}: Warden cannot carry that value. Check it and try again.`,
  anchor_bad: "Give the daily run a time like 06:00 (UTC).",
  budget_bad: "Give the daily agent budget in US dollars, like 15 or 7.50, at most 999999.99.",
  timezone_bad: "Warden does not know that time zone. Use a name like Europe/Paris, or Etc/UTC.",
  licence_format:
    "The license does not look like a Warden license: it is one long line of letters, digits, dots, dashes and underscores. Paste it again, or clear the box to start without a license: Warden watches, and changes need one (Settings › License).",
  licence_invalid: (why: string) => `The setup license was refused: ${why}.`,
  licence_account: "The setup license is for a different AWS account.",
  defend_classes: "Defend needs at least one thing it may do. Select one, or clear Turn on Defend.",
  words_none: "Paste the setup words.",
  words_count: (n: number, of: number) =>
    `You pasted ${n} ${n === 1 ? "word" : "words"}. The file has ${of}. Copy the whole of line 2.`,
  words_order: "One of the words is wrong or out of order. Copy the whole of line 2 again.",
  words_install: (file: string) => `These words belong to another install. Use the file ${file}. Nothing was signed.`,
  setup_running: "Setup is still running. Come back when it says that it is finished. Nothing was signed.",
  signed_out: "You were signed out. Sign in again and paste the words once more.",
  name_bad: "Type a name of 1 to 64 characters. Initials are enough.",
  body_bad: "Warden could not prepare this step. Try again. Nothing was signed.",
  owner_bad: "Warden cannot use the e-mail address that setup was given. Nothing was signed.",
});

/** Why the pasted words were refused, said to the person who pasted them. `why` is the reader's own reason. */
export function wordsWhy(why: string | undefined, pasted: number, of: number): string {
  if (pasted === 0) return REFUSAL_WORDS.words_none;
  if (pasted !== of) return REFUSAL_WORDS.words_count(pasted, of);
  return (
    /^Word \d+ is not one of the setup words\. Check its spelling\.$/.exec(why ?? "")?.[0] ?? REFUSAL_WORDS.words_order
  );
}

export const LICENCE_WHY: Readonly<Record<string, string>> = Object.freeze({
  expired: "it has expired",
  not_yet_valid: "it does not start yet",
  wrong_hub_account: "it is for a different account",
  unknown_key: "this release does not trust the key that signed it",
  key_retired: "the key that signed it is retired",
  bad_signature: "its signature does not check out",
  malformed: "it is not a complete license",
  bad_payload: "its contents cannot be read",
  bad_prefix: "it is not a Warden license",
  unsupported_version: "it is a license format this release does not read",
  bad_signature_format: "its signature is damaged",
  invalid_fields: "its fields are not valid",
  too_large: "it is too large to be a license",
});

export const WEEKDAY_WORDS: Readonly<Record<string, string>> = Object.freeze({
  mon: "Monday",
  tue: "Tuesday",
  wed: "Wednesday",
  thu: "Thursday",
  fri: "Friday",
  sat: "Saturday",
  sun: "Sunday",
});

/** Where a console that cannot take the first signature sends the founder: a form the launcher accepts. */
export const BENCH_LINE = "This console cannot take the first signature yet.";

/** What a drafted first signature is refused with when the install's own settings are the reason. */
export const GENESIS_DRAFT_WORDS = Object.freeze({
  too_large: "This install's settings are too long for the passkey page. Nothing was signed.",
});

export const GENESIS_WORDS = Object.freeze({
  first: "Your first signature",
  done_title: "Warden is set up.",
  signed_by: (name: string) => `Signed by ${name}.`,
  scan_running: "The first scan is running.",
  go_home: "Go to Home",
  record: (lines: number) => `The full record, ${lines} lines`,
  read_back: "Read back from the first signature",
  unverified: (why: string) =>
    `The signed record did not verify (${why}), so nothing it says about your first signature can be read back.`,
  nothing_back: "There is nothing to read back: nothing is signed yet.",
  holds: "What your first signature holds, line for line:",
  carried: "Previous settings at the restart of approvals, check words",
  differs: "Where the policy differs from the defaults",
  nowhere: "Nowhere: every policy value is its default.",
  taken: "Warden could not verify its signed record, so this step is closed. Nothing was signed.",
  fingerprint_note:
    "Compare them with the words your terminal printed. They are a fingerprint of this record, not a secret.",
  fingerprint_inline: "fingerprint, not a secret",
  unfinished_title: "Still to do",
  unfinished_defend: "Defend is not running yet. Until it is, Warden alerts but cannot act.",
  defend_off: "Defend is off. Warden alerts but cannot act.",
  defend_off_link: "Turn on Defend",
  unfinished_defend_unread: failureCopy`The deployment read failed. Check whether Defend is active before relying on it.`,
  unfinished_defend_link: "Review Defend",
  unfinished_bootstrap:
    "The first signature ended unsigned setup access. The install settings still show it as enabled.",
  unfinished_bootstrap_unread: failureCopy`The install stack did not confirm the setup access setting. Check the install window in Parameters.`,
  unfinished_bootstrap_link: "Review setup access",
  unfinished_regions: (missing: number, total: number) =>
    `${missing} of ${total} Regions have no event forwarding, so live-event rules cannot see activity there.`,
  unfinished_regions_submitted: (submitted: number, total: number) =>
    `${submitted} of ${total} Regions are still waiting for event forwarding to finish deploying.`,
  unfinished_regions_partial_unread: (unread: number, total: number) =>
    readFailures.partialRegions("incomplete", unread, total),
  unfinished_regions_unread: readFailures.regionsUnread("incomplete"),
  unfinished_regions_unverified:
    "No regional event-forwarding coverage records have been written yet: live-event coverage across watched Regions is unverified.",
  unfinished_regions_declared_unknown:
    "The declared list of watched Regions could not be verified: live-event coverage across all Regions is unverified.",
  unfinished_regions_link: "Review Regions",
} as const);

/** The licence pill before the first signature (shown on every page). */
export const LICENSE_PILL_BEFORE = "License: takes effect at the first signature";
