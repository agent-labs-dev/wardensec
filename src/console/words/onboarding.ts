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
  gate_reader_unavailable: failureCopy`Defend needs verified facts from the install service reader. You can sign for Watch.`,
  title: "Set up Warden",
  setup_name: "Your name",
  setup_watch: "Watch runs without a license. Add a Defend license later in Settings › License.",
  setup_defend: "Turn on Defend",
  setup_defend_help: "Needs a Defend license and one check from your terminal.",
  defend_kinds: "What Defend may do",
  cluster_example: "One EKS cluster ARN per line, for example arn:aws:eks:us-east-1:123456789012:cluster/team",
  setup_words: `Paste all 27 words from setup. Used an earlier version? Paste the 13 ${PLAIN.setup_words}.`,
  optional_title: "Optional: a second approver and what to watch",
  invite_name: "Second approver's name",
  invite_email: "Their email address",
  invite_line:
    "An invitation starts enrollment. The second approver must be confirmed and have an eligible passkey before they can approve removal.",
  items_hint: (what: string) => `${what}, one per line`,
  scope_line: "Here you can limit watching by account and Region.",
  scope_line_clusters:
    "Here you can limit watching by account, Region and cluster. The clusters listed are the ones Warden has found; pick from them.",
  setup_continue: "Continue to your first signature",
  removal_title: "What this signature changes about removing Warden",
  removal_change:
    "Until you sign, Warden can be removed at once from the setup machine, with no signature. After you sign, removal requires a signed decommission. It can proceed after 1 hour with one approver or at once with two signatures. The second approver must be confirmed and have an eligible passkey. An invitation alone does not shorten the wait.",
  removal_window:
    "After this signature the install service also closes its setup window, so setup steps that only run before the first signature can no longer run.",
  removal_close_pending:
    "That close is still pending: it runs after this signature, and Install shows it here if it is refused.",
  removal_close_unread: failureCopy`Warden could not read that close's state on this page, so it does not guess. The setup status read failed. Check Parameters.`,
  removal_fold: (close: string) =>
    `Removing Warden changes at this signature: unsigned and at once before it, signed with a 1-hour lock after it. ${close}`,
  removal_fold_pending: "The setup window's close is still pending.",
  removal_fold_unread: readFailures.close("incomplete"),
  removal_fold_refused: "Its close was refused; open this for what to do.",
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
  line_passkey: "Create your first passkey when you sign. After setup, add a spare from Passkeys.",
  line_invite: (n: string) => `Invite to enroll as an approver: ${n}`,
  line_no_invite: "Invited: nobody",
  line_owner: (a: string) => `Your address, fixed: ${a}`,
  line_defaults: "Everything else: the defaults",
  line_watch_only: "Defend was not requested.",
  line_defend_later: "Defend: turned on by one more passkey touch, then a 1-hour wait",
  line_defend_now: (classes: string, account: string) => `Defend requested for ${classes} in account ${account}`,
  line_license: "License: from setup",
  line_free: "License: none yet (Warden watches; changes need one, added in Settings › License)",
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
  passkey_again_hint:
    "If you change a choice, open the signer again. The earlier signer page still shows the original choices.",
  review_again_hint: "Your choices are kept. Enter the words again before signing.",
} as const);

export const REFUSAL_WORDS = Object.freeze({
  display_empty: "Give your name. Initials are enough; it is what Warden shows beside your approvals.",
  display_long: (max: number) => `Your name is too long. Use at most ${max} characters; initials are enough.`,
  display_hidden: "Your name has a character that cannot be shown (for example a zero-width one). Type it again.",
  invite_half: "A co-founder needs both a name and an email address. Fill in both, or clear both.",
  invite_email: "That email address does not look right. Check it, or clear the co-founder's name and address.",
  invite_long: "The co-founder's name or address is too long. Shorten it, or clear both.",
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
  defend_classes: "Defend needs at least one thing it may do. Tick one, or clear Turn on Defend.",
  words_bad: (why: string) =>
    `These are not your setup words (shown once at install). ${why} Type them as shown; capitals, extra spaces and commas between them do not matter.`,
  name_bad: "Give a name of 1 to 64 visible characters; initials are enough.",
  body_bad:
    "The console could not build a first signature that the signer can show from this install's facts. Try again; if it repeats, use the terminal path below.",
  words_install:
    "The setup words (shown once at install) you typed, with the address this install was set up for, do not match what the install recorded. Check that they are the latest set you saved. Nothing was signed and no passkey was made.",
  no_commitment:
    "This install has not yet recorded the setup words (shown once at install), so a first signature could not be kept. Finish the install's steps, then come back. Nothing was signed and no passkey was made.",
  owner_bad:
    "The address this install was set up for cannot be bound into a first signature from this page. Use the terminal path below. Nothing was signed.",
});

export function wordsWhy(why: string | undefined): string {
  if (why === undefined) return "";
  const nth = /^Word (\d+) is not one of the setup words\. Check its spelling\.$/.exec(why);
  if (nth !== null) return `Word ${nth[1]} is not one of the setup words (shown once at install). Check its spelling.`;
  return why;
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

/** The separate signer's check words must match the console's. */
export const BROWSER_POSTURE = "Compare these words with the signer before signing.";
/** Where a console that cannot take the first signature sends the founder: a form the launcher accepts. */
export const BENCH_LINE = "This console cannot take the first signature yet.";

/** What a signed-in person who is not the founder reads instead of the form. */
export const FOUNDER_ONLY = "Ask the person who installed Warden to make the first signature.";

/** The closed sentences a genesis draft is refused with; `bad_words` adds the reader's own reason. */
export const GENESIS_DRAFT_WORDS: Readonly<
  Record<"bad_words" | "bad_display" | "bad_owner" | "bad_body" | "too_large", string>
> = {
  bad_words: "These are not your setup words (shown once at install).",
  bad_display: "Give a name of 1 to 64 visible characters; initials are enough.",
  bad_owner: "The address this install was set up for cannot be bound into a first signature here. Nothing was signed.",
  bad_body:
    "The console could not build a first signature the signer can show from this install's facts. Nothing was signed.",
  too_large:
    "This install's settings are longer than the signer can open on one page, or than the console can take back after you sign. Nothing was drafted or signed.",
};

export const GENESIS_WORDS = Object.freeze({
  first: "Your first signature",
  unverified: (why: string) =>
    `The ledger did not verify (${why}), so nothing it says about your first signature can be read back.`,
  nothing_back: "There is nothing to read back: the ledger has no first record yet.",
  holds: "What your first signature holds, line for line:",
  carried: "Previous settings at the restart of approvals, check words",
  differs: "Where the policy differs from the defaults",
  nowhere: "Nowhere: every policy value is its default.",
  taken:
    "This install already has its first signature, or its ledger could not be verified, so nothing was drafted. Read it back to see which.",
  fingerprint_note:
    "Check words: a fingerprint of this record, not a secret. Compare them with the words your terminal printed.",
  fingerprint_inline: "fingerprint, not a secret",
  unfinished_title: "What your signature did not finish",
  nothing_open: "Nothing left open.",
  unfinished_defend:
    "Defend is not deployed: Warden watches and alerts only, and will not take action until Defend is turned on.",
  unfinished_defend_unread: failureCopy`The deployment read failed. Check whether Defend is active before relying on it.`,
  unfinished_defend_link: "Turn on Defend in Settings",
  unfinished_defend_check_link: "Check Defend in Settings",
  unfinished_bootstrap:
    "The first signature ended unsigned setup access. The install settings still show it as enabled. Check Parameters to apply the approved setting.",
  unfinished_bootstrap_unread: failureCopy`The install stack did not confirm the setup access setting. Check the install window in Parameters.`,
  unfinished_bootstrap_link: "Check install parameters",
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
  unfinished_regions_link: "Check regional forwarding on Install",
} as const);

/** The licence pill before the first signature (shown on every page). */
export const LICENSE_PILL_BEFORE = "License: takes effect at the first signature";
