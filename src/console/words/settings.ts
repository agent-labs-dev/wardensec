import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";

export { OUTSIDE_CONSOLE as HEALTH_ALERT_PRIVACY } from "../../obs/words.js";

import { STANDING_TARGET_WORDS } from "../../defend/words.js";
import { LEDGER_WORDS } from "./ledger.js";
import { STATUS_WORDS } from "./status.js";
// The Settings words: every sentence the generated policy form, the warrant line and the Settings page show.

import {
  SETTING_WORDS,
  settingDollarWords,
  settingDurationWords,
  settingEveryWords,
  settingFieldWords,
  settingListWords,
  settingNumberWords,
  settingPercentWords,
  settingPlainWords,
  settingValueText,
} from "../../authority/kernel/describe.js";
import type { PolicyClass } from "../../authority/kernel/policykeys.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { DEFEND_CHOSEN_WORDS } from "./defend-setup.js";
import { MANAGED_FORM_WORDS } from "./orders.js";

/** What one change does, by the class the kernel computes for it: the first sentence of the warrant line. */
// The data services the dataservices collector reads, by the names AWS sells them under.
export const SERVICE_NAMES: Readonly<Record<string, string>> = Object.freeze({
  elasticache: "ElastiCache",
  memorydb: "MemoryDB",
  opensearch: "OpenSearch Service",
  msk: "Amazon MSK",
  mq: "Amazon MQ",
});

export const EFFECT_WORDS: Readonly<Record<PolicyClass, string>> = Object.freeze({
  restraint: "Only takes power away.",
  loud: "Makes Warden louder.",
  quiet: "Makes Warden quieter.",
  access: "Lets Warden reach or spend more.",
  root: "Changes how Warden itself is controlled.",
});

export const WAIT_WORDS = Object.freeze({
  deployer_add: (count: number, wait: string) =>
    count === 1
      ? `Adding a deployer needs 1 passkey signature. It waits ${wait} so an approver can stop an unexpected exception.`
      : `Adding a deployer needs ${count} passkey signatures. It waits ${wait} after the approvals so an approver can stop an unexpected exception.`,
  deployer_census_drop: (until: string) =>
    `Adding a deployer is unavailable because an approver was removed. Wait until ${until} to retry.`,
  wider_scope: (wait: string) => `Waits ${wait} so an approver can stop access to unintended resources.`,
  before_review_prefix: "Before Review: ",
  wait_kind: Object.freeze({
    restraint: "taking power away",
    loud: "making Warden louder",
    quiet: "making Warden quieter",
    access: "letting Warden reach or spend more",
    root: "changing how Warden itself is controlled",
    "root.long": "changing how Warden itself is controlled",
    "assurance.long": "changing how Warden itself is controlled",
    "assurance.away_end": "ending away mode early",
  } as const),
  clause_at_once: (what: string, quorum = 1, keepers = quorum) =>
    `${what} takes effect ${quorum === 2 ? (keepers === 2 ? "after both approvers sign" : "after two approvers sign") : quorum > 2 ? `after ${quorum} approvers sign` : "once signed"}`,
  wait_unknown: "has an unconfirmed wait. Check the timing at Review",
  rule_off: (effect: string) => `Turn off… (${effect})`,
  rule_off_hint:
    "Review the change before signing. The rule stays on until all required approvals and any wait are complete.",
  rule_review: (effect: string) =>
    `A louder change takes effect once signed and counts against the limit of 100 rules. Turning it off later from its page under Rules ${effect}.`,
  pack_review: (count: number, reads: string, effect: string) =>
    `Adds ${count} ${count === 1 ? "rule" : "rules"} and reads ${reads}. Takes effect once signed. Undoing this change ${effect}.`,
  clause_capped: (what: string, wait: string) =>
    `${what} waits ${wait} because you have signed today's count of louder changes`,
  clause_waits: (what: string, wait: string) => `${what} waits ${wait}`,
  clause_approvals_waits: (what: string, quorum: number, wait: string) =>
    quorum === 2
      ? `${what} needs a second approval, then waits ${wait}`
      : `${what} needs ${quorum} approvals, then waits ${wait}`,
  clause_census_drop: (what: string, until: string) =>
    `${what} is unavailable because an approver was removed. Wait until ${until} to retry`,
  census_drop_refused: (until: string) =>
    `Changes of this kind are unavailable because an approver was removed. Wait until ${until} to retry.`,
  first_week: (until: string, wait: string) =>
    ` Until ${until}, the first week, quieting only findings of an earlier scan with no open critical findings waits ${wait}.`,
  solo_notice_for: (what: string, plural: boolean) =>
    ` With one approver, ${what} ${plural ? "count" : "counts"} from the notice sent to the owner.`,
  solo_notice_one: " With one approver, that wait counts from the notice sent to the owner.",
  away_hold_for: (what: string, plural: boolean, until: string, awayNow = true) =>
    awayNow
      ? ` While away mode is on, ${what} ${plural ? "do" : "does"} not take effect before ${until}.`
      : ` Away mode keeps ${what} from taking effect before ${until}.`,
  from_notice: "Counts from the notice sent to the owner.",
  held_away: (until: string) => `Away mode keeps it from taking effect before ${until}.`,
  past_cap_loud: (wait: string) => ` Past today's count of louder changes, one waits ${wait}.`,
  own_wait: " Review shows this change's own wait.",
  at_once: "Takes effect once signed.",
  on_approvals: (n: number) => `Takes effect once ${n} approvers have approved.`,
  waits: (duration: string) => `Waits ${duration}, then takes effect.`,
  approvals: (n: number) => `Approvals needed: ${n}.`,
  ends: (date: string) => `Ends on ${date} unless renewed.`,
  cost_up: (usd: string) => `Adds about ${usd} a month to what Warden costs.`,
  cost_down: (usd: string) => `Saves about ${usd} a month.`,
  aws_changes_nothing: "Changes in AWS: nothing.",
  aws_changes_stack: (params: string) => `Changes in AWS: updates ${params}.`,
  aws_changes_gate: "Changes in AWS: updates AWS stack parameters through the install service.",
  aws_changes_reader: (reader: string) => `Changes in AWS: nothing; read by ${reader}.`,
  undo_unknown: "Check the wait for reversing this change at Review.",
  undo_at_once: "Going back later takes effect once you sign.",
  undo_waits: (wait: string) => `Going back later waits ${wait}.`,
  undo_approvals_waits: (quorum: number, wait: string) =>
    quorum === 2
      ? `Going back later needs a second approval, then waits ${wait}.`
      : `Going back later needs ${quorum} approvals, then waits ${wait}.`,
  effect_louder_now: (action: string, undo: string, aws: string) =>
    `${action} makes Warden louder: in effect once you sign. ${undo} ${aws}`,
  effect_louder_wait: (action: string, wait: string, undo: string, aws: string) =>
    `${action} makes Warden louder: waits ${wait}. ${undo} ${aws}`,
  effect_quieter_wait: (action: string, wait: string, undo: string, aws: string) =>
    `${action} makes Warden quieter: waits ${wait}. ${undo} ${aws}`,
  effect_quieter_now: (action: string, undo: string, aws: string, timing: string) =>
    `${action} makes Warden quieter. ${timing}. ${undo} ${aws}`,
  effect_access_wait: (action: string, wait: string, undo: string, aws: string) =>
    `${action} widens what Warden can reach or spend: waits ${wait}. ${undo} ${aws}`,
  effect_root_wait: (action: string, wait: string, undo: string, aws: string) =>
    `${action} changes how Warden is controlled: waits ${wait}. ${undo} ${aws}`,
  effect_restraint_now: (action: string, undo: string, aws: string) =>
    `${action} only takes power away: in effect once you sign. ${undo} ${aws}`,
});

/** Plain-language AWS stack impact for derived policy rows. */
export const DERIVED_AWS_EFFECT: Readonly<Record<string, string>> = Object.freeze({
  "sensors.flowlogs": "the network flow-log sensor in Warden's main AWS stack",
  "scope.regions":
    "the allowed AWS egress Regions in Warden's main AWS stack (and in the stack that checks AWS's global services, when it is on)",
  "scope.accounts":
    "the member-account filter and account list in Warden's organization stack (and Defend's member stacks in those accounts while Defend is on)",
  "scope.clusters": "each watched member stack's cluster reader access list",
  "intel.advisories.fetch": "the advisory-feed fetch schedule in Warden's main AWS stack",
  "intel.advisories.sbom_export":
    "the SBOM export settings in Warden's main AWS stack (and the organization stack's SBOM export account when present)",
  "intel.advisories.sbom_admin_account":
    "the SBOM export account setting in Warden's main AWS stack (and the organization stack's SBOM export account when present)",
  "llm.enabled": "the AI model access settings in Warden's main AWS stack",
  "agents.models": "the AI model access settings in Warden's main AWS stack",
  "agents.allow_global_profile": "the AI model access settings in Warden's main AWS stack",
  "agents.model_target": "the AI model access settings in Warden's main AWS stack",
  "witness.channels":
    "the alert and notice topic subscriptions and webhook egress allowlist in Warden's main AWS stack",
});

/** The scan a change is judged by, as its review names it, and what that scan did not read. */
export const BASIS_SCAN_WORDS = Object.freeze({
  scan: (when: string) => `Based on the scan of ${when}.`,
  reads: (made: string, tried: string) => `It finished ${made} of ${tried} reads.`,
  missing: (n: number, count: string) =>
    n === 1
      ? "Findings from the missing read are not counted here."
      : `Findings from the ${count} missing reads are not counted here.`,
  limits: "It finished with limits, so it may have missed findings.",
});

/** A form that has to wait for a scan: when the next one starts, a button for one now, and the form as it was typed. */
export const SCAN_FIRST_WORDS = Object.freeze({
  title: "Not saved",
  next: (when: string) => `The next one starts at ${when}.`,
  next_counts: (when: string) => `It starts at ${when}.`,
  running: (since: string) => `One started at ${since} and is still running.`,
  start: "Start a scan now",
  new_tab: "Opens in a new tab.",
  kept: "Everything you typed is still in",
  form: "the form below",
  again: "Send it again when the scan has finished.",
  // The note on the request for that scan, which its own review shows before anyone signs it.
  why: (what: string) => `Needed before this change can be signed: ${what}`,
});

/** Why the console would not draft a setting change; one sentence per closed refusal word. */
export const EFFECT_REFUSAL_WORDS = Object.freeze({
  unknown_key: "That is not a setting Warden has.",
  no_reader: "Nothing in this release reads that setting, so it is not signed.",
  bad_form: "The form did not hold a value this setting can take.",
  bad_change: "The form did not hold a value this setting can take.",
  bad_op: "That setting cannot be changed that way.",
  bad_subject: "That name is not one this setting takes.",
  bad_value: "That value is outside what this setting allows.",
  too_many: "This setting already holds as many entries as it can.",
  no_change: "That is already the value, so there is nothing to sign.",
  fixed_key: "That part of this setting is fixed in this release.",
  never_quiet_rule: "That check is never quieted.",
  obs_cardinality: "That would add more metric series than Warden allows.",
  split_change: "That change both widens and narrows the setting. Make it as two changes.",
  floor_unmeetable: "No set of approvers could meet that yet: add an approver or a passkey first.",
  below_floor: "None of your live passkeys meets the minimum key type this install requires for this change.",
  credential_frozen: "None of your passkeys is live: each is frozen, revoked or distrusted.",
  no_live_key: "None of your passkeys is live: each is frozen, revoked or distrusted.",
  not_a_keeper: "You are not a confirmed approver of this install, so you cannot sign its decisions.",
  no_keepers: "This install has no approver who can sign.",
  unlicensed:
    "This install has no valid license: Warden keeps watching, and changes to this setting need a valid license.",
  pending_cap: "Five changes are already waiting. Let one take effect or cancel it.",
  census_drop_unavailable: failureCopy`An approver was removed. Wait 7 days after removal before retrying this change.`,
  row_out_of_bounds: "That value is outside what this setting allows.",
  refuter_same_maker: "The Second opinion must come from a different maker than the models that draft.",
  bad_model_target: "The model target does not match this installation, authority generation or lane.",
  stale_model_target: "The model choice changed. Review the current choice before signing again.",
  model_needs_profile:
    "Bedrock serves that model only through an inference profile. Choose its profile for your region, such as the us. or eu. one.",
  scope_self_excluded:
    "That would leave out the account, home Region or cluster Warden runs in, or cannot show that it does not.",
  scope_empty: "Choosing only some needs at least one entry.",
  scope_holds_live:
    "That would leave out an account or cluster where Defend is holding something, or cannot show that it is not.",
  cidr_too_wide: "That address range is wider than this setting allows for your own egress.",
  pack_unknown: "Warden does not hold that rule set, or it did not verify. Check for updates, then try again.",
  expires_required: "Changes that make Warden quieter need an end date.",
  expires_refused: "This change makes Warden louder, and louder changes do not end. Leave the end date empty.",
  expires_too_long: "That end date is further away than this setting allows.",
  bad_expires: "The end date must be a day after today.",
  basis_unavailable: failureCopy`Warden needs one finished full scan first.`,
  basis_unread: failureCopy`The results of the last full scan did not load. Try again in a minute, or start a new scan.`,
  measure_queued: "Warden first has to count the findings this would quiet. The next full scan does that.",
  measure_unavailable: failureCopy`Warden first has to count the findings this would quiet, and the request for that count failed. Try again in a minute.`,
  bad_ceiling: "The most it may quiet in one run is outside what the console allows for this change.",
  bad_note: "Say why in 1 to 200 characters.",
});
export type EffectRefusalWord = keyof typeof EFFECT_REFUSAL_WORDS;

/** A field of an object value, where its own name is a builder word. Any other field shows its name as words. */
/**
 * The words a policy form labels each object field with: the kernel's own (which the warrant uses too), then the
 * console's for the rest. A test holds every field a row's form draws to a word here.
 */
export const FIELD_WORDS: Readonly<Record<string, string>> = Object.freeze({
  arn: "role or user ARN",
  arn_pattern: "ARN pattern",
  asg_or_lt_tag: "Auto Scaling group or launch template tag",
  auth_flows: "sign-in flows allowed",
  body: "rule text",
  body_sha256: "rule text fingerprint",
  class: "asset class",
  content: "what is sent",
  dated: "price date",
  expires: "ends on",
  families: "metric families",
  formats: "formats",
  health_json: "health as JSON",
  id: "identifier",
  kind: "kind",
  match: "matches",
  max_count: "most machines allowed",
  max_gb_per_run: "most GB read in one run",
  min_severity: "lowest severity sent",
  on: "on",
  orders: "label by standing order",
  owner: "owner",
  preview_sha256: "preview fingerprint",
  reason: "reason",
  regions: "regions",
  reviewed: "last reviewed",
  revoked_at: "revoked at",
  rules: "label by rule",
  scope: "label by",
  self_signup: "self sign-up allowed",
  severity: "severity",
  status: "status",
  tag: "tag",
  tier_min: "lowest plan tier",
  unit: "unit",
  usd_micros: "price",
  version: "version",
  ...(SETTING_WORDS.tables.field ?? {}),
  serial: "rule set serial number",
  sha256: "rule set fingerprint",
});

export const FORM_WORDS = Object.freeze({
  region_missing: failureCopy`The installation returned no home Region. Open Install, check Placement and reload Settings.`,
  region_mismatch:
    "The console Region differs from the signed installation. Open Install and verify the home Region in Placement before choosing a model.",
  why: "Reason for this change",
  ends: "Ends on",
  ends_utc: "Ends on (UTC)",
  finding_exports:
    "Enter findings for content. For files, enter one format per line from ocsf, asff, csv and jsonl. Security Hub requires asff and the hub setting ExportSecurityHub. EventBridge requires ocsf and ExportEventBridge. Check the run delivery record for the result.",
  export_ends:
    "Enter a UTC end time for escaped text or when removing a target. Leave this blank for an ongoing export of identifiers.",
  ends_hint: "Needed only when the change makes Warden quieter. Enter a date and time in UTC.",
  ends_readback: (when: string) => `Ends ${when}: alerts resume then.`,
  metrics_families_hint: "Choose at least one metric family from metric families to turn the metrics page on.",
  ceiling: "Most it may quiet in one run",
  add: "Add",
  remove: "Remove",
  clear: "Clear",
  set_for: "For",
  unspecified: "Unspecified",
  value: "Value",
  yes: "Yes",
  no: "No",
  one_per_line: "One per line.",
  as_json: "Written as JSON.",
  review: "Review and sign",
  // A change form reads as the value now, then what it changes to.
  now: "Now:",
  change_to: "Change to",
  range: (min: number, max: number) => `From ${min} to ${max}.`,
  range_in: (min: string, max: string) => `From ${min} to ${max}.`,
  minutes: "minutes",
  minute: "minute",
  hours: "hours",
  hour: "hour",
  utc: "UTC",
  until_hint: "Leave it empty for none.",
  paused_until: "Paused until",
  away_until: "Away until",
  // An initialism keeps its capitals: "DNS providers", never "dNS providers".
  add_to: (name: string) =>
    `Add to ${/^[A-Z]{2}/.test(name) ? name : `${name.charAt(0).toLowerCase()}${name.slice(1)}`}`,
  model_off: "Off (rules only)",
  model_default: "The release's choice",
});

/** The scope pickers' words: all, or a ticked list, of the regions or clusters Warden has found. */
export const SCOPE_FORM_WORDS = Object.freeze({
  // What choosing one option alone would do, as the kernel judges that change signed now: its class and its wait.
  effect: {
    widens_now: "Widens what Warden watches: in effect once signed.",
    widens_approvals: (n: number) => `Widens what Warden watches: takes effect once ${n} approvers have approved.`,
    widens_wait: (wait: string) => `Widens what Warden watches: in effect ${wait} after the last approval.`,
    widens_waits: (wait: string) => `Widens what Warden watches: waits ${wait} after the last approval.`,
    widens_notice: (wait: string) =>
      `Widens what Warden watches: waits ${wait}. Counts from the notice sent to the owner.`,
    narrows_now: "Narrows what Warden watches: needs an end date, and takes effect once signed.",
    narrows_approvals: (n: number) =>
      `Narrows what Warden watches: needs an end date, and takes effect once ${n} approvers have approved.`,
    narrows: (wait: string) =>
      `Narrows what Warden watches: needs an end date, and waits ${wait} after the last approval.`,
    narrows_notice: (wait: string) =>
      `Narrows what Warden watches: needs an end date, and waits ${wait}. Counts from the notice sent to the owner.`,
    capped: "That wait is longer because you have signed today's count of changes that take effect sooner.",
    refused: "Warden would refuse that change as it stands.",
  },
  accounts: {
    which: "which accounts",
    modes: { all: "Every account", only: "Only the ticked accounts", except: "Every account except the ticked ones" },
    list: "Accounts Warden has found",
    fixed: "always watched: Warden runs here",
    none: "No account read yet.",
  },
  regions: {
    which: "which regions",
    modes: { all: "Every region", only: "Only the ticked regions", except: "Every region except the ticked ones" },
    list: "Regions Warden has found",
    fixed: "always watched: Warden's home region",
    none: "No region read yet.",
  },
  clusters: {
    which: "which clusters",
    modes: { all: "Every cluster", only: "Only the ticked clusters", except: "Every cluster except the ticked ones" },
    list: "Clusters Warden has found",
    fixed: "always watched: Warden runs here",
    none: "No cluster read yet.",
  },
});

export const SETTINGS_PAGE = Object.freeze({
  title: "Settings",
  lede: "Every setting Warden has. An approver signs each change with a passkey. Review shows the approvals and waiting period for each change. Settings you changed show in full. The rest show their default value.",
  back: "Back to Settings",
  no_setting: "There is no setting by that name in this release.",
  all_default: (n: number) => `${n} settings, all at their defaults`,
  degraded: readFailures.changes("incomplete"),
  no_ledger: readFailures.changes("incomplete"),
  viewer: "You can read these settings. An approver changes them.",
  change: "Change",
  own_page: "Open on its own page",
  close: "Close",
  details: "Details",
  renew: "Renew",
  cancel: "Cancel",
  key: "Setting name",
  record: "Ledger record",
  reader: "Read by",
  none: "None",
  empty_section: "Nothing to set here in this release.",
  drift:
    "Someone changed these install settings outside Warden, and the install service put them back to what approvers signed:",
  drift_when: "Reset",
  find_open_section: "Open section",
  find_count: (n: number, q: string) => `${n === 1 ? "1 match" : `${n} matches`} for "${q}"`,
});

export const SECTION_WORDS = Object.freeze({
  watching: { title: "Watching", lede: "What Warden reads, how often, and what it checks." },
  agents: { title: "Agents", lede: "The agents that read findings with you, and what they may spend." },
  defend: {
    title: "Defend",
    lede: "How Defend contains an active case once an approver signs its plan, and its limits.",
  },
  people: { title: "People", lede: "Who approves changes, and how strong their passkeys must be." },
  alerts: { title: "Alerts", lede: "Where Warden tells you what it found, and what it sends out." },
  exceptions: { title: "Exceptions", lede: "What you told Warden is expected, and how long each lasts." },
  licence: { title: "License", lede: "Your plan, what it turns on, and when it ends." },
});

export const PROVENANCE_WORDS = Object.freeze({
  default: "Default",
  default_long: "Warden's default",
  why_default: "Why this is the default",
  why_signed: "Reason this value was set",
  unavailable: readFailures.signer("incomplete"),
  open_record: "Read the signing record",
  signed: (who: string, day: string) => `Signed by ${who} on ${day}`,
});

/** The states beside a value. "In effect" and "Applied" are shown only when something proves them. */
export const STATE_WORDS = Object.freeze({
  in_effect: LEDGER_WORDS.first_status,
  waits_gate: "Signed; waiting for the install service",
  applying: "Signed, applying",
  applied: "Applied",
  could_not_apply: LEDGER_WORDS.parameter_refusal,
  waiting: (until: string) => `Waiting until ${until}`,
  approvals: (n: number) => (n === 1 ? "Needs one more approval" : `Needs ${n} more approvals`),
  expires: (day: string) => `Expires ${day}`,
});

/** The readers a row can wait on, in plain words. A reader with no words here is named as its id. */
export const READER_WORDS: Readonly<Record<string, string>> = Object.freeze({
  scan: "the scheduled run",
  kernel: "the approvals check",
  tick: "the 5-minute check",
  notifier: "the alert sender",
  digest: "the digest",
  agents: "the agent runtime",
  rules: "the rules step",
  investigation: "the evidence checks",
});

/**
 * Each setting's headline, in plain words. The kernel's data (kernel/data/setting-words.json), the same table the
 * signer names the setting from; tools/plain-words.test.ts holds every row of the table to having one.
 */
export const SETTING_HEADLINES: Readonly<Record<string, string>> = SETTING_WORDS.headlines;

const SCREEN_HEADLINE_OVERRIDES: Readonly<Record<string, string>> = Object.freeze({
  "rules.packs": "Extra rule sets",
  "rules.vendor_pack": "Vendor rule set",
  "detectors.packs": "Extra detector rule sets",
  "rules.status": "Rules held silent or switched on",
  "rules.shadow_days": "Days a new rule stays silent",
  "scan.paused": "Scheduled run end time",
});

/** Screen-level setting headline, unifying rule-set vocabulary without modifying kernel data. */
export function settingHeadline(key: string): string {
  return SCREEN_HEADLINE_OVERRIDES[key] ?? SETTING_HEADLINES[key] ?? key;
}

/**
 * A default's why in screen words: the release sentence (kernel/data/defaults.json) names the person who signs a
 * keeper, as signed records do; the screen says approver.
 */
export function screenWhy(sentence: string): string {
  return sentence
    .replace(/\bone-keeper\b/g, "one-approver")
    .replace(/\ba keeper\b/g, "an approver")
    .replace(/\bA keeper\b/g, "An approver")
    .replace(/\bone keeper\b/g, "one approver")
    .replace(/\bkeeper(['’]s)?\b/g, "approver$1")
    .replace(/\bkeepers\b/g, "approvers")
    .replace(/\bthe estate\b/g, "your accounts");
}

export const LICENCE_WORDS = Object.freeze({
  plan: "Plan",
  features: "Turns on",
  ends: "Ends",
  add: "Add license",
  replace: "Replace license",
  replace_hint: "The new license takes over once signed; the old one stays in the signed record.",
  verified_ok: "Verified: signed by the vendor, valid for this account.",
  verified_not_bound: "Verified: signed by the vendor, valid for any account.",
  verified_bad: "Verification failed: see checks below.",
  checks_summary: "Verification checks",
  paste: "Paste the license text",
  upload: "Or choose the license file",
  why: "Why",
  review: "Review and sign",
  not_read: (cause?: import("./read-failures.js").ReadCause) => readFailures.licenseDetails(cause ?? "incomplete"),
  none: "No license is installed.",
  no_features: "Watching only",
  viewer: "An approver adds a license.",
  // what each licence feature turns on, in plain words; a feature this console does not know is counted.
  feature_words: {
    watch: "Watching and alerts",
    defend: "Defend, which contains an active case once an approver signs its plan",
  } as Readonly<Record<string, string>>,
  other_features: (n: number) => (n === 1 ? "1 more feature" : `${n} more features`),
});

export function featureListWords(features: readonly string[]): string {
  const known = [...new Set(features)].filter((f) => Object.hasOwn(LICENCE_WORDS.feature_words, f));
  const others = new Set(features.filter((f) => !Object.hasOwn(LICENCE_WORDS.feature_words, f))).size;
  const said = known.map((f) => LICENCE_WORDS.feature_words[f] as string);
  if (others > 0) said.push(LICENCE_WORDS.other_features(others));
  return listWords(said, LICENCE_WORDS.no_features);
}

// each Settings value as one plain sentence: durations in words, money in dollars, thousandths as percentages, sizes in
// GB, lists and maps as readable phrases; never raw JSON, seconds or "key: value".

type Policy = Readonly<Record<string, Json>>;
/** One row's value in words; `policy` is every key's value now, for a row whose sentence names another (the anchor). */
export type ValueFormat = (v: Json, policy: Policy) => string;

export const numberWords: (n: number) => string = settingNumberWords;

/** "a", "a and b", "a, b and c"; past six, "a, b, c, d, e, f and 3 more". */
export function listWords(items: readonly string[], none: string = SETTINGS_PAGE.none): string {
  return settingListWords(items, none, false);
}

export const durationWords: (seconds: number) => string = settingDurationWords;
export const everyWords: (seconds: number) => string = settingEveryWords;
export const dollarWords: (cents: number) => string = settingDollarWords;
export const percentWords: (permille: number) => string = settingPercentWords;
export const fieldWords: (name: string) => string = settingFieldWords;

/** Any value in one sentence, for a row with no formatter of its own: never raw JSON and never "key: value". */
export function plainValueWords(v: Json): string {
  return settingPlainWords(v, false);
}

export const KEY_CLASS_WORDS: Readonly<Record<string, string>> = SETTING_WORDS.tables.key_class ?? {};

export const VALUE_FORMATS: Readonly<Record<string, ValueFormat>> = Object.freeze(
  Object.fromEntries(
    Object.keys(SETTING_WORDS.formats).map((key) => [key, (v: Json, p: Policy) => settingValueText(key, v, p)]),
  ),
);

export function settingValueWords(
  row: { readonly key: string; readonly encoding?: "permille" },
  v: Json,
  policy: Policy = {},
): string {
  if (row.key === "observe.endpoint" && typeof v === "object" && v !== null && !Array.isArray(v)) {
    const o = v as Readonly<Record<string, Json>>;
    const fams = Array.isArray(o.families) ? o.families.filter((x): x is string => typeof x === "string") : [];
    const health = o.health_json === true;
    if (fams.length === 0 && !health) return "Off";
    const parts = [...(fams.length > 0 ? [`Metrics (${fams.join(", ")})`] : []), ...(health ? ["health as JSON"] : [])];
    return parts.join(" and ");
  }
  const f = VALUE_FORMATS[row.key];
  if (f !== undefined) return f(v, policy);
  if (row.encoding === "permille" && typeof v === "number") return percentWords(v);
  return plainValueWords(v);
}

/** Value wording for console screens, unifying retired rule-pack wording to rule set. */
export function settingScreenValueWords(
  row: { readonly key: string; readonly encoding?: "permille" },
  v: Json,
  policy: Policy = {},
): string {
  if (row.key === "rules.vendor_pack") {
    return v === null ? "No rule set adopted" : "A signed rule set adopted";
  }
  return settingValueWords(row, v, policy);
}

/**
 * a choice in a policy form's select, in plain words, where the setting's own value words do not cover it: by the
 * object field it belongs to, then by the value.
 */
export const OPTION_WORDS = Object.freeze({
  by_field: {
    scope: SETTING_WORDS.tables.obs_scope ?? {},
    sink: { files: "Files in your bucket", securityhub: "Security Hub", eventbridge: "EventBridge" },
    text_mode: { ids_only: "Only ids, no text", escaped: "Text, escaped" },
    min_severity: {
      info: "Info and above",
      low: "Low and above",
      medium: "Medium and above",
      high: "High and above",
      critical: "Critical only",
    },
  } as Readonly<Record<string, Readonly<Record<string, string>>>>,
  by_value: { live: "Switched on", shadow: "Held silent" } as Readonly<Record<string, string>>,
});

/** A map setting's subjects in words, by setting; a subject with none reads through `optionWords`. */
export const SUBJECT_WORDS: Readonly<Record<string, Readonly<Record<string, string>>>> = Object.freeze({
  "agents.model_target": { lead: "Lead", triage: "Triage", hunt: "Hunt", refuter: "Second opinion" },
  "agents.models": { lead: "Lead", triage: "Triage", hunt: "Hunt", refuter: "Second opinion" },
  "observe.slo": {
    completeness: "Complete full runs",
    cadence: "Full runs on time",
    freshness: "Change checks on time",
    coverage: "Reads covered",
    duration: "Runs within time",
    witness: "Watchdog cycles seen",
    delivery: "Notices delivered",
  },
  "assurance.solo_locks": SETTING_WORDS.tables.lock_waits ?? {},
  "assurance.unlocked_caps": SETTING_WORDS.tables.caps ?? {},
});

export function subjectWords(key: string, c: Json): string {
  const t = SUBJECT_WORDS[key];
  const s = typeof c === "string" ? c : "";
  return t !== undefined && Object.hasOwn(t, s) ? (t[s] as string) : optionWords(c);
}

export function optionWords(c: Json, field: string | null = null): string {
  if (typeof c === "boolean") return c ? FORM_WORDS.yes : FORM_WORDS.no;
  const s = typeof c === "string" ? c : String(c);
  const byField = field === null ? undefined : OPTION_WORDS.by_field[field];
  if (byField !== undefined && Object.hasOwn(byField, s)) return byField[s] as string;
  if (Object.hasOwn(OPTION_WORDS.by_value, s)) return OPTION_WORDS.by_value[s] as string;
  const w = s.replace(/[_.-]+/g, " ").trim();
  return w === "" ? s : `${w.charAt(0).toUpperCase()}${w.slice(1)}`;
}

/** The heading over the rows a customer rarely touches, below a section's main rows (a heading, not a fold). */
export const MORE_SETTINGS = "More settings";

/**
 * The pages that left the rail for a section of Settings, linked from the section that owns them until folds each one
 * in.
 */
export const SETTINGS_OWNED: Readonly<Partial<Record<string, readonly { href: string; label: string }[]>>> =
  Object.freeze({
    // keepers and their passkeys are People's own; the console's credential ledger keeps its page until.
    people: [{ href: "/passkeys", label: "Passkeys for console decisions" }],
  });

/** The never-silenced rules by name: a rule with no name here fails src/console/pages/settings.test.ts. */
export const NEVER_QUIET_NAMES: Readonly<Record<string, string>> = Object.freeze({
  "V-002": "Audit logging or detection turned off or tampered with",
  "V-016": "A revoked key or identity still working",
  "V-024": "Persistence planted, or alerts cut",
  "V-025": "Warden's own coverage and integrity",
});

/** Settings › Defend: the state the ledger holds, never a control the kernel would refuse. */
export const DEFEND_WORDS = Object.freeze({
  off: "Defend is off. Warden records findings without taking action.",
  // With no Defend licence the state's word is "locked", as on the Defend page and everywhere else; "off" is for an
  // install that holds the licence and has Defend turned off.
  locked: "Defend is locked on this install. Warden records findings without taking action.",
  on: "Defend is on. The Defend page shows whether it is acting right now.",
  classes: (list: string) => `It may act on: ${list}.`,
  classes_unread: failureCopy`The kinds of action it may take are on the Defend page.`,
  // (-8 "at once"): a choice made at setup turns on when the founder answers the setup terminal's readback (A17) and
  // the readback is recorded; the fold reads that record (kernel/defend-on.ts).
  not_yet: `${DEFEND_CHOSEN_WORDS.setup} ${DEFEND_CHOSEN_WORDS.next} Until then Warden records findings and takes no action on its own.`,
  // A defend.enable waiting out its wait, or still waiting for approvals.
  enable_at: (when: string) =>
    `Defend turns on at ${when}, when the waiting period of the approved change ends. Any approver can cancel it before then.`,
  enable_approvals:
    "A change turning Defend on is waiting for approval. Once approved, it waits out its waiting period before Defend turns on.",
  chosen: (list: string) => `Chosen at setup: ${list}.`,
  paused_label: "Paused",
  pause_unread_label: failureCopy`On, pause not known`,
  paused: "Defend is paused: it takes no action while the pause stands.",
  // The line above is a recovery's pause. Each cause that stands is said, so overlapping pauses are never one.
  paused_signed: "An approver paused Defend. Defend starts nothing new while that pause stands.",
  // The verifier's own pause: it stands until a signed Resume, whatever the approvers' own pauses say.
  verifier_paused:
    "Warden paused Defend because it found a change it had not planned. Defend starts nothing new until an approver signs Resume.",
  resume_at: (when: string) => `Resume is signed. That pause ends at ${when}.`,
  resume_due: "Resume is signed. That pause ends after the next check.",
  resume_again: "A new wrong write was found. Sign Resume again.",
  resume_link: "Resume in Settings",
  pause_unread: failureCopy`Not all of Defend's newest records could be read, so a pause or its times may be missing here. Reload the page.`,
  removal: (until: string) => `Defend takes no new action while the signed removal is in force, until ${until}.`,
  waiting: "A change to Defend is waiting for approval.",
  waiting_link: "See what is waiting",
  no_licence: "Your license does not include Defend.",
  plan_link: "See your plan",
  page_link: "Open Defend",
  class_words: { identity: "identities", contain: "containment", exposure: "exposure" } as Readonly<
    Record<string, string>
  >,
});

// (4.8; 5.2 section 3): Settings › Defend's controls.
export const DEFEND_CONTROL_WORDS = Object.freeze({
  order_access: {
    license: "A Defend license is required for standing orders.",
    ledger:
      "The check of the signed record failed. Open Ledger and resolve the reported problem before issuing an order.",
    deployment: "Turn on Defend and finish deployment before issuing a standing order.",
    keeper: "An approver can issue a standing order.",
  },
  why: "Why",
  review: "Review and sign",
  turn_on: "Turn on",
  turn_on_lede:
    "Choose what Defend may do. It acts only on a plan an approver signs, and every step ends by itself unless renewed.",
  class_lines: {
    identity: "Identities: stop a role or a user from acting. On EKS, suspend a cluster access entry.",
    contain:
      "Containment: restrict network access for an EC2 instance or an eligible standalone ECS task. Where enabled, isolate a pod, cordon a node or suspend a cron job.",
    exposure:
      "Exposure: block public access to an S3 bucket, switch off a leaked access key, unshare an EBS snapshot or an AMI, block an address in a WAF IP set, or change a listener TLS policy.",
  } as Readonly<Record<string, string>>,
  turn_off: "Turn off",
  turn_off_lede: "Defend stops starting anything new. What it holds now ends at its own time, or when you undo it.",
  pause: "Pause now",
  pause_lede:
    "Defend starts nothing while the pause stands. It takes effect at once; another approver can end it. An action that has already changed something finishes its remaining steps.",
  resume: "Resume",
  resume_lede: "Defend may act again on plans approvers sign.",
  resume_wait: (wait: string) =>
    `Review what Warden found on the Defend page first. With one approver, this Resume takes effect ${wait} after it is signed.`,
  resume_review: "Review what Warden found on the Defend page first.",
  limits: "Limits",
  limits_lede: "The most Defend may hold or do at once. Each limit stays within what Warden allows.",
  block_sets_label: "WAF IP sets",
  block_sets_help: "Reference the sets in your web ACL to block addresses. Each block needs a signed plan.",
  caps_label: "Caps",
  cap_default: (value: number) => `default ${value}`,
  breakglass_signed: "Break-glass identities signed for Defend",
  breakglass_none: "No break-glass identities signed for Defend.",
  breakglass_source: "Set under Defend › Limits.",
  detection_separate_prefix: "Detection limits and exceptions are signed separately under",
  detection_limits_link: "Watching › Budgets",
  detection_separate_and: "and",
  detection_exceptions_link: "Exceptions",
  protect_label: "Never act on these identities (one unique id per line)",
  protected_now: "Never acted on now",
  protected_carried: "Protected before Defend was turned off, and protected again when it is on",
  stop_protecting: "Stop protecting",
  breakglass_label: "Break-glass identities (an ARN and its unique id per line; at most three)",
  deploy_assumers_label:
    "The deploy role itself and the roles that may use it, never acted on or fought (a role ARN and its unique id per line, as IAM shows them now)",
  holding: "Holding now",
  holding_none: "Defend holds nothing right now.",
  get holding_unread() {
    return readFailures.holds();
  },
  ends_at: (when: string) => `Ends by itself at ${when}.`,
  // A held item's step of a response plan names the plan's case; the undo of a plan is the plan's own.
  plan_step: "A step of the response plan for",
  // Install › Uninstall, when an undo is already signed for everything Defend holds.
  uninstall_undone: "An undo is signed for everything Defend holds. Nothing below starts until each has taken effect.",
  undo: "Undo",
  undo_all: "Undo all",
  undo_lede: "Undoing early is checked and signed like any action. Review shows who must sign.",
  orders: "Standing orders",
  orders_none: "No standing order is in force.",
  orders_link: "Open standing orders",
  // Night watch, issued and ended here.
  order_ends: (when: string) => `Ends at ${when}.`,
  order_rehearsing: (when: string) => `Rehearsing until ${when}: it records what it would have done and does nothing.`,
  // after the rehearsal, it acts only once a keeper has opened its report.
  order_unopened:
    "Rehearsal over: it starts watching for live matches once an approver has opened its rehearsal report.",
  order_report: "Rehearsal report",
  order_window_always: "Watches at any hour.",
  order_window: (start: string, end: string, zone: string) => `Watches from ${start} to ${end}, ${zone} time.`,
  order_end: "End",
  order_end_lede: "The order stops at once. Another approver can bring it back within a day.",
  order_issue: "New standing order",
  order_issue_lede: STANDING_TARGET_WORDS,
  order_issue_why:
    "The order rehearses for 7 days. After rehearsal, a match can page an approver. Your signing page names this order night watch.",
  order_name: "Name",
  order_when: "When",
  order_nightly: "Only at night",
  order_always: "At any hour",
  order_start: "Night starts",
  order_end_time: "Night ends",
  order_zone: "Time zone (for example Europe/Lisbon)",
  order_regions: "Regions (one per line)",
  order_automation: "Automation that never triggers a freeze (one principal ARN per line)",
  order_per_night: "Most firings a night",
  order_targets: "Most targets a firing",
  order_days: "Days until it ends (8 to 30)",
} as const);

/** The words each cap's control is labelled with (verifier/judge/limits.ts CAP_IDS). */
export const CAP_WORDS: Readonly<Record<string, string>> = Object.freeze({
  live_acts: "Actions in force at once",
  live_critical_acts: "Critical actions in force at once",
  live_acts_per_account: "Actions in force in one account",
  live_acts_per_target: "Actions in force on one target",
  manual_acts_per_hour: "Actions approvers start in an hour",
  manual_acts_per_day: "Actions approvers start in a day",
  order_firings_per_hour: "Standing-order firings in an hour",
  order_firings_per_day: "Standing-order firings in a day",
  all_firings_per_hour: "All firings in an hour",
  enis_per_isolation: "Network interfaces one isolation may hold",
  renewal_lifetime_s: "Longest an action may be kept by renewing, in seconds",
  plans_per_hour: "Plans in an hour",
  plans_per_day: "Plans in a day",
  plan_steps: "Steps in one plan",
  plan_principals_contained: "Identities one plan may stop",
  plan_isolations: "Isolations in one plan",
  plan_addresses_blocked: "Addresses one plan may block",
  plan_critical_steps: "Critical steps in one plan",
  plan_accounts_touched: "Accounts one plan may touch",
  plan_unheld_items: "Steps on targets an attacker did not create, in one plan",
  plan_follow_targets: "Targets one plan may follow",
  plan_follow_window_s: "How long one plan may follow, in seconds",
  live_items: "Items held at once",
  live_items_per_account: "Items held at once in one account",
  plans_per_keeper_per_day: "Plans one approver may sign in a day",
  template_offspring_firings_per_hour: "Times one standing order may act on new identities in an hour",
  template_caller_firings_per_hour: "Times one standing order may stop an existing caller in an hour",
  order_live_items_per_account: "Standing-order actions in force in one account",
});

/** why night watch held a target (verifier/parse.ts HOLD_REASONS), for the held firing's page. */
export const NIGHT_WATCH_HOLD_WORDS = Object.freeze({
  origin: "the caller already existed when it made these identities",
  protected: "the target or the identity it belongs to is protected",
  target_used: "something used it after it was made",
  use_unknown: "recent use could not be confirmed",
  targets_cap: "the firing reached its most targets",
  not_offspring: "the triggering events did not create this identity inside the window",
  automation: "the creator is on the order's automation list",
  creator_usual: "the creator has made identities, used this network and worked at night before",
  creator_unknown: "earlier activity by the creator is unconfirmed",
  act_unavailable: failureCopy`Warden could not prepare the automatic action`,
  unlicensed: "the license does not carry Defend now, so it waits for an approver",
});

export const CREATOR_HISTORY_WORDS = {
  status: {
    ready: "",
    loading: " Still loading.",
    gap: " Coverage has gaps.",
    unavailable: failureCopy` History is unavailable. The activity history is incomplete. Review the identity in CloudTrail.`,
  },
  reason: {
    failed: failureCopy` Three successive builds failed.`,
    disagrees: " Successive reads disagree.",
    stale: " The read is stale.",
  },
  hold: "An order that needs this history holds for a person if the required history is missing or disputed.",
  estimate: "The first read takes minutes for a quiet account and longer for a busy one.",
  reach: "The IAM creation record reaches back 30 days.",
  seen: "Warden saw this caller do it before the past 24 hours",
} as const;

/** why a managed standing order held a target (verifier/standing/managed.ts), for the held firing's page. */
export const MANAGED_HOLD_WORDS = Object.freeze({
  template_changed: "this release carries another version of the order's template, and a person must sign it first",
  order_bounds: "the order's own limits are wider than its template allows",
  clause_unknown: "the call cannot be judged from its record alone, so a person reads it",
  excluded: "the identity is under a path the order leaves alone",
  evidence_unread: failureCopy`the identity’s age is unconfirmed`,
});

/** a night watch order's rehearsal report (pages/settings/defend-rehearsal.ts). */
export const REHEARSAL_WORDS = Object.freeze({
  title: (name: string) => `Rehearsal report: ${name}`,
  lede: "Everything this order would have done in your accounts while it rehearsed. It did none of it.",
  rehearsing: (when: string) => `It rehearses until ${when}.`,
  rehearsed: (when: string) => `It rehearsed until ${when}.`,
  partial: "Not every record could be read, so this report may be short and cannot be marked read.",
  counts: (fire: number, events: number, rows: number) =>
    `It would have frozen ${fire} ${fire === 1 ? "identity" : "identities"} from ${events} ${events === 1 ? "event" : "events"}, and held ${rows - fire}.`,
  none: "It has seen nothing it would have acted on.",
  when: "Made at",
  event: "Event",
  account: "Account",
  outcome: "It would have",
  would_act: "frozen it",
  would_hold: (why: string) => `held it: ${why}`,
  held: "held it",
  opened: (when: string) => `An approver opened this report at ${when}. The order is watching.`,
  not_live: "The rehearsal is over. The order starts watching for live matches after an approver signs this report.",
  read_lede: "Say you have read every row. The order then watches for live matches. You sign this with your passkey.",
  why: "Why",
  read: "I have read this report",
  back: "Back to Settings › Defend",
});

/** Why the console would not draft a Settings › Defend form (console/authority/defend-forms.ts). */
export const DEFEND_FORM_WORDS: Readonly<Record<string, string>> = Object.freeze({
  no_class: "Choose at least one kind of action Defend may take.",
  no_install: "The signed record names no account for Defend to act in yet.",
  is_on: "Defend is already on.",
  is_off: "Defend is off, so there is nothing of it to pause, turn off or limit.",
  no_change: "The form changes nothing Defend has now.",
  bad_cap: "A limit is not a whole number within what Warden allows.",
  bad_identity: "An identity is not one Warden can read: give its unique id, or its ARN and unique id.",
  bad_settings: "The console could not build a change that fits the signed record from this form.",
  bad_order:
    "The order does not fit the signed record: check its name, its hours, its time zone, its regions and its numbers.",
  no_order: "That standing order is not in force.",
  rehearsing: "The order is still rehearsing. Open its report once the rehearsal is over.",
  bad_report: "The report could not be read because no usable copy was returned. Open it again.",
  no_licence: "This install has no Defend licence. Get one from Settings › Defend.",
  prior_unread: failureCopy`The settings approvers signed before Defend was turned off could not be read. No usable copy was returned, so nothing was drafted. Reload and try again.`,
  review_unpublished:
    "The install service has not published a new review yet, so nothing was drafted. It publishes one within about an hour. Reload Settings then.",
  protected_full:
    "The protected list holds at most 64 identities and 4,096 bytes, so nothing was drafted. Choose Stop protecting for some, then review again. These do not fit:",
  ...MANAGED_FORM_WORDS,
});

/** The same, followed by the identities the refusal is about. */
export function defendFormWords(d: { readonly refusal: string; readonly names?: readonly string[] }): string | null {
  const words = DEFEND_FORM_WORDS[d.refusal] ?? null;
  return words === null || d.names === undefined ? words : `${words} ${d.names.join(", ")}.`;
}

/**
 * The default's why in screen words, for a row whose release sentence (kernel/data/defaults.json) uses a builder word
 * the plain-words gate refuses.
 */
export const WHY_WORDS: Readonly<Record<string, string>> = Object.freeze({
  "kubernetes.configmap_values": "Cluster settings are read with their values, because secrets are often left in them.",
  "rules.packs": "The core rule set fits every AWS account; other rule sets are opt-in because they fit only some.",
  "detectors.packs": "Detector rule sets work the same way: the core one is always on.",
  "assurance.key_floor.authority":
    "Any passkey can sign, and the kind of passkey is recorded; stricter keys are opt-in.",
  "assurance.key_floor.defend":
    "Any passkey can approve Defend, and the kind of passkey is recorded; stricter keys are opt-in.",
  "assurance.key_floor.defend_critical":
    "Any passkey can approve a critical Defend step, and the kind of passkey is recorded.",
  "budget.bytes_per_collector": "200 MB per collector reads a large set of accounts within the scanner's memory.",
  "budget.api_calls_per_account":
    "25,000 calls per account per scan is enough for a large account without hitting AWS API limits.",
  "budget.region_concurrency":
    "Four regions at once reads inventory without hitting your AWS API limits; the event log reads every region at once, each at the two requests a second AWS allows per region.",
});

export const AGENTS_WORDS = Object.freeze({
  agents: "Agents",
  not_switched_on: "Not switched on: no model is granted to the agents yet, so each one is off.",
  on: "Agents are on",
  off: "Agents are off: rules only",
  on_line: "The agents read findings with you, on the models below, within the budget below.",
  rules_only:
    "Findings come from the rules alone, in the rules' own words. No model is called and nothing is sent to one.",
  models: "Models per role",
  role: "Role",
  model: "Bedrock model id",
  allowed: "This release allows",
  allowed_fold: "Models this release allows for each role",
  bedrock: "Bedrock check",
  destinations:
    "Bedrock picks the region for each call through a profile. Your service control policies and permissions boundaries must allow bedrock:InvokeModel in every region listed here, or calls fail whenever Bedrock routes one to a denied region. The Bedrock check calls from the hub's region only and cannot see such a policy.",
  routes_to: "may be processed in",
  role_off: "Off",
  via_profile: "through the inference profile of the install's home region",
  role_idle: "(off until its model access is enabled; rules only)",
  not_checked: "Not checked from this page yet. The Agents page counts the calls the agents made today.",
  reachable: "Reachable",
  needs_access: "Needs model access",
  not_known: "Not known",
  limited: "A check ran less than a minute ago. Try again in a minute.",
  no_answer: "The check did not answer. Nothing was changed.",
  check: "Check Bedrock access",
  cannot_check: "This console cannot run the Bedrock check.",
  checked_at: "Checked",
  probes: "One-token probes used by this check",
  budget: "Budget",
  /** One ceiling, then its parts, and what may go past each part. */
  ceiling: (all: string, month: string, day: string, chat: string, reserve: string) =>
    `The most the agents can spend is ${all} (${month} a month at the most). That is ${day} for the day's work and ${chat} for Chat, plus ${reserve} in reserve that only the most urgent cases may use, on top of the other two. Nothing goes past the total.`,
  day: "Agents' day budget",
  chat: "Chat's day budget",
  reserve: "Kept in reserve for the most urgent cases",
  a_day: "a day",
  run: "Agents' run ceiling",
  a_run: "a run",
  a_month: "at most a month",
  change: "Change",
  settings_title: "Agents' settings",
  allowed_by: "Allowed by approvers",
  allowed_yes: "Yes",
  allowed_no: "No: Warden's fixed rules decide every finding and case.",
  release_fixed: "Set by the release; no signature changes it.",
  settings_lede: "What the agents may do, as signed. Each Change opens the setting on the Settings page.",
  proposals: "May propose",
  standing: "Standing instructions",
  none: "None",
  proposal_kinds: { suppress: "suppressions", harden: "hardening fixes", lead: "hunt leads" } as Readonly<
    Record<string, string>
  >,
});

// Settings › Watching (5.2 item 1; 4.3 to 4.5). The Coverage and Clusters pages' facts, said once, as the Seen column;
// the install's own account and Warden's own cluster fixed; a narrowed one skipped, never removed.

/** Regions named, the first three by name and the rest counted: "1 region (us-west-1)", "5 regions (a, b, c and 2 more)". */
export function regionNames(regions: readonly string[]): string {
  const sorted = [...regions].sort();
  const named = sorted.slice(0, 3).join(", ");
  const more = sorted.length - 3;
  const list = more > 0 ? `${named} and ${more} more` : named.replace(/, ([^,]*)$/, " and $1");
  return `${sorted.length} ${sorted.length === 1 ? "region" : "regions"} (${list})`;
}

export const WATCHING_WORDS = Object.freeze({
  decoys: {
    inconsistent: (extra: number, missing: number) =>
      `Decoy registry differs from the signed set. ${extra} extra, ${missing} missing or unread.`,
    unverified: "The scanner could not verify every decoy in its inventory.",
    unreadable:
      "The scanner's registry read failed. Check its access to the decoy registry, then review the next full scan.",
    ready: "The scanner verified a decoy registration for review.",
    awaiting_scan: "Waiting for the scanner to check the signed decoy set.",
  },
  flow_log_bucket_missing:
    "No flow-log bucket is configured. Set FlowLogBucket during setup before turning on the network sensor.",
  lower_audit_limit: "Both log query limits cover the same cluster audit read. The lower limit applies.",
  groups: Object.freeze({
    "w-accounts": "Accounts",
    "w-regions": "Regions",
    "w-clusters": "Clusters",
    "w-cloudtrail": "CloudTrail",
    "w-recon": "Selected management reads",
    "w-network": "Network sensor",
    "w-schedule": "Schedule",
    "w-budgets": "Budgets",
    "w-checks": "What it checks",
    "w-knowledge": "Advisory knowledge",
    "w-lists": "Software lists from Inspector",
    "w-matters": "What matters most",
    "w-depth": "Reading depth",
    "w-unread": failureCopy`Scan coverage gaps`,
  } as const),
  // Selected management reads: the signed choice, its cost, and what the last scan saw of each account and Region.
  // One dated statement: the value, where it was signed (or when an expiring change lapsed), by whom and when.
  recon_value: (
    shown: string | null,
    origin:
      | { readonly kind: "genesis"; readonly signer: { readonly who: string; readonly day: string } | null }
      | {
          readonly kind: "signed";
          readonly record: string;
          readonly signer: { readonly who: string; readonly day: string } | null;
        }
      | { readonly kind: "reverted"; readonly lapsedAt: string | null }
      | null,
  ) => {
    if (origin === null) return "No choice is signed: it keeps the value it was installed with.";
    if (origin.kind === "reverted") {
      const when = origin.lapsedAt === null ? "" : ` on ${origin.lapsedAt}`;
      return shown === null
        ? `Returned to its earlier value when the change lapsed${when}; this console shows only its hash.`
        : `${shown.charAt(0).toUpperCase()}${shown.slice(1)}, returned to its earlier value when the change lapsed${when}.`;
    }
    const where = origin.kind === "genesis" ? "at the first signature" : `in record ${origin.record}`;
    const whoWhen =
      origin.signer === null
        ? "; signer and signing time unavailable. The signature details are unconfirmed. Check the signed record"
        : ` by ${origin.signer.who} on ${origin.signer.day}`;
    if (shown === null) return `Signed by its hash only ${where}${whoWhen}.`;
    return `${shown.charAt(0).toUpperCase()}${shown.slice(1)}, signed ${where}${whoWhen}.`;
  },
  recon_unread: readFailures.recon("incomplete"),
  recon_change: "Change it on Install › Parameters:",
  ratio: (what: string, n: number, m: number) => `The last full scan read ${n} of ${m} ${what}.`,
  no_board: "No full scan board is available. A full scan that writes a board supplies its recorded coverage.",
  account: "Account",
  region: "Region",
  cluster: "Cluster",
  watch: "Watching",
  fixed_account: "Required: Warden is installed here",
  fixed_cluster: "Always watched: Warden runs here",
  watched: "Watched",
  skipped: "Skipped, nothing removed",
  signed_account_scope: "Signed scope",
  scope_boundary: (
    accounts: "all" | "only" | "except" | "unavailable",
    regions: "all" | "only" | "except" | "unavailable",
  ): string => {
    const probe = "Wardensec-Validate reads only the account summary.";
    const scanner = "Wardensec-Hub-ReadOnly in the hub account and Wardensec-Spoke-ReadOnly in watched accounts";
    if (accounts === "unavailable" || regions === "unavailable")
      return readFailures.accountScope("incomplete", probe, scanner);
    if (accounts === "all" && regions === "all")
      return `${probe} Under this scope, scans (${scanner}) read every account and Region found; when a scope is signed, its row shows who signed it and when.`;
    const acct =
      accounts === "only"
        ? "only the listed accounts and the install account"
        : accounts === "except"
          ? "every account found except the excluded accounts"
          : "every account found";
    const reg =
      regions === "only"
        ? "only the listed Regions"
        : regions === "except"
          ? "every Region found except the excluded Regions"
          : "every Region found";
    return `${probe} Under this signed scope, scans (${scanner}) read ${acct}, in ${reg}; the signed scope row shows who signed it and when.`;
  },
  scope_hub: "Required (install account)",
  scope_excluded: "Excluded",
  scope_allowed: "Allowed",
  scope_unavailable: readFailures.signedScope("incomplete"),
  account_not_watched: "Not watched",
  account_partial: STATUS_WORDS.partly,
  account_scoped: "Configured scope read",
  account_scoped_historical: "Configured scope read in the last scan",
  account_historical: "Fully read in the last scan",
  account_stale: "Read coverage is stale",
  account_unknown: "Not read by the last full scan. Coverage is incomplete. Check the latest run.",
  account_breakdown_missing: "Per-account breakdown not recorded for the last full scan.",
  accounts_qualification: (n: number): string =>
    `Aggregate read counts are from the scan's receipts. Per-account breakdown was not recorded for ${n} ${n === 1 ? "account" : "accounts"}, so those rows do not show a per-account result.`,
  accounts_floor: (n: number): string =>
    readFailures.accountCount("incomplete", n, n === 1 ? "account" : "accounts", n === 1 ? "one" : "ones"),
  account_unavailable: failureCopy`Read coverage unavailable. The coverage request failed. Check Runs.`,
  no_scan_yet: "No full scan coverage recorded",
  last_full: "Last recorded full read:",
  last_full_unknown: "Last fully read: unknown",
  last_full_never: "No scan has read every planned scope yet.",
  last_full_never_but: "No scan has read every planned scope yet:",
  newest_scan: "The newest scan ran",
  global_reads: "Global services",
  account_reads: (completed: number, planned: number) => `${completed} of ${planned} service checks completed`,
  assume_role_denied: "AssumeRole AccessDenied",
  picker_mode: "Which accounts Warden is allowed to watch",
  picker_all: "All accounts, including any added later",
  picker_only: "Only the accounts ticked below",
  picker_except: "Every account except the ones ticked below",
  picker_accounts: "Accounts Warden has found",
  picker_none: "Warden has not found any account yet. The first full scan lists them.",
  picker_ends: "Ends on",
  picker_ends_hint: "Needed when you watch fewer accounts: a narrower scope always ends, within 90 days.",
  picker_review: "Review and sign",
  picker_refused: "Choose all accounts, or tick at least one account for the other two choices. Nothing was drafted.",
  regions_incomplete: "Reads did not complete in",
  // A service whose host the egress proxy refused: the region is read, the service named (ENDPOINT_NOT_OPEN).
  not_open: (regions: readonly string[], services: readonly string[]) =>
    `${services.map((s) => SERVICE_NAMES[s] ?? s).join(", ")} not read in ${regionNames(regions)}: the egress proxy refused the service's regional host. Re-render the egress allow list from this release; the rest of each region was read.`,
  // A service whose regional host has no address (ENDPOINT_UNRESOLVED) while the region's other hosts resolved: AWS
  // does not offer it there. Nothing to change; the next scan asks again.
  unresolved: (regions: readonly string[], services: readonly string[]) =>
    `${services.map((s) => SERVICE_NAMES[s] ?? s).join(", ")} not read in ${regionNames(regions)}: the service's regional host has no address while the region's other hosts resolved, so AWS does not offer it there. Nothing to change; the next scan asks again, and the rest of each region was read.`,
  seen_aws: "Seen from AWS",
  inside: "In-cluster checks",
  access: "Access entry",
  open_findings: "Open findings",
  from_aws:
    "Warden runs inside its own cluster and reads every other cluster from AWS: its settings, access and control-plane logs. What is written inside a cluster's workloads is read only where Warden runs.",
  ecs_from_aws:
    "On ECS Warden runs in no EKS cluster and reads every cluster from AWS: its settings, access and control-plane logs. What is written inside a cluster's workloads is outside this scope.",
  no_rows:
    "The last run named no clusters, so nothing here says a cluster was checked. A run on this release names every cluster AWS lists.",
  step_reason: Object.freeze({
    mode_config_map: "CONFIG_MAP does not allow access entries. To use one, allow the EKS API.",
    cluster_unread: failureCopy`Needs a step: the install service could not read this cluster's authentication mode. The cluster request failed. Check access to the EKS API.`,
  } as const),
  step_open: "Open the EKS console",
  step_at: (t: string) => `Read by the install service at ${t}.`,
  gate_unread: failureCopy`Not reported yet: the install service has not run`,
  check: "Check access entries",
  checked_at: "Checked",
  seen_at: "from the run that finished",
  mode_ok: "Allows access entries",
  mode_needed: "Needs a step",
  mode_unreported_inside: "Authentication mode not reported. In-cluster checks ran, so Warden's access works.",
  mode_unreported_no_reason:
    "Authentication mode not reported. The run did not record why the in-cluster checks did not run.",
  mode_unreported_by_cause: Object.freeze({
    access_denied:
      "Authentication mode not reported. The in-cluster read was denied: until an access entry lets Warden in, this cluster is read from AWS only.",
    resident_access_denied:
      "Authentication mode not reported. The in-cluster read was denied: check the wardensec-reader role and role binding in this cluster; until they grant the read, this cluster is read from AWS only.",
    endpoint_unreachable:
      "Authentication mode not reported. The scanner could not reach the cluster endpoint: check that it admits Warden's egress address, then run a scan.",
    not_enrolled:
      "Authentication mode not reported. No in-cluster reader is enrolled for this cluster: select it when setting up Watch to read inside it.",
    aws_only_non_resident:
      "Authentication mode not reported. Warden runs inside its own cluster only and reads every other cluster from AWS only.",
    aws_only_other_account:
      "Authentication mode not reported. This cluster is in another watched account: Watch setup enrols in-cluster readers only in the install account and reads clusters in other accounts from AWS only.",
    skipped_by_profile:
      "Authentication mode not reported. This scan profile skipped the Kubernetes API: run a full scan to read inside this cluster.",
    excluded: "Authentication mode not reported. Excluded by policy: remove the exclusion to watch this cluster.",
    read_incomplete:
      "Authentication mode not reported. The in-cluster read did not finish: read the scan receipt and check the cluster endpoint and access mapping.",
  }),
  cannot_check: "This console cannot run the check.",
  no_answer: "The check gave no answer this time.",
  limited: "The check ran less than a minute ago; try again shortly.",
  terminal: "How clusters are read, and the same facts from a terminal",
  trail_line: "Setup found CloudTrail delivery configured to",
  trail_expect: "Warden expects CloudTrail delivery at",
  trail_signed: "Changed by a signed install change.",
  trail_none: "Setup recorded no trail log group.",
  trail_logging_unread: failureCopy`Warden did not check that the trail is logging.`,
  get trail_unread() {
    return readFailures.trail();
  },
  trail_change:
    "For local alarms, ask an administrator to set ApprovedTrailLogGroupArn on wardensec-base and wardensec-base-deploy to the group ARN ending in :* and set TrailLogGroupName on wardensec-boundaries to the group name at the same time. Then sign the group name and choose its account in Install › Parameters.",
  record: "Record",
  dollar_line: (usd: string) => `At most ${usd} a month at list price.`,
  /** A per-run data limit: its own unit, what one run costs at most, and what a month of runs can reach. */
  per_run: (gb: number, perRun: string, monthly: string) =>
    `${gb} GB a run, at most ${perRun} a run at list price and at most ${monthly} a month with every scheduled run and every manual run the day allows.`,
  load_line: "Not a charge: it limits the load on your own AWS APIs.",
  load_group: (names: string) => `${names}: not a charge. These limit the load on your own AWS APIs.`,
  defend_limits_prefix: "Defend limits and exclusions are signed separately under",
  defend_limits_link: "Defend",
  sensor_off: "The network sensor is off.",
  sensor_off_cost: "No charge while it is off.",
  sensor_on: (regions: string, gb: number) =>
    `The network sensor budgets ${gb} GB a run across ${regions}. Queries can exceed the budget between checks.`,
  all_regions: "all configured source regions",
  not_paused: "Watching is not paused.",
  pause_for: "Pause for",
  pause_open: "Pause watching",
  unread_open: "Every read that did not complete, and why",
  pause_choices: Object.freeze([
    [3600, "1 hour"],
    [6 * 3600, "6 hours"],
    [86_400, "1 day"],
    [3 * 86_400, "3 days"],
    [7 * 86_400, "7 days"],
  ] as const),
  pause_note: "A pause ends on its own, at most 7 days after it is signed.",
  pause_effect: (wait: string) =>
    `Stops: scheduled full scans, change checks and 5-minute quick looks. Keeps: Warden's self-checks and the never-silenced rules. Takes effect ${wait} after signing; every alert channel is told at signing and at the start; ends on its own at the time you pick.`,
  pause_end_early: "End it early:",
  pause_end_early_link: "Pending changes or resume here",
  pause: "Review and sign the pause",
  resume: "Review and sign: resume watching",
  why: "Reason for this change",
  core_fixed: "Core (always on)",
});

export const PEOPLE_WORDS = Object.freeze({
  only_keeper:
    "With one approver, some changes wait before taking effect. Quieting Warden, widening access, and changing approvers wait.",
  invite_button: "Review the invite",
  invite_earliest: (date: string, waits: string) =>
    `A second approver can sign from ${date} at the earliest. Until then these changes wait: ${waits}.`,
  invite_wait_list: "quieting Warden, widening access, and changing approvers",
  one_passkey:
    "You hold one passkey, so losing that device leaves you unable to sign. Add a spare passkey on a separate device; what each loss leaves you is under",
  one_passkey_synced:
    "You hold one synced passkey. If you lose access to that passkey vault, you cannot sign. Add a second passkey on a separate provider or device. What each loss leaves you is under",
  one_passkey_link: "Recover approval access",
  email_at_door: "Their email address",
  display_initials: "How Warden names them (initials are enough)",
  fingerprint_only:
    "The signed record keeps only a keyed fingerprint of the address. The address goes to the install service alone, which makes their sign-in.",
  invite_viewer: (signatures: number, hold: string, wait: string) => [
    `Review the invite and collect ${signatures} passkey ${signatures === 1 ? "signature" : "signatures"}.`,
    `Allow ${hold} for an approver to cancel unexpected access. Without confirmed notice, sign-in waits at least ${wait} from approval.`,
    "After the wait, the viewer opens the email and sets up sign-in.",
  ],
  invite_approver: (signatures: number, hold: number, confirmHold: number) => [
    `Review the invite and collect ${signatures} passkey ${signatures === 1 ? "signature" : "signatures"}.`,
    ...(hold > 0 ? [`Allow ${durationWords(hold)} for an approver to stop an unexpected invitation.`] : []),
    "The invitee opens the email and sets up a signing passkey.",
    "An existing approver checks the invitee's fingerprint words and signs the confirmation. " +
      (confirmHold > 0
        ? `The confirmation waits ${durationWords(confirmHold)} so someone can stop an unexpected change in who can approve.`
        : "Once confirmed, the new approver can sign immediately."),
  ],
  viewers_lede: "People who may read the console. They sign nothing and change nothing.",
  viewers_none: "Nobody else reads the console.",
  viewer_waiting_locked: (when: string, cancelBefore: string | null) =>
    `Can read from ${when}. Their invitation is on its way; ${cancelBefore === null ? "it can no longer be canceled." : `it can be canceled with Veto under Needs you before ${cancelBefore}.`}`,
  viewer_held_day:
    "Their sign-in waits a day because nothing confirmed can tell you first; confirming your pager mail shortens it to the viewer hold.",
  created_unconfirmed: LEDGER_WORDS.created_unconfirmed,
  attempt_unknown: LEDGER_WORDS.attempt_pending,
  attempt_unrecorded: LEDGER_WORDS.attempt_unrecorded,
  viewer_notice_refused:
    "Their sign-in waits a day because the notice about them could not be confirmed as sent to your pager.",
  viewer_held: "Your pager was told about them; their sign-in waits out the viewer hold.",
  viewer_not_in_yet:
    "Not in yet: the install service has not reported a sign-in for them. It makes one at its next run; Install › Sign-in shows where it stands.",
  viewer_door_unknown: "The install service did not confirm that they can sign in. Check Install › Sign-in.",
  viewer_no_sign_in: {
    address_taken:
      "No sign-in was made because the pool reported that the address was already in use. Resolve the conflict, then sign a new invitation.",
    username_taken: "The username is already in use. Resolve the conflict and sign a new invitation.",
    identity_conflict: "The pool reported a conflicting identity. Resolve the conflict and sign a new invitation.",
    resend_failed: failureCopy`Resend not delivered: the pool could not send the invitation mail. The account was kept. Sign a new invitation.`,
    mail_failed: failureCopy`The mail could not be sent. No sign-in was made. Remove them and sign a new invitation.`,
    create_refused: "No sign-in was made because the pool declined it. Remove them and sign a new invitation.",
  },
  viewer_not_in: (why: string) => `Not in. ${why}`,
  viewer_not_accepted:
    "Not in. They did not accept the invitation in time: remove them, then invite them again under Settings, People.",
  sign_in_roles: {
    owner: "the owner",
    approver: "an approver",
    invited: "an invited approver",
    viewer: "a viewer",
    waiting: "a viewer already on their way in",
  },
  address_signs_in: (role: string) =>
    `That address already signs in to this console as ${role}, and each sign-in needs its own address, so nothing was drafted or signed. Invite them with an address of their own.`,
  viewer_to_approver: (role: string) =>
    `That address already signs in to this console as ${role}, and each sign-in needs its own address, so nothing was drafted or signed. Remove them as a viewer under Settings, People first, then invite them as an approver.`,
  viewer_waiting_pending: (got: number, need: number) =>
    `Waiting for approvals: ${got} of ${need}. Their invitation is mailed once it is approved.`,
  approvals_lede:
    "How many approvers must approve each kind of change. Approvals needed cannot exceed the number of confirmed approvers who can sign today; confirm more approvers before raising it.",
  precheck_last_credential:
    "That would leave no passkey that can approve: nobody would be able to sign. Add a spare passkey or confirm a second approver first.",
  precheck_freeze_last:
    "Freezing the last passkey that can approve stops every approval until the freeze ends by itself, 72 hours after it is signed. Nobody needs to sign anything for it to end.",
  precheck_last_approver:
    "Cannot remove the last approver: nobody would be able to sign. Add a spare passkey or confirm a second approver first.",
  precheck_quorum_exceeds: (liveKeepers: number, requested: number) =>
    `${liveKeepers === 0 ? "No confirmed approver can sign today." : liveKeepers === 1 ? "Only 1 confirmed approver can sign today." : `Only ${liveKeepers} confirmed approvers can sign today.`} Confirm at least ${requested} ${requested === 1 ? "approver" : "approvers"} before setting approvals needed to ${requested}.`,
  precheck_floor_unmeetable: (required: number, keyLabel: string) =>
    `At least ${required} ${required === 1 ? "approver" : "approvers"} must hold a ${keyLabel} before raising this minimum key type.`,
  precheck_after_none: "After this change: nobody can approve.",
  precheck_after_some: (names: string, count: number) =>
    `After this change: ${names} (${count} ${count === 1 ? "approver" : "approvers"}) can still approve.`,
  aaguid: "The model's AAGUID, as its passkey badge shows it",
  sign_in_passkey_heading: "Sign-in passkey",
  sign_in_passkey_action: "Add a sign-in passkey",
  sign_in_passkey_note:
    "Use a passkey to sign in to the console; keep your password and authenticator app as a backup.",
  sign_in_passkey_off: "Passkey sign-in is off on this install; sign in with your password and authenticator app.",
  degraded: (why: string) =>
    `The console could not read the whole signed record (${why}), so it offers no button here. The history is incomplete. Check the console log.`,
} as const);
