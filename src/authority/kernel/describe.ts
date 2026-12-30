import { ALERT_TEST_ROUTE_WORDS } from "./kinds/witness-test.js";
import { CUSTOM_BODY_MAX_BYTES } from "./policykeys/detection.js";
// The warrant.
//
// One function says what a body does, in the words every surface shows: the signer page, the console review page, the
// bench terminal and the Witness notice. A warrant is the install seal, the decision seal, one sentence, the class in
// words, every field as a label and a value, the approvals line, the waiting line, the reach line, the licence line
// when it blocks, the line that names the signer's key class, and the Witness line.
//
// The words are data (WARRANT_DATA), and the code below only fills them in. The signer's page script carries a port
// of this code and the same data as JSON; a test holds the two equal on every kind. So a change of words is one edit
// here, and a change of code is two edits and a failing test until both are made.
//
// What is refused, by one fixed word, never with input text:
//   - a body that is not canonical, or whose header is out of shape (readBody);
//   - a field the kind does not list, at any depth, and a listed field that is missing or out of shape: a warrant
//     never leaves a field out, so a field it cannot show is a refusal, never a silent omission;
//   - a hidden character (control, format, bidi) in any text it would show;
//   - facts that do not fit the kind: a class the kind cannot take, a class other than the one its effect signs, a
//     waiting row the kind cannot wait, more approvals than keepers, a solo wait with more than one keeper;
//   - a referenced body whose hash is not the one the body names.
//
// The facts (class, approvals, census, waiting row, the signer's key class, whether the licence blocks) are what the
// console worked out from its fold. The signer cannot fold, so on the signer page they are the console's claims,
// checked against the kind but not proven. The body, its hash and both seals the signer computes itself.
//
// Kinds whose fields are defined elsewhere (genesis, regenesis, release.adopt, defend.settings and defend.order)
// answer `not_rendered` until their fields are listed here.
//
// This file imports only sibling kernel files and kernel data.

import {
  AUTHORITY_CLASSES,
  type AuthorityClass,
  type AuthorityKind,
  isBase64Url,
  KIND_CLASSES,
  type KindClass,
  type LinkKind,
  linkKindFor,
  readBody,
} from "./body.js";
import { hasHiddenChar, parseCanonical, tryCanon } from "./canon.js";
import { FLOORS, LOCK_ROWS, type LockRowId, lockRow, lockSeconds } from "./classes.js";
import { formatUtcSeconds, parseUtcSeconds } from "./clock.js";
import settingWordsFile from "./data/setting-words.json" with { type: "json" };
import { formatLockLine, LOCK_FACT_VARIANTS, POLICY_LOCK_LINES } from "./describe-lines.js";
import { enrolChallenge } from "./enrol.js";
import type { RemovalProjection } from "./fold.js";
import { FOLD_RULE_WORDS, FOLD_RULES_FORECLOSE } from "./fold-rule-words.js";
import {
  CLUSTER_MAX_AGE_MINUTES,
  MAX_FIELD_POLICIES,
  MAX_GENESIS_CLUSTERS,
  readClusterEnrol,
  SETUP_CODE,
} from "./genesis.js";
import { readGenesisDeployment } from "./genesis-deployment.js";
import {
  DEFEND_ENABLE_FIELDS,
  MAX_ASSURANCE_CHANGES,
  MAX_BREAKGLASS,
  MAX_DEPLOY_ASSUMERS,
  MAX_POLICY_CHANGES,
  MAX_SCOPE,
  MAX_SETTING_BYTES,
  readCarry,
  readDefendChoice,
  readDefendSettingsChange,
} from "./genesiscarry.js";
import { sha256, utf8 } from "./intrinsics.js";
import { KEY_CLASS_WORDS } from "./key-class-words.js";
import { validDefendStandDown } from "./kinds/defend-deployment.js";
import { MAX_EMBERS_PER_RECORD } from "./kinds/ember-drill.js";
import { lockRowFor } from "./kinds/index.js";
import { decommissionWindow, readInstallDecommission } from "./kinds/install-decommission.js";
import { readInstallParams } from "./kinds/install-params.js";
import { validMemberDeploymentField } from "./kinds/member-deployment.js";
import { readAdoptBody, TRUST_PATH_ABSENT_UNTIL_WITNESS, TRUST_PATH_FILES } from "./kinds/release-adopt.js";
import { type RemovalStack, readRemovalStacks, removalStackDigest } from "./kinds/removal-stacks.js";
import { validStackPolicyDeployment } from "./kinds/stack-policy-deployment.js";
import { CHANNEL_EVENTS, MAX_CHANNELS } from "./kinds/witness-channels.js";
import { EMBER_LABELS, MAX_EMBERS } from "./policykeys/assets.js";
import { EXPORT_CONTENT, EXPORT_FORMATS } from "./policykeys/export.js";
import { AGENT_MODEL_ALLOW, AGENT_MODEL_SERVING, AGENT_ROLES, MODEL_OFF } from "./policykeys/intel.js";
import { MODEL_TARGET_RESOURCE_TYPES } from "./policykeys/model-target.js";
import { OTLP_SIGNALS } from "./policykeys/observe.js";
import { type CheckSpec, checkSpec, type PolicyOp, SHAPE_OPS } from "./policykeys/row.js";
import { POLICY_KEY_TABLE, POLICY_KEYS, readChange } from "./policykeys.js";
import { MAX_GENESIS_RECORD_BYTES, MAX_RECORD_BYTES } from "./record.js";
import { AUTHORITY_LOCK_CAP_S } from "./release-timings.js";
import { type Seal, seal } from "./seal.js";
import type { Json } from "./strictjson.js";
import { KEY_CLASSES, type KeyClass, P256_SPKI_PREFIX } from "./webauthn.js";

// ---------------------------------------------------------------------------------------------------------------
// The words.

/** How a field's value is checked and shown. */
export type FieldAs =
  | "text"
  | "token"
  | "hex"
  | "date"
  | "instant"
  | "int"
  | "id"
  | "role_arn"
  | "cluster_arn"
  | "time_zone"
  | "keeper"
  | "account"
  | "b64"
  | "aaguid"
  | "alg"
  | "enum"
  | "json"
  | "licence"
  | "map"
  | "body"
  | "removalstacks"
  | "policykey"
  | "policyvalue"
  | "channel-events"
  | "ember-hashes"
  | "bool"
  | "host"
  | "origin"
  | "bucket"
  | "setup";

export interface FieldSpec {
  /** Dotted path from the body; `x[]` is an array. A path ending in `[]` is a list of values, shown on one row. */
  readonly path: string;
  /** `{n}` is replaced by the item's number in an array of objects. */
  readonly label: string;
  readonly as: FieldAs;
  readonly opt?: true;
  /** `enum`: the value's words. */
  readonly words?: Readonly<Record<string, string>>;
  /** The field carries credential claims: absent from an enrolment pre-body, and not shown there. */
  readonly claim?: true;
  /** The value may be null, shown as "None". */
  readonly nullable?: true;
  /** `json`: the longest canonical text shown. `text`: the most code points shown (200 when absent). */
  readonly max?: number;
  /** `text`: "" is shown as `empty` when the sibling at `hash` is the sha256 of "", else as `hidden`. */
  readonly blank?: { readonly hash: string; readonly empty: string; readonly hidden: string };
  /** An array of objects that may be empty: the row shown, under this label, when it is. */
  readonly empty?: string;
  /**
   * Each item's clear value before, from the facts' `before` list, proven against this hash field: a row per item.
   * `none` when the facts carry no clear value for it, `empty` for the empty string.
   */
  readonly clear?: { readonly label: string; readonly none: string; readonly empty: string };
  /** A row under `label` for each item whose value has a sentence in `by`. */
  readonly notes?: { readonly label: string; readonly by: Readonly<Record<string, string>> };
}

/** A sentence, or a choice of sentences by the class (`@class`) or by a field's value. `_` is the class unknown. */
export type Sentence = string | { readonly by: string; readonly cases: Readonly<Record<string, string>> };

export interface KindWords {
  readonly sentence: Sentence;
  /** The sentence of an enrolment pre-body, before its keys exist. */
  readonly pre?: string;
  /** The heading over a referenced body. */
  readonly heading?: string;
  readonly fields: readonly FieldSpec[];
  /**
   * A kind whose body has subtypes (`defend.order` of subtype `night_watch`): the words for each value of the
   * top-level field `by`. A body without the field takes these words; one with a value not listed is refused.
   */
  readonly variant?: {
    readonly by: string;
    readonly boolean?: true;
    readonly cases: Readonly<Record<string, KindWords>>;
  };
}

const SEVERITY: Readonly<Record<string, string>> = {
  info: "Info",
  low: "Low",
  medium: "Medium",
  high: "High",
  critical: "Critical",
};

const CLASS_SHORT: Readonly<Record<AuthorityClass, string>> = {
  restraint: "Takes power away",
  standdown: "Lowers a defense",
  loud: "Louder",
  "quiet.narrow": "Quiets one finding",
  quiet: "Quieter",
  access: "More access",
  root: "Who decides",
  defend: "Defend",
  countermand: "Undoes a lowered defense",
};

const REF: readonly FieldSpec[] = [
  { path: "ref.seq", label: "Record", as: "int" },
  { path: "ref.body_sha256", label: "Record hash", as: "hex" },
  { path: "ref_body_c14n", label: "", as: "body" },
];

function refAs(what: string): readonly FieldSpec[] {
  return [
    { path: "ref.seq", label: `${what} record`, as: "int" },
    { path: "ref.body_sha256", label: `${what} record hash`, as: "hex" },
    { path: "ref_body_c14n", label: "", as: "body" },
  ];
}

const EFFECT: readonly FieldSpec[] = [
  { path: "effect.class", label: "Kind of change", as: "enum", words: CLASS_SHORT },
  { path: "effect.before_sha256", label: "Policy before (hash)", as: "hex" },
  { path: "effect.after_sha256", label: "Policy after (hash)", as: "hex" },
  { path: "effect.basis.run_id", label: "Based on run", as: "id", opt: true },
  { path: "effect.basis.report_hash", label: "Run report (hash)", as: "hex", opt: true },
  { path: "effect.quiets[]", label: "Findings it quiets", as: "id", opt: true },
  { path: "effect.quiets_total", label: "Findings it quiets today", as: "int", opt: true },
  { path: "effect.ceiling", label: "Most it may quiet in any run", as: "int", opt: true },
];

function claim(prefix: string, label: string): FieldSpec[] {
  return [
    { path: `${prefix}.credential_id`, label: `${label}: id`, as: "b64", claim: true },
    { path: `${prefix}.alg`, label: `${label}: algorithm`, as: "alg", claim: true },
    { path: `${prefix}.spki`, label: `${label}: public key`, as: "b64", claim: true },
    { path: `${prefix}.aaguid`, label: `${label}: model id (as the key reports)`, as: "aaguid", claim: true },
    { path: `${prefix}.label`, label: `${label}: label`, as: "text", opt: true, claim: true },
  ];
}

function firstKeeper(): FieldSpec[] {
  return [
    { path: "keeper.keeper_id", label: "First approver's id", as: "keeper" },
    { path: "keeper.email_hmac", label: "First approver's email (keyed hash)", as: "hex" },
    { path: "keeper.display", label: "First approver's name", as: "text" },
    ...claim("keeper.credentials[]", "Passkey {n}"),
  ];
}

// The `witness.bind` extension: the courier and address keys, the seed and the keepers' role.
function WITNESS_KEYS(prefix: string): FieldSpec[] {
  return [
    { path: `${prefix}courier_spki`, label: "Sending key", as: "b64" },
    { path: `${prefix}address_spki`, label: "Address key", as: "b64" },
    { path: `${prefix}seed_sha256`, label: "Seed stack (hash)", as: "hex" },
    { path: `${prefix}keeper_role_arn`, label: "Approvers' role in the Watchdog account", as: "role_arn" },
  ];
}

const CHANNEL_ROLE_WORDS: Readonly<Record<string, string>> = {
  alarm: "Alarms",
  notice: "Notices to one approver",
  report: "Reports",
};

// The resilience kinds. The Witness acts on these; the warrant says what each one makes it do. The reasons of
// case.close and case.downgrade (kinds/case-close.ts); the reader decides which kind takes which.
const CASE_REASON_WORDS: Readonly<Record<string, string>> = {
  resolved: "dealt with",
  false_positive: "a false alarm",
  authorised: "authorized work",
  duplicate: "a duplicate of another case",
  unconfirmed: "not confirmed",
};

// A night watch order. The fixed parts (the two triggers, offspring only, 15 minutes, the origin held) are in its
// sentence; every field it signs is a row.
const NIGHT_WATCH_WORDS: KindWords = {
  sentence:
    "Start night watch {name} until {expires}: freeze only what a principal made in the last 15 minutes that nothing has used, and hold the principal for an approver.",
  fields: [
    { path: "subtype", label: "Kind of order", as: "enum", words: { night_watch: "Night watch" } },
    { path: "name", label: "Order", as: "token" },
    {
      path: "window.mode",
      label: "When",
      as: "enum",
      words: { always: "At any hour", nightly: "Only in the night window" },
    },
    { path: "window.start", label: "Window opens", as: "token", opt: true },
    { path: "window.end", label: "Window closes", as: "token", opt: true },
    { path: "window.time_zone", label: "Time zone", as: "time_zone", opt: true },
    { path: "scope.accounts[]", label: "Accounts", as: "account" },
    { path: "scope.regions[]", label: "Regions", as: "id" },
    {
      path: "may_contain.roles[].arn",
      label: "May freeze role {n} when it made them: ARN",
      as: "token",
      empty: "Roles it may freeze when they made them",
    },
    { path: "may_contain.roles[].unique_id", label: "May freeze role {n}: id", as: "id", opt: true },
    {
      path: "may_contain.users[].arn",
      label: "May freeze user {n} when it made them: ARN",
      as: "token",
      empty: "Users it may freeze when they made them",
    },
    { path: "may_contain.users[].unique_id", label: "May freeze user {n}: id", as: "id", opt: true },
    { path: "automation[]", label: "Automation that never triggers a freeze", as: "token", opt: true },
    { path: "max_per_night", label: "Most firings a night", as: "int" },
    { path: "max_targets", label: "Most targets a firing", as: "int" },
    { path: "class", label: "Class", as: "enum", words: { standard: "Standard", critical: "Critical" } },
    { path: "not_before", label: "Starts", as: "date" },
    { path: "rehearse_until", label: "Rehearses until", as: "date" },
    { path: "expires", label: "Ends", as: "date" },
  ],
};

// A managed order: what it does is its template's, named by id, version and digest; every bound it signs is a row.
const MANAGED_WORDS: KindWords = {
  sentence:
    "Start the managed standing order {template.id} until {expires}: Defend acts on its own only as this template says, within the bounds below.",
  fields: [
    { path: "subtype", label: "Kind of order", as: "enum", words: { managed: "Managed template" } },
    { path: "template.id", label: "Template", as: "id" },
    { path: "template.version", label: "Template version", as: "int" },
    { path: "template.sha256", label: "Template (hash)", as: "hex" },
    { path: "template.release", label: "From release", as: "id" },
    { path: "scope.accounts[]", label: "Accounts", as: "account" },
    { path: "scope.regions[]", label: "Regions", as: "id" },
    { path: "exclude.principals[]", label: "Callers that never set it off", as: "token", opt: true },
    { path: "exclude.paths[]", label: "Paths it never acts on", as: "token", opt: true },
    { path: "protect[]", label: "Also protected for this order", as: "id", opt: true },
    { path: "origin.mode", label: "Caller who made them", as: "enum", words: { never: "Never", listed: "If listed" } },
    { path: "origin.roles[].arn", label: "May act on role {n}: ARN", as: "token", empty: "Roles it may act on" },
    { path: "origin.roles[].unique_id", label: "May act on role {n}: id", as: "id", opt: true },
    { path: "origin.users[].arn", label: "May act on user {n}: ARN", as: "token", empty: "Users it may act on" },
    { path: "origin.users[].unique_id", label: "May act on user {n}: id", as: "id", opt: true },
    { path: "caps.per_hour", label: "Most activations an hour", as: "int" },
    { path: "caps.per_activation", label: "Most targets an activation", as: "int" },
    { path: "caps.live", label: "Most acts in force at once", as: "int" },
    { path: "class", label: "Class", as: "enum", words: { standard: "Standard", critical: "Critical" } },
    { path: "box_s", label: "Each act lasts (seconds)", as: "int" },
    { path: "undo", label: "Undo", as: "enum", words: { box_end: "When its time is up, or by a signed undo" } },
    { path: "not_before", label: "Starts", as: "date" },
    { path: "rehearse_until", label: "Rehearses until", as: "date" },
    { path: "expires", label: "Ends", as: "date" },
  ],
};

const RESILIENCE_KINDS: Readonly<Partial<Record<AuthorityKind, KindWords>>> = {
  "witness.change": {
    sentence:
      "Change the Watchdog's code to the one in an adopted release, on a runtime supported until {runtime_until}.",
    fields: [
      { path: "release_sha256", label: "Release (hash)", as: "hex" },
      { path: "zip_sha256", label: "Watchdog code (hash)", as: "hex" },
      { path: "template_sha256", label: "Watchdog template (hash)", as: "hex" },
      { path: "duty_sha256", label: "Duty selftest digest", as: "hex" },
      { path: "runtime_version_arn", label: "Runtime version", as: "id" },
      { path: "runtime_until", label: "Runtime supported until", as: "date" },
    ],
  },
  "witness.channels": {
    sentence: {
      by: "@class",
      cases: {
        loud: "Add a Pager email.",
        root: "Change where the Watchdog sends alarms, notices and reports.",
        _: "Set where the Watchdog sends alarms, notices and reports.",
      },
    },
    fields: [
      { path: "channels[].channel_id", label: "Channel {n}: id", as: "id" },
      { path: "channels[].role", label: "Channel {n}: carries", as: "enum", words: CHANNEL_ROLE_WORDS },
      {
        path: "channels[].kind",
        label: "Channel {n}: kind",
        as: "enum",
        words: { email: "Email", webhook: "Webhook" },
      },
      { path: "channels[].fp", label: "Channel {n}: address (fingerprint)", as: "hex" },
      {
        path: "channels[].format",
        label: "Channel {n}: format",
        as: "enum",
        words: { chat: "Chat", json: "JSON" },
        opt: true,
      },
      { path: "channels[].events", label: "Channel {n}: events", as: "channel-events", opt: true },
      { path: "channels[].keeper_id", label: "Channel {n}: approver", as: "keeper", opt: true },
      { path: "channels[].confirm", label: "Channel {n}: confirmation address", as: "bool", opt: true },
      { path: "channel_deployment.v", label: "Alert deployment format", as: "int", opt: true },
      { path: "channel_deployment.release_sha256", label: "Alert deployment release (hash)", as: "hex", opt: true },
      { path: "channel_deployment.intent_sha256", label: "Alert deployment plan (hash)", as: "hex", opt: true },
      { path: "channel_deployment.before_sha256", label: "Prior alert deployment (hash)", as: "hex", opt: true },
      { path: "channel_deployment.nonce", label: "Alert deployment nonce", as: "hex", opt: true },
      { path: "channel_deployment.placements[].id", label: "Alert placement {n}: id", as: "token", opt: true },
      { path: "channel_deployment.placements[].slot", label: "Alert placement {n}: slot", as: "token", opt: true },
      { path: "channel_deployment.sealed[].id", label: "Sealed alert placement {n}: id", as: "token", opt: true },
      { path: "channel_deployment.sealed[].token", label: "Sealed alert placement {n}: token", as: "b64", opt: true },
    ],
  },
  "witness.test": {
    sentence: "Send one labelled test message to the selected alert route.",
    fields: [{ path: "route", label: "Alert route", as: "enum", words: ALERT_TEST_ROUTE_WORDS }],
  },
  "witness.ack": {
    sentence: "Acknowledge the Watchdog's letter of {letter_date}.",
    fields: [
      { path: "letter_date", label: "Letter of", as: "id" },
      { path: "seal", label: "Seal of the letter", as: "text" },
    ],
  },
  "ember.drill": {
    sentence: "Dry run on {#h Decoy} as one principal, on {not_before}, for at most 30 minutes.",
    fields: [
      { path: "h[]", label: "Decoys (hash)", as: "hex" },
      { path: "principal_arn_sha256", label: "Drilling principal (hash)", as: "hex" },
      { path: "not_before", label: "Starts", as: "date" },
      { path: "not_after", label: "Ends", as: "date" },
    ],
  },
  "ember.except": {
    sentence: "Let one principal read Decoy values without an alarm, until {expires}.",
    fields: [
      { path: "principal_arn_sha256", label: "Principal (hash)", as: "hex" },
      { path: "h", label: "Decoys (hash), or all", as: "ember-hashes" },
      { path: "expires", label: "Ends", as: "date" },
    ],
  },
  "baseline.accept": {
    sentence: {
      by: "dimension",
      cases: {
        region: "Teach Warden that this region is normal for {principal_h} for 400 days.",
        network: "Teach Warden that this network is normal for {principal_h} for 400 days.",
        api_family: "Teach Warden that this kind of call is normal for {principal_h} for 400 days.",
        ua_class: "Teach Warden that this client is normal for {principal_h} for 400 days.",
        hour: "Teach Warden that this hour of the week is normal for {principal_h} for 400 days.",
        tier: "Teach Warden that this privilege use is normal for {principal_h} for 400 days.",
      },
    },
    fields: [
      { path: "principal_h", label: "Principal (keyed hash)", as: "id" },
      {
        path: "dimension",
        label: "Dimension",
        as: "enum",
        words: {
          region: "Region",
          network: "Network",
          api_family: "Kind of call",
          ua_class: "Client",
          hour: "Hour of the week (UTC, Monday 000)",
          tier: "Privilege tier",
        },
      },
      { path: "value", label: "Value", as: "id" },
      { path: "cites[]", label: "Finding {n}", as: "id" },
      { path: "reason", label: "Why", as: "text" },
    ],
  },
  "cluster.enrol": {
    sentence: "Trust the inside view of cluster {name} in account {account}.",
    fields: [
      { path: "account", label: "Account", as: "account" },
      { path: "region", label: "Region", as: "id" },
      { path: "name", label: "Cluster", as: "id" },
      { path: "arn", label: "Cluster ARN", as: "cluster_arn" },
      { path: "uid", label: "Cluster id (kube-system)", as: "id" },
      { path: "role_arn", label: "Reader role", as: "role_arn" },
      { path: "sign_key_arn", label: "Signing key", as: "id" },
      { path: "spki", label: "Signing public key", as: "b64" },
      { path: "mac_key_arn", label: "Keyed-hash key", as: "id" },
      { path: "max_age_minutes", label: "Oldest view accepted (minutes)", as: "int" },
      { path: "field_policy_accept[]", label: "Field policies accepted (hash)", as: "hex" },
    ],
  },
  "cluster.rekey": {
    sentence: "Trust a new signing key for cluster {uid}.",
    fields: [
      { path: "uid", label: "Cluster id (kube-system)", as: "id" },
      { path: "sign_key_arn", label: "Signing key", as: "id" },
      { path: "spki", label: "Signing public key", as: "b64" },
    ],
  },
  "cluster.unenrol": {
    sentence: "Stop trusting the inside view of {#uid cluster}, now.",
    fields: [
      { path: "uid[]", label: "Cluster ids (kube-system)", as: "id" },
      { path: "reason", label: "Reason", as: "token" },
    ],
  },
  "chain.acknowledge": {
    sentence: "Acknowledge one fork in the {fork.profile} run chain.",
    fields: [
      { path: "fork.profile", label: "Run profile", as: "enum", words: { full: "full", log: "log" } },
      { path: "fork.run_ids[]", label: "Runs that fork", as: "id" },
      { path: "reason", label: "Reason", as: "text" },
    ],
  },
  // Cases.
  "case.close": {
    sentence: "Close case {case_id} as seen up to {through}; anything recorded later opens it again.",
    fields: [
      { path: "case_id", label: "Case", as: "hex" },
      { path: "case_sha256", label: "Case record seen (hash)", as: "hex" },
      { path: "through", label: "Seen through", as: "date" },
      { path: "reason", label: "Reason", as: "enum", words: CASE_REASON_WORDS },
    ],
  },
  "case.downgrade": {
    sentence: "Lower case {case_id} to suspected as seen up to {through}; a sign recorded later can raise it again.",
    fields: [
      { path: "case_id", label: "Case", as: "hex" },
      { path: "case_sha256", label: "Case record seen (hash)", as: "hex" },
      { path: "through", label: "Seen through", as: "date" },
      { path: "reason", label: "Reason", as: "enum", words: CASE_REASON_WORDS },
    ],
  },
  // Proof (kinds/proof.ts): a test run's order, its signed statement, its publication, and the two ways to stop them.
  "proof.order": {
    sentence:
      "Allow test run {run_id} in {#scope.accounts account} from {not_before} to {expires}: a role made for the run carries out the script whose hash is below, reads the names of the account's IAM users, roles and policies, and creates throwaway users, keys and roles under its own path, none able to do anything, for your standing orders to act on; its calls are recorded in CloudTrail and cannot be taken back, and nothing becomes public unless you sign that separately.",
    fields: [
      { path: "run_id", label: "Run", as: "id" },
      { path: "pack_sha256", label: "Script (hash)", as: "hex" },
      { path: "boundary_sha256", label: "Permissions of the run's role (hash)", as: "hex" },
      { path: "change_set_sha256", label: "Stack the run creates (hash)", as: "hex" },
      { path: "scope.accounts[]", label: "Accounts", as: "account" },
      { path: "scope.regions[]", label: "Regions", as: "id" },
      { path: "scope.clusters[]", label: "Clusters", as: "token", opt: true },
      { path: "ceiling_usd_cents", label: "Cost ceiling (US cents)", as: "int" },
      { path: "lake_line_cents", label: "CloudTrail Lake ingestion, counted inside the ceiling (US cents)", as: "int" },
      { path: "scan_interval_s", label: "Scan interval in the window (seconds)", as: "int" },
      {
        path: "anchor",
        label: "Anchored by",
        as: "enum",
        words: { lake: "CloudTrail Lake", trail: "The trail, with log-file validation" },
      },
      { path: "not_before", label: "Starts", as: "date" },
      { path: "expires", label: "Ends", as: "date" },
    ],
  },
  "proof.seal": {
    sentence: "Sign the statement of the test run ordered at record {ref.seq}: once signed, it cannot be changed.",
    fields: [
      { path: "ref.seq", label: "Order record", as: "int" },
      { path: "ref.body_sha256", label: "Order record hash", as: "hex" },
      { path: "statement_sha256", label: "Statement (hash), not public unless you publish it", as: "hex" },
    ],
  },
  "proof.publish": {
    sentence:
      "Publish the statement signed at record {ref.seq} to Warden's public log ({level}): anyone can then read its results, the domain it names and its date, and check its signature; the file also carries the signed order and statement records in full: your AWS account id, Region, install id, approvers' ids, signing host and note; it can be taken back later, but copies already made cannot.",
    fields: [
      { path: "ref.seq", label: "Statement record", as: "int" },
      { path: "ref.body_sha256", label: "Statement record hash", as: "hex" },
      { path: "statement_sha256", label: "Statement (hash)", as: "hex" },
      { path: "level", label: "Who sees it", as: "enum", words: { public: "public", shared: "shared" } },
    ],
  },
  "proof.end": {
    sentence: "End the test run ordered at record {ref.seq}, now.",
    fields: [
      { path: "ref.seq", label: "Order record", as: "int" },
      { path: "ref.body_sha256", label: "Order record hash", as: "hex" },
    ],
  },
  "proof.withdraw": {
    sentence: "Take back the publication at record {ref.seq}: its public page says so once this is sent to the log.",
    fields: [
      { path: "ref.seq", label: "Publication record", as: "int" },
      { path: "ref.body_sha256", label: "Publication record hash", as: "hex" },
      {
        path: "reason",
        label: "Reason",
        as: "enum",
        words: {
          pack_withdrawn: "the test script was taken back",
          estate_changed: "the environment changed",
          superseded: "a newer result replaces it",
          keeper_choice: "an approver's choice",
        },
      },
    ],
  },
};

// An install setting shown as "" is empty or not shown; `max` 4096 is genesis.ts MAX_SHOWN.
const BLANK = { hash: "install.params[].value_sha256", empty: "Empty", hidden: "Not shown" };
const REMOVAL_SENTENCE = "Remove this Warden install as an expected event.";

const KINDS: Readonly<Partial<Record<AuthorityKind, KindWords>>> = {
  "keeper.invite": {
    sentence: "Invite {person.display} to approve changes, until {expires}.",
    fields: [
      { path: "person.keeper_id", label: "New approver's id", as: "keeper" },
      { path: "person.email_hmac", label: "New approver's email (keyed hash)", as: "hex" },
      { path: "person.display", label: "New approver's name", as: "text" },
      { path: "expires", label: "Invitation ends", as: "date" },
    ],
  },
  "keeper.accept": {
    sentence: "Join as an approver with {#credentials passkey}.",
    pre: "Join as an approver with the passkeys you make now.",
    heading: "The invitation",
    fields: [...refAs("Invitation"), ...claim("credentials[]", "Passkey {n}")],
  },
  "keeper.confirm": {
    sentence: "Confirm a new approver's {#spki_sha256 passkey}, after comparing every fingerprint with them.",
    heading: "The passkeys being confirmed",
    fields: [...refAs("Enrolment"), { path: "spki_sha256[]", label: "Fingerprints compared", as: "hex" }],
  },
  "keeper.remove": {
    sentence: {
      by: "reason",
      cases: {
        left: "Remove approver {keeper_id}, who has left.",
        lost_keys: "Remove approver {keeper_id}, who has lost their keys.",
        compromised:
          "Remove approver {keeper_id} as compromised, and end every quieting decision and order they made or approved.",
      },
    },
    fields: [
      { path: "keeper_id", label: "Approver removed", as: "keeper" },
      {
        path: "reason",
        label: "Why",
        as: "enum",
        words: { left: "Left", lost_keys: "Lost their keys", compromised: "Compromised" },
      },
    ],
  },
  "credential.add": {
    sentence: "Add a passkey to your approver.",
    pre: "Add a passkey to your approver.",
    fields: claim("credential", "New passkey"),
  },
  "credential.revoke": {
    sentence: {
      by: "@class",
      cases: {
        restraint: "Revoke your passkey for good.",
        root: "Revoke another approver's passkey for good.",
        _: "Revoke a passkey for good.",
      },
    },
    fields: [
      { path: "credential_id", label: "Passkey id", as: "b64" },
      { path: "spki_sha256", label: "Fingerprint", as: "hex" },
      { path: "reason", label: "Reason", as: "text" },
    ],
  },
  "credential.freeze": {
    sentence: {
      by: "@class",
      cases: {
        restraint: "Freeze your passkey for 72 hours; until then it can only take power away.",
        standdown: "Freeze another approver's passkey for 72 hours; until then it can only take power away.",
        _: "Freeze a passkey for 72 hours; until then it can only take power away.",
      },
    },
    fields: [
      { path: "credential_id", label: "Passkey id", as: "b64" },
      { path: "reason", label: "Why", as: "enum", words: { lost: "Lost", stolen: "Stolen", suspect: "Suspected" } },
    ],
  },
  "quorum.set": {
    sentence:
      "Set the approvals needed: {quorum.quiet} to quiet, {quorum.access} for access, {quorum.root} for who decides, {quorum.defend} for Defend.",
    fields: [
      { path: "quorum.quiet", label: "Approvals to quiet", as: "int" },
      { path: "quorum.access", label: "Approvals for access", as: "int" },
      { path: "quorum.root", label: "Approvals for who decides", as: "int" },
      { path: "quorum.defend", label: "Approvals for Defend", as: "int" },
    ],
  },
  "trust.restrict": {
    sentence: "Refuse passkeys of {#deny_aaguids authenticator model}.",
    fields: [{ path: "deny_aaguids[]", label: "Refused model ids", as: "aaguid" }],
  },
  "recovery.set": {
    sentence: "Set the recovery wait to {lock_days} days.",
    fields: [
      { path: "lock_days", label: "Recovery wait (days)", as: "int" },
      { path: "commitment", label: "Recovery code (hash)", as: "hex", opt: true, nullable: true },
    ],
  },
  "witness.bind": {
    sentence: "Bind the Watchdog in account {account_id}, region {region}.",
    fields: [
      { path: "account_id", label: "Watchdog account", as: "account" },
      { path: "region", label: "Watchdog region", as: "id" },
      { path: "checkpoint_spki", label: "Checkpoint key", as: "b64" },
      { path: "notice_policy_sha256", label: "Notice policy (hash)", as: "hex" },
      ...WITNESS_KEYS(""),
    ],
  },
  "people.set": {
    sentence: {
      by: "role",
      cases: { viewer: "Let {display} read the console.", none: "Remove {display}'s access to the console." },
    },
    fields: [
      { path: "email_hmac", label: "Email (keyed hash)", as: "hex" },
      { path: "display", label: "Name", as: "text" },
      { path: "role", label: "Access", as: "enum", words: { viewer: "Can read the console", none: "None" } },
    ],
  },
  "policy.change": {
    sentence: {
      by: "change.op",
      cases: {
        set: "{change.key}: {@value}.",
        add: "{change.key}: add {@item}.",
        remove: "{change.key}: remove {@item}.",
        unset: "{change.key}: clear {change.subject}.",
      },
    },
    fields: [
      { path: "change.key", label: "Setting", as: "policykey" },
      {
        path: "change.op",
        label: "Change",
        as: "enum",
        words: { set: "Set", add: "Add", remove: "Remove", unset: "Clear" },
      },
      { path: "change.subject", label: "For", as: "token", opt: true },
      { path: "change.value", label: "Value", as: "policyvalue", opt: true, max: 16_384 },
      { path: "reason", label: "Reason", as: "text" },
      { path: "expires", label: "Ends", as: "date", opt: true },
      ...EFFECT,
      { path: "stack_deployment.v", label: "Stack deployment format", as: "int", opt: true },
      {
        path: "stack_deployment.apply",
        label: "Stack changes on approval",
        as: "json",
        opt: true,
        max: MAX_RECORD_BYTES,
      },
      {
        path: "stack_deployment.expiry",
        label: "Stack changes at expiry",
        as: "json",
        opt: true,
        nullable: true,
        max: MAX_RECORD_BYTES,
      },
      { path: "member_deployment", label: "Reviewed member deployment commitments", as: "json", opt: true },
    ],
  },
  suppress: {
    sentence: "Suppress one finding of rule {target.rule_id} for up to {expires|days}, until {expires}.",
    fields: [
      { path: "target.rule_id", label: "Rule", as: "id" },
      { path: "target.fingerprint", label: "Finding fingerprint", as: "hex" },
      { path: "target.ahash", label: "Asset hash", as: "hex" },
      { path: "target.max_severity", label: "Up to severity", as: "enum", words: SEVERITY },
      { path: "target.finding_id", label: "Finding", as: "id" },
      { path: "target.check", label: "Check", as: "id", opt: true },
      { path: "target.component_sha256", label: "Component hash", as: "hex", opt: true },
      {
        path: "reason_code",
        label: "Kind of reason",
        as: "enum",
        opt: true,
        words: {
          documented_exception: "A documented exception",
          false_positive: "A false positive",
          accepted_risk: "An accepted risk",
          compensating_control: "A compensating control",
          not_affected: "Not affected",
          withdrawn_by_source: "Withdrawn by its source",
          private_package: "A private package, bound to the component hash",
        },
      },
      { path: "reason", label: "Reason", as: "text" },
      { path: "expires", label: "Ends", as: "date" },
      { path: "read_counter_evidence", label: "Read the counter-evidence", as: "bool", opt: true },
      ...EFFECT,
    ],
  },
  accept_class: {
    sentence: "Let rule {class.rule_id} pass wherever these facts hold, until {expires}.",
    fields: [
      { path: "class.rule_id", label: "Rule", as: "id" },
      { path: "class.facts", label: "Fact", as: "map" },
      { path: "class.max_severity", label: "Up to severity", as: "enum", words: SEVERITY },
      { path: "reason", label: "Reason", as: "text" },
      { path: "expires", label: "Ends", as: "date" },
      ...EFFECT,
    ],
  },
  "pass.extend": {
    sentence: "Let one more finding, {finding.id}, pass under record {ref.seq}.",
    heading: "The pass it extends",
    fields: [
      ...REF,
      { path: "finding.id", label: "Finding", as: "id" },
      { path: "finding.fingerprint", label: "Finding fingerprint", as: "hex" },
      { path: "finding.ahash", label: "Asset hash", as: "hex" },
      { path: "finding.severity", label: "Severity", as: "enum", words: SEVERITY },
      ...EFFECT,
    ],
  },
  "secret.stage": {
    sentence: "Stage {secret}.",
    fields: [
      {
        path: "secret",
        label: "Secret",
        as: "enum",
        words: {
          // The value behind a webhook channel's fingerprint; the channel itself is a witness.channels entry.
          notify_address: "a webhook address",
          webhook_signing_key: "a webhook signing key",
        },
      },
      { path: "value_id", label: "Secret id", as: "id" },
      { path: "fingerprint", label: "Fingerprint", as: "hex" },
    ],
  },
  // Every Defend field is rendered, so the signer and the notice to the owner address list classes, scope, hold modes,
  // the release keyset and every setting, break-glass identities included.
  "defend.enable": {
    sentence: "Let Warden act in your accounts and clusters: {classes}.",
    fields: [
      {
        path: "classes[]",
        label: "Kinds of action",
        as: "enum",
        words: { identity: "identity", contain: "containment", exposure: "exposure" },
      },
      { path: "scope.accounts[]", label: "Accounts", as: "account" },
      { path: "scope.clusters[]", label: "Clusters", as: "token", opt: true },
      { path: "hold", label: "Hold mode per account", as: "json", max: MAX_RECORD_BYTES },
      { path: "release_keyset_sha256", label: "Release keyset", as: "hex" },
      { path: "settings", label: "Limits, protected and break-glass identities", as: "json", max: MAX_RECORD_BYTES },
      { path: "defend_deployment.v", label: "Deployment format", as: "int", opt: true },
      {
        path: "defend_deployment.stage",
        label: "Deployment stage",
        as: "enum",
        words: { prepare: "Prepare the network", activate: "Activate Defend" },
        opt: true,
      },
      { path: "defend_deployment.release_sha256", label: "Release digest", as: "hex", opt: true },
      { path: "defend_deployment.retained_member_review", label: "Member review digest", as: "hex", opt: true },
      { path: "defend_deployment.retained_stack_id", label: "Retained Defend stack", as: "token", opt: true },
      { path: "defend_deployment.plan_id", label: "Defend plan", as: "hex", opt: true },
      { path: "defend_deployment.deployment_intents_sha256", label: "Exact deployment digest", as: "hex", opt: true },
      { path: "defend_deployment.expires", label: "Deployment approval ends", as: "date", opt: true },
      { path: "defend_deployment.preparation_sha256", label: "First approval", as: "hex", opt: true },
      { path: "defend_deployment.outputs.DefendVpcId", label: "Defend VPC", as: "token", opt: true },
      { path: "defend_deployment.outputs.DefendEip", label: "Defend public IP", as: "token", opt: true },
      { path: "defend_deployment.outputs.DefendStsVpce", label: "Defend STS endpoint", as: "token", opt: true },
      { path: "defend_deployment.outputs.DefendS3Vpce", label: "Defend S3 endpoint", as: "token", opt: true },
      { path: "defend_deployment.outputs.DefendStsVpceDns", label: "Defend STS endpoint DNS", as: "token", opt: true },
      {
        path: "defend_deployment.outputs.VerifierSecurityGroupId",
        label: "Verifier security group",
        as: "token",
        opt: true,
      },
      { path: "member_deployment", label: "Reviewed member deployment commitments", as: "json", opt: true },
    ],
  },
  "defend.disable": {
    sentence: "Turn Defend off.",
    fields: [
      { path: "member_deployment", label: "Reviewed member deployment commitments", as: "json", opt: true },
      {
        path: "local_deployment",
        label: "Reviewed local stacks to turn off",
        as: "json",
        opt: true,
        max: MAX_RECORD_BYTES,
      },
    ],
  },
  "defend.pause": { sentence: "Pause Defend now.", fields: [{ path: "reason", label: "Reason", as: "text" }] },
  "defend.resume": {
    sentence: "Resume Defend.",
    fields: [],
  },
  "defend.order_end": {
    sentence: "End the standing order at record {ref.seq}.",
    fields: [
      { path: "ref.seq", label: "Order record", as: "int" },
      { path: "ref.body_sha256", label: "Order record hash", as: "hex" },
    ],
  },
  "defend.order_review": {
    sentence:
      "I opened the rehearsal report of the standing order at record {ref.seq}: {report.would_fire} would-have-fired events. Let it act.",
    fields: [
      { path: "ref.seq", label: "Order record", as: "int" },
      { path: "ref.body_sha256", label: "Order record hash", as: "hex" },
      { path: "report.would_fire", label: "Would-have-fired events in the report", as: "int" },
      { path: "report.sha256", label: "Report hash", as: "hex" },
    ],
  },
  "license.install": {
    sentence: "Install a license.",
    fields: [{ path: "license", label: "License", as: "licence" }],
  },
  approve: { sentence: "Approve record {ref.seq}.", heading: "You are approving", fields: REF },
  withdraw: {
    variant: {
      by: "all_waiting",
      boolean: true,
      cases: {
        true: {
          sentence: "Cancel all your waiting records before they take effect.",
          fields: [{ path: "all_waiting", label: "Cancel all waiting", as: "bool" }],
        },
      },
    },
    sentence: "Cancel your own record {ref.seq} before it takes effect.",
    heading: "The record you are canceling",
    fields: REF,
  },
  veto: {
    sentence: "Cancel record {ref.seq} before it takes effect.",
    heading: "The record you are canceling",
    fields: [...REF, { path: "reason", label: "Reason", as: "text" }],
  },
  countermand: {
    sentence: "Undo record {ref.seq}, which lowered a defense or canceled a change.",
    heading: "The record you are undoing",
    fields: REF,
  },
  revoke: { sentence: "End record {ref.seq}.", heading: "The record you are ending", fields: REF },
  genesis: {
    sentence: "Set up who approves changes, with {keeper.display} as the first approver.",
    pre: "Set up who approves changes, with the passkeys you make now.",
    fields: [
      { path: "setup.code", label: "Setup code", as: "setup", opt: true },
      { path: "setup.commitment", label: "Setup commitment", as: "hex", opt: true },
      { path: "setup.confirmed", label: "Setup confirmation (hash)", as: "hex", opt: true },
      // The owner address the launcher bound into the commitment, as its fingerprint under the setup code (genesis.ts).
      { path: "setup.owner_fp", label: "Owner address (fingerprint)", as: "hex", opt: true },
      { path: "install.signing_rp_id", label: "Signing host", as: "host" },
      { path: "install.signing_origin", label: "Signing origin", as: "origin" },
      { path: "install.console_origin", label: "Console origin", as: "origin" },
      { path: "install.authority_bucket", label: "Ledger bucket", as: "bucket" },
      { path: "install.hub.account_id", label: "Hub account", as: "account", opt: true },
      { path: "install.hub.home_region", label: "Home Region", as: "id", opt: true },
      { path: "install.hub.cluster_arn", label: "Warden's cluster", as: "token", opt: true, nullable: true },
      { path: "install.hub.install_id", label: "Install id", as: "id", opt: true },
      { path: "install.release.version", label: "Release", as: "token" },
      { path: "install.release.release_sha256", label: "Release (hash)", as: "hex" },
      { path: "install.release.kernel_sha256", label: "Kernel (hash)", as: "hex" },
      // The release's sequence number, the keeper-parameter snapshot and the accepted gaps, as readGenesis reads them
      // (genesis.ts); without them no genesis the kernel admits could be shown.
      { path: "install.release.seq", label: "Release sequence", as: "int" },
      {
        path: "install.release.fold_rules[]",
        label: "Ledger rules in force",
        as: "token",
        opt: true,
        notes: { label: "What this rule does", by: FOLD_RULE_WORDS },
      },
      { path: "install.params[].stack", label: "Setting {n}: stack", as: "id", empty: "Install settings" },
      { path: "install.params[].name", label: "Setting {n}: name", as: "id", opt: true },
      { path: "install.params[].value_sha256", label: "Setting {n}: value (hash)", as: "hex", opt: true },
      { path: "install.params[].shown", label: "Setting {n}: value", as: "text", opt: true, max: 4096, blank: BLANK },
      { path: "install.accepted_gaps[]", label: "Accepted gaps", as: "id", opt: true },
      ...firstKeeper(),
      { path: "people[].email_hmac", label: "Reader {n}: email (keyed hash)", as: "hex", empty: "People who may read" },
      { path: "people[].display", label: "Reader {n}: name", as: "text", opt: true },
      {
        path: "people[].role",
        label: "Reader {n}: access",
        as: "enum",
        opt: true,
        words: { viewer: "Can read the console" },
      },
      { path: "quorum.quiet", label: "Approvals to quiet", as: "int" },
      { path: "quorum.access", label: "Approvals for access", as: "int" },
      { path: "quorum.root", label: "Approvals for who decides", as: "int" },
      { path: "quorum.defend", label: "Approvals for Defend", as: "int" },
      { path: "recovery.lock_days", label: "Recovery wait (days)", as: "int" },
      { path: "recovery.commitment", label: "Recovery code (hash)", as: "hex", opt: true, nullable: true },
      {
        path: "signing.ml_dsa_87_v1",
        label: "ML-DSA keys (parameter set 87) and first required epoch",
        as: "json",
        opt: true,
        max: MAX_GENESIS_RECORD_BYTES,
      },
      { path: "signing.notice_hold", label: "Hold every notice for review", as: "bool" },
      { path: "license", label: "License", as: "licence", nullable: true },
      {
        path: "baseline",
        label: "Starting policy",
        as: "enum",
        words: { "defaults-v1": "Warden's defaults, version 1" },
      },
      { path: "witness.account_id", label: "Watchdog account", as: "account", opt: true },
      { path: "witness.region", label: "Watchdog region", as: "id", opt: true },
      { path: "witness.checkpoint_spki", label: "Watchdog checkpoint key", as: "b64", opt: true },
      { path: "witness.notice_policy_sha256", label: "Watchdog notice policy (hash)", as: "hex", opt: true },
      ...WITNESS_KEYS("witness.").map((f) => ({
        ...f,
        label: `Watchdog ${f.label.toLowerCase()}`,
        opt: true as const,
      })),
      { path: "channels", label: "Notice channels", as: "json", opt: true, max: MAX_GENESIS_RECORD_BYTES },
      { path: "assurance", label: "How approval is set up", as: "json", opt: true, max: MAX_GENESIS_RECORD_BYTES },
      // The settings onboarding chose, each a policy.change the fold judges.
      { path: "policy", label: "Settings chosen at setup", as: "json", opt: true, max: MAX_GENESIS_RECORD_BYTES },
      { path: "defend", label: "Defend, turned on now", as: "json", opt: true, max: MAX_GENESIS_RECORD_BYTES },
      {
        path: "defend_deployment.facts.deploy_assumers",
        label: "Roles that may use the deployment role",
        as: "json",
        opt: true,
        max: MAX_GENESIS_RECORD_BYTES,
      },
      {
        path: "defend_deployment.facts.path_targets",
        label: "Measured deployment targets",
        as: "json",
        opt: true,
        max: MAX_GENESIS_RECORD_BYTES,
      },
      {
        path: "defend_deployment.facts.path_access",
        label: "Deployment path access (account root always has access)",
        as: "json",
        opt: true,
        max: MAX_GENESIS_RECORD_BYTES,
      },
      {
        path: "defend_deployment.facts.alarm_targets",
        label: "Alarm destinations",
        as: "json",
        opt: true,
        max: MAX_GENESIS_RECORD_BYTES,
      },
      { path: "defend_deployment.facts.concurrency", label: "Concurrency", as: "token", opt: true },
      {
        path: "defend_deployment.facts.network",
        label: "Network deployment facts",
        as: "json",
        opt: true,
        max: MAX_GENESIS_RECORD_BYTES,
      },
      { path: "defend_deployment.sha256", label: "Deployment facts (hash)", as: "hex", opt: true },
      { path: "egress.hosts[]", label: "Hosts it may reach", as: "host", opt: true },
      { path: "model", label: "Model", as: "json", opt: true, max: MAX_GENESIS_RECORD_BYTES },
      { path: "invite.keeper_id", label: "Co-founder's id", as: "keeper", opt: true },
      { path: "invite.email_hmac", label: "Co-founder's email (keyed hash)", as: "hex", opt: true },
      { path: "invite.display", label: "Co-founder invited", as: "text", opt: true },
      { path: "clusters", label: "Clusters", as: "json", opt: true, max: MAX_GENESIS_RECORD_BYTES },
      { path: "carry.generation", label: "Policy carried from generation", as: "int", opt: true },
      { path: "carry.head_sha256", label: "Carried policy head (hash)", as: "hex", opt: true },
    ],
  },
  regenesis: {
    sentence: "Start approvals over, with {keeper.display} as the first approver.",
    pre: "Start approvals over, with the passkeys you make now.",
    fields: [
      { path: "recovery.code", label: "Recovery code", as: "token" },
      ...firstKeeper(),
      { path: "reason", label: "Reason", as: "text" },
      {
        path: "carry",
        label: "Policy",
        as: "enum",
        words: { policy: "Carry the policy in effect", none: "Start from the defaults" },
      },
    ],
  },
  "release.adopt": {
    // A restraining adoption of the adopted release only turns its ledger rules on; its sentence says the foreclosure.
    sentence: {
      by: "@class",
      cases: {
        restraint: FOLD_RULES_FORECLOSE,
        root: "Adopt Warden release {version}.",
        _: "Adopt Warden release {version}.",
      },
    },
    fields: [
      { path: "version", label: "Release", as: "token" },
      { path: "release_sha256", label: "Release (hash)", as: "hex" },
      { path: "kernel_sha256", label: "Kernel (hash)", as: "hex" },
      { path: "deployment_intents_sha256", label: "Deployment plans (hash)", as: "hex", opt: true },
      { path: "guards.verifier", label: "Verifier (hash)", as: "hex", opt: true },
      { path: "guards.fence_writer", label: "Session cutoff writer (hash)", as: "hex", opt: true },
      { path: "guards.enclave", label: "Enclave image (hash)", as: "hex", opt: true },
      {
        path: "fold_rules[]",
        label: "Ledger rules in force",
        as: "token",
        opt: true,
        notes: { label: "What this rule does", by: FOLD_RULE_WORDS },
      },
      { path: "trust.roots", label: "Hardware roots (hash)", as: "hex" },
      { path: "trust.license_keys", label: "License keys (hash)", as: "hex" },
      { path: "trust.never_quiet", label: "Never-quiet list (hash)", as: "hex" },
      { path: "trust.defaults", label: "Defaults (hash)", as: "hex" },
      { path: "trust.floors", label: "Floors (hash)", as: "hex" },
      { path: "trust.duties", label: "Watchdog duties (hash)", as: "hex" },
      // Distribution's form: present together or not at all; the kernel reads exactly one form.
      { path: "seq", label: "Release sequence", as: "int", opt: true },
      { path: "root_serial", label: "Root serial", as: "int", opt: true },
      { path: "counted_kids[]", label: "Release keys counted", as: "token", opt: true },
      { path: "capabilities_sha256", label: "Capabilities (hash)", as: "hex", opt: true },
      { path: "capabilities_defend_sha256", label: "Defend capabilities (hash)", as: "hex", opt: true },
      { path: "detection_sha256", label: "Detection (hash)", as: "hex", opt: true },
      { path: "params_sha256", label: "Parameters (hash)", as: "hex", opt: true },
      { path: "derived_sha256", label: "What the install service derived (hash)", as: "hex", opt: true },
      { path: "trust_paths", label: "Trust-path files (hashes)", as: "json", opt: true, max: 8000 },
      { path: "capability_delta[]", label: "What it may do that it could not", as: "text", opt: true },
      { path: "detection_delta[]", label: "What it detects differently", as: "text", opt: true },
      { path: "source_delta_sha256", label: "Source changes (hash)", as: "hex", opt: true },
      { path: "from", label: "Replaces", as: "json", opt: true, nullable: true },
      { path: "rollback", label: "Goes back to an earlier release", as: "bool", opt: true },
      { path: "below_floor", label: "Goes below the rollback floor", as: "bool", opt: true },
    ],
  },
  // Distribution.
  "install.params": {
    sentence: {
      by: "@class",
      cases: {
        restraint: "Narrow install settings of an adopted release.",
        loud: "Change install settings of an adopted release.",
        quiet: "Change install settings in a way that can hide or delay detection.",
        root: "Change install settings that widen what can change Warden.",
        _: "Change install settings of an adopted release.",
      },
    },
    fields: [
      { path: "release_sha256", label: "Release (hash)", as: "hex" },
      { path: "deployment_intents_sha256", label: "Deployment plans (hash)", as: "hex", opt: true },
      { path: "changes[].stack", label: "Setting {n}: stack", as: "id" },
      { path: "deployment_intent", label: "Exact deployment plan", as: "json", opt: true, max: 16_384 },
      { path: "deployment_intents", label: "Exact deployment plans", as: "json", opt: true, max: 32_772 },
      {
        path: "changes[].name",
        label: "Setting {n}: name",
        as: "id",
        notes: {
          label: "Setting {n}: who is told",
          by: { OwnerEmail: "The old address is mailed about this change while it waits." },
        },
      },
      {
        path: "changes[].before_sha256",
        label: "Setting {n}: value before (hash)",
        as: "hex",
        clear: { label: "Setting {n}: value before", none: "Not shown", empty: "Empty" },
      },
      { path: "changes[].after_sha256", label: "Setting {n}: value after (hash)", as: "hex" },
      { path: "changes[].shown", label: "Setting {n}: value after", as: "text", nullable: true },
      {
        path: "changes[].effect",
        label: "Setting {n}: effect",
        as: "enum",
        words: {
          widens: "Widens what can change Warden",
          quiets: "Can hide or delay detection",
          narrows: "Narrows",
          louder: "Louder",
          neutral: "Neither wider nor quieter",
        },
      },
      { path: "expires", label: "Ends", as: "date", nullable: true },
    ],
  },
  "install.decommission": {
    sentence: REMOVAL_SENTENCE,
    fields: [
      { path: "release_sha256", label: "Release (hash)", as: "hex" },
      { path: "stack_targets", label: "Removal stack", as: "removalstacks", opt: true },
      { path: "stack_digest", label: "Removal stacks (hash)", as: "hex", opt: true },
      {
        path: "reason",
        label: "Why",
        as: "enum",
        words: { replace: "Replace it", retire: "Retire it", compromised: "It is compromised" },
      },
      { path: "not_before", label: "Not before", as: "instant" },
      { path: "expires", label: "Expires", as: "instant" },
    ],
  },
  "defend.settings": {
    sentence: "Change what Defend may do and to whom.",
    fields: [
      { path: "limits", label: "Limits", as: "json", opt: true, max: MAX_SETTING_BYTES },
      { path: "protected_add", label: "Protect", as: "json", opt: true, max: MAX_SETTING_BYTES },
      { path: "protected_remove", label: "Stop protecting", as: "json", opt: true, max: MAX_SETTING_BYTES },
      {
        path: "crown_jewel_accounts",
        label: "Crown-jewel accounts",
        as: "json",
        opt: true,
        max: MAX_SETTING_BYTES,
      },
      { path: "block_sets", label: "Provision WAF block sets", as: "json", opt: true, max: MAX_SETTING_BYTES },
      { path: "raise_class", label: "Raise the class of", as: "json", opt: true, max: MAX_SETTING_BYTES },
      {
        path: "estate_egress",
        label: "Egress Defend may use",
        as: "json",
        opt: true,
        max: MAX_SETTING_BYTES,
      },
      { path: "breakglass", label: "Break-glass identities", as: "json", opt: true, max: MAX_SETTING_BYTES },
      {
        path: "wardensec_node_groups",
        label: "Warden's node groups",
        as: "json",
        opt: true,
        max: MAX_SETTING_BYTES,
      },
      {
        path: "deploy_assumers",
        label: "Roles that may use the deploy role",
        as: "json",
        opt: true,
        max: MAX_SETTING_BYTES,
      },
    ],
  },
  "defend.order": {
    variant: { by: "subtype", cases: { night_watch: NIGHT_WATCH_WORDS, managed: MANAGED_WORDS } },
    sentence: "Issue a standing order.",
    fields: [],
  },
  ...RESILIENCE_KINDS,
};

/** Every kind the warrant renders today. */
export const RENDERED_KINDS: readonly AuthorityKind[] = Object.freeze(Object.keys(KINDS) as AuthorityKind[]);

const CLASS_WORDS: Readonly<Record<AuthorityClass, string>> = {
  restraint: "This only takes power away. It never waits.",
  standdown: "This lowers Warden's own defense at once.",
  loud: "This only makes Warden louder.",
  "quiet.narrow": "This quiets one finding and nothing else.",
  quiet: "This makes Warden quieter.",
  access: "This lets more people read, or stages a secret.",
  root: "This changes who approves, with which passkeys, or what Warden trusts.",
  defend: "This changes what Warden may do in your accounts and clusters.",
  countermand: "This undoes one change that lowered a defense.",
};

// Kinds whose class words would mislead: what the record does to a signed order, said in place of its class's words.
const KIND_CLASS_WORDS: Readonly<Partial<Record<AuthorityKind, string>>> = {
  "defend.order_review": "This lets a signed order act without asking.",
  "defend.order_end": "This stops a signed order from acting, which lowers Warden's own defense at once.",
};

// The class each effect of an `install.params` change asks for (kinds/install-params.ts), and those classes, weakest
// first. The effects are signed, so a class weaker than the strongest of them is never the record's.
const PARAM_CLASSES: Readonly<Record<string, AuthorityClass>> = {
  narrows: "restraint",
  neutral: "loud",
  louder: "loud",
  quiets: "quiet",
  widens: "root",
};
const PARAM_RANK: readonly AuthorityClass[] = ["restraint", "loud", "quiet", "root"];

const FLOATS: readonly AuthorityClass[] = AUTHORITY_CLASSES.filter((c) => FLOORS.classes[c].floats);
const VETOABLE: readonly AuthorityClass[] = AUTHORITY_CLASSES.filter((c) => FLOORS.classes[c].veto);

// The waiting rows each kind can wait in each class it can take.
function lockRowsOf(): Readonly<Record<string, Readonly<Record<string, readonly LockRowId[]>>>> {
  const out: Record<string, Record<string, LockRowId[]>> = {};
  for (const kind of RENDERED_KINDS) {
    const byClass: Record<string, LockRowId[]> = {};
    for (const cls of KIND_CLASSES[kind]) {
      if (cls === "special") {
        byClass[cls] = ["none"];
        continue;
      }
      const rows = new Set<LockRowId>(LOCK_FACT_VARIANTS.map((f) => lockRowFor(kind, cls, f)));
      byClass[cls] = [...rows].sort();
    }
    out[kind] = byClass;
  }
  return out;
}

// The signer words of each policy row that has its own, shown as the reach line of a `policy.change`: by `class`, or by
// `class:token` where the token is the value or its `by` field.
function policyWordsOf(): Readonly<Record<string, { readonly by: string; readonly words: Record<string, string> }>> {
  const out: Record<string, { by: string; words: Record<string, string> }> = {};
  for (const key of POLICY_KEYS) {
    const row = POLICY_KEY_TABLE[key];
    if (row?.words !== undefined) out[key] = { by: row.word_by ?? "", words: { ...row.words } };
  }
  return out;
}

function locksOf(): Readonly<Record<string, readonly [number, number]>> {
  const out: Record<string, [number, number]> = {};
  for (const row of LOCK_ROWS) out[row] = [FLOORS.locks[row].lock_s, FLOORS.locks[row].solo_lock_s];
  return out;
}

// ---------------------------------------------------------------------------------------------------------------
// each setting in plain words. The headline and the value sentence of every policy row
// are data (data/setting-words.json): the console's Settings page and this warrant read the same table through the
// same few lines below, and the signer's page script ports them, so a setting is named alike wherever it is shown.
// A format is one of a closed set of `f` words; a row with no format of its own reads through `plain`. Only text
// is made here: nothing signed, hashed or folded reads it.

type SwJson = Json;
interface SettingFormat {
  readonly f: string;
  readonly [k: string]: unknown;
}
interface SettingWordsFile {
  readonly version: 1;
  readonly headlines: Readonly<Record<string, string>>;
  readonly formats: Readonly<Record<string, SettingFormat>>;
  readonly tables: Readonly<Record<string, Readonly<Record<string, string>>>>;
  readonly words: Readonly<Record<string, string>> & {
    readonly durations: readonly (readonly [number, string, string])[];
    readonly months_short: readonly string[];
  };
}

/** The setting words, as the kernel and the signer read them. */
export const SETTING_WORDS: SettingWordsFile = deepFreeze(settingWordsFile as unknown as SettingWordsFile);

/** The closed set of format words; a test holds every row's format to one of them. */
export const SETTING_FORMATS = Object.freeze([
  "plain",
  "on_off",
  "lock_waits",
  "caps",
  "cognito_pool",
  "yes_no",
  "words",
  "scope",
  "interval",
  "suffix",
  "duration",
  "number",
  "when",
  "flowlogs",
  "gb",
  "count",
  "list",
  "rule_status",
  "custom_rules",
  "models",
  "cents",
  "count_list",
  "obs_endpoint",
  "obs_labels",
  "capital",
  "otlp",
  "empty_or_plain",
  "export_targets",
  "present",
  "percent",
  "field",
] as const);

const SW_MAX_ITEMS = 6;
const SW_ARN_NAME = /^arn:[^:]+:eks:([^:]*):([0-9]*):cluster\/(.+)$/;
const SW_UTC = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):[0-9]{2}Z$/;

function swW(name: string): string {
  const w = SETTING_WORDS.words as unknown as Readonly<Record<string, unknown>>;
  const v = w[name];
  return typeof v === "string" ? v : "";
}

function swTpl(template: string, vars: Readonly<Record<string, string>>): string {
  return template.replace(/\{([a-z_]+)\}/g, (m, k: string) => (Object.hasOwn(vars, k) ? (vars[k] as string) : m));
}

function swNum(v: SwJson | undefined): number {
  return typeof v === "number" ? v : Number.NaN;
}

function swStr(v: SwJson | undefined): string {
  return typeof v === "string" ? v : "";
}

function swFields(v: SwJson | undefined): Readonly<Record<string, SwJson>> {
  return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Readonly<Record<string, SwJson>>) : {};
}

function swStrings(v: SwJson | undefined): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
}

function swLookup(table: Readonly<Record<string, string>> | undefined, k: string): string | null {
  return table !== undefined && Object.hasOwn(table, k) ? (table[k] as string) : null;
}

/** A whole number with thousands separators, the same in every locale. */
export function settingNumberWords(n: number): string {
  return Number.isInteger(n) ? String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",") : String(n);
}

/** "a", "a and b", "a, b and c"; past six, unless `full`, "a, b, c, d, e, f and 3 more". */
export function settingListWords(items: readonly string[], none: string, full: boolean): string {
  if (items.length === 0) return none;
  if (!full && items.length > SW_MAX_ITEMS) {
    return `${items.slice(0, SW_MAX_ITEMS).join(", ")} ${swTpl(swW("more"), { n: String(items.length - SW_MAX_ITEMS) })}`;
  }
  if (items.length === 1) return items[0] as string;
  return `${items.slice(0, -1).join(", ")}${swW("and")}${items[items.length - 1] as string}`;
}

function swCapital(s: string): string {
  return s === "" ? s : `${s.charAt(0).toUpperCase()}${s.slice(1)}`;
}

function swPlural(n: number, one: string, many: string): string {
  return `${settingNumberWords(n)} ${n === 1 ? one : many}`;
}

/** A number of seconds in words: "15 minutes", "1 day", "1 hour 30 minutes". */
export function settingDurationWords(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return swW("none");
  const parts: string[] = [];
  let s = Math.floor(seconds);
  for (const [size, one, many] of SETTING_WORDS.words.durations) {
    if (s >= size) {
      parts.push(swPlural(Math.floor(s / size), one, many));
      s %= size;
    }
  }
  return parts.length === 0 ? swW("zero_minutes") : parts.slice(0, 2).join(" ");
}

/** How often, from an interval in seconds: "Every day", "Every hour", "Every 6 hours". */
export function settingEveryWords(seconds: number): string {
  if (seconds === 86_400) return swW("every_day");
  if (seconds === 3600) return swW("every_hour");
  if (seconds > 0 && seconds % 3600 === 0) return swTpl(swW("every_hours"), { n: String(seconds / 3600) });
  return swTpl(swW("every"), { d: settingDurationWords(seconds) });
}

/** Whole cents as dollars: 1500 is "$15.00". */
export function settingDollarWords(cents: number): string {
  const whole = Math.floor(cents / 100);
  return `$${settingNumberWords(whole)}.${String(Math.abs(cents % 100)).padStart(2, "0")}`;
}

/** Thousandths as a percentage: 950 is "95%", 955 is "95.5%". */
export function settingPercentWords(permille: number): string {
  return `${permille % 10 === 0 ? String(permille / 10) : (permille / 10).toFixed(1)}%`;
}

function swScalar(v: SwJson): string {
  if (v === null) return swW("none");
  if (typeof v === "boolean") return v ? swW("yes") : swW("no");
  if (typeof v === "number") return settingNumberWords(v);
  if (typeof v === "string") return v;
  const n = Array.isArray(v) ? v.length : Object.keys(v).length;
  return n === 0 ? swW("none") : swPlural(n, swW("entry"), swW("entries"));
}

/** A field name in words: the table's word for a builder word, otherwise its own words. */
export function settingFieldWords(name: string): string {
  return swLookup(SETTING_WORDS.tables.field, name) ?? name.split("_").join(" ");
}

/** Any value in one sentence, for a row with no format of its own: never raw JSON and never "key: value". */
export function settingPlainWords(v: SwJson, full: boolean): string {
  if (Array.isArray(v)) {
    if (v.every((x) => x === null || typeof x !== "object")) {
      return settingListWords(v.map(swScalar), swW("none"), full);
    }
    return swPlural(v.length, swW("entry"), swW("entries"));
  }
  if (typeof v === "object" && v !== null) {
    const keys = Object.keys(v);
    if (keys.length === 0) return swW("none");
    const said = keys.map((k) => {
      const x = (v as Readonly<Record<string, SwJson>>)[k] as SwJson;
      const value = Array.isArray(x) ? settingListWords(x.map(swScalar), swW("none"), full) : swScalar(x);
      return swTpl(swW("field_is"), { field: settingFieldWords(k), value });
    });
    const max = full ? said.length : SW_MAX_ITEMS;
    const shown = said.slice(0, max).join("; ");
    return swCapital(keys.length > max ? `${shown} ${swTpl(swW("more"), { n: String(keys.length - max) })}` : shown);
  }
  return swScalar(v);
}

function swWhen(iso: SwJson | undefined): string | null {
  const s = swStr(iso);
  const m = SW_UTC.exec(s);
  if (m === null || parseUtcSeconds(s) === null) return null;
  const day = `${Number(m[3])} ${SETTING_WORDS.words.months_short[Number(m[2]) - 1] ?? ""} ${m[1]}`;
  return swTpl(swW("when"), { hm: `${m[4]}:${m[5]}`, day });
}

function swGb(v: SwJson | undefined, per: string): string {
  return swTpl(swW("gb"), { n: settingNumberWords(swNum(v)), per });
}

function swOpt(fmt: SettingFormat, k: string): string {
  const v = fmt[k];
  return typeof v === "string" ? v : "";
}

/** One value by one format. `policy` is every key's value now, for a sentence that names another key's value. */
function swFormat(fmt: SettingFormat, v: SwJson, policy: Readonly<Record<string, SwJson>>, full: boolean): string {
  const T = SETTING_WORDS.tables;
  const table = T[swOpt(fmt, "table")];
  const none = typeof fmt.none === "string" ? fmt.none : swW("none");
  switch (fmt.f) {
    case "lock_waits":
    case "caps":
    case "cognito_pool": {
      const entries = Object.entries(swFields(v)).map(([subject, item]) => {
        const label = swLookup(table, subject) ?? subject;
        if (fmt.f === "cognito_pool") {
          const pool = swFields(item);
          const fields = ["self_signup", "auth_flows", "tier_min"]
            .filter((k) => Object.hasOwn(pool, k))
            .map(
              (k) =>
                `${swW(k)}: ${k === "auth_flows" ? settingListWords(swStrings(pool[k]), swW("none"), full) : swScalar(pool[k] as SwJson)}`,
            );
          return `${label} (${fields.join(", ") || none})`;
        }
        const value =
          fmt.f === "lock_waits"
            ? settingDurationWords(swNum(item))
            : swTpl(swW("cap_day"), { n: settingNumberWords(swNum(item)) });
        return `${label}: ${value}`;
      });
      return settingListWords(entries, none, full);
    }
    case "on_off":
      return v === true ? swW("on") : swW("off");
    case "yes_no":
      return v === true ? swW("yes") : swW("no");
    case "words":
      return swLookup(table, swStr(v)) ?? swScalar(v);
    case "scope": {
      const list = swOpt(fmt, "list");
      const f = swFields(v);
      const items = swStrings(f[list]).map((x) => {
        const arn = SW_ARN_NAME.exec(x);
        if (arn === null) return x;
        // The warrant names the account and Region too: two clusters may share a name.
        return full ? `${arn[3]} (${arn[2]}, ${arn[1]})` : (arn[3] ?? x);
      });
      const said = settingListWords(items, swW("none"), full);
      if (f.mode === "only") return swTpl(swW("only_scope"), { items: said });
      if (f.mode === "except") return swTpl(swW("except_scope"), { list, items: said });
      return swTpl(swW("all_scope"), { list });
    }
    case "interval": {
      const key = swOpt(fmt, "anchor");
      if (!Object.hasOwn(policy, key)) return settingEveryWords(swNum(v));
      const anchor = swStr(policy[key]) || "00:00";
      return swNum(v) === 86_400
        ? swTpl(swW("at_anchor"), { anchor })
        : swTpl(swW("from_anchor"), { every: settingEveryWords(swNum(v)), anchor });
    }
    case "suffix":
      return `${swStr(v)}${swOpt(fmt, "post")}`;
    case "duration":
      return settingDurationWords(swNum(v));
    case "number":
      return `${settingNumberWords(swNum(v))}${swOpt(fmt, "post")}`;
    case "when": {
      const field = swOpt(fmt, "field");
      const t = swWhen(field === "" ? v : swFields(v)[field]);
      return t === null ? none : swTpl(swOpt(fmt, "said"), { t });
    }
    case "flowlogs": {
      const f = swFields(v);
      if (f.on !== true) return swW("off");
      const regions = swStrings(f.regions);
      const where =
        regions.length === 0 ? "" : swTpl(swW("flowlogs_in"), { regions: settingListWords(regions, none, full) });
      return swTpl(swW("flowlogs_on"), { where, gb: swGb(f.max_gb_per_run, swOpt(fmt, "per")) });
    }
    case "gb":
      return `${swOpt(fmt, "pre")}${swGb(v, swOpt(fmt, "per"))}`;
    case "count":
      return `${swOpt(fmt, "pre")}${swPlural(swNum(v), swOpt(fmt, "one"), swOpt(fmt, "many"))}${swOpt(fmt, "post")}`;
    case "list": {
      const items = swStrings(v).map((x) => swLookup(table, x) ?? x);
      const said = settingListWords(items, none, full);
      return fmt.capital === true ? swCapital(said) : said;
    }
    case "rule_status": {
      const f = swFields(v);
      const rules = Object.keys(f);
      if (rules.length === 0) return swW("rule_status_none");
      return swCapital(
        settingListWords(
          rules.map((rule) => swTpl(f[rule] === "shadow" ? swW("rule_shadow") : swW("rule_on"), { rule })),
          none,
          full,
        ),
      );
    }
    case "custom_rules": {
      // Customer rules: the id, status and the entry's severity; never the keeper's title or body.
      const f = swFields(v);
      const rules = Object.keys(f);
      if (rules.length === 0) return swW("custom_rules_none");
      return swCapital(
        settingListWords(
          rules.map((rule) => {
            const e = swFields(f[rule]);
            const word = e.status === "live" ? swW("custom_rule_live") : swW("custom_rule_shadow");
            return swTpl(word, { rule, severity: swStr(e.severity) });
          }),
          none,
          full,
        ),
      );
    }
    case "models": {
      const f = swFields(v);
      const roles = Object.keys(f);
      if (roles.length === 0) return swW("models_none");
      return swCapital(
        roles
          .map((role) =>
            f[role] === "off"
              ? swTpl(swW("model_off"), { role })
              : swTpl(swW("model_uses"), { role, model: swStr(f[role]) }),
          )
          .join("; "),
      );
    }
    case "cents":
      return `${settingDollarWords(swNum(v))} ${swOpt(fmt, "per")}`;
    case "count_list": {
      const n = swStrings(v).length;
      return n === 0 ? none : swPlural(n, swOpt(fmt, "one"), swOpt(fmt, "many"));
    }
    case "obs_endpoint": {
      const f = swFields(v);
      const families = swStrings(f.families);
      if (families.length === 0 && f.health_json !== true) return swW("off");
      const health = f.health_json === true ? swW("endpoint_health") : "";
      return swTpl(swW("endpoint_on"), { families: settingListWords(families, swW("endpoint_none"), full), health });
    }
    case "obs_labels": {
      const f = swFields(v);
      const scopes = T.obs_scope;
      const by = [...(f.rules === true ? [swW("by_rule")] : []), ...(f.orders === true ? [swW("by_order")] : [])];
      return [swLookup(scopes, swStr(f.scope)) ?? swLookup(scopes, "none") ?? "", ...by].join(", ");
    }
    case "capital":
      return swCapital(swStr(v));
    case "otlp": {
      const signals = swStrings(swFields(v).signals);
      return signals.length === 0
        ? swW("off")
        : swTpl(swW("otlp_on"), { signals: settingListWords(signals, none, full) });
    }
    case "empty_or_plain": {
      const empty = Array.isArray(v) ? v.length === 0 : Object.keys(swFields(v)).length === 0;
      return empty ? none : settingPlainWords(v, full);
    }
    case "export_targets":
      return Array.isArray(v) && v.length > 0
        ? swTpl(swW("export_to"), {
            targets: settingListWords(
              v.map((t) => swStr(swFields(t).id) || swW("export_unnamed")),
              none,
              full,
            ),
          })
        : swW("export_none");
    case "present":
      return v === null ? none : swOpt(fmt, "some");
    case "percent":
      return typeof v === "number" ? settingPercentWords(v) : settingPlainWords(v, full);
    case "field":
      return swStr(swFields(v)[swOpt(fmt, "field")]) || settingPlainWords(v, full);
    default:
      return settingPlainWords(v, full);
  }
}

function swFormatOf(key: string): SettingFormat {
  const F = SETTING_WORDS.formats;
  return Object.hasOwn(F, key) ? (F[key] as SettingFormat) : { f: "plain" };
}

/** A setting's headline; the key itself for a key with none (a test holds every row to one). */
export function settingHeadline(key: string): string {
  return swLookup(SETTING_WORDS.headlines, key) ?? key;
}

/**
 * A setting's value in one sentence. `full` lists every item (the warrant: what is signed is shown whole); the
 * Settings page folds a long list after six.
 */
export function settingValueText(
  key: string,
  v: SwJson,
  policy: Readonly<Record<string, SwJson>> = {},
  full = false,
): string {
  return swFormat(swFormatOf(key), v, policy, full);
}

/** One item a list setting adds or removes, in words. */
export function settingItemText(key: string, x: SwJson, full = false): string {
  const fmt = swFormatOf(key);
  const item = fmt.item;
  if (typeof item === "object" && item !== null && typeof (item as SettingFormat).f === "string") {
    return swFormat(item as SettingFormat, x, {}, full);
  }
  const t = swLookup(SETTING_WORDS.tables[swOpt(fmt, "table")], swStr(x));
  return t ?? settingPlainWords(x, full);
}

/**
 * Every word and table the warrant uses, as plain JSON. The signer's page script receives exactly this, so the
 * kernel and the page fill in the same words.
 */
type ScalarPolicyCheck = {
  readonly check: Extract<CheckSpec, { kind: "bool" | "enum" | "int" }>;
  readonly ops: readonly PolicyOp[];
  readonly subjects: readonly (string | boolean)[] | null;
};

function scalarPolicyChecks(): Readonly<Record<string, ScalarPolicyCheck>> {
  return Object.fromEntries(
    Object.entries(POLICY_KEY_TABLE).flatMap(([key, row]) => {
      const check = checkSpec(row.check);
      if (check === null || (check.kind !== "int" && check.kind !== "bool" && check.kind !== "enum")) return [];
      const subject = checkSpec(row.subject);
      if (row.shape === "map" && subject?.kind !== "enum") return [];
      return [
        [
          key,
          { check, ops: SHAPE_OPS[row.shape], subjects: subject?.kind === "enum" ? subject.values : null },
        ] as const,
      ];
    }),
  );
}

const POLICY_TEXT_PATTERNS: Readonly<Record<string, RegExp>> = {
  "agent.standing_rules": /^[^<>`\r\n]+$/,
  "allowlists.image_registries": /^[a-z0-9.-]+(:[0-9]+)?$/,
  "allowlists.intentionally_public_buckets": /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/,
  "assets.public_by_design": /^[A-Za-z0-9:/_.*+=@-]{1,2048}$/,
  "assets.sensitive_buckets": /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/,
  "assets.signing_apis":
    /^arn:aws(?:-[a-z]+)*:execute-api:(?:\*|[a-z]{2}(?:-[a-z]+)+-[0-9]):[0-9]{12}:[a-z0-9]{10}(?:\/\S{1,1024})?$/,
  "digest.timezone": /^(?:UTC|[A-Z][A-Za-z_]+(?:\/[A-Z][A-Za-z0-9_+-]+){1,2})$/,
  "guardduty.empty_region_exceptions": /^\d{12}:[a-z]{2}(-[a-z]+)+-[0-9]$/,
  "kubernetes.crd_groups": /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/,
  "scan.anchor_utc": /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/,
};

function textPolicyChecks(): Readonly<Record<string, { pattern: string; max: number; ops: readonly PolicyOp[] }>> {
  return Object.fromEntries(
    Object.entries(POLICY_TEXT_PATTERNS).map(([key, pattern]) => {
      const row = POLICY_KEY_TABLE[key];
      const spec = checkSpec(row?.check);
      if (row === undefined || spec?.kind !== "text" || row.shape === "map")
        throw new Error(`bad signer text policy row ${key}`);
      return [key, { pattern: pattern.source, max: spec.max, ops: SHAPE_OPS[row.shape] }];
    }),
  );
}

const SCOPE_POLICY = {
  "scope.accounts": {
    field: "accounts",
    count: 1000,
    width: 12,
    modes: ["all", "only", "except"],
    item: /^\d{12}$/.source,
  },
  "scope.regions": {
    field: "regions",
    count: 64,
    width: 32,
    modes: ["all", "only"],
    item: /^[a-z]{2}(?:-[a-z]+)+-[0-9]$/.source,
  },
  "scope.clusters": {
    field: "clusters",
    count: 200,
    width: 256,
    modes: ["all", "only", "except"],
    item: /^arn:aws(?:-[a-z]+)*:eks:[a-z]{2}(?:-[a-z]+)+-[0-9]:[0-9]{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/
      .source,
  },
} as const;

interface PolicyObjectDisplay {
  readonly field: string | null;
  readonly unit: string;
  readonly patterns: Readonly<Record<string, string>>;
  readonly subject?: string;
  readonly rule?: "nonempty_match" | "review_window" | "nonempty_export";
  readonly nullable?: boolean;
  readonly overrides?: Readonly<Record<string, CheckSpec>>;
  readonly date_or_time?: readonly string[];
}
const ROLE_ARN_PATTERN =
  /^arn:aws:iam::[0-9]{12}:(?:role|user)\/(?:[\x21-\x29\x2B-\x3E\x40-\x7E]{1,510}\/)?[A-Za-z0-9+=,.@_-]{1,64}$/.source;
const POLICY_REASON_PATTERN = /^[^\r\n]+$/.source;
const POLICY_TAG_PATTERN = /^[^=\s]{1,128}=[^\s]{0,256}$/.source;
const POLICY_OBJECT_BOUNDS: Readonly<Record<string, PolicyObjectDisplay>> = {
  "observe.endpoint": { field: "families", unit: "families", patterns: {} },
  "observe.labels": { field: null, unit: "fields", patterns: {} },
  "sensors.flowlogs": {
    field: "regions",
    unit: "regions",
    patterns: { "regions[]": /^[a-z]{2}(?:-[a-z]+)+-[0-9]$/.source },
  },
  "rules.vendor_pack": {
    field: "sha256",
    unit: "hexadecimal characters",
    patterns: { sha256: /^[0-9a-f]{64}$/.source },
    nullable: true,
  },
  "cognito.pools": {
    field: "auth_flows",
    unit: "flows",
    patterns: { "auth_flows[]": /^ALLOW_[A-Z_]+$/.source },
    subject: /^[a-z]{2}(-[a-z]+)+-[0-9]_[A-Za-z0-9]{5,}$/.source,
  },
  revocations: { field: "id", unit: "characters", patterns: { id: /^[A-Za-z0-9:/_.*+=@-]{1,2048}$/.source } },
  "assets.classes": {
    field: "match.tag",
    unit: "UTF-16 code units",
    rule: "nonempty_match",
    patterns: {
      "match.arn_pattern": /^arn:[a-z-]+:[a-z0-9-]*:[a-z0-9-]*:[0-9*]*:[^\s]{1,1024}$/.source,
      "match.tag": POLICY_TAG_PATTERN,
    },
  },
  "allowlists.known_external_accounts": {
    field: "reason",
    unit: "UTF-16 code units",
    patterns: { id: /^[0-9]{12}$/.source, reason: POLICY_REASON_PATTERN },
    date_or_time: ["expires"],
  },
  "allowlists.weak_imds_asgs": {
    field: "asg_or_lt_tag",
    unit: "UTF-16 code units",
    patterns: { asg_or_lt_tag: POLICY_TAG_PATTERN },
  },
  "allowlists.dormant_by_design": {
    field: "reason",
    unit: "UTF-16 code units",
    rule: "review_window",
    patterns: { arn: ROLE_ARN_PATTERN, owner: /^[A-Za-z0-9_.:/*+=-]{1,128}$/.source, reason: POLICY_REASON_PATTERN },
  },
  "allowlists.cluster_admins": {
    field: "reason",
    unit: "UTF-16 code units",
    rule: "review_window",
    patterns: { arn: ROLE_ARN_PATTERN, owner: /^[A-Za-z0-9_.:/*+=-]{1,128}$/.source, reason: POLICY_REASON_PATTERN },
  },
  "observe.unit_prices": { field: "unit", unit: "characters", patterns: { unit: /^[a-z][a-z0-9_]{0,63}$/.source } },
  "export.targets": {
    field: "formats",
    unit: "formats",
    rule: "nonempty_export",
    patterns: {},
    overrides: {
      formats: { kind: "array", max: EXPORT_FORMATS.length, item: { kind: "enum", values: EXPORT_FORMATS } },
      content: { kind: "array", max: EXPORT_CONTENT.length, item: { kind: "enum", values: EXPORT_CONTENT } },
    },
  },
};
type PolicyObjectSpec = Extract<CheckSpec, { kind: "object" }>;
function objectSpecAt(root: CheckSpec | null | undefined, path: string): CheckSpec | null | undefined {
  let spec = root;
  for (const key of path.split(".")) {
    if (spec?.kind !== "object") return undefined;
    spec = Object.hasOwn(spec.required, key) ? spec.required[key] : spec.optional[key];
  }
  return spec;
}

function objectPolicyChecks() {
  return Object.fromEntries(
    Object.entries(POLICY_OBJECT_BOUNDS).map(([key, bounds]) => {
      const row = POLICY_KEY_TABLE[key];
      const fromReader = checkSpec(row?.check);
      if (row === undefined || fromReader?.kind !== "object") throw new Error(`bad signer object policy row ${key}`);
      const spec: PolicyObjectSpec = { ...fromReader, required: { ...fromReader.required, ...bounds.overrides } };
      const measured = bounds.field === null ? null : objectSpecAt(spec, bounds.field);
      if (measured !== null && measured?.kind !== "array" && measured?.kind !== "text")
        throw new Error(`bad signer measured field ${key}`);
      const subject = checkSpec(row.subject);
      if (row.shape === "map" && (subject?.kind !== "text" || bounds.subject === undefined))
        throw new Error(`bad signer policy subject ${key}`);
      const max = measured === null ? Object.keys(spec.required).length : measured.max;
      return [
        key,
        { ...bounds, spec, max, ops: SHAPE_OPS[row.shape], subject_max: subject?.kind === "text" ? subject.max : null },
      ] as const;
    }),
  );
}

const UNION_POLICY_KEYS = [
  "agents.models",
  "agents.model_target",
  "assets.embers",
  "assurance.away_until",
  "dns.providers",
  "intel.advisories.sbom_admin_account",
  "observe.otlp",
  "scan.paused",
  "allowlists.deployer_principals",
  "network.org_egress_cidrs",
  "rules.status",
] as const;

const POLICY_MODEL_IDS = [
  ...new Set(
    Object.values(AGENT_MODEL_ALLOW).flatMap((ids) =>
      ids.flatMap((base) => {
        const serving = AGENT_MODEL_SERVING[base];
        return serving === undefined || serving.global === null
          ? [base, ...Object.keys(serving?.profiles ?? {})]
          : [base, ...Object.keys(serving.profiles), serving.global.id];
      }),
    ),
  ),
];

export const WARRANT_DATA = deepFreeze({
  kinds: KINDS,
  scalar_policy: scalarPolicyChecks(),
  text_policy: textPolicyChecks(),
  scope_policy: SCOPE_POLICY,
  object_policy: objectPolicyChecks(),
  union_policy_keys: UNION_POLICY_KEYS,
  policy_model_ids: POLICY_MODEL_IDS,
  policy_model_roles: AGENT_ROLES,
  policy_model_off: MODEL_OFF,
  policy_model_target_resources: MODEL_TARGET_RESOURCE_TYPES,
  policy_ember_labels: EMBER_LABELS,
  policy_ember_limit: MAX_EMBERS,
  policy_otlp_signals: OTLP_SIGNALS,
  ordinary_record_bytes: MAX_RECORD_BYTES,
  size_label: "Size",
  deployment_tuple_limit: 2,
  install_intent_chars: 16_384,
  genesis_channel_limit: MAX_CHANNELS,
  genesis_cluster_limits: {
    count: MAX_GENESIS_CLUSTERS,
    max_age: CLUSTER_MAX_AGE_MINUTES,
    field_policies: MAX_FIELD_POLICIES,
    spki_prefix: P256_SPKI_PREFIX,
  },
  planner_host_chars: 253,
  planner_slug_chars: 128,
  genesis_deployment_limits: {
    deploy_assumers: { count: MAX_DEPLOY_ASSUMERS, unit: "identities" },
    path_targets: { count: 2048, unit: "targets" },
    path_access: { count: 2048, unit: "access entries" },
    alarm_targets: { count: 32, unit: "destinations" },
    network: { count: 32, unit: "network facts" },
  },
  carried_policy_limits: { assurance: MAX_ASSURANCE_CHANGES, policy: MAX_POLICY_CHANGES },
  hold_modes_size: "Hold modes",
  planner_host_size: "Host size",
  planner_slug_size: "Model identifier size",
  trust_path_files: TRUST_PATH_FILES,
  trust_paths_absent_until_witness: TRUST_PATH_ABSENT_UNTIL_WITNESS,
  release_version_chars: 49,
  release_version_size: "Version size",
  member_hash_size: "64 hexadecimal characters per hash",
  record_fields: {
    ctx: "Record format",
    kind: "Record kind",
    generation: "Install generation",
    epoch: "Authority epoch",
    epoch_root: "Epoch root (hash)",
    nonce: "Record nonce",
    link: "Previous record",
    previous_hash: "Previous record (hash)",
    anchor_hash: "Anchor record (hash)",
    reference_body: "Referenced record (exact)",
  },
  defend_settings: {
    max_units: MAX_SETTING_BYTES,
    max_scope: MAX_SCOPE,
    enable_fields: DEFEND_ENABLE_FIELDS,
    max_breakglass: MAX_BREAKGLASS,
    max_deploy_assumers: MAX_DEPLOY_ASSUMERS,
    json_units: "UTF-16 code units",
    identity_units: "identities",
  },
  custom_rule: { key: "rules.custom", max_bytes: CUSTOM_BODY_MAX_BYTES, size_label: "Rule body size" },
  kind_classes: Object.fromEntries(RENDERED_KINDS.map((k) => [k, [...KIND_CLASSES[k]]])),
  class_words: CLASS_WORDS,
  kind_class_words: KIND_CLASS_WORDS,
  param_classes: PARAM_CLASSES,
  param_rank: PARAM_RANK,
  key_class_words: KEY_CLASS_WORDS,
  floats: FLOATS,
  vetoable: VETOABLE,
  locks: locksOf(),
  removal: {
    effect_max_s: FLOORS.install.decommission_effect_max_s,
    lock_cap_s: Number.isFinite(AUTHORITY_LOCK_CAP_S) ? AUTHORITY_LOCK_CAP_S : null,
    solo_min_s: lockRow("install.decommission").min_s,
    start: "Removal can start",
    end: "Removal must finish before",
    empty: "The signed expiry leaves no time to run removal after the lock.",
    bounds: "Removal runs only inside both signed bounds and the effective window.",
    conditional:
      "The window assumes the last required approval is recorded now. Each hour that approval comes later moves the approval-based start by an hour, subject to the signed bounds and any holds. The start shown is worked out from what this sheet was given; the start Warden enforces when it records the approvals is the one that binds, and it can be later.",
    unavailable:
      "The removal window is determined after the required approvals, any Witness notice or hold, and the applicable lock.",
    conditions: ["Witness hold", "Away mode", "Release floor", "Interference"],
  },
  lock_rows: lockRowsOf(),
  channel_events: [...CHANNEL_EVENTS],
  max_ember_hashes: MAX_EMBERS_PER_RECORD,
  policy_keys: [...POLICY_KEYS],
  policy_words: policyWordsOf(),
  setting_words: SETTING_WORDS,
  max_keepers: 64,
  months: [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
  ],
  lines: {
    special_class: {
      "keeper.accept": "Your passkeys hold no power until another approver confirms them.",
      genesis: "This sets up who approves changes for this install.",
      regenesis: "This starts approvals over with a new first approver, after the recovery wait.",
    },
    special_quorum: {
      "keeper.accept": "Approvals needed: none. Another approver confirms your passkeys before they count.",
      genesis: "Approvals needed: none. This is your first signature.",
      regenesis: "Approvals needed: none. Any approver's passkey can cancel it while it waits.",
    },
    special_lock: {
      "keeper.accept": "It takes effect when it is recorded.",
      genesis: "It takes effect when it is recorded.",
      regenesis: "It waits the recovery wait this install set, at least 7 days. Every approver is told first.",
    },
    census: "This makes two approvers. Two approvals will then be needed where one is today.",
    standdown_undo: "Another approver may undo it within 24 hours.",
    at_once: "It takes effect at once.",
    on_approvals: "It takes effect as soon as it has its approvals.",
    ...POLICY_LOCK_LINES,
    solo: ", a waiting period because you are the only approver",
    cancel: ", and any approver may cancel it in that time",
    narrow_blast: "At most one finding is quieted.",
    licence: "Your license does not cover this. It will not take effect until a license that does is installed.",
    // The name `witness` stays (the warrant's `witness_line`); with no Witness at launch, the line says what this release
    // does.
    witness:
      "Every approver can read what you sign in the console's Ledger, under these same check words. If it ever shows something else, freeze this key.",
  },
});

function deepFreeze<T>(v: T): T {
  if (typeof v === "object" && v !== null) {
    for (const k of Object.keys(v)) deepFreeze((v as Record<string, unknown>)[k]);
    Object.freeze(v);
  }
  return v;
}

// ---------------------------------------------------------------------------------------------------------------
// The result.

export interface WarrantRow {
  readonly label: string;
  readonly value: string;
}

/** A body's own part: its sentence and rows, and the body it refers to, one level deep. */
export interface WarrantPart {
  readonly kind: AuthorityKind;
  readonly heading: string;
  readonly sentence: string;
  readonly rows: readonly WarrantRow[];
  readonly approving: WarrantPart | null;
}

export interface Warrant extends WarrantPart {
  readonly body_sha256: string;
  readonly install_seal: Seal;
  readonly decision_seal: Seal;
  readonly class_words: string;
  /** The signed body itself settles the class. False: the class is what the console says, and is shown as that. */
  readonly class_signed: boolean;
  readonly quorum_line: string;
  readonly lock_line: string;
  readonly blast_line: string | null;
  readonly license_line: string | null;
  readonly key_class_line: string | null;
  /** A confirm that raises the census from one keeper to two says what changes. */
  readonly census_line: string | null;
  readonly witness_line: string;
  /** For an enrolment pre-body: the challenge every creation ceremony answers (enrol.ts). Otherwise null. */
  readonly enrol_challenge: string | null;
}

/** What the console worked out from its fold (on the signer page: what the console says it worked out). */
export interface WarrantFacts {
  readonly class: KindClass;
  /** Approvals needed, the signer's included. Zero for a kind with no class of its own (keeper.accept). */
  readonly quorum: number;
  /** The census K: confirmed keepers with a live or frozen credential. */
  readonly keepers: number;
  readonly lock_row: LockRowId;
  /** One keeper: the class waits its solo row. */
  readonly solo: boolean;
  /** The fold's current adoption or removal lock, including the estate's signed terms. */
  readonly lock_s?: number;
  readonly removal_projection?: RemovalProjection;
  readonly signer_key_class: KeyClass | null;
  readonly license_blocks: boolean;
  /** The genesis raw hash, for the install seal. */
  readonly install_sha256: string;
  /**
   * A `policy.change`'s key value before it, for the warrant's words ("On to Off"). Optional; when present its
   * canonical sha256 must be the body's signed `effect.before_sha256`, so it is proven, not claimed. For an
   * `install.params` it is one entry per change, in order: the clear value before, whose UTF-8 sha256 must be that
   * change's `before_sha256`, or null when it is not known.
   */
  readonly before?: Json;
}

export const DESCRIBE_REFUSALS = Object.freeze([
  "not_canonical",
  "bad_body",
  "not_rendered",
  "not_enrolling",
  "unknown_field",
  "missing_field",
  "bad_field",
  "hidden_character",
  "bad_facts",
  "ref_mismatch",
  "bad_ref_body",
] as const);
export type DescribeRefusal = (typeof DESCRIBE_REFUSALS)[number];

export type DescribeResult =
  | { readonly ok: true; readonly warrant: Warrant }
  | { readonly ok: false; readonly reason: DescribeRefusal; readonly path?: string };

// ---------------------------------------------------------------------------------------------------------------
// The code. Kept small and plain: the page script ports it line for line.

// `path`: the field that failed, as a kind's table names it; never a value.
class Refused {
  constructor(
    readonly reason: DescribeRefusal,
    readonly path?: string,
  ) {}
}

function no(reason: DescribeRefusal, path?: string): never {
  throw new Refused(reason, path);
}

type JsonObject = { readonly [k: string]: Json };

const HEADER_KEYS: readonly string[] = [
  "ctx",
  "kind",
  "instance_id",
  "hub_account_id",
  "generation",
  "epoch",
  "epoch_root",
  "link",
  "created",
  "sign_by",
  "actor",
  "nonce",
  "note",
];

/** Shape only. The ledger verifier checks the licence's issuer and signatures. */
export const HYBRID_LICENCE_TEXT =
  /^(?=.{1,16384}$)WDL2\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{86}\.[A-Za-z0-9_-]{1,64}\.[A-Za-z0-9_-]{6170}$/;
export const WARRANT_LICENCE_TEXT = new RegExp(
  `${/^WDL1\.[A-Za-z0-9_-]{1,8000}\.[A-Za-z0-9_-]{1,200}$/.source}|${HYBRID_LICENCE_TEXT.source}`,
);

export const WARRANT_IDENTIFIERS = {
  role_arn: /^arn:aws:iam::[0-9]{12}:role(\/[A-Za-z0-9+=,.@_-]{1,64}){1,8}$/,
  cluster_arn:
    /^arn:aws:eks:(?=[^:]{1,32}:)[a-z]{2}(-[a-z]+)+-\d{1,2}:[0-9]{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/,
  time_zone: /^(UTC|[A-Z][A-Za-z_-]{1,30}(\/[A-Za-z0-9][A-Za-z0-9_+-]{0,30}){1,2})$/,
};
const PATTERNS: Readonly<Record<string, RegExp>> = {
  ...WARRANT_IDENTIFIERS,
  hex: /^[0-9a-f]{64}$/,
  id: /^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$/,
  keeper: /^k_[0-9A-HJKMNP-TV-Z]{26}$/,
  account: /^[0-9]{12}$/,
  aaguid: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
  licence: WARRANT_LICENCE_TEXT,
  token: /^\S{1,512}$/,
  fact: /^[a-z][a-z0-9_]{0,63}$/,
  fact_token: /^[A-Za-z0-9_.:/*+=-]{1,128}$/,
  host: /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/,
  origin: /^https:\/\/[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/,
  bucket: /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/,
  setup: SETUP_CODE,
};
const ALG: Readonly<Record<string, string>> = { "-7": "ES256 (P-256)", "-8": "Ed25519", "-257": "RS256" };
const MAX_TEXT = 200;
const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_LIST = 200;
const MAX_JSON = 2000;
const MAX_FACTS = 24;
const MAX_B64 = 1400;

function isObject(v: unknown): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function codePoints(s: string): number {
  let n = 0;
  for (const _ of s) n += 1;
  return n;
}

function text(v: unknown, max: number): string {
  if (typeof v !== "string") return no("bad_field");
  if (hasHiddenChar(v)) return no("hidden_character");
  const n = codePoints(v);
  if (n < 1 || n > max) return no("bad_field");
  return v;
}

function hexOf(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += (b < 16 ? "0" : "") + b.toString(16);
  return s;
}

function sha256Hex(s: string): string {
  return hexOf(sha256(utf8(s)));
}

const UTC = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):[0-9]{2}Z$/;

function dateParts(v: unknown): RegExpExecArray {
  if (typeof v !== "string" || parseUtcSeconds(v) === null) return no("bad_field");
  return UTC.exec(v) ?? no("bad_field");
}

function longDate(v: unknown): string {
  const m = dateParts(v);
  return `${Number(m[3])} ${WARRANT_DATA.months[Number(m[2]) - 1]} ${m[1]}`;
}

function dateTime(v: unknown): string {
  const m = dateParts(v);
  return `${longDate(v)}, ${m[4]}:${m[5]} UTC`;
}

function words(spec: FieldSpec, v: unknown): string {
  const w = spec.words ?? {};
  if (typeof v !== "string" || !Object.hasOwn(w, v)) return no("bad_field");
  return w[v] ?? no("bad_field");
}

function jsonStrings(v: Json): void {
  if (typeof v === "string") {
    if (hasHiddenChar(v)) no("hidden_character");
  } else if (Array.isArray(v)) {
    for (const x of v) jsonStrings(x);
  } else if (isObject(v)) {
    for (const k of Object.keys(v)) {
      jsonStrings(k);
      jsonStrings(v[k] as Json);
    }
  }
}

/** One value as a row shows it. */
function shown(spec: FieldSpec, v: Json): string {
  if (v === null && spec.nullable === true) return "None";
  switch (spec.as) {
    case "bool":
      return typeof v === "boolean" ? (v ? "Yes" : "No") : no("bad_field");
    case "text":
      return text(v, spec.max ?? MAX_TEXT);
    case "token":
      return PATTERNS.token?.test(text(v, 512)) === true ? (v as string) : no("bad_field");
    case "date":
      return dateTime(v);
    case "instant":
      return typeof v === "string" && parseUtcSeconds(v) !== null ? v : no("bad_field");
    case "int":
      return typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? String(v) : no("bad_field");
    case "b64":
      return isBase64Url(v) && v.length <= MAX_B64 ? v : no("bad_field");
    case "alg":
      return typeof v === "number" && Object.hasOwn(ALG, String(v)) ? (ALG[String(v)] ?? "") : no("bad_field");
    case "enum":
      return words(spec, v);
    case "policykey":
      return typeof v === "string" && WARRANT_DATA.policy_keys.includes(v) ? settingHeadline(v) : no("bad_field");
    case "ember-hashes":
      if (
        v !== "all" &&
        (!Array.isArray(v) ||
          v.length < 1 ||
          v.length > MAX_EMBERS_PER_RECORD ||
          new Set(v).size !== v.length ||
          !v.every((hash) => typeof hash === "string" && PATTERNS.hex?.test(hash)))
      ) {
        return no("bad_field");
      }
      return shown({ ...spec, as: "json", max: MAX_EMBERS_PER_RECORD * 67 + 1 }, v);
    case "channel-events":
      if (
        !Array.isArray(v) ||
        v.length < 1 ||
        v.length > WARRANT_DATA.channel_events.length ||
        new Set(v).size !== v.length ||
        !v.every((event) => (WARRANT_DATA.channel_events as readonly Json[]).includes(event))
      )
        return no("bad_field");
      return shown({ ...spec, as: "json" }, v);
    case "policyvalue":
      return shown({ ...spec, as: "json" }, v);
    case "json": {
      jsonStrings(v);
      const c = tryCanon(v);
      return c.ok && c.text.length <= (spec.max ?? MAX_JSON) ? c.text : no("bad_field");
    }
    default: {
      const re = PATTERNS[spec.as];
      return re !== undefined && typeof v === "string" && re.test(v) ? v : no("bad_field");
    }
  }
}

/** The values at a path: one per array item when the path crosses an array of objects. */
function resolve(body: JsonObject, path: string, optional = false): { v: Json; n: number }[] | null {
  let found: { v: Json; n: number }[] = [{ v: body, n: 0 }];
  const segs = path.split(".");
  for (let i = 0; i < segs.length; i += 1) {
    const seg = segs[i] ?? "";
    const list = seg.endsWith("[]");
    const key = list ? seg.slice(0, -2) : seg;
    const next: { v: Json; n: number }[] = [];
    for (const f of found) {
      if (!isObject(f.v) || !Object.hasOwn(f.v, key)) {
        if (optional) continue;
        return null;
      }
      const v = f.v[key] as Json;
      if (list && i < segs.length - 1) {
        if (!Array.isArray(v) || v.length > MAX_LIST) return no("bad_field");
        v.forEach((x, j) => {
          next.push({ v: x, n: j + 1 });
        });
      } else {
        next.push({ v, n: f.n });
      }
    }
    found = next;
  }
  return found;
}

// Every path in the body below its header, stopping at a path the kind lists as one value.
function leaves(v: Json, path: string, listed: ReadonlySet<string>, out: string[]): void {
  if (listed.has(path)) {
    out.push(path);
    return;
  }
  if (
    (Array.isArray(v) || isObject(v)) &&
    Object.keys(v).length === 0 &&
    ![...listed].some((p) => p.startsWith(`${path}.`) || p.startsWith(`${path}[]`))
  ) {
    out.push(path);
    return;
  }
  if (Array.isArray(v)) {
    if (listed.has(`${path}[]`)) {
      out.push(`${path}[]`);
      return;
    }
    if (v.length > MAX_LIST) no("bad_field", path);
    for (const x of v) leaves(x, `${path}[]`, listed, out);
    return;
  }
  if (isObject(v)) {
    for (const k of Object.keys(v)) leaves(v[k] as Json, `${path}.${k}`, listed, out);
    return;
  }
  out.push(path);
}

/** Display every signed tuple in order, including the removal phase. */
export function removalStackRow(stack: RemovalStack): string {
  const [name, region, phase, id] = stack;
  return `${name} · ${region} · ${id ?? "No stack ID"} · ${phase}`;
}

function groupedCount(value: number): string {
  return String(value).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

function boundInWords(size: number, max: number, unit: string): string {
  return `${groupedCount(size)} of ${groupedCount(max)} ${unit}`;
}

function defendSettingRows(spec: FieldSpec, v: Json): WarrantRow[] {
  if (readDefendSettingsChange({ [spec.path]: v }) === null) no("bad_field");
  const breakglass = spec.path === "breakglass";
  const exact = shown(breakglass ? { ...spec, max: 8_192 } : spec, v);
  const limits = WARRANT_DATA.defend_settings;
  const measurements = [];
  if (Array.isArray(v) && (breakglass || spec.path === "deploy_assumers"))
    measurements.push(
      boundInWords(v.length, breakglass ? limits.max_breakglass : limits.max_deploy_assumers, limits.identity_units),
    );
  if (!breakglass) measurements.push(boundInWords(exact.length, limits.max_units, limits.json_units));
  return [
    { label: spec.label, value: exact },
    { label: `${spec.label} · ${WARRANT_DATA.size_label}`, value: measurements.join(" · ") },
  ];
}

function rowsOf(spec: FieldSpec, v: Json, n: number): WarrantRow[] {
  const label = spec.label.replace("{n}", String(n));
  if (Array.isArray(v) && (spec.as === "ember-hashes" || spec.as === "channel-events")) {
    const hash = spec.as === "ember-hashes";
    return [
      { label, value: shown(spec, v) },
      {
        label: `${label} · ${WARRANT_DATA.size_label}`,
        value: boundInWords(
          v.length,
          hash ? MAX_EMBERS_PER_RECORD : WARRANT_DATA.channel_events.length,
          hash ? "hashes" : "events",
        ),
      },
    ];
  }
  if (spec.path.endsWith("[]")) {
    if (!Array.isArray(v) || v.length > MAX_LIST) return no("bad_field");
    if (v.length === 0) return spec.opt === true ? [{ label, value: "None" }] : no("bad_field");
    return [{ label, value: v.map((x) => shown(spec, x)).join(", ") }];
  }
  if (spec.as === "map") {
    if (!isObject(v)) return no("bad_field");
    const keys = Object.keys(v);
    if (keys.length < 1 || keys.length > MAX_FACTS) return no("bad_field");
    return keys.map((k) => {
      if (!PATTERNS.fact?.test(k)) no("bad_field");
      const x = v[k];
      const value =
        typeof x === "boolean" || (typeof x === "number" && Number.isSafeInteger(x))
          ? String(x)
          : typeof x === "string" && PATTERNS.fact_token?.test(x)
            ? x
            : no("bad_field");
      return { label: `${label}: ${k}`, value };
    });
  }
  return [{ label, value: shown(spec, v) }];
}

// A `blank` field's rows. Its "" is said in words: empty where the hash beside it is that of nothing, else not shown.
// A clear value is shown only where it hashes to the hash beside it; a value that does not is not shown.
function blankRows(
  spec: FieldSpec,
  blank: NonNullable<FieldSpec["blank"]>,
  body: JsonObject,
  v: Json,
  n: number,
): WarrantRow[] {
  const beside = resolve(body, blank.hash)?.find((x) => x.n === n)?.v;
  const label = spec.label.replace("{n}", String(n));
  if (v === "") return [{ label, value: beside === EMPTY_SHA256 ? blank.empty : blank.hidden }];
  const clear = rowsOf(spec, v, n);
  return typeof v === "string" && sha256Hex(v) === beside ? clear : [{ label, value: blank.hidden }];
}

// A value in a sentence: an enum or a list of them in its words, a date without its time, anything else as its row.
function inSentence(spec: FieldSpec, v: Json): string {
  if (spec.as === "date") return longDate(v);
  if (spec.path.endsWith("[]") && Array.isArray(v)) return v.map((x) => shown(spec, x)).join(", ");
  return shown(spec, v);
}

/** A `policy.change`'s value in words: the item it adds or removes, or the value it sets (from the value before). */
function changeWords(body: JsonObject, before: Before, item: boolean): string {
  const c = body.change;
  if (!isObject(c) || typeof c.key !== "string") return no("bad_field");
  const key = c.key;
  if (!Object.hasOwn(c, "value")) return no("missing_field");
  const v = c.value as Json;
  if (item) return settingItemText(key, v, true);
  if (typeof c.subject === "string") {
    const one: Record<string, Json> = {};
    Object.defineProperty(one, c.subject, { value: v, enumerable: true, writable: true, configurable: true });
    return settingValueText(key, one, {}, true);
  }
  const after = settingValueText(key, v, {}, true);
  return before === null ? after : swTpl(swW("from_to"), { before: settingValueText(key, before.v, {}, true), after });
}

/** The value before a `policy.change`, as the facts carry it, or null. */
type Before = { readonly v: Json } | null;

function fill(
  template: string,
  body: JsonObject,
  specs: readonly FieldSpec[],
  created: number,
  before: Before,
): string {
  return template.replace(/\{([^}]+)\}/g, (_m, inner: string) => {
    if (inner === "@value" || inner === "@item") return changeWords(body, before, inner === "@item");
    if (inner.startsWith("#")) {
      const [path = "", ...noun] = inner.slice(1).split(" ");
      const at = resolve(body, `${path}`);
      const list = at?.[0]?.v;
      if (!Array.isArray(list)) return no("missing_field");
      const name = noun.join(" ");
      return `${list.length} ${name}${list.length === 1 ? "" : "s"}`;
    }
    const [path = "", how] = inner.split("|");
    const spec = specs.find((s) => s.path === path || s.path === `${path}[]`);
    const at = spec === undefined ? null : resolve(body, spec.path);
    const v = at?.[0]?.v;
    if (spec === undefined || v === undefined) return no("missing_field");
    if (how === "days") {
      const t = parseUtcSeconds(typeof v === "string" ? v : "");
      if (t === null) return no("bad_field");
      const days = Math.ceil((t - created) / 86_400_000);
      if (days < 1) return no("bad_field");
      return `${days} day${days === 1 ? "" : "s"}`;
    }
    if (path === "change.subject" && isObject(body.change) && typeof body.change.key === "string") {
      const fmt = swFormatOf(body.change.key);
      if (fmt.f === "lock_waits" || fmt.f === "caps")
        return swLookup(SETTING_WORDS.tables[fmt.f], swStr(v)) ?? inSentence(spec, v);
    }
    return inSentence(spec, v);
  });
}

/** The words for this body's subtype, when its kind has subtypes. */
function variantOf(w: KindWords, body: JsonObject): KindWords {
  if (w.variant === undefined) return w;
  if (!Object.hasOwn(body, w.variant.by)) {
    if (w.fields.length === 0) return no("missing_field", w.variant.by);
    return w;
  }
  const value = body[w.variant.by];
  const key = w.variant.boolean && typeof value === "boolean" ? String(value) : value;
  if (typeof key !== "string" || !Object.hasOwn(w.variant.cases, key)) return no("bad_field", w.variant.by);
  return w.variant.cases[key] ?? no("bad_field", w.variant.by);
}

function sentenceOf(w: KindWords, cls: KindClass | null, body: JsonObject, enrolling: boolean): string {
  if (enrolling) return w.pre ?? no("not_enrolling");
  if (body.kind === "defend.enable" && isObject(body.defend_deployment) && body.defend_deployment.stage === "prepare")
    return "Prepare Defend’s network. Defend stays off until you approve activation.";
  const s = w.sentence;
  if (typeof s === "string") return s;
  let key: string;
  if (s.by === "@class")
    key = cls !== null && (body.kind === "install.params" || classOfBody(body) === cls) ? cls : "_";
  else {
    const v = resolve(body, s.by)?.[0]?.v;
    key = typeof v === "string" ? v : "";
  }
  return Object.hasOwn(s.cases, key) ? (s.cases[key] ?? no("bad_field")) : no("bad_field");
}

/** The link the signed header carries. */
function linkOf(body: JsonObject): LinkKind {
  if (!isObject(body.link ?? null)) return "none";
  return Object.hasOwn(body.link as JsonObject, "anchor") ? "anchor" : "prev";
}

/** The class an `install.params` body's own signed effects ask for, or null when they name none. */
function paramClassOf(body: JsonObject): AuthorityClass | null {
  let rank = -1;
  for (const c of Array.isArray(body.changes) ? body.changes : []) {
    const effect = isObject(c) && typeof c.effect === "string" ? c.effect : "";
    const cls = Object.hasOwn(PARAM_CLASSES, effect) ? PARAM_CLASSES[effect] : undefined;
    if (cls === undefined) return null;
    rank = Math.max(rank, PARAM_RANK.indexOf(cls));
  }
  return PARAM_RANK[rank] ?? null;
}

/**
 * The one class a signed body can have, or null when the body alone does not settle it: the class its effect signs,
 * the class of the record it approves, or the only class of its kind that takes the link its header carries.
 */
function classOfBody(body: JsonObject): KindClass | null {
  const kind = body.kind as AuthorityKind;
  if (isObject(body.effect ?? null)) return (body.effect as JsonObject).class as KindClass;
  if (kind === "approve" && typeof body.ref_body_c14n === "string") {
    const ref = parseCanonical(body.ref_body_c14n);
    return ref.ok && isObject(ref.value) ? classOfBody(ref.value) : null;
  }
  if (kind === "install.params") return paramClassOf(body) === "root" ? "root" : null;
  const fits = KIND_CLASSES[kind].filter((c) => linkKindFor(kind, c) === linkOf(body));
  return fits.length === 1 ? (fits[0] ?? null) : null;
}

function headerRows(body: JsonObject): WarrantRow[] {
  const rows: WarrantRow[] = [
    { label: "Drafted", value: dateTime(body.created) },
    { label: "Sign before", value: dateTime(body.sign_by) },
    { label: "Approver", value: String(body.actor) },
    { label: "Install", value: String(body.instance_id) },
    { label: "Account", value: String(body.hub_account_id) },
  ];
  const labels = WARRANT_DATA.record_fields;
  for (const key of ["ctx", "kind", "generation", "epoch", "epoch_root", "nonce"] as const)
    rows.push({
      label: labels[key],
      value: body[key] === null ? "None" : String(body[key]),
    });
  const link = body.link;
  if (isObject(link)) {
    const prev = link.prev;
    const anchor = link.anchor;
    if (isObject(prev))
      rows.push(
        { label: "Follows record", value: String(prev.seq) },
        { label: labels.previous_hash, value: String(prev.hash) },
      );
    if (isObject(anchor))
      rows.push(
        { label: "Anchored at record", value: String(anchor.seq) },
        { label: labels.anchor_hash, value: String(anchor.hash) },
      );
  } else rows.push({ label: labels.link, value: "None" });
  return rows;
}

// Where a claim field's claims sit: the path up to its array, or its first segment (`credential.add`).
function claimRoot(path: string): string {
  const segs = path.split(".");
  const at = segs.findIndex((x) => x.endsWith("[]"));
  return at < 0
    ? (segs[0] ?? "")
    : segs
        .slice(0, at + 1)
        .join(".")
        .slice(0, -2);
}

// One body's part. `depth` 0 is the body being signed; 1 is a body it refers to, whose own references are named by
// number only.
function part(
  bodyText: string,
  cls: KindClass | null,
  depth: number,
  enrolling: boolean,
  before: Before,
): { part: WarrantPart; body: JsonObject; words: KindWords } {
  const parsed = parseCanonical(bodyText);
  if (!parsed.ok) return no(depth === 0 ? "not_canonical" : "bad_ref_body");
  const read = readBody(bodyText);
  if (!read.ok) return no(depth === 0 ? "bad_body" : "bad_ref_body");
  const body = read.body;
  const kind = read.header.kind;
  if (
    kind === "install.params" &&
    (Object.hasOwn(body, "deployment_intent") || Object.hasOwn(body, "deployment_intents")) &&
    readInstallParams(body) === null
  )
    no("bad_field", "deployment_intent");
  if (!validMemberDeploymentField(kind, body)) no("bad_field", "member_deployment");
  if (kind === "genesis" && (Object.hasOwn(body, "assurance") || Object.hasOwn(body, "policy"))) {
    const founder = isObject(body.keeper) && typeof body.keeper.keeper_id === "string" ? body.keeper.keeper_id : null;
    const changes = {
      ...(Object.hasOwn(body, "assurance") ? { assurance: body.assurance as Json } : {}),
      ...(Object.hasOwn(body, "policy") ? { policy: body.policy as Json } : {}),
    };
    if (readCarry(changes, founder) === null) no("bad_field", "policy");
  }
  if (kind === "release.adopt" && (Object.hasOwn(body, "trust_paths") || Object.hasOwn(body, "from"))) {
    if (readAdoptBody(body) === null) no("bad_field", "trust_paths");
  }
  if (!validMemberDeploymentField(kind, body)) no("bad_field", "member_deployment");
  if (kind === "policy.change" && !validStackPolicyDeployment(body)) no("bad_field", "stack_deployment");
  if (kind === "defend.disable" && !validDefendStandDown(body.local_deployment)) no("bad_field", "local_deployment");
  const base = KINDS[kind];
  if (base === undefined) return no(depth === 0 ? "not_rendered" : "bad_ref_body");
  const w = variantOf(base, body);
  const specs = enrolling ? w.fields.filter((f) => f.claim !== true) : w.fields;
  if (enrolling) {
    const claimed = w.fields.filter((f) => f.claim === true);
    if (claimed.length === 0) return no("not_enrolling");
    for (const f of claimed) if (resolve(body, claimRoot(f.path)) !== null) return no("not_enrolling");
  }
  const listed = new Set(specs.map((s) => s.path));
  const found: string[] = [];
  for (const k of Object.keys(body)) if (!HEADER_KEYS.includes(k)) leaves(body[k] as Json, k, listed, found);
  for (const p of found) if (!listed.has(p)) return no("unknown_field", p);
  if (kind === "genesis" && Object.hasOwn(body, "clusters")) {
    const entries = body.clusters;
    if (!Array.isArray(entries) || entries.length < 1 || entries.length > MAX_GENESIS_CLUSTERS)
      no("bad_field", "clusters");
    const seen = { arn: new Set<string>(), uid: new Set<string>(), spki: new Set<string>() };
    for (const value of entries) {
      const cluster = readClusterEnrol(value);
      if (cluster === null) no("bad_field", "clusters");
      for (const key of ["arn", "uid", "spki"] as const) {
        if (seen[key].has(cluster[key])) no("bad_field", "clusters");
        seen[key].add(cluster[key]);
      }
    }
  }
  if (kind === "genesis" && Object.hasOwn(body, "channels")) {
    const founder = isObject(body.keeper) && typeof body.keeper.keeper_id === "string" ? body.keeper.keeper_id : null;
    if (readCarry({ channels: body.channels as Json }, founder) === null) no("bad_field", "channels");
  }
  if (kind === "genesis" && Object.hasOwn(body, "model")) {
    const founder = isObject(body.keeper) && typeof body.keeper.keeper_id === "string" ? body.keeper.keeper_id : null;
    const choice = {
      model: body.model as Json,
      ...(Object.hasOwn(body, "egress") ? { egress: body.egress as Json } : {}),
      ...(Object.hasOwn(body, "channels") ? { channels: body.channels as Json } : {}),
    };
    if (readCarry(choice, founder) === null) no("bad_field", "model");
  }
  if (kind === "defend.enable" && (Object.hasOwn(body, "hold") || Object.hasOwn(body, "settings"))) {
    const choice = Object.fromEntries(DEFEND_ENABLE_FIELDS.map((field) => [field, body[field] as Json]));
    if (readDefendChoice(choice) === null) no("bad_field", "settings");
  }
  if (kind === "genesis" && Object.hasOwn(body, "defend") && readDefendChoice(body.defend) === null)
    no("bad_field", "defend");
  if (
    kind === "genesis" &&
    Object.hasOwn(body, "defend_deployment") &&
    readGenesisDeployment(body.defend_deployment) === null
  )
    no("bad_field", "defend_deployment");
  if (kind === "policy.change" && Object.hasOwn(body, "change") && !readChange(body.change).ok)
    no("bad_field", "change.value");
  const created = parseUtcSeconds(read.header.created) ?? no("bad_body");
  const rows: WarrantRow[] = [{ label: "Note", value: text(body.note, MAX_TEXT) }];
  let approving: WarrantPart | null = null;
  for (const spec of specs) {
    try {
      const at = resolve(body, spec.path, spec.opt === true);
      if (at !== null && at.length === 0 && spec.empty !== undefined) {
        rows.push({ label: spec.empty, value: "None" });
        continue;
      }
      if (at === null || at.length === 0) {
        if (spec.opt === true || spec.empty !== undefined) continue;
        return no("missing_field");
      }
      if (spec.as === "removalstacks") {
        const stacks = readRemovalStacks(at[0]?.v);
        if (stacks === null) return no("bad_field");
        if (removalStackDigest(stacks) !== body.stack_digest) return no("bad_field", "stack_digest");
        for (const [i, stack] of stacks.entries())
          rows.push({ label: `${spec.label} ${i + 1}`, value: removalStackRow(stack) });
        continue;
      }
      if (kind === "install.decommission" && spec.path === "stack_digest" && !Object.hasOwn(body, "stack_targets"))
        return no("missing_field", "stack_targets");
      if (spec.as === "body") {
        const first = at[0]?.v;
        if (typeof first !== "string") return no("bad_field");
        if (depth > 0) {
          rows.push({ label: WARRANT_DATA.record_fields.reference_body, value: first });
          continue;
        }
        const ref = body.ref;
        if (!isObject(ref) || sha256Hex(first) !== ref.body_sha256) return no("ref_mismatch");
        const inner = part(first, null, depth + 1, false, null);
        approving = { ...inner.part, heading: w.heading ?? "" };
        continue;
      }
      if (spec.as === "policyvalue") {
        // The value's bounds and characters are checked as JSON; it is shown in the setting's own words, then exactly.
        // The words may fold a value into a shorter phrase, so the exact value follows: two signed values never share a warrant.
        const custom = WARRANT_DATA.custom_rule;
        const isCustom = isObject(body.change) && body.change.key === custom.key;
        if (isCustom && isObject(body.change)) {
          const entry = body.change.value;
          if (!isObject(entry) || typeof entry.body !== "string") no("bad_field");
          rows.push({
            label: custom.size_label,
            value: boundInWords(entry.body.length, custom.max_bytes, "bytes"),
          });
        }
        if (
          isObject(body.change) &&
          typeof body.change.key === "string" &&
          Object.hasOwn(WARRANT_DATA.text_policy, body.change.key)
        ) {
          const limits = WARRANT_DATA.text_policy[body.change.key];
          if (!limits || typeof body.change.value !== "string") no("bad_field");
          rows.push({
            label: swW("exact_label") + " · " + WARRANT_DATA.size_label,
            value: boundInWords(body.change.value.length, limits.max, "UTF-16 code units"),
          });
        }
        const change = body.change;
        const key = isObject(change) && typeof change.key === "string" ? change.key : "";
        const observed = Object.hasOwn(WARRANT_DATA.object_policy, key) ? WARRANT_DATA.object_policy[key] : undefined;
        if (observed !== undefined && isObject(change) && isObject(change.value)) {
          const value =
            observed.field === null
              ? Object.keys(change.value)
              : observed.field
                  .split(".")
                  .reduce<Json | undefined>(
                    (object, key) => (isObject(object) ? object[key] : undefined),
                    change.value,
                  );
          if (Array.isArray(value) || typeof value === "string")
            rows.push({
              label: swW("exact_label") + " · " + WARRANT_DATA.size_label,
              value: boundInWords(value.length, observed.max, observed.unit),
            });
        }
        const union = (UNION_POLICY_KEYS as readonly string[]).includes(key);
        if (union && isObject(change)) {
          const value = change.value;
          let measure: string | null = null;
          if (key === "assets.embers" && isObject(value) && Array.isArray(value.embers))
            measure = boundInWords(value.embers.length, MAX_EMBERS, "decoys");
          if (key === "observe.otlp" && isObject(value) && Array.isArray(value.signals))
            measure = boundInWords(value.signals.length, OTLP_SIGNALS.length, "signals");
          if (typeof value === "string" && key === "agents.models")
            measure = boundInWords(value.length, 128, "UTF-16 code units");
          if (typeof value === "string" && key === "intel.advisories.sbom_admin_account")
            measure = boundInWords(value.length, 12, "digits");
          if (typeof value === "string" && key === "allowlists.deployer_principals")
            measure = boundInWords(value.length, 2048, "UTF-16 code units");
          if (typeof value === "string" && key === "network.org_egress_cidrs")
            measure = boundInWords(value.length, 43, "characters");
          if (typeof change.subject === "string" && key === "rules.status")
            measure = boundInWords(change.subject.length, 6, "characters in the rule id");
          if (measure !== null)
            rows.push({ label: swW("exact_label") + " · " + WARRANT_DATA.size_label, value: measure });
        }
        const scope = Object.hasOwn(SCOPE_POLICY, key) ? SCOPE_POLICY[key as keyof typeof SCOPE_POLICY] : undefined;
        if (scope !== undefined && isObject(change)) {
          if (!isObject(change.value)) no("bad_field");
          const items = change.value[scope.field];
          if (!Array.isArray(items)) no("bad_field");
          rows.push({
            label: swW("exact_label") + " · " + WARRANT_DATA.size_label,
            value: boundInWords(items.length, scope.count, scope.field),
          });
        }
        const displaySpec = isCustom
          ? { ...spec, max: custom.max_bytes * 2 + 512 }
          : scope !== undefined
            ? { ...spec, max: MAX_RECORD_BYTES }
            : spec;
        const exact = shown(displaySpec, at[0]?.v as Json);
        const op = isObject(body.change) ? body.change.op : null;
        rows.push({ label: spec.label, value: changeWords(body, null, op === "add" || op === "remove") });
        rows.push({ label: swW("exact_label"), value: exact });
        continue;
      }
      for (const a of at) {
        const blank = spec.blank;
        rows.push(
          ...(kind === "defend.settings"
            ? defendSettingRows(spec, a.v)
            : blank === undefined
              ? rowsOf(spec, a.v, a.n)
              : blankRows(spec, blank, body, a.v, a.n)),
        );
      }
      if (spec.path === "member_deployment")
        rows.push({ label: `${spec.label} · ${WARRANT_DATA.size_label}`, value: WARRANT_DATA.member_hash_size });
      if (
        spec.path === "stack_deployment.apply" ||
        spec.path === "stack_deployment.expiry" ||
        spec.path === "local_deployment"
      ) {
        const value = at[0]?.v;
        if (Array.isArray(value))
          rows.push({
            label: `${spec.label} · ${WARRANT_DATA.size_label}`,
            value: boundInWords(value.length, WARRANT_DATA.deployment_tuple_limit, "stack changes"),
          });
      }
      if (kind === "release.adopt" && spec.path === "trust_paths" && isObject(body.trust_paths))
        rows.push({
          label: `${spec.label} · ${WARRANT_DATA.size_label}`,
          value: boundInWords(Object.keys(body.trust_paths).length, TRUST_PATH_FILES.length, "entries"),
        });
      if (
        kind === "release.adopt" &&
        spec.path === "from" &&
        isObject(body.from) &&
        typeof body.from.version === "string"
      )
        rows.push({
          label: `${spec.label} · ${WARRANT_DATA.release_version_size}`,
          value: boundInWords(body.from.version.length, WARRANT_DATA.release_version_chars, "characters"),
        });
      const choice = kind === "genesis" && spec.path === "defend" && isObject(body.defend) ? body.defend : body;
      if ((kind === "defend.enable" && spec.path === "hold") || choice !== body) {
        if (Array.isArray(choice.hold))
          rows.push({
            label: `${spec.label} · ${WARRANT_DATA.hold_modes_size}`,
            value: boundInWords(choice.hold.length, MAX_SCOPE, "accounts"),
          });
      }
      if ((kind === "defend.enable" && spec.path === "settings") || choice !== body) {
        if (isObject(choice.settings)) {
          for (const setting of KINDS["defend.settings"]?.fields ?? []) {
            const value = choice.settings[setting.path];
            if (value !== undefined) {
              const measured = defendSettingRows(setting, value)[1];
              if (measured !== undefined)
                rows.push(choice === body ? measured : { ...measured, label: `${spec.label} · ${measured.label}` });
            }
          }
        }
      }
      const deploymentPrefix = "defend_deployment.facts.";
      if (kind === "genesis" && spec.path.startsWith(deploymentPrefix)) {
        const key = spec.path.slice(deploymentPrefix.length) as keyof typeof WARRANT_DATA.genesis_deployment_limits;
        const limit = Object.hasOwn(WARRANT_DATA.genesis_deployment_limits, key)
          ? WARRANT_DATA.genesis_deployment_limits[key]
          : undefined;
        const value = at[0]?.v;
        if (limit !== undefined && Array.isArray(value))
          rows.push({
            label: `${spec.label} · ${WARRANT_DATA.size_label}`,
            value: boundInWords(value.length, limit.count, limit.unit),
          });
      }
      if (kind === "genesis" && spec.path === "channels" && Array.isArray(body.channels))
        rows.push({
          label: `${spec.label} · ${WARRANT_DATA.size_label}`,
          value: boundInWords(body.channels.length, MAX_CHANNELS, "channels"),
        });
      if (
        kind === "genesis" &&
        spec.path === "model" &&
        isObject(body.model) &&
        isObject(body.model.planner_endpoint)
      ) {
        const endpoint = body.model.planner_endpoint;
        if (typeof endpoint.host === "string")
          rows.push({
            label: `${spec.label} · ${WARRANT_DATA.planner_host_size}`,
            value: boundInWords(endpoint.host.length, WARRANT_DATA.planner_host_chars, "characters"),
          });
        if (typeof endpoint.model_slug === "string")
          rows.push({
            label: `${spec.label} · ${WARRANT_DATA.planner_slug_size}`,
            value: boundInWords(endpoint.model_slug.length, WARRANT_DATA.planner_slug_chars, "characters"),
          });
      }
      if (kind === "genesis" && spec.path === "clusters" && Array.isArray(body.clusters))
        rows.push({
          label: `${spec.label} · ${WARRANT_DATA.size_label}`,
          value: boundInWords(body.clusters.length, MAX_GENESIS_CLUSTERS, "clusters"),
        });
      if (kind === "genesis" && (spec.path === "assurance" || spec.path === "policy")) {
        const changes = at[0]?.v;
        if (Array.isArray(changes))
          rows.push({
            label: `${spec.label} · ${WARRANT_DATA.size_label}`,
            value: boundInWords(changes.length, WARRANT_DATA.carried_policy_limits[spec.path], "changes"),
          });
      }
      if (kind === "install.params" && spec.path === "deployment_intent" && isObject(body.deployment_intent))
        rows.push({
          label: `${spec.label} · ${WARRANT_DATA.size_label}`,
          value: boundInWords(
            shown(spec, body.deployment_intent).length,
            WARRANT_DATA.install_intent_chars,
            "UTF-16 code units",
          ),
        });
      if (kind === "install.params" && spec.path === "deployment_intents" && Array.isArray(body.deployment_intents))
        rows.push({
          label: `${spec.label} · ${WARRANT_DATA.size_label}`,
          value: body.deployment_intents
            .map((value) =>
              boundInWords(
                shown({ ...spec, as: "json" }, value).length,
                WARRANT_DATA.install_intent_chars,
                "UTF-16 code units",
              ),
            )
            .join(" · "),
        });
      const clear = spec.clear;
      if (clear !== undefined && before !== null) {
        for (const a of at)
          rows.push({ label: clear.label.replace("{n}", String(a.n)), value: clearWords(clear, before, a.n) });
      }
      const notes = spec.notes;
      if (notes !== undefined) {
        for (const a of at) {
          if (typeof a.v === "string" && Object.hasOwn(notes.by, a.v)) {
            rows.push({ label: notes.label.replace("{n}", String(a.n)), value: notes.by[a.v] as string });
          }
        }
      }
      if (spec.as === "policykey" && before !== null && isObject(body.change)) {
        rows.push({ label: swW("before_label"), value: settingValueText(String(body.change.key), before.v, {}, true) });
      }
    } catch (e) {
      if (e instanceof Refused && e.path === undefined) throw new Refused(e.reason, spec.path);
      throw e;
    }
  }
  if (kind === "install.decommission" && removalBounds(body).expires_ms <= removalBounds(body).not_before_ms)
    return no("bad_field", "expires");
  rows.push(...headerRows(body));
  const sentence = fill(sentenceOf(w, cls, body, enrolling), body, specs, created, before);
  return { part: { kind, heading: "", sentence, rows, approving }, body, words: w };
}

function checkFacts(part: WarrantPart, body: JsonObject, f: WarrantFacts): void {
  const { kind, approving } = part;
  if (!isObject(f as unknown as Json)) no("bad_facts");
  const classes = KIND_CLASSES[kind] as readonly string[];
  if (typeof f.class !== "string" || !classes.includes(f.class)) no("bad_facts");
  const effect = body.effect;
  if (isObject(effect) && effect.class !== f.class) no("bad_facts");
  // The class is the console's word; the signed body can refute it. Its link must be the kind the class takes, a body
  // that settles its own class must agree, and an install change is never weaker than the effects it signs.
  if (linkKindFor(kind, f.class) !== linkOf(body)) no("bad_facts");
  const settled = classOfBody(body);
  if (settled !== null && settled !== f.class) no("bad_facts");
  const asked = kind === "install.params" ? paramClassOf(body) : null;
  if (asked !== null && PARAM_RANK.indexOf(f.class as AuthorityClass) < PARAM_RANK.indexOf(asked)) no("bad_facts");
  const k = f.keepers;
  if (typeof k !== "number" || !Number.isSafeInteger(k) || k < 1 || k > WARRANT_DATA.max_keepers) no("bad_facts");
  const q = f.quorum;
  if (typeof q !== "number" || !Number.isSafeInteger(q)) no("bad_facts");
  if (f.class === "special" ? q !== 0 : q < 1 || q > k) no("bad_facts");
  const rows = WARRANT_DATA.lock_rows[kind]?.[f.class] ?? [];
  if (!rows.includes(f.lock_row)) no("bad_facts");
  if (typeof f.solo !== "boolean" || (f.solo && (k !== 1 || f.class === "special"))) no("bad_facts");
  const removal = kind === "install.decommission" || (kind === "approve" && approving?.kind === "install.decommission");
  if (
    f.lock_s !== undefined &&
    (!Number.isSafeInteger(f.lock_s) ||
      (!removal && (kind !== "release.adopt" || Object.hasOwn(body, "seq") || f.lock_s <= 0)))
  )
    no("bad_facts");
  if (removal) {
    if (f.class !== "root" || f.solo !== (k === 1) || q < Math.min(2, k)) no("bad_facts");
    const minimum = f.solo ? WARRANT_DATA.removal.solo_min_s : lockSeconds("install.decommission", false);
    if (f.lock_s !== undefined && (f.lock_s < minimum || f.lock_s > AUTHORITY_LOCK_CAP_S)) no("bad_facts");
  }
  if (f.signer_key_class !== null && !(KEY_CLASSES as readonly unknown[]).includes(f.signer_key_class)) no("bad_facts");
  if (typeof f.license_blocks !== "boolean") no("bad_facts");
  if (typeof f.install_sha256 !== "string" || !/^[0-9a-f]{64}$/.test(f.install_sha256)) no("bad_facts");
  const before = beforeOf(f);
  if (before !== null && kind === "install.params") {
    // One clear value before per change, each the one whose hash the change signed, or null for one not known.
    const changes = body.changes;
    if (!Array.isArray(before.v) || !Array.isArray(changes) || before.v.length !== changes.length) no("bad_facts");
    (before.v as readonly Json[]).forEach((x, i) => {
      const c = (changes as readonly Json[])[i];
      if (x === null) return;
      if (typeof x !== "string" || !isObject(c ?? null) || sha256Hex(x) !== (c as JsonObject).before_sha256) {
        no("bad_facts");
      }
    });
  } else if (before !== null) {
    // Only a policy change has a value before, and it must be the one the body signed the hash of.
    if (kind !== "policy.change" || !isObject(effect)) no("bad_facts");
    jsonStrings(before.v);
    const c = tryCanon(before.v);
    if (!c.ok || sha256Hex(c.text) !== effect.before_sha256) no("bad_facts");
  }
}

/** An item's clear value before, as its `clear` row shows it. */
function clearWords(clear: NonNullable<FieldSpec["clear"]>, before: NonNullable<Before>, n: number): string {
  if (!Array.isArray(before.v) || n < 1 || n > before.v.length) return no("bad_facts");
  const x = before.v[n - 1];
  if (x === null) return clear.none;
  if (typeof x !== "string") return no("bad_facts");
  if (x === "") return clear.empty;
  return text(x, MAX_TEXT);
}

function beforeOf(f: WarrantFacts): Before {
  return Object.hasOwn(f, "before") && f.before !== undefined ? { v: f.before } : null;
}

/** "1 hour", "72 hours", "7 days", "30 minutes". */
export function durationWords(seconds: number): string {
  const plural = (n: number, unit: string): string => `${n} ${unit}${n === 1 ? "" : "s"}`;
  if (seconds % 86_400 === 0 && seconds >= 7 * 86_400) return plural(seconds / 86_400, "day");
  if (seconds % 3600 === 0) return plural(seconds / 3600, "hour");
  return plural(Math.ceil(seconds / 60), "minute");
}

function lines(kind: AuthorityKind, f: WarrantFacts) {
  const L = WARRANT_DATA.lines;
  if (f.class === "special") {
    const k = kind as keyof typeof L.special_class;
    return {
      class_words: L.special_class[k] ?? no("not_rendered"),
      quorum_line: L.special_quorum[k] ?? no("not_rendered"),
      lock_line: L.special_lock[k] ?? no("not_rendered"),
    };
  }
  const cls = f.class;
  let class_words = WARRANT_DATA.kind_class_words[kind] ?? WARRANT_DATA.class_words[cls];
  if (cls === "standdown" && f.keepers > 1) class_words = `${class_words} ${L.standdown_undo}`;
  const q = f.quorum;
  const others = q - 1;
  const quorum_line =
    q === 1
      ? "Approvals needed: 1, yours."
      : `Approvals needed: ${q}, yours and ${others} other approver${others === 1 ? "'s" : "s'"}.`;
  const pair = WARRANT_DATA.locks[f.lock_row] ?? [0, 0];
  const secs = f.lock_s ?? (f.solo ? pair[1] : pair[0]);
  const lock_line =
    kind === "install.decommission"
      ? WARRANT_DATA.removal.unavailable
      : formatLockLine(kind, cls, f, secs, durationWords(secs), WARRANT_DATA);
  return { class_words, quorum_line, lock_line };
}

// What a quiet record may quiet. A pass.extend's own effect counts its one finding, not the pass it joins, so its line
// names the pass instead. A class pass quiets only the findings it names, so a basis cut at the list limit says how
// many it names and how many of its matches stay loud, never a count that includes them.
function blastOf(kind: string, body: JsonObject, cls: KindClass): string | null {
  const effect = body.effect;
  const ref = body.ref;
  if (kind === "pass.extend" && isObject(ref) && typeof ref.seq === "number") {
    return `Lets this one finding through the pass at record ${ref.seq}, while it is no louder than it is now.`;
  }
  if (isObject(effect) && typeof effect.quiets_total === "number") {
    const t = effect.quiets_total;
    const named = Array.isArray(effect.quiets) ? effect.quiets.length : t;
    if (kind === "accept_class" && named < t) {
      return `Quiets the ${named} findings it names; the other ${t - named} it matches today stay loud until an approver lets each one through.`;
    }
    const c = effect.ceiling;
    const most = typeof c === "number" ? `; may quiet at most ${c} in any run` : "";
    return `Quiets ${t} finding${t === 1 ? "" : "s"} today${most}.`;
  }
  if (cls === "quiet.narrow") return WARRANT_DATA.lines.narrow_blast;
  return policyWords(body, cls);
}

// A policy row's own words for this change and class, or null.
function policyWords(body: JsonObject, cls: KindClass): string | null {
  const change = body.change;
  if (!isObject(change) || typeof change.key !== "string") return null;
  if (!Object.hasOwn(WARRANT_DATA.policy_words, change.key)) return null;
  const pw = WARRANT_DATA.policy_words[change.key] as { by: string; words: Record<string, string> };
  const v = change.value;
  const token = pw.by === "" ? v : isObject(v) ? v[pw.by] : undefined;
  const exact = `${cls}:${typeof token === "string" ? token : ""}`;
  if (typeof token === "string" && Object.hasOwn(pw.words, exact)) return pw.words[exact] as string;
  return Object.hasOwn(pw.words, cls) ? (pw.words[cls] as string) : null;
}

function removalBounds(body: JsonObject) {
  return {
    not_before_ms: parseUtcSeconds(String(body.not_before)) as number,
    expires_ms: parseUtcSeconds(String(body.expires)) as number,
  };
}

function removalReview(
  body: JsonObject,
  projection: RemovalProjection | undefined,
  f: WarrantFacts,
): { sentence: string; rows: WarrantRow[] } {
  const removal = readInstallDecommission(body);
  if (removal === null) return no("bad_body");
  const words = WARRANT_DATA.removal;
  const sentence = `${REMOVAL_SENTENCE} ${words.bounds}`;
  if (projection === undefined) return { sentence: `${sentence} ${words.unavailable}`, rows: [] };
  // The projection is console-supplied: a start earlier than the computed instant plus the smallest lock this
  // sheet's lock data allows (its carried lock when it has one) is a window no lock can produce, conditions or not.
  const minimumS = f.lock_s ?? (f.solo ? words.solo_min_s : lockSeconds("install.decommission", false));
  if (projection.effective_ms !== null && projection.effective_ms < projection.computed_ms + minimumS * 1000) {
    return no("bad_facts");
  }
  const rows = [{ label: "Computed at", value: exactInstant(projection.computed_ms) }];
  for (const condition of projection.conditions) rows.push({ label: "Timing condition", value: condition });
  if (projection.effective_ms === null) return { sentence: `${sentence} ${words.unavailable}`, rows };
  const { from_ms, until_ms } = decommissionWindow(removal, projection.effective_ms, words.effect_max_s);
  if (until_ms <= from_ms) return { sentence: `${sentence} ${words.empty}`, rows };
  rows.push({ label: words.start, value: exactInstant(from_ms) }, { label: words.end, value: exactInstant(until_ms) });
  return { sentence: `${sentence} ${words.conditional}`, rows };
}

function exactInstant(ms: number): string {
  const seconds = Math.floor(ms / 1000);
  const date = formatUtcSeconds(seconds * 1000);
  return ms % 1000 === 0 ? date : `${date.slice(0, -1)}.${String(ms % 1000).padStart(3, "0")}Z`;
}

/**
 * The warrant for a body, given what the console worked out about it. `enrolling`: the body is an enrolment
 * pre-body, with its claims not yet made (enrol.ts); its warrant carries the challenge every creation answers.
 */
export function describeWarrant(
  bodyC14n: string,
  facts: WarrantFacts,
  opts: { readonly enrolling?: boolean } = {},
): DescribeResult {
  try {
    if (typeof bodyC14n !== "string") return no("not_canonical");
    const enrolling = opts.enrolling === true;
    if (!isObject(facts as unknown as Json)) return no("bad_facts");
    const top = part(bodyC14n, facts.class, 0, enrolling, beforeOf(facts));
    checkFacts(top.part, top.body, facts);
    const body_sha256 = sha256Hex(bodyC14n);
    const decision = seal(body_sha256);
    const install = seal(facts.install_sha256);
    if (decision === null || install === null) return no("bad_facts");
    const l = lines(top.part.kind, facts);
    const removal =
      top.part.kind === "install.decommission" ? removalReview(top.body, facts.removal_projection, facts) : null;
    const countersign =
      top.part.kind === "approve" && top.part.approving?.kind === "install.decommission"
        ? parseCanonical(String(top.body.ref_body_c14n))
        : null;
    const confirmed =
      countersign?.ok && isObject(countersign.value)
        ? removalReview(countersign.value, facts.removal_projection, facts)
        : null;
    const warrant: Warrant = {
      ...top.part,
      ...(removal === null ? {} : { rows: [...top.part.rows, ...removal.rows], sentence: removal.sentence }),
      ...(confirmed === null || top.part.approving === null
        ? {}
        : {
            approving: {
              ...top.part.approving,
              sentence: confirmed.sentence,
              rows: [...top.part.approving.rows, ...confirmed.rows],
            },
          }),
      body_sha256,
      install_seal: install,
      decision_seal: decision,
      ...l,
      class_signed: classOfBody(top.body) === facts.class,
      blast_line: blastOf(top.part.kind, top.body, facts.class),
      license_line: facts.license_blocks ? WARRANT_DATA.lines.licence : null,
      key_class_line:
        facts.signer_key_class === null ? null : `You sign with: ${KEY_CLASS_WORDS[facts.signer_key_class]}.`,
      census_line: facts.lock_row === "keeper.confirm.census_raise" ? WARRANT_DATA.lines.census : null,
      witness_line: WARRANT_DATA.lines.witness,
      enrol_challenge: enrolling ? enrolChallenge(top.body) : null,
    };
    return { ok: true, warrant: deepFreeze(warrant) };
  } catch (e) {
    if (e instanceof Refused) return { ok: false, reason: e.reason, ...(e.path === undefined ? {} : { path: e.path }) };
    return { ok: false, reason: "bad_body" };
  }
}
