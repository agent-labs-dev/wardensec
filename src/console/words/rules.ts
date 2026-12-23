import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
import { STATUS_WORDS as SHARED_STATUS_WORDS } from "./status.js";
// The words of the rule wizard: /rules/new and /rules/<id>/edit.

import { fmtInt } from "../../render/layouts.js";
import type { FieldType } from "../../rules/custom/fields.js";
import { isoSecondWords } from "./when.js";

export const WIZARD_STEPS = Object.freeze([
  "What to watch",
  "Conditions",
  "Preview",
  "Describe",
  "Review and sign",
] as const);

export const ASSET_SERVICE_LABELS: Readonly<Record<string, string>> = Object.freeze({
  accessanalyzer: "IAM Access Analyzer",
  account: "Account",
  ai: "AI services",
  apigw: "API Gateway",
  backup: "AWS Backup",
  canary: "Decoys",
  cicd: "CI/CD",
  cloudhsm: "CloudHSM",
  cloudtrail: "CloudTrail",
  cloudwatch: "CloudWatch",
  cognito: "Cognito",
  config: "AWS Config",
  ec2: "EC2",
  ecr: "ECR",
  eks: "EKS",
  eksaudit: "EKS audit",
  elb: "Elastic Load Balancing",
  events: "EventBridge",
  flow: "VPC flow logs",
  guardduty: "GuardDuty",
  iam: "IAM",
  identitycenter: "IAM Identity Center",
  insp: "Inspector",
  k8s: "Kubernetes",
  kms: "KMS",
  lambda: "Lambda",
  logs: "CloudWatch Logs",
  orgs: "AWS Organizations",
  rds: "RDS",
  rolesanywhere: "IAM Roles Anywhere",
  s3: "S3",
  secretsmanager: "Secrets Manager",
  sm: "SageMaker",
  sns: "SNS",
  sqs: "SQS",
  ssm: "Systems Manager",
  sw: "Software inventory",
});

/** Human-readable group and label for an asset kind id (never raw dotted snake_case). */
export function assetKindParts(kind: string): { readonly group: string; readonly label: string } {
  const dot = kind.indexOf(".");
  if (dot < 0) return { group: "Other", label: kind.replaceAll("_", " ") };
  const prefix = kind.slice(0, dot);
  const rest = kind.slice(dot + 1).replaceAll("_", " ");
  const group = ASSET_SERVICE_LABELS[prefix] ?? prefix.toUpperCase();
  return { group, label: `${group}: ${rest}` };
}

export const RULE_WORDS = Object.freeze({
  title_new: "Write a rule",
  title_edit: "Edit a rule",
  lede: "A rule of your own adds findings. It can never quiet one of Warden's checks or anything else.",
  so_far: "The rule so far",
  nothing_yet: "Nothing chosen yet.",
  step_of: (n: number, total: number) => `Step ${n} of ${total}`,
  next: "Next",
  back: "Back",
  watch_assets: "A kind of asset",
  watch_calls: "Calls to AWS",
  watch_kind: "Which kind",
  choose_kind: "Choose a kind",
  kind_search_label: "Filter asset kinds",
  kind_search_placeholder: "Search asset kinds",
  watch_which_calls: "Which calls",
  calls_search_label: "Filter AWS calls",
  calls_search_placeholder: "Search AWS calls",
  calls_hint: "Pick up to 16 calls Warden receives.",
  live_not_arriving: "Live calls are not arriving yet; asset rules only for now.",
  review_effect: (waitHours: number) =>
    `Takes effect once signed and counts toward the 100-rule limit. Turn it off from its page under Rules (waits ${waitHours} ${waitHours === 1 ? "hour" : "hours"}).`,
  combine: "Match when",
  combine_all: "every condition holds",
  combine_any: "any condition holds",
  add_condition: "Add a condition",
  remove_condition: "Remove",
  field: "Field",
  operator: "Test",
  value: "Value",
  count_label: "At least this many times",
  count_within: "Within this many minutes",
  count_per: "By the same",
  first_time: "The first time this principal",
  join_none: "No related record",
  preview_run: "Run the preview",
  preview_again: "Run the preview again",
  preview_none: "No preview has run on these conditions yet. Sign stays off until one has.",
  preview_now: (n: number) => `Right now: ${n} ${n === 1 ? "record matches" : "records match"}.`,
  preview_window: (days: number) => `Back-test over the last ${days} ${days === 1 ? "day" : "days"}`,
  preview_estimated: "Estimated from 1 day in 7.",
  preview_unread: (n: number) => readFailures.preview("incomplete", n, n === 1 ? "place" : "places"),
  preview_cost: (n: number) => `About ${n} checks each run.`,
  matched_nothing: (days: number) =>
    `This rule matched nothing in ${days} ${days === 1 ? "day" : "days"}. It will not raise anything unless your accounts and clusters change.`,
  preview_queued: "The preview is queued. It runs within a few minutes; reload this page to see it.",
  describe_title: "Title",
  describe_what: "What it checks, in one sentence",
  describe_severity: "Severity",
  describe_severity_none: "Choose one",
  describe_fix: "Fix template (optional)",
  describe_techniques: "Techniques (optional, one per line, such as T1078)",
  review_warrant: "What you are signing",
  turn_on_shadow: "Turn on in shadow",
  turn_on_shadow_hint: "Its findings show as “would have fired” for the shadow days before it posts.",
  turn_on_now: "Turn on now",
  turn_on_now_hint: "Its findings post at once. A high rule turned on now waits a lock and a notice.",
  sign: "Review and sign",
  sign_off: "Sign is off until a preview has run on these exact conditions.",
  edit_waits:
    "Adding a new rule takes effect at once; editing waits its lock. To change a rule at once, add the new version as a new rule and end this one later.",
  drafted_by_agent:
    "Drafted by an agent: it chose only what to watch, the fields and how each is tested. Every value, the title, the sentence and the severity are yours.",
  viewer: "Only an approver can write a rule.",
  unreachable: readFailures.ruleWrite("unavailable"),
  not_found: "There is no rule of yours with that id.",
  no_draft: "There is no agent draft with that id in the latest results.",
  full: "You already have 100 rules, the most an install can hold. Remove one first.",
  describe_plain: (field: string, limit: number) =>
    `${field} needs 1 to ${limit} printable ASCII characters. Use straight quotes and leave out emoji.`,
  describe_need_severity: "Choose a severity.",
  describe_bad_fix: "Use a listed fix template such as R-01 or leave it blank.",
  describe_bad_id: (limit: number) => `Enter up to ${limit} ATT&CK IDs, one per line, like T1078 or T1078.004.`,
  bad_form: "The form did not hold what this step needs. Nothing was kept.",
  picker_unread: failureCopy`The inventory could not be read, so there is nothing to pick from. The inventory request failed. Check the latest full scan in Runs.`,
  picker_empty: "The latest inventory holds no records of this kind.",
} as const);

/** Why a preview could not start, shown on the wizard. */
export const PREVIEW_REFUSAL_WORDS = Object.freeze({
  under_attack: "Previews wait while a case is under attack, so the watch keeps every bit of its time.",
  lane_behind: "Previews wait while the live-event reader is behind its budget.",
  queue_full: "You already have three previews queued. Wait for one to finish.",
  unavailable: failureCopy`Previews cannot run from this console yet.`,
} as const);
export type PreviewRefusal = keyof typeof PREVIEW_REFUSAL_WORDS;

/** Why a rule could not be drafted for signing. */
export const RULE_SIGN_WORDS = Object.freeze({
  no_preview: "Sign is off until a preview has run on these exact conditions. Run the preview, then sign.",
  preview_mismatch: "The preview on file is for other conditions, or its results changed. Run the preview again.",
  invalid: "The rule does not check out against this release's fields. Open it in the wizard to fix it.",
  mismatch: "The rule's id, version or severity does not match the setting being signed.",
} as const);
export type RuleSignRefusal = keyof typeof RULE_SIGN_WORDS;

/** Each field type's control, named for the tests and for the label beside it. */
export const FIELD_TYPE_WORDS: Readonly<Record<FieldType, string>> = Object.freeze({
  bool: "yes or no",
  enum: "one of a list",
  int: "a number",
  age_days: "an age in days",
  cidr: "network ranges",
  account: "AWS accounts",
  ref: "records from the inventory",
  tags: "a tag",
  keyed_text: "names",
});

/** The operators, as a reader says them. */
export const OP_WORDS = Object.freeze({
  eq: "is",
  ne: "is not",
  in: "is one of",
  exists: "is present",
  lt: "is less than",
  le: "is at most",
  gt: "is more than",
  ge: "is at least",
  cidr_in: "is inside",
  account_in: "is in account",
  is: "is",
  has_tag: "has the tag",
} as const);

export const PER_WORDS = Object.freeze({
  principal: "principal",
  session: "session",
  source_net: "source network",
  account: "account",
} as const);

export const FIRST_TIME_WORDS = Object.freeze({
  principal_event: "makes this call",
  principal_regions: "calls from this region",
  principal_net: "calls from this network",
} as const);

export const SEVERITY_WORDS = Object.freeze({
  info: "Info",
  low: "Low",
  medium: "Medium",
  high: "High",
} as const);

// The Rules page and the rule page. Every sentence on them that is not a rule's own words.
export const SOURCE_WORDS = Object.freeze({
  warden: "Warden",
  pack: "Warden's rules",
  lane: "Live events",
  yours: "Yours",
} as const);

// The attack techniques each live-event rule catches, from what it matches (src/lane/rules): the Rules page and its
// technique filter name them as they name a scanner rule's.
export const LANE_TECHNIQUES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  "LR-01": ["T1562.008"],
  "LR-02": ["T1078.004"],
  "LR-03": ["T1098.001"],
  "LR-04": ["T1136.003", "T1098.001"],
  "LR-05": ["T1098.003"],
  "LR-06": ["T1537"],
  "LR-08": ["T1078.004"],
  "LR-09": ["T1078.004"],
  "LR-10": ["T1087.004", "T1580", "T1526"],
  "LR-11": ["T1562.001"],
  "LR-12": ["T1078.004"],
  "LR-13": ["T1562.008"],
});

export const STATUS_WORDS = Object.freeze({
  live: SHARED_STATUS_WORDS.live,
  shadow: "Trial (not raising)",
  not_adopted: "In a rule set not yet adopted",
  withdrawn: "Withdrawn by the vendor",
  field_changed: "Paused: reads a field this release changed",
  off: "Turned off",
  unavailable: SHARED_STATUS_WORDS.unavailable,
} as const);

export const BOOK_WORDS = Object.freeze({
  eventOutcomes: {
    title: "Live event outcomes",
    empty: "This page has no saved events with outcomes. Older event records may have no recorded outcome.",
    newest: "Newest events",
    older: "Earlier events",
    columns: ["Event", "Account", "Accepted", "Outcome", "Details"],
    timeUnknown: "Unknown",
    waiting: "The event is waiting for a recorded result.",
    historical: "This event was saved before per-event outcomes were recorded.",
    overdue: "The retry window passed without a saved result. Check the live event reader and its state storage.",
    hits: (rules: string) => `Matched ${rules}.`,
    suppressed: (rules: string) => `Duplicate plan request suppressed for ${rules}.`,
    faulted: (rules: string) => `Could not evaluate ${rules}.`,
    summary: (
      counts: {
        pending: number;
        ruled: number;
        suppressed: number;
        failed: number;
        expired: number;
        historical: number;
      },
      oldestPendingMs: number | null,
    ) =>
      `On this page: ${counts.pending} pending, ${counts.ruled} ruled, ${counts.suppressed} suppressed, ${counts.failed} failed, ${counts.expired} expired, ${counts.historical} historical.${
        oldestPendingMs === null ? "" : ` Oldest pending event: ${Math.floor(oldestPendingMs / 60_000)} min.`
      }`,
    status: {
      pending: "Pending",
      ruled: "Ruled",
      suppressed: "Suppressed",
      failed: failureCopy`Failed`,
      expired: "Expired",
      historical: "Historical outcome unknown",
    },
    causes: {
      rule_evaluation: "A live event rule failed.",
      rule_handoff: "The rule handoff did not finish before the retry window ended.",
      customer_output: "The customer rule output did not save before the retry window ended.",
      both_outputs: "The rule handoff and customer rule output did not finish before the retry window ended.",
    },
  },
  title: "Rules",
  list_lede:
    "Every check Warden runs for you, and every rule of yours: what it checks, what it last found, and what it fed.",
  write: "Write a rule",
  summary: (checks: number, rules: number, packs: number, techniques: number, yours: number) =>
    `${checks} checks in ${rules} rules and ${packs} ${packs === 1 ? "rule set" : "rule sets"}, mapped to ${techniques} attack ${techniques === 1 ? "technique" : "techniques"}; ${yours} ${yours === 1 ? "rule" : "rules"} of yours.`,
  shadow_until: (day: string) => `On trial until ${day}`,
  filter_source: "Source",
  filter_severity: "Severity",
  filter_status: "Status",
  filter_technique: "Technique",
  filter_found: "Found something in the last 7 days",
  filter_unread: failureCopy`Read failed`,
  any: "Any",
  apply: "Show",
  clear: "Clear filters",
  none_match: "No rule matches these filters.",
  filter_unknown: "A filter in the address is not one Warden knows, so nothing is shown.",
  col_id: "Id",
  col_rule: "Rule",
  col_what: "What it checks",
  col_tested: "Tested",
  not_tested: "Not tested",
  tested_unavailable: failureCopy`Replay results unavailable. The replay returned no usable result. Check the rule in Runs.`,
  replayed: (covered: number, total: number) => `${covered} of ${total} checks`,
  col_severity: "Can grade",
  col_status: "Status",
  col_coverage: "Coverage",
  status_running: "Running",
  status_gaps: (places: string) => `Running with gaps: ${places}`,
  status_waiting: "Waiting for data",
  status_off: "Off",
  turn_off_control: (hours: number) => `Turn off… (quieter: waits ${hours} ${hours === 1 ? "hour" : "hours"}; signed)`,
  turn_off_row_link: "Turn off…",
  cannot_turn_off: "Cannot be turned off: it watches Warden itself.",
  turn_off_heading: "Turn this rule off",
  adopt_row_link: "Adopt rule set",
  adopt_rule_set_link: "Adopt this rule set on Rule updates",
  full_scan_input_date: (at: string) => `Full scan inputs · ${at}`,
  col_last: "Last result",
  col_history: "30 days",
  col_fed: "Used in cases",
  read_everywhere: "Read everywhere",
  read_nothing_needed: "Makes no read of your accounts",
  read_all: (n: number) => `Read in full in ${n} ${n === 1 ? "place" : "places"}`,
  read_in: (w: { readonly accounts: number; readonly regions: number; readonly clusters: number }) => {
    const parts = [
      ...(w.regions > 0 ? [`${w.regions} ${w.regions === 1 ? "region" : "regions"}`] : []),
      ...(w.clusters > 0 ? [`${w.clusters} ${w.clusters === 1 ? "cluster" : "clusters"}`] : []),
    ];
    const of = `${w.accounts} ${w.accounts === 1 ? "account" : "accounts"}`;
    return parts.length === 0
      ? `Read in full, account-wide, in ${of}`
      : `Read in full: ${parts.join(" and ")} of ${of}`;
  },
  input_reads: "Input reads",
  vuln_input_unavailable: (inputs: readonly string[]) => {
    const names: Readonly<Record<string, string>> = {
      "sw.package": "package inventory",
      "sw.platform": "platform inventory",
      "sw.image": "image inventory",
      "insp.finding": "Inspector findings",
    };
    return inputs.length === 0
      ? failureCopy`Not evaluated. This run recorded no input details.`
      : readFailures.inputs("incomplete", inputs.map((input) => names[input] ?? input).join(", "));
  },
  not_evaluated: readFailures.unavailableInput("incomplete"),
  part_evaluated: "Partly evaluated",
  evaluated: "Evaluated",
  full_scan_evaluated_open: (n: number, partial: boolean) =>
    partial
      ? `Full scan: Evaluated (partial inputs, ${n} open ${n === 1 ? "finding" : "findings"})`
      : `Full scan: Evaluated (${n} open ${n === 1 ? "finding" : "findings"})`,
  change_check_not_run: "Not run (outside change scope)",
  fix_unknown:
    "This rule has not established a clean result. Review the check results and input coverage, then check the next full scan.",
  n_checks_not_run: (n: number, of: number) =>
    readFailures.skippedChecks("incomplete", n, of, of === 1 ? "check" : "checks"),
  nothing_estate_first: "Nothing about your accounts on the first scan",
  n_own: (n: number) => `${n} about Warden itself, kept out of the Findings count`,
  found_summary: (found: number, rules: number, total: number, own: number) =>
    `On the last full scan ${found} of ${rules} rules found something: ${total} open ${total === 1 ? "finding" : "findings"}, as Findings counts them${own === 0 ? "" : `, and ${own} about Warden itself, on Install`}.`,
  read_nothing: readFailures.unreadInputs("incomplete"),
  not_run_all: readFailures.notEvaluated("incomplete"),
  coverage_unknown: "Not known yet",
  rule_read_counts: (
    c: { places: number; unread: number },
    excluded: number,
    unchecked: number,
    earlier: number,
  ): string =>
    [
      c.places === 0
        ? "No reads recorded for this rule"
        : c.unread === 0
          ? `All ${c.places} reads completed`
          : `${c.unread} of ${c.places} reads did not complete`,
      ...(excluded === 0 ? [] : [`${excluded} left out of scope`]),
      ...(earlier > 0 ? [BOOK_WORDS.findings_unchecked(earlier)] : []),
      ...(unchecked > earlier ? [BOOK_WORDS.findings_undecided(unchecked - earlier)] : []),
    ].join(", "),
  findings_unchecked: (n: number) => `${n} ${n === 1 ? "finding" : "findings"} from earlier scans not re-checked`,
  // Raised by this scan, left undecided because a read it needs did not answer: never "from earlier scans".
  findings_undecided: (n: number) => `${n} ${n === 1 ? "finding" : "findings"} this scan could not decide`,
  not_read: (n: number, of: number) => readFailures.unreadPlaces("incomplete", n, of),
  not_read_part: (n: number, part: number, of: number) => readFailures.partialPlaces("incomplete", n, of, part),
  read_part: (n: number, of: number) => `Read only in part in ${n} of ${of} ${of === 1 ? "place" : "places"}`,
  audit_off: (n: number, of: number | null) =>
    of === null || of < n
      ? `Audit log off in ${n} ${n === 1 ? "cluster" : "clusters"}`
      : `Audit log off in ${n} of ${of} clusters`,
  flows_off: {
    off: "Flow logs off: addresses not seen",
    partial: "Flow logs on for some networks only",
  },
  reads_off: (n: number) => `Object reads not logged on ${n} sensitive ${n === 1 ? "bucket" : "buckets"}`,
  event_history_unread: (regions: string) => failureCopy`Event history not fully read in ${regions}`,
  last_none: "No result yet",
  last_unread: failureCopy`Run results could not be read. The results request failed. Review this rule in Runs.`,
  last_unread_lane: "Live-event results could not be read. The results request failed. Review this rule in Runs.",
  nothing_new: "Nothing new",
  /** Install and Rules both say a live rule's hits this way, from the one lane read (lane/obs.ts laneHourOf). */
  last_hour_hits: (n: number, at: string) =>
    `${n.toLocaleString("en-US")} ${n === 1 ? "hit" : "hits"} in the hour to ${isoSecondWords(at)}.`,
  hit_is: "A hit is one recorded match by a live rule.",
  result_incomplete: "Inputs incomplete. No clear result.",
  lane_input_unavailable: failureCopy`No verified live input receipt for this rule.`,
  config_recorder_gap: (regions: readonly string[]) =>
    `AWS Config has no customer-managed recorder in ${regions.slice(0, 5).join(", ")}${regions.length > 5 ? ` and ${regions.length - 5} more` : ""}.`,
  lane_no_match: "No matches among received events",
  lane_missing: (regions: string) => `No recent input receipt in ${regions}.`,
  lane_last_event: "Last AWS event",
  lane_observed: "Inputs received since",
  lane_scope: "See live input scope in Watching",
  lane_oldest: (seconds: number, when: string) =>
    `The oldest message in the cycle ending ${when} waited ${fmtInt(seconds)} s.`,
  recon_threshold_unavailable: failureCopy`Warden could not verify a live route for the selected management reads.`,
  n_first: (n: number) => (n === 0 ? "Nothing found on the first scan" : `${n} found on the first scan`),
  look_found: (n: number) => `${n} found`,
  n_new: (n: number) => `${n} new`,
  n_open: (n: number) => `${n} open`,
  n_places: (n: number) => readFailures.places("incomplete", n, n === 1 ? "place" : "places"),
  n_skipped: (n: number) => `${n} ${n === 1 ? "check" : "checks"} skipped`,
  history_label: (n: number) => `${n} new in 30 days`,
  history_label_partial: (n: number, days: number) =>
    `${n} new in the ${days} of the last 30 days whose runs were read`,
  fed_none: "Nothing yet",
  fed_cases: (n: number) => `${n} ${n === 1 ? "case" : "cases"}`,
  fed_agents: (n: number) => `${n} agent ${n === 1 ? "finding" : "findings"}`,
  fed_unread: failureCopy`Cases could not be read just now. No usable case index was returned. Reload Cases.`,
  fed_no_case: "No case yet: no case has used a finding of this rule.",
  varies: "Set by the match",
  sev_range: (lo: string, hi: string) => `${lo} to ${hi}`,
  off_record: "Turned off. Its signed record is in the ledger.",
  // Each live-event rule's name on the Rules page, for what it catches; the test holds it to every lane rule id.
  lane_titles: Object.freeze({
    "LR-01": "Logging or detection change attempted or completed",
    "LR-02": "Decoy touched, seen live",
    "LR-03": "Access key or password made for another user",
    "LR-04": "Burst of new users, roles or keys",
    "LR-05": "Administrator rights granted or trust opened outward",
    "LR-06": "Snapshot, image, bucket or function opened outward",
    "LR-07": "Unusual compute launches",
    "LR-08": "Root use or risky console sign-in",
    "LR-09": "One session across many regions",
    "LR-10": "Burst of discovery reads",
    "LR-11": "Change to Warden resources attempted or completed",
    "LR-12": "Write from a network never seen before",
    "LR-13": "Model access or logging change attempted or completed",
  }) as Readonly<Record<string, string>>,
  lane_title_unknown: "Live-event rule",
  // The rule page.
  back: "All rules",
  not_found: "No rule has this id.",
  checks: "Checks",
  col_check: "Check",
  checks_none: "This rule is judged as a whole.",
  needs: "Needs",
  coverage: "Coverage",
  history: "Run history",
  history_none: "No run has recorded this rule yet.",
  col_run: "Run",
  col_outcome: "Result",
  outcome: { ran: "Ran", unobserved: "Running with gaps", skipped: "Skipped" },
  outcome_unavailable: failureCopy`Not evaluated: the selected reads cannot reach its threshold`,
  check_outcome: {
    ran: "Ran",
    unobserved: "Running with gaps",
    skipped: readFailures.unavailableInput("incomplete"),
  },
  col_last_run: "Last run",
  grid_none: "—",
  grid_lead: "Input reads by account, separate from check evaluation. A dash is a place where this rule makes no read.",
  grid_place: "Place",
  grid_global: "Account-wide",
  findings: "Findings",
  findings_open: (n: number) => `${n} open ${n === 1 ? "finding" : "findings"}`,
  findings_none: "No open findings.",
  lane_findings: "A match of this live-event rule is counted in the history above. It never adds a row to Findings.",
  lane_handed: (grades: string) => `A ${grades} match is handed to Cases.`,
  lane_counted_only: (grades: string) =>
    `A ${grades} match is only counted: no case opens from it, and the console shows its count, not the match itself.`,
  lane_code_only:
    "A case that holds a match of this rule is handled by code alone: the optional AI checks never read it or draft a plan for it.",
  findings_link: "See them grouped",
  findings_link_unchecked: "See findings from earlier scans",
  findings_link_undecided: "See the findings this scan could not decide",
  fed: "What it fed",
  fed_cases_none: "No case has used a finding of this rule in the last 30 days.",
  techniques: "Techniques",
  techniques_none: "None mapped.",
  fix: "How to fix",
  fix_none: "Open this rule's findings: each one names the resource and the change that closes it.",
  fix_nothing_open: "Nothing to fix: this rule has no open finding.",
  fix_unavailable: failureCopy`Check Selected management reads and delivery from the global Region, then wait for the next full scan.`,
  changelog: "What changed in the rule set",
  record: "The record",
  versions: "Versions",
  preview: "Preview",
  grid_read: "Input read",
  grid_not_read: readFailures.gridInput("incomplete"),
  grid_partial: "Input read in part",
  history_looks_unread: failureCopy`Quick-look records could not be read, so this history shows full scans and change checks only. The results request failed. Review this rule in Runs.`,
  record_version: (n: number) => `Version ${n}`,
  preview_none: "No preview is recorded for this rule.",
  preview_ok: "A preview ran on this rule's exact conditions before it was signed.",
  edit: "Edit",
  promote: "Promote to live",
  turn_off: "Turn off",
  turn_off_why: "Why",
  turn_off_hint: "This drafts a change to sign. The rule stays on until you sign it.",
  turn_off_held_silent: "This rule is held silent by signed policy.",
  turn_off_change_settings: "Change in Settings",
  turn_off_waiting_until: (when: string) => `A turn-off change is waiting until ${when}.`,
  turn_off_waiting_approvals: (more: number) =>
    `A turn-off change needs ${more} more ${more === 1 ? "approval" : "approvals"}.`,
  turn_off_waiting_link: "Turn-off waiting",
  turn_off_pending_link: "Open Pending",
  turn_off_pending_unread: failureCopy`Pending rule changes are unconfirmed. Check Pending before drafting another turn-off.`,
  filter_apply: "Apply filters",
  field_changed_note: "This release changed a field the rule reads. Edit it to a new version to put it back to work.",
  withdrawn_note: "The vendor withdrew this rule set. Its rules keep running until you sign the change that drops it.",
  not_adopted_note: "This rule is in a rule set your install has not adopted, so it does not run.",
} as const);

export const OPTIONAL_SET_WORDS: Readonly<Record<string, { readonly name: string; readonly reads: string }>> =
  Object.freeze({
    "crypto-signing": {
      name: "Crypto signing",
      reads: "KMS keys, CloudHSM and signing infrastructure",
    },
    cognito: {
      name: "Cognito",
      reads: "Cognito user pools and identity pools",
    },
    edge: {
      name: "Edge",
      reads: "API Gateway and edge routing configuration",
    },
  });

/** Why a rule could not run (model/rule-unavailable.ts): its missing input, why, and the next step. */
export const RULE_UNAVAILABLE_WORDS = Object.freeze({
  line: (input: string, why: string) => `Needs ${input}: ${why}.`,
  inputs: "its inputs",
  no_read: "no read of it reached the last full scan",
  ecs_why: "Warden does not read inside Kubernetes clusters on ECS hosting",
  not_possible: "Not possible on this hosting.",
  recon_input: "all ten selected management reads in ten minutes",
  recon_why: "the management read route or the live reader is unverified",
  recon_next: {
    text: "Check Selected management reads in",
    linkText: "Install › Parameters",
    href: "/install#parameters",
  },
  advisory_input: "advisory knowledge",
  advisory_why: "no verified advisory knowledge has reached this install yet, so no software can be matched",
  advisory_next: {
    text: "See when advisory knowledge last arrived on",
    linkText: "Vulnerabilities",
    href: "/vulnerabilities",
  },
  lane_input: "live events forwarded from every watched Region",
  lane_why: "no verified live input receipt for this rule",
  /** The Rules header's sum: every row in exactly one of these. */
  partition: (c: {
    readonly total: number;
    readonly ran: number;
    readonly unavailable: number;
    readonly notAdopted: number;
    readonly lane: number;
    readonly off: number;
  }) =>
    `${c.total} rules: ${c.ran} scheduled ${c.ran === 1 ? "rule" : "rules"} can run, ${c.unavailable} could not run (an input is missing), ${c.notAdopted} ${c.notAdopted === 1 ? "is" : "are"} in rule sets not adopted, ${c.lane} live-event ${c.lane === 1 ? "rule" : "rules"} wait for events${c.off === 0 ? "" : `, ${c.off} ${c.off === 1 ? "is" : "are"} off`}.`,
});

// Rules › Updates: optional built-in rule sets and the vendor's signed rule sets, in plain words, and Adopt.
export const UPDATE_WORDS = Object.freeze({
  title: "Rule updates",
  back: "All rules",
  tab: "Updates",
  lede: "Warden's checks ship in signed rule sets. Adopting or updating a rule set changes nothing until you sign it.",
  arrives: "A newer vendor rule set arrives with each release you adopt.",
  adopted_now: (serial: number) => `You are running vendor rule set ${serial}.`,
  adopted_none:
    "This install runs the rule sets its release carries; no newer vendor rule set has been adopted on top.",
  unread: failureCopy`The rule sets could not be read just now. No usable list was returned. Reload before changing any rules.`,
  none_wired:
    "This install runs the rule sets its release carries. A newer vendor rule set arrives with the next release you adopt.",
  none_newer: "No newer vendor rule set is waiting.",
  optional_heading: "Optional rule sets waiting to be adopted",
  optional_lede: "These built-in rule sets are already in this release and can be adopted now.",
  optional_unread: failureCopy`The ledger did not supply a current list of rule sets. Reload in a few seconds.`,
  optional_effect: (count: number, reads: string, waitHours: number) =>
    `+${count} ${count === 1 ? "rule" : "rules"}; reads ${reads}; louder: in effect once signed; undoing waits ${waitHours} ${waitHours === 1 ? "hour" : "hours"}.`,
  adopt_optional: (name: string) => `Adopt ${name} rule set`,
  pack_title: (serial: number, issued: string) => `Rule set ${serial}, issued ${issued}`,
  withdrawn: "The vendor took this rule set back. It cannot be adopted.",
  revoked: "The vendor revoked this rule set. It cannot be adopted.",
  waits: (day: string) => `Adoptable from ${day}.`,
  unreadable: {
    RULEPACK_SIZE: "This rule set is larger than Warden reads.",
    RULEPACK_HASH: "This rule set's bytes are not the ones the signed index names.",
    RULEPACK_FORMAT: "This rule set is not in the form Warden reads.",
    RULEPACK_NOT_CANONICAL: "This rule set is not in its one canonical form.",
    RULEPACK_SERIAL: "This rule set's serial is not the one the signed index names.",
    RULEPACK_ISSUED: "This rule set's date is not the one the signed index names.",
    RULEPACK_DUPLICATE: "This rule set names a rule twice.",
    RULEPACK_CHANGES: "This rule set's changes do not match its rules.",
    RULEPACK_TOO_NEW: "This rule set needs a newer release than the one you run.",
  },
  not_stocked: "This rule set has not been delivered to this install yet.",
  changes: "What changed",
  added: "Added",
  changed: "Changed",
  retired: "Ended",
  why: "Why",
  summary: (added: number, changed: number, retired: number) => `Adds ${added}, changes ${changed}, ends ${retired}.`,
  raised: (n: number) => `${n} ${n === 1 ? "rule is" : "rules are"} raised in severity.`,
  lowered: (n: number) => `${n} ${n === 1 ? "rule is" : "rules are"} lowered in severity.`,
  loud: "Adopting only adds detection, so one signature puts it to work at once.",
  quiet: "Adopting ends or changes a rule, or lowers one, so it is a quiet change and waits before it takes effect.",
  shadow:
    "A new rule starts in shadow: it records what it would have found and posts nothing until it has proved itself here.",
  backtest: "Back-test over your stored history",
  backtest_rule: (id: string, n: number) => `${id} would have matched ${n} ${n === 1 ? "record" : "records"}.`,
  backtest_none: "No back-test has run yet, so how many records the new rules match here is not known.",
  need_current: "The rule set you run is not delivered here, so the difference to this one cannot be shown or signed.",
  adopt: (serial: number) => `Adopt rule set ${serial}`,
  adopt_why: "Why",
  viewer: "Adopting a rule set needs a signature, which a viewer cannot give.",
} as const);

export const LANE_MATCH_WORDS = Object.freeze({
  handled: "Live-event matches are handled by live events rather than the Findings table.",
  handed_off: (grades: string) => `Matches graded ${grades} are handed off to Cases.`,
  code_only: "Cases holding this rule are decided by code only, never sent to the model planner.",
  recorded: (grades: string) => `Matches graded ${grades} are recorded below for inspection.`,
  none_recorded: (grades: string, maxShown: number, keptDays: number) =>
    `Matches graded ${grades} are recorded for inspection (the last ${maxShown} shown; kept ${keptDays} days). No ${grades} match is in the retained history.`,
  unread: (grades: string) =>
    failureCopy`Matches graded ${grades} are recorded for inspection, but their stored records could not be read. The results request failed. Review this rule in Runs.`,
  table_intro: (shown: number, maxShown: number, keptDays: number) =>
    `Recorded matches below the Cases hand-off grade (${shown}; the last ${maxShown} shown; kept ${keptDays} days):`,
  col_time: "Time",
  col_grade: "Grade",
  col_account: "Account",
  col_region: "Region",
  col_event: "Event",
  col_reason: "Reason",
});

export const ruleScreenTitle = (title: string): string => title.replaceAll(/\bposture\b/gi, "setup");
