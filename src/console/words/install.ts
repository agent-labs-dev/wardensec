import { timing } from "../../authority/kernel/classes.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import type { GateCode } from "../../gate/codes.js";
import type { AdoptionJournalView } from "../../gate/journal.js";
import { type AdoptionWait, adoptionWait, signedLast, WAIT_WORDS } from "../../gate/release-return.js";
import { hubWatchOrganization } from "../../install/hub-names.js";
import type { ALARM_TOKENS } from "../../obs/labels.js";
import { ROOT_TRUST_HINT, releaseCommand } from "../../release/command.js";
import { failureCopy } from "./failure-copy.js";
import { LEDGER_WORDS } from "./ledger.js";
import { type ReadCause, readFailures } from "./read-failures.js";
import { START_WORDS } from "./start.js";
import { STATUS_WORDS } from "./status.js";
import { dateTimeWords } from "./when.js";

export const INSTALL_PAGE = Object.freeze({
  stack_mismatch: "InstallId does not match. Check the account and Region.",
  inventory_wait: "Waiting for the first inventory. Check Runs after the first full scan.",
  get inventory_missing() {
    return readFailures.inventory();
  },
  title: "Install",
  // The status first, then the health it summarises, then what it costs and where it lives, then the rest.
  sections: [
    { id: "health", title: "Health" },
    { id: "footprint", title: "Footprint" },
    { id: "where", title: "Where it lives" },
    { id: "version", title: "Version" },
    { id: "checks", title: "AWS checks" },
    { id: "door", title: "Sign-in" },
    { id: "placement", title: "Placement and console" },
    { id: "parameters", title: "Parameters" },
    { id: "uninstall", title: "Uninstall" },
  ],
  console_lede: (done: number, of: number, waiting = 0, hosting?: "ecs") =>
    `What this console can check of its own setup from inside the ${hosting === "ecs" ? "task" : "cluster"} it runs in: ${done} of ${of} in place${waiting === 0 ? "" : `, ${waiting} waiting for the first full scan`}. Every ${hosting === "ecs" ? "EKS" : "other"} cluster in your accounts is on`,
  console_unread: failureCopy`This console could not read its own setup. The setup check failed. Check the latest scan and reload Install.`,
  release_checks:
    "Release integrity checks adoption and image verification. Running now identifies this console’s release; delivery confirmation below is a separate check by the install service.",
  back: "Back to Install",
  pieces: "Install pieces",
  pieces_read: (count: number, at: string) => `${count} installed resource records · ${at}.`,
  pieces_unread: failureCopy`Install inventory has not been read.`,
  first_check: (name: string) => `First check · ${name}`,
  status_since: (at: string) => `since ${at}`,
  health_readback: "Health readback",
  reference_fold: "Where it lives, footprint, release, checks, sign-in, placement, parameters and uninstall",
  reference_nav: "Install pages",
  reference_notes: Object.freeze({
    footprint_unread: failureCopy`Monthly estimate unavailable. The last scan returned no inventory. Check again after the next scan.`,
    version_running: (v: string) => `Running ${v}.`,
    version_fallback: "Release details and adoption status.",
    checks: "Read-only AWS prerequisite checks.",
    door_fallback: "Console sign-in status.",
    door_count: (n: number) => `${n} ${n === 1 ? "person" : "people"} in sign-in roster.`,
    placement_ecs: "Runs on ECS Fargate.",
    placement_eks: "Cluster placement and console delivery.",
    parameters: "Signed install parameters and stack values.",
    uninstall: "Signed removal plan and surviving resources.",
  }),
  health_evidence: "Health evidence",
  version_unread: failureCopy`Could not read the signed record for the release comparison. The comparison is incomplete. Check the console log for the release read.`,
  // the release's own software list matched against the advisories.
  self_vulns_title: "Known vulnerabilities in this Warden release",
  bad_window: "This page takes one query value, window, which is one of 24h, 7d, 30d, 90d or 365d.",
} as const);

type ReturnHeld =
  | "updating"
  | "stuck"
  | "settings"
  | "floor"
  | "order"
  | "plan"
  | "superseded"
  | "recheck"
  | AdoptionWait;

/** Install › Version: what the gate did with the newest adoption, from its journal. */
export const ADOPTION_WORDS = Object.freeze({
  unread: failureCopy`Could not read a release delivery or running-workload check from the install service. The delivery check did not confirm the running release. Check the latest upgrade in the install service log.`,
  applying: (v: string) => `The install service has not confirmed delivery of ${v}.`,
  return_held: (v: string, why: ReturnHeld) =>
    `The return to ${v} is held, and nothing of it was sent. ${
      why === "updating"
        ? "The console stack, wardensec-ecs, is still being updated. The return goes on when that update completes."
        : why === "stuck"
          ? "The console stack, wardensec-ecs, rolled back or failed, and the older release stops there. Adopt the newer release again."
          : why === "settings"
            ? "The older release cannot read a setting or a record that the newer one wrote. Adopt the newer release again."
            : why === "floor"
              ? "The release that runs now does not allow a return this far back. Adopt the newer release again."
              : why === "order"
                ? "The older release reads adoptions in the order they were signed, and here that order ends at another one. Adopt the newer release again. Then approve the return again."
                : why === "plan"
                  ? "The older release takes its deployment plan from the approval that was signed last, and this plan was approved in another one. Adopt the newer release again. Then approve the return again."
                  : why === "superseded"
                    ? "Another adopted release is in force now, so this return does not go ahead."
                    : why === "recheck"
                      ? "What held it at the last check may be over. The install service judges the return again on its next run, and it runs every 15 minutes. Wait for that check before you sign another adoption."
                      : WAIT_WORDS[why]
    }`,
  delivered: (v: string, evidence: string) =>
    `${v} was delivered. The install service could not yet confirm it is running from ${evidence}.`,
  watching: (v: string, evidence: string) =>
    `${v} was delivered. The install service is checking ${evidence} to confirm it is running.`,
  held: (v: string, evidence: string) =>
    `The install service could not confirm ${v} running from ${evidence}. The rollout is on hold.`,
  settled: (v: string, evidence: string) => `The install service confirmed ${v} running by checking ${evidence}.`,
  rolling_back: (v: string, evidence: string) =>
    `The install service is returning to ${v}. It has yet to confirm ${evidence} for that release.`,
  rolled_back: (from: string, to: string, evidence: string) =>
    `The install service returned from ${from} to ${to} and confirmed it running by checking ${evidence}.`,
  eks_evidence: "the image digests of pods owned by Warden and the scan schedules",
  ecs_evidence: "ECS service counts, task definitions and running container image digests",
  missing_release_evidence: (v: string) =>
    `${v} was delivered. Its signed release lacks the image evidence required to check what is running.`,
  refused: (v: string, why: string) =>
    `The install service refused the change to ${v} because ${why}. Sign a new adoption to try again.`,
  recovery_title: "If the console cannot be reached",
  recovery: [
    "Ask your AWS administrator to run warden refresh to start recovery with the adopted release.",
    "Your AWS administrator can resend an invitation with warden door reissue <e-mail>. For a used sign-in, they verify your identity and add --reset-used to reset your password and authenticator. Your signing passkey stays separate.",
    "authority sign-offline, the launcher's command, lets an approver whose key signs a raw challenge outside a browser approve a change without the console; a passkey kept in a password manager signs only on the signing page.",
  ],
});

/** Install › AWS checks: the guided steps, each with a read-only Check. */
export const CHECK_WORDS = Object.freeze({
  lane_access: "Bedrock access",
  lane_probe: "The scanner checks each signed AI check with one billed probe per revision.",
  review_probes: "Review probes",
  lede: "Steps only your AWS administrator can take. Check asks Warden's read-only checks function; it changes nothing.",
  titles: {
    bedrock_access: "Bedrock model access for the agents",
    dns_delegation: "The console's DNS delegation",
    email_confirmed: "Pager and Notice subscriptions",
    eks_access_entries: "Clusters accept access entries",
    org_trusted_access: "Organization trusted access",
  },
  status: {
    done: "Done",
    needed: "Needs you",
    not_needed: "Not needed",
    unknown: "Not known",
    limited: "Asked too often; try again in a minute",
  },
  not_asked: "Not asked yet.",
  not_asked_press: "Press Check to read it from AWS now.",
  // What is true of each step whether or not it was asked: said under "not asked", so a step never reads as fine.
  not_asked_by: {
    bedrock_access:
      "Until Bedrock model access is granted, no AI agent can call a model; fixed rules decide every finding.",
    dns_delegation: "",
    email_confirmed:
      "Until a subscription is confirmed, Amazon SNS delivers nothing to that address, and Install's Needs a person says whether the silence alarm reaches anyone.",
    eks_access_entries: "",
    org_trusted_access: "",
  } as const,
  models: "Configured Bedrock models:",
  model_off: "off",
  no_answer: "The checks function returned an unreadable result. Reload Install or Settings and retry the check.",
  no_answer_short: "No answer",
  history_warning: (reason: string) => `Check history warning (${reason}).`,
  partial_checks: "Earlier check results from the records read",
  recent_checks: (shown: number, maxShown: number, keptDays: number) =>
    `Recent checks (${shown}; the last ${maxShown} shown, kept ${keptDays} days):`,
  failure: {
    unconfigured:
      "The checks function is not configured. Ask the install administrator to check the installation in CloudFormation.",
    denied:
      "AWS refused to invoke the checks function. Ask the install administrator to check the console role's access to the function's live alias.",
    throttled: "AWS throttled the request. Try Check again in a minute.",
    unavailable: failureCopy`The console could not reach the checks function. Try Check again.`,
    invalid_response: "The checks function returned an unreadable result. Try Check again.",
    function_error:
      "The checks function reported an error. Ask the install administrator to open the wardensec-checks logs in CloudWatch.",
  },
  cannot_check: "This console cannot ask the checks function.",
  check: "Check",
  checked_at: "Checked at",
});

/** Install › Door: each person's sign-in at the door, as the install gate left it. */
export const DOOR_WORDS = Object.freeze({
  read_again: "Read the sign-ins again",
  other_unread: failureCopy`Other sign-ins could not be read. The sign-in status request failed. Check the user directory and reload Sign-ins.`,
  first_sign_in: "At first sign-in, set a new password and an authenticator app.",
  owner: "The setup sign-in (the owner address typed at setup)",
  unread: failureCopy`The installer has not reported anyone's sign-in yet.`,
  none: "Nobody has a sign-in yet.",
  setupConflict:
    "The setup identity conflicts with an existing pool user. Follow the administrator recovery commands in the install service report.",
  states: {
    open: "Account confirmed.",
    invited: "Invitation sent. First sign-in is pending.",
    resent: "An invitation was resent. An earlier invitation may also have arrived.",
    not_accepted: "Did not accept in time: invite them again under Settings, People.",
    no_address: "Waiting for the address bound to the signed invitation.",
    mismatch:
      "No sign-in was made because the stored address did not match the signature. Sign a new invitation under Settings, People.",
    removed: "Their sign-in was removed.",
    unread: failureCopy`The install service could not read their sign-in. The directory returned no usable account. Check the person in the directory.`,
    held: "Your pager was told; their sign-in waits out the viewer hold.",
    held_day: "No confirmed pager mail could tell you first, so their sign-in waits a day.",
    created_unconfirmed: LEDGER_WORDS.created_unconfirmed,
    attempt_unknown: LEDGER_WORDS.attempt_pending,
    attempt_unrecorded: LEDGER_WORDS.attempt_unrecorded,
    notice_refused: "The notice to your pager could not be confirmed as sent, so their sign-in waits a day.",
    cancelled: "Cancelled after the notice; they cannot sign in.",
    address_taken:
      "No sign-in was made because the pool reported that the address was already in use. Resolve the conflict, then sign a new invitation under Settings, People.",
    username_taken: "The username is already in use. Resolve the conflict and sign a new invitation.",
    identity_conflict: "The pool reported a conflicting identity. Resolve the conflict and sign a new invitation.",
    resend_failed: failureCopy`Resend not delivered: the pool could not send the invitation mail. The account was kept. Sign a new invitation.`,
    mail_failed: failureCopy`The mail could not be sent. No sign-in was made. Sign a new invitation.`,
    create_refused: "No sign-in was made because the pool declined it, so sign a new invitation.",
  },
});

/** Install › Where it lives › Who can change Warden: the deploy window's fold, one label per part. */
export const DEPLOY_WINDOW_FOLD = Object.freeze({
  summary: "When a deploy window opens, how long it lasts, the emergency stop, and what is left",
  opens: "When it opens.",
  closes: "How long it lasts.",
  stop: "The emergency stop.",
  left: "What is left open.",
  org: "In an organization.",
});

/** Install › Where it lives › Who can change Warden: how such a change is caught, with no release number. */
export const WHO_CAN_CHANGE_CAUGHT = "Warden records a finding when it detects such a change.";

/** Install › Placement and console: the recorded install choices. */
export const PLACEMENT_WORDS = Object.freeze({
  installed_unread: failureCopy`Which pieces are installed has not been read yet, so all of them are listed.`,
  workloads_unread: failureCopy`Warden's workloads in the cluster are listed once an inventory reads them by name.`,
  lede: "Where Warden runs and how its workloads are delivered. See Parameters for the recorded node group and footprint choices.",
  rows: [
    { name: "NodeGroupName", stack: "cluster", title: "Placement (node group)" },
    { name: "FootprintSize", stack: "cluster", title: "Footprint size" },
    { name: "GitopsServiceAccount", stack: null, title: "Delivery" },
    { name: "EsoServiceAccount", stack: null, title: "Secrets controller" },
  ] as const,
  signed: "Set by approvers",
  release_default: "The install's value; no approver has changed it.",
  unread: failureCopy`The signed record could not be read. Sign-in details are incomplete. Check the console log for the roster read.`,
  unverified: "The install service has not verified this signed value in the stack.",
  delivery_setup: "The install service applies every release.",
  delivery_gitops: "Your pipeline applies the workloads; the install service applies the rest.",
  secrets_controller:
    "The External Secrets controller account whose writes to Warden's own Secrets are Warden's work; any other account's still raise.",
  console_title: "Console",
  console_on: "On, and required: the first signature and every signed change happen in this console.",
  ecs_lede:
    "Where Warden runs. On ECS there is no node group, no GitOps delivery and no secrets controller to set: the install service applies every release.",
  ecs_title: "Hosting",
  ecs_where:
    "ECS on Fargate, in a network of its own. Each task runs on its own; Warden's tasks share no node with your workloads.",
});

export const SETUP_WORDS = Object.freeze({
  viewer:
    "You can read but not approve: an approver let you read this console. Ask an approver if you need to approve changes.",
  bucket_denied:
    "The console's AWS role cannot read the state bucket. That is part of the install, not a setting: the install's own recovery puts it back.",
  not_pushed: (answer: string) => `The last run did not push: its destination answered ${answer}.`,
  no_signer: "Nobody can sign on the older record of decisions. Approvers sign changes on the Ledger page.",
  no_keeper: "No approver can sign: none holds a live passkey. An approver adds one under Settings, People.",
  suspended: (schedule: string) =>
    `The schedule ${schedule} is suspended, so no run will start. No signed setting paused it.`,
  /** The state of a row that waits on the first full scan, which is running. */
  waiting: "running",
  record_starting: (since: string) =>
    `The first full scan has been running since ${since}; it writes Warden's record when it ends.`,
  run_starting: (since: string) =>
    `The first full scan has been running since ${since} and nothing has failed; this row reports on it when it ends.`,
});

/** Install › Version › Known vulnerabilities in this Warden release. */
export const SELF_VULN_WORDS = Object.freeze({
  lede: "Warden matches the software list of the release you run against the same advisories as your own software, ranked by how reachable and how powerful its own parts are.",
  get not_read() {
    return readFailures.selfVulns();
  },
  none: (release: string): string => `No advisory matches the software list of release ${release}.`,
  some: (release: string, n: number): string =>
    `${n.toLocaleString("en-US")} ${n === 1 ? "advisory matches" : "advisories match"} the software list of release ${release}.`,
  raises:
    "Anything ranked This week or higher also raises a warning that no one can silence; lower ones are listed here only.",
  unread_components: (n: number): string =>
    `${n.toLocaleString("en-US")} ${n === 1 ? "entry" : "entries"} of the list could not be read as a package because the package details are incomplete. Review the software list before relying on these matches.`,
  heads: ["Advisory", "Component", "Installed", "Fixed in", "Band", "Runs in", "Fixed by release"] as const,
  none_fixed: "No newer verified release fixes it yet",
  no_fix: "no fix known",
  bands: { fix_now: "Fix now", this_week: "This week", plan: "Plan", long_tail: "Long tail" } as const,
});

export const VERDICT_WORDS = Object.freeze({
  unread: failureCopy`Warden does not know whether it is watching. The scan supplied no usable telemetry for a health result. Check the latest run and reload Install.`,
  failed: (at: number) =>
    failureCopy`The read of the health result failed at ${dateTimeWords(at)}. Current health is unknown.`,
  read_failure: (
    run: string,
    finished: string,
    checked: string,
    result: "missing" | "unreadable" | "invalid",
  ): string => {
    const source = `The scan telemetry for run ${run}, which finished ${finished},`;
    if (result === "unreadable")
      return `Health result unavailable. ${source} could not be read because the storage request failed at ${checked}. Check access to the run record and retry.`;
    const reason = result === "missing" ? "is missing" : "could not be verified";
    return `Health result unavailable. ${source} ${reason} when the console checked at ${checked}. The health result is unconfirmed. Check the run record in the state bucket.`;
  },
  chains_measure: "Whether scan records and signed decisions verify.",
  tile_source: (source: string, age: string): string => `${source} · ${age}`,
  read_alarm: "See wardensec-verdict-read-failed in CloudWatch for the scanner’s read of the result.",
  verdict_source: "Health evaluation",
  scan_source: "Full scan record",
  license_source: "License read",
  scan_finished: "Full scan finished",
  scan_finished_source: (age: string): string => `full scan that finished ${age}`,
  none: "No health result has been recorded. Runs shows which scans have started or finished.",
  /** The first full scan running: Now's own headline, then when the first verdict comes. */
  starting: (since: string, span: string): string =>
    `${START_WORDS.headline(since, span)} The first health result is written when it ends.`,
  outside: (pill: string): string =>
    `Alerts and status checks outside the console carry only the word "${pill}", never what Warden found, so nothing about your accounts leaves the console.`,
  /** Said when the newest read names nothing it could not see. */
  clear: "No problems in the recorded health checks",
  /** The count of what the newest read could not see, before the list Now leads with. */
  limits: (n: number): string => `${n} ${n === 1 ? "limit" : "limits"} on what Warden sees`,
});

/** Install › Health › How this install is set up: the block's line under its heading. */
export const ASSURANCE_BLOCK_WORDS = Object.freeze({
  sub: "Not part of the status above. Each row says whether it still holds as signed; the full list says what someone would need to get past each one and how to make it stronger.",
  summary_held: "No setup exceptions recorded.",
  summary_exceptions: (count: number, total: number) => `${count} of ${total} checks have exceptions.`,
  link: "See every setup check",
  intro: "Each row says what someone would need to get past it, and the one step that would make it stronger.",
  unchecked: "no recorded baseline",
  no_pager_subscriber: ". Pager has no subscriber.",
  checked_held: "Every row that could be checked is as signed.",
  unchecked_line: (labels: readonly string[]) => `No recorded baseline for ${labels.join(", ")}.`,
  unchecked_card:
    "This installation has no record of who could change Defend's code at setup. Warden cannot compare current access with the original access.",
});

// What a run's record adds to one of Warden's own rows on Install.
export const OWN_HEALTH_WORDS = Object.freeze({
  flooded_name: (name: string, region: string | null) =>
    `The name was ${name}${region === null ? "" : `, in ${region}`}.`,
});

/**
 * Install › Health › Needs a person: each row is one sentence and one action, under the word for its kind. A check
 * with no answer says why: it cannot tell (an input should have come and did not) or it is not due yet (with when).
 */
/** A partial receipt listing draws no newest-cycle, stalled or overdue conclusion. */
export const READER_PARTIAL_WORDS = "Figures cover only the cycle receipts read.";

export const READER_RECOVERY_WORDS =
  "The reader targets 60 seconds while running. If its node is lost, a replacement resumes reading when it starts and acquires the lease. The queues retain unacknowledged events for four days.";

export const HEALTH_ROW_WORDS = Object.freeze({
  scope_unread: failureCopy` The scan reported incomplete coverage. Open the finding to review the missing reads.`,
  dns_traffic: "A DNS alarm fired. Check the resolver logs to identify the source.",
  kinds: {
    fail: STATUS_WORDS.failing,
    look: STATUS_WORDS.look,
    unknown: STATUS_WORDS.unknown,
    not_due: STATUS_WORDS.not_due,
  },
  counts: {
    fail: (n: number) => `${n} failing`,
    look: (n: number) => `${n} to look at`,
    unknown: (n: number) => `${n} ${n === 1 ? "check" : "checks"} Warden cannot judge`,
    not_due: (n: number) => `${n} ${n === 1 ? "check" : "checks"} not due yet`,
  },
  first: "First:",
  // The status line: the verdict, the list's rows counted by kind, and the first row.
  headline: {
    attention: (counts: string, first: string) => `Watching, with ${counts}. First: ${first}`,
    failing_one: (first: string, since: string) => `A check Warden runs on itself is failing. ${first}${since}`,
    failing: (counts: string, first: string, since: string) =>
      `A check Warden runs on itself is failing: ${counts}. First: ${first}${since}`,
    since: (when: string) => ` Since ${when}.`,
  },
  since: "Since",
  first_due: "First due",
  not_run: (whats: string) => `Not checked on this install: ${whats}.`,
  estate_starting: "The first full scan fills this in when it ends.",
  /** The full run's tile while the first full scan runs. */
  running_since: (since: string) => `since ${since}`,
  /** Needs a person while the first full scan runs: nothing has failed, and the first verdict judges the rest. */
  starting:
    "Nothing has failed. What needs a person is judged by the first health result, written when the first full scan ends.",
  // Warden's own informational notes below high, listed under the rows: each opens its own page.
  own_notes: (n: number, by: readonly string[] = [], above = 0) =>
    `Warden's checks on itself: ${n} ${n === 1 ? "row" : "rows"} open${by.length === 0 ? "" : ` (${by.join(", ")})`}. They are about Warden, not your accounts, and no count of your findings includes them.${above === 0 ? "" : ` ${above === n ? (n === 1 ? "It is" : "Each is") : `${above} ${above === 1 ? "is" : "are"}`} listed above${above === n ? "" : "; the rest are here"}.`}`,
  // A check that is not due yet, said as what will answer it.
  not_due: {} as Partial<Record<string, string>>,
  // The pager check while dead-man alarms have not yet counted the install's first run: named by what each counts.
  not_due_pager: (counts: readonly string[]) =>
    counts.length <= 1
      ? `The alarm that pages when ${counts[0] ?? "runs"} stop has not yet counted the first one; it settles once it has.`
      : `The alarms that page when ${counts.slice(0, -1).join(", ")} or ${counts.at(-1)} stop have not yet counted the first of each; each settles once it has.`,
  not_due_any: (what: string) => `Nothing has had time to answer ${what} yet.`,
  unread_rows: (labels: readonly string[]) =>
    `The newest full scan could not read ${labels.length === 1 ? "this setting" : `these ${labels.length} settings`}, so it is not counted as held: ${labels.join(", ")}. The scan returned incomplete settings. Review the missing reads in Runs.`,
  defend_sweep_not_due: {
    setup: "Defend is being set up: its verifier has not made its first healthy check yet.",
    reported: (by: string) =>
      `Defend's verifier has reported; Warden's newest read found no healthy check yet. Each change check reads it again; one that starts after ${by} and still finds no healthy check makes this a Look.`,
  },
  defend_sweep_look: {
    window:
      "Defend's verifier had made no healthy check when Warden last read it, and Defend's two hours to finish deploying have passed.",
    late: "Defend's verifier has reported, and a check that started more than 15 minutes later still found no healthy check.",
  },
  // One partial full scan whose reads went missing, said once: its run state, its missed reads and a scope read in part.
  partial_reads: "The newest full run did not read everything: some of its reads did not complete.",
  // The change check's tile when its newest check read only part of what it reads; the page names the limits above.
  change_partial: (at: string) => `Its newest check, at ${at}, did not read everything; the limits are named above.`,
  finding: "Open the check and its remedy",
  guide: (label: string) => `Read the guide for ${label.charAt(0).toLowerCase()}${label.slice(1)}`,
  license: {
    expiring: (days: number | null) =>
      days === null
        ? "The license expires soon. Warden keeps watching."
        : days <= 0
          ? "The license expires today. Warden keeps watching."
          : `The license expires in ${days} ${days === 1 ? "day" : "days"}. Warden keeps watching.`,
    expired: (days: number | null) =>
      days === null
        ? "The license has expired. Warden keeps watching; changes to what it watches need a license."
        : `The license expired ${days >= 0 ? "today" : `${-days} ${days === -1 ? "day" : "days"} ago`}. Warden keeps watching; changes to what it watches need a license.`,
    unlicensed: () => "No license is installed. Warden keeps watching; changes to what it watches need a license.",
    invalid: () =>
      "The installed license is not valid. Warden keeps watching; changes to what it watches need a license.",
    valid: () => "The license is valid.",
    act: { text: "Add or renew it under Settings, License", href: "/settings#licence" },
  },
  // What a person does about each check, as words and the page that does it; null: the check's own runbook page.
  actions: {
    "cadence.full": { text: "See the full scans on Runs", href: "/runs" },
    "cadence.log": { text: "See the change checks on Runs", href: "/runs" },
    "cadence.orders": { text: "See the runs on Runs", href: "/runs" },
    "run.state": { text: "See what it missed on Runs", href: "/runs" },
    "run.died": { text: "See the stopped scan, its cause and next step on Runs", href: "/runs" },
    "coverage.reads": { text: "See which reads failed on Coverage", href: "/coverage" },
    "coverage.places": { text: "See the places out of scope on Coverage", href: "/coverage" },
    "coverage.families": { text: "See which kinds of event went unseen on Coverage", href: "/coverage" },
    "chain.run": { text: "See the run record chain under Integrity", href: "/install/reference/health#integrity" },
    "chain.authority": { text: "See the signed records on Ledger", href: "/ledger" },
    "assurance.drift": { text: "See gaps in settings coverage", href: "#assurance" },
    "model.canary": { text: "See the agents on Agents", href: "/agents" },
    "model.spend": { text: "See model spend on Agents", href: "/agents" },
    "delivery.notify": { text: "Check where alerts go under Settings, Alerts", href: "/settings#alerts" },
    "alarms.pager": { text: "View alarm evidence", href: "/install/reference/health#alarms" },
  } as Partial<Record<string, { readonly text: string; readonly href: string }>>,
});

/** What each dead-man alarm counts, as a person says it: the runs whose stopping it pages on. */
export const DEADMAN_COUNTS = Object.freeze({
  deadman_anchor: "runs that wrote their run record",
  deadman_full: "full scans",
  deadman_log: "change checks",
  defend_deadman: "Defend's verifier checks",
} as const);

/**
 * Install › Health › Alarms: a dead-man alarm in alarm since before the install's first full scan, read before it
 * should have settled: it has not yet counted the first run, which is not a run that stopped.
 */
export const ALARM_STARTING = (alarm: keyof typeof DEADMAN_COUNTS): string =>
  `It counts finished ${DEADMAN_COUNTS[alarm]} and settles once it has counted the first one.`;

/**
 * Install › Health › Alarms: what each of Warden's own alarms means when it is in alarm, and the first thing to do, in
 * one line.
 */
export const ALARM_MEANING: Readonly<Record<(typeof ALARM_TOKENS)[number], string>> = Object.freeze({
  deadman_anchor:
    "No run has written its run record in time, so nothing has looked at your accounts since. See Runs for the newest scan.",
  deadman_full:
    "No full scan has finished on time, so nothing has looked at your accounts since the last one. See Runs for the newest scan.",
  deadman_log:
    "No hourly change check has finished on time, so changes since the last one are not yet read; the daily full scan is not affected. See Runs for the newest change check.",
  witness_silent:
    "The Watchdog has gone quiet, so nothing outside the scanner is checking it. See Health for the Watchdog.",
  unexpected_write:
    "A Warden session made a change it has no right to make: its permissions were widened or someone else holds them. Treat it as an incident and read who made the call in CloudTrail.",
  error_burst:
    "Warden's reads are being denied or failing in bulk, so parts of your accounts are going unread. See Coverage for which.",
  dns_nxdomain:
    "The resolver recorded many lookups for missing names. Check the resolver logs for the source before attributing the traffic to Warden.",
  dns_long_qname:
    "The resolver recorded a long name. Check its logs for the source before attributing the traffic to Warden.",
  authority_alarm: "A scan found a critical problem with the signed records. See the signed records on Ledger.",
  defend_deadman: "Defend's verifier has gone quiet, so Defend cannot act until it is back. See Defend.",
  defend_creator_history: "Defend could not establish recent, consistent IAM creation history.",
  self_critical_new: "A scan found a new critical problem with Warden's own install. See Needs a person above.",
  notice_new: "A scan raised a new notice about how Warden runs. See Needs a person above.",
  undelivered_new:
    "A place Warden sends alerts to has received nothing for a day. Check where alerts go under Settings, Alerts.",
  obs_block_missing:
    "Recent full scans did not record their own measurements, so Warden's other alarms cannot see them. See Runs for the newest scan.",
  runs_incomplete:
    "Two or more full scans in the last day did not read or write everything; their findings are kept. See Runs for what each missed.",
  coverage_low: "A full scan read less than 90 percent of what it should have. See Coverage for what went unread.",
  export_off_pattern: "An export is sending in a way it was not set up to. Check the exports under Settings.",
});

/** The codes the install service holds a return with (gate/release-return.ts); no other delivery carries them. */
const RETURN_HELD: Partial<Record<GateCode, ReturnHeld>> = {
  GATE_STACK_IN_PROGRESS: "updating",
  GATE_STACK_STUCK: "stuck",
  ROLLBACK_SCHEMA: "settings",
  ROLLBACK_BELOW_FLOOR: "floor",
  GATE_NEEDS_ADOPTION: "order",
};

/** Why the install service holds this delivery, when it is a return it holds. */
export const returnHeldBy = ({ phase, code }: AdoptionJournalView["adoption"]) =>
  phase === "applying" && code !== null ? RETURN_HELD[code] : undefined;

/**
 * Why a return is held for another adoption, told from the ledger at `now_ms`: the code alone does not say which. The
 * install service judged an earlier ledger, so what it held for can be over. A new approval is asked for only when this
 * ledger itself calls for one: the return is in force, no adoption can still take effect, and the older release would
 * bind another release or take its plan from another approval than the one the install service carried out. An approval
 * that took effect after that run may be the one it carries out next, so that run has to come first.
 */
function heldByAdoption({ at_ms, adoption }: AdoptionJournalView, state: FoldState | null, now_ms: number): ReturnHeld {
  const adopted = state?.trust.adopted;
  if (state === null || !adopted) return "recheck";
  if (adopted.release_sha256 !== adoption.release_sha256) return "superseded";
  const wait = adoptionWait(state, now_ms);
  if (wait !== null) return wait;
  if (signedLast(state)?.release_sha256 !== adoption.release_sha256) return "order";
  const last = signedLast(state, adoption.release_sha256);
  const judged = (last?.effective_at ?? 0) + timing("settle_s") * 1000 <= at_ms;
  return last?.body_sha256 !== adoption.record_sha256 && judged ? "plan" : "recheck";
}

export function adoptionWords(
  a: AdoptionJournalView | null,
  state: FoldState | null,
  now_ms: number,
  hosting?: "ecs",
): string {
  const versionOf = (sha: string): string =>
    state?.install_records.adoptions.find((x) => x.release_sha256 === sha)?.version ?? `release ${sha.slice(0, 12)}`;
  if (a === null) return ADOPTION_WORDS.unread;
  const j = a.adoption;
  const v = versionOf(j.release_sha256);
  const evidence = hosting === "ecs" ? ADOPTION_WORDS.ecs_evidence : ADOPTION_WORDS.eks_evidence;
  if (j.code === "GATE_ATTEMPT_UNKNOWN")
    return hubWatchOrganization(state?.genesis?.params ?? [])
      ? "Could not verify delivery now. Ask the installation administrator to review the running workloads and stack events."
      : `Could not verify delivery now. Run \`${releaseCommand("upgrade", undefined, [], "<release>")}\` again. ${ROOT_TRUST_HINT}`;
  if (a.proofDetail) return a.proofDetail;
  switch (j.phase) {
    case "applying": {
      const held = returnHeldBy(j);
      if (held === undefined) return ADOPTION_WORDS.applying(v);
      return ADOPTION_WORDS.return_held(v, held === "order" ? heldByAdoption(a, state, now_ms) : held);
    }
    case "delivered":
      return j.code === "GATE_ADOPT_DIGEST_EVIDENCE_MISSING"
        ? ADOPTION_WORDS.missing_release_evidence(v)
        : ADOPTION_WORDS.delivered(v, j.missing_read ?? evidence);
    case "watching":
      return ADOPTION_WORDS.watching(v, evidence);
    case "held":
      return a.refusal !== undefined
        ? ADOPTION_WORDS.refused(v, LEDGER_WORDS.writer_reason(a.refusal))
        : ADOPTION_WORDS.held(v, evidence);
    case "settled":
      return ADOPTION_WORDS.settled(v, evidence);
    case "rolling_back":
      return ADOPTION_WORDS.rolling_back(v, evidence);
    case "rolled_back":
      return ADOPTION_WORDS.rolled_back(versionOf(j.rolled_back_from ?? j.release_sha256), v, evidence);
  }
}

/** Where each Health tile goes, said after its name and state, so two tiles in one state never read alike. */
export const TILE_DEST = Object.freeze({
  chains_label: "Run and signed-record chains",
  runs: "opens Runs",
  coverage: "opens Coverage",
  ledger: "opens Ledger for the signed-record chain; Health evidence, Integrity verifies the run record chain",
  integrity: "opens Health evidence, Integrity for the run record chain; Ledger verifies the signed-record chain",
  license: "opens Settings, License",
  needs: "goes to its rows under Needs a person",
  keepers: "opens Settings, People",
  agents: "opens Settings, Agents",
  release: "opens Release",
  /** One line over the tiles: each source the tiles read and how old it is, since their ages differ. */
  sources: (parts: readonly string[]): string => `The tiles read: ${parts.join("; ")}.`,
  /** A tile whose checks differ: each check's own state, so one unread check never hides the others. */
  part: (what: string, state: string): string => `${what}: ${state}`,
});

/** Who answers a health read that failed, what corrects it, and when it is tried again. */
export const HEALTH_UNREAD_WORDS = Object.freeze({
  owner:
    "Health was not read, so the console cannot say what needs a person. The request for the result failed. Check Runs.",
  short: "Health not read. No usable result came back. Reload Health.",
  verdict:
    "The scanner writes each full scan's telemetry record, and this console reads it again on reload. If the scanner's own check of the result fails or stops arriving, wardensec-verdict-read-failed pages Pager; the alarm does not name the cause.",
  read: "The console's own read of the health record failed. Reload to read it again; if it keeps failing, check the console log and the health result runbook.",
  act: {
    text: "Troubleshoot an unreadable health result",
    href: "/runbooks/R-obs-run#the-health-verdict-could-not-be-read",
  },
});

/** Rows Install lists from its own reads, each with the place that answers it. */
export const OBSERVED_ACTS = Object.freeze({
  alarms: { text: "View alarm evidence", href: "/install/reference/health#alarms" },
  topics: { text: "Check where alerts go under Settings, Alerts", href: "/settings#alerts" },
  daemonsets: { text: "See Warden's pieces in the cluster", href: "/install/pieces" },
  stacks: { text: "See the install's stacks and their state", href: "/install/pieces" },
});

/** Warden's own capacity and read limits: listed apart from what needs a person in your accounts. */
export const OWN_LIMIT_WORDS = Object.freeze({
  title: "Warden's own limits",
  lead: "Capacity and read limits Warden hit in the newest scans, listed apart from problems that need action in your accounts. Open a row's guide for next steps.",
});

const clusterChoice = (n: number): string =>
  n === 1 ? "keep this cluster watched from AWS only" : "keep these clusters watched from AWS only";

/** Clusters whose inside read failed, grouped by reason, each with the choices that close it. */
export const CLUSTER_REASON_WORDS: Readonly<Record<string, (names: string, count: number) => string>> = Object.freeze({
  ServiceEndpointRefused: (names: string, count: number) =>
    `Could not reach the cluster API ${count === 1 ? "endpoint" : "endpoints"} of ${names}: the egress allow list does not name ${count === 1 ? "its host" : "their hosts"}. Add ${count === 1 ? "the host" : "the hosts"} to the allow list, or ${clusterChoice(count)}.`,
  ServiceEndpointUnresolved: (names: string, count: number) =>
    `Could not resolve the cluster API ${count === 1 ? "endpoint" : "endpoints"} of ${names}: the egress proxy found no address for ${count === 1 ? "its host" : "their hosts"}. Check ${count === 1 ? "the cluster's" : "the clusters'"} endpoint access and private DNS, or ${clusterChoice(count)}.`,
  EksEndpointUnreachable: (names: string, count: number) =>
    `Could not reach the EKS API ${count === 1 ? "endpoint" : "endpoints"} of ${names}. Check that ${count === 1 ? "the endpoint admits" : "the endpoints admit"} Warden's egress address, or ${clusterChoice(count)}.`,
  AccessDenied: (names: string, count: number) =>
    `The in-cluster read was denied in ${names}: Warden's cluster reader access no longer grants the read. Restore the approved reader access, or ${clusterChoice(count)}.`,
});

/** Which read an alarm table shows: this console's own CloudWatch read, or the one the newest full scan stored. */
export const ALARM_SOURCE_WORDS = Object.freeze({
  read_failed: (at: string, cause?: ReadCause) => readFailures.alarm(cause ?? "incomplete", at),
  console: "Read by this console from CloudWatch at",
  get console_unread() {
    return readFailures.alarmTable();
  },
  scan: "This console's own CloudWatch read is unavailable because no live alarm list was returned. Check alarm access and reload Health. Stored by the newest full scan, which read the alarms at",
});

/** The Reads detail names its unit and record, since the Reads tile counts collector reads of one scan. */
export const READS_BASIS_WORDS = Object.freeze({
  detail:
    "Each row counts one full scan's planned read cells: one collector in one account and Region, or cluster. The Reads tile counts the newest full scan's collector reads. Newest full scan here sealed",
  column: "Read cells OK of planned",
});

export const TRAIL_ALARMS_ABSENT = "Warden was installed without its two trail alarms.";
export const TRAIL_ALARMS_NO_GROUP = "Setup found no trail log group in this account and Region.";

/** The two alarms the hub makes only where the trail's log group is in this account (wardensec-hub.yaml). */
export const TRAIL_ALARMS: readonly (typeof ALARM_TOKENS)[number][] = Object.freeze([
  "unexpected_write",
  "error_burst",
]);

/** An alarm row a whole read of the alarms did not return: not in the account, or Defend's before Defend is set up. */
export const ALARM_ABSENT_WORDS = Object.freeze({
  missing: "Missing: Warden makes this alarm and the run did not find it.",
  defend: "Comes with Defend.",
});

/** Install and Health lines read from CloudWatch, SNS, CloudFormation, the scan's pod reads and this session. */
export const OBSERVED_WORDS = Object.freeze({
  refused: (n: number) =>
    `${n} reader receipt${n === 1 ? "" : "s"} refused because the cycle data failed validation. Check the reader version in Install.`,
  skipped: (n: number) =>
    `${n} board record${n === 1 ? "" : "s"} skipped because the data failed validation. Check the producing scan in Runs.`,
  get topic_retry() {
    return readFailures.subscriptions();
  },
  stalled: "The live-event reader has stalled. Its last cycle ended",
  full_alarm_missing: (at: string) => `CloudWatch did not return the full-scan silence alarm at ${at}.`,
  full_alarm_silent: (at: string) => `The full-scan silence alarm had no enabled Pager action when read at ${at}.`,
  pager_nobody: (at: string) => `Pager alarms reach nobody. SNS read no confirmed subscriptions at ${at}.`,
  daemonsets_first: "The first full scan will read DaemonSet pods on Warden’s nodes.",
  get daemonsets_unread() {
    return readFailures.daemonSets();
  },
  get stacks_unread() {
    return readFailures.stacks();
  },
  record_chain_empty: "Record chain: 0 records (nothing to verify yet)",
  record_chain_verified: (records: string, lastPos: string) =>
    `Record chain verified: ${records} (positions 0..${lastPos})`,
  authority_verified: (records: string, seq: string) =>
    `Approvals and settings: ${records} verified (positions 0..${seq})`,
  authority_failed: (seq: string) => failureCopy`Approvals and settings did not verify (positions 0..${seq})`,
  defend_unread: failureCopy`Defend deployment readback is unavailable. The install service returned no stack status. Check Defend and reload Install.`,
  signed_in: (at: string) => `You're signed in. Console session verified at ${at}.`,
  door_read: (at: string) => `Sign-in service checked by the installer at ${at}.`,
  early_resources: "Stack resources observed before the full inventory",
});
