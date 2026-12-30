import type { AuthorityClass } from "../../authority/kernel/body.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import type { ParamEffect } from "../../authority/kernel/kinds/install-params.js";
import type { ParamsFormRefusal } from "../authority/params-form.js";
import { failureCopy } from "./failure-copy.js";

// Install › Parameters: the words of the list, its Change form and its refusals.

const ADMISSION_RECOVERY_TAIL =
  "Recovery is outside Warden: the install service resets direct CloudFormation edits on wardensec-edge every 15 minutes and whenever a record is written, and widening ranges back is a root change that requires two approvers when more than one is active plus a 24-hour wait before it applies. If every approver is locked out, an AWS administrator must temporarily allow an approver's network on wardensec-edge using distinct IPv4 network ranges (no host bits or duplicates), re-applying after any reset until a signed change applies, or reinstall from a reachable network.";

export const ADMISSION_WORDS = Object.freeze({
  title: "Console admission",
  readUnavailable: failureCopy`Read unavailable (CloudFormation). The stack parameter check failed. Check stack access and reload Parameters.`,
  signerHint:
    "Enter up to three distinct IPv4 network ranges (no host bits or duplicates), separated by commas. Leave the value empty to use the console admission.",
  signerRecovery: `Narrowing these ranges blocks signers outside them from opening the signing page. ${ADMISSION_RECOVERY_TAIL}`,
  consoleHint:
    "Enter up to four distinct IPv4 network ranges (no host bits or duplicates), separated by commas. 0.0.0.0/0 admits the internet behind sign-in.",
  consoleRecovery: `The console and the signing page share one load balancer, so narrowing console ranges blocks both pages for addresses outside them. ${ADMISSION_RECOVERY_TAIL}`,
  change: (label: string) => `Change ${label.toLowerCase()}`,
});

const SWITCH_ACTIONS = [
  { command: ["edge", "stop"], label: "Close the console." },
  { command: ["edge", "start"], label: "Reopen the console." },
] as const;
export function switchCommands(state: FoldState, description = PARAMS_WORDS.admin_switch) {
  return {
    description,
    actions: SWITCH_ACTIONS,
    session: PARAMS_WORDS.switch_session(state.install?.hub_account_id, state.genesis?.hub?.home_region),
  };
}

const switchWords = (lead: string) =>
  [lead, ...SWITCH_ACTIONS.map(({ command }) => ["warden", ...command].join(" "))].join("\n");

export const PARAMS_WORDS = Object.freeze({
  switch_approver: "Runs on the setup machine as an installation approver.",
  cluster_reader: (account: string, region: string) =>
    `Runs on the setup machine with the reader identity for account ${account}, Region ${region}.`,
  switch_session: (account: string | undefined, region: string | undefined) =>
    `Runs on the setup machine as an approver for ${account ? `account ${account}` : "this installation"}, Region ${region ?? "chosen at setup"}.`,
  hub_stack_value: (value: "on" | "off") => `Warden's main stack holds ${value}.`,
  // Every signed parameter compared with what its running stack holds, said once: the page's verdict on all of them.
  live_verdict: (same: number, departed: readonly string[], unread: number): string => {
    const compared = same + departed.length;
    const lead =
      compared === 0
        ? "No signed parameter was compared with its running stack."
        : `Compared with the running stacks: ${same} of ${compared} signed parameters hold what was signed.`;
    const differ =
      departed.length === 0
        ? ""
        : ` ${departed.length === 1 ? "One holds" : `${departed.length} hold`} a different value: ${departed.join(", ")}.`;
    const rest =
      unread === 0
        ? ""
        : ` ${unread} could not be compared: this console did not read ${unread === 1 ? "its" : "their"} stack.`;
    return `${lead}${differ}${rest}`;
  },
  live_accounting: (same: number, differ: number, unread: number, notComparable: number): string =>
    `All ${same + differ + unread + notComparable} parameters accounted for: ${same} match, ${differ} ${differ === 1 ? "differs" : "differ"}, ${unread} not compared, ${notComparable} not comparable (fixed or set elsewhere).`,
  live_missing_html: (unread: number) =>
    `<summary>${unread} running ${unread === 1 ? "value" : "values"} unavailable</summary><p>The stack check did not return these values. Open a parameter to review the signed value.</p>`,
  diff_card_title: "Differs from what you signed",
  diff_row: (signed: string, running: string, readAt: string | null): string =>
    `Signed ${signed} · running ${running}${readAt === null ? "" : ` (read ${readAt})`}.`,
  // Selected management reads (ReconEnabled): what turning it on costs, and who applies it.
  recon_cost: "Review EventBridge, queue and retention costs before choosing yes.",
  recon_org: "The organization administrator applies the signed choice where the StackSet is managed.",
  recon_hub:
    "Consent covers Warden's home Region, and the global Region when the install service can update the global watchers stack.",
  changed: "Signed changes since install.",
  no_changes: "No signed parameter changes since install.",
  show_all: (count: number) => `Show all ${count}`,
  lede: "Every parameter an approver can sign in this release, with the value signed last.",
  unread: failureCopy`The release's parameter list could not be read, so the parameters cannot be shown or changed. The parameter manifest read failed. Check the release bucket and retry.`,
  no_reader: "This console is not set up to read the release's parameter list, so the parameters are not listed here.",
  ledger_unread: failureCopy`The signed record could not be read, so the parameters cannot be shown. The signed settings are unconfirmed. Check the console log for the parameter read.`,
  no_release: "No adopted release is in the signed record yet, so no parameter can be changed.",
  heads: ["Parameter", "Stack", "Value", "Change"] as const,
  reverted: "The signed change expired. See Ledger for the stack result.",
  genesis: "Unless a row says otherwise, it keeps the value signed at the first signature.",
  // The first signature's record cannot hold its own hash: the gate's copy is set after it exists.
  genesis_hash_empty:
    "Empty in the first signature's own record: a signature's hash cannot be inside what it signs. Setup puts it in the gate stack once the first signature exists.",
  record: "Signed by record",
  none_signed: "Installed value (not shown)",
  running_now: "running now",
  read_only: (n: number): string => `${n} ${n === 1 ? "parameter" : "parameters"} you cannot change here`,
  as_installed_note:
    '"Installed value (not shown)" means no change was signed since install and this console cannot show the value.',
  // A stack this install has not made: there is no value in force to keep, and no stack to change.
  not_installed: "Not installed: this install has no such stack, so no value is in force.",
  not_installed_signed: "Not installed. Signed for when it is:",
  absent_head: "Parameters of stacks this install has not made",
  absent_lede:
    "These belong to stacks that are optional or that Defend adds, and none exists in this install yet. They are listed so a signed change to one is not lost; none is in force.",
  group_head: (words: string) => `If changed: ${words}`,
  /** Under the list: why a list this long repeats itself no more than it must. */
  grouped:
    "Rows are grouped by what a change to them does and how long it waits; each group says so once. A parameter of the same name on several stacks is a row for each, since each is changed on its own.",
  not_shown: "Signed by its hash only:",
  empty: "Empty.",
  sensor_no_bucket:
    "In effect: off. No flow log bucket is named, so Warden reads no flow logs: the network sensor is off, as Settings › Watching says.",
  // A word for what a parameter's value is, where its name alone does not say.
  notes: {
    GateZipVersion:
      "The S3 version ID of the install service's stored code package: an identifier for one stored copy, not a release number.",
    StateRetentionDays:
      "Days each saved record in the state bucket stays locked by AWS (Object Lock); the scanner holds the bucket to it. The release default is 400.",
  } as Readonly<Record<string, string>>,
  until: "Reverts at",
  fixed: "Fixed after the first signature.",
  setting: "Set from a signed setting; change that setting instead.",
  not_public: "Its value is not public, so this console does not draft a change to it.",
  unavailable: failureCopy`The install service cannot apply a change to these parameters from this page.`,
  admin_switch: switchWords("Sign a plan to close or reopen the console. The signing page stays reachable."),
  admin_runbook: "Console switch runbook",
  // When a signed console switch takes effect, said before how to sign one.
  admin_when: (wait: string | null) =>
    `Takes effect ${wait === null ? "once the last approval is in" : `${wait} after the last approval`}, when the install service updates the console's listener rules. Until then the console stays as it is.`,
  admin_how: "How to switch it",
  viewer: "An approver can change it.",
  held: "Paused until this console runs the adopted release.",
  change: "Change",
  view_parameter: "View parameter",
  trail_group_link: "Choose the account when changing the trail log group name.",
  trail_location: "Where does CloudTrail send the logs?",
  trail_choose: "Choose the log group’s account",
  trail_local: "This account and Region — create both trail alarms",
  trail_remote: "Another account — keep the two local alarms off",
  value_label: "New value, exactly as it should be set",
  copy: "Copy",
  inventory_unread: failureCopy`The installed stacks could not be verified, so parameter changes are paused. Reload Install to retry the read.`,
  why_label: "Why (your words, kept with the record)",
  review: "Review the change",
  owner_mail: "The old address is mailed about this change while it waits.",
  effects: {
    widens: "Widens what can change Warden",
    quiets: "Can hide or delay detection",
    narrows: "Narrows",
    louder: "Louder",
    neutral: "Neither wider nor quieter",
  } satisfies Record<ParamEffect, string>,
  classes: {
    root: "a root change",
    quiet: "a quieting change",
    loud: "a loud change",
    restraint: "a restraint",
  } as Readonly<Partial<Record<AuthorityClass, string>>>,
  long_root: "a root change that waits the longest",
  time_boxed: "This change has an expiry.",
  bootstrap_window:
    "Unsigned setup access ends 72 hours after the install window opens or sooner if you close it. After it expires, the setup access setting and role tag can still show yes. An approved close sets both to no and leaves the policy statements attached.",
  // wardensec-base is the AWS administrator's stack: no Warden identity changes it.
  admin_applies: "An AWS administrator applies it: no Warden identity changes wardensec-base.",
  // Needs you: signed wardensec-base values the gate read as another value in the live base. Each reconcile that still
  // finds one counts it, and a count in every hour of a day pages.
  base_unapplied: (n: number) =>
    `${n === 1 ? "A signed wardensec-base value is" : `${n} signed wardensec-base records are`} not in force: the install service read another value in the live base; left unapplied for a day, ${n === 1 ? "it pages" : "they page"} (wardensec-gate-base-admin-pending). An AWS administrator can compare the signed values in Install › Parameters with wardensec-base.`,
});

export const PARAMS_FORM_WORDS: Readonly<Record<ParamsFormRefusal | "bad_form", string>> = Object.freeze({
  bad_form: "The form was not complete: name the parameter, type its new value and say why.",
  params_unread: failureCopy`The adopted release's parameter list could not be read, so nothing was drafted. The parameter manifest read failed. Check the release bucket and retry.`,
  param_unknown: "The adopted release has no approver parameter by that name on that stack.",
  param_fixed: "That parameter is fixed after the first signature; nothing can change it.",
  param_admin_switch: switchWords(
    "Only a separate signed plan can close or reopen the console. The signing page stays reachable.",
  ),
  param_setting: "The install service sets that parameter from a signed setting; change the setting instead.",
  param_not_public: "That parameter's value is not public, so this console does not draft a change to it.",
  param_unavailable: failureCopy`The install service cannot apply a change to that parameter from this page.`,
  param_stale: "The signed value changed since this page was drawn. Reload Install › Parameters and try again.",
  bad_value:
    "That value cannot be set: it is too long, holds a hidden character, or is not of the shape this parameter takes.",
  no_change: "That value is signed already. See Ledger for the stack result.",
  param_expires: "This parameter change takes no hours in force.",
  param_owner_required: "The owner address cannot be empty: every readback and waiting-change notice goes to it.",
  param_notice_is_owner:
    "The notice address cannot be the owner address: the owner address already receives every notice. Leave it empty or name another address.",
  console_behind:
    "This console does not run the adopted release yet, so no parameter change can be signed here. After such a change this console could sign nothing more, not even the repair. Finish the upgrade or its repair in Install › Version first.",
  console_unknown:
    "This console was not told which release it runs, so no parameter change can be signed here. Check the image tag on the running scanner.",
});

// The letters a template name runs together that a reader knows as one word.
const ACRONYMS: Readonly<Record<string, string>> = Object.freeze({
  Acm: "ACM",
  Ami: "AMI",
  Arn: "ARN",
  Arns: "ARNs",
  Az: "AZ",
  Azs: "AZs",
  Cidr: "CIDR",
  Cidrs: "CIDRs",
  Cpu: "CPU",
  Dns: "DNS",
  Ebs: "EBS",
  Ec2: "EC2",
  Eip: "EIP",
  Ecr: "ECR",
  Eks: "EKS",
  GitHub: "GitHub",
  Iam: "IAM",
  Id: "ID",
  Ids: "IDs",
  Imds: "IMDS",
  Ip: "IP",
  Kms: "KMS",
  Nat: "NAT",
  Oidc: "OIDC",
  Ous: "OUs",
  Rds: "RDS",
  S3: "S3",
  Sbom: "SBOM",
  Sha256: "SHA-256",
  Sns: "SNS",
  Sqs: "SQS",
  Ssm: "SSM",
  Sso: "SSO",
  Sts: "STS",
  Tls: "TLS",
  Ttl: "TTL",
  Url: "URL",
  Vpc: "VPC",
  Vpce: "VPC endpoint",
  Waf: "WAF",
});

// A template name's inside words, in the words the console uses for the same things (words/plain.ts).
const SCREEN_WORDS: Readonly<Record<string, string>> = Object.freeze({
  Authority: "ledger",
  Edge: "console endpoint",
  Estate: "watched",
  Fence: "session cutoff",
  Generation: "recovery",
  Genesis: "first signature",
  Notary: "record writer",
  Spoke: "watched account",
  Witness: "separate checker",
});

/** A template parameter's name in words: "TrailLogGroupName" is "Trail log group name", "NodeRoleArn" "Node role ARN". */
export function paramLabel(name: string): string {
  if (name === "ConsoleIngressCidrs") return "Console source ranges";
  if (name === "SignerIngressCidrs") return "Signing page source ranges";
  if (name === "ExportSecurityHub") return "ASFF finding import";
  if (name === "ExportEventBridge") return "EventBridge finding export";
  if (name === "ReconEnabled") return "Selected management reads";
  if (name === "GateBootstrap") return "Setup window";
  const parts = name.match(/GitHub|GiB|S3|Sha256|[A-Z][0-9]+|[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+/g) ?? [name];
  const words = parts.map((p, i) => {
    const known = ACRONYMS[p] ?? (p === "GiB" || (p.length > 1 && p === p.toUpperCase()) ? p : undefined);
    if (known !== undefined) return known;
    const word = SCREEN_WORDS[p] ?? p.toLowerCase();
    return i === 0 ? word.charAt(0).toUpperCase() + word.slice(1) : word;
  });
  return words.join(" ");
}
