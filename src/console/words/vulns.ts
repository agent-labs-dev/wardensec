import { VULN_PATCH_DOCUMENT, type VulnFixTemplateId } from "../../agent/harden/fix-templates/vulns.js";
import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
// The words of the Vulnerabilities page.

import type { Band } from "../../vulns/rank.js";
import type { UnitKind } from "../../vulns/units.js";
import type { WhyFact } from "../model/vulns.js";
import { START_WORDS } from "./start.js";
import { STATUS_WORDS } from "./status.js";
import { isoDateWords } from "./when.js";

const plural = (n: number, one: string, many: string): string => `${fmt(n)} ${n === 1 ? one : many}`;
const fmt = (n: number): string => (Number.isFinite(n) ? Math.max(0, Math.trunc(n)).toLocaleString("en-US") : "0");

export const VULN_PAGE_WORDS = Object.freeze({
  title: "Vulnerabilities",
  lede: "Known software vulnerabilities, prioritized by active exploitation, reachability, and impact.",
  first_run: `${START_WORDS.noSoftware}, so there is nothing to rank. ${START_WORDS.nextReadsSoftware}, and this page fills in then.`,
  first_running: (since: string): string =>
    `${START_WORDS.noSoftware}, so there is nothing to rank. The first full scan, running since ${since}, reads it, and this page fills in when it ends.`,
  unread: failureCopy`The vulnerability data could not be read just now. This is not a clean result. The vulnerability read is incomplete. Review the inventory and advisory status in Install.`,
  nothing_enabled:
    "Warden has not read any software list yet. Coverage is unconfirmed. Check software coverage on the latest full scan.",
  none_now: "Nothing needs fixing right now.",
  knowledge_never: "Advisory knowledge: not fetched yet",
  knowledge_at: (when: string, ago: string): string => `Advisory knowledge as of ${when} (${ago})`,
  knowledge_stale:
    "The advisory knowledge is older than it should be. New flaws may be missing; what is shown is what Warden last learned.",
  read_of: (n: number, m: number): string =>
    `Software list read for ${fmt(n)} of ${fmt(m)} running images, functions and machines`,
  band_fix_now: (n: number): string => `${fmt(n)} fix now`,
  band_this_week: (n: number): string => `${fmt(n)} this week`,
  band_plan: (n: number): string => `${fmt(n)} to plan`,
  band_long_tail: (n: number): string => `${fmt(n)} lower-priority`,
});

export const BAND_NAME: Readonly<Record<Band, string>> = Object.freeze({
  fix_now: "Fix now",
  this_week: "This week",
  plan: "Plan",
  long_tail: "Lower priority",
});

export const SECTION_WORDS = Object.freeze({
  fix_now: "Fix now",
  fix_now_lede:
    "One card for each change, such as moving an image or updating a package. The change that closes the most is first.",
  new_today: "New today",
  new_today_lede:
    "Advisories that reached the feed in the last 24 hours and match something you run. Each one's page says what else was checked.",
  // Where each advisory new today is listed: the band of the change that closes it, or none yet.
  new_today_where: "Listed under",
  new_today_nowhere: "Not in a list yet",
  this_week: "This week",
  plan: "Plan",
  tables_none: "Nothing in this band.",
  long_tail: "Lower priority",
  long_tail_lede: "Everything else that matches, grouped by the resource it is on.",
  long_tail_none: "Nothing in the lower-priority list matches these filters.",
  accepted: "Accepted",
  accepted_lede:
    "Findings someone decided to live with, with the reason, who signed and the date it ends. Nothing is hidden.",
  fixes: "Fixes",
  by_resource: "By resource",
  by_resource_lede: "Each thing that runs software with a known flaw, and how many.",
  by_advisory: "By advisory",
  by_advisory_lede: "Each advisory that matches, and how many things it matches.",
  runs: "What runs",
  runs_lede: "How much software Warden has read, by kind, and which source can answer for it.",
  enable: "What to enable",
  enable_lede: "Options in AWS that would let Warden read more. Warden turns none of them on.",
  enable_none: "There is nothing more to turn on.",
});

export const CARD_WORDS = Object.freeze({
  why: "Why",
  fix: "The fix",
  closes: "What it closes",
  signs: "Signs of use",
  open: "Open",
  propose: "Review the fix proposal",
  accept: "Accept with a reason",
  fix_to: (v: string): string => `Update to ${v} or later`,
  fix_unknown: "The fixed version is not known yet",
  fix_single: (source: string): string => `single source: ${source}`,
  fix_age_unknown: "fix age unknown",
  fix_age: (hours: number): string =>
    hours < 48
      ? `released ${fmt(hours)} ${hours === 1 ? "hour" : "hours"} ago`
      : `released ${fmt(Math.floor(hours / 24))} days ago`,
  fix_young: "A fix this young may not have been tried widely.",
  closes_line: (adv: number, res: number): string =>
    `${plural(adv, "advisory", "advisories")} on ${plural(res, "resource", "resources")}`,
  signs_none: "No check for signs of use has run for this one.",
  matches: "Matches",
  full_name: "Full name",
  accept_note: "Accepting asks for a passkey, ends on a date, and the item stays listed under Accepted.",
  name_only_note: "Matched by name only. Check which registry yours came from.",
  finding_unread: failureCopy`Finding link unavailable. The findings read for this scan is incomplete. Open Runs to check the latest full scan, then reload Vulnerabilities.`,
  finding_next_scan: "The next full scan files this match as a finding. You can accept it then.",
  no_finding: "This match is below the finding line, so there is nothing to accept.",
});

const KIND_VERB: Readonly<Record<UnitKind, string>> = {
  image: "Move",
  ami_package: "Update the package on",
  package: "Update the package on",
  kernel: "Move to a fixed kernel or AMI on",
  engine: "Upgrade",
  cluster: "Upgrade",
};

/** The card's headline around its subject: `[before, after]`, with the page drawing the subject between them. */
export function headlineAround(u: {
  kind: UnitKind;
  running: number;
  fixes: number;
  exploited: number;
  to_version?: string | null;
}): readonly [string, string] {
  const where = u.running > 1 ? ` (${fmt(u.running)} running)` : "";
  const to = u.to_version == null ? "" : ` to ${u.to_version} or later`;
  const vulns = `${fmt(u.fixes)} ${u.fixes === 1 ? "vulnerability" : "vulnerabilities"}`;
  const ex = u.exploited > 0 ? `, ${fmt(u.exploited)} exploited` : "";
  return [`${KIND_VERB[u.kind]} `, `${where}${to}: fixes ${vulns}${ex}`];
}

/** `2026-10-21` as "21 Oct 2026"; anything that is not that shape as "an unknown date". */
export function dayWords(iso: string): string {
  return /^\d{4}-\d{2}-\d{2}$/.test(iso) ? isoDateWords(iso) : "an unknown date";
}

const EXPOSURE_UNKNOWN = Object.freeze({
  graph_incomplete:
    "Could not tell exposure: the graph has not read this cluster. Exposure evidence is incomplete. Check network coverage in Runs.",
  network_unread: failureCopy`Could not tell exposure: the network settings were not read. Exposure evidence is incomplete. Check network coverage in Runs.`,
  targets_unread: failureCopy`Could not tell exposure: what the load balancers point at was not read. Exposure evidence is incomplete. Check network coverage in Runs.`,
} as const);

/** Beside an internet path: the function is public, and the version that answers there may not be the one matched. */
export const VERSION_UNREAD = failureCopy`Its API may run a published version of the function, directly or through an alias. Warden did not confirm which packages that version holds, so the function counts as reachable. Check the version its route calls in API Gateway.`;

/** One why-fact as `[before, handle, after]`: the page draws `handle` through the fenced renderer when present. */
export function whyWords(f: WhyFact): readonly [string, string | null, string] {
  switch (f.kind) {
    case "kev":
      if (!f.since.trim()) return ["Exploited in the wild and listed by CISA.", null, ""];
      return [`Exploited in the wild: in CISA's known-exploited list since ${dayWords(f.since)}.`, null, ""];
    case "wild":
      return ["Exploited in the wild, as a curator reports.", null, ""];
    case "here":
      return ["There are signs it was used against this resource.", null, ""];
    case "public_exploit":
      return ["A public exploit exists.", null, ""];
    case "malicious_artefact":
      return ["The package is proven malicious by its own file.", null, ""];
    case "internet":
      if (!f.via.trim())
        return [`Reachable from the internet.${f.version_unread === true ? ` ${VERSION_UNREAD}` : ""}`, null, ""];
      return ["Reachable from the internet through ", f.via, "."];
    case "admin_steps":
      return [`Its role can become an administrator in ${f.steps} ${f.steps === 1 ? "step" : "steps"}.`, null, ""];
    case "exposure_unknown":
      return [EXPOSURE_UNKNOWN[f.reason], null, ""];
  }
}

export const FILTER_WORDS = Object.freeze({
  legend: "Filter the lower-priority list",
  source: "Source",
  account: "Account",
  region: "Region",
  kind: "Kind",
  exploited: "Exploited",
  internet: "Open to the internet",
  confidence: "Confidence",
  fix: "Fix available",
  any: "Any",
  yes: "Yes",
  no: "No",
  apply: "Filter",
  clear: "Clear filters",
  csv: "Download CSV",
  json: "Download JSON",
  raw: "Include the names exactly as written (the file then holds text from your accounts)",
  handles_note: "Downloads name each thing by its handle unless you choose the names.",
  shown: (n: number, total: number): string => `${fmt(n)} of ${fmt(total)} shown`,
  matched: (n: number, total: number, resources: number): string =>
    `${n === total ? plural(n, "match", "matches") : `${fmt(n)} of ${plural(total, "match", "matches")}`} on ${plural(resources, "resource", "resources")}`,
  usual:
    "Unless a line says otherwise, a match is confirmed, has no known exploit, is not open to the internet and has a fix.",
  advisories: (n: number): string => plural(n, "advisory", "advisories"),
  note_internet: "open to the internet",
  note_no_fix: "no fix yet",
  pages: "Lower-priority pages",
  previous: "Previous",
  next: "Next",
  page: (n: number, of: number): string => `Page ${fmt(n)} of ${fmt(of)}`,
  rest: (n: number): string => `Show the other ${fmt(n)}`,
  // An instance an agent reported by its id alone carries no region; it has one, so the cell never says "global".
  no_account: "Account not recorded",
  no_region: "Not recorded",
});

export const EXPLOITED_WORD = Object.freeze({
  here: "signs of use here",
  wild: "in the wild",
  public: "public exploit",
  none: "none known",
} as const);

export const CONFIDENCE_WORD = Object.freeze({
  confirmed: "confirmed",
  likely: "likely",
  unconfirmed: "unconfirmed",
  name_only: "by name only",
} as const);

export const KIND_WORD = Object.freeze({
  instance: "instance",
  image: "image",
  function: "function",
  container: "container",
  database: "database",
  cluster: "cluster",
  package: "package",
  other: "other",
} as const);

/** Ecosystem names without the package manager's own word, which the plain-words gate keeps off a screen. */
export const ECOSYSTEM_WORD: Readonly<Record<string, string>> = Object.freeze({
  os: "operating system packages",
  deb: "Debian and Ubuntu packages",
  rpm: "Red Hat and Amazon Linux packages",
  apk: "Alpine packages",
  windows: "Windows updates",
  npm: "JavaScript packages",
  pypi: "Python packages",
  maven: "Java libraries",
  golang: "Go modules",
  cargo: "Rust crates",
  gem: "Ruby gems",
  composer: "PHP packages",
  nuget: ".NET packages",
});

export const SOURCE_WORD: Readonly<Record<string, string>> = Object.freeze({
  inspector: "Inspector",
  ecr: "ECR scanning",
  ecr_basic: "ECR scanning",
  images: "image digests",
  ssm: "SSM inventory",
  sbom: "Inspector software list",
  lambda: "Lambda",
  declared: "what the resource declares",
  eks: "the cluster",
  data: "the database service",
  ami: "the machine image",
  beanstalk: "Elastic Beanstalk",
  self: "Warden itself",
});

export const SOURCE_READ_WORDS = Object.freeze({
  title: "Software sources",
  source: "Source",
  result: "Last answer",
  unread: failureCopy`Not checked — this scan did not record results for this source.`,
  summary_read: (resources: number, regions: number, extra: string) =>
    `${fmt(resources)} ${resources === 1 ? "resource" : "resources"} across ${fmt(regions)} ${regions === 1 ? "Region" : "Regions"}${extra}`,
  breakdown: (count: number) => `Per-Region breakdown (${fmt(count)})`,
  applied_band: (band: string) => `Filtered by band: ${band}`,
  clear_filter: "Clear filter",
  labels: {
    inspector: "Amazon Inspector",
    ssm: "Systems Manager",
    ecr: SOURCE_WORD.ecr,
    images: "Image digests",
    sbom: SOURCE_WORD.sbom,
  },
  state: {
    not_enabled: "Off",
    denied: "Refused",
    partial: STATUS_WORDS.partly,
    budget: "Stopped at the read limit",
    unread: failureCopy`Not checked — this scan did not record results for this source.`,
    summary_read: (resources: number, regions: number, extra: string) =>
      `${fmt(resources)} ${resources === 1 ? "resource" : "resources"} across ${fmt(regions)} ${regions === 1 ? "Region" : "Regions"}${extra}`,
    breakdown: (count: number) => `Per-Region breakdown (${fmt(count)})`,
    applied_band: (band: string) => `Filtered by band: ${band}`,
    clear_filter: "Clear filter",
  },
  read: (scope: string, count: number) => `Read ${count} ${count === 1 ? "resource" : "resources"} in ${scope}`,
  answer: (state: string, scope: string) => `${state} in ${scope}`,
  more: (count: number) => `${count} more scopes`,
});

export const RUNS_WORDS = Object.freeze({
  none: "No software has been read yet.",
  authoritative: "the flaw does not apply",
  only_reports: "only that this source reports none",
  line: (read: number, total: number): string => `${fmt(read)} of ${fmt(total)} read`,
});

export const ACCEPTED_REASON_WORD: Readonly<Record<string, string>> = Object.freeze({
  documented_exception: "documented exception",
  false_positive: "false positive",
  accepted_risk: "accepted risk",
  compensating_control: "compensating control",
  not_affected: "not affected",
  withdrawn_by_source: "withdrawn by its source",
  private_package: "private package",
  scanner: "suppressed in the scanner",
});

export const ACCEPTED_WORDS = Object.freeze({
  verify: "Check Settings › Exceptions",
  unread: failureCopy`Exception coverage is unconfirmed. The scan or ledger read is incomplete. Open Settings › Exceptions to see which decisions are in force.`,
  head_reason: "Reason",
  head_what: "What",
  head_by: "Signed by",
  head_ends: "Ends",
  by_scanner: "the scanner's own setting",
  left: (days: number): string => (days <= 0 ? "ends today" : `${plural(days, "day", "days")} left`),
  open_ended: "no end date",
});

/** Settings › Watching › Advisory knowledge and Software lists from Inspector. */
export const KNOWLEDGE_WORDS = Object.freeze({
  lede: "How Warden learns of new flaws: it downloads a signed list of advisories, the same files every install downloads. Nothing about your accounts is sent.",
  last: "Last fetch",
  never: "Not fetched yet",
  get unread() {
    return readFailures.fetch();
  },
  source: "Source",
  sources: Object.freeze({
    wardensec_ai: "wardensec.ai",
  } as const),
  delegation: "The vendor's signing authority runs until",
  delegation_none: "Not recorded yet",
  check_now: "Check now",
  check_note:
    "Asks the fetch function to run once now. It reads the same signed files and changes nothing in your accounts.",
  check_off: "Check now is not available in this console.",
  asked: "The fetch function was asked to run. Refresh in a minute to see the new time.",
  failed: failureCopy`The fetch function could not be asked just now. Nothing changed.`,
  when: (clock: string, ago: string): string => `${clock} (${ago})`,
  accepted: (sentence: string) => `Accepted. ${sentence}`,
  lists_lede:
    "Inspector can write a software list for each image and function it covers. Turning this on starts one export a day, to Warden's own bucket, under its own key. It gives same-day package answers for containers and Lambda.",
});

export const REPAIR_WORDS = Object.freeze({
  title: "Remediation templates",
  intro: "Choose a template that fits the resource. Confirm the target and the rollback before applying the change.",
  command: "Apply",
  undo: "Roll back",
});

export const REPAIR_INSTRUCTIONS = {
  vuln_upgrade_image: {
    title: "Replace a workload image",
    command:
      "Set the container image to the fixed image digest in the workload manifest. Apply it through the workload's deployment pipeline.",
    undo: "Restore the previous image digest in the manifest and deploy again.",
  },
  vuln_upgrade_helm: {
    title: "Update a chart release",
    command:
      "Change the affected value in the release's configuration file to the fixed version. Apply it through the release's deployment pipeline.",
    undo: "Restore the previous value and deploy the release again.",
  },
  vuln_upgrade_package: {
    title: "Update a dependency",
    command:
      "Set the package's fixed version in the dependency file. Regenerate the lockfile, rebuild and deploy again.",
    undo: "Restore the previous dependency file and lockfile, then rebuild and deploy again.",
  },
  vuln_patch_ssm: {
    title: "Patch a managed instance",
    command: `Run ${VULN_PATCH_DOCUMENT} with Operation=Install and RebootOption=NoReboot in Systems Manager. Select only the affected managed instances and schedule their restart separately.`,
    undo: "Use the operating system's package history to roll back the patches, or replace the affected instance from its previous image.",
  },
  vuln_managed_upgrade: {
    title: "Upgrade a managed service",
    command:
      "Take a recoverable snapshot or backup. Choose the fixed engine version for the affected resource in the service console and schedule the upgrade.",
    undo: "Restore the prior engine from the pre-upgrade snapshot or backup and reconnect its clients.",
  },
  vuln_runtime_update: {
    title: "Update a function runtime",
    command:
      "Change the function's runtime identifier to the supported runtime in its infrastructure configuration. Test and deploy the function.",
    undo: "Restore the previous runtime identifier and deploy the prior working function version again.",
  },
  vuln_waf_managed_rules: {
    title: "Add a managed WAF rule group",
    command:
      "Add the applicable managed rule group to the affected resource's web ACL in count mode. Review the matches before enabling blocking.",
    undo: "Remove the added rule group from the web ACL.",
  },
  vuln_revoke_ingress: {
    title: "Remove public ingress",
    command:
      "Remove the specific public ingress rule from the affected security group. Verify the protocol, port and source on the rule before removing it.",
    undo: "Restore the previous rule with its original protocol, port and source.",
  },
} satisfies Readonly<Record<VulnFixTemplateId, { title: string; command: string; undo: string }>>;
