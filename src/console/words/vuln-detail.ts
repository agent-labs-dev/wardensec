import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
// The words of the resource, advisory and "Where do we run...?" pages, held by the plain-words gate.

import type {
  AdvisoryPageModel,
  AnswerKind,
  AnswerLine,
  AnswerWhy,
  ResourceLifeRow,
  ResourceUpdateRow,
} from "../model/vuln-detail.js";
import { CONFIDENCE_WORD, dayWords, ECOSYSTEM_WORD, EXPLOITED_WORD, SOURCE_WORD } from "./vulns.js";
import { dateTimeWords } from "./when.js";

const fmt = (n: number): string => (Number.isFinite(n) ? Math.max(0, Math.trunc(n)).toLocaleString("en-US") : "0");
const plural = (n: number, one: string, many: string): string => `${fmt(n)} ${n === 1 ? one : many}`;

export const ANSWER_HEADING: Readonly<Record<AnswerKind, string>> = Object.freeze({
  affected: "Affected",
  not_affected: "Not affected",
  scanner_reports_none: "Scanner reports none",
  could_not_tell: "Could not tell",
});

export const ANSWER_LEDE: Readonly<Record<AnswerKind, string>> = Object.freeze({
  affected: "A match, with how sure it is.",
  not_affected:
    "A source that lists this kind of software completely finished reading it, and the version or the absence rules the flaw out.",
  scanner_reports_none:
    "A scanner covers it and scanned it after this advisory appeared, and reports nothing. That is not the same as not affected.",
  could_not_tell: "Nothing could rule it in or out, with the reason.",
});

const ADVISORY_SOURCE: Readonly<Record<string, string>> = Object.freeze({
  osv: "OSV",
  ghsa: "GitHub",
  nvd: "NVD",
  vulnrichment: "CISA's enrichment",
  kev: "CISA's known-exploited list",
  alas: "Amazon Linux",
  bottlerocket: "Bottlerocket",
  aws_bulletin: "an AWS bulletin",
  redhat: "Red Hat",
  ubuntu: "Ubuntu",
  debian: "Debian",
  alpine: "Alpine",
  k8s: "Kubernetes",
  registry: "the package registry",
  curated: "a curator",
});

const SCANNER_NAME: Readonly<Record<string, string>> = Object.freeze({
  inspector: "Inspector",
  ecr_basic: "ECR scanning",
  sbom: "the software list export",
});

/** The sentence that says one resource's answer and why. Closed words only. */
export function answerWords(w: AnswerWhy): string {
  switch (w.kind) {
    case "affected":
      return w.by === "scanner" ? "Affected: a scanner reports it." : `Affected (${CONFIDENCE_WORD[w.confidence]}).`;
    case "not_affected": {
      const base =
        w.by === "version"
          ? "Not affected: the version it runs is outside every affected range."
          : w.by === "absence"
            ? "Not affected: the complete package list does not hold it."
            : "Not affected: the distribution says its build is not affected.";
      if (w.narrowed === null) return base;
      const by = ADVISORY_SOURCE[w.narrowed.by] ?? "a source";
      return `${base.slice(0, -1)} (range narrowed by ${by} on ${dayWords(w.narrowed.at.slice(0, 10))}).`;
    }
    case "scanner_reports_none":
      return `Scanner reports none: ${SCANNER_NAME[w.source] ?? "a scanner"} scanned it after this advisory appeared and reports nothing for it.`;
    case "could_not_tell":
      switch (w.reason) {
        case "nothing_read":
          return "Could not tell: nothing could be read on it.";
        case "ecosystem_not_listed":
          return `Could not tell: ${w.via === "ssm" ? "SSM lists operating system packages only" : "nothing that read it lists them"}; it does not list ${w.ecosystem === null ? "this kind of software" : (ECOSYSTEM_WORD[w.ecosystem] ?? "this kind of software")}.`;
        case "version_not_understood":
          return "Could not tell: the version it reports is not one Warden can compare.";
        case "version_too_coarse":
          return "Could not tell: the version it reports is too coarse to decide this range.";
        case "scanned_before_advisory":
          return "Could not tell: it was last scanned before this advisory appeared.";
        case "read_unfinished":
          return "Could not tell: the read of it did not finish.";
        case "curated_only":
          return "Could not tell: only a curator has written this advisory so far, and no machine source agrees yet.";
      }
  }
}

export const ADVISORY_WORDS = Object.freeze({
  title: "Advisory",
  lede: "What this advisory says, and whether it applies to what you run. The answer is worked out for each running image, function or machine, never as a single yes or no.",
  not_found:
    "The last run kept no match for this id. This console cannot tell whether the advisory is in the feed or applies to something that could not be read, so this is not a clean result. The advisory match is unconfirmed. Review the current advisory list.",
  unread: failureCopy`The advisory could not be read just now. This is not a clean result. The vulnerability read is incomplete. Review the inventory and advisory status in Install.`,
  demo: "fictional",
  aliases: "Other ids for it",
  aliases_none: "No trusted alias is recorded.",
  aliases_note: "Only ids joined by a reviewed source, the distribution's own feed or a curator are listed.",
  title_head: "Title",
  title_none: "The record's title is not held on this console.",
  title_note: "A title is written by a third party. It is shown as text and decides nothing.",
  source_link: "Canonical record",
  dates: "Dates",
  published: (d: string): string => `Published ${dayWords(d.slice(0, 10))}.`,
  first_feed: (d: string): string => `First in the feed ${dayWords(d.slice(0, 10))}.`,
  kev_on: (d: string): string => `In CISA's known-exploited list since ${dayWords(d)}.`,
  kev_listed: "In CISA's known-exploited list.",
  kev_ransom: "Used in ransomware campaigns.",
  dates_none: "No date is held.",
  exploitation: "How likely, and how used",
  epss: (score: number, pct: number | null, day: string | null): string =>
    `EPSS: ${fmt(Math.round(score / 10))} percent likely to be exploited in the next 30 days${pct === null ? "" : ` (percentile ${fmt(Math.round(pct / 10))})`}${day === null ? "" : `, as of ${dayWords(day)}`}.`,
  epss_none: "No EPSS score is held.",
  exploit_ref: (source: string, day: string): string => `Exploit code listed by ${source} on ${dayWords(day)}.`,
  exploit_none: "No public exploit is listed.",
  fixed: "Fixed versions",
  fixed_line: (version: string): string => `Fixed in ${version}`,
  fixed_sources: (sources: readonly string[]): string =>
    sources.length === 0
      ? "source not held"
      : `named by ${sources.map((s) => ADVISORY_SOURCE[s] ?? "a source").join(" and ")}`,
  fixed_none: "No fixed version is held.",
  answers: "Are we affected?",
  answers_basis_matches:
    "This console reads the matches the last run kept. It lists what is affected; it has not worked out the other three answers for this advisory.",
  answers_none: "Nothing.",
  whole_answer: (id: string): string => `The whole answer is on the advisory page, /vulnerabilities/a/${id}.`,
  count: (kind: AnswerKind, n: number): string => `${ANSWER_HEADING[kind]}: ${fmt(n)}`,
  learned: "When Warden learned of it",
  learned_line: (when: string): string => `Warden learned of it at ${when}.`,
  matched_line: (when: string): string => `It first matched something you run at ${when}.`,
  never_matched: "It has not matched anything you run.",
  not_learned: "The time Warden learned of it is not recorded.",
  more: (n: number): string => `and ${fmt(n)} more`,
});

export const RESOURCE_WORDS = Object.freeze({
  title: "Resource",
  lede: "What Warden knows about this thing and how it knows it, what could reach it, and every flaw it has had.",
  not_found: "No running image, function or machine with that handle is known.",
  unread: failureCopy`The resource could not be read just now. This is not a clean result. The vulnerability read is incomplete. Review the inventory and advisory status in Install.`,
  where: "What it is and where",
  kind_in: (kind: string, account: string, region: string): string =>
    `${kind}${account === "" ? " · Account not recorded" : ` in ${account}`}${region === "" ? "" : `, ${region}`}`,
  knowledge: "What is known about its software",
  state: Object.freeze({
    packages: "Its operating system packages were listed by the instance.",
    sbom: "A software list export names its components.",
    scanner: "Only a scanner's findings are known.",
    versions: "Only the versions of its platform are known.",
    declared: "Only what it declares is known.",
    none: "Its software could not be read. The vulnerability read is incomplete. Review the inventory and advisory status in Install.",
    unknown: "What is known about its software was not kept by the last run.",
  } as const),
  reported_by: Object.freeze({
    instance: "These were reported by the instance itself.",
    node: "These were reported by the node itself.",
  } as const),
  source_at: (source: string, when: string): string => `Read by ${source} at ${when}.`,
  source_only: (source: string): string => `Read by ${source}.`,
  reason: (reason: string): string => `Why not: ${reason}.`,
  can_answer: "What that source can answer for",
  can_authoritative: (kind: string): string => `${kind}: can say a flaw does not apply`,
  can_reports: (kind: string): string => `${kind}: can only say it reports none`,
  can_none: "No source has read a list of its software.",
  exposure: "Exposure and power",
  exposure_kind: Object.freeze({
    internet: "It can be reached from the internet.",
    inside: "It can only be reached from inside.",
    unknown: "Whether it can be reached is not known.",
    not_running: "It is not running.",
  } as const),
  exposure_reason: Object.freeze({
    graph_incomplete:
      "The graph has not read this cluster. Exposure evidence is incomplete. Check network coverage in Runs.",
    network_unread: failureCopy`The network settings were not read. Exposure evidence is incomplete. Check network coverage in Runs.`,
    targets_unread: failureCopy`What the load balancers point at was not read. Exposure evidence is incomplete. Check network coverage in Runs.`,
  } as const),
  power: Object.freeze({
    admin_or_jewel: "Its role can become an administrator, or reach something critical.",
    data: "Its role can read or change data.",
    little: "Its role can do little.",
  } as const),
  graph_link: "Reached through",
  exposure_none: "No exposure fact was kept for it.",
  units: "The changes that fix it",
  units_none: "No change is waiting for it.",
  matches: "Matches",
  matches_none: "Nothing known matches it.",
  lifecycle: "End of support",
  lifecycle_none: "No end of support is recorded.",
  updates: "Pending AWS updates",
  updates_none: "No update is pending.",
  history: "History",
  history_none: "No history is kept for it.",
  first_seen: (when: string): string => `First seen ${when}.`,
  last_seen: (when: string): string => `Last seen affected ${when}.`,
  still: "Still reported by the scanner.",
  lost: (reason: string): string => `Can no longer see it (${reason}).`,
  closed_by: Object.freeze({
    scanner: "the scanner reports it closed",
    package_list: "the package list shows the fixed version",
    new_digest: "it now runs a new image digest",
    new_ami: "it now runs a new machine image",
    new_version: "it now runs a new version",
    disposition: "an approver closed it with a reason",
  } as const),
  closed_line: (when: string, by: string): string => `Fixed ${when}: ${by}.`,
  exceptions: "Exceptions",
  exceptions_none: "No exception is in force for it.",
});

const LIFE_CHECK: Readonly<Record<string, string>> = Object.freeze({
  EKS_SUPPORT: "Kubernetes version support",
  EKS_UPGRADE_BLOCKED: "Kubernetes upgrade blocked",
  ENGINE_SUPPORT: "Database engine support",
  RUNTIME_DEPRECATED: "Runtime deprecated",
  OS_END_OF_LIFE: "Operating system end of life",
  AMI_OLD: "Machine image age",
  IMAGE_STALE: "Image age",
});

/** One end-of-support row as a sentence. */
export function lifeWords(r: ResourceLifeRow): string {
  const head = LIFE_CHECK[r.check] ?? "End of support";
  const parts: string[] = [];
  if (r.deprecated) parts.push("AWS marks it deprecated");
  if (r.in_extended) {
    parts.push(
      r.extra_monthly_usd === null
        ? "it is in extended support, which costs extra"
        : `it is in extended support, which adds about USD ${fmt(Math.round(r.extra_monthly_usd))} a month`,
    );
  }
  if (r.support_ends !== null) parts.push(`standard support ends ${dayWords(r.support_ends.slice(0, 10))}`);
  if (r.extended_ends !== null) parts.push(`extended support ends ${dayWords(r.extended_ends.slice(0, 10))}`);
  parts.push(r.source === "aws" ? "AWS gives these dates" : "these dates are from the advisory feed");
  return `${head}: ${parts.join("; ")}.`;
}

const UPDATE_CHECK: Readonly<Record<ResourceUpdateRow["check"], string>> = Object.freeze({
  CACHE_SECURITY_UPDATE: "A security update for the cache is available",
  DB_MAINTENANCE_PENDING: "A maintenance action is pending on the database",
  SEARCH_SOFTWARE_UPDATE: "A software update is available for the search domain",
  PATCHES_MISSING: "Security patches are missing",
});

export function updateWords(r: ResourceUpdateRow): string {
  const n = r.patches === null ? "" : ` (${plural(r.patches, "patch", "patches")})`;
  const by = r.by === null ? "" : `; AWS applies or recommends it by ${dayWords(r.by.slice(0, 10))}`;
  return `${UPDATE_CHECK[r.check]}${n}${by}.`;
}

export const EXPLOIT_WORDS = EXPLOITED_WORD;

export const WHERE_WORDS = Object.freeze({
  no_products: "Products appear after a scan reads the software inventory.",
  title: "Where do we run this?",
  lede: "Every running image, function or machine whose software list holds the product you picked, with the version it reports. Pick from what the inventory holds; free text is not searched.",
  none_picked: "Pick a product from the list.",
  picker: "Product",
  pick: "Show where",
  go: "Find",
  product_waiting: "Product search is waiting for inventory.",
  advisory_waiting: "Search becomes available after a scan matches software against advisories.",
  search_label: "Advisory id",
  search_hint:
    "Search takes an advisory id, such as CVE-2026-12345, or a product picked from the list. It does not search free text.",
  refused:
    "That is not an advisory id. Search takes an id such as CVE-2026-12345 or GHSA-xxxx-xxxx-xxxx, or a product picked from the list. It does not search free text.",
  unknown_product: "That product is not in the inventory.",
  inventory_failed: (at: string) => failureCopy`The inventory read failed at ${at}. Check the latest scan in Runs.`,
  product_failed: (at: string): string => readFailures.locations("incomplete", at),
  no_inventory:
    "The inventory could not be read, so nothing can be listed. This is not a clean result. The inventory request failed. Check the latest full scan in Runs.",
  first_run: "No scan has written the inventory yet, so there is nothing to list. The first scan fills this in.",
  empty: "No running image, function or machine reports this product.",
  count: (n: number): string =>
    `${plural(n, "running image, function or machine reports", "running images, functions and machines report")} this product`,
  unread: (n: number) =>
    failureCopy`${plural(n, "running image, function or machine", "running images, functions and machines")} could not be read at all, so this list may be missing some. Check software coverage on the latest run.`,
  head_what: "What",
  head_kind: "Kind",
  head_version: "Version",
  head_by: "Reported by",
  head_matches: "Flaws it matches",
  more: (n: number): string => `and ${fmt(n)} more`,
});

export const REPORTED_BY_WORD: Readonly<Record<string, string>> = Object.freeze({
  ssm: "SSM",
  inspector: "Inspector",
  sbom: "software list export",
  ecr: "ECR scanning",
  aws: "AWS",
  node: "the node",
  instance: "the instance",
  image: "the image",
  lambda: "Lambda",
});

export function advisorySource(id: string): string {
  return ADVISORY_SOURCE[id] ?? "a source";
}

export { SOURCE_WORD };

/** The advisory's answers as lines of counts, shared by the page and the chat. */
export function countLines(m: AdvisoryPageModel): { kind: AnswerKind; n: number | null; text: string }[] {
  const a = m.answers;
  return (["affected", "not_affected", "scanner_reports_none", "could_not_tell"] as const).map((kind) => {
    if (a.state === "matches_only" && kind !== "affected")
      return { kind, n: null, text: `${ANSWER_HEADING[kind]}: not worked out here` };
    const n = a.state === "matches_only" ? a.affected.length : a.lists[kind].length;
    return { kind, n, text: ADVISORY_WORDS.count(kind, n) };
  });
}

export function lineAnswerWords(l: AnswerLine): string {
  return answerWords(l.why);
}

/** An instant as "21 Oct 2026, 10:52 UTC". */
export function whenWords(ms: number): string {
  return dateTimeWords(ms);
}
