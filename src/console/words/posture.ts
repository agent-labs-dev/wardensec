import type { HardenRank } from "../../intel/harden-rank.js";
import { estate, type Sentence } from "../model/cases.js";
import { type FailureCopy, failureCopy } from "./failure-copy.js";
import { isoDateTimeWords } from "./when.js";

// The Risks page words: every sentence the page shows. The page imports these and holds no sentences of its own. Plain
// words.

/** The stories section when the snapshot ranks nothing. */
export const NO_RANKED_RISK =
  "No ranking from a completed full scan is available. Findings lists open findings by severity.";

/** The note under the story cards when no agent why exists; the reason is escaped by the page and ends the first part. */
export const NO_WHY_TAIL = ". The sentence, the fix and the rank above are from code.";

/** The themes section when the snapshot holds no posture view. */
export const MISSING_VIEW_WORDS =
  "Theme counts and the weekly change are not written on this install yet. Findings lists every open finding by severity.";

/** The themes section's lede. */
export const THEMES_LEDE =
  "Counts of what is open now, by severity, with the last 30 days. The findings themselves are on Findings.";

/** The change section when nothing opened, closed or moved. */
export const NOTHING_CHANGED = "No finding opened or closed and no ranked risk changed.";

/** The change section's lede, before the date the week is counted from. */
export const CHANGED_LEDE_HEAD = "Counted over the week from ";

const RISK_ORDER =
  "Risks ranks fixes by severity, internet exposure, access by an outside principal, active attack cases and age (oldest first).";

export const RANK_WORDS = {
  head: "Your biggest risks",
  no_exposure: "This board holds no internet-exposure or outside-access evidence for it.",
  basis: `Ranked from open findings for supported checks with a fix. A finding qualifies only when all its cited records match the evidence saved by this scan. ${RISK_ORDER} Finding IDs break ties in ascending order.`,
  no_reach: "Reach into protected resources was not measured for this ranking.",
  scan: (started: string) => `Full scan of ${isoDateTimeWords(started)}.`,
  withheld: "withheld",
  preview_gaps: "Risks lists the limits on this ranking.",
  preview: RISK_ORDER,
  open: "Open Risks",
  gaps: "What this ranking could not consider",
  missing_evidence: (n: number) =>
    `Excluded ${n} open ${n === 1 ? "finding" : "findings"} without a complete set of matching evidence records.`,
  missing_theme: (n: number) =>
    `Excluded ${n} open ${n === 1 ? "finding" : "findings"} outside the ranked risk themes. ${n === 1 ? "It remains" : "They remain"} on Findings.`,
  historical: (n: number) =>
    `Excluded ${n} ${n === 1 ? "finding" : "findings"} about activity from before Watch began. ${n === 1 ? "It remains" : "They remain"} on Findings.`,
  empty: "No findings qualified for ranking in the evidence this scan collected.",
  every_finding: "Every open finding, ranked or not, is on Findings",
  home_ranked:
    "Ranked fixes, worst first. One fix can close several findings, so this list is not a count of the open findings.",
  home_board:
    "The worst open problems, one line per open problem by resource and scope, from the full scan and the change checks since.",
  home_rank: (rank: number) => `rank ${rank}`,
  shown: (shown: number, count: number) => `Showing the first ${shown} of ${count} ranked fixes.`,
  remaining: "More ranked fixes",
  remaining_unread: failureCopy`No additional ranks are available on this page.`,
  remaining_capped: "The list reached its limit. Find the rest of the scan's findings in the run bundle.",
  next: "Next ranks",
  last: "Last ranks",
  fix: "Fix",
  finding: "Finding, evidence and full fix",
  applies: (n: number) => ` This fix applies to ${n} recorded resources.`,
  group_findings: (shown: number, total: number) =>
    shown === total ? "See findings" : `See the first ${shown} findings`,
  agents: "Optional AI checks",
  ai_unavailable: failureCopy`The installed scanner cannot reach the model endpoint in this release.`,
} as const;

const PQ_STATUS_WORDS = {
  observed: "observed",
  "provider-fixed": "provider-fixed",
  offline: "offline evidence",
  "not-collected": "not collected",
  unavailable: "unavailable" as FailureCopy,
} as const;

export const PQ_WORDS = {
  head: "Post-quantum readiness",
  lede: "Every quantum-vulnerable setting the last scheduled run read, with its exact setting and the remedy or none yet.",
  resource: "Resource",
  setting: "Setting",
  status: "Status",
  remedy: "Remedy",
  caption: "Quantum-vulnerable resources and settings",
  unreadHead: "Outside scheduled Watch coverage",
  empty: "The last scheduled run recorded no post-quantum readiness items.",
  counts: (
    total: number,
    observed: number,
    providerFixed: number,
    offline: number,
    unavailable: number,
    notCollected: number,
  ) =>
    `${total} ${total === 1 ? "item" : "items"} · ${observed} ${PQ_STATUS_WORDS.observed} · ${providerFixed} ${PQ_STATUS_WORDS["provider-fixed"]} · ${offline} ${PQ_STATUS_WORDS.offline} · ${unavailable} ${PQ_STATUS_WORDS.unavailable} · ${notCollected} ${PQ_STATUS_WORDS["not-collected"]}`,
  unreadReport:
    "The last scheduled run recorded a post-quantum readiness report, but it could not be read back whole because the read failed. Its items are unavailable here. Wait for the next run, which records it again.",
  pendingReport:
    "The last scheduled run recorded a post-quantum readiness report, but it has not landed where this page reads it yet because the write is still landing. Its items are unavailable here for now. Reload this page to read it again.",
  failedReport:
    "The last scheduled run recorded a post-quantum readiness report, but saving it failed. Its items are unavailable here. Wait for the next run, which records it again.",
  noReport: "No post-quantum readiness report is recorded on this snapshot yet.",
  fullReport: "Full readiness report (text)",
  fromScan: (when: string) =>
    `From the full scan of ${when}. The later run that updated the cases recorded no new readiness report.`,
  moreSaved: (n: number) => `${n} more ${n === 1 ? "item is" : "items are"} in the full readiness report.`,
  savedLine: (saved: number, total: number, omitted: number) =>
    `The full readiness report holds ${saved} of ${total} items. ${omitted} ${omitted === 1 ? "item" : "items"} past the saved limit ${omitted === 1 ? "is" : "are"} counted above but not listed.`,
  statusWords: PQ_STATUS_WORDS,
} as const;

// The ranking's inputs in its own order (intel/harden-rank.ts compareRank, after the grade): each one that fired is
// named, and the grade always is, so no card reads as merely open.
const gradeFactor = (grade: string) => `${/^[aeiou]/.test(grade) ? "an" : "a"} ${grade} grade`;
const OPEN_ONLY = " is open";
const RANKS_BECAUSE = " ranks here because it records ";

/** Recover the separate parts written by rankEvidenceWords, including older snapshots without a grade.
 * Estate text is never interpreted as a factor, a date or an affected count. */
export function rankDetails(why: Sentence) {
  const parts = why.filter((part): part is string => typeof part === "string");
  const factors = parts.find((part) => part.startsWith(RANKS_BECAUSE))?.slice(RANKS_BECAUSE.length);
  const seen = parts.find((part) => part.startsWith(", first seen "));
  const count = parts.find((part) => part.startsWith(" This fix applies to "));
  return {
    factors: factors?.replace(/^an? (?:critical|high|medium|low|info) grade(?:, )?/, ""),
    firstSeen: seen?.slice(", first seen ".length).replace(/(?: \(older ranks first\))?\.$/, ""),
    region: parts.find((part) => part.startsWith(" in "))?.slice(4),
    resources: Number(count?.match(/^ This fix applies to (\d+) recorded resources\.$/)?.[1] ?? 0),
    name: why.find((part) => typeof part !== "string")?.estate,
  };
}

export function rankEvidenceWords(
  rank: HardenRank,
  region: string | undefined,
  resource: string | undefined,
  grade?: string,
  provider?: string,
): Sentence {
  const factors = [
    ...(grade === undefined ? [] : [gradeFactor(grade)]),
    ...(provider === undefined ? [] : [`an alert from ${provider} that Warden has not confirmed`]),
    ...(rank.jewels > 0 ? [`reach to ${rank.jewels} sensitive ${rank.jewels === 1 ? "resource" : "resources"}`] : []),
    ...(rank.internet ? ["internet exposure"] : []),
    ...(rank.external_principal ? ["access from outside the account"] : []),
    ...(rank.exploit ? ["an active attack case"] : []),
  ];
  return [
    ...(resource === undefined ? ["This finding"] : ["The finding for ", estate(resource)]),
    ...(region === undefined || region === "global" ? [] : [` in ${region}`]),
    ...(factors.length === 0 ? [OPEN_ONLY] : [`${RANKS_BECAUSE}${factors.join(", ")}`]),
    `, first seen ${isoDateTimeWords(rank.oldest)}${factors.length === 0 ? "" : " (older ranks first)"}.`,
  ];
}
