import type { RegionalCoverageSummary } from "../../install/regional-audit.js";
import { type AccountReads, accountDenials } from "../../model/account-reads.js";
import { ECS_NOT_THERE_HEADING } from "../../model/hosting-words.js";
import type { ReadManagement } from "../../model/read-management.js";
import { isReadObservationStatus } from "../../model/receipt.js";
import type { RuleSummaryRule } from "../../model/rule-summary.js";
import { accountDenialWords } from "../../render/account-read-words.js";
import { accountCell, CAUSE_LINE, escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { isNotRechecked } from "../../render/dashboard-types.js";
import { untrustedHtml } from "../../render/escape.js";
import { completenessOf } from "../model/completeness.js";
import { scanReceipts, unreadSentence, unreadServices } from "../model/scan-read.js";
import { commandWords, OPERATOR_SESSION } from "../terminal-command.js";
import { COVERAGE_WORDS as CW } from "../words/coverage.js";
import { regionalRepairHtml } from "../words/live-audit.js";
import { readFailures } from "../words/read-failures.js";
import { COLLECTOR_WORD, failedReads, plannedSkip, RUN_GAP_WORDS, receiptGapReason } from "../words/run-gaps.js";
import { WATCHING_WORDS } from "../words/settings.js";
import { BUILD_LIMIT_WORD } from "../words/status.js";
import { findingsHref, NO_FILTERS, plural } from "./findings.js";

// What the last run could not read (5.2 item 1): the reads that did not complete and why, what was
// left out by design, what this release does not check.

const CAUSES = ["failure", "config", "policy", "build"] as const;

// One part under the group's heading (a heading, never a card inside a card).
function part(title: string, body: string): string {
  return `<h4>${escHtml(title)}</h4>${body}`;
}

// The digest's declared lines arrive as one list with its own sub-headings in it ("Not measured by this build", "Not
// read by this estate's policy"), which a chat message renders in bold.
const DECLARED_HEADINGS: ReadonlyMap<string, string> = new Map([
  ["Not measured by this build", BUILD_LIMIT_WORD],
  ["Not read by this environment's policy", "Not read by this install's policy"],
  [ECS_NOT_THERE_HEADING, ECS_NOT_THERE_HEADING],
]);

function declared(lines: readonly string[], title: string, none: string): string {
  if (lines.length === 0) return `<p>${escHtml(none)}</p>`;
  const out: string[] = [];
  let items: string[] = [];
  const flush = () => {
    if (items.length > 0) out.push(`<ul>${items.map((l) => `<li>${escHtml(l)}</li>`).join("")}</ul>`);
    items = [];
  };
  for (const l of lines) {
    const heading = DECLARED_HEADINGS.get(l);
    if (heading === undefined) items.push(l);
    else {
      flush();
      if (l !== title) out.push(`<h5>${escHtml(heading)}</h5>`);
    }
  }
  flush();
  return out.join("");
}

export const ORG_ROLE_WORDS = {
  management: "This is the management account.",
  member: "This is a member account.",
  none: "This account is standalone.",
  unobserved: readFailures.organization("incomplete"),
};

const PLANNED_WORDS: Readonly<Record<string, string>> = {
  NoInClusterReader: "Warden does not run inside this cluster; it is watched from AWS",
  ByPolicy: "outside this install's hosting or signed scope",
  NoOrganization: "no organization read in this run",
  ClustersNotEnumerated: "the config's regions list leaves this region's clusters unlisted",
  NotResident: "Warden does not run inside this cluster",
  ByProfile: "not part of this kind of run",
};

/** The reads of the newest board that did not complete, as one account's or one Region's Seen cell counts them. */
export function incompleteReads(board: DashboardInput): DashboardInput["coverage"]["receipts"] {
  return failedReads(scanReceipts(board));
}

/** The delivery table of Selected management reads: what each account and Region selected, and what was observed. */
export function readManagementPart(
  board: DashboardInput | null,
  management: ReadManagement | null | undefined,
): string {
  if (management == null) return `<p>${escHtml(CW.management_unproven)}</p>`;
  const aliases = new Map((board?.accounts ?? []).map((a): [string, string | undefined] => [a.id, a.alias]));
  const selection = {
    selected: "Selected in stack",
    off: "No selection found",
    unenrolled: "No enrolled forwarder in this region",
    held: CW.held,
    unknown: "Selection unproven",
  };
  const routes = {
    configured: "Matches expected rule and target",
    missing: "Missing rule",
    different: "Rule or target differs",
    unknown: "Unread",
  };
  const trails = {
    configured: "Logging and selectors confirmed",
    absent: "Applicable read logging absent",
    denied: "Trail read denied",
    unknown: "Trail read unproven",
  };
  return `<p>${escHtml(CW.management_lede)}</p>
      <div class="scroll"><table><thead><tr><th>Account</th><th>Source region</th><th>Selection</th><th>Trail</th><th>Forwarder</th><th>Destination</th><th>Observed actions</th></tr></thead><tbody>${management.rows
        .map((row) => {
          const actions = row.observed.map(({ action, count }) => `<li>${escHtml(action)} × ${count}</li>`).join("");
          const evidence = actions === "" ? escHtml(CW.no_receipt) : `<ul>${actions}</ul>`;
          return `<tr><td>${accountCell({ id: row.account, alias: aliases.get(row.account) })}</td><td>${escHtml(row.region)}</td><td>${selection[row.selection]}</td><td>${trails[row.trail]}</td><td>${routes[row.source]}</td><td>${routes[row.destination]}</td><td>${evidence}${row.lane_complete ? "" : escHtml(CW.live_incomplete)}</td></tr>`;
        })
        .join(
          "",
        )}</tbody></table></div>${management.total > management.rows.length ? `<p>${escHtml(CW.over_limit)}</p>` : ""}`;
}

type CoverageReceipt = DashboardInput["coverage"]["receipts"][number];

// Read states and collector names in plain words; an unknown collector falls back to "One of Warden's reads".
const READ_STATE_WORD: Readonly<Record<string, string>> = {
  OK: "read",
  PARTIAL: "read in part",
  FAILED: "failed",
  SKIPPED: "not read",
  EXCLUDED: "left out",
  absent: "read, absent",
  unread: "unread",
  stale: "stale",
};
const readStatePill = (status: string): string =>
  `<span class="state st-${escHtml(status)}">${escHtml(READ_STATE_WORD[status] ?? "not known")}</span>`;
const collectorWords = (id: string): string =>
  Object.hasOwn(COLLECTOR_WORD, id) ? COLLECTOR_WORD[id as keyof typeof COLLECTOR_WORD] : "One of Warden's reads";

// One row per read, account, state and reason in words: the regions it names are listed under it.
function groupedReads(receipts: readonly CoverageReceipt[]): CoverageReceipt[][] {
  const groups: CoverageReceipt[][] = [];
  const busy = new Map<string, CoverageReceipt[]>();
  for (const receipt of receipts) {
    if (receipt.region === undefined || receipt.cluster !== undefined) {
      groups.push([receipt]);
      continue;
    }
    const key = JSON.stringify([receipt.collector, receipt.account, receipt.status, receiptGapReason(receipt)]);
    const found = busy.get(key);
    if (found !== undefined) found.push(receipt);
    else {
      const group = [receipt];
      busy.set(key, group);
      groups.push(group);
    }
  }
  return groups;
}

function coverageRow(group: CoverageReceipt[], aliases: ReadonlyMap<string, string | undefined>): string {
  const r = group[0];
  if (r === undefined) return "";
  const regions = [...new Set(group.flatMap((item) => item.region ?? []))].sort();
  const where = regions.length > 1 ? plural(regions.length, "region") : (r.region ?? "all");
  const details = group
    .map((item) => [item.region, item.reason, item.detail].filter(Boolean).join(" "))
    .filter((line) => line !== "")
    .map((line) => `<li>${escHtml(line)}</li>`)
    .join("");
  const scope = accountCell({ id: r.account, alias: aliases.get(r.account) });
  return `<tr><td>${escHtml(collectorWords(r.collector))}</td><td>${scope}</td><td>${escHtml(where)}</td><td>${r.cluster === undefined ? "none" : untrustedHtml(r.cluster)}</td><td>${readStatePill(r.status)}</td><td>${escHtml(receiptGapReason(r))}.${details === "" ? "" : ` <details><summary>Details</summary><ul>${details}</ul></details>`}</td></tr>`;
}

/** Regional live-event forwarding coverage table, rendered from the shared RegionalCoverageSummary model. */
export function regionalCoveragePart(summary: RegionalCoverageSummary): string {
  const repair = regionalRepairHtml(summary.not_deployed, summary.repairCommand, summary.entries);
  const rows = summary.entries
    .map(
      (row) =>
        `<tr data-region-state="${escHtml(row.state)}"><td>${escHtml(row.region)}</td><td>${escHtml(row.label)}</td><td>${escHtml(row.blindGap ?? "Covered")}</td><td>${row.action === null ? "—" : `<code>${commandWords(row.action, "warden refresh", OPERATOR_SESSION)}</code>`}</td></tr>`,
    )
    .join("");
  return `<p data-region-coverage>${escHtml(summary.summaryLine)}</p>${repair}${rows === "" ? "" : `<div class="scroll"><table><thead><tr><th>Region</th><th>Forwarding</th><th>Detection coverage</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table></div>`}`;
}

/**
 * Settings › Watching › What the last run could not read. An account denial blocks multiple collector scopes,
 * so the detail table lists those scopes together.
 */
export function coveragePart(
  board: DashboardInput | null,
  unread = false,
  accountReads?: AccountReads | null,
  management?: ReadManagement | null,
  withManagement = true,
  rules?: readonly RuleSummaryRule[] | null,
  regionalCoverage?: RegionalCoverageSummary | null,
): string {
  if (board === null) {
    return `<p>${escHtml(unread ? WATCHING_WORDS.account_unavailable : WATCHING_WORDS.no_board)}</p>`;
  }
  const aliases = new Map(board.accounts.map((a): [string, string | undefined] => [a.id, a.alias]));
  const attempts = scanReceipts(board);
  const other = failedReads(attempts);
  const planned = attempts.filter(plannedSkip);
  const blocked = accountDenials(accountReads?.rows, board.coverage.receipts);
  const accountRows = [...blocked].map(
    ([id, scopes]) =>
      `<tr data-account-denial><td>Account access</td><td>${accountCell({ id, alias: aliases.get(id) })}</td><td colspan="3">${plural(scopes, "blocked scope")}</td><td>${escHtml(accountDenialWords(accountReads?.management_hub === true))}</td></tr>`,
  );
  const plannedRows =
    planned.length === 0
      ? ""
      : `<p>${plural(planned.length, "scope")} ${planned.length === 1 ? "was" : "were"} left out before any call was made. Nothing failed; this is the shape of the install.</p><div class="scroll"><table><thead><tr><th>Collector</th><th>Account</th><th>Region</th><th>Cluster</th><th>Why</th></tr></thead><tbody>${planned
          .map(
            (r) =>
              `<tr><td>${escHtml(collectorWords(r.collector))}</td><td>${accountCell({ id: r.account, alias: aliases.get(r.account) })}</td><td>${escHtml(r.region ?? "all")}</td><td>${r.cluster === undefined ? "none" : untrustedHtml(r.cluster)}</td><td>${escHtml(PLANNED_WORDS[r.reason ?? ""] ?? r.reason ?? "not given")}</td></tr>`,
          )
          .join("\n")}</tbody></table></div>`;
  // Whether the scan read everything, as every page answers it (model/completeness.ts): each gap once, never a claim
  // of completeness the gaps contradict.
  const whole = completenessOf(board, { accountReads: accountReads ?? null, rules: rules ?? null });
  // The reads that did not complete are the table below, each cluster name quoted as estate text; the list names the rest.
  const failedCount = whole.gaps.length - whole.extra.length;
  const gapList =
    whole.gaps.length === 0
      ? `<p>${escHtml(CW.whole)}</p>`
      : `<p>${escHtml(CW.gaps_lead(whole.gaps.length))}</p><ul class="read-gaps">${failedCount === 0 ? "" : `<li>${escHtml(CW.failed_reads(failedCount))}</li>`}${whole.extra
          .map((g) => `<li>${escHtml(g.what)} <a href="${escHtml(g.href)}">${escHtml(CW.gap_link)}</a></li>`)
          .join("")}</ul>`;
  const receipts =
    blocked.size === 0 && other.length === 0
      ? `<p>${escHtml(CW.no_failed)}</p>`
      : `<p>${blocked.size === 0 ? `${plural(other.length, "read")} did not complete.` : CW.blocked(plural(blocked.size, "account"))}</p><div class="scroll"><table><thead><tr><th>Collector</th><th>Account</th><th>Region</th><th>Cluster</th><th>Status</th><th>Reason</th></tr></thead><tbody>${accountRows.join("\n")}${groupedReads(
          other,
        )
          .map((group) => coverageRow(group, aliases))
          .join("\n")}</tbody></table></div>`;

  const unobserved = board.findings.filter(isNotRechecked);
  const unserved = unreadServices(board);

  const causes =
    unobserved.length === 0
      ? "<p>Every finding was re-checked this run.</p>"
      : `<ul>${CAUSES.flatMap((cause) => {
          const n = unobserved.filter((f) => (f.cause ?? "build") === cause).length;
          return n === 0 ? [] : [`<li><b>${plural(n, "finding")}</b>: ${escHtml(CAUSE_LINE[cause])}</li>`];
        }).join(
          "",
        )}</ul><p><a href="${escHtml(findingsHref({ ...NO_FILTERS, state: "unobserved" }))}">See the findings not re-checked</a></p>`;

  const observations = board.coverage.receipts.filter((row) => isReadObservationStatus(row.status));
  const org = board.coverage.organization;
  return [
    ...(org === undefined
      ? []
      : [
          `<p>AWS Organizations: ${escHtml(ORG_ROLE_WORDS[org.role])}${org.directory === "limited" ? " The account list was incomplete." : ""}</p>`,
        ]),
    gapList,
    observations.length === 0
      ? ""
      : part(
          "Optional reads",
          `<ul>${observations.map((row) => `<li>${readStatePill(row.status)} ${escHtml(row.detail ?? "")}${row.reason === undefined ? "" : ` (${escHtml(row.reason)})`}</li>`).join("")}</ul>`,
        ),
    part("Reads that did not complete", receipts),
    unserved.length === 0
      ? ""
      : part(
          readFailures.services("incomplete"),
          `<ul>${unserved.map((u) => `<li>${escHtml(unreadSentence([u]))}.</li>`).join("")}</ul>`,
        ),
    plannedRows === "" ? "" : part(RUN_GAP_WORDS.left_out, plannedRows),
    part(
      "Not checked by this release",
      declared(board.declared_lines, "Not measured by this build", "This release leaves nothing unchecked by design."),
    ),
    ...(withManagement ? [part("Selected management reads", readManagementPart(board, management))] : []),
    ...(regionalCoverage == null ? [] : [part("Regional event forwarding", regionalCoveragePart(regionalCoverage))]),
    part("Findings not re-checked", causes),
  ]
    .filter((p) => p !== "")
    .join("\n");
}

/** Whether the last run left anything this fold would list: a read that did not complete, a blocked account, a finding not re-checked. */
export function coverageHasGaps(board: DashboardInput | null, accountReads?: AccountReads | null): boolean {
  if (board === null) return false;
  return (
    scanReceipts(board).some((r) => plannedSkip(r)) ||
    incompleteReads(board).length > 0 ||
    accountDenials(accountReads?.rows, board.coverage.receipts).size > 0 ||
    unreadServices(board).length > 0 ||
    board.findings.some(isNotRechecked)
  );
}
