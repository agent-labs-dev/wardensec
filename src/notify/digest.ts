// The hourly case digest and canonical scan report counts.

import { type ReadResult, readFailureSentence } from "../console/model/read-model.js";
import { canonicalOpenFindings, type HourlyRead, OPEN_FINDING_STATES } from "../console/model/scan-counts.js";
import { dateTimeWords, isoSecondWords } from "../console/words/when.js";
import { MODEL_FOUND_CASE_WORDS } from "../model/case-index.js";
import type { Sha256Hex } from "../model/primitives.js";
import { SCAN_KIND_WORDS } from "../obs/words.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import type { CaseRecord } from "../run/steps/common.js";
import { type MailDraft, wrapWords } from "../witness/courier/mail.js";
import { type MailAlarm, type RunCounts, type RunMailReason, runMailDraft } from "../witness/courier/run.js";
import { DIGEST_WORDS } from "./words.js";

const NUMBER_MAX = 999_999_999;
const SUBJECT_MAX = 99;
const HOUR_MS = 3_600_000;
const num = (v: number): string => String(Math.min(Math.max(0, Math.trunc(v)), NUMBER_MAX));
const plural = (n: number, one: string, many: string): string => `${num(n)} ${n === 1 ? one : many}`;

export interface CaseDigestInput {
  /** New suspected cases (opened in the hour) whose blast radius reaches a jewel. */
  readonly suspected_with_reach: number;
  /** Every new suspected case, for scale. */
  readonly suspected: number;
  /** High or critical findings raised in the hour that no case holds. */
  readonly findings_outside: { readonly critical: number; readonly high: number };
  /** null: not read. */
  readonly plans_waiting: number | null;
  readonly keeper_tasks: number | null;
  readonly holds_expiring_12h: number | null;
}

/** Due on the first run of each UTC hour: the previous run finished in an earlier hour, or there was none. */
export function caseDigestDue(now: string, previousFinished: string | null): boolean {
  if (previousFinished === null) return true;
  return Math.floor(Date.parse(now) / HOUR_MS) > Math.floor(Date.parse(previousFinished) / HOUR_MS);
}

const RAISED: ReadonlySet<string> = new Set(["NEW", "BASELINE", "REOPENED"]);

interface DigestFinding {
  readonly finding_id: string;
  readonly severity: { readonly assigned: string };
  readonly state: string;
  readonly first_seen: string;
}

/** The digest's counts from this run's cases and findings, over the hour since `since`. */
export function caseDigestFacts(i: {
  readonly since: string;
  readonly cases: readonly CaseRecord[];
  readonly findings: readonly DigestFinding[];
  readonly plans_waiting: number | null;
  readonly keeper_tasks: number | null;
  readonly holds_expiring_12h: number | null;
}): CaseDigestInput {
  const from = Date.parse(i.since);
  const fresh = i.cases.filter((r) => r.case.status === "suspected" && Date.parse(r.case.opened_at) >= from);
  const reach = (r: CaseRecord): boolean => {
    const radius = r.case.blast_radius as { readonly jewels?: readonly unknown[] } | null;
    return radius !== null && Array.isArray(radius.jewels) && radius.jewels.length > 0;
  };
  const inCase = new Set<string>(i.cases.flatMap((r) => r.case.findings as readonly string[]));
  const outside = i.findings.filter(
    (f) =>
      !inCase.has(f.finding_id) &&
      OPEN_FINDING_STATES.has(f.state as never) &&
      (RAISED.has(f.state) || Date.parse(f.first_seen) >= from),
  );
  return {
    suspected_with_reach: fresh.filter(reach).length,
    suspected: fresh.length,
    findings_outside: {
      critical: outside.filter((f) => f.severity.assigned === "critical").length,
      high: outside.filter((f) => f.severity.assigned === "high").length,
    },
    plans_waiting: i.plans_waiting,
    keeper_tasks: i.keeper_tasks,
    holds_expiring_12h: i.holds_expiring_12h,
  };
}

export interface NewSuspectedCases {
  readonly count: number;
  readonly profile: "full" | "log";
  readonly finished: string;
}

/** The hourly digest, or the same Notice route's result from a run that opened a suspected case. */
export function caseDigestDraft(d: CaseDigestInput | null, run?: NewSuspectedCases): MailDraft | null {
  const parts: string[] = [];
  const details: string[] = [];
  const findings = d === null ? 0 : d.findings_outside.critical + d.findings_outside.high;
  if (d !== null) {
    if (d.suspected > 0) {
      parts.push(plural(d.suspected, "new suspected case", "new suspected cases"));
      details.push(DIGEST_WORDS.reach(num(d.suspected_with_reach)));
    }
    if (findings > 0) {
      parts.push(plural(findings, "high or critical finding", "high or critical findings"));
      details.push(DIGEST_WORDS.outside(num(d.findings_outside.critical), num(d.findings_outside.high)));
    }
    if ((d.plans_waiting ?? 0) > 0) {
      parts.push(`${plural(d.plans_waiting ?? 0, "plan", "plans")} waiting`);
      details.push(DIGEST_WORDS.plans(num(d.plans_waiting ?? 0)));
    }
    if ((d.keeper_tasks ?? 0) > 0) {
      parts.push(plural(d.keeper_tasks ?? 0, "approver task", "approver tasks"));
      details.push(DIGEST_WORDS.tasks(num(d.keeper_tasks ?? 0)));
    }
    if ((d.holds_expiring_12h ?? 0) > 0) {
      parts.push(`${plural(d.holds_expiring_12h ?? 0, "hold ends", "holds end")} within 12 hours`);
      details.push(DIGEST_WORDS.holds(num(d.holds_expiring_12h ?? 0)));
    }
  }
  const opened = run !== undefined && run.count > 0;
  if (!opened && parts.length === 0) return null;
  const result = opened
    ? plural(run.count, "new suspected case", "new suspected cases")
    : `Last hour: ${parts.join(", ")}`;
  let subject = result;
  if (subject.length > SUBJECT_MAX) subject = `${subject.slice(0, SUBJECT_MAX - 3).trimEnd()}...`;
  const action =
    opened || (d?.suspected ?? 0) > 0
      ? findings === 0
        ? DIGEST_WORDS.suspected
        : DIGEST_WORDS.casesAndFindings
      : findings > 0
        ? DIGEST_WORDS.findings
        : DIGEST_WORDS.counts_only;
  const lines = [
    `${result}. ${action}`,
    ...(run === undefined
      ? []
      : [
          `${opened ? "Found by the" : "Counts through the"} ${run.profile === "log" ? SCAN_KIND_WORDS.change : SCAN_KIND_WORDS.full} that finished ${dateTimeWords(Date.parse(run.finished))}.`,
        ]),
    ...(opened && parts.length > 0 ? [`In the last hour: ${parts.join(", ")}.`] : []),
    ...details,
    ...(findings === 0 ? [] : [DIGEST_WORDS.findings_counts]),
    // A second try sends the same text again. Both kinds of scan can send a digest in one hour, so the ID names the scan.
    ...(run === undefined
      ? []
      : [DIGEST_WORDS.id(isoSecondWords(run.finished), SCAN_KIND_WORDS[run.profile === "log" ? "change" : "full"])]),
  ];
  return { counts_only: true, subject, lines: lines.flatMap((line) => wrapWords(line)) };
}

/** The advisory digest is delivered as its own notice, outside the baseline digest and page limits. */
export function advisoryCaseDigestDraft(caseId: Sha256Hex): MailDraft {
  return {
    subject: "Model-found case",
    lines: [...wrapWords(MODEL_FOUND_CASE_WORDS), `Case page: /c/m-${caseId.slice(0, 8)}`],
  };
}

export interface ScanReportOpenSummary {
  readonly open: number;
  readonly open_critical: number;
  readonly open_high: number;
  readonly counts: RunCounts;
  readonly hourlyFailed?: true;
  readonly hourlyFailure?: string;
}

type HourlyInput = HourlyRead | ReadResult<HourlyRead> | null;

function resolveHourlyInput(hourly: HourlyInput): {
  readonly value: HourlyRead | null;
  readonly failure?: string;
} {
  if (hourly === null) return { value: null };
  if ("kind" in hourly) {
    if (hourly.kind === "ok") return { value: hourly.value };
    if (hourly.kind === "failed") return { value: null, failure: readFailureSentence(hourly.source, hourly.cause) };
    return { value: null };
  }
  return { value: hourly };
}

/**
 * Canonical open-finding counts for scan and change-check mails: evaluated on the newest
 * complete-or-partial full scan overlaid with newer change-check deltas without double-counting,
 * so change-check mails never contradict the full scan's open critical count.
 */
export function scanReportCounts(
  fullBoard: DashboardInput | null,
  hourly: HourlyInput = null,
  runDelta?: Pick<RunCounts, "new" | "changed" | "resolved" | "reopened">,
): ScanReportOpenSummary {
  const resolved = resolveHourlyInput(hourly);
  const canonical = canonicalOpenFindings(fullBoard, resolved.value);
  const c = canonical.counts;
  const open_critical = c?.openBy.critical ?? 0;
  const open_high = c?.openBy.high ?? 0;
  const counts: RunCounts = {
    new: runDelta?.new ?? c?.found ?? 0,
    changed: runDelta?.changed ?? c?.changed ?? 0,
    resolved: runDelta?.resolved ?? c?.fixed ?? 0,
    reopened: runDelta?.reopened ?? c?.reopened ?? 0,
    open_critical,
    open_high,
  };
  return {
    open: c?.open ?? 0,
    open_critical,
    open_high,
    counts,
    ...(resolved.failure === undefined ? {} : { hourlyFailed: true as const, hourlyFailure: resolved.failure }),
  };
}

/** Build a run or change-check mail draft using the canonical combined open counts. */
export function scanReportDraft(input: {
  readonly profile: "full" | "log";
  readonly state: string;
  readonly finished: string;
  readonly fullBoard: DashboardInput | null;
  readonly hourly?: HourlyInput;
  readonly runDelta?: Pick<RunCounts, "new" | "changed" | "resolved" | "reopened">;
  readonly reasons: readonly RunMailReason[];
  readonly alarms?: readonly MailAlarm[];
  readonly license?: readonly string[];
  readonly pause?: readonly string[];
}): MailDraft {
  const { counts, hourlyFailure } = scanReportCounts(input.fullBoard, input.hourly ?? null, input.runDelta);
  return runMailDraft({
    profile: input.profile,
    state: input.state,
    finished: input.finished,
    counts,
    reasons: input.reasons,
    alarms: input.alarms ?? [],
    license: input.license ?? [],
    ...(input.pause === undefined ? {} : { pause: input.pause }),
    ...(hourlyFailure === undefined ? {} : { hourlyFailure }),
  });
}
