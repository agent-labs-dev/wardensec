import type { TickReason } from "../../model/quick-look.js";
import { isReadObservationStatus } from "../../model/receipt.js";
import { failureCopy } from "./failure-copy.js";
import { readFailures } from "./read-failures.js";
// A run's state, why it was marked down, and each read it did not complete, in words a security buyer reads once. The
// run's own codes (PARTIAL, COLLECT_PARTIAL, a collector id, a reason) stay on the page only inside a fold, for the
// person who reports a gap to support.

import {
  type CollectorId,
  preCallSkip,
  RESULT_CAP,
  type ReceiptReason,
  type ReceiptStatus,
} from "../../model/receipt.js";
import type { RunFailure } from "../../model/run-request.js";
import type { DiedRun } from "../../obs/telemetry.js";
import { stepNote } from "../../obs/words.js";
import { cellStatus } from "../../rules/coverage/cells.js";
import { EKS_READER_WORDS, RUN_STATE_WORDS } from "./status.js";

export type ScanFailure = RunFailure | DiedRun | "no_result" | null;

const SCAN_STOP_CAUSE = {
  oom_killed: "The scanner ran out of memory.",
  deadline_exceeded: "The scan ran out of time.",
  evicted: "The scanner was evicted.",
  node_lost: "The scanner's node was lost.",
  error_exit: "The scanner exited with an error.",
  unknown: "The scan left no result and the cause is unknown.",
} satisfies Record<DiedRun["cause"], string>;

export function runFailureWords(failure: ScanFailure): string {
  if (failure === "no_result") return SCAN_STOP_CAUSE.unknown;
  if (failure === null)
    return "The scanner reported a failure, but its cause could not be read. The failure record is incomplete. Review the run log.";
  if ("cause" in failure) return SCAN_STOP_CAUSE[failure.cause];
  const step = stepNote(`STEP_${failure.step.toUpperCase()}_BREACHED`)?.name ?? failure.step.replace(/_/g, " ");
  switch (failure.reason) {
    case "invalid_rules_input":
      return "The scanner could not validate the data it prepared for its rules.";
    case "time_limit":
      return `The ${step} step ran out of time.`;
    case "error":
      return `The scanner stopped at the ${step} step.`;
  }
}

export const FULL_SCAN_FAILED = `Full scan ${RUN_STATE_WORDS.FAILED}`;
export const FULL_SCAN_STOPPED = `Full scan ${RUN_STATE_WORDS.STOPPED}`;
export const LAST_FULL_SCAN_OF = "Showing the full scan from";
export const RUN_FAILURE_NEXT = "Check the scanner logs for this run before retrying.";

/** What the run a scan compared against was worth as a starting point (model/manifest.ts BaselineStatus). */
export const BASELINE_WORD: Readonly<Record<string, string>> = Object.freeze({
  OK: "a sound starting point",
  SUSPECT: "a starting point Warden doubts",
  UNVERIFIED: "a starting point Warden could not verify",
});

/** Why a run was marked down, by the run's own note. A note this table does not know is said by its step, generically. */
const DEGRADED_WORD: Readonly<Record<string, string>> = Object.freeze({
  COLLECT_PARTIAL: "some of its reads did not complete",
  K8S_PARTIAL: "part of a cluster read did not complete",
  FAILED_POST: "its alerts could not be delivered",
  SINK_PIN_MISMATCH: "an alert destination did not match the one you signed, so nothing was sent to it",
  REDACTION_FAILURE: "a step that removes secrets from text failed, so that text was held back",
  NORMALISE_REJECTED: "some records came in a shape this release does not read, so they were set aside",
  LLM_UNAVAILABLE: "the AI checks could not reach a model, so code alone decided",
  LLM_TRIPPED: "the AI checks were stopped by their own safety switch, so code alone decided",
  LLM_TRIP_UNKNOWN: "the AI checks were stopped by their own safety switch, so code alone decided",
  LLM_CANARY_HIT: "a model followed a planted test instruction, so code alone decided",
  LLM_ENDPOINT_DRIFT: "the AI checks' model endpoint changed, so code alone decided",
  LLM_KEY_EXHAUSTED: "the AI checks ran out of their model allowance, so code alone decided",
  LLM_KEY_INVALID: "the AI checks' model access was refused, so code alone decided",
  LLM_DISABLED: "the AI checks are off, so code alone decided",
  LLM_TIER_UNROUTABLE: "the AI checks had no model to route to, so code alone decided",
  MODEL_FENCE_BREACH: "a model step went outside its limits and was stopped",
  LEARN_FAILED: "what is normal for your accounts could not be updated this run",
  EXCLUDED_WRITE_FAILED: "a record of what was set aside could not be written",
  CHECKPOINT_WRITE_FAILED: "a checkpoint could not be written",
  STATE_WRITE_FAILED: "a record could not be written",
  LEDGER_WRITE_FAILED: "the ledger could not be written",
});

/** Each degraded note as a plain clause; a step that ran out of time is said as one. */
export function degradedWords(note: string): string {
  const known = DEGRADED_WORD[note];
  if (known !== undefined) return known;
  const step = stepNote(note);
  if (step !== null)
    return step.late
      ? `the ${step.name} step ran past its time budget; its results are complete`
      : `the ${step.name} step ran out of its time and stopped early`;
  return "a step did not finish its work";
}

/** What each collector reads, as a person names it. */
export const COLLECTOR_WORD: Readonly<Record<CollectorId, string>> = Object.freeze({
  iam: "IAM users, roles and policies",
  orgs: "Organizations",
  "cloudtrail-posture": "CloudTrail trail settings",
  "cloudtrail-events": "CloudTrail event history",
  kms: "KMS keys",
  s3: "S3 buckets",
  ec2: "EC2 instances and networks",
  rds: "RDS databases",
  eks: "EKS clusters",
  guardduty: "GuardDuty",
  k8s: "Kubernetes, from inside the cluster",
  selfcheck: "Warden's own install",
  elb: "Load balancers",
  apigateway: "API Gateway",
  lambda: "Lambda functions",
  ecr: "ECR image repositories",
  secretsmanager: "Secrets Manager",
  ssm: "Systems Manager",
  sns: "SNS topics",
  sqs: "SQS queues",
  cognito: "Cognito identity pools",
  accessanalyzer: "IAM Access Analyzer",
  config: "AWS Config",
  "cicd-identity": "CodeBuild projects and source credentials",
  cloudhsm: "CloudHSM clusters",
  "identity-center": "IAM Identity Center",
  "ssm-parameters": "Systems Manager parameters",
  "account-contacts": "Account security contact",
  securityhub: "Security Hub",
  wafv2: "WAF",
  route53: "Route 53",
  cloudfront: "CloudFront",
  events: "EventBridge rules",
  logs: "CloudWatch log groups",
  "eks-audit": "EKS audit log",
  flowlogs: "VPC flow logs",
  "trail-stream": "The organization trail's stream",
  backup: "AWS Backup",
  inspector2: "Amazon Inspector",
  beanstalk: "Elastic Beanstalk",
  dataservices: "Data services",
  "ai-surface": "AI services",
});

/** Why a read did not complete, as a clause. */
export const REASON_WORD: Readonly<Record<ReceiptReason, string>> = Object.freeze({
  Throttled: "AWS slowed the read down and it did not finish",
  AccessDenied: "Warden's role was not allowed to read it",
  ResourcePolicy: "the resource's own policy refused the read",
  Timeout: "the read timed out",
  BudgetExhausted: "the read ran out of its time in this run",
  PaginationIncomplete: "the listing stopped part-way",
  ReadFailed: "the read failed",
  EksEndpointUnreachable: EKS_READER_WORDS.unreachable,
  ByteBudget: "it was too large to read in one run",
  HighVolumeSkipped: "it was read only within its volume budget",
  WriteStreamQuiet: "its stream of changes was quiet",
  DeliveryLag: "its delivery is behind",
  FieldPolicy: "held back by the field policy",
  SchemaRejected: "it came in a shape this release does not read",
  NotResident: "outside the cluster read",
  ByPolicy: "left out by your signed scope",
  NoOrganization: "the account is in no organization",
  ByProfile: "outside this kind of run",
  NoInClusterReader: "no Warden reader runs inside the cluster",
  CollectorSilent: "the reader inside the cluster sent nothing",
  CollectorStale: "the reader inside the cluster is behind",
  SignatureUnverified: "what the cluster's reader sent did not verify",
  LedgerBroken: "what the cluster's reader sent did not chain to what came before",
  BeaconUnknown: "the cluster's reader sent a freshness token Warden never issued",
  ClusterIdentityChanged: "the cluster's identity changed under the same name",
  CollectorSkew: "the cluster's reader runs a version this release does not accept",
  PolicySkew: "the cluster's reader used a different field policy",
  ClustersNotEnumerated: "its region is not watched, so its clusters were not listed",
  AuditLogAbsent: "the cluster sends no audit log",
  StreamSilent: "its audit stream sent nothing in the last hour",
  ControlFailed: "a check on it failed",
  FootprintUnverified: "Warden could not confirm its own previous run in the trail",
  MassGone: "too much went missing at once to trust the read",
  NotForwarded: "the live events do not carry it",
});

/**
 * One read the run did not complete, in words: what, in which account (by its alias when it has one) and region, and
 * why. A cluster's name is the estate's own text, so it is kept apart for the page to draw as a quoted name. `codes` is
 * the receipt as the run wrote it, for the fold, without the cluster's name.
 */
export interface ReadGap {
  readonly what: string;
  readonly where: string;
  readonly cluster: string | null;
  readonly why: string;
  readonly reason?: string | undefined;
  readonly collector?: string | undefined;
  readonly region?: string | undefined;
  readonly detail?: string | undefined;
  readonly regionExcluded?: boolean | undefined;
  readonly inspectorCovered?: boolean | undefined;
  readonly codes: string;
}

export interface GapAction {
  readonly text: string;
  readonly linkText?: string;
  readonly href?: string;
}

export interface GapActionScope {
  readonly collector?: string | undefined;
  readonly cluster?: string | null | undefined;
  readonly region?: string | undefined;
  readonly detail?: string | undefined;
  readonly regionExcluded?: boolean | undefined;
  readonly inspectorCovered?: boolean | undefined;
  readonly where?: string | undefined;
  readonly codes?: string | undefined;
}

/** One concrete next step (or "Nothing to do" with a reason) for a coverage gap on a run page. */
export function gapActionFor(reason: string | undefined, scope?: GapActionScope): GapAction {
  switch (reason) {
    case "ByPolicy": {
      if (
        scope?.cluster != null ||
        scope?.collector?.startsWith("k8s") === true ||
        scope?.collector?.startsWith("eks") === true
      ) {
        return {
          text: "To include it, update your cluster scope in",
          linkText: "Settings › Watching › Clusters",
          href: "/settings#w-clusters",
        };
      }
      if (scope?.collector === "lambda") {
        if (scope.region === undefined || scope.region === "" || scope.region === "global") {
          return {
            text: "To include this account, update your account scope in",
            linkText: "Settings › Watching › Accounts",
            href: "/settings#w-accounts",
          };
        }
        if (scope.regionExcluded === true) {
          return {
            text: "To include this Region, update",
            linkText: "Settings › Watching › Regions",
            href: "/settings#w-regions",
          };
        }
        if (scope.inspectorCovered === true || scope.detail === "inspector_coverage") {
          return { text: "Nothing to do: AWS Inspector covers these functions." };
        }
        return {
          text: "Left out by policy: if this Region is watched, AWS Inspector covers Lambda here; otherwise include it in",
          linkText: "Settings › Watching › Regions",
          href: "/settings#w-regions",
        };
      }
      if (scope?.region !== undefined && scope.region !== "" && scope.region !== "global") {
        return {
          text: "To include this Region, update",
          linkText: "Settings › Watching › Regions",
          href: "/settings#w-regions",
        };
      }
      return {
        text: "To include this account, update your account scope in",
        linkText: "Settings › Watching › Accounts",
        href: "/settings#w-accounts",
      };
    }
    case "NoOrganization":
      return { text: "Nothing to do: this account is not in an AWS Organization." };
    case "ByProfile":
      return { text: "Nothing to do: this kind of run leaves this read to full scans." };
    case "WriteStreamQuiet":
      return { text: "Nothing to do: the stream had no changes in this window." };
    case "AccessDenied":
    case "ResourcePolicy":
      return {
        text: "Check the read role and account permissions in",
        linkText: "Settings › Watching › Accounts",
        href: "/settings#w-accounts",
      };
    case "BudgetExhausted":
    case "Timeout":
    case "ByteBudget":
    case "HighVolumeSkipped":
    case "PaginationIncomplete":
      return {
        text: "Review the read budgets in",
        linkText: "Settings › Watching › Budgets",
        href: "/settings#w-budgets",
      };
    case "NotResident":
    case "NoInClusterReader":
    case "CollectorSilent":
    case "CollectorStale":
      return {
        text: "Check the in-cluster reader placement on",
        linkText: "Install › Placement",
        href: "/install#placement",
      };
    case "AuditLogAbsent":
    case "StreamSilent":
      return {
        text: "Follow the cluster audit guide in",
        linkText: "Runbook R-cluster-audit",
        href: "/runbooks/R-cluster-audit",
      };
    case "NotForwarded":
      return {
        text: "Check regional event forwarding on",
        linkText: "Install › Health",
        href: "/install#health",
      };
    case "ClustersNotEnumerated":
      return {
        text: "To watch this Region, update",
        linkText: "Settings › Watching › Regions",
        href: "/settings#w-regions",
      };
    default:
      return {
        text: "Re-read on the next scheduled scan or request one on",
        linkText: "Runs › Run a scan now",
        href: "/runs#run-now",
      };
  }
}

export function stepBudgetAction(note: string): GapAction | null {
  const step = stepNote(note);
  if (step === null) return null;
  if (step.late) {
    return {
      text: "Nothing to do for this run: results are complete. If it repeats, check",
      linkText: "Settings › Watching › Budgets",
      href: "/settings#w-budgets",
    };
  }
  return {
    text: "Review the scan schedule interval in",
    linkText: "Settings › Watching › Schedule",
    href: "/settings#w-schedule",
  };
}

export interface GapReceipt {
  readonly collector: string;
  readonly account: string;
  readonly region?: string | undefined;
  readonly cluster?: string | undefined;
  readonly status: string;
  readonly reason?: string | undefined;
  readonly detail?: string | undefined;
  readonly errors?: readonly { readonly code: string }[] | undefined;
}

const capital = (s: string): string => s.charAt(0).toUpperCase() + s.slice(1);

// Nothing went unread: Warden's own previous run not confirmed in the trail, and a quiet write stream (a self-check).
const NOT_A_READ: ReadonlySet<string> = new Set(["FootprintUnverified", "WriteStreamQuiet"]);

// The cell status of a receipt as the board carries it: the board keeps no counted errors, so a denial reads from its
// reason.
const cellOf = (r: Pick<GapReceipt, "status" | "reason">) =>
  cellStatus({ status: r.status as ReceiptStatus, reason: r.reason as ReceiptReason | undefined, errors: [] });

/**
 * A scope the plan left out before any call (this kind of run, the install's config, or its shape): an EXCLUDED cell,
 * never a gap.
 */
export function plannedSkip(r: Pick<GapReceipt, "status" | "reason">): boolean {
  return (
    preCallSkip({ status: r.status as ReceiptStatus, reason: r.reason as ReceiptReason | undefined }) ||
    cellOf(r) === "EXCLUDED"
  );
}

/**
 * A gap a person must know, by the coverage cells' own rule (rules/coverage/cells.ts cellStatus): any cell neither OK
 * nor EXCLUDED, a capped or a denied read included, unless nothing went unread. The one test the read model, Now's
 * "cannot see" list, Install's verdict line and the run page share.
 */
export function gapReceipt(r: Pick<GapReceipt, "status" | "reason">): boolean {
  if (isReadObservationStatus(r.status) || plannedSkip(r) || (r.reason !== undefined && NOT_A_READ.has(r.reason)))
    return false;
  const c = cellOf(r);
  return c !== "OK" && c !== "EXCLUDED";
}

/** The reads that did not complete: each gap a person must know. */
export function failedReads<R extends Pick<GapReceipt, "status" | "reason">>(receipts: readonly R[]): R[] {
  return receipts.filter(gapReceipt);
}

/**
 * Each read that did not complete, one per receipt, in the order the run wrote them; a scope the plan left out is not
 * one. A collector or reason this table
 * does not know is named generically, and its code stays in the fold. A gap reader that already words its gaps (what,
 * where and why, one per gap) can stand in for this one: the page draws any ReadGap the same way.
 * `name` gives an account's name, undefined for its number, or null for an install that watches that account alone:
 * the region then says where, or "this account" where there is none.
 */
export function receiptGaps(
  receipts: readonly GapReceipt[],
  name: (account: string) => string | null | undefined = () => undefined,
): ReadGap[] {
  return describeReceipts(failedReads(receipts), name);
}

export function describeReceipts(
  receipts: readonly GapReceipt[],
  name: (account: string) => string | null | undefined,
  allReceipts?: readonly GapReceipt[],
): ReadGap[] {
  const peerSource = allReceipts ?? receipts;
  return receipts.map((r) => {
    const named = name(r.account);
    const region = r.region === undefined || r.region === "global" ? null : r.region;
    const account = named === null ? null : (named ?? r.account);
    const admission =
      r.errors?.flatMap((error) => {
        switch (error.code) {
          case "SharedAdmissionBudgetExceeded":
            return ["evaluation budget exceeded"];
          case "SharedAdmissionCompileError":
            return ["expression compilation failed"];
          case "SharedAdmissionEvaluationError":
            return ["expression evaluation failed"];
          default:
            return [];
        }
      }) ?? [];
    let regionExcluded: boolean | undefined;
    let inspectorCovered: boolean | undefined;
    if (r.collector === "lambda" && r.reason === "ByPolicy" && region !== null) {
      const peers = peerSource.filter(
        (p) => p.account === r.account && p.region === region && p.collector !== "lambda",
      );
      if (
        peers.some(
          (p) =>
            p.status === "SKIPPED" &&
            (p.reason === "ClustersNotEnumerated" || (p.reason === "ByPolicy" && p.collector !== "inspector2")),
        )
      ) {
        regionExcluded = true;
      } else if (peers.some((p) => p.status === "OK" || p.status === "PARTIAL")) {
        inspectorCovered = true;
      }
    }
    return {
      what: COLLECTOR_WORD[r.collector as CollectorId] ?? "One of Warden's reads",
      where:
        account === null ? (region ?? RUN_GAP_WORDS.this_account) : region === null ? account : `${account}, ${region}`,
      cluster: r.cluster ?? null,
      why: admission.length
        ? `the API server recorded an admitted shared-policy error since startup: ${admission.join(", ")}`
        : receiptGapReason(r),
      reason: r.reason,
      collector: r.collector,
      region: r.region,
      ...(r.detail === undefined ? {} : { detail: r.detail }),
      ...(regionExcluded === true ? { regionExcluded: true } : {}),
      ...(inspectorCovered === true ? { inspectorCovered: true } : {}),
      codes: [r.collector, r.status, r.reason, r.detail, [r.account, r.region, r.cluster].filter(Boolean).join("/")]
        .filter((p): p is string => p !== undefined && p !== "")
        .join(" "),
    };
  });
}

/** The proxy records this refusal without starting an AWS read. */
export function proxyBusy(r: GapReceipt): boolean {
  return r.errors?.some((error) => error.code === "EGRESS_BUSY") === true || /\bEGRESS_BUSY\b/.test(r.detail ?? "");
}

export function receiptGapReason(r: GapReceipt): string {
  if (proxyBusy(r)) return "Warden's network proxy was too busy. The next full scan retries the read";
  if (
    /\bEGRESS_RESOLVE_FAILED\b/.test(r.detail ?? "") ||
    r.errors?.some((error) => error.code === "EGRESS_RESOLVE_FAILED") === true
  )
    return "the service address could not be found. The next full scan tries again";
  if (r.reason === undefined) return r.status === "SKIPPED" ? "the scan omitted it" : "it was read only in part";
  if (r.reason === "HighVolumeSkipped")
    return (resultCapped(r) ? RESULT_CAP_WHY[r.collector] : CAPPED_WHY[r.collector]) ?? REASON_WORD.HighVolumeSkipped;
  return Object.hasOwn(REASON_WORD, r.reason) ? REASON_WORD[r.reason as ReceiptReason] : "it did not complete";
}

/** A capped read cut at a query's fixed result limit, not narrowed by a budget a setting holds. */
export function resultCapped(r: Pick<GapReceipt, "detail" | "errors">): boolean {
  return (
    r.errors?.some((e) => e.code === RESULT_CAP) === true || (r.detail?.split(/[ ,]/).includes(RESULT_CAP) ?? false)
  );
}

const RESULT_CAP_WHY: Readonly<Partial<Record<string, string>>> = {
  "eks-audit":
    "its results were cut at the query's fixed limit of 10,000 groups of requests, which no setting changes; impersonation and requests by anyone but the cluster's own machinery were kept first",
};

// A stream read only up to its volume budget, by its own source: which budget, and where a person changes it.
const CAPPED_WHY: Readonly<Partial<Record<string, string>>> = {
  "eks-audit": "it was read only within the audit-log volume budget set in Settings › Watching › Clusters",
  flowlogs: "it was read only within the flow-log volume budget set in the install's configuration",
};

export const RUN_GAP_WORDS = Object.freeze({
  grouped: (what: string, why: string, count: number) => `${what} · ${count} reads · ${why}`,
  grouped_why: (why: string, count: number) => `${capital(why)} · ${count} reads`,
  ran_on: (image: string | null, rules: string, release: string | null): string =>
    `${release === null ? "It ran" : `Release ${release} ran`}${image === null ? "" : ` on scanner image ${image}`} with rules ${rules}.`,
  run_release_unread: readFailures.release("incomplete"),
  ran_on_link: "The release this console runs is on Install › Version.",
  /** Where a read was, on an install that watches one account and the read names no region. */
  this_account: "this account",
  /** One gap's line around its where (and its quoted cluster, drawn by the page): "S3 buckets in prod-acct: ...". */
  gap: (what: string, where: string, why: string) => [`${what} in ${where}`, `: ${why}.`] as const,
  /** The run page's lead when the run was marked down. */
  marked_down: (clauses: readonly string[]) => `${capital(clauses.join("; "))}.`,
  partly_read: (bad: string, total: string) => `Partly read: ${bad} of ${total} reads did not complete.`,
  left_out: "Left out by design",
  codes_summary: "The run's own codes, for support",
  /** The Runs list's coverage line for the newest full scan, said in words; the run's page names each gap. */
  /** `subject` is "newest" for page 1, "page" for the newest on a later page, "row" for a row's own line. */
  list_line: (
    subject: "newest" | "page" | "row",
    accounts: string,
    regions: string,
    clusters: string | null,
    kinds: string,
    bad: number,
  ) =>
    `${subject === "newest" ? "The newest full scan" : subject === "page" ? "The newest full scan on this page" : "It"} read ${accounts} and ${regions} in full.${
      clusters === null ? "" : ` ${clusters}.`
    } ${
      bad === 0
        ? "Every kind of read completed."
        : `${kinds} kinds of read completed everywhere; the ${subject === "row" ? "run's" : "scan's"} page names each gap.`
    }`,
  /** The clusters part of that line: watched from AWS and, where the line says it, the ones Warden runs inside. */
  clusters_from_aws: (watched: string, inside: string | null) =>
    `${watched} watched from AWS${inside === null ? "" : `; Warden runs inside ${inside}`}`,
  clusters_read: (read: string) => `${read} read`,
  clusters_by_scan: (scan: string) => `It did not read the clusters' placement: the full scan of ${scan} did`,
  clusters_unread_check: "It did not read the clusters' placement; a full scan reads it.",
  /** The run page's clusters beside the scan's read. */
  clusters_line: (clusters: string) => `Clusters: ${clusters}.`,
  /** The run page's name for the run it compared against ends its sentence; the id stands after it, muted. */
  run_id: "That earlier run's id",
});

export const QUICK_LOOK = "Quick look";
export const QUICK_LOOK_WORDS = {
  heading: "Recent quick looks",
  about:
    "Each five-minute quick look checks live events, targeted refreshes and vulnerability matches. Receipts record outcome, rules checked, incomplete-read reasons and start delay; per-look input counts are not recorded.",
  unread: failureCopy`Quick-look records are unconfirmed. Check access to the quick-look records in the state bucket.`,
  empty: "No recent quick look is recorded.",
  no_rules: "None recorded",
  late: (seconds: string) => `Started ${seconds} s late.`,
  reason: {
    scope_unread: readFailures.runScope("incomplete"),
    lane_unread: failureCopy`Live events could not be read. The reader request failed. Check the event lane in Health.`,
    lane_incomplete: "The live-event read did not complete.",
    custom_hits_incomplete: "The checks for your rules did not complete.",
    event_identity_ambiguous: "Some events could not be assigned to an account.",
    refresh_incomplete: "The refresh did not complete.",
    rules_errored: "Some rules returned an error.",
    rules_failed: failureCopy`The rule checks failed.`,
    findings_rejected: "Some findings failed validation.",
    stall_unread: failureCopy`The live-event reader's progress could not be checked.`,
    recon_unread: failureCopy`The recent event history could not be checked.`,
    records_unwritten: "Some refreshed records could not be saved.",
    tick_unavailable: failureCopy`The scanner could not finish this quick look.`,
    vulns_unread: failureCopy`The software inventory or advisory list could not be read. The vulnerability read is incomplete. Review the inventory and advisory status in Install.`,
    vulns_unrecorded: "New vulnerability matches could not be saved.",
  } satisfies Record<TickReason, string>,
};

/** Home's coverage line: each gap with its source, its Region, the dated scan or record it comes from, and the fix. */
export const HOME_GAP_WORDS = {
  events: (unread: number, places: number, regions: string) =>
    `Event history did not complete in ${unread} of ${places} account and Region reads (${regions}) in the`,
  full_scan: (when: string) => `full scan of ${when}`,
  events_next: "See each read and what to do",
  lane_unread: failureCopy`Reader delay`,
  lane_lag: (seconds: number, when: string, overdue: boolean) =>
    `Catching up. ${overdue ? "Waiting for the next reader report. " : ""}Oldest message waited ${seconds} s${seconds >= 120 ? ` (${Math.floor(seconds / 60)} minutes)` : ""} in the cycle ending ${when}`,
  guard_duty: (when: string) => `The full scan of ${when} observed open high or critical GuardDuty findings`,
  route_failed: (regions: string, when: string) =>
    failureCopy`Live events from ${regions} are not forwarded since ${when}: setting up forwarding there failed. Open that Region's Warden stack in CloudFormation and inspect its events.`,
  route_absent: (regions: string, command: string) =>
    `No live-event forwarding stack is deployed in ${regions}. Run \`${command}\` to deploy missing Regions.`,
  route_region_unread: (regions: string) =>
    failureCopy`Live-event forwarding is unconfirmed in ${regions}. Check forwarding in Health.`,
  get route_unread() {
    return readFailures.regionAudit();
  },
  change_check: (when: string, started?: string) =>
    started === undefined ? `Change check ended ${when}.` : `Change check started ${started}, ended ${when}.`,
  change_reads: (made: number, tried: number) =>
    made === tried
      ? `${made} of ${tried} ${tried === 1 ? "read" : "reads"} completed.`
      : readFailures.changeReads("incomplete", tried - made, tried),
  more: (n: number) => `and ${n} more`,
};
