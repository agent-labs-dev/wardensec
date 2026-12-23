import type { Sev } from "../../model/index.js";
import type { SelfCode, SelfCodeSpec } from "./index.js";

// The core area: coverage, the run and its records, the baseline, the scanner's own deployment and its guards.
export const CORE_CODES = {
  COVERAGE_GAP: { band: ["info", "high"], degrades: true, title: "Coverage gap: collector receipt not OK" },
  COVERAGE_PROVISIONAL: {
    band: ["info", "info"],
    degrades: false,
    title: "Coverage provisional: region list below expected count (C7)",
  },
  CONTROL_FAILED: { band: ["medium", "high"], degrades: true, title: "Silent-zero control failed" },
  DELIVERY_LAG: { band: ["medium", "medium"], degrades: true, title: "CloudTrail delivery lag over 60 min (C9)" },
  WARMUP: { band: ["info", "info"], degrades: false, title: "Behavioral family still learning" },
  SELF_DRIFT: { band: ["critical", "critical"], degrades: true, title: "Self-check fingerprint drift" },
  LEDGER_MISMATCH: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Ledger heads disagree on the same run id",
  },
  LEDGER_PARTIAL_WRITE: { band: ["high", "high"], degrades: true, title: "Ledger head one run behind" },
  BASELINE_SUSPECT: { band: ["critical", "critical"], degrades: true, title: "Baseline digest cross-check failed" },
  BASELINE_UNVERIFIED: {
    band: ["info", "medium"],
    degrades: true,
    title: "Baseline image digest could not be verified",
  },
  // A manifest this install wrote and this image cannot parse.
  BASELINE_UNREADABLE: {
    band: ["high", "high"],
    degrades: true,
    title: "A manifest this install wrote could not be read",
  },
  EXPECTED_PERMISSION_MISSING: { band: ["high", "high"], degrades: true, title: "Expected read permission denied" },
  // A declared gap costs no finding while it holds steady, which is why a change in it is worth the channel: an unread
  // scope that grows by one is the cheapest place in the estate to hide.
  COVERAGE_SCOPE_GREW: { band: ["medium", "high"], degrades: true, title: "Declared unread scope grew" },
  // a place Warden knows exists and does not read (an organisation account outside the scope, an
  // enabled region the scan skips, an excluded cluster) that was not unwatched in the previous run.
  SCOPE_GAP_NEW: {
    band: ["high", "high"],
    degrades: true,
    title: "A known place is newly outside the watch",
    runbook: "R-obs-sight",
    channel: "page",
  },
  CONFIG_INVALID: { band: ["high", "high"], degrades: true, title: "Policy entry malformed and ignored" },
  POLICY_DEMOTES_CRITICAL: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Policy change demotes or exempts a current CRITICAL",
  },
  VPCE_POLICY_UNPINNED: { band: ["high", "high"], degrades: true, title: "VPC endpoint policy lacks the org pin" },
  // An interface Warden does not own sits in a subnet the S3 gateway endpoint the install created routes, so the
  // install now decides what that workload's S3 calls can reach. Only a created endpoint's routes are judged: a reused
  // endpoint's routes are the customer's, and only its policy is Warden's (VPCE_POLICY_UNPINNED).
  VPCE_PATH_FOREIGN_INTERFACE: {
    band: ["high", "high"],
    degrades: true,
    title: "Another workload's interface is behind Warden's S3 endpoint",
    runbook: "R-01",
    channel: "page",
  },
  ADMISSION_MANAGERS_UNSET: {
    band: ["critical", "critical"],
    degrades: true,
    title: "admission.managers is empty",
    ledger_only: true,
  },
  IDENTITY_MODE_IRSA: { band: ["high", "high"], degrades: true, title: "Hub identity is IRSA, not Pod Identity" },
  IMAGE_UNVERIFIED: { band: ["high", "high"], degrades: true, title: "Running image not admission-verified" },
  DEADMAN_UNSUBSCRIBED: {
    band: ["high", "high"],
    degrades: true,
    title: "Dead-man alarm has no confirmed subscription",
  },
  DEADMAN_PERIOD_MISMATCH: {
    band: ["high", "high"],
    degrades: true,
    title: "Dead-man period disagrees with the schedule",
  },
  DEADMAN_FILTER_MISMATCH: { band: ["high", "high"], degrades: true, title: "Dead-man metric filter drifted" },
  // The scan CronJob's schedule is a tick, not a cadence: the pod decides whether a run is due (src/run/gate.ts).
  TICK_SCHEDULE_UNEXPECTED: {
    band: ["medium", "medium"],
    degrades: true,
    title: "Scan CronJob is not on a scheduled scan schedule",
  },
  ORG_DELEGATION_MISSING: { band: ["high", "high"], degrades: true, title: "Organizations delegation missing" },
  SINK_PIN_MISMATCH: {
    band: ["high", "high"],
    degrades: true,
    title: "Sink pins a Slack identity other than the configured ids",
  },
  // The scanner's only way out is the list the proxy serves; a list other than the rendered one is a loss of integrity.
  PROXY_ALLOWLIST_DRIFT: {
    band: ["critical", "critical"],
    degrades: true,
    title: "Egress proxy allowlist drifted",
    runbook: "R-01",
    channel: "pager",
  },
  SECRET_STORE_SHARED: { band: ["medium", "medium"], degrades: false, title: "Cluster-scoped secret store shared" },
  // Posture, not a finding: sharing nodes with workloads is the panel row "The scanner shares nodes with your
  // workloads".
  NODE_NOT_DEDICATED: { band: ["medium", "medium"], degrades: false, title: "Scanner not on a dedicated node group" },
  // A panel row whose live state is weaker than signed and that has no specific code: critical for the guard, the
  // Witness placement and the confirmation path, high otherwise (assuranceDriftCodes below).
  ASSURANCE_DRIFT: {
    band: ["high", "critical"],
    degrades: true,
    title: "How this environment is set up departed from what was signed",
    runbook: "R-01",
    channel: "pager",
  },
  ADMISSION_MANAGER_IS_HUMAN: {
    band: ["medium", "medium"],
    degrades: false,
    title: "Admission manager is a human identity",
  },
  CRD_GROUPS_UNREADABLE: { band: ["info", "high"], degrades: true, title: "Configured CRD group unreadable" },
  // 4.5: a signed per-run read budget cut what a collector read.
  SCAN_BUDGET_TRUNCATED: {
    band: ["medium", "medium"],
    degrades: true,
    title: "A signed read budget cut what this run read",
    runbook: "R-obs-sight",
    channel: "page",
  },
  RULE_ERROR: { band: ["high", "high"], degrades: true, title: "Rule failed or emitted a rejected finding" },
  // One finding for the whole file, so the title speaks of the set: a stale entry is housekeeping, and fifty of them
  // filed one each bury the board under a single fact about one file.
  SUPPRESSION_ORPHAN: { band: ["low", "low"], degrades: false, title: "Suppressions match no current finding" },
  // SECURITY.md property 11: the run chain recomputed over the runs the bucket lists does not link. The detector is
  // state/chain.ts verifyChain; the walk is state/verify.ts, bounded per run and whole under `warden verify`.
  RUN_CHAIN_BROKEN: { band: ["critical", "critical"], degrades: true, title: "Run chain failed verification" },
  // A run the gate started that the ledger never recorded: it left its start marker and stopped before its manifest, or
  // wrote its manifest and stopped (or failed its ledger write) before the ledger record (b-e).
  RUN_STOPPED: { band: ["high", "high"], degrades: true, title: "A run stopped before it finished" },
  // Customer and pack rules in WDC1: a rule skipped for its budget leaves what it watches UNOBSERVED; one over 200 new
  // findings in a run is counted in one grouped finding; a body the scanner refuses, or whose severity is not the
  // enabling entry's, does not run.
  CUSTOM_RULE_BUDGET: {
    band: ["medium", "medium"],
    degrades: true,
    title: "A written rule was skipped: over its budget",
    runbook: "R-custom-rules",
    channel: "page",
  },
  // a count rule's own window (src/lane/custom-window.ts) reached its ceiling; that rule alone is UNOBSERVED for the
  // rest of the cycle.
  CUSTOM_WINDOW_FULL: {
    band: ["medium", "medium"],
    degrades: true,
    title: "A written rule stopped counting: its window is full",
    runbook: "R-custom-rules",
    channel: "page",
  },
  CUSTOM_RULE_NOISY: {
    band: ["medium", "medium"],
    degrades: false,
    title: "A written rule posted more than 200 new findings",
    runbook: "R-custom-rules",
    channel: "page",
  },
  CUSTOM_RULE_INVALID: {
    band: ["high", "high"],
    degrades: true,
    title: "A written rule did not run: its signed body is refused",
    runbook: "R-custom-rules",
    channel: "page",
  },
  // Across releases: a rule the adopted release's field table refuses is UNOBSERVED with these words on every run until
  // updated; one whose captured fixtures now answer otherwise is said once.
  CUSTOM_RULE_STALE: {
    band: ["high", "high"],
    degrades: true,
    title: "This rule reads a field this release changed; open it to update",
    runbook: "R-custom-rules",
    channel: "page",
  },
  CUSTOM_RULE_CHANGED: {
    band: ["medium", "medium"],
    degrades: false,
    title: "A written rule's test records answer differently under this release",
    runbook: "R-custom-rules",
    channel: "page",
  },
} as const satisfies Record<string, SelfCodeSpec>;

// BASELINE_UNVERIFIED is one code with three causes, and the cause decides the sentence and the severity: the
// namespace's pods could not be read (a fault with a fix, medium), the previous run never learned its own digest (the
// template does not stamp it, info), or its Job pod was removed inside its retention window (info).
export const BASELINE_UNVERIFIED_REASONS = {
  UNREADABLE: { sev: "medium", title: "Baseline image unverified: own pods unreadable" },
  UNSTAMPED: { sev: "info", title: "Baseline image unverified: previous run left no digest" },
  POD_GONE: { sev: "info", title: "Baseline image unverified: previous Job pod removed" },
} as const satisfies Record<string, { sev: Sev; title: string }>;

export type BaselineUnverifiedReason = keyof typeof BASELINE_UNVERIFIED_REASONS;

// ADVISORIES_STALE is one code with three causes, and two of them are not an age (run/vuln-chain.ts): a run with no release
// whose signatures it could check holds no knowledge at all, which before the first signature is expected (no release is
// approved yet) and after it may be tampering; and a run in an install's first day before its first fetch has only what
// the release shipped with. Each files under a title that says its cause; the code's own title is the age past its
// mode's bound.
export const ADVISORIES_STALE_CAUSES = {
  first_signature: { title: "Advisories are matched after your first signature" },
  unchecked: { title: "Advisories not matched: this release's signatures could not be checked" },
  not_fetched: { title: "No advisory list accepted yet when the scan ran" },
} as const satisfies Record<string, { title: string }>;

// SELF_DRIFT is one code over several subjects.
export const SELF_DRIFT_SUBJECT_TITLES = {
  egress_direct_reachable: "Direct egress answered around the proxy",
} as const satisfies Record<string, string>;

// COVERAGE_GAP over the change checks' boards a full scan could not read whole: a finding one announced may be filed
// again, a duplicate notice and never a missed one.
export const LOG_BOARDS_GAP = {
  subject: "log_boards",
  title: "Earlier change checks' boards not read whole: a finding may be announced twice",
} as const;

// CRD_GROUPS_UNREADABLE is one code at two grades.
export const CRD_GROUPS_AGGREGATE = {
  subject: "crd_groups",
  title: "Configured CRD groups unreadable",
} as const;

// COVERAGE_GAP is one code over every receipt that is not OK, and one of those is not a fault at all: a `k8s` receipt
// SKIPPED(NoInClusterReader) is a cluster Warden does not run inside, which is how the product works today.
export const CLUSTER_WATCHED_FROM_AWS = {
  collector: "k8s",
  status: "SKIPPED",
  reason: "NoInClusterReader",
  title: "Cluster watched from AWS only: Warden does not run inside it",
} as const;

export function watchedFromAwsOnly(r: { collector: string; status: string; reason?: string | undefined }): boolean {
  return (
    r.collector === CLUSTER_WATCHED_FROM_AWS.collector &&
    r.status === CLUSTER_WATCHED_FROM_AWS.status &&
    r.reason === CLUSTER_WATCHED_FROM_AWS.reason
  );
}

// The one SUPPRESSION_ORPHAN finding's subject. Not a SuppressionId, so it cannot be mistaken for an entry.
export const SUPPRESSION_ORPHANS_SUBJECT = "suppressions";

export function selfDriftSubjectTitle(subject: unknown): string | undefined {
  return typeof subject === "string" && Object.hasOwn(SELF_DRIFT_SUBJECT_TITLES, subject)
    ? SELF_DRIFT_SUBJECT_TITLES[subject as keyof typeof SELF_DRIFT_SUBJECT_TITLES]
    : undefined;
}

export function baselineUnverifiedReason(reason: unknown): BaselineUnverifiedReason | null {
  return typeof reason === "string" && Object.hasOwn(BASELINE_UNVERIFIED_REASONS, reason)
    ? (reason as BaselineUnverifiedReason)
    : null;
}

// ---- Posture versus drift ----

// The rows of the assurance panel, plus the two posture rows 9.2 makes of former codes: the scanner's nodes and the
// installer's sign-in. A posture is a row's value; it never raises a code. Only a departure from the signed row does.
export const ASSURANCE_ROWS = [
  "keys",
  "clone_detection",
  "keepers",
  "locks",
  "critical_confirmation",
  "floors",
  "witness",
  "guard",
  "containment_hold",
  "defend_code",
  "records_kept",
  "notice_channels",
  "signing_page_name",
  "cluster_audit_log",
  "flow_logs",
  "licence",
  "node",
  "installer_mfa",
] as const;
export type AssuranceRowId = (typeof ASSURANCE_ROWS)[number];

// A drifted row of these is critical: the guard, the Witness placement and the confirmation path.
export const ASSURANCE_DRIFT_CRITICAL: ReadonlySet<AssuranceRowId> = new Set<AssuranceRowId>([
  "guard",
  "witness",
  "critical_confirmation",
]);

// Rows whose drift has a code of its own, which fires instead of ASSURANCE_DRIFT. A row joins this table in the change
// whose emitter fires that code on exactly the row's drift, with a test that it does; until then its drift is
// ASSURANCE_DRIFT, so no departure goes unsaid.
export const ROW_SPECIFIC_CODE: Readonly<Partial<Record<AssuranceRowId, SelfCode>>> = Object.freeze({});

// Rows that are posture with no code at all, so never drift: MFA is the installer's identity provider's job.
export const POSTURE_ONLY_ROWS: ReadonlySet<AssuranceRowId> = new Set<AssuranceRowId>(["installer_mfa"]);

export interface AssuranceRowState {
  readonly id: AssuranceRowId;
  // The live state is weaker than the signed row.
  readonly drift: boolean;
}

export interface AssuranceDriftCode {
  readonly code: "ASSURANCE_DRIFT";
  readonly subject: AssuranceRowId;
  readonly severity: Sev;
}

/** ASSURANCE_DRIFT for every drifted row with no specific code, once per row; a posture alone raises nothing. */
export function assuranceDriftCodes(rows: readonly AssuranceRowState[]): AssuranceDriftCode[] {
  const out: AssuranceDriftCode[] = [];
  const seen = new Set<AssuranceRowId>();
  for (const r of rows) {
    if (!r.drift || seen.has(r.id) || POSTURE_ONLY_ROWS.has(r.id) || ROW_SPECIFIC_CODE[r.id] !== undefined) continue;
    seen.add(r.id);
    out.push({
      code: "ASSURANCE_DRIFT",
      subject: r.id,
      severity: ASSURANCE_DRIFT_CRITICAL.has(r.id) ? "critical" : "high",
    });
  }
  return out;
}

/**
 * NODE_NOT_DEDICATED's condition: a dedicated node group existed at the last signed posture and the scanner is now off
 * it. Never on a posture that chose shared nodes, and never on a fact that was not read.
 */
export function nodeNotDedicated(p: { signed_dedicated: boolean | null; live_dedicated: boolean | null }): boolean {
  return p.signed_dedicated === true && p.live_dedicated === false;
}
