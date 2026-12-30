import { type Finding, Region } from "../model/index.js";
export const ABSENT_REGION_FACT = /^absent_region_[1-9]\d*$/;

export function detectorAbsentRegions(finding: Pick<Finding, "rule_id" | "region" | "facts">): string[] {
  if (finding.rule_id !== "V-002" || finding.facts.check !== "gd_detector_absent") return [];
  if (finding.region !== undefined && finding.region !== "global") return [finding.region];
  return Object.entries(finding.facts)
    .flatMap(([key, value]) =>
      ABSENT_REGION_FACT.test(key) && typeof value === "string" && Region.safeParse(value).success ? [value] : [],
    )
    .sort();
}

/** V-002's saved check id and whether it judged an organization trail, read from the finding's facts. */
export function v002CheckFacts(
  finding: Pick<Finding, "rule_id" | "facts">,
): { readonly check: string; readonly organizationTrail: boolean } | null {
  if (finding.rule_id !== "V-002" || typeof finding.facts.check !== "string") return null;
  return { check: finding.facts.check, organizationTrail: finding.facts.organization_trail === true };
}

export const detectorListingWords = (region: string, confirmed: boolean) =>
  confirmed
    ? `guardduty:ListDetectors in ${region} returned no detector.`
    : `Deciding read: guardduty:ListDetectors in ${region}. The empty listing could not be verified from this scan's receipts.`;

// Evidence retained by each check. Checks with the same evidence and limits share an entry.
type EvidenceGroup = { checks: readonly string[]; evidence: string; fields?: readonly string[] };

const inventory = (...checks: string[]): EvidenceGroup => ({
  checks,
  evidence:
    "The finding saves the measured settings or counts. Open its cited inventory records for the individual fields.",
});
const trail = (...checks: string[]): EvidenceGroup => ({
  checks,
  evidence: "The finding summarizes the trail calls.",
});
const gap = (...checks: string[]): EvidenceGroup => ({
  checks,
  evidence: "The finding saves the coverage result. The missing read could not supply a deciding value.",
});
const joined = (...checks: string[]): EvidenceGroup => ({
  checks,
  evidence: "The finding summarizes the trail calls and the inventory Warden could match.",
});
export const FINDING_CHECKS: Readonly<
  Record<
    string,
    {
      fact?: string;
      fields?: readonly string[];
      groups: readonly EvidenceGroup[];
      sessionEvents?: true;
      firstCitedFields?: readonly string[];
    }
  >
> = {
  "V-001": {
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the detector, where the value was found and whether an active IAM key matched. The credential itself was never saved.",
      },
    ],
  },
  "V-002": {
    fact: "check",
    groups: [
      inventory(
        "org_trail",
        "trail_logging",
        "trail_validation",
        "trail_management_events",
        "trail_delivery",
        "trail_cwlogs",
        "trail_data_events",
        "trail_cmk_state",
        "trail_cmk_use",
        "bucket_pab",
        "bucket_versioning",
        "bucket_public",
        "bucket_policy_condition",
        "bucket_logging",
        "bucket_lifecycle",
        "bucket_slice",
        "eks_audit_logging",
        "eks_authenticator_logging",
        "gd_disabled",
        "gd_feature_off",
        "config_recorder_off",
        "gd_admin_out_of_org",
        "gd_admin_relationship",
        "gd_not_delegated",
        "gd_destination_failing",
      ),
      {
        checks: ["trail_coverage"],
        fields: ["check", "own_trails", "multi_region_trails", "org_trails", "absence_based"],
        evidence: "Contextual records from this account. Trail coverage is decided by the CloudTrail listing.",
      },
      {
        checks: ["gd_detector_absent"],
        fields: ["check", "detectors", "detectors_in_account", "absence_based"],
        evidence: "Contextual cited account record; it does not establish GuardDuty detector absence.",
      },
      gap(
        "trail_coverage_unobserved",
        "org_trail_unobserved",
        "trail_selectors_unobserved",
        "trail_delivery_unobserved",
        "trail_cwlogs_unobserved",
        "trail_data_events_unobserved",
        "trail_cmk_unresolved",
        "bucket_unresolved",
        "eks_logging_unobserved",
        "gd_detector_unobserved",
        "gd_admin_org_unobserved",
        "gd_destination_owner_unobserved",
      ),
      trail(
        "ev_trail_stop",
        "ev_trail_update",
        "ev_trail_selectors",
        "ev_trail_insights",
        "ev_cmk",
        "ev_cmk_unresolved",
        "ev_bucket",
        "ev_bucket_unresolved",
        "ev_eks_logging",
        "ev_detector",
        "ev_filter",
        "ev_ipset",
        "ev_threatintel",
        "ev_destination",
        "ev_disassociate",
        "ev_archive",
      ),
    ],
  },
  "V-003": {
    fact: "code",
    groups: [
      trail(
        "USER_CHAIN",
        "USER_CHAIN_UNOBSERVED",
        "POLICY_DEFAULT_VERSION",
        "POLICY_DEFAULT_VERSION_UNOBSERVED",
        "DEPLOYER_ROLE_PASSED",
        "NEW_USER_BY_NON_DEPLOYER",
        "NEW_ROLE_BY_NON_DEPLOYER",
        "INSTALL_PRINCIPAL",
        "SERVICE_LINKED_ROLE_CREATED",
      ),
      joined("PRINCIPAL_UNWITNESSED", "PRINCIPAL_UNWITNESSED_UNOBSERVED", "INSTALL_PRINCIPAL_UNWITNESSED"),
    ],
  },
  "V-004": {
    fact: "code",
    groups: [
      trail("burst", "post_revocation", "post_revocation_unobserved"),
      joined("mint", "multi_active"),
      inventory("quarantined"),
    ],
  },
  "V-005": {
    fact: "code",
    groups: [trail("SIGN_PAIR_NEW", "SIGN_VOLUME_SPIKE", "SIGN_SPLIT", "SIGN_REFUSED_BURST", "KEY_ENUMERATION")],
  },
  "V-006": {
    fact: "check",
    groups: [
      trail(
        "KEY_DISABLED_IN_USE",
        "ALIAS_REPOINTED",
        "KEY_REPLICATED",
        "KEY_MATERIAL_IMPORTED",
        "KEY_POLICY_REPLACED",
        "SIGN_GRANT_CREATED",
      ),
      inventory("SIGNING_KEY_ADDED", "SIGNING_KEY_CHANGED"),
    ],
  },
  "V-007": {
    fact: "check",
    groups: [inventory("SIGN_ANY_KEY", "KEY_POLICY_ANYONE", "SIGN_GRANT_UNEXPECTED", "ALIAS_WRITE_ANY")],
  },
  "V-008": {
    fact: "check",
    groups: [
      trail("share_event", "copy_export_event", "exposed_then_reverted", "rds_public_event"),
      joined("create_key_chain"),
      inventory("ebs_snapshot_shared", "ami_shared", "rds_snapshot_shared", "block_public_access", "rds_public"),
    ],
  },
  "V-009": {
    fact: "check",
    groups: [
      inventory(
        "external_account_trust",
        "third_party_no_external_id",
        "principal_any",
        "bare_principal_id",
        "web_identity_unbound",
        "web_identity_wildcard_sub",
        "web_identity_repo_scoped_sub",
        "oidc_provider_dangling",
        "pod_identity_default_sa",
        "pod_identity_assoc_diff",
        "pod_identity_assoc_self",
        "pod_identity_trust_unconditioned",
        "trust_document_unreadable",
      ),
      gap("web_identity_unbound_unobserved"),
      trail("trust_event"),
    ],
  },
  "V-010": {
    fields: [
      "mfa_absent_gap",
      "mfa_absent_layer",
      "mfa_absent_explicit_deny",
      "mfa_false_gap",
      "mfa_false_layer",
      "mfa_false_explicit_deny",
      "mfa_true_gap",
      "mfa_true_layer",
      "mfa_true_explicit_deny",
      "mfa_admin_read_gap",
      "mfa_admin_read_layer",
      "mfa_admin_read_explicit_deny",
      "mfa_iam_wide_gap",
      "mfa_iam_wide_layer",
      "mfa_iam_wide_explicit_deny",
    ],
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the permission and identity summaries and the cited IAM records. It does not save a complete permission evaluation for every identity.",
      },
    ],
  },
  "V-011": {
    fields: [
      "check",
      "service",
      "shape",
      "public_statements",
      "service_statements",
      "external_accounts",
      "scoped_statements",
      "write",
      "org_source",
    ],
    fact: "check",
    groups: [
      inventory(
        "lambda_policy",
        "sqs_policy",
        "sns_policy",
        "ecr_policy",
        "backup_policy",
        "secret_policy",
        "key_policy",
        "bucket_policy",
        "service_principal",
      ),
    ],
  },
  "V-011a": {
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the affected resource, the Region and whether the organization policy covers it. A complete policy evaluation is not saved.",
      },
    ],
  },
  "V-012": {
    fact: "facet",
    groups: [
      trail("event"),
      inventory(
        "binding",
        "role",
        "aws_auth",
        "aws_auth_unparsed",
        "aws_auth_drift",
        "aws_auth_reserved_name",
        "legacy_tokens",
        "access_entry",
        "bootstrap_admin",
      ),
    ],
  },
  "V-013": {
    fields: [
      "subject",
      "eks_node",
      "allowlist_entries",
      "allowlist_decidable",
      "imdsv1",
      "hop_limit_gt_1",
      "template_instances",
      "cohort_instances",
      "weak_instances",
      "allowlisted_instances",
      "grew",
      "baseline_weak_instances",
      "growth",
      "new_weak_instances",
      "weakened_instances",
      "grown",
      "evidence_truncated",
      "evidence_joined",
    ],
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the observed metadata options and the counts of instances or templates that share them. It cites the underlying inventory rows.",
      },
    ],
  },
  "V-013a": {
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the account metadata defaults or the inventory result it could establish. Open the cited inventory for the recorded setting.",
      },
    ],
  },
  "V-014": {
    fact: "check",
    groups: [
      inventory("cdn_bypass_instance", "cdn_bypass_service", "cdn_bypass_ingress"),
      {
        checks: ["db_world_open"],
        evidence:
          "The finding saves the database listener and the public-access decision. The database and group records show the setting, port and matching network range.",
      },
      gap("db_groups_unobserved"),
    ],
  },
  "V-014a": {
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the EKS endpoint settings it could establish. Open the cited cluster record for the recorded settings.",
      },
    ],
  },
  "V-014b": {
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the public ingress, the matching nodes and the network path assessment. Cited inventory records show the settings that were read.",
      },
    ],
  },
  "V-015": {
    fact: "check",
    groups: [inventory("bucket_pab", "public_read", "referer_only", "bucket_detail_unread")],
  },
  "V-015a": {
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the public-access guard settings and cites the account or bucket inventory it used.",
      },
    ],
  },
  "V-016": {
    fields: [
      "code",
      "subject_match",
      "principal_type",
      "revocation_kind",
      "revocation_origin",
      "lineage_depth",
      "successes",
      "last_call_at",
      "minted",
      "first_use_after_seconds",
      "reactivated",
      "revocations",
      "from_window",
      "from_policy",
      "from_history",
      "source",
    ],
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the revocation and later-use summary. It cites trail events, whose fields are in the scan snapshot.",
      },
    ],
  },
  "V-017": {
    fact: "code",
    groups: [inventory("EGRESS_LISTED_PEER"), trail("REGION_SWEEP")],
  },
  "V-017a": {
    fact: "code",
    groups: [
      trail(
        "LOGIN_PROBE",
        "PRINCIPAL_NEW_NETWORK",
        "DENIED_OUT_OF_ORG",
        "INSTANCE_CREDS_OFF_HOST",
        "SHARED_NETWORK_FLEET",
        "DENIED_IDENTITY_BURST",
        "KNOWN_BAD_CALLER",
      ),
      inventory("PORT_SCAN", "BRUTE_FORCE"),
    ],
  },
  "V-018": {
    sessionEvents: true,
    fact: "code",
    groups: [
      trail(
        "SECRET_READS_REFUSED",
        "SECRET_SWEEP_NEW",
        "SECRET_BURST",
        "STORE_LISTING_NEW",
        "PARAMETER_PATH_DECRYPT",
        "KMS_DECRYPT_SPIKE",
        "INSTANCE_SECRET_HARVEST",
      ),
    ],
  },
  "V-019": {
    firstCitedFields: ["volatile.Service.EventLastSeen", "volatile.Service.EventFirstSeen"],
    fact: "check",
    groups: [
      {
        checks: ["GD_SEVERE"],
        evidence:
          "The finding saves the provider’s severity, type and activity times. The citation identifies the underlying GuardDuty record.",
      },
      {
        checks: ["GD_ARCHIVED"],
        evidence:
          "The finding saves the provider details and archive call count. Open the cited GuardDuty and trail records for the activity and archive calls.",
      },
    ],
  },
  "V-019a": {
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the provider activity summary and cites the GuardDuty records. Fields that can change need the original read.",
      },
    ],
  },
  "V-020": {
    fields: ["check", "mfa_off", "self_signup", "min_length", "clients", "public_clients"],
    fact: "check",
    groups: [inventory("signup_open", "mfa_off", "password_weak", "client_password_flow", "client_enumeration")],
  },
  "V-020a": {
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the Cognito activity summary. It cites trail events, whose fields are in the scan snapshot.",
      },
    ],
  },
  "V-021": {
    fields: ["code", "allowlist", "own_egress_ranges", "ranges", "pinned_hosts"],
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves egress counts and the result of comparison with the configured range list. It cites the inventory it could join.",
      },
    ],
  },
  "V-022": {
    fact: "code",
    groups: [
      inventory("ROOT_ACCESS_KEY", "ROOT_MFA_OFF", "CONSOLE_USER_NO_MFA"),
      trail("ROOT_ACTIVITY"),
      joined("LOGIN_PROFILE_EXISTING_USER", "IAM_USER_CONSOLE_LOGIN", "CONSOLE_LOGIN_NO_MFA", "MFA_DEVICE_DEACTIVATED"),
    ],
  },
  "V-023": {
    fields: [
      "check",
      "tag_mutability",
      "with_exclusions",
      "anyone",
      "external_accounts",
      "undecided_accounts",
      "org_membership_observed",
      "containers",
      "undecided_containers",
      "off_allowlist",
      "allowlist",
      "unpinned",
    ],
    fact: "check",
    groups: [inventory("repo_public", "repo_external", "tag_mutable", "image_off_allowlist", "image_unpinned")],
  },
  "V-024": {
    fact: "check",
    groups: [
      trail(
        "ALERT_CUT_EVENT",
        "SUPPRESSION_RULE_ADDED",
        "ALERT_CUT_FLOOD",
        "DEPLOY_ROLE_DIRECT_USE",
        "SELF_ALARM_PATH_CUT",
      ),
      inventory("RECORDER_OFF", "INSPECTOR_OFF"),
    ],
  },
  "V-025": {
    fields: [
      "code",
      "subject",
      "collector",
      "status",
      "reason",
      "pages",
      "items",
      "next_token_exhausted",
      "actions_denied",
      "regions_absent",
      "regions_planned",
      "control",
      "groups",
      "streak",
      "consecutive_runs",
      "issues",
      "file",
      "entries",
      "rejected",
      "invariant",
      "family",
      "days_observed",
      "records",
      "delivery_bound_s",
      "newest_age_s",
      "p99_s",
      "names_starved",
      "slices_starved",
      "throttles",
      "tamper_undrained",
      "names_flooded",
      "top_name",
      "top_name_rows",
      "top_principal_rows",
      "eni_kind",
      "interface_type",
      "instance",
    ],
    fact: "code",
    groups: [
      {
        checks: [
          "COVERAGE_GAP",
          "COVERAGE_PROVISIONAL",
          "DELIVERY_LAG",
          "EXPECTED_PERMISSION_MISSING",
          "COVERAGE_SCOPE_GREW",
        ],
        evidence:
          "The finding saves the scope and the collector receipt summary. Open the scan’s coverage page for individual read failures.",
      },
      {
        checks: [
          "CONTROL_FAILED",
          "WARMUP",
          "SELF_DRIFT",
          "LEDGER_MISMATCH",
          "LEDGER_PARTIAL_WRITE",
          "BASELINE_SUSPECT",
          "BASELINE_UNVERIFIED",
          "BASELINE_UNREADABLE",
          "SCOPE_GAP_NEW",
          "CONFIG_INVALID",
          "POLICY_DEMOTES_CRITICAL",
          "VPCE_POLICY_UNPINNED",
          "VPCE_PATH_FOREIGN_INTERFACE",
          "ADMISSION_MANAGERS_UNSET",
          "IDENTITY_MODE_IRSA",
          "IMAGE_UNVERIFIED",
          "DEADMAN_UNSUBSCRIBED",
          "DEADMAN_PERIOD_MISMATCH",
          "DEADMAN_FILTER_MISMATCH",
          "TICK_SCHEDULE_UNEXPECTED",
          "ORG_DELEGATION_MISSING",
          "SINK_PIN_MISMATCH",
          "PROXY_ALLOWLIST_DRIFT",
          "SECRET_STORE_SHARED",
          "NODE_NOT_DEDICATED",
          "ASSURANCE_DRIFT",
          "ADMISSION_MANAGER_IS_HUMAN",
          "CRD_GROUPS_UNREADABLE",
          "SCAN_BUDGET_TRUNCATED",
          "SUPPRESSION_ORPHAN",
          "RUN_CHAIN_BROKEN",
          "RUN_STOPPED",
          "CUSTOM_RULE_BUDGET",
          "CUSTOM_WINDOW_FULL",
          "CUSTOM_RULE_NOISY",
          "CUSTOM_RULE_INVALID",
          "CUSTOM_RULE_STALE",
          "CUSTOM_RULE_CHANGED",
          "ENROLMENTS_CHAIN_BROKEN",
          "CREDENTIAL_FIRST_ENROLMENT",
          "ENROLMENT_REFUSED",
          "RUN_REQUEST_REFUSED",
          "CLOCK_SKEW",
          "AUTHORITY_UNREAD",
          "AUTHORITY_FLOOD",
          "AUTHORITY_UNFETCHABLE",
          "AUTHORITY_GENESIS_MISMATCH",
          "AUTHORITY_TAMPERED",
          "AUTHORITY_STRAY",
          "AUTHORITY_AWAITING_GENESIS",
          "KEEPER_KEY_CLASS_CHANGED",
          "KEEPER_KEY_CLONED",
          "CLOCK_SKEW_DECISIVE",
          "AUTHORITY_RECOVERY_PENDING",
          "AUTHORITY_RECOVERY_VETOED",
          "AUTHORITY_RECOVERY_REFUSED",
          "AUTHORITY_RECOVERED",
          "RELEASE_NOT_ADOPTED",
          "KEEPER_KEY_DISTRUST_PENDING",
          "WITNESS_DISAGREES",
          "WITNESS_SILENT",
          "KEEPER_SIGNING_BURST",
          "AUTHORITY_AWAY",
          "AUTHORITY_SOLO_PENDING",
          "AUTHORITY_NEW_GENERATION",
          "AUTHORITY_GENESIS",
          "AUTHORITY_BELOW_QUORUM",
          "AUTHORITY_PENDING_LOCKED",
          "KEEPER_KEY_FROZEN",
          "AUTHORITY_REFUSED",
          "AUTHORITY_POLICY_REFUSED",
          "RULE_PRECISION_LOW",
          "DECISION_BLAST_EXCEEDED",
          "PASS_GREW",
          "UNVERIFIED_QUIET",
          "LICENSE_INVALID",
          "LICENSE_EXPIRING",
          "LICENSE_KEYS_HORIZON",
          "CONSOLE_EDGE_BINDING",
          "CONSOLE_EDGE_SUBNET",
          "EDGE_DELEGATION_DRIFT",
          "SETUP_PLANE_OPEN",
          "FOOTPRINT_UNEXPECTED",
          "FOOTPRINT_MISSING",
          "STATE_OVERWRITE_REFUSED",
          "RUN_OBJECT_REWRITTEN",
          "LEDGER_REWRITE",
          "LEDGER_STREAM_FLOODED",
          "RUN_RECORD_INVALID",
          "DEFEND_PATH_CHANGED",
          "DEFEND_RESIDUE",
          "DEFEND_DRIFT",
          "DEFEND_GUARD_ABSENT",
          "PROTECTION_SQUATTED",
          "DEFEND_BREAKGLASS_UNSIGNED",
          "DEFEND_UNLEDGERED_WRITE",
          "DEFEND_UNCONFIRMED",
          "DEFEND_IDENTITY_SPOOFED",
          "DEFEND_VERIFIER_SILENT",
          "DEFEND_REVERT_OVERDUE",
          "DEFEND_VERDICT_SPLIT",
          "DEFEND_DEPLOYING",
          "DEFEND_CONFIRM_UNSUBSCRIBED",
          "GATE_SNS_SUBSCRIPTION_DECLINED",
          "DEFEND_DEVIATION",
          "DEFEND_REVERT_STUCK",
          "DEFEND_HOLD_UNDONE",
          "DEFEND_FENCE_MISMATCH",
          "DEFEND_POLICY_TAMPERED",
          "DEFEND_LEDGER_BROKEN",
          "DEFEND_ANCHOR_ROLLBACK",
          "DEFEND_REVERT_HELD",
          "DEFEND_PAUSED",
          "DEFEND_CONFIRM_FAILED",
          "DEFEND_ORDER_HELD",
          "NIGHT_WATCH_FIRED",
          "DEFEND_WITNESS_CAPPED",
          "PLAN_ATTACKER_CHURN",
          "CONTAIN_PIPELINE_SLOW",
          "CONTAIN_SLOW",
          "DEFEND_VERIFIER_DRIFT",
          "DEFEND_LEDGER_TAMPERED",
          "DEFEND_UNDONE",
          "DEFEND_PROPOSAL_FALSE",
          "DEFEND_FIRING_CONTRADICTED",
          "DEFEND_K8S_GUARD_DRIFT",
          "DEFEND_CAP_HIT",
          "DEFEND_TARGET_GONE_EARLY",
          "DEFEND_TRAIL_THROTTLED",
          "DEFEND_TRAIL_BACKLOG",
          "DEFEND_UNLICENSED",
          "LLM_TIER_UNROUTABLE",
          "LLM_KEY_INVALID",
          "LLM_KEY_EXHAUSTED",
          "LLM_ENDPOINT_DRIFT",
          "LLM_VERIFIER_FAIL",
          "LLM_CANARY_HIT",
          "LLM_UNAVAILABLE",
          "LLM_TRIPPED",
          "AGENT_BUDGET_REACHED",
          "AGENT_STEP_SKIPPED",
          "AGENT_CANARY_HIT",
          "AGENT_REFUTER_UNAVAILABLE",
          "AGENT_TRIAGE_DEFERRED",
          "AGENT_ROUTE_OPEN",
          "STATE_OBJECT_REWRITTEN",
          "EVENT_READ_STARVED",
          "EVENT_READ_FLOODED",
          "MODEL_FENCE_BREACH",
          "STREAM_LAGGING",
          "LANE_GAP",
          "LANE_SUPPRESSED",
          "LANE_RECEIVE_FAULT",
          "LANE_STALLED",
          "FORWARDER_TAMPERED",
          "LANE_FLOODED",
          "INTEL_CASES_SKIPPED",
          "GLOB_BOUNDED",
          "NAMEFORM_BOUNDED",
          "GRAPH_BOUNDED",
          "CHECKER_DEFECT",
          "EMBER_SET_MISMATCH",
          "ADVISORIES_STALE",
          "ADVISORIES_REJECTED",
          "ADVISORIES_SPLIT_VIEW",
          "ADVISORIES_DIFF_HELD",
          "ADVISORIES_FEED_KEY_DISTRUSTED",
          "ADVISORIES_SURGE",
          "SELF_VULNERABLE",
          "TELEMETRY_MISSING",
          "COUNTERS_BROKEN",
          "STEP_NEAR_WALL",
          "MEMORY_NEAR_LIMIT",
          "SPEND_DAY_HIGH",
          "SLO_BURN",
          "TICK_SKIPPED",
          "SWEEP_OVERRUN",
          "FAMILY_UNOBSERVED_STREAK",
          "FINDING_LOST_SIGHT",
          "ANALYTICS_GAP",
          "OBSERVE_ALARM_DRIFT",
          "NOTICE_UNSUBSCRIBED",
          "OBS_METRICS_FORWARDED",
          "OBS_ENDPOINT_DOWN",
          "OBS_RECEIPT_EARLY",
          "METRICS_UNSCRAPED",
          "LOG_OVERRIDE",
          "LABEL_REFUSED",
          "EXPORT_FAILING",
          "EXPORT_STALLED",
          "EXPORT_TAMPERED",
          "EXPORT_FORGED",
          "EXPORT_FANOUT",
          "REPORT_UNDELIVERED",
          "REPORT_WITHHELD",
          "LANE_REJECT_HIGH_SIGNAL",
          "LANE_PARTIAL_HIGH_SIGNAL",
          "LANE_RULE_FAULT",
          "LANE_WINDOW_EVICTED",
          "LANE_WINDOW_LOST",
        ],
        evidence:
          "The finding saves the scope and the scanner’s check result. Open the scan’s run log for details of the check.",
      },
      {
        checks: ["RULE_ERROR"],
        evidence: "The finding names the rule and the error class or the invariant that rejected its output.",
        fields: ["code", "subject", "error", "rejected", "invariant"],
      },
    ],
  },
  "V-026": {
    fact: "code",
    groups: [
      trail(
        "GPU_LAUNCH_NEW",
        "FLEET_REQUEST_NEW",
        "ML_COMPUTE_NEW",
        "MODEL_ACCESS_NEW",
        "AI_CONTROLS_REMOVED",
        "MAIL_SENDING_NEW",
      ),
    ],
  },
  "V-027": {
    fields: [
      "code",
      "principal_type",
      "calls",
      "last_call_at",
      "outside_org",
      "by_root",
      "sensitive_bucket",
      "min_expiration_days",
      "destination",
      "objects",
      "peer_class",
      "peers",
      "peers_total",
      "flows",
      "bytes_bucket",
      "reason",
      "trails",
      "sensitive_buckets",
    ],
    fact: "code",
    groups: [
      trail(
        "VERSIONING_SUSPENDED",
        "LIFECYCLE_EXPIRY",
        "ENCRYPTION_REMOVED",
        "REPLICATION_OUT",
        "SSE_C_WRITE",
        "DELETE_BURST",
        "READ_BURST",
        "DATA_UNREAD",
      ),
      inventory("EGRESS_VOLUME"),
    ],
  },
  "V-028": {
    fields: ["check", "account_id", "principal_type", "session_hours"],
    fact: "check",
    groups: [inventory("admin_to_user", "admin_in_management", "long_admin_session")],
  },
  "V-029": {
    fields: [
      "code",
      "requests",
      "rows",
      "rows_cited",
      "last_call_at",
      "verb",
      "resource",
      "identity",
      "deployer",
      "install_own",
      "own_works",
      "target_is_wardensec",
      "kube_system",
      "subresource",
      "self_namespace",
      "cluster_wide",
      "controller_agent",
      "namespaces_deleted",
      "reason",
    ],
    fact: "code",
    groups: [
      inventory(
        "ANONYMOUS_ALLOWED",
        "RBAC_WRITE_BY_NON_DEPLOYER",
        "AWSAUTH_WRITE",
        "ADMISSION_MANAGER_IMPERSONATED",
        "TOKEN_FOR_SYSTEM_SA",
        "SELF_NAMESPACE_WRITE_BY_NON_DEPLOYER",
        "EXEC_OR_ATTACH",
        "SECRET_LIST_BY_NON_CONTROL_PLANE",
        "LEGACY_TOKEN_USE",
        "DENIED_BURST",
        "DELETE_BURST",
        "NODE_IDENTITY_OFF_NODE",
      ),
    ],
  },
  "V-030": {
    fields: [
      "code",
      "identity",
      "requests",
      "rows",
      "rows_cited",
      "last_call_at",
      "kinds_of_object",
      "created",
      "daemonset",
    ],
    fact: "code",
    groups: [inventory("WORKLOAD_OUTSIDE_GITOPS", "CRONJOB_OUTSIDE_GITOPS", "WEBHOOK_OUTSIDE_GITOPS")],
  },
  "V-031": {
    fields: [
      "check",
      "workload_kind",
      "privileged_containers",
      "host_network",
      "host_pid",
      "host_ipc",
      "sensitive_mounts",
      "root_containers",
    ],
    fact: "check",
    groups: [inventory("privileged", "host_namespace", "host_mount", "root")],
  },
  "V-032": {
    fields: [
      "code",
      "principal_type",
      "calls",
      "last_call_at",
      "targets",
      "outside_org",
      "by_root",
      "with_mfa",
      "deployer_context",
    ],
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the calls, target count and deployment context. It cites trail events, whose fields are in the scan snapshot.",
      },
    ],
  },
  "V-033": {
    fields: [
      "check",
      "privileged_mode",
      "webhook",
      "source_type",
      "events",
      "role_admin",
      "public",
      "variables",
      "auth_type",
      "server_type",
    ],
    fact: "check",
    groups: [inventory("role_admin", "webhook_open", "project_public", "plaintext_secret", "static_credential")],
  },
  "V-034": {
    fact: "check",
    groups: [inventory("ENDPOINT_OPEN", "AGENT_WRITE_ACCESS")],
  },
  "V-035": {
    fields: ["check", "last_used", "new_key", "keys_in_use"],
    fact: "check",
    groups: [inventory("key_unmapped", "key_shared")],
  },
  "V-036": {
    fields: ["check", "roles", "statements", "hosts", "key_gated", "paths", "image_changed"],
    fact: "check",
    groups: [inventory("enclave_key_unattested", "attestation_unpinned", "enclave_host_drift")],
  },
  "V-037": {
    fields: [
      "check",
      "principal_type",
      "calls",
      "last_call_at",
      "outside_org",
      "by_root",
      "deletes",
      "origins",
      "statements",
      "everyone",
      "outside_account",
      "org_membership_observed",
      "distribution_changed",
      "function_changed",
      "access_control_changed",
    ],
    fact: "check",
    groups: [
      inventory("origin_no_source_scope", "origin_public", "origin_writable"),
      joined("origin_write", "origin_write_unread"),
      trail("frontend_change"),
    ],
  },
  "V-038": {
    fields: [
      "check",
      "code",
      "principal_type",
      "calls",
      "last_call_at",
      "outside_org",
      "by_root",
      "with_mfa",
      "clusters",
      "hsms_active",
    ],
    fact: "check",
    groups: [trail("control_plane")],
  },
  "V-040": {
    fields: ["check", "type", "tier", "age_days"],
    fact: "check",
    groups: [inventory("plaintext_recovery", "plaintext_secret", "token_no_expiry", "secret_token_unrotated")],
  },
  "V-041": {
    groups: [
      {
        checks: [""],
        evidence:
          "The finding saves the identity use and permission summaries and the inventory rows it could join. Periods outside the available history could not be measured.",
      },
    ],
  },
  "V-043": {
    fact: "check",
    groups: [
      trail(
        "NEW_API_FAMILY",
        "NEW_REGION",
        "NEW_UA_CLASS",
        "NEW_HOUR",
        "FIRST_PRIVILEGED_USE",
        "VOLUME_SPIKE",
        "COMPOSITE",
        "ENUMERATION_BURST",
      ),
    ],
  },
  "V-044": {
    fact: "code",
    groups: [
      trail("BAIT_WRITTEN", "BAIT_ATTEMPTED"),
      {
        checks: ["BAIT_PRESENT"],
        evidence:
          "The finding identifies the record and the matched fingerprint. The fingerprinted text was never saved.",
      },
    ],
  },
  "V-045": {
    fact: "check",
    groups: [
      trail(
        "EMBER_KEY_USED",
        "EMBER_ROLE_ASSUMED",
        "EMBER_PARAMETER_READ",
        "EMBER_SECRET_READ",
        "EMBER_KMS_USED",
        "EMBER_ALTERED",
        "EMBER_INSPECTED",
      ),
      {
        checks: ["EMBER_LAST_USED_CHANGED"],
        evidence:
          "The before and after last-use times were never saved on the finding. The citation identifies the inventory row used for the later comparison.",
        fields: ["check", "ember_kind", "order_eligible"],
      },
      inventory("EMBER_STATE"),
    ],
  },
  "V-046": {
    fact: "check",
    groups: [
      {
        checks: ["PACKAGE_VULNERABLE", "PLATFORM_VULNERABLE", "IMAGE_DECLARED_VULNERABLE", "MALICIOUS_NAME_MATCH"],
        evidence:
          "The finding saves the match summary, the feed row index when available and the cited scanner record. The feed digest is withheld. The full advisory match inputs were never saved on the finding.",
      },
      {
        checks: ["CODE_WEAKNESS"],
        evidence:
          "The finding saves the scanner’s code impact and the exposure summary. No feed match is needed for this check.",
      },
      {
        checks: ["NEW_TODAY"],
        evidence:
          "The finding saves the grouped match counts and leading rank. The advisory’s first listing time was not saved on the finding.",
      },
    ],
  },
  "V-047": {
    fact: "check",
    groups: [
      {
        checks: [
          "EXPLOITED_EXPOSED",
          "EXPLOITED_POWERFUL",
          "TAKEOVER_EXPOSED_POWERFUL",
          "EXPLOITATION_HERE",
          "MALICIOUS_PACKAGE",
        ],
        evidence:
          "The finding saves the match summary, the feed row index when available and the cited scanner record. The feed digest is withheld. The full advisory match inputs were never saved on the finding.",
      },
    ],
  },
  "V-048": {
    fact: "check",
    groups: [
      inventory(
        "EKS_SUPPORT",
        "EKS_UPGRADE_BLOCKED",
        "ENGINE_SUPPORT",
        "RUNTIME_DEPRECATED",
        "OS_END_OF_LIFE",
        "AMI_OLD",
        "IMAGE_STALE",
      ),
    ],
  },
  "V-049": {
    fact: "check",
    groups: [inventory("CACHE_SECURITY_UPDATE", "DB_MAINTENANCE_PENDING", "SEARCH_SOFTWARE_UPDATE", "PATCHES_MISSING")],
  },
  "V-050": {
    fact: "check",
    groups: [
      inventory(
        "INSPECTOR_NOT_ENABLED",
        "INSPECTOR_NOT_SCANNING",
        "ECR_SCANNING_OFF",
        "IMAGE_UNSCANNED_REGISTRY",
        "INSTANCE_NOT_MANAGED",
        "INVENTORY_STALE",
        "VISIBILITY_LOST",
        "SCANNER_SUPPRESSED",
      ),
    ],
  },
  "V-051": {
    fact: "check",
    groups: [
      inventory(
        "sg_all_world",
        "sg_admin_world",
        "sg_database_world",
        "sg_port_world",
        "default_sg_open",
        "instance_public_address",
        "key_unrotated",
        "kms_pending_deletion",
        "kms_rotation_off",
        "rds_minor_upgrades_off",
        "external_analyzer_missing",
        "config_scope_partial",
        "ebs_volume_unencrypted",
        "ebs_default_unencrypted",
      ),
    ],
  },
  "V-052": {
    fact: "check",
    groups: [
      {
        checks: ["INTENT_MARKER"],
        fields: ["events", "rising_intent_ids", "last_call_at"],
        evidence:
          "The finding retains cited calls with numbered markers and the three ordered calls that support any rise.",
      },
    ],
  },
  "V-100": {
    fields: ["check", "code", "short", "reuse_short", "length", "reuse", "kind", "secrets", "oldest_days", "complete"],
    fact: "check",
    groups: [
      inventory(
        "password_policy",
        "db_encryption",
        "db_zones",
        "bucket_versioning",
        "cloudshell",
        "security_contact",
        "secret_rotation",
      ),
    ],
  },
};
