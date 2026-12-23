import type { RunState } from "./manifest.js";

// Process exit codes (stage 0, and 11); the scheduled Job exits 0 for PARTIAL and DEGRADED (processExitForRun).
export const ExitCode = {
  OK: 0, // COMPLETE
  FAILED: 1, // FAILED, FAILED_POST, uncaught error, a stalled process (process.loop.drained)
  PARTIAL: 2,
  DEGRADED: 3,
  USAGE: 64, // usage error; missing secret/credential/fingerprint before any network call
  CONFIG_INVALID: 65, // invalid config, partition != aws, namespace mismatch, a leftover slack block
  RETRY: 75,
  REFUSED_UNCHANGED: 78,
  SELF_DRIFT: 70, // a COMPLETE, PARTIAL or DEGRADED run that ended carrying an unsuppressed SELF_DRIFT, and nothing else
} as const;
export type ExitCode = (typeof ExitCode)[keyof typeof ExitCode];

export const EXIT_WORDS = Object.freeze({
  [ExitCode.OK]: "done",
  [ExitCode.FAILED]: "failed: cannot continue",
  [ExitCode.PARTIAL]:
    "incomplete: a run read only in part, or a setup, deployment, verification, or approval did not finish",
  [ExitCode.DEGRADED]: "run finished with limits",
  [ExitCode.USAGE]: "usage error, missing required input, or an expired or denied session before the command started",
  [ExitCode.CONFIG_INVALID]:
    "person must act: invalid input, configuration, or session for this command, an approval that does not match what would run, or a prerequisite step is not done",
  [ExitCode.RETRY]: "rerun is enough",
  [ExitCode.REFUSED_UNCHANGED]: "refused before anything was changed",
  [ExitCode.SELF_DRIFT]: "run finished with drift",
} satisfies Record<ExitCode, string>);

const STOP_EXIT_CODES = {
  retry: ExitCode.RETRY,
  human: ExitCode.CONFIG_INVALID,
  unchanged: ExitCode.REFUSED_UNCHANGED,
  terminal: ExitCode.FAILED,
  usage: ExitCode.USAGE,
  partial: ExitCode.PARTIAL,
  degraded: ExitCode.DEGRADED,
} as const;

export type StopClass = keyof typeof STOP_EXIT_CODES;
export const exitCodeForStopClass = (stop: StopClass): ExitCode => STOP_EXIT_CODES[stop];

type Words<S extends string> = S extends `${infer H} ${infer T}` ? H | Words<T> : S;
function classed<const K extends readonly string[], const C extends StopClass>(cls: C, rows: K) {
  return Object.fromEntries(rows.flatMap((row) => row.split(" ")).map((code) => [code, cls])) as {
    readonly [P in Words<K[number]>]: C;
  };
}

export const STOP_CLASSES = {
  ALERTS_UNCONFIRMED: "human",
  SETUP_TERMINAL_REQUIRED: "human",
  SETUP_WORDS_UNWRITABLE: "human",
  GO_SESSION_ENDED: "human",
  GO_SESSION_RENEW_REFUSED: "human",
  GATE_DEPLOY_WINDOW_BUSY: "retry",
  LAUNCHER_BUSY: "retry",
  LAUNCHER_LOCK_STALE: "unchanged",
  ROOT_PIN: "terminal",
  SESSION_UNUSABLE: "human",
  STATE_READ_REFUSED: "terminal",
  ACCESS_MODE_CONFIG_MAP: "human",
  BOOTSTRAP_STACK_EXISTS: "human",
  BOOTSTRAP_ROLE_NAME_COLLISION: "human",
  CLOCK_SKEW: "human",
  CLUSTER_TOO_NEW: "human",
  CLUSTER_TOO_OLD: "human",
  ...classed("human", ["CONSOLE_ADMISSION_INVALID CONTROLLER_SERVICE_ACCOUNT"]),
  DNS_ANSWERS_LOCKED: "human",
  DNS_ANSWER_CONFLICT: "human",
  ECS_EIP_EXHAUSTED: "human",
  EDGE_NETWORK: "human",
  IAM_USER_PEOPLE_ROLES: "human",
  IMAGE_PULL_BLOCKED: "human",
  LAUNCHER_TOO_OLD: "human",
  LOG_POLICY_QUOTA: "human",
  NO_CLUSTER: "human",
  NO_EXTERNAL_SECRETS: "human",
  NO_LOAD_BALANCER_CONTROLLER: "human",
  PARTITION_NOT_AWS: "human",
  PRIVATE_ENDPOINT_OFF: "human",
  REVIEW_IN_PROGRESS: "human",
  SHARED_ENDPOINTS: "human",
  SOURCE_READ_DENIED: "human",
  SOURCE_READ_UNREAD: "human",
  VPC_QUOTA: "human",
  USAGE: "usage",
  SESSION_EXPIRED: "usage",
  INSTALL_UNREAD: "human",
  DEFEND_NOT_READY: "human",
  DEFEND_CHANGED: "human",
  DEFEND_DEPLOY: "human",
  DEFEND_READBACK: "human",
  GO_APPROVAL: "human",
  GO_PREREQUISITE: "human",
  GO_PLAN_STEP_SKIPPED: "human",
  GO_DNS_DELEGATION_PENDING: "human",
  GO_CONTROLLER_DENY_MISSING: "human",
  GO_PLAN_DRIFT: "human",
  TERMINAL_REQUIRED: "human",
  ALERT_LINKS: "usage",
  INSTALLER_MFA_CODE_FORMAT: "human",
  INSTALLER_MFA_CODE_MISSING: "human",
  TRUST_PIN_MALFORMED: "human",
  TRUST_NO_BUILT_IN_ROOT: "human",
  TRUST_ROOT_NOT_BUILT_IN: "human",
  TRUST_ROOT_MISSING: "human",
  TRUST_ROOT_MISMATCH: "human",
  READER_STACK_UNREAD: "terminal",
  READER_CONFIG: "terminal",
  HUB_NOT_CREATED: "terminal",
  LICENSE_UNREAD: "terminal",
  INSTALLER_MFA: "human",
  INSTALLER_MFA_PATTERN: "human",
  UPGRADE_BEFORE_FIRST_SIGNATURE: "terminal",
  UPGRADE_LEDGER_CHANGED: "terminal",
  UPGRADE_OTHER_INSTALL: "terminal",
  UPGRADE_SERVICE_SETTINGS: "terminal",
  // The deployed command line's own failures: each class restates the exit its error sites already answer
  // (src/model/errors.ts subclasses, src/state/errors.ts EXIT, the WardenError sites in src/cli and src/aws).
  SECRET_MISSING: "usage",
  FILE_UNREADABLE: "usage",
  CONFIG_INVALID: "human",
  CONFIG_MISSING: "human",
  ADMISSION_MANAGERS_UNSET: "human",
  PARTITION_UNSUPPORTED: "human",
  NAMESPACE_MISMATCH: "human",
  ASSUME_ROLE_INCOMPLETE: "terminal",
  AUTHORITY_UNREAD: "terminal",
  AWS_CREDENTIALS_MISSING: "terminal",
  EXPORT_INVALID: "terminal",
  FILE_UNWRITABLE: "terminal",
  HUB_IDENTITY_FAILED: "terminal",
  HUB_IDENTITY_UNPARSEABLE: "terminal",
  NOT_FOUND: "terminal",
  RECORD_INVALID: "terminal",
  SIGN_OFFLINE_REFUSED: "terminal",
  SUBMIT_REFUSED: "terminal",
  AGGREGATES_KEY_MISMATCH: "terminal",
  STATE_KEY_FOREIGN: "terminal",
  STATE_LOCK_UNVERIFIED: "terminal",
  STATE_OBJECT_INVALID: "terminal",
  COMMAND_FAILED: "terminal",
  NOT_SUPPRESSIBLE: "terminal",
  FIELD_POLICY: "partial",
  LEDGER_MISMATCH: "degraded",
  LEDGER_WRITE_FAILED: "degraded",
  PROJECTION_REJECTED: "degraded",
  REDACTION_FAILURE: "degraded",
  STATE_OVERWRITE_REFUSED: "degraded",
  STATE_PRECONDITION_FAILED: "degraded",
  STATE_WRITE_FAILED: "degraded",
  // Stage-1 (local) refusals: the launcher's and setup's local validation, classed by the act their printed
  // words already demand: install or start something, run elsewhere or as yourself, name another release or
  // path (human); wait and run the same command (retry); signed or pinned material that failed its checks,
  // and this machine plainly having nothing to run (terminal); a path the caller named that is not a file
  // the command takes (usage).
  BUNDLE_MISSING: "usage",
  CA_BUNDLE: "usage",
  LICENSE_PATH: "usage",
  ALERT_LINKS_FILE: "usage",
  DEPLOYMENT_FILES: "human",
  AFTER_UNINSTALL_NO_JOURNAL: "human",
  AWS_CLI_MISSING: "human",
  AWS_CLI_TOO_OLD: "human",
  BUNDLE_EXISTS: "human",
  COMMAND_ON_CONSOLE: "human",
  DATA_HOME: "human",
  DATA_PATH: "human",
  DATA_SYMLINK: "human",
  ENGINE_DOWN: "human",
  ENGINE_MISSING: "human",
  IMAGE_LOAD: "human",
  IMAGE_MISSING: "human",
  INDEX_ISSUED_FUTURE: "human",
  LAUNCHER_RELEASE_NOT_ADOPTED: "human",
  NODE_MLDSA: "human",
  NO_CONSOLE: "human",
  NO_RELEASE: "human",
  NO_RELEASE_RUN: "human",
  RELEASE_BELOW_MINIMUM: "human",
  RELEASE_NOT_STORED: "human",
  RELEASE_PINNED: "human",
  RELEASE_TOO_OLD: "human",
  RELEASE_UNKNOWN: "human",
  REMOVAL_IN_PROGRESS: "human",
  ROOT_USER: "human",
  TMP: "human",
  TRUST_MISSING: "human",
  WORK_DIR: "human",
  FILE_FETCH: "retry",
  INDEX_EXPIRED: "retry",
  INDEX_EXPIRED_SELECTION_REQUIRED: "human",
  INDEX_FETCH: "retry",
  INDEX_NOT_YET_ADOPTABLE: "retry",
  RELEASE_APPROVAL_REQUIRED: "human",
  RELEASE_FETCH: "retry",
  RELEASE_PUBLICATION_UNPROVEN: "retry",
  RELEASE_TOO_YOUNG: "retry",
  ROOT_FETCH: "retry",
  ADOPTED_RECORD: "terminal",
  ARCH: "terminal",
  BUNDLE: "terminal",
  BUNDLE_INDEX_EXPIRED: "terminal",
  BUNDLE_INDEX_MISSING: "terminal",
  FILE_HASH: "terminal",
  IMAGE_DIGEST: "terminal",
  INDEX_GRAMMAR: "terminal",
  INDEX_ISSUED_REGRESSED: "terminal",
  INDEX_ROLLED_BACK: "terminal",
  INDEX_ROOT_OLD: "terminal",
  INDEX_UNSIGNED: "terminal",
  RELEASE_DATE_INVALID: "terminal",
  RELEASE_GRAMMAR: "terminal",
  RELEASE_HASH: "terminal",
  RELEASE_REVOKED: "terminal",
  RELEASE_UNSIGNED: "terminal",
  RELEASE_WITHDRAWN: "terminal",
  ROLLBACK_INSTALLER: "terminal",
  ROLLBACK_TARGET: "terminal",
  ROOT_CUSTODY_DUPLICATE: "terminal",
  ROOT_DISTRUST_DROPPED: "terminal",
  ROOT_GRAMMAR: "terminal",
  ROOT_KEY_CLASS_BELOW_REQUIRED: "terminal",
  ROOT_KEY_UNATTESTED: "terminal",
  ROOT_TEST: "terminal",
  ROOT_THRESHOLD: "terminal",
  ROOT_UNSIGNED_BY_ITSELF: "terminal",
  ROOT_UNSIGNED_BY_PREVIOUS: "terminal",
  SETUP_RECORD: "terminal",
  SIGNER_SETTLEMENT_REFUSED: "human",
  SIGNER_SETTLEMENT_RETRY: "retry",
  SIGNATURE_SERIAL_REGRESSED: "terminal",
  TRUST_DAMAGED: "terminal",
  WITNESS_REQUIRED: "terminal",
  // Stage-2 (preflight) refusals: the preflight block and the launcher's session checks answer the
  // person-must-act exit today, and their words name the act (fix the profile, finish a prerequisite,
  // resolve which install this is). A missing Region is missing input before the command starts (usage);
  // a hub stack still settling is wait-and-rerun (retry).
  CREDENTIALS_REGION: "usage",
  BASE_UPDATE_FIRST: "human",
  BASE_UPDATE_INSTALL_ID: "human",
  BASE_UPDATE_NO_STACK: "human",
  BASE_UPDATE_ORG_SCOPE: "human",
  CALLER: "human",
  EXPECTED_ACCOUNT_MISMATCH: "human",
  EXPECTED_PARTITION_MISMATCH: "human",
  CREDENTIALS: "human",
  CREDENTIALS_FORMAT: "human",
  HUB_PLAN_UNVERIFIED: "human",
  HUB_STACK_UNVERIFIED: "human",
  INSTALLER_MFA_CODE_REFUSED: "human",
  INSTALLER_MFA_SOURCE_KEY: "human",
  INSTALLER_ROLE: "human",
  INSTALL_ID_NOT_IN_BASE: "human",
  INSTALL_ID_NO_BASE: "human",
  INSTALL_ID_PREDATES: "human",
  INSTALL_ID_SPLIT: "human",
  INSTALL_ID_UNREAD: "human",
  LAMBDA_CONCURRENCY: "human",
  ORG_NOT_MANAGEMENT: "human",
  REUSE_ENDPOINT_IDS_NAMES_S3: "human",
  SETUP_SESSION_TOO_SHORT: "human",
  SOURCE_IDENTITY: "human",
  UPGRADE_NOT_ABOVE: "human",
  UPGRADE_ORG_SCOPE: "human",
  UPGRADE_RUNNING_UNVERIFIED: "human",
  HUB_DEPLOY_NOT_SETTLED: "retry",
  // After-approval refusals of the base update and the bootstrap: refused act states whose words ask a
  // person to read the change set, re-plan, re-approve or repair the estate before the resume can pass
  // (human); a busy deployment or an unsettled stack whose whole next step is to run it again (retry);
  // template or archive bytes that differ from the signed release, a release the signed index will not
  // have, and a founding that is already closed (terminal).
  BASE_UPDATE_CHANGE_REFUSED: "human",
  BASE_UPDATE_CHANGE_SET_FAILED: "human",
  BASE_UPDATE_DOWNGRADE: "human",
  BASE_UPDATE_FAILED: "human",
  BASE_UPDATE_GATE_NOT_STOCKED: "human",
  BASE_UPDATE_GENESIS_UNREAD: "human",
  BASE_UPDATE_NOT_ADMIN_STACK: "human",
  BASE_UPDATE_PARAMETERS_CHANGED: "human",
  BASE_UPDATE_PLAN_CHANGED: "human",
  BASE_UPDATE_SCOPE_UNREAD: "human",
  BASE_UPDATE_TEMPLATE_REFUSED: "human",
  BOOTSTRAP_ACCOUNT_HELD: "human",
  BOOTSTRAP_APPROVAL_EXPIRED: "human",
  BOOTSTRAP_CHANGE_SET_FAILED: "human",
  BOOTSTRAP_CHANGE_SET_ORIGIN_UNREAD: "human",
  BOOTSTRAP_CHANGE_SET_UNREAD: "human",
  BOOTSTRAP_CREATE_ORIGIN_CHANGED: "human",
  BOOTSTRAP_DEPLOYMENT_OUTSIDE_PLAN: "human",
  BOOTSTRAP_FOLLOW_REFUSED: "human",
  BOOTSTRAP_LOG_POLICY: "human",
  BOOTSTRAP_OUTPUT_UNREAD: "human",
  BOOTSTRAP_PARAM_MISMATCH: "human",
  BOOTSTRAP_PASS_ROLE_REFUSED: "human",
  BOOTSTRAP_POOL_PROTECTION: "human",
  BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH: "human",
  BOOTSTRAP_SEAL_REFUSED: "human",
  BOOTSTRAP_STACK_CHANGED: "human",
  BOOTSTRAP_STACK_FAILED: "human",
  BOOTSTRAP_STACK_HELD: "human",
  BOOTSTRAP_STACK_REFUSED: "human",
  BOOTSTRAP_UPDATE_READ_UNAVAILABLE: "human",
  BOOTSTRAP_ZONE_TTL: "human",
  BASE_UPDATE_DEPLOY_BUSY: "retry",
  BASE_UPDATE_NOT_SETTLED: "retry",
  BOOTSTRAP_UPDATE_CLEANUP_UNVERIFIED: "retry",
  BOOTSTRAP_UPDATE_INCONCLUSIVE: "retry",
  BOOTSTRAP_FOUNDING_CLOSED: "terminal",
  BOOTSTRAP_NOT_INLINE: "terminal",
  BOOTSTRAP_NOT_IN_BUCKET: "terminal",
  BOOTSTRAP_RELEASE_INELIGIBLE: "terminal",
  BOOTSTRAP_RELEASE_UNVERIFIED: "terminal",
  BOOTSTRAP_TEMPLATE_MISMATCH: "terminal",
  BOOTSTRAP_TEMPLATE_TAMPERED: "terminal",
  BOOTSTRAP_TEMPLATE_URL_MISMATCH: "terminal",
  BOOTSTRAP_ZIP_MISMATCH: "terminal",
  BOOTSTRAP_ZIP_TAMPERED: "terminal",
  // The gate's, the edge's and the EKS network's after-approval refusals. The retry set is the gate's
  // own pending list (writerPending in src/gate/codes.ts: an incomplete operation or an unavailable
  // observation, asked again) and the edge stack that has not settled; the terminal set is chart, code
  // and template material that does not match the signed release, an unwitnessed index, and requests
  // this build cannot serve at all. The rest name a person's act: read with footprint, re-plan, adopt,
  // install a cluster prerequisite, remove a foreign manager, delegate the DNS.
  ...classed("retry", [
    "EDGE_NOT_SETTLED EDGE_UNREAD GATE_ADOPT_HEALTH_UNPROVEN GATE_ATTEMPT_UNKNOWN",
    "GATE_ATTEMPT_UNRECORDED GATE_BELL_QUEUED GATE_DEPLOY_NOT_SETTLED GATE_EXECUTE_PENDING",
    "GATE_FOLD_DEGRADED GATE_KUBE_DRIFT GATE_KUBE_ESO_NOT_READY GATE_KUBE_ESO_NOT_RECONCILING",
    "GATE_KUBE_LBC_NOT_RECONCILING GATE_KUBE_LBC_WEBHOOK_UNREACHABLE GATE_KUBE_ROLLOUT_PENDING",
    "GATE_PARAM_NOT_READ GATE_STACK_IN_PROGRESS GATE_STACK_STUCK REGION_READ_FAILED",
  ]),
  ...classed("unchanged", ["GATE_ALREADY_CURRENT"]),
  ...classed("terminal", [
    "GATE_ADOPT_DIGEST_EVIDENCE_MISSING GATE_CHART_MISMATCH GATE_CODE_MISMATCH",
    "GATE_DOOR_ADDRESS_MISMATCH GATE_INDEX_EXPIRED GATE_INDEX_FORKED GATE_INDEX_ROLLBACK",
    "GATE_INDEX_UNWITNESSED GATE_LOCAL_AFTER_GENESIS GATE_MANIFEST_DISAGREES GATE_OBJECT_ENCRYPTED",
    "GATE_OP_UNAVAILABLE GATE_PARAM_UNCLASSED GATE_READBACK_MISMATCH GATE_RELEASE_REVOKED",
    "GATE_RELEASE_UNSIGNED GATE_REQUEST_INVALID GATE_ROOT_CHAIN GATE_SEAL_DRIFT",
    "GATE_STAGE_UNPROVED GATE_TEMPLATE_FOREIGN GATE_TEMPLATE_MISMATCH GATE_TEMPLATE_SHAPE",
    "GATE_TEMPLATE_UNDELIVERABLE GATE_ZIP_VERSION_UNSIGNABLE",
  ]),
  ...classed("human", [
    "DNS_DELEGATION_PENDING EDGE_ABSENT EDGE_APPLIER_APPROVAL_REQUIRED EDGE_CHANGE_SET_FAILED",
    "EDGE_DELEGATION_UNREAD EDGE_DID_NOT_SETTLE EDGE_EXTRA_CHANGE EDGE_GUARD_REFUSED",
    "EDGE_NOT_CONFIRMED EDGE_REFUSED EDGE_STEP_FAILED EDGE_STILL_DELEGATED EDGE_STILL_THERE",
    "EKS_CONSOLE_TARGET_UNREACHABLE EKS_HANDS_API_UNREACHABLE EKS_NETWORK_ADMIN EKS_NETWORK_CHANGED",
    "BOOTSTRAP_AUDIT_REFUSED EKS_NETWORK_GROUPS_REMAIN EKS_NETWORK_IN_USE EKS_NETWORK_REMOVAL_PENDING",
    "EKS_NETWORK_REMOVAL_UNVERIFIED EKS_NETWORK_REPLACED EKS_NETWORK_REVIEW EKS_NETWORK_RULE_MISSING",
    "EKS_NETWORK_SCOPE_CHANGED EKS_NETWORK_UNREAD EKS_NETWORK_UNVERIFIED EKS_NODE_API_UNREACHABLE",
    "BOOTSTRAP_TEMPLATE_UNREAD ENDPOINT_DNS_TAKEN GATE_ABSENT GATE_ADOPTION_UNSIGNED GATE_ADOPT_ROLLED_BACK",
    "GATE_ADOPT_UNHEALTHY GATE_ALIAS_UNREAD GATE_ANSWER_INVALID GATE_BASE_ADMIN_ACT",
    "GATE_BOOTSTRAP_CLOSED GATE_CHANGES_UNREAD GATE_CHANGE_SET_FAILED GATE_CHANGE_UNDECLARABLE",
    "GATE_CHANGE_UNDECLARED GATE_DECOMMISSION_IN_FORCE GATE_DEPLOY_WINDOW_REFUSED GATE_DOOR_ADDRESS_TAKEN",
    "GATE_DOOR_CREATE_REFUSED GATE_DOOR_IDENTITY_CONFLICT GATE_DOOR_MAIL_FAILED GATE_DOOR_RESEND_FAILED",
    "GATE_DOOR_USERNAME_TAKEN GATE_DRIFT GATE_KUBE_FOREIGN_MANAGER GATE_KUBE_PLAN_FOREIGN GATE_KUBE_PREREQUISITE",
    "GATE_KUBE_REFUSED GATE_KUBE_RENDER GATE_KUBE_ROLLOUT_STALLED GATE_KUBE_UNAVAILABLE GATE_KUBE_UNDECLARED",
    "GATE_NEEDS_ADOPTION GATE_NEEDS_DEFEND GATE_NEEDS_DEFEND_LICENSE GATE_NO_CHANGES",
    "GATE_ORG_ADMIN_ACT GATE_PAGER_RECIPIENT_REQUIRED GATE_PARAM_CONFLICT GATE_PARAM_NEW",
    "GATE_PARAM_PREREQUISITE GATE_PARAM_REAPPROVAL_INVALID GATE_PARAM_TRANSITION GATE_PARAM_UNSIGNED",
    "GATE_PARAM_UNSUPPORTED GATE_PLAN_REFUSED GATE_PLAN_STALE GATE_PLAN_UNKNOWN",
    "GATE_READBACK_DENIED GATE_READBACK_EXISTS GATE_READBACK_NO_GENESIS GATE_RECOVERY_FAILED",
    "GATE_RELEASE_CANDIDATE GATE_RELEASE_UNKNOWN GATE_SNS_SUBSCRIPTION_DECLINED",
    "GATE_STACK_FAILED_CREATE GATE_STACK_NEEDS_DELETE GATE_STACK_UNKNOWN GATE_STAGE_SUPERSEDED",
    "GATE_STAGE_UNWRITTEN GATE_TOO_OLD GATE_TRANSPORT_ABSENT GATE_UPGRADE_SCHEMA MODEL_NOT_CALLABLE ROLLBACK_SCHEMA",
  ]),
  // The remaining after-approval families: decoys, the whole-run go checks, the organisation handoff
  // and door, the hub, removal, rollback and upgrade. Bad decoy input created nothing (usage); an
  // unknown CloudFormation outcome, an unsettled upgrade observation and a stack still in progress
  // are run again to read what happened (retry); changed, tampered or regressed signed material and
  // an upgrade lane the adoption will not allow cannot continue (terminal); the rest name a person's
  // act: approve, sign, re-plan, read the stack, stock the image, fix the pool, fix the bundle.
  EMBERS_BAD_INPUT: "usage",
  AFTER_UNINSTALL_JOURNAL: "human",
  AFTER_UNINSTALL_UNREAD: "human",
  COGNITO_PROTECTION_DRIFT: "human",
  COGNITO_PROTECTION_READBACK: "human",
  COGNITO_SETTINGS_IDENTITY: "human",
  EMBERS_ALREADY_RECORDED: "human",
  EMBERS_CREATE_FAILED: "human",
  EMBERS_NOT_CONFIRMED: "human",
  EMBERS_NO_HUB: "human",
  EMBERS_PARTIAL: "human",
  EMBERS_SAMPLING_FAILED: "human",
  EMBERS_SECRET_UNREADABLE: "human",
  EMBERS_SECRET_WRITE_FAILED: "human",
  EMBERS_SESSION_UNREAD: "human",
  EMBERS_TOO_FEW_SAMPLES: "human",
  FOOTPRINT_NO_HUB: "human",
  GO_APPROVAL_EXPIRED: "human",
  GO_CONTROLLER_ACCOUNT_MISSING: "human",
  GO_CONTROLLER_BASELINE_MISSING: "human",
  GO_CONTROLLER_IDENTITY_AMBIGUOUS: "human",
  GO_CONTROLLER_IDENTITY_UNREAD: "human",
  GO_EXECUTION_IDENTITY_UNREAD: "human",
  GO_PREFLIGHT_CHANGED: "human",
  HANDOFF_BAD_NAME: "human",
  HANDOFF_DUPLICATE: "human",
  HANDOFF_NO_GENESIS: "human",
  HANDOFF_NO_INDEX: "human",
  HANDOFF_NO_ORGANISATION: "human",
  HANDOFF_NO_RELEASE: "human",
  HANDOFF_NO_ROOTS: "human",
  HANDOFF_RECORDS_GAP: "human",
  HUB_APPLY_UNVERIFIED: "human",
  HUB_PLAN_STALE: "human",
  HUB_UPDATE_UNVERIFIED: "human",
  INSTALLER_ASSUME: "human",
  INSTALLER_MFA_TRUST: "human",
  INSTALL_SERVICE_NOT_CREATED: "human",
  NOT_DECLARED: "human",
  ORG_CHANGE_SET_FAILED: "human",
  ORG_DID_NOT_SETTLE: "human",
  ORG_EXTRA_CHANGE: "human",
  ORG_NOT_CONFIRMED: "human",
  ORG_REFUSED: "human",
  ORG_STACK_ABSENT: "human",
  ORG_UNREAD: "retry",
  PROXY_DENIED: "human",
  REGISTRY_READBACK_MISMATCH: "human",
  RELEASE_IMAGE_MISSING: "human",
  RETIRE_PROGRESS_UNCHECKED: "human",
  RETIRE_STACK_DIGEST_MISMATCH: "human",
  ROLLBACK_BELOW_FLOOR: "human",
  ROLLBACK_NOT_BELOW: "human",
  SETUP_APPLIER_APPROVAL_REQUIRED: "human",
  UNINSTALL_AFTER_HUB: "human",
  UNINSTALL_NOT_APPROVED: "human",
  UNINSTALL_NOT_READ: "human",
  UNINSTALL_NOT_SIGNED: "human",
  UNINSTALL_PROGRESS_UNWRITTEN: "human",
  UNINSTALL_PROOF_FAILED: "human",
  UNINSTALL_PROOF_NOT_READ: "human",
  UNINSTALL_REFUSED: "human",
  UNINSTALL_SESSION_EXPIRED: "human",
  UNINSTALL_STEP_FAILED: "human",
  UPGRADE_SCOPE_UNREAD: "human",
  CFN_OUTCOME_UNKNOWN: "retry",
  ORG_STACK_NOT_SETTLED: "retry",
  UPGRADE_ROLLOUT_UNSETTLED: "retry",
  HANDOFF_RECORD_INVALID: "terminal",
  ORG_DOOR_NOT_IN_TEMPLATE: "terminal",
  REGISTRY_BLOB_CHANGED: "terminal",
  REGISTRY_MANIFEST_INVALID: "terminal",
  RELEASE_FILE_CHANGED: "terminal",
  RELEASE_IMAGE_INTEGRITY: "terminal",
  RELEASE_OBJECT_TAMPERED: "terminal",
  RELEASE_STOCK_INPUT: "terminal",
  RETIRE_PROGRESS_REGRESSION: "terminal",
  UPGRADE_LANE_UNSAFE: "terminal",
} as const satisfies Record<string, StopClass>;

export interface RunOutcome {
  state: RunState;
  self_drift: boolean;
}

export function exitCodeForRun(outcome: RunOutcome): ExitCode {
  switch (outcome.state) {
    case "FAILED":
    case "FAILED_POST":
      return ExitCode.FAILED;
    case "COMPLETE":
      return outcome.self_drift ? ExitCode.SELF_DRIFT : ExitCode.OK;
    case "PARTIAL":
      return outcome.self_drift ? ExitCode.SELF_DRIFT : ExitCode.PARTIAL;
    case "DEGRADED":
      return outcome.self_drift ? ExitCode.SELF_DRIFT : ExitCode.DEGRADED;
  }
}

// A tick's two sweeps: a failed full sweep answers 1, then drift in either answers 70.
export function tickOutcome(full: RunOutcome, log: RunOutcome | undefined): RunOutcome {
  const f = exitCodeForRun(full);
  if (log === undefined || f === ExitCode.FAILED || f === ExitCode.SELF_DRIFT) return full;
  const l = exitCodeForRun(log);
  return l === ExitCode.SELF_DRIFT || (f === ExitCode.OK && l !== ExitCode.OK) ? log : full;
}

export type StopCode = keyof typeof STOP_CLASSES;

export function isStopCode(code: string): code is StopCode {
  return Object.hasOwn(STOP_CLASSES, code);
}

export const LAUNCHER_DEFAULT_STOP_CLASS: StopClass = "terminal";

export function launcherStopExit(code: string): ExitCode {
  return exitCodeForStopClass(isStopCode(code) ? STOP_CLASSES[code] : LAUNCHER_DEFAULT_STOP_CLASS);
}
