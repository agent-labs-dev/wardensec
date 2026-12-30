import { GATE_CODES } from "../gate/api.js";
import type { ContractMetric, ObsContract } from "../obs/contract.js";

function gateMetric(
  otel: string,
  help: string,
  metric_name: string,
  readers: ContractMetric["readers"] = ["dashboard"],
): ContractMetric {
  return {
    otel,
    kind: "counter",
    unit: "{call}",
    labels: [],
    family: "detail",
    oracleSafe: false,
    help,
    source: { kind: "emf", group: "/wardensec/gate", guarded: false, namespace: "Wardensec/Gate", metric_name },
    readers,
    producer: "src/gate/handler.ts",
  };
}

function egressMetric(
  otel: string,
  unit: ContractMetric["unit"],
  labels: ContractMetric["labels"],
  help: string,
): ContractMetric {
  return {
    otel,
    kind: "counter",
    unit,
    labels,
    family: "detail",
    oracleSafe: false,
    help,
    source: { kind: "listener", component: "egress" },
    readers: ["dashboard"],
    producer: "src/egress/proxy.ts",
  };
}

export const CONTRACT = {
  subsystem: "distribution",
  // the install gate's embedded counts, in its own log group, which more than one principal can write:
  // dashboards only, never an alarm, a health check, a verdict or a service level.
  metrics: [
    gateMetric("wardensec.gate.answered", "Requests the install service answered.", "GateAnswered"),
    gateMetric("wardensec.gate.refused", "Requests the install service refused.", "GateRefused"),
    // A reconcile's drift, one per parameter reset; wardensec-gate-reconcile-drift pages on it as a presence alarm
    // (forged points can page, never silence it).
    gateMetric(
      "wardensec.gate.reconcile_drift",
      "Stack parameters the install service's reconcile found changed outside it and reset.",
      "ReconcileDrift",
      ["dashboard", "alarm_presence"],
    ),
    // wardensec-gate-bell-refusing and wardensec-gate-sweep-refusing page on these as presence alarms.
    gateMetric(
      "wardensec.gate.bell_refused",
      "Reconcile runs the install service refused (it could not read or fold the ledger).",
      "GateBellRefused",
      ["dashboard", "alarm_presence"],
    ),
    gateMetric(
      "wardensec.gate.sweep_refused",
      "Hourly check the install service refused, or that could not revert an expired time-boxed value.",
      "GateSweepRefused",
      ["dashboard", "alarm_presence"],
    ),
    // wardensec-gate-bootstrap-narrowed pages on it as a presence alarm.
    gateMetric(
      "wardensec.gate.bootstrap_close_failed",
      "Failed attempts to close an expired bootstrap marker after the first signature.",
      "BootstrapCloseFailed",
      ["dashboard", "alarm_presence"],
    ),
    // wardensec-gate-fold-failed pages on it as a presence alarm.
    gateMetric(
      "wardensec.gate.fold_failed",
      "Invocations an install service function's catch-all answered: its configuration, ports or operation threw.",
      "GateFoldFailed",
      ["dashboard", "alarm_presence"],
    ),
    // wardensec-gate-cluster-record-refused pages on it as a presence alarm.
    gateMetric(
      "wardensec.gate.cluster_record_refused",
      "Writes of the install service's cluster record (endpoint and CA) that the release bucket refused.",
      "ClusterRecordRefused",
      ["dashboard", "alarm_presence"],
    ),
    // wardensec-gate-base-admin-pending pages on a whole day of these.
    gateMetric(
      "wardensec.gate.base_admin_pending",
      "Signed wardensec-base values each reconcile found still waiting on the AWS administrator's own update.",
      "BaseAdminActPending",
      ["dashboard", "alarm_presence"],
    ),
    // a bell or sweep ring that found the deploy window attached with no live lease past an hour;
    // wardensec-gate-deploy-window-stale pages on it as a presence alarm.
    gateMetric(
      "wardensec.gate.deploy_window_stale",
      "Reconcile-trigger and scheduled-check runs that found the deploy window attached with no live lease for more than an hour.",
      "DeployWindowStale",
      ["dashboard", "alarm_presence"],
    ),
    // The egress proxy's counts, kept by src/egress/proxy.ts since the pod started: connections that reached an
    // allowlisted host by host class and outcome, bytes by class and direction. Its 9465 listener exposes them.
    egressMetric(
      "wardensec.egress.connects",
      "{call}",
      ["host_class", "outcome"],
      "Connections through the egress proxy.",
    ),
    egressMetric("wardensec.egress.bytes", "By", ["host_class", "direction"], "Bytes through the egress proxy."),
  ],
  // The install gate's closed refusal codes, among them GATE_MANIFEST_DISAGREES and the rollback codes
  // ROLLBACK_BELOW_FLOOR and ROLLBACK_SCHEMA.
  enums: { GateCode: GATE_CODES },
  steps: [],
  records: [],
  // The run's re-check of the created S3 path; a workload in the estate places the interface it names.
  self_codes: [
    { code: "VPCE_PATH_FOREIGN_INTERFACE", band: "high", runbook: "R-01", owner_channel: "page", oracleSafe: false },
  ],
  witness_codes: [],
  health: [],
  // The launch helper and the setup responder, the release's two Lambda functions (src/install/contract.ts
  // LAMBDA_ENTRIES). Both log through obsLine: codes, counts and closed members, never an estate string.
  log_events: [
    "launch.request.received",
    "launch.request.refused",
    "launch.aws.failed",
    "launch.edge.polled",
    "launch.response",
    "launch.response.unsent",
    "install.request.served",
    "install.request.refused",
    "install.request.failed",
    // the install gate's four functions, through obsLine (src/gate/handler.ts).
    "install_gate.answered",
    "install_gate.refused",
    "install_gate.kube_ownership",
    // A reconcile's drift, the parameter's name from the closed list.
    "install_gate.drift",
    "install_gate.param_not_read",
    // A post-genesis close left an expired marker at yes.
    "install_gate.bootstrap_close_failed",
    "install_gate.bootstrap_expiry_notice_failed",
    "install_gate.bootstrap_expiry_notice_skipped",
    "install_gate.sweep_refused",
    // a reconcile still found signed wardensec-base values waiting on the administrator; fixed words only.
    "install_gate.base_admin_pending",
    // a deploy window attached with no live lease past an hour: each marked stack still in progress or not read, by
    // its family from the closed list and its Region, or none of them, which means the detach is failing.
    "install_gate.deploy_window_stale",
    // a bell ring could not read or set a deployed stack's stack policy: each such stack by its family from the closed
    // list and its Region.
    "install_gate.stack_policy_failed",
    // a function's catch-all answered: the stage, the error's class, its AWS service, code and HTTP status, closed.
    "install_gate.fold_failed",
    // a GATE_FOLD_DEGRADED over a fold that answered: its closed cause and the commitment sha256 prints.
    "install_gate.fold_degraded",
    // Applier functions (src/applier/entry.ts, src/applier/log.ts).
    "applier.answered",
    "applier.failed",
    // Egress proxy (src/egress/proxy.ts, src/cli/egress.ts): minute rollups for tunnels/refusals, plus startup line.
    "egress.allowed",
    "egress.refused",
    "egress.listening",
  ],
  console_routes: ["/sign-in/passkey", "/sign-in/passkey/return", "/sign-in-help"],
} as const satisfies ObsContract;
