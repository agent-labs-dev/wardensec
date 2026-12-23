import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { BUCKETS, CATALOG, METRIC_UNITS, type MetricDef, metricDef } from "./catalog.js";
import { isLabelKey, LABEL_KEYS, OPT_IN_KEYS, type OptIn } from "./labels.js";
import {
  EMF_DIMENSION_OVERRIDES,
  EMF_NAMESPACE,
  emfDimension,
  emfName,
  isEpochGauge,
  metricNames,
  otlpName,
  promLabelName,
  promName,
  promSeriesNames,
} from "./names.js";

// Names are derived, never written twice (.1). This file pins the derivation: the grammar on synthetic entries, and the
// whole catalogue against the Prometheus names the design lists in 3.3.3, both ways.

const ORACLE_TEST = fileURLToPath(new URL("./oracle.test.ts", import.meta.url));

// Every Prometheus name in the design's metric tables, typed from the design, not from the code.
const DESIGN_PROM_NAMES = [
  // liveness
  "wardensec_build_info",
  "wardensec_up",
  "wardensec_obs_projection_age_seconds",
  "wardensec_telemetry_age_seconds",
  "wardensec_run_last_finished_timestamp_seconds",
  "wardensec_run_last_complete_timestamp_seconds",
  "wardensec_run_interval_seconds",
  "wardensec_run_last_state",
  "wardensec_runs_total",
  "wardensec_runs_died_total",
  "wardensec_receipt_coverage_ratio",
  "wardensec_chain_ok",
  "wardensec_witness_statement_age_seconds",
  "wardensec_witness_integrity_ok",
  "wardensec_license_state",
  "wardensec_license_expiry_timestamp_seconds",
  "wardensec_health_status",
  "wardensec_health_driver",
  "wardensec_slo_ratio",
  "wardensec_slo_budget_remaining",
  "wardensec_slo_target_ratio",
  "wardensec_obs_start_time_seconds",
  "wardensec_obs_read_errors_total",
  "wardensec_obs_label_refused_total",
  "wardensec_scrapes_total",
  // process
  "wardensec_process_up",
  "wardensec_process_heap_used_bytes",
  "wardensec_eventloop_lag_seconds",
  "wardensec_process_start_time_seconds",
  // detail
  "wardensec_run_last_duration_seconds",
  "wardensec_run_boot_delay_seconds",
  "wardensec_step_last_duration_seconds",
  "wardensec_step_last_wall_ratio",
  "wardensec_step_outcomes_total",
  "wardensec_memory_peak_bytes",
  "wardensec_memory_limit_bytes",
  "wardensec_receipts",
  "wardensec_collector_cells",
  "wardensec_collector_last_duration_seconds",
  "wardensec_collector_api_calls_total",
  "wardensec_collector_bytes_total",
  "wardensec_collector_errors_total",
  "wardensec_ratelimit_wait_seconds_total",
  "wardensec_api_throttles_total",
  "wardensec_queue_depth",
  "wardensec_event_family_observed",
  "wardensec_freshness_seconds",
  "wardensec_model_state",
  "wardensec_model_calls_total",
  "wardensec_model_latency_seconds",
  "wardensec_model_tokens_total",
  "wardensec_model_cost_reported_usd_total",
  "wardensec_model_spend_day_usd",
  "wardensec_model_spend_cap_usd",
  "wardensec_canary_planted_total",
  "wardensec_canary_hits_total",
  "wardensec_gate_discards_total",
  "wardensec_claims_total",
  "wardensec_budget_used_ratio",
  "wardensec_graph_jewels",
  "wardensec_self_codes_open",
  "wardensec_alarm_state",
  "wardensec_alarm_state_read_timestamp_seconds",
  "wardensec_witness_check",
  "wardensec_witness_open_alarms",
  "wardensec_witness_placement",
  "wardensec_delivery_last",
  "wardensec_export_last_delivered_timestamp_seconds",
  "wardensec_export_backlog_records",
  "wardensec_http_requests_total",
  "wardensec_http_request_duration_seconds",
  "wardensec_egress_connects_total",
  "wardensec_egress_bytes_total",
  // the notary's two embedded counts, added to the design's list.
  "wardensec_notary_refused_total",
  "wardensec_notary_written_total",
  // the install gate's two embedded counts.
  "wardensec_gate_answered_total",
  "wardensec_gate_refused_total",
  // A reconcile's drift, one per parameter reset; a presence alarm pages on it.
  "wardensec_gate_reconcile_drift_total",
  // (B13): a refused bell and a refused sweep, each paged on by its own presence alarm.
  "wardensec_gate_bell_refused_total",
  "wardensec_gate_sweep_refused_total",
  // A failed close after genesis feeds the bootstrap presence alarm.
  "wardensec_gate_bootstrap_close_failed_total",
  // the release bucket refused the gate's cluster record; a presence alarm pages on it.
  "wardensec_gate_cluster_record_refused_total",
  // a gate function's catch-all answered; a presence alarm pages on the first.
  "wardensec_gate_fold_failed_total",
  // signed wardensec-base values still waiting on the administrator; a presence alarm pages on a day of them.
  "wardensec_gate_base_admin_pending_total",
  // a deploy window left attached with no live lease past an hour; a presence alarm pages on it.
  "wardensec_gate_deploy_window_stale_total",
  "wardensec_sign_outcomes_total",
  "wardensec_scope_cell_ok",
  // estate
  "wardensec_findings_open",
  "wardensec_findings_opened_total",
  "wardensec_findings_resolved_total",
  "wardensec_time_to_detect_seconds",
  "wardensec_time_to_resolve_seconds",
  "wardensec_exposure_open",
  "wardensec_attack_paths_open",
  "wardensec_technique_coverage",
  "wardensec_rule_precision_ratio",
  // defend
  "wardensec_defend_armed",
  "wardensec_defend_paused",
  "wardensec_defend_tick_age_seconds",
  "wardensec_defend_acts_live",
  "wardensec_defend_acts_total",
  "wardensec_defend_time_to_contain_seconds",
  // the lane's counts, queue age and hits, and the call-to-plan segments.
  "wardensec_lane_events_total",
  "wardensec_lane_event_age_seconds",
  "wardensec_lane_hits_total",
  "wardensec_defend_call_to_plan_seconds",
  // the contain timeline's promised figures.
  "wardensec_defend_detect_to_plan_seconds",
  "wardensec_defend_sign_to_now_tranche_seconds",
  "wardensec_standing_order_matches_total",
];

// The labels the design gives each metric, keyed by Prometheus name. `wardensec_chain_ok` lists the liveness tuples;
// the `defend` chain is the defend family's.
const DESIGN_LABELS: Record<string, readonly string[]> = {
  wardensec_build_info: ["version", "release", "digest"],
  wardensec_telemetry_age_seconds: ["profile"],
  wardensec_run_last_finished_timestamp_seconds: ["profile"],
  wardensec_run_last_complete_timestamp_seconds: ["profile"],
  wardensec_run_interval_seconds: ["profile"],
  wardensec_run_last_state: ["profile", "state"],
  wardensec_runs_total: ["profile", "state", "trigger"],
  wardensec_runs_died_total: ["profile", "cause"],
  wardensec_receipt_coverage_ratio: ["profile"],
  wardensec_chain_ok: ["chain"],
  wardensec_license_state: ["license_state"],
  wardensec_health_status: ["verdict"],
  wardensec_health_driver: ["driver"],
  wardensec_slo_ratio: ["slo", "window"],
  wardensec_slo_budget_remaining: ["slo", "window"],
  wardensec_slo_target_ratio: ["slo"],
  wardensec_obs_start_time_seconds: ["component"],
  wardensec_obs_read_errors_total: ["reason"],
  wardensec_scrapes_total: ["scraper"],
  wardensec_process_up: ["component"],
  wardensec_process_heap_used_bytes: ["component"],
  wardensec_eventloop_lag_seconds: ["component"],
  wardensec_process_start_time_seconds: ["component"],
  wardensec_run_last_duration_seconds: ["profile"],
  wardensec_run_boot_delay_seconds: ["profile"],
  wardensec_step_last_duration_seconds: ["profile", "step"],
  wardensec_step_last_wall_ratio: ["profile", "step"],
  wardensec_step_outcomes_total: ["profile", "step", "outcome"],
  wardensec_memory_peak_bytes: ["profile", "kind"],
  wardensec_memory_limit_bytes: ["profile", "kind"],
  wardensec_receipts: ["profile", "status"],
  wardensec_collector_cells: ["collector", "status"],
  wardensec_collector_last_duration_seconds: ["collector"],
  wardensec_collector_api_calls_total: ["collector"],
  wardensec_collector_bytes_total: ["collector"],
  wardensec_collector_errors_total: ["collector", "error_class"],
  wardensec_ratelimit_wait_seconds_total: ["service"],
  wardensec_api_throttles_total: ["service"],
  wardensec_queue_depth: ["queue"],
  wardensec_event_family_observed: ["family", "family_outcome"],
  wardensec_freshness_seconds: ["source"],
  wardensec_model_state: ["model_state"],
  wardensec_model_calls_total: ["broker_status"],
  wardensec_model_tokens_total: ["direction"],
  wardensec_model_spend_cap_usd: ["period"],
  wardensec_canary_planted_total: ["canary_class"],
  wardensec_canary_hits_total: ["canary_class"],
  wardensec_gate_discards_total: ["gate"],
  wardensec_claims_total: ["claim_by", "claim_status"],
  wardensec_budget_used_ratio: ["budget"],
  wardensec_graph_jewels: ["complete"],
  wardensec_self_codes_open: ["band"],
  wardensec_alarm_state: ["alarm", "alarm_state"],
  wardensec_witness_check: ["witness_check", "witness_status"],
  wardensec_witness_open_alarms: ["band"],
  wardensec_witness_placement: ["placement"],
  wardensec_delivery_last: ["channel", "delivery"],
  wardensec_export_last_delivered_timestamp_seconds: ["sink"],
  wardensec_export_backlog_records: ["sink"],
  wardensec_http_requests_total: ["component", "route", "status_class"],
  wardensec_http_request_duration_seconds: ["component"],
  wardensec_egress_connects_total: ["host_class", "outcome"],
  wardensec_egress_bytes_total: ["host_class", "direction"],
  wardensec_notary_refused_total: [],
  wardensec_notary_written_total: [],
  wardensec_gate_answered_total: [],
  wardensec_gate_refused_total: [],
  wardensec_gate_reconcile_drift_total: [],
  wardensec_gate_bell_refused_total: [],
  wardensec_gate_sweep_refused_total: [],
  wardensec_gate_bootstrap_close_failed_total: [],
  wardensec_gate_cluster_record_refused_total: [],
  wardensec_gate_fold_failed_total: [],
  wardensec_gate_base_admin_pending_total: [],
  wardensec_gate_deploy_window_stale_total: [],
  wardensec_sign_outcomes_total: ["kind_class", "sign_outcome"],
  wardensec_scope_cell_ok: ["account", "region"],
  wardensec_findings_open: ["severity"],
  wardensec_findings_opened_total: ["severity"],
  wardensec_findings_resolved_total: ["severity"],
  wardensec_time_to_detect_seconds: ["severity"],
  wardensec_time_to_resolve_seconds: ["severity"],
  wardensec_exposure_open: ["exposure"],
  wardensec_attack_paths_open: ["certainty", "target"],
  wardensec_technique_coverage: ["tactic", "coverage"],
  wardensec_rule_precision_ratio: ["rule_id"],
  wardensec_defend_acts_live: ["class"],
  wardensec_defend_acts_total: ["action", "act_source", "act_outcome"],
  wardensec_defend_time_to_contain_seconds: ["act_source"],
  wardensec_lane_events_total: ["lane_outcome"],
  wardensec_lane_hits_total: ["lane_rule"],
  wardensec_defend_call_to_plan_seconds: ["lane_segment"],
  wardensec_defend_detect_to_plan_seconds: ["act_source"],
  wardensec_defend_sign_to_now_tranche_seconds: ["act_source"],
  wardensec_standing_order_matches_total: ["mode", "order"],
};

const def = (over: Partial<MetricDef> & Pick<MetricDef, "otel" | "kind" | "unit">): MetricDef => ({
  labels: [],
  family: "detail",
  oracleSafe: false,
  help: "A synthetic metric.",
  ...over,
});

describe("the Prometheus name grammar", () => {
  it("replaces dots with underscores and adds the unit suffix", () => {
    expect(promName(def({ otel: "wardensec.run.interval", kind: "gauge", unit: "s" }))).toBe(
      "wardensec_run_interval_seconds",
    );
    expect(promName(def({ otel: "wardensec.memory.peak", kind: "gauge", unit: "By" }))).toBe(
      "wardensec_memory_peak_bytes",
    );
    expect(promName(def({ otel: "wardensec.receipt.coverage", kind: "gauge", unit: "1" }))).toBe(
      "wardensec_receipt_coverage_ratio",
    );
    expect(promName(def({ otel: "wardensec.model.spend_day", kind: "gauge", unit: "USD" }))).toBe(
      "wardensec_model_spend_day_usd",
    );
  });

  it("adds no suffix for a unit in braces", () => {
    for (const unit of METRIC_UNITS.filter((u) => u.startsWith("{"))) {
      expect(promName(def({ otel: "wardensec.queue.depth", kind: "gauge", unit }))).toBe("wardensec_queue_depth");
    }
  });

  it("adds _total to a counter after the unit suffix, and never to a gauge or a histogram", () => {
    expect(promName(def({ otel: "wardensec.ratelimit.wait", kind: "counter", unit: "s" }))).toBe(
      "wardensec_ratelimit_wait_seconds_total",
    );
    expect(promName(def({ otel: "wardensec.model.cost_reported", kind: "counter", unit: "USD" }))).toBe(
      "wardensec_model_cost_reported_usd_total",
    );
    expect(promName(def({ otel: "wardensec.runs", kind: "counter", unit: "{run}" }))).toBe("wardensec_runs_total");
    expect(promName(def({ otel: "wardensec.model.latency", kind: "histogram", unit: "s" }))).toBe(
      "wardensec_model_latency_seconds",
    );
  });

  it("does not repeat a unit word the source name already ends with", () => {
    expect(promName(def({ otel: "wardensec.collector.bytes", kind: "counter", unit: "By" }))).toBe(
      "wardensec_collector_bytes_total",
    );
    expect(promName(def({ otel: "wardensec.step.seconds", kind: "gauge", unit: "s" }))).toBe("wardensec_step_seconds");
  });

  it("gives an epoch gauge _timestamp_seconds or _start_time_seconds", () => {
    const at = def({ otel: "wardensec.license.expiry_timestamp", kind: "gauge", unit: "s" });
    expect(isEpochGauge(at)).toBe(true);
    expect(promName(at)).toBe("wardensec_license_expiry_timestamp_seconds");
    const start = def({ otel: "wardensec.process.start_time", kind: "gauge", unit: "s" });
    expect(isEpochGauge(start)).toBe(true);
    expect(promName(start)).toBe("wardensec_process_start_time_seconds");
    expect(isEpochGauge(def({ otel: "wardensec.run.interval", kind: "gauge", unit: "s" }))).toBe(false);
  });

  it("refuses a source name outside its grammar, and an epoch name that is not a gauge in seconds", () => {
    for (const otel of [
      "wardensec",
      "Warden.up",
      "wardensec.Up",
      "wardensec..up",
      "wardensec.up.",
      "other.up",
      "wardensec.up\n",
      'wardensec.up"} 1',
      "wardensec.wardensec.up",
    ]) {
      expect(() => promName(def({ otel, kind: "gauge", unit: "{series}" })), JSON.stringify(otel)).toThrow();
    }
    expect(() => promName(def({ otel: "wardensec.run.last_timestamp", kind: "counter", unit: "s" }))).toThrow();
    expect(() => promName(def({ otel: "wardensec.run.last_timestamp", kind: "gauge", unit: "1" }))).toThrow();
    // A source name that already ends in _total would be written twice.
    expect(() => promName(def({ otel: "wardensec.runs_total", kind: "counter", unit: "{run}" }))).toThrow();
  });

  it("writes a histogram as its bucket, sum and count series", () => {
    expect(promSeriesNames(def({ otel: "wardensec.model.latency", kind: "histogram", unit: "s" }))).toEqual([
      "wardensec_model_latency_seconds_bucket",
      "wardensec_model_latency_seconds_sum",
      "wardensec_model_latency_seconds_count",
    ]);
    expect(promSeriesNames(def({ otel: "wardensec.up", kind: "gauge", unit: "{series}" }))).toEqual(["wardensec_up"]);
  });
});

describe("the embedded-metric and OTLP names", () => {
  it("use namespace Wardensec/Telemetry and the CamelCase source name without wardensec.", () => {
    expect(EMF_NAMESPACE).toBe("Wardensec/Telemetry");
    expect(emfName(def({ otel: "wardensec.run.last_duration", kind: "gauge", unit: "s" }))).toBe("RunLastDuration");
    expect(emfName(def({ otel: "wardensec.witness.statement_age_seconds", kind: "gauge", unit: "s" }))).toBe(
      "WitnessStatementAgeSeconds",
    );
    expect(emfName(def({ otel: "wardensec.step.seconds", kind: "gauge", unit: "s" }))).toBe("StepSeconds");
  });

  it("use CamelCase dimension names, and never a dimension named state or profile", () => {
    expect(emfDimension("profile")).toBe("Profile");
    expect(emfDimension("step")).toBe("Step");
    expect(emfDimension("collector")).toBe("Collector");
    expect(emfDimension("state")).toBe("RunState");
    expect(emfDimension("error_class")).toBe("ErrorClass");
    const dims = LABEL_KEYS.map(emfDimension);
    expect(new Set(dims).size).toBe(dims.length);
    for (const d of dims) {
      expect(d).toMatch(/^[A-Z][A-Za-z0-9]{0,254}$/);
    }
    expect(dims).not.toContain("state");
    expect(dims).not.toContain("profile");
    for (const k of Object.keys(EMF_DIMENSION_OVERRIDES)) expect(isLabelKey(k), k).toBe(true);
  });

  it("send OTLP under the source name itself", () => {
    expect(otlpName(def({ otel: "wardensec.runs", kind: "counter", unit: "{run}" }))).toBe("wardensec.runs");
  });

  it("keep the Prometheus label name equal to the key, and refuse the keys a scraper or encoder reserves", () => {
    for (const key of LABEL_KEYS) expect(promLabelName(key)).toBe(key);
    for (const reserved of ["le", "quantile", "job", "instance", "__name__", "__x", "other"]) {
      expect(isLabelKey(reserved), reserved).toBe(false);
    }
  });
});

describe("the catalog", () => {
  const prom = CATALOG.map(promName);

  it("derives exactly the Prometheus names the design lists, both ways", () => {
    expect([...prom].sort()).toEqual([...DESIGN_PROM_NAMES].sort());
  });

  it("gives every metric the labels the design lists", () => {
    for (const m of CATALOG) {
      expect([...m.labels], promName(m)).toEqual([...(DESIGN_LABELS[promName(m)] ?? [])]);
    }
  });

  it("has one entry per name in every wire format, and no name another's series can shadow", () => {
    const otel = CATALOG.map((m) => m.otel);
    const emf = CATALOG.map(emfName);
    expect(new Set(otel).size).toBe(otel.length);
    expect(new Set(prom).size).toBe(prom.length);
    expect(new Set(emf).size).toBe(emf.length);
    const written = CATALOG.flatMap(promSeriesNames);
    expect(new Set(written).size).toBe(written.length);
    for (const m of CATALOG) {
      const others = new Set(CATALOG.filter((o) => o !== m).flatMap(promSeriesNames));
      for (const suffix of ["_bucket", "_sum", "_count", "_total", "_created", "_info"]) {
        expect(others.has(`${promName(m)}${suffix}`), `${promName(m)}${suffix}`).toBe(false);
      }
    }
  });

  it("keeps every derived name inside its wire grammar", () => {
    for (const m of CATALOG) {
      const n = metricNames(m);
      expect(n.otel).toMatch(/^wardensec(\.[a-z0-9_]+)+$/);
      expect(n.prom).toMatch(/^wardensec_[a-z0-9]+(_[a-z0-9]+)*$/);
      expect(n.emf).toMatch(/^[A-Z][A-Za-z0-9]{0,254}$/);
      expect(metricDef(m.otel)).toBe(m);
    }
  });

  it("closes every label key, once per metric, and states the opt-in its opt-in keys need", () => {
    const optInOf = new Map<string, OptIn>();
    for (const [optIn, keys] of Object.entries(OPT_IN_KEYS) as [OptIn, readonly string[]][]) {
      for (const k of keys) optInOf.set(k, optIn);
    }
    for (const m of CATALOG) {
      for (const k of m.labels) expect(isLabelKey(k), `${m.otel} ${k}`).toBe(true);
      expect(new Set(m.labels).size, m.otel).toBe(m.labels.length);
      const needs = new Set(m.labels.flatMap((k) => optInOf.get(k) ?? []));
      expect(needs.size, m.otel).toBeLessThanOrEqual(1);
      expect(m.optIn, m.otel).toBe([...needs][0]);
    }
  });

  it("gives buckets to histograms only, from the shared sets, ascending", () => {
    for (const m of CATALOG) {
      if (m.kind === "histogram") {
        expect(m.buckets, m.otel).toBeDefined();
        expect(m.unit, m.otel).toBe("s");
      } else {
        expect(m.buckets, m.otel).toBeUndefined();
      }
    }
    for (const set of Object.values(BUCKETS)) {
      expect(set.length).toBeGreaterThan(0);
      set.forEach((b, i) => {
        expect(b).toBeGreaterThan(i === 0 ? 0 : (set[i - 1] ?? 0));
      });
    }
  });

  it("writes each help text as one constant sentence", () => {
    for (const m of CATALOG) expect(m.help, m.otel).toMatch(/^[A-Z][^\n"\\{}]{0,198}\.$/);
  });

  it("claims oracleSafe nowhere while the oracle test does not exist, and never in the defend family", () => {
    const claimed = CATALOG.filter((m) => m.oracleSafe).map((m) => m.otel);
    if (!existsSync(ORACLE_TEST)) expect(claimed).toEqual([]);
    expect(CATALOG.filter((m) => m.family === "defend" && m.oracleSafe)).toEqual([]);
  });

  it("keeps the defend chain out of the default-visible chain gauge", () => {
    const chain = metricDef("wardensec.chain_ok");
    expect(chain?.family).toBe("liveness");
    const tuples = [...(chain?.validTuples?.({ accounts: 1, regions: 1, clusters: 1 }) ?? [])];
    expect(tuples.map((t) => t[0])).toEqual(["run_full", "run_log", "authority"]);
  });

  it("is frozen", () => {
    expect(Object.isFrozen(CATALOG)).toBe(true);
    for (const m of CATALOG) {
      expect(Object.isFrozen(m)).toBe(true);
      expect(Object.isFrozen(m.labels)).toBe(true);
    }
  });
});
