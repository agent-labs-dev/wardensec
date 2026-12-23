# Metrics

`observe.endpoint` and `observe.labels` are reserved. This release does not use either setting.
Changing them has no effect on metrics or labels. The counts below come from the metrics catalog.

Counts include one series per label combination. Histograms count each bucket plus `+Inf`, `_sum` and `_count`.

## Families

| Family | Series | Ceiling |
|---|---|---|
| `liveness` | 198 | 200 |
| `process` | 12 | 40 |
| `detail` | 2,080 | 2,150 |
| `estate` | 200 | 300 |
| `defend` | 238 | 250 |

## `liveness`: 198 series, ceiling 200

Catalog entries for the health of the metrics collector.

| Name | Kind | Labels | Series | Meaning |
|---|---|---|---|---|
| `wardensec_build_info` | gauge | `version`, `release`, `digest` | 1 | The running build. |
| `wardensec_up` | gauge | none | 1 | Whether the metrics pod read state within two minutes. |
| `wardensec_obs_projection_age_seconds` | gauge | none | 1 | Age of the projection the metrics pod serves. |
| `wardensec_telemetry_age_seconds` | gauge | `profile` | 3 | Age of the newest run telemetry. |
| `wardensec_run_last_finished_timestamp_seconds` | gauge | `profile` | 3 | When the newest run of a profile finished. |
| `wardensec_run_last_complete_timestamp_seconds` | gauge | `profile` | 3 | When the newest complete run of a profile finished. |
| `wardensec_run_interval_seconds` | gauge | `profile` | 3 | The signed run interval of a profile. |
| `wardensec_run_last_state` | gauge | `profile`, `state` | 18 | State of the newest run. |
| `wardensec_runs_total` | counter | `profile`, `state`, `trigger` | 72 | Runs finished since install. |
| `wardensec_runs_died_total` | counter | `profile`, `cause` | 18 | Runs that died since install. |
| `wardensec_receipt_coverage_ratio` | gauge | `profile` | 3 | Share of wanted reads that were read. |
| `wardensec_chain_ok` | gauge | `chain` | 3 | Whether a record chain verified. |
| `wardensec_witness_statement_age_seconds` | gauge | none | 1 | Age of the newest Watchdog statement. |
| `wardensec_witness_integrity_ok` | gauge | none | 1 | Whether every Watchdog integrity check passed. |
| `wardensec_license_state` | gauge | `license_state` | 5 | State of the license. |
| `wardensec_license_expiry_timestamp_seconds` | gauge | none | 1 | When the license expires. |
| `wardensec_health_status` | gauge | `verdict` | 4 | The integrity verdict. |
| `wardensec_health_driver` | gauge | `driver` | 4 | What drives the integrity verdict. |
| `wardensec_slo_ratio` | gauge | `slo`, `window` | 14 | Service level achieved over a window. |
| `wardensec_slo_budget_remaining` | gauge | `slo`, `window` | 14 | Share of the error budget left over a window. |
| `wardensec_slo_target_ratio` | gauge | `slo` | 7 | Service level target. |
| `wardensec_obs_start_time_seconds` | gauge | `component` | 3 | When a component started. |
| `wardensec_obs_read_errors_total` | counter | `reason` | 6 | Failed reads by the metrics pod. |
| `wardensec_obs_label_refused_total` | counter | none | 1 | Label values folded to other. |
| `wardensec_scrapes_total` | counter | `scraper` | 8 | Scrapes served, by scraper token. |

## `process`: 12 series, ceiling 40

Catalog entries for individual components.

| Name | Kind | Labels | Series | Meaning |
|---|---|---|---|---|
| `wardensec_process_up` | gauge | `component` | 3 | Whether a component is serving. |
| `wardensec_process_heap_used_bytes` | gauge | `component` | 3 | Heap in use by a component. |
| `wardensec_eventloop_lag_seconds` | gauge | `component` | 3 | Event loop lag of a component. |
| `wardensec_process_start_time_seconds` | gauge | `component` | 3 | When a component process started. |

## `detail`: 2,080 series, ceiling 2,150

Reserved. This release does not publish this family through `observe.endpoint`.

| Name | Kind | Labels | Series | Meaning |
|---|---|---|---|---|
| `wardensec_run_last_duration_seconds` | gauge | `profile` | 3 | Duration of the newest run. |
| `wardensec_run_boot_delay_seconds` | gauge | `profile` | 3 | Boot delay of the newest run. |
| `wardensec_step_last_duration_seconds` | gauge | `profile`, `step` | 57 | Duration of a step in the newest run. |
| `wardensec_step_last_wall_ratio` | gauge | `profile`, `step` | 57 | Share of its wall a step used. |
| `wardensec_step_outcomes_total` | counter | `profile`, `step`, `outcome` | 228 | Step outcomes since install. |
| `wardensec_memory_peak_bytes` | gauge | `profile`, `kind` | 6 | Peak memory of the newest run. |
| `wardensec_memory_limit_bytes` | gauge | `profile`, `kind` | 6 | Memory limit of the newest run. |
| `wardensec_receipts` | gauge | `profile`, `status` | 30 | Receipts of the newest run by status. |
| `wardensec_collector_cells` | gauge | `collector`, `status` | 420 | Cells of a collector by status. |
| `wardensec_collector_last_duration_seconds` | gauge | `collector` | 42 | Duration of a collector. |
| `wardensec_collector_api_calls_total` | counter | `collector` | 42 | API calls by a collector. |
| `wardensec_collector_bytes_total` | counter | `collector` | 42 | Bytes read by a collector. |
| `wardensec_collector_errors_total` | counter | `collector`, `error_class` | 294 | Failed calls by a collector. |
| `wardensec_ratelimit_wait_seconds_total` | counter | `service` | 5 | Time spent waiting for a token bucket. |
| `wardensec_api_throttles_total` | counter | `service` | 5 | Calls a service throttled. |
| `wardensec_queue_depth` | gauge | `queue` | 5 | Items waiting in a queue. |
| `wardensec_event_family_observed` | gauge | `family`, `family_outcome` | 78 | Whether an event family was observed. |
| `wardensec_freshness_seconds` | gauge | `source` | 5 | Age of the newest data from a source. |
| `wardensec_model_state` | gauge | `model_state` | 4 | State of the model planner. |
| `wardensec_model_calls_total` | counter | `broker_status` | 1 | Planner calls by broker status. |
| `wardensec_model_latency_seconds` | histogram `lat_s` | none | 14 | Latency of planner calls. |
| `wardensec_model_tokens_total` | counter | `direction` | 2 | Planner tokens sent and received. |
| `wardensec_model_cost_reported_usd_total` | counter | none | 1 | Planner cost reported by the model router. |
| `wardensec_model_spend_day_usd` | gauge | none | 1 | Planner spend today. |
| `wardensec_model_spend_cap_usd` | gauge | `period` | 2 | Signed planner spend cap. |
| `wardensec_canary_planted_total` | counter | `canary_class` | 4 | Canaries planted. |
| `wardensec_canary_hits_total` | counter | `canary_class` | 4 | Canaries that came back. |
| `wardensec_gate_discards_total` | counter | `gate` | 1 | Planner output the gates discarded. |
| `wardensec_claims_total` | counter | `claim_by`, `claim_status` | 6 | Claims checked. |
| `wardensec_budget_used_ratio` | gauge | `budget` | 5 | Share of an operation budget used. |
| `wardensec_graph_jewels` | gauge | `complete` | 2 | Jewels in the newest graph. |
| `wardensec_self_codes_open` | gauge | `band` | 5 | Open self codes by band. |
| `wardensec_alarm_state` | gauge | `alarm`, `alarm_state` | 72 | State of an alarm. |
| `wardensec_alarm_state_read_timestamp_seconds` | gauge | none | 1 | When the newest run read the alarm states. |
| `wardensec_witness_check` | gauge | `witness_check`, `witness_status` | 3 | Status of a Watchdog integrity check. |
| `wardensec_witness_open_alarms` | gauge | `band` | 5 | Open Watchdog integrity codes by band. |
| `wardensec_witness_placement` | gauge | `placement` | 4 | Where the Watchdog runs. |
| `wardensec_delivery_last` | gauge | `channel`, `delivery` | 8 | Outcome of the newest delivery. |
| `wardensec_export_last_delivered_timestamp_seconds` | gauge | `sink` | 5 | When a sink last took a delivery. |
| `wardensec_export_backlog_records` | gauge | `sink` | 5 | Records waiting for a sink. |
| `wardensec_http_requests_total` | counter | `component`, `route`, `status_class` | 320 | Requests served, by route template. |
| `wardensec_http_request_duration_seconds` | histogram `lat_s` | `component` | 42 | Duration of requests served. |
| `wardensec_egress_connects_total` | counter | `host_class`, `outcome` | 24 | Connections through the egress proxy. |
| `wardensec_egress_bytes_total` | counter | `host_class`, `direction` | 12 | Bytes through the egress proxy. |
| `wardensec_notary_refused_total` | counter | none | 1 | Records the ledger writer refused to write. |
| `wardensec_notary_written_total` | counter | none | 1 | Records the ledger writer wrote to the ledger. |
| `wardensec_gate_answered_total` | counter | none | 1 | Requests the install service answered. |
| `wardensec_gate_refused_total` | counter | none | 1 | Requests the install service refused. |
| `wardensec_gate_reconcile_drift_total` | counter | none | 1 | Stack parameters the install service's reconcile found changed outside it and reset. |
| `wardensec_gate_bell_refused_total` | counter | none | 1 | Reconcile runs the install service refused (it could not read or fold the ledger). |
| `wardensec_gate_sweep_refused_total` | counter | none | 1 | Hourly check the install service refused, or that could not revert an expired time-boxed value. |
| `wardensec_gate_bootstrap_close_failed_total` | counter | none | 1 | Failed attempts to close an expired bootstrap marker after the first signature. |
| `wardensec_gate_fold_failed_total` | counter | none | 1 | Invocations an install service function's catch-all answered: its configuration, ports or operation threw. |
| `wardensec_gate_cluster_record_refused_total` | counter | none | 1 | Writes of the install service's cluster record (endpoint and CA) that the release bucket refused. |
| `wardensec_gate_base_admin_pending_total` | counter | none | 1 | Signed wardensec-base values each reconcile found still waiting on the AWS administrator's own update. |
| `wardensec_gate_deploy_window_stale_total` | counter | none | 1 | Reconcile-trigger and scheduled-check runs that found the deploy window attached with no live lease for more than an hour. |
| `wardensec_sign_outcomes_total` | counter | `kind_class`, `sign_outcome` | 165 | Sign outcomes counted by the console. |
| `wardensec_scope_cell_ok` | gauge | `account`, `region` (reserved `scope`) | 0 | Whether every read of a scope cell was OK. |
| `wardensec_lane_events_total` | counter | `lane_outcome` | 8 | Live events by what became of them, and the live-event reader's faults. |
| `wardensec_lane_event_age_seconds` | gauge | none | 1 | Age of the oldest message the newest live-event cycle received. |
| `wardensec_lane_hits_total` | counter | `lane_rule` | 13 | Live-event rule hits since install. |

## `estate`: 200 series, ceiling 300

Reserved for severity totals and closed classes. This release does not publish this family.

| Name | Kind | Labels | Series | Meaning |
|---|---|---|---|---|
| `wardensec_findings_open` | gauge | `severity` | 5 | Open findings by severity. |
| `wardensec_findings_opened_total` | counter | `severity` | 5 | Findings opened since install. |
| `wardensec_findings_resolved_total` | counter | `severity` | 5 | Findings resolved since install. |
| `wardensec_time_to_detect_seconds` | histogram `ttx_s` | `severity` | 85 | Time from an event to its finding. |
| `wardensec_time_to_resolve_seconds` | histogram `ttx_s` | `severity` | 85 | Time from a finding to its resolution. |
| `wardensec_exposure_open` | gauge | `exposure` | 3 | Open exposures by kind. |
| `wardensec_attack_paths_open` | gauge | `certainty`, `target` | 6 | Open attack paths. |
| `wardensec_technique_coverage` | gauge | `tactic`, `coverage` | 6 | Techniques by coverage. |
| `wardensec_rule_precision_ratio` | gauge | `rule_id` (reserved `rules`) | 0 | Precision of a rule from signed opinions. |

## `defend`: 238 series, ceiling 250

Reserved. This release does not publish this family through `observe.endpoint`.

| Name | Kind | Labels | Series | Meaning |
|---|---|---|---|---|
| `wardensec_defend_armed` | gauge | none | 1 | Whether Defend is armed. |
| `wardensec_defend_paused` | gauge | none | 1 | Whether Defend is paused. |
| `wardensec_defend_tick_age_seconds` | gauge | none | 1 | Age of the verifier's newest healthy scan. |
| `wardensec_defend_acts_live` | gauge | `class` | 2 | Defend acts in force. |
| `wardensec_defend_acts_total` | counter | `action`, `act_source`, `act_outcome` | 18 | Defend acts since install. |
| `wardensec_defend_time_to_contain_seconds` | histogram `ttx_s` | `act_source` | 51 | Time from an event to its containing act. |
| `wardensec_defend_detect_to_plan_seconds` | histogram `dur_s` | `act_source` | 54 | Time from the triggering event reaching the live-event reader to its plan, for live-event cases. |
| `wardensec_defend_sign_to_now_tranche_seconds` | histogram `dur_s` | `act_source` | 54 | Time from a plan's signature to its now batch in effect, less throttle wait. |
| `wardensec_defend_call_to_plan_seconds` | histogram `dur_s` | `lane_segment` | 54 | Time from a recorded call to its plan request, by segment. |
| `wardensec_standing_order_matches_total` | counter | `mode`, `order` (reserved `orders`) | 2 | Events a standing order matched. |

## Reserved labels

These estimates show how scope affects series counts. The family totals above exclude these labels.
The reference environment has 400 accounts, 30 regions, 20 clusters, 1,000 rules and 100 live standing orders.
The kernel checks the worst case against each ceiling (`obs_cardinality`). Passing this check does not enable labels.

| Reserved setting | Extra series | At the reference environment | Ceiling |
|---|---|---|---|
| `observe.labels.scope: account` | accounts | 400 | 6,000 |
| `observe.labels.scope: account_region` | accounts × regions | 12,000 | 20,000 |
| `observe.labels.rules: true` | rules | 1,000 | 1,500 |
| `observe.labels.orders: true` | -2 + 2 × orders | 198 | 200 |

## Histogram buckets

| Set | Upper bounds (seconds) |
|---|---|
| `dur_s` | 1, 2, 5, 10, 20, 30, 60, 120, 300, 600, 900, 1200, 1800, 2400, 3600 |
| `lat_s` | 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120 |
| `ttx_s` | 60, 300, 900, 1800, 3600, 7200, 14400, 43200, 86400, 259200, 604800, 1209600, 2592000, 7776000 |
