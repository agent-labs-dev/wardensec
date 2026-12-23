// Telemetry fixtures for the schema and bounded-builder tests (.1).
//
// Every value here is synthetic: ids are made from counters, accounts are twelve digits from a counter, and no name,
// tag, ARN or message appears anywhere. `largeDraft` is the reference estate of the design's ceilings: 400 accounts,
// 30 regions plus `global`, and 20 clusters, with every bounded array filled to its cap.

import { EventFamily } from "../../model/event.js";
import { Sev } from "../../model/primitives.js";
import { CollectorId } from "../../model/receipt.js";
import { SELF_CODE_LIST } from "../../rules/selfcodes/index.js";
import { STEP_NAMES } from "../../run/budgets.js";
import { CAPS } from "../bounded.js";
import { BUCKETS } from "../catalog.js";
import { ALARM_TOKENS, CELL_STATUSES, HEALTH_CHECK_IDS, LABEL_DOMAINS, REGION_LABELS, SCRAPER_IDS } from "../labels.js";
import {
  type CellTiming,
  type DiedRun,
  type HealthVerdict,
  type RunTelemetryDraft,
  type ScopeVector,
  type SloSnapshot,
  type Span,
  WITNESS_INTEGRITY_CHECKS,
  type WitnessView,
  zeroCounts,
} from "../telemetry.js";

export const T0 = Date.UTC(2026, 9, 1, 3, 0, 0);

export function iso(ms: number): string {
  return new Date(ms).toISOString();
}

// A ULID made of digits only (every digit is in the Crockford alphabet).
export function ulid(i: number): string {
  return `01J${String(i).padStart(23, "0")}`;
}

export function hex(i: number, width: number): string {
  return (i + 1).toString(16).padStart(width, "0");
}

export function account(i: number): string {
  return String(100000000000 + i);
}

// A small deterministic generator, so the large fixture is the same on every run.
export function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 0x1_0000_0000;
  };
}

const ttxHist = () => ({ b: "ttx_s" as const, c: new Array<number>(BUCKETS.ttx_s.length + 1).fill(0), sum: 0, n: 0 });

const SEVS = Sev.options;

export function witnessView(): WitnessView {
  return {
    at: iso(T0),
    seq: 41,
    verified: true,
    placement: "own_account",
    integrity: Object.fromEntries(WITNESS_INTEGRITY_CHECKS.map((c) => [c, "PASS"])) as WitnessView["integrity"],
    open: [{ band: "medium", class: "integrity", n: 1 }],
    forward: { expected: 3, beating: 3 },
    heads: { full: ulid(1), log: ulid(2) },
    slo: {
      completeness_7d: 1000,
      completeness_30d: 990,
      cadence_7d: 1000,
      cadence_30d: 1000,
      freshness_30d: null,
      cycles_30d: 8640,
    },
    cycle: { ms: 1200, copy_lag_s: 4 },
  };
}

export function healthVerdict<S extends "full" | "integrity">(scope: S): Extract<HealthVerdict, { scope: S }> {
  return {
    scope,
    verdict: "healthy",
    driver: "none",
    as_of: iso(T0),
    headline: "healthy",
    slots: { full_ago_s: 300, ok: 900, wanted: 900, log_ago_s: 120, witness_ago_s: 60 },
    checks: HEALTH_CHECK_IDS.map((id, i) => ({
      id,
      status: "pass" as const,
      since: i % 2 === 0 ? iso(T0 - i * 1000) : null,
      value: i,
      target: null,
      runbook: `R-${String((i % 27) + 1).padStart(2, "0")}`,
    })),
  } as Extract<HealthVerdict, { scope: S }>;
}

export function sloSnapshot(): SloSnapshot {
  return {
    computed_at: iso(T0),
    levels: LABEL_DOMAINS.slo.flatMap((slo) =>
      LABEL_DOMAINS.window.map((window) => ({
        slo,
        window,
        ratio_permille: 1000,
        target_permille: 970,
        met: true,
        budget_left: 1,
        bad_events: 0,
        source: "witness" as const,
      })),
    ),
  };
}

function collectorBlock() {
  return zeroCounts(CollectorId.options, () => ({
    cells: 0,
    by_status: zeroCounts(CELL_STATUSES),
    duration_ms_sum: 0,
    duration_ms_max: 0,
    api_calls: 0,
    bytes: 0,
    errors: zeroCounts(LABEL_DOMAINS.error_class),
    throttles: 0,
  }));
}

// The smallest valid draft: one run, nothing collected, every bounded array empty.
export function baseDraft(): RunTelemetryDraft {
  return {
    v: 1,
    run_id: ulid(1),
    instance_id: "wardensec",
    profile: "full",
    trigger: "scheduled",
    release: "wardensec-1.4.0",
    image_digest: `sha256:${"ab".repeat(32)}`,
    git_sha: "0123456789abcdef0123456789abcdef01234567",
    rulepack_version: "2026.10.1",
    trace_id: hex(7, 32),
    scheduled_for: iso(T0 - 60_000),
    started: iso(T0),
    sealed_at: iso(T0 + 600_000),
    aws_now_skew_ms: -12,
    boot_delay_ms: 2_000,
    log_level_override: false,
    stdout_foreign_lines: 0,
    steps: [],
    memory: { heap_limit_mb: 1536, container_limit_mb: 2048, heap_peak_mb: 400, rss_peak_mb: 600 },
    collect: {
      cells_expected: 0,
      status: zeroCounts(CELL_STATUSES),
      api_calls: 0,
      bytes: 0,
      pages: 0,
      items: 0,
      pages_skipped: 0,
      inflight_at_wall: 0,
      unvisited: 0,
      buckets: [],
      by_collector: collectorBlock(),
      by_scope: [],
      slowest: [],
      families: [],
      event_source: "trail_stream",
      trail: { delivery_lag_s_max: 300, window_shortfall_s: null, stream_lag_s: 40 },
      unwatched: { accounts: 0, regions: 0, clusters: 0, new_since_prev: 0 },
    },
    intel: {
      model_state: "off",
      tripped_until: null,
      calls: [],
      run_usd_micros: 0,
      day_usd_micros: 0,
      day_cap_micros: 0,
      run_cap_micros: 0,
      gates: zeroCounts(LABEL_DOMAINS.gate),
      fq_refusals: zeroCounts(LABEL_DOMAINS.gate),
      claims: [],
      canary: { planted: zeroCounts(LABEL_DOMAINS.canary_class), hits: [] },
      phase_a: { cases: 0, skipped: 0, row_visits: 0, wall_ms: 0 },
      phase_b: { calls: 0, row_visits: 0, wall_ms: 0 },
      graph: null,
    },
    estate: {
      open: zeroCounts(SEVS),
      opened: zeroCounts(SEVS),
      resolved: zeroCounts(SEVS),
      ttd: zeroCounts(SEVS, ttxHist),
      ttr: zeroCounts(SEVS, ttxHist),
      exposure_open: zeroCounts(LABEL_DOMAINS.exposure),
      techniques: zeroCounts(LABEL_DOMAINS.tactic, () => zeroCounts(LABEL_DOMAINS.coverage)),
    },
    integrity: {
      rc: { verified: true, prev16: "0000000000000000", length: 1 },
      authority: null,
      defend: null,
      witness: null,
    },
    self_codes: [],
    alarms: [],
    alarms_read_at: null,
    license: { state: "valid", days_left: 200, kid: "wd1-6540bc2b7d5f5437", bound: true },
    delivery_prev: null,
    exports_prev: [],
    obs_prev: { scrapes_24h: null, otlp_failures_24h: null, endpoint_ready: null, netpol_probe: "unread" },
    footprint: { objects_written: 12, bytes_written: 40_000, ledger_bytes: 900, api_calls: 30 },
    died: [],
    spans: [],
    slo: sloSnapshot(),
    health: healthVerdict("full"),
    health_integrity: healthVerdict("integrity"),
    labels_refused: 0,
  };
}

// ---- Item makers, one per bounded field ----

export function cellTiming(i: number, duration_ms: number): CellTiming {
  return {
    account: account(i % 400),
    region: REGION_LABELS[i % 30] ?? "global",
    cluster: null,
    collector: CollectorId.options[i % CollectorId.options.length] ?? "iam",
    start_ms: 1000 + i,
    duration_ms,
    status: "OK",
    api_calls: 3,
  };
}

export function span(i: number, kind: Span["kind"], dur_ms: number): Span {
  const name: Span["name"] =
    kind === "run"
      ? "run"
      : kind === "step"
        ? (STEP_NAMES[i % STEP_NAMES.length] ?? "boot")
        : kind === "phase"
          ? "investigate.phase_a"
          : kind === "planner_call"
            ? "planner.t4"
            : kind === "persist_object"
              ? "persist.evidence"
              : "collect.iam";
  return {
    span_id: hex(i, 16),
    parent: kind === "run" ? null : hex(0, 16),
    kind,
    name,
    start_ms: i,
    dur_ms,
    status: "ok",
    attrs: kind === "cell" ? { account: account(i % 400), region: "us-east-1", collector: "iam", api_calls: 2 } : {},
  };
}

export function diedRun(i: number): DiedRun {
  return {
    v: 1,
    run_id: ulid(1000 + i),
    profile: "log",
    started: iso(T0 - (i + 1) * 3_600_000),
    found_by: ulid(1),
    cause: "oom_killed",
    job_found: true,
  };
}

export function scopeVector(acct: number, region: string | null, cluster: string | null, rnd: () => number) {
  const statuses = CollectorId.options.map(() => {
    const r = rnd();
    return r < 0.4 ? -1 : r < 0.97 ? 0 : Math.floor(rnd() * CELL_STATUSES.length);
  });
  const planned = statuses.filter((s) => s >= 0);
  const ok = planned.filter((s) => s === 0).length;
  const worstIndex = planned.reduce((w, s) => Math.max(w, s), 0);
  const row: ScopeVector = {
    account: account(acct),
    region,
    cluster,
    status_by_collector: statuses,
    expected: planned.length,
    ok,
    worst: CELL_STATUSES[worstIndex] ?? "OK",
    error_class: worstIndex === 0 ? null : "throttle",
  };
  return row;
}

export interface Estate {
  accounts: number;
  regions: number;
  clusters: number;
}

export const REFERENCE_ESTATE: Estate = { accounts: 400, regions: 30, clusters: 20 };

// One row per account and region (the regions plus `global`), and one per cluster.
export function scopeRows(estate: Estate, seed = 7): ScopeVector[] {
  const rnd = lcg(seed);
  const rows: ScopeVector[] = [];
  const regions = [...REGION_LABELS.filter((r) => r !== "global").slice(0, estate.regions), "global"];
  for (let a = 0; a < estate.accounts; a++) {
    for (const r of regions) rows.push(scopeVector(a, r, null, rnd));
  }
  for (let c = 0; c < estate.clusters; c++) rows.push(scopeVector(c, null, `cluster-${c}`, rnd));
  return rows;
}

// Every bounded array at its cap, over the reference estate. `calls` and `ops` stay empty: their closed domains
// (the broker status and the budget ids) have not landed, so no value of them can be valid yet.
export function largeDraft(estate: Estate = REFERENCE_ESTATE): { draft: RunTelemetryDraft; scopeSize: number } {
  const d = baseDraft();
  const rnd = lcg(11);
  const rows = scopeRows(estate);
  d.collect.by_scope = rows;
  d.collect.cells_expected = rows.reduce((n, r) => n + r.expected, 0);
  d.collect.slowest = Array.from({ length: CAPS.slowest }, (_, i) => cellTiming(i, 60_000 - i * 7));
  d.collect.buckets = Array.from({ length: CAPS.buckets }, (_, i) => ({
    service: LABEL_DOMAINS.service[i % LABEL_DOMAINS.service.length] ?? "iam",
    waited_ms: Math.floor(rnd() * 9000),
    throttles: i % 3,
    min_rate_hits: 0,
  }));
  d.collect.families = Array.from({ length: CAPS.families }, (_, i) => ({
    family: EventFamily.options[i % EventFamily.options.length] ?? "tamper",
    outcome: "ok" as const,
    names_not_drained: 0,
  }));
  d.steps = Array.from({ length: CAPS.steps }, (_, i) => ({
    step: STEP_NAMES[i % STEP_NAMES.length] ?? "boot",
    span_id: hex(10_000 + i, 16),
    start_ms: i * 1000,
    duration_ms: 900,
    wall_ms: 60_000,
    outcome: "ok" as const,
    heap_peak_mb: 300,
    rss_peak_mb: 500,
  }));
  d.intel.claims = Array.from({ length: CAPS.claims }, (_, i) => ({
    by: i % 2 === 0 ? ("playbook" as const) : ("t4" as const),
    status: "confirmed" as const,
    n: i,
  }));
  d.intel.canary.hits = Array.from({ length: CAPS.canary_hits }, (_, i) => ({
    subject: LABEL_DOMAINS.canary_class[i % 4] ?? "decoy",
    kind: "decoy_read",
  }));
  d.self_codes = Array.from({ length: CAPS.self_codes }, (_, i) => ({
    code: SELF_CODE_LIST[i % SELF_CODE_LIST.length] ?? "RUN_STOPPED",
    band: SEVS[i % SEVS.length] ?? "info",
    since: iso(T0 - i * 60_000),
    first_this_run: i % 5 === 0,
  }));
  d.alarms = Array.from({ length: CAPS.alarms }, (_, i) => ({
    alarm: ALARM_TOKENS[i % ALARM_TOKENS.length] ?? "deadman_full",
    state: "OK" as const,
    since: iso(T0 - i * 1000),
  }));
  d.alarms_read_at = iso(T0);
  d.delivery_prev = {
    run_id: ulid(9),
    email: "delivered",
    webhooks: Array.from({ length: CAPS.webhooks }, () => "delivered" as const),
  };
  d.exports_prev = Array.from({ length: CAPS.exports_prev }, (_, i) => ({
    sink: LABEL_DOMAINS.sink[i % LABEL_DOMAINS.sink.length] ?? "files",
    status: "ok" as const,
    records: 100,
    refused: 0,
    backlog_records: 0,
    last_at: iso(T0),
  }));
  d.obs_prev.scrapes_24h = zeroCounts(SCRAPER_IDS);
  d.died = Array.from({ length: CAPS.died }, (_, i) => diedRun(i));
  const always = [span(0, "run", 600_000), ...STEP_NAMES.map((_, i) => span(1 + i, "step", 1000))];
  const cells = Array.from({ length: CAPS.spans - always.length }, (_, i) =>
    span(100 + i, "cell", Math.floor(rnd() * 30_000)),
  );
  d.spans = [...always, ...cells];
  d.integrity.witness = witnessView();
  return { draft: d, scopeSize: rows.length };
}
