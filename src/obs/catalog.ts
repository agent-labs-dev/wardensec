// The signal catalogue (.1 and 3.3.3). This file is the only place a metric exists. Nothing here is evidence: a metric
// describes the product, never the estate.

import {
  BOUND_MAX,
  type LabelKey,
  type LabelValue,
  OPT_IN_KEYS,
  type OptIn,
  OTHER,
  REGION_LABELS,
  ROUTE_CAPS,
  type RouteComponent,
  type StaticKey,
  staticMembers,
} from "./labels.js";
import { promName } from "./names.js";

// The catalogue logger's type, named here so a contract directory (src/lane) can take one without importing log.ts,
// which a contract directory may not (tools/obs-contract.test.ts).
export type { ObsLog } from "./log.js";

export const METRIC_KINDS = ["counter", "gauge", "histogram"] as const;
export const METRIC_FAMILIES = ["liveness", "process", "detail", "estate", "defend"] as const;
export const METRIC_UNITS = [
  "s",
  "By",
  "1",
  "USD",
  "{run}",
  "{cell}",
  "{call}",
  "{token}",
  "{finding}",
  "{act}",
  "{series}",
  // events the lane received, kept or matched.
  "{event}",
] as const;

export type Kind = (typeof METRIC_KINDS)[number];
export type Unit = (typeof METRIC_UNITS)[number];
export type Family = (typeof METRIC_FAMILIES)[number];
export type MetricFamily = Family;

// The sizes of the watched scope, which bound the label tuples of the opt-in metrics: accounts, regions and clusters
// from the signed scope, rules from the built catalogue, orders from the live standing orders. Absent counts as zero.
export interface ScopeSizes {
  accounts: number;
  regions: number;
  clusters: number;
  rules?: number;
  orders?: number;
}

// Histogram buckets, shared by Prometheus, OTLP and the rollups. Upper bounds in seconds, ascending.
export const BUCKETS = Object.freeze({
  // steps and cells, in rollups only
  dur_s: [1, 2, 5, 10, 20, 30, 60, 120, 300, 600, 900, 1200, 1800, 2400, 3600],
  // planner calls and HTTP
  lat_s: [0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120],
  // time to detect, resolve and contain
  ttx_s: [60, 300, 900, 1800, 3600, 7200, 14400, 43200, 86400, 259200, 604800, 1209600, 2592000, 7776000],
} as const);
export type BucketSetId = keyof typeof BUCKETS;
export const BUCKET_SET_IDS = Object.freeze(Object.keys(BUCKETS) as BucketSetId[]);

export interface MetricDef {
  // ^wardensec(\.[a-z0-9_]+)+$, the source name; every other name is derived from it.
  otel: string;
  kind: Kind;
  // `1` is a ratio of two counts and derives `_ratio`.
  unit: Unit;
  // Each key has one closed domain in LABEL_DOMAINS or BOUND_PATTERNS.
  labels: readonly LabelKey[];
  // Default: the product of the label domains. states the rest.
  validTuples?: (scope: ScopeSizes) => Iterable<readonly LabelValue[]>;
  family: Family;
  // True only once src/obs/oracle.test.ts proves a detection cannot move it. Required for `liveness`, `process` and the
  // EMF summary; until the oracle test exists nothing claims it (the same rule as the contract).
  oracleSafe: boolean;
  // The opt-in whose keys this metric carries (OPT_IN_KEYS).
  optIn?: OptIn;
  buckets?: BucketSetId; // histograms only
  emf?: "summary" | "detailed";
  help: string; // one constant sentence
}

type Def = Omit<MetricDef, "oracleSafe">;

// No entry claims oracleSafe yet: the oracle test proves the `liveness` and `process` members and flips them.
const entry = (d: Def): MetricDef => Object.freeze({ ...d, labels: Object.freeze([...d.labels]), oracleSafe: false });

const live = (otel: string, kind: Kind, unit: Unit, labels: readonly LabelKey[], help: string): MetricDef =>
  entry({ otel, kind, unit, labels, family: "liveness", help });
const proc = (otel: string, kind: Kind, unit: Unit, labels: readonly LabelKey[], help: string): MetricDef =>
  entry({ otel, kind, unit, labels, family: "process", help });
const det = (otel: string, kind: Kind, unit: Unit, labels: readonly LabelKey[], help: string): MetricDef =>
  entry({ otel, kind, unit, labels, family: "detail", help });
const est = (otel: string, kind: Kind, unit: Unit, labels: readonly LabelKey[], help: string): MetricDef =>
  entry({ otel, kind, unit, labels, family: "estate", help });
const dfd = (otel: string, kind: Kind, unit: Unit, labels: readonly LabelKey[], help: string): MetricDef =>
  entry({ otel, kind, unit, labels, family: "defend", help });

// `chain="defend"` belongs to the `defend` family only, so the default-visible gauge never carries it.
const LIVENESS_CHAINS = staticMembers("chain").filter((c) => c !== "defend");

// ---- liveness: the default whenever the metrics pod exists ----

const LIVENESS: readonly MetricDef[] = [
  live("wardensec.build_info", "gauge", "{series}", ["version", "release", "digest"], "The running build."),
  live("wardensec.up", "gauge", "{series}", [], "Whether the metrics pod read state within two minutes."),
  live("wardensec.obs.projection_age", "gauge", "s", [], "Age of the projection the metrics pod serves."),
  live("wardensec.telemetry.age", "gauge", "s", ["profile"], "Age of the newest run telemetry."),
  live(
    "wardensec.run.last_finished_timestamp",
    "gauge",
    "s",
    ["profile"],
    "When the newest run of a profile finished.",
  ),
  live(
    "wardensec.run.last_complete_timestamp",
    "gauge",
    "s",
    ["profile"],
    "When the newest complete run of a profile finished.",
  ),
  live("wardensec.run.interval", "gauge", "s", ["profile"], "The signed run interval of a profile."),
  live("wardensec.run.last_state", "gauge", "{series}", ["profile", "state"], "State of the newest run."),
  live("wardensec.runs", "counter", "{run}", ["profile", "state", "trigger"], "Runs finished since install."),
  live("wardensec.runs_died", "counter", "{run}", ["profile", "cause"], "Runs that died since install."),
  live("wardensec.receipt.coverage", "gauge", "1", ["profile"], "Share of wanted reads that were read."),
  entry({
    otel: "wardensec.chain_ok",
    kind: "gauge",
    unit: "{series}",
    labels: ["chain"],
    validTuples: () => LIVENESS_CHAINS.map((c) => [c] as const),
    family: "liveness",
    help: "Whether a record chain verified.",
  }),
  live("wardensec.witness.statement_age", "gauge", "s", [], "Age of the newest Watchdog statement."),
  live("wardensec.witness.integrity_ok", "gauge", "{series}", [], "Whether every Watchdog integrity check passed."),
  live("wardensec.license.state", "gauge", "{series}", ["license_state"], "State of the license."),
  live("wardensec.license.expiry_timestamp", "gauge", "s", [], "When the license expires."),
  live("wardensec.health.status", "gauge", "{series}", ["verdict"], "The integrity verdict."),
  live("wardensec.health.driver", "gauge", "{series}", ["driver"], "What drives the integrity verdict."),
  live("wardensec.slo", "gauge", "1", ["slo", "window"], "Service level achieved over a window."),
  live(
    "wardensec.slo.budget_remaining",
    "gauge",
    "{series}",
    ["slo", "window"],
    "Share of the error budget left over a window.",
  ),
  live("wardensec.slo.target", "gauge", "1", ["slo"], "Service level target."),
  live("wardensec.obs.start_time", "gauge", "s", ["component"], "When a component started."),
  live("wardensec.obs.read_errors", "counter", "{call}", ["reason"], "Failed reads by the metrics pod."),
  live("wardensec.obs.label_refused", "counter", "{series}", [], "Label values folded to other."),
  live("wardensec.scrapes", "counter", "{call}", ["scraper"], "Scrapes served, by scraper token."),
];

// ---- process: each long-running component's own 9465 listener ----

const PROCESS: readonly MetricDef[] = [
  proc("wardensec.process.up", "gauge", "{series}", ["component"], "Whether a component is serving."),
  proc("wardensec.process.heap_used", "gauge", "By", ["component"], "Heap in use by a component."),
  proc("wardensec.eventloop.lag", "gauge", "s", ["component"], "Event loop lag of a component."),
  proc("wardensec.process.start_time", "gauge", "s", ["component"], "When a component process started."),
];

// ---- detail: off by default ----

const DETAIL: readonly MetricDef[] = [
  det("wardensec.run.last_duration", "gauge", "s", ["profile"], "Duration of the newest run."),
  det("wardensec.run.boot_delay", "gauge", "s", ["profile"], "Boot delay of the newest run."),
  det("wardensec.step.last_duration", "gauge", "s", ["profile", "step"], "Duration of a step in the newest run."),
  det("wardensec.step.last_wall", "gauge", "1", ["profile", "step"], "Share of its wall a step used."),
  det("wardensec.step.outcomes", "counter", "{run}", ["profile", "step", "outcome"], "Step outcomes since install."),
  det("wardensec.memory.peak", "gauge", "By", ["profile", "kind"], "Peak memory of the newest run."),
  det("wardensec.memory.limit", "gauge", "By", ["profile", "kind"], "Memory limit of the newest run."),
  det("wardensec.receipts", "gauge", "{cell}", ["profile", "status"], "Receipts of the newest run by status."),
  det("wardensec.collector.cells", "gauge", "{cell}", ["collector", "status"], "Cells of a collector by status."),
  det("wardensec.collector.last_duration", "gauge", "s", ["collector"], "Duration of a collector."),
  det("wardensec.collector.api_calls", "counter", "{call}", ["collector"], "API calls by a collector."),
  det("wardensec.collector.bytes", "counter", "By", ["collector"], "Bytes read by a collector."),
  det("wardensec.collector.errors", "counter", "{call}", ["collector", "error_class"], "Failed calls by a collector."),
  det("wardensec.ratelimit.wait", "counter", "s", ["service"], "Time spent waiting for a token bucket."),
  det("wardensec.api.throttles", "counter", "{call}", ["service"], "Calls a service throttled."),
  det("wardensec.queue.depth", "gauge", "{series}", ["queue"], "Items waiting in a queue."),
  det(
    "wardensec.event_family.observed",
    "gauge",
    "{series}",
    ["family", "family_outcome"],
    "Whether an event family was observed.",
  ),
  det("wardensec.freshness", "gauge", "s", ["source"], "Age of the newest data from a source."),
  det("wardensec.model.state", "gauge", "{series}", ["model_state"], "State of the model planner."),
  det("wardensec.model.calls", "counter", "{call}", ["broker_status"], "Planner calls by broker status."),
  entry({
    otel: "wardensec.model.latency",
    kind: "histogram",
    unit: "s",
    labels: [],
    family: "detail",
    buckets: "lat_s",
    help: "Latency of planner calls.",
  }),
  det("wardensec.model.tokens", "counter", "{token}", ["direction"], "Planner tokens sent and received."),
  det("wardensec.model.cost_reported", "counter", "USD", [], "Planner cost reported by the model router."),
  det("wardensec.model.spend_day", "gauge", "USD", [], "Planner spend today."),
  det("wardensec.model.spend_cap", "gauge", "USD", ["period"], "Signed planner spend cap."),
  det("wardensec.canary.planted", "counter", "{series}", ["canary_class"], "Canaries planted."),
  det("wardensec.canary.hits", "counter", "{series}", ["canary_class"], "Canaries that came back."),
  det("wardensec.gate.discards", "counter", "{series}", ["gate"], "Planner output the gates discarded."),
  det("wardensec.claims", "counter", "{finding}", ["claim_by", "claim_status"], "Claims checked."),
  det("wardensec.budget.used", "gauge", "1", ["budget"], "Share of an operation budget used."),
  det("wardensec.graph.jewels", "gauge", "{series}", ["complete"], "Jewels in the newest graph."),
  det("wardensec.self_codes.open", "gauge", "{finding}", ["band"], "Open self codes by band."),
  det("wardensec.alarm_state", "gauge", "{series}", ["alarm", "alarm_state"], "State of an alarm."),
  det("wardensec.alarm_state.read_timestamp", "gauge", "s", [], "When the newest run read the alarm states."),
  det(
    "wardensec.witness.check",
    "gauge",
    "{series}",
    ["witness_check", "witness_status"],
    "Status of a Watchdog integrity check.",
  ),
  det("wardensec.witness.open_alarms", "gauge", "{finding}", ["band"], "Open Watchdog integrity codes by band."),
  det("wardensec.witness.placement", "gauge", "{series}", ["placement"], "Where the Watchdog runs."),
  det("wardensec.delivery.last", "gauge", "{series}", ["channel", "delivery"], "Outcome of the newest delivery."),
  det("wardensec.export.last_delivered_timestamp", "gauge", "s", ["sink"], "When a sink last took a delivery."),
  det("wardensec.export.backlog_records", "gauge", "{series}", ["sink"], "Records waiting for a sink."),
  entry({
    otel: "wardensec.http.requests",
    kind: "counter",
    unit: "{call}",
    labels: ["component", "route", "status_class"],
    // Each component serves its own route table, bound by ROUTE_CAPS.
    validTuples: function* () {
      for (const c of staticMembers("component")) {
        for (const r of synthetic("route", ROUTE_CAPS[c as RouteComponent])) {
          for (const s of staticMembers("status_class")) yield [c, r, s] as const;
        }
      }
    },
    family: "detail",
    help: "Requests served, by route template.",
  }),
  entry({
    otel: "wardensec.http.request_duration",
    kind: "histogram",
    unit: "s",
    labels: ["component"],
    family: "detail",
    buckets: "lat_s",
    help: "Duration of requests served.",
  }),
  det(
    "wardensec.egress.connects",
    "counter",
    "{call}",
    ["host_class", "outcome"],
    "Connections through the egress proxy.",
  ),
  det("wardensec.egress.bytes", "counter", "By", ["host_class", "direction"], "Bytes through the egress proxy."),
  // the notary's embedded counts, written into its own log group. They feed dashboards and the one presence
  // alarm on refusals, never a health check, verdict or service level.
  det("wardensec.notary.refused", "counter", "{call}", [], "Records the ledger writer refused to write."),
  det("wardensec.notary.written", "counter", "{call}", [], "Records the ledger writer wrote to the ledger."),
  // the install gate's embedded counts, in its own log group dashboards only.
  det("wardensec.gate.answered", "counter", "{call}", [], "Requests the install service answered."),
  det("wardensec.gate.refused", "counter", "{call}", [], "Requests the install service refused."),
  // Parameters a reconcile reset; a presence alarm pages on it.
  det(
    "wardensec.gate.reconcile_drift",
    "counter",
    "{call}",
    [],
    "Stack parameters the install service's reconcile found changed outside it and reset.",
  ),
  // (B13): a refused bell and a refused sweep; a presence alarm pages on each when it does not stop.
  det(
    "wardensec.gate.bell_refused",
    "counter",
    "{call}",
    [],
    "Reconcile runs the install service refused (it could not read or fold the ledger).",
  ),
  det(
    "wardensec.gate.sweep_refused",
    "counter",
    "{call}",
    [],
    "Hourly check the install service refused, or that could not revert an expired time-boxed value.",
  ),
  det(
    "wardensec.gate.bootstrap_close_failed",
    "counter",
    "{call}",
    [],
    "Failed attempts to close an expired bootstrap marker after the first signature.",
  ),
  det(
    "wardensec.gate.fold_failed",
    "counter",
    "{call}",
    [],
    "Invocations an install service function's catch-all answered: its configuration, ports or operation threw.",
  ),
  det(
    "wardensec.gate.cluster_record_refused",
    "counter",
    "{call}",
    [],
    "Writes of the install service's cluster record (endpoint and CA) that the release bucket refused.",
  ),
  det(
    "wardensec.gate.base_admin_pending",
    "counter",
    "{call}",
    [],
    "Signed wardensec-base values each reconcile found still waiting on the AWS administrator's own update.",
  ),
  det(
    "wardensec.gate.deploy_window_stale",
    "counter",
    "{call}",
    [],
    "Reconcile-trigger and scheduled-check runs that found the deploy window attached with no live lease for more than an hour.",
  ),
  det(
    "wardensec.sign.outcomes",
    "counter",
    "{call}",
    ["kind_class", "sign_outcome"],
    "Sign outcomes counted by the console.",
  ),
  entry({
    otel: "wardensec.scope.cell_ok",
    kind: "gauge",
    unit: "{series}",
    labels: ["account", "region"],
    family: "detail",
    optIn: "scope",
    help: "Whether every read of a scope cell was OK.",
  }),
];

// ---- the event lane: its cycles' counts, its queue age, its hits ----

const LANE: readonly MetricDef[] = [
  det(
    "wardensec.lane.events",
    "counter",
    "{event}",
    ["lane_outcome"],
    "Live events by what became of them, and the live-event reader's faults.",
  ),
  det("wardensec.lane.event_age", "gauge", "s", [], "Age of the oldest message the newest live-event cycle received."),
  det("wardensec.lane.hits", "counter", "{event}", ["lane_rule"], "Live-event rule hits since install."),
];

// ---- estate: off by default; severity totals and closed classes only ----

const ttx = (otel: string, labels: readonly LabelKey[], family: Family, help: string): MetricDef =>
  entry({ otel, kind: "histogram", unit: "s", labels, family, buckets: "ttx_s", help });

const ESTATE: readonly MetricDef[] = [
  est("wardensec.findings.open", "gauge", "{finding}", ["severity"], "Open findings by severity."),
  est("wardensec.findings.opened", "counter", "{finding}", ["severity"], "Findings opened since install."),
  est("wardensec.findings.resolved", "counter", "{finding}", ["severity"], "Findings resolved since install."),
  ttx("wardensec.time_to_detect", ["severity"], "estate", "Time from an event to its finding."),
  ttx("wardensec.time_to_resolve", ["severity"], "estate", "Time from a finding to its resolution."),
  est("wardensec.exposure.open", "gauge", "{finding}", ["exposure"], "Open exposures by kind."),
  est("wardensec.attack_paths.open", "gauge", "{finding}", ["certainty", "target"], "Open attack paths."),
  est("wardensec.technique.coverage", "gauge", "{series}", ["tactic", "coverage"], "Techniques by coverage."),
  entry({
    otel: "wardensec.rule.precision",
    kind: "gauge",
    unit: "1",
    labels: ["rule_id"],
    family: "estate",
    optIn: "rules",
    help: "Precision of a rule from signed opinions.",
  }),
];

// ---- defend: off by default; never oracleSafe ----

const DEFEND: readonly MetricDef[] = [
  dfd("wardensec.defend.armed", "gauge", "{series}", [], "Whether Defend is armed."),
  dfd("wardensec.defend.paused", "gauge", "{series}", [], "Whether Defend is paused."),
  dfd("wardensec.defend.tick_age", "gauge", "s", [], "Age of the verifier's newest healthy scan."),
  dfd("wardensec.defend.acts_live", "gauge", "{act}", ["class"], "Defend acts in force."),
  dfd(
    "wardensec.defend.acts",
    "counter",
    "{act}",
    ["action", "act_source", "act_outcome"],
    "Defend acts since install.",
  ),
  ttx("wardensec.defend.time_to_contain", ["act_source"], "defend", "Time from an event to its containing act."),
  // the contain timeline's promised figures, from AWS's own marks; drills labelled apart.
  entry({
    otel: "wardensec.defend.detect_to_plan",
    kind: "histogram",
    unit: "s",
    labels: ["act_source"],
    family: "defend",
    buckets: "dur_s",
    help: "Time from the triggering event reaching the live-event reader to its plan, for live-event cases.",
  }),
  entry({
    otel: "wardensec.defend.sign_to_now_tranche",
    kind: "histogram",
    unit: "s",
    labels: ["act_source"],
    family: "defend",
    buckets: "dur_s",
    help: "Time from a plan's signature to its now batch in effect, less throttle wait.",
  }),
  // from the call AWS recorded to the plan request the lane wrote, per lane case.
  entry({
    otel: "wardensec.defend.call_to_plan",
    kind: "histogram",
    unit: "s",
    labels: ["lane_segment"],
    family: "defend",
    buckets: "dur_s",
    help: "Time from a recorded call to its plan request, by segment.",
  }),
  entry({
    otel: "wardensec.standing_order.matches",
    kind: "counter",
    unit: "{act}",
    labels: ["mode", "order"],
    family: "defend",
    optIn: "orders",
    help: "Events a standing order matched.",
  }),
];

// Every metric, in family order. Contract metrics (src/<subsystem>/obs.contract.ts) name entries here.
export const CATALOG: readonly MetricDef[] = Object.freeze([
  ...LIVENESS,
  ...PROCESS,
  ...DETAIL,
  ...LANE,
  ...ESTATE,
  ...DEFEND,
]);

const BY_OTEL: ReadonlyMap<string, MetricDef> = new Map(CATALOG.map((m) => [m.otel, m]));

// The entry for a source name, or undefined.
export function metricDef(otel: string): MetricDef | undefined {
  return BY_OTEL.get(otel);
}

// The entries of one family, in catalogue order.
export function familyOf(family: Family): readonly MetricDef[] {
  return CATALOG.filter((m) => m.family === family);
}

// ---- Valid tuples, family totals and ceilings ----
//
// A count is the number of Prometheus series one scrape can carry: one per valid tuple, and for a histogram one per
// bucket plus `+Inf`, `_sum` and `_count`.

// The ceilings each family's total must stay under.
export const SERIES_CEILINGS: Readonly<Record<Family, number>> = Object.freeze({
  liveness: 200,
  process: 40,
  // Each collector adds 20 series (cells, errors, duration, bytes, calls).
  detail: 2_150,
  estate: 300,
  defend: 250,
});

// The `observe.labels` opt-ins and the extra series each may add.
export const OPT_IN_MODES = ["scope_account", "scope_account_region", "rules", "orders"] as const;
export type OptInMode = (typeof OPT_IN_MODES)[number];
export const OPT_IN_CEILINGS: Readonly<Record<OptInMode, number>> = Object.freeze({
  scope_account: 6_000,
  scope_account_region: 20_000,
  rules: 1_500,
  orders: 200,
});

// The value of `observe.labels`.
export interface ObsLabelsChoice {
  scope: "none" | "account" | "account_region";
  rules: boolean;
  orders: boolean;
}
export const NO_OPT_INS: ObsLabelsChoice = Object.freeze({ scope: "none", rules: false, orders: false });

const MODE_CHOICE: Readonly<Record<OptInMode, ObsLabelsChoice>> = Object.freeze({
  scope_account: { scope: "account", rules: false, orders: false },
  scope_account_region: { scope: "account_region", rules: false, orders: false },
  rules: { scope: "none", rules: true, orders: false },
  orders: { scope: "none", rules: false, orders: true },
});

// The scope variable that sizes each scope-bound key, and the most the label factory can bind of it.
type SizeVar = keyof ScopeSizes;
const SIZE_OF: Readonly<Partial<Record<LabelKey, SizeVar>>> = Object.freeze({
  account: "accounts",
  region: "regions",
  cluster: "clusters",
  rule_id: "rules",
  order: "orders",
});
export const SIZE_CAPS: Readonly<Record<SizeVar, number>> = Object.freeze({
  accounts: BOUND_MAX,
  regions: REGION_LABELS.length,
  clusters: BOUND_MAX,
  rules: BOUND_MAX,
  orders: BOUND_MAX,
});

// The largest scope a signed record can bind: every bound key at the factory's bound, every region.
export const MAX_SIGNED_SCOPE: ScopeSizes = Object.freeze({ ...SIZE_CAPS });

// The reference estate the ceilings are sized for: 400 accounts, 30 regions and 20 clusters, with 1,000 rules in the
// built catalogue and 100 live standing orders.
export const REFERENCE_SCOPE: ScopeSizes = Object.freeze({
  accounts: 400,
  regions: 30,
  clusters: 20,
  rules: 1_000,
  orders: 100,
});

const sizeOf = (sizes: ScopeSizes, v: SizeVar): number => {
  const n = sizes[v] ?? 0;
  return Number.isFinite(n) && n > 0 ? Math.min(Math.floor(n), SIZE_CAPS[v]) : 0;
};

// Well-formed stand-in members for a bound key, for counting only: the n-th account, cluster, rule, order or route.
// Never estate values; nothing renders them.
function synthetic(key: LabelKey, n: number): readonly LabelValue[] {
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    if (key === "account") out.push(String(i).padStart(12, "0"));
    else if (key === "cluster") out.push(`c-${i}`);
    else if (key === "rule_id")
      out.push(
        `V-${String(i % 1000).padStart(3, "0")}${i < 1000 ? "" : String.fromCharCode(96 + Math.floor(i / 1000))}`,
      );
    else if (key === "order") out.push(i.toString(16).padStart(12, "0"));
    else if (key === "route") out.push(`/r${i}`);
    else if (key === "version") out.push(`0.0.${i}`);
    else if (key === "release") out.push(`r${i}`);
    else if (key === "digest") out.push(`sha256:${i.toString(16).padStart(64, "0")}`);
    else out.push(`${key}-${i}`);
  }
  return out as unknown as readonly LabelValue[];
}

const BUILD_KEYS: ReadonlySet<LabelKey> = new Set(["version", "release", "digest"]);

// The members a key can take in a scope of these sizes.
function domainOf(key: LabelKey, sizes: ScopeSizes): readonly LabelValue[] {
  if (key === "region") return staticMembers("region").slice(0, sizeOf(sizes, "regions"));
  const v = SIZE_OF[key];
  if (v !== undefined) return synthetic(key, sizeOf(sizes, v));
  // The build constants: one value each.
  if (BUILD_KEYS.has(key)) return synthetic(key, 1);
  if (key === "route") return synthetic(key, Math.max(...Object.values(ROUTE_CAPS)));
  const members = staticMembers(key as StaticKey);
  return members.length > 0 ? members : [OTHER as LabelValue];
}

// Every valid tuple of a metric's full label set in a scope of these sizes: the metric's own `validTuples`, else the
// product of its keys' domains.
export function* validTuplesOf(m: MetricDef, sizes: ScopeSizes): Generator<readonly LabelValue[]> {
  if (m.validTuples !== undefined) {
    yield* m.validTuples(sizes);
    return;
  }
  const domains = m.labels.map((k) => domainOf(k, sizes));
  if (domains.some((d) => d.length === 0)) return;
  const idx = domains.map(() => 0);
  for (;;) {
    yield idx.map((i, j) => (domains[j] as readonly LabelValue[])[i] as LabelValue);
    let j = domains.length - 1;
    while (j >= 0) {
      idx[j] = (idx[j] as number) + 1;
      if ((idx[j] as number) < (domains[j] as readonly LabelValue[]).length) break;
      idx[j] = 0;
      j -= 1;
    }
    if (j < 0) return;
  }
}

// The opt-in keys a choice turns on. `account` scope carries accounts and clusters; `account_region` adds regions.
function enabledKeys(choice: ObsLabelsChoice): ReadonlySet<LabelKey> {
  const on = new Set<LabelKey>();
  if (choice.scope !== "none") {
    on.add("account");
    on.add("cluster");
  }
  if (choice.scope === "account_region") on.add("region");
  if (choice.rules) for (const k of OPT_IN_KEYS.rules) on.add(k);
  if (choice.orders) for (const k of OPT_IN_KEYS.orders) on.add(k);
  return on;
}

const OPT_IN_KEY_SET: ReadonlySet<LabelKey> = new Set(Object.values(OPT_IN_KEYS).flat() as LabelKey[]);

// The keys a metric's series carry under a choice: its opt-in keys that are off are summed away. Null when every key is
// opt-in and none is on: the metric is absent.
export function effectiveKeys(m: MetricDef, choice: ObsLabelsChoice): readonly LabelKey[] | null {
  if (m.optIn === undefined) return m.labels;
  const on = enabledKeys(choice);
  const keys = m.labels.filter((k) => !OPT_IN_KEY_SET.has(k) || on.has(k));
  return keys.length === 0 ? null : keys;
}

const seriesPerTuple = (m: MetricDef): number =>
  m.kind === "histogram" && m.buckets !== undefined ? BUCKETS[m.buckets].length + 3 : 1;

// The series one scrape can carry for a metric: its valid tuples projected onto the keys the choice keeps.
export function seriesCount(m: MetricDef, sizes: ScopeSizes, choice: ObsLabelsChoice): number {
  const keys = effectiveKeys(m, choice);
  if (keys === null) return 0;
  let tuples = 0;
  if (m.validTuples === undefined) {
    // A product of domains: the keys summed away take no part, so a sum over an empty opt-in domain still exists.
    tuples = keys.reduce((acc, k) => acc * domainOf(k, sizes).length, 1);
  } else if (keys.length === m.labels.length) {
    for (const _ of validTuplesOf(m, sizes)) tuples += 1;
  } else {
    const keep = keys.map((k) => m.labels.indexOf(k));
    const seen = new Set<string>();
    for (const t of validTuplesOf(m, sizes)) seen.add(keep.map((i) => t[i]).join("\u0000"));
    tuples = seen.size;
  }
  return tuples * seriesPerTuple(m);
}

export function familyTotals(sizes: ScopeSizes, choice: ObsLabelsChoice): Record<Family, number> {
  const totals = Object.fromEntries(METRIC_FAMILIES.map((f) => [f, 0])) as Record<Family, number>;
  for (const m of CATALOG) totals[m.family] += seriesCount(m, sizes, choice);
  return totals;
}

// The series one opt-in adds over no opt-ins, summed over every family.
export function optInExtra(mode: OptInMode, sizes: ScopeSizes): number {
  let extra = 0;
  for (const m of CATALOG) {
    if (m.optIn === undefined) continue;
    extra += seriesCount(m, sizes, MODE_CHOICE[mode]) - seriesCount(m, sizes, NO_OPT_INS);
  }
  return extra;
}

// ---- obs-series.json: what the kernel needs to price an `observe.labels` record ----
//
// The kernel never imports this module.

export interface SeriesTerm {
  family: Family;
  coef: number;
  per: SizeVar[];
}

export interface ObsSeriesFile {
  version: 1;
  families: Record<Family, { series: number; ceiling: number }>;
  caps: Record<SizeVar, number>;
  opt_ins: Record<OptInMode, { ceiling: number; terms: SeriesTerm[] }>;
}

// A metric's series under a key set, as one term: the fixed domains multiply into the coefficient, the scope-bound keys
// stay variables. Only for product-of-domains metrics: an opt-in metric never states its own valid tuples.
function term(m: MetricDef, keys: readonly LabelKey[], sign: 1 | -1): SeriesTerm {
  if (m.validTuples !== undefined) throw new Error("an opt-in metric states no validTuples of its own");
  let coef = seriesPerTuple(m) * sign;
  const per: SizeVar[] = [];
  for (const k of keys) {
    const v = SIZE_OF[k];
    if (v !== undefined) per.push(v);
    else coef *= domainOf(k, REFERENCE_SCOPE).length;
  }
  return { family: m.family, coef, per: per.sort() };
}

function optInTerms(mode: OptInMode): SeriesTerm[] {
  const merged = new Map<string, SeriesTerm>();
  for (const m of CATALOG) {
    if (m.optIn === undefined) continue;
    const on = effectiveKeys(m, MODE_CHOICE[mode]);
    const off = effectiveKeys(m, NO_OPT_INS);
    if (on !== null && off !== null && on.length === off.length) continue;
    for (const t of [on === null ? null : term(m, on, 1), off === null ? null : term(m, off, -1)]) {
      if (t === null) continue;
      const id = `${t.family}|${t.per.join(",")}`;
      const had = merged.get(id);
      merged.set(id, had === undefined ? t : { ...had, coef: had.coef + t.coef });
    }
  }
  return [...merged.values()]
    .filter((t) => t.coef !== 0)
    .sort((a, b) => `${a.family}|${a.per.join(",")}`.localeCompare(`${b.family}|${b.per.join(",")}`));
}

export function renderObsSeries(): ObsSeriesFile {
  const totals = familyTotals(REFERENCE_SCOPE, NO_OPT_INS);
  const families = Object.fromEntries(
    METRIC_FAMILIES.map((f) => [f, { series: totals[f], ceiling: SERIES_CEILINGS[f] }]),
  ) as ObsSeriesFile["families"];
  const opt_ins = Object.fromEntries(
    OPT_IN_MODES.map((mode) => [mode, { ceiling: OPT_IN_CEILINGS[mode], terms: optInTerms(mode) }]),
  ) as ObsSeriesFile["opt_ins"];
  return { version: 1, families, caps: { ...SIZE_CAPS }, opt_ins };
}

// ---- docs/reference/METRICS.md ----

const n = (x: number): string => x.toLocaleString("en-US");

const FAMILY_WORDS: Readonly<Record<Family, string>> = Object.freeze({
  liveness: "Catalog entries for the health of the metrics collector.",
  process: "Catalog entries for individual components.",
  detail: "Reserved. This release does not publish this family through `observe.endpoint`.",
  estate: "Reserved for severity totals and closed classes. This release does not publish this family.",
  defend: "Reserved. This release does not publish this family through `observe.endpoint`.",
});

const MODE_WORDS: Readonly<Record<OptInMode, string>> = Object.freeze({
  scope_account: "`observe.labels.scope: account`",
  scope_account_region: "`observe.labels.scope: account_region`",
  rules: "`observe.labels.rules: true`",
  orders: "`observe.labels.orders: true`",
});

const termWords = (t: SeriesTerm): string =>
  t.per.length === 0 ? `${t.coef}` : `${t.coef === 1 ? "" : t.coef === -1 ? "-" : `${t.coef} × `}${t.per.join(" × ")}`;

// The metrics reference, rendered from the catalogue. tools/gen-metrics-doc.ts writes it; catalog.test.ts holds the
// file equal to this.
export function renderMetricsDoc(): string {
  const totals = familyTotals(REFERENCE_SCOPE, NO_OPT_INS);
  const out: string[] = [
    "# Metrics",
    "",
    "`observe.endpoint` and `observe.labels` are reserved. This release does not use either setting.",
    "Changing them has no effect on metrics or labels. The counts below come from the metrics catalog.",
    "",
    "Counts include one series per label combination. Histograms count each bucket plus `+Inf`, `_sum` and `_count`.",
    "",
    "## Families",
    "",
    "| Family | Series | Ceiling |",
    "|---|---|---|",
    ...METRIC_FAMILIES.map((f) => `| \`${f}\` | ${n(totals[f])} | ${n(SERIES_CEILINGS[f])} |`),
    "",
  ];
  for (const f of METRIC_FAMILIES) {
    out.push(`## \`${f}\`: ${n(totals[f])} series, ceiling ${n(SERIES_CEILINGS[f])}`, "", FAMILY_WORDS[f], "");
    out.push("| Name | Kind | Labels | Series | Meaning |", "|---|---|---|---|---|");
    for (const m of familyOf(f)) {
      const kind = m.buckets === undefined ? m.kind : `${m.kind} \`${m.buckets}\``;
      const labels = m.labels.length === 0 ? "none" : m.labels.map((k) => `\`${k}\``).join(", ");
      const opt = m.optIn === undefined ? "" : ` (reserved \`${m.optIn}\`)`;
      out.push(
        `| \`${promName(m)}\` | ${kind} | ${labels}${opt} | ${n(seriesCount(m, REFERENCE_SCOPE, NO_OPT_INS))} | ${m.help} |`,
      );
    }
    out.push("");
  }
  out.push(
    "## Reserved labels",
    "",
    "These estimates show how scope affects series counts. The family totals above exclude these labels.",
    `The reference environment has ${n(REFERENCE_SCOPE.accounts)} accounts, ${n(REFERENCE_SCOPE.regions)} regions, ${n(REFERENCE_SCOPE.clusters)} clusters, ${n(REFERENCE_SCOPE.rules ?? 0)} rules and ${n(REFERENCE_SCOPE.orders ?? 0)} live standing orders.`,
    "The kernel checks the worst case against each ceiling (`obs_cardinality`). Passing this check does not enable labels.",
    "",
    "| Reserved setting | Extra series | At the reference environment | Ceiling |",
    "|---|---|---|---|",
  );
  for (const mode of OPT_IN_MODES) {
    const words = optInTerms(mode).map(termWords).join(" + ").replaceAll("+ -", "- ");
    out.push(
      `| ${MODE_WORDS[mode]} | ${words} | ${n(optInExtra(mode, REFERENCE_SCOPE))} | ${n(OPT_IN_CEILINGS[mode])} |`,
    );
  }
  out.push("", "## Histogram buckets", "", "| Set | Upper bounds (seconds) |", "|---|---|");
  for (const id of BUCKET_SET_IDS) out.push(`| \`${id}\` | ${BUCKETS[id].join(", ")} |`);
  out.push("");
  return out.join("\n");
}
