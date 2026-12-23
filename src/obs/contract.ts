import { z } from "zod";
import type { LAMBDA_ENTRIES, TRUST_FUNCTIONS } from "../install/contract.js";
import { Sev } from "../model/primitives.js";
import {
  LATE_META_CODES,
  LEGACY_UNDECLARED as LEGACY_SELF_CODES,
  type RunbookId,
  type SelfCode,
} from "../rules/selfcodes/index.js";
import { OP_BUDGET_IDS, type StepName } from "../run/budgets.js";
import {
  BUCKET_SET_IDS,
  type BucketSetId,
  METRIC_FAMILIES,
  METRIC_KINDS,
  METRIC_UNITS,
  type MetricDef,
} from "./catalog.js";
import type { LogEvent } from "./events.js";
import { HEALTH_CHECK_IDS, LABEL_DOMAINS, LABEL_KEYS, type LabelKey, OPT_IN_KEYS, type OptIn } from "./labels.js";

// The observability contract (observability design section 4).

// The five contract directories and the subsystem each declares for. The directory names are the code's; the subsystem
// names are the design's.
export const CONTRACT_DIRS = {
  defend: "defend",
  intel: "intelligence",
  authority: "authority",
  release: "distribution",
  witness: "resilience",
  // the agents.
  agent: "agents",
  // the event lane.
  lane: "lane",
} as const;
export type ContractDir = keyof typeof CONTRACT_DIRS;
export type Subsystem = (typeof CONTRACT_DIRS)[ContractDir];
export const SUBSYSTEMS = Object.values(CONTRACT_DIRS) as readonly Subsystem[];

// One Health tile per subsystem. A contract may declare only its own.
export const TILE_OF = {
  defend: "defend",
  intelligence: "intelligence",
  authority: "authority",
  distribution: "release",
  resilience: "witness",
  agents: "agents",
  lane: "lane",
} as const satisfies Record<Subsystem, string>;
export type TileId = (typeof TILE_OF)[Subsystem];
const TILE_IDS = Object.values(TILE_OF) as [TileId, ...TileId[]];

// Every declared tile is drawn on this console page; a tile is refused while the console has no such route.
export const HEALTH_ROUTE = "/health";

// The operation budgets a step may report against: the intelligence design's closed `BudgetId` enum, owned by
// run/budgets.ts beside the walls.
export const BUDGET_IDS = OP_BUDGET_IDS;
export type BudgetId = (typeof BUDGET_IDS)[number];

// A Lambda function's name is its key in the release's function list; every change that adds a function adds its key.
export type LambdaName = keyof typeof LAMBDA_ENTRIES | keyof typeof TRUST_FUNCTIONS;

// Codes a hostile input can raise. A detection moves them, so they are never default-visible.
export const NEVER_ORACLE_SAFE_CODES: readonly string[] = [
  ...new Set<string>(["LLM_CANARY_HIT", "LLM_UNAVAILABLE", ...LATE_META_CODES]),
];

// What existed before the contract and has no runbook, owning channel or declaring subsystem yet
// (OBSERVABILITY-FIT 0.2). Each list may only shrink, and tools/obs-contract.test.ts holds a frozen copy of each to
// prove it. Everything outside these lists is declared in full, in exactly one contract, or the build fails.
//   self_codes: codes declared nowhere. There is one list of them, kept beside the codes in the self-code index
// so a code leaves it in the same edit that gives it a runbook and a channel.
//   log_calls: the number of direct logger calls left in src/, counted by type in the contract test. When calls
//                   move to obsLog the number comes down with them.
//   log_events: the catalogue members (src/obs/events.ts) that existed when the contract landed (M0). A member
//                   leaves the list in the same edit that declares it in a contract.
//   console_routes: the console route templates that existed when the contract landed.
//   metrics: the catalogue entries (src/obs/catalog.ts) that existed when the contract landed.
export const LEGACY_UNDECLARED = {
  self_codes: LEGACY_SELF_CODES,
  log_calls: 0,
  log_events: [
    "run.tick.skipped",
    "run.tick.due",
    "run.step.finished",
    "run.step.breached",
    "run.step.degraded",
    "run.step.failed",
    "run.summary",
    "process.loop.drained",
    "process.unhandled",
    "process.failed",
    "config.invalid",
    "config.warning",
    "aws.session.hub",
    "aws.session.spoke",
    "aws.session.spoke_failed",
    "scope.planned",
    "scope.abandoned",
    "collect.state.read",
    "collect.budget.reserved",
    "collect.cells.unbuilt",
    "collect.deadline.in_flight",
    "collect.pages.unkinded",
    "collect.api.failed",
    "collect.item.rejected",
    "collect.totals",
    "collect.cluster.read",
    "collect.ec2.pin_refused",
    "collect.eks_audit.incomplete",
    "collect.eks_audit.narrowed",
    "collect.flowlogs.incomplete",
    "collect.flowlogs.over_share",
    "collect.orgs.mode_stale",
    "collect.s3.account_pab_unread",
    "cluster.preflight",
    "normalise.totals",
    "normalise.schema.rejected",
    "canary.lane",
    "diff.started",
    "diff.totals",
    "graph.finished",
    "rules.totals",
    "model.off",
    "model.finished",
    "model.failed",
    "model.cache.stale",
    "model.rung.recovered",
    "model.rung.refused",
    "model.answer.truncated",
    "model.answer.filtered",
    "model.batch.split",
    "selfcheck.preflight",
    "selfcheck.finished",
    "selfcheck.egress.closed",
    "selfcheck.egress.open",
    "selfcheck.fingerprints.absent",
    "baseline.selected",
    "baseline.unparsed",
    "baseline.history.read",
    "baseline.image.unknown",
    "baseline.ledger.unreadable",
    "baseline.resident.unavailable",
    "chain.unverified",
    "died.found",
    "died.in_flight",
    "died.unledgered",
    "died.marker.unreadable",
    "died.markers.truncated",
    "deadman.read",
    "ledger.heads.read",
    "ledger.head.repair_failed",
    "ledger.credentials.read",
    "ledger.credentials.unreadable",
    "ledger.credentials.unverified",
    "ledger.decisions.read",
    "ledger.decisions.unreadable",
    "ledger.decisions.unverified",
    "ledger.witness.reconciled",
    "ledger.witness.unreadable",
    "ledger.witness.truncated",
    "policy.quorum.short",
    "gate.runs.unreadable",
    "gate.runs.truncated",
    "gate.credentials.unreadable",
    "gate.requests.unlisted",
    "gate.requests.truncated",
    "gate.requests.uncounted",
    "gate.requests.unverified",
    "gate.request.unreadable",
    "gate.request.untaken",
    "gate.verdict.unreadable",
    "gate.verdict.unwritten",
    "gate.marker.unwritten",
    "gate.schedule",
    "gate.schedule.unread",
    "render.digest.built",
    "render.digest.refused",
    "render.failure.refused",
    "dashboard.rendered",
    "dashboard.unbuilt",
    "dashboard.history.unreadable",
    "dashboard.sweep.elided",
    "persist.finished",
    "persist.step.failed",
    "persist.history.unreadable",
    "persist.dashboard.failed",
    "persist.ledger.failed",
    "persist.post.failed",
    "push.unconfigured",
    "push.quiet",
    "push.notify.refused",
    "push.notify.undelivered",
    "state.object.written",
    "state.key.unexpected",
    "sink.unassembled",
    "sink.preflight",
    "sink.preflight.unavailable",
    "sink.identity.mismatch",
    "sink.digest.refused",
    "sink.thread.posted",
    "sink.completion.sent",
    "sink.completion.refused",
    "sink.completion.walled",
    "console.listening",
    "console.request",
    "console.request.unverified",
    "console.request.crashed",
    "console.route.failed",
    "console.route.unformed",
    "console.read.failed",
    "console.download",
    "console.edge.read",
    "console.intent_key",
    "console.decision.recorded",
    "console.decision.unrecorded",
    "console.passkey.recorded",
    "console.passkey.unrecorded",
    "console.run_request.recorded",
    "console.run_request.unrecorded",
    "console.secret.pending",
    "console.secret.replaced",
    "console.secret.unwritten",
    "console.secret.value_unwritten",
    "suppress.drafted",
    "suppress.renewed",
    "setup.request",
    "setup.request.cross_site",
    "setup.request.failed",
    "authority.fold",
    "telemetry.written",
    "telemetry.unwritten",
    "analytics.step",
    "export.rendered",
    "export.refused",
    "obs.scrape",
    "obs.read.failed",
    "obs.push.failed",
    "obs.push.refused",
    "relay.delivered",
    "relay.failed",
    "label.refused",
    "stdout.foreign",
    "log.event.refused",
  ],
  console_routes: [
    "/",
    "/api/status",
    "/clusters",
    "/config",
    "/coverage",
    "/decisions",
    "/f/:id",
    "/findings",
    "/findings/rows",
    "/install",
    "/passkeys",
    "/passkeys/register",
    "/passkeys/revoke",
    "/runs",
    "/runs/:run_id",
    "/runs/decide",
    "/runs/request",
    "/setup",
    "/signout",
  ],
  metrics: [
    "wardensec.build_info",
    "wardensec.up",
    "wardensec.obs.projection_age",
    "wardensec.telemetry.age",
    "wardensec.run.last_finished_timestamp",
    "wardensec.run.last_complete_timestamp",
    "wardensec.run.interval",
    "wardensec.run.last_state",
    "wardensec.runs",
    "wardensec.runs_died",
    "wardensec.receipt.coverage",
    "wardensec.chain_ok",
    "wardensec.witness.statement_age",
    "wardensec.witness.integrity_ok",
    "wardensec.license.state",
    "wardensec.license.expiry_timestamp",
    "wardensec.health.status",
    "wardensec.health.driver",
    "wardensec.slo",
    "wardensec.slo.budget_remaining",
    "wardensec.slo.target",
    "wardensec.obs.start_time",
    "wardensec.obs.read_errors",
    "wardensec.obs.label_refused",
    "wardensec.scrapes",
    "wardensec.process.up",
    "wardensec.process.heap_used",
    "wardensec.eventloop.lag",
    "wardensec.process.start_time",
    "wardensec.run.last_duration",
    "wardensec.run.boot_delay",
    "wardensec.step.last_duration",
    "wardensec.step.last_wall",
    "wardensec.step.outcomes",
    "wardensec.memory.peak",
    "wardensec.memory.limit",
    "wardensec.receipts",
    "wardensec.collector.cells",
    "wardensec.collector.last_duration",
    "wardensec.collector.api_calls",
    "wardensec.collector.bytes",
    "wardensec.collector.errors",
    "wardensec.ratelimit.wait",
    "wardensec.api.throttles",
    "wardensec.queue.depth",
    "wardensec.event_family.observed",
    "wardensec.freshness",
    "wardensec.model.state",
    "wardensec.model.calls",
    "wardensec.model.latency",
    "wardensec.model.tokens",
    "wardensec.model.cost_reported",
    "wardensec.model.spend_day",
    "wardensec.model.spend_cap",
    "wardensec.canary.planted",
    "wardensec.canary.hits",
    "wardensec.gate.discards",
    "wardensec.claims",
    "wardensec.budget.used",
    "wardensec.graph.jewels",
    "wardensec.self_codes.open",
    "wardensec.alarm_state",
    "wardensec.alarm_state.read_timestamp",
    "wardensec.witness.check",
    "wardensec.witness.open_alarms",
    "wardensec.witness.placement",
    "wardensec.delivery.last",
    "wardensec.export.last_delivered_timestamp",
    "wardensec.export.backlog_records",
    "wardensec.http.requests",
    "wardensec.http.request_duration",
    "wardensec.scope.cell_ok",
    "wardensec.findings.open",
    "wardensec.findings.opened",
    "wardensec.findings.resolved",
    "wardensec.time_to_detect",
    "wardensec.time_to_resolve",
    "wardensec.exposure.open",
    "wardensec.attack_paths.open",
    "wardensec.technique.coverage",
    "wardensec.rule.precision",
    "wardensec.defend.armed",
    "wardensec.defend.paused",
    "wardensec.defend.tick_age",
    "wardensec.defend.acts_live",
    "wardensec.defend.acts",
    "wardensec.standing_order.matches",
  ],
} as const satisfies {
  self_codes: readonly SelfCode[];
  log_calls: number;
  log_events: readonly LogEvent[];
  console_routes: readonly RouteTemplate[];
  metrics: readonly string[];
};

// ---------------------------------------------------------------------------------------------------------------
//
// Metrics.

export type { MetricDef };
export { METRIC_FAMILIES, METRIC_KINDS, METRIC_UNITS };

// Where a metric's points come from.
export const LISTENER_COMPONENTS = LABEL_DOMAINS.component;
export const GUARDED_GROUP_PREFIX = "/wardensec/ledger";

export type MetricSource =
  | { kind: "listener"; component: (typeof LISTENER_COMPONENTS)[number] }
  | { kind: "filter" | "emf"; group: string; guarded: boolean; namespace: string; metric_name: string }
  | { kind: "aws"; namespace: string; metric_name: string };

// Who reads a metric. An alarm is `presence` when added points can page but never silence it, `convenience` when it
// fires on absence or a difference.
export const METRIC_READERS = [
  "dashboard",
  "alarm_presence",
  "alarm_convenience",
  "health_check",
  "verdict",
  "slo",
] as const;
export type MetricReader = (typeof METRIC_READERS)[number];

export interface ContractMetric extends MetricDef {
  source: MetricSource;
  readers: readonly MetricReader[];
  // The repo-relative file that emits it (a module, or the template that creates the filter or the resource).
  producer: string;
}

// The readers each source may feed. A health check, a verdict or a service level reads only what nobody in the estate
// can forge.
export function allowedReaders(source: MetricSource): readonly MetricReader[] {
  if (source.kind === "aws") return METRIC_READERS;
  if (source.kind === "listener") return ["dashboard", "alarm_presence", "alarm_convenience"];
  if (source.kind === "filter" && source.guarded) return ["dashboard", "alarm_presence", "alarm_convenience"];
  return ["dashboard", "alarm_presence"];
}

// The source-group rule, as one sentence for the first thing wrong, or null.
export function metricReaderProblem(m: { source: MetricSource; readers: readonly MetricReader[] }): string | null {
  const s = m.source;
  if (s.kind === "filter" || s.kind === "emf") {
    const guarded = s.group.startsWith(GUARDED_GROUP_PREFIX);
    if (s.guarded && !guarded) return `${s.group} is not a guarded group`;
    if (!s.guarded && guarded) return `${s.group} is a guarded group; record it as guarded`;
  }
  const allowed = allowedReaders(s);
  const refused = m.readers.find((r) => !allowed.includes(r));
  return refused === undefined ? null : `a ${s.kind} metric may not feed ${refused}`;
}

// ---------------------------------------------------------------------------------------------------------------
//
// The rest of the contract (section 4).

// A runbook is a file stem under runbooks/. The self-code index owns the type, so both shapes agree.
export type { RunbookId };
export type OwnerChannel = "pager" | "notice" | "page";
export type SentenceId = string;
// The closed check ids, owned by src/obs/labels.ts so a label and a check can never disagree.
export type HealthCheckId = (typeof HEALTH_CHECK_IDS)[number];
export type WitnessCode = string;
// A log event is a member of the closed catalogue, so a contract cannot name an event nobody can log.
export type { LogEvent };
export type RouteTemplate = `/${string}`;

export interface ContractStep {
  name: StepName | LambdaName;
  wall_ms: number | null;
  budgets: readonly BudgetId[];
}

export interface ContractRecord {
  key_pattern: string;
  schema: z.ZodType;
  sealed_by: "objects" | "after" | "ledger" | "witness";
}

export interface ContractSelfCode {
  code: SelfCode;
  band: Sev;
  runbook: RunbookId;
  owner_channel: OwnerChannel;
  // Whether a detection can move it (rule 6). True needs the oracle test, like a metric.
  oracleSafe: boolean;
}

export interface ContractWitnessCode {
  code: WitnessCode;
  class: "integrity" | "detection";
  runbook: RunbookId;
}

export interface ContractHealth {
  tile: TileId;
  states: Readonly<Record<string, SentenceId>>;
  checks: readonly HealthCheckId[];
}

export interface ObsContract {
  subsystem: Subsystem;
  metrics: readonly ContractMetric[];
  // Every closed enum it wants counted, imported from the module that owns it, never copied.
  enums: Readonly<Record<string, readonly string[]>>;
  steps: readonly ContractStep[];
  records: readonly ContractRecord[];
  self_codes: readonly ContractSelfCode[];
  witness_codes?: readonly ContractWitnessCode[];
  health: readonly ContractHealth[];
  log_events: readonly LogEvent[];
  console_routes: readonly RouteTemplate[];
}

// ---------------------------------------------------------------------------------------------------------------
//
// The runtime shape, so a cast or a stray `any` cannot slip a malformed line past the types.

const Word = z.string().regex(/^[a-z][a-z0-9_]*$/);
const DottedId = z.string().regex(/^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$/);
const Runbook = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/);
const UpperCode = z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/);
const CwMetricName = z.string().regex(/^[A-Za-z][A-Za-z0-9]{0,254}$/);

const LogGroupSource = {
  group: z.string().regex(/^\/[A-Za-z0-9_./-]{1,511}$/),
  guarded: z.boolean(),
  namespace: z.string().regex(/^Wardensec(\/[A-Za-z0-9]+)?$/),
  metric_name: CwMetricName,
};

const MetricSourceSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("listener"), component: z.enum(LISTENER_COMPONENTS) }),
  z.strictObject({ kind: z.literal("filter"), ...LogGroupSource }),
  z.strictObject({ kind: z.literal("emf"), ...LogGroupSource }),
  z.strictObject({
    kind: z.literal("aws"),
    namespace: z.string().regex(/^AWS\/[A-Za-z0-9]+$/),
    metric_name: CwMetricName,
  }),
]);

const ContractMetricSchema = z.strictObject({
  otel: z.string().regex(/^wardensec(\.[a-z0-9_]+)+$/),
  kind: z.enum(METRIC_KINDS),
  unit: z.enum(METRIC_UNITS),
  labels: z.array(z.enum(LABEL_KEYS as [LabelKey, ...LabelKey[]])),
  validTuples: z.custom<MetricDef["validTuples"]>((v) => typeof v === "function").optional(),
  family: z.enum(METRIC_FAMILIES),
  oracleSafe: z.boolean(),
  optIn: z.enum(Object.keys(OPT_IN_KEYS) as [OptIn, ...OptIn[]]).optional(),
  buckets: z.enum(BUCKET_SET_IDS as [BucketSetId, ...BucketSetId[]]).optional(),
  emf: z.enum(["summary", "detailed"]).optional(),
  help: z.string().regex(/^[A-Z][^\n]{0,198}\.$/, "help is one constant sentence"),
  source: MetricSourceSchema,
  readers: z.array(z.enum(METRIC_READERS)).min(1),
  producer: z
    .string()
    .regex(/^[a-z][A-Za-z0-9_./-]*$/)
    .refine((p) => !p.includes(".."), "producer is a path inside the repository"),
});

export const ObsContractSchema = z.strictObject({
  subsystem: z.enum(SUBSYSTEMS as [Subsystem, ...Subsystem[]]),
  metrics: z.array(ContractMetricSchema),
  enums: z.record(z.string().regex(/^[A-Z][A-Za-z0-9]*$/), z.array(z.string().regex(/^[A-Za-z0-9_.:-]{1,64}$/)).min(1)),
  steps: z.array(
    z.strictObject({
      name: Word,
      wall_ms: z.number().int().positive().nullable(),
      budgets: z.array(Word),
    }),
  ),
  records: z.array(
    z.strictObject({
      key_pattern: z
        .string()
        .regex(/^[a-z0-9][a-z0-9_<>./-]*$/)
        .refine((p) => !p.includes(".."), "a key pattern never climbs"),
      schema: z.instanceof(z.ZodType),
      sealed_by: z.enum(["objects", "after", "ledger", "witness"]),
    }),
  ),
  self_codes: z.array(
    z.strictObject({
      code: UpperCode,
      band: Sev,
      runbook: Runbook,
      owner_channel: z.enum(["pager", "notice", "page"]),
      oracleSafe: z.boolean(),
    }),
  ),
  witness_codes: z
    .array(z.strictObject({ code: UpperCode, class: z.enum(["integrity", "detection"]), runbook: Runbook }))
    .optional(),
  health: z.array(
    z.strictObject({
      tile: z.enum(TILE_IDS),
      states: z.record(Word, DottedId).refine((s) => Object.keys(s).length > 0, "a tile has at least one state"),
      checks: z.array(z.enum(HEALTH_CHECK_IDS)).min(1),
    }),
  ),
  log_events: z.array(z.string().regex(/^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$/)),
  console_routes: z.array(z.string().regex(/^\/[A-Za-z0-9_:./-]*$/)),
});
