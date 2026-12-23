// The run telemetry record (.1). The schema is strict: an unknown key anywhere is refused. Every capped array is filled
// by the bounded builders (src/obs/bounded.ts), so validation never fails on length, and every cut is stated in
// `<field>_elided`.

import { gunzipSync, gzipSync } from "node:zlib";
import { z } from "zod";
import { DEFEND_READ_REASONS } from "../defend/integrity.js";
import { parseUnknown } from "../json/parse.js";
import { WARDEN_ERROR_CODES } from "../model/errors.js";
import { EventFamily } from "../model/event.js";
import { AccountId, GitSha, ImageDigest, InstanceId, RegionOrGlobal, RunId, Sev, Token } from "../model/primitives.js";
import { CollectorId } from "../model/receipt.js";
import { RunStartTrigger } from "../model/run-request.js";
import { SelfCodeSchema } from "../rules/selfcodes/index.js";
import { STEP_LABELS } from "../run/budgets.js";
import type { PersistStep } from "../state/persist.js";
import { bounded, CAPS, keepSelfCode, ORDERS } from "./bounded.js";
import { BUCKET_SET_IDS, BUCKETS, type BucketSetId } from "./catalog.js";
import { ERROR_CLASSES, ERROR_NAMES, type ErrorInfo, FRAMES_MAX, REQUEST_ID_PATTERN } from "./errors.js";
import { ID_PATTERNS } from "./fields.js";
import { ALARM_TOKENS, BOUND_PATTERNS, CELL_STATUSES, HEALTH_CHECK_IDS, LABEL_DOMAINS, SCRAPER_IDS } from "./labels.js";
import { UNTRUSTED_CLASSES, UNTRUSTED_HASH_HEX, untrusted, untrustedOut } from "./untrusted.js";

// ---- Closed helpers ----

// A closed enum. A domain whose owner has not landed is empty, and then no value is a member.
function closed<const T extends string>(list: readonly T[]) {
  return z.enum(list as unknown as [T, ...T[]]);
}

// A record keyed by a closed list: every key present, no other key admitted. A missing count is never read as zero.
function closedRecord<const K extends string, V extends z.ZodType>(keys: readonly K[], value: V) {
  const shape = Object.fromEntries(keys.map((k) => [k, value])) as { [P in K]: V };
  return z.strictObject(shape);
}

// A record of zeros (or of `make()`) over a closed list, for builders and fixtures.
export function zeroCounts<const K extends string>(keys: readonly K[]): Record<K, number>;
export function zeroCounts<const K extends string, V>(keys: readonly K[], make: () => V): Record<K, V>;
export function zeroCounts<const K extends string, V>(keys: readonly K[], make?: () => V): Record<K, V | number> {
  return Object.fromEntries(keys.map((k) => [k, make === undefined ? 0 : make()])) as Record<K, V | number>;
}

// ---- Grammars ----

const int = z.int();
const NonNegInt = z.int().nonnegative();
const Permille = z.int().min(0).max(1000);

// A UTC timestamp as Date#toISOString writes it (milliseconds optional), and a real instant.
export const IsoTime = z
  .string()
  .regex(ID_PATTERNS.iso_time)
  .refine((s) => Number.isFinite(Date.parse(s)), "expected a real instant");

// A span id and a trace id: lowercase hex, never all zeros (OTLP refuses a zero id).
export const SpanId = z.string().regex(ID_PATTERNS.span_id);
export const TraceId = z.string().regex(ID_PATTERNS.trace_id);
// A hash prefix: lowercase hex, zeros allowed (the genesis record's previous hash).
const Hex16 = z.string().regex(/^[0-9a-f]{16}$/);

const ReleaseName = z.string().regex(BOUND_PATTERNS.release);
export const ClusterKey = z.string().regex(BOUND_PATTERNS.cluster);
// A runbook file name under runbooks/, without `.md`.
export const RunbookId = z.string().regex(/^(R|SELF)-[A-Za-z0-9-]{1,59}$/);

// ---- Domains ----

const Profile = closed(LABEL_DOMAINS.profile);
const StepName = closed(STEP_LABELS);
const CellStatus = closed(CELL_STATUSES);
const ErrorClass = closed(ERROR_CLASSES);
const Collector = CollectorId;
const ServiceId = closed(LABEL_DOMAINS.service);
// Pending domains (src/obs/labels.ts PENDING_DOMAINS): empty until the intelligence design exports its enums, so a
// planner call, a gate count, a refusal count, a technique row or a budget cannot be recorded before then.
const BrokerStatus = closed(LABEL_DOMAINS.broker_status);
const GateCodes = LABEL_DOMAINS.gate;
const FqRefusalCodes = LABEL_DOMAINS.gate;
const TacticIds = LABEL_DOMAINS.tactic;
const BudgetId = closed(LABEL_DOMAINS.budget);
const HealthCheckId = closed(HEALTH_CHECK_IDS);
const Delivery = closed(LABEL_DOMAINS.delivery);

// The persist steps a `persist.<step>` span may name.
export const PERSIST_SPAN_STEPS = Object.freeze([
  "snapshot",
  "findings",
  "aggregates",
  "resolved_index",
  "evidence",
  "counters",
  "telemetry",
  "manifest",
  "dashboard",
  "post",
  "post_record",
  "ledger",
  "head",
] as const satisfies readonly PersistStep[]);

// The Witness's integrity checks.
export const WITNESS_INTEGRITY_CHECKS = Object.freeze([
  "copy",
  "chain",
  "footprint",
  "cadence",
  "authority",
  "plane",
  "release",
  "install",
  "receipts",
  "self",
] as const);

// The headline of each verdict. The words module owns the sentences; the ids are closed here.
export const HEADLINE_IDS = Object.freeze(["healthy", "attention", "failing", "unknown"] as const);

// ---- Shared shapes ----

// A fixed-bucket histogram: one count per bucket bound plus the overflow bucket. No cap, no bias.
export const Hist = z
  .strictObject({ b: closed(BUCKET_SET_IDS as readonly BucketSetId[]), c: z.array(int), sum: z.number(), n: int })
  .refine((h) => h.c.length === BUCKETS[h.b].length + 1, "one count per bucket plus the overflow bucket");
export type Hist = z.infer<typeof Hist>;

function histOf<const B extends BucketSetId>(b: B) {
  return z.strictObject({ b: z.literal(b), c: z.array(int).length(BUCKETS[b].length + 1), sum: z.number(), n: int });
}

// "file:line" under the image's own code, as errorInfo() writes a frame.
const FRAME =
  /^(?:[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}\/){0,8}[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}\.(?:js|mjs|cjs):[1-9][0-9]{0,5}$/;

// ErrorInfo as it is written: the service's code is the Untrusted form {h, len, class}, never the text.
export const ErrorInfoWire = z.strictObject({
  name: closed(ERROR_NAMES),
  code: z.strictObject({
    h: z.string().regex(new RegExp(`^[0-9a-f]{${UNTRUSTED_HASH_HEX}}$`)),
    len: NonNegInt,
    class: closed(UNTRUSTED_CLASSES),
  }),
  error_class: ErrorClass,
  http_status: z.int().min(100).max(599).nullable(),
  request_id: z.string().regex(REQUEST_ID_PATTERN).nullable(),
  fault: z.enum(["client", "server"]).nullable(),
  frames: z.array(z.string().regex(FRAME)).max(FRAMES_MAX),
  // a product error's closed code over the fields above; absent on a plain error and on older records.
  wrapped: closed(WARDEN_ERROR_CODES).optional(),
});
export type ErrorInfoWire = z.infer<typeof ErrorInfoWire>;

// The written form of an ErrorInfo. A code that is not a real Untrusted (only a cast makes one) is written as the
// empty string's form.
export function errorInfoWire(e: ErrorInfo): ErrorInfoWire {
  const code = untrustedOut(e.code) ?? untrustedOut(untrusted("")) ?? { h: "0".repeat(16), len: 0, class: "ascii" };
  return {
    name: (ERROR_NAMES as readonly string[]).includes(e.name) ? e.name : "other",
    code: { h: code.h, len: code.len, class: code.class },
    error_class: e.error_class,
    http_status: e.http_status,
    request_id: e.request_id,
    fault: e.fault,
    frames: [...e.frames].slice(0, FRAMES_MAX),
    ...(e.wrapped === undefined ? {} : { wrapped: e.wrapped }),
  };
}

// One read cell's timing, for the `slowest` list.
export const CellTiming = z.strictObject({
  account: AccountId,
  region: RegionOrGlobal.nullable(),
  cluster: ClusterKey.nullable(),
  collector: Collector,
  start_ms: NonNegInt,
  duration_ms: NonNegInt,
  status: CellStatus,
  api_calls: NonNegInt,
});
export type CellTiming = z.infer<typeof CellTiming>;

// One row per account and region, or account and cluster.
export const ScopeVector = z.strictObject({
  account: AccountId,
  region: RegionOrGlobal.nullable(),
  cluster: ClusterKey.nullable(),
  status_by_collector: z
    .array(
      z
        .int()
        .min(-1)
        .max(CELL_STATUSES.length - 1),
    )
    .length(CollectorId.options.length),
  expected: int,
  ok: int,
  worst: CellStatus,
  error_class: ErrorClass.nullable(),
});
export type ScopeVector = z.infer<typeof ScopeVector>;

// ---- Spans ----

export const SPAN_KINDS = Object.freeze([
  "run",
  "step",
  "cell",
  "collector_summary",
  "phase",
  "planner_call",
  "persist_object",
] as const);

// Closed: "run", the step names, "collect.<collector>", the two investigation phases, "planner.t4" and
// "persist.<step>".
export const SPAN_NAMES = Object.freeze([
  "run",
  ...STEP_LABELS,
  ...CollectorId.options.map((c) => `collect.${c}` as const),
  "investigate.phase_a",
  "investigate.phase_b",
  "planner.t4",
  ...PERSIST_SPAN_STEPS.map((p) => `persist.${p}` as const),
] as const);

const count = NonNegInt.optional();

// Each attribute key has its own domain: an id from the signed scope, a closed token, or a count.
export const SpanAttrs = z.strictObject({
  account: AccountId.optional(),
  region: RegionOrGlobal.optional(),
  cluster: ClusterKey.optional(),
  collector: Collector.optional(),
  cell_status: CellStatus.optional(),
  error_class: ErrorClass.optional(),
  broker_status: BrokerStatus.optional(),
  api_calls: count,
  bytes: count,
  pages: count,
  items: count,
  throttles: count,
  tokens_in: count,
  tokens_out: count,
  usd_reported_micros: count,
  row_visits: count,
  ops_used: count,
  ops_limit: count,
  // A collector summary's count of the cells folded into it.
  cells_elided: count,
});
export const ATTR_KEYS = Object.freeze(Object.keys(SpanAttrs.shape) as (keyof typeof SpanAttrs.shape)[]);

export const Span = z.strictObject({
  span_id: SpanId,
  parent: SpanId.nullable(),
  kind: closed(SPAN_KINDS),
  name: closed(SPAN_NAMES),
  start_ms: int,
  dur_ms: int,
  status: z.enum(["ok", "error", "breached", "skipped"]),
  attrs: SpanAttrs,
});
export type Span = z.infer<typeof Span>;

// ---- Died runs ----

export const DiedRun = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  profile: Profile,
  started: IsoTime,
  found_by: RunId,
  cause: closed(LABEL_DOMAINS.cause),
  job_found: z.boolean(),
});
export type DiedRun = z.infer<typeof DiedRun>;

// ---- The Witness view ----

const permilleOrNull = Permille.nullable();

export const WitnessView = z.strictObject({
  at: IsoTime,
  seq: int,
  verified: z.boolean(),
  placement: closed(LABEL_DOMAINS.placement),
  integrity: closedRecord(WITNESS_INTEGRITY_CHECKS, closed(LABEL_DOMAINS.witness_status)),
  open: z
    .array(z.strictObject({ band: Sev, class: closed(LABEL_DOMAINS.code_class), n: int }))
    .max(Sev.options.length * LABEL_DOMAINS.code_class.length),
  forward: z.strictObject({ expected: int, beating: int }),
  heads: z.strictObject({ full: RunId.nullable(), log: RunId.nullable() }),
  slo: z
    .strictObject({
      completeness_7d: permilleOrNull,
      completeness_30d: permilleOrNull,
      cadence_7d: permilleOrNull,
      cadence_30d: permilleOrNull,
      freshness_30d: permilleOrNull,
      // A count of cycles, not a share.
      cycles_30d: NonNegInt.nullable(),
    })
    .nullable(),
  cycle: z.strictObject({ ms: int, copy_lag_s: int.nullable() }).nullable(),
});
export type WitnessView = z.infer<typeof WitnessView>;

// ---- Service levels ----

export const SloSnapshot = z.strictObject({
  computed_at: IsoTime,
  levels: z
    .array(
      z.strictObject({
        slo: closed(LABEL_DOMAINS.slo),
        window: closed(LABEL_DOMAINS.window),
        ratio_permille: permilleOrNull,
        target_permille: Permille,
        met: z.boolean().nullable(),
        budget_left: int.nullable(),
        bad_events: int,
        source: z.enum(["scanner", "witness"]),
      }),
    )
    .max(LABEL_DOMAINS.slo.length * LABEL_DOMAINS.window.length),
});
export type SloSnapshot = z.infer<typeof SloSnapshot>;

// ---- Health ----

// The headline slots. Each key has one typed value: a count, an age in seconds, a check id or a time.
export const HealthSlots = z.strictObject({
  full_ago_s: NonNegInt.optional(),
  log_ago_s: NonNegInt.optional(),
  witness_ago_s: NonNegInt.optional(),
  ok: NonNegInt.optional(),
  wanted: NonNegInt.optional(),
  n: NonNegInt.optional(),
  check: HealthCheckId.optional(),
  since: IsoTime.optional(),
});
export const SLOT_KEYS = Object.freeze(Object.keys(HealthSlots.shape) as (keyof typeof HealthSlots.shape)[]);

function healthVerdictOf<const S extends "full" | "integrity">(scope: S) {
  return z.strictObject({
    scope: z.literal(scope),
    verdict: closed(LABEL_DOMAINS.verdict),
    driver: closed(LABEL_DOMAINS.driver),
    as_of: IsoTime,
    headline: closed(HEADLINE_IDS),
    slots: HealthSlots,
    checks: z
      .array(
        z.strictObject({
          id: HealthCheckId,
          status: closed(LABEL_DOMAINS.check_status),
          since: IsoTime.nullable(),
          value: z.number().nullable(),
          target: z.number().nullable(),
          runbook: RunbookId,
        }),
      )
      .max(HEALTH_CHECK_IDS.length),
  });
}
export const HealthVerdict = z.union([healthVerdictOf("full"), healthVerdictOf("integrity")]);
export type HealthVerdict = z.infer<typeof HealthVerdict>;

// ---- The record ----

const elided = NonNegInt.optional();

const StepRow = z.strictObject({
  step: StepName,
  span_id: SpanId,
  start_ms: NonNegInt,
  duration_ms: NonNegInt,
  wall_ms: NonNegInt.nullable(),
  outcome: closed(LABEL_DOMAINS.outcome),
  error: ErrorInfoWire.optional(),
  ops: z
    .array(z.strictObject({ budget: BudgetId, used: NonNegInt, limit: NonNegInt }))
    .max(CAPS.ops)
    .optional(),
  ops_elided: elided,
  heap_peak_mb: NonNegInt,
  rss_peak_mb: NonNegInt,
});

const CollectorRow = z.strictObject({
  cells: int,
  by_status: closedRecord(CELL_STATUSES, int),
  duration_ms_sum: int,
  duration_ms_max: int,
  api_calls: int,
  bytes: int,
  errors: closedRecord(ERROR_CLASSES, int),
  throttles: int,
});

const Collect = z.strictObject({
  cells_expected: int,
  status: closedRecord(CELL_STATUSES, int),
  api_calls: int,
  bytes: int,
  pages: int,
  items: int,
  pages_skipped: int,
  inflight_at_wall: int,
  unvisited: int,
  buckets: z
    .array(z.strictObject({ service: ServiceId, waited_ms: int, throttles: int, min_rate_hits: int }))
    .max(CAPS.buckets),
  buckets_elided: elided,
  by_collector: closedRecord(CollectorId.options, CollectorRow),
  by_scope: z.array(ScopeVector),
  by_scope_elided: int,
  slowest: z.array(CellTiming).max(CAPS.slowest),
  slowest_elided: int,
  families: z
    .array(
      z.strictObject({
        family: EventFamily,
        outcome: closed(LABEL_DOMAINS.family_outcome),
        names_not_drained: int,
      }),
    )
    .max(CAPS.families),
  families_elided: elided,
  event_source: z.enum(["trail_stream", "lookup_events", "both"]),
  trail: z.strictObject({
    delivery_lag_s_max: int.nullable(),
    window_shortfall_s: int.nullable(),
    stream_lag_s: int.nullable(),
  }),
  unwatched: z.strictObject({ accounts: int, regions: int, clusters: int, new_since_prev: int }),
});

const Intel = z.strictObject({
  model_state: closed(LABEL_DOMAINS.model_state),
  tripped_until: IsoTime.nullable(),
  calls: z
    .array(
      z.strictObject({
        status: BrokerStatus,
        latency_ms: int,
        tokens_in: int,
        tokens_out: int,
        usd_reported_micros: int,
        usd_list_micros: int.nullable(),
        accepted: z.boolean(),
      }),
    )
    .max(CAPS.calls),
  calls_elided: elided,
  run_usd_micros: int,
  day_usd_micros: int,
  day_cap_micros: int,
  run_cap_micros: int,
  gates: closedRecord(GateCodes, int),
  fq_refusals: closedRecord(FqRefusalCodes, int),
  claims: z
    .array(z.strictObject({ by: closed(LABEL_DOMAINS.claim_by), status: closed(LABEL_DOMAINS.claim_status), n: int }))
    .max(CAPS.claims),
  claims_elided: elided,
  canary: z.strictObject({
    planted: closedRecord(LABEL_DOMAINS.canary_class, int),
    hits: z.array(z.strictObject({ subject: closed(LABEL_DOMAINS.canary_class), kind: Token })).max(CAPS.canary_hits),
    hits_elided: elided,
  }),
  phase_a: z.strictObject({ cases: int, skipped: int, row_visits: int, wall_ms: int }),
  phase_b: z.strictObject({ calls: int, row_visits: int, wall_ms: int }),
  graph: z
    .strictObject({
      nodes: int,
      edges: int,
      jewels_complete: int,
      jewels_incomplete: int,
      paths: closedRecord(LABEL_DOMAINS.certainty, int),
    })
    .nullable(),
});

const SEVERITIES = Sev.options;
const TtxHist = histOf("ttx_s");

const Estate = z.strictObject({
  open: closedRecord(SEVERITIES, int),
  opened: closedRecord(SEVERITIES, int),
  resolved: closedRecord(SEVERITIES, int),
  ttd: closedRecord(SEVERITIES, TtxHist),
  ttr: closedRecord(SEVERITIES, TtxHist),
  exposure_open: closedRecord(LABEL_DOMAINS.exposure, int),
  techniques: closedRecord(TacticIds, closedRecord(LABEL_DOMAINS.coverage, int)),
  // (Health block 4): this run's estate-change counts. Optional so a record written before them still reads; a reader
  // treats an absent count as not read.
  reopened: closedRecord(SEVERITIES, int).optional(),
  lost_sight: closedRecord(SEVERITIES, int).nullable().optional(),
  first_privileged_uses: int.optional(),
});

const Integrity = z.strictObject({
  // null: the run did not walk its chain, so it says nothing about it.
  rc: z.strictObject({ verified: z.boolean(), prev16: Hex16, length: int }).nullable(),
  authority: z
    .strictObject({
      seq: int,
      ok: z.boolean(),
      refused_new: int,
      pending_locked: int,
      active_quiet: int,
      keepers: int,
    })
    .nullable(),
  defend: z
    .strictObject({
      seq: int,
      live: int,
      applied_24h: int,
      reverted_24h: int,
      // the run anchor's refusals, copied here; optional so older records still read.
      refused_24h: int.optional(),
      paused: z.boolean(),
      tick_age_s: int,
    })
    .nullable(),
  // Defend on and a read those numbers need was refused: which, and why. Absent: Defend off or both were read.
  defend_unread: z
    .strictObject({ read: z.enum(["ledger", "tick"]), reason: closed([...DEFEND_READ_REASONS, "other"]) })
    .optional(),
  witness: WitnessView.nullable(),
});

export const RunTelemetry = z.strictObject({
  v: z.literal(1),
  run_id: RunId,
  instance_id: InstanceId,
  profile: Profile,
  trigger: RunStartTrigger,
  release: ReleaseName,
  image_digest: ImageDigest,
  git_sha: GitSha,
  rulepack_version: Token,
  trace_id: TraceId,
  scheduled_for: IsoTime.nullable(),
  started: IsoTime,
  sealed_at: IsoTime,
  // Local minus AWS time over the run's AWS answers; null when the run never had AWS time (item 9).
  aws_now_skew_ms: int.nullable(),
  boot_delay_ms: NonNegInt.nullable(),
  log_level_override: z.boolean(),
  stdout_foreign_lines: NonNegInt,
  steps: z.array(StepRow).max(CAPS.steps),
  steps_elided: elided,
  memory: z.strictObject({
    heap_limit_mb: int,
    container_limit_mb: int.nullable(),
    heap_peak_mb: int,
    rss_peak_mb: int,
  }),
  collect: Collect,
  intel: Intel,
  estate: Estate,
  integrity: Integrity,
  self_codes: z.array(z.strictObject({ code: SelfCodeSchema, band: Sev, since: IsoTime, first_this_run: z.boolean() })),
  self_codes_elided: int,
  alarms: z
    .array(
      z.strictObject({
        alarm: closed(ALARM_TOKENS),
        state: closed(LABEL_DOMAINS.alarm_state),
        since: IsoTime.nullable(),
      }),
    )
    .max(CAPS.alarms),
  alarms_elided: elided,
  alarms_read_at: IsoTime.nullable(),
  license: z.strictObject({
    // null: the run's authority fold did not run or knows no license; never a guessed "unlicensed".
    state: closed(LABEL_DOMAINS.license_state).nullable(),
    days_left: int.nullable(),
    kid: Token.nullable(),
    bound: z.boolean(),
  }),
  delivery_prev: z
    .strictObject({
      run_id: RunId,
      email: Delivery,
      webhooks: z.array(Delivery).max(CAPS.webhooks),
      webhooks_elided: elided,
    })
    .nullable(),
  exports_prev: z
    .array(
      z.strictObject({
        sink: closed(LABEL_DOMAINS.sink),
        status: z.enum(["ok", "failed", "off", "pending"]),
        records: int,
        refused: int,
        backlog_records: int,
        last_at: IsoTime.nullable(),
      }),
    )
    .max(CAPS.exports_prev),
  exports_prev_elided: elided,
  obs_prev: z.strictObject({
    scrapes_24h: closedRecord(SCRAPER_IDS, int).nullable(),
    otlp_failures_24h: int.nullable(),
    endpoint_ready: z.boolean().nullable(),
    netpol_probe: z.enum(["held", "open", "unread"]),
  }),
  footprint: z.strictObject({ objects_written: int, bytes_written: int, ledger_bytes: int, api_calls: int }),
  died: z.array(DiedRun).max(CAPS.died),
  died_elided: int,
  spans: z.array(Span).max(CAPS.spans),
  spans_elided: NonNegInt,
  slo: SloSnapshot,
  health: healthVerdictOf("full"),
  health_integrity: healthVerdictOf("integrity"),
  labels_refused: int,
});
export type RunTelemetry = z.infer<typeof RunTelemetry>;

// ---- The bounded builder ----

type T = RunTelemetry;
type Step = T["steps"][number];
type CollectT = T["collect"];
type IntelT = T["intel"];
type CanaryT = IntelT["canary"];
type DeliveryPrevT = NonNullable<T["delivery_prev"]>;

type TopElided =
  | "steps_elided"
  | "self_codes_elided"
  | "alarms_elided"
  | "exports_prev_elided"
  | "died_elided"
  | "spans_elided";

// What capture hands the builder: the record with unbounded arrays and no elided counts.
export type RunTelemetryDraft = Omit<T, TopElided | "steps" | "collect" | "intel" | "delivery_prev"> & {
  steps: Omit<Step, "ops_elided">[];
  collect: Omit<CollectT, "by_scope_elided" | "slowest_elided" | "buckets_elided" | "families_elided">;
  intel: Omit<IntelT, "calls_elided" | "claims_elided" | "canary"> & { canary: Omit<CanaryT, "hits_elided"> };
  delivery_prev: Omit<DeliveryPrevT, "webhooks_elided"> | null;
};

export interface BuildOptions {
  // The number of places in the signed scope: one per account and region, and one per account and cluster. The cap
  // of `by_scope`.
  scopeSize: number;
}

// A copy of `obj` without `keys`, so a stale count in the draft never survives into the record.
function omit<O extends object, K extends string>(obj: O, keys: readonly K[]): Omit<O, K> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) if (!(keys as readonly string[]).includes(k)) out[k] = v;
  return out as Omit<O, K>;
}

// An optional elided count: written only when something was cut, so a record with no cut has exactly the design's
// listed fields.
function optCount<K extends string>(key: K, n: number): Partial<Record<K, number>> {
  return n > 0 ? ({ [key]: n } as Record<K, number>) : {};
}

// Fill every capped array by its stated order and record what was cut. Never throws on content; throws a RangeError
// only for a scope size that is not a count.
export function buildTelemetry(draft: RunTelemetryDraft, opts: BuildOptions): RunTelemetry {
  const steps = bounded(draft.steps, CAPS.steps, null);
  const stepRows = steps.items.map((s) => {
    const base = omit(s, ["ops", "ops_elided"]);
    if (s.ops === undefined) return base as Step;
    const ops = bounded(s.ops, CAPS.ops, null);
    return { ...base, ops: ops.items, ...optCount("ops_elided", ops.elided) } as Step;
  });

  const c = draft.collect;
  const buckets = bounded(c.buckets, CAPS.buckets, null);
  const byScope = bounded(c.by_scope, opts.scopeSize, ORDERS.by_scope);
  const slowest = bounded(c.slowest, CAPS.slowest, ORDERS.slowest);
  const families = bounded(c.families, CAPS.families, null);
  const collect: CollectT = {
    ...omit(c, ["by_scope_elided", "slowest_elided", "buckets_elided", "families_elided"]),
    buckets: buckets.items,
    ...optCount("buckets_elided", buckets.elided),
    by_scope: byScope.items,
    by_scope_elided: byScope.elided,
    slowest: slowest.items,
    slowest_elided: slowest.elided,
    families: families.items,
    ...optCount("families_elided", families.elided),
  };

  const i = draft.intel;
  const calls = bounded(i.calls, CAPS.calls, null);
  const claims = bounded(i.claims, CAPS.claims, null);
  const hits = bounded(i.canary.hits, CAPS.canary_hits, null);
  const intel: IntelT = {
    ...omit(i, ["calls_elided", "claims_elided"]),
    calls: calls.items,
    ...optCount("calls_elided", calls.elided),
    claims: claims.items,
    ...optCount("claims_elided", claims.elided),
    canary: { planted: i.canary.planted, hits: hits.items, ...optCount("hits_elided", hits.elided) },
  };

  let deliveryPrev: T["delivery_prev"] = null;
  if (draft.delivery_prev !== null) {
    const webhooks = bounded(draft.delivery_prev.webhooks, CAPS.webhooks, null);
    deliveryPrev = {
      run_id: draft.delivery_prev.run_id,
      email: draft.delivery_prev.email,
      webhooks: webhooks.items,
      ...optCount("webhooks_elided", webhooks.elided),
    };
  }

  const selfCodes = bounded(draft.self_codes, CAPS.self_codes, ORDERS.self_codes, keepSelfCode);
  const alarms = bounded(draft.alarms, CAPS.alarms, ORDERS.alarms);
  const exportsPrev = bounded(draft.exports_prev, CAPS.exports_prev, null);
  const died = bounded(draft.died, CAPS.died, ORDERS.died);
  const spans = bounded(draft.spans, CAPS.spans, ORDERS.spans);

  const top = omit(draft, [
    "steps",
    "collect",
    "intel",
    "delivery_prev",
    "self_codes",
    "alarms",
    "exports_prev",
    "died",
    "spans",
    "steps_elided",
    "self_codes_elided",
    "alarms_elided",
    "exports_prev_elided",
    "died_elided",
    "spans_elided",
  ]);
  return {
    ...top,
    steps: stepRows,
    ...optCount("steps_elided", steps.elided),
    collect,
    intel,
    delivery_prev: deliveryPrev,
    self_codes: selfCodes.items,
    self_codes_elided: selfCodes.elided,
    alarms: alarms.items,
    ...optCount("alarms_elided", alarms.elided),
    exports_prev: exportsPrev.items,
    ...optCount("exports_prev_elided", exportsPrev.elided),
    died: died.items,
    died_elided: died.elided,
    spans: spans.items,
    spans_elided: spans.elided,
  } as RunTelemetry;
}

// ---- The size cap and the trim order ----

// The hard cap on the written object: the gzipped body (3.4.1, "typical 20 to 120 KB gzipped; hard cap 1 MiB").
export const TELEMETRY_MAX_BYTES = 1024 * 1024;
// The most a reader inflates. The writer refuses a body over it too, so a record the writer accepts is one every
// reader can open.
export const TELEMETRY_RAW_MAX_BYTES = 32 * 1024 * 1024;

export const TRIM_ORDER = Object.freeze(["spans", "slowest", "calls"] as const);
export type TrimField = (typeof TRIM_ORDER)[number];
export type Trimmed = Record<TrimField, number>;

function lengthOf(r: T, field: TrimField): number {
  if (field === "spans") return r.spans.length;
  if (field === "slowest") return r.collect.slowest.length;
  return r.intel.calls.length;
}

// The record with `field` cut to its first `keep` items and the cut added to its elided count.
function cut(r: T, field: TrimField, keep: number): T {
  const removed = lengthOf(r, field) - keep;
  if (field === "spans") return { ...r, spans: r.spans.slice(0, keep), spans_elided: r.spans_elided + removed };
  if (field === "slowest") {
    return {
      ...r,
      collect: {
        ...r.collect,
        slowest: r.collect.slowest.slice(0, keep),
        slowest_elided: r.collect.slowest_elided + removed,
      },
    };
  }
  const prior = r.intel.calls_elided ?? 0;
  const intel = omit(r.intel, ["calls_elided"]);
  return {
    ...r,
    intel: { ...intel, calls: r.intel.calls.slice(0, keep), ...optCount("calls_elided", prior + removed) },
  };
}

export interface Fitted {
  record: RunTelemetry;
  trimmed: Trimmed;
  bytes: number;
  fits: boolean;
}

// Bring the record under `maxBytes` by `sizeOf`, trimming spans first, then the slowest cells, then planner calls, each
// from the end of its stated order, keeping as many as fit.
export function fitTelemetry(record: RunTelemetry, sizeOf: (r: RunTelemetry) => number, maxBytes: number): Fitted {
  const trimmed: Trimmed = { spans: 0, slowest: 0, calls: 0 };
  let current = record;
  let bytes = sizeOf(current);
  if (bytes <= maxBytes) return { record: current, trimmed, bytes, fits: true };
  for (const field of TRIM_ORDER) {
    const n = lengthOf(current, field);
    // The largest keep in [0, n - 1] that fits; n itself does not.
    let lo = 0;
    let hi = n - 1;
    let best = -1;
    let bestBytes = bytes;
    while (lo <= hi) {
      const mid = Math.floor((lo + hi) / 2);
      const size = sizeOf(cut(current, field, mid));
      if (size <= maxBytes) {
        best = mid;
        bestBytes = size;
        lo = mid + 1;
      } else {
        hi = mid - 1;
      }
    }
    if (best >= 0) {
      trimmed[field] = n - best;
      return { record: cut(current, field, best), trimmed, bytes: bestBytes, fits: true };
    }
    current = cut(current, field, 0);
    trimmed[field] = n;
    bytes = sizeOf(current);
    if (bytes <= maxBytes) return { record: current, trimmed, bytes, fits: true };
  }
  return { record: current, trimmed, bytes, fits: false };
}

// ---- Encoding ----

function json(r: RunTelemetry): Buffer {
  return Buffer.from(JSON.stringify(r), "utf8");
}

export type Encoded =
  | { ok: true; body: Buffer; bytes: number; trimmed: Trimmed }
  // `issues` is a count: an issue's text may quote a value, and a refused value may be attacker text. `first` names the
  // first few by schema path and code, never by value or message.
  | { ok: false; reason: "invalid"; issues: number; first: string[] }
  | { ok: false; reason: "over_cap"; bytes: number; trimmed: Trimmed };

const ISSUES_NAMED = 3;

// One issue as `path:code`. Only a key the schema itself declares is written; an index or any other key is `_`.
export function schemaIssue(schema: z.core.$ZodType, issue: { path: readonly PropertyKey[]; code?: string }): string {
  let at: z.core.$ZodType | undefined = schema;
  const path = issue.path.map((key) => {
    while (at instanceof z.ZodOptional || at instanceof z.ZodNullable) at = at.unwrap();
    if (at instanceof z.ZodObject && typeof key === "string" && Object.hasOwn(at.shape, key)) {
      at = at.shape[key] as z.core.$ZodType;
      return key;
    }
    at = at instanceof z.ZodArray ? at.element : undefined;
    return "_";
  });
  return `${path.join(".") || "_"}:${issue.code ?? "custom"}`;
}

// Validate, trim to the cap, and gzip. The body is the canonical JSON of the parsed record (keys in schema order), so
// the same record always gives the same bytes. A record that does not fit is refused, never written over its cap.
export function encodeTelemetry(record: RunTelemetry, opts: { maxBytes?: number } = {}): Encoded {
  const maxBytes = opts.maxBytes ?? TELEMETRY_MAX_BYTES;
  const parsed = RunTelemetry.safeParse(record);
  if (!parsed.success) {
    const { issues } = parsed.error;
    const first = issues.slice(0, ISSUES_NAMED).map((issue) => schemaIssue(RunTelemetry, issue));
    return { ok: false, reason: "invalid", issues: issues.length, first };
  }
  const bodies = new WeakMap<RunTelemetry, Buffer>();
  const sizeOf = (r: RunTelemetry): number => {
    const raw = json(r);
    if (raw.byteLength > TELEMETRY_RAW_MAX_BYTES) return Number.POSITIVE_INFINITY;
    const body = gzipSync(raw);
    bodies.set(r, body);
    return body.byteLength;
  };
  const fit = fitTelemetry(parsed.data, sizeOf, maxBytes);
  if (!fit.fits) return { ok: false, reason: "over_cap", bytes: fit.bytes, trimmed: fit.trimmed };
  const body = bodies.get(fit.record) ?? gzipSync(json(fit.record));
  return { ok: true, body, bytes: body.byteLength, trimmed: fit.trimmed };
}

export type Decoded =
  | { ok: true; record: RunTelemetry }
  | { ok: false; reason: "gzip" | "too_large" | "json" | "invalid" };

// Read a written body. A reader never trusts the object: it inflates at most TELEMETRY_RAW_MAX_BYTES, requires UTF-8
// JSON, and validates the whole record.
export function decodeTelemetry(body: Uint8Array): Decoded {
  let raw: Buffer;
  try {
    raw = gunzipSync(body, { maxOutputLength: TELEMETRY_RAW_MAX_BYTES });
  } catch (e) {
    const code = typeof e === "object" && e !== null ? (e as { code?: unknown }).code : undefined;
    return { ok: false, reason: code === "ERR_BUFFER_TOO_LARGE" ? "too_large" : "gzip" };
  }
  let value: unknown;
  try {
    value = parseUnknown(new TextDecoder("utf-8", { fatal: true }).decode(raw));
  } catch {
    return { ok: false, reason: "json" };
  }
  const parsed = RunTelemetry.safeParse(value);
  return parsed.success ? { ok: true, record: parsed.data } : { ok: false, reason: "invalid" };
}
