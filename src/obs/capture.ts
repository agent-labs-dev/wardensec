// Telemetry capture points (.1). The fold is done once more on the settled receipts, because the normalise and diff
// steps may grade a receipt again after it lands, and the record must agree with the manifest. Error codes are
// classified into closed classes and never kept.

import type { RateLimiters } from "../collectors/aws/ratelimit.js";
import { CollectorId, type CollectorReceipt } from "../model/receipt.js";
import {
  CELL_STATUSES,
  type Cell,
  type CellStatus,
  cellStatus,
  cellsOf,
  type PlannedCell,
  wantedReads,
} from "../rules/coverage/cells.js";
import type { StepRecord } from "../run/exit.js";
import { classifyAwsError, ERROR_CLASSES, type ErrorClass, type ErrorInfo, errorInfo } from "./errors.js";
import { BOUND_PATTERNS, LABEL_DOMAINS } from "./labels.js";
import { heapLimitMb, MemorySampler, type Peaks, readContainerLimitMb } from "./memory.js";
import { type CellTiming, errorInfoWire, type RunTelemetryDraft, type ScopeVector, zeroCounts } from "./telemetry.js";

type Draft = RunTelemetryDraft;
type StepRow = Draft["steps"][number];
type CollectDraft = Draft["collect"];

// The collect fields capture owns. The event families, the event source, the trail lags and the unwatched counts
// come from their own slices.
export type CapturedCollect = Omit<CollectDraft, "families" | "event_source" | "trail" | "unwatched">;

export interface CapturedParts {
  steps: StepRow[];
  memory: Draft["memory"];
  collect: CapturedCollect;
  // The number of places (account and region, or account and cluster): the cap of `collect.by_scope`.
  scope_size: number;
}

// The capture points the run calls. RunCapture is the one implementation; a test may pass another.
export interface CapturePoints {
  begin(startMs: number): void;
  end(): void;
  step(record: Readonly<StepRecord>, error?: unknown): void;
  plan(planned: readonly PlannedCell[], plannerReceipts: readonly CollectorReceipt[]): void;
  receipt(r: CollectorReceipt, startedAtMs: number): void;
  settle(receipts: readonly CollectorReceipt[]): void;
  limiters(l: RateLimiters): void;
  wall(stage: WallStage, counts: WallCounts): void;
}

export type WallStage = "collect_aws" | "collect_k8s";

export interface WallCounts {
  inflight_at_wall: number;
  unvisited: number;
}

// Call one capture point and drop any error: observation never changes the record, the state or the exit code.
export function observe(capture: CapturePoints | undefined, f: (c: CapturePoints) => void): void {
  if (capture === undefined) return;
  try {
    f(capture);
  } catch {
    // A broken capture costs telemetry, never the run.
  }
}

// ---- Closed values ----

const SERVICE_IDS: readonly string[] = LABEL_DOMAINS.service;
type ServiceId = Draft["collect"]["buckets"][number]["service"];

// A spec key outside the service domain counts as `default`, the spec it was served by.
function serviceId(key: string): ServiceId {
  return (SERVICE_IDS.includes(key) ? key : "default") as ServiceId;
}

// A cluster name is written only when it fits the cluster-key grammar; any other name folds to `other`, as a label
// value outside its domain does.
export function clusterKey(name: string): string {
  return BOUND_PATTERNS.cluster.test(name) ? name : "other";
}

const HTTP_STATUS_TOKEN = /^Http([0-9]{3})$/;

// The closed class of an error code a collector counted on a receipt. The code is compared, never kept.
function errorClassOf(code: string): ErrorClass {
  const http = HTTP_STATUS_TOKEN.exec(code);
  return http !== null ? classifyAwsError("", Number(http[1])) : classifyAwsError(code);
}

// The order `worst` is chosen in, worst first: a read never made, then one that failed, then the gaps an intruder can
// cause, then the partial reads, then skips, exclusions and OK.
const WORST_FIRST: readonly CellStatus[] = [
  "MISSING",
  "FAILED",
  "DENIED",
  "STARVED",
  "SUSPECT_ZERO",
  "CAPPED",
  "PARTIAL",
  "SKIPPED",
  "EXCLUDED",
  "OK",
];
const RANK: ReadonlyMap<CellStatus, number> = new Map(WORST_FIRST.map((s, i) => [s, i]));

function worse(a: CellStatus, b: CellStatus): CellStatus {
  return (RANK.get(a) ?? 0) <= (RANK.get(b) ?? 0) ? a : b;
}

const STATUS_INDEX: ReadonlyMap<CellStatus, number> = new Map(CELL_STATUSES.map((s, i) => [s, i]));
const COLLECTOR_INDEX: ReadonlyMap<CollectorId, number> = new Map(CollectorId.options.map((c, i) => [c, i]));

function nonNeg(n: number): number {
  return Number.isFinite(n) && n > 0 ? Math.round(n) : 0;
}

// ---- Places ----

type Where = { region: string; cluster: null } | { region: null; cluster: string };

function whereOf(c: { region?: string | undefined; cluster?: string | undefined }): Where {
  if (c.cluster !== undefined) return { region: null, cluster: clusterKey(c.cluster) };
  return { region: c.region ?? "global", cluster: null };
}

function placeKey(account: string, w: Where): string {
  return w.cluster !== null ? `${account}\u0000c\u0000${w.cluster}` : `${account}\u0000r\u0000${w.region}`;
}

function receiptKey(r: Pick<CollectorReceipt, "collector" | "account" | "region" | "cluster">): string {
  return `${r.collector}\u0000${placeKey(r.account, whereOf(r))}`;
}

// ---- The capture ----

interface StepCaptured {
  record: StepRecord;
  error: ErrorInfo | undefined;
  peaks: Peaks;
}

export interface CaptureOptions {
  memory?: MemorySampler;
  heapLimitMb?: () => number;
  containerLimitMb?: () => number | null;
}

export class RunCapture implements CapturePoints {
  private readonly memory: MemorySampler;
  private readonly readHeapLimit: () => number;
  private readonly readContainerLimit: () => number | null;
  private startMs = 0;
  private heapLimit = 0;
  private containerLimit: number | null = null;
  private readonly steps: StepCaptured[] = [];
  private planned: readonly PlannedCell[] = [];
  private plannerReceipts: readonly CollectorReceipt[] = [];
  private readonly landed: { r: CollectorReceipt; start_ms: number }[] = [];
  private settled: readonly CollectorReceipt[] | null = null;
  private readonly limiterSets: RateLimiters[] = [];
  private readonly walls = new Map<WallStage, WallCounts>();

  constructor(opts: CaptureOptions = {}) {
    this.memory = opts.memory ?? new MemorySampler();
    this.readHeapLimit = opts.heapLimitMb ?? heapLimitMb;
    this.readContainerLimit = opts.containerLimitMb ?? (() => readContainerLimitMb());
  }

  // Boot: the run's start, the limits read once, the sampler armed.
  begin(startMs: number): void {
    this.startMs = startMs;
    this.heapLimit = safeNumber(this.readHeapLimit, 0);
    this.containerLimit = safeNumber(this.readContainerLimit, null);
    this.memory.start();
  }

  // Exit: the sampler stopped. Idempotent.
  end(): void {
    this.memory.stop();
  }

  // One step record, with the memory window it ran in. `error` is what the step threw, if anything.
  step(record: Readonly<StepRecord>, error?: unknown): void {
    const peaks = this.memory.window();
    this.steps.push({ record: { ...record }, error: error === undefined ? undefined : errorInfo(error), peaks });
  }

  plan(planned: readonly PlannedCell[], plannerReceipts: readonly CollectorReceipt[]): void {
    this.planned = [...planned];
    this.plannerReceipts = [...plannerReceipts];
  }

  // A receipt as its cell lands, with the clock time the cell started.
  receipt(r: CollectorReceipt, startedAtMs: number): void {
    this.landed.push({ r, start_ms: nonNeg(startedAtMs - this.startMs) });
  }

  // The receipts exactly as the manifest holds them: the planner's, then the collectors' after every regrade.
  settle(receipts: readonly CollectorReceipt[]): void {
    this.settled = [...receipts];
  }

  limiters(l: RateLimiters): void {
    if (!this.limiterSets.includes(l)) this.limiterSets.push(l);
  }

  // The last word of each collect stage on its wall: cells in flight when it fired, cells never visited.
  wall(stage: WallStage, counts: WallCounts): void {
    this.walls.set(stage, { inflight_at_wall: nonNeg(counts.inflight_at_wall), unvisited: nonNeg(counts.unvisited) });
  }

  // The steps, memory and collect parts of the draft. `spanId` names a span by its path (keys it).
  parts(opts: { spanId: (path: string) => string }): CapturedParts {
    const steps = this.steps.map((s) => this.stepRow(s, opts.spanId));
    const peaks = this.memory.peaks();
    const memory: Draft["memory"] = {
      heap_limit_mb: this.heapLimit,
      container_limit_mb: this.containerLimit,
      heap_peak_mb: Math.max(peaks.heap_peak_mb, ...steps.map((s) => s.heap_peak_mb)),
      rss_peak_mb: Math.max(peaks.rss_peak_mb, ...steps.map((s) => s.rss_peak_mb)),
    };
    const { collect, scope_size } = this.collect();
    return { steps, memory, collect, scope_size };
  }

  private stepRow(s: StepCaptured, spanId: (path: string) => string): StepRow {
    const r = s.record;
    const started = Date.parse(r.started);
    const row: StepRow = {
      step: r.name,
      span_id: spanId(`step/${r.name}`),
      start_ms: Number.isFinite(started) ? nonNeg(started - this.startMs) : 0,
      duration_ms: nonNeg(r.duration_ms),
      wall_ms: r.wall_ms === null ? null : nonNeg(r.wall_ms),
      outcome: r.outcome,
      // The step's own heap checkpoints (run/heap.ts) can catch a peak between two samples.
      heap_peak_mb: Math.max(s.peaks.heap_peak_mb, nonNeg(r.peak_heap_mb ?? 0)),
      rss_peak_mb: s.peaks.rss_peak_mb,
    };
    if (s.error !== undefined) row.error = errorInfoWire(s.error);
    if (r.ops !== undefined && r.ops.length > 0)
      row.ops = r.ops.map((o) => ({ budget: o.budget, used: nonNeg(o.used), limit: nonNeg(o.limit) }));
    return row;
  }

  private receipts(): readonly CollectorReceipt[] {
    return this.settled ?? [...this.plannerReceipts, ...this.landed.map((l) => l.r)];
  }

  private collect(): { collect: CapturedCollect; scope_size: number } {
    const receipts = this.receipts();
    const cells = cellsOf(this.planned, receipts);
    const reads = wantedReads(cells);

    // Start offsets, matched to receipts by place and landing order: a regraded receipt is a copy of the one that
    // landed, at the same place and in the same order.
    const starts = new Map<string, number[]>();
    for (const l of this.landed) {
      const k = receiptKey(l.r);
      starts.set(k, [...(starts.get(k) ?? []), l.start_ms]);
    }

    const byCollector = zeroCounts(CollectorId.options, () => ({
      cells: 0,
      by_status: zeroCounts(CELL_STATUSES),
      duration_ms_sum: 0,
      duration_ms_max: 0,
      api_calls: 0,
      bytes: 0,
      errors: zeroCounts(ERROR_CLASSES),
      throttles: 0,
    }));
    for (const c of cells) {
      const row = byCollector[c.collector];
      row.cells += 1;
      row.by_status[c.status] += 1;
    }

    const totals = { api_calls: 0, bytes: 0, pages: 0, items: 0, pages_skipped: 0 };
    const slowest: CellTiming[] = [];
    const placeErrors = new Map<string, Record<ErrorClass, number>>();
    for (const r of receipts) {
      totals.api_calls += nonNeg(r.api_calls);
      totals.bytes += nonNeg(r.bytes);
      totals.pages += nonNeg(r.pages);
      totals.items += nonNeg(r.items);
      totals.pages_skipped += nonNeg(r.pages_skipped ?? 0);
      const row = byCollector[r.collector];
      const duration = nonNeg(r.duration_ms);
      row.duration_ms_sum += duration;
      row.duration_ms_max = Math.max(row.duration_ms_max, duration);
      row.api_calls += nonNeg(r.api_calls);
      row.bytes += nonNeg(r.bytes);
      const where = whereOf(r);
      const pk = placeKey(r.account, where);
      const errs = placeErrors.get(pk) ?? zeroCounts(ERROR_CLASSES);
      for (const e of r.errors) {
        const cls = errorClassOf(e.code);
        const n = nonNeg(e.count);
        row.errors[cls] += n;
        errs[cls] += n;
        if (cls === "throttle") row.throttles += n;
      }
      placeErrors.set(pk, errs);
      // Only a cell this capture saw land has a start; the planner's own receipts were never timed.
      const start = starts.get(receiptKey(r))?.shift();
      if (start !== undefined) {
        slowest.push({
          account: r.account,
          region: where.region,
          cluster: where.cluster,
          collector: r.collector,
          start_ms: start,
          duration_ms: duration,
          status: cellStatus(r),
          api_calls: nonNeg(r.api_calls),
        });
      }
    }

    const byScope = scopeRows(cells, placeErrors);
    const walls = [...this.walls.values()];
    const collect: CapturedCollect = {
      cells_expected: reads.expected,
      status: reads.by_status,
      ...totals,
      inflight_at_wall: walls.reduce((n, w) => n + w.inflight_at_wall, 0),
      unvisited: walls.reduce((n, w) => n + w.unvisited, 0),
      buckets: this.buckets(),
      by_collector: byCollector,
      by_scope: byScope,
      slowest,
    };
    return { collect, scope_size: byScope.length };
  }

  private buckets(): CapturedCollect["buckets"] {
    const sum = new Map<ServiceId, { waited_ms: number; throttles: number; min_rate_hits: number }>();
    for (const l of this.limiterSets) {
      for (const [key, c] of Object.entries(l.counters())) {
        const id = serviceId(key);
        const t = sum.get(id) ?? { waited_ms: 0, throttles: 0, min_rate_hits: 0 };
        t.waited_ms += nonNeg(c.waited_ms);
        t.throttles += nonNeg(c.throttles);
        t.min_rate_hits += nonNeg(c.min_rate_hits);
        sum.set(id, t);
      }
    }
    return [...sum.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([service, t]) => ({ service, ...t }));
  }
}

// One row per place. A collector planned twice in one place shows its worse cell.
function scopeRows(
  cells: readonly Cell[],
  placeErrors: ReadonlyMap<string, Record<ErrorClass, number>>,
): ScopeVector[] {
  const rows = new Map<string, ScopeVector & { worstStatus: CellStatus }>();
  for (const c of cells) {
    const where = whereOf(c);
    const key = placeKey(c.account, where);
    let row = rows.get(key);
    if (row === undefined) {
      row = {
        account: c.account,
        region: where.region,
        cluster: where.cluster,
        status_by_collector: CollectorId.options.map(() => -1),
        expected: 0,
        ok: 0,
        worst: "OK",
        error_class: null,
        worstStatus: "OK",
      } as ScopeVector & { worstStatus: CellStatus };
      rows.set(key, row);
    }
    row.expected += 1;
    if (c.status === "OK") row.ok += 1;
    row.worstStatus = worse(row.worstStatus, c.status);
    const i = COLLECTOR_INDEX.get(c.collector);
    if (i === undefined) continue;
    const prior = CELL_STATUSES[row.status_by_collector[i] ?? -1];
    const status = prior === undefined ? c.status : worse(prior, c.status);
    row.status_by_collector[i] = STATUS_INDEX.get(status) ?? -1;
  }
  const out: ScopeVector[] = [];
  for (const [key, row] of rows) {
    const { worstStatus, ...rest } = row;
    out.push({ ...rest, worst: worstStatus, error_class: dominant(placeErrors.get(key)) });
  }
  return out;
}

// The error class counted most at a place; ties go to the earlier class. Null when nothing was counted.
function dominant(counts: Record<ErrorClass, number> | undefined): ErrorClass | null {
  if (counts === undefined) return null;
  let best: ErrorClass | null = null;
  for (const cls of ERROR_CLASSES) {
    if (counts[cls] > 0 && (best === null || counts[cls] > counts[best])) best = cls;
  }
  return best;
}

function safeNumber<T extends number | null>(f: () => T, fallback: T): T {
  try {
    const v = f();
    return v === null || (Number.isInteger(v) && v >= 0) ? v : fallback;
  } catch {
    return fallback;
  }
}
