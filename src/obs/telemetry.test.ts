import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { FakeClock } from "../collectors/aws/__fixtures__/clock.js";
import { RateLimiters, SERVICE_RATES, TokenBucket } from "../collectors/aws/ratelimit.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../config/load.js";
import { createObsLogger } from "../log.js";
import { CollectorId, type CollectorReceipt, type LoadedConfig, stateKeys } from "../model/index.js";
import type { SnapshotManifest } from "../model/manifest.js";
import { CELL_STATUSES, cellStatus, cellsOf, type PlannedCell, wantedReads } from "../rules/coverage/cells.js";
import {
  CLUSTER,
  DAY_MS,
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  type Estate,
  installAwsMocks,
  makeOfflineEstate,
} from "../run/__fixtures__/estate.js";
import { INJECTION_MARKER } from "../run/__fixtures__/estate-collectors.js";
import type { StepRecord } from "../run/exit.js";
import { type RunResult, runLifecycle } from "../run/lifecycle.js";
import { buildStages } from "../run/stages.js";
import { account, baseDraft, iso, REFERENCE_ESTATE } from "./__fixtures__/telemetry.js";
import { type CapturedParts, type CapturePoints, RunCapture } from "./capture.js";
import { LABEL_DOMAINS, REGION_LABELS } from "./labels.js";
import { type MemoryReading, MemorySampler, type SamplerTimers } from "./memory.js";
import {
  buildTelemetry,
  decodeTelemetry,
  encodeTelemetry,
  RunTelemetry,
  type RunTelemetryDraft,
  TELEMETRY_MAX_BYTES,
} from "./telemetry.js";

// The capture points (.1): every step the run reaches, every receipt folded through cellStatus with its start offset,
// the token buckets' waits and throttles, the memory sampler and the container limit. A run through the hermetic e2e
// harness yields a golden RunTelemetry; the receipts it folded equal the manifest's; no string in it is outside a typed
// grammar; and the 400-account reference estate stays under 1 MiB.

const INSTANCE = "wardensec";
const GOLDEN = new URL("./__fixtures__/telemetry.golden.json", import.meta.url);
const MiB = 1024 * 1024;
const log = createObsLogger({ level: "silent" });

// A stand-in for the keyed span ids (derives them from the install's key): deterministic and non-zero.
const spanId = (path: string): string => createHash("sha256").update(`span\0${path}`).digest("hex").slice(0, 16);

// Timers that never fire: the golden's memory numbers come only from the samples the run itself asks for.
const stillTimers: SamplerTimers = {
  setInterval: () => ({}),
  clearInterval: () => undefined,
};

// A memory reader that climbs by one MiB per sample, so every window has a distinct, deterministic peak.
function climbingReader(): () => MemoryReading {
  let n = 0;
  return () => {
    n += 1;
    return { heap_bytes: (100 + n) * MiB, rss_bytes: (300 + 2 * n) * MiB };
  };
}

function goldenCapture(): RunCapture {
  return new RunCapture({
    memory: new MemorySampler({ read: climbingReader(), timers: stillTimers, observeGc: null }),
    heapLimitMb: () => 1536,
    containerLimitMb: () => 2560,
  });
}

// The parts capture owns, set into a draft whose other parts are the fixture's: the families, event source, trail
// and unwatched counts, and every block outside `steps`, `memory` and `collect`, belong to other slices.
function recordOf(result: RunResult, parts: CapturedParts): RunTelemetry {
  const d: RunTelemetryDraft = baseDraft();
  d.run_id = result.run_id;
  d.started = result.summary.started;
  d.sealed_at = result.summary.finished;
  d.steps = parts.steps;
  d.memory = parts.memory;
  d.collect = { ...d.collect, ...parts.collect };
  return RunTelemetry.parse(buildTelemetry(d, { scopeSize: parts.scope_size }));
}

// Every string in a value, keys included.
function strings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const v of value) strings(v, out);
  else if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      out.push(k);
      strings(v, out);
    }
  }
  return out;
}

// Every string the record may hold has a fixed grammar; none has a space, quote, control or bracket.
const SAFE_STRING = /^[A-Za-z0-9._:/+-]{1,128}$/;

let estate: Estate;
let config: LoadedConfig;
let paths: ReturnType<typeof makeEstate>;
const random = deterministicRandom("telemetry-golden");

interface Day {
  result: RunResult;
  manifest: SnapshotManifest;
  capture: RunCapture;
  parts: CapturedParts;
  record: RunTelemetry;
}

async function runOnce(
  index: number,
  capture: CapturePoints,
): Promise<{ result: RunResult; manifest: SnapshotManifest }> {
  installAwsMocks(estate.clock, estate.scenario);
  const result = await runLifecycle({
    config,
    log,
    env: ENV,
    paths,
    clock: estate.clock,
    random,
    capture,
    // The step records' own heap samples, made deterministic as well.
    heapSampler: () => 64 * MiB,
    ...buildStages(estate.deps(index)),
  });
  const manifest = estate.bucket.getJson(stateKeys.manifest(INSTANCE, result.run_id)) as SnapshotManifest;
  return { result, manifest };
}

async function runDay(index: number): Promise<Day> {
  const capture = goldenCapture();
  const { result, manifest } = await runOnce(index, capture);
  const parts = capture.parts({ spanId });
  return { result, manifest, capture, parts, record: recordOf(result, parts) };
}

let day1: Day;
let day2: Day;

beforeAll(async () => {
  // The story judges its own day one: the owner signed before anything the estate did, as on an installed product.
  estate = makeOfflineEstate({ signed: true });
  paths = makeEstate({ modelsLock: null, config: ESTATE_CONFIG_YAML });
  config = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  // The resident-cluster collector times itself on the wall clock; pinned to the estate's clock, the golden holds.
  const now = vi.spyOn(Date, "now").mockImplementation(() => estate.clock.now());
  try {
    day1 = await runDay(1);
    estate.clock.advance(DAY_MS);
    // Day 2 loses the iam collector to a denial, so the fold has gaps to carry.
    estate.scenario.iamDenied = true;
    day2 = await runDay(2);
    estate.scenario.iamDenied = false;
  } finally {
    now.mockRestore();
  }
}, 120_000);

function planned(result: RunResult): PlannedCell[] {
  return result.artifacts.plan?.cells ?? [];
}

describe("a run through the hermetic e2e harness", () => {
  it("writes the golden RunTelemetry", () => {
    expect(day1.result.state).toBe("COMPLETE");
    // To regenerate after a deliberate change: WARDEN_UPDATE_GOLDEN=1, then `npx biome format --write` the file.
    if (process.env.WARDEN_UPDATE_GOLDEN === "1") writeFileSync(GOLDEN, `${JSON.stringify(day1.record, null, 2)}\n`);
    expect(day1.record).toEqual(JSON.parse(readFileSync(GOLDEN, "utf8")));
  });

  it("holds every step the run reached, once each, in run order", () => {
    for (const day of [day1, day2]) {
      const names = day.result.steps.map((s: StepRecord) => s.name);
      expect(day.record.steps.map((s) => s.step)).toEqual(names);
      expect(new Set(names).size).toBe(names.length);
      expect(names[0]).toBe("boot");
      expect(names.at(-1)).toBe("exit");
      day.record.steps.forEach((row, i) => {
        const rec = day.result.steps[i] as StepRecord;
        expect(row.outcome).toBe(rec.outcome);
        expect(row.duration_ms).toBe(rec.duration_ms);
        expect(row.wall_ms).toBe(rec.wall_ms);
        expect(row.start_ms).toBe(Date.parse(rec.started) - Date.parse(day.result.summary.started));
        expect(row.span_id).toBe(spanId(`step/${rec.name}`));
      });
    }
  });

  it("folds the receipts to the same cells the manifest's receipts give", () => {
    for (const day of [day1, day2]) {
      const receipts = day.manifest.coverage.receipts;
      const truth = wantedReads(cellsOf(planned(day.result), receipts));
      const c = day.record.collect;
      expect(c.status).toEqual(truth.by_status);
      expect(c.cells_expected).toBe(truth.expected);
      const sum = (f: (r: CollectorReceipt) => number) => receipts.reduce((n, r) => n + f(r), 0);
      expect(c.api_calls).toBe(sum((r) => r.api_calls));
      expect(c.bytes).toBe(sum((r) => r.bytes));
      expect(c.pages).toBe(sum((r) => r.pages));
      expect(c.items).toBe(sum((r) => r.items));
      expect(c.pages_skipped).toBe(sum((r) => r.pages_skipped ?? 0));
      // Per collector, the cells and statuses add up to the run's.
      for (const id of CollectorId.options) {
        const mine = receipts.filter((r) => r.collector === id);
        const row = c.by_collector[id];
        expect(row.api_calls, id).toBe(mine.reduce((n, r) => n + r.api_calls, 0));
        expect(row.duration_ms_sum, id).toBe(mine.reduce((n, r) => n + r.duration_ms, 0));
        expect(row.duration_ms_max, id).toBe(mine.reduce((n, r) => Math.max(n, r.duration_ms), 0));
      }
      for (const s of CELL_STATUSES) {
        expect(
          CollectorId.options.reduce((n, id) => n + c.by_collector[id].by_status[s], 0),
          s,
        ).toBe(truth.by_status[s]);
      }
      // One scope row per place, and each row's counts are its cells'.
      const rows = c.by_scope;
      expect(rows.reduce((n, r) => n + r.expected, 0)).toBe(truth.expected);
      expect(rows.reduce((n, r) => n + r.ok, 0)).toBe(truth.ok);
      expect(c.by_scope_elided).toBe(0);
    }
  });

  it("carries the day's gaps: the denied iam cells are not OK in the record or in the manifest", () => {
    const iam = day2.manifest.coverage.receipts.filter((r) => r.collector === "iam");
    expect(iam.length).toBeGreaterThan(0);
    expect(iam.some((r) => cellStatus(r) !== "OK")).toBe(true);
    const row = day2.record.collect.by_collector.iam;
    expect(row.by_status.OK).toBeLessThan(row.cells);
    expect(day2.record.collect.status.OK).toBeLessThan(day2.record.collect.cells_expected);
    expect(day1.record.collect.by_collector.iam.by_status.OK).toBe(day1.record.collect.by_collector.iam.cells);
  });

  it("times the cells it saw land: the slowest list is in duration order with real start offsets", () => {
    const slow = day1.record.collect.slowest;
    expect(slow.length).toBeGreaterThan(0);
    for (let i = 1; i < slow.length; i += 1) {
      expect((slow[i - 1]?.duration_ms ?? 0) >= (slow[i]?.duration_ms ?? 0)).toBe(true);
    }
    const runMs = Date.parse(day1.result.summary.finished) - Date.parse(day1.result.summary.started);
    const collect = day1.record.steps.find((s) => s.step === "collect_aws");
    if (collect === undefined) throw new Error("no collect_aws step");
    for (const cell of slow) {
      // Every timed cell started inside a collect step and ended inside the run.
      expect(cell.start_ms).toBeGreaterThanOrEqual(collect.start_ms);
      expect(cell.start_ms + cell.duration_ms).toBeLessThanOrEqual(runMs);
    }
    // The second wave waits on the LookupEvents bucket, so some cell starts after the first.
    expect(new Set(slow.map((c) => c.start_ms)).size).toBeGreaterThan(1);
  });

  it("records the token buckets the collectors waited on", () => {
    const buckets = day1.record.collect.buckets;
    expect(buckets.length).toBeGreaterThan(0);
    for (const b of buckets) expect(Object.keys(SERVICE_RATES)).toContain(b.service);
    // The LookupEvents bucket (2 rps) is the one the harness's event pages wait on.
    expect(buckets.reduce((n, b) => n + b.waited_ms, 0)).toBeGreaterThan(0);
  });

  it("records the memory of every step and of the run, and the limits read once", () => {
    for (const row of day1.record.steps) {
      expect(row.heap_peak_mb).toBeGreaterThan(0);
      expect(row.rss_peak_mb).toBeGreaterThan(0);
    }
    const m = day1.record.memory;
    expect(m.heap_limit_mb).toBe(1536);
    expect(m.container_limit_mb).toBe(2560);
    // The run's peak covers every step's, and the closing sample the sampler takes when it stops.
    expect(m.heap_peak_mb).toBeGreaterThanOrEqual(Math.max(...day1.record.steps.map((s) => s.heap_peak_mb)));
    expect(m.rss_peak_mb).toBeGreaterThanOrEqual(Math.max(...day1.record.steps.map((s) => s.rss_peak_mb)));
    // The climbing reader's last sample is the stop sample: one per step window, one at begin, one at stop.
    expect(m.heap_peak_mb).toBe(100 + day1.record.steps.length + 2);
  });

  it("holds no string outside the typed grammars, and none of the estate's text", () => {
    for (const day of [day1, day2]) {
      const encoded = encodeTelemetry(day.record);
      if (!encoded.ok) throw new Error(`encode refused: ${encoded.reason}`);
      const decoded = decodeTelemetry(encoded.body);
      if (!decoded.ok) throw new Error(`decode refused: ${decoded.reason}`);
      expect(decoded.record).toEqual(day.record);
      for (const s of strings(decoded.record)) {
        expect(s, s).toMatch(SAFE_STRING);
        expect(s).not.toContain(INJECTION_MARKER);
      }
      const raw = JSON.stringify(decoded.record);
      expect(raw).not.toContain(INJECTION_MARKER);
      // The resident cluster's name fits the cluster-key grammar, so it is the one estate name the record may hold.
      expect(raw).toContain(CLUSTER);
    }
  });

  it("never changes the run: a capture that throws everywhere leaves the same state, exit code and steps", async () => {
    const boom = (): never => {
      throw new Error("capture is broken");
    };
    const broken: CapturePoints = {
      begin: boom,
      end: boom,
      step: boom,
      plan: boom,
      receipt: boom,
      settle: boom,
      limiters: boom,
      wall: boom,
    };
    // Two fresh estates, so the two runs see the same world.
    const saved = estate;
    try {
      estate = makeOfflineEstate();
      const a = (await runOnce(1, broken)).result;
      estate = makeOfflineEstate();
      const b = (await runOnce(1, goldenCapture())).result;
      expect(a.state).toBe(b.state);
      expect(a.summary.exit_code).toBe(b.summary.exit_code);
      expect(a.steps.map((s) => [s.name, s.outcome])).toEqual(b.steps.map((s) => [s.name, s.outcome]));
    } finally {
      estate = saved;
    }
  }, 120_000);
});

describe("a step that threw", () => {
  it("carries a closed ErrorInfo: the class and a hash of the code, never the message", () => {
    const capture = new RunCapture({ memory: new MemorySampler({ timers: stillTimers, observeGc: null }) });
    const start = Date.parse(iso(0));
    capture.begin(start);
    const secret = `${INJECTION_MARKER} arn:aws:s3:::a-bucket-name`;
    const thrown = Object.assign(new Error(secret), {
      name: "AccessDeniedException",
      $metadata: { httpStatusCode: 403 },
    });
    capture.step(
      {
        step: 3,
        name: "collect_aws",
        started: iso(1500),
        duration_ms: 20,
        wall_ms: 1000,
        outcome: "failed",
        state: "FAILED",
        error_code: "AccessDeniedException",
      },
      thrown,
    );
    capture.step({
      step: 4,
      name: "exit",
      started: iso(1520),
      duration_ms: 0,
      wall_ms: null,
      outcome: "ok",
      state: "FAILED",
    });
    capture.end();
    const [failed, exit] = capture.parts({ spanId }).steps;
    expect(failed?.start_ms).toBe(1500);
    expect(failed?.error?.error_class).toBe("access_denied");
    expect(failed?.error?.http_status).toBe(403);
    expect(failed?.error?.code.len).toBe("AccessDeniedException".length);
    expect(exit?.error).toBeUndefined();
    expect(JSON.stringify(failed)).not.toContain("bucket");
    expect(JSON.stringify(failed)).not.toContain(INJECTION_MARKER);
  });
});

describe("a step that reports operation budgets", () => {
  it("carries each budget's used and limit onto its telemetry row; a step with none carries no ops", () => {
    const capture = new RunCapture({ memory: new MemorySampler({ timers: stillTimers, observeGc: null }) });
    capture.begin(Date.parse(iso(0)));
    const base = { started: iso(10), duration_ms: 5, wall_ms: 1000, outcome: "ok", state: "COMPLETE" } as const;
    capture.step({ ...base, step: 7, name: "rules", ops: [{ budget: "phase_a_rows", used: 12, limit: 4_000_000 }] });
    capture.step({ ...base, step: 9, name: "late_meta" });
    capture.end();
    const [rules, late] = capture.parts({ spanId }).steps;
    expect(rules?.ops).toEqual([{ budget: "phase_a_rows", used: 12, limit: 4_000_000 }]);
    expect(late?.ops).toBeUndefined();
  });
});

describe("token buckets", () => {
  it("count the wait, the throttles and the floor hits per service, with no global state", async () => {
    const clock = new FakeClock();
    const limiters = new RateLimiters(clock);
    const lookup = limiters.bucket("cloudtrail:lookup/000000001001/us-east-1");
    for (let i = 0; i < 4; i += 1) await lookup.take();
    expect(clock.sleeps).toEqual([500, 500]);
    const iam = limiters.bucket("iam/000000001001");
    // 8 -> 4 -> 2 -> 1 (the floor), then two more throttles at the floor.
    for (let i = 0; i < 5; i += 1) iam.penalize();
    limiters.bucket("ec2/000000001001/us-east-1").penalize();
    expect(limiters.counters()).toEqual({
      "cloudtrail:lookup": { waited_ms: 1000, throttles: 0, min_rate_hits: 0 },
      iam: { waited_ms: 0, throttles: 5, min_rate_hits: 3 },
      // A service with no spec of its own is counted under the spec it used.
      default: { waited_ms: 0, throttles: 1, min_rate_hits: 0 },
    });
    // A second limiter set starts from zero: the counters live in the caller's buckets, nowhere else.
    expect(new RateLimiters(clock).counters()).toEqual({});

    const capture = new RunCapture({ memory: new MemorySampler({ timers: stillTimers, observeGc: null }) });
    capture.begin(clock.now());
    capture.limiters(limiters);
    const rows = capture.parts({ spanId }).collect.buckets;
    expect(rows).toEqual([
      { service: "cloudtrail:lookup", waited_ms: 1000, throttles: 0, min_rate_hits: 0 },
      { service: "default", waited_ms: 0, throttles: 1, min_rate_hits: 0 },
      { service: "iam", waited_ms: 0, throttles: 5, min_rate_hits: 3 },
    ]);
    capture.end();
  });

  it("each bucket keeps its own counters and reports each change to the meter its caller passed in", async () => {
    const clock = new FakeClock();
    const calls: string[] = [];
    const bucket = new TokenBucket({ rate: 4, burst: 1 }, clock, {
      onWait: (ms) => calls.push(`wait:${ms}`),
      onThrottle: (atFloor) => calls.push(`throttle:${atFloor}`),
    });
    await bucket.take();
    await bucket.take();
    bucket.penalize(); // 4 -> 2
    bucket.penalize(); // 2 -> 1 (4 / 8 is 0.5, not yet)
    bucket.penalize(); // 1 -> 0.5, the floor
    bucket.penalize(); // at the floor
    expect(calls).toEqual(["wait:250", "throttle:false", "throttle:false", "throttle:true", "throttle:true"]);
    expect(bucket.counters).toEqual({ waited_ms: 250, throttles: 4, min_rate_hits: 2 });
    // A bucket with no meter still counts.
    const plain = new TokenBucket({ rate: 2, burst: 1 }, clock);
    await plain.take();
    await plain.take();
    expect(plain.counters).toEqual({ waited_ms: 500, throttles: 0, min_rate_hits: 0 });
  });
});

describe("the 400-account reference estate", () => {
  // Synthetic receipts over the reference estate: 400 accounts, 30 regions plus `global`, 20 clusters. Regional
  // collectors in every region, global ones once per account, one k8s cell per cluster; one cell in 37 is a gap.
  function referenceRun(): { capture: RunCapture; cells: number } {
    const capture = new RunCapture({
      memory: new MemorySampler({ read: climbingReader(), timers: stillTimers, observeGc: null }),
      heapLimitMb: () => 1536,
      containerLimitMb: () => 2560,
    });
    const start = Date.parse(iso(0));
    capture.begin(start);
    const regions = REGION_LABELS.filter((r) => r !== "global").slice(0, REFERENCE_ESTATE.regions);
    const regional: CollectorId[] = [
      "cloudtrail-posture",
      "cloudtrail-events",
      "kms",
      "ec2",
      "rds",
      "eks",
      "guardduty",
    ];
    const plan: PlannedCell[] = [];
    const receipts: { r: CollectorReceipt; at: number }[] = [];
    let n = 0;
    const receipt = (collector: CollectorId, acct: string, where: { region?: string; cluster?: string }) => {
      n += 1;
      const gap = n % 37 === 0;
      const r = {
        collector,
        account: acct,
        ...where,
        status: gap ? "PARTIAL" : "OK",
        ...(gap ? { reason: "Throttled" } : {}),
        pages: 3,
        next_token_exhausted: !gap,
        items: 40,
        bytes: 9_000 + (n % 1000),
        api_calls: 4,
        duration_ms: 100 + (n % 5000),
        errors: gap ? [{ api: "ec2:DescribeInstances", code: "ThrottlingException", count: 2 }] : [],
        controls: [],
        expected_actions_denied: [],
      } as CollectorReceipt;
      plan.push({ collector, account: acct, ...where } as PlannedCell);
      receipts.push({ r, at: start + 1000 + n });
    };
    for (let a = 0; a < REFERENCE_ESTATE.accounts; a += 1) {
      const acct = account(a);
      receipt("iam", acct, { region: "global" });
      receipt("orgs", acct, { region: "global" });
      for (const region of regions) for (const c of regional) receipt(c, acct, { region });
    }
    for (let c = 0; c < REFERENCE_ESTATE.clusters; c += 1) receipt("k8s", account(c), { cluster: `cluster-${c}` });
    capture.plan(plan, []);
    for (const { r, at } of receipts) capture.receipt(r, at);
    capture.end();
    return { capture, cells: plan.length };
  }

  it("folds every cell into one row per place and encodes under 1 MiB", () => {
    const { capture, cells } = referenceRun();
    const parts = capture.parts({ spanId });
    expect(parts.collect.cells_expected).toBe(cells);
    // 400 accounts x (30 regions + global) + 20 clusters: the reference estate's 12,420 places.
    expect(parts.scope_size).toBe(
      REFERENCE_ESTATE.accounts * (REFERENCE_ESTATE.regions + 1) + REFERENCE_ESTATE.clusters,
    );
    expect(parts.collect.by_scope).toHaveLength(parts.scope_size);
    expect(parts.collect.status.STARVED).toBeGreaterThan(0);
    expect(parts.collect.by_collector.ec2.throttles).toBeGreaterThan(0);
    const d = baseDraft();
    d.collect = { ...d.collect, ...parts.collect };
    d.memory = parts.memory;
    const record = buildTelemetry(d, { scopeSize: parts.scope_size });
    expect(record.collect.by_scope_elided).toBe(0);
    expect(record.collect.slowest).toHaveLength(50);
    expect(record.collect.slowest_elided).toBe(cells - 50);
    const encoded = encodeTelemetry(record);
    if (!encoded.ok) throw new Error(`encode refused: ${encoded.reason}`);
    expect(encoded.bytes).toBeLessThan(TELEMETRY_MAX_BYTES);
    expect(encoded.trimmed).toEqual({ spans: 0, slowest: 0, calls: 0 });
  });

  it("writes a cluster name outside the cluster-key grammar as `other`, never as itself", () => {
    const capture = new RunCapture({ memory: new MemorySampler({ timers: stillTimers, observeGc: null }) });
    capture.begin(0);
    const base = {
      collector: "k8s" as const,
      account: account(1),
      status: "OK" as const,
      pages: 1,
      next_token_exhausted: true,
      items: 1,
      bytes: 1,
      api_calls: 1,
      duration_ms: 5,
      errors: [],
      controls: [],
      expected_actions_denied: [],
    };
    capture.plan([], []);
    capture.receipt({ ...base, cluster: "Prod_Cluster" }, 10);
    capture.receipt({ ...base, cluster: "Staging_Cluster" }, 11);
    capture.receipt({ ...base, cluster: "fine-name" }, 12);
    capture.end();
    const parts = capture.parts({ spanId });
    expect(parts.collect.by_scope.map((r) => r.cluster).sort()).toEqual(["fine-name", "other"]);
    expect(parts.collect.by_scope.find((r) => r.cluster === "other")?.expected).toBe(2);
    expect(JSON.stringify(parts)).not.toMatch(/Prod_Cluster|Staging_Cluster/);
    expect(LABEL_DOMAINS.service).toEqual(Object.keys(SERVICE_RATES));
  });
});
