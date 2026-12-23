import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { type StateScope, stateKeys } from "../model/manifest.js";
import { CollectorId } from "../model/receipt.js";
import { ulid as makeUlid } from "../model/ulid.js";
import { STEP_LABELS } from "../run/budgets.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { objectBytes, StateStore } from "../state/s3.js";
import { baseDraft, diedRun } from "./__fixtures__/telemetry.js";
import { BUCKETS } from "./catalog.js";
import {
  COUNTERS_BROKEN,
  COUNTERS_MAX_BYTES,
  CountersV1,
  contributionOf,
  observe,
  readPreviousCounters,
  writeCounters,
  zeroCounters,
} from "./counters.js";
import { LABEL_DOMAINS } from "./labels.js";
import { buildTelemetry, type DiedRun, RunTelemetry } from "./telemetry.js";

// Counter files (.2). Each profile's file is its previous file plus this run's own contribution; a died run is counted
// once, by the run that won its write; a broken link is COUNTERS_BROKEN and the file restarts from the newest readable
// one with that file named, so a counter only ever resets visibly.

const DAY = 86_400_000;
const T0 = Date.UTC(2026, 9, 1, 3, 0, 0);
const FULL: StateScope = INSTANCE;
const LOG: StateScope = { instance_id: INSTANCE, profile: "log" };

// A real ULID at a time, with a fixed tail so ids at one instant still differ by `n`.
function runAt(ms: number, n = 0): string {
  return makeUlid(ms, new Uint8Array(10).fill(n));
}

// A draft left as the fixture made it.
function idle(_d: ReturnType<typeof baseDraft>): void {
  // nothing counted
}

function rig() {
  const bucket = fakeBucket();
  const store = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog });
  return { bucket, store };
}

function telemetryFor(runId: string, profile: "full" | "log", patch: (d: ReturnType<typeof baseDraft>) => void = idle) {
  const d = baseDraft();
  d.run_id = runId;
  d.profile = profile;
  patch(d);
  return RunTelemetry.parse(buildTelemetry(d, { scopeSize: 0 }));
}

// One run's contribution: a step, an iam call with an error, an ec2 throttle, a canary and a claim.
function busy(d: ReturnType<typeof baseDraft>): void {
  d.steps = [
    {
      step: "collect_aws",
      span_id: "00000000000000a1",
      start_ms: 0,
      duration_ms: 10,
      wall_ms: 100,
      outcome: "ok",
      heap_peak_mb: 1,
      rss_peak_mb: 1,
    },
    {
      step: "rules",
      span_id: "00000000000000a2",
      start_ms: 10,
      duration_ms: 10,
      wall_ms: 100,
      outcome: "breached",
      heap_peak_mb: 1,
      rss_peak_mb: 1,
    },
  ];
  const iam = d.collect.by_collector.iam;
  iam.api_calls = 7;
  iam.bytes = 700;
  iam.errors.throttle = 2;
  d.collect.buckets = [{ service: "iam", waited_ms: 40, throttles: 2, min_rate_hits: 0 }];
  d.intel.canary.planted.decoy = 3;
  d.intel.canary.hits = [{ subject: "decoy", kind: "lane" }];
  d.intel.claims = [{ by: "playbook", status: "confirmed", n: 4 }];
  d.estate.opened.high = 2;
  d.estate.resolved.low = 1;
  d.estate.ttd.high = { b: "ttx_s", c: hist("ttx_s", 2, 1), sum: 120, n: 2 };
}

function hist(b: keyof typeof BUCKETS, at: number, n: number): number[] {
  const c = new Array<number>(BUCKETS[b].length + 1).fill(0);
  c[at] = n;
  return c;
}

async function persistOne(
  r: ReturnType<typeof rig>,
  scope: StateScope,
  runId: string,
  opts: { died?: DiedRun[]; state?: "COMPLETE" | "DEGRADED"; busy?: boolean } = {},
) {
  const profile = scope === FULL ? "full" : "log";
  const telemetry = telemetryFor(runId, profile, opts.busy === false ? idle : busy);
  return await writeCounters(r.store, scope, { telemetry, state: opts.state ?? "COMPLETE", died_won: opts.died ?? [] });
}

function stored(r: ReturnType<typeof rig>, scope: StateScope, runId: string): CountersV1 {
  return CountersV1.parse(r.bucket.getJson(stateKeys.counters(scope, runId)));
}

function sha(bytes: Uint8Array | undefined): string {
  return createHash("sha256")
    .update(bytes ?? new Uint8Array())
    .digest("hex");
}

describe("the counters file (CountersV1)", () => {
  it("is written with every key of every closed domain, and refuses an unknown key or a half link", () => {
    const zero = zeroCounters(runAt(T0), "full");
    const parsed = CountersV1.parse(zero);
    expect(Object.keys(parsed.runs).sort()).toEqual([...LABEL_DOMAINS.state].sort());
    expect(Object.keys(parsed.step_outcomes).sort()).toEqual([...STEP_LABELS].sort());
    expect(Object.keys(parsed.collector).sort()).toEqual([...CollectorId.options].sort());
    expect(Object.keys(parsed.died).sort()).toEqual([...LABEL_DOMAINS.cause].sort());
    expect(parsed.defend).toBeNull();
    expect(CountersV1.safeParse({ ...zero, extra: 1 }).success).toBe(false);
    expect(CountersV1.safeParse({ ...zero, runs: { ...zero.runs, NEW: {} } }).success).toBe(false);
    expect(CountersV1.safeParse({ ...zero, prev_run_id: runAt(T0 - DAY), prev_sha256: null }).success).toBe(false);
    // A link must point back in time.
    expect(CountersV1.safeParse({ ...zero, prev_run_id: runAt(T0 + DAY), prev_sha256: "a".repeat(64) }).success).toBe(
      false,
    );
    expect(CountersV1.safeParse({ ...zero, prev_run_id: runAt(T0 - DAY), prev_sha256: "a".repeat(64) }).success).toBe(
      true,
    );
  });

  it("holds only counts, closed keys and ids: no name the estate chose can reach it", () => {
    const t = telemetryFor(runAt(T0), "full", busy);
    const c = contributionOf(t, "COMPLETE", []);
    const text = JSON.stringify(c);
    expect(text).not.toMatch(/[\s"'<>]{2}/);
    for (const key of Object.keys(c.collector)) expect(CollectorId.options).toContain(key);
  });

  it("observes a value into the first bucket whose bound holds it, or the overflow bucket", () => {
    const h = observe(observe(observe(zeroCounters(runAt(T0), "full").model.latency, 0.05), 0.3), 1e9);
    expect(h.c[0]).toBe(1);
    expect(h.c[3]).toBe(1);
    expect(h.c[BUCKETS.lat_s.length]).toBe(1);
    expect(h.n).toBe(3);
  });

  it("takes this run's own contribution from its telemetry record", () => {
    const t = telemetryFor(runAt(T0), "full", busy);
    const c = contributionOf(t, "DEGRADED", []);
    expect(c.runs.DEGRADED.scheduled).toBe(1);
    expect(c.runs.COMPLETE.scheduled).toBe(0);
    expect(c.step_outcomes.collect_aws.ok).toBe(1);
    expect(c.step_outcomes.rules.breached).toBe(1);
    expect(c.collector.iam).toEqual({ api_calls: 7, bytes: 700, errors: { ...zeroErrors(), throttle: 2 } });
    expect(c.ratelimit.iam).toEqual({ wait_ms: 40, throttles: 2 });
    expect(c.canary.planted.decoy).toBe(3);
    expect(c.canary.hits.decoy).toBe(1);
    expect(c.claims.playbook.confirmed).toBe(4);
    expect(c.estate.opened.high).toBe(2);
    expect(c.estate.resolved.low).toBe(1);
    expect(c.estate.ttd.high.n).toBe(2);
    expect(c.died).toEqual(zeroDied());
  });
});

function zeroErrors() {
  return Object.fromEntries(LABEL_DOMAINS.error_class.map((k) => [k, 0]));
}
function zeroDied() {
  return Object.fromEntries(LABEL_DOMAINS.cause.map((k) => [k, 0]));
}

describe("carry-forward per profile", () => {
  it("each file is the previous file of the same profile plus this run, and names that file and its hash", async () => {
    const r = rig();
    const f1 = runAt(T0, 1);
    const l1 = runAt(T0 + 1000, 2);
    const f2 = runAt(T0 + 2000, 3);
    const l2 = runAt(T0 + 3000, 4);
    const f3 = runAt(T0 + 4000, 5);
    const first = await persistOne(r, FULL, f1);
    expect(first.prev_run_id).toBeNull();
    expect(first.broken).toBeNull();
    await persistOne(r, LOG, l1);
    await persistOne(r, FULL, f2, { state: "DEGRADED" });
    await persistOne(r, LOG, l2);
    await persistOne(r, FULL, f3);

    const full = [f1, f2, f3].map((id) => stored(r, FULL, id));
    expect(full.map((c) => c.runs.COMPLETE.scheduled)).toEqual([1, 1, 2]);
    expect(full.map((c) => c.runs.DEGRADED.scheduled)).toEqual([0, 1, 1]);
    expect(full.map((c) => c.collector.iam.api_calls)).toEqual([7, 14, 21]);
    expect(full.map((c) => c.estate.ttd.high.n)).toEqual([2, 4, 6]);
    expect(full.map((c) => c.prev_run_id)).toEqual([null, f1, f2]);
    expect(full[1]?.prev_sha256).toBe(sha(r.bucket.objects.get(stateKeys.counters(FULL, f1))));
    expect(full[2]?.prev_sha256).toBe(sha(r.bucket.objects.get(stateKeys.counters(FULL, f2))));

    // The log profile counts on its own and never reads the full profile's files.
    const log = [l1, l2].map((id) => stored(r, LOG, id));
    expect(log.map((c) => c.collector.iam.api_calls)).toEqual([7, 14]);
    expect(log.map((c) => c.prev_run_id)).toEqual([null, l1]);
    expect(log.every((c) => c.profile === "log")).toBe(true);
    expect(stateKeys.counters(LOG, l1)).toBe(`wardensec/${INSTANCE}/obs/counters/log/${l1}.json`);
    expect(stateKeys.counters(FULL, f1)).toBe(`wardensec/${INSTANCE}/obs/counters/full/${f1}.json`);
  });

  it("carries over a gap: a run that died and wrote nothing leaves the newest file to the next run", async () => {
    const r = rig();
    const a = runAt(T0, 1);
    const c = runAt(T0 + 2 * 3_600_000, 3);
    await persistOne(r, FULL, a);
    // Run b died between them and wrote no counters file.
    const out = await persistOne(r, FULL, c);
    expect(out.prev_run_id).toBe(a);
    expect(out.broken).toBeNull();
    expect(stored(r, FULL, c).collector.iam.api_calls).toBe(14);
  });

  it("finds the previous file when it is older than the listing window", async () => {
    const r = rig();
    const a = runAt(T0, 1);
    const b = runAt(T0 + 40 * DAY, 2);
    await persistOne(r, FULL, a);
    const out = await persistOne(r, FULL, b);
    expect(out.prev_run_id).toBe(a);
    expect(stored(r, FULL, b).collector.iam.api_calls).toBe(14);
  });

  it("starts from zero at install, and a retry of the same run writes the same bytes once", async () => {
    const r = rig();
    const a = runAt(T0, 1);
    const first = await persistOne(r, FULL, a);
    expect(first).toMatchObject({ outcome: "written", prev_run_id: null, broken: null });
    const bytes = r.bucket.objects.get(stateKeys.counters(FULL, a));
    const again = await persistOne(r, FULL, a);
    expect(again.outcome).toBe("idempotent");
    expect(r.bucket.objects.get(stateKeys.counters(FULL, a))).toEqual(bytes);
    expect(r.bucket.puts.get(stateKeys.counters(FULL, a))?.ifNoneMatch).toBe("*");
  });

  it("ignores a key at or after its own run id, and a key that is not a counters file", async () => {
    const r = rig();
    const a = runAt(T0, 1);
    const b = runAt(T0 + DAY, 2);
    await persistOne(r, FULL, a);
    // A planted far-future file would otherwise be the newest for ever.
    const future = runAt(T0 + 400 * DAY, 9);
    const planted = CountersV1.parse({ ...zeroCounters(future, "full") });
    r.bucket.objects.set(stateKeys.counters(FULL, future), objectBytes(JSON.stringify(planted)));
    r.bucket.objects.set(`${stateKeys.countersDir(FULL)}notes.json`, objectBytes("{}"));
    const out = await persistOne(r, FULL, b);
    expect(out.prev_run_id).toBe(a);
    expect(out.broken).toBeNull();
  });

  it("refuses a telemetry record of another profile", async () => {
    const r = rig();
    const telemetry = telemetryFor(runAt(T0), "log");
    await expect(writeCounters(r.store, FULL, { telemetry, state: "COMPLETE", died_won: [] })).rejects.toThrow();
    expect(r.bucket.puts.size).toBe(0);
  });

  it("stays far under its size cap with every domain at its largest counts", async () => {
    const r = rig();
    const a = runAt(T0, 1);
    await persistOne(r, FULL, a);
    const bytes = r.bucket.objects.get(stateKeys.counters(FULL, a)) ?? new Uint8Array();
    expect(bytes.byteLength).toBeLessThan(COUNTERS_MAX_BYTES / 16);
  });
});

describe("a died run is counted exactly once, whichever profile finds it", () => {
  it("only the run that won the died record's write counts it, once, and every later file carries it", async () => {
    const r = rig();
    const full1 = runAt(T0, 1);
    const log1 = runAt(T0 + 1000, 2);
    await persistOne(r, FULL, full1);
    await persistOne(r, LOG, log1);

    // Both profiles' next runs find the same died run. The log run's write wins, so its record names it as finder;
    // the full run lost the write and hands over nothing.
    const fullFinder = runAt(T0 + 3_600_000, 3);
    const logFinder = runAt(T0 + 3_600_000 + 1000, 4);
    const died: DiedRun = { ...diedRun(0), found_by: logFinder, cause: "oom_killed" };
    await persistOne(r, FULL, fullFinder, { died: [] });
    // The same record twice in the hand-over, and one found by another run, still count once.
    await persistOne(r, LOG, logFinder, {
      died: [died, died, { ...died, run_id: runAt(T0 - DAY, 7), found_by: fullFinder }],
    });

    const newest = (scope: StateScope, id: string) => stored(r, scope, id).died.oom_killed;
    expect(newest(FULL, fullFinder) + newest(LOG, logFinder)).toBe(1);

    // Later runs carry it, never add it again.
    const full2 = runAt(T0 + 7_200_000, 5);
    const log2 = runAt(T0 + 7_200_000 + 1000, 6);
    await persistOne(r, FULL, full2);
    await persistOne(r, LOG, log2);
    expect(newest(FULL, full2) + newest(LOG, log2)).toBe(1);
  });
});

describe("COUNTERS_BROKEN: a counter only resets visibly", () => {
  async function three(r: ReturnType<typeof rig>) {
    const ids = [runAt(T0, 1), runAt(T0 + 1000, 2)];
    for (const id of ids) await persistOne(r, FULL, id);
    return ids as [string, string];
  }

  it("a previous file whose prev_sha256 does not match its predecessor is COUNTERS_BROKEN; the file carries from it and names it", async () => {
    const r = rig();
    const [a, b] = await three(r);
    // Someone rewrote the first file after the second one read it.
    const key = stateKeys.counters(FULL, a);
    const forged = { ...stored(r, FULL, a), collector: { ...stored(r, FULL, a).collector } };
    forged.collector.iam = { ...forged.collector.iam, api_calls: 0 };
    r.bucket.objects.set(key, objectBytes(JSON.stringify(forged)));

    const c = runAt(T0 + 2000, 3);
    const out = await persistOne(r, FULL, c);
    expect(out.broken).toBe("prev_mismatch");
    expect(out.code).toBe(COUNTERS_BROKEN);
    expect(out.prev_run_id).toBe(b);
    expect(stored(r, FULL, c).prev_run_id).toBe(b);
  });

  it("a predecessor that is gone is COUNTERS_BROKEN", async () => {
    const r = rig();
    const [a] = await three(r);
    r.bucket.objects.delete(stateKeys.counters(FULL, a));
    const out = await persistOne(r, FULL, runAt(T0 + 2000, 3));
    expect(out).toMatchObject({ broken: "prev_missing", code: COUNTERS_BROKEN });
  });

  it("a newest file that will not parse is skipped: the file restarts from the newest readable one and names it", async () => {
    const r = rig();
    const [a, b] = await three(r);
    r.bucket.objects.set(stateKeys.counters(FULL, b), objectBytes('{"v":1,"broken":true}'));
    const c = runAt(T0 + 2000, 3);
    const out = await persistOne(r, FULL, c);
    expect(out).toMatchObject({ broken: "unreadable", code: COUNTERS_BROKEN, prev_run_id: a, skipped: 1 });
    const file = stored(r, FULL, c);
    // The reset is visible: the file names a predecessor that is not the newest file, and its counts are a's plus c's.
    expect(file.prev_run_id).toBe(a);
    expect(file.collector.iam.api_calls).toBe(14);
  });

  it("a file that names another run than its key is unreadable", async () => {
    const r = rig();
    const [a, b] = await three(r);
    r.bucket.objects.set(
      stateKeys.counters(FULL, b),
      objectBytes(JSON.stringify({ ...stored(r, FULL, b), run_id: runAt(T0 + 500, 8) })),
    );
    const out = await persistOne(r, FULL, runAt(T0 + 2000, 3));
    expect(out).toMatchObject({ broken: "unreadable", prev_run_id: a });
  });

  it("with no readable file at all, it restarts from zero and says so", async () => {
    const r = rig();
    const [a, b] = await three(r);
    for (const id of [a, b]) r.bucket.objects.set(stateKeys.counters(FULL, id), objectBytes("not json"));
    const c = runAt(T0 + 2000, 3);
    const out = await persistOne(r, FULL, c);
    expect(out).toMatchObject({ broken: "unreadable", prev_run_id: null, skipped: 2 });
    expect(stored(r, FULL, c).collector.iam.api_calls).toBe(7);
  });

  it("reads the previous file without writing anything", async () => {
    const r = rig();
    await three(r);
    const before = r.bucket.puts.size;
    const prev = await readPreviousCounters(r.store, FULL, runAt(T0 + 2000, 3));
    expect(prev.file?.run_id).toBe(runAt(T0 + 1000, 2));
    expect(prev.broken).toBeNull();
    expect(r.bucket.puts.size).toBe(before);
  });
});
